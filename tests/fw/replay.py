#!/usr/bin/python3 -I
"""Replay one harness case through lib/fwreach.py and compare.

Shared by tests/fw/test_fwreach.py (committed fixtures) and
tests/fw/check.py (the harness's fresh fixtures, the differential step).
Neither imports this file by name: python3 -I keeps the script's folder off
sys.path, so both load it with importlib from their own folder.

A fixture folder (tests/fw/fixtures/<leg>/<ID>/, later probe steps in
<ID>/step<N>/) holds ruleset.json.gz, host.json and sysctl.json for that
step, plus case.json and observed.json for the whole case.

For every TCP/UDP probe from the client (kinds tcp, udp and syn; not ack,
icmp, nd or "host" probes) the evaluator's possible outcomes for that exact
packet, with the source port the probe used, must include what was
observed: accept vs not-accept (a rate limit allows either). A probe the evaluator cannot decide (a
branch through something it cannot evaluate) allows either, and only as
many of them as MAY_BE_UNDECIDED has for the case. Every VERDICT line must equal the evaluator's listener verdict.

Every LABEL line (phase 3) must name what let the listener in, or for a
closed listener what kept it out: its words, in order, must appear in one
of the report's labels ("ipv6 198.18.0.2/32 zone home service ssh" has
"zone home service ssh"). That needs the step's fwstate.json.gz. When the
harness also ran the helper live in the sandbox (live.json in the step
folder), its verdicts and labels must equal the offline ones.
"""

import gzip
import json
import os

LAN = ["vh"]
CLIENT_MAC = "02:b5:c0:00:00:02"
# tests/fw/srv.py listens on these, on 0.0.0.0 and on :: (IPV6_V6ONLY).
SRV_PORTS = {22, 80, 546, 2222, 3773, 5000, 40000}
# Probes the evaluator may leave undecided, per case ID: their path goes
# through what it does not read, on purpose. Any other undecided probe is a
# problem: "either outcome" would agree with everything.
MAY_BE_UNDECIDED = {
    "G4": 2,    # IPv4 2222 meets the xt time match
    "F4": 2,    # 9090 meets the xt REDIRECT target
    "N3": 4,    # a redirected packet meets "ct status" with == or !=
}
DEFAULT_DST = {4: "198.18.0.1", 6: "fd00:b5c::1"}


def load_json(path):
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rb") as f:
        return json.loads(f.read())


def step_dir(fixdir, k):
    return fixdir if k == 1 else os.path.join(fixdir, "step%d" % k)


def load_step(fw, d, mask=()):
    """(Ruleset, Host) for one step's fixture folder."""
    rs = fw.load_ruleset(load_json(os.path.join(d, "ruleset.json.gz")), mask)
    sysctl = None
    if os.path.exists(os.path.join(d, "sysctl.json")):
        sysctl = load_json(os.path.join(d, "sysctl.json"))
    host = fw.Host.from_json(load_json(os.path.join(d, "host.json")), sysctl)
    return rs, host


def parse_probe(line):
    """dict for a PROBE line the evaluator can judge, or None to skip it."""
    if not line.startswith("PROBE "):
        return None
    body = line[6:].split("->", 1)[0].split()
    if len(body) < 3:
        return None
    ends, kind, port = body[0], body[1], body[2]
    if kind not in ("tcp", "udp", "syn") or ends.startswith("host"):
        return None
    src, _sep, dst = ends.partition(">")
    src = src.split("%", 1)[0]
    fam = 6 if ":" in src else 4
    dst = dst.split("%", 1)[0] if dst else DEFAULT_DST[fam]
    try:
        port = int(port)
    except ValueError:
        return None
    return {"fam": fam, "src": src, "dst": dst, "l4": "udp" if kind == "udp" else "tcp",
            "port": port}


# Outcomes: "A" accepted to a port srv.py listens on, "a" accepted to a
# port nothing listens on (the kernel answers it: TCP reset, ICMP port
# unreachable), "N" not accepted.
ALL = {"A", "a", "N"}


def observed(p, r):
    """The outcomes one probe result is consistent with."""
    cls = r.get("class")
    if cls == "ACCEPT":
        return {"A"}
    kind = (r.get("detail") or "").split(" ")[0]
    if cls == "REJECT" and kind in ("rst", "port-unreach"):
        # The kernel's own answer for a port with no listener, or a reject
        # rule of that kind: either.
        return {"a", "N"}
    return {"N"}


def possible(fw, ev, p, sport):
    """(set of "A"/"a"/"N" outcomes, decided) for one probe packet. Every
    accept counts: one to a port nothing listens on must show as the
    kernel's answer, never as a firewall's reject or drop."""
    outs = ev.packet(p["fam"], LAN[0], p["src"], p["dst"], p["l4"], p["port"],
                     sport=sport, mac=CLIENT_MAC)
    got, decided = set(), True
    for outcome, _daddr, dport, certain in outs:
        if not certain or outcome == "unknown":
            decided = False
        if outcome == "accept":
            got.add("A" if dport in SRV_PORTS else "a")
        elif outcome == "unknown":
            got.update(ALL)
        else:
            got.add("N")
    if not decided:
        got = set(ALL)
    return got, decided


def replay(fw, fixdir, timer=None, require_live=False):
    """(problems, stats) for one case folder. With require_live (a fresh
    harness run, check.py), every step of a case with listeners must have
    the live report (live.json) to compare with.

    stats: probes judged, probes decided, verdicts checked, slowest step (s)."""
    case = load_json(os.path.join(fixdir, "case.json"))
    obs = load_json(os.path.join(fixdir, "observed.json"))
    problems, stats = [], {"probes": 0, "decided": 0, "verdicts": 0, "labels": 0, "slowest": 0.0}
    steps = {}
    for s in obs.get("steps") or []:
        if isinstance(s, dict) and isinstance(s.get("step"), int):
            steps[s["step"]] = s
    listeners = fw.parse_listeners(",".join(case.get("listen") or []))
    by_step, by_label = {}, {}
    for v in case.get("verdict") or []:
        by_step.setdefault(v["step"], []).append(v["text"])
    for v in case.get("label") or []:
        by_label.setdefault(v["step"], []).append(v["text"])
    for k in sorted(set(steps) | set(by_step) | set(by_label)):
        d = step_dir(fixdir, k)
        if not os.path.exists(os.path.join(d, "ruleset.json.gz")):
            if by_step.get(k) or by_label.get(k):
                problems.append("step %d: no fixture for its VERDICT or LABEL lines" % k)
            continue
        t0 = timer() if timer else 0.0
        rs, host = load_step(fw, d)
        ev = fw.Evaluator(rs, host)
        for pr in (steps.get(k) or {}).get("probes") or []:
            p = parse_probe(pr.get("line", ""))
            if p is None:
                continue
            for r in pr.get("results") or []:
                cls = r.get("class")
                if cls not in ("ACCEPT", "REJECT", "DROP"):
                    continue
                got, decided = possible(fw, ev, p, r.get("sport"))
                stats["probes"] += 1
                stats["decided"] += 1 if decided else 0
                if not observed(p, r) & got:
                    problems.append("step %d: %s: observed %s, evaluator says %s"
                                    % (k, pr["line"].split("->")[0].strip(), cls,
                                       "not accepted" if got == {"N"} else "accept"))
        if by_step.get(k):
            res = dict((L.id, r) for L, r in fw.report(rs, host, listeners, LAN))
            for text in by_step[k]:
                parts = text.split()
                want, want_rl = parts[1], "ratelimited" in parts[2:]
                r = res.get(parts[0])
                stats["verdicts"] += 1
                if r is None:
                    problems.append("step %d: VERDICT %s: no such listener" % (k, text))
                elif r["verdict"] != want or r["ratelimited"] != want_rl:
                    problems.append("step %d: VERDICT %s: evaluator says %s%s%s"
                                    % (k, text, r["verdict"],
                                       " ratelimited" if r["ratelimited"] else "",
                                       (" (%s)" % r["reason"]) if r["reason"] else ""))
        labels = by_label.get(k)
        live = os.path.join(d, "live.json")
        if require_live and case.get("listen") and not (os.path.isfile(live) and os.path.getsize(live) > 0):
            problems.append("step %d: no live report (live.json) to compare with" % k)
        if labels or os.path.exists(live):
            doc = offline_doc(fw, d, case)
            if labels:
                problems += check_labels(k, doc, labels)
                stats["labels"] += len(labels)
            if os.path.exists(live):
                problems += compare_live(k, doc, load_json(live))
        if timer:
            stats["slowest"] = max(stats["slowest"], timer() - t0)
    undecided, may = stats["probes"] - stats["decided"], MAY_BE_UNDECIDED.get(case.get("id"), 0)
    if undecided > may:
        problems.append("%d probe(s) the evaluator left undecided (%d allowed)" % (undecided, may))
    return problems, stats


def offline_doc(fw, d, case):
    """report --format json for one step, from its fixture files."""
    args = {"listeners": ",".join(case.get("listen") or []), "lan": ",".join(LAN),
            "ruleset-file": os.path.join(d, "ruleset.json.gz"),
            "host-file": os.path.join(d, "host.json")}
    for opt, name in (("sysctl-file", "sysctl.json"), ("fwstate-file", "fwstate.json.gz")):
        if os.path.exists(os.path.join(d, name)):
            args[opt] = os.path.join(d, name)
    return fw.report_json(fw.build_report(args, rich=False))


def subsequence(want, have):
    it = iter(have)
    return all(w in it for w in want)


def check_labels(k, doc, labels):
    out = []
    by_id = dict((x["id"], x) for x in doc["listeners"])
    for text in labels:
        lid, _sep, want = text.partition(" ")
        x = by_id.get(lid)
        if x is None:
            out.append("step %d: LABEL %s: no such listener" % (k, text))
            continue
        have = [w["label"] for w in x["explain"]] + x["denied_by"]
        if not any(subsequence(want.split(), h.split()) for h in have):
            out.append("step %d: LABEL %s: the report says %s"
                       % (k, text, "; ".join(have[:6]) or "nothing"))
    return out


def compare_live(k, offline, live):
    """The helper run live in the sandbox must say what it says offline."""
    def key(doc):
        return dict((x["id"], (x["verdict"], x["ratelimited"],
                               sorted(w["label"] for w in x.get("explain") or [])))
                    for x in doc.get("listeners") or [])
    out = []
    if (live.get("engine") or {}).get("state") != "nft":
        return ["step %d: live mode: engine %s" % (k, json.dumps(live.get("engine"))[:200])]
    a, b = key(offline), key(live)
    for lid in sorted(set(a) | set(b)):
        if a.get(lid) != b.get(lid):
            out.append("step %d: listener %s: offline %s, live %s" % (k, lid, a.get(lid), b.get(lid)))
    if sorted(offline.get("drift") or []) != sorted(live.get("drift") or []):
        out.append("step %d: drift offline %s, live %s" % (k, offline.get("drift"), live.get("drift")))
    return out
