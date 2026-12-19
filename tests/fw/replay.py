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
observed: accept vs not-accept. A probe the evaluator cannot decide (a
branch through something it cannot evaluate, or a rate limit) allows
either. Every VERDICT line must equal the evaluator's listener verdict.
"""

import gzip
import json
import os

LAN = ["vh"]
CLIENT_MAC = "02:b5:c0:00:00:02"
# tests/fw/srv.py listens on these, on 0.0.0.0 and on :: (IPV6_V6ONLY).
SRV_PORTS = {22, 80, 546, 2222, 3773, 5000, 40000}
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


def possible(fw, ev, p, sport):
    """(set of "A"/"N" outcomes, decided) for one probe packet."""
    outs = ev.packet(p["fam"], LAN[0], p["src"], p["dst"], p["l4"], p["port"],
                     sport=sport, mac=CLIENT_MAC)
    got, decided = set(), True
    for outcome, _daddr, dport, certain in outs:
        if not certain or outcome == "unknown":
            decided = False
        if outcome == "accept" and dport in SRV_PORTS:
            got.add("A")
        elif outcome == "unknown":
            got.update("AN")
        else:
            got.add("N")
    if not decided:
        got = {"A", "N"}
    return got, decided


def replay(fw, fixdir, timer=None):
    """(problems, stats) for one case folder.

    stats: probes judged, probes decided, verdicts checked, slowest step (s)."""
    case = load_json(os.path.join(fixdir, "case.json"))
    obs = load_json(os.path.join(fixdir, "observed.json"))
    problems, stats = [], {"probes": 0, "decided": 0, "verdicts": 0, "slowest": 0.0}
    steps = {}
    for s in obs.get("steps") or []:
        if isinstance(s, dict) and isinstance(s.get("step"), int):
            steps[s["step"]] = s
    listeners = fw.parse_listeners(",".join(case.get("listen") or []))
    by_step = {}
    for v in case.get("verdict") or []:
        by_step.setdefault(v["step"], []).append(v["text"])
    for k in sorted(set(steps) | set(by_step)):
        d = step_dir(fixdir, k)
        if not os.path.exists(os.path.join(d, "ruleset.json.gz")):
            if by_step.get(k):
                problems.append("step %d: no fixture for its VERDICT lines" % k)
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
                o = "A" if cls == "ACCEPT" else "N"
                if o not in got:
                    problems.append("step %d: %s: observed %s, evaluator says %s"
                                    % (k, pr["line"].split("->")[0].strip(), cls,
                                       "accept" if got == {"A"} else "not accepted"))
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
        if timer:
            stats["slowest"] = max(stats["slowest"], timer() - t0)
    return problems, stats
