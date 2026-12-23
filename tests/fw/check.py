#!/usr/bin/python3 -I
"""Firewall harness: case-file metadata, observation checks and the summary.

    check.py list   CASEDIR MODE            case files for MODE (all | v1)
    check.py case   CASEFILE WORKDIR OUTDIR check one case's observations,
                                            write OUTDIR/fixtures/<ID>/
                                            {case.json,observed.json}, replay
                                            them through lib/fwreach.py (the
                                            evaluator differential, tests/fw/
                                            replay.py) and append a row to
                                            OUTDIR/results.tsv
    check.py summary OUTDIR                 OUTDIR/summary.md; exit 1 if any
                                            case FAILed or ERRORed, or a case
                                            in OUTDIR/cases.txt (one ID a
                                            line, written by harness.sh) has
                                            no row in results.tsv

Case-file keywords (one per line; "#" starts a comment line):

  ID <id>              must equal the file name without ".case"
  DESC <text>          one line
  NOTE <text>          evidence or caveats (any number)
  V1                   also run in the older-firewalld (v1) leg
  STRICT               reject vs drop, and the reject kind, are hard checks
  DOC <why>            observation-only: a probe that differs from its
                       expectation is a note; a harness error, the evaluator
                       differential and APPLY/UNDO/ASSERT still fail the case
  DEFAULTZONE <zone>   DefaultZone in firewalld.conf (default FedoraWorkstation)
  CONF <Key>=<Value>   any other firewalld.conf key
  ZONE <iface> <zone>  bind an interface (runtime and permanent)
  SETUP <shell>        run in the harness namespace (bash -c)
  CSETUP <shell>       run in the client namespace
  PROBE ... -> EXPECT  see probe.py; consecutive PROBE lines run together
  HOLD <src> tcp <port>  open a TCP flow and keep it (C1)
  HELD -> EXPECT       send again on the held flow
  LISTEN <id>:<proto>:<addr>:<port>   a listener for the evaluator
  VERDICT <id> <verdict> [ratelimited]  the evaluator's verdict for it,
                                      checked against this step's fixture
  LABEL <id> <text>                   what lets it in (or, when closed, what
                                      keeps it out): its words, in order,
                                      must be in one of the report's labels
  PLAN <name> <P/PROTO,...>  write the bsc-block fix and undo scripts for
                       these ports (tests/fw/fixgen.sh, from the live state)
  PLAN <name> narrow <zone> <entries>   the same for narrowing the zone,
                       keeping these entries (service:ssh,port:5000/tcp)
  PLAN <name> stale <zone> <P/PROTO>    the same for removing an unused
                       port entry
  APPLY <name> -> <status> <reloads> [<text>]   run the fix as the tool does:
                       its exit status, how many firewall-cmd --reload it
                       ran, and text its output must contain (several
                       texts: joined by " && ", each must be there)
  UNDO <name> -> <status> <reloads> [<text>]    the same for its undo
  ASSERT <shell>       run in the harness namespace; must exit 0
  ASSERT rc=<N> <shell>  the same; must exit exactly N (firewall-cmd: a
                       --query- that answers "no" exits 1, a policy it does
                       not have INVALID_POLICY 140, a zone INVALID_ZONE 112)

EXPECT is ACCEPT, REJECT, REJECT:<kind>, DROP, NOTACCEPT, MIXED (count>1:
at least one ACCEPT and one not), or "?" (record only). Accept vs
not-accept is always a hard check; reject vs drop only with STRICT.
"""

import importlib.util
import json
import os
import re
import sys

META = {"ID", "DESC", "NOTE", "V1", "STRICT", "DOC", "DEFAULTZONE", "CONF", "LISTEN",
        "VERDICT", "LABEL"}
ACTIONS = {"ZONE", "SETUP", "CSETUP", "HOLD", "PLAN", "APPLY", "UNDO", "ASSERT"}
FIX_ACTS = ("APPLY", "UNDO", "ASSERT")
KEYWORDS = META | ACTIONS | {"PROBE", "HELD"}


def parse_case(path):
    c = {"id": None, "desc": "", "notes": [], "v1": False, "strict": False, "doc": None,
         "defaultzone": "FedoraWorkstation", "conf": [], "steps_meta": [], "listen": [],
         "verdict": [], "label": [], "lines": [], "errors": [], "acts": []}
    step, pending = 0, False
    with open(path, encoding="utf-8") as f:
        for n, raw in enumerate(f, 1):
            line = raw.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            kw, _, rest = line.strip().partition(" ")
            rest = rest.strip()
            if kw not in KEYWORDS:
                c["errors"].append("line %d: unknown keyword %r" % (n, kw))
                continue
            c["lines"].append(line.strip())
            if kw == "ID":
                c["id"] = rest
            elif kw == "DESC":
                c["desc"] = rest
            elif kw == "NOTE":
                c["notes"].append(rest)
            elif kw == "V1":
                c["v1"] = True
            elif kw == "STRICT":
                c["strict"] = True
            elif kw == "DOC":
                c["doc"] = rest or "doc only"
            elif kw == "DEFAULTZONE":
                c["defaultzone"] = rest
            elif kw == "CONF":
                c["conf"].append(rest)
            elif kw == "LISTEN":
                c["listen"].append(rest)
            elif kw in ("VERDICT", "LABEL"):
                c[kw.lower()].append({"step": max(step, 1), "text": rest})
            elif kw == "PROBE":
                if not pending:
                    step += 1
                    pending = True
            elif kw == "HELD":
                step += 1
                pending = False
            else:
                pending = False
                if kw in FIX_ACTS:
                    c["acts"].append(line.strip())
    if c["id"] is None:
        c["errors"].append("no ID line")
    elif c["id"] + ".case" != os.path.basename(path):
        c["errors"].append("ID %s does not match the file name" % c["id"])
    c["steps"] = step
    return c


def expectation(line):
    if "->" not in line:
        return None
    return line.split("->", 1)[1].strip()


def judge(exp, results, strict):
    """(hard problems, soft notes) for one probe line."""
    hard, soft = [], []
    classes = [r.get("class", "ERROR") for r in results]
    details = [r.get("detail", "") for r in results]
    if not results:
        return ["no result"], soft
    for cls, det in zip(classes, details):
        if cls == "ERROR":
            hard.append("probe error: %s" % det)
    if hard:
        return hard, soft
    if exp == "?":
        return hard, soft
    if exp == "MIXED":
        if "ACCEPT" not in classes or all(c == "ACCEPT" for c in classes):
            hard.append("expected MIXED, got %s" % ",".join(classes))
        return hard, soft
    base, _, kind = exp.partition(":")
    if base not in ("ACCEPT", "REJECT", "DROP", "NOTACCEPT"):
        return ["bad expectation %r" % exp], soft
    for cls, det in zip(classes, details):
        if base == "ACCEPT":
            if cls != "ACCEPT":
                hard.append("expected ACCEPT, got %s(%s)" % (cls, det))
            continue
        if cls == "ACCEPT":
            hard.append("expected %s, got ACCEPT" % exp)
            continue
        if base == "NOTACCEPT":
            continue
        if cls != base or (kind and det.split(" ")[0] != kind):
            msg = "expected %s, got %s(%s)" % (exp, cls, det)
            (hard if strict else soft).append(msg)
    return hard, soft


def assert_rc(line):
    """(exit status wanted, shell) for an ASSERT line."""
    rest = line.split(" ", 1)[1].strip() if " " in line else ""
    m = re.match(r"^rc=([0-9]+)\s+(.*)$", rest)
    if m:
        return m.group(1), m.group(2)
    return "0", rest


def judge_act(line, rc, reloads, log):
    """Problems with one APPLY, UNDO or ASSERT line's outcome."""
    kw = line.split(" ", 1)[0]
    if kw == "ASSERT":
        want, _sh = assert_rc(line)
        if rc == want:
            return []
        return ["exit %s%s: %s" % (rc, "" if want == "0" else ", expected %s" % want, log.strip()[-200:])]
    exp = (expectation(line) or "").split(None, 2)
    if len(exp) < 2:
        return ["bad expectation (want: -> STATUS RELOADS [TEXT])"]
    out = []
    if rc != exp[0]:
        out.append("exit %s, expected %s: %s" % (rc, exp[0], " / ".join(log.strip().splitlines()[-4:])[-300:]))
    if reloads != exp[1]:
        out.append("%s reload(s), expected %s" % (reloads, exp[1]))
    if len(exp) == 3:
        out += ["output lacks %r" % t for t in exp[2].split(" && ") if t not in log]
    return out


def judge_acts(c, work):
    """(hard problems, records) for the case's APPLY, UNDO and ASSERT lines,
    from WORK/actions.tsv, in order."""
    hard, recs = [], []
    try:
        with open(os.path.join(work, "actions.tsv"), encoding="utf-8", errors="replace") as f:
            rows = [ln.rstrip("\n").split("\t", 3) for ln in f if ln.strip()]
    except OSError:
        rows = []
    for n, line in enumerate(c["acts"]):
        if n >= len(rows) or len(rows[n]) != 4 or rows[n][3] != line:
            hard.append("%s: did not run" % line[:80])
            break
        idx, rc, reloads, _l = rows[n]
        try:
            with open(os.path.join(work, "fix", "act%s.log" % idx), encoding="utf-8", errors="replace") as f:
                log = f.read(200000)
        except OSError:
            log = ""
        probs = judge_act(line, rc, reloads, log)
        recs.append({"line": line, "exit": rc, "reloads": reloads, "problems": probs})
        hard += ["%s: %s" % (line.split("->")[0].strip()[:80], p) for p in probs]
    return hard, recs


def load_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        return {"error": "%s: %s" % (type(e).__name__, e)}


def load_versions(outdir):
    """OUTDIR/versions.txt (KEY=VALUE lines, written by ci-run.sh)."""
    v = {}
    try:
        with open(os.path.join(outdir, "versions.txt"), encoding="utf-8", errors="replace") as f:
            for ln in f:
                k, sep, val = ln.rstrip("\n").partition("=")
                if sep:
                    v[k] = val
    except OSError:
        pass
    return v


def _load(name, path):
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def differential(fixdir):
    """Problems from replaying this case's fixtures through lib/fwreach.py."""
    here = os.path.dirname(os.path.abspath(__file__))
    lib = os.path.join(os.path.dirname(os.path.dirname(here)), "lib", "fwreach.py")
    if not os.path.exists(lib):
        return []
    try:
        fw = _load("fwreach", lib)
        rp = _load("fwreplay", os.path.join(here, "replay.py"))
        problems, _stats = rp.replay(fw, fixdir, require_live=True)
    except Exception as e:  # report it as a case problem, keep the run going
        return ["replay failed: %s: %s" % (type(e).__name__, e)]
    return problems


def cmd_case(casefile, work, outdir):
    c = parse_case(casefile)
    cid = c["id"] or os.path.basename(casefile)[:-5]
    fx = os.path.join(outdir, "fixtures", cid)
    os.makedirs(fx, exist_ok=True)
    hard, soft, steps = list(c["errors"]), [], []
    probe_hard = []     # probe expectation mismatches: the only thing DOC softens
    env_err = None
    if os.path.exists(os.path.join(work, "error")):
        with open(os.path.join(work, "error"), encoding="utf-8", errors="replace") as f:
            env_err = f.read().strip()
        hard.append("harness: " + env_err)
    for k in range(1, c["steps"] + 1):
        sd = os.path.join(work, "step%d" % k)
        try:
            with open(os.path.join(sd, "lines"), encoding="utf-8") as f:
                lines = [ln.strip() for ln in f if ln.strip()]
        except OSError:
            if env_err is None:
                hard.append("step %d did not run" % k)
            break
        if lines and lines[0].startswith("HELD"):
            obs = {"probes": [{"line": lines[0], "results": [load_json(os.path.join(sd, "held.json"))]}]}
        else:
            obs = load_json(os.path.join(sd, "obs.json"))
        probes = obs.get("probes") if isinstance(obs, dict) else None
        if not isinstance(probes, list) or len(probes) != len(lines):
            hard.append("step %d: no observations (%s)" % (k, obs.get("error", "count mismatch")
                                                            if isinstance(obs, dict) else "bad"))
            steps.append({"step": k, "lines": lines, "observed": obs})
            continue
        for p in probes:
            exp = expectation(p.get("line", ""))
            h, s = judge(exp or "?", p.get("results") or [], c["strict"])
            p["expect"] = exp
            p["hard"], p["soft"] = h, s
            for x in h:
                msg = "%s: %s" % (p.get("line", "?").split("->")[0].strip(), x)
                # A probe that could not run is the harness's fault, never DOC.
                (hard if x.startswith(("probe error", "no result")) else probe_hard).append(msg)
            soft += ["%s: %s" % (p.get("line", "?").split("->")[0].strip(), x) for x in s]
        steps.append({"step": k, "probes": probes})
    acts = []
    if c["doc"] is None:
        hard += probe_hard
    else:
        soft += probe_hard
    if c["acts"] and env_err is None:
        h, acts = judge_acts(c, work)
        hard += h
    versions = load_versions(outdir)
    case_doc = {k: c[k] for k in ("id", "desc", "notes", "v1", "strict", "doc", "defaultzone",
                                   "conf", "listen", "verdict", "label", "lines", "steps")}
    case_doc["versions"] = versions
    with open(os.path.join(fx, "case.json"), "w", encoding="utf-8") as f:
        json.dump(case_doc, f, indent=1, sort_keys=True)
    if env_err is None:
        # The evaluator differential (plan 3.1, phase 2): lib/fwreach.py on
        # this run's own fixtures must agree with what the probes saw.
        with open(os.path.join(fx, "observed.json"), "w", encoding="utf-8") as f:
            json.dump({"id": cid, "steps": steps}, f, indent=1, sort_keys=True)
        hard += ["evaluator: " + p for p in differential(fx)]
    # A harness error wins over DOC, and DOC never softens the evaluator
    # differential, an APPLY/UNDO/ASSERT outcome or a bad case file.
    if env_err is not None:
        status = "ERROR"
    elif hard:
        status = "FAIL"
    else:
        status = "DOC" if c["doc"] is not None else "PASS"
    with open(os.path.join(fx, "observed.json"), "w", encoding="utf-8") as f:
        json.dump({"id": cid, "status": status, "hard": hard, "soft": soft, "steps": steps,
                   "actions": acts}, f, indent=1, sort_keys=True)
    row = [cid, status, str(len(hard)), str(len(soft)),
           " | ".join(hard + soft).replace("\t", " ").replace("\n", " ")[:600]]
    with open(os.path.join(outdir, "results.tsv"), "a", encoding="utf-8") as f:
        f.write("\t".join(row) + "\n")
    print("%-6s %s%s" % (status, cid, (" - " + row[4]) if row[4] else ""))
    return 0


def cmd_list(casedir, mode):
    for name in sorted(os.listdir(casedir)):
        if not name.endswith(".case"):
            continue
        path = os.path.join(casedir, name)
        if mode == "all" or (mode == "v1" and parse_case(path)["v1"]):
            print(path)
    return 0


def md(s):
    return s.replace("|", "\\|").replace("<", "&lt;")


def cmd_summary(outdir):
    rows = []
    try:
        with open(os.path.join(outdir, "results.tsv"), encoding="utf-8") as f:
            rows = [ln.rstrip("\n").split("\t") for ln in f if ln.strip()]
    except OSError:
        pass
    versions = load_versions(outdir)
    # Every case that was started must have its row: check.py crashing on a
    # case must not make it vanish from the run.
    try:
        with open(os.path.join(outdir, "cases.txt"), encoding="utf-8", errors="replace") as f:
            started = [ln.strip() for ln in f if ln.strip()]
    except OSError:
        started = []
    have = {r[0] for r in rows}
    for cid in started:
        if cid not in have:
            rows.append([cid, "MISSING", "1", "0", "no result row (check.py did not finish this case)"])
            have.add(cid)
    counts = {}
    for r in rows:
        counts[r[1]] = counts.get(r[1], 0) + 1
    out = ["## Firewall harness (%s)" % md(str(versions.get("leg", "?"))), ""]
    for k in sorted(versions):
        out.append("- %s: `%s`" % (md(k), md(str(versions[k]))))
    out += ["", "Cases: %d; %s" % (len(rows), ", ".join("%s %d" % kv for kv in sorted(counts.items()))),
            "", "| Case | Status | Hard | Soft | Details |", "|---|---|---|---|---|"]
    for r in rows:
        r += [""] * (5 - len(r))
        out.append("| %s | %s | %s | %s | %s |" % tuple(md(x) for x in r[:5]))
    with open(os.path.join(outdir, "summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")
    bad = [r[0] for r in rows if r[1] in ("FAIL", "ERROR", "MISSING")]
    if not rows:
        print("no cases ran")
        return 1
    if bad:
        print("failed: " + " ".join(bad))
        return 1
    return 0


def main(argv):
    if len(argv) == 4 and argv[1] == "list":
        return cmd_list(argv[2], argv[3])
    if len(argv) == 5 and argv[1] == "case":
        return cmd_case(argv[2], argv[3], argv[4])
    if len(argv) == 3 and argv[1] == "summary":
        return cmd_summary(argv[2])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
