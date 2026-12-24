#!/usr/bin/python3 -I
"""Unit tests for the bsc-block fix, plan phase 4: lib/fwreach.py gate,
verify and bindings over the harness fixtures, and the fix and undo scripts
checks/network.sh writes (_bsc_block_script, _bsc_undo_script), run with
stand-ins for firewall-cmd and lib/fwreach.py. stdlib unittest and bash; no
root, nothing live, no firewall touched.

    python3 -I tests/fw/test_fwfix.py        (make test-fw-unit)
"""

import copy
import glob
import gzip
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
FIXTURES = os.path.join(HERE, "fixtures")
LIB = os.path.join(ROOT, "lib", "fwreach.py")


def _load(name, path):
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fw = _load("fwreach", LIB)
t = _load("fwtest", os.path.join(HERE, "test_fwreach.py"))

SPEC = "1:tcp:*:22,2:tcp:*:2222,3:udp:*:40000"
KEEP2 = 'rule priority="-2" family="ipv4" source address="198.18.0.2" port port="2222" protocol="tcp" accept'
REJ2 = 'rule priority="-1" port port="2222" protocol="tcp" reject'


def fx(case, leg="f45", step=1):
    d = os.path.join(FIXTURES, leg, case)
    return d if step == 1 else os.path.join(d, "step%d" % step)


def gz(path):
    with gzip.open(path, "rb") as f:
        return json.loads(f.read())


def fwstate(case, leg="f45", step=1):
    return gz(os.path.join(fx(case, leg, step), "fwstate.json.gz"))


def ruleset_doc(case, leg="f45", step=1):
    return gz(os.path.join(fx(case, leg, step), "ruleset.json.gz"))


SAVED = tempfile.TemporaryDirectory()


def args(case, spec=SPEC, leg="f45", step=1, saved=False):
    """saved: with what the case set for the session only (its zones) in the
    saved settings too, so its devices are kept."""
    d = fx(case, leg, step)
    if saved:
        doc = fwstate(case, leg, step)
        doc["permanent"]["zones"] = doc["runtime"]["zones"]
        with open(os.path.join(SAVED.name, case), "w") as f:
            json.dump(doc, f)
        return dict(args(case, spec, leg, step), **{"fwstate-file": f.name})
    return {"listeners": spec, "lan": "vh", "ruleset-file": os.path.join(d, "ruleset.json.gz"),
            "host-file": os.path.join(d, "host.json"), "sysctl-file": os.path.join(d, "sysctl.json"),
            "fwstate-file": os.path.join(d, "fwstate.json.gz")}


def before(case, spec=SPEC, **kw):
    """What the fix script keeps from "report --format json" before it
    changes anything, read back as JSON."""
    doc = fw.build_report(args(case, spec, **kw), rich=False)
    return json.loads(json.dumps(fw.report_json(doc)))


def after(case, spec, closed, st=None, **kw):
    a = args(case, spec, **kw)
    a["listeners"] = fw.with_closed_ports(spec, closed)
    doc = fw.build_report(a, rich=False)
    if st is not None:
        doc["fw"] = st
    return doc


def verify(bcase, acase, closed, spec=SPEC, known=(), policy=None, bkw=None, akw=None, st=None):
    return fw.verify_check(before(bcase, spec, **(bkw or {})), after(acase, spec, closed, st, **(akw or {})),
                           closed, known, policy)


def sv(sig, value):
    return {"type": sig, "data": value}


def bsc_settings(rules=(), target="CONTINUE", priority=-32768, ingress=("ANY",), egress=("HOST",), **extra):
    """getPolicySettings as busctl --json=short answers it."""
    d = {"target": sv("s", target), "priority": sv("i", priority),
         "ingress_zones": sv("as", list(ingress)), "egress_zones": sv("as", list(egress)),
         "rich_rules": sv("as", list(rules)), "masquerade": sv("b", False), "disable": sv("b", False),
         "description": sv("s", "Ports blocked by Bazzite Security Check (undo with --undo)"),
         "short": sv("s", "")}
    for k, v in extra.items():
        d[k] = v
    return {"type": "a{sv}", "data": [d]}


def with_policy(doc, runtime=None, permanent=None, name="bsc-block"):
    doc = copy.deepcopy(doc)
    if runtime is not None:
        doc["runtime"]["policies"][name] = runtime
    if permanent is not None:
        doc["permanent"]["policies"][name] = permanent
    return doc


def state(doc):
    return fw.FwState.from_doc(doc)


# --- the rules bsc-block may hold --------------------------------------------

GOOD_RULES = [
    'rule port port="3000" protocol="tcp" reject',
    'rule priority="-1" port port="3000" protocol="udp" reject',
    KEEP2,
    'rule priority="-2" family="ipv4" source address="198.18.0.2/32" port port="22" protocol="tcp" accept',
    'rule priority="-2" family="ipv6" source address="fd00:b5c::3" port port="2222" protocol="tcp" accept',
    'rule priority="-2" family="ipv4" source mac="02:b5:c0:00:00:02" port port="2222" protocol="tcp" accept',
    'rule priority="-2" source mac="02:B5:C0:00:00:02" port port="2222" protocol="tcp" accept',
    'rule priority="-2" family="ipv4" source address="192.168.1.5" port port="22" protocol="tcp" accept limit value="1/s" burst=3',
    'rule priority="-2" source ipset="keep-these" port port="22" protocol="tcp" accept',
]
BAD_RULES = [
    'rule port port="3000" protocol="tcp" reject"',                 # a quote
    'rule port port="3$00" protocol="tcp" reject',                  # a $
    'rule port port="30\\00" protocol="tcp" reject',                # a backslash
    'rule port port="3000" protocol="tcp" reject\n',                # a line break
    'rule port port="3000" protocol="tcp" reject\nrule port port="22" protocol="tcp" accept',
    'rule port port="3000" reject',                                 # no protocol
    'rule port port="3000" protocol="sctp" reject',
    'rule priority="0" port port="3000" protocol="tcp" reject',     # priority 0
    'rule priority="-2" port port="3000" protocol="tcp" reject',    # a reject at the keepers' -2
    'rule priority="-1" family="ipv4" source address="198.18.0.2" port port="2222" protocol="tcp" accept',
    'rule priority="-2" family="ipv4" source address="198.18.0.0/24" port port="2222" protocol="tcp" accept',
    'rule priority="-2" source address="198.18.0.2" port port="2222" protocol="tcp" accept',  # no family
    'rule priority="-2" family="ipv4" source address="fd00::2" port port="2222" protocol="tcp" accept',
    'rule priority="-2" port port="2222" protocol="tcp" accept',     # nobody in particular
    'rule family="ipv4" port port="3000" protocol="tcp" reject',    # a reject for one family only
    'rule source address="198.18.0.2" port port="3000" protocol="tcp" reject',
    'rule port port="3000" protocol="tcp" reject limit value="1/s"',
    'rule port port="0" protocol="tcp" reject',
    'rule port port="70000" protocol="tcp" reject',
    'rule port port="3000" protocol="tcp" drop',
    ' rule port port="3000" protocol="tcp" reject',
    '',
]


def bash(script, env=None, timeout=60):
    e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"}
    e.update(env or {})
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=e, timeout=timeout)


SOURCE = 'source %s; source %s; ' % (os.path.join(ROOT, "lib", "common.sh"), os.path.join(ROOT, "checks", "network.sh"))


def bash_rule_ok(rules):
    """[True|False] of _bsc_rule_ok for each rule (passed through a file:
    a rule may hold a line break)."""
    with tempfile.NamedTemporaryFile("w", delete=False) as f:
        json.dump(rules, f)
        path = f.name
    try:
        script = SOURCE + '''
mapfile -d '' -t rules < <(python3 -I -c 'import json,sys; sys.stdout.write("".join(r + "\\0" for r in json.load(open(sys.argv[1]))))' "$1")
for r in "${rules[@]}"; do if _bsc_rule_ok "$r"; then echo y; else echo n; fi; done'''
        p = subprocess.run(["bash", "-c", script, "bash", path], capture_output=True, text=True, timeout=60)
    finally:
        os.unlink(path)
    return [x == "y" for x in p.stdout.split()]


class Rules(unittest.TestCase):
    def test_python(self):
        for r in GOOD_RULES:
            self.assertIsNotNone(fw.bsc_rule(r), r)
        for r in BAD_RULES:
            self.assertIsNone(fw.bsc_rule(r), r)

    def test_bash_agrees(self):
        self.assertEqual(bash_rule_ok(GOOD_RULES), [True] * len(GOOD_RULES))
        self.assertEqual(bash_rule_ok(BAD_RULES), [False] * len(BAD_RULES))

    def test_keepers_from_the_report_are_good_rules(self):
        for case in ("S5c", "P4"):
            for L, _r, _w, keep, _d in fw.build_report(args(case, ",".join(
                    gz_case(case)["listen"])), rich=False)["listeners"]:
                for k in keep:
                    self.assertIsNotNone(fw.bsc_rule(k), k)

    def test_shape(self):
        ok = fw.answer(bsc_settings([KEEP2, REJ2]))
        self.assertIsNone(fw.bsc_shape(ok))
        self.assertIsNone(fw.bsc_shape(fw.answer(bsc_settings())))
        for s, why in ((bsc_settings(target="ACCEPT"), "target"), (bsc_settings(priority=-100), "priority"),
                       (bsc_settings(ingress=("public",)), "ANY to HOST"),
                       (bsc_settings(egress=("HOST", "public")), "ANY to HOST"),
                       (bsc_settings(ports=sv("a(ss)", [["22", "tcp"]])), "ports"),
                       (bsc_settings(masquerade=sv("b", True)), "masquerade"),
                       (bsc_settings(['rule port port="22" protocol="tcp" drop']), "a rule"),
                       (bsc_settings(something_new=sv("s", "x")), "something_new")):
            got = fw.bsc_shape(fw.answer(s))
            self.assertIsNotNone(got)
            self.assertIn(why, got)
        self.assertIsNotNone(fw.bsc_shape(None))


def gz_case(case, leg="f45"):
    with open(os.path.join(fx(case, leg), "case.json"), encoding="utf-8") as f:
        return json.load(f)


# --- gate --------------------------------------------------------------------

class ProcRoot(unittest.TestCase):
    """route_localnet read under a file-read prefix (the tool's AUDIT_ROOT
    in the smoke test), and from the real /proc without one."""

    def test_route_localnet_under_a_prefix(self):
        d = tempfile.mkdtemp()
        try:
            for ifn, v in (("all", "0"), ("eth0", "1")):
                os.makedirs(os.path.join(d, "proc/sys/net/ipv4/conf", ifn))
                with open(os.path.join(d, "proc/sys/net/ipv4/conf", ifn, "route_localnet"), "w") as f:
                    f.write(v + "\n")
            self.assertEqual(fw.read_route_localnet(["eth0", "wl0"], d),
                             {"all.route_localnet": "0", "eth0.route_localnet": "1"})
            # Not there (wl0): left out, so unknown.
            h = fw.Host.from_json([], fw.read_route_localnet(["eth0", "wl0"], d))
            self.assertIs(h.route_localnet("eth0"), True)
            self.assertIsNone(h.route_localnet("wl0"))
            # Through report's options: a relative prefix is refused.
            a = args("P1")
            del a["sysctl-file"]
            doc = fw.build_report(dict(a, **{"proc-root": d}), rich=False)
            self.assertEqual(doc["engine"], "nft")
            doc = fw.build_report(dict(a, **{"proc-root": "rel/dir"}), rich=False)
            self.assertNotEqual(doc["engine"], "nft")
        finally:
            shutil.rmtree(d)
        self.assertIn("proc-root", fw.OPTS)


class Gate(unittest.TestCase):
    def gate(self, mode, doc, rs=None):
        return fw.gate_check(mode, state(doc), rs if rs is not None else ruleset_doc("Z1"))

    def test_create_on_a_clean_firewall(self):
        for case, leg in (("Z1", "f45"), ("Z2", "f45"), ("P1", "f45"), ("S5a", "f45"), ("Z1", "f43")):
            ok, why, _n = fw.gate_check("create", state(fwstate(case, leg)), ruleset_doc(case, leg))
            self.assertTrue(ok, "%s/%s: %s" % (leg, case, why))

    def test_create_refused_on_drift(self):
        ok, why, _n = fw.gate_check("create", state(fwstate("G2")), ruleset_doc("G2"))
        self.assertFalse(ok)
        self.assertIn("differs from the saved settings: zone public: ports", why)
        ok, _w, _n = fw.gate_check("create", state(fwstate("G2", step=2)), ruleset_doc("G2", step=2))
        self.assertTrue(ok)

    def test_runtime_bindings_do_not_stop_create(self):
        doc = fwstate("Z1")
        z = doc["runtime"]["zones"]["public"]["data"][0]
        z["sources"] = sv("as", ["10.88.0.0/16"])
        z["interfaces"] = sv("as", ["vh", "podman0"])
        self.assertTrue(self.gate("create", doc)[0])

    def test_a_zone_with_an_odd_name(self):
        # bindings restore passes on no such name. The reload loses an
        # address the zone has for this session only: refused before it. What
        # is saved, and an interface (firewalld binds it again), is fine.
        for ifs, now, saved, ok in ((["vh"], [], [], True), ([], ["10.1.0.0/16"], ["10.1.0.0/16"], True), ([], [], [], True),
                                    (["vh"], ["10.1.0.0/16", "10.2.0.0/16"], ["10.1.0.0/16"], False)):
            doc = fwstate("Z1")
            for view, srcs in (("runtime", now), ("permanent", saved)):
                z = copy.deepcopy(doc["permanent"]["zones"]["public"])
                z["data"][0]["sources"] = sv("as", srcs)
                doc[view]["zones"]["K\u00fcche"] = z
            doc["runtime"]["active_zones"]["data"][0]["K\u00fcche"] = {"interfaces": ifs, "sources": now}
            got, why, _n = self.gate("create", doc)
            self.assertEqual(got, ok, why)
            if not ok:
                self.assertIn("zone K?che has 10.2.0.0/16 for this session only", why)
                self.assertIn("Save the address in the zone first", why)

    def test_not_offered(self):
        doc = fwstate("Z1")
        props = doc["runtime"]["properties"]["data"][0]
        for version in ("1.3.4", "0.9.11", "", "next"):
            d = copy.deepcopy(doc)
            d["runtime"]["properties"]["data"][0]["version"] = sv("s", version)
            ok, why, _n = self.gate("create", d)
            self.assertFalse(ok, version)
            self.assertIn("version" if version in ("", "next") else "older than 2.0", why)
        d = copy.deepcopy(doc)
        d["permanent"]["properties"]["data"][0]["FirewallBackend"] = sv("s", "iptables")
        ok, why, _n = self.gate("create", d)
        self.assertFalse(ok)
        self.assertIn("iptables backend", why)
        # firewalld stopped: busctl finds no owner.
        d = {"format": 1, "runtime": {"properties": {"error": "no owner"}}, "permanent": {}}
        ok, why, _n = self.gate("create", d)
        self.assertEqual((ok, why), (False, "firewalld is not running"))
        ok, why, _n = self.gate("create", {"runtime": {"properties": {"error": "busctl: timeout"}}})
        self.assertFalse(ok)
        self.assertIn("could not be read", why)
        # A ruleset without firewalld's table (nftables off, or not loaded).
        ok, why, _n = self.gate("create", doc, rs=t.input_chain([[t.DPORT22, t.ACCEPT]]))
        self.assertEqual((ok, why), (False, "table inet firewalld is not in the ruleset"))
        ok, why, _n = self.gate("create", doc, rs={})
        self.assertFalse(ok)
        self.assertTrue(props)

    def test_create_and_use_pick_by_the_saved_policy(self):
        good = bsc_settings([KEEP2, REJ2])
        doc = with_policy(fwstate("Z1"), good, good)
        ok, why, _n = self.gate("create", doc)
        self.assertEqual((ok, why), (False, "policy bsc-block exists already"))
        self.assertTrue(self.gate("use", doc)[0])
        ok, why, _n = self.gate("use", fwstate("Z1"))
        self.assertEqual((ok, why), (False, "policy bsc-block is not in the saved settings"))
        ok, why, _n = self.gate("use", with_policy(fwstate("Z1"), permanent=good))
        self.assertEqual((ok, why), (False, "policy bsc-block is saved but not in the running firewall; restart the "
                                     "firewall (sudo firewall-cmd --reload) and run the fix again"))

    def test_use_refuses_a_policy_changed_by_hand(self):
        good = bsc_settings([REJ2])
        for rt, pm, part in ((bsc_settings(target="ACCEPT"), bsc_settings(target="ACCEPT"), "its target is ACCEPT"),
                             (good, bsc_settings(['rule port port="22" protocol="tcp" drop']), "saved"),
                             (bsc_settings(services=sv("as", ["ssh"])), good, "it has services"),
                             (good, bsc_settings([REJ2, KEEP2]), "differs between")):
            ok, why, _n = self.gate("use", with_policy(fwstate("Z1"), rt, pm))
            self.assertFalse(ok, part)
            self.assertIn(part, why)
            self.assertTrue("changed by hand" in why or "differs between" in why, why)

    def test_the_empty_copy_an_undo_leaves(self):
        # Undo deletes the saved policy and does not reload: the running
        # firewall keeps an empty bsc-block until then. Creating it again
        # replaces that copy, so it is not drift; a copy with rules is.
        doc = with_policy(fwstate("Z1"), runtime=bsc_settings())
        ok, why, _n = self.gate("create", doc)
        self.assertTrue(ok, why)
        doc = with_policy(fwstate("Z1"), runtime=bsc_settings([REJ2]))
        ok, why, _n = self.gate("create", doc)
        self.assertFalse(ok)
        self.assertIn("policy bsc-block: only in the running firewall", why)
        doc = with_policy(fwstate("Z1"), runtime=bsc_settings(target="ACCEPT"))
        self.assertFalse(self.gate("create", doc)[0])

    def test_same_priority_noted(self):
        other = bsc_settings([], target="DROP")
        doc = with_policy(with_policy(fwstate("Z1"), other, other, name="theirs"), None, None)
        ok, _why, notes = self.gate("create", doc)
        self.assertTrue(ok)
        self.assertEqual(notes, ["policy theirs has the same priority (-32768) as bsc-block: its order is not defined"
                                 .replace("its order", "their order")])

    def test_cli(self):
        d = tempfile.mkdtemp()
        try:
            st = os.path.join(d, "st.json")
            with open(st, "w") as f:
                json.dump(fwstate("G2"), f)
            rs = os.path.join(fx("G2"), "ruleset.json.gz")
            out = io.StringIO()
            rc = fw.cmd_gate("create", {"fwstate-file": st, "ruleset-file": rs}, out=out)
            self.assertEqual(rc, 1)
            self.assertTrue(out.getvalue().startswith("refused\tthe running firewall differs"))
            out = io.StringIO()
            rc = fw.cmd_gate("create", {"fwstate-file": os.path.join(fx("Z1"), "fwstate.json.gz"),
                                        "ruleset-file": os.path.join(fx("Z1"), "ruleset.json.gz")}, out=out)
            self.assertEqual((rc, out.getvalue()), (0, "ok\tcreate\n"))
            out = io.StringIO()
            rc = fw.cmd_gate("use", {"fwstate-file": os.path.join(d, "missing"), "ruleset-file": rs}, out=out)
            self.assertEqual(rc, 1)
            self.assertIn("cannot read the firewall", out.getvalue())
        finally:
            shutil.rmtree(d)
        for argv in (["gate"], ["gate", "delete"], ["gate", "create", "--policy", "a b"],
                     ["gate", "create", "--listeners", "x"], ["bindings", "save"],
                     ["bindings", "save", "relative"], ["bindings", "load", "/x"],
                     ["verify", "--listeners", SPEC, "--lan", "vh", "--before", "/x"],
                     ["verify", "--listeners", SPEC, "--lan", "vh", "--before", "/x", "--closed", "22"],
                     ["verify", "--listeners", SPEC, "--lan", "vh", "--before", "/x", "--closed", "22/tcp",
                      "--known-dnat", "22/tcp<0"]):
            err = io.StringIO()
            old, sys.stderr = sys.stderr, err
            try:
                self.assertEqual(fw.main(["fwreach.py"] + argv), 2, argv)
            finally:
                sys.stderr = old


# --- verify ------------------------------------------------------------------

class Verify(unittest.TestCase):
    def test_closed_and_nothing_else_changed(self):
        # G2: the runtime-only port is gone after the reload.
        self.assertEqual(verify("G2", "G2", [(2222, "tcp")], spec="1:tcp:*:2222", akw={"step": 2}), (0, []))

    def test_still_reachable(self):
        code, lines = verify("G2", "G2", [(2222, "tcp")], spec="1:tcp:*:2222")
        self.assertEqual(code, 3)
        self.assertEqual(lines, ["2222/tcp is still reachable: ipv4 zone public port 2222/tcp; "
                                 "ipv6 zone public port 2222/tcp"])

    def test_collateral(self):
        # Z2 -> Z1 (FedoraWorkstation -> public): 2222 is closed as asked,
        # but 40000/udp closed too.
        code, lines = verify("Z2", "Z1", [(2222, "tcp")])
        self.assertEqual(code, 4)
        self.assertEqual(lines, ["40000/udp (listener 3) changed: open before, closed now"])
        code, lines = verify("Z2", "Z1", [(2222, "tcp"), (40000, "udp")])
        self.assertEqual((code, lines), (0, []))
        # Still reachable comes first.
        self.assertEqual(verify("Z2", "Z2", [(2222, "tcp")])[0], 3)

    def test_forwarded_port_known_or_not(self):
        code, lines = verify("F1", "F1", [(22, "tcp")], spec="1:tcp:*:22")
        self.assertEqual(code, 3)
        self.assertIn("dnat from 8080/tcp zone public", lines[0])
        self.assertEqual(verify("F1", "F1", [(22, "tcp")], spec="1:tcp:*:22", known={(22, "tcp", 8080)}), (0, []))
        # Known for another port, or from another forwarded port: no.
        self.assertEqual(verify("F1", "F1", [(22, "tcp")], spec="1:tcp:*:22", known={(22, "tcp", 9090)})[0], 3)

    def test_kept_devices(self):
        # P4: 198.18.0.2 (bound to home) is the only way in to 22; it was
        # kept, so the port counts as closed to the rest.
        saved = {"bkw": {"saved": True}, "akw": {"saved": True}}
        self.assertEqual(before("P4", "1:tcp:*:22")["listeners"][0]["keepers"], [])     # bound for the session only
        b = before("P4", "1:tcp:*:22", saved=True)
        self.assertEqual(b["listeners"][0]["keepers"],
                         ['rule priority="-2" family="ipv4" source address="198.18.0.2" port port="22" protocol="tcp" accept'])
        self.assertEqual(verify("P4", "P4", [(22, "tcp")], spec="1:tcp:*:22", **saved), (0, []))
        # S5c: a MAC, both families.
        self.assertEqual(verify("S5c", "S5c", [(2222, "tcp")], spec="1:tcp:*:2222", **saved), (0, []))
        # The kept device lost its access (F1: only the forwarded port is left).
        code, lines = verify("P4", "F1", [(22, "tcp")], spec="1:tcp:*:22", known={(22, "tcp", 8080)}, **saved)
        self.assertEqual(code, 4)
        self.assertEqual(lines, ['22/tcp: a device that had access lost it: rule priority="-2" family="ipv4" '
                                 'source address="198.18.0.2" port port="22" protocol="tcp" accept'])
        # A device that has access but was not kept: still reachable.
        b["listeners"][0]["keepers"] = []
        code, _l = fw.verify_check(b, after("P4", "1:tcp:*:22", [(22, "tcp")], saved=True), [(22, "tcp")])
        self.assertEqual(code, 3)

    def test_unknown(self):
        # G4: an xt match on IPv4 2222: for an IPv4-only listener it cannot
        # tell whether the port is closed.
        code, lines = verify("G4", "G4", [(2222, "tcp")], spec="1:tcp:0.0.0.0:2222")
        self.assertEqual(code, 5)
        self.assertIn("2222/tcp: cannot tell whether it is closed", lines[0])
        # Nothing read before the change.
        doc = after("G2", "1:tcp:*:2222", [(2222, "tcp")], step=2)
        for b in (None, {}, {"engine": {"state": "unavailable"}}, []):
            code, lines = fw.verify_check(b, doc, [(2222, "tcp")])
            self.assertEqual(code, 5, b)
            self.assertIn("the firewall was not read before the change", lines)
        # Nothing read now.
        doc = after("G2", "1:tcp:*:2222", [(2222, "tcp")], step=2)
        doc["engine"], doc["reason"] = "unavailable", "nft: missing"
        self.assertEqual(fw.verify_check(before("G2", "1:tcp:*:2222"), doc, [(2222, "tcp")])[0], 5)
        # A listener missing from before: it cannot be compared.
        code, lines = fw.verify_check(before("G2", "1:tcp:*:2222"),
                                      after("G2", SPEC, [(2222, "tcp")], step=2), [(2222, "tcp")])
        self.assertEqual(code, 5)

    def test_port_without_a_listener(self):
        self.assertEqual(fw.with_closed_ports("1:tcp:*:22", [(22, "tcp"), (5000, "tcp"), (5000, "udp")]),
                         "1:tcp:*:22,900000000:tcp:*:5000,900000001:udp:*:5000")
        self.assertEqual(fw.with_closed_ports("900000000:tcp:*:22", [(80, "tcp")]),
                         "900000000:tcp:*:22,900000001:tcp:*:80")
        self.assertEqual(verify("Z2", "Z1", [(5000, "tcp")], spec="1:tcp:*:22"), (0, []))
        code, lines = verify("Z1", "Z2", [(5000, "tcp")], spec="1:tcp:*:22")
        self.assertEqual(code, 3)
        self.assertTrue(lines[0].startswith("5000/tcp is still reachable"))

    def test_policy_saved_and_running(self):
        good = bsc_settings([REJ2])
        st = state(with_policy(fwstate("G2", step=2), good, good))
        self.assertEqual(verify("G2", "G2", [(2222, "tcp")], spec="1:tcp:*:2222", akw={"step": 2},
                                policy="bsc-block", st=st), (0, []))
        code, lines = verify("G2", "G2", [(2222, "tcp")], spec="1:tcp:*:2222", akw={"step": 2},
                             policy="bsc-block")
        self.assertEqual(code, 6)
        self.assertIn("not in both", lines[0])
        st = state(with_policy(fwstate("G2", step=2), good, bsc_settings()))
        code, lines = verify("G2", "G2", [(2222, "tcp")], spec="1:tcp:*:2222", akw={"step": 2},
                             policy="bsc-block", st=st)
        self.assertEqual(code, 6)
        self.assertIn("differs between the running firewall and the saved settings: rich_rules", lines[0])

    def test_signature_ignores_splits(self):
        # A rule that marks one source's packets splits the regions of every
        # listener; what lets 22 in is the same.
        keep = [t.M(t.P("ip", "saddr"), "192.168.1.5"), {"mangle": {"key": t.META("mark"), "value": 1}}]
        plain = t.input_chain([[t.DPORT22, t.ACCEPT]])
        split = t.input_chain([keep, [t.DPORT22, t.ACCEPT]])
        a, b = t.verdicts(plain)[0], t.verdicts(split)[0]
        self.assertGreater(len(b["ways"]), len(a["ways"]))
        self.assertEqual(fw.listener_sig(a), fw.listener_sig(b))
        narrower = t.input_chain([[t.M(t.P("ip", "saddr"), "192.168.1.0/24"), t.DPORT22, t.ACCEPT]])
        self.assertNotEqual(fw.listener_sig(a), fw.listener_sig(t.verdicts(narrower)[0]))

    def test_parse(self):
        self.assertEqual(fw.parse_closed("22/tcp,40000/udp,22/tcp"), [(22, "tcp"), (40000, "udp")])
        self.assertEqual(fw.parse_known_dnat("22/tcp<8080,22/tcp<9090"), {(22, "tcp", 8080), (22, "tcp", 9090)})
        self.assertEqual(fw.parse_known_dnat(""), set())
        for bad in ("", "22", "22/sctp", "0/tcp", "65536/tcp", "22/tcp;x", " 22/tcp"):
            self.assertRaises(ValueError, fw.parse_closed, bad)
        for bad in ("22/tcp", "22/tcp<", "22/tcp<0", "22<8080"):
            self.assertRaises(ValueError, fw.parse_known_dnat, bad)

    def test_cli_files(self):
        d = tempfile.mkdtemp()
        try:
            b = os.path.join(d, "before.json")
            with open(b, "w") as f:
                json.dump(before("G2", "1:tcp:*:2222"), f)
            a = args("G2", "1:tcp:*:2222", step=2)
            a.update({"closed": "2222/tcp", "before": b})
            out = io.StringIO()
            self.assertEqual(fw.cmd_verify(a, rich=False, out=out), 0)
            self.assertEqual(out.getvalue(), "verify\tok\n")
            a = args("G2", "1:tcp:*:2222")
            a.update({"closed": "2222/tcp", "before": b})
            out = io.StringIO()
            self.assertEqual(fw.cmd_verify(a, rich=False, out=out), 3)
            self.assertTrue(out.getvalue().endswith("verify\tfailed 3\n"))
            a = args("G2", "1:tcp:*:2222", step=2)
            a.update({"closed": "2222/tcp", "before": os.path.join(d, "missing")})
            self.assertEqual(fw.cmd_verify(a, rich=False, out=io.StringIO()), 5)
        finally:
            shutil.rmtree(d)


# --- bindings ----------------------------------------------------------------

class FakeBus(object):
    """getActiveZones from a dict that firewall-cmd --change-* changes."""

    def __init__(self, zones, works=True):
        self.zones, self.works, self.ran = copy.deepcopy(zones), works, []

    def bus(self, path, iface, method, sig=None, *params):
        if method != "getActiveZones":
            return {"error": "not asked"}
        data = dict((z, {"interfaces": sv("as", v["interfaces"]), "sources": sv("as", v["sources"])})
                    for z, v in self.zones.items())
        return {"type": "a{sa{sas}}", "data": [data]}

    def run(self, argv):
        self.ran.append(argv)
        if not self.works:
            return 1
        z = argv[1][len("--zone="):]
        kind, _sep, what = argv[2][2:].partition("=")
        key = "interfaces" if kind == "change-interface" else "sources"
        for v in self.zones.values():
            if what in v[key]:
                v[key].remove(what)
        self.zones.setdefault(z, {"interfaces": [], "sources": []})[key].append(what)
        return 0


class Bindings(unittest.TestCase):
    SAVED = {"public": {"interfaces": ["vh"], "sources": []},
             "home": {"interfaces": [], "sources": ["198.18.0.3/32", "ipset:keep", "02:B5:C0:00:00:02"]},
             "FedoraWorkstation": {"interfaces": [], "sources": []}}

    def roundtrip(self, now, works=True):
        d = tempfile.mkdtemp()
        try:
            f = os.path.join(d, "bind")
            open(f, "w").close()
            saver = FakeBus(self.SAVED)
            self.assertEqual(fw.cmd_bindings("save", f, collector=saver, out=io.StringIO()), 0)
            with open(f) as fh:
                self.assertEqual(json.load(fh)["zones"], self.SAVED)
            bus = FakeBus(now, works)
            out = io.StringIO()
            rc = fw.cmd_bindings("restore", f, collector=bus, run=bus.run, out=out)
            return rc, bus, out.getvalue()
        finally:
            shutil.rmtree(d)

    def test_nothing_lost(self):
        rc, bus, out = self.roundtrip(self.SAVED)
        self.assertEqual((rc, bus.ran, out), (0, [], ""))

    def test_lost_on_reload_bound_again(self):
        now = {"FedoraWorkstation": {"interfaces": [], "sources": []},
               "home": {"interfaces": [], "sources": ["ipset:keep"]}}
        rc, bus, out = self.roundtrip(now)
        self.assertEqual(rc, 0, out)
        self.assertEqual(bus.ran, [["firewall-cmd", "--zone=home", "--change-source=198.18.0.3/32"],
                                   ["firewall-cmd", "--zone=home", "--change-source=02:B5:C0:00:00:02"],
                                   ["firewall-cmd", "--zone=public", "--change-interface=vh"]])
        self.assertIn("bound again: --zone=public --change-interface=vh", out)

    def test_failure_is_said(self):
        rc, _bus, out = self.roundtrip({}, works=False)
        self.assertEqual(rc, 1)
        self.assertIn("bindings: --zone=public --change-interface=vh: firewall-cmd: exit 1", out)
        self.assertIn("bindings: still not bound: --zone=public --change-interface=vh", out)

    def test_odd_names_not_passed(self):
        saved = {"pub lic": {"interfaces": ["vh"], "sources": []},
                 "home": {"interfaces": ["-x", "a b"], "sources": ["--all", "10.0.0.0/8; x", "ipset:a b"]}}
        cmds, probs = fw.restore_plan(saved, {})
        self.assertEqual(cmds, [])
        self.assertEqual(len(probs), 6)
        self.assertIn("zone pub?lic: odd name, not bound again: vh", probs)
        # Nothing of theirs is missing: nothing to say.
        self.assertEqual(fw.restore_plan(saved, saved), ([], []))
        self.assertEqual(fw.restore_plan({"K\u00fcche": {"interfaces": ["wlan0"], "sources": []}},
                                         {"K\u00fcche": {"interfaces": ["wlan0"], "sources": []}}), ([], []))
        self.assertTrue(fw.source_ok("fd00:b5c::/64") and fw.source_ok("10.0.0.5"))

    def test_too_many_bindings_are_refused_not_cut(self):
        # What is not saved could not be bound again after the reload: the
        # script stops at "bindings save", before it.
        many = [{"z%d" % i: {"interfaces": [], "sources": []} for i in range(fw.MAX_NAMES + 1)}]
        for key in ("interfaces", "sources"):
            z = {"interfaces": [], "sources": []}
            z[key] = ["10.%d.%d.1" % (i // 250, i % 250) for i in range(fw.MAX_BOUND + 1)]
            many.append({"home": z})
        d = tempfile.mkdtemp()
        try:
            f = os.path.join(d, "bind")
            for zones in many:
                out = io.StringIO()
                self.assertEqual(fw.cmd_bindings("save", f, collector=FakeBus(zones), out=out), 1)
                self.assertIn("too many", out.getvalue())
                self.assertFalse(os.path.exists(f))
            # At the bounds: all of them, saved.
            zones = {"home": {"interfaces": [], "sources": many[2]["home"]["sources"][:-1]}}
            self.assertEqual(fw.cmd_bindings("save", f, collector=FakeBus(zones), out=io.StringIO()), 0)
            with open(f) as fh:
                self.assertEqual(json.load(fh)["zones"], zones)
        finally:
            shutil.rmtree(d)

        class Odd(object):
            def bus(self, *a):
                return {"type": "a{sa{sas}}", "data": [{"home": "x"}]}
        self.assertEqual(fw.cmd_bindings("save", "/nonexistent/x", collector=Odd(), out=io.StringIO()), 1)

    def test_firewalld_not_answering(self):
        class Dead(object):
            def bus(self, *a):
                return {"error": "no owner"}
        out = io.StringIO()
        self.assertEqual(fw.cmd_bindings("save", "/nonexistent/x", collector=Dead(), out=out), 1)
        self.assertIn("cannot be read from firewalld: no owner", out.getvalue())

    def test_save_never_writes_through_a_link(self):
        d = tempfile.mkdtemp()
        try:
            target = os.path.join(d, "target")
            with open(target, "w") as f:
                f.write("keep")
            os.symlink(target, os.path.join(d, "bind"))
            with self.assertRaises(OSError):
                fw.cmd_bindings("save", os.path.join(d, "bind"), collector=FakeBus(self.SAVED), out=io.StringIO())
            with open(target) as f:
                self.assertEqual(f.read(), "keep")
        finally:
            shutil.rmtree(d)


# --- the scripts checks/network.sh writes ------------------------------------

STUB_FWCMD = r'''#!/bin/bash
printf 'firewall-cmd %s\n' "$*" >> "$STUB_LOG"
case "$*" in
    "--permanent --info-policy=bsc-block") exit "${STUB_EXISTS:-1}" ;;
    "--info-policy=bsc-block") exit "${STUB_RT_EXISTS:-0}" ;;
    *--query-rich-rule=*) exit "${STUB_QUERY:-1}" ;;
    *--remove-rich-rule=*) exit "${STUB_REMOVE:-0}" ;;
    *--list-*|*--query-masquerade|*--query-disable)
        # STUB_LIST_FAIL: one that fails; STUB_LIST_HAS: one with an entry.
        [ -z "${STUB_LIST_FAIL:-}" ] || case "$*" in *"$STUB_LIST_FAIL") exit 252 ;; esac
        [ -z "${STUB_LIST_HAS:-}" ] || case "$*" in *"$STUB_LIST_HAS") echo entry; exit 0 ;; esac
        case "$*" in *--query-masquerade) exit 1 ;; *--query-disable) exit "${STUB_DISABLE:-1}" ;; esac
        exit 0 ;;
    "--reload")
        # STUB_KILL: the script that called it gets this signal meanwhile.
        [ -z "${STUB_KILL:-}" ] || kill -s "$STUB_KILL" "$PPID"
        exit "${STUB_RELOAD:-0}" ;;
    "--permanent --new-policy=bsc-block") exit "${STUB_NEWPOL:-0}" ;;
    "--permanent --delete-policy=bsc-block") exit "${STUB_DELPOL:-0}" ;;
esac
exit 0
'''
# timeout: runs the command, except a firewall-cmd call whose arguments hold
# STUB_HANG, which "did not answer" (exit 124, as timeout does).
STUB_TIMEOUT = r'''#!/bin/bash
while [ "${1#-}" != "$1" ]; do case $1 in -k) shift 2 ;; *) shift ;; esac; done
shift
if [ -n "${STUB_HANG:-}" ] && [ "$1" = firewall-cmd ]; then
    case " ${*:2} " in *"$STUB_HANG"*) printf 'firewall-cmd %s (stopped)\n' "${*:2}" >> "$STUB_LOG"; exit 124 ;; esac
fi
exec "$@"
'''
STUB_FWREACH = r'''import os, sys
with open(os.environ["STUB_LOG"], "a") as f:
    f.write("fwreach %s\n" % " ".join(sys.argv[1:]))
mode = sys.argv[1]
if mode == "report":
    sys.stdout.write("{}\n")
code = {"gate": "STUB_GATE", "verify": "STUB_VERIFY"}.get(mode)
if sys.argv[1:3] == ["bindings", "save"]:
    code = "STUB_SAVE"
if sys.argv[1:3] == ["bindings", "restore"]:
    code = "STUB_RESTORE"
    # STUB_RESTORE_ONCE: a file; the first restore fails (and makes it).
    once = os.environ.get("STUB_RESTORE_ONCE")
    if once:
        if os.path.exists(once):
            sys.exit(0)
        open(once, "w").close()
        sys.exit(1)
sys.exit(int(os.environ.get(code, "0")) if code else 0)
'''


class Scripts(unittest.TestCase):
    """The text of the fix and undo scripts, and what they do when run with
    stand-ins: firewall-cmd and lib/fwreach.py only log their arguments."""

    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        os.makedirs(os.path.join(cls.d, "bin"))
        os.makedirs(os.path.join(cls.d, "lib"))
        os.makedirs(os.path.join(cls.d, "tmp"))
        with open(os.path.join(cls.d, "bin", "firewall-cmd"), "w") as f:
            f.write(STUB_FWCMD)
        os.chmod(os.path.join(cls.d, "bin", "firewall-cmd"), 0o755)
        with open(os.path.join(cls.d, "bin", "timeout"), "w") as f:
            f.write(STUB_TIMEOUT)
        os.chmod(os.path.join(cls.d, "bin", "timeout"), 0o755)
        with open(os.path.join(cls.d, "lib", "fwreach.py"), "w") as f:
            f.write(STUB_FWREACH)
        cls.rec = os.path.join(cls.d, "state", "f3", "bsc-block.added")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d)

    def record(self, *lines):
        """The record a block left: None when there is none."""
        if lines == (None,):
            if os.path.exists(self.rec):
                os.unlink(self.rec)
            return
        os.makedirs(os.path.dirname(self.rec), exist_ok=True)
        with open(self.rec, "w") as f:
            f.write("".join(x + "\n" for x in lines))

    def recorded(self):
        with open(self.rec) as f:
            return f.read().split()

    def build(self, func, *argv):
        script = SOURCE + 'SCRIPT_DIR=%s RUN_TMP=%s; %s "$@"' % (self.d, os.path.join(self.d, "tmp"), func)
        p = subprocess.run(["bash", "-c", script, "bash"] + list(argv), capture_output=True, text=True, timeout=60)
        return p.returncode, p.stdout

    def block(self, *rules, closed="2222/tcp", dnat="", spec=SPEC):
        rc, out = self.build("_bsc_block_script", self.rec, spec, "vh", closed, dnat, *rules)
        self.assertEqual(rc, 0, rules)
        return out

    def run_fix(self, script, **env):
        log = os.path.join(self.d, "log")
        open(log, "w").close()
        e = {"PATH": os.path.join(self.d, "bin") + ":" + os.environ.get("PATH", "/usr/bin:/bin"),
             "STUB_LOG": log, "LC_ALL": "C"}
        e.update(dict((k, str(v)) for k, v in env.items()))
        body = "set -euo pipefail\numask 022\n_fix_note=%s/note\n%s" % (self.d, script)
        p = subprocess.run(["bash", "-c", body], capture_output=True, text=True, env=e, timeout=60)
        with open(log) as f:
            calls = [ln.rstrip("\n") for ln in f]
        return p.returncode, calls, p.stderr

    def test_create_text(self):
        s = self.block(KEEP2, REJ2)
        lines = s.splitlines()
        self.assertEqual(sum(1 for x in lines if "--reload" in x), 1)
        rl = [i for i, x in enumerate(lines) if x.strip().startswith("_fc --reload")][0]
        gc = [i for i, x in enumerate(lines) if "_fwr gate create" in x][0]
        bs = [i for i, x in enumerate(lines) if "_fwr bindings save" in x][0]
        el = lines.index("else")
        self.assertTrue(el < gc < bs < rl < lines.index("fi"))
        for x in lines:
            if "fwreach.py" in x:
                self.assertIn("python3 -I ", x)
        self.assertEqual(sum(1 for x in lines if "fwreach.py" in x), 1)     # only through _fwr
        self.assertIn("--set-priority=-32768", s)
        self.assertIn("--set-target=CONTINUE", s)
        self.assertIn("--add-ingress-zone=ANY", s)
        self.assertIn("--add-egress-zone=HOST", s)
        # The keeper goes in before the reject.
        k = s.index("--permanent --policy=bsc-block --add-rich-rule=" + fw_q(KEEP2))
        r = s.index("--permanent --policy=bsc-block --add-rich-rule=" + fw_q(REJ2))
        self.assertLess(k, r)

    def test_two_ports_and_a_forward(self):
        rej40 = 'rule port port="40000" protocol="udp" reject'
        s = self.block('rule port port="22" protocol="tcp" reject', rej40, closed="22/tcp,40000/udp",
                       dnat="22/tcp<8080")
        self.assertIn("--closed 22/tcp\\,40000/udp", s)
        self.assertIn("--known-dnat 22/tcp\\<8080", s)
        self.assertIn("--policy bsc-block", s)

    def test_refused_arguments(self):
        cases = [("2222/tcp", "", [KEEP2, 'rule port port="2222" protocol="tcp" reject']),   # keeper, reject at 0
                 ("2222/tcp", "", [KEEP2]),                                                   # no reject
                 ("2222/tcp,22/tcp", "", [REJ2]),                                             # a port without its reject
                 ("2222/tcp", "", [REJ2, 'rule port port="22" protocol="tcp" reject']),       # a reject not asked for
                 ("2222/tcp", "", [REJ2, 'rule port port="2222" protocol="tcp" reject']),     # two rejects for a port
                 ("2222/tcp", "x", [REJ2]),
                 ("2222/tcp;x", "", [REJ2]),
                 ("2222/tcp", "", [REJ2 + '"; touch /tmp/x; "'])]
        for closed, dnat, rules in cases:
            rc, out = self.build("_bsc_block_script", self.rec, SPEC, "vh", closed, dnat, *rules)
            self.assertEqual((rc, out), (1, ""), (closed, rules))
        for spec, lan in (("1:tcp:*:22;id", "vh"), (SPEC, "vh x")):
            rc, out = self.build("_bsc_block_script", self.rec, spec, lan, "2222/tcp", "", REJ2)
            self.assertEqual((rc, out), (1, ""))
        rc, out = self.build("_bsc_undo_script", self.rec, "rule port port=\"22\" protocol=\"tcp\" drop")
        self.assertEqual((rc, out), (1, ""))

    def test_undo_text(self):
        rc, u = self.build("_bsc_undo_script", self.rec, KEEP2, REJ2)
        self.assertEqual(rc, 0)
        self.assertNotIn("fwreach", u)      # without lib/
        self.assertNotIn("--reload", u)
        self.assertLess(u.index("--remove-rich-rule=" + fw_q(REJ2)), u.index("--remove-rich-rule=" + fw_q(KEEP2)))
        self.assertIn("_fc --permanent --delete-policy=bsc-block", u)

    def test_create_runs_in_order(self):
        rc, calls, _e = self.run_fix(self.block(KEEP2, REJ2))
        self.assertEqual(rc, 0)
        self.assertTrue(calls[0].startswith("fwreach report --listeners " + SPEC + " --lan vh --format json"))
        i = calls.index("fwreach gate create")
        self.assertEqual(calls[i + 1], "firewall-cmd --permanent --new-policy=bsc-block")
        save = [n for n, c in enumerate(calls) if c.startswith("fwreach bindings save ")][0]
        self.assertEqual(calls[save + 1], "firewall-cmd --reload")
        self.assertTrue(calls[save + 2].startswith("fwreach bindings restore "))
        self.assertTrue(calls[-1].startswith("fwreach verify --listeners " + SPEC + " --lan vh --closed 2222/tcp --before "))
        self.assertTrue(calls[-1].endswith(" --policy bsc-block"))
        self.assertEqual(sum(1 for c in calls if c == "firewall-cmd --reload"), 1)
        self.assertFalse(os.listdir(os.path.join(self.d, "tmp")))         # its temporary files are gone
        # What it added is on record for the undo.
        self.assertEqual(sorted(self.recorded()), ["p1", "p2", "t1", "t2"])

    def test_use_runs_without_reload(self):
        rc, calls, _e = self.run_fix(self.block(KEEP2, REJ2), STUB_EXISTS=0)
        self.assertEqual(rc, 0)
        self.assertIn("fwreach gate use", calls)
        self.assertNotIn("firewall-cmd --reload", calls)
        adds = [c for c in calls if "--add-rich-rule=" in c]
        self.assertEqual(adds, ["firewall-cmd --policy=bsc-block --add-rich-rule=" + KEEP2,
                                "firewall-cmd --permanent --policy=bsc-block --add-rich-rule=" + KEEP2,
                                "firewall-cmd --policy=bsc-block --add-rich-rule=" + REJ2,
                                "firewall-cmd --permanent --policy=bsc-block --add-rich-rule=" + REJ2])
        self.assertEqual(self.recorded(), ["t1", "p1", "t2", "p2"])
        # Rules already there are not added again, nor recorded (the undo
        # leaves them).
        self.record("t1", "p2")
        rc, calls, _e = self.run_fix(self.block(KEEP2, REJ2), STUB_EXISTS=0, STUB_QUERY=0)
        self.assertEqual(rc, 0)
        self.assertEqual([c for c in calls if "--add-rich-rule=" in c], [])
        self.assertEqual(self.recorded(), [])

    def test_gate_refused_changes_nothing(self):
        for exists in (0, 1):
            rc, calls, err = self.run_fix(self.block(KEEP2, REJ2), STUB_EXISTS=exists, STUB_GATE=1)
            self.assertEqual(rc, 1)
            self.assertEqual([c for c in calls if c.startswith("firewall-cmd") and "info-policy" not in c], [])
            self.assertIn("Nothing was blocked", err)

    def test_verify_failure_rolls_back_create(self):
        rc, calls, err = self.run_fix(self.block(KEEP2, REJ2), STUB_VERIFY=3)
        self.assertEqual(rc, 1)
        v = [n for n, c in enumerate(calls) if c.startswith("fwreach verify")][0]
        self.assertEqual(calls[v + 1:], [
            "firewall-cmd --policy=bsc-block --remove-rich-rule=" + REJ2,
            "firewall-cmd --permanent --policy=bsc-block --remove-rich-rule=" + REJ2,
            "firewall-cmd --policy=bsc-block --remove-rich-rule=" + KEEP2,
            "firewall-cmd --permanent --policy=bsc-block --remove-rich-rule=" + KEEP2,
            "firewall-cmd --permanent --delete-policy=bsc-block"])
        self.assertIn("empty copy in the running firewall", err)
        self.assertIn("The check after the change failed", err)
        self.assertEqual(self.recorded(), [])               # all taken back
        # A rule that could not be taken out stays on record.
        rc, calls, err = self.run_fix(self.block(KEEP2, REJ2), STUB_VERIFY=3, STUB_REMOVE=1)
        self.assertEqual(rc, 1)
        self.assertEqual(self.recorded(), ["t1", "p1", "t2", "p2"])

    def test_verify_failure_rolls_back_only_what_it_added(self):
        # use: the runtime keeper was there already; only the rest goes.
        script = self.block(KEEP2, REJ2)
        rc, calls, _e = self.run_fix(script.replace(
            "_fcq --policy=bsc-block --query-rich-rule=" + fw_q(KEEP2), "true"),
            STUB_EXISTS=0, STUB_VERIFY=4)
        self.assertEqual(rc, 1)
        v = [n for n, c in enumerate(calls) if c.startswith("fwreach verify")][0]
        self.assertEqual(calls[v + 1:], [
            "firewall-cmd --policy=bsc-block --remove-rich-rule=" + REJ2,
            "firewall-cmd --permanent --policy=bsc-block --remove-rich-rule=" + REJ2,
            "firewall-cmd --permanent --policy=bsc-block --remove-rich-rule=" + KEEP2])

    def test_bindings_not_restored_rolls_back(self):
        kept = self.rec + ".bindings"
        if os.path.exists(kept):
            os.unlink(kept)
        rc, calls, err = self.run_fix(self.block(REJ2.replace('priority="-1" ', "")), STUB_RESTORE=1)
        self.assertEqual(rc, 1)
        self.assertFalse(any(c.startswith("fwreach verify") for c in calls))
        self.assertEqual(calls[-1], "firewall-cmd --permanent --delete-policy=bsc-block")
        self.assertIn("some connections or addresses did not get their firewall zone back", err)
        # The trap tries the bindings again before anything else, and keeps
        # them (next to the record) when that fails too.
        restores = [n for n, c in enumerate(calls) if c.startswith("fwreach bindings restore ")]
        removes = [n for n, c in enumerate(calls) if "--remove-rich-rule=" in c]
        self.assertEqual(len(restores), 2)
        self.assertLess(restores[1], removes[0])
        self.assertTrue(os.path.exists(kept))
        self.assertIn("sudo cat " + kept, err)
        # Said for what it is, and a restart (it drops them) is no advice.
        self.assertNotIn("Nothing was blocked", err)
        self.assertIn("the firewall is not as it was", err)
        self.assertNotIn("restart the firewall", err)
        # The undo, perhaps days later, names the list and changes no zone.
        undo = self.build("_bsc_undo_script", self.rec, REJ2)[1]
        rc, calls, err = self.run_fix(undo, STUB_EXISTS=140)
        self.assertEqual((rc, os.path.exists(kept)), (0, True))
        self.assertIn("sudo cat " + kept, err)
        self.assertIn("if the PC was restarted since, there is nothing to do", err)
        self.assertFalse([c for c in calls if c.startswith("fwreach") or "--change-" in c])
        os.unlink(kept)
        rc, calls, err = self.run_fix(undo, STUB_EXISTS=140)
        self.assertEqual((rc, err), (0, ""))

    def test_the_only_list_of_the_bindings_is_kept(self):
        """It cannot be copied next to the record: it stays, and is named."""
        rc, _c, err = self.run_fix("cp() { return 1; }\n" + self.block(REJ2.replace('priority="-1" ', "")), STUB_RESTORE=1)
        self.assertEqual(rc, 1)
        m = re.search(r"sudo cat (/\S+)", err)
        self.assertTrue(m, err)
        self.assertNotIn("Nothing was blocked", err)
        self.assertTrue(os.path.exists(m.group(1)))
        # Not in the tool's own folder, which goes when it ends.
        self.assertTrue(m.group(1).startswith("/var/tmp/"), m.group(1))
        os.unlink(m.group(1))

    def test_bindings_put_back_by_the_trap(self):
        once = os.path.join(self.d, "restore-once")
        if os.path.exists(once):
            os.unlink(once)
        rc, calls, err = self.run_fix(self.block(REJ2.replace('priority="-1" ', "")), STUB_RESTORE_ONCE=once)
        self.assertEqual(rc, 1)
        self.assertEqual(sum(1 for c in calls if c.startswith("fwreach bindings restore ")), 2)
        self.assertFalse(os.path.exists(self.rec + ".bindings"))
        self.assertIn("Nothing was blocked", err)
        os.unlink(once)

    def test_reload_failure_puts_bindings_back(self):
        rc, calls, _e = self.run_fix(self.block(REJ2.replace('priority="-1" ', "")), STUB_RELOAD=1)
        self.assertEqual(rc, 1)
        rl = calls.index("firewall-cmd --reload")
        self.assertTrue(calls[rl + 1].startswith("fwreach bindings restore "))
        self.assertEqual(calls[-1], "firewall-cmd --permanent --delete-policy=bsc-block")

    def test_bindings_not_saved_stops_before_the_reload(self):
        rc, calls, err = self.run_fix(self.block(KEEP2, REJ2), STUB_SAVE=1)
        self.assertEqual(rc, 1)
        self.assertNotIn("firewall-cmd --reload", calls)
        self.assertEqual(calls[-1], "firewall-cmd --permanent --delete-policy=bsc-block")
        self.assertIn("Nothing was blocked", err)

    def test_reload_failure_claims_no_runtime_rule(self):
        # The rules reach the running firewall only with the reload: when
        # firewalld says it failed and has no such policy, the rollback
        # takes them out of the saved settings only, and does not say it
        # could not take them out of the running firewall.
        for gone in (140, 252):
            rc, calls, err = self.run_fix(self.block(KEEP2, REJ2), STUB_RELOAD=1, STUB_RT_EXISTS=gone,
                                          STUB_QUERY=gone)
            self.assertEqual(rc, 1)
            self.assertEqual([c for c in calls if "--remove-rich-rule=" in c],
                             ["firewall-cmd --permanent --policy=bsc-block --remove-rich-rule=" + REJ2,
                              "firewall-cmd --permanent --policy=bsc-block --remove-rich-rule=" + KEEP2])
            self.assertNotIn("Could not be taken out", err)
            self.assertIn("Nothing was blocked", err)
            self.assertEqual(self.recorded(), [])
        # The policy is there all the same: its rules are taken out.
        rc, calls, err = self.run_fix(self.block(KEEP2, REJ2), STUB_RELOAD=1)
        self.assertEqual(rc, 1)
        self.assertIn("firewall-cmd --policy=bsc-block --remove-rich-rule=" + REJ2, calls)
        self.assertIn("Nothing was blocked", err)
        self.assertEqual(self.recorded(), [])
        # No answer to that question: each rule is asked about and named.
        rc, calls, err = self.run_fix(self.block(KEEP2, REJ2), STUB_RELOAD=1, STUB_RT_EXISTS=2, STUB_REMOVE=1,
                                      STUB_QUERY=2)
        self.assertEqual(rc, 1)
        self.assertIn("Could not be taken out of the running firewall: " + REJ2, err)

    def test_stopped_during_the_reload(self):
        # The script is stopped while firewall-cmd --reload runs: the rules
        # may be in the running firewall already. Its rollback takes them
        # out, and with no answer they stay on record for --undo.
        for sig in ("TERM", "HUP"):
            rc, calls, err = self.run_fix(self.block(KEEP2, REJ2), STUB_KILL=sig)
            self.assertNotEqual(rc, 0)
            self.assertFalse(any(c.startswith("fwreach verify") for c in calls))
            self.assertIn("firewall-cmd --policy=bsc-block --remove-rich-rule=" + REJ2, calls)
            self.assertIn("firewall-cmd --policy=bsc-block --remove-rich-rule=" + KEEP2, calls)
            self.assertEqual(self.recorded(), [])
        rc, calls, err = self.run_fix(self.block(KEEP2, REJ2), STUB_KILL="TERM", STUB_REMOVE=1, STUB_QUERY=140,
                                      STUB_RT_EXISTS=140)
        self.assertNotEqual(rc, 0)
        self.assertEqual([x for x in self.recorded() if x[0] == "t"], ["t1", "t2"])
        self.assertNotIn("Nothing was blocked", err)
        # Stopped so hard that no rollback runs: the record says both.
        there = set(glob.glob("/var/tmp/bsc-bind.*"))
        rc, calls, _e = self.run_fix(self.block(KEEP2, REJ2), STUB_KILL="KILL")
        for f in set(glob.glob("/var/tmp/bsc-bind.*")) - there:     # the list of the bindings, left too
            os.unlink(f)
        self.assertNotEqual(rc, 0)
        self.assertEqual(sorted(self.recorded()), ["p1", "p2", "t1", "t2"])

    def hung(self, script, hang, **env):
        """run_fix with firewall-cmd calls holding HANG stopped by timeout."""
        self.assertIn("_fc_max=60 ", script)
        return self.run_fix(script.replace("_fc_max=60 ", "_fc_max=0 "), STUB_HANG=hang, **env)

    def test_firewall_cmd_has_a_time_limit(self):
        for script in (self.block(KEEP2, REJ2), self.build("_bsc_undo_script", self.rec, KEEP2, REJ2)[1]):
            self.assertIn('timeout -k 5 "$_fc_max" firewall-cmd "$@"', script)
            self.assertNotRegex(script, r"(^|[;&|{(]\s*|\bthen |\bif !? ?)firewall-cmd ")

    def test_query_that_hangs_stops_the_block(self):
        rc, calls, err = self.hung(self.block(KEEP2, REJ2), "--query-rich-rule", STUB_EXISTS=0)
        self.assertEqual(rc, 1)
        self.assertNotIn("--add-rich-rule=", "\n".join(calls))
        self.assertIn("did not answer within 0 seconds and was stopped: firewall-cmd --policy=bsc-block "
                      "--query-rich-rule=" + KEEP2, err)
        self.assertIn("The firewall did not answer, so nothing more is changed", err)
        self.assertIn("Nothing was blocked", err)

    def test_policy_question_that_hangs_creates_nothing(self):
        rc, calls, err = self.hung(self.block(KEEP2, REJ2), "--info-policy")
        self.assertEqual(rc, 1)
        self.assertFalse([c for c in calls if "--new-policy" in c or "gate create" in c])
        self.assertIn("did not answer", err)

    def test_reload_that_hangs_takes_out_runtime_rules_too(self):
        # Stopped by its time limit, the reload may still finish: the
        # rollback takes the rules out of the running firewall too. One it
        # says it does not have is not left over...
        rc, calls, err = self.hung(self.block(KEEP2, REJ2), "--reload", STUB_REMOVE=1)
        self.assertEqual(rc, 1)
        self.assertIn("firewall-cmd --policy=bsc-block --remove-rich-rule=" + REJ2, calls)
        self.assertIn("firewall-cmd --policy=bsc-block --query-rich-rule=" + REJ2, calls)
        self.assertNotIn("Could not be taken out of the running firewall", err)
        self.assertEqual([r for r in self.recorded() if r.startswith("t")], [])
        # ... one it cannot say about is named, and kept on record for --undo.
        rc, calls, err = self.hung(self.block(KEEP2, REJ2), "--reload", STUB_REMOVE=1, STUB_QUERY=0)
        self.assertEqual(rc, 1)
        self.assertIn("Could not be taken out of the running firewall: " + REJ2, err)
        self.assertIn("Not everything this change added was taken back", err)
        self.assertNotIn("Nothing was blocked", err)
        self.assertEqual(sorted(r for r in self.recorded() if r.startswith("t")), ["t1", "t2"])
        # Taken out without trouble: nothing left.
        rc, calls, err = self.hung(self.block(KEEP2, REJ2), "--reload")
        self.assertEqual(rc, 1)
        self.assertIn("Nothing was blocked", err)

    def test_rollback_that_hangs_is_named(self):
        rc, calls, err = self.hung(self.block(KEEP2, REJ2), "--remove-rich-rule", STUB_VERIFY=3)
        self.assertEqual(rc, 1)
        self.assertIn("did not answer within 0 seconds and was stopped: firewall-cmd --policy=bsc-block "
                      "--remove-rich-rule=" + REJ2, err)
        self.assertIn("Could not be taken out of the running firewall: " + REJ2, err)
        self.assertIn("Not everything this change added was taken back", err)
        self.assertEqual(sorted(self.recorded()), ["p1", "p2", "t1", "t2"])

    def test_undo_question_that_hangs_is_not_gone(self):
        rc, u = self.build("_bsc_undo_script", self.rec, KEEP2, REJ2)
        self.record("t2")
        rc, calls, err = self.hung(u, "--policy=bsc-block --query-rich-rule", STUB_EXISTS=0)
        self.assertEqual(rc, 1)
        self.assertIn("Could not tell whether this is out of the running firewall: " + REJ2, err)
        # Stopped the same way, the question about the policy is no answer either.
        rc, calls, err = self.hung(u, "--policy", STUB_EXISTS=0)
        self.assertEqual(rc, 1)
        self.assertIn("Could not tell whether this is out of the running firewall: " + REJ2, err)

    def test_new_policy_failure_deletes_nothing(self):
        # A bsc-block made meanwhile by someone else is not this run's to delete.
        rc, calls, err = self.run_fix(self.block(REJ2.replace('priority="-1" ', "")), STUB_NEWPOL=1)
        self.assertEqual(rc, 1)
        self.assertNotIn("firewall-cmd --permanent --delete-policy=bsc-block", calls)
        self.assertNotIn("--add-rich-rule=", "\n".join(calls))

    def test_rollback_that_fails_is_named(self):
        rc, calls, err = self.run_fix(self.block(KEEP2, REJ2), STUB_VERIFY=3, STUB_REMOVE=1, STUB_DELPOL=1)
        self.assertEqual(rc, 1)
        self.assertIn("Could not be taken out of the running firewall: " + REJ2, err)
        self.assertIn("Could not be taken out of the saved settings: the new bsc-block policy", err)
        self.assertIn("Not everything this change added was taken back", err)
        self.assertNotIn("Nothing was blocked", err)

    def test_undo_runs(self):
        rc, u = self.build("_bsc_undo_script", self.rec, KEEP2, REJ2)
        self.record("t1", "p1", "t2", "p2")
        rc, calls, _e = self.run_fix("set +e\n" + u, STUB_EXISTS=0)
        self.assertEqual(rc, 0)
        self.assertEqual(calls[0], "firewall-cmd --state")
        self.assertEqual(calls[1:5], ["firewall-cmd --policy=bsc-block --remove-rich-rule=" + REJ2,
                                      "firewall-cmd --permanent --policy=bsc-block --remove-rich-rule=" + REJ2,
                                      "firewall-cmd --policy=bsc-block --remove-rich-rule=" + KEEP2,
                                      "firewall-cmd --permanent --policy=bsc-block --remove-rich-rule=" + KEEP2])
        self.assertEqual(calls[-1], "firewall-cmd --permanent --delete-policy=bsc-block")
        # Each rule is asked about afterwards, now and in the saved settings.
        self.assertIn("firewall-cmd --policy=bsc-block --query-rich-rule=" + REJ2, calls)
        self.assertIn("firewall-cmd --permanent --policy=bsc-block --query-rich-rule=" + KEEP2, calls)

    def test_undo_fails_when_the_policy_cannot_be_deleted(self):
        rc, u = self.build("_bsc_undo_script", self.rec, KEEP2, REJ2)
        self.record("t1", "p1", "t2", "p2")
        rc, calls, err = self.run_fix(u, STUB_EXISTS=0, STUB_DELPOL=1)
        self.assertEqual(calls[-1], "firewall-cmd --permanent --delete-policy=bsc-block")
        self.assertEqual(rc, 1)
        self.assertIn("The empty bsc-block policy could not be deleted from the saved settings.", err)
        self.assertIn("The undo did not finish", err)
        # The Firewall app has no page for policies: the way out by hand is
        # the commands.
        self.assertIn("sudo firewall-cmd --permanent --delete-policy=bsc-block, then restart the PC.", err)

    def test_undo_is_not_finished_when_a_list_fails(self):
        rc, u = self.build("_bsc_undo_script", self.rec, KEEP2, REJ2)
        lists = ("rich-rules", "ports", "source-ports", "services", "protocols", "icmp-blocks", "forward-ports")
        for what in ["--list-" + x for x in lists] + ["--query-masquerade", "--query-disable"]:
            with self.subTest(what=what):
                self.record("t1", "p1", "t2", "p2")
                rc, calls, err = self.run_fix(u, STUB_EXISTS=0, STUB_LIST_FAIL=what)
                self.assertEqual(rc, 1)
                self.assertNotIn("firewall-cmd --permanent --delete-policy=bsc-block", calls)
                self.assertIn("Could not tell whether the bsc-block policy is empty", err)
                self.assertIn("The undo did not finish", err)
                # Something of someone else's in it: the policy stays, done.
                rc, calls, err = self.run_fix(u, STUB_EXISTS=0, STUB_LIST_HAS=what)
                self.assertEqual(rc, 0, err)
                self.assertNotIn("firewall-cmd --permanent --delete-policy=bsc-block", calls)
        # A firewall-cmd older than "disable" for policies: no such option.
        rc, calls, err = self.run_fix(u, STUB_EXISTS=0, STUB_DISABLE=2)
        self.assertEqual(rc, 0, err)
        self.assertIn("firewall-cmd --permanent --delete-policy=bsc-block", calls)
        # Whether the policy is there at all is not answered.
        rc, calls, err = self.run_fix(u, STUB_EXISTS=252)
        self.assertEqual(rc, 1)
        self.assertIn("The undo did not finish", err)
        # Gone already: done.
        rc, calls, err = self.run_fix(u, STUB_EXISTS=140)
        self.assertEqual(rc, 0, err)

    def test_undo_asks_about_all_that_must_be_empty(self):
        _rc, u = self.build("_bsc_undo_script", self.rec, KEEP2, REJ2)
        for f in fw.BSC_EMPTY:
            if f == "icmp_block_inversion":
                continue        # a zone's: firewall-cmd takes it for no policy
            opt = f.replace("_", "-")
            self.assertTrue("_bsc_empty %s\n" % opt in u or "--query-%s" % opt in u, f)

    def test_undo_takes_out_only_what_the_block_added(self):
        rc, u = self.build("_bsc_undo_script", self.rec, KEEP2, REJ2)
        self.assertEqual(rc, 0)
        # The block found the keeper there already (both), and the reject
        # in the saved settings: only the runtime reject is taken out.
        self.record("t2")
        rc, calls, err = self.run_fix(u, STUB_EXISTS=0)
        self.assertEqual(rc, 0, err)
        self.assertEqual([c for c in calls if "--remove-rich-rule=" in c],
                         ["firewall-cmd --policy=bsc-block --remove-rich-rule=" + REJ2])
        self.assertEqual([c for c in calls if "--query-rich-rule=" in c],
                         ["firewall-cmd --policy=bsc-block --query-rich-rule=" + REJ2])
        # Still listed: named, exit 1 (only for what it added).
        rc, calls, err = self.run_fix(u, STUB_EXISTS=0, STUB_QUERY=0)
        self.assertEqual(rc, 1)
        self.assertIn("Still in the running firewall: " + REJ2, err)
        self.assertNotIn(KEEP2, err)
        # No record: nothing is changed, and it says so.
        self.record(None)
        rc, calls, err = self.run_fix(u, STUB_EXISTS=0)
        self.assertEqual(rc, 1)
        self.assertEqual([c for c in calls if "--remove-" in c or "--delete-" in c], [])
        self.assertIn("is missing: nothing was changed", err)
        rc, out = self.build("_bsc_undo_script", "rel/path", KEEP2, REJ2)
        self.assertEqual((rc, out), (1, ""))
        rc, out = self.build("_bsc_undo_script", "/a/../b", KEEP2, REJ2)
        self.assertEqual((rc, out), (1, ""))

    def test_undo_fails_when_a_rule_is_left(self):
        rc, u = self.build("_bsc_undo_script", self.rec, KEEP2, REJ2)
        self.record("t1", "p1", "t2", "p2")
        # Still listed (the removal did not take): named, and exit 1.
        rc, calls, err = self.run_fix(u, STUB_EXISTS=0, STUB_QUERY=0)
        self.assertEqual(rc, 1)
        self.assertIn("Still in the running firewall: " + REJ2, err)
        self.assertIn("Still in the saved settings: " + KEEP2, err)
        self.assertIn("The undo did not finish", err)
        # A query that fails while the policy is there cannot tell: exit 1.
        rc, calls, err = self.run_fix(u, STUB_EXISTS=0, STUB_QUERY=2)
        self.assertEqual(rc, 1)
        self.assertIn("Could not tell whether this is out of the running firewall: " + REJ2, err)
        # The policy gone altogether: nothing left, exit 0.
        rc, calls, err = self.run_fix(u, STUB_EXISTS=140, STUB_RT_EXISTS=140, STUB_QUERY=140)
        self.assertEqual(rc, 0, err)


class FixGuards(unittest.TestCase):
    """The bash side of the firewall fixes, with stand-ins: nothing is run
    as root, no firewall-cmd."""

    def sh(self, body):
        p = bash(SOURCE + body)
        return p.returncode, p.stdout, p.stderr

    def test_no_lan_or_unlisted_sockets_refuse_before_any_change(self):
        rc, out, _e = self.sh('_FWR_LAN=""; _FWR_LEFT=0; _fwr_unverifiable')
        self.assertEqual(rc, 0)
        self.assertIn("no network connection to other devices was found", out)
        rc, out, _e = self.sh('_FWR_LAN=eth0; _FWR_LEFT=0; _fwr_unverifiable')
        self.assertEqual((rc, out), (1, ""))
        rc, out, _e = self.sh('_FWR_LAN=eth0; _FWR_LEFT=3; _fwr_unverifiable')
        self.assertEqual(rc, 0)
        self.assertIn("3 of the listening sockets could not be checked", out)
        # Each fix stops right after reading the firewall: nothing asked,
        # nothing written.
        stubs = ('_fwr_reset() { :; }; _fwr_load() { _FWR_LAN=""; _FWR_LEFT=0; }; '
                 'print_status() { echo "STATUS $*"; }; ui_msg() { :; }; '
                 'apply_change() { echo APPLIED; }; ui_checklist() { echo ASKED; }; expected_pick() { echo ASKED; }; ')
        for call in ('fix_firewall_zone FedoraWorkstation FedoraWorkstation eth0',
                     '_fix_stale_entries "public|8000/tcp|stale"',
                     'fix_close_ports "3000/tcp|node (pid 4000)|3000/tcp node|6"'):
            with self.subTest(call=call):
                rc, out, err = self.sh(stubs + call)
                self.assertEqual(rc, 1, err)
                self.assertIn("STATUS WARN Nothing was changed", out)
                self.assertIn("no network connection to other devices was found", out)
                self.assertNotIn("APPLIED", out)
                self.assertNotIn("ASKED", out)

    # Records of the helper for the fixes below: ID:proto:address:port items.
    RUN = r"""
_fw_running() { return 0; }; _lan_ifaces() { echo eth0; }; _have() { return 1; }; pgrep() { return 1; }
_unit_active() { return 1; }; _unit_state() { echo missing; }; _flatpak_installed() { return 1; }; _steam_installed() { return 1; }
_media_servers() { printf 'jellyfin\tJellyfin runs in a container\tctr cid:0123456789ab cport:0123456789ab:9000/tcp\n'; }
_ctr_stopped_media() { :; }; _ctr_ps_load() { _CTR_OUT=(); }; _proc_what() { :; }; _fw_has_service() { return 0; }
feature_status() { printf 'in\tfound here'; }; ui_item() { printf '%s [%s]' "$2" "$3"; }
print_status() { echo "STATUS $*"; }; ui_msg() { :; }; firewall-cmd() { return 1; }
_fwr_gate() { printf 'ok\tuse\n'; }; _fwr_gate_narrow() { printf 'ok\tnarrow\n'; }
_bk_path() { printf '/nonexistent%s' "$1"; }; RUN_TMP=/nonexistent; USE_MEDIA=1; USE_SSH=0; DESKTOP_USER=""
expected_pick() { local -n _t="$1"; shift 2; while (( $# >= 4 )); do echo "ROW $1 $4 $3"; _t+=("$1"); shift 4; done; }
apply_change() { echo "AFTER ${CHANGE_AFTER}"; printf 'WARN %s\n' "${CHANGE_WARN[@]}"; }
"""

    def fix(self, listeners, records, call):
        body = ('source %s; source %s; %s _listeners() { printf %s; }; _fwr_run() { printf %s; }; %s' % (
            os.path.join(ROOT, "lib", "features.sh"), os.path.join(ROOT, "checks", "devgaming.sh"), self.RUN,
            fw_q(listeners), fw_q("S\tengine\tnft\t\nS\tfirewalld\trunning\t2.5.2\tnftables\tpublic\n" + records), call))
        rc, out, err = self.sh(body)
        self.assertEqual((rc, err), (0, ""), out)
        return out

    def test_who_keeps_and_who_loses_access_is_said_for_each_port(self):
        w = "L\t%d\topen\t0\nW\t%d\tzone\tpublic\teth0\tipv4\tany\tport range 1025-65535/tcp\n"
        copy = 'K\t%d\trule priority="-2" family="ipv4" source address="%s" port port="%d" protocol="tcp" accept%s\n'
        recs = (w % (1, 1) + copy % (1, "192.168.1.50", 3000, "") + "G\t1\t192.168.1.60\n" + w % (2, 2)
                + "".join("G\t2\t192.168.1.%d\n" % n for n in range(61, 68)) + w % (3, 3)
                + copy % (3, "192.168.1.50", 5000, ' limit value="5/m"') + copy % (3, "192.168.1.51", 5000, ""))
        ls = "".join("tcp\t0.0.0.0\t%d\tnode\t%d\n" % (p, 9) for p in (3000, 4000, 5000))
        one = "192.168.1.50 keeps access; 192.168.1.60 loses access"
        many = "192.168.1.61, 192.168.1.62, 192.168.1.63, 192.168.1.64, 192.168.1.65 and 2 more lose access"
        both = "192.168.1.50, 192.168.1.51 keep access, at the rate your rules set"
        out = self.fix(ls, recs, 'fix_close_ports "3000/tcp|node|3000/tcp node" "4000/tcp|node|4000/tcp node" "5000/tcp|node|5000/tcp node"')
        self.assertIn("ROW 3000/tcp off node · " + one, out)
        self.assertIn("AFTER blocked: 3000/tcp (%s), 4000/tcp (%s), 5000/tcp (%s)\n" % (one, many, both), out)
        self.assertIn("WARN devices keep access|3000/tcp: 192.168.1.50 keeps access; 5000/tcp: %s. Your firewall settings "
                      "allow these devices to use the port, so the block makes an exception for them." % both, out)
        self.assertIn("WARN devices you named lose access|3000/tcp: 192.168.1.60 loses access; 4000/tcp: %s. Your firewall "
                      "settings mention these devices, but have no rule that lets just them use this port." % many, out)
        # The problem itself says so too, before any fix is chosen.
        out = self.fix(ls, recs, 'FINDINGS_FILE=""; USE_DEV=0; USE_SHARING=0; _have() { [[ "$1" == ss ]]; }; _stale_port_entries() { :; }; '
                                 'CURRENT_CHECK=check_listening_services; check_listening_services; echo "${F_AFTER[0]}"')
        self.assertIn("; 3000/tcp: %s; 4000/tcp: %s; 5000/tcp: %s" % (one, many, both), out)

    def test_a_port_where_it_is_not_clear_is_left_to_manual_steps(self):
        out = self.fix("tcp\t0.0.0.0\t3000\tnode\t9\n",
                       "L\t1\topen\t0\nW\t1\tzone\tpublic\teth0\tipv4\tany\tport range 1025-65535/tcp\n"
                       "N\tlistener 1: one rule allows 192.168.1.50 and another refuses it\n",
                       'fix_close_ports "3000/tcp|node|3000/tcp node" || true')
        self.assertIn("left to manual steps: 3000/tcp (one rule allows 192.168.1.50 and another refuses it)", out)
        self.assertNotIn("AFTER", out)

    def test_a_container_on_a_media_port_does_not_start_ticked(self):
        # Jellyfin publishes 9000; another container has its usual 8096.
        w = "L\t1\topen\t0\nW\t1\tzone\tpublic\teth0\tipv4\tany\tport range 1025-65535/tcp\n"
        call = 'fix_close_ports "8096/tcp|x|8096/tcp x"'
        out = self.fix("tcp\t0.0.0.0\t8096\trootlessport\t9\n", w, call)
        self.assertIn("ROW 8096/tcp off x · usually Jellyfin or Emby [low]", out)
        # A program that is no container's, and the media server's own.
        self.assertIn("ROW 8096/tcp on x", self.fix("tcp\t0.0.0.0\t8096\tnode\t9\n", w, call))
        out = self.fix("tcp\t0.0.0.0\t8096\trootlessport\t9\n", w, "_media_servers() { printf "
                       "'jellyfin\\tx\\tctr cid:0123456789ab cport:0123456789ab:8096/tcp\\n'; }; " + call)
        self.assertIn("ROW 8096/tcp on x", out)

    def test_the_zone_fix_does_not_say_a_forwarded_port_is_closed(self):
        recs = ("Z\tpublic\tdefault,active\tdefault\teth0\t\t0\t1025-65535/tcp\t\t\t1025-65535/tcp\t\n"
                "L\t1\topen\t0\nW\t1\tzone\tpublic\teth0\tipv6\tany\tport range 1025-65535/tcp\n%s"
                "L\t2\topen\t0\nW\t2\tzone\tpublic\teth0\tipv4\tany\tport range 1025-65535/tcp\n")
        ls = "tcp\t*\t5000\tconmon\t9\ntcp\t0.0.0.0\t3000\tnode\t9\n"
        sent = "W\t1\tforward\t10.88.0.2\teth0\tipv4\tany\tport 5000/tcp\n"
        call = "fix_firewall_zone public public eth0"
        out = self.fix(ls, recs % sent, call)
        gone = [x for x in out.splitlines() if x.startswith("WARN no longer reachable")]
        self.assertEqual(len(gone), 1, out)
        self.assertIn("3000/tcp", gone[0])
        self.assertNotIn("5000/tcp", gone[0])
        self.assertIn("WARN still forwarded|You left these unticked, but this fix cannot close them: 5000/tcp (it is forwarded to a container or "
                      "another device at 10.88.0.2 (port 5000/tcp)", out)
        out = self.fix(ls, recs % "", call)
        self.assertIn("5000/tcp (conmon)", [x for x in out.splitlines() if x.startswith("WARN no longer reachable")][0])
        self.assertNotIn("still forwarded", out)

    def test_sockets_left_out_of_the_list_are_counted(self):
        body = ('_listeners() { printf "tcp\t0.0.0.0\t22\tsshd\t1\n"; '
                'for ((i = 1; i <= 520; i++)); do printf "udp\t0.0.0.0\t%d\tx\t2\n" $((20000 + i)); done; }; '
                '_fwr_run() { :; }; _lan_ifaces() { echo eth0; }; _fwr_load; '
                'echo "$_FWR_LEFT ${_FWR_LAN}"')
        rc, out, err = self.sh(body)
        self.assertEqual((rc, out.split()), (0, ["9", "eth0"]), err)

    def test_stale_skip_only_when_every_port_is_an_apps(self):
        body = ('_fw_running() { return 0; }; '
                '_fwr_load() { _FWR_E=("public"$\'\\x1f\'"27031-28000/udp"$\'\\x1f\'"stale" '
                '"public"$\'\\x1f\'"27031-27036/udp"$\'\\x1f\'"stale" '
                '"public"$\'\\x1f\'"27036/tcp"$\'\\x1f\'"stale" '
                '"public"$\'\\x1f\'"8000/tcp"$\'\\x1f\'"stale"); }; _stale_port_entries')
        rc, out, err = self.sh(body)
        self.assertEqual(rc, 0, err)
        self.assertEqual(out.split(), ["public|27031-28000/udp|stale", "public|8000/tcp|stale"])

    def test_drift_is_said_by_the_firewall_check(self):
        # Nothing wide, nothing reachable: the drift is still a problem.
        run = ('printf "S\\tengine\\tnft\\t\\nS\\tfirewalld\\trunning\\t2.5.2\\tnftables\\tpublic\\n'
               'Z\\tpublic\\tdefault,active\\tdefault\\tenp5s0\\t\\t0\\t\\t\\tssh\\t\\t\\n%s"')
        base = ('source %s; _have() { return 0; }; _fw_running() { return 0; }; _lan_ifaces() { echo enp5s0; }; '
                % os.path.join(ROOT, "lib", "features.sh"))
        tail = '; CURRENT_CHECK=check_firewall; check_firewall; printf "%s\n" "${F_TITLE[@]}"'
        rc, out, err = self.sh(base + "_fwr_run() { " + run % "D\\tzone public: ports\\n" + "; }" + tail)
        self.assertEqual(rc, 0, err)
        self.assertEqual(out.splitlines(), ["The saved firewall settings differ from what runs now"])
        rc, out, err = self.sh(base + "_fwr_run() { " + run % "" + "; }" + tail)
        self.assertEqual((rc, out.strip()), (0, ""), err)

    def test_ticked_services_fall_back_to_their_ports(self):
        body = ('_fw_has_service() { return 1; }; '
                'for t in ssh samba syncthing mdns dhcpv6-client; do echo "$t=$(_fz_item_entries "$t")"; done')
        rc, out, err = self.sh(body)
        self.assertEqual(rc, 0, err)
        self.assertEqual(out.splitlines(), [
            "ssh=port:22/tcp",
            "samba=port:139/tcp port:445/tcp port:137/udp port:138/udp",
            "syncthing=port:22000/tcp port:22000/udp port:21027/udp",
            # Their services limit the destination (multicast, fe80::/64),
            # a port entry would not: no fallback (the row is said to stay
            # blocked).
            "mdns=",
            "dhcpv6-client="])
        rc, out, _e = self.sh('_fw_has_service() { return 0; }; _fz_item_entries ssh')
        self.assertEqual(out, "service:ssh")


class OrdinaryPC(unittest.TestCase):
    """What the port fix offers on an ordinary gaming and media PC: the
    recorded firewalls whose zone nobody changed, alone and beside the tables
    of ordinary software (OrdinarySoftware), asked by the tool's own bash
    functions about the ports such a PC listens on."""

    # FedoraWorkstation, Bazzite's own zone, opens 1025-65535; public nothing
    # of these. (G1a logs what it denies; G2 was reloaded.)
    SETUPS = [(x, True, o) for x in ("f43/Z2", "f45/Z2") for o in ((),) + t.OrdinarySoftware.OVERLAYS] + [
        (x, False, o) for x in ("f43/Z1", "f45/Z1") for o in ((),) + t.OrdinarySoftware.OVERLAYS] + [
            (x, False, ()) for x in ("f45/G1a", "f45/G2/step2")]
    # (Ranges, as Steam's 27031-27036/udp, by their ends.)
    PORTS = {"tcp": (445, 1716, 8096, 27036, 27037, 47984, 47989, 48010),
             "udp": (500, 1716, 1900, 5353, 7359, 27015, 27031, 27036, 47998, 48000)}
    ADDRS = ("*", "0.0.0.0", "[::]", "198.18.0.1")

    BODY = r"""
_listeners() { cat "$D/listeners"; }; _fwr_run() { cat "$D/report"; }
_fwr_load
for a in "*" 0.0.0.0 :: 198.18.0.1; do
    todo=(); ids=(); keep=(); who=(); CHANGE_WARN=(); CHANGE_AFTER=""
    for id in "${!_FWR_LST[@]}"; do
        IFS=$'\x1f' read -r proto addr port _ <<< "$(_fwr_sock "$id")"
        [[ "$addr" == "$a" ]] || continue
        e="${port}/${proto}"; todo+=("$e"); ids["$e"]="$id"; keep["$e"]="${_FWR_K[$id]:-}"
        echo "SAYS $a $e $(_fwr_verdict "$id") $(_fwr_blockable "$id" && echo yes || echo no) $(_fwr_how "$id")"
    done
    echo "FIX $a"
    _fcp_block todo ids keep who || true
done"""

    # The container network is Podman's own (_fw_own_nets).
    ROUTES = """ ip() { [[ "$*" != "-o route show proto kernel" ]] || printf '10.88.0.0/16 dev podman0 scope link\\n198.18.0.0/24 dev vh\\n'; }; """

    def offers(self, d, overlay):
        """{(address, port): (verdict, _fwr_blockable, what the fix does with
        it: "blocked", "closed" or why it is left to manual steps, how it is
        reached)}."""
        docs = t.OrdinarySoftware().files(d, overlay)
        socks = [(l4, a, p) for l4, ports in self.PORTS.items() for p in ports for a in self.ADDRS]
        with tempfile.TemporaryDirectory() as tmp:
            a = {"lan": "vh", "listeners": ",".join("%d:%s:%s:%d" % ((n,) + x) for n, x in enumerate(socks, 1))}
            for name, doc in zip(("ruleset", "host", "sysctl", "fwstate"), docs):
                a[name + "-file"] = os.path.join(tmp, name)
                with open(a[name + "-file"], "w") as f:
                    json.dump(doc, f)
            with open(os.path.join(tmp, "report"), "w") as f:
                f.write(fw.report_tsv(fw.build_report(a, rich=False)))
            with open(os.path.join(tmp, "listeners"), "w") as f:
                f.writelines("%s\t%s\t%d\tprog\t9\n" % (l4, addr.strip("[]"), p) for l4, addr, p in socks)
            p = bash(SOURCE + "source %s; %s D=%s; declare -a todo=(); declare -A ids=() keep=() who=(); %s" % (
                os.path.join(ROOT, "lib", "features.sh"), FixGuards.RUN + self.ROUTES, fw_q(tmp), self.BODY))
        self.assertEqual((p.returncode, p.stderr), (0, ""), p.stdout)
        out, says = {}, {}
        for line in p.stdout.splitlines():
            word, _s, rest = line.partition(" ")
            if word == "SAYS":
                addr, e, v, can, how = (rest + " ").split(" ", 4)
                says[(addr, e)] = (v, can == "yes", how.strip())
            elif word == "FIX":
                at = rest
            elif word == "AFTER":
                out.update({(at, e): "blocked" for e in re.findall(r"[0-9]+/(?:tcp|udp)", rest)})
            m = re.search(r"left to manual steps: (.*?)\. The fix cannot", line)
            for part in re.split(r"; (?=[0-9]+/(?:tcp|udp) \()", m.group(1)) if m else ():
                e, _s, why = part.partition(" ")
                out[(at, e)] = why.strip("()")
            m = re.search(r"Already closed: ([^.]*)\.", line)
            out.update({(at, e): "closed" for e in (m.group(1).split(", ") if m else ())})
            m = re.search(r"Already open only to single devices you allowed or this PC's own containers: ([^.]*)\.", line)
            out.update({(at, e): "limited" for e in (m.group(1).split(", ") if m else ())})
        self.assertEqual(sorted(says), sorted(out), p.stdout)
        return {k: v[:2] + (out[k], v[2]) for k, v in says.items()}

    def expected(self, wide, overlay, addr, port, l4):
        """(verdict, _fwr_blockable, what the fix does with it)."""
        # The container network is in the trusted zone, and only this PC's
        # own containers are on it: nothing to block.
        trusted = "podman" in overlay and addr != "::"
        if wide and port > 1024:
            return "open", True, "blocked"
        if (port, l4) == (5353, "udp") and addr != "198.18.0.1":
            # The mdns service of zone public: multicast only, "maybe".
            return "open" if trusted else "unknown", False, "the check cannot tell for sure how other devices reach it"
        return ("limited", False, "limited") if trusted else ("closed", False, "closed")

    def test_every_port_gets_the_fix_it_should(self):
        bad, seen = [], 0
        with ThreadPoolExecutor(4) as pool:
            every = pool.map(lambda x: self.offers(os.path.join(FIXTURES, x[0]), x[2]), self.SETUPS)
            for (name, wide, overlay), offers in zip(self.SETUPS, every):
                for (addr, e), got in sorted(offers.items()):
                    port, l4 = e.split("/")
                    want = self.expected(wide, overlay, addr, int(port), l4)
                    seen += 1
                    if got[:3] != want or ("maybe" in got[3]) != ("cannot tell" in want[2]):
                        bad.append("%s: %s on %s: %s (%s), should be %s" % (
                            " + ".join((name,) + overlay), e, addr, got[:3], got[3], want))
        self.assertGreater(seen, 1800)
        self.assertEqual(bad, [], "%d of %d:\n%s" % (len(bad), seen, "\n".join(bad)))


class ForwardedPorts(unittest.TestCase):
    """A port a container publishes: root's (netavark's dnat of it) or a
    rootless one's (a program of the account forwards it), from the real
    helper on a synthetic ruleset through both checks that may list it."""

    CID = "0123456789abcdef" * 4

    def run_checks(self, listeners, body, zone_lets_in=False, media=0, dev=0, user=None, rules=None, skip=""):
        """user: what the desktop user's "podman ps" says (rootless: then
        root's says nothing, and no packet is forwarded)."""
        if rules is None:
            rules = [[t.M(t.P("tcp", "dport"), 8096), t.ACCEPT]] if zone_lets_in else []
        doc = t.input_chain(rules) if user is not None else t.ruleset([
            t.dnat_chain([t.M(t.FIB_TYPE, "local"), {"jump": {"target": "NETAVARK-HOSTPORT-DNAT"}}]),
            ("NETAVARK-HOSTPORT-DNAT", None, [[t.M(t.P("tcp", "dport"), 8096), t.to("10.88.0.2", 8096)]]),
            ("in", ("filter", "input", 0, "drop"), rules)], table="netavark")
        d = tempfile.mkdtemp()
        try:
            for name, data in (("rs", doc), ("host", t.HOST), ("sysctl", t.RLN0)):
                with open(os.path.join(d, name), "w") as f:
                    json.dump(data, f)
            # Nothing of the PC's own is asked: root's Podman is a stand-in,
            # and what may change something, or ask for a password, fails.
            os.mkdir(os.path.join(d, "bin"))
            podman = "#!/bin/bash\n[ \"$1\" = ps ] || exit 1\n" + (
                "printf 'jellyfin\\t0.0.0.0:8096->8096/tcp\\n'\n" if user is None else "")
            # (getent: no account of the machine the test runs on is in
            # any group, docker's above all.)
            for name in ("podman", "docker", "systemctl", "sudo", "pkexec", "run0", "su", "runuser", "firewall-cmd",
                         "busctl", "nft", "getent"):
                with open(os.path.join(d, "bin", name), "w") as f:
                    f.write(podman if name == "podman" else "#!/bin/bash\nexit 2\n" if name == "getent"
                            else "#!/bin/bash\necho \"%s was run\" >&2; exit 1\n" % name)
                os.chmod(os.path.join(d, "bin", name), 0o755)
            script = SOURCE + """
for f in features wizard runner; do source "$1/lib/$f.sh"; done; source "$1/checks/devgaming.sh"
set -u
D=$2 CID=$3 USE_MEDIA=$5 USE_DEV=$6 UI_MODE=none USE_SHARING=0 MEDIA_UNASKED=0 DESKTOP_USER="${7:+gamer}" RUN_LOG=/dev/null FINDINGS_FILE=""
CTR_USER=$7; _user_out() { [[ "$*" == *"podman ps"* ]] && printf '%b' "$CTR_USER"; }
[[ -z "$8" ]] || SKIP_CHECKS=("$8")
_listeners() { printf '%b' "$LISTENERS"; }
LISTENERS=$4
_lan_ifaces() { echo eth0; }
_fwr_run() { python3 -I "$ROOT/lib/fwreach.py" report --listeners "$1" --lan "$2" --ruleset-file "$D/rs" --host-file "$D/host" --sysctl-file "$D/sysctl" | sed 's/^S\tfirewalld\t.*/S\tfirewalld\trunning\t2.5.2\tnftables\tpublic/'; }
ROOT=$1
_media_servers() { printf 'jellyfin\tthe container jellyfin\tctr cid:%s cport:%s:8096/tcp\n' "$CID" "$CID"; }
_proc_what() { :; }; _proc_exe() { printf '%s' "$2"; }; _stale_port_entries() { :; }
# The listeners' process IDs are made up: never this machine's own process 1.
_proc_prog() { return 1; }; _proc_ruid() { :; }; _daemon_is() { return 2; }
_have() { [[ "$1" == podman || "$1" == ss ]]; }; _unit_active() { return 1; }; _unit_state() { echo missing; }
_ctr_fixable() { echo "not by the tool" >&2; return 1; }
print_status() { :; }; ui_msg() { :; }; ui_item() { printf '%s' "$1"; }
show() { local i; for i in "${!F_TITLE[@]}"; do printf 'TITLE %s\nDETAIL %s\nMANUAL %s\nAFTER %s\nFIX %s\nKEY %s\n' "${F_TITLE[i]}" "${F_DETAIL[i]}" "${F_MANUAL[i]}" "${F_AFTER[i]:-}" "${F_FIX[i]:-}" "${F_KEYX[i]:-}"; done
         printf 'NOTE %s\n' "${CHECK_NOTE[@]}"; }
""" + body
            p = subprocess.run(["bash", "-c", script, "bash", ROOT, d, self.CID, listeners, str(media), str(dev),
                                user or "", skip],
                               capture_output=True, text=True, timeout=60,
                               env={"PATH": os.path.join(d, "bin") + ":" + os.environ.get("PATH", "/usr/bin:/bin"),
                                    "LC_ALL": "C"})
            return p.stdout, p.stderr
        finally:
            shutil.rmtree(d)

    CONMON = "tcp\\t0.0.0.0\\t8096\\tconmon\\t1\\n"
    SENT = ("forwarded to a container or another device at 10.88.0.2 (port 8096/tcp), so the port rules for "
            "this PC do not decide who reaches it")

    LISTEN = "CURRENT_CHECK=check_listening_services; check_listening_services; show"
    CTRS = "CURRENT_CHECK=check_containers; check_containers; show"

    def test_podman_media_server(self):
        # conmon holds the published port. No Docker, not used for
        # development: the containers check is not run, so the port is
        # listed here, with where it goes; never as blocked.
        out, err = self.run_checks(self.CONMON, self.LISTEN)
        self.assertEqual(err, "")
        self.assertIn("TITLE 1 service(s) can be reached from your network", out)
        self.assertIn("- 8096/tcp  conmon (pid 1) for container jellyfin  on 0.0.0.0 - Jellyfin media server in a "
                      "container: may be reachable: "
                      + self.SENT + "\n", out)
        self.assertIn('choose "Media server" in the setup', out)
        self.assertIn("FIX \nKEY 8096/tcp", out)
        self.assertNotIn("Listening but blocked", out)
        self.assertNotIn("see the containers check", out)
        self.assertNotIn("TITLE", self.run_checks(self.CONMON, self.CTRS)[0])
        # With the media use it is expected, as a server without a container.
        out, err = self.run_checks(self.CONMON, self.LISTEN, media=1)
        self.assertEqual(err, "")
        self.assertIn("Expected: 8096/tcp Jellyfin media server in a container (may be reachable: " + self.SENT + ")", out)
        self.assertNotIn("TITLE", out)
        self.assertNotIn("blocked", out)

    def test_one_problem_when_the_containers_check_lists_it(self):
        for media in (0, 1):
            out, err = self.run_checks(self.CONMON, self.LISTEN, media=media, dev=1)
            self.assertEqual(err, "")
            self.assertIn("Expected: 8096/tcp Container port (see the containers check) - Jellyfin media server "
                          "(may be reachable: " + self.SENT + ")", out)
            self.assertNotIn("blocked", out)
            self.assertNotIn("TITLE", out)
        out, err = self.run_checks(self.CONMON, self.CTRS, dev=1)
        self.assertEqual(err, "")
        self.assertIn("TITLE 1 container(s) are reachable from your network", out)
        self.assertIn("- podman (root) jellyfin: 0.0.0.0:8096", out)
        # Left out with --skip, or published on one address only: that check
        # does not list it, so it is a problem here.
        out, err = self.run_checks(self.CONMON, self.LISTEN, dev=1, skip="check_containers")
        self.assertEqual(err, "")
        self.assertIn("- 8096/tcp  conmon (pid 1) for container jellyfin  on 0.0.0.0", out)
        out, err = self.run_checks(self.CONMON.replace("0.0.0.0", "192.168.1.10"), self.LISTEN, dev=1)
        self.assertEqual(err, "")
        self.assertIn("- 8096/tcp  conmon (pid 1) for container jellyfin  on 192.168.1.10 - Jellyfin media server in a "
                      "container: may be reachable", out)

    USER = "jellyfin\\t0.0.0.0:8096->8096/tcp, 192.168.1.10:9000-9002->80-82/tcp\\ndb\\t0.0.0.0:5432->5432/tcp\\n"
    ROOTLESS = "tcp\\t0.0.0.0\\t8096\\trootlessport\\t1\\n"
    LET = [[t.M(t.P("tcp", "dport"), {"range": [1025, 65535]}), t.ACCEPT]]

    def test_rootless_media_server(self):
        # Its port comes in as any program's does: open, a problem the port
        # fix can block, in the name of the container.
        out, err = self.run_checks(self.ROOTLESS, self.LISTEN, user=self.USER, rules=self.LET)
        self.assertEqual(err, "")
        self.assertIn("TITLE 1 service(s) can be reached from your network", out)
        self.assertIn("- 8096/tcp  rootlessport (pid 1) for gamer's container jellyfin  on 0.0.0.0 - Jellyfin media "
                      "server in a container: from any address (", out)
        self.assertIn('choose "Media server" in the setup', out)
        self.assertRegex(out, r"FIX fix_close_ports 8096/tcp.*jellyfin")
        self.assertIn("KEY 8096/tcp rootlessport", out)
        self.assertNotIn("see the containers check", out)
        # With the media use: expected, and no word of a check not run.
        out, err = self.run_checks(self.ROOTLESS, self.LISTEN, user=self.USER, rules=self.LET, media=1)
        self.assertEqual(err, "")
        self.assertIn("NOTE Expected: 8096/tcp Jellyfin media server in a container\n", out)
        self.assertNotIn("TITLE", out)

    def test_rootless_is_always_a_listening_service(self):
        # With development use or without, and whether or not the containers
        # check runs: the same problem, with the same fix.
        for dev, skip in ((0, ""), (1, ""), (1, "check_containers")):
            for spec, name in ((self.ROOTLESS, "gamer's container jellyfin"),
                               (self.ROOTLESS.replace("0.0.0.0", "192.168.1.10").replace("8096", "9001"), "gamer's container jellyfin"),
                               (self.ROOTLESS.replace("8096", "7000"), "a container")):
                out, err = self.run_checks(spec, self.LISTEN, user=self.USER, rules=self.LET, dev=dev, skip=skip)
                self.assertEqual(err, "")
                self.assertIn("TITLE 1 service(s) can be reached from your network", out)
                self.assertIn("rootlessport (pid 1) for " + name + "  on ", out)
                self.assertIn("FIX fix_close_ports", out)
        out, err = self.run_checks(self.ROOTLESS, self.LISTEN, user=self.USER, rules=self.LET, dev=1, media=1)
        self.assertEqual(err, "")
        self.assertIn("NOTE Expected: 8096/tcp Jellyfin media server in a container\n", out)
        self.assertNotIn("TITLE", out)

    def test_the_containers_check_only_names_rootless_ones(self):
        out, err = self.run_checks(self.ROOTLESS, self.CTRS, user=self.USER, rules=self.LET, dev=1)
        self.assertEqual(err, "")
        self.assertNotIn("TITLE", out)
        note = "NOTE Rootless containers of gamer that publish ports: jellyfin: 0.0.0.0:8096; db: 0.0.0.0:5432. "
        self.assertIn(note + 'Whether other devices reach them is said under "Services reachable from the network" (each port other '
                      "devices can reach is listed there, with its fix).", out)
        self.assertNotIn("earlier version", out)
        # That check left out: no word that it lists them.
        out, _e = self.run_checks(self.ROOTLESS, self.CTRS, user=self.USER, rules=self.LET, dev=1, skip="check_listening_services")
        self.assertIn("(that check did not run this time)", out)
        # Marked Expected in 1.6, which listed no containers in the mark.
        old = "KEPT[$'check_containers\\t# rootless container(s) are reachable from your network']=x; "
        out, err = self.run_checks(self.ROOTLESS, old + self.CTRS, user=self.USER, rules=self.LET, dev=1)
        self.assertEqual(err, "")
        self.assertIn("You marked the reachable rootless containers as Expected in an earlier version.", out)

    def test_rootless_blocked_or_limited(self):
        for dev in (0, 1):
            out, err = self.run_checks(self.ROOTLESS.replace("8096", "5432"), self.LISTEN, user=self.USER, rules=[],
                                       dev=dev)
            self.assertEqual(err, "")
            self.assertIn("NOTE Listening but blocked by the firewall: 5432/tcp  rootlessport for gamer's container db\n",
                          out)
            self.assertNotIn("TITLE", out)
        one = [[t.M(t.P("ip", "saddr"), "192.168.1.20"), t.ACCEPT]]
        out, err = self.run_checks(self.ROOTLESS.replace("8096", "5432").replace("rootlessport", "pasta"), self.LISTEN,
                                   user=self.USER, rules=one)
        self.assertEqual(err, "")
        self.assertIn("Limited by your firewall rules: 5432/tcp pasta for gamer's container db only from 192.168.1.20/32",
                      out)
        self.assertNotIn("TITLE", out)

    def test_container_of_a_port(self):
        ps = ("a\\t0.0.0.0:8000-8010->80-90/tcp, 0.0.0.0:8000->1/udp\\nb\\t:::9000->90/tcp\\nc\\t127.0.0.1:7000->7/tcp, "
              "[::1]:7001->7/tcp\\nd\\t10.0.0.5:6000->6/tcp\\ne\\t5000->5/tcp\\nf\\t4000/tcp\\n")
        body = """_ctr_ps_load
for x in "8005 tcp" "8001 udp" "8000 udp" "9000 tcp" "7000 tcp any" "7001 tcp any" "6000 tcp" "6000 tcp any" "5000 tcp" "4000 tcp"; do
    printf '%s=' "$x"; _ctr_of_port $x | tr '\t' ' ' || true; echo; done"""
        out, err = self.run_checks("", body, user=ps)
        self.assertEqual(err, "")
        self.assertEqual(out.splitlines(), ["8005 tcp=rootless a", "8001 udp=", "8000 udp=rootless a", "9000 tcp=rootless b",
                                            "7000 tcp any=", "7001 tcp any=", "6000 tcp=", "6000 tcp any=rootless d",
                                            "5000 tcp=rootless e", "4000 tcp="])

    def test_port_no_container_check_lists(self):
        # Another program holds the port that is forwarded: a problem of
        # its own, with manual steps only, that can be marked Expected.
        out, err = self.run_checks(self.CONMON.replace("conmon", "node"),
                                   self.LISTEN)
        self.assertEqual(err, "")
        self.assertIn("- 8096/tcp  node (pid 1)  on 0.0.0.0: may be reachable: " + self.SENT + "\n", out)
        self.assertIn("8096/tcp: this PC passes these connections on to a container or", out)
        self.assertIn("publish the container's port on\n127.0.0.1 only", out)
        self.assertIn("AFTER only reachable from this PC, or not forwarded any more (manual)", out)
        self.assertIn("FIX \nKEY 8096/tcp", out)       # no fix; its Expected key
        self.assertNotIn("Listening but blocked", out)

    def test_ipv4_forwarded_ipv6_let_in_here(self):
        out, err = self.run_checks(self.CONMON.replace("conmon", "node").replace("0.0.0.0", "*"),
                                   self.LISTEN, zone_lets_in=True)
        self.assertEqual(err, "")
        self.assertIn("on *: from any address (table inet netavark, a rule there); may also be reachable: " + self.SENT, out)
        self.assertIn("FIX \n", out)                   # the block would not stop the forwarded part

    def test_fix_leaves_it_to_manual_steps(self):
        out, err = self.run_checks(self.CONMON.replace("conmon", "node"), """
expected_pick() { local -n _r=$1; _r=(8096/tcp); }
apply_change() { echo APPLIED; }
print_status() { echo "STATUS $*"; }
fix_close_ports "8096/tcp|node (pid 1)|8096/tcp node|1"; echo "rc $?" """)
        self.assertEqual(err, "")
        self.assertIn("left to manual steps: 8096/tcp (it may be reachable: " + self.SENT, out)
        self.assertNotIn("Already closed", out)
        self.assertNotIn("APPLIED", out)
        self.assertIn("rc 1", out)

    def test_verify(self):
        # A recorded firewalld with a container's port forwarded beside it.
        rs = ruleset_doc("Z1")
        rs["nftables"] += t.ruleset([t.dnat_chain([t.M(t.P("tcp", "dport"), 8096), t.to("10.88.0.2", 8096)])],
                                    table="netavark")["nftables"][1:]
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "rs"), "w") as f:
                json.dump(rs, f)
            a = dict(args("Z1", "1:tcp:0.0.0.0:8096"), **{"ruleset-file": os.path.join(d, "rs")})
            doc = fw.build_report(a, rich=False)
        b4 = json.loads(json.dumps(fw.report_json(doc)))
        self.assertEqual(b4["listeners"][0]["verdict"], "unknown")
        # Unchanged is unchanged; no longer forwarded is a change.
        self.assertEqual(fw.verify_check(b4, doc, []), (0, []))
        gone = fw.build_report(args("Z1", "1:tcp:0.0.0.0:8096"), rich=False)
        self.assertEqual(fw.verify_check(b4, gone, [])[0], 4)
        # A block of it can never be said to have worked.
        code, lines = fw.verify_check(b4, doc, [(8096, "tcp")])
        self.assertEqual(code, 5)
        self.assertIn("8096/tcp: cannot tell whether it is closed (it is forwarded to 10.88.0.2)", lines)
        # Opening its port in a zone (the media server ticked) is no doubt.
        _c, lines = fw.verify_check(b4, doc, [], zone=("public", [], [("port", "8096/tcp")]))
        self.assertFalse([x for x in lines if "cannot tell" in x], lines)

    def test_reachable_for_other_checks(self):
        out, _e = self.run_checks(self.CONMON, "_reachable tcp 0.0.0.0 8096 && echo YES; _reachable tcp 0.0.0.0 22 || echo NO")
        self.assertEqual(out.split(), ["YES", "NO"])


class Fixgen(unittest.TestCase):
    """tests/fw/fixgen.sh (what the harness's PLAN runs) on a fixture's
    report: keepers and forwarded ports of the ports to close."""

    def plan(self, case, spec, closed, refused=None, **kw):
        d = tempfile.mkdtemp()
        try:
            rep = os.path.join(d, "report.tsv")
            with open(rep, "w") as f:
                f.write(fw.report_tsv(fw.build_report(args(case, spec, **kw), rich=False)))
            p = subprocess.run(["bash", os.path.join(HERE, "fixgen.sh"), "block", "--listeners", spec,
                                "--lan", "vh", "--closed", closed, "--tmp", d, "--script", os.path.join(d, "fix"),
                                "--undo", os.path.join(d, "undo"), "--report", rep],
                               capture_output=True, text=True, timeout=60)
            if refused is not None:
                self.assertEqual(p.returncode, 2, p.stdout)
                return self.assertIn(refused, p.stderr)
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(os.path.join(d, "fix")) as f:
                fix = f.read()
            with open(os.path.join(d, "undo")) as f:
                undo = f.read()
            return p.stdout.splitlines(), fix, undo
        finally:
            shutil.rmtree(d)

    def test_keeper(self):
        out, fix, undo = self.plan("B14", "1:tcp:*:2222", "2222/tcp")
        self.assertEqual(out, ['rule\trule priority="-2" family="ipv4" source address="198.18.0.2" port port="2222" '
                               'protocol="tcp" accept', 'rule\trule priority="-1" port port="2222" protocol="tcp" reject'])
        # As _run_change and _undo_record write them.
        self.assertTrue(fix.startswith("set -euo pipefail\numask 022\n_fix_note="))
        self.assertTrue(undo.startswith("#!/usr/bin/env bash\n# TITLE: block 2222/tcp\ntrap "))
        self.assertIn("\nset -uo pipefail\n", undo)

    def test_forwarded_port(self):
        out, fix, _u = self.plan("B6", "1:tcp:*:22", "22/tcp")
        self.assertEqual(out, ['rule\trule port port="22" protocol="tcp" reject', "known-dnat\t22/tcp<8080"])
        self.assertIn("--known-dnat 22/tcp\\<8080", fix)

    def test_a_port_the_tool_does_not_offer_is_refused(self):
        # A harness case can only block what the tool would block.
        self.plan("F1", "1:tcp:*:22", "22/tcp", refused="does not offer to block 22/tcp: Not blocked, left to manual steps: 22/tcp (reached through")
        self.plan("P4", "1:tcp:*:22", "22/tcp", refused="does not offer to block 22/tcp: Already open only to single devices")
        self.plan("Z1", "1:tcp:*:22,2:udp:*:5353", "22/tcp,5353/udp", refused="does not offer to block 5353/udp: ")

    def test_two_ports_nobody_kept(self):
        out, _f, _u = self.plan("Z2", SPEC, "2222/tcp,40000/udp")
        self.assertEqual(out, ['rule\trule port port="2222" protocol="tcp" reject',
                               'rule\trule port port="40000" protocol="udp" reject'])


def fw_q(s):
    """bash printf %q of s, as _q writes it into the scripts."""
    return subprocess.run(["bash", "-c", 'printf %q "$1"', "bash", s], capture_output=True, text=True).stdout


if __name__ == "__main__":
    unittest.main(verbosity=1)
