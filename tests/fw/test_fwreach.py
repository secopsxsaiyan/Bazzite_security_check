#!/usr/bin/python3 -I
"""Unit tests for lib/fwreach.py (plan phase 2). stdlib unittest, no root.

    python3 -I tests/fw/test_fwreach.py        (make test-fw-unit)

1. Fixture replay: every case the CI harness recorded (tests/fw/fixtures/
   <leg>/<ID>/, from the fw-harness job's fw-fixtures-<leg> artifact) is
   evaluated offline; every TCP/UDP probe must agree with what was
   observed (accept vs not-accept) and every VERDICT line must match. The
   comparison is tests/fw/replay.py, which the harness also runs on fresh
   fixtures.
2. Synthetic rulesets: bounds, malformed input, things the evaluator
   cannot evaluate (always "unknown", never "closed"), rate limits,
   families, concatenations, interface wildcards, 127.x listeners, the time
   budget and the TSV output.

Refreshing the fixtures (no root, no namespaces, nothing run):
    gh run download RUN -n fw-fixtures-f45 -D SCRATCH/f45
    gh run download RUN -n fw-fixtures-f43 -D SCRATCH/f43
then copy into tests/fw/fixtures/<leg>/<ID>/ only what the replay reads:
case.json, observed.json, setup.log and, there and in each step<N>/,
ruleset.json.gz, fwstate.json.gz, host.json, sysctl.json (plus the legs'
results.tsv and versions.txt). Every case file needs its f45 fixture, every
V1 case its f43 one (test_every_case_has_a_fixture), except the cases in
AWAITING_FIXTURE: added or changed after the last refresh, run by the CI
harness (which judges their probes and verdicts on the spot) and recorded by
the next refresh, which must take them off that list; until then the fixture
of a changed case is that of its earlier version. Any other fixture whose case.json
lines are not those of its current case file fails too
(test_fixtures_match_the_case_files): change a case, refresh its fixture.
"""

import gzip
import importlib.util
import io
import itertools
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout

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
replay = _load("fwreplay", os.path.join(HERE, "replay.py"))

# Per-fixture time limit. The plan's target on the runner is 200 ms; this
# hard limit is looser so a slow shared runner does not flake.
FIXTURE_LIMIT = 2.0

# Case files newer than the recorded fixtures (see the module docstring).
AWAITING_FIXTURE = {"F5", "F6"}


# --- fixture replay ----------------------------------------------------------

def fixture_cases():
    out = []
    if not os.path.isdir(FIXTURES):
        return out
    for leg in sorted(os.listdir(FIXTURES)):
        base = os.path.join(FIXTURES, leg)
        if not os.path.isdir(base):
            continue
        for cid in sorted(os.listdir(base)):
            d = os.path.join(base, cid)
            if os.path.isfile(os.path.join(d, "case.json")):
                out.append((leg, cid, d))
    return out


class FixtureReplay(unittest.TestCase):
    def test_fixtures_present(self):
        legs = {leg for leg, _c, _d in fixture_cases()}
        self.assertIn("f45", legs)
        self.assertIn("f43", legs)
        self.assertGreaterEqual(len(fixture_cases()), 60)

    @staticmethod
    def case_lines(cid):
        return _load("fwcheck", os.path.join(HERE, "check.py")).parse_case(os.path.join(HERE, "cases", cid + ".case"))["lines"]

    @staticmethod
    def recorded_lines(d):
        return replay.load_json(os.path.join(d, "case.json")).get("lines")

    def test_every_case_has_a_fixture(self):
        # Every case file is recorded in f45, and every V1 case in f43 too,
        # so the offline replay covers what the harness runs.
        have = {(leg, cid) for leg, cid, _d in fixture_cases()}
        cases = os.path.join(HERE, "cases")
        for name in sorted(os.listdir(cases)):
            if not name.endswith(".case"):
                continue
            cid = name[:-5]
            with open(os.path.join(cases, name), encoding="utf-8") as f:
                v1 = any(ln.strip() == "V1" for ln in f)
            with self.subTest(case=cid):
                if cid in AWAITING_FIXTURE:
                    # Judged by the harness on each leg it runs in until then.
                    for leg in ("f45", "f43"):
                        if (leg, cid) in have:
                            self.assertNotEqual(self.recorded_lines(os.path.join(FIXTURES, leg, cid)), self.case_lines(cid),
                                                "%s is recorded now: take it off AWAITING_FIXTURE" % cid)
                    continue
                self.assertIn(("f45", cid), have)
                if v1:
                    self.assertIn(("f43", cid), have)

    def test_fixtures_match_the_case_files(self):
        # A fixture records one version of its case file: when the case
        # changes (a port, an expectation), the fixture must be refreshed,
        # or the offline replay checks what the case no longer says.
        for leg, cid, d in fixture_cases():
            with self.subTest(case="%s/%s" % (leg, cid)):
                self.assertTrue(os.path.isfile(os.path.join(HERE, "cases", cid + ".case")),
                                "%s/%s: no case file for this fixture" % (leg, cid))
                if cid in AWAITING_FIXTURE:
                    continue
                self.assertEqual(self.recorded_lines(d), self.case_lines(cid), "%s/%s: the fixture was recorded from another version of "
                                 "%s.case: refresh it (see the module docstring)" % (leg, cid, cid))

    def test_a_closed_port_is_probed_in_both_families(self):
        # A "closed" or "limited" for a listener on every address says of
        # IPv4 and of IPv6 that strangers do not get in: real packets to that
        # very port must have shown both. (With a device let in by its MAC
        # there is no stranger: both client addresses have that MAC.)
        check = _load("fwcheck", os.path.join(HERE, "check.py"))
        cases = os.path.join(HERE, "cases")
        seen = 0
        for name in sorted(x for x in os.listdir(cases) if x.endswith(".case")):
            c = check.parse_case(os.path.join(cases, name))
            step, pending, shut, in_by_mac = 0, False, set(), set()
            mac = any(x in " ".join(c["lines"]) for x in ("$CLIENT_MAC", replay.CLIENT_MAC))
            for line in c["lines"]:         # the steps as parse_case counts them
                kw = line.split(" ", 1)[0]
                if kw == "HELD" or kw == "PROBE" and not pending:
                    step += 1
                if kw not in check.META:
                    pending = kw == "PROBE"
                p = replay.parse_probe(line)
                if p and check.expectation(line).split(":")[0] in ("REJECT", "DROP", "NOTACCEPT"):
                    shut.add((step, p["l4"], p["port"], p["fam"]))
                elif p and mac:
                    in_by_mac.add((step, p["l4"], p["port"], p["fam"]))
            for L in fw.parse_listeners(",".join(c["listen"])):
                for v in c["verdict"]:
                    if L.addr == "*" and v["text"].split()[:2] in ([L.id, "closed"], [L.id, "limited"]):
                        seen += 1
                        with self.subTest(case=c["id"], step=v["step"], port="%d/%s" % (L.port, L.proto)):
                            ok = shut | (in_by_mac if v["text"].split()[1] == "limited" else set())
                            self.assertEqual([f for f in (4, 6) if (v["step"], L.proto, L.port, f) not in ok], [],
                                             "the families with no probe that finds it closed")
        self.assertGreater(seen, 40)

    def test_awaiting_cases_exist(self):
        for cid in AWAITING_FIXTURE:
            self.assertTrue(os.path.isfile(os.path.join(HERE, "cases", cid + ".case")), cid)

    def test_every_case_agrees(self):
        total = {"probes": 0, "decided": 0, "verdicts": 0, "labels": 0}
        slow = (0.0, "")
        for leg, cid, d in fixture_cases():
            with self.subTest(case="%s/%s" % (leg, cid)):
                problems, st = replay.replay(fw, d, time.perf_counter)
                self.assertEqual(problems, [])
                key = "%s/%s" % (leg, cid)
                self.assertLessEqual(st["probes"] - st["decided"], replay.MAY_BE_UNDECIDED.get(cid, 0),
                                     "%s: probes the evaluator left undecided" % key)
                for k in total:
                    total[k] += st[k]
                if st["slowest"] > slow[0]:
                    slow = (st["slowest"], "%s/%s" % (leg, cid))
                self.assertLess(st["slowest"], FIXTURE_LIMIT)
        sys.stderr.write("\n  fixtures: %d probes judged (%d decided), %d verdicts, %d labels; "
                         "slowest step %.0f ms (%s)\n"
                         % (total["probes"], total["decided"], total["verdicts"], total["labels"],
                            slow[0] * 1000, slow[1]))
        self.assertGreater(total["probes"], 450)
        self.assertGreaterEqual(total["decided"], total["probes"] - sum(replay.MAY_BE_UNDECIDED.values()))
        self.assertGreater(total["verdicts"], 150)
        self.assertGreaterEqual(total["labels"], 30)

    def test_g4_ipv4_is_unknown(self):
        d = os.path.join(FIXTURES, "f45", "G4")
        rs, host = replay.load_step(fw, d)
        res = fw.report(rs, host, fw.parse_listeners("1:tcp:*:2222,2:tcp:0.0.0.0:2222"), ["vh"])
        self.assertEqual([r["verdict"] for _L, r in res], ["open", "unknown"])

    def test_mask_reopens_port(self):
        # Z1: public has ssh; masking its ssh rule leaves 22 closed.
        d = os.path.join(FIXTURES, "f45", "Z1")
        rs, host = replay.load_step(fw, d)
        L = fw.parse_listeners("1:tcp:*:22")
        r = fw.report(rs, host, L, ["vh"])[0][1]
        self.assertEqual(r["verdict"], "open")
        refs = {tuple(x) for b in r["ways"] for x in b.trail if "_allow" in x[2]}
        self.assertTrue(refs)
        rs2, _h = replay.load_step(fw, d, mask=list(refs))
        self.assertEqual(fw.report(rs2, host, L, ["vh"])[0][1]["verdict"], "closed")

    def test_replay_catches_an_undecided_probe(self):
        # The harness differential judges with the same function: a probe
        # left undecided is a problem, but for the cases that allow it.
        d = os.path.join(FIXTURES, "f45", "G4")
        self.assertEqual(replay.replay(fw, d)[0], [])
        orig = replay.MAY_BE_UNDECIDED
        replay.MAY_BE_UNDECIDED = {}
        try:
            self.assertEqual(replay.replay(fw, d)[0], ["2 probe(s) the evaluator left undecided (0 allowed)"])
        finally:
            replay.MAY_BE_UNDECIDED = orig

    def test_replay_catches_a_wrong_verdict(self):
        # The comparison itself must be able to fail.
        d = os.path.join(FIXTURES, "f45", "Z1")
        with tempfile.TemporaryDirectory() as t:
            for f in os.listdir(d):
                p = os.path.join(d, f)
                if os.path.isfile(p):
                    with open(p, "rb") as a, open(os.path.join(t, f), "wb") as b:
                        b.write(a.read())
            case = replay.load_json(os.path.join(t, "case.json"))
            case["verdict"] = [{"step": 1, "text": "1 closed"}]
            obs = replay.load_json(os.path.join(t, "observed.json"))
            obs["steps"][0]["probes"][0]["results"][0]["class"] = "REJECT"
            for name, doc in (("case.json", case), ("observed.json", obs)):
                with open(os.path.join(t, name), "w", encoding="utf-8") as f:
                    json.dump(doc, f)
            problems, _st = replay.replay(fw, t)
            self.assertEqual(len(problems), 2, problems)


# --- synthetic rulesets ------------------------------------------------------

HOST = [
    {"ifname": "lo", "addr_info": [
        {"family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host"},
        {"family": "inet6", "local": "::1", "prefixlen": 128, "scope": "host"}]},
    {"ifname": "eth0", "addr_info": [
        {"family": "inet", "local": "192.168.1.10", "prefixlen": 24, "scope": "global"},
        {"family": "inet6", "local": "fd00::10", "prefixlen": 64, "scope": "global"},
        {"family": "inet6", "local": "fe80::10", "prefixlen": 64, "scope": "link"}]},
    {"ifname": "wl0", "addr_info": [
        {"family": "inet", "local": "10.0.0.10", "prefixlen": 24, "scope": "global"}]},
]
RLN0 = {"all.route_localnet": "0", "eth0.route_localnet": "0", "wl0.route_localnet": "0"}


def M(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}


def P(proto, field):
    return {"payload": {"protocol": proto, "field": field}}


def META(key):
    return {"meta": {"key": key}}


ACCEPT = {"accept": None}
DROP = {"drop": None}
REJECT = {"reject": None}
DPORT22 = M(P("tcp", "dport"), 22)


def ruleset(chains, sets=(), family="inet", table="t"):
    """nft -j document. chains: [(name, base or None, [expr list, ...])];
    base: (type, hook, prio, policy)."""
    out = [{"metainfo": {"json_schema_version": 1}},
           {"table": {"family": family, "name": table, "handle": 1}}]
    for s in sets:
        d = {"family": family, "table": table, "handle": 2}
        d.update(s)
        out.append({"set": d})
    h = 10
    for name, base, _rules in chains:
        c = {"family": family, "table": table, "name": name, "handle": h}
        if base:
            c.update({"type": base[0], "hook": base[1], "prio": base[2], "policy": base[3]})
        out.append({"chain": c})
        h += 1
    for name, _base, rules in chains:
        for expr in rules:
            out.append({"rule": {"family": family, "table": table, "chain": name,
                                 "handle": h, "expr": expr}})
            h += 1
    return {"nftables": out}


def input_chain(rules, policy="drop", prio=0, extra=()):
    return ruleset([("in", ("filter", "input", prio, policy), rules)] + list(extra))


def verdicts(doc, spec="1:tcp:*:22", lan=("eth0",), sysctl=RLN0, **kw):
    rs = fw.load_ruleset(doc)
    host = fw.Host.from_json(HOST, sysctl)
    return [r for _L, r in fw.report(rs, host, fw.parse_listeners(spec), list(lan), **kw)]


def verdict(doc, spec="1:tcp:*:22", **kw):
    return verdicts(doc, spec, **kw)[0]["verdict"]


def packet(doc, fam, saddr, daddr, dport=22, l4="tcp", sport=40000, iif="eth0", mac=None):
    ev = fw.Evaluator(fw.load_ruleset(doc), fw.Host.from_json(HOST, RLN0))
    return {(o, c) for o, _d, _p, c in ev.packet(fam, iif, saddr, daddr, l4, dport, sport, mac)}


class Basics(unittest.TestCase):
    def test_accept_all_is_open(self):
        self.assertEqual(verdict(input_chain([], policy="accept")), "open")

    def test_policy_drop_is_closed(self):
        self.assertEqual(verdict(input_chain([])), "closed")

    def test_port_rule(self):
        doc = input_chain([[DPORT22, ACCEPT]])
        self.assertEqual(verdict(doc), "open")
        self.assertEqual(verdict(doc, "1:tcp:*:23"), "closed")
        self.assertEqual(verdict(doc, "1:udp:*:22"), "closed")

    def test_drop_in_any_base_chain_wins(self):
        doc = ruleset([("a", ("filter", "input", 0, "accept"), [[ACCEPT]]),
                       ("b", ("filter", "input", 10, "accept"), [[DPORT22, DROP]])])
        self.assertEqual(verdict(doc), "closed")
        self.assertEqual(verdict(doc, "1:tcp:*:23"), "open")

    def test_single_source_is_limited(self):
        doc = input_chain([[M(P("ip", "saddr"), "192.168.1.5"), ACCEPT]])
        self.assertEqual(verdict(doc), "limited")
        doc = input_chain([[M(P("ip", "saddr"), {"prefix": {"addr": "192.168.1.0", "len": 24}}), ACCEPT]])
        self.assertEqual(verdict(doc), "open")

    def test_ipv6_single_source_is_limited_and_a_64_is_open(self):
        doc = input_chain([[M(P("ip6", "saddr"), "fd00::5"), ACCEPT]])
        self.assertEqual(verdict(doc, "1:tcp:[::]:22"), "limited")
        doc = input_chain([[M(P("ip6", "saddr"), {"prefix": {"addr": "fd00::5", "len": 128}}), ACCEPT]])
        self.assertEqual(verdict(doc, "1:tcp:[::]:22"), "limited")
        doc = input_chain([[M(P("ip6", "saddr"), {"prefix": {"addr": "fd00::", "len": 64}}), ACCEPT]])
        self.assertEqual(verdict(doc, "1:tcp:[::]:22"), "open")

    def test_mac_source_is_limited(self):
        doc = input_chain([[M(P("ether", "saddr"), "02:00:00:00:00:01"), ACCEPT]])
        self.assertEqual(verdict(doc), "limited")

    def test_mac_range_is_open(self):
        # Only a single MAC is a single device; a range of them is not.
        doc = input_chain([[M(P("ether", "saddr"), {"range": ["02:00:00:00:00:01", "02:00:00:00:00:02"]}), ACCEPT]])
        self.assertEqual(verdict(doc), "open")
        sets = [{"name": "macs", "type": "ether_addr", "flags": ["interval"],
                 "elem": ["02:00:00:00:00:01", {"range": ["02:00:00:00:00:10", "02:00:00:00:00:20"]}]}]
        doc = ruleset([("in", ("filter", "input", 0, "drop"), [[M(P("ether", "saddr"), "@macs"), ACCEPT]])], sets)
        self.assertEqual(verdict(doc), "open")
        sets[0]["elem"] = ["02:00:00:00:00:01", "02:00:00:00:00:05"]
        doc = ruleset([("in", ("filter", "input", 0, "drop"), [[M(P("ether", "saddr"), "@macs"), ACCEPT]])], sets)
        self.assertEqual(verdict(doc), "limited")

    def test_ipset_of_single_hosts_is_limited(self):
        sets = [{"name": "few", "type": "ipv4_addr", "flags": ["interval"],
                 "elem": ["192.168.1.5", "192.168.1.6", {"prefix": {"addr": "192.168.1.9", "len": 32}}]}]
        doc = ruleset([("in", ("filter", "input", 0, "drop"), [[M(P("ip", "saddr"), "@few"), ACCEPT]])], sets)
        self.assertEqual(verdict(doc), "limited")

    def test_jump_and_return(self):
        doc = ruleset([("in", ("filter", "input", 0, "drop"), [[{"jump": {"target": "sub"}}], [DPORT22, ACCEPT]]),
                       ("sub", None, [[M(P("tcp", "dport"), 23), DROP], [{"return": None}], [ACCEPT]])])
        self.assertEqual(verdict(doc), "open")
        self.assertEqual(verdict(doc, "1:tcp:*:23"), "closed")
        self.assertEqual(verdict(doc, "1:tcp:*:24"), "closed")

    def test_goto_does_not_come_back(self):
        doc = ruleset([("in", ("filter", "input", 0, "accept"), [[{"goto": {"target": "sub"}}], [DROP]]),
                       ("sub", None, [[M(P("tcp", "dport"), 23), DROP]])])
        self.assertEqual(verdict(doc), "open")

    def test_dnat_way(self):
        nat = ("pre", ("nat", "prerouting", -100, "accept"),
               [[M(P("tcp", "dport"), 8080), {"dnat": {"addr": "192.168.1.10", "port": 22, "family": "ip"}}]])
        doc = ruleset([nat, ("in", ("filter", "input", 0, "drop"),
                             [[M({"ct": {"key": "status"}}, "dnat", "in"), ACCEPT]])])
        self.assertEqual(verdict(doc, "1:tcp:0.0.0.0:22"), "open")
        self.assertEqual(verdict(doc, "1:tcp::::22"), "closed")
        away = ("pre", ("nat", "prerouting", -100, "accept"),
                [[DPORT22, {"dnat": {"addr": "172.17.0.2", "port": 22, "family": "ip"}}]])
        doc = ruleset([away, ("in", ("filter", "input", 0, "accept"), [])])
        self.assertEqual(verdict(doc, "1:tcp:0.0.0.0:22"), "unknown")       # sent on (class Forwarded)

    def test_unreadable_nat_target_is_unknown(self):
        nat = ("pre", ("nat", "prerouting", -100, "accept"),
               [[M(P("tcp", "dport"), 8080), {"dnat": {"addr": {"map": {}}, "port": {"map": {}}}}]])
        doc = ruleset([nat, ("in", ("filter", "input", 0, "drop"),
                             [[M({"ct": {"key": "status"}}, "dnat", "in"), ACCEPT]])])
        self.assertEqual(verdict(doc), "unknown")

    # Input that lets in only packets forwarded from another port: one sent
    # to 22 itself is dropped, so only a walk of the forwarded port sees 22.
    FWD_ONLY = ("in", ("filter", "input", 0, "drop"),
                [[M({"ct": {"key": "proto-dst", "dir": "original"}}, 22), DROP],
                 [M({"ct": {"key": "status"}}, "dnat", "in"), ACCEPT]])

    def fwd(self, *chains):
        return ruleset(list(chains) + [self.FWD_ONLY])

    def test_forward_with_dport_is_walked(self):
        doc = self.fwd(("pre", ("nat", "prerouting", -100, "accept"),
                        [[M(P("tcp", "dport"), 8080), {"redirect": {"port": 22}}]]))
        self.assertEqual(verdict(doc), "open")
        self.assertEqual(verdict(doc, "1:udp:*:22"), "closed")

    def test_jump_dispatched_redirect_is_unknown(self):
        # The dport is matched in the chain that jumps; the redirect has none.
        doc = self.fwd(("pre", ("nat", "prerouting", -100, "accept"),
                        [[M(P("tcp", "dport"), 8080), {"jump": {"target": "fw"}}]]),
                       ("fw", None, [[{"redirect": {"port": 22}}]]))
        self.assertIn(("accept", True), packet(doc, 4, "192.168.1.5", "192.168.1.10", dport=8080))
        self.assertEqual(verdict(doc), "unknown")

    def test_redirect_without_dport_is_unknown(self):
        doc = self.fwd(("pre", ("nat", "prerouting", -100, "accept"),
                        [[M(META("iifname"), "eth0"), {"redirect": {"port": 22}}]]))
        self.assertEqual(verdict(doc), "unknown")

    def test_dport_not_equal_is_unknown(self):
        doc = self.fwd(("pre", ("nat", "prerouting", -100, "accept"),
                        [[M(P("tcp", "dport"), 22, "!="), {"redirect": {"port": 22}}]]))
        self.assertIn(("accept", True), packet(doc, 4, "192.168.1.5", "192.168.1.10", dport=9999))
        self.assertEqual(verdict(doc), "unknown")

    def test_dport_in_a_concat_is_unknown(self):
        sets = [{"name": "fw", "type": ["inet_proto", "inet_service"],
                 "elem": [{"concat": ["tcp", 8080]}]}]
        doc = ruleset([("pre", ("nat", "prerouting", -100, "accept"),
                        [[M({"concat": [META("l4proto"), P("th", "dport")]}, "@fw"),
                          {"redirect": {"port": 22}}]]), self.FWD_ONLY], sets)
        self.assertEqual(verdict(doc), "unknown")

    def test_concat_map_dnat_is_unknown(self):
        # tcp dport { 8080, 9090 } dnat ip to ip daddr . tcp dport map
        #     { 192.168.1.10 . 8080 : 192.168.1.10 . 22 }: no "port" key.
        dn = {"dnat": {"family": "ip", "addr": {"map": {
            "key": {"concat": [P("ip", "daddr"), P("tcp", "dport")]},
            "data": {"set": [[{"concat": ["192.168.1.10", 8080]}, {"concat": ["192.168.1.10", 22]}]]}}}}}
        doc = self.fwd(("pre", ("nat", "prerouting", -100, "accept"),
                        [[M(P("tcp", "dport"), {"set": [8080, 9090]}), dn]]))
        self.assertEqual(verdict(doc), "unknown")
        doc = self.fwd(("pre", ("nat", "prerouting", -100, "accept"), [[dn]]))
        self.assertEqual(verdict(doc), "unknown")
        # A map of plain addresses keeps the port.
        plain = {"dnat": {"family": "ip", "addr": {"map": {
            "key": P("tcp", "dport"), "data": {"set": [[8080, "172.17.0.2"]]}}}}}
        doc = self.fwd(("pre", ("nat", "prerouting", -100, "accept"),
                        [[M(P("tcp", "dport"), 8080), plain]]))
        self.assertEqual(verdict(doc), "closed")

    def test_other_nat_rules_stay_decided(self):
        pre = ("pre", ("nat", "prerouting", -100, "accept"),
               [[M(P("udp", "dport"), 53), {"redirect": {"port": 22}}],              # another l4
                [{"dnat": {"addr": "172.17.0.2", "port": 22, "family": "ip"}}],      # another host
                [M(META("iifname"), "eth0"), {"redirect": {"port": 2222}}],          # another port
                [{"redirect": None}]])                                                # the port kept
        res = verdicts(self.fwd(pre))[0]
        self.assertEqual((res["verdict"], res["local"], res["unsure"]), ("unknown", "closed", []))
        self.assertTrue(res["forwards"])                                              # to that host
        pre[2][1].insert(0, M(P("tcp", "dport"), 80))
        self.assertEqual(verdict(self.fwd(pre)), "closed")
        out = ("out", ("nat", "output", -100, "accept"), [[{"redirect": {"port": 22}}]])
        self.assertEqual(verdict(self.fwd(out)), "closed")


class Malformed(unittest.TestCase):
    def test_not_a_ruleset(self):
        for doc in ({}, [], {"nftables": {}}, "x", None, {"nftables": "x"}):
            with self.assertRaises(fw.BadInput):
                fw.load_ruleset(doc)

    def test_truncated_and_bad_json(self):
        for data in (b'{"nftables": [', b"\xff\xfe", b"", b"[" * 100000):
            with self.assertRaises(fw.BadInput):
                fw.parse_json_bytes(data)

    def test_wrong_types_are_unknown_not_closed(self):
        bad_exprs = ["x", [1], [{"match": "x"}, ACCEPT], [{"match": {"left": 1, "right": []}}, ACCEPT],
                     [M(P("ip", "saddr"), {"prefix": {"addr": "x", "len": "y"}}), ACCEPT],
                     [M(P("tcp", "dport"), {"range": [1]}), ACCEPT], [{"jump": {"target": 5}}],
                     [{"jump": {"target": "nonexistent"}}], [{"a": 1, "b": 2}]]
        for e in bad_exprs:
            with self.subTest(expr=e):
                doc = input_chain([e])
                self.assertEqual(verdict(doc), "unknown")

    def test_malformed_entries_make_closed_unknown(self):
        doc = input_chain([])
        doc["nftables"].append({"chain": ["not", "a", "dict"]})
        self.assertEqual(verdict(doc), "unknown")
        doc = input_chain([])
        doc["nftables"].append({"chain": {"family": "inet", "table": "t", "name": "x",
                                          "hook": "input", "prio": "high"}})
        self.assertEqual(verdict(doc), "unknown")

    def test_too_big(self):
        with self.assertRaises(fw.BadInput):
            fw.parse_json_bytes(b" " * (16 * 1024 * 1024 + 1))
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "big.json.gz")
            with gzip.open(p, "wb") as f:
                f.write(b" " * (16 * 1024 * 1024 + 1))
            with self.assertRaises(fw.BadInput):
                fw.read_capped(p)

    def test_too_many_rules(self):
        doc = input_chain([[ACCEPT]] * 100001)
        with self.assertRaises(fw.BadInput):
            fw.load_ruleset(doc)
        fw.load_ruleset(input_chain([[ACCEPT]] * 1000))

    def test_too_many_set_elements(self):
        sets = [{"name": "big", "type": "ipv4_addr", "elem": ["10.0.0.1"] * 2000000}]
        with self.assertRaises(fw.BadInput):
            fw.load_ruleset(ruleset([("in", ("filter", "input", 0, "drop"), [])], sets))

    def test_bad_listener_specs(self):
        for spec in ("x:tcp:*:22", "1:sctp:*:22", "1:tcp:*:0", "1:tcp:*:65536", "1:tcp:1.2.3.4;rm:22",
                     "1:tcp:*:22\n2:tcp:*:23", "1:tcp:zz::zz:22", ",".join(["1:tcp:*:22"] * 513),
                     "1:tcp:fe80::g:22", "1:tcp:localhost:22", "1:tcp:abc.example:22"):
            with self.subTest(spec=spec[:40]):
                with self.assertRaises(ValueError):
                    fw.parse_listeners(spec)
        self.assertEqual(len(fw.parse_listeners("1:tcp:fe80::1%eth0:22,2:udp::::53,3:tcp:0.0.0.0:80")), 3)
        for spec in ("1:tcp:[1.2.3.4]:22", "1:tcp:[::]%a]:22", "1:tcp:[fe80::1%a]%b:22", "1:tcp:[*]:22",
                     "1:tcp:::22", "1:tcp:*:22\n", "1:tcp:[::]:22\n"):
            with self.subTest(spec=spec):
                with self.assertRaises(ValueError):
                    fw.parse_listeners(spec)

    def test_listener_addresses(self):
        # The port is split off at the last ":"; IPv6 may be bracketed.
        for item, addr, fams, bind, scope in (
                ("1:tcp:[::]:22", "::", (6,), None, None),
                ("1:tcp:::1:22", "::1", (6,), 1, None),
                ("1:tcp:[::1]:22", "::1", (6,), 1, None),
                ("1:tcp:fe80::1%eth0:22", "fe80::1%eth0", (6,), 0xfe800000000000000000000000000001, "eth0"),
                ("1:tcp:[fe80::1%eth0]:22", "fe80::1%eth0", (6,), 0xfe800000000000000000000000000001, "eth0"),
                ("1:tcp:[fe80::1]%eth0:22", "fe80::1%eth0", (6,), 0xfe800000000000000000000000000001, "eth0"),
                ("1:tcp:*:22", "*", (4, 6), None, None),
                ("1:tcp:0.0.0.0:22", "0.0.0.0", (4,), None, None),
                ("1:tcp:192.168.1.5:22", "192.168.1.5", (4,), 0xc0a80105, None),
                ("1:tcp:[::ffff:192.168.1.5]:22", "::ffff:192.168.1.5", (4,), 0xc0a80105, None)):
            with self.subTest(item=item):
                L = fw.parse_listeners(item)[0]
                self.assertEqual((L.addr, L.port, L.fams, L.bind, L.scope), (addr, 22, fams, bind, scope))
        # "::" written unbracketed: "1:tcp:" "::" ":22".
        self.assertEqual(fw.parse_listeners("1:tcp::::22")[0].addr, "::")

    def test_bad_listener_is_only_that_listener(self):
        bad = []
        got = fw.parse_listeners("1:tcp:[::]:22,2:tcp:::22,3:udp:zz::1:53,5:sctp:*:9,4:tcp:*:80", bad)
        self.assertEqual([L.id for L in got], ["1", "4"])
        self.assertEqual([(B.id, B.proto, B.port, B.fams) for B, _why in bad],
                         [("2", "tcp", 22, (4, 6)), ("3", "udp", 53, (4, 6)), ("5", "", 9, (4, 6))])
        # An item without an ID is not a listener at all: usage.
        with self.assertRaises(ValueError):
            fw.parse_listeners("1:tcp:*:22,x:tcp:*:9", [])
        doc = fw.build_report({"listeners": "1:tcp:[::]:22,2:tcp:::22,3:tcp:0.0.0.0:22", "lan": "eth0",
                               "ruleset-file": self.tmp_json(input_chain([[DPORT22, ACCEPT]])),
                               "host-file": self.tmp_json(HOST), "sysctl-file": self.tmp_json(RLN0)}, rich=False)
        tsv = fw.report_tsv(doc)
        self.assertIn("L\t1\topen\t0\n", tsv)
        self.assertIn("L\t2\tunknown\t0\n", tsv)
        self.assertIn("L\t3\topen\t0\n", tsv)
        self.assertIn("N\tlistener 2: not evaluated: bad address", tsv)

    def tmp_json(self, doc):
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        self.addCleanup(os.unlink, f.name)
        json.dump(doc, f)
        f.close()
        return f.name


class Unknowns(unittest.TestCase):
    def test_jump_cycle(self):
        doc = ruleset([("in", ("filter", "input", 0, "drop"), [[{"jump": {"target": "a"}}]]),
                       ("a", None, [[{"jump": {"target": "b"}}]]),
                       ("b", None, [[{"jump": {"target": "a"}}]])])
        self.assertEqual(verdict(doc), "unknown")

    def test_jump_depth(self):
        def chain_of(n):
            chains = [("in", ("filter", "input", 0, "drop"), [[{"jump": {"target": "c0"}}]])]
            for i in range(n):
                chains.append(("c%d" % i, None, [[{"jump": {"target": "c%d" % (i + 1)}}]]))
            chains.append(("c%d" % n, None, [[ACCEPT]]))
            return ruleset(chains)
        self.assertEqual(verdict(chain_of(63)), "open")
        self.assertEqual(verdict(chain_of(65)), "unknown")

    def test_unknown_expressions(self):
        cases = {
            "queue": [[{"queue": {"num": 0}}]],
            "osf": [[M({"osf": {"key": "name"}}, "Linux"), ACCEPT]],
            "socket": [[M({"socket": {"key": "transparent"}}, 1), ACCEPT]],
            "ct mark": [[M({"ct": {"key": "mark"}}, 1), ACCEPT]],
            "meta mark from ct": [[{"mangle": {"key": {"meta": {"key": "mark"}}, "value": {"ct": {"key": "mark"}}}}],
                                  [M(META("mark"), 1), ACCEPT]],
            "xt match": [[DPORT22, {"xt": {"type": "match", "name": "time"}}, ACCEPT]],
            "xt target": [[DPORT22, {"xt": {"type": "target", "name": "LOG"}}], [DPORT22, ACCEPT]],
            "unknown statement": [[{"frobnicate": {}}, ACCEPT]],
        }
        for name, rules in cases.items():
            with self.subTest(expr=name):
                self.assertEqual(verdict(input_chain(rules)), "unknown")

    def test_unknown_before_a_deny_is_not_open_or_closed(self):
        doc = input_chain([[M({"osf": {"key": "name"}}, "Linux"), DROP]], policy="accept")
        self.assertEqual(verdict(doc), "unknown")

    def test_certain_wide_accept_beats_unknown(self):
        doc = ruleset([("in", ("filter", "input", 0, "accept"), [])])
        doc4 = ruleset([("x", ("filter", "input", 0, "accept"),
                         [[DPORT22, {"xt": {"type": "match", "name": "time"}}, DROP]])], family="ip")
        doc["nftables"] += doc4["nftables"][1:]
        self.assertEqual(verdict(doc), "open")                       # IPv6 is open
        self.assertEqual(verdict(doc, "1:tcp:0.0.0.0:22"), "unknown")

    def test_branch_bound(self):
        rules = [[M({"osf": {"key": "name"}}, "x%d" % i), {"counter": None}] for i in range(14)]
        rules.append([ACCEPT])
        r = verdicts(input_chain(rules))[0]
        self.assertEqual(r["verdict"], "unknown")
        self.assertIn("branches", r["reason"])

    def test_time_budget(self):
        ticks = iter(range(0, 10 ** 6, 7))
        clock = lambda: float(next(ticks))  # noqa: E731
        doc = input_chain([[M(P("tcp", "dport"), p), ACCEPT] for p in range(1000, 1010)] + [[ACCEPT]])
        r = verdicts(doc, "1:tcp:*:22,2:tcp:*:23", clock=clock)
        self.assertEqual([x["verdict"] for x in r], ["unknown", "unknown"])
        self.assertIn("time", r[0]["reason"])


class Semantics(unittest.TestCase):
    def test_limited_reject_is_not_a_block(self):
        doc = input_chain([[DPORT22, {"limit": {"rate": 2, "per": "minute"}}, REJECT], [DPORT22, ACCEPT]])
        r = verdicts(doc)[0]
        self.assertEqual((r["verdict"], r["ratelimited"]), ("open", False))
        self.assertEqual(packet(doc, 4, "192.168.1.5", "192.168.1.10"), {("accept", True), ("deny", True)})

    def test_limited_accept_is_open_and_ratelimited(self):
        doc = input_chain([[DPORT22, {"limit": {"rate": 1, "burst": 3, "per": "second"}}, ACCEPT]])
        r = verdicts(doc)[0]
        self.assertEqual((r["verdict"], r["ratelimited"]), ("open", True))

    def test_not_equal_is_per_family(self):
        doc = input_chain([[M(P("ip", "saddr"), {"prefix": {"addr": "10.0.0.0", "len": 8}}, "!="), DPORT22, REJECT],
                           [ACCEPT]])
        self.assertEqual(packet(doc, 6, "fd00::5", "fd00::10"), {("accept", True)})
        self.assertEqual(packet(doc, 4, "192.168.1.5", "192.168.1.10"), {("deny", True)})
        self.assertEqual(packet(doc, 4, "10.1.2.3", "192.168.1.10"), {("accept", True)})
        self.assertEqual(verdict(doc, "1:tcp:0.0.0.0:22"), "open")     # all of 10/8
        doc = input_chain([[M(P("ip", "saddr"), "10.0.0.5", "!="), DPORT22, REJECT], [ACCEPT]])
        self.assertEqual(verdict(doc, "1:tcp:0.0.0.0:22"), "limited")  # only 10.0.0.5
        self.assertEqual(verdict(doc, "1:tcp:*:22"), "open")           # IPv6 untouched

    def test_concat_sets(self):
        sets = [{"name": "si", "type": ["ipv4_addr", "ifname"], "flags": ["interval"],
                 "elem": [{"concat": ["192.168.1.5", "eth0"]}, {"concat": [{"prefix": {"addr": "10.0.0.0", "len": 8}}, "wl0"]}]}]
        rule = [M({"concat": [P("ip", "saddr"), META("iifname")]}, "@si"), ACCEPT]
        doc = ruleset([("in", ("filter", "input", 0, "drop"), [rule])], sets)
        self.assertEqual(verdict(doc, lan=("eth0",)), "limited")
        self.assertEqual(verdict(doc, lan=("wl0",)), "open")
        self.assertEqual(verdict(doc, lan=("eth1",)), "closed")
        anon = {"set": [{"concat": ["192.168.1.5", 22]}]}
        doc = input_chain([[M({"concat": [P("ip", "saddr"), P("tcp", "dport")]}, anon), ACCEPT]])
        self.assertEqual(verdict(doc), "limited")
        self.assertEqual(verdict(doc, "1:tcp:*:23"), "closed")
        two = {"set": [{"concat": ["192.168.1.5", 53]}]}
        doc = input_chain([[M({"concat": [P("ip", "saddr"), P("tcp", "sport")]}, two), ACCEPT]])
        self.assertEqual(verdict(doc), "unknown")

    def test_interface_wildcard(self):
        doc = input_chain([[M(META("iifname"), "eth*"), ACCEPT]])
        self.assertEqual(verdict(doc), "open")
        self.assertEqual(verdict(doc, lan=("wl0",)), "closed")
        doc = input_chain([[M(META("iifname"), "eth\\*"), ACCEPT]])
        self.assertEqual(verdict(doc), "closed")

    def test_source_port(self):
        doc = input_chain([[M(P("udp", "sport"), 53), ACCEPT]])
        self.assertEqual(verdict(doc, "1:udp:*:40000"), "open")
        self.assertEqual(verdict(doc, "1:tcp:*:40000"), "closed")

    def test_loopback_listener_and_route_localnet(self):
        doc = input_chain([], policy="accept")
        spec = "1:tcp:127.0.0.1:22"
        self.assertEqual(verdict(doc, spec, sysctl=RLN0), "closed")
        self.assertEqual(verdict(doc, spec, sysctl=dict(RLN0, **{"eth0.route_localnet": "1"})), "open")
        self.assertEqual(verdict(doc, spec, sysctl=dict(RLN0, **{"all.route_localnet": "1"})), "open")
        self.assertEqual(verdict(doc, spec, sysctl={}), "unknown")
        self.assertEqual(verdict(doc, "1:tcp:::1:22", sysctl=RLN0), "closed")

    def test_link_local_listener_needs_its_interface(self):
        doc = input_chain([], policy="accept")
        self.assertEqual(verdict(doc, "1:udp:fe80::10%eth0:546"), "open")
        self.assertEqual(verdict(doc, "1:udp:fe80::10%eth0:546", lan=("wl0",)), "closed")
        self.assertEqual(verdict(doc, "1:udp:fd00::99:546"), "closed")   # not a local address

    def test_rpfilter_fib_is_taken_as_routable(self):
        rp = ("pre", ("filter", "prerouting", -300, "accept"),
              [[M(META("nfproto"), "ipv6"), M({"fib": {"result": "oif", "flags": ["saddr", "iif"]}}, False), DROP]])
        doc = ruleset([rp, ("in", ("filter", "input", 0, "accept"), [])])
        self.assertEqual(verdict(doc), "open")


class Order(unittest.TestCase):
    """Hook order, nat on the input hook, no LAN interface, packet types,
    reject with tcp reset."""

    FWD_ONLY = Basics.FWD_ONLY

    def test_input_hook_redirect_is_unknown(self):
        # The kernel refuses dnat/redirect on the input hook; should nft -j
        # list one anyway, the listener is never said to be closed.
        for prio in (-100, 0, 100):
            doc = ruleset([("innat", ("nat", "input", prio, "accept"),
                            [[M(P("tcp", "dport"), 9090), {"redirect": {"port": 22}}]]), self.FWD_ONLY])
            self.assertEqual(verdict(doc), "unknown", prio)
        # One to another port (or the port kept) changes nothing.
        doc = ruleset([("innat", ("nat", "input", 0, "accept"),
                        [[M(P("tcp", "dport"), 9090), {"redirect": {"port": 2222}}], [{"snat": {"addr": "1.2.3.4"}}]]),
                       self.FWD_ONLY])
        self.assertEqual(verdict(doc), "closed")

    def test_nat_prerouting_runs_at_minus_100(self):
        # firewalld's nat chain says -90; the nat core runs it at -100, so a
        # filter chain at -95 sees the packet after the redirect.
        nat = ("nat_pre", ("nat", "prerouting", -90, "accept"),
               [[M(P("tcp", "dport"), 8080), {"redirect": {"port": 2222}}]])
        flt = ("f_pre", ("filter", "prerouting", -95, "accept"), [[M(P("tcp", "dport"), 2222), DROP]])
        inp = ("in", ("filter", "input", 10, "drop"), [[M({"ct": {"key": "status"}}, "dnat", "in"), ACCEPT]])
        self.assertEqual(verdict(ruleset([nat, inp]), "1:tcp:*:2222"), "open")
        self.assertEqual(verdict(ruleset([nat, flt, inp]), "1:tcp:*:2222"), "closed")
        # A filter chain before -100 sees the original port.
        flt8080 = ("f_pre", ("filter", "prerouting", -150, "accept"), [[M(P("tcp", "dport"), 2222), DROP]])
        self.assertEqual(verdict(ruleset([nat, flt8080, inp]), "1:tcp:*:2222"), "open")
        flt8080 = ("f_pre", ("filter", "prerouting", -150, "accept"), [[M(P("tcp", "dport"), 8080), DROP]])
        self.assertEqual(verdict(ruleset([nat, flt8080, inp]), "1:tcp:*:2222"), "closed")

    def test_same_priority_as_nat_is_unknown_when_order_matters(self):
        nat = ("nat_pre", ("nat", "prerouting", -90, "accept"),
               [[M(P("tcp", "dport"), 8080), {"redirect": {"port": 2222}}]])
        inp = ("in", ("filter", "input", 10, "drop"), [[M({"ct": {"key": "status"}}, "dnat", "in"), ACCEPT]])
        flt = ("f_pre", ("filter", "prerouting", -100, "accept"), [[M(P("tcp", "dport"), 2222), DROP]])
        res = verdicts(ruleset([nat, flt, inp]), "1:tcp:*:2222")[0]
        self.assertEqual(res["verdict"], "unknown")
        self.assertIn("same priority", res["reason"])
        self.assertEqual({u[0][2] for u in res["unsure"]}, {"nat_pre", "f_pre"})
        # Where the order changes nothing, the verdict stands.
        flt = ("f_pre", ("filter", "prerouting", -100, "accept"), [[M(P("tcp", "dport"), 9999), DROP]])
        self.assertEqual(verdict(ruleset([nat, flt, inp]), "1:tcp:*:2222"), "open")

    def test_nat_below_conntrack_priority_still_knows_ct(self):
        # A nat chain registered at -300 runs at -100, after conntrack.
        nat = ("nat_pre", ("nat", "prerouting", -300, "accept"),
               [[M({"ct": {"key": "state"}}, "new", "in"), M(P("tcp", "dport"), 8080), {"redirect": {"port": 2222}}]])
        inp = ("in", ("filter", "input", 10, "drop"), [[M({"ct": {"key": "status"}}, "dnat", "in"), ACCEPT]])
        self.assertEqual(verdict(ruleset([nat, inp]), "1:tcp:*:2222"), "open")

    def test_no_lan_interface_is_unknown(self):
        doc = input_chain([])
        res = verdicts(doc, lan=())[0]
        self.assertEqual(res["verdict"], "unknown")
        self.assertIn("no LAN interface", res["reason"])
        d = os.path.join(FIXTURES, "f45", "Z1")
        files = {"ruleset-file": os.path.join(d, "ruleset.json.gz"), "host-file": os.path.join(d, "host.json"),
                 "sysctl-file": os.path.join(d, "sysctl.json")}
        got = {}
        for lan in ("", "lo", "bad;name", "lo,bad;name", "vh"):
            args = dict(files, listeners="1:tcp:*:22,2:tcp:*:2222", lan=lan)
            doc = fw.build_report(args, collector=fw.Collector(run=lambda argv, cap, t: ("missing", b"", "")),
                                  rich=False)
            got[lan] = [r["verdict"] for _L, r, _w, _k, _d in doc["listeners"]]
        self.assertEqual(got["vh"], ["open", "closed"])
        for lan in ("", "lo", "bad;name", "lo,bad;name"):
            self.assertEqual(got[lan], ["unknown", "unknown"], lan)

    def test_link_local_only_interface_is_walked(self):
        host = [{"ifname": "eth0", "addr_info": [
            {"family": "inet6", "local": "fe80::10", "prefixlen": 64, "scope": "link"}]}]
        rs = fw.load_ruleset(input_chain([[DPORT22, ACCEPT]]))
        res = fw.report(rs, fw.Host.from_json(host, {}), fw.parse_listeners("1:tcp:[::]:22"), ["eth0"])
        self.assertEqual(res[0][1]["verdict"], "open")

    def test_pkttype_is_never_certain_for_udp(self):
        bcast_drop = input_chain([[M(META("pkttype"), "broadcast"), DROP], [ACCEPT]])
        self.assertEqual(verdict(bcast_drop, "1:udp:*:5353"), "open")      # unicast certainly gets in
        host_only = input_chain([[M(META("pkttype"), "host", "!="), ACCEPT], [DROP]])
        self.assertEqual(verdict(host_only, "1:tcp:*:22"), "closed")
        self.assertEqual(verdict(host_only, "1:udp:*:5353"), "unknown")    # broadcast may get in
        self.assertEqual(verdict(input_chain([[M(META("pkttype"), "host"), ACCEPT]]), "1:udp:*:53"), "open")

    def test_tcp_reset_reject_lets_udp_go_on(self):
        for fam in ("inet", "ip", "ip6"):
            doc = ruleset([("in", ("filter", "input", 0, "accept"), [[{"reject": {"type": "tcp reset"}}]])],
                          family=fam)
            spec = "1:udp:*:53" if fam == "inet" else ("1:udp:0.0.0.0:53" if fam == "ip" else "1:udp::::53")
            self.assertEqual(verdict(doc, spec), "open", fam)
            spec = spec.replace("udp", "tcp")
            self.assertEqual(verdict(doc, spec), "closed", fam)


class Output(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(fw.clean("a\tb\nc\r\x01\u00e9 ok"), "a?b?c??? ok")
        self.assertEqual(len(fw.clean("x" * 1000)), 300)

    def run_cli(self, *args):
        # PATH is an empty folder: without --ruleset-file the helper collects
        # live, and here it must find no nft, ip or busctl to run.
        with tempfile.TemporaryDirectory() as empty:
            p = subprocess.run([sys.executable, "-I", LIB, "report"] + list(args),
                               capture_output=True, text=True, timeout=60,
                               env={"PATH": empty, "LC_ALL": "C"})
        return p.returncode, p.stdout, p.stderr

    def test_cli_report_tsv(self):
        d = os.path.join(FIXTURES, "f45", "Z1")
        rc, out, _err = self.run_cli("--listeners", "1:tcp:*:22,2:tcp:*:2222", "--lan", "vh",
                                     "--ruleset-file", os.path.join(d, "ruleset.json.gz"),
                                     "--host-file", os.path.join(d, "host.json"),
                                     "--sysctl-file", os.path.join(d, "sysctl.json"))
        self.assertEqual(rc, 0)
        lines = out.splitlines()
        self.assertEqual(lines[0].split("\t")[:3], ["S", "engine", "nft"])
        self.assertIn("L\t1\topen\t0", lines)
        self.assertIn("L\t2\tclosed\t0", lines)

    def test_cli_report_json(self):
        d = os.path.join(FIXTURES, "f45", "S5c")
        rc, out, _err = self.run_cli("--listeners", "1:tcp:*:2222", "--lan", "vh", "--format", "json",
                                     "--ruleset-file", os.path.join(d, "ruleset.json.gz"),
                                     "--host-file", os.path.join(d, "host.json"),
                                     "--sysctl-file", os.path.join(d, "sysctl.json"))
        self.assertEqual(rc, 0)
        doc = json.loads(out)
        L = doc["listeners"][0]
        self.assertEqual(L["verdict"], "limited")
        self.assertTrue(all(w["mac"] == "02:b5:c0:00:00:02" for w in L["ways"]))
        self.assertTrue(all(w["rules"] and w["rules"][-1][0] == "inet" for w in L["ways"]))

    def test_cli_bad_input_is_unavailable_and_unknown(self):
        with tempfile.TemporaryDirectory() as t:
            rs = os.path.join(t, "rs.json")
            with open(rs, "w") as f:
                f.write('{"nftables": [ {"table": ')
            host = os.path.join(t, "host.json")
            with open(host, "w") as f:
                json.dump(HOST, f)
            rc, out, _err = self.run_cli("--listeners", "1:tcp:*:22", "--lan", "eth0",
                                         "--ruleset-file", rs, "--host-file", host)
        self.assertEqual(rc, 0)
        lines = out.splitlines()
        self.assertEqual(lines[0].split("\t")[:3], ["S", "engine", "unavailable"])
        self.assertIn("L\t1\tunknown\t0", lines)

    def test_cli_no_ruleset_file(self):
        rc, out, _err = self.run_cli("--listeners", "1:tcp:*:22", "--lan", "eth0")
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("S\tengine\tunavailable\t"))
        self.assertIn("L\t1\tunknown\t0", out.splitlines())

    def test_cli_usage_errors(self):
        self.assertEqual(self.run_cli("--listeners", "bad", "--lan", "eth0")[0], 2)
        self.assertEqual(self.run_cli("--lan", "eth0")[0], 2)
        self.assertEqual(self.run_cli("--listeners", "1:tcp:*:22", "--lan", "eth0", "--format", "xml")[0], 2)

    def test_report_never_raises(self):
        class Boom(object):
            chains = property(lambda self: 1 / 0)
        res = fw.report(Boom(), fw.Host.from_json(HOST, RLN0), fw.parse_listeners("1:tcp:*:22"), ["eth0"])
        self.assertEqual(res[0][1]["verdict"], "unknown")

    def test_main_prints_engine_line_first(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = fw.cmd_report({"listeners": "1:tcp:*:22", "lan": "eth0"},
                               collector=fw.Collector(run=lambda argv, cap, t: ("missing", b"", "")))
        self.assertEqual(rc, 0)
        self.assertTrue(buf.getvalue().startswith("S\tengine\t"))


class EdgesOfThePacket(unittest.TestCase):
    """Multicast and broadcast destinations, dormant tables, ingress chains,
    iif/oif, the address a redirect picks, and a LAN with no address read."""

    MDNS = input_chain([[M(P("ip", "daddr"), "224.0.0.251"), M(P("udp", "dport"), 5353), ACCEPT],
                        [M(P("ip6", "daddr"), "ff02::fb"), M(P("udp", "dport"), 5353), ACCEPT]])

    def test_multicast_rule_is_never_closed_for_udp(self):
        # firewalld's mdns service: only multicast datagrams are accepted.
        self.assertEqual(verdict(self.MDNS, "1:udp:*:5353"), "unknown")
        self.assertEqual(verdict(self.MDNS, "1:udp:0.0.0.0:5353"), "unknown")
        self.assertEqual(verdict(self.MDNS, "1:udp:[::]:5353"), "unknown")
        # A TCP socket gets no multicast, and a socket bound to one unicast
        # address none either.
        self.assertEqual(verdict(self.MDNS, "1:tcp:*:5353"), "closed")
        self.assertEqual(verdict(self.MDNS, "1:udp:192.168.1.10:5353"), "closed")
        # Unicast is still walked for certain.
        self.assertEqual(packet(self.MDNS, 4, "192.168.1.5", "192.168.1.10", 5353, "udp"), {("deny", True)})

    def test_broadcast_rules_are_never_closed_for_udp(self):
        host = [dict(HOST[1], addr_info=[dict(HOST[1]["addr_info"][0], broadcast="192.168.1.255")]
                     + HOST[1]["addr_info"][1:])]
        for dst in ("255.255.255.255", "192.168.1.255", "224.0.0.0/4"):
            doc = input_chain([[M(P("ip", "daddr"), dst), M(P("udp", "dport"), 1900), ACCEPT]])
            rs = fw.load_ruleset(doc)
            res = fw.report(rs, fw.Host.from_json(host, RLN0), fw.parse_listeners("1:udp:*:1900"), ["eth0"])
            self.assertEqual(res[0][1]["verdict"], "unknown", dst)
        for t in ("broadcast", "multicast"):
            doc = input_chain([[{"match": {"op": "==", "left": {"fib": {"result": "type", "flags": ["daddr"]}},
                                           "right": t}}, ACCEPT]])
            self.assertEqual(verdict(doc, "1:udp:*:1900"), "unknown", t)
            self.assertEqual(verdict(doc, "1:tcp:*:1900"), "closed", t)

    def test_udp_bound_to_a_multicast_address(self):
        self.assertEqual(verdict(self.MDNS, "1:udp:224.0.0.251:5353"), "unknown")
        self.assertEqual(verdict(input_chain([[DROP]]), "1:udp:224.0.0.251:5353"), "closed")

    def test_dormant_table_is_left_out(self):
        for flags in ("dormant", ["dormant"], ["owner", "dormant"]):
            doc = input_chain([[DROP]])
            doc["nftables"][1]["table"]["flags"] = flags
            self.assertEqual(verdict(doc), "open", flags)
        doc = input_chain([[DROP]])
        doc["nftables"][1]["table"]["flags"] = "owner"
        self.assertEqual(verdict(doc), "closed")
        for bad in (7, [1], {"x": 1}):
            doc = input_chain([[DROP]])
            doc["nftables"][1]["table"]["flags"] = bad
            self.assertEqual(verdict(doc), "unknown", bad)

    def test_ingress_mark_is_unknown(self):
        ing = ruleset([("ing", ("filter", "ingress", 0, "accept"),
                        [[{"mangle": {"key": {"meta": {"key": "mark"}}, "value": 1}}]])],
                      family="netdev", table="n")
        doc = input_chain([[M(META("mark"), 1), ACCEPT]])
        self.assertEqual(verdict(doc), "closed")
        doc["nftables"] += ing["nftables"][1:]
        self.assertEqual(verdict(doc), "unknown")
        # Through a jump, and in an inet table.
        doc = input_chain([[M(META("mark"), 1), ACCEPT]],
                          extra=[("ing", ("filter", "ingress", 0, "accept"), [[{"jump": {"target": "m"}}]]),
                                 ("m", None, [[{"mangle": {"key": {"meta": {"key": "mark"}}, "value": 1}}]])])
        self.assertEqual(verdict(doc), "unknown")
        # Counting and dropping there change nothing modelled.
        doc = input_chain([[DPORT22, ACCEPT]],
                          extra=[("ing", ("filter", "ingress", 0, "accept"), [[{"counter": None}], [DROP]])])
        self.assertEqual(verdict(doc), "open")
        # Anything else (a payload change) makes the ruleset unsure.
        doc = input_chain([[DROP]], extra=[("ing", ("filter", "ingress", 0, "accept"),
                                            [[{"mangle": {"key": P("tcp", "dport"), "value": 22}}]])])
        self.assertEqual(verdict(doc), "unknown")

    def test_bridge_and_unknown_family_chains_fall_to_the_catch_all(self):
        # A bridge prerouting rule rewriting the port (the LAN interface may
        # be a bridge port): the inet input chain accepts only 2222.
        base = input_chain([[M(P("tcp", "dport"), 2222), ACCEPT]])
        self.assertEqual(verdict(base), "closed")
        for hook in ("prerouting", "input"):
            for stmt in ({"mangle": {"key": P("tcp", "dport"), "value": 22}},
                         {"mangle": {"key": {"meta": {"key": "mark"}}, "value": 5}}):
                br = ruleset([("b", ("filter", hook, 0, "accept"), [[stmt]])], family="bridge", table="br")
                doc = input_chain([[M(P("tcp", "dport"), 2222), ACCEPT], [M(META("mark"), 5), ACCEPT]])
                doc["nftables"] += br["nftables"][1:]
                self.assertEqual(verdict(doc), "unknown", (hook, stmt))
        # A drop there only makes the port less reachable: unchanged.
        br = ruleset([("b", ("filter", "prerouting", 0, "accept"), [[DROP]])], family="bridge", table="br")
        doc = input_chain([[DPORT22, ACCEPT]])
        doc["nftables"] += br["nftables"][1:]
        self.assertEqual(verdict(doc), "open")
        # Bridge forward and output hooks are never met on the way in.
        br = ruleset([("b", ("filter", "forward", 0, "accept"), [[{"mangle": {"key": P("tcp", "dport"), "value": 22}}]])],
                     family="bridge", table="br")
        doc = input_chain([[M(P("tcp", "dport"), 2222), ACCEPT]])
        doc["nftables"] += br["nftables"][1:]
        self.assertEqual(verdict(doc), "closed")
        # A base chain of a family this tool does not know: unsure, named.
        odd = ruleset([("x", ("filter", "input", 0, "accept"), [[ACCEPT]])], family="newfam", table="nf")
        doc = input_chain([[DROP]])
        doc["nftables"] += odd["nftables"][1:]
        rs = fw.load_ruleset(doc)
        self.assertTrue(rs.unsure)
        self.assertEqual(verdict(doc), "unknown")

    def test_same_priority_chains_walk_both_orders(self):
        # Table a's chain accepts mark 5 (policy drop); table b's chain at
        # the same priority sets mark 5. Which runs first is not listed.
        a = ruleset([("in", ("filter", "input", 0, "drop"), [[M(META("mark"), 5), ACCEPT]])], table="a")
        b = ruleset([("in", ("filter", "input", 0, "accept"),
                      [[{"mangle": {"key": {"meta": {"key": "mark"}}, "value": 5}}]])], table="b")
        for first, second in ((a, b), (b, a)):
            doc = {"nftables": first["nftables"] + second["nftables"][1:]}
            self.assertEqual(verdict(doc), "unknown")
        # At another priority the order is known: b at -10 runs first.
        b = ruleset([("in", ("filter", "input", -10, "accept"),
                      [[{"mangle": {"key": {"meta": {"key": "mark"}}, "value": 5}}]])], table="b")
        self.assertEqual(verdict({"nftables": a["nftables"] + b["nftables"][1:]}), "open")
        # Two at one priority that agree either way stay decided.
        c = ruleset([("in", ("filter", "input", 0, "accept"), [[{"counter": None}]])], table="c")
        self.assertEqual(verdict({"nftables": a["nftables"] + c["nftables"][1:]}), "closed")
        # Three at one priority: every order is walked. More than can be:
        # never closed, and the chains are named.
        more = [ruleset([("in", ("filter", "input", 0, "accept"), [[{"counter": None}]])], table="d%d" % i)
                for i in range(3)]
        doc = {"nftables": a["nftables"] + c["nftables"][1:] + more[0]["nftables"][1:]}
        self.assertEqual(verdict(doc), "closed")
        doc["nftables"] += more[1]["nftables"][1:] + more[2]["nftables"][1:]
        res = verdicts(doc)[0]
        self.assertEqual(res["verdict"], "unknown")
        self.assertEqual({u[0][1] for u in res["unsure"]}, {"a", "c", "d0", "d1", "d2"})

    @staticmethod
    def tables(*chains):
        """One table per (hook, prio, policy, rules)."""
        out = [{"metainfo": {}}]
        for i, (hook, prio, policy, rules) in enumerate(chains):
            out += ruleset([("c", ("filter", hook, prio, policy), rules)], table="t%d" % i)["nftables"][1:]
        return {"nftables": out}

    def test_two_tied_pairs_walk_every_combination(self):
        def mark(n):
            return [{"mangle": {"key": META("mark"), "value": n}}]
        is1 = M(META("mark"), 1)
        # One pair on prerouting, one on input: only "2 then 1" and then
        # "drop before mark 1" (one pair listed, one reversed) lets it in.
        pre = [("prerouting", 0, "accept", [mark(1)]), ("prerouting", 0, "accept", [mark(2)])]
        inp = [("input", 0, "accept", [mark(1)]), ("input", 0, "accept", [[is1, DROP]])]
        for a, b in itertools.product((pre, pre[::-1]), (inp, inp[::-1])):
            res = verdicts(self.tables(*(a + b)))[0]
            self.assertEqual(res["verdict"], "unknown")
            self.assertEqual(len(res["unsure"]), 4)
        # Two pairs on one hook, at 0 and 10.
        one = [("input", 0, "accept", [mark(1)]), ("input", 0, "accept", [mark(2)])]
        two = [("input", 10, "accept", [mark(1)]), ("input", 10, "accept", [[is1, DROP]])]
        for a, b in itertools.product((one, one[::-1]), (two, two[::-1])):
            self.assertEqual(verdict(self.tables(*(a + b))), "unknown")
        # Two pairs whose every combination agrees stay decided.
        cnt = [[{"counter": None}]]
        doc = self.tables(("prerouting", 0, "accept", cnt), ("prerouting", 0, "accept", [mark(1)]),
                          ("input", 0, "accept", cnt), ("input", 0, "drop", [[DPORT22, ACCEPT]]))
        self.assertEqual(verdict(doc), "open")
        self.assertEqual(verdict(doc, "1:tcp:*:23"), "closed")

    def test_two_nat_chains_at_one_priority(self):
        # Both take 22: one sends it to a container, the other keeps it
        # here. Whichever is registered first wins.
        away = ruleset([("p", ("nat", "prerouting", -100, "accept"),
                         [[DPORT22, {"dnat": {"family": "ip", "addr": "172.17.0.2"}}]])], table="a")
        here = ruleset([("p", ("nat", "prerouting", -100, "accept"), [[DPORT22, {"redirect": None}]])], table="b")
        for x, y in ((away, here), (here, away)):
            doc = {"nftables": x["nftables"] + y["nftables"][1:]}
            self.assertEqual(verdict(doc, "1:tcp:0.0.0.0:22"), "unknown")

    def test_ip_and_ip6_chains_are_no_tie(self):
        # No packet meets both, and a chain without a rule changes nothing.
        out = [{"metainfo": {}}]
        for fam, t in (("ip", "filter"), ("ip6", "filter"), ("ip", "e1"), ("ip", "e2")):
            rules = [[M(META("mark"), 5), ACCEPT]] if t == "filter" else []
            out += ruleset([("INPUT", ("filter", "input", 0, "accept" if not rules else "drop"), rules)],
                           family=fam, table=t)["nftables"][1:]
        ev = fw.Evaluator(fw.load_ruleset({"nftables": out}), fw.Host.from_json(HOST, RLN0))
        self.assertEqual((ev.nwalks, ev.tied, ev.tie_many), (1, [], None))
        self.assertEqual(verdict({"nftables": out}), "closed")

    def test_hook_orders(self):
        def chain(name, typ, prio, rules=1):
            c = fw.Chain("inet", "t", name)
            c.base, c.type, c.hook, c.prio, c.rules = True, typ, "prerouting", prio, [None] * rules
            return c
        f1, f2, n1, n2 = chain("f1", "filter", -100), chain("f2", "filter", 0), chain("n1", "nat", -100), chain("n2", "nat", -90)
        idle, idle_nat = chain("e", "filter", 0, 0), chain("en", "nat", -100, 0)

        def names(*cs):
            orders, tied = fw.hook_orders(cs)
            return sorted("".join(c.name + " " for c in o).strip() for o in orders), sorted(c.name for c in tied)
        self.assertEqual(names(), ([""], []))
        self.assertEqual(names(f2, n2, n1), (["n1 n2 f2"], []))
        # The nat block runs as one, at -100.
        self.assertEqual(names(f2, n2, n1, f1), (["f1 n1 n2 f2", "n1 n2 f1 f2"], ["f1", "n1", "n2"]))
        self.assertEqual(names(f2, idle), (["f2 e"], []))
        self.assertEqual(names(f1, idle_nat, f2), (["en f1 f2"], []))
        n2.prio = -100
        self.assertEqual(names(n1, n2), (["n1 n2", "n2 n1"], ["n1", "n2"]))
        many = [chain("c%d" % i, "filter", 0) for i in range(5)]
        self.assertEqual(len(fw.hook_orders(many)[0]), fw.MAX_ORDERS + 1)

    def test_iif_is_an_exact_name(self):
        self.assertEqual(verdict(input_chain([[M(META("iif"), "eth0"), ACCEPT]])), "open")
        self.assertEqual(verdict(input_chain([[M(META("iif"), "eth1"), ACCEPT]])), "closed")
        self.assertEqual(verdict(input_chain([[M(META("iif"), "lo"), ACCEPT], [DPORT22, DROP], [ACCEPT]])), "closed")
        self.assertEqual(verdict(input_chain([[M(META("iif"), "eth*"), ACCEPT]])), "closed")
        self.assertEqual(verdict(input_chain([[M(META("iif"), 2), ACCEPT]])), "unknown")
        # No output interface before routing or on input.
        self.assertEqual(verdict(input_chain([[M(META("oifname"), "eth0"), ACCEPT]])), "closed")
        self.assertEqual(verdict(input_chain([[M(META("oif"), "eth0", "!="), ACCEPT]])), "open")

    def redirect_host(self, first, second):
        return [{"ifname": "eth0", "addr_info": [first, second]}]

    def redirect_verdict(self, host, spec):
        doc = ruleset([("pre", ("nat", "prerouting", -100, "accept"),
                        [[M(P("tcp", "dport"), 8080), {"redirect": {"port": 22}}]]),
                       ("in", ("filter", "input", 0, "drop"),
                        [[M({"ct": {"key": "status"}}, "dnat", "in"), ACCEPT]])])
        rs = fw.load_ruleset(doc)
        return fw.report(rs, fw.Host.from_json(host, RLN0), fw.parse_listeners(spec), ["eth0"])[0][1]["verdict"]

    def test_ipv6_redirect_keeps_the_scope(self):
        # The first address of the packet's own scope, even when a
        # link-local one is listed first.
        g = {"family": "inet6", "local": "fd00::10", "prefixlen": 64, "scope": "global"}
        ll = {"family": "inet6", "local": "fe80::10", "prefixlen": 64, "scope": "link"}
        for host in (self.redirect_host(g, ll), self.redirect_host(ll, g)):
            self.assertEqual(self.redirect_verdict(host, "1:tcp:[fd00::10]:22"), "open")
            self.assertEqual(self.redirect_verdict(host, "1:tcp:[fe80::10%eth0]:22"), "open")
            self.assertEqual(self.redirect_verdict(host, "1:tcp:[::]:22"), "open")
            h = fw.Host.from_json(host, RLN0)
            self.assertEqual(h.redirect_addr(6, "eth0", fw.ip_int("fd00::99", 6)), fw.ip_int("fd00::10", 6))
            self.assertEqual(h.redirect_addr(6, "eth0", fw.ip_int("fe80::99", 6)), fw.ip_int("fe80::10", 6))
            self.assertIsNone(h.redirect_addr(6, "wl0", fw.ip_int("fd00::99", 6)))

    def test_ipv4_redirect_takes_the_first_address(self):
        # nf_nat_redirect_ipv4 takes the head of ifa_list, which ip -j
        # lists first, whatever its scope: a socket bound to the second
        # address gets nothing through the redirect.
        host = self.redirect_host({"family": "inet", "local": "169.254.1.10", "prefixlen": 16, "scope": "link"},
                                  {"family": "inet", "local": "192.168.1.10", "prefixlen": 24, "scope": "global"})
        self.assertEqual(self.redirect_verdict(host, "1:tcp:192.168.1.10:22"), "closed")
        self.assertEqual(self.redirect_verdict(host, "1:tcp:169.254.1.10:22"), "open")
        self.assertEqual(self.redirect_verdict(host, "1:tcp:0.0.0.0:22"), "open")

    def test_no_address_read_is_unknown(self):
        doc = input_chain([[DPORT22, ACCEPT]])
        rs = fw.load_ruleset(doc)
        for host in ([{"ifname": "eth0", "addr_info": []}], []):
            res = fw.report(rs, fw.Host.from_json(host, RLN0), fw.parse_listeners("1:tcp:*:22"), ["eth0"])
            self.assertEqual(res[0][1]["verdict"], "unknown")
        # A socket bound to one address, with no address read: the bind
        # address may be one the read missed.
        for host in ([{"ifname": "eth0", "addr_info": []}], [],
                     [{"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]}]):
            res = fw.report(rs, fw.Host.from_json(host, RLN0), fw.parse_listeners("1:tcp:192.168.1.10:22"),
                            ["eth0"])
            self.assertEqual(res[0][1]["verdict"], "unknown")
        # Addresses were read and the bound one is not among them: closed.
        host = [{"ifname": "eth0", "addr_info": [{"family": "inet", "local": "192.168.1.20", "prefixlen": 24}]}]
        res = fw.report(rs, fw.Host.from_json(host, RLN0), fw.parse_listeners("1:tcp:192.168.1.10:22"), ["eth0"])
        self.assertEqual(res[0][1]["verdict"], "closed")


class BoundListenerNat(unittest.TestCase):
    """A listener bound to one address, reached by a dnat or redirect whose
    rule matches another destination address of this PC."""

    CT_DNAT = ("in", ("filter", "input", 0, "drop"), [[M({"ct": {"key": "status"}}, "dnat", "in"), ACCEPT]])
    LAN_DADDR = M(P("ip", "daddr"), "192.168.1.10")

    def nat(self, *rules):
        return ruleset([("pre", ("nat", "prerouting", -100, "accept"), list(rules)), self.CT_DNAT])

    def test_dnat_from_another_address_to_a_bound_one(self):
        doc = self.nat([self.LAN_DADDR, M(P("tcp", "dport"), 8080),
                        {"dnat": {"family": "ip", "addr": "10.0.0.10", "port": 22}}])
        self.assertEqual(verdict(doc, "1:tcp:10.0.0.10:22"), "open")
        self.assertEqual(verdict(doc, "1:tcp:*:22"), "open")
        # Bound to the address the rule matches (not where it sends): closed.
        self.assertEqual(verdict(doc, "1:tcp:192.168.1.10:22"), "closed")

    def test_same_port_dnat_to_a_bound_address(self):
        doc = self.nat([self.LAN_DADDR, DPORT22, {"dnat": {"family": "ip", "addr": "10.0.0.10"}}])
        self.assertEqual(verdict(doc, "1:tcp:10.0.0.10:22"), "open")

    def test_redirect_from_a_secondary_address(self):
        # Sent to wl0's address on eth0: redirect gives eth0's first address.
        doc = self.nat([M(P("ip", "daddr"), "10.0.0.10"), M(P("tcp", "dport"), 8080), {"redirect": {"port": 22}}])
        self.assertEqual(verdict(doc, "1:tcp:192.168.1.10:22"), "open")

    def test_dnat_to_loopback(self):
        doc = self.nat([self.LAN_DADDR, M(P("tcp", "dport"), 8080),
                        {"dnat": {"family": "ip", "addr": "127.0.0.1", "port": 22}}])
        rln1 = dict(RLN0, **{"eth0.route_localnet": "1"})
        self.assertEqual(verdict(doc, "1:tcp:127.0.0.1:22", sysctl=rln1), "open")
        # route_localnet off: the kernel drops a packet sent on to 127/8.
        self.assertEqual(verdict(doc, "1:tcp:127.0.0.1:22"), "closed")

    def test_unrelated_nat_keeps_a_bound_listener_decided(self):
        # A dnat to another address of this PC; the bound one stays closed.
        doc = self.nat([self.LAN_DADDR, M(P("tcp", "dport"), 8080),
                        {"dnat": {"family": "ip", "addr": "192.168.1.10", "port": 22}}])
        self.assertEqual(verdict(doc, "1:tcp:10.0.0.10:22"), "closed")
        self.assertEqual(verdict(doc, "1:tcp:192.168.1.10:22"), "open")


class UnreadRewrite(unittest.TestCase):
    """A statement outside what the tool reads, on prerouting, that takes
    another port: it may send its packets to any port."""

    D8080 = M(P("tcp", "dport"), 8080)
    XT = {"xt": {"type": "target", "name": "REDIRECT"}}
    CT_DNAT = ("in", ("filter", "input", 0, "drop"), [[M({"ct": {"key": "status"}}, "dnat", "in"), ACCEPT],
                                                      [M(P("tcp", "dport"), 8443), ACCEPT]])

    def res(self, *rules, **kw):
        extra = kw.pop("extra", [])
        base = ("PREROUTING", ("nat", "prerouting", -100, "accept"), list(rules))
        return verdicts(ruleset([base, self.CT_DNAT] + extra), **kw)[0]

    def test_scoped_to_another_port_is_unknown_and_named(self):
        for stmt in (self.XT, {"payload_mangle": 1}, {"queue": {"num": 0}}, {"xt": None},
                     {"mangle": {"key": P("tcp", "dport"), "value": 22}},
                     {"mangle": {"key": {"payload": {"base": "th", "offset": 16, "len": 16}}, "value": 22}},
                     {"vmap": {"key": P("tcp", "dport"), "data": "@gone"}}):
            for spec in ("1:tcp:*:22", "1:tcp:192.168.1.10:22", "1:tcp:10.0.0.10:22"):
                with self.subTest(stmt=stmt, spec=spec):
                    r = self.res([self.D8080, stmt], spec=spec)
                    self.assertEqual(r["verdict"], "unknown")
                    self.assertEqual([u[:2] for u in r["unsure"]], [(("inet", "t", "PREROUTING", 12), "outside")])
        doc = ruleset([("PREROUTING", ("nat", "prerouting", -100, "accept"), [[self.D8080, self.XT]]), self.CT_DNAT])
        self.assertEqual(u_records(report_doc(doc)[0]),
                         [["U", "1", "outside", "inet t", "PREROUTING", "12", "tcp dport 8080 xt target REDIRECT"]])

    def test_behind_a_match_or_a_jump(self):
        r = self.res([self.D8080, {"xt": {"type": "match", "name": "time"}}, self.XT])
        self.assertEqual(r["verdict"], "unknown")
        r = self.res([self.D8080, {"jump": {"target": "X"}}], extra=[("X", None, [[{"counter": None}, self.XT]])])
        self.assertEqual(r["verdict"], "unknown")
        self.assertIn(("inet", "t", "X"), [u[0][:3] for u in r["unsure"]])
        # The dport after the statement does not limit what it takes.
        self.assertEqual(self.res([{"frob": 1}, self.D8080, DROP])["verdict"], "unknown")

    def test_what_cannot_redirect_stays_decided(self):
        for rule in ([self.D8080, CT_MARK, DROP], [self.D8080, {"xt": {"type": "match", "name": "time"}}, ACCEPT],
                     [self.D8080, {"xt": {"type": "target", "name": "LOG"}}], [self.D8080, {"notrack": None}],
                     [self.D8080, {"mangle": {"key": META("mark"), "value": {"ct": {"key": "mark"}}}}],
                     [self.D8080, {"mangle": {"key": {"ct": {"key": "mark"}}, "value": META("mark")}}],
                     [self.D8080, {"mangle": {"key": P("ip", "dscp"), "value": 0}}],
                     # Another protocol, or not from the LAN.
                     [M(P("udp", "dport"), 53), self.XT], [M(META("l4proto"), "udp"), self.XT],
                     [M(META("iifname"), "waydroid0"), self.XT], [M(META("iif"), "wg0"), self.XT]):
            with self.subTest(rule=rule):
                self.assertEqual(self.res(rule)["verdict"], "closed")
        # Not on the way in at all, or on input for another port.
        out = ("OUT", ("nat", "output", -100, "accept"), [[self.D8080, self.XT]])
        self.assertEqual(self.res(extra=[out])["verdict"], "closed")
        inp = ("i2", ("filter", "input", 5, "accept"), [[self.D8080, self.XT]])
        self.assertEqual(self.res(extra=[inp])["verdict"], "closed")
        # A port change on input does move the packet to another socket.
        inp = ("i2", ("filter", "input", 5, "accept"),
               [[M(P("tcp", "dport"), 8443), {"mangle": {"key": P("tcp", "dport"), "value": 22}}]])
        self.assertEqual(self.res(extra=[inp])["verdict"], "unknown")

    def test_recorded_firewalld_ruleset(self):
        # firewalld as recorded with 2222 blocked (B1, step 2), plus an
        # iptables REDIRECT of another port, as iptables-nft lists it.
        d = os.path.join(FIXTURES, "f45", "B1", "step2")
        doc = replay.load_json(os.path.join(d, "ruleset.json.gz"))
        host = fw.Host.from_json(replay.load_json(os.path.join(d, "host.json")), RLN0)
        L = fw.parse_listeners("1:tcp:*:2222")
        self.assertEqual(fw.report(fw.load_ruleset(doc), host, L, ["vh"])[0][1]["verdict"], "closed")
        doc["nftables"] += ruleset([("PREROUTING", ("nat", "prerouting", -100, "accept"),
                                     [[self.D8080, {"counter": {"packets": 0, "bytes": 0}}, self.XT]])],
                                   family="ip", table="nat")["nftables"][1:]
        rs = fw.load_ruleset(doc)
        res = fw.report(rs, host, L, ["vh"])[0][1]
        self.assertEqual(res["verdict"], "unknown")
        self.assertEqual({u[0][:3] for u in res["unsure"]}, {("ip", "nat", "PREROUTING")})
        # No IPv6 packet meets it.
        self.assertEqual(fw.report(rs, host, fw.parse_listeners("1:tcp:[::]:2222"), ["vh"])[0][1]["verdict"], "closed")


class NatDetails(unittest.TestCase):
    ST = {"ct": {"key": "status"}}

    def test_a_redirect_that_changes_nothing_is_not_dnat(self):
        # The kernel sets the dnat status only when the address or port
        # changes: "ct status dnat drop" does not stop a packet to 22 a
        # "redirect to :22" left as it was.
        nat = ("pre", ("nat", "prerouting", -100, "accept"), [[DPORT22, {"redirect": {"port": 22}}]])
        doc = ruleset([nat, ("in", ("filter", "input", 0, "accept"), [[M(self.ST, "dnat", "in"), DROP]])])
        self.assertEqual(verdict(doc, "1:tcp:192.168.1.10:22"), "open")
        doc = ruleset([nat, ("in", ("filter", "input", 0, "drop"), [[M(self.ST, "dnat", "in"), ACCEPT]])])
        self.assertEqual(packet(doc, 4, "192.168.1.5", "192.168.1.10"), {("deny", True)})
        self.assertEqual(packet(doc, 4, "192.168.1.5", "10.0.0.10"), {("accept", True)})

    def test_ct_status_is_read_only_as_in(self):
        # "ct status dnat" (nft lists it with "in") is that flag. An
        # explicit == or != compares the whole value, which after a DNAT
        # holds DST_NAT_DONE too: "== dnat" never matches, "!= dnat" always
        # does. Not read, and named; the same in a set, a map or a
        # concatenation, which look the whole value up.
        nat = ("pre", ("nat", "prerouting", -100, "accept"), [[M(P("tcp", "dport"), 8080), {"redirect": {"port": 22}}]])
        direct = [M({"ct": {"key": "proto-dst", "dir": "original"}}, 22), DROP]

        def res(rule, policy):
            rs = fw.load_ruleset(ruleset([nat, ("in", ("filter", "input", 0, policy), [direct, rule])]))
            return fw.report(rs, fw.Host.from_json(HOST, RLN0), fw.parse_listeners("1:tcp:0.0.0.0:22"),
                             ["eth0"])[0][1]
        self.assertEqual(res([M(self.ST, "dnat", "in"), DROP], "accept")["verdict"], "closed")
        self.assertEqual(res([M(self.ST, ["dnat", "snat"], "in"), DROP], "accept")["verdict"], "closed")
        state = {"ct": {"key": "state"}}
        for rule, policy in (([M(self.ST, "dnat"), DROP], "accept"), ([M(self.ST, "dnat", "!="), ACCEPT], "drop"),
                             ([M(self.ST, ["dnat", "snat"], "!="), ACCEPT], "drop"),
                             ([M(self.ST, {"set": ["dnat"]}), DROP], "accept"),
                             ([M(self.ST, {"set": ["dnat"]}, "in"), DROP], "accept"),
                             ([{"vmap": {"key": self.ST, "data": {"set": [["dnat", DROP]]}}}], "accept"),
                             ([M({"concat": [self.ST, state]}, {"set": [{"concat": ["dnat", "new"]}]}), DROP], "accept"),
                             # "ct state != new,untracked" compares with both
                             # flags together: true for a new connection.
                             ([M(state, ["new", "untracked"], "!="), ACCEPT], "drop")):
            r = res(rule, policy)
            self.assertEqual(r["verdict"], "unknown", rule)
            self.assertEqual([u[1] for u in r["unsure"]], ["outside"], rule)
        self.assertEqual(res([M(state, ["established", "related"], "!="), ACCEPT], "drop")["verdict"], "open")

    def test_redirect_of_an_address_that_is_not_ours(self):
        # A LAN device can send a packet for any address to this PC.
        for left, op in (("198.51.100.4", "=="), ("192.168.1.10", "!=")):
            nat = ("pre", ("nat", "prerouting", -100, "accept"),
                   [[M(P("ip", "daddr"), left, op), M(P("tcp", "dport"), 8080), {"redirect": {"port": 22}}]])
            doc = ruleset([nat, ("in", ("filter", "input", 0, "drop"), [[M(self.ST, "dnat", "in"), ACCEPT]])])
            for spec in ("1:tcp:0.0.0.0:22", "1:tcp:192.168.1.10:22"):
                self.assertEqual(verdict(doc, spec), "open", (left, spec))
            self.assertEqual(verdict(doc, "1:tcp:10.0.0.10:22"), "closed")

    def test_forward_of_broadcast_and_multicast_by_type(self):
        # Such an address needs no "ip daddr" match to be told apart.
        fib = {"fib": {"result": "type", "flags": ["daddr"]}}
        for kind, want in ("broadcast", "open"), ("multicast", "open"), ({"set": ["broadcast", "multicast"]}, "open"):
            nat = ("pre", ("nat", "prerouting", -100, "accept"),
                   [[M(fib, kind), M(P("tcp", "dport"), 8080), {"redirect": {"port": 80}}]])
            doc = ruleset([nat, ("in", ("filter", "input", 0, "drop"), [[M(self.ST, "dnat", "in"), ACCEPT]])])
            self.assertEqual(verdict(doc, "1:tcp:*:80"), want, kind)

    def test_a_range_of_addresses_is_more_than_its_ends(self):
        # A packet to an address inside the range gets in; one to either
        # end, or to an address no rule names, does not. One address of each
        # kind is walked, so the port stays decided.
        prefix = {"prefix": {"addr": "198.51.100.0", "len": 24}}
        ends = M(P("ip", "daddr"), {"set": ["198.51.100.0", "198.51.100.255"]})
        for named, want in ((prefix, "open"), ({"range": ["198.51.100.0", "198.51.100.255"]}, "open"),
                            # The end of one network inside another one.
                            ({"set": [{"range": ["198.51.100.0", "198.51.100.1"]}, "198.51.100.255"]}, "open"),
                            ("127.0.0.5", "open"), ("192.168.1.255", "open"),
                            ({"set": ["198.51.100.0", "198.51.100.255"]}, "closed")):
            for port, refused in (80, [ends, DROP]), (22, [ends, M(P("ip", "saddr"), "192.168.1.5", "!="), DROP]):
                doc = ruleset([("raw", ("filter", "prerouting", -300, "accept"), [refused]),
                               ("pre", ("nat", "prerouting", -100, "accept"),
                                [[M(P("ip", "daddr"), named), M(P("tcp", "dport"), port), {"redirect": {"port": 22}}]]),
                               ("in", ("filter", "input", 0, "drop"), [[M(self.ST, "dnat", "in"), ACCEPT]])])
                self.assertEqual(verdict(doc), "limited" if want == "closed" and port == 22 else want, (named, port))
        # Two addresses next to each other have nothing between them.
        nat = ("pre", ("nat", "prerouting", -100, "accept"),
               [[M(P("ip", "daddr"), {"set": ["198.51.100.4", "198.51.100.5"]}), M(P("tcp", "dport"), 80), {"redirect": {"port": 22}}]])
        self.assertEqual(verdict(ruleset([nat, ("in", ("filter", "input", 0, "drop"), [])])), "closed")

    def nets(self, daddrs, tail=(), first=()):
        """8080 to each of daddrs redirected to 22, which is closed itself."""
        return ruleset([("raw", ("filter", "prerouting", -300, "accept"), list(first)),
                        ("pre", ("nat", "prerouting", -100, "accept"),
                         [[M(P("ip", "daddr"), d), M(P("tcp", "dport"), 8080), {"redirect": {"port": 22}}] for d in daddrs] + list(tail)),
                        ("in", ("filter", "input", 0, "drop"), [[M(self.ST, "dnat", "in"), ACCEPT]])])

    def test_where_networks_overlap(self):
        # Only what is in both networks, or in one and not in the other.
        def net(a, n):
            return {"prefix": {"addr": a, "len": n}}
        big, small = net("198.51.0.0", 16), net("198.51.100.0", 24)
        self.assertEqual(verdict(self.nets([big], first=[[M(P("ip", "daddr"), small), DROP]])), "open")
        self.assertEqual(verdict(self.nets([small], first=[[M(P("ip", "daddr"), big), DROP]])), "closed")
        self.assertEqual(verdict(self.nets([small], first=[[M(P("ip", "daddr"), big, "!="), DROP]])), "open")
        ends = [M(P("ip", "daddr"), {"set": ["198.51.0.0", {"range": ["198.51.0.1", "198.51.99.255"]}, {"range": ["198.51.101.0", "198.51.255.255"]}]}), DROP]
        self.assertEqual(verdict(self.nets([big], first=[ends])), "open")
        self.assertEqual(verdict(self.nets([big], first=[ends, [M(P("ip", "daddr"), small), DROP]])), "closed")
        # This PC's own address is the first of the network; so is the next.
        own = {"range": ["192.168.1.10", "192.168.1.12"]}
        mine = [M(P("ip", "daddr"), "192.168.1.10"), DROP]
        self.assertEqual(verdict(self.nets([own], first=[mine])), "open")
        # A network of every address, and one with loopback in it.
        self.assertEqual(verdict(self.nets([net("0.0.0.0", 0)], first=[mine, [M(P("ip", "daddr"), "10.0.0.10"), DROP]])), "open")
        self.assertEqual(verdict(self.nets([net("126.0.0.0", 7)], first=[[M(FIB_TYPE, "local", "!="), DROP], mine])), "open")

    def test_too_many_addresses_name_the_rules(self):
        def u(doc):
            lines, _js = report_doc(doc)
            return [ln for ln in lines if ln.startswith("L\t")], u_records(lines)
        some = ["198.51.100.%d" % (2 * i) for i in range(40)]
        refuse = [M(P("ip", "daddr"), {"set": some}), DROP]
        self.assertEqual(verdict(self.nets(some[:20], first=[refuse])), "closed")
        # One set of many addresses is one kind of address.
        self.assertEqual(verdict(self.nets([{"set": some}])), "open")
        lines, us = u(self.nets(some, first=[refuse]))
        self.assertEqual(lines, ["L\t1\tunknown\t0"])
        self.assertEqual((us[0][2:4], us[0][6]), (["outside", "inet t"], "ip daddr { 198.51.100.0, 198.51.100.2, 198.51.100.4, 198.51.100.6, ... } drop"))
        self.assertEqual(len(us), 8)
        # Named with something else: that rule, and only it.
        both = [M({"concat": [P("ip", "daddr"), P("tcp", "dport")]}, {"set": [{"concat": ["198.51.100.4", 8080]}]}), {"redirect": {"port": 23}}]
        lines, us = u(self.nets(["198.51.100.9"], tail=[both], first=[[M(P("ip", "daddr"), "198.51.100.9"), DROP]]))
        self.assertEqual((lines, [x[4] for x in us]), (["L\t1\tunknown\t0"], ["pre"]))

    def test_rules_that_forward_nothing_do_not_count(self):
        # firewalld 2.3 names each network bound to a zone as a destination
        # too, in chains that only jump and return.
        d = os.path.join(FIXTURES, "f43", "B1", "step2")
        doc, host, state = [replay.load_json(os.path.join(d, x)) for x in ("ruleset.json.gz", "host.json", "fwstate.json.gz")]
        host = fw.Host.from_json(host, RLN0)
        for i in range(40):
            bind_trusted(doc, state, "10.%d.0.0/16" % (i + 100))
            if i == 7:
                more = dict(doc, nftables=doc["nftables"] + dnat_only(8096, "10.88.0.2")["nftables"][1:])
                res = fw.report(fw.load_ruleset(more), host, fw.parse_listeners("1:tcp:*:2222,2:tcp:*:22"), ["vh"])
                self.assertEqual([(r["verdict"], r["reason"]) for _L, r in res], [("closed", ""), ("open", "")])
        ev = fw.Evaluator(fw.load_ruleset(doc), host)
        self.assertEqual((fw.foreign_addrs(ev, 4), ev.foreign_cut), ([fw.ip_int(fw.NO_ONES[4], 4)], {}))
        # A forward port in the trusted zone: now they matter, one address each.
        doc["nftables"].append({"rule": {"family": "inet", "table": "firewalld", "chain": "nat_PRE_trusted_allow", "handle": 1,
                                         "expr": [M(P("tcp", "dport"), 8080), {"redirect": {"port": 22}}]}})
        ev = fw.Evaluator(fw.load_ruleset(doc), host)
        self.assertEqual(len(fw.foreign_addrs(ev, 4)), fw.MAX_FOREIGN)
        self.assertIn("nat_PREROUTING_POLICIES", {ref[2] for ref in ev.foreign_cut[4]})


class Tproxy(unittest.TestCase):
    def test_tproxy_to_the_port_is_never_closed(self):
        # tcp dport 8080 tproxy to :22, and 22 itself dropped: a packet to
        # 8080 can still reach the socket on 22.
        doc = ruleset([("mangle", ("filter", "prerouting", -150, "accept"),
                        [[M(P("tcp", "dport"), 8080), {"tproxy": {"family": "ip", "port": 22}}]]),
                       ("in", ("filter", "input", 0, "accept"), [[DPORT22, DROP]])])
        self.assertEqual(verdict(doc), "unknown")
        self.assertEqual(verdict(doc, "1:tcp:192.168.1.10:22"), "unknown")
        # A tproxy to another port leaves 22 decided.
        doc = ruleset([("mangle", ("filter", "prerouting", -150, "accept"),
                        [[M(P("tcp", "dport"), 8080), {"tproxy": {"family": "ip", "port": 3128}}]]),
                       ("in", ("filter", "input", 0, "accept"), [[DPORT22, DROP]])])
        self.assertEqual(verdict(doc), "closed")


class HugeNumbers(unittest.TestCase):
    def test_num_caps_digit_strings(self):
        self.assertEqual(fw.num("65535"), 65535)
        self.assertEqual(fw.num("0x1f"), 31)
        self.assertIsNone(fw.num("9" * 5000))
        self.assertIsNone(fw.num("0x" + "f" * 5000))
        self.assertEqual(fw.num("08"), 8)
        doc = input_chain([[M(P("tcp", "dport"), "9" * 5000), ACCEPT]])
        self.assertEqual(verdict(doc), "unknown")



# --- the harness's judge (tests/fw/check.py) -------------------------------

check = _load("fwcheck", os.path.join(HERE, "check.py"))


class HarnessJudge(unittest.TestCase):
    def test_assert_wants_the_exact_status(self):
        line = "ASSERT rc=1 firewall-cmd --query-port=80/tcp"
        self.assertEqual(check.assert_rc(line), ("1", "firewall-cmd --query-port=80/tcp"))
        self.assertEqual(check.judge_act(line, "1", "-", "no"), [])
        # "yes", INVALID_ZONE and NOT_RUNNING are not "no".
        for rc in ("0", "112", "252"):
            self.assertEqual(len(check.judge_act(line, rc, "-", "")), 1, rc)
        self.assertEqual(check.judge_act("ASSERT true", "0", "-", ""), [])
        self.assertEqual(len(check.judge_act("ASSERT true", "1", "-", "")), 1)

    def test_apply_texts_all_needed(self):
        line = "APPLY b9 -> 1 1 still reachable && failed 3"
        self.assertEqual(check.judge_act(line, "1", "1", "x still reachable\nverify\tfailed 3"), [])
        self.assertEqual(check.judge_act(line, "1", "1", "x still reachable\nverify\tfailed 2"),
                         ["output lacks 'failed 3'"])

    def _case(self, t, body, error=None, obs=None):
        cf = os.path.join(t, "X1.case")
        with open(cf, "w", encoding="utf-8") as f:
            f.write("ID X1\nDESC t\n" + body)
        work, out = os.path.join(t, "work"), os.path.join(t, "out")
        os.makedirs(os.path.join(work, "step1"))
        os.makedirs(out)
        if error:
            with open(os.path.join(work, "error"), "w", encoding="utf-8") as f:
                f.write(error)
        if obs is not None:
            with open(os.path.join(work, "step1", "lines"), "w", encoding="utf-8") as f:
                f.write("".join(p["line"] + "\n" for p in obs))
            with open(os.path.join(work, "step1", "obs.json"), "w", encoding="utf-8") as f:
                json.dump({"probes": obs}, f)
        with redirect_stdout(io.StringIO()):
            check.cmd_case(cf, work, out)
        with open(os.path.join(out, "results.tsv"), encoding="utf-8") as f:
            return f.read().split("\t")[1]

    def test_harness_error_wins_over_doc(self):
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(self._case(t, "DOC x\nSETUP false\nPROBE 198.18.0.2 tcp 22 -> ACCEPT\n",
                                        error="SETUP failed: false"), "ERROR")

    def test_doc_softens_only_probe_mismatches(self):
        probe = [{"line": "PROBE 198.18.0.2 tcp 2222 -> DROP",
                  "results": [{"class": "ACCEPT", "detail": "syn-ack", "sport": 40000}]}]
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(self._case(t, "DOC x\n" + probe[0]["line"] + "\n", obs=probe), "DOC")
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(self._case(t, probe[0]["line"] + "\n", obs=probe), "FAIL")
        # A probe that could not run is never softened.
        bad = [{"line": probe[0]["line"], "results": [{"class": "ERROR", "detail": "no route"}]}]
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(self._case(t, "DOC x\n" + probe[0]["line"] + "\n", obs=bad), "FAIL")

    def test_summary_fails_on_a_case_without_a_row(self):
        with tempfile.TemporaryDirectory() as t:
            with open(os.path.join(t, "results.tsv"), "w", encoding="utf-8") as f:
                f.write("A1\tPASS\t0\t0\t\n")
            with open(os.path.join(t, "cases.txt"), "w", encoding="utf-8") as f:
                f.write("A1\nA2\n")
            with redirect_stdout(io.StringIO()) as o:
                self.assertEqual(check.cmd_summary(t), 1)
            self.assertIn("A2", o.getvalue())
            with open(os.path.join(t, "summary.md"), encoding="utf-8") as f:
                self.assertIn("| A2 | MISSING |", f.read())
            with open(os.path.join(t, "cases.txt"), "w", encoding="utf-8") as f:
                f.write("A1\n")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(check.cmd_summary(t), 0)


# --- the catch-all: rules outside what this tool reads ------------------------

def report_doc(doc, spec="1:tcp:*:22"):
    """build_report on a synthetic ruleset: (TSV lines, JSON listeners)."""
    with tempfile.TemporaryDirectory() as t:
        paths = {}
        for name, data in (("rs", doc), ("host", HOST), ("sysctl", RLN0)):
            paths[name] = os.path.join(t, name + ".json")
            with open(paths[name], "w", encoding="utf-8") as f:
                json.dump(data, f)
        rep = fw.build_report({"listeners": spec, "lan": "eth0", "ruleset-file": paths["rs"],
                               "host-file": paths["host"], "sysctl-file": paths["sysctl"]}, rich=False)
    return fw.report_tsv(rep).splitlines(), fw.report_json(rep)["listeners"]


def u_records(lines):
    return [ln.split("\t") for ln in lines if ln.startswith("U\t")]


CT_MARK = M({"ct": {"key": "mark"}}, 1)
ESTABLISHED = M({"ct": {"key": "state"}}, {"set": ["established", "related"]}, "in")


def tailscale():
    """Tailscale 1.106's ts-input and mark rule in nftables mode, which it
    picks beside firewalld (util/linuxfw: nftables_runner.go, detector.go)."""
    cgnat = {"prefix": {"addr": "100.64.0.0", "len": 10}}
    ct_mark = {"&": [{"ct": {"key": "mark"}}, 0xff0000]}
    return ruleset([
        ("ts-input", ("filter", "input", 0, "accept"), [
            [M(META("iifname"), "lo"), M(P("ip", "saddr"), "100.101.102.103"), {"counter": None}, {"return": None}],
            [M(META("iifname"), "tailscale0", "!="), M(P("ip", "saddr"), cgnat), {"counter": None}, DROP],
            [M(META("iifname"), "tailscale0"), {"counter": None}, ACCEPT],
            [M(P("udp", "dport"), 41641), {"counter": None}, ACCEPT]]),
        # The mark of a connection goes back on its later packets, never on
        # a new connection's (AddConnmarkSaveRule).
        ("ts-restore", ("filter", "prerouting", -150, "accept"), [
            [M({"ct": {"key": "state"}}, ["established", "related"], "in"), M(ct_mark, 0, "!="),
             {"mangle": {"key": META("mark"), "value": ct_mark}}]])], family="ip", table="filter")


def waydroid():
    """Waydroid 1.6: DNS and DHCP from its bridge, as Fedora's package writes
    them (nft; its iptables form is the same rules, one port each)."""
    ports = {"set": [53, 67]}
    return ruleset([("INPUT", ("filter", "input", 0, "accept"), [
        [M(META("iifname"), "waydroid0"), M(P("udp", "dport"), ports), ACCEPT],
        [M(META("iifname"), "waydroid0"), M(P("tcp", "dport"), ports), ACCEPT],
        [M(META("iifname"), "waydroid0"), M(META("l4proto"), "udp"), M(P("udp", "dport"), 67),
         {"counter": {"packets": 0, "bytes": 0}}, ACCEPT]])], family="ip", table="filter")


class CatchAll(unittest.TestCase):
    def test_other_table_rule_is_unknown_and_named(self):
        doc = input_chain([[M(META("iifname"), "lo"), ACCEPT], [CT_MARK, ACCEPT]])
        lines, js = report_doc(doc)
        self.assertIn("L\t1\tunknown\t0", lines)
        self.assertEqual(u_records(lines), [["U", "1", "outside", "inet t", "in", "12", "ct mark 1 accept"]])
        self.assertEqual(js[0]["outside"][0]["handle"], "12")
        # Said once: not again as an "unknown" way.
        self.assertFalse([ln for ln in lines if ln.startswith("W\t1\tunknown")])

    def test_firewalld_table_rule_is_named_too(self):
        doc = ruleset([("filter_INPUT", ("filter", "input", 10, "accept"),
                        [[ESTABLISHED, ACCEPT], [M({"socket": {"key": "transparent"}}, 1), ACCEPT],
                         [DPORT22, REJECT]])], table="firewalld")
        lines, _js = report_doc(doc)
        self.assertIn("L\t1\tunknown\t0", lines)
        self.assertEqual(u_records(lines), [["U", "1", "outside", "inet firewalld", "filter_INPUT", "12",
                                             "socket transparent 1 accept"]])

    def test_odd_part_after_a_match_that_rules_the_packet_out(self):
        # "tcp dport 8080 ct mark 1 accept": port 22 never gets to the odd
        # part, so 22 stays decided; 8080 does not.
        doc = input_chain([[M(P("tcp", "dport"), 8080), CT_MARK, ACCEPT]])
        self.assertEqual(verdict(doc), "closed")
        self.assertEqual(verdict(doc, "1:tcp:*:8080"), "unknown")

    def test_odd_statement_after_an_accept_path(self):
        # An odd statement on the way to a drop: the drop is not certain.
        doc = input_chain([[DPORT22, {"notrack": None}, DROP], [DPORT22, ACCEPT]], policy="drop")
        r = verdicts(doc)[0]
        self.assertEqual(r["verdict"], "unknown")
        self.assertEqual([u[1] for u in r["unsure"]], ["outside"])

    def test_hand_written_shapes_stay_decided(self):
        rules = [
            [M(META("iif"), "lo"), ACCEPT],
            [ESTABLISHED, ACCEPT],
            [M({"ct": {"key": "state"}}, "invalid"), DROP],
            [{"vmap": {"key": {"ct": {"key": "state"}},
                       "data": {"set": [["established", ACCEPT], ["invalid", DROP]]}}}],
            [M(P("ip", "saddr"), {"prefix": {"addr": "203.0.113.0", "len": 24}}), {"counter": None}, DROP],
            [M(P("udp", "dport"), 53), ACCEPT],
            [M(META("l4proto"), "ipv6-icmp"), ACCEPT],
            [M(P("tcp", "dport"), {"set": [22, 80]}), {"log": {"prefix": "x"}},
             {"limit": {"rate": 5, "per": "minute"}}, ACCEPT],
        ]
        rs = fw.load_ruleset(input_chain(rules))
        self.assertEqual([r.odd for c in rs.chains.values() for r in c.rules], [None] * len(rules))
        self.assertEqual(verdict(input_chain(rules)), "open")
        self.assertEqual(verdict(input_chain(rules[:7])), "closed")

    def test_gaming_and_media_software_shapes_stay_decided(self):
        ts, wd = tailscale(), waydroid()
        # podman/netavark: a published port of a media server container.
        nv = ruleset([
            ("PREROUTING", ("nat", "prerouting", -100, "accept"),
             [[M({"fib": {"result": "type", "flags": ["daddr"]}}, "local"),
               {"jump": {"target": "NETAVARK-HOSTPORT-DNAT"}}]]),
            ("NETAVARK-HOSTPORT-DNAT", None,
             [[M(P("tcp", "dport"), 8096), {"jump": {"target": "nv_dnat"}}]]),
            ("NETAVARK-HOSTPORT-SETMARK", None,
             [[{"mangle": {"key": META("mark"), "value": {"|": [META("mark"), 8192]}}}]]),
            ("nv_dnat", None,
             [[M(P("ip", "saddr"), {"prefix": {"addr": "10.88.0.0", "len": 16}}), M(P("tcp", "dport"), 8096),
               {"jump": {"target": "NETAVARK-HOSTPORT-SETMARK"}}],
              [M(P("tcp", "dport"), 8096), {"mangle": {"key": {"ct": {"key": "mark"}}, "value": {"|": [META("mark"), 4096]}}},
               {"dnat": {"family": "ip", "addr": "10.88.0.2", "port": 8096}}]]),
            ("INPUT", ("filter", "input", 0, "accept"),
             [[M(P("ip", "saddr"), {"prefix": {"addr": "10.88.0.0", "len": 16}}),
               M(META("l4proto"), {"set": ["tcp", "udp"]}), M(P("th", "dport"), 53), ACCEPT]])],
            family="inet", table="netavark")
        for doc in (ts, wd, nv):
            rs = fw.load_ruleset(doc)
            # Tailscale's mark rule asks for a connection that exists first, so a
        # new one never gets to the part that is not read (its ct mark).
        self.assertEqual([r.chain for c in rs.chains.values() for r in c.rules if r.odd is not None and r.chain != "ts-restore"], [])
        self.assertEqual(verdict(wd), "open")
        # IPv4 to 8096 is forwarded to the container: the listener itself
        # gets none of it, yet the port is not closed (IPv6 is not
        # forwarded: "dnat ip" skips it, and nothing else stops it).
        self.assertEqual(verdict(nv, "1:tcp:0.0.0.0:8096"), "unknown")
        self.assertEqual(verdict(nv, "1:tcp:*:8096"), "open")
        self.assertEqual(verdict(ts, "1:udp:*:41641"), "open")
        # All of them beside a recorded firewalld with 2222 blocked: chains
        # of these tables share priorities with each other (and with an
        # iptables table of their own), and every port stays decided.
        d = os.path.join(FIXTURES, "f45", "B1", "step2")
        doc = replay.load_json(os.path.join(d, "ruleset.json.gz"))
        host = fw.Host.from_json(replay.load_json(os.path.join(d, "host.json")), RLN0)
        spec = "1:tcp:*:2222,2:tcp:*:22,3:tcp:*:80,4:tcp:0.0.0.0:8096,5:udp:0.0.0.0:41641,6:tcp:[::]:2222"
        want = [r["verdict"] for _L, r in fw.report(fw.load_ruleset(doc), host, fw.parse_listeners(spec), ["vh"])]
        self.assertEqual(want[0], "closed")
        self.assertNotIn("unknown", want)
        mangle = ruleset([("PREROUTING", ("filter", "prerouting", -150, "accept"),
                           # Tailscale's restore of its mark from conntrack.
                           [[ESTABLISHED, {"xt": {"type": "target", "name": "CONNMARK"}}]])],
                         family="ip", table="mangle")
        for n, extra in enumerate((ts, wd, nv, mangle)):
            extra = json.loads(json.dumps(extra))
            for o in extra["nftables"][1:]:
                for v in o.values():
                    # Tables of their own, so that the chains tie.
                    v["name" if "table" in o else "table"] += str(n)
            doc["nftables"] += extra["nftables"][1:]
        ev = fw.Evaluator(fw.load_ruleset(doc), host)
        self.assertGreater(ev.nwalks, 1)
        self.assertIsNone(ev.tie_many)
        res = [r for _L, r in fw.report(fw.load_ruleset(doc), host, fw.parse_listeners(spec), ["vh"])]
        want[3] = "unknown"     # sent on to the container, and said so
        self.assertEqual([(b.fam, fw.ip_str(b.daddr, 4), b.dport) for b in res[3]["forwards"]],
                         [(4, "10.88.0.2", 8096)] * len(res[3]["forwards"]))
        self.assertEqual([r["verdict"] for r in res], want)
        self.assertEqual([r["unsure"] for r in res], [[]] * len(want))

    def test_firewalld_mark_action_is_read(self):
        # firewalld's rich rule mark action: (mark & ~mask) ^ value.
        doc = ruleset([
            ("mangle_PRE", ("filter", "prerouting", -140, "accept"),
             [[DPORT22, {"mangle": {"key": META("mark"),
                                    "value": {"^": [{"&": [META("mark"), 0xffff00ff]}, 0x100]}}}]]),
            ("in", ("filter", "input", 0, "drop"), [[M(META("mark"), 0x100), ACCEPT]])], table="firewalld")
        self.assertEqual(verdict(doc), "open")
        self.assertEqual(verdict(doc, "1:tcp:*:23"), "closed")

    def test_ingress_statement_named_for_every_listener(self):
        doc = ruleset([("in", ("filter", "input", 0, "drop"), []),
                       ("ing", ("filter", "ingress", 0, "accept"),
                        [[{"payload_mangle": None}]])])
        doc["nftables"][-1]["rule"]["expr"] = [{"mangle": {"key": P("ip", "daddr"), "value": "192.168.1.10"}}]
        lines, _js = report_doc(doc, "1:tcp:*:22,2:udp:*:53")
        self.assertIn("L\t1\tunknown\t0", lines)
        self.assertIn("L\t2\tunknown\t0", lines)
        u = u_records(lines)
        self.assertEqual([x[1] for x in u], ["1", "2"])
        self.assertEqual(u[0][2:6], ["outside", "inet t", "ing", "12"])
        self.assertEqual(u[0][6], "ip daddr set 192.168.1.10")

    def test_mark_from_ingress_is_named_unsure(self):
        doc = ruleset([("in", ("filter", "input", 0, "drop"), [[M(META("mark"), 1), ACCEPT]]),
                       ("ing", ("filter", "ingress", 0, "accept"),
                        [[{"mangle": {"key": META("mark"), "value": 1}}]])])
        lines, _js = report_doc(doc)
        self.assertIn("L\t1\tunknown\t0", lines)
        self.assertEqual(u_records(lines), [["U", "1", "unsure", "inet t", "in", "12", "meta mark 1 accept"]])

    def test_display_text_is_cleaned(self):
        doc = input_chain([[CT_MARK, M(META("iifname"), {"set": ["eth0", 'e\tvil"$(rm -rf /)\u00e9']}),
                            {"log": {"prefix": "secret text"}}, ACCEPT]])
        lines, _js = report_doc(doc)
        u = u_records(lines)
        self.assertEqual(len(u), 1)
        self.assertEqual(u[0][6], "ct mark 1 iifname { eth0, e?vil???rm?-rf?/?? } log accept")
        self.assertNotIn("secret", "\n".join(lines))
        self.assertTrue(all(" " <= ch <= "~" for ch in u[0][6]))
        # Long rules are cut.
        long = input_chain([[M(P("tcp", "dport"), {"set": list(range(1, 50))}), CT_MARK] + [{"counter": None}] * 40
                           + [ACCEPT]])
        u = u_records(report_doc(long, "1:tcp:*:1")[0])
        self.assertLessEqual(len(u[0][6]), fw.TEXT_MAX)
        self.assertTrue(u[0][6].endswith("..."))

    def test_unreadable_document_part_is_named(self):
        doc = input_chain([[DPORT22, ACCEPT]])
        doc["nftables"].append({"add": {"rule": {}}})
        lines, _js = report_doc(doc, "1:tcp:*:23")
        self.assertIn("L\t1\tunknown\t0", lines)
        self.assertEqual(u_records(lines), [["U", "1", "outside", "-", "-", "-", "ruleset has a add command"]])

    def test_stock_fixtures_are_all_known_shapes(self):
        # Every rule of every recorded firewalld ruleset is one this tool
        # reads; the only exceptions are two iptables-nft rules put there on
        # purpose: G4's xt match and F4's xt REDIRECT.
        seen = 0
        for leg, cid, d in fixture_cases():
            for root, _dirs, files in os.walk(d):
                if "ruleset.json.gz" not in files:
                    continue
                with gzip.open(os.path.join(root, "ruleset.json.gz")) as f:
                    rs = fw.load_ruleset(json.load(f))
                self.assertEqual(rs.odd_all, [], "%s/%s" % (leg, cid))
                # And one order: firewalld's own chains never tie.
                ev = fw.Evaluator(rs, fw.Host.from_json(HOST, RLN0))
                self.assertIsNone(ev.tie_many)
                if {t for _f, t, _c in rs.chains} == {"firewalld"}:
                    self.assertEqual(ev.nwalks, 1, "%s/%s" % (leg, cid))
                for c in rs.chains.values():
                    for r in c.rules:
                        seen += 1
                        if r.odd is not None:
                            self.assertIn((cid, r.table, r.chain),
                                          (("G4", "filter", "INPUT"), ("F4", "nat", "PREROUTING"),
                                           ("N3", "bscst", "in")))
                            # N3: "ct status" with an explicit == or !=.
                            self.assertTrue(any("xt" in e for e in r.expr) or (
                                r.expr[r.odd]["match"]["left"] == fw.CT_STATUS and r.expr[r.odd]["match"]["op"] != "in"))
        self.assertGreater(seen, 10000)


FIB_TYPE = {"fib": {"result": "type", "flags": ["daddr"]}}
UDP1900 = M(P("udp", "dport"), 1900)


def dnat_chain(*rules, prio=-100, name="pre"):
    return (name, ("nat", "prerouting", prio, "accept"), list(rules))


def to(addr, port=None, fam="ip"):
    v = {"addr": addr, "family": fam}
    if port is not None:
        v["port"] = port
    return {"dnat": v}


class Forwarded(unittest.TestCase):
    """A listener's own port sent on to another address (a container that
    publishes it): never closed or limited, and where it goes is said."""

    JELLY = M(P("tcp", "dport"), 8096)

    def ways(self, doc, spec):
        lines, js = report_doc(doc, spec)
        return [ln.split("\t")[2:] for ln in lines if ln.startswith("W\t1\t")], lines, js[0]

    def test_published_container_port_is_not_closed(self):
        doc = ruleset([dnat_chain([self.JELLY, to("10.88.0.2", 8096)]),
                       ("in", ("filter", "input", 0, "drop"), [])])
        ways, lines, js = self.ways(doc, "1:tcp:0.0.0.0:8096")
        self.assertIn("L\t1\tunknown\t0", lines)
        self.assertEqual(ways, [["forward", "10.88.0.2", "eth0", "ipv4", "any", "port 8096/tcp"]])
        self.assertEqual(u_records(lines), [])          # nothing here is unread
        self.assertEqual(js["explain"][0]["label"], "ipv4 forwarded to 10.88.0.2 port 8096/tcp")
        # The container's own port may be another one.
        doc = ruleset([dnat_chain([M(P("tcp", "dport"), 9000), to("10.88.0.2", 8096)]),
                       ("in", ("filter", "input", 0, "drop"), [])])
        self.assertEqual(self.ways(doc, "1:tcp:0.0.0.0:9000")[0],
                         [["forward", "10.88.0.2", "eth0", "ipv4", "any", "port 8096/tcp"]])
        # The container's port on this PC is not what is forwarded.
        self.assertEqual(verdict(doc, "1:tcp:0.0.0.0:8096"), "closed")
        # Nor is another port, nor another protocol.
        self.assertEqual(verdict(doc, "1:tcp:0.0.0.0:22"), "closed")
        self.assertEqual(verdict(doc, "1:udp:0.0.0.0:9000"), "closed")

    def test_ipv4_forwarded_ipv6_to_the_local_socket(self):
        doc = ruleset([dnat_chain([self.JELLY, to("10.88.0.2", 8096)]),
                       ("in", ("filter", "input", 0, "accept"), [])])
        ways, lines, _js = self.ways(doc, "1:tcp:*:8096")
        self.assertIn("L\t1\topen\t0", lines)
        self.assertEqual(sorted((w[0], w[3]) for w in ways), [("forward", "ipv4"), ("table", "ipv6")])
        # The local socket blocked over IPv6: still not closed.
        doc = ruleset([dnat_chain([self.JELLY, to("10.88.0.2", 8096)]),
                       ("in", ("filter", "input", 0, "drop"), [])])
        self.assertEqual(verdict(doc, "1:tcp:*:8096"), "unknown")
        self.assertEqual(verdict(doc, "1:tcp:[::]:8096"), "closed")
        # Forwarded over IPv6 too.
        doc = ruleset([dnat_chain([self.JELLY, to("fd17::2", 8096, "ip6")]),
                       ("in", ("filter", "input", 0, "drop"), [])])
        self.assertEqual(self.ways(doc, "1:tcp:[::]:8096")[0],
                         [["forward", "fd17::2", "eth0", "ipv6", "any", "port 8096/tcp"]])

    def test_only_some_sources_or_interfaces_forwarded(self):
        one = M(P("ip", "saddr"), "192.168.1.5")
        doc = ruleset([dnat_chain([one, self.JELLY, to("10.88.0.2")]),
                       ("in", ("filter", "input", 0, "drop"), [[M(P("ip", "saddr"), "192.168.1.6"), ACCEPT]])])
        ways, lines, _js = self.ways(doc, "1:tcp:0.0.0.0:8096")
        self.assertIn("L\t1\tunknown\t0", lines)       # one device limited, one forwarded
        self.assertEqual(sorted((w[0], w[4]) for w in ways),
                         [("forward", "192.168.1.5/32"), ("table", "192.168.1.6/32")])
        doc = ruleset([dnat_chain([M(META("iifname"), "wl0"), self.JELLY, to("10.88.0.2")]),
                       ("in", ("filter", "input", 0, "drop"), [])])
        self.assertEqual(verdict(doc, "1:tcp:0.0.0.0:8096"), "closed")
        self.assertEqual(verdict(doc, "1:tcp:0.0.0.0:8096", lan=("eth0", "wl0")), "unknown")

    def test_only_packets_to_the_listener_count(self):
        # What is sent to another address of this PC, or through it, is not
        # this listener's.
        doc = ruleset([dnat_chain([M(P("ip", "daddr"), "10.0.0.10"), self.JELLY, to("10.88.0.2")]),
                       ("in", ("filter", "input", 0, "drop"), [])])
        self.assertEqual(verdict(doc, "1:tcp:192.168.1.10:8096"), "closed")
        self.assertEqual(verdict(doc, "1:tcp:10.0.0.10:8096"), "unknown")
        doc = ruleset([dnat_chain([M(P("ip", "daddr"), "198.51.100.4"), self.JELLY, to("10.88.0.2")]),
                       ("in", ("filter", "input", 0, "drop"), [])])
        self.assertEqual(verdict(doc, "1:tcp:0.0.0.0:8096"), "closed")

    def test_dropped_before_the_forward_is_closed(self):
        doc = ruleset([("raw", ("filter", "prerouting", -300, "accept"), [[self.JELLY, DROP]]),
                       dnat_chain([self.JELLY, to("10.88.0.2")]),
                       ("in", ("filter", "input", 0, "drop"), [])])
        self.assertEqual(verdict(doc, "1:tcp:0.0.0.0:8096"), "closed")

    def test_a_forward_does_not_keep_a_wide_zone_entry(self):
        # The zone's wide range lets nothing in (dropped earlier): that a
        # port in it is forwarded is not the zone's doing.
        doc = ruleset([dnat_chain([self.JELLY, to("10.88.0.2")]),
                       ("in", ("filter", "input", 0, "drop"), [])])
        rs = fw.load_ruleset(doc)
        ev = fw.Evaluator(rs, fw.Host.from_json(HOST, RLN0))
        why = []
        self.assertFalse(fw.confirm_entry(ev, fw.Explainer(rs, fw.FwState()), "public", "8000-8100/tcp",
                                          ["eth0"], why))
        self.assertEqual(why, [])

    def test_a_forward_that_changes_is_seen_by_verify(self):
        a = verdicts(ruleset([dnat_chain([self.JELLY, to("10.88.0.2")]),
                              ("in", ("filter", "input", 0, "drop"), [])]), "1:tcp:0.0.0.0:8096")[0]
        b = verdicts(ruleset([dnat_chain([self.JELLY, to("10.88.0.3")]),
                              ("in", ("filter", "input", 0, "drop"), [])]), "1:tcp:0.0.0.0:8096")[0]
        self.assertNotEqual(fw.listener_sig(a), fw.listener_sig(b))


# --- ordinary software beside every recorded firewall --------------------------

PODMAN = "10.88.0.0/16"


def bind_trusted(doc, state, text):
    """The network text bound to zone trusted at run time, as Podman does it:
    the rules firewalld adds on the way in (2.3 dispatches in the POLICIES
    chains, and there also by destination; 2.5 in chains of their own), and
    its answers."""
    items, h = doc["nftables"], itertools.count(90000)
    addr, bits = text.split("/")
    net = {"prefix": {"addr": addr, "len": int(bits)}}
    chains = {o["chain"]["name"] for o in items if "chain" in o and o["chain"]["table"] == "firewalld"}

    def rules(name):
        return [o["rule"] for o in items if "rule" in o and o["rule"]["table"] == "firewalld" and o["rule"]["chain"] == name]

    def put(name, exprs, before=None):
        new = [{"rule": {"family": "inet", "table": "firewalld", "chain": name, "handle": next(h), "expr": x}} for x in exprs]
        at = next((i for i, o in enumerate(items) if before is not None and o.get("rule") is before), len(items))
        items[at:at] = new

    def chain(name, exprs):
        if name not in chains:
            items.append({"chain": {"family": "inet", "table": "firewalld", "name": name, "handle": next(h)}})
            put(name, exprs)

    def goes(r):
        return (r["expr"][-1].get("jump") or {}).get("target", "")
    saddr, daddr, old = M(P("ip", "saddr"), net), M(P("ip", "daddr"), net), "nat_PREROUTING_POLICIES" in chains
    for pre, base in (("mangle_PRE", "mangle_PREROUTING"), ("nat_PRE", "nat_PREROUTING"), ("filter_IN", "filter_INPUT")):
        zone = pre + "_trusted"
        for x in ("pre", "log", "deny", "allow", "post"):
            chain(zone + "_" + x, [])
        chain(zone, [[{"jump": {"target": "%s_%s" % (zone, x)}}] for x in ("pre", "log", "deny", "allow", "post")])
        if old:
            now, back = rules(base + "_POLICIES"), {"return": None}
            sources = [r["expr"][0] for r in now if goes(r).startswith(pre) and "policy" not in goes(r) and len(r["expr"]) == 2
                       and r["expr"][0]["match"]["left"] == P("ip", "saddr")]
            mine = [[{"jump": {"target": goes(r)}}] for r in now if len(r["expr"]) == 1 and "_policy_" in goes(r)]
            if pre != "filter_IN":
                for to in [M(P("ip", "daddr"), m["match"]["right"]) for m in sources] + [daddr]:
                    mine += [[to, {"jump": {"target": zone}}], [to, back]]
                for r in now:
                    if goes(r).startswith(pre) and "policy" not in goes(r) and not any(
                            "match" in e and e["match"]["left"] == P("ip", "daddr") for e in r["expr"]):
                        put(base + "_POLICIES", [r["expr"][:-1] + [daddr, x] for x in (r["expr"][-1], back)], r)
            mine += [[{"jump": {"target": zone}}], [{"accept": None} if pre == "filter_IN" else back]]
            put(base + "_POLICIES", [[saddr] + x for x in mine], now[0])
        else:
            to = zone + ("_to_HOST" if pre == "filter_IN" else "_dispatch")
            other = goes(rules(base + "_dispatch")[-1])
            chain(to, [[{"jump": {"target": x}}] for x in map(goes, rules(other)) if "_policy_" in x] + [[{"jump": {"target": zone}}], [ACCEPT]])
            put(base + "_dispatch", [[saddr, {"jump": {"target": to}}]], rules(base + "_dispatch")[0])
    active, live = state["runtime"]["active_zones"]["data"][0], state["runtime"]["zones"]["trusted"]["data"][0]
    active.setdefault("trusted", {"interfaces": [], "sources": []})["sources"].append(text)
    live["sources"] = {"type": "as", "data": (live.get("sources") or {"data": []})["data"] + [text]}


def dnat_only(port, addr):
    """A container's published port, as one dnat."""
    return ruleset([dnat_chain([M(P("tcp", "dport"), port), to(addr, port)])], table="ctr")


class OrdinarySoftware(unittest.TestCase):
    """The tables of a container with a published port, Tailscale and
    Waydroid beside every recorded firewall: what was known of a port stays
    known, and a port that could be blocked still can. Failing safe is not
    free: a port left "unknown" is one the person cannot close here."""

    # (podman: its network bound to the trusted zone.)
    OVERLAYS = (("netavark",), ("tailscale",), ("waydroid",), ("netavark", "tailscale", "waydroid"), ("podman", "netavark"))
    LINKS = {"podman": ("podman0", "10.88.0.1", 16), "netavark": ("podman0", "10.88.0.1", 16),
             "tailscale": ("tailscale0", "100.101.102.103", 32), "waydroid": ("waydroid0", "192.168.240.1", 24)}

    @staticmethod
    def recorded():
        """(name, folder, listeners) of every step of every fixture: the
        case's own, and a UDP one on the port of each on every TCP address."""
        for leg, cid, d in fixture_cases():
            spec = replay.load_json(os.path.join(d, "case.json")).get("listen") or ["1:tcp:*:22", "2:tcp:*:2222", "3:udp:*:40000"]
            spec = ",".join(spec + ["9%s:udp:*:%s" % (x.split(":")[0], x.split(":")[-1]) for x in spec if ":tcp:*:" in x])
            for root, _dirs, files in sorted(os.walk(d)):
                if "ruleset.json.gz" in files:
                    yield os.path.relpath(root, FIXTURES), root, fw.parse_listeners(spec)

    def tables(self, name):
        if name == "netavark":
            doc = replay.load_json(os.path.join(FIXTURES, "f45", "F5", "ruleset.json.gz"))
            return [o for o in doc["nftables"] for k, v in o.items() if v.get("name" if k == "table" else "table") == "netavark"]
        return {"tailscale": tailscale, "waydroid": waydroid}[name]()["nftables"][1:]

    def files(self, d, overlay):
        """(ruleset, addresses, sysctls, firewalld's answers) of the recorded
        step d with the overlay's tables, links and bindings beside it."""
        doc, host, sysctl, state = [replay.load_json(os.path.join(d, x)) for x in (
            "ruleset.json.gz", "host.json", "sysctl.json", "fwstate.json.gz")]
        for name in overlay:
            if name == "podman":
                bind_trusted(doc, state, PODMAN)
            else:
                doc["nftables"] += [{k: dict(v, **{"name" if k == "table" else "table": v["name" if k == "table" else "table"] + (
                    "" if name == "netavark" else "-" + name)}) for k, v in o.items()} for o in self.tables(name)]
        for i, a, n in sorted({self.LINKS[x] for x in overlay}):
            host.append({"ifname": i, "addr_info": [{"family": "inet", "local": a, "prefixlen": n, "scope": "global"}]})
        return doc, host, sysctl, state

    def say(self, d, listeners, overlay):
        """{id: what the report and the block fix make of each listener}."""
        doc, host, sysctl, state = self.files(d, overlay)
        rs, host, st = fw.load_ruleset(doc), fw.Host.from_json(host, sysctl), fw.FwState.from_doc(state)
        results = fw.report(rs, host, listeners, replay.LAN)
        ex = fw.Explainer(rs, st, False)
        plans = fw.keep_plans(ex, fw.Evaluator(rs, host), results, replay.LAN)
        return {L.id: dict(r, L=L, keep=plans[L.id][0], lose=plans[L.id][1], why=plans[L.id][2], said=fw.way_records(ex, L, r)) for L, r in results}

    @staticmethod
    def blockable(r):
        """As _fwr_blockable (checks/network.sh), and no reason against it."""
        return r["verdict"] == "open" and not r["why"] and all(w["kind"] not in ("unknown", "forward") and w["certain"] for w in r["said"])

    def worse(self, was, now, overlay):
        """What the overlay made worse for one listener, or None."""
        L = was["L"]
        if "netavark" in overlay and (L.proto, L.port) == ("tcp", 5000) and 4 in L.fams:
            # The container's published port: its IPv4 packets are sent on.
            if {(b.fam, fw.ip_str(b.daddr, 4), b.dport) for b in now["forwards"]} == {(4, "10.88.0.2", 5000)} and not now["reason"]:
                return None
        if now["verdict"] != was["verdict"]:
            # A LAN device that says it is a container gets into the trusted zone.
            new = [b for b in now["ways"] if "podman" in overlay and b.fam == 4 and any(x[2].startswith("filter_IN") and "trusted" in x[2] or x[
                2] == "filter_INPUT_POLICIES" for x in b.trail) and b.saddr.sub(fw.IS([fw.addr_span(PODMAN)[1:]])).empty()]
            if not (new and was["verdict"] != "open" and now["verdict"] == "open"):
                return "%s -> %s (%s)" % (was["verdict"], now["verdict"], now["reason"])
        for k in ("reason", "unsure", "why", "keep", "lose"):
            if now[k] != was[k]:
                return "%s: %s -> %s" % (k, was[k], now[k])
        return "cannot be blocked any more" if self.blockable(was) and not self.blockable(now) else None

    def test_nothing_known_gets_lost(self):
        bad, seen = [], 0
        for name, d, listeners in self.recorded():
            was = self.say(d, listeners, ())
            for overlay in self.OVERLAYS:
                if name.split("/")[1] in ("F5", "F6") and "netavark" in overlay or "B14" in name and "podman" in overlay:
                    continue        # has it already
                now = self.say(d, listeners, overlay)
                for i in was:
                    seen += 1
                    why = self.worse(was[i], now[i], overlay)
                    if why:
                        bad.append("%s + %s: %s:%d: %s" % (name, " + ".join(overlay), was[i]["L"].proto, was[i]["L"].port, why))
        self.assertEqual(bad, [], "\n".join(bad))
        self.assertGreater(seen, 1200)

    def test_the_binding_is_written_as_firewalld_does(self):
        # A recorded binding taken out and put back in by bind_trusted.
        for leg in ("f43", "f45"):
            d, net = os.path.join(FIXTURES, leg, "B1", "step2"), "198.18.0.0"
            real, state = [replay.load_json(os.path.join(d, x)) for x in ("ruleset.json.gz", "fwstate.json.gz")]

            def shape(doc):
                out = {}
                for o in doc["nftables"]:
                    if "rule" in o and o["rule"]["chain"].startswith(("mangle_PRE", "nat_PRE", "filter_IN")):
                        out.setdefault(o["rule"]["chain"], []).append(o["rule"]["expr"])
                return out
            bare = {"nftables": [o for o in real["nftables"] if net not in json.dumps(o) and not any(
                "_trusted" in v.get("chain", v.get("name", "")) for v in o.values())]}
            bind_trusted(bare, state, net + "/25")
            self.assertEqual(shape(bare), shape(real), leg)


class RuledOut(unittest.TestCase):
    """A rule applies only when all its matches do: one that certainly fails
    for a packet ends the rule, and nothing another part of it is unsure
    about stays behind, in every order of them."""

    # What is not known (all of it "ingress" with a mark an ingress chain may set).
    UNSURE = (M(P("ip", "daddr"), "224.0.0.251"), M(P("ip6", "daddr"), {"prefix": {"addr": "fe80::", "len": 64}}),
              M(P("ip", "daddr"), {"prefix": {"addr": "192.168.1.0", "len": 24}}), M(P("ip", "daddr"), "192.168.1.10", "!="),
              M(FIB_TYPE, "local"), M(FIB_TYPE, {"set": ["broadcast", "multicast"]}), M(META("pkttype"), "broadcast"),
              M(META("pkttype"), "unicast", "!="), M(META("mark"), 1), M(META("mark"), 1, "!="), M(P("ip6", "nexthdr"), "udp"),
              M({"concat": [P("ip", "daddr"), P("udp", "dport")]}, {"set": [{"concat": ["224.0.0.251", 1900]}]}),
              CT_MARK, {"xt": {"type": "match", "name": "time"}}, {"quota": {"val": 5, "val_unit": "mbytes"}},
              {"limit": {"rate": 5, "per": "minute"}})
    FAILS = (M(P("udp", "dport"), 546), M(META("l4proto"), "tcp"), M(META("iifname"), "wl0"),
             M({"ct": {"key": "state"}}, "established", "in"))
    INGRESS = ("ing", ("filter", "ingress", 0, "accept"), [[{"mangle": {"key": META("mark"), "value": 1}}]])
    ONE = [M(P("ip", "saddr"), "192.168.1.5"), ACCEPT]

    def said(self, rules, after, policy, spec="1:udp:*:1900"):
        # Asked where a jump leads too, and with what the chain does then.
        r = verdicts(ruleset([("sub", None, rules), ("in", ("filter", "input", 0, policy), rules + [[{"jump": {"target": "sub"}}]] + after),
                              self.INGRESS]), spec)[0]
        return r["verdict"], r["reason"], r["unsure"], r["unknowns"], r["ratelimited"], sorted(json.dumps(
            dict(fw.way_json(b), rules=0, lims=len(b.lims)), sort_keys=True) for b in fw.merged_ways(r["ways"]))

    def test_a_match_that_fails_leaves_nothing_unsure(self):
        n = 0
        for after, policy, want in (([[UDP1900, ACCEPT]], "drop", "open"), ([], "drop", "closed"), ([self.ONE], "drop", "limited")):
            alone = self.said([], after, policy)
            self.assertEqual(alone[0], want)
            for (a, b), f in itertools.product(itertools.product(self.UNSURE, (None,) + self.UNSURE), self.FAILS):
                parts = [x for x in (a, b, {"counter": None}, f) if x is not None]
                for order in (parts, parts[::-1], [a, f] + ([b] if b else [])):
                    for act in (ACCEPT, DROP):
                        n += 1
                        if self.said([order + [act]], after, policy) != alone:
                            self.fail("%s with %s" % (want, fw.rule_text(fw.Rule("inet", "t", "in", 1, order + [act]))))
        self.assertGreater(n, 10000)

    def test_a_source_it_is_not_for_stays_sure(self):
        # Only the device the rule names is unsure, whatever comes first.
        one = M(P("ip", "saddr"), "192.168.1.5")
        for order in ([CT_MARK, one], [one, CT_MARK], [M(META("mark"), 1), one], [M(META("pkttype"), "broadcast"), one]):
            r = verdicts(ruleset([("in", ("filter", "input", 0, "drop"), [order + [DROP], [UDP1900, ACCEPT]]), self.INGRESS]), "1:udp:0.0.0.0:1900")[0]
            self.assertEqual(r["verdict"], "open")
            sure = fw.IS.of([iv for b in r["ways"] if not b.unc for iv in b.saddr.iv])
            self.assertTrue(sure.has(fw.ip_int("192.168.1.6", 4)))
            self.assertEqual(sure.has(fw.ip_int("192.168.1.5", 4)), "pkttype" in json.dumps(order))

    def test_what_is_unsure_stays_so(self):
        # The same matches with one that holds: never taken as decided.
        for a in self.UNSURE[5:10] + self.UNSURE[11:15]:
            for order in ([a, UDP1900], [UDP1900, a]):
                with self.subTest(rule=order):
                    self.assertEqual(self.said([order + [ACCEPT]], [], "drop")[0], "unknown")
        # A part that may change the packet is not a match: what follows it
        # does not undo it.
        self.assertEqual(self.said([[{"notrack": None}, self.FAILS[0], DROP]], [], "drop")[0], "unknown")

    def test_a_jump_that_does_nothing_leaves_nothing_unsure(self):
        # netavark's: "fib daddr type local jump ..." and no port of ours there.
        doc = ruleset([dnat_chain([M(FIB_TYPE, "local"), {"jump": {"target": "HOSTPORT"}}]),
                       ("HOSTPORT", None, [[M(P("udp", "dport"), 53), to("10.88.0.2", 53)]]),
                       ("in", ("filter", "input", 0, "drop"), [self.ONE])])
        self.assertEqual(verdict(doc, "1:udp:*:1900"), "limited")
        # Its own port published: a broadcast is not sent on, so not limited.
        self.assertEqual(verdict(doc, "1:udp:*:53"), "unknown")


class BareStar(unittest.TestCase):
    """nft -j writes a set's catch-all element as "*": outside what this
    tool reads, whatever the key; never taken as a name."""

    def test_vmaps(self):
        for key, first, other in (({"ct": {"key": "state"}}, "established", "invalid"),
                                  (META("l4proto"), "udp", "sctp"), (META("iif"), "lo", "wl0"),
                                  (META("iifname"), "lo", "wl0"), (META("nfproto"), "arp", "x"),
                                  (P("tcp", "dport"), 80, 81), (P("ip", "saddr"), "10.1.1.1", "10.1.1.2"),
                                  (META("pkttype"), "broadcast", "multicast"), (META("mark"), 5, 6)):
            star = {"vmap": {"key": key, "data": {"set": [[first, DROP], [other, DROP], ["*", ACCEPT]]}}}
            with self.subTest(key=key):
                doc = input_chain([[star]])
                self.assertEqual(verdict(doc, "1:tcp:0.0.0.0:22"), "unknown")
                u = u_records(report_doc(doc, "1:tcp:0.0.0.0:22")[0])
                self.assertEqual([x[2] for x in u], ["outside"])
                self.assertIn("* : accept", u[0][6])
                # Without it, the same map stays decided.
                star["vmap"]["data"]["set"].pop()
                self.assertEqual(verdict(input_chain([[star]]), "1:tcp:0.0.0.0:22"), "closed")

    def test_catch_all_first_and_with_attributes(self):
        doc = input_chain([[{"vmap": {"key": META("iifname"), "data": {"set": [["*", DROP], ["eth0", ACCEPT]]}}}]])
        self.assertEqual(verdict(doc), "unknown")
        star = {"elem": {"val": "*", "counter": {"packets": 0, "bytes": 0}}}
        doc = input_chain([[M(META("l4proto"), {"set": ["udp", star]}), ACCEPT]])
        self.assertEqual(verdict(doc), "unknown")

    def test_sets_named_and_anonymous(self):
        self.assertEqual(verdict(input_chain([[M(META("l4proto"), {"set": ["udp", "*"]}), ACCEPT]])), "unknown")
        self.assertEqual(verdict(input_chain([[M(META("l4proto"), {"set": ["udp", "*"]}, "!="), DROP]],
                                             policy="accept")), "unknown")
        for typ, left, elems in (("inet_proto", META("l4proto"), ["udp", "*"]),
                                 ("ifname", META("iifname"), ["wl0", "*"]),
                                 ("ipv4_addr", P("ip", "saddr"), ["10.1.1.1", {"elem": {"val": "*", "timeout": 5}}])):
            sets = [{"name": "s", "type": typ, "elem": elems}]
            doc = ruleset([("in", ("filter", "input", 0, "drop"), [[M(left, "@s"), ACCEPT]])], sets)
            with self.subTest(typ=typ):
                self.assertEqual(verdict(doc), "unknown")
                self.assertEqual([x[2] for x in u_records(report_doc(doc)[0])], ["outside"])

    def test_named_map(self):
        doc = input_chain([[{"vmap": {"key": META("iifname"), "data": "@m"}}]])
        doc["nftables"].insert(2, {"map": {"family": "inet", "table": "t", "name": "m", "type": "ifname",
                                           "map": "verdict", "handle": 2, "elem": [["lo", ACCEPT], ["*", ACCEPT]]}})
        self.assertEqual(verdict(doc), "unknown")
        self.assertEqual([x[2] for x in u_records(report_doc(doc)[0])], ["outside"])

    def test_catch_all_in_a_concatenation(self):
        doc = input_chain([[M({"concat": [META("iifname"), P("tcp", "dport")]},
                              {"set": [{"concat": ["*", 22]}]}), ACCEPT]])
        self.assertEqual(verdict(doc), "unknown")

    def test_a_forward_behind_one_is_not_ruled_out(self):
        # "udp or anything" passes TCP: 9090 may be sent to 22.
        doc = ruleset([dnat_chain([M(META("l4proto"), {"set": ["udp", "*"]}), M(P("th", "dport"), 9090),
                                   {"redirect": {"port": 22}}]),
                       ("in", ("filter", "input", 0, "drop"), [[M({"ct": {"key": "status"}}, "dnat", "in"), ACCEPT]])])
        self.assertEqual(verdict(doc), "unknown")

    def test_interface_wildcards_stay_read(self):
        doc = input_chain([[M(META("iifname"), {"set": ["vir*", "eth*"]}), DPORT22, ACCEPT]])
        self.assertEqual(verdict(doc), "open")
        doc = input_chain([[M(META("iifname"), "vir*"), DPORT22, ACCEPT]])
        self.assertEqual(verdict(doc), "closed")


class TiedOrders(unittest.TestCase):
    def test_orders_that_let_in_other_devices_are_not_one_result(self):
        # Limited in both orders, but .2 gets in only when "b" runs first.
        a = ("a", ("filter", "input", 0, "drop"),
             [[M(P("ip", "saddr"), "192.168.1.3"), ACCEPT],
              [M(META("mark"), 1), M(P("ip", "saddr"), "192.168.1.2"), ACCEPT]])
        b = ("b", ("filter", "input", 0, "accept"),
             [[M(P("ip", "saddr"), "192.168.1.2"), {"mangle": {"key": META("mark"), "value": 1}}]])
        for chains in ([a, b], [b, a]):
            lines, _js = report_doc(ruleset(chains), "1:tcp:0.0.0.0:22")
            self.assertIn("L\t1\tunknown\t0", lines)
            self.assertEqual([(u[2], u[4]) for u in u_records(lines)], [("unsure", x[0]) for x in chains])

    def test_what_one_order_alone_leaves_unsure_is_kept(self):
        # Open over IPv4 in both orders; IPv6 may get in when "b" runs first.
        a = ("a", ("filter", "input", 0, "drop"), [[M(META("nfproto"), "ipv4"), ACCEPT], [M(META("mark"), 2), ACCEPT]])
        b = ("b", ("filter", "input", 0, "accept"), [[M(META("nfproto"), "ipv6"), CT_MARK, {"mangle": {"key": META("mark"), "value": 2}}]])
        for chains in ([a, b], [b, a]):
            r = verdicts(ruleset(chains))[0]
            self.assertEqual((r["verdict"], [u[0][2] for u in r["unsure"]]), ("open", ["b"]))

    def test_orders_that_split_the_same_devices_differently_agree(self):
        net = M(P("ip", "saddr"), {"set": ["192.168.1.2", "192.168.1.3"]})
        a = ("a", ("filter", "input", 0, "drop"), [[net, ACCEPT]])
        b = ("b", ("filter", "input", 0, "accept"),
             [[M(P("ip", "saddr"), "192.168.1.2"), {"mangle": {"key": META("mark"), "value": 1}}]])
        doc = ruleset([a, b])
        self.assertEqual(verdict(doc, "1:tcp:0.0.0.0:22"), "limited")
        self.assertEqual(u_records(report_doc(doc, "1:tcp:0.0.0.0:22")[0]), [])


class NeverFalselyClosed(unittest.TestCase):
    """Shapes whose effect the walk cannot pin down: never closed/limited."""

    def test_socket_on_a_broadcast_address_that_was_not_read(self):
        doc = input_chain([], policy="accept")
        L = fw.parse_listeners("1:udp:192.168.1.255:5353")

        def ask(info, spec=L, rules=doc):
            host = fw.Host.from_json([{"ifname": "eth0", "addr_info": [info]}], RLN0)
            return fw.report(fw.load_ruleset(rules), host, spec, ["eth0"])[0][1]
        base = {"family": "inet", "local": "192.168.1.10"}
        self.assertEqual(ask(dict(base, prefixlen=24))["verdict"], "unknown")
        res = ask(base)
        self.assertEqual(res["verdict"], "unknown")
        self.assertIn("broadcast address", res["reason"])
        # Its own address, loopback and TCP are no broadcast.
        for spec in ("1:tcp:192.168.1.255:5353", "1:udp:127.0.0.1:5353"):
            self.assertEqual(ask(base, fw.parse_listeners(spec))["verdict"], "closed", spec)
        self.assertEqual(ask(base, fw.parse_listeners("1:udp:192.168.1.10:5353"), input_chain([]))["verdict"],
                         "closed")

    def test_fib_local_drop_lets_broadcast_through(self):
        # Only a unicast destination is walked; a broadcast or multicast
        # datagram is not "local" and gets past the drop.
        doc = input_chain([[M(FIB_TYPE, "local"), DROP], [UDP1900, ACCEPT]])
        self.assertEqual(verdict(doc, "1:udp:*:1900"), "unknown")
        self.assertIn(("accept", True), packet(doc, 4, "192.168.1.20", "255.255.255.255", 1900, "udp"))
        # Not for TCP, and not for a listener bound to one unicast address.
        self.assertEqual(verdict(input_chain([[M(FIB_TYPE, "local"), DROP], [DPORT22, ACCEPT]])), "closed")
        self.assertEqual(verdict(doc, "1:udp:192.168.1.10:1900"), "closed")

    def test_fib_not_local_accept_is_unsure_for_udp(self):
        doc = input_chain([[M(FIB_TYPE, "local", "!="), UDP1900, ACCEPT]])
        self.assertEqual(verdict(doc, "1:udp:*:1900"), "unknown")

    def test_daddr_match_that_differs_for_broadcast(self):
        # Every unicast address of this PC dropped, none of them broadcast.
        doc = input_chain([[M(P("ip", "daddr"), {"set": ["192.168.1.10", "10.0.0.10"]}), DROP],
                           [UDP1900, ACCEPT]])
        self.assertEqual(verdict(doc, "1:udp:0.0.0.0:1900"), "unknown")
        self.assertIn(("accept", True), packet(doc, 4, "192.168.1.20", "192.168.1.255", 1900, "udp"))
        # The same result for every destination: decided.
        doc = input_chain([[M(P("ip", "daddr"), {"prefix": {"addr": "0.0.0.0", "len": 0}}), DROP],
                           [UDP1900, ACCEPT]])
        self.assertEqual(verdict(doc, "1:udp:0.0.0.0:1900"), "closed")

    def test_directed_broadcast_without_broadcast_field(self):
        # ip -j may leave "broadcast" out (the harness's host.json does).
        host = fw.Host.from_json(HOST, RLN0)
        self.assertIn(fw.ip_int("192.168.1.255", 4), host.bcasts)
        self.assertIn(fw.ip_int("10.0.0.255", 4), host.bcasts)
        self.assertNotIn(fw.ip_int("127.255.255.255", 4), host.bcasts)
        p2p = fw.Host.from_json([{"ifname": "x", "addr_info": [
            {"family": "inet", "local": "10.1.1.0", "prefixlen": 31}]}])
        self.assertEqual(p2p.bcasts, set())
        doc = input_chain([[M(P("ip", "daddr"), "192.168.1.255"), UDP1900, ACCEPT]])
        self.assertEqual(verdict(doc, "1:udp:*:1900"), "unknown")

    def test_broadcast_not_readable_is_never_closed(self):
        # Neither a usable prefix length nor a broadcast address: the
        # subnet's broadcast is not known, so a UDP port on every address
        # is not called closed.
        doc = input_chain([[DROP], [M(P("ip", "daddr"), "192.168.1.255"), UDP1900, ACCEPT]])
        for a in ({"family": "inet", "local": "192.168.1.10"},
                  {"family": "inet", "local": "192.168.1.10", "prefixlen": "24"}):
            host = fw.Host.from_json([{"ifname": "eth0", "addr_info": [a]}], RLN0)
            res = fw.report(fw.load_ruleset(doc), host, fw.parse_listeners("1:udp:*:1900"), ["eth0"])
            self.assertEqual(res[0][1]["verdict"], "unknown", a)
        host = fw.Host.from_json([{"ifname": "eth0", "addr_info": [
            {"family": "inet", "local": "192.168.1.10", "prefixlen": 24}]}], RLN0)
        self.assertFalse(host.bcast_unread)
        # TCP is not sent to a broadcast address: still closed.
        res = fw.report(fw.load_ruleset(doc), fw.Host.from_json([{"ifname": "eth0", "addr_info": [
            {"family": "inet", "local": "192.168.1.10"}]}], RLN0), fw.parse_listeners("1:tcp:*:1900"), ["eth0"])
        self.assertEqual(res[0][1]["verdict"], "closed")

    def test_chain_without_a_readable_hook(self):
        for hook in (None, 3, "absent"):
            doc = ruleset([("pre", ("nat", hook, -100, "accept"),
                            [[M(P("tcp", "dport"), 8080), {"dnat": {"family": "ip", "addr": "192.168.1.10",
                                                                     "port": 22}}]]),
                           ("in", ("filter", "input", 0, "drop"), [[M(P("tcp", "dport"), 8080), ACCEPT]])])
            if hook == "absent":
                del doc["nftables"][2]["chain"]["hook"]
            with self.subTest(hook=hook):
                rs = fw.load_ruleset(doc)
                self.assertTrue(rs.unsure)
                self.assertEqual(verdict(doc), "unknown")

    def test_set_filled_at_run_time(self):
        # A port knock: 1234 adds the source to @ok, @ok may then reach 22.
        knock = [M(P("tcp", "dport"), 1234),
                 {"set": {"op": "add", "elem": P("ip", "saddr"), "set": "@ok"}}, DROP]
        use = [M(P("ip", "saddr"), "@ok"), DPORT22, ACCEPT]
        for elems in ([], ["192.168.1.20"]):
            doc = input_chain([knock, use])
            doc["nftables"].insert(2, {"set": {"family": "inet", "table": "t", "name": "ok",
                                               "type": "ipv4_addr", "handle": 2, "elem": elems}})
            with self.subTest(elems=elems):
                self.assertEqual(verdict(doc), "unknown")
                lines, _js = report_doc(doc)
                self.assertIn("outside", [u[2] for u in u_records(lines)])
        # Flagged dynamic, filled by a rule we do not even see.
        doc = input_chain([use])
        doc["nftables"].insert(2, {"set": {"family": "inet", "table": "t", "name": "ok", "type": "ipv4_addr",
                                           "handle": 2, "flags": ["dynamic"], "elem": []}})
        self.assertEqual(verdict(doc), "unknown")
        # A fixed set stays decided.
        doc = input_chain([use])
        doc["nftables"].insert(2, {"set": {"family": "inet", "table": "t", "name": "ok", "type": "ipv4_addr",
                                           "handle": 2, "elem": []}})
        self.assertEqual(verdict(doc), "closed")

    def test_ip6_nexthdr_is_not_the_transport(self):
        # A packet with an extension header first does not match "nexthdr tcp".
        doc = input_chain([[M(P("ip6", "nexthdr"), "tcp", "!="), DPORT22, ACCEPT]])
        self.assertEqual(verdict(doc, "1:tcp:*:22"), "unknown")
        doc = input_chain([[M(P("ip6", "nexthdr"), "tcp"), DROP], [DPORT22, ACCEPT]], policy="drop")
        self.assertEqual(verdict(doc), "open")      # IPv4 gets in for sure
        self.assertEqual(verdict(doc, "1:tcp::::22"), "unknown")

    def test_ct_state_plain_list_form(self):
        lst = M({"ct": {"key": "state"}}, ["established", "related"], "in")
        doc = input_chain([[lst, ACCEPT], [DPORT22, ACCEPT]])
        rs = fw.load_ruleset(doc)
        self.assertEqual([r.odd for c in rs.chains.values() for r in c.rules], [None, None])
        self.assertEqual(verdict(doc), "open")
        self.assertEqual(verdict(doc, "1:tcp:*:23"), "closed")
        self.assertEqual(u_records(report_doc(doc, "1:tcp:*:23")[0]), [])
        # "new" is in the list: a new connection gets in.
        doc = input_chain([[M({"ct": {"key": "state"}}, ["new", "established"], "in"), ACCEPT]])
        self.assertEqual(verdict(doc, "1:tcp:*:23"), "open")
        # A list anywhere else is still outside what this tool reads.
        doc = input_chain([[M(P("tcp", "dport"), [22, 23], "in"), ACCEPT]])
        self.assertEqual(verdict(doc), "unknown")

    def test_alarm_is_not_swallowed(self):
        self.assertFalse(issubclass(fw.Alarm, Exception))
        orig = fw.evaluate_listener

        def boom(*_a, **_k):
            raise fw.Alarm("time budget")
        fw.evaluate_listener = boom
        try:
            with self.assertRaises(fw.Alarm):
                verdicts(input_chain([[DPORT22, ACCEPT]]))
        finally:
            fw.evaluate_listener = orig

    def test_zone_decides_by_exact_chain_name(self):
        st = fw.FwState()
        st.zones = {"x": {}, "x_allow": {}}
        ex = fw.Explainer(None, st)
        b = fw.new_branch(4, "eth0", 1, "tcp", 22)
        b.trail = (("inet", "firewalld", "filter_IN_x_allow", 5),)
        # filter_IN_x_allow is both x's allow chain and x_allow's own chain.
        self.assertTrue(ex.zone_decides(b, "x"))
        self.assertTrue(ex.zone_decides(b, "x_allow"))
        self.assertFalse(ex.zone_decides(b, "y"))
        b.trail = (("inet", "firewalld", "filter_IN_x", 5),)
        self.assertTrue(ex.zone_decides(b, "x"))
        self.assertFalse(ex.zone_decides(b, "x", target=False))
        b.trail = (("inet", "other", "filter_IN_x_allow", 5),)
        self.assertFalse(ex.zone_decides(b, "x"))


class TimeBudgets(unittest.TestCase):
    def test_budgets_fit_inside_the_alarm(self):
        # Collecting, the shared walks and the keepers' walks one after the
        # other, with time left for start-up and output before the alarm.
        total = fw.COLLECT_BUDGET + fw.TIME_BUDGET + fw.KEEP_BUDGET
        self.assertLessEqual(total + 5, fw.ALARM)
        self.assertLessEqual(fw.CMD_TIMEOUT, fw.COLLECT_BUDGET)


if __name__ == "__main__":
    unittest.main(verbosity=1)
