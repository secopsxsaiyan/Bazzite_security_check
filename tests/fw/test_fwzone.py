#!/usr/bin/python3 -I
"""Unit tests for the zone fixes, plan phase 6: lib/fwreach.py zone entries
(rule keys, mapping entries to their rules, "report --zone Z --drop"),
unused port entries (E records), "gate narrow" and "verify --zone" over the
harness fixtures, and the scripts checks/network.sh writes
(_zone_narrow_script, _zone_narrow_undo), run with stand-ins for
firewall-cmd and lib/fwreach.py. stdlib unittest and bash; no root, nothing
live, no firewall touched.

    python3 -I tests/fw/test_fwzone.py        (make test-fw-unit)
"""

import copy
import gzip
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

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

FWZ = "FedoraWorkstation"
WIDE = "port:1025-65535/tcp,port:1025-65535/udp"
SPEC = "1:tcp:*:80,2:tcp:*:2222,3:udp:*:40000,4:tcp:*:22,5:tcp:*:5000"


def fx(case, leg="f45"):
    return os.path.join(FIXTURES, leg, case)


def gz(path):
    with gzip.open(path, "rb") as f:
        return json.loads(f.read())


def fwstate(case):
    return gz(os.path.join(fx(case), "fwstate.json.gz"))


def ruleset_doc(case):
    return gz(os.path.join(fx(case), "ruleset.json.gz"))


def args(case, spec=SPEC, **kw):
    d = fx(case)
    a = {"listeners": spec, "lan": "vh", "ruleset-file": os.path.join(d, "ruleset.json.gz"),
         "host-file": os.path.join(d, "host.json"), "sysctl-file": os.path.join(d, "sysctl.json"),
         "fwstate-file": os.path.join(d, "fwstate.json.gz")}
    a.update(kw)
    return a


def report(case, spec=SPEC, **kw):
    return fw.build_report(args(case, spec, **kw), rich=False)


def verdicts(doc):
    return dict((L.port, r["verdict"]) for L, r, _w, _k, _d in doc["listeners"])


def as_json(doc):
    return json.loads(json.dumps(fw.report_json(doc)))


def sv(sig, value):
    return {"type": sig, "data": value}


def set_zone(doc, zone, both=True, **settings):
    """The firewalld state document with these zone settings replaced
    (runtime, and saved too when both)."""
    doc = copy.deepcopy(doc)
    views = [doc["runtime"]["zones"]] + ([doc["permanent"]["zones"]] if both else [])
    for v in views:
        d = v[zone]["data"][0]
        for k, val in settings.items():
            if k in ("ports", "source_ports"):
                d[k] = sv("a(ss)", val)
            elif k in ("services", "protocols", "rules_str"):
                d[k] = sv("as", val)
            else:
                d[k] = sv("s", val)
    return doc


def state(doc):
    return fw.FwState.from_doc(doc)


def rule(*expr):
    return fw.Rule("inet", "firewalld", "filter_IN_x_allow", 1, list(expr))


def m(left, right):
    return {"match": {"op": "==", "left": left, "right": right}}


ACCEPT = {"accept": None}


class Entries(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(fw.parse_entries("port:1025-65535/tcp,protocol:udp,service:ssh,port:22/tcp,port:22/tcp"),
                         [("port", "1025-65535/tcp"), ("protocol", "udp"), ("service", "ssh"), ("port", "22/tcp")])
        self.assertEqual(fw.parse_entries(""), [])
        for bad in ("port:0/tcp", "port:70000/tcp", "port:20-10/tcp", "port:22/icmp", "port:22", "ports:22/tcp",
                    "service:-x", "service:a b", "service:a'b", "protocol:TCP", "protocol:", "x", "service:$(id)"):
            with self.assertRaises(ValueError, msg=bad):
                fw.parse_entries(bad)

    def test_rule_keys(self):
        tcp22 = m({"payload": {"protocol": "tcp", "field": "dport"}}, 22)
        rng = m({"payload": {"protocol": "udp", "field": "dport"}}, {"range": [1025, 65535]})
        d6 = m({"payload": {"protocol": "ip6", "field": "daddr"}}, {"prefix": {"addr": "fe80::", "len": 64}})
        d4 = m({"payload": {"protocol": "ip", "field": "daddr"}}, "224.0.0.251")
        l4 = m({"meta": {"key": "l4proto"}}, "udp")
        self.assertEqual(fw.rule_key(rule(tcp22, ACCEPT)), ("port", "tcp", "22", None))
        self.assertEqual(fw.rule_key(rule(rng, ACCEPT)), ("port", "udp", "1025-65535", None))
        self.assertEqual(fw.rule_key(rule(d6, tcp22, ACCEPT)), ("port", "tcp", "22", "fe80::/64"))
        self.assertEqual(fw.rule_key(rule(d4, tcp22, ACCEPT)), ("port", "tcp", "22", "224.0.0.251/32"))
        self.assertEqual(fw.rule_key(rule(l4, ACCEPT)), ("proto", "udp"))
        saddr = m({"payload": {"protocol": "ip", "field": "saddr"}}, "10.0.0.1")
        for r in (rule(tcp22, {"ct helper": "x"}), rule(saddr, tcp22, ACCEPT), rule(tcp22, {"drop": None}),
                  rule(tcp22, {"limit": {"rate": 1}}, ACCEPT), rule(ACCEPT), rule(d6, l4, ACCEPT),
                  rule({"match": {"op": "!=", "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                                  "right": 22}}, ACCEPT)):
            self.assertIsNone(fw.rule_key(r), r.expr)

    def test_entry_refs_fedora_workstation(self):
        st, rs = state(fwstate("Z2")), fw.load_ruleset(ruleset_doc("Z2"))
        refs, why = fw.entry_refs(rs, st, FWZ, fw.parse_entries(WIDE))
        self.assertIsNone(why)
        self.assertEqual(len(refs), 2)
        # samba-client includes netbios-ns: its 138/udp and netbios-ns's
        # 137/udp (the ct helper rule is not an accept).
        refs, why = fw.entry_refs(rs, st, FWZ, fw.parse_entries("service:samba-client"))
        self.assertEqual(len(refs), 2)
        # dhcpv6-client's rule has a destination (fe80::/64).
        refs, why = fw.entry_refs(rs, st, FWZ, fw.parse_entries("service:dhcpv6-client"))
        self.assertEqual(len(refs), 1)
        for e in ("port:22/tcp", "service:mdns", "protocol:tcp"):
            refs, why = fw.entry_refs(rs, st, FWZ, fw.parse_entries(e))
            self.assertIsNone(refs)
            self.assertIn("is not in zone", why)

    def test_entry_refs_protocol_and_includes(self):
        st, rs = state(fwstate("R18")), fw.load_ruleset(ruleset_doc("R18"))
        refs, why = fw.entry_refs(rs, st, "public", fw.parse_entries("protocol:udp,service:bsca"))
        self.assertIsNone(why)
        self.assertEqual(len(refs), 2)

    def test_entry_refs_not_as_the_settings_say(self):
        rs = fw.load_ruleset(ruleset_doc("Z2"))
        # The settings say a port entry 22/tcp too (the ssh service makes
        # the same rule): two rules expected, one found.
        doc = set_zone(fwstate("Z2"), FWZ, ports=[["1025-65535", "udp"], ["1025-65535", "tcp"], ["22", "tcp"]])
        refs, why = fw.entry_refs(rs, state(doc), FWZ, fw.parse_entries("port:22/tcp"))
        self.assertIsNone(refs)
        self.assertIn("not as its settings say", why)
        # A rich rule that cannot be read: nothing is mapped.
        doc = set_zone(fwstate("Z2"), FWZ, rules_str=['rule port port="22" protocol="tcp" accept "'])
        refs, why = fw.entry_refs(rs, state(doc), FWZ, fw.parse_entries(WIDE))
        self.assertIsNone(refs)
        # An accept rich rule with a destination on a port being removed.
        doc = set_zone(fwstate("Z2"), FWZ, rules_str=[
            'rule destination address="198.18.0.1" port port="1025-65535" protocol="tcp" accept'])
        refs, why = fw.entry_refs(rs, state(doc), FWZ, fw.parse_entries("port:1025-65535/tcp"))
        self.assertIsNone(refs)
        self.assertIn("cannot be told apart", why)


class Drop(unittest.TestCase):
    def test_without_the_wide_ranges(self):
        self.assertEqual(verdicts(report("Z2")), {80: "closed", 2222: "open", 40000: "open", 22: "open", 5000: "open"})
        doc = report("Z2", zone=FWZ, drop=WIDE)
        self.assertEqual(doc["drop"], {"zone": FWZ, "entries": ["port:1025-65535/tcp", "port:1025-65535/udp"],
                                       "ok": True, "why": ""})
        self.assertEqual(verdicts(doc), {80: "closed", 2222: "closed", 40000: "closed", 22: "open", 5000: "closed"})
        self.assertEqual(as_json(doc)["drop"]["ok"], True)
        # A service: ssh's rule goes, 22 is closed.
        doc = report("Z2", zone=FWZ, drop="service:ssh")
        self.assertEqual(verdicts(doc)[22], "closed")

    def test_not_mapped_changes_nothing(self):
        doc = report("Z2", zone=FWZ, drop="port:22/tcp")
        self.assertFalse(doc["drop"]["ok"])
        self.assertEqual(verdicts(doc)[2222], "open")
        self.assertIn("N\t--drop: port:22/tcp is not in zone FedoraWorkstation", fw.report_tsv(doc))

    def test_zone_lists_are_never_cut(self):
        # bash ticks the zone's entries from these fields: a cut one would
        # leave the entries past the cut in the zone unseen.
        doc = report("Z2", zone=FWZ, drop=WIDE)
        z = [x for x in doc["zones"] if x["zone"] == FWZ][0]
        z["services"] = ["service-with-a-long-name-%02d" % i for i in range(40)]
        z["sources"] = ["198.18.%d.%d/32" % (i // 200, i % 200) for i in range(60)]
        line = [x for x in fw.report_tsv(doc).splitlines() if x.startswith("Z\t%s\t" % FWZ)][0].split("\t")
        self.assertEqual(line[9].split(), z["services"])
        self.assertEqual(line[5].split(), z["sources"])
        self.assertNotIn("unread", line[2].split(","))
        # Past the bounds: unread (so no zone fix is planned), not cut.
        z["ports"] = ["%d/tcp" % p for p in range(1, fw.ZLIST_MAX + 2)]
        line = [x for x in fw.report_tsv(doc).splitlines() if x.startswith("Z\t%s\t" % FWZ)][0].split("\t")
        self.assertIn("unread", line[2].split(","))
        self.assertIn("toolong", line[2].split(","))

    def test_usage(self):
        with self.assertRaises(ValueError):
            fw.build_report(args("Z2", drop=WIDE), rich=False)          # no --zone
        with self.assertRaises(ValueError):
            fw.build_report(args("Z2", zone="a b", drop=WIDE), rich=False)
        with self.assertRaises(ValueError):
            fw.build_report(args("Z2", zone=FWZ, drop="port:x"), rich=False)


class Stale(unittest.TestCase):
    def test_runtime_entry_nothing_listens(self):
        # G2: public opens 2222/tcp (runtime only); nothing listens there.
        doc = report("G2", "1:tcp:*:22")
        self.assertEqual(doc["stale"], [{"zone": "public", "entry": "2222/tcp", "state": "stale", "why": ""}])
        self.assertIn("E\tpublic\t2222/tcp\tstale\t", fw.report_tsv(doc))
        # Something listens on it: not unused.
        self.assertEqual(report("G2", "1:tcp:*:22,2:tcp:*:2222")["stale"], [])
        # On a loopback address only: still unused.
        self.assertEqual(len(report("G2", "1:tcp:*:22,2:tcp:127.0.0.1:2222")["stale"]), 1)

    def test_entry_that_closes_nothing(self):
        # R1: a reject runs first, so the entry lets nobody in now.
        self.assertEqual(report("R1", "1:tcp:*:22")["stale"], [])
        # R3: the reject comes after the entry: removing it closes 2222.
        self.assertEqual([e["entry"] for e in report("R3", "1:tcp:*:22")["stale"]], ["2222/tcp"])

    def test_wide_ranges_are_not_unused_entries(self):
        self.assertEqual(report("Z2", "1:tcp:*:22")["stale"], [])

    def ranged(self, hi, extra=()):
        """G2 with public's 2222/tcp entry (and its rule) made 2222-HI/tcp,
        and EXTRA nft -j items added: the report's stale records."""
        rs, st = ruleset_doc("G2"), fwstate("G2")
        for x in rs["nftables"]:
            r = x.get("rule")
            if r and r["chain"] == "filter_IN_public_allow" and r["expr"][0].get("match", {}).get("right") == 2222:
                r["expr"][0]["match"]["right"] = {"range": [2222, hi]}
        rs["nftables"].extend(extra)
        st["runtime"]["zones"]["public"]["data"][0]["ports"]["data"] = [["2222-%d" % hi, "tcp"]]
        d = tempfile.mkdtemp()
        try:
            for name, doc in (("ruleset.json", rs), ("fwstate.json", st)):
                with open(os.path.join(d, name), "w") as f:
                    json.dump(doc, f)
            return report("G2", "1:tcp:*:22", **{"ruleset-file": os.path.join(d, "ruleset.json"),
                                                 "fwstate-file": os.path.join(d, "fwstate.json")})["stale"]
        finally:
            shutil.rmtree(d)

    def test_range_is_stale_only_when_every_port_closes(self):
        self.assertEqual([(e["entry"], e["state"]) for e in self.ranged(2224)], [("2222-2224/tcp", "stale")])
        # 2223 is still forwarded to from 9999 (firewalld lets forwarded
        # ports in): removing the entry does not close the range.
        fwd = [{"table": {"family": "ip", "name": "x", "handle": 90}},
               {"chain": {"family": "ip", "table": "x", "name": "pre", "handle": 1, "type": "nat",
                          "hook": "prerouting", "prio": -100, "policy": "accept"}},
               {"rule": {"family": "ip", "table": "x", "chain": "pre", "handle": 2, "expr": [
                   {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 9999}},
                   {"redirect": {"port": 2223}}]}}]
        self.assertEqual(self.ranged(2224, fwd), [])
        # Too many ports to check one by one: left to manual steps.
        got = self.ranged(2222 + fw.STALE_RANGE_MAX)
        self.assertEqual([(e["entry"], e["state"]) for e in got], [("2222-%d/tcp" % (2222 + fw.STALE_RANGE_MAX), "manual")])
        self.assertIn("port by port", got[0]["why"])

    def test_open_another_way_too(self):
        # A rich rule of public accepts 2222 from everyone as well.
        doc = set_zone(fwstate("G2"), "public", rules_str=['rule port port="2222" protocol="tcp" accept'])
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "fwstate.json")
            with open(p, "w") as f:
                json.dump(doc, f)
            # The rule is only in the settings, not the ruleset: the rules
            # are not as the settings say, so the entry is left to manual steps.
            got = report("G2", "1:tcp:*:22", **{"fwstate-file": p})["stale"]
            self.assertEqual([(e["entry"], e["state"]) for e in got], [("2222/tcp", "manual")])
        finally:
            shutil.rmtree(d)


def with_items(case, extra, allow_rules=()):
    """A temporary copy of CASE's ruleset with nft -j items EXTRA added and
    rules with these expression lists appended to filter_IN_public_allow:
    (dir, path); the caller removes dir."""
    rs = ruleset_doc(case)
    h = 1 + max(v.get("handle", 0) for x in rs["nftables"] for v in x.values() if isinstance(v, dict))
    for expr in allow_rules:
        rs["nftables"].append({"rule": {"family": "inet", "table": "firewalld", "chain": "filter_IN_public_allow",
                                        "handle": h, "expr": expr}})
        h += 1
    rs["nftables"].extend(extra)
    d = tempfile.mkdtemp()
    p = os.path.join(d, "ruleset.json")
    with open(p, "w") as f:
        json.dump(rs, f)
    return d, p


# An ingress chain that sets the packet mark, and an accept of marked
# packets in public's allow chain: a packet may come in marked.
INGRESS_MARK = [
    {"table": {"family": "netdev", "name": "n", "handle": 9001}},
    {"chain": {"family": "netdev", "table": "n", "name": "ing", "handle": 9002, "type": "filter",
               "hook": "ingress", "prio": 0, "policy": "accept", "dev": "vh"}},
    {"rule": {"family": "netdev", "table": "n", "chain": "ing", "handle": 9003,
              "expr": [{"mangle": {"key": {"meta": {"key": "mark"}}, "value": 1}}]}}]
MARK_ACCEPT = [m({"meta": {"key": "mark"}}, 1), ACCEPT]


class IngressMark(unittest.TestCase):
    """--drop and the unused-entry check start their walks with the same
    unknown mark as the live report."""

    def test_drop_keeps_the_mark_unknown(self):
        d, p = with_items("G2", INGRESS_MARK, [MARK_ACCEPT])
        try:
            doc = report("G2", "1:tcp:*:22,2:tcp:*:2222", zone="public", drop="port:2222/tcp",
                         **{"ruleset-file": p})
            self.assertTrue(doc["drop"]["ok"])
            self.assertEqual(verdicts(doc)[2222], "unknown")
            # Without the ingress chain the marked accept never matches.
            d2, p2 = with_items("G2", [], [MARK_ACCEPT])
            try:
                doc = report("G2", "1:tcp:*:22,2:tcp:*:2222", zone="public", drop="port:2222/tcp",
                             **{"ruleset-file": p2})
                self.assertEqual(verdicts(doc)[2222], "closed")
            finally:
                shutil.rmtree(d2)
        finally:
            shutil.rmtree(d)

    def test_without_rules_copies_the_mark(self):
        rs = fw.load_ruleset({"nftables": [x for x in INGRESS_MARK]})
        self.assertTrue(rs.ingress_mark)
        self.assertTrue(fw.without_rules(rs, []).ingress_mark)

    def test_not_stale_when_a_marked_packet_gets_in(self):
        d, p = with_items("G2", INGRESS_MARK, [MARK_ACCEPT])
        try:
            self.assertEqual(report("G2", "1:tcp:*:22", **{"ruleset-file": p})["stale"], [])
        finally:
            shutil.rmtree(d)

    def test_not_stale_when_the_port_is_unknown_now(self):
        # The live walk of the entry's port is unknown with no unknown rule
        # named (here forced): the entry is not offered for removal.
        real = fw.evaluate_listener
        calls = []

        def unsure_now(ev, L, ifs):
            res = real(ev, L, ifs)
            if L.port != 2222:
                return res
            calls.append(L.port)
            return dict(res, verdict="unknown", unknowns=[]) if len(calls) == 1 else res
        fw.evaluate_listener = unsure_now
        try:
            self.assertEqual(report("G2", "1:tcp:*:22")["stale"], [])
        finally:
            fw.evaluate_listener = real
        self.assertEqual(len(report("G2", "1:tcp:*:22")["stale"]), 1)


class WideRangeConfirm(unittest.TestCase):
    """A wide range is left out of the zone finding only when no port of it
    has a way in through the zone, not only its low, middle and high ports."""

    def zone_wide(self, extra_allow, extra=()):
        d, p = with_items("Z2", extra, [])
        try:
            # Put the rules first in FedoraWorkstation's allow chain.
            with open(p) as f:
                rs = json.load(f)
            h = 9100
            for expr in extra_allow:
                rs["nftables"].append({"rule": {"family": "inet", "table": "firewalld",
                                                "chain": "filter_IN_FedoraWorkstation_allow",
                                                "handle": h, "expr": expr}})
                h += 1
            with open(p, "w") as f:
                json.dump(rs, f)
            doc = report("Z2", "1:tcp:*:22", **{"ruleset-file": p, "mask": self.mask()})
            z = [x for x in doc["zones"] if x["zone"] == FWZ][0]
            return z["wide"], z["confirmed"]
        finally:
            shutil.rmtree(d)

    def mask(self):
        # Z2's own accept rules for the two wide ranges, left out.
        rs = fw.load_ruleset(ruleset_doc("Z2"))
        refs = [r.ref() for c in rs.chains.values() if c.name == "filter_IN_FedoraWorkstation_allow"
                for r in c.rules if "1025" in json.dumps(r.expr)]
        self.assertEqual(len(refs), 2)
        return ",".join("%s/%s:%s:%d" % r for r in refs)

    def test_inner_port_confirms_the_range(self):
        # Only 8003/tcp is accepted: none of 1025, 33280, 65535 is.
        inner = [m({"payload": {"protocol": "tcp", "field": "dport"}}, 8003), ACCEPT]
        wide, ok = self.zone_wide([inner])
        self.assertTrue(ok)
        self.assertEqual(wide, ["1025-65535/tcp"])
        # Nothing accepted in the range: left out, as before.
        wide, ok = self.zone_wide([])
        self.assertTrue(ok)
        self.assertEqual(wide, [])

    def test_too_many_port_classes_is_kept(self):
        # More distinct ports than are checked one by one: kept (fail safe).
        sets = [{"set": {"family": "inet", "table": "firewalld", "name": "many", "handle": 9050,
                         "type": "inet_service", "elem": list(range(20000, 20000 + 2 * fw.CONFIRM_CLASSES, 2))}}]
        many = [m({"payload": {"protocol": "udp", "field": "dport"}}, "@many"), {"drop": None}]
        wide, _ok = self.zone_wide([many], sets)
        self.assertIn("1025-65535/udp", wide)

    def test_classes(self):
        self.assertEqual(fw.port_classes([1, 2, 3, 2000, 3000], 1025, 65535), [1025, 2000, 2001, 3000, 3001])
        self.assertEqual(fw.port_classes([], 1, 65535), [1])
        self.assertIsNone(fw.port_classes(list(range(1, 65536)), 1, 65535, cap=10))


class GateNarrow(unittest.TestCase):
    def gate(self, remove, add, doc=None, rdoc=None, zone=FWZ):
        st = state(doc if doc is not None else fwstate("Z2"))
        return fw.gate_narrow(st, rdoc if rdoc is not None else ruleset_doc("Z2"), zone,
                              fw.parse_entries(remove), fw.parse_entries(add))

    def test_ok(self):
        self.assertEqual(self.gate(WIDE, "port:5000/tcp,service:mdns")[:2], (True, ""))
        self.assertEqual(self.gate(WIDE, "")[:2], (True, ""))

    def test_refused(self):
        cases = [
            ("", "", "nothing to change"),
            ("port:80/tcp", "", "port:80/tcp is not in zone FedoraWorkstation in the running firewall"),
            ("", "service:ssh", "service:ssh is in zone FedoraWorkstation already"),
            ("", "port:5000/tcp", "shares ports with 1025-65535/tcp"),
            ("port:1025-65535/tcp", "port:5000/udp", "shares ports with 1025-65535/udp"),
        ]
        for remove, add, why in cases:
            ok, got, _n = self.gate(remove, add)
            self.assertFalse(ok, (remove, add))
            self.assertIn(why, got)
        ok, got, _n = self.gate(WIDE, "", zone="a b")
        self.assertFalse(ok)
        ok, got, _n = self.gate(WIDE, "", rdoc={"nftables": []})
        self.assertIn("table inet firewalld is not in the ruleset", got)

    def test_saved_settings_differ(self):
        doc = copy.deepcopy(fwstate("Z2"))
        doc["permanent"]["zones"][FWZ]["data"][0]["ports"] = sv("a(ss)", [["1025-65535", "udp"]])
        ok, why, _n = self.gate(WIDE, "", doc=doc)
        self.assertFalse(ok)
        self.assertIn("is not in zone FedoraWorkstation in the saved settings", why)

    def test_accept_target(self):
        doc = set_zone(fwstate("Z2"), FWZ, target="ACCEPT")
        ok, why, _n = self.gate(WIDE, "", doc=doc)
        self.assertIn("accepts everything", why)

    def test_cli(self):
        self.assertEqual(fw.parse_gate_args(["narrow", "--zone", FWZ, "--remove", WIDE])[0], "narrow")
        for argv in (["narrow"], ["narrow", "--zone", "a b"], ["create", "--zone", FWZ],
                     ["narrow", "--zone", FWZ, "--add", "port:x"]):
            with self.assertRaises(ValueError, msg=argv):
                fw.parse_gate_args(argv)
        out = []

        class W(object):
            def write(self, s):
                out.append(s)
        d = fx("Z2")
        rc = fw.cmd_gate("narrow", {"zone": FWZ, "remove": WIDE, "add": "port:5000/tcp",
                                    "ruleset-file": os.path.join(d, "ruleset.json.gz"),
                                    "fwstate-file": os.path.join(d, "fwstate.json.gz")}, out=W())
        self.assertEqual((rc, "".join(out)), (0, "ok\tnarrow\n"))


class VerifyZone(unittest.TestCase):
    """verify --zone: before is the report without the removed entries."""

    NARROWED = dict(ports=[["5000", "tcp"]])

    def after(self, drop=WIDE, settings=None, case="Z2", spec=SPEC, closed=()):
        a = args(case, spec)
        if drop:
            a.update(zone=FWZ if case == "Z2" else "public", drop=drop)
        a["listeners"] = fw.with_closed_ports(spec, list(closed))
        doc = fw.build_report(a, rich=False)
        if settings is not None:
            doc["fw"] = state(set_zone(fwstate(case), FWZ if case == "Z2" else "public", **settings))
        return doc

    def check(self, before, after, removed=WIDE, added="port:5000/tcp", closed=(), zone=FWZ):
        return fw.verify_check(before, after, closed, (), None,
                               (zone, fw.parse_entries(removed), fw.parse_entries(added)))

    def test_ok(self):
        before = as_json(report("Z2", zone=FWZ, drop=WIDE))
        self.assertEqual(self.check(before, self.after(settings=self.NARROWED)), (0, []))

    def test_something_else_changed(self):
        # The wide ranges still let 2222 in: not as planned.
        before = as_json(report("Z2", zone=FWZ, drop=WIDE))
        code, lines = self.check(before, self.after(drop="", settings=self.NARROWED))
        self.assertEqual(code, 4)
        self.assertTrue(any("2222/tcp (listener 2) changed: closed before, open now" in x for x in lines), lines)

    def test_zone_not_changed_in_both(self):
        before = as_json(report("Z2", zone=FWZ, drop=WIDE))
        code, lines = self.check(before, self.after(settings=None))
        self.assertEqual(code, 6)
        self.assertIn("port:1025-65535/tcp is still in zone FedoraWorkstation in the running firewall", lines)
        code, lines = self.check(before, self.after(settings=dict(ports=[])))
        self.assertEqual(code, 6)
        self.assertEqual(lines, ["port:5000/tcp is not in zone FedoraWorkstation in the running firewall",
                                 "port:5000/tcp is not in zone FedoraWorkstation in the saved settings"])

    def test_before_without_the_drop(self):
        code, lines = self.check(as_json(report("Z2")), self.after(settings=self.NARROWED))
        self.assertEqual(code, 5)
        before = as_json(report("Z2", zone=FWZ, drop="port:1025-65535/tcp"))
        self.assertEqual(self.check(before, self.after(settings=self.NARROWED))[0], 5)
        before = as_json(report("Z2", zone=FWZ, drop="port:22/tcp"))     # not mapped
        self.assertEqual(self.check(before, self.after(settings=self.NARROWED))[0], 5)

    def test_only_added(self):
        # Nothing removed: before is the plain report.
        before = as_json(report("Z2"))
        code, lines = self.check(before, self.after(drop="", settings=dict(
            ports=[["1025-65535", "udp"], ["1025-65535", "tcp"]], services=["dhcpv6-client", "mdns", "samba-client",
                                                                             "ssh"])),
            removed="", added="service:mdns")
        self.assertEqual((code, lines), (0, []))

    def test_added_multicast_service_may_be_unknown(self):
        # An added mdns lets in only multicast datagrams: a UDP listener on
        # 5353 reads "unknown" for that alone, and that is as planned. An
        # unknown for any other reason still fails.
        spec = SPEC + ",6:udp:*:5353"
        before = as_json(report("Z2", spec, zone=FWZ, drop=WIDE))
        settings = dict(ports=[["5000", "tcp"]], services=["dhcpv6-client", "mdns", "samba-client", "ssh"])
        mdns = {"nftables": [{"table": {"family": "inet", "name": "t", "handle": 1}},
                             {"chain": {"family": "inet", "table": "t", "name": "in", "handle": 2, "type": "filter",
                                        "hook": "input", "prio": 0, "policy": "drop"}},
                             {"rule": {"family": "inet", "table": "t", "chain": "in", "handle": 3, "expr": [
                                 {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                                            "right": "224.0.0.251"}},
                                 {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}},
                                            "right": 5353}}, {"accept": None}]}}]}
        host = fw.Host.from_json([{"ifname": "vh", "addr_info": [
            {"family": "inet", "local": "198.18.0.1", "prefixlen": 24, "scope": "global"}]}], {})

        def with_l6(unread):
            doc = self.after(spec=spec, settings=settings)
            res = fw.report(fw.load_ruleset(mdns), host, fw.parse_listeners("6:udp:*:5353"), ["vh"])[0][1]
            self.assertEqual(res["verdict"], "unknown")
            if unread:
                res = dict(res, unknowns=[(4, "vh", None)])
            doc["listeners"] = [x if x[0].id != "6" else (x[0], res) + tuple(x[2:]) for x in doc["listeners"]]
            return doc
        self.assertEqual(self.check(before, with_l6(False), added="port:5000/tcp,service:mdns"), (0, []))
        code, lines = self.check(before, with_l6(True), added="port:5000/tcp,service:mdns")
        self.assertEqual(code, 5)
        self.assertTrue(any("5353/udp (listener 6): cannot tell" in x for x in lines), lines)

    def test_unused_entry_removed(self):
        spec = "1:tcp:*:22"
        before = as_json(report("G2", spec, zone="public", drop="port:2222/tcp"))
        gone = dict(ports=[])
        code, lines = self.check(before, self.after(drop="port:2222/tcp", settings=gone, case="G2", spec=spec,
                                                    closed=[(2222, "tcp")]),
                                 removed="port:2222/tcp", added="", closed=[(2222, "tcp")], zone="public")
        self.assertEqual((code, lines), (0, []))
        # Still there: 2222 is reachable.
        code, lines = self.check(before, self.after(drop="", settings=gone, case="G2", spec=spec,
                                                    closed=[(2222, "tcp")]),
                                 removed="port:2222/tcp", added="", closed=[(2222, "tcp")], zone="public")
        self.assertEqual(code, 3)

    def test_cli(self):
        base = ["--listeners", SPEC, "--lan", "vh", "--before", "/x"]
        self.assertEqual(fw.parse_verify_args(base + ["--zone", FWZ, "--removed", WIDE])["zone"], FWZ)
        for extra in ([], ["--zone", FWZ], ["--zone", "a b", "--removed", WIDE], ["--removed", WIDE],
                      ["--zone", FWZ, "--removed", WIDE, "--drop", WIDE]):
            with self.assertRaises(ValueError, msg=extra):
                fw.parse_verify_args(base + extra)


SOURCE = 'source %s; source %s; ' % (os.path.join(ROOT, "lib", "common.sh"), os.path.join(ROOT, "checks", "network.sh"))

STUB_FWCMD = r'''#!/bin/bash
printf 'firewall-cmd %s\n' "$*" >> "$STUB_LOG"
case "$*" in
    *--query-*)
        # STUB_THERE: entries ("port=5000/tcp") a query finds there.
        for x in ${STUB_THERE:-}; do [[ "$*" == *"--query-$x" ]] && exit 0; done
        exit "${STUB_QUERY:-1}" ;;
    # STUB_FAIL: a change that fails ("--add-port=1025-65535/tcp").
    *)  for x in ${STUB_FAIL:-}; do [[ "$*" == *"$x" ]] && exit 1; done ;;
esac
exit 0
'''
STUB_FWREACH = r'''import os, sys
with open(os.environ["STUB_LOG"], "a") as f:
    f.write("fwreach %s\n" % " ".join(sys.argv[1:]))
mode = sys.argv[1]
if mode == "report":
    sys.stdout.write("{}\n")
code = {"gate": "STUB_GATE", "verify": "STUB_VERIFY"}.get(mode)
sys.exit(int(os.environ.get(code, "0")) if code else 0)
'''


class Scripts(unittest.TestCase):
    """The narrowing fix and undo scripts, as text and run with stand-ins:
    firewall-cmd and lib/fwreach.py only log their arguments."""

    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        for sub in ("bin", "lib", "tmp"):
            os.makedirs(os.path.join(cls.d, sub))
        with open(os.path.join(cls.d, "bin", "firewall-cmd"), "w") as f:
            f.write(STUB_FWCMD)
        os.chmod(os.path.join(cls.d, "bin", "firewall-cmd"), 0o755)
        with open(os.path.join(cls.d, "lib", "fwreach.py"), "w") as f:
            f.write(STUB_FWREACH)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d)

    def build(self, func, *argv):
        script = SOURCE + 'SCRIPT_DIR=%s RUN_TMP=%s; %s "$@"' % (self.d, os.path.join(self.d, "tmp"), func)
        p = subprocess.run(["bash", "-c", script, "bash"] + list(argv), capture_output=True, text=True, timeout=60)
        return p.returncode, p.stdout

    def narrow(self, *groups, spec="1:tcp:*:22,2:tcp:*:2222"):
        rc, out = self.build("_zone_narrow_script", spec, "vh", *groups)
        self.assertEqual(rc, 0, groups)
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

    G = (FWZ, WIDE, "service:mdns,port:5000/tcp", "")

    def test_text(self):
        s = self.narrow(*self.G)
        self.assertNotIn("--reload", s)
        for x in s.splitlines():
            if "fwreach.py" in x:
                self.assertIn("python3 -I ", x)
        self.assertEqual(sum(1 for x in s.splitlines() if "fwreach.py" in x), 1)     # only through _fwr
        # Removed first, then added (firewalld would refuse a port inside a range it still has).
        self.assertLess(s.index("--remove-port=1025-65535/tcp;"), s.index("--add-port=5000/tcp;"))

    def test_runs_in_order(self):
        rc, calls, _e = self.run_fix(self.narrow(*self.G), STUB_QUERY=0)
        self.assertEqual(rc, 0)
        self.assertEqual(calls[0], "fwreach gate narrow --zone FedoraWorkstation --remove " + WIDE
                         + " --add service:mdns,port:5000/tcp")
        self.assertTrue(calls[1].startswith("fwreach report --listeners 1:tcp:*:22,2:tcp:*:2222 --lan vh --zone "
                                            "FedoraWorkstation --drop " + WIDE + " --format json"))
        changes = [c for c in calls if c.startswith("firewall-cmd") and "--query-" not in c]
        self.assertEqual(changes, [
            "firewall-cmd --zone=FedoraWorkstation --remove-port=1025-65535/tcp",
            "firewall-cmd --permanent --zone=FedoraWorkstation --remove-port=1025-65535/tcp",
            "firewall-cmd --zone=FedoraWorkstation --remove-port=1025-65535/udp",
            "firewall-cmd --permanent --zone=FedoraWorkstation --remove-port=1025-65535/udp"])
        self.assertTrue(calls[-1].startswith("fwreach verify --listeners 1:tcp:*:22,2:tcp:*:2222 --lan vh --before "))
        self.assertTrue(calls[-1].endswith(" --zone FedoraWorkstation --removed " + WIDE
                                           + " --added service:mdns,port:5000/tcp"))
        self.assertFalse(os.listdir(os.path.join(self.d, "tmp")))
        # Nothing there yet: everything ticked is added.
        rc, calls, _e = self.run_fix(self.narrow(*self.G), STUB_QUERY=1)
        self.assertEqual([c for c in calls if "--add-" in c], [
            "firewall-cmd --zone=FedoraWorkstation --add-service=mdns",
            "firewall-cmd --permanent --zone=FedoraWorkstation --add-service=mdns",
            "firewall-cmd --zone=FedoraWorkstation --add-port=5000/tcp",
            "firewall-cmd --permanent --zone=FedoraWorkstation --add-port=5000/tcp"])

    def test_query_without_an_answer_changes_nothing(self):
        # Neither yes (0) nor no (1): not taken for "not there", so nothing
        # is added or removed on a guess; the script stops and says so.
        rc, calls, err = self.run_fix(self.narrow(*self.G), STUB_QUERY=2)
        self.assertEqual(rc, 1)
        self.assertEqual([c for c in calls if c.startswith("firewall-cmd") and "--query-" not in c], [])
        self.assertIn("The firewall did not answer, so nothing more is changed: firewall-cmd "
                      "--zone=FedoraWorkstation --query-port=1025-65535/tcp", err)
        self.assertIn("Nothing was changed", err)
        s = self.narrow(*self.G)
        self.assertIn('timeout -k 5 "$_fc_max" firewall-cmd "$@"', s)
        self.assertNotRegex(s, r"(^|[;&|{(]\s*|\bthen |\bif !? ?)firewall-cmd ")

    def test_gate_refused_changes_nothing(self):
        rc, calls, err = self.run_fix(self.narrow(*self.G), STUB_GATE=1)
        self.assertEqual(rc, 1)
        self.assertEqual([c for c in calls if c.startswith("firewall-cmd")], [])
        self.assertIn("Nothing was changed", err)

    def test_rollback_that_fails_is_named(self):
        rc, calls, err = self.run_fix(self.narrow(*self.G), STUB_QUERY=0, STUB_VERIFY=3,
                                      STUB_FAIL="--permanent --zone=FedoraWorkstation --add-port=1025-65535/tcp")
        self.assertEqual(rc, 1)
        self.assertIn("Could not be taken back: not back in zone FedoraWorkstation (the saved settings): "
                      "port:1025-65535/tcp", err)
        self.assertIn("Not everything this change did was taken back", err)
        self.assertNotIn("Nothing was changed", err)
        # Every other inverse still ran.
        self.assertIn("firewall-cmd --zone=FedoraWorkstation --add-port=1025-65535/udp", calls)
        rc, calls, err = self.run_fix(self.narrow(*self.G), STUB_QUERY=0, STUB_VERIFY=3)
        self.assertEqual(rc, 1)
        self.assertIn("Nothing was changed", err)
        self.assertNotIn("Could not be taken back", err)

    def test_verify_failure_takes_back_what_it_did(self):
        # The wide ranges were there (query yes), so they were removed; the
        # ticked ones were there too, so nothing was added.
        rc, calls, err = self.run_fix(self.narrow(*self.G), STUB_QUERY=0, STUB_VERIFY=4)
        self.assertEqual(rc, 1)
        v = [n for n, c in enumerate(calls) if c.startswith("fwreach verify")][0]
        self.assertEqual(calls[v + 1:], [
            "firewall-cmd --permanent --zone=FedoraWorkstation --add-port=1025-65535/udp",
            "firewall-cmd --zone=FedoraWorkstation --add-port=1025-65535/udp",
            "firewall-cmd --permanent --zone=FedoraWorkstation --add-port=1025-65535/tcp",
            "firewall-cmd --zone=FedoraWorkstation --add-port=1025-65535/tcp"])
        self.assertIn("The check after the change failed", err)

    def test_two_zones_and_a_closed_port(self):
        s = self.narrow(*(self.G + ("public", "port:5000/tcp", "", "5000/tcp")))
        self.assertIn("--zone public --removed port:5000/tcp --closed 5000/tcp", s)
        self.assertEqual(s.count("_fwr gate narrow"), 2)
        self.assertEqual(s.count("_fwr verify"), 2)

    def test_refused_arguments(self):
        for groups in ((FWZ, "", "", ""), ("a b", WIDE, "", ""), (FWZ, "port:1025-65535/tcp;x", "", ""),
                       (FWZ, "port:x/tcp", "", ""), (FWZ, WIDE, "service:a'b", ""), (FWZ, WIDE, "", "5000"),
                       (FWZ, WIDE, ""), (FWZ, ",port:22/tcp", "", ""), (FWZ, "service:$(id)", "", "")):
            rc, out = self.build("_zone_narrow_script", "1:tcp:*:22", "vh", *groups)
            self.assertEqual((rc, out), (1, ""), groups)
        rc, out = self.build("_zone_narrow_script", "1:tcp:*:22;x", "vh", *self.G)
        self.assertEqual((rc, out), (1, ""))

    def test_undo(self):
        rc, u = self.build("_zone_narrow_undo", *self.G)
        self.assertEqual(rc, 0)
        self.assertNotIn("fwreach", u)
        self.assertNotIn("--reload", u)
        back = "port=1025-65535/tcp port=1025-65535/udp"
        rc, calls, err = self.run_fix("set +e\n" + u, STUB_THERE=back)
        self.assertEqual(rc, 0, err)
        self.assertEqual([c for c in calls if "--query-" not in c], [
            "firewall-cmd --state",
            # What was added goes first: a range put back would take in a port added inside it.
            "firewall-cmd --zone=FedoraWorkstation --remove-port=5000/tcp",
            "firewall-cmd --permanent --zone=FedoraWorkstation --remove-port=5000/tcp",
            "firewall-cmd --zone=FedoraWorkstation --remove-service=mdns",
            "firewall-cmd --permanent --zone=FedoraWorkstation --remove-service=mdns",
            "firewall-cmd --zone=FedoraWorkstation --add-port=1025-65535/udp",
            "firewall-cmd --permanent --zone=FedoraWorkstation --add-port=1025-65535/udp",
            "firewall-cmd --zone=FedoraWorkstation --add-port=1025-65535/tcp",
            "firewall-cmd --permanent --zone=FedoraWorkstation --add-port=1025-65535/tcp"])
        # Each entry is asked about right after its step, now and saved:
        # what was added before the range is put back (it would cover 5000).
        q = [n for n, c in enumerate(calls) if c == "firewall-cmd --permanent --zone=FedoraWorkstation --query-port=5000/tcp"]
        a = calls.index("firewall-cmd --zone=FedoraWorkstation --add-port=1025-65535/udp")
        self.assertTrue(q and q[0] < a)
        self.assertEqual(sum(1 for c in calls if "--query-" in c), 8)

    def test_undo_fails_plainly(self):
        rc, u = self.build("_zone_narrow_undo", *self.G)
        # The range is not back (and the added port still there): named, exit 1.
        rc, calls, err = self.run_fix(u, STUB_THERE="port=5000/tcp")
        self.assertEqual(rc, 1)
        self.assertIn("Still in zone FedoraWorkstation (the running firewall): port:5000/tcp", err)
        self.assertIn("Not back in zone FedoraWorkstation (the saved settings): port:1025-65535/tcp", err)
        self.assertIn("The undo did not finish", err)
        # A query that fails (no such zone, firewalld gone): cannot tell, exit 1.
        rc, calls, err = self.run_fix(u, STUB_QUERY=112)
        self.assertEqual(rc, 1)
        self.assertIn("Could not tell whether this is as it was in zone FedoraWorkstation", err)
        # A group's entries that are refused: no script.
        rc, out = self.build("_zone_narrow_undo", FWZ, "port:x/tcp", "", "")
        self.assertEqual((rc, out), (1, ""))


class Fixgen(unittest.TestCase):
    """tests/fw/fixgen.sh narrow|stale (what the harness's PLAN runs) on a
    fixture's report."""

    def plan(self, case, spec, *opts):
        d = tempfile.mkdtemp()
        try:
            rep = os.path.join(d, "report.tsv")
            with open(rep, "w") as f:
                f.write(fw.report_tsv(fw.build_report(args(case, spec), rich=False)))
            p = subprocess.run(["bash", os.path.join(HERE, "fixgen.sh")] + list(opts)
                               + ["--listeners", spec, "--lan", "vh", "--tmp", d, "--script",
                                  os.path.join(d, "fix"), "--undo", os.path.join(d, "undo"), "--report", rep],
                               capture_output=True, text=True, timeout=60)
            fix = undo = ""
            if p.returncode == 0:
                with open(os.path.join(d, "fix")) as f:
                    fix = f.read()
                with open(os.path.join(d, "undo")) as f:
                    undo = f.read()
            return p.returncode, p.stdout.splitlines(), fix, undo
        finally:
            shutil.rmtree(d)

    def test_narrow(self):
        rc, out, fix, undo = self.plan("Z2", SPEC, "narrow", "--zone", FWZ, "--keep", "service:ssh,port:5000/tcp")
        self.assertEqual(rc, 0)
        # The wide ranges, and the services left unticked (not in --keep).
        self.assertEqual(out, ["remove\tport:1025-65535/udp,port:1025-65535/tcp,service:dhcpv6-client,"
                               "service:samba-client", "add\tport:5000/tcp"])
        self.assertTrue(fix.startswith("set -euo pipefail\numask 022\n_fix_note="))
        self.assertTrue(undo.startswith("#!/usr/bin/env bash\n# TITLE: narrow FedoraWorkstation\ntrap "))

    def test_stale(self):
        rc, out, fix, _u = self.plan("G2", "1:tcp:*:22", "stale", "--zone", "public", "--entry", "2222/tcp")
        self.assertEqual(rc, 0)
        self.assertEqual(out, ["remove\tport:2222/tcp", "add\t"])
        self.assertIn("--closed 2222/tcp", fix)
        # Not an unused entry (something listens on it).
        rc, _o, _f, _u = self.plan("G2", "1:tcp:*:22,2:tcp:*:2222", "stale", "--zone", "public", "--entry", "2222/tcp")
        self.assertNotEqual(rc, 0)


if __name__ == "__main__":
    unittest.main(verbosity=1)
