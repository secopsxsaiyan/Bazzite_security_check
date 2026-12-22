#!/usr/bin/python3 -I
"""Unit tests for lib/fwreach.py, plan phase 3: firewalld state over D-Bus,
zones (Z), drift (D), ways in (W), keepers (K), explanations, live
collection and the TSV output. stdlib unittest, no root, nothing live: the
commands the helper runs (nft, ip, busctl) are answered from the harness
fixtures (tests/fw/fixtures/<leg>/<ID>/fwstate.json.gz and friends).

    python3 -I tests/fw/test_fwstate.py        (make test-fw-unit)
"""

import copy
import gzip
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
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


def fx(case, leg="f45", step=1):
    d = os.path.join(FIXTURES, leg, case)
    return d if step == 1 else os.path.join(d, "step%d" % step)


def fwstate(case, leg="f45", step=1):
    return replay.load_json(os.path.join(fx(case, leg, step), "fwstate.json.gz"))


def case_doc(case, leg="f45"):
    return replay.load_json(os.path.join(fx(case, leg), "case.json"))


def file_args(case, leg="f45", step=1, listeners=None, fwstate_file=True):
    d = fx(case, leg, step)
    a = {"listeners": listeners or ",".join(case_doc(case, leg)["listen"]), "lan": "vh",
         "ruleset-file": os.path.join(d, "ruleset.json.gz"),
         "host-file": os.path.join(d, "host.json"), "sysctl-file": os.path.join(d, "sysctl.json")}
    if fwstate_file:
        a["fwstate-file"] = os.path.join(d, "fwstate.json.gz")
    return a


def build(case, leg="f45", step=1, rich=False, **kw):
    return fw.build_report(file_args(case, leg, step, **kw), rich=rich)


def tsv(doc):
    return [ln.split("\t") for ln in fw.report_tsv(doc).splitlines()]


def recs(doc, kind):
    return [r for r in tsv(doc) if r[0] == kind]


def zrec(doc, zone):
    got = [r for r in recs(doc, "Z") if r[1] == zone]
    return got[0] if got else None


def listener(doc, lid):
    for L, r, ways, keep, denied in doc["listeners"]:
        if L.id == lid:
            return r, ways, keep, denied
    raise KeyError(lid)


# --- a stand-in for nft, ip and busctl, answering from a fixture -------------

class FakeHost(object):
    """run(argv, cap, timeout) like fwreach.run_capped, from fixture files.
    Records every argv; busctl answers come from fwstate.json."""

    def __init__(self, case, leg="f45", step=1, firewalld=True, stderr=""):
        d = fx(case, leg, step)
        with open(os.path.join(d, "ruleset.json.gz"), "rb") as f:
            self.ruleset = gzip.decompress(f.read())
        with open(os.path.join(d, "host.json"), "rb") as f:
            self.host = f.read()
        self.st = fwstate(case, leg, step)
        self.firewalld, self.stderr = firewalld, stderr
        self.calls = []
        self.paths = {}

    def run(self, argv, cap, timeout):
        self.calls.append(list(argv))
        if argv[:4] == ["nft", "-j", "list", "ruleset"]:
            return 0, self.ruleset, ""
        if argv[:4] == ["ip", "-j", "addr", "show"]:
            return 0, self.host, ""
        if argv[0] == "busctl":
            if not self.firewalld:
                return 1, b"", self.stderr
            ans = self.bus(argv[argv.index("call") + 2:])
            if ans is None:
                return 1, b"", "Call failed: no such thing"
            return 0, json.dumps(ans).encode(), ""
        return "missing", b"", ""

    def bus(self, a):
        path, _iface, method, args = a[0], a[1], a[2], a[4:]
        rt, pm = self.st["runtime"], self.st["permanent"]
        conf = path.startswith(fw.FWD_CONF)
        if method == "GetAll":
            return (pm if conf else rt)["properties"]
        simple = {"getDefaultZone": rt["default_zone"], "getLogDenied": rt["log_denied"],
                  "getActiveZones": rt["active_zones"],
                  "getAllRules": rt["direct"]["rules"],
                  "getAllPassthroughs": rt["direct"]["passthroughs"],
                  "getAllChains": rt["direct"]["chains"]}
        if method in simple:
            return simple[method]
        if method == "getSettings" and path == fw.FWD_CONF:
            return pm["direct"]
        listers = {"getZones": rt["zones"], "getPolicies": rt["policies"], "getIPSets": rt["ipsets"],
                   "getZoneNames": pm["zones"], "getPolicyNames": pm["policies"],
                   "getIPSetNames": pm["ipsets"]}
        if method in listers:
            return {"type": "as", "data": [sorted(listers[method])]}
        rt_get = {"getZoneSettings2": rt["zones"], "getPolicySettings": rt["policies"],
                  "getServiceSettings2": rt["services"]}
        if method in rt_get:
            return rt_get[method].get(args[0])
        if method in ("getIPSetSettings", "getEntries"):
            x = rt["ipsets"].get(args[0])
            return x and x["settings" if method == "getIPSetSettings" else "entries"]
        by_name = {"getZoneByName": "zones", "getPolicyByName": "policies",
                   "getIPSetByName": "ipsets", "getServiceByName": "services"}
        if method in by_name:
            kind = by_name[method]
            if args[0] not in pm[kind]:
                return None
            p = "%s/%s/%d" % (fw.FWD_CONF, kind, len(self.paths))
            self.paths[p] = pm[kind][args[0]]
            return {"type": "o", "data": [p]}
        if path in self.paths:
            return self.paths[path]
        return None


def live_build(fake, listeners, sysctl):
    args = {"listeners": listeners, "lan": "vh", "sysctl-file": sysctl}
    return fw.build_report(args, collector=fw.Collector(run=fake.run), rich=False)


# --- busctl JSON -------------------------------------------------------------

class BusctlJson(unittest.TestCase):
    def test_a_sv(self):
        a = {"type": "a{sv}", "data": [{"target": {"type": "s", "data": "default"},
                                       "ports": {"type": "a(ss)", "data": [["22", "tcp"], ["1025-65535", "udp"]]},
                                       "masquerade": {"type": "b", "data": False}}]}
        s = fw.answer(a)
        self.assertEqual(s, {"target": "default", "ports": [["22", "tcp"], ["1025-65535", "udp"]],
                             "masquerade": False})
        self.assertEqual(fw.pairs(s["ports"]), [("22", "tcp"), ("1025-65535", "udp")])

    def test_nested_struct_and_dict(self):
        a = {"type": "a{sa{sas}}", "data": [{"public": {"interfaces": ["vh"], "sources": []}}]}
        self.assertEqual(fw.answer(a), {"public": {"interfaces": ["vh"], "sources": []}})
        ipset = {"type": "(ssssa{ss}as)", "data": [["", "", "", "hash:ip", {"timeout": "60"}, ["10.0.0.1"]]]}
        self.assertEqual(fw.ipset_info(fw.answer(ipset)),
                         {"type": "hash:ip", "options": {"timeout": "60"}, "entries": ["10.0.0.1"]})

    def test_empty_and_errors(self):
        self.assertEqual(fw.answer({"type": "as", "data": [[]]}), [])
        for bad in ({"error": "no owner"}, {}, {"type": "s"}, {"type": "s", "data": []}, None, "x",
                    {"type": "s", "data": "notalist"}):
            self.assertIsNone(fw.answer(bad))
        self.assertEqual(fw.pairs([["22"], "x", [1, "tcp"], ["22", "tcp"]]), [("22", "tcp")])
        self.assertEqual(fw.strs(["a", 1, None, "b"]), ["a", "b"])
        self.assertIsNone(fw.ipset_info(["", "", "hash:ip"]))

    def test_deep_nesting_is_not_read(self):
        v = "x"
        for _ in range(100):
            v = {"type": "v", "data": [v]}
        self.assertIsNone(fw.answer({"type": "v", "data": [v]}))

    def test_state_document(self):
        st = fw.FwState.from_doc(fwstate("S5a"))
        self.assertEqual((st.state, st.version, st.backend, st.default_zone),
                         ("running", "2.5.2", "nftables", "FedoraWorkstation"))
        self.assertEqual(st.active["trusted"], {"interfaces": [], "sources": ["ipset:bscset"]})
        self.assertEqual(st.ipsets["bscset"]["entries"], ["198.18.0.2"])
        self.assertEqual(st.pipsets["bscset"]["type"], "hash:ip")
        for doc in (None, {}, {"runtime": "x"}, {"runtime": {"properties": {"error": "busctl: exit 1: x"}}}):
            self.assertEqual(fw.FwState.from_doc(doc).state, "unread")
        stopped = fw.FwState.from_doc({"runtime": {"properties": {"error": "no owner"}}})
        self.assertEqual(stopped.state, "stopped")
        f43 = fw.FwState.from_doc(fwstate("Z1", "f43"))
        self.assertEqual(f43.state, "running")
        self.assertTrue(f43.version.startswith("2."))


# --- single devices ----------------------------------------------------------

class SingleDevices(unittest.TestCase):
    def test_addresses(self):
        for s in ("192.168.1.5", "192.168.1.5/32", "fd00::5", "fd00::5/128", "02:00:00:00:00:01",
                  "192.168.1.5/255.255.255.255"):
            self.assertTrue(fw.addr_single(s), s)
        for s in ("192.168.1.0/24", "fd00::/64", "10.0.0.0/8", "192.168.1.5/31", "x", "",
                  "192.168.1.5/255.255.255.0", "1.2.3.4-1.2.3.9", None):
            self.assertFalse(fw.addr_single(s), s)

    def ipsets(self, rt_type="hash:ip", pm_type="hash:ip", opts=None, rt_ents=("10.0.0.1",), pm_ents=("10.0.0.1",)):
        st = fw.FwState()
        st.ipsets["s"] = {"type": rt_type, "options": dict(opts or {}), "entries": list(rt_ents)}
        st.pipsets["s"] = {"type": pm_type, "options": dict(opts or {}), "entries": list(pm_ents)}
        return st

    def test_ipsets(self):
        self.assertTrue(fw.sources_single(self.ipsets(), ["ipset:s"]))
        self.assertTrue(fw.sources_single(self.ipsets("hash:mac", "hash:mac", rt_ents=["02:00:00:00:00:01"],
                                                      pm_ents=["02:00:00:00:00:01"]), ["ipset:s"]))
        self.assertFalse(fw.sources_single(self.ipsets("hash:net", "hash:net"), ["ipset:s"]))
        self.assertFalse(fw.sources_single(self.ipsets(opts={"timeout": "60"}), ["ipset:s"]))
        self.assertFalse(fw.sources_single(self.ipsets(opts={"netmask": "24"}), ["ipset:s"]))
        self.assertTrue(fw.sources_single(self.ipsets(opts={"netmask": "32"}), ["ipset:s"]))
        # A network added at run time only, or no saved entry at all.
        self.assertFalse(fw.sources_single(self.ipsets(rt_ents=["10.0.0.1", "10.0.1.0/24"]), ["ipset:s"]))
        self.assertFalse(fw.sources_single(self.ipsets(pm_ents=[]), ["ipset:s"]))
        self.assertFalse(fw.sources_single(self.ipsets(), ["ipset:other"]))
        self.assertFalse(fw.sources_single(self.ipsets(), []))
        self.assertFalse(fw.sources_single(self.ipsets(), ["ipset:s", "10.0.0.0/24"]))

    def test_fixture_zones(self):
        self.assertEqual(zrec(build("S5a"), "trusted")[6], "1")    # ipset hash:ip {.2}
        self.assertEqual(zrec(build("S5b"), "trusted")[6], "0")    # ipset hash:net /24
        self.assertEqual(zrec(build("S5c"), "trusted")[6], "1")    # a MAC address


# --- zones (Z) ---------------------------------------------------------------

def oracle_field(text, name):
    for line in text.splitlines():
        line = line.strip()
        if line.startswith(name + ":"):
            return line[len(name) + 1:].split()
    return None


def fixture_states():
    out = []
    for leg in sorted(os.listdir(FIXTURES)):
        base = os.path.join(FIXTURES, leg)
        if not os.path.isdir(base):
            continue
        for cid in sorted(os.listdir(base)):
            p = os.path.join(base, cid, "fwstate.json.gz")
            if os.path.isfile(p):
                out.append(("%s/%s" % (leg, cid), replay.load_json(p)))
    return out


class Zones(unittest.TestCase):
    def test_key_order_matches_list_all(self):
        """wide-entries and services are spelled and ordered as 1.6 read them
        from `firewall-cmd --list-all` (the oracle dumpstate.py recorded),
        so Expected and keep keys stay byte-identical."""
        checked = 0
        for name, doc in fixture_states():
            st = fw.FwState.from_doc(doc)
            for z, text in (doc.get("list_all_oracle") or {}).get("zones", {}).items():
                if not isinstance(text, str) or not isinstance(st.zone(z), dict):
                    continue
                with self.subTest(case=name, zone=z):
                    s = st.zone(z)
                    services = oracle_field(text, "services")
                    self.assertEqual(sorted(fw.strs(s.get("services"))), services)
                    want = list(oracle_field(text, "ports"))
                    for svc in services:
                        want += [fw.port_text(p) for p in fw.pairs((st.services.get(svc) or {}).get("ports"))]
                    want += ["1-65535/" + p for p in oracle_field(text, "protocols") if p in fw.WIDE_PROTOS]
                    if oracle_field(text, "target") == ["ACCEPT"]:
                        want = "ALL"
                    self.assertEqual(fw.zone_open(st, s), want)
                    self.assertEqual([fw.port_text(p) for p in fw.pairs(s.get("ports"))],
                                     oracle_field(text, "ports"))
                    checked += 1
        self.assertGreater(checked, 100)

    def test_wide_ranges(self):
        self.assertEqual(fw.wide_ranges(["22/tcp", "1025-65535/udp", "1000-1998/tcp", "1000-1999/tcp", "a-b/tcp"]),
                         ["1025-65535/udp", "1000-1999/tcp"])

    def test_default_zone_wide(self):
        z = zrec(build("Z2"), "FedoraWorkstation")
        self.assertEqual(z[2], "default,active")
        self.assertEqual(z[3], "default")
        self.assertEqual(z[7], "1025-65535/udp 1025-65535/tcp")
        self.assertEqual(z[9], "dhcpv6-client samba-client ssh")
        self.assertEqual(z[10], "1025-65535/udp 1025-65535/tcp")
        p = zrec(build("Z1"), "public")
        self.assertEqual((p[4], p[7], p[9]), ("vh", "", "dhcpv6-client mdns ssh"))

    def test_evaluator_confirms_ranges(self):
        # Masking the zone's accept rules for its ranges leaves them unconfirmed.
        rs, _h = replay.load_step(fw, fx("Z2"))
        refs = []
        for c in rs.chains.values():
            if c.name == "filter_IN_FedoraWorkstation_allow":
                refs += [r.ref() for r in c.rules if "1025" in json.dumps(r.expr)]
        self.assertEqual(len(refs), 2)
        args = file_args("Z2")
        args["mask"] = ",".join("%s/%s:%s:%d" % r for r in refs)
        z = zrec(fw.build_report(args, rich=False), "FedoraWorkstation")
        self.assertEqual(z[7], "")
        # Without a ruleset nothing is confirmed away: wide stays wide.
        args = file_args("Z2")
        args["ruleset-file"] = os.path.join(fx("Z2"), "missing.json")
        doc = fw.build_report(args, rich=False)
        self.assertEqual(doc["engine"], "unavailable")
        self.assertEqual(zrec(doc, "FedoraWorkstation")[7], "1025-65535/udp 1025-65535/tcp")

    def test_accept_target_and_rich_wide(self):
        z = zrec(build("Z3c"), "public")
        self.assertEqual((z[3], z[7]), ("ACCEPT", ""))
        st = fw.FwState()
        s = {"rules_str": ['rule family="ipv4" port port="1000-3000" protocol="tcp" accept',
                           'rule source address="10.0.0.5" protocol value="udp" accept',
                           'rule source address="10.0.0.0/8" protocol value="udp" accept',
                           'rule source NOT address="10.0.0.5" port port="5000-9000" protocol="udp" accept',
                           'rule port port="22" protocol="tcp" accept',
                           'rule port port="2000-9000" protocol="tcp" reject',
                           'rule family="ipv4" accept',
                           'not a rule']}
        self.assertEqual(fw.rich_wide(st, s), ["1000-3000/tcp", "1-65535/udp", "5000-9000/udp", "all"])

    def test_rich_parse(self):
        r = fw.rich_parse('rule priority="-2" family="ipv4" source NOT address="10.0.0.0/8" '
                          'port port="22" protocol="tcp" log prefix="a b" level="info" accept limit value="1/s"')
        self.assertEqual(fw.rich_get(r, ("source",)), ("source", {"NOT": True, "address": "10.0.0.0/8"}))
        self.assertEqual(fw.rich_get(r, fw.RICH_ELEMENTS), ("port", {"port": "22", "protocol": "tcp"}))
        self.assertEqual(fw.rich_action(r), ("accept", {"value": "1/s"}))
        for bad in ("", "port port=22", 'rule bogus', 'rule family="ipv4" "x"', "x" * 5000, None):
            self.assertIsNone(fw.rich_parse(bad), bad)

    def test_unread_and_stopped(self):
        doc = build("Z1", fwstate_file=False)
        self.assertEqual(recs(doc, "S")[1][:3], ["S", "firewalld", "unread"])
        self.assertEqual(recs(doc, "Z"), [])
        st = fwstate("Z1")
        st["runtime"]["zones"]["public"] = {"error": "busctl: exit 1: x"}
        st = fw.FwState.from_doc(st)
        z = [r for r in fw.zone_records(st, None, fw.Explainer(None, st), ["vh"], []) if r["zone"] == "public"][0]
        self.assertIn("unread", z["flags"])


# --- drift (D) ---------------------------------------------------------------

class Drift(unittest.TestCase):
    def test_g2_runtime_only_port(self):
        self.assertEqual([r[1] for r in recs(build("G2"), "D")], ["zone public: ports"])
        self.assertEqual(recs(build("G2", step=2), "D"), [])

    def test_no_drift(self):
        for case in ("Z1", "Z2", "S5a", "P1", "G3a"):
            self.assertEqual(recs(build(case), "D"), [], case)
        self.assertEqual(recs(build("Z1", "f43"), "D"), [])

    def test_runtime_bindings_are_not_drift(self):
        doc = fwstate("Z1")
        z = doc["runtime"]["zones"]["public"]["data"][0]
        z["sources"] = {"type": "as", "data": ["10.88.0.0/16"]}
        z["interfaces"] = {"type": "as", "data": ["vh", "podman0"]}
        self.assertEqual(fw.drift(fw.FwState.from_doc(doc)), [])

    def test_kinds_of_drift(self):
        doc = fwstate("S5a")
        rt, pm = doc["runtime"], doc["permanent"]
        rt["default_zone"] = {"type": "s", "data": ["public"]}
        rt["log_denied"] = {"type": "s", "data": ["all"]}
        rt["ipsets"]["bscset"]["entries"] = {"type": "as", "data": [["198.18.0.2", "198.18.0.3"]]}
        rt["policies"]["new-one"] = copy.deepcopy(rt["policies"]["allow-host-ipv6"])
        del pm["zones"]["work"]
        rt["direct"]["rules"] = {"type": "a(sssias)", "data": [[["ipv4", "filter", "INPUT", 0, ["-j", "ACCEPT"]]]]}
        got = [fw.drift_text(d) for d in fw.drift(fw.FwState.from_doc(doc))]
        self.assertEqual(got, ["default zone", "LogDenied", "zone work: only in the running firewall",
                               "policy new-one: only in the running firewall", "ipset bscset: entries",
                               "direct: rules"])

    def test_empty_values_and_order_do_not_count(self):
        self.assertEqual(fw._diff_keys({"ports": [], "a": 0, "services": ["b", "a"]},
                                       {"masquerade": False, "services": ["a", "b"]}), [])
        self.assertEqual(fw._diff_keys({"target": "default"}, {"target": "DROP"}), ["target"])


# --- ways (W), explanations and keepers (K) ----------------------------------

class Ways(unittest.TestCase):
    def test_labels_without_firewall_rich(self):
        # Labels never depend on firewall.core.rich (CI on Ubuntu lacks it).
        _r, ways, _k, _d = listener(build("R15", rich=False), "1")
        self.assertEqual(sorted(w["label"] for w in ways),
                         ["ipv4 zone public rich rule protocol tcp", "ipv6 zone public rich rule protocol tcp"])
        self.assertTrue(all(w["rule"] is None and ":" not in w["what"] for w in ways))
        _r, ways, _k, _d = listener(build("R18", rich=False), "1")
        self.assertIn("ipv4 zone public service bsca (through bscb)", [w["label"] for w in ways])
        _r, ways, _k, _d = listener(build("R16", rich=False), "1")
        self.assertIn("ipv4 zone public rich rule (only from source port 53)", [w["label"] for w in ways])
        _r, ways, _k, _d = listener(build("R9", rich=False), "1")
        self.assertEqual([w["label"] for w in ways], ["ipv4 zone public rich rule (to 198.18.1.1)"])

    @unittest.skipUnless(fw.load_rich(), "firewall.core.rich is not installed")
    def test_labels_with_firewall_rich(self):
        _r, ways, _k, _d = listener(build("R4", rich=None), "1")
        self.assertEqual({w["rule"] for w in ways}, {'rule priority="1" port port="2222" protocol="tcp" accept'})
        self.assertTrue(all(w["label"].endswith("zone public rich rule") for w in ways))

    def test_w_records(self):
        doc = build("P1")
        w = [r for r in recs(doc, "W") if r[1] == "2"]
        # Port 80, outside FedoraWorkstation's 1025-65535: only the trusted
        # binding of 198.18.0.2 lets it in.
        self.assertEqual(w, [["W", "2", "target", "trusted", "vh", "ipv4", "198.18.0.2/32", "target ACCEPT"]])
        self.assertEqual([r for r in recs(doc, "W") if r[1] == "1"], [])
        self.assertIn("ipv4 policy bscp rich rule", listener(doc, "1")[3])

    def test_dnat_way(self):
        doc = build("F1")
        self.assertEqual(recs(doc, "W"), [["W", "1", "dnat", "zone public", "vh", "ipv4", "any",
                                           "forwarded port 8080/tcp"]])
        self.assertEqual(listener(doc, "1")[1][0]["label"], "ipv4 dnat from 8080/tcp zone public")

    def test_other_table_and_unknown(self):
        self.assertIn("ipv4 table inet bscother", listener(build("G3a"), "1")[3])
        # G4: an xt match only makes the way a "maybe".
        w = [r for r in recs(build("G4"), "W") if r[1] == "2"]
        self.assertEqual(w, [["W", "2", "zone", "FedoraWorkstation", "vh", "ipv4", "any",
                              "port range 1025-65535/tcp (maybe)"]])
        # A statement it cannot evaluate at all: an "unknown" way.
        t = _load("fwtest", os.path.join(HERE, "test_fwreach.py"))
        rs = fw.load_ruleset(t.input_chain([[t.DPORT22, {"queue": {"num": 0}}]]))
        L = fw.parse_listeners("1:tcp:0.0.0.0:22")[0]
        r = fw.report(rs, fw.Host.from_json(t.HOST, t.RLN0), [L], ["eth0"])[0][1]
        self.assertEqual(r["verdict"], "unknown")
        ex = fw.Explainer(rs, None)
        # Outside what this tool reads: named by its own record (U), not
        # again as an "unknown" way.
        self.assertEqual(fw.way_records(ex, L, r), [])
        self.assertEqual([(u["kind"], u["table"], u["chain"], u["text"]) for u in fw.unsure_records(ex, r["unsure"])],
                         [("outside", "inet t", "in", "tcp dport 22 queue")])

    def test_keepers(self):
        k = [r[2] for r in recs(build("S5c"), "K")]
        self.assertEqual(k, ['rule priority="-2" family="ipv4" source mac="02:b5:c0:00:00:02" port port="2222" protocol="tcp" accept',
                             'rule priority="-2" family="ipv6" source mac="02:b5:c0:00:00:02" port port="2222" protocol="tcp" accept'])
        self.assertEqual([r[2] for r in recs(build("P4"), "K")],
                         ['rule priority="-2" family="ipv4" source address="198.18.0.2" port port="22" protocol="tcp" accept'])
        self.assertEqual(recs(build("Z2"), "K"), [])            # nobody single: nothing to keep
        self.assertEqual(recs(build("S5b"), "K"), [])           # a /24 is the whole network

    def test_keeper_with_a_rate_limit(self):
        t = _load("fwtest", os.path.join(HERE, "test_fwreach.py"))
        doc = t.input_chain([[t.M(t.P("ip", "saddr"), "192.168.1.5"), t.DPORT22,
                              {"limit": {"rate": 1, "burst": 3, "per": "second"}}, t.ACCEPT]])
        rs = fw.load_ruleset(doc)
        host = fw.Host.from_json(t.HOST, t.RLN0)
        L = fw.parse_listeners("1:tcp:0.0.0.0:22")[0]
        r = fw.report(rs, host, [L], ["eth0"])[0][1]
        notes = []
        k = fw.keepers(fw.Explainer(rs, None), L, r, notes, fw.Evaluator(rs, host))
        self.assertEqual(k, ['rule priority="-2" family="ipv4" source address="192.168.1.5" port port="22" '
                             'protocol="tcp" accept limit value="1/s" burst=3'])
        self.assertEqual(notes, [])
        # A source-port restriction cannot be copied: a note, no keeper.
        doc = t.input_chain([[t.M(t.P("ip", "saddr"), "192.168.1.5"), t.M(t.P("tcp", "sport"), 53),
                              t.DPORT22, t.ACCEPT]])
        rs = fw.load_ruleset(doc)
        r = fw.report(rs, host, [L], ["eth0"])[0][1]
        self.assertEqual(fw.keepers(fw.Explainer(rs, None), L, r, notes, fw.Evaluator(rs, host)), [])
        self.assertEqual(len(notes), 1)

    def keep(self, rules, extra=(), lan=("eth0",), spec="1:tcp:0.0.0.0:22"):
        t = _load("fwtest", os.path.join(HERE, "test_fwreach.py"))
        rs = fw.load_ruleset(t.input_chain(rules, extra=extra))
        host = fw.Host.from_json(t.HOST, t.RLN0)
        L = fw.parse_listeners(spec)[0]
        r = fw.report(rs, host, [L], list(lan))[0][1]
        notes = []
        return fw.keepers(fw.Explainer(rs, None), L, r, notes, fw.Evaluator(rs, host)), notes, r

    def test_too_many_keepers_is_noted(self):
        t = _load("fwtest", os.path.join(HERE, "test_fwreach.py"))
        rules = [[t.M(t.P("ip", "saddr"), {"set": ["192.168.%d.%d" % (n, i) for i in range(1, 41)]}),
                  t.DPORT22, t.ACCEPT] for n in (2, 3)]
        k, notes, r = self.keep(rules)
        self.assertEqual(r["verdict"], "limited")
        self.assertEqual(len(k), 64)
        self.assertEqual(notes, ["listener 1: too many single devices to copy"])

    def test_keeper_only_when_it_lets_in_nowhere_new(self):
        t = _load("fwtest", os.path.join(HERE, "test_fwreach.py"))
        dev, d22 = t.M(t.P("ip", "saddr"), "192.168.1.5"), t.DPORT22
        # Let in on every interface: copied.
        k, notes, r = self.keep([[dev, d22, t.ACCEPT]])
        self.assertEqual(r["verdict"], "limited")
        self.assertEqual(len(k), 1)
        self.assertEqual(notes, [])
        # Only on eth0 (an interface in the rule, or a zone bound to it that
        # the input chain jumps to): the copy, for ANY zone, would let it in
        # on wl0 and any other interface too. No copy, a note.
        for rules, extra, why in (([[t.M(t.META("iifname"), "eth0"), dev, d22, t.ACCEPT]], (),
                                   "names an interface or address"),
                                  ([[t.M(t.META("iifname"), "eth0"), {"jump": {"target": "home"}}]],
                                   [("home", None, [[dev, d22, t.ACCEPT]])], "only on some interfaces")):
            k, notes, r = self.keep(rules, extra)
            self.assertEqual(r["verdict"], "limited")
            self.assertEqual(k, [])
            self.assertEqual(len(notes), 1)
            self.assertIn(why, notes[0])
        # An interface with no address now (Wi-Fi bound to a stricter zone,
        # not connected) that the rules drop: walked too, so no copy.
        for name in ("wlp9s0", "wlp*"):
            k, notes, r = self.keep([[t.M(t.META("iifname"), name), t.DROP], [dev, d22, t.ACCEPT]])
            self.assertEqual(r["verdict"], "limited")
            self.assertEqual(k, [], name)
            self.assertIn("only on some interfaces", notes[0])
        # Only to one of this host's addresses: the copy cannot say that.
        k, notes, _r = self.keep([[dev, t.M(t.P("ip", "daddr"), "192.168.1.10"), d22, t.ACCEPT]])
        self.assertEqual(k, [])
        self.assertIn("names an interface or address", notes[0])

    def test_a_rule_for_another_port_keeps_nothing(self):
        # The recorded B5: fd00:b5c::3 has a rule for 2222 only, 198.18.0.2
        # is alone in trusted. For 8000 the zone's 1025-65535 range lets in
        # everyone: only the trusted device has access of its own.
        only2 = ['rule priority="-2" family="ipv4" source address="198.18.0.2" port port="8000" protocol="tcp" accept']
        doc = build("B5", listeners="1:tcp:*:8000,2:tcp:*:2222")
        self.assertEqual(listener(doc, "1")[2], only2)
        self.assertEqual(len(listener(doc, "2")[2]), 2)
        # The same with a device a rich rule rejects on 22: it is one of
        # those the block shuts out, and so is every other.
        rs = replay.load_json(os.path.join(fx("B5"), "ruleset.json.gz"))
        n = [i for i, o in enumerate(rs["nftables"]) if "chain" in o][-1]
        t = _load("fwtest", os.path.join(HERE, "test_fwreach.py"))
        rs["nftables"].insert(n + 1, {"rule": {
            "family": "inet", "table": "firewalld", "chain": "filter_IN_FedoraWorkstation_deny", "handle": 99999,
            "expr": [t.M(t.P("ip", "saddr"), "198.18.0.9"), t.M(t.P("tcp", "dport"), 22), t.REJECT]}})
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump(rs, f)
            f.flush()
            a = dict(file_args("B5", listeners="1:tcp:*:8000"), **{"ruleset-file": f.name})
            doc = fw.build_report(a, rich=False)
        self.assertEqual(listener(doc, "1")[2], only2)
        self.assertFalse([n for n in doc["notes"] if n.startswith("listener ")])

    def test_only_a_devices_own_access_is_kept(self):
        t = _load("fwtest", os.path.join(HERE, "test_fwreach.py"))
        dev, d22, p80 = t.M(t.P("ip", "saddr"), "192.168.1.5"), t.DPORT22, t.M(t.P("tcp", "dport"), 80)
        mac = t.M(t.P("ether", "saddr"), "02:00:00:00:00:05")
        net = t.M(t.P("ip", "saddr"), {"prefix": {"addr": "192.168.1.0", "len": 24}})
        notdev = t.M(t.P("ip", "saddr"), "192.168.1.5", "!=")
        devs = t.M(t.P("ip", "saddr"), {"set": ["192.168.1.5", "192.168.1.6"]})
        wide = t.M(t.P("tcp", "dport"), {"range": [20, 65535]})
        lim = {"limit": {"rate": 1, "per": "second"}}
        to = lambda z: {"goto": {"target": z}}      # noqa: E731
        zone = [("home", None, [[d22, t.ACCEPT]])]
        redirect = [("pre", ("nat", "prerouting", -100, "accept"),
                     [[dev, t.M(t.P("tcp", "dport"), 80), {"redirect": {"port": 443}}]])]
        for name, rules, extra in (
                ("reject of another port", [[dev, p80, t.REJECT], [wide, t.ACCEPT]], ()),
                ("accept of another port", [[dev, p80, t.ACCEPT], [wide, t.ACCEPT]], ()),
                ("MAC accept of another port", [[mac, p80, t.ACCEPT], [wide, t.ACCEPT]], ()),
                ("set of devices, another port", [[devs, p80, t.ACCEPT], [wide, t.ACCEPT]], ()),
                ("limit on another port", [[dev, p80, lim, t.ACCEPT], [wide, t.ACCEPT]], ()),
                ("limit on the wide rule", [[dev, p80, t.ACCEPT], [wide, lim, t.ACCEPT]], ()),
                ("redirect of another port", [[wide, t.ACCEPT]], redirect),
                ("one of a network let in", [[dev, p80, t.REJECT], [net, d22, t.ACCEPT]], ()),
                ("a zone shared with a network", [[dev, to("home")], [net, to("home")]], zone),
                ("let in by the rule after the one that leaves it out", [[notdev, d22, t.ACCEPT], [wide, t.ACCEPT]], ()),
                ("left out twice", [[notdev, d22, t.ACCEPT], [notdev, wide, t.ACCEPT], [wide, t.ACCEPT]], ())):
            k, notes, r = self.keep(rules, extra)
            self.assertEqual((r["verdict"], k, notes), ("open", [], []), name)
        one = 'rule priority="-2" family="ipv4" source address="192.168.1.%d" port port="22" protocol="tcp" accept'
        bymac = 'rule priority="-2" family="ipv4" source mac="02:00:00:00:00:05" port port="22" protocol="tcp" accept'
        for name, rules, extra, want in (
                ("its own rule", [[dev, d22, t.ACCEPT], [wide, t.ACCEPT]], (), [one % 5]),
                ("its own rule, and a MAC's for another port",
                 [[mac, p80, t.REJECT], [dev, d22, t.ACCEPT], [wide, t.ACCEPT]], (), [one % 5]),
                ("its MAC's rule, and an address's for another port",
                 [[dev, p80, t.REJECT], [mac, d22, t.ACCEPT], [wide, t.ACCEPT]], (), [bymac]),
                ("a zone it is alone in", [[dev, to("home")], [wide, t.ACCEPT]], zone, [one % 5]),
                ("a zone of single devices", [[dev, to("home")], [t.M(t.P("ip", "saddr"), "192.168.1.6"), to("home")],
                                              [wide, t.ACCEPT]], zone, [one % 5, one % 6]),
                ("a set of devices", [[devs, d22, t.ACCEPT], [wide, t.ACCEPT]], (), [one % 5, one % 6])):
            k, notes, r = self.keep(rules, extra)
            self.assertEqual((r["verdict"], sorted(k), notes), ("open", want, []), name)

    def test_unclear_own_access_goes_to_manual_steps(self):
        t = _load("fwtest", os.path.join(HERE, "test_fwreach.py"))
        dev, d22, p80 = t.M(t.P("ip", "saddr"), "192.168.1.5"), t.DPORT22, t.M(t.P("tcp", "dport"), 80)
        to = lambda z: {"goto": {"target": z}}      # noqa: E731
        zone = [("home", None, [[d22, t.ACCEPT]])]
        eth, wl, down = (t.M(t.META("iifname"), i) for i in ("eth0", "wl0", "wlp9s0"))
        net6 = t.M(t.P("ip6", "saddr"), {"prefix": {"addr": "fd00::", "len": 64}})
        shared, partly, denied = "also lets in everyone or a network", "elsewhere only by a rule", "rejects or drops"
        both = ("eth0", "wl0")
        for name, rules, extra, lan, why in (
                ("its zone has another interface", [[dev, to("home")], [wl, to("home")]], zone, both, shared),
                ("its zone has an interface that is down", [[dev, to("home")], [down, to("home")]], zone, both, shared),
                ("its zone has an IPv6 network", [[dev, to("home")], [net6, to("home")]], zone, both, shared),
                ("its own rule on one interface only", [[eth, dev, to("home")], [d22, t.ACCEPT]], zone, both, partly),
                ("rejected on the port after its accept", [[dev, d22, t.ACCEPT], [dev, d22, t.REJECT]], (), both, denied),
                ("dropped as a whole after its accept", [[dev, d22, t.ACCEPT], [dev, t.DROP], [d22, t.ACCEPT]], (),
                 both, denied),
                ("in a zone that drops all", [[dev, d22, t.ACCEPT], [dev, to("none")], [d22, t.ACCEPT]],
                 [("none", None, [[t.M(t.META("l4proto"), "icmp"), t.ACCEPT], [t.DROP]])], both, denied)):
            k, notes, _r = self.keep(rules, extra, lan, "1:tcp:*:22")
            self.assertEqual(k, [], name)
            self.assertEqual(len(notes), 1, (name, notes))
            self.assertIn(why, notes[0], name)
        # A deny that does not name the device, or is for another port, is
        # what its accept is an exception to.
        for rest in ([d22, t.REJECT], [dev, p80, t.DROP], [t.M(t.P("ip", "saddr"), "192.168.1.6"), t.DROP], [t.DROP]):
            k, notes, _r = self.keep([[dev, d22, t.ACCEPT], rest])
            self.assertEqual((len(k), notes), (1, []), rest)

    def test_ways_do_not_name_a_device_for_another_ports_rule(self):
        # What the user reads as "only from": a rule for another port that
        # names a MAC splits the walk, but gives that MAC no way in here.
        t = _load("fwtest", os.path.join(HERE, "test_fwreach.py"))
        dev, p80 = t.M(t.P("ip", "saddr"), "192.168.1.5"), t.M(t.P("tcp", "dport"), 80)
        mac = t.M(t.P("ether", "saddr"), "02:00:00:00:00:05")
        for rule, verdict, want in (([dev, t.DPORT22, t.ACCEPT], "limited", [("192.168.1.5/32", True)]),
                                    ([t.DPORT22, t.ACCEPT], "open", [("any", False)])):
            for act in (t.REJECT, t.ACCEPT):
                rs = fw.load_ruleset(t.input_chain([[mac, p80, act], rule]))
                L = fw.parse_listeners("1:tcp:0.0.0.0:22")[0]
                r = fw.report(rs, fw.Host.from_json(t.HOST, t.RLN0), [L], ["eth0"])[0][1]
                self.assertEqual(r["verdict"], verdict)
                w = fw.way_records(fw.Explainer(rs, None), L, r)
                self.assertEqual([(x["sources"], x["single"]) for x in w], want)

    def test_keeper_not_made_past_another_limit(self):
        t = _load("fwtest", os.path.join(HERE, "test_fwreach.py"))
        dev, d22 = t.M(t.P("ip", "saddr"), "192.168.1.5"), t.DPORT22
        over = {"limit": {"rate": 10, "per": "second", "inv": True}}
        # "limit rate over 10/second drop" before the device's accept: under
        # the rate the device gets in; a copy at -2 would run before the drop.
        for first in ([d22, over, t.DROP], [over, t.DROP], [d22, {"limit": {"rate": 10, "per": "second"}},
                                                           {"jump": {"target": "nop"}}]):
            k, notes, r = self.keep([first, [dev, d22, t.ACCEPT]], extra=[("nop", None, [])])
            self.assertEqual(r["verdict"], "limited", first)
            self.assertEqual(k, [], first)
            self.assertIn("rate limit could not be copied exactly", notes[0])

    def test_keeper_and_connection_states(self):
        # What gets to bsc-block is new or untracked (see the next test): a
        # copy carries a state match only when it lets both through.
        t = _load("fwtest", os.path.join(HERE, "test_fwreach.py"))
        dev, d22, state = t.M(t.P("ip", "saddr"), "192.168.1.5"), t.DPORT22, {"ct": {"key": "state"}}
        both = {"set": ["new", "untracked"]}
        for m in (t.M(state, both), t.M(state, both, "in"), t.M(state, ["new", "untracked"], "in"),
                  t.M(state, "invalid", "!="), t.M(state, {"set": ["established", "invalid"]}, "!=")):
            k, notes, r = self.keep([[dev, d22, m, t.ACCEPT]])
            self.assertEqual((r["verdict"], len(k), notes), ("limited", 1, []), m)
        for m in (t.M(state, "new", "in"), t.M(state, {"set": ["new", "established"]}), t.M(state, "untracked", "!="),
                  {"vmap": {"key": state, "data": {"set": [["new", t.ACCEPT], ["invalid", t.DROP]]}}}):
            k, notes, r = self.keep([[dev, d22, m] + ([t.ACCEPT] if "match" in m else [])])
            self.assertEqual((r["verdict"], k), ("limited", []), m)
            self.assertEqual(notes, ["listener 1: a device's allow rule also names a connection state a copy "
                                     "cannot carry"], m)

    def test_firewalld_gives_its_policies_only_new_connections(self):
        # In every recorded ruleset of both firewalld versions: established
        # connections are accepted and invalid ones dropped before the jump
        # to the zones and policies (bsc-block's -32768 is an order among
        # those), and an accept from one source has no state match.
        blocks = accepts = 0
        for leg in ("f43", "f45"):
            for root, _dirs, files in os.walk(os.path.join(HERE, "fixtures", leg)):
                if "ruleset.json.gz" not in files:
                    continue
                with gzip.open(os.path.join(root, "ruleset.json.gz")) as f:
                    rules = [o["rule"] for o in json.load(f)["nftables"] if "rule" in o]
                rules = [r for r in rules if r["table"] == "firewalld"]
                top = [json.dumps(r["expr"]) for r in rules if r["chain"] == "filter_INPUT"]
                into = [i for i, x in enumerate(top) if '"jump"' in x and '"dnat"' not in x]
                self.assertEqual(len(into), 1, root)
                for word in ("established", "invalid"):
                    self.assertLess([i for i, x in enumerate(top) if word in x][-1], into[0], root)
                for r in rules:
                    x = json.dumps(r["expr"])
                    if '"filter_IN_policy_bsc-block"' in x:
                        blocks += 1
                        self.assertNotEqual(r["chain"], "filter_INPUT")
                    if '"saddr"' in x and r["expr"][-1] == {"accept": None}:
                        accepts += 1
                        self.assertNotIn('"state"', x)
        self.assertGreater(blocks, 10)
        self.assertGreater(accepts, 20)

    def test_keep_re(self):
        ok = 'rule priority="-2" family="ipv4" source address="10.0.0.5" port port="22" protocol="tcp" accept'
        self.assertTrue(fw.KEEP_RE.match(ok))
        for bad in (ok.replace("10.0.0.5", "10.0.0.5\" accept; x=\""), ok + "\n", ok.replace("tcp", "sctp"),
                    ok.replace('"-2"', '"0"'), ok.replace("accept", "accept $(id)")):
            self.assertIsNone(fw.KEEP_RE.match(bad), bad)

    def test_chain_owner(self):
        st = fw.FwState()
        st.zones = {"a": {}, "a_allow": {}, "public": {}}
        st.policies = {"p_x": {}}
        ex = fw.Explainer(None, st)
        self.assertEqual(ex.owner(("inet", "firewalld", "filter_IN_a_allow", 1)), ("zone", "a_allow", ""))
        self.assertEqual(ex.owner(("inet", "firewalld", "filter_IN_a_allow_deny", 1)), ("zone", "a_allow", "_deny"))
        self.assertEqual(ex.owner(("inet", "firewalld", "filter_IN_policy_p_x_pre", 1)), ("policy", "p_x", "_pre"))
        self.assertEqual(ex.owner(("inet", "firewalld", "filter_INPUT", 1)), ("firewalld", "filter_INPUT", ""))
        self.assertEqual(ex.owner(("ip", "other", "input", 1)), ("table", "ip other", ""))
        self.assertEqual(ex.owner(("inet", "firewalld", "nat_PRE_zz_allow", 1)), ("zone", "zz", "_allow"))
        self.assertEqual(ex.owner(None), ("unknown", "", ""))


# --- the TSV output ----------------------------------------------------------

class Tsv(unittest.TestCase):
    ODD = ["my zone", "a\tb", "c\nd", "zon\u00e9", "x\x1b[31m"]

    def odd_doc(self):
        doc = fwstate("Z1")
        rt, pm = doc["runtime"], doc["permanent"]
        act = rt["active_zones"]["data"][0]
        for i, n in enumerate(self.ODD):
            settings = copy.deepcopy(rt["zones"]["public"])
            settings["data"][0]["interfaces"] = {"type": "as", "data": ["if%d" % i]}
            settings["data"][0]["ports"] = {"type": "a(ss)", "data": [["1000-9000", "tcp"]]}
            rt["zones"][n] = settings
            pm["zones"][n] = copy.deepcopy(rt["zones"]["public"])
            act[n] = {"interfaces": ["if%d" % i], "sources": ["10.0.%d.0/24\tx" % i]}
        return doc

    def test_odd_zone_names(self):
        st = fw.FwState.from_doc(self.odd_doc())
        doc = {"engine": "nft", "reason": "bad\treason\n", "fw": st, "zones": fw.zone_records(st, None, fw.Explainer(None, st), ["vh"], []),
               "drift": fw.drift(st), "listeners": [], "notes": ["a\tnote\x07"]}
        out = fw.report_tsv(doc)
        for line in out.splitlines():
            self.assertTrue(re.match(r"^[ -~\t]*$", line), repr(line))
            self.assertEqual(line.count("\t") + 1, {"S": 4 if line.startswith("S\tengine") else 6,
                                                    "Z": 12, "D": 2, "N": 2}[line[0]], repr(line))
        z = [ln.split("\t") for ln in out.splitlines() if ln.startswith("Z\t")]
        names = dict((r[1], r) for r in z)
        for masked in ("my?zone", "a?b", "c?d", "zon?", "x??31m"):
            self.assertIn(masked, names)
            self.assertIn("oddname", names[masked][2].split(","))
            self.assertEqual(names[masked][7], "1000-9000/tcp")
            self.assertRegex(names[masked][5], r"^10\.0\.[0-9]\.0/24\?x$")
            self.assertNotIn("\t", names[masked][5])
        self.assertNotIn("oddname", names["public"][2])
        self.assertIn("N\ta?note?", out)
        d = [ln for ln in out.splitlines() if ln.startswith("D\t")]
        self.assertIn("D\tzone my?zone: ports", d)

    def test_nft_comments_are_never_printed(self):
        t = _load("fwtest", os.path.join(HERE, "test_fwreach.py"))
        doc = t.input_chain([[t.DPORT22, t.ACCEPT]])
        doc["nftables"][-1]["rule"]["comment"] = "EVIL\tcomment\x1b[0m"
        rs = fw.load_ruleset(doc)
        host = fw.Host.from_json(t.HOST, t.RLN0)
        L = fw.parse_listeners("1:tcp:*:22")[0]
        r = fw.report(rs, host, [L], ["eth0"])[0][1]
        ex = fw.Explainer(rs, None)
        st = fw.FwState.unread("none")
        out = fw.report_tsv({"engine": "nft", "reason": "", "fw": st, "zones": [], "drift": [],
                             "listeners": [(L, r, fw.way_records(ex, L, r), [], [])], "notes": []})
        self.assertNotIn("EVIL", out)
        self.assertIn("W\t1\ttable\tinet t\teth0\tipv4\tany\ta rule there", out)

    def test_record_order(self):
        kinds = [r[0] for r in tsv(build("P1"))]
        self.assertEqual(kinds[:2], ["S", "S"])
        self.assertEqual(kinds[2:4], ["Z", "Z"])
        first_l = kinds.index("L")
        self.assertTrue(all(k in ("L", "W", "K") for k in kinds[first_l:]))

    def test_cli_with_files(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = fw.cmd_report(file_args("G2"), rich=False)
        self.assertEqual(rc, 0)
        lines = out.getvalue().splitlines()
        self.assertEqual(lines[0], "S\tengine\tnft\t")
        self.assertEqual(lines[1], "S\tfirewalld\trunning\t2.5.2\tnftables\tFedoraWorkstation")
        self.assertIn("D\tzone public: ports", lines)
        out = io.StringIO()
        with redirect_stdout(out):
            fw.cmd_report(dict(file_args("G2"), format="json"), rich=False)
        j = json.loads(out.getvalue())
        self.assertEqual(j["drift"], ["zone public: ports"])
        self.assertEqual(j["firewalld"]["state"], "running")
        self.assertEqual(j["listeners"][0]["explain"][0]["kind"], "zone")


# --- live collection ---------------------------------------------------------

class Live(unittest.TestCase):
    def test_live_equals_offline(self):
        for case in ("Z2", "S5a", "P1", "F1", "G2"):
            with self.subTest(case=case):
                fake = FakeHost(case)
                spec = ",".join(case_doc(case)["listen"])
                live = fw.report_json(live_build(fake, spec, os.path.join(fx(case), "sysctl.json")))
                offline = fw.report_json(build(case))
                self.assertEqual(live, offline)
                self.assertEqual(replay.compare_live(1, offline, live), [])

    def test_commands_run(self):
        fake = FakeHost("Z1")
        live_build(fake, "1:tcp:*:22", os.path.join(fx("Z1"), "sysctl.json"))
        self.assertEqual(fake.calls[0], ["nft", "-j", "list", "ruleset"])
        self.assertEqual(fake.calls[1], ["ip", "-j", "addr", "show"])
        bus = [c for c in fake.calls if c[0] == "busctl"]
        self.assertGreater(len(bus), 20)
        for c in bus:
            self.assertEqual(c[:5], ["busctl", "--system", "--json=short", "--auto-start=no", "--timeout=5"])
            self.assertEqual(c[5:7], ["call", fw.FWD_BUS])
            self.assertFalse(any(x.startswith("-") for x in c[7:]), c)
        # Nothing that changes firewalld: only getters.
        methods = set(c[9] for c in bus)
        self.assertTrue(all(m.startswith("get") or m == "GetAll" for m in methods), methods)

    def test_firewalld_stopped_or_missing(self):
        fake = FakeHost("Z1", firewalld=False,
                        stderr="Call failed: The name org.fedoraproject.FirewallD1 was not provided by any .service files")
        doc = live_build(fake, "1:tcp:*:22", os.path.join(fx("Z1"), "sysctl.json"))
        self.assertEqual(recs(doc, "S")[1][2], "stopped")
        self.assertEqual(recs(doc, "S")[0][2], "nft")
        self.assertEqual(recs(doc, "Z"), [])
        fake = FakeHost("Z1", firewalld=False, stderr="Failed to connect to bus: Permission denied")
        doc = live_build(fake, "1:tcp:*:22", os.path.join(fx("Z1"), "sysctl.json"))
        self.assertEqual(recs(doc, "S")[1][2], "unread")

    def test_nothing_on_path(self):
        c = fw.Collector(run=lambda argv, cap, t: ("missing", b"", ""))
        doc = fw.build_report({"listeners": "1:tcp:*:22", "lan": "eth0"}, collector=c, rich=False)
        self.assertEqual(recs(doc, "S")[0][:3], ["S", "engine", "unavailable"])
        self.assertIn("nft: missing", recs(doc, "S")[0][3])
        self.assertEqual(recs(doc, "S")[1][2], "unread")
        self.assertEqual(recs(doc, "L"), [["L", "1", "unknown", "0"]])

    def test_collection_budget(self):
        ticks = iter(range(0, 10 ** 6, 5))
        fake = FakeHost("Z1")
        c = fw.Collector(run=fake.run, clock=lambda: float(next(ticks)))
        doc = fw.build_report({"listeners": "1:tcp:*:22", "lan": "vh",
                               "sysctl-file": os.path.join(fx("Z1"), "sysctl.json")},
                              collector=c, rich=False)
        # The budget runs out part way: whatever was not read is unread or
        # unknown, never closed.
        self.assertIn(recs(doc, "L")[0][2], ("open", "unknown"))

    def test_run_capped(self):
        py = sys.executable
        st, out, _e = fw.run_capped([py, "-I", "-c", "print('ok')"])
        self.assertEqual((st, out), (0, b"ok\n"))
        st, out, _e = fw.run_capped([py, "-I", "-c", "import sys; sys.stdout.write('x' * 100000)"], cap=1000)
        self.assertEqual(st, "cap")
        st, _o, _e = fw.run_capped([py, "-I", "-c", "import time; time.sleep(5)"], timeout=0.5)
        self.assertEqual(st, "timeout")
        st, _o, err = fw.run_capped([py, "-I", "-c", "import sys; sys.stderr.write('bad'); sys.exit(3)"])
        self.assertEqual((st, err), (3, "bad"))
        self.assertEqual(fw.run_capped(["no-such-command-bsc"])[0], "missing")

    def test_child_env(self):
        env = fw.child_env()
        self.assertLessEqual(set(env), {"PATH", "LC_ALL", "DBUS_SYSTEM_BUS_ADDRESS"})
        self.assertEqual(env["LC_ALL"], "C")

    def test_busctl_errors(self):
        self.assertEqual(fw.busctl_error(1, "Call failed: ... org.freedesktop.DBus.Error.ServiceUnknown"), "no owner")
        self.assertEqual(fw.busctl_error("missing", ""), "busctl not found")
        self.assertEqual(fw.busctl_error("timeout", ""), "busctl: timeout")
        self.assertTrue(fw.busctl_error(1, "x" * 1000 + "\nsecond").startswith("busctl: exit 1: x"))

    def test_names_starting_with_dash_are_not_passed(self):
        self.assertEqual(fw.bus_names({"type": "as", "data": [["public", "--system", "-x", "ok"]]}),
                         ["public", "ok"])


class ReplayLabels(unittest.TestCase):
    def test_a_wrong_label_is_caught(self):
        case = case_doc("Z1")
        doc = replay.offline_doc(fw, fx("Z1"), case)
        self.assertEqual(replay.check_labels(1, doc, ["1 zone public service ssh"]), [])
        self.assertEqual(len(replay.check_labels(1, doc, ["1 zone public service http"])), 1)
        self.assertEqual(len(replay.check_labels(1, doc, ["1 ipv6 zone home"])), 1)
        self.assertEqual(len(replay.check_labels(1, doc, ["9 zone public"])), 1)
        live = copy.deepcopy(doc)
        live["listeners"][0]["verdict"] = "closed"
        self.assertEqual(len(replay.compare_live(1, doc, live)), 1)


if __name__ == "__main__":
    unittest.main(verbosity=1)
