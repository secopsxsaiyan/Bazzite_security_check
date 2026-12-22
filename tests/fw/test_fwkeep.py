#!/usr/bin/python3 -I
"""Which single devices keep access to a port the bsc-block fix blocks:
keep_plan of lib/fwreach.py, and what verify makes of it afterwards. The
firewall is written as firewalld's settings and turned into a ruleset by
fwcompile.py. stdlib unittest, no root, nothing live.

    python3 -I tests/fw/test_fwkeep.py        (make test-fw-unit)
"""

import copy
import importlib.util
import json
import os
import re
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(os.path.dirname(os.path.dirname(HERE)), "lib", "fwreach.py")


def _load(name, path):
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fw = _load("fwreach", LIB)
fc = _load("fwcompile", os.path.join(HERE, "fwcompile.py"))

HOST = [
    {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host"},
                                   {"family": "inet6", "local": "::1", "prefixlen": 128, "scope": "host"}]},
    {"ifname": "eth0", "addr_info": [{"family": "inet", "local": "192.168.1.10", "prefixlen": 24, "scope": "global"},
                                     {"family": "inet6", "local": "fd00::10", "prefixlen": 64, "scope": "global"}]},
    {"ifname": "podman0", "addr_info": [{"family": "inet", "local": "10.88.0.1", "prefixlen": 16, "scope": "global"}]},
]
TV, PHONE, TV6, MAC = "192.168.1.50", "192.168.1.60", "fd00::50", "02:00:00:00:00:50"
P = ("port", ("8096", "tcp"))
SERVICES = {"jellyfin": [("8096", "tcp"), ("7359", "udp")], "ssh": [("22", "tcp")]}


def desktop(rules=(), **zones):
    """Bazzite's firewall: FedoraWorkstation is the default zone and opens
    1025-65535. zones: more zones, or None for trusted with nothing bound."""
    zs = {"FedoraWorkstation": {"ports": [("1025-65535", "tcp"), ("1025-65535", "udp")], "services": ["ssh"],
                                "rules": list(rules)},
          "trusted": {"target": "ACCEPT"}, "home": {"services": ["ssh"]}, "public": {}}
    for z, more in zones.items():
        zs[z] = dict(zs.get(z, {}), **more)
    return {"default": "FedoraWorkstation", "zones": zs, "services": SERVICES, "policies": {}, "ipsets": {}}


def copy_rule(who, limit="", port=8096, proto="tcp", fam=None):
    kind = "mac" if re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", who) else "address"
    fam = fam or (None if kind == "mac" else 6 if ":" in who else 4)
    return 'rule priority="-2" %ssource %s="%s" port port="%d" protocol="%s" accept%s' % (
        'family="ipv%d" ' % fam if fam else "", kind, who, port, proto, limit)


def as_rule(text):
    """A copy as fwcompile's rule."""
    m = re.match(r'^rule priority="-2" (?:family="ipv([46])" )?source (address|mac)="([^"]+)" port port="(\d+)" '
                 r'protocol="(tcp|udp)" accept(?: limit value="(\d+)/([smhd])")?$', text)
    return fc.rule("accept", ("port", (m.group(4), m.group(5))), (m.group(2), m.group(3)), prio=-2,
                   fam=int(m.group(1)) if m.group(1) else None, lim=(int(m.group(6)), m.group(7)) if m.group(6) else None)


def report(st, spec="1:tcp:*:8096", lan="eth0", host=HOST, state=None, **kw):
    """build_report for these settings (state: other firewalld answers)."""
    with tempfile.TemporaryDirectory() as d:
        a = {"listeners": spec, "lan": lan}
        for opt, doc in (("ruleset-file", fc.ruleset(st, **kw)), ("host-file", host), ("fwstate-file", state or fc.fwstate(st)),
                         ("sysctl-file", {"all.route_localnet": "0", "eth0.route_localnet": "0"})):
            a[opt] = os.path.join(d, opt)
            with open(a[opt], "w") as f:
                json.dump(doc, f)
        return fw.build_report(a, rich=False)


def plan(*a, **kw):
    """(verdict, keep, lose, why) of the first listener."""
    doc = report(*a, **kw)
    _L, r, _w, keep, _d = doc["listeners"][0]
    return r["verdict"], keep, r["lose"], [n.partition(": ")[2] for n in doc["notes"] if n.startswith("listener ")]


def table(*exprs, policy="accept"):
    """Another table with an input chain, written by hand."""
    base = {"family": "inet", "table": "mine", "handle": 1}
    return [{"table": {"family": "inet", "name": "mine", "handle": 9}},
            {"chain": dict(base, name="in", type="filter", hook="input", prio=0, policy=policy)}] + [
        {"rule": dict(base, chain="in", handle=7000 + i, expr=e)} for i, e in enumerate(exprs)]


SADDR = fc.payload("ip", "saddr")
TO = fc.match(fc.payload("tcp", "dport"), 8096)
ACCEPT, DROP = {"accept": None}, {"drop": None}


class Keep(unittest.TestCase):
    def check(self, name, st, keep=(), lose=(), why=None, verdict="open", **kw):
        v, k, lost, reasons = plan(st, **kw)
        self.assertEqual((v, k, lost), (verdict, list(keep), list(lose)), name)
        self.assertEqual(bool(reasons), bool(why), (name, reasons))
        for r in reasons:
            self.assertIn(why, r, name)

    def test_a_rule_for_the_port_keeps_its_device(self):
        for prio in (-1, 0, 5):
            st = desktop([fc.rule("accept", P, ("address", TV), prio)])
            self.check("priority %d" % prio, st, [copy_rule(TV)])
            # The same rule in the running firewall before the range (added
            # by hand before the port was): the same answer.
            self.check("before the range", st, [copy_rule(TV)], rules_first=True)
        for el in (("service", "jellyfin"), ("protocol", "tcp"), None, ("port", ("8000-9000", "tcp"))):
            self.check(el, desktop([fc.rule("accept", el, ("address", TV))]), [copy_rule(TV)])
        self.check("IPv6", desktop([fc.rule("accept", P, ("address", TV6))]), [copy_rule(TV6)])
        self.check("a MAC", desktop([fc.rule("accept", P, ("mac", MAC))]), [copy_rule(MAC)])
        self.check("a MAC, IPv4 only", desktop([fc.rule("accept", P, ("mac", MAC), fam=4)]), [copy_rule(MAC, fam=4)],
                   [MAC + " over IPv6"])
        self.check("its limit", desktop([fc.rule("accept", P, ("address", TV), lim=(5, "m"))]),
                   [copy_rule(TV, ' limit value="5/m"')])
        self.check("its limit, as it is now", desktop([fc.rule("accept", P, ("address", TV), lim=(5, "m"))],
                                                      FedoraWorkstation={"ports": []}),
                   [copy_rule(TV, ' limit value="5/m"')], verdict="limited")
        self.check("no rule for this port", desktop([fc.rule("accept", ("port", ("9000", "tcp")), ("address", TV))]),
                   lose=[TV])
        self.check("the port's other protocol", desktop([fc.rule("accept", ("port", ("8096", "udp")), ("address", TV))]),
                   lose=[TV])

    def test_an_ipset_of_devices(self):
        st = desktop([fc.rule("accept", P, ("ipset", "tvs"))])
        st["ipsets"] = {"tvs": ("hash:ip", [TV, PHONE])}
        self.check("addresses", st, [copy_rule(TV), copy_rule(PHONE)])
        st["ipsets"] = {"tvs": ("hash:mac", [MAC])}
        self.check("MACs", st, [copy_rule(MAC)])
        st["ipsets"] = {"tvs": ("hash:net", [TV, "192.168.7.0/24"])}
        self.check("a network in it", st, lose=[TV])
        st["ipsets"] = {"tvs": ("hash:ip", [TV])}
        state = fc.fwstate(st)
        state["permanent"]["ipsets"]["tvs"]["data"][0][5] = [TV, PHONE]
        self.check("saved with other devices", st, why="cannot be told for sure", state=state)
        # One limit for all of them together: each would get its own.
        st["ipsets"] = {"tvs": ("hash:ip", [TV, PHONE])}
        st["zones"]["FedoraWorkstation"]["rules"][0]["lim"] = (5, "m")
        self.check("a shared limit", st, why="cannot be copied exactly")

    def test_a_policy_rule(self):
        st = desktop()
        st["policies"]["mine"] = {"priority": -5, "ingress": ["ANY"], "egress": ["HOST"],
                                  "rules": [fc.rule("accept", P, ("address", TV))]}
        self.check("to this PC", st, [copy_rule(TV)])
        st["policies"]["mine"]["egress"] = ["public"]
        self.check("not to this PC", st)
        st["policies"]["mine"].update(egress=["HOST"], ingress=["public"])
        self.check("for a zone nothing is in", st)

    def test_a_device_in_a_zone_of_its_own_choosing(self):
        trusted = lambda *src: desktop(trusted={"sources": list(src)})      # noqa: E731
        self.check("in trusted", trusted(PHONE), [copy_rule(PHONE)])
        # Podman binds its containers' network there too.
        self.check("with Podman's network", trusted(PHONE, "10.88.0.0/16"), [copy_rule(PHONE)])
        self.check("by its MAC", trusted(MAC, "10.88.0.0/16"), [copy_rule(MAC)])
        self.check("with the home network", trusted(PHONE, "192.168.1.0/24"), lose=[PHONE])
        self.check("in the zone of the LAN", desktop(FedoraWorkstation={"sources": [PHONE]}), lose=[PHONE])
        self.check("in the zone of the LAN interface", desktop(trusted={"sources": [PHONE], "ifaces": ["eth0"]}), lose=[PHONE])
        self.check("in a zone with a VPN", desktop(trusted={"sources": [PHONE], "ifaces": ["tailscale0"]}), [copy_rule(PHONE)])
        self.check("in a zone with a Wi-Fi that is off", desktop(trusted={"sources": [PHONE], "ifaces": ["wlp9s0"]}),
                   why="is also for wlp9s0, which is not connected now")
        self.check("in a zone that opens another port", desktop(home={"sources": [PHONE]}))
        for more in ({"ports": [("8096", "tcp")]}, {"services": ["jellyfin"]}, {"protocols": ["tcp"]},
                     {"rules": [fc.rule("accept", P)]}):
            self.check(more, desktop(home=dict(more, sources=[PHONE])), [copy_rule(PHONE)])
        self.check("the zone's rule has a limit", desktop(home={"sources": [PHONE], "rules": [fc.rule("accept", P, lim=(5, "m"))]}),
                   why="allows the port only in part")
        # In the LAN's zone, but with a rule of its own for the port.
        self.check("a rule too", desktop([fc.rule("accept", P, ("address", PHONE))], FedoraWorkstation={"sources": [PHONE]}),
                   [copy_rule(PHONE)])
        st = desktop(home={"sources": [PHONE]})
        st["policies"]["phones"] = {"priority": 5, "ingress": ["home"], "egress": ["HOST"], "services": ["jellyfin"]}
        self.check("its zone gets the port by a policy", st, [copy_rule(PHONE)])

    def test_a_device_that_a_rule_refuses(self):
        no = lambda act="reject", el=P, prio=0, src=TV: fc.rule(act, el, ("address", src), prio)       # noqa: E731
        yes = lambda prio=0: fc.rule("accept", P, ("address", TV), prio)          # noqa: E731
        for name, rules in (("rejected", [no()]), ("dropped as a whole", [no("drop", None)]),
                            ("rejected before its accept", [yes(), no()])):
            self.check(name, desktop(rules))
        self.check("rejected after its accept", desktop([yes(-1), no()]), why="one rule allows %s and another refuses it" % TV)
        self.check("dropped as a whole after it", desktop([yes(-1), no("drop", None)]), why="another refuses it")
        self.check("rejected on another port", desktop([no(el=("port", ("22", "tcp")))]), lose=[TV])
        self.check("allowed, rejected on another port", desktop([yes(), no(el=("port", ("22", "tcp")))]), [copy_rule(TV)])
        self.check("dropped by another table", desktop([yes()]), others=table([fc.match(SADDR, TV), DROP]))
        self.check("another table lets in few", desktop([yes()]), [copy_rule(TV)], verdict="limited",
                   others=table([fc.match(SADDR, TV), TO, ACCEPT], policy="drop"))

    def test_rules_from_anyone_but_a_device(self):
        # "source NOT address": the wide rule leaves the device out, and the
        # next one, also for everyone, lets it in.
        no = lambda src=TV: fc.rule("accept", P, ("address", src), inv=True)      # noqa: E731
        self.check("let in by the range", desktop([no()]), lose=[TV])
        self.check("let in by the next rule", desktop([no(), fc.rule("accept", P, prio=1)], FedoraWorkstation={"ports": []}),
                   lose=[TV])
        self.check("not let in", desktop([no()], FedoraWorkstation={"ports": []}))
        self.check("its own rule too", desktop([no(), fc.rule("accept", P, ("address", TV))]), [copy_rule(TV)])

    def test_access_no_setting_explains(self):
        why = "%s gets in now, but no rule or zone of its own in firewalld's settings says so" % TV
        mine = [fc.match(SADDR, TV), TO, ACCEPT]
        self.check("a table of one's own", desktop(), why=why, others=table(mine))
        self.check("it lets in only the device", desktop(), why=why, verdict="limited", others=table(mine, policy="drop"))
        self.check("it keeps the others out", desktop(), why=why,
                   others=table([fc.match(SADDR, TV, "!="), TO, DROP]))
        self.check("by a mark", desktop(), why=why, verdict="limited", others=table(
            [fc.match(SADDR, TV), {"mangle": {"key": {"meta": {"key": "mark"}}, "value": 7}}],
            [fc.match({"meta": {"key": "mark"}}, 7), ACCEPT], policy="drop"))
        # A rule for the device put into firewalld's own chain by hand.
        for chain in ("filter_IN_FedoraWorkstation_pre", "filter_INPUT_dispatch"):
            doc = fc.ruleset(desktop())
            at = min(i for i, o in enumerate(doc["nftables"]) if "rule" in o)
            by_hand = {"rule": {"family": "inet", "table": "firewalld", "chain": chain, "handle": 8000, "expr": mine if "pre" in chain
                                else [fc.match(SADDR, TV), {"jump": {"target": "filter_IN_trusted_to_HOST"}}]}}
            real, fc.ruleset = fc.ruleset, lambda st, **kw: {"nftables": doc["nftables"][:at] + [by_hand] + doc["nftables"][at:]}
            try:
                self.check(chain, desktop(), why=why)
            finally:
                fc.ruleset = real
        # "Drop it from anyone but the device" is no rule that allows it.
        self.check("the others are dropped", desktop([fc.rule("drop", P, ("address", TV), inv=True)]),
                   why="a rule refuses everyone but it")
        # For another port it is nobody's business here.
        self.check("another port", desktop(), others=table([fc.match(SADDR, TV), fc.match(fc.payload("tcp", "dport"), 22), ACCEPT]))
        # Not running: nothing is known of what the person meant.
        off = {"runtime": {"properties": {"error": "no owner"}}, "permanent": {}}
        self.check("no settings", desktop([fc.rule("accept", P, ("address", TV), -1)]), why=why, state=off)

    def test_access_that_a_copy_would_widen(self):
        yes = fc.rule("accept", P, ("address", TV))
        # The rule is in the LAN's zone; another interface has a stricter one.
        self.check("an interface it does not get in on", desktop([yes], public={"ifaces": ["wlan5"]}),
                   why="only on some interfaces")
        st = desktop([dict(yes, el=("source-port", ("53", "tcp")))], FedoraWorkstation={"ports": []})
        self.check("only from some source ports", st, why="only for some source ports", verdict="limited")
        self.check("only new connections", desktop([yes], FedoraWorkstation={"ports": []}), why="cannot be told for sure",
                   verdict="limited", others=table([fc.match({"ct": {"key": "state"}}, "new", "in"), ACCEPT], policy="drop"))
        self.check("a limit in another table", desktop([yes]), why="only on some interfaces", others=table(
            [TO, {"limit": {"rate": 5, "per": "second", "inv": True}}, DROP]))
        st = desktop([fc.rule("accept", P, ("address", TV), lim=(9, "s"))])
        st["ipsets"] = {"many": ("hash:ip", ["192.168.2.%d" % n for n in range(1, 80)])}
        st["zones"]["trusted"]["sources"] = ["ipset:many"]
        self.check("too many", st, why="more than 64 single devices")

    def test_settings_that_cannot_be_read(self):
        st = desktop([fc.rule("accept", P, ("address", TV))])
        for part, name, why in (("zones", "FedoraWorkstation", "settings of zone FedoraWorkstation"),
                                ("policies", "p", "settings of policy p")):
            state = copy.deepcopy(fc.fwstate(st))
            state["runtime"][part][name] = {"error": "timeout"}
            _v, keep, lose, reasons = plan(st, state=state)
            self.assertEqual((keep, lose), ([], []))
            self.assertTrue(any(why in x for x in reasons), reasons)

    def test_every_program_on_the_port(self):
        st = desktop([fc.rule("accept", P, ("mac", MAC))])
        # One program for IPv4, one for IPv6, one on loopback: one rule.
        doc = report(st, spec="1:tcp:0.0.0.0:8096,2:tcp:[::]:8096,3:tcp:127.0.0.1:8096")
        self.assertEqual([x[3] for x in doc["listeners"]], [[copy_rule(MAC)], [copy_rule(MAC)], []])
        self.assertFalse([n for n in doc["notes"] if n.startswith("listener ")])
        # Another program on the same port that the device cannot reach.
        wall = table([fc.match(SADDR, TV), fc.match(fc.payload("ip", "daddr"), "10.88.0.1"), DROP])
        st = desktop([fc.rule("accept", P, ("address", TV))])
        doc = report(st, spec="1:tcp:192.168.1.10:8096,2:tcp:10.88.0.1:8096", others=wall)
        self.assertEqual([x[3] for x in doc["listeners"]], [[copy_rule(TV)], []])
        self.assertIn("listener 2: a device that keeps access to this port would get in to another program on it too", doc["notes"])

    def test_records(self):
        doc = report(desktop([fc.rule("accept", P, ("address", TV))], FedoraWorkstation={"sources": [PHONE]}))
        recs = [ln.split("\t") for ln in fw.report_tsv(doc).splitlines()]
        self.assertEqual([r for r in recs if r[0] in "KG"], [["K", "1", copy_rule(TV)], ["G", "1", PHONE]])


# --- after the change ---------------------------------------------------------

class Verify(unittest.TestCase):
    ST = desktop([fc.rule("accept", P, ("address", TV)), fc.rule("accept", P, ("mac", MAC), lim=(5, "m"))],
                 trusted={"sources": [PHONE, "10.88.0.0/16"]}, FedoraWorkstation={"sources": ["192.168.1.70"]})
    KEEP = [copy_rule(PHONE), copy_rule(TV), copy_rule(MAC, ' limit value="5/m"')]

    def verify(self, st=None, keep=None, listed=None, port=8096, spec="1:tcp:*:8096,2:tcp:*:9000"):
        st = st or self.ST
        before = json.loads(json.dumps(fw.report_json(report(st, spec))))
        planned = before["listeners"][0]["keepers"]
        if listed is not None:
            before["listeners"][0]["keepers"] = listed
        keep = planned if keep is None else keep
        after = report(fc.blocked(st, port, "tcp", [as_rule(k) for k in keep]), spec)
        return fw.verify_check(before, after, [(port, "tcp")], policy="bsc-block") + (planned,)

    def test_as_planned(self):
        code, lines, planned = self.verify()
        self.assertEqual((code, lines), (0, []))
        self.assertEqual(sorted(planned), sorted(self.KEEP))

    def test_other_devices_than_the_settings_name(self):
        """Whatever the list of kept devices in the report says."""
        phone, tv, mac = self.KEEP
        for name, keep in (("one missing", [phone, tv]), ("one of the LAN's zone", self.KEEP + [copy_rule("192.168.1.70")]),
                           ("a stranger", self.KEEP + [copy_rule("192.168.1.99")]),
                           ("an address for the MAC", [phone, tv, copy_rule(TV, ' limit value="5/m"')]),
                           ("no limit", [phone, tv, copy_rule(MAC)]), ("another limit", [phone, tv, copy_rule(MAC, ' limit value="9/s"')]),
                           ("one family", [phone, tv, copy_rule(MAC, ' limit value="5/m"', fam=4)]), ("nobody", [])):
            for listed in (None, keep):
                code, lines, _p = self.verify(keep=keep, listed=listed)
                self.assertIn(code, (3, 4), (name, listed))
                self.assertTrue(any("does not keep exactly the devices" in x for x in lines), (name, lines))
        # The plan's list alone is another one.
        code, lines, _p = self.verify(listed=[phone, tv])
        self.assertEqual((code, lines), (3, ["8096/tcp: the devices to keep are not those the firewall settings name"]))

    def test_a_device_with_no_access_of_its_own(self):
        rng = {"ports": [("1025-65535", "tcp")]}
        for name, st, wrong in (
                ("a rule for anyone but it", desktop([fc.rule("accept", P, ("address", TV), inv=True)]), copy_rule(TV)),
                ("the MAC's address", desktop([fc.rule("accept", P, ("mac", MAC))]), copy_rule(TV)),
                ("only from a source port", desktop([fc.rule("accept", ("source-port", ("53", "tcp")), ("address", TV))],
                                                    FedoraWorkstation={"ports": []}), copy_rule(TV)),
                ("rejected on another port", desktop([fc.rule("reject", ("port", ("22", "tcp")), ("address", TV))],
                                                     FedoraWorkstation=rng), copy_rule(TV))):
            code, _l, planned = self.verify(st, keep=[wrong], listed=[wrong])
            self.assertNotIn(wrong, planned, name)
            self.assertIn(code, (3, 5), name)

    def test_the_state_before_is_needed(self):
        before = json.loads(json.dumps(fw.report_json(report(self.ST))))
        after = report(fc.blocked(self.ST, 8096, "tcp", [as_rule(k) for k in before["listeners"][0]["keepers"]]))
        self.assertEqual(fw.verify_check(before, after, [(8096, "tcp")])[0], 0)
        for state in (None, "", "{}", '{"lan": ["eth0"], "ruleset": 3}'):
            code, lines = fw.verify_check(dict(before, state=state), after, [(8096, "tcp")])
            self.assertTrue(any("before the change cannot be read" in x for x in lines), lines)
            self.assertNotEqual(code, 0)

    def test_a_kept_device_lets_nobody_else_in(self):
        # Another listener on the same port, and one on another port, are
        # looked at on their own.
        code, lines, _p = self.verify(spec="1:tcp:*:8096,2:tcp:192.168.1.10:8096,3:tcp:*:22")
        self.assertEqual((code, lines), (0, []))


if __name__ == "__main__":
    unittest.main(verbosity=1)
