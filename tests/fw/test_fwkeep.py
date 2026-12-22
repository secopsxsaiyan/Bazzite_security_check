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
from unittest import mock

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
FakeHost = _load("fwstate_tests", os.path.join(HERE, "test_fwstate.py")).FakeHost

HOST = [
    {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host"},
                                   {"family": "inet6", "local": "::1", "prefixlen": 128, "scope": "host"}]},
    {"ifname": "eth0", "addr_info": [{"family": "inet", "local": "192.168.1.10", "prefixlen": 24, "scope": "global"},
                                     {"family": "inet6", "local": "fd00::10", "prefixlen": 64, "scope": "global"}]},
    {"ifname": "podman0", "addr_info": [{"family": "inet", "local": "10.88.0.1", "prefixlen": 16, "scope": "global"}]},
]
TV, PHONE, TV6, MAC = "192.168.1.50", "192.168.1.60", "fd00::50", "02:00:00:00:00:50"
P = ("port", ("8096", "tcp"))
SERVICES = {"jellyfin": [("8096", "tcp"), ("7359", "udp")], "ssh": [("22", "tcp")], "other": [("9", "tcp")],
            "wide": [("2000-9000", "tcp")]}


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


def firewalld(st):
    """All that firewalld could answer for these settings."""
    return json.loads(json.dumps(fc.fwstate(st, every=True)))


def collected(state, **kw):
    """(what the live collector reads of that, the collector)."""
    c = fw.Collector(run=FakeHost("Z1", state=state).run, **kw)
    return fw.collect_fwstate(c), c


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
        st["ipsets"] = {"tvs": ("hash:net", [TV, PHONE + "/32"])}
        self.check("single devices in a list for networks", st, [copy_rule(TV), copy_rule(PHONE)])
        # More devices than are looked at one by one: never the first ones only.
        many = ["192.168.1.%d" % n for n in range(1, 130, 2)]
        st["ipsets"] = {"tvs": ("hash:ip", many[:64])}
        state = fc.fwstate(st)
        self.check("64 of them", st, [copy_rule(x) for x in many[:64]])
        for verdict, more in (("open", {}), ("limited", {"ports": []})):
            more = dict(st, zones=desktop(st["zones"]["FedoraWorkstation"]["rules"], FedoraWorkstation=more)["zones"],
                        ipsets={"tvs": ("hash:ip", many)})
            self.check("65 in the rules, 64 in the settings", more, state=state, rules_first=True, verdict=verdict,
                       why="one firewall rule lets in more than 64 single devices")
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
        # The home network as a range of addresses, in a list.
        for entries, keep, lose, why in (
                (["192.168.1.1-192.168.1.254"], [], [PHONE], None), (["192.168.7.1-192.168.7.9"], [copy_rule(PHONE)], [], None),
                (["fd00::1-fd00::ff"], [], [PHONE], None), (["192.168.1.0/24"], [], [PHONE], None),
                (["192.168.7.1,tcp:80"], [], [], "an address list of zone trusted has an entry this tool cannot read (192.168.7.1,tcp:80)")):
            st = trusted(PHONE, "ipset:lan")
            state = dict(st, ipsets={"lan": ("hash:net", entries)})
            if not why:
                st = state
            else:
                st["ipsets"] = {"lan": ("hash:net", ["192.168.7.1"])}
            self.check(entries, st, keep, lose, why, state=fc.fwstate(state))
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
                   why="zone home allows the port only for some connections")
        # In the LAN's zone, but with a rule of its own for the port.
        self.check("a rule too", desktop([fc.rule("accept", P, ("address", PHONE))], FedoraWorkstation={"sources": [PHONE]}),
                   [copy_rule(PHONE)])
        st = desktop(home={"sources": [PHONE]})
        st["policies"]["phones"] = {"priority": 5, "ingress": ["home"], "egress": ["HOST"], "services": ["jellyfin"]}
        self.check("its zone gets the port by a policy", st, [copy_rule(PHONE)])

    def test_a_network_that_overlaps_the_home_network(self):
        """Not only one that this PC's own address is in."""
        for net, keep in (("192.168.1.100-192.168.1.254", False), ("192.168.1.128/25", False), ("fd00::100-fd00::1ff", False),
                          ("192.168.2.0/24", True), ("10.88.0.0/16", True), ("fd01::/64", True)):
            st = desktop(trusted={"sources": [PHONE, "ipset:pool"]})
            st["ipsets"] = {"pool": ("hash:net", [net])}
            self.check(net, st, *(([copy_rule(PHONE)],) if keep else ([], [PHONE])))
        # The size of the home network is not known: it may overlap.
        host = copy.deepcopy(HOST)
        del host[1]["addr_info"][0]["prefixlen"]
        for net, lose, why in (("192.168.1.128/25", [], "the size of your home network could not be read"), ("192.168.0.0/16", [PHONE], None)):
            self.check(net, desktop(trusted={"sources": [PHONE, net]}), lose=lose, why=why, host=host)
        self.check("no network", desktop(trusted={"sources": [PHONE]}), [copy_rule(PHONE)], host=host)

    def test_a_permission_for_this_session_only(self):
        """It ends at the next restart: a block must not keep it for good."""
        why = "allowed for this session only"
        yes = fc.rule("accept", P, ("address", TV))
        policy = {"priority": -5, "ingress": ["ANY"], "egress": ["HOST"], "rules": [yes]}

        def state(now, saved):
            return dict(fc.fwstate(now), permanent=fc.fwstate(saved)["permanent"])
        both = dict(desktop([yes]), policies={"mine": policy})
        for name, now, saved in (("a rule", desktop([yes]), desktop()), ("another limit saved", desktop([yes]), desktop([dict(yes, lim=(5, "m"))])),
                                 ("a policy", dict(desktop(), policies={"mine": policy}), desktop()),
                                 ("an address in trusted", desktop(trusted={"sources": [PHONE]}), desktop()),
                                 ("a MAC in trusted", desktop(trusted={"sources": [MAC, "10.88.0.0/16"]}), desktop())):
            self.check(name, now, why=why, state=state(now, saved))
        # The address is saved in its zone, what lets that zone in is not.
        bind = lambda **more: desktop(home={"sources": [PHONE], **more})    # noqa: E731
        for name, now, saved in (("a port of its zone", bind(ports=[P[1]]), bind()),
                                 ("a service of its zone", bind(services=["jellyfin"]), bind()),
                                 ("a policy for its zone", dict(bind(), policies={"mine": {
                                     "priority": -5, "ingress": ["home"], "egress": ["HOST"], "ports": [P[1]]}}), bind())):
            self.check(name, now, why=why, state=state(now, saved))
            self.check(name + ", saved", now, [copy_rule(PHONE)], state=state(now, now))
        self.check("saved in one place", both, [copy_rule(TV)], state=state(both, desktop([yes])))
        # Podman's network, for the session only, is no device.
        now, saved = desktop(trusted={"sources": [PHONE, "10.88.0.0/16"]}), desktop(trusted={"sources": [PHONE + "/32"]})
        self.check("Podman's network", now, [copy_rule(PHONE)], state=state(now, saved))
        self.check("shut out now", desktop([yes, fc.rule("reject", P, ("address", TV))]), state=state(desktop([yes]), desktop()))
        now = desktop(FedoraWorkstation={"sources": [PHONE]})
        self.check("in the LAN's zone", now, lose=[PHONE], state=state(now, desktop()))

    def test_a_zone_for_a_range_explains_its_device(self):
        # Another table keeps the zone's other addresses out: the zone still
        # is for all of them, not for that device by itself.
        only = [fc.match(SADDR, {"prefix": {"addr": "192.168.7.0", "len": 24}}), fc.match(SADDR, "192.168.7.5", "!="), DROP]
        for src in ("192.168.7.1-192.168.7.9", "192.168.7.0/24"):
            self.check(src, desktop(home={"sources": [src], "ports": [("8096", "tcp")]}), others=table(only))

    def test_a_device_that_a_rule_refuses(self):
        no = lambda act="reject", el=P, prio=0, src=TV: fc.rule(act, el, ("address", src), prio)       # noqa: E731
        yes = lambda prio=0: fc.rule("accept", P, ("address", TV), prio)          # noqa: E731
        for name, rules in (("rejected", [no()]), ("dropped as a whole", [no("drop", None)]),
                            ("rejected before its accept", [yes(), no()])):
            self.check(name, desktop(rules))
        self.check("rejected after its accept", desktop([yes(-1), no()]), why="%s: one rule allows it and another refuses it" % TV)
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
        self.check("only from some source ports", st, why="its rule allows the port only from some source ports", verdict="limited")
        st = desktop([yes])
        state = json.loads(json.dumps(fc.fwstate(st)).replace("port port=", 'destination address=\\"192.168.1.10\\" port port='))
        self.check("only to one address", st, why="its rule allows the port only for some destination addresses", state=state)
        self.check("only new connections", desktop([yes], FedoraWorkstation={"ports": []}), why="cannot be told for sure",
                   verdict="limited", others=table([fc.match({"ct": {"key": "state"}}, "new", "in"), ACCEPT], policy="drop"))
        self.check("a limit in another table", desktop([yes]), why="only on some interfaces", others=table(
            [TO, {"limit": {"rate": 5, "per": "second", "inv": True}}, DROP]))
        st = desktop([fc.rule("accept", P, ("address", TV), lim=(9, "s"))])
        st["ipsets"] = {"many": ("hash:ip", ["192.168.2.%d" % n for n in range(1, 80)])}
        st["zones"]["trusted"]["sources"] = ["ipset:many"]
        self.check("too many", st, why="more than 64 single devices")

    def test_a_mac_and_what_another_table_refuses(self):
        # Tailscale refuses its own addresses from anywhere but its own
        # interface: a device at home, named by its MAC, has none of those.
        def refuses(addr, bits, *more):
            return table([fc.match(SADDR, {"prefix": {"addr": addr, "len": bits}})] + list(more) + [DROP])
        st, part = desktop([fc.rule("accept", P, ("mac", MAC))]), "only on some interfaces"
        self.check("not home", st, [copy_rule(MAC)], others=refuses("100.64.0.0", 10))
        self.check("home", st, why=part, others=refuses("192.168.1.128", 25))
        self.check("home and more", st, why=part, others=refuses("192.0.0.0", 8))
        # By firewalld itself, the copy would let them in.
        self.check("firewalld", desktop([fc.rule("drop", P, ("address", "100.64.0.0/10")), fc.rule("accept", P, ("mac", MAC))]), why=part)

    def test_settings_that_cannot_be_read(self):
        st = desktop([fc.rule("accept", P, ("address", TV))])
        for part, name, why in (("zones", "FedoraWorkstation", "settings of zone FedoraWorkstation"),
                                ("policies", "p", "settings of policy p")):
            state = copy.deepcopy(fc.fwstate(st))
            state["runtime"][part][name] = {"error": "timeout"}
            _v, keep, lose, reasons = plan(st, state=state)
            self.assertEqual((keep, lose), ([], []))
            self.assertTrue(any(why in x for x in reasons), reasons)

    def test_a_service_only_a_rich_rule_names(self):
        """What the live collector reads of it decides, not what firewalld has."""
        yes = fc.rule("accept", ("service", "jellyfin"), ("address", TV))
        st = desktop([yes])
        for port, keep, lose in ((8096, [copy_rule(TV)], []), (3000, [], [TV])):
            self.check(port, st, keep, lose, spec="1:tcp:*:%d" % port, state=collected(firewalld(st))[0])
        # In a policy; and one that refuses the device another service.
        st = desktop([fc.rule("accept", P, ("address", TV)), fc.rule("reject", ("service", "other"), ("address", TV))])
        self.check("rejected for another service", st, [copy_rule(TV)], state=collected(firewalld(st))[0])
        st = desktop()
        st["policies"]["mine"] = {"priority": -5, "ingress": ["ANY"], "egress": ["HOST"], "rules": [yes]}
        self.check("in a policy", st, [copy_rule(TV)], state=collected(firewalld(st))[0])
        # A service that opens a wide range to everyone.
        st = desktop([fc.rule("accept", ("service", "wide"))])
        state = fw.FwState.from_doc(collected(firewalld(st))[0])
        self.assertEqual(fw.rich_wide(state, state.zones["FedoraWorkstation"]), ["2000-9000/tcp"])
        # One that only includes it, and is included by it.
        st = desktop([fc.rule("accept", ("service", "outer"))], home={"services": ["outer"]})
        st["services"] = dict(SERVICES, outer=[("22", "tcp")])
        doc = firewalld(st)
        for n, inc in (("outer", "wide"), ("wide", "outer")):
            doc["runtime"]["services"][n]["data"][0]["includes"] = {"type": "as", "data": [inc]}
        state = fw.FwState.from_doc(collected(doc)[0])
        self.assertEqual(fw.rich_wide(state, state.zones["FedoraWorkstation"]), ["2000-9000/tcp"])
        self.assertEqual(fw.wide_ranges(fw.zone_open(state, state.zones["home"])), ["2000-9000/tcp"])

    def test_a_service_that_cannot_be_read(self):
        yes = fc.rule("accept", ("service", "jellyfin"), ("address", TV))
        why = "the service jellyfin in its rule could not be read"

        def state(st, view=("runtime", "permanent"), **services):
            """firewalld without these services, or with other settings."""
            doc = firewalld(st)
            for v in view:
                for n, s in services.items():
                    doc[v]["services"][n] = s and {"type": "a{sv}", "data": [s]}
            return collected(doc)[0]

        def service(ports=(), includes=()):
            return {"ports": {"type": "a(ss)", "data": [list(p) for p in ports]}, "includes": {"type": "as", "data": list(includes)}}
        st = desktop([yes])
        for port in (8096, 3000):
            self.check(port, st, why="%s: %s" % (TV, why), spec="1:tcp:*:%d" % port, state=state(st, jellyfin=None))
        # Another rule of the device settles it; its reject does not.
        self.check("a rule for the port too", desktop([yes, fc.rule("accept", P, ("address", TV))]), [copy_rule(TV)],
                   state=state(desktop([yes, fc.rule("accept", P, ("address", TV))]), jellyfin=None))
        st = desktop([fc.rule("accept", P, ("address", TV)), fc.rule("reject", ("service", "other"), ("address", TV))])
        self.check("a reject", st, why="another rule may refuse it: the service other in it could not be read", state=state(st, other=None))
        st = desktop(home={"sources": [PHONE], "services": ["jellyfin"]})
        self.check("a zone's", st, why="the service jellyfin in zone home could not be read", state=state(st, jellyfin=None))
        # Services it includes: read too; one that is missing leaves the
        # ports it has itself alone.
        st = desktop([yes])
        got = state(st, jellyfin=service(includes=["part"]), part=service([("8096", "tcp")], ["jellyfin"]))
        self.assertIn("part", got["permanent"]["services"])
        self.check("included", st, [copy_rule(TV)], state=got)
        self.check("not included", st, lose=[TV], spec="1:tcp:*:3000", state=got)
        got = state(st, jellyfin=service([("8096", "tcp")], ["gone"]))
        self.check("its own port", st, [copy_rule(TV)], state=got)
        self.check("another port", st, why="the service gone in its rule could not be read", spec="1:tcp:*:3000", state=got)

    def test_the_stand_in_reads_as_the_live_collector(self):
        st = desktop([fc.rule("accept", ("service", "jellyfin"), ("address", TV)), fc.rule("accept", P, ("ipset", "tvs"))])
        st["ipsets"] = {"tvs": ("hash:ip", [TV])}
        st["policies"]["mine"] = {"priority": -5, "ingress": ["ANY"], "egress": ["HOST"], "services": ["other"]}
        for x in (desktop(), st):
            self.assertEqual(collected(firewalld(x))[0], json.loads(json.dumps(fc.fwstate(x))))
        self.assertEqual(sorted(fc.fwstate(st)["runtime"]["services"]), ["jellyfin", "other", "ssh"])

    def test_many_services_in_rich_rules(self):
        """The calls stay within their limits, and what was not read counts as such."""
        st = desktop([fc.rule("accept", ("service", "s%03d" % n), ("address", TV)) for n in range(400)])
        st["services"] = dict(SERVICES, **{"s%03d" % n: [("22", "tcp")] for n in range(400)})
        doc, c = collected(firewalld(st))
        self.assertEqual([len(doc[v]["services"]) for v in ("runtime", "permanent")], [fw.MAX_NAMES] * 2)
        self.assertLess(c.calls, fw.MAX_BUS_CALLS // 2)
        self.check("too many to read", st, why="in its rule could not be read", state=doc)
        ticks = iter(range(10 ** 6))
        doc, c = collected(firewalld(st), clock=lambda: next(ticks) / 10)     # the budget is over after 200 calls
        self.assertEqual(doc["permanent"]["properties"], {"error": "busctl: timeout"})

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


# --- more than is looked at ---------------------------------------------------

def nat(*exprs):
    """A table that forwards ports, written by hand."""
    base = {"family": "ip", "table": "nat", "handle": 1}
    return [{"table": {"family": "ip", "name": "nat", "handle": 9}},
            {"chain": dict(base, name="pre", type="nat", hook="prerouting", prio=-100, policy="accept")}] + [
        {"rule": dict(base, chain="pre", handle=8000 + i, expr=e)} for i, e in enumerate(exprs)]


def forward(daddr, port, dport=8096):
    return [fc.match(fc.payload("ip", "daddr"), daddr), fc.match(fc.payload("tcp", "dport"), dport),
            {"dnat": {"family": "ip", "addr": "192.168.1.10", "port": port}}]


def tied(n):
    """n more input chains at one priority."""
    out = []
    for i in range(n):
        t = table([fc.match(SADDR, "10.9.9.%d" % i), DROP])
        out += json.loads(json.dumps(t).replace('"mine"', '"mine%d"' % i))
    return out


class Caps(unittest.TestCase):
    """Every limit of what is looked at, exceeded: never "closed" or
    "limited" for it, and never a block that says nothing of it."""

    MEANT = desktop([fc.rule("accept", P, ("address", TV))])
    SHUT = desktop(FedoraWorkstation={"ports": []})
    FEW = desktop([fc.rule("accept", P, ("address", TV))], FedoraWorkstation={"ports": []})

    def test_exceeded(self):
        decoys = ["198.51.100.%d" % n for n in range(1, 101, 2)]
        away = [forward(a, 9, 8096) for a in decoys]
        state = lambda **more: fc.fwstate(dict(self.MEANT, **more))      # noqa: E731
        zones = dict(self.MEANT["zones"], **{"z%03d" % n: {} for n in range(300)})
        bound = dict(self.MEANT["zones"], **{"z%03d" % n: {"sources": ["10.1.%d.0/24" % (n % 256)]} for n in range(300)})
        policies = {"p%03d" % n: {"priority": 5, "ingress": ["ANY"], "egress": ["HOST"]} for n in range(300)}
        jumps = table([{"jump": {"target": "c0"}}])
        base = {"family": "inet", "table": "mine", "handle": 1}
        for i in range(100):
            jumps += [{"chain": dict(base, name="c%d" % i)}, {"rule": dict(base, chain="c%d" % i, handle=9000 + i, expr=[
                {"jump": {"target": "c%d" % (i + 1)}} if i < 99 else DROP])}]
        daddr, go = fc.payload("ip", "daddr"), {"jump": {"target": "to"}}

        def by_map(*expr):
            one = {"family": "ip", "table": "nat", "chain": "to", "handle": 8500, "expr": forward("203.0.113.5", 8096)[1:]}
            return nat(expr) + [{"chain": {"family": "ip", "table": "nat", "name": "to", "handle": 2}}, {"rule": one}]
        nested = [{"counter": None}]
        for _ in range(20):
            nested = [{"x": nested}]
        # name, limits set lower (to keep the test small), settings, more
        # of the ruleset, firewalld's answers when they are not the settings'.
        for name, low, st, others, answers in (
                ("addresses forwarded from", {}, self.SHUT, nat(*away, forward("203.0.113.5", 8096)), None),
                ("the same, few let in", {}, self.FEW, nat(*away, forward("203.0.113.5", 8096)), None),
                ("the same, open", {}, self.MEANT, nat(*away, forward("203.0.113.5", 8096)), None),
                ("addresses in a verdict map", {}, self.SHUT, by_map({"vmap": {"key": daddr, "data": {"set": [["203.0.113.5", go]]}}}), None),
                ("addresses with a port", {}, self.SHUT, by_map(fc.match({"concat": [daddr, fc.payload("tcp", "dport")]}, {
                    "set": [{"concat": ["203.0.113.5", 8096]}]}), go), None),
                ("ports forwarded from", {}, self.SHUT, nat(
                    [fc.match(fc.payload("tcp", "dport"), {"range": [2000, 2127]}), DROP],
                    forward("192.168.1.10", 8096, {"set": list(range(2000, 2200, 2))})), None),
                ("orders", {}, self.SHUT, tied(5), None), ("orders, few let in", {}, self.FEW, tied(5), None),
                ("orders, open", {}, self.MEANT, tied(5), None),
                ("jumps", {}, self.SHUT, jumps, None), ("jumps, few let in", {}, self.FEW, jumps, None),
                ("nesting", {}, self.SHUT, table(nested), None),
                ("branches", {"MAX_BRANCHES": 0}, self.FEW, table([fc.match({"ct": {"key": "mark"}}, 1), DROP]), None),
                ("fragments", {"MAX_FRAGMENTS": 0}, self.FEW, (), None),
                ("rules", {"MAX_RULES": 5}, self.SHUT, (), None),
                ("elements", {"MAX_SET_ELEMS": 1}, dict(self.SHUT, ipsets={"x": ("hash:ip", [TV, PHONE])}), (), None),
                ("interfaces", {"MAX_WALK_IFS": 1}, self.MEANT, (), None),
                ("devices", {"MAX_NAMED": 1}, desktop([fc.rule("accept", P, ("address", x)) for x in (TV, PHONE)]), (), None),
                ("zones", {}, self.MEANT, (), state(zones=zones)), ("zones in use", {}, self.MEANT, (), state(zones=bound)),
                ("policies", {}, self.MEANT, (), state(policies=policies)),
                ("ipsets", {}, self.MEANT, (), state(ipsets={"i%03d" % n: ("hash:ip", [TV]) for n in range(300)})),
                ("a long rich rule", {}, self.MEANT, (), json.loads(json.dumps(state()).replace(
                    'protocol=\\"tcp\\" accept', 'protocol=\\"tcp\\" log prefix=\\"%s\\" accept' % ("x" * 5000))))):
            with self.subTest(name), mock.patch.multiple(fw, **(low or {"MAX_FOREIGN": fw.MAX_FOREIGN})):
                doc = report(st, state=answers, others=others)
                _L, r, _w, keep, _d = doc["listeners"][0]
                why = [n for n in doc["notes"] if n.startswith("listener 1: ")]
                self.assertIn(r["verdict"], ("open", "unknown"))
                self.assertEqual((keep, r["lose"]), ([], []))
                # Said for the port, or no fix may change the firewall at all.
                if r["verdict"] == "open":
                    self.assertTrue(why or fw.gate_common(doc["fw"], doc["raw"]["ruleset"]))

    def test_firewalld_has_more_than_is_asked(self):
        st = dict(self.MEANT, zones=dict(self.MEANT["zones"], **{"z%03d" % n: {} for n in range(300)}))
        doc, _c = collected(firewalld(st))
        self.assertEqual(len(doc["runtime"]["zones"]), fw.MAX_NAMES + 1)
        self.assertEqual(fw.FwState.from_doc(doc).reason, "more than 256 zones")
        # Too many services: no zone is said to be tight.
        st = desktop()
        st["zones"]["FedoraWorkstation"].update(ports=[], services=["s%03d" % n for n in range(300)])
        st["services"] = dict(SERVICES, **{"s%03d" % n: [("22", "tcp")] for n in range(300)})
        z = [z for z in report(st, state=collected(firewalld(st))[0])["zones"] if z["zone"] == "FedoraWorkstation"][0]
        self.assertIn("partly", z["flags"])

    def test_a_field_that_is_cut_keeps_its_doubt(self):
        ways = lambda doc: [ln.split("\t")[2:] for ln in fw.report_tsv(doc).splitlines() if ln.startswith("W\t1\t")]   # noqa: E731
        real = fw.Explainer.way
        maybe = table([fc.match({"ct": {"key": "mark"}}, 1), DROP], [TO, ACCEPT], policy="drop")
        with mock.patch.object(fw.Explainer, "way", lambda *a: dict(real(*a), what="x" * 400)):
            got = ways(report(desktop(), others=maybe))
        self.assertTrue(got)
        self.assertTrue(all(w[5].endswith("(maybe)") for w in got if w[0] != "unknown"), got)
        # More ways in than are listed: one of them is said to be unsure.
        with mock.patch.object(fw, "merged_ways", lambda ways: [mock.Mock(iif="i%d" % n, fam=4, mac_dev=False, unc=False, src_dev=False,
                                                                          saddr=fw.IS([fw.FULL[4]]), mac=fw.IS([fw.MAC_FULL]))
                                                                for n in range(len(ways) and 65)]), \
                mock.patch.object(fw.Explainer, "way", lambda *a: {"kind": "zone", "name": "z", "what": "w", "core": "c", "rule": None}):
            recs = fw.way_records(fw.Explainer(None, None), None, {"ways": [1]})
        self.assertEqual(recs[0]["kind"], "unknown")

    def test_a_change_past_the_listed_part_is_a_change(self):
        way = lambda s: {"ways": [mock.Mock(saddr=s, mac=fw.IS([fw.MAC_FULL]), sport=fw.FULL_SPORT, fam=4, iif="e", daddr=1, dnat=False,     # noqa: E731
                                            unc=False, rl=False)]}
        many = [(n, n) for n in range(0, 2000, 2)]
        a, b = fw.listener_sig(way(fw.IS(many))), fw.listener_sig(way(fw.IS(many[:-1])))
        self.assertNotEqual(a, b)
        self.assertLess(len(json.dumps(a)), 400)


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
