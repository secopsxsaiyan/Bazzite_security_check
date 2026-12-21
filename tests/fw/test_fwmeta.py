#!/usr/bin/python3 -I
"""Random rulesets against lib/fwreach.py: never falsely "closed" or
"limited". stdlib unittest, no root, nothing run.

    python3 -I tests/fw/test_fwmeta.py        (make test-fw-unit)

Each case is a small ruleset made from the shapes the evaluator reads: base
chains on prerouting (filter and nat) and input, often at the same priority,
with jumps, gotos, returns, marks, redirects and dnats between ports, drops,
accepts and verdict maps. Three properties are checked:

  order   whatever order same-priority chains run in, a port a LAN packet
          can reach is never "closed", nor "limited" when a device no rule
          names can reach it (and "open" is never said of one none can)
  unread  one part of a rule is replaced by one the evaluator does not read.
          That part may still do what the original did, so what a packet can
          reach in the original ruleset stays the truth; and an "unknown"
          names a rule or chain
  added   a rule it does not read, put anywhere on the way in, never turns
          "open" or "unknown" into "closed" or "limited"

What is independent: the truth comes from Kernel below, a separate, plain
interpreter of concrete packets (one source, one destination, one port at a
time) that shares no code with lib/fwreach.py, and it finds the legal chain
orders by trying every permutation. What is not: both were written from the
same reading of the kernel sources, so a misreading of what a statement does
could be in both. The harness (tests/fw/harness.sh, real packets) covers that.

The cases are the same on every run (fixed seed). For a longer search:
    BSC_FW_META_CASES=20000 BSC_FW_META_SEED=7 python3 -I tests/fw/test_fwmeta.py
"""

import copy
import importlib.util
import ipaddress
import itertools
import json
import os
import random
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(os.path.dirname(os.path.dirname(HERE)), "lib", "fwreach.py")
CASES = int(os.environ.get("BSC_FW_META_CASES") or 2000)
SEED = int(os.environ.get("BSC_FW_META_SEED") or 20261221)


def _load(name, path):
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fw = _load("fwreach", LIB)

HOST = [
    {"ifname": "lo", "addr_info": [
        {"family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host"},
        {"family": "inet6", "local": "::1", "prefixlen": 128, "scope": "host"}]},
    {"ifname": "eth0", "addr_info": [
        {"family": "inet", "local": "192.168.1.10", "prefixlen": 24, "scope": "global"},
        {"family": "inet6", "local": "fd00::10", "prefixlen": 64, "scope": "global"}]},
    {"ifname": "wl0", "addr_info": [
        {"family": "inet", "local": "10.0.0.10", "prefixlen": 24, "scope": "global"}]},
]
RLN0 = {"all.route_localnet": "0", "eth0.route_localnet": "0", "wl0.route_localnet": "0"}
LOCAL = {4: ("192.168.1.10", "10.0.0.10"), 6: ("fd00::10",)}
FOREIGN = {4: "198.51.100.4", 6: "2001:db8::4"}     # an address rules may name, not this PC's
SINGLE = {4: "192.168.1.5", 6: "fd00::5"}           # the one device rules may name
NETS = {4: ("192.168.1.0", 24), 6: ("fd00::", 64)}
PORT = 22
OTHERS = (8080, 9090, 2222)
SPECS = ("1:tcp:*:22", "1:tcp:*:22", "1:tcp:0.0.0.0:22", "1:tcp:[::]:22", "1:tcp:192.168.1.10:22",
         "1:tcp:10.0.0.10:22", "1:udp:0.0.0.0:22", "1:udp:192.168.1.10:22")


# --- the reference: one concrete packet through the chains, as the kernel does

class Pkt(object):
    def __init__(self, fam, saddr, daddr, l4, dport):
        self.fam, self.saddr, self.daddr, self.l4, self.dport = fam, saddr, daddr, l4, dport
        self.odport, self.mark, self.nat, self.status, self.ct = dport, 0, False, set(), False


class Kernel(object):
    def __init__(self, doc):
        self.base, self.rules = [], {}
        for o in doc["nftables"]:
            if "chain" in o:
                c = o["chain"]
                self.rules[(c["family"], c["table"], c["name"])] = []
                if "hook" in c:
                    self.base.append(c)
            elif "rule" in o:
                r = o["rule"]
                self.rules[(r["family"], r["table"], r["chain"])].append(r["expr"])

    def orders(self, hook, fam):
        """Every legal order of a hook's chains for one family's packets."""
        cs = [c for c in self.base if c["hook"] == hook and c["family"] in ("inet", "ip" if fam == 4 else "ip6")]
        for p in itertools.permutations(cs):
            at = [-100 if c["type"] == "nat" else c["prio"] for c in p]
            nat = [i for i, c in enumerate(p) if c["type"] == "nat"]
            own = [p[i]["prio"] for i in nat]
            if at == sorted(at) and own == sorted(own) and (not nat or nat[-1] - nat[0] == len(nat) - 1):
                yield p

    @staticmethod
    def value(left, p):
        """The packet's value for the left side of a match; None: the
        expression ends the rule (no such header, no conntrack entry)."""
        k, v = next(iter(left.items()))
        if k == "meta":
            return {"iifname": "eth0", "mark": p.mark, "l4proto": p.l4,
                    "nfproto": "ipv4" if p.fam == 4 else "ipv6"}[v["key"]]
        if k == "payload":
            pr, f = v["protocol"], v["field"]
            if pr in ("ip", "ip6"):
                return {"saddr": p.saddr, "daddr": p.daddr}[f] if (pr == "ip") == (p.fam == 4) else None
            return p.dport if pr in ("th", p.l4) else None
        if k == "ct":
            if v["key"] == "state":
                return {"new"} if p.ct else {"invalid"}
            if not p.ct:
                return None
            return p.status if v["key"] == "status" else p.odport
        assert k == "fib", k
        return "local" if p.daddr in LOCAL[p.fam] else "unicast"

    @staticmethod
    def same(val, right):
        if isinstance(right, dict) and "set" in right:
            return any(Kernel.same(val, x) for x in right["set"])
        if isinstance(right, dict) and "range" in right:
            return right["range"][0] <= val <= right["range"][1]
        if isinstance(right, dict) and "prefix" in right:
            net = ipaddress.ip_network("%s/%d" % (right["prefix"]["addr"], right["prefix"]["len"]))
            return ipaddress.ip_address(val) in net
        return right in val if isinstance(val, set) else val == right

    def nat(self, k, v, p):
        """False when a dnat of the other family skips the packet."""
        d, port = p.daddr, (v or {}).get("port", p.dport)
        if k == "redirect":
            d = LOCAL[p.fam][0]
        else:
            if v["family"] != ("ip" if p.fam == 4 else "ip6"):
                return False
            d = v["addr"]
        if (d, port) != (p.daddr, p.dport):     # nf_nat_setup_info: only a real change
            p.status.add("dnat")
        p.daddr, p.dport, p.nat = d, port, True
        return True

    def chain(self, key, p):
        """"accept", "drop" or None (back to the caller)."""
        for expr in self.rules[key]:
            for e in expr:
                k, v = next(iter(e.items()))
                if k == "match":
                    val = self.value(v["left"], p)
                    if val is None or self.same(val, v["right"]) == (v["op"] == "!="):
                        break
                    continue
                if k == "vmap":
                    val = self.value(v["key"], p)
                    k, v = next((next(iter(act.items())) for x, act in v["data"]["set"]
                                 if val is not None and self.same(val, x)), ("break", None))
                    if k == "break":
                        break
                if k == "counter":
                    continue
                if k == "mangle":
                    p.mark = p.mark | v["value"]["|"][1] if isinstance(v["value"], dict) else v["value"]
                    continue
                if k in ("dnat", "redirect"):
                    if not self.nat(k, v, p):
                        continue
                    return "accept"
                if k in ("accept", "drop", "reject"):
                    return "accept" if k == "accept" else "drop"
                if k == "return":
                    return None
                got = self.chain(key[:2] + (v["target"],), p)
                if got or k == "goto":
                    return got
        return None

    def reaches(self, pre, inp, p):
        """(address, port) the packet is delivered to, or None."""
        for hook, cs in (("prerouting", pre), ("input", inp)):
            if hook == "input" and p.daddr not in LOCAL[p.fam]:
                return None
            for c in cs:
                if c["type"] == "nat" and p.nat:
                    continue
                p.ct = hook == "input" or c["type"] == "nat" or c["prio"] > -200
                if (self.chain((c["family"], c["table"], c["name"]), p) or c["policy"]) == "drop":
                    return None
        return p.daddr, p.dport

    def truth(self, spec):
        """"open", "limited" or "closed": whether some packet gets to the
        listener in some order, and from a device no rule names."""
        _i, l4, rest = spec.split(":", 2)
        addr = rest.rsplit(":", 1)[0]
        got = "closed"
        for fam in {"*": (4, 6), "[::]": (6,)}.get(addr, (4,)):
            for pre, inp in itertools.product(self.orders("prerouting", fam), self.orders("input", fam)):
                for d in LOCAL[fam] + (FOREIGN[fam], "203.0.113.200" if fam == 4 else "2001:db8::200"):
                    for port in (PORT,) + OTHERS + (5555,):
                        for s in (SINGLE[fam], "192.168.1.77" if fam == 4 else "fd00::77",
                                  "10.9.9.9" if fam == 4 else "fd99::9"):
                            to = self.reaches(pre, inp, Pkt(fam, s, d, l4, port))
                            if to and to[1] == PORT and addr in ("*", "0.0.0.0", "[::]", to[0]):
                                if s != SINGLE[fam]:
                                    return "open"
                                got = "limited"
        return got


# --- the generator -----------------------------------------------------------

def M(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}


def P(proto, field):
    return {"payload": {"protocol": proto, "field": field}}


def META(key):
    return {"meta": {"key": key}}


def gen_match(R):
    f = R.choice((4, 4, 4, 6))
    ip = "ip" if f == 4 else "ip6"
    pick = R.randrange(17)
    if pick < 6:
        left = P(R.choice(("tcp", "tcp", "tcp", "th", "udp")), "dport")
        port = R.choice((PORT, PORT) + OTHERS)
        return M(left, R.choice((port, port, port, {"set": [port, R.choice(OTHERS)]}, {"range": [port, port + 1]})),
                 R.choice(("==", "==", "==", "!=")))
    if pick < 8:
        net = {"prefix": {"addr": NETS[f][0], "len": NETS[f][1]}}
        return M(P(ip, "saddr"), R.choice((SINGLE[f], SINGLE[f], net)), R.choice(("==", "==", "!=")))
    if pick == 8:
        return M(P(ip, "daddr"), R.choice(LOCAL[f] + (FOREIGN[f],)), R.choice(("==", "==", "!=")))
    if pick < 11:
        return M(META("mark"), R.choice((0, 1, 2, 3)), R.choice(("==", "==", "!=")))
    if pick == 11:
        return M({"ct": {"key": "status"}}, "dnat", R.choice(("in", "in", "!=")))
    if pick == 12:
        return M({"ct": {"key": "state"}}, R.choice(("new", "established", "invalid")), "in")
    if pick == 13:
        return M({"ct": {"key": "proto-dst", "dir": "original"}}, R.choice((PORT,) + OTHERS), R.choice(("==", "!=")))
    if pick == 14:
        return M(META("iifname"), R.choice(("eth0", "wl0")), R.choice(("==", "!=")))
    if pick == 15:
        return M(META("nfproto"), R.choice(("ipv4", "ipv6")))
    return M({"fib": {"result": "type", "flags": ["daddr"]}}, "local", R.choice(("==", "!=")))


def gen_action(R, nat, subs):
    pick = R.randrange(12)
    if nat and pick < 7:
        port = R.choice((PORT, PORT, PORT) + OTHERS)
        if pick < 4:
            return R.choice(({"redirect": {"port": port}}, {"redirect": {"port": port}}, {"redirect": None}))
        f = R.choice((4, 4, 6))
        v = {"family": "ip" if f == 4 else "ip6",
             "addr": R.choice(LOCAL[f] + ("172.17.0.2" if f == 4 else "fd17::2",))}
        if R.random() < 0.8:
            v["port"] = port
        return {"dnat": v}
    if subs and pick < 5:
        return {R.choice(("jump", "jump", "goto")): {"target": R.choice(subs)}}
    if pick < 8:
        return {"mangle": {"key": META("mark"), "value": R.choice((1, 2, {"|": [META("mark"), R.choice((1, 2))]}))}}
    return R.choice(({"accept": None}, {"accept": None}, {"drop": None}, {"reject": None}, {"return": None}))


def gen_rule(R, nat, subs, lets=False):
    """A random rule; lets: the one a policy drop chain lets something in by."""
    if lets:
        f = R.choice((4, 4, 6))
        return [R.choice((M(META("mark"), R.choice((1, 2, 3))), M(META("mark"), R.choice((1, 2, 3))),
                          M(P("ip" if f == 4 else "ip6", "saddr"), SINGLE[f]),
                          M({"ct": {"key": "status"}}, "dnat", "in"), M(P("tcp", "dport"), PORT))), {"accept": None}]
    if not nat and R.random() < 0.2:
        # The marks chains hand each other: what the order decides.
        return [M(META("mark"), R.choice((0, 1, 2)))] * R.choice((0, 0, 1)) + [
            {"mangle": {"key": META("mark"), "value": R.choice((1, 2))}}]
    if R.random() < 0.08:
        ports = R.sample((PORT,) + OTHERS, 2)
        acts = [R.choice(({"accept": None}, {"drop": None}))
                if not subs or R.random() < 0.5 else {"jump": {"target": R.choice(subs)}} for _x in ports]
        return [{"vmap": {"key": P("tcp", "dport"), "data": {"set": [list(x) for x in zip(ports, acts)]}}}]
    expr = [gen_match(R) for _x in range(R.choice((0, 1, 1, 1, 2)))]
    if nat and R.random() < 0.6:
        expr.append(M(P("tcp", "dport"), R.choice((PORT,) + OTHERS + OTHERS)))
    if R.random() < 0.2:
        expr.append({"counter": {"packets": 0, "bytes": 0}})
    return expr + [gen_action(R, nat, subs)]


def gen_ruleset(R):
    out, h = [{"metainfo": {"json_schema_version": 1}}], 1
    left = {"prerouting": 4, "input": 3}        # chains per hook: every order is tried
    for t in range(R.choice((1, 2, 2, 3))):
        fam, name = R.choice(("inet", "inet", "ip", "ip6")), "t%d" % t
        out.append({"table": {"family": fam, "name": name, "handle": t + 1}})
        chains = []                             # (name, nat, base, chains it may jump to)
        for nat in (False, True):
            subs = []
            for i in range(R.choice((0, 1, 2))):
                sub = "%s%d" % ("n" if nat else "f", i)
                chains.append((sub, nat, None, list(subs)))
                subs.append(sub)
            for i in range(R.choice((0, 1)) if nat else R.choice((1, 2, 2))):
                hook = "prerouting" if nat or R.random() < 0.4 else "input"
                if not left[hook]:
                    continue
                left[hook] -= 1
                prio = R.choice((-100, -100, -90) if nat else (-300, -150, -100, -100, 0, 0)
                                if hook == "prerouting" else (0, 0, 0, 10))
                chains.append(("%s%s%d" % (hook[:2], "n" if nat else "", i), nat,
                               {"type": "nat" if nat else "filter", "hook": hook, "prio": prio,
                                "policy": "drop" if hook == "input" and R.random() < 0.6 else "accept"}, list(subs)))
        for cn, _n, base, _s in chains:
            out.append({"chain": dict({"family": fam, "table": name, "name": cn, "handle": h}, **(base or {}))})
            h += 1
        for cn, nat, base, subs in chains:
            exprs = [gen_rule(R, nat, subs) for _x in range(R.choice((0, 1, 1, 2, 3)))]
            if base and base["policy"] == "drop":
                exprs.append(gen_rule(R, nat, subs, lets=True))
            for expr in exprs:
                out.append({"rule": {"family": fam, "table": name, "chain": cn, "handle": h, "expr": expr}})
                h += 1
    return {"nftables": out}


UNREAD = ({"frobnicate": {}}, {"queue": {"num": 0}}, {"xt": {"type": "target", "name": "REDIRECT"}})
UNREAD_MATCH = ({"xt": {"type": "match", "name": "time"}}, M({"socket": {"key": "transparent"}}, 1))


def rules_of(doc):
    return [o["rule"] for o in doc["nftables"] if "rule" in o]


def show(doc, spec):
    """The ruleset of a failure, as JSON lines to paste into a unit test."""
    return "\n".join([spec] + [json.dumps(o) for o in doc["nftables"][1:]])


def ask(doc, spec):
    host = fw.Host.from_json(HOST, RLN0)
    return fw.report(fw.load_ruleset(doc), host, fw.parse_listeners(spec), ["eth0"])[0][1]


def named(res, spec):
    """An unknown verdict names a rule or chain. (A UDP port on every
    address may be unknown only because a broadcast datagram may pass where
    a unicast one does not: that is said as a way in, "maybe".)"""
    return res["unsure"] or (spec.startswith("1:udp:0.0.0.0") and any(b.unc for b in res["ways"]))


class Metamorphic(unittest.TestCase):
    def test_never_falsely_closed(self):
        R = random.Random(SEED)
        seen = {"closed": 0, "limited": 0, "open": 0, "unknown": 0}
        masked = added = tied = 0
        rank = {"closed": 0, "limited": 1, "open": 2}
        for n in range(CASES):
            doc, spec = gen_ruleset(R), R.choice(SPECS)
            truth, res = Kernel(doc).truth(spec), ask(doc, spec)
            v = res["verdict"]
            seen[v] += 1
            where = "case %d of seed %d: %s, but packets say %s\n" % (n, SEED, v, truth)
            tied += v == "unknown" and "same priority" in res["reason"]
            if v == "unknown":
                self.assertTrue(named(res, spec), where + "no rule named\n" + show(doc, spec))
            elif rank[v] < rank[truth] or (v == "open" and truth == "closed"):
                self.fail(where + show(doc, spec))
            rules = rules_of(doc)
            if not rules:
                continue
            if truth != "closed":
                # One part of one rule, not read any more.
                d2 = copy.deepcopy(doc)
                r = R.choice(rules_of(d2))
                i = R.randrange(len(r["expr"]))
                r["expr"][i] = copy.deepcopy(R.choice(UNREAD_MATCH if "match" in r["expr"][i] else UNREAD))
                res = ask(d2, spec)
                v = res["verdict"]
                masked += v == "unknown"
                if v == "unknown":
                    self.assertTrue(named(res, spec), "case %d: no rule named\n%s" % (n, show(d2, spec)))
                elif rank[v] < rank[truth]:
                    self.fail("case %d of seed %d, handle %s part %d unread: %s, but packets may say %s\n%s"
                              % (n, SEED, r["handle"], i, v, truth, show(d2, spec)))
            # A rule it does not read, anywhere.
            before = ask(doc, spec)["verdict"]
            d3 = copy.deepcopy(doc)
            at = R.choice([i for i, o in enumerate(d3["nftables"]) if "rule" in o])
            new = dict(d3["nftables"][at]["rule"], handle=9999)
            new["expr"] = [gen_match(R) for _x in range(R.choice((0, 1)))] + [copy.deepcopy(R.choice(UNREAD))]
            d3["nftables"].insert(at + R.choice((0, 1)), {"rule": new})
            v = ask(d3, spec)["verdict"]
            added += v == "unknown" and before != "unknown"
            if v in ("closed", "limited") and (before in ("open", "unknown") or rank[v] < rank[truth]):
                self.fail("case %d of seed %d, rule 9999 added: %s, was %s, packets say %s\n%s"
                          % (n, SEED, v, before, truth, show(d3, spec)))
        sys.stderr.write("\n  random rulesets: %d (%s); unknown for a tie %d, for a part not read %d, for a rule "
                         "added %d\n" % (CASES, ", ".join("%s %d" % x for x in sorted(seen.items())), tied, masked, added))
        # The run must have met each kind, or it proves nothing.
        for k, share in (("closed", 10), ("limited", 200), ("open", 10)):
            self.assertGreaterEqual(seen[k], CASES // share, k)
        for k, share in ((tied, 500), (masked, 50), (added, 50)):
            self.assertGreaterEqual(k, CASES // share)


if __name__ == "__main__":
    unittest.main(verbosity=1)
