#!/usr/bin/python3 -I
"""Random rulesets against lib/fwreach.py: never falsely "closed" or
"limited". stdlib unittest, no root, nothing run.

    python3 -I tests/fw/test_fwmeta.py        (make test-fw-unit)

Each case is a small ruleset made from the shapes the evaluator reads: base
chains on prerouting (filter and nat) and input, often at the same priority,
with jumps, gotos, returns, marks, redirects, dnats between ports and to a
container's address, drops, accepts, limits, concatenations, MAC matches,
networks and ranges as destinations (their ends and what is inside treated
differently, in one ruleset of ten), loopback and broadcast destinations,
named sets and maps, and verdict maps on ports, names and states, with and
without a catch-all element ("*"). Six properties are checked:

  order   whatever order same-priority chains run in, a port a LAN packet
          can reach is never "closed", nor "limited" when a device no rule
          names can reach it (and "open" is never said of one none can);
          every device that gets in is in a way in that is listed
  sent    a port whose packets are sent on to another address in some order
          is never "closed" or "limited", and that address is listed
  unread  one part of a rule is replaced by one the evaluator does not read.
          That part may still do what the original did, so what a packet can
          reach in the original ruleset stays the truth; and an "unknown"
          names a rule or chain
  added   a rule it does not read, put anywhere on the way in, never turns
          "open" or "unknown" into "closed" or "limited"
  ruled   a rule with a match that certainly fails changes nothing of the
          answer, whatever else it holds (a broadcast, a mark, a packet
          type, a limit, a match it does not read) and in whatever order
  block   random firewalld settings (zones with interfaces and sources,
          policies, ipsets, rich rules of any priority), with two LAN
          interfaces: the devices that keep access when a port is blocked,
          those that lose it, and the ports left as they are, are the ones
          the definition gives (Meant below); with the policy bsc-block added
          as the fix writes it, the devices kept get in as before, everyone
          else is shut out, and verify agrees (and does not when the policy
          keeps other devices). For open and limited ports.

What is independent: the truth comes from Kernel below, a separate, plain
interpreter of concrete packets (one source, one destination, one port at a
time) that shares no code with lib/fwreach.py, and it finds the legal chain
orders by trying every permutation. What is not: both were written from the
same reading of the kernel sources, so a misreading of what a statement does
could be in both. The harness (tests/fw/harness.sh, real packets) covers that.
For "block", fwcompile.py turns the settings into a ruleset and Meant reads
the same settings objects; neither shares code with lib/fwreach.py, which
reads them as firewalld's D-Bus answers. The order of firewalld's chains in
fwcompile.py is taken from its source and the recorded rulesets, and the
definition of who is meant is the one in the comment above keep_plan, written
down a second time: a wrong definition would be in both.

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
import re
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
fc = _load("fwcompile", os.path.join(HERE, "fwcompile.py"))
FakeHost = _load("fwstate_tests", os.path.join(HERE, "test_fwstate.py")).FakeHost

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
# Networks a rule may name as a destination: (prefix, range, its two ends, addresses
# inside). The first is not this PC's; the second is around its own address.
SPANS = {4: (("198.51.100.0", 28, "198.51.100.15", ("198.51.100.7",)), ("192.168.1.0", 28, "192.168.1.15", ("192.168.1.3",))),
         6: (("2001:db8::", 124, "2001:db8::f", ("2001:db8::7",)), ("fd00::", 120, "fd00::ff", ("fd00::3",)))}
LOOP, BCAST = "127.0.0.5", "192.168.1.255"
# The single devices rules may name (by address, or the first by its MAC).
SINGLE = {4: ("192.168.1.5", "192.168.1.6"), 6: ("fd00::5", "fd00::6")}
OTHER = {4: ("192.168.1.77", "10.9.9.9"), 6: ("fd00::77", "fd99::9")}       # devices no rule names
MACS = {"192.168.1.5": "02:00:00:00:00:05", "fd00::5": "02:00:00:00:00:05"}
OTHER_MAC = "02:00:00:00:00:99"
NETS = {4: ("192.168.1.0", 24), 6: ("fd00::", 64)}
PORT = 22
OTHERS = (8080, 9090, 2222)
SPECS = ("1:tcp:*:22", "1:tcp:*:22", "1:tcp:0.0.0.0:22", "1:tcp:[::]:22", "1:tcp:192.168.1.10:22",
         "1:tcp:10.0.0.10:22", "1:udp:0.0.0.0:22", "1:udp:192.168.1.10:22")


# --- the reference: one concrete packet through the chains, as the kernel does

class Pkt(object):
    def __init__(self, fam, saddr, daddr, l4, dport, mac=None):
        self.fam, self.saddr, self.daddr, self.l4, self.dport = fam, saddr, daddr, l4, dport
        self.odport, self.mark, self.nat, self.status, self.ct = dport, 0, False, set(), False
        self.mac, self.iif = mac or MACS.get(saddr, OTHER_MAC), "eth0"


class Kernel(object):
    def __init__(self, doc):
        self.base, self.rules, self.sets = [], {}, {}
        text = json.dumps(doc)
        # The addresses to send to besides this PC's: more when a rule names them.
        self.away = {f: (FOREIGN[f], "203.0.113.200" if f == 4 else "2001:db8::200") + tuple(
            a for lo, _n, hi, inside in SPANS[f] if '"%s"' % lo in text for a in (lo, hi) + inside) + (
                tuple(a for a in (LOOP, BCAST) if a in text) if f == 4 else ()) for f in (4, 6)}
        # The rules whose limit a packet is over the rate of: each on its
        # own (with many limits, none, one or all of them).
        self.over = ()
        lims = [o["rule"]["handle"] for o in doc["nftables"] if "rule" in o and '"limit"' in json.dumps(o)]
        self.overs = [x for n in range(len(lims) + 1) for x in itertools.combinations(lims, n)
                      if len(lims) < 4 or n in (0, 1, len(lims))]
        for o in doc["nftables"]:
            if "set" in o or "map" in o:
                x = o.get("set") or o["map"]
                self.sets[(x["family"], x["table"], x["name"])] = x["elem"]
            elif "chain" in o:
                c = o["chain"]
                self.rules[(c["family"], c["table"], c["name"])] = []
                if "hook" in c:
                    self.base.append(c)
            elif "rule" in o:
                r = o["rule"]
                self.rules[(r["family"], r["table"], r["chain"])].append((r["handle"], r["expr"]))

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
        if k == "concat":
            vals = tuple(Kernel.value(x, p) for x in v)
            return None if None in vals else vals
        if k == "meta":
            return {"iifname": p.iif, "iif": p.iif, "mark": p.mark, "l4proto": p.l4,
                    "nfproto": "ipv4" if p.fam == 4 else "ipv6"}[v["key"]]
        if k == "payload":
            pr, f = v["protocol"], v["field"]
            if pr == "ether":
                return p.mac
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
        return "local" if p.daddr in LOCAL[p.fam] + (LOOP,) else "unicast"

    def same(self, val, right, tbl):
        if isinstance(right, str) and right.startswith("@"):
            return any(self.same(val, x, tbl) for x in self.sets[tbl + (right[1:],)])
        if isinstance(right, dict) and "set" in right:
            return any(self.same(val, x, tbl) for x in right["set"])
        if right == "*":        # the catch-all element: anything
            return True
        if isinstance(right, dict) and "concat" in right:
            return all(self.same(a, b, tbl) for a, b in zip(val, right["concat"]))
        if isinstance(right, dict) and "range" in right:
            lo, val, hi = [ipaddress.ip_address(x) if isinstance(x, str) else x for x in (right["range"][0], val, right["range"][1])]
            return lo <= val <= hi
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
        p.status.add("dnat-done")
        p.daddr, p.dport, p.nat = d, port, True
        return True

    def chain(self, key, p):
        """"accept", "drop" or None (back to the caller)."""
        for handle, expr in self.rules[key]:
            for e in expr:
                k, v = next(iter(e.items()))
                if k == "match":
                    val = self.value(v["left"], p)
                    if v["left"] == CT_STATUS and v["op"] != "in" and val is not None:
                        # The whole value: DST_NAT and DST_NAT_DONE.
                        if (val == {v["right"]}) == (v["op"] == "!="):
                            break
                        continue
                    if val is None or self.same(val, v["right"], key[:2]) == (v["op"] == "!="):
                        break
                    continue
                if k == "limit":
                    if handle in self.over:
                        break
                    continue
                if k == "vmap":
                    val, data = self.value(v["key"], p), v["data"]
                    elems = self.sets[key[:2] + (data[1:],)] if isinstance(data, str) else data["set"]
                    # The catch-all element only when no other one matches.
                    k, v = next((next(iter(act.items())) for x, act in sorted(elems, key=lambda e: e[0] == "*")
                                 if val is not None and self.same(val, x, key[:2])), ("break", None))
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
                if k == "continue":     # on to the next rule
                    break
                if k == "return":
                    return None
                got = self.chain(key[:2] + (v["target"],), p)
                if got or k == "goto":
                    return got
        return None

    def reaches(self, pre, inp, p):
        """(address, port, here) the packet is delivered to (not here: sent
        on to another address), or None."""
        for hook, cs in (("prerouting", pre), ("input", inp)):
            if hook == "input" and p.daddr == LOOP:
                return None             # from the wire: dropped (route_localnet off)
            if hook == "input" and p.daddr not in LOCAL[p.fam]:
                return (p.daddr, p.dport, False) if p.nat else None
            for c in cs:
                if c["type"] == "nat" and p.nat:
                    continue
                p.ct = hook == "input" or c["type"] == "nat" or c["prio"] > -200
                got = self.chain((c["family"], c["table"], c["name"]), p)
                if (got or c["policy"]) == "drop":
                    return None
        return p.daddr, p.dport, True

    def walks(self, spec, swapped=False):
        """(packet, to) for every packet that is delivered to the listener,
        or sent on to another address, in some order: to as reaches.
        swapped: from every address also with the first single device's MAC,
        and from that device's with another one."""
        _i, l4, rest = spec.split(":", 2)
        addr = rest.rsplit(":", 1)[0]
        for fam in {"*": (4, 6), "[::]": (6,)}.get(addr, (4,)):
            for pre, inp in itertools.product(self.orders("prerouting", fam), self.orders("input", fam)):
                devs = list(itertools.product(SINGLE[fam] + OTHER[fam], (MACS[SINGLE[4][0]], OTHER_MAC) if swapped else (None,)))
                for d, port, (s, mac), self.over in itertools.product(
                        LOCAL[fam] + self.away[fam],
                        (PORT,) + OTHERS + (5555,), devs, self.overs):
                    p = Pkt(fam, s, d, l4, port, mac)
                    to = self.reaches(pre, inp, p)
                    if to is None:
                        continue
                    if not to[2]:
                        if port == PORT and d in LOCAL[fam] and addr in ("*", "0.0.0.0", "[::]", d):
                            yield p, to
                    elif to[1] == PORT and addr in ("*", "0.0.0.0", "[::]", to[0]):
                        p.to, p.over = d, self.over
                        yield p, to

    def truth(self, spec):
        """(verdict, who, sent): "open", "limited" or "closed": whether some
        packet gets to the listener in some order, and from a device no rule
        names; who: the (family, address, MAC) that do; sent: the (family,
        address, port) its own packets are sent on to."""
        who, sent = set(), set()
        for p, to in self.walks(spec, True):
            if to[2]:
                who.add((p.fam, p.saddr, p.mac))
            else:
                sent.add((p.fam,) + to[:2])
        verdict = "closed" if not who else "limited" if all(
            w[1] in SINGLE[w[0]] or w[2] != OTHER_MAC for w in who) else "open"
        return verdict, who, sent

# --- the generator -----------------------------------------------------------

def M(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}


def P(proto, field):
    return {"payload": {"protocol": proto, "field": field}}


def META(key):
    return {"meta": {"key": key}}


CT_STATUS = {"ct": {"key": "status"}}

# Keys whose values are names: (left side, its values here, other values).
NAMES = ((META("l4proto"), "tcp", ("udp", "ipv6-icmp")), (META("iifname"), "eth0", ("lo", "wl0", "vir*")),
         (META("iif"), "eth0", ("lo", "wl0")), (META("nfproto"), "ipv4", ("ipv6",)),
         ({"ct": {"key": "state"}}, "new", ("established", "invalid")))


def gen_names(R, star=0.3):
    """(left side, elements): a set on a name-like key, perhaps with "*"."""
    left, here, others = R.choice(NAMES)
    elems = [x for x in (here,) + others if R.random() < 0.5] or [others[0]]
    return left, elems + (["*"] if R.random() < star else [])


def gen_sets(R, fam, table, handle):
    """Named sets and maps of a table: (the objects, matches and maps that
    use them)."""
    out, use = [], []

    def add(kind, elems, **kw):
        name = "%s%d" % (kind[0], len(out))
        out.append({kind: dict({"family": fam, "table": table, "name": name, "handle": handle, "elem": elems}, **kw)})
        return "@" + name
    for _x in range(R.choice((0, 0, 1, 2))):
        pick = R.randrange(4)
        if pick == 0:
            f = R.choice((4, 4, 6))
            elems = R.choice((list(SINGLE[f]), [SINGLE[f][0]], [{"prefix": {"addr": NETS[f][0], "len": NETS[f][1]}}]))
            use.append(M(P("ip" if f == 4 else "ip6", "saddr"),
                         add("set", elems, type="ipv%d_addr" % f), R.choice(("==", "==", "!="))))
        elif pick == 1:
            use.append(M(P("tcp", "dport"), add("set", R.sample((PORT,) + OTHERS, 2), type="inet_service"),
                         R.choice(("==", "!="))))
        elif pick == 2:
            left, elems = gen_names(R)
            use.append(M(left, add("set", elems, type="x"), "in" if "ct" in left else "=="))
        else:
            left, elems = gen_names(R)
            use.append({"vmap": {"key": left, "data": add("map", gen_verdicts(R, elems, ()), type="x", map="verdict")}})
    return out, use


def gen_verdicts(R, elems, subs):
    return [[x, R.choice(({"accept": None}, {"drop": None}, {"accept": None}, {"continue": None}))
             if not subs or R.random() < 0.6 else {R.choice(("jump", "goto")): {"target": R.choice(subs)}}] for x in elems]


def gen_match(R, use=()):
    f = R.choice((4, 4, 4, 6))
    ip = "ip" if f == 4 else "ip6"
    named = [u for u in use if "match" in u]
    if named and R.random() < 0.3:
        return copy.deepcopy(R.choice(named))
    pick = R.randrange(21)
    if pick == 17:
        return M(P("ether", "saddr"), MACS[SINGLE[4][0]], R.choice(("==", "==", "!=")))
    if pick == 18:
        left, elems = gen_names(R)
        return M(left, {"set": elems}, R.choice(("==", "!=")))
    if pick == 19:
        one = [{"concat": [R.choice(SINGLE[f]), R.choice((PORT,) + OTHERS)]} for _x in range(2)]
        return M({"concat": [P(ip, "saddr"), P("tcp", "dport")]}, {"set": one})
    if pick == 20:
        return M({"concat": [META("iifname"), P("tcp", "dport")]},
                 {"set": [{"concat": [R.choice(("eth0", "wl0", "*") if R.random() < 0.3 else ("eth0", "wl0")), PORT]}]})
    if pick < 6:
        left = P(R.choice(("tcp", "tcp", "tcp", "th", "udp")), "dport")
        port = R.choice((PORT, PORT) + OTHERS)
        return M(left, R.choice((port, port, port, {"set": [port, R.choice(OTHERS)]}, {"range": [port, port + 1]})),
                 R.choice(("==", "==", "==", "!=")))
    if pick < 8:
        net = {"prefix": {"addr": NETS[f][0], "len": NETS[f][1]}}
        return M(P(ip, "saddr"), R.choice(SINGLE[f] + ({"set": list(SINGLE[f])}, net)), R.choice(("==", "==", "!=")))
    if pick == 8:
        lo, bits, hi, _in = R.choice(SPANS[f])
        return M(P(ip, "daddr"), R.choice(LOCAL[f] + (FOREIGN[f], {"prefix": {"addr": lo, "len": bits}}, {"range": [lo, hi]}) + ((LOOP, BCAST) if f == 4 else ())),
                 R.choice(("==", "==", "!=")))
    if pick < 11:
        return M(META("mark"), R.choice((0, 1, 2, 3)), R.choice(("==", "==", "!=")))
    if pick == 11:
        return M(CT_STATUS, "dnat", R.choice(("in", "in", "in", "==", "!=")))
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
             "addr": R.choice(LOCAL[f] + ("172.17.0.2" if f == 4 else "fd17::2",) * 3)}
        if R.random() < 0.8:
            v["port"] = port
        return {"dnat": v}
    if subs and pick < 5:
        return {R.choice(("jump", "jump", "goto")): {"target": R.choice(subs)}}
    if pick < 8:
        return {"mangle": {"key": META("mark"), "value": R.choice((1, 2, {"|": [META("mark"), R.choice((1, 2))]}))}}
    return R.choice(({"accept": None}, {"accept": None}, {"drop": None}, {"reject": None}, {"return": None}))


def gen_spans(R):
    """A forward of a whole network, with the ends of it and what is inside
    treated differently before it."""
    f = R.choice((4, 4, 4, 6))
    span, base = (f, R.choice(SPANS[f])), {"family": "inet", "table": "t", "handle": 1}
    out = [{"metainfo": {"json_schema_version": 1}}, {"table": {"family": "inet", "name": "t", "handle": 1}}]
    inp = [[{"drop": None}] if R.random() < 0.2 else gen_rule(R, False, []), gen_rule(R, False, [], lets=True)]
    for name, kind, hook, prio, rules in (
            ("raw", "filter", "prerouting", R.choice((-300, -150, -100)), [gen_span_rule(R, False, span) for _x in range(R.choice((1, 1, 2)))]),
            ("nat", "nat", "prerouting", -100, [gen_span_rule(R, True, span)]), ("in", "filter", "input", 0, inp[R.choice((0, 1, 1, 1)):])):
        out.append({"chain": dict(base, name=name, type=kind, hook=hook, prio=prio, policy="drop" if name == "in" else "accept")})
        out += [{"rule": dict(base, chain=name, handle=len(out) + i, expr=x)} for i, x in enumerate(rules, 1)]
    return {"nftables": out}


def gen_span_rule(R, nat, span):
    """A rule for the network span as the destination: a forward of it, or a
    filter rule for its ends, or for what is inside, alone."""
    f, (lo, bits, hi, inside) = span
    whole = R.choice(({"prefix": {"addr": lo, "len": bits}}, {"range": [lo, hi]}))
    to = P("ip" if f == 4 else "ip6", "daddr")
    if nat:
        return [M(to, whole), M(P("tcp", "dport"), R.choice((PORT,) + OTHERS)), {"redirect": {"port": PORT}}]
    who = [] if R.random() < 0.7 else [M(P("ip" if f == 4 else "ip6", "saddr"), SINGLE[f][0], "!=")]
    return [M(to, R.choice(({"set": [lo, hi]}, {"set": [lo, hi]}, whole, inside[0])), R.choice(("==", "==", "==", "!=")))] + who + [
        R.choice(({"drop": None}, {"drop": None}, {"accept": None}, {"mangle": {"key": META("mark"), "value": 1}}))]


def gen_rule(R, nat, subs, lets=False, use=()):
    """A random rule; lets: the one a policy drop chain lets something in by."""
    if lets:
        f = R.choice((4, 4, 6))
        return [R.choice((M(META("mark"), R.choice((1, 2, 3))), M(META("mark"), R.choice((1, 2, 3))),
                          M(P("ip" if f == 4 else "ip6", "saddr"), R.choice(SINGLE[f])),
                          M(CT_STATUS, "dnat", "in"), M(P("tcp", "dport"), PORT))), {"accept": None}]
    if not nat and R.random() < 0.2:
        # The marks chains hand each other: what the order decides.
        return R.choice(([], [], [M(META("mark"), R.choice((0, 1, 2)))],
                         [M(P("ip", "saddr"), R.choice(SINGLE[4]))])) + [
            {"mangle": {"key": META("mark"), "value": R.choice((1, 2))}}]
    if R.random() < 0.08:
        ports = R.sample((PORT,) + OTHERS, 2)
        acts = [R.choice(({"accept": None}, {"drop": None}))
                if not subs or R.random() < 0.5 else {"jump": {"target": R.choice(subs)}} for _x in ports]
        return [{"vmap": {"key": P("tcp", "dport"), "data": {"set": [list(x) for x in zip(ports, acts)]}}}]
    maps = [u for u in use if "vmap" in u]
    if R.random() < 0.1:
        if maps and R.random() < 0.5:
            return [copy.deepcopy(R.choice(maps))]
        left, elems = gen_names(R)
        return [{"vmap": {"key": left, "data": {"set": gen_verdicts(R, elems, subs)}}}]
    expr = [gen_match(R, use) for _x in range(R.choice((0, 1, 1, 1, 2)))]
    if nat and R.random() < 0.6:
        expr.append(M(P("tcp", "dport"), R.choice((PORT,) + OTHERS + OTHERS)))
    if R.random() < 0.2:
        expr.append({"counter": {"packets": 0, "bytes": 0}})
    if R.random() < 0.06:
        expr.append({"limit": {"rate": 5, "per": "minute"}})
    return expr + [gen_action(R, nat, subs)]


def gen_ruleset(R):
    out, h = [{"metainfo": {"json_schema_version": 1}}], 1
    left = {"prerouting": 4, "input": 3}        # chains per hook: every order is tried
    for t in range(R.choice((1, 2, 2, 3))):
        fam, name = R.choice(("inet", "inet", "ip", "ip6")), "t%d" % t
        out.append({"table": {"family": fam, "name": name, "handle": t + 1}})
        sets, use = gen_sets(R, fam, name, h)
        out += sets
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
            exprs = [gen_rule(R, nat, subs, use=use) for _x in range(R.choice((0, 1, 1, 2, 3)))]
            if base and base["policy"] == "drop":
                exprs.append(gen_rule(R, nat, subs, lets=True))
            for expr in exprs:
                out.append({"rule": {"family": fam, "table": name, "chain": cn, "handle": h, "expr": expr}})
                h += 1
    return {"nftables": out}


UNREAD = ({"frobnicate": {}}, {"queue": {"num": 0}}, {"xt": {"type": "target", "name": "REDIRECT"}})
UNREAD_MATCH = ({"xt": {"type": "match", "name": "time"}}, M({"socket": {"key": "transparent"}}, 1))

UNSURE = UNREAD_MATCH + (M(META("pkttype"), "broadcast"), M(META("pkttype"), "unicast"), M(P("ip6", "nexthdr"), "udp"),
                         M(META("mark"), 1), M(META("mark"), 1, "!="), M({"fib": {"result": "type", "flags": ["daddr"]}}, "local"),
                         {"limit": {"rate": 5, "per": "minute"}}, M(P("ip", "daddr"), "224.0.0.251"), M(P("ip6", "daddr"), "fe80::7"))


def gen_ruled_out(R, l4):
    """A rule no packet of this protocol from eth0 meets all matches of."""
    parts = [copy.deepcopy(R.choice(UNSURE)) for _x in range(R.choice((1, 1, 2)))] + [gen_match(R) for _x in range(R.choice((0, 1)))] + [R.choice((
        M(META("iifname"), "wl0"), M(META("iif"), "eth0", "!="), M(P("udp" if l4 == "tcp" else "tcp", "dport"), PORT), M(META("l4proto"), "ipv6-icmp")))]
    R.shuffle(parts)
    return parts + [R.choice(({"accept": None}, {"drop": None}, {"return": None}, {"mangle": {"key": META("mark"), "value": 1}}))]


def rules_of(doc):
    return [o["rule"] for o in doc["nftables"] if "rule" in o]


def show(doc, spec):
    """The ruleset of a failure, as JSON lines to paste into a unit test."""
    return "\n".join([spec] + [json.dumps(o) for o in doc["nftables"][1:]])


def ask(doc, spec):
    host = fw.Host.from_json(HOST, RLN0)
    return fw.report(fw.load_ruleset(doc), host, fw.parse_listeners(spec), ["eth0"])[0][1]


def walked(doc):
    """What the addresses walked besides this PC's are taken from."""
    ev = fw.Evaluator(fw.load_ruleset(doc), fw.Host.from_json(HOST, RLN0))
    return [fw.foreign_addrs(ev, f) for f in (4, 6)], ev.foreign_cut


def answer(res):
    """What an answer says, however the walk split the packets: for each way
    in, sure or not, who it is for."""
    who = {}
    for b in res["ways"] + (res.get("forwards") or []):
        got = who.setdefault((b.fam, b.iif, b.daddr, b.dport, b.odport, b.unc, b.rl, bool(b.lims)), ([], [], []))
        for x, dim in zip(got, (b.saddr, b.sport, b.mac)):
            x.extend(dim.iv)
    return [res[k] for k in ("verdict", "local", "ratelimited", "reason", "unsure", "unknowns")] + [
        {k: tuple(fw.IS.of(x).iv for x in v) for k, v in who.items()}]


def named(res, spec):
    """An unknown verdict names a rule or chain, or the address the port is
    sent on to. (A UDP port on every address may be unknown only because a
    broadcast datagram may pass where a unicast one does not: that is said
    as a way in, "maybe".)"""
    return res["unsure"] or (res["forwards"] and res["local"] != "unknown") or (spec.startswith("1:udp:0.0.0.0") and any(b.unc for b in res["ways"]))


def unlisted(res, who, sent):
    """What gets in, or is sent on, and is in no way listed (nothing is
    said to be listed in full where the walk was not sure)."""
    if res["unsure"] or res["unknowns"] or res["reason"]:
        return None
    for fam, s, mac in sorted(who):
        a, m = fw.ip_int(s, fam), fw.mac_int(mac)
        if not any(b.fam == fam and b.saddr.has(a) and b.mac.has(m) for b in res["ways"]):
            return "%s (%s) gets in, not listed" % (s, mac)
    have = set((b.fam, fw.ip_str(b.daddr, b.fam), b.dport) for b in res["forwards"])
    return "sent on to %s, not listed" % sorted(sent - have) if sent - have else None


# --- the block fix ------------------------------------------------------------

LANS = ("eth0", "wl0")
MAC5 = MACS[SINGLE[4][0]]
CONTAINERS = "10.88.0.0/16"
STRANGERS = {4: OTHER[4] + ("203.0.113.9", "192.168.1.200", "10.88.0.7"), 6: OTHER[6]}   # the last two: in a network a rule or zone may name


def gen_settings(R):
    """(settings, other tables, rich rules before the ports) as fwcompile.py
    takes them."""
    def source():
        return R.choice((("address", SINGLE[4][0]), ("address", SINGLE[4][0]), ("address", SINGLE[4][1]), ("address", SINGLE[6][0]),
                         ("mac", MAC5), ("mac", MAC5), ("ipset", "both"), ("ipset", "macs"), ("ipset", "nets"),
                         ("address", "192.168.1.0/24")))

    def element():
        return R.choice((("port", (str(PORT), "tcp")),) * 4 + (("port", ("20-30", "tcp")), ("port", (str(PORT), "udp")),
                        ("port", ("8080", "tcp")), ("port", ("80", "tcp")), ("service", "here"), ("service", "there"),
                        ("protocol", "tcp"), None))

    def rules():
        out = []
        for _x in range(R.choice((0, 0, 1, 1, 2, 3))):
            src = source() if R.random() < 0.9 else None
            act = R.choice(("accept",) * 5 + ("reject", "drop"))
            el = element() or (None if src else ("protocol", "tcp"))
            fam = R.choice((None, None, 4, 6)) if src is None or src[0] == "mac" else 4 if src[0] == "ipset" and src[1] != "macs" else None
            r = fc.rule(act, el, src, R.choice((0, 0, 0, -1, -5, 3)), fam,
                        (R.choice((5, 9)), "m") if act == "accept" and R.random() < 0.08 else None,
                        bool(src) and src[0] == "address" and "/" not in src[1] and R.random() < 0.08)
            if fc.rule_text(r) not in [fc.rule_text(x) for x in out]:
                out.append(r)
        return out

    def opened():
        return {"ports": R.choice(([], [], [("20-65535", "tcp")], [(str(PORT), "tcp"), (str(PORT), "udp")], [("8080", "tcp")])),
                "services": R.choice(([], [], ["here"], ["there"])), "protocols": ["tcp"] if R.random() < 0.06 else [], "rules": rules()}

    zones = {z: dict(opened(), target=R.choice(("default",) * 5 + ("DROP", "ACCEPT")), ifaces=[], sources=[]) for z in ("lan", "work")}
    zones["trusted"] = {"target": "ACCEPT", "ifaces": [], "sources": []}
    if R.random() < 0.6:
        zones["lan"].update(ports=[("20-65535", "tcp"), ("20-65535", "udp")], target="default")
    for i, share in (("eth0", 0.5), ("wl0", 0.6), ("podman0", 0.1), ("wlp9", 0.08)):
        if R.random() < share:
            zones[R.choice(("lan", "lan", "work", "trusted"))]["ifaces"].append(i)
    left = [SINGLE[4][0], SINGLE[4][1] + "/32", SINGLE[6][0], MAC5, "ipset:both", "ipset:macs", "192.168.1.0/24", "10.9.9.0/24", CONTAINERS]
    R.shuffle(left)
    for s in left[:R.choice((0, 1, 1, 2, 3))]:
        zones[R.choice(("trusted", "trusted", "work", "lan"))]["sources"].append(s)
    policies = {}
    if R.random() < 0.3:
        policies["mine"] = dict(opened(), priority=R.choice((-7, 7)), target="CONTINUE", egress=["HOST"] if R.random() < 0.9 else ["work"],
                                ingress=R.choice((["ANY"], ["lan"], ["work"], ["work", "trusted"])))
    st = {"default": "lan", "zones": zones, "policies": policies,
          "services": {"here": [("8080", "tcp"), (str(PORT), "tcp")], "there": [("8080", "tcp")]},
          "ipsets": {"both": ("hash:ip", list(SINGLE[4])), "macs": ("hash:mac", [MAC5]), "nets": ("hash:net", [SINGLE[4][0], "192.168.1.128/25"])}}
    others = []
    if R.random() < 0.1:
        dev = M(P("ip", "saddr"), SINGLE[4][R.randrange(2)], R.choice(("==", "==", "!=")))
        base = {"family": "inet", "table": "t1", "handle": 9000}
        others = [{"table": {"family": "inet", "name": "t1", "handle": 2}},
                  {"chain": dict(base, name="in", type="filter", hook="input", prio=R.choice((0, 20)), policy=R.choice(("accept", "drop")))},
                  {"rule": dict(base, chain="in", expr=[dev, M(P("tcp", "dport"), R.choice((PORT, 8080))),
                                                        R.choice(({"accept": None}, {"accept": None}, {"drop": None}))])}]
    return st, others, R.random() < 0.3


class Meant(object):
    """The definition of who keeps access, read off the settings objects.
    Devices are (kind, text)."""

    def __init__(self, st, l4):
        self.st, self.l4 = st, l4
        self.live = [z for z, s in st["zones"].items() if s["ifaces"] or s["sources"] or z == st["default"]]
        self.pol = [p for p in st["policies"].values() if "HOST" in p["egress"] and ("ANY" in p["ingress"] or set(p["ingress"]) & set(self.live))]
        bound = [i for s in st["zones"].values() for i in s["ifaces"]]
        self.home = set(z for z, s in st["zones"].items() if set(s["ifaces"]) & set(LANS) or "192.168.1.0/24" in s["sources"]
                        or (z == st["default"] and not set(LANS) <= set(bound)))

    def singles(self, src):
        """(the devices a source names one by one, nobody else)."""
        k, v = src
        if k != "ipset":
            return ([], False) if "/" in v and not v.endswith("/32") else ([(k, v.replace("/32", ""))], True)
        kind, entries = self.st["ipsets"][v]
        one = [("mac" if kind == "hash:mac" else "address", e) for e in entries if "/" not in e]
        return one, len(one) == len(entries)

    def covers(self, el):
        if el is None:
            return True
        k, v = el
        if k == "service":
            return any(self.covers(("port", p)) for p in self.st["services"][v])
        if k == "protocol":
            return v == self.l4
        lo, _s, hi = v[0].partition("-")
        return v[1] == self.l4 and int(lo) <= PORT <= int(hi or lo)

    def opens(self, s):
        """True, False or "partly": the zone or policy lets everyone it is
        for in to the port."""
        if s["target"] == "ACCEPT" or any(self.covers((k[:-1], v)) for k in ("ports", "services", "protocols") for v in s.get(k, ())):
            return True
        got = [r for r in s.get("rules", ()) if r["act"] == "accept" and self.covers(r["el"]) and (
            r["src"] is None or r["not"] or not self.singles(r["src"])[1])]
        return any(not r["lim"] and r["src"] is None for r in got) or ("partly" if got else False)

    def read(self):
        """(named, {(device, family or None): [limit, or "no" (cannot be copied)]}, {(device, family)} refused)."""
        named, meant, refused = set(), {}, set()
        for z in self.live:
            s = self.st["zones"][z]
            for text in s["sources"]:
                src = ("ipset", text[6:]) if text.startswith("ipset:") else ("mac" if text == MAC5 else "address", text)
                devs, only = self.singles(src)
                named |= set((d, None) for d in devs)
                doors = [self.opens(x) for x in [s] + [p for p in self.pol if z in p["ingress"]]]
                if only and z not in self.home and any(doors):
                    for d in devs:
                        meant.setdefault((d, None), []).append(None if True in doors and "wlp9" not in s["ifaces"] else "no")
        for r in [r for s in [self.st["zones"][z] for z in self.live] + self.pol for r in s.get("rules", ()) if r["src"]]:
            devs, only = self.singles(r["src"])
            fam = r["fam"] if r["src"][0] == "mac" or r["src"][1] == "macs" else None
            named |= set((d, fam) for d in devs)
            if r["not"] and r["act"] != "accept" and self.covers(r["el"]):
                meant.setdefault((devs[0], fam), []).append("no")   # refuses everyone but the device
            if not only or r["not"] or not self.covers(r["el"]):
                continue
            for d in devs:
                if r["act"] == "accept":
                    meant.setdefault((d, fam), []).append(r["lim"] if not r["lim"] or len(devs) == 1 else "no")
                elif not r["lim"]:
                    refused.add((d, fam))
        return named, meant, refused


def ways_in(doc, spec, ifaces):
    """{(family, address, MAC, interface, to): the sets of limits over whose
    rate the packet still gets in} for the port (each with every order)."""
    k, out = Kernel(doc), {}
    _i, l4, rest = spec.split(":", 2)
    addr = rest.rsplit(":", 1)[0]
    for fam in {"*": (4, 6), "[::]": (6,)}.get(addr, (4,)):
        devs = itertools.product(SINGLE[fam] + STRANGERS[fam], (MAC5, OTHER_MAC))
        for (s, m), i, d in itertools.product(devs, ifaces, LOCAL[fam]):
            if addr not in ("*", "0.0.0.0", "[::]", d):
                continue
            got = set()
            for k.over in k.overs:
                ok = True
                for inp in k.orders("input", fam):
                    p = Pkt(fam, s, d, l4, PORT, m)
                    p.iif = i
                    ok = ok and k.reaches((), inp, p) is not None
                if ok:
                    got.add(k.over)
            out[(fam, s, m, i, d)] = got
    return out, k.overs


def is_dev(dev, key):
    return dev[1] == key[2 if dev[0] == "mac" else 1]


def limit_of(doc, handle):
    e = [r["expr"] for r in rules_of(doc) if r["handle"] == handle][0]
    return next((x["limit"]["rate"], x["limit"]["per"][0]) for x in e if "limit" in x)


def expected(st, doc, spec, before, overs):
    """(keep {(kind, text, family, limit)}, lose {text}, manual) by the
    definition; before and overs from ways_in."""
    m = Meant(st, spec.split(":")[1])
    named, meant, refused = m.read()
    keep, lose = set(), set()
    manual = False
    for dev in set(d for d, _f in named):
        on = [f for f in (4, 6) if any(got for key, got in before.items() if key[0] == f and key[3] in LANS and is_dev(dev, key))]
        mean = {f: meant.get((dev, f), []) + meant.get((dev, None), []) for f in on}
        for f in on:
            mine = {key: got for key, got in before.items() if key[0] == f and is_dev(dev, key)}
            if not mean[f]:
                # As itself: not only with another device's MAC or address.
                if any(got for key, got in mine.items() if key[3] in LANS and (
                        key[1] in STRANGERS[f] if dev[0] == "mac" else key[2] == OTHER_MAC)):
                    lose.add(dev[1] + (" over IPv%d" % f if any(mean.values()) else ""))
                continue
            limits = [x for x in mean[f] if x != "no"]
            if not limits or refused & {(dev, f), (dev, None)}:
                manual = True
            elif all(len(got) == len(overs) for got in mine.values()):
                keep.add(dev + (f, None if None in limits else sorted(limits)[0]))
            else:
                # Some rule's limit, and nothing else, keeps it out at times.
                hs = [h for h in set(x for o in overs for x in o) if all(
                    len(got) == len(overs) or got == set(o for o in overs if h not in o) for got in mine.values())]
                if len(hs) == 1 and limit_of(doc, hs[0]) in limits:
                    keep.add(dev + (f, limit_of(doc, hs[0])))
                else:
                    manual = True
    # A limit by address and one by MAC: one device could be both.
    return keep, lose, manual or len(set(k[0] for k in keep if k[3])) == 2


KEEP = re.compile(r'^rule priority="-2" (?:family="ipv([46])" )?source (address|mac)="([^"]+)" port port="%d" '
                  r'protocol="(tcp|udp)" accept(?: limit value="([0-9]+)/([smhd])")?$' % PORT)


def as_rule(k):
    m = KEEP.match(k)
    assert m, "odd rule " + k
    return fc.rule("accept", ("port", (str(PORT), m.group(4))), (m.group(2), m.group(3)), -2, int(m.group(1)) if m.group(1) else None,
                   (int(m.group(5)), m.group(6)) if m.group(5) else None)


def say(doc, st, spec):
    """What report says of these, as verify takes it."""
    raw = {"ruleset": doc, "host": HOST, "sysctl": RLN0, "fwstate": fc.fwstate(st), "lan": list(LANS)}
    rs, host, state = fw.load_ruleset(doc), fw.Host.from_json(HOST, RLN0), fw.FwState.from_doc(raw["fwstate"])
    L = fw.parse_listeners(spec)[0]
    res = fw.report(rs, host, [L], list(LANS))[0][1]
    ex, ev = fw.Explainer(rs, state), fw.Evaluator(rs, host)
    keep, lose, why = fw.keep_plans(ex, ev, [(L, res)], list(LANS))[L.id]
    rep = {"engine": "nft", "reason": "", "listeners": [(L, res, [], keep, [])], "ex": ex, "ev": ev, "fw": state}
    b4 = {"engine": {"state": "nft"}, "state": json.dumps(raw), "listeners": [
        {"id": L.id, "proto": L.proto, "addr": L.addr, "port": L.port, "keepers": keep}]}
    return res, keep, lose, why, rep, b4


def block_case(R, st, others, first, spec, seen):
    """What is wrong with the plan for one port, or None."""
    doc = fc.ruleset(st, others, first)
    res, keep, lose, why, _rep, b4 = say(doc, st, spec)
    if res["verdict"] not in ("open", "limited") or res["unsure"] or any(b.unc for b in res["ways"]):
        return None             # nothing to block, or manual steps for another reason
    fams = {"*": (4, 6), "[::]": (6,)}.get(spec.split(":", 2)[2].rsplit(":", 1)[0], (4,))
    ifaces = LANS + ("other0",) + tuple(i for s in st["zones"].values() for i in s["ifaces"] if i not in LANS)
    before, overs = ways_in(doc, spec, ifaces)
    want, gone, manual = expected(st, doc, spec, before, overs)
    if others and not manual:
        # A rule by hand that names a device for the port, and no setting
        # does: left as it is. (More may be: a hand-made table is not judged.)
        dev, port, act = others[-1]["rule"]["expr"]
        x = ("address", dev["match"]["right"])
        named = dev["match"]["op"] == "==" and port["match"]["right"] == PORT and spec.startswith("1:tcp") and "accept" in act
        if named and not why and (x, None) not in Meant(st, "tcp").read()[1] and any(
                got for key, got in before.items() if key[3] in LANS and is_dev(x, key) and key[2] == OTHER_MAC):
            return "%s gets in by a rule by hand, and nothing is said" % x[1]
        manual = bool(why)
    if manual != bool(why):
        return "left as it is: %s, should be %s" % (why, manual)
    if why:
        seen["manual"] += 1
        return None
    rules = [as_rule(k) for k in keep]
    have = set(r["src"] + (f, r["lim"]) for r in rules for f in fams if r["fam"] in (None, f))
    if have != want or set(lose) != gone:
        return "keeps %s, should keep %s; loses %s, should lose %s" % (sorted(have, key=str), sorted(want, key=str), sorted(lose), sorted(gone))
    seen["kept"] += bool(keep)
    seen["lost"] += bool(lose)
    seen[res["verdict"]] += 1

    def blocked(rules):
        st2 = fc.blocked(st, PORT, spec.split(":")[1], rules)
        return st2, fc.ruleset(st2, others, first)
    st2, doc2 = blocked(rules)
    now, overs2 = ways_in(doc2, spec, ifaces)
    for key, got in now.items():
        mine = [k for k in want if k[2] == key[0] and is_dev(k, key)]
        if not mine and got:
            return "%s gets in after the block" % (key,)
        if got and not before[key]:
            return "%s gets in where it did not before" % (key,)
        if mine and () not in got:
            return "%s was kept, and lost access" % (key,)
        if mine and all(k[3] for k in mine) != (len(got) < len(overs2)):
            return "%s was kept, with another limit" % (key,)
    after = say(doc2, st2, spec)[4]
    closed = [(PORT, spec.split(":")[1])]
    code, lines = fw.verify_check(b4, after, closed, policy="bsc-block")
    if code:
        return "verify says %d: %s" % (code, lines)
    # A policy that keeps other devices than planned never passes, whatever
    # the list of devices to keep says.
    pick = R.randrange(3)
    wrong = rules[1:] if pick == 0 and rules else rules + [fc.rule("accept", ("port", (str(PORT), closed[0][1])), src, -2) for src in (
        ("address", R.choice(SINGLE[4] + OTHER[4])), ("mac", R.choice((MAC5, OTHER_MAC))))[pick == 1:][:1]]
    if sorted(map(fc.rule_text, wrong)) == sorted(map(fc.rule_text, rules)) or (
            len(rules) != len(wrong) and set(map(fc.rule_text, wrong)) == set(map(fc.rule_text, rules))):
        return None
    st3, doc3 = blocked(wrong)
    code, _l = fw.verify_check(dict(b4, listeners=[dict(b4["listeners"][0], keepers=[fc.rule_text(r) for r in wrong])]),
                               say(doc3, st3, spec)[4], closed, policy="bsc-block")
    if code not in (3, 4, 5):
        return "verify says %d with %s kept" % (code, [fc.rule_text(r) for r in wrong])
    seen["wrong plans"] += 1
    return None


class Metamorphic(unittest.TestCase):
    def test_the_settings_read_as_the_live_collector_does(self):
        R = random.Random(SEED + 1)
        for _n in range(CASES // 20):
            st = gen_settings(R)[0]
            state = json.loads(json.dumps(fc.fwstate(st, every=True)))
            self.assertEqual(fw.collect_fwstate(fw.Collector(run=FakeHost("Z1", state=state).run)), json.loads(json.dumps(fc.fwstate(st))))

    def test_a_block_keeps_the_devices_that_are_meant(self):
        R = random.Random(SEED + 1)
        seen = {"kept": 0, "lost": 0, "manual": 0, "open": 0, "limited": 0, "wrong plans": 0}
        for n in range(CASES):
            st, others, first = gen_settings(R)
            spec = R.choice(SPECS)
            bad = block_case(R, st, others, first, spec, seen)
            if bad:
                self.fail("case %d of seed %d: %s\n%s\n%s\nothers: %s, rules first: %s" % (
                    n, SEED, bad, spec, json.dumps(st, indent=1), json.dumps(others), first))
        sys.stderr.write("\n  blocks from random settings: %d (%s)\n" % (CASES, ", ".join("%s %d" % x for x in seen.items())))
        for k, share in (("kept", 10), ("lost", 10), ("manual", 50), ("open", 5), ("limited", 100), ("wrong plans", 20)):
            self.assertGreaterEqual(seen[k], CASES // share, k)

    def test_never_falsely_closed(self):
        R, R2 = random.Random(SEED), random.Random(SEED + 2)     # (R2: the cases stay those of the seed)
        seen = {"closed": 0, "limited": 0, "open": 0, "unknown": 0}
        masked = added = tied = forwarded = ruled = 0
        rank = {"closed": 0, "limited": 1, "open": 2}
        for n in range(CASES):
            doc, spec = (gen_spans if n % 10 == 9 else gen_ruleset)(R), R.choice(SPECS)
            (truth, who, sent), res = Kernel(doc).truth(spec), ask(doc, spec)
            v = res["verdict"]
            forwarded += bool(sent)
            seen[v] += 1
            where = "case %d of seed %d: %s, but packets say %s\n" % (n, SEED, v, truth)
            tied += v == "unknown" and "same priority" in res["reason"]
            if v == "unknown":
                self.assertTrue(named(res, spec), where + "no rule named\n" + show(doc, spec))
            elif rank[v] < rank[truth] or (v == "open" and truth == "closed"):
                self.fail(where + show(doc, spec))
            if sent and v in ("closed", "limited"):
                self.fail(where + "sent on to %s\n" % sorted(sent) + show(doc, spec))
            miss = unlisted(res, who, sent)
            if miss:
                self.fail(where + miss + "\n" + show(doc, spec))
            rules = rules_of(doc)
            if not rules:
                continue
            if truth != "closed" or sent:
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
                elif rank[v] < rank[truth] or (sent and v != "open"):
                    self.fail("case %d of seed %d, handle %s part %d unread: %s, but packets may say %s\n%s"
                              % (n, SEED, r["handle"], i, v, truth, show(d2, spec)))
            # A rule that is for no packet to this listener, anywhere.
            d3, res = copy.deepcopy(doc), ask(doc, spec)
            before = res["verdict"]
            at = R2.choice([i for i, o in enumerate(d3["nftables"]) if "rule" in o])
            new = dict(d3["nftables"][at]["rule"], handle=9998)
            new["expr"] = gen_ruled_out(R2, spec.split(":")[1])
            d3["nftables"].insert(at + R2.choice((0, 1)), {"rule": new})
            got = ask(d3, spec)
            # (Not when more addresses are walked for it: each is said.)
            same = walked(d3) == walked(doc)
            ruled += same
            if same and answer(got) != answer(res):
                self.fail("case %d of seed %d, rule 9998 added, that is for no packet here: %s, was %s\n%s" % (n, SEED, answer(got), answer(res), show(d3, spec)))
            # A rule it does not read, anywhere.
            d3 = copy.deepcopy(doc)
            at = R.choice([i for i, o in enumerate(d3["nftables"]) if "rule" in o])
            new = dict(d3["nftables"][at]["rule"], handle=9999)
            new["expr"] = [gen_match(R) for _x in range(R.choice((0, 1)))] + [copy.deepcopy(R.choice(UNREAD))]
            d3["nftables"].insert(at + R.choice((0, 1)), {"rule": new})
            v = ask(d3, spec)["verdict"]
            added += v == "unknown" and before != "unknown"
            if v in ("closed", "limited") and (sent or before in ("open", "unknown") or rank[v] < rank[truth]):
                self.fail("case %d of seed %d, rule 9999 added: %s, was %s, packets say %s\n%s"
                          % (n, SEED, v, before, truth, show(d3, spec)))
        sys.stderr.write("\n  random rulesets: %d (%s); sent on %d; unknown for a tie %d, for a part not read %d, for "
                         "a rule added %d\n" % (CASES, ", ".join("%s %d" % x for x in sorted(seen.items())), forwarded,
                                                tied, masked, added))
        # The run must have met each kind, or it proves nothing.
        for k, share in (("closed", 10), ("limited", 200), ("open", 10)):
            self.assertGreaterEqual(seen[k], CASES // share, k)
        for k, share in ((tied, 500), (masked, 50), (added, 50), (forwarded, 100), (ruled, 2)):
            self.assertGreaterEqual(k, CASES // share)


if __name__ == "__main__":
    unittest.main(verbosity=1)
