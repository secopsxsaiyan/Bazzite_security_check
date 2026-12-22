#!/usr/bin/python3 -I
"""Random rulesets against lib/fwreach.py: never falsely "closed" or
"limited". stdlib unittest, no root, nothing run.

    python3 -I tests/fw/test_fwmeta.py        (make test-fw-unit)

Each case is a small ruleset made from the shapes the evaluator reads: base
chains on prerouting (filter and nat) and input, often at the same priority,
with jumps, gotos, returns, marks, redirects, dnats between ports and to a
container's address, drops, accepts, limits, concatenations, MAC matches,
named sets and maps, and verdict maps on ports, names and states, with and
without a catch-all element ("*"). Five properties are checked:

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
  block   the fix that blocks a port, applied as it is written (the accept
          copies for the devices it keeps, then the reject, first in the
          input chain): each device let in afterwards had an accept of its
          own before (one that stays when the rules that let in devices no
          rule names are taken away, one after the other), keeps exactly the
          access it had, is rejected or dropped by no rule that names it,
          and every other device is shut out; a device with an accept of its
          own is kept, or a note says why not. Half of
          these cases are rulesets shaped like firewalld's zones.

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
        self.by, self.trail = None, []      # the rule of the last accept; those of the input hook
        self.mac = mac or MACS.get(saddr, OTHER_MAC)


class Kernel(object):
    def __init__(self, doc):
        self.base, self.rules, self.sets = [], {}, {}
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
            return {"iifname": "eth0", "iif": "eth0", "mark": p.mark, "l4proto": p.l4,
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
        return "local" if p.daddr in LOCAL[p.fam] else "unicast"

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
        p.status.add("dnat-done")
        p.daddr, p.dport, p.nat = d, port, True
        return True

    def chain(self, key, p):
        """"accept", "drop" or None (back to the caller)."""
        for handle, expr in self.rules[key]:
            p.by = handle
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
            if hook == "input" and p.daddr not in LOCAL[p.fam]:
                return (p.daddr, p.dport, False) if p.nat else None
            for c in cs:
                if c["type"] == "nat" and p.nat:
                    continue
                p.ct = hook == "input" or c["type"] == "nat" or c["prio"] > -200
                got = self.chain((c["family"], c["table"], c["name"]), p)
                if (got or c["policy"]) == "drop":
                    return None
                if got and hook == "input":
                    p.trail.append((c["table"], p.by))
        return p.daddr, p.dport, True

    def walks(self, spec, swapped=False):
        """(packet, to) for every packet that is delivered to the listener,
        or sent on to another address, in some order: to as reaches.
        swapped: also from the first single device's address with another MAC,
        and with its MAC from another address."""
        _i, l4, rest = spec.split(":", 2)
        addr = rest.rsplit(":", 1)[0]
        for fam in {"*": (4, 6), "[::]": (6,)}.get(addr, (4,)):
            for pre, inp in itertools.product(self.orders("prerouting", fam), self.orders("input", fam)):
                devs = [(s, None) for s in SINGLE[fam] + OTHER[fam]] + (
                    [(SINGLE[fam][0], OTHER_MAC), (OTHER[fam][0], MACS[SINGLE[fam][0]])] if swapped else [])
                for d, port, (s, mac), self.over in itertools.product(
                        LOCAL[fam] + (FOREIGN[fam], "203.0.113.200" if fam == 4 else "2001:db8::200"),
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

    def let_in(self, spec):
        """{(family, device): {(address, port, limits it is over): the rules that
        let it in}} of the packets that get to the listener."""
        out = {}
        for p, to in self.walks(spec):
            if to[2]:
                own = [h for t, h in p.trail if t == "firewalld"] or [h for _t, h in p.trail] or [None]
                out.setdefault((p.fam, p.saddr), {}).setdefault((p.to, p.odport, p.over), set()).add(own[-1])
        return out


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
        return M(P(ip, "daddr"), R.choice(LOCAL[f] + (FOREIGN[f],)), R.choice(("==", "==", "!=")))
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


def gen_zones(R):
    """A ruleset shaped like firewalld's own: sources sent to zones, rules
    for single devices (for this port or another), networks, everyone, and
    everyone but one device; sometimes another table's chain too."""
    def dev(f):
        return R.choice((M(P("ip" if f == 4 else "ip6", "saddr"), R.choice(SINGLE[f] + ({"set": list(SINGLE[f])},))),
                         M(P("ip" if f == 4 else "ip6", "saddr"), SINGLE[f][0]),
                         M(P("ether", "saddr"), MACS[SINGLE[4][0]])))

    def rule(zones):
        f = R.choice((4, 4, 4, 6))
        ip, pick = "ip" if f == 4 else "ip6", R.randrange(10)
        port = M(P("tcp", "dport"), R.choice((PORT, PORT, 8080)))
        wide = R.choice((port, M(P("tcp", "dport"), {"range": [20, 65535]})))
        lim = [{"limit": {"rate": 5, "per": "minute"}}] if R.random() < 0.07 else []
        act = R.choice(({"accept": None}, {"accept": None}, {"reject": None}, {"drop": None}))
        net = M(P(ip, "saddr"), {"prefix": {"addr": NETS[f][0], "len": NETS[f][1]}})
        if zones and pick < 3:
            return [R.choice((dev(f), dev(f), net, M(META("iifname"), "eth0"))), {R.choice(("goto", "jump")): {"target": R.choice(zones)}}]
        if pick < 6:
            return [dev(f), port] + lim + [act]
        if pick == 6:
            return [dev(f), act]
        if pick == 7:
            return [M(P(ip, "saddr"), R.choice(SINGLE[f]), "!="), wide, act]
        if pick == 8:
            return [net, wide, act]
        return [wide] + lim + [{"accept": None}]
    out, h = [{"metainfo": {"json_schema_version": 1}}, {"table": {"family": "inet", "name": "firewalld", "handle": 1}}], 1
    chains = [("z0", None, ()), ("z1", None, ()), ("in", 10, ("z0", "z1"))]
    todo = [("firewalld", c) for c in chains] + [("t1", ("in", R.choice((0, 20)), ()))] * (R.random() < 0.3)
    for table, (name, prio, zones) in todo:
        base = {} if prio is None else {"type": "filter", "hook": "input", "prio": prio,
                                        "policy": "drop" if table == "firewalld" else R.choice(("accept", "drop"))}
        out.append({"chain": dict({"family": "inet", "table": table, "name": name, "handle": h}, **base)})
        for expr in [rule(zones) for _x in range(R.choice((1, 2, 3, 4) if base else (0, 1, 2)))]:
            h += 1
            out.append({"rule": {"family": "inet", "table": table, "chain": name, "handle": h, "expr": expr}})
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
    """An unknown verdict names a rule or chain, or the address the port is
    sent on to. (A UDP port on every address may be unknown only because a
    broadcast datagram may pass where a unicast one does not: that is said
    as a way in, "maybe".)"""
    return res["unsure"] or (res["forwards"] and res["local"] != "unknown") or (spec.startswith("1:udp:0.0.0.0") and any(b.unc for b in res["ways"]))


def unlisted(res, who, sent):
    """What gets in, or is sent on, and is in no way listed (nothing is
    said to be listed in full where the walk was not sure)."""
    if res["unsure"] or res["unknowns"]:
        return None
    for fam, s, mac in sorted(who):
        a, m = fw.ip_int(s, fam), fw.mac_int(mac)
        if not any(b.fam == fam and b.saddr.has(a) and b.mac.has(m) for b in res["ways"]):
            return "%s (%s) gets in, not listed" % (s, mac)
    have = set((b.fam, fw.ip_str(b.daddr, b.fam), b.dport) for b in res["forwards"])
    return "sent on to %s, not listed" % sorted(sent - have) if sent - have else None


# --- the block fix ------------------------------------------------------------

KEEP = re.compile(r'^rule priority="-2" family="ipv([46])" source (address|mac)="([^"]+)" port port="%d" '
                  r'protocol="(tcp|udp)" accept( limit value="[0-9]+/[smhd]"( burst=[0-9]+)?)?$' % PORT)


def as_firewalld(doc):
    """The ruleset with its first inet table that has one input chain called
    "firewalld" (bsc-block is a policy of that table), or None."""
    base = [o["chain"]["table"] for o in doc["nftables"] if "chain" in o and o["chain"].get("hook") == "input"
            and o["chain"]["family"] == "inet"]
    base = [t for t in base if base.count(t) == 1]
    if not base:
        return None
    doc = copy.deepcopy(doc)
    for o in doc["nftables"]:
        for k, x in o.items():
            if x.get("name" if k == "table" else "table") == base[0]:
                x["name" if k == "table" else "table"] = "firewalld"
    return doc


def without(doc, handles):
    return {"nftables": [o for o in doc["nftables"] if "rule" not in o or o["rule"]["handle"] not in handles]}


def own_access(doc, spec):
    """The (family, device) with an accept of its own: the rule that lets it
    in still does when the rules that let in devices no rule names are taken
    away, one after the other."""
    now, out = Kernel(doc).let_in(spec), set()
    for fam in (4, 6):
        d2 = doc
        while True:
            got = Kernel(d2).let_in(spec)
            rules = set().union(*[r for k, v in got.items() if k[0] == fam and k[1] not in SINGLE[fam]
                                  for r in v.values()])
            if not rules - {None}:
                break
            d2 = without(d2, rules)
        # By its own port: a forwarded one is not what a copy keeps.
        out |= {k for k, v in got.items() if k[0] == fam and k[1] in SINGLE[fam]
                and any(x[1] == PORT and (r & now[k].get(x, set())) - {None} for x, r in v.items())}
    return out


def denied_by(doc, fam, l4, addr, mac):
    """A rule on the way in that rejects or drops the device's packets to the
    port, and not those of a device no rule names (one that only limits their
    rate is not one), wherever it is; None for none. Rules that jump are not
    looked into."""
    k = Kernel(doc)
    todo = [(c["family"], c["table"], c["name"]) for c in k.base if c["family"] in ("inet", "ip" if fam == 4 else "ip6")]
    seen = set()
    while todo:
        key = todo.pop()
        if key in seen:
            continue
        seen.add(key)
        rules, text = k.rules[key], json.dumps([r[1] for r in k.rules[key]] + [
            x for (f, t, _n), x in k.sets.items() if (f, t) == key[:2]])
        todo += [x for x in k.rules if x[:2] == key[:2] and '{"target": "%s"}' % x[2] in text]
        for handle, expr in rules:
            text = json.dumps(expr)
            if '"target"' in text or '"limit"' in text or ('"data": "@' in text):
                continue
            k.rules[key] = [(handle, expr)]
            got = []
            for s, m in ((addr or OTHER[fam][0], mac or OTHER_MAC), (OTHER[fam][0], OTHER_MAC), (OTHER[fam][1], OTHER_MAC)):
                p = Pkt(fam, s, LOCAL[fam][0], l4, PORT)
                p.mac, p.ct = m, True
                got.append(k.chain(key, p) == "drop")
            if got == [True, False, False]:
                return handle
        k.rules[key] = rules
    return None


def blocked(doc, spec):
    """What is wrong with the block of the port, or None; and whether a
    device was kept, and whether the fix goes ahead at all."""
    host, L = fw.Host.from_json(HOST, RLN0), fw.parse_listeners(spec)[0]
    rs = fw.load_ruleset(doc)
    res, notes = fw.report(rs, host, [L], ["eth0"])[0][1], []
    keep = fw.keepers(fw.Explainer(rs, None), L, res, notes, fw.Evaluator(rs, host))
    go = res["verdict"] == "open" and not (notes or res["unsure"] or res["unknowns"] or res["forwards"]
                                           or any(b.unc for b in res["ways"]))
    if not keep and not go:
        return None, 0, False
    own, before = own_access(doc, spec), Kernel(doc).let_in(spec)
    kept, copies = set(), []
    for n, k in enumerate(keep):
        m = KEEP.match(k)
        if not m:
            return "odd rule " + k, 0, go
        fam, l4 = int(m.group(1)), m.group(4)
        dev = set((fam, s) for s in SINGLE[fam] + OTHER[fam] if m.group(3) in (s, MACS.get(s)))
        if not dev or not dev <= own:
            return "%s: that device has no accept of its own" % k, 0, go
        deny = denied_by(doc, fam, l4, *((None, m.group(3)) if m.group(2) == "mac" else (m.group(3), None)))
        if deny is not None:
            return "%s: odd, rule %s rejects or drops that device" % (k, deny), 0, go
        kept |= dev
        for k2 in dev:
            # Over the rate of some limit it did not get in: then the copy
            # needs a limit too (and only then).
            had = [x for x in before[k2] if x[1] == PORT]
            if (len(had) < len(set(x[0] for x in had)) * len(Kernel(doc).overs)) != bool(m.group(5)):
                return "odd limit of " + k, 0, go
        copies.append([M(META("nfproto"), "ipv%d" % fam), M(
            P("ether" if m.group(2) == "mac" else "ip" if fam == 4 else "ip6", "saddr"), m.group(3)),
            M(P(l4, "dport"), PORT)] + ([{"limit": {"rate": 1, "per": "second"}}] if m.group(5) else []) + [{"accept": None}])
    if not go:
        return None, len(kept), False
    if own - kept:
        return "%s has an accept of its own, is not kept, and no note says so" % sorted(own - kept), 0, go
    chain = [o["chain"] for o in doc["nftables"] if "chain" in o and o["chain"]["table"] == "firewalld"
             and o["chain"].get("hook") == "input"][0]
    at = [i for i, o in enumerate(doc["nftables"]) if "chain" in o][-1] + 1
    first = [{"rule": {"family": chain["family"], "table": "firewalld", "chain": chain["name"], "handle": 90000 + i,
                       "expr": e}} for i, e in enumerate(copies + [[M(P(L.proto, "dport"), PORT), {"reject": None}]])]
    head = [o for o in doc["nftables"][:at] if "rule" not in o]
    rest = [o for o in doc["nftables"] if "rule" in o or o not in head]
    now = Kernel({"nftables": head + first + rest}).let_in(spec)
    for k in sorted(set(now) - kept):
        return "%s gets in after the block, and was not kept" % (k,), 0, go
    for k in sorted(kept):
        got, had = ({x[:2] for x in y.get(k, {})} for y in (now, before))
        if got - had:
            return "%s gets in where it did not before: %s" % (k, sorted(got - had)), 0, go
        if {x for x in had if x[1] == PORT} - got:
            return "%s was kept, and lost access: %s" % (k, sorted(had - got)), 0, go
    return None, len(kept), go


class Metamorphic(unittest.TestCase):
    def test_a_block_keeps_only_a_devices_own_access(self):
        R = random.Random(SEED + 1)
        ran = kept = 0
        for n in range(CASES):
            doc = gen_zones(R) if n % 2 else as_firewalld(gen_ruleset(R))
            spec = R.choice(SPECS)
            if doc is None:
                continue
            bad, k, go = blocked(doc, spec)
            ran += go
            kept += go and k > 0
            if bad:
                self.fail("case %d of seed %d: %s\n%s" % (n, SEED, bad, show(doc, spec)))
        sys.stderr.write("\n  blocks of a port: %d, %d of them with a device kept\n" % (ran, kept))
        self.assertGreaterEqual(ran, CASES // 10)
        self.assertGreaterEqual(kept, CASES // 100)

    def test_never_falsely_closed(self):
        R = random.Random(SEED)
        seen = {"closed": 0, "limited": 0, "open": 0, "unknown": 0}
        masked = added = tied = forwarded = 0
        rank = {"closed": 0, "limited": 1, "open": 2}
        for n in range(CASES):
            doc, spec = gen_ruleset(R), R.choice(SPECS)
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
            # A rule it does not read, anywhere.
            before = ask(doc, spec)["verdict"]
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
        for k, share in ((tied, 500), (masked, 50), (added, 50), (forwarded, 100)):
            self.assertGreaterEqual(k, CASES // share)


if __name__ == "__main__":
    unittest.main(verbosity=1)
