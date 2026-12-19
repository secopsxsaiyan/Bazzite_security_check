#!/usr/bin/python3 -I
"""Which listening ports can another device on the LAN reach right now?

Evaluates the live nftables ruleset (``nft -j list ruleset``) for new
connections from the LAN to each listener, without depending on chain
names: every prerouting and input base chain of every inet/ip/ip6 table is
walked in hook-priority order, and jumps, gotos and returns are followed.
The source address, source port and source MAC are symbolic sets that are
split at every match on them; everything else about the packet is concrete.
An expression it cannot evaluate forks the walk into "matches" and "does
not match", and anything decided on such a branch is only "maybe". So the
answer for a listener is never "closed" when it could be reachable.

Run it as root with ``python3 -I`` (it is one file because -I keeps the
script's folder off sys.path). This version reads its input from files
(plan phase 2); live collection comes later.

    fwreach.py report --listeners SPEC --lan IFACES [--format tsv|json]
                      [--ruleset-file F] [--host-file F] [--sysctl-file F]
                      [--fwstate-file F] [--mask T:C:H,...]

  SPEC    ID:proto:addr:port,... (ID digits, proto tcp|udp, addr a literal
          address with an optional %scope, "*", "0.0.0.0" or "::")
  IFACES  the LAN interfaces, comma-separated
  F       a file; gzip-compressed files are read too
  --mask  evaluate as if these rules were absent: TABLE:CHAIN:HANDLE, where
          TABLE is "family/name" or just "name"

TSV output, one record per line, tab-separated:

  S  engine  nft|unavailable  <reason>
  L  <id>  open|limited|closed|unknown  <ratelimited:0|1>
  N  <note>

  open     some accepted region is wider than a single device, or the port
           is reached through a forwarded port (DNAT)
  limited  accepted only from single devices (one address or one MAC)
  closed   no branch accepts
  unknown  nothing certain wider than a single device, but some branch
           may accept (an expression it cannot evaluate, a bound hit)

JSON output (--format json) carries the same verdicts plus, for each way
in, the region and the accepting rules (family, table, chain, handle).

Bounds (each makes the listeners affected "unknown", never "closed"): 16 MiB
of input, 100 000 rules, 1 000 000 set elements, jump depth 64, 20 000
region fragments and 4 096 branches per listener, 20 s in total.

Not modelled, on purpose: established flows (only new connections are
evaluated), IPv4 rp_filter (it can only make this over-report), and the
reverse-path "fib saddr ... oif missing" test, which is taken as false: a
real LAN device has a route back.
"""

import gzip
import io
import ipaddress
import json
import re
import signal
import sys
import time

MAX_INPUT = 16 * 1024 * 1024
MAX_RULES = 100000
MAX_SET_ELEMS = 1000000
MAX_DEPTH = 64
MAX_FRAGMENTS = 20000
MAX_BRANCHES = 4096
TIME_BUDGET = 20.0
MAX_LISTENERS = 512
MAX_SPEC = 64 * 1024
FIELD_MAX = 300

FULL = {4: (0, (1 << 32) - 1), 6: (0, (1 << 128) - 1)}
MAC_FULL = (0, (1 << 48) - 1)
PORT_FULL = (0, 65535)
L4_NAMES = {"6": "tcp", "17": "udp", "1": "icmp", "58": "ipv6-icmp", "132": "sctp",
            "33": "dccp", "136": "udplite", "icmpv6": "ipv6-icmp"}
NFPROTO = {"2": "ipv4", "10": "ipv6", "ip": "ipv4", "ip6": "ipv6"}
TERMINAL = ("accept", "drop", "reject", "queue", "unknown")
# Statements that never change the verdict or the packet fields modelled.
NOOP_STMTS = ("counter", "log", "ct helper", "ct timeout", "ct expectation", "synproxy_none")
NAT_PRIO = -100          # NF_IP_PRI_NAT_DST: every nat prerouting chain runs here
CONNTRACK_PRIO = -200    # before this, ct state is not known yet


class Budget(Exception):
    """A bound was hit: the listener being evaluated is unknown."""


class BadInput(Exception):
    """The input cannot be evaluated at all."""


# --- interval sets -----------------------------------------------------------

class IS(object):
    """A set of integers as sorted, disjoint, non-adjacent [lo, hi] pairs."""
    __slots__ = ("iv",)

    def __init__(self, iv=()):
        self.iv = tuple(iv)

    @classmethod
    def of(cls, pairs):
        ps = sorted(p for p in pairs if p[0] <= p[1])
        out = []
        for lo, hi in ps:
            if out and lo <= out[-1][1] + 1:
                if hi > out[-1][1]:
                    out[-1] = (out[-1][0], hi)
            else:
                out.append((lo, hi))
        return cls(out)

    def inter(self, other):
        a, b, out, i, j = self.iv, other.iv, [], 0, 0
        while i < len(a) and j < len(b):
            lo, hi = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
            if lo <= hi:
                out.append((lo, hi))
            if a[i][1] < b[j][1]:
                i += 1
            else:
                j += 1
        return IS(out)

    def sub(self, other):
        out, b, j = [], other.iv, 0
        for lo, hi in self.iv:
            cur = lo
            while j < len(b) and b[j][1] < cur:
                j += 1
            k = j
            while k < len(b) and b[k][0] <= hi:
                if b[k][0] > cur:
                    out.append((cur, b[k][0] - 1))
                cur = max(cur, b[k][1] + 1)
                if cur > hi:
                    break
                k += 1
            if cur <= hi:
                out.append((cur, hi))
        return IS(out)

    def empty(self):
        return not self.iv

    def size(self):
        return sum(hi - lo + 1 for lo, hi in self.iv)

    def has(self, x):
        return any(lo <= x <= hi for lo, hi in self.iv)

    def __eq__(self, other):
        return isinstance(other, IS) and self.iv == other.iv

    def __hash__(self):
        return hash(self.iv)

    def __repr__(self):
        return "IS(%r)" % (self.iv,)


# --- values ------------------------------------------------------------------

def ip_int(s, fam):
    """An address string as an int of family fam (4 or 6), or None."""
    if not isinstance(s, str) or len(s) > 64:
        return None
    try:
        a = ipaddress.ip_address(s.split("%", 1)[0])
    except ValueError:
        return None
    if a.version != fam:
        return None
    return int(a)


def ip_str(n, fam):
    return str(ipaddress.IPv4Address(n) if fam == 4 else ipaddress.IPv6Address(n))


def mac_int(s):
    if not isinstance(s, str) or not re.match(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$", s):
        return None
    return int(s.replace(":", ""), 16)


def mac_str(n):
    h = "%012x" % n
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def num(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and re.match(r"^(0x[0-9a-fA-F]+|[0-9]+)$", v):
        return int(v, 0)
    return None


def scalar_interval(v, kind):
    """(lo, hi) for one scalar of a numeric kind, or None."""
    if kind in (4, 6):
        n = ip_int(v, kind)
    elif kind == "mac":
        n = mac_int(v)
    else:
        n = num(v)
    return None if n is None else (n, n)


def elem_interval(e, kind):
    """(lo, hi, single) for one set element, or None if it cannot be read."""
    if isinstance(e, dict) and "elem" in e and isinstance(e["elem"], dict):
        e = e["elem"].get("val")
    if isinstance(e, dict) and "prefix" in e:
        p = e["prefix"]
        if not isinstance(p, dict) or kind not in (4, 6):
            return None
        base, ln = ip_int(p.get("addr"), kind), p.get("len")
        bits = 32 if kind == 4 else 128
        if base is None or not isinstance(ln, int) or isinstance(ln, bool) or not 0 <= ln <= bits:
            return None
        span = (1 << (bits - ln)) - 1
        lo = base & ~span & ((1 << bits) - 1)
        return lo, lo + span, ln == bits
    if isinstance(e, dict) and "range" in e:
        r = e["range"]
        if not isinstance(r, list) or len(r) != 2:
            return None
        a, b = scalar_interval(r[0], kind), scalar_interval(r[1], kind)
        if a is None or b is None or a[0] > b[0]:
            return None
        return a[0], b[0], a[0] == b[0]
    iv = scalar_interval(e, kind)
    return None if iv is None else (iv[0], iv[1], True)


def norm_name(v, key):
    """Normalized string form of a name-like value for meta/ct keys."""
    if isinstance(v, bool) or not isinstance(v, (str, int)):
        return None
    s = str(v)
    if key == "l4proto":
        return L4_NAMES.get(s, s)
    if key == "nfproto":
        return NFPROTO.get(s, s)
    if key == "pkttype":
        return "unicast" if s == "host" else s
    return s


def iface_match(pattern, name):
    if not isinstance(pattern, str):
        return None
    if pattern.endswith("*") and not pattern.endswith("\\*"):
        return name.startswith(pattern[:-1])
    return pattern.replace("\\*", "*") == name


# --- the ruleset -------------------------------------------------------------

class Chain(object):
    __slots__ = ("family", "table", "name", "base", "type", "hook", "prio", "policy", "rules", "order")

    def __init__(self, family, table, name):
        self.family, self.table, self.name = family, table, name
        self.base, self.type, self.hook, self.prio, self.policy = False, None, None, 0, "accept"
        self.rules, self.order = [], 0


class Rule(object):
    __slots__ = ("family", "table", "chain", "handle", "expr", "bad")

    def __init__(self, family, table, chain, handle, expr, bad=False):
        self.family, self.table, self.chain, self.handle = family, table, chain, handle
        self.expr, self.bad = expr, bad

    def ref(self):
        return (self.family, self.table, self.chain, self.handle)


class Ruleset(object):
    """The parsed ruleset: chains and sets keyed by (family, table, name)."""

    def __init__(self):
        self.chains, self.sets = {}, {}
        self.nrules, self.nelems = 0, 0
        self.unsure = []          # reasons the whole ruleset is only partly known
        self.notes = []

    def chain(self, family, table, name):
        k = (family, table, name)
        if k not in self.chains:
            self.chains[k] = Chain(family, table, name)
            self.chains[k].order = len(self.chains)
        return self.chains[k]


def _s(v):
    return v if isinstance(v, str) and 0 < len(v) <= 256 else None


def load_ruleset(doc, mask=()):
    """Ruleset from the parsed `nft -j list ruleset` document.

    Raises BadInput when the document is unusable or over a bound. Malformed
    pieces inside a usable document become unknown rules, never ignored."""
    if not isinstance(doc, dict) or not isinstance(doc.get("nftables"), list):
        raise BadInput("not an nft -j ruleset")
    rs = Ruleset()
    items = doc["nftables"]
    nrules = sum(1 for o in items if isinstance(o, dict) and "rule" in o)
    if nrules > MAX_RULES:
        raise BadInput("more than %d rules" % MAX_RULES)
    masked = set(mask)
    for o in items:
        if not isinstance(o, dict) or len(o) != 1:
            rs.unsure.append("malformed ruleset entry")
            continue
        kind, v = next(iter(o.items()))
        if kind in ("metainfo", "table", "flowtable", "counter", "quota", "ct helper",
                    "limit", "ct timeout", "ct expectation", "secmark", "synproxy"):
            continue
        if not isinstance(v, dict):
            rs.unsure.append("malformed %s" % kind)
            continue
        fam, tbl = _s(v.get("family")), _s(v.get("table"))
        if kind in ("set", "map"):
            name = _s(v.get("name"))
            elems = v.get("elem", [])
            if not isinstance(elems, list):
                elems = None
            else:
                rs.nelems += len(elems)
                if rs.nelems > MAX_SET_ELEMS:
                    raise BadInput("more than %d set elements" % MAX_SET_ELEMS)
            if fam and tbl and name:
                rs.sets[(fam, tbl, name)] = {"type": v.get("type"), "map": v.get("map"),
                                             "elem": elems}
            continue
        if kind == "chain":
            name = _s(v.get("name"))
            if not (fam and tbl and name):
                rs.unsure.append("malformed chain")
                continue
            c = rs.chain(fam, tbl, name)
            if "hook" in v:
                hook, prio, typ = v.get("hook"), v.get("prio"), v.get("type")
                pol = v.get("policy", "accept")
                if not isinstance(hook, str) or not isinstance(prio, int) or isinstance(prio, bool) \
                        or pol not in ("accept", "drop") or not isinstance(typ, str):
                    if hook in ("prerouting", "input") and fam in ("inet", "ip", "ip6"):
                        rs.unsure.append("base chain %s %s %s cannot be read" % (fam, tbl, name))
                    continue
                c.base, c.hook, c.prio, c.type, c.policy = True, hook, prio, typ, pol
            continue
        if kind == "rule":
            ch = _s(v.get("chain"))
            if not (fam and tbl and ch):
                rs.unsure.append("rule without a chain")
                continue
            h = v.get("handle")
            expr = v.get("expr", [])
            bad = not isinstance(expr, list) or not all(isinstance(e, dict) and len(e) == 1 for e in expr)
            r = Rule(fam, tbl, ch, h if isinstance(h, int) and not isinstance(h, bool) else None,
                     expr if not bad else [], bad)
            if (fam, tbl, ch, r.handle) in masked or (None, tbl, ch, r.handle) in masked:
                continue
            rs.chain(fam, tbl, ch).rules.append(r)
            rs.nrules += 1
            continue
        if kind in ("element", "add", "insert", "delete", "replace", "create", "flush"):
            rs.unsure.append("ruleset has a %s command" % kind)
            continue
        # Unknown object types cannot change chains we do not see.
    if any(isinstance(o, dict) and "rule" in o for o in items):
        for e in (r for c in rs.chains.values() for r in c.rules):
            if any("xt" in x for x in e.expr):
                rs.notes.append("the ruleset has iptables-nft (xt) expressions; their effect is unknown")
                break
    return rs


def parse_mask(text):
    out = []
    if not text:
        return out
    for item in text.split(","):
        item = item.strip()
        if not item:
            continue
        parts = item.rsplit(":", 2)
        if len(parts) != 3 or not re.match(r"^[0-9]+$", parts[2]):
            raise ValueError("bad --mask entry %r" % item)
        t, c, h = parts
        fam, sep, tbl = t.partition("/")
        if not sep:
            fam, tbl = None, t
        out.append((fam, tbl, c, int(h)))
    return out


# --- the host ----------------------------------------------------------------

class Host(object):
    """Local addresses (from `ip -j addr show`) and route_localnet."""

    def __init__(self, addrs, route_localnet):
        self.addrs = addrs                      # list of (fam, int, ifname, scope)
        self.rln = route_localnet               # {ifname or "all": "0"|"1"|other}

    @classmethod
    def from_json(cls, doc, sysctl=None):
        addrs = []
        if not isinstance(doc, list):
            raise BadInput("host address list is not a list")
        for i in doc:
            if not isinstance(i, dict):
                continue
            ifn = i.get("ifname")
            for a in i.get("addr_info") or []:
                if not isinstance(a, dict) or not isinstance(ifn, str):
                    continue
                fam = {"inet": 4, "inet6": 6}.get(a.get("family"))
                n = ip_int(a.get("local"), fam) if fam else None
                if n is not None:
                    addrs.append((fam, n, ifn, a.get("scope")))
        rln = {}
        if isinstance(sysctl, dict):
            for k, v in sysctl.items():
                if isinstance(k, str) and k.endswith(".route_localnet"):
                    rln[k[:-len(".route_localnet")]] = str(v)
        return cls(addrs, rln)

    def is_local(self, fam, n):
        if fam == 4 and (n >> 24) == 127:
            return True
        return any(f == fam and a == n for f, a, _i, _s in self.addrs)

    def route_localnet(self, ifn):
        """True, False or None (unknown) for 127/8 arriving on ifn."""
        vals = [self.rln.get("all"), self.rln.get(ifn)]
        if "1" in vals:
            return True
        if all(v == "0" for v in vals):
            return False
        return None

    def first_addr(self, fam, ifn):
        for f, a, i, _s in self.addrs:
            if f == fam and i == ifn:
                return a
        return None


def is_loop4(n):
    return (n >> 24) == 127


def is_ll6(n):
    return (n >> 118) == (0xfe80 >> 6)


def is_mc(fam, n):
    return (n >> 28) == 0xe if fam == 4 else (n >> 120) == 0xff


# --- packets and branches ----------------------------------------------------

class Branch(object):
    """One packet region: concrete fields plus symbolic saddr, sport and mac."""
    __slots__ = ("fam", "iif", "daddr", "l4", "dport", "odport", "saddr", "sport", "mac",
                 "mark", "dnat", "nat_done", "unc", "src_dev", "mac_dev", "rl", "trail",
                 "pre_ct", "why")

    def copy(self):
        b = Branch()
        for k in Branch.__slots__:
            setattr(b, k, getattr(self, k))
        return b


def new_branch(fam, iif, daddr, l4, dport, saddr=None, sport=None, mac=None):
    b = Branch()
    b.fam, b.iif, b.daddr, b.l4, b.dport, b.odport = fam, iif, daddr, l4, dport, dport
    b.saddr = saddr if saddr is not None else IS([FULL[fam]])
    b.sport = sport if sport is not None else IS([PORT_FULL])
    b.mac = mac if mac is not None else IS([MAC_FULL])
    b.mark, b.dnat, b.nat_done, b.unc = 0, False, False, False
    b.src_dev, b.mac_dev, b.rl, b.trail, b.pre_ct, b.why = False, False, False, (), False, None
    return b


# --- the evaluator -----------------------------------------------------------

class Evaluator(object):
    def __init__(self, rs, host, clock=time.monotonic, deadline=None):
        self.rs, self.host, self.clock = rs, host, clock
        self.deadline = deadline if deadline is not None else clock() + TIME_BUDGET
        self.frags = self.branches = 0
        pre, inp = [], []
        for c in rs.chains.values():
            if not c.base or c.family not in ("inet", "ip", "ip6"):
                continue
            if c.hook == "prerouting":
                eff = NAT_PRIO if c.type == "nat" else c.prio
                pre.append(((eff, c.prio, c.order), c))
            elif c.hook == "input":
                inp.append(((c.prio, c.order), c))
        self.pre = [c for _k, c in sorted(pre, key=lambda x: x[0])]
        self.inp = [c for _k, c in sorted(inp, key=lambda x: x[0])]

    # bounds
    def reset(self):
        self.frags = self.branches = 0

    def tick(self):
        if self.clock() > self.deadline:
            raise Budget("time budget")

    def frag(self):
        self.frags += 1
        if self.frags > MAX_FRAGMENTS:
            raise Budget("too many region fragments")

    def fork(self, b):
        self.branches += 1
        if self.branches > MAX_BRANCHES:
            raise Budget("too many branches")
        x, y = b.copy(), b.copy()
        x.unc = y.unc = True
        return x, y

    # left-hand sides
    def field(self, left, b, rule):
        """What a match's left side is for this branch:
        ("sym", dim, kind) | ("val", kind, value) | ("never",) | ("unknown",)"""
        if not isinstance(left, dict) or len(left) != 1:
            return ("unknown",)
        k, v = next(iter(left.items()))
        if k == "meta" and isinstance(v, dict):
            key = v.get("key")
            if key == "iifname":
                return ("val", "iface", b.iif)
            if key == "nfproto":
                return ("val", ("name", "nfproto"), "ipv4" if b.fam == 4 else "ipv6")
            if key == "l4proto":
                return ("val", ("name", "l4proto"), b.l4)
            if key == "protocol":
                return ("val", ("name", "protocol"), "ip" if b.fam == 4 else "ip6")
            if key == "pkttype":
                return ("val", ("name", "pkttype"), "unicast")
            if key == "mark":
                return ("val", "num", b.mark) if b.mark is not None else ("unknown",)
            return ("unknown",)
        if k == "payload" and isinstance(v, dict):
            proto, fld = v.get("protocol"), v.get("field")
            if proto in ("ip", "ip6"):
                if (proto == "ip") != (b.fam == 4):
                    return ("never",)
                if fld == "saddr":
                    return ("sym", "saddr", b.fam)
                if fld == "daddr":
                    return ("val", b.fam, b.daddr)
                if fld in ("protocol", "nexthdr"):
                    return ("val", ("name", "l4proto"), b.l4)
                return ("unknown",)
            if proto in ("tcp", "udp", "th"):
                if proto != "th" and proto != b.l4:
                    return ("never",)
                if fld == "dport":
                    return ("val", "port", b.dport)
                if fld == "sport":
                    return ("sym", "sport", "port")
                return ("unknown",)
            if proto == "ether":
                if fld == "saddr":
                    return ("sym", "mac", "mac")
                return ("unknown",)
            if proto in ("icmp", "icmpv6", "sctp", "dccp", "udplite", "igmp", "esp", "ah",
                         "comp", "gre"):
                return ("never",)
            return ("unknown",)
        if k == "ct" and isinstance(v, dict):
            key = v.get("key")
            if b.pre_ct:
                return ("unknown",)
            if key == "state":
                return ("val", "flags", {"new"})
            if key == "status":
                return ("val", "flags", {"dnat"} if b.dnat else set())
            if key == "direction":
                return ("val", ("name", "direction"), "original")
            if key == "proto-dst" and v.get("dir") in (None, "original"):
                return ("val", "port", b.odport)
            return ("unknown",)
        if k == "fib" and isinstance(v, dict):
            res, flags = v.get("result"), v.get("flags")
            if not isinstance(flags, list):
                return ("unknown",)
            if res == "type" and "daddr" in flags and "saddr" not in flags:
                local = self.host.is_local(b.fam, b.daddr)
                if "iif" in flags and local and not (b.fam == 4 and is_loop4(b.daddr)):
                    local = any(f == b.fam and a == b.daddr and i == b.iif
                                for f, a, i, _s in self.host.addrs)
                return ("val", ("name", "fibtype"), "local" if local else "unicast")
            if res in ("oif", "oifname") and "saddr" in flags:
                return ("val", "fiboif", True)
            return ("unknown",)
        return ("unknown",)

    # right-hand sides
    def set_elems(self, ref, rule):
        s = self.rs.sets.get((rule.family, rule.table, ref[1:]))
        if s is None or s.get("elem") is None:
            return None
        return s["elem"]

    def rhs_list(self, rhs, rule):
        """The right side as a list of elements, or None."""
        if isinstance(rhs, str) and rhs.startswith("@"):
            return self.set_elems(rhs, rule)
        if isinstance(rhs, dict) and "set" in rhs:
            s = rhs["set"]
            if isinstance(s, list):
                return s
            if isinstance(s, (str, int)) and not isinstance(s, bool):
                return [s]
            return None
        return [rhs]

    def rhs_is(self, rhs, kind, rule):
        """(IS, all_single) for a numeric right side, or None."""
        elems = self.rhs_list(rhs, rule)
        if elems is None:
            return None
        pairs, single = [], True
        for e in elems:
            iv = elem_interval(e, kind)
            if iv is None:
                return None
            pairs.append((iv[0], iv[1]))
            single = single and iv[2]
        return IS.of(pairs), single

    def test_val(self, kind, value, rhs, op, rule):
        """True/False/None for a concrete value against the right side."""
        if kind == "fiboif":
            if isinstance(rhs, bool):
                res = rhs is True
            elif rhs in (0, "", "missing"):
                res = False
            elif rhs == "exists":
                res = True
            else:
                return None
            return res if op in ("==", "in") else (not res if op == "!=" else None)
        if kind in (4, 6, "port", "num"):
            if op in ("<", ">", "<=", ">="):
                n = num(rhs)
                if n is None or value is None:
                    return None
                return {"<": value < n, ">": value > n, "<=": value <= n, ">=": value >= n}[op]
            got = self.rhs_is(rhs, kind, rule)
            if got is None or value is None:
                return None
            res = got[0].has(value)
        elif kind == "iface":
            elems = self.rhs_list(rhs, rule)
            if elems is None:
                return None
            res = False
            for e in elems:
                m = iface_match(e, value)
                if m is None:
                    return None
                res = res or m
        elif kind == "flags":
            elems = self.rhs_list(rhs, rule)
            if elems is None or not all(isinstance(e, str) for e in elems):
                return None
            res = bool(value & set(elems))
        elif isinstance(kind, tuple) and kind[0] == "name":
            elems = self.rhs_list(rhs, rule)
            if elems is None:
                return None
            names = [norm_name(e, kind[1]) for e in elems]
            if any(n is None for n in names):
                return None
            res = norm_name(value, kind[1]) in names
        else:
            return None
        if op in ("==", "in"):
            return res
        if op == "!=":
            return not res
        return None

    def split(self, b, dim, s_and_single, op):
        """(matched, unmatched) branches for a symbolic match; None if unknown."""
        if op not in ("==", "in", "!="):
            return None
        s, single = s_and_single
        cur = getattr(b, dim)
        inter, diff = cur.inter(s), cur.sub(s)
        bi = bd = None
        if not inter.empty():
            bi = b.copy()
            setattr(bi, dim, inter)
            if single and dim == "saddr":
                bi.src_dev = True
            if dim == "mac":
                bi.mac_dev = True
            self.frag()
        if not diff.empty():
            bd = b.copy()
            setattr(bd, dim, diff)
            self.frag()
        return (bi, bd) if op != "!=" else (bd, bi)

    def match(self, m, b, rule):
        """[(branch, matched)] for one match expression."""
        if not isinstance(m, dict):
            return self.unknown_split(b)
        op, left, rhs = m.get("op", "=="), m.get("left"), m.get("right")
        if isinstance(left, dict) and "concat" in left:
            return self.match_concat(left["concat"], rhs, op, b, rule)
        f = self.field(left, b, rule)
        if f[0] == "never":
            return [(b, False)]
        if f[0] == "unknown":
            return self.unknown_split(b)
        if f[0] == "val":
            t = self.test_val(f[1], f[2], rhs, op, rule)
            if t is None:
                return self.unknown_split(b)
            return [(b, t)]
        s = self.rhs_is(rhs, f[2], rule)
        parts = self.split(b, f[1], s, op) if s is not None else None
        if parts is None:
            return self.unknown_split(b)
        out = []
        if parts[0] is not None:
            out.append((parts[0], True))
        if parts[1] is not None:
            out.append((parts[1], False))
        return out

    def match_concat(self, comps, rhs, op, b, rule):
        """Concatenation lookups (saddr . iifname, saddr . th dport, ...): at
        most one symbolic part; the concrete parts filter the elements."""
        if not isinstance(comps, list) or op not in ("==", "in", "!="):
            return self.unknown_split(b)
        fields = [self.field(c, b, rule) for c in comps]
        if any(f[0] == "unknown" for f in fields):
            return self.unknown_split(b)
        if any(f[0] == "never" for f in fields):
            return [(b, False)]
        syms = [i for i, f in enumerate(fields) if f[0] == "sym"]
        if len(syms) > 1:
            return self.unknown_split(b)
        elems = self.rhs_list(rhs, rule)
        if elems is None:
            return self.unknown_split(b)
        pairs, single, hit = [], True, False
        for e in elems:
            if isinstance(e, dict) and "elem" in e and isinstance(e["elem"], dict):
                e = e["elem"].get("val")
            parts = e.get("concat") if isinstance(e, dict) else None
            if not isinstance(parts, list) or len(parts) != len(fields):
                return self.unknown_split(b)
            ok, sym_iv = True, None
            for f, p in zip(fields, parts):
                if f[0] == "sym":
                    sym_iv = elem_interval(p, f[2])
                    if sym_iv is None:
                        return self.unknown_split(b)
                    continue
                t = self.test_val(f[1], f[2], {"set": [p]}, "==", rule)
                if t is None:
                    return self.unknown_split(b)
                ok = ok and t
            if not ok:
                continue
            hit = True
            if sym_iv is not None:
                pairs.append((sym_iv[0], sym_iv[1]))
                single = single and sym_iv[2]
        if not syms:
            res = hit if op != "!=" else not hit
            return [(b, res)]
        dim = fields[syms[0]][1]
        parts = self.split(b, dim, (IS.of(pairs), single), op)
        out = []
        if parts[0] is not None:
            out.append((parts[0], True))
        if parts[1] is not None:
            out.append((parts[1], False))
        return out

    def unknown_split(self, b):
        x, y = self.fork(b)
        return [(x, True), (y, False)]

    # statements
    def nat(self, kind, v, b):
        """Apply dnat/redirect to b; returns the new branch (accepted in its
        chain), or None if the target cannot be read."""
        nb = b.copy()
        if kind == "redirect":
            a = self.host.first_addr(b.fam, b.iif)
            if a is None:
                return None
            nb.daddr = a
            port = v.get("port") if isinstance(v, dict) else None
        else:
            if not isinstance(v, dict):
                return None
            fam = v.get("family")
            if fam is not None and fam != ("ip" if b.fam == 4 else "ip6"):
                # nft_nat_inet_eval skips a nat of the other family; the
                # rule goes on as if the statement were not there.
                return "skip"
            if "addr" in v:
                a = ip_int(v.get("addr"), b.fam)
                if a is None:
                    return None
                nb.daddr = a
            port = v.get("port")
        if port is not None:
            p = num(port)
            if p is None and isinstance(port, dict) and "range" in port:
                r = port["range"]
                if isinstance(r, list) and len(r) == 2 and num(r[0]) is not None and num(r[0]) == num(r[1]):
                    p = num(r[0])
            if p is None or not 0 < p < 65536:
                return None
            nb.dport = p
        nb.dnat = True
        nb.nat_done = True
        return nb

    def eval_rule(self, rule, b):
        """(fall-through branches, [(branch, action, rule)])."""
        cont, out = [], []
        if rule.bad:
            x, y = self.fork(b)
            return [y], [(x, "unknown", rule)]
        live = [(b, False)]
        for e in rule.expr:
            if not live:
                break
            k, v = next(iter(e.items()))
            if k == "match":
                nl = []
                for lb, lim in live:
                    for pb, m in self.match(v, lb, rule):
                        (nl.append((pb, lim)) if m else cont.append(pb))
                live = nl
            elif k in NOOP_STMTS:
                continue
            elif k == "limit":
                nl = []
                for lb, _lim in live:
                    self.branches += 1
                    if self.branches > MAX_BRANCHES:
                        raise Budget("too many branches")
                    nl.append((lb.copy(), True))
                    cont.append(lb)
                live = nl
            elif k in ("accept", "drop", "queue", "continue", "return"):
                for lb, lim in live:
                    if k == "accept" and lim:
                        lb = lb.copy()
                        lb.rl = True
                    out.append((lb, "unknown" if k == "queue" else k, rule))
                live = []
            elif k == "reject":
                out.extend((lb, "reject", rule) for lb, _l in live)
                live = []
            elif k in ("jump", "goto"):
                tgt = v.get("target") if isinstance(v, dict) else None
                for lb, _l in live:
                    out.append((lb, (k, tgt) if isinstance(tgt, str) else "unknown", rule))
                live = []
            elif k in ("dnat", "redirect"):
                skipped = []
                for lb, lim in live:
                    nb = self.nat(k, v, lb)
                    if isinstance(nb, str):
                        skipped.append((lb, lim))
                    elif nb is None:
                        x, y = self.fork(lb)
                        out.append((x, "unknown", rule))
                        cont.append(y)
                    else:
                        out.append((nb, "accept", rule))
                live = skipped
            elif k in ("snat", "masquerade"):
                out.extend((lb, "accept", rule) for lb, _l in live)
                live = []
            elif k == "mangle" and isinstance(v, dict) and v.get("key") == {"meta": {"key": "mark"}}:
                n = num(v.get("value"))
                nl = []
                for lb, lim in live:
                    lb = lb.copy()
                    lb.mark = n
                    nl.append((lb, lim))
                live = nl
            elif k == "vmap":
                out_l, cont_l = self.vmap(v, live, rule)
                out.extend(out_l)
                cont.extend(cont_l)
                live = []
            else:
                # xt, queue-like targets, socket, osf, set updates, notrack,
                # anything new: the outcome on this branch is unknown, and
                # what follows is only "maybe".
                nl = []
                for lb, lim in live:
                    x, y = self.fork(lb)
                    if not (k == "xt" and isinstance(v, dict) and v.get("type") == "match"):
                        out.append((x, "unknown", rule))
                    else:
                        cont.append(x)
                    nl.append((y, lim))
                live = nl
        cont.extend(lb for lb, _l in live)
        return cont, out

    def vmap(self, v, live, rule):
        """A verdict map: split by key, each part takes its verdict."""
        out, cont = [], []
        key = v.get("key") if isinstance(v, dict) else None
        data = v.get("data") if isinstance(v, dict) else None
        elems = None
        if isinstance(data, str) and data.startswith("@"):
            elems = self.set_elems(data, rule)
        elif isinstance(data, dict) and isinstance(data.get("set"), list):
            elems = data["set"]
        pairs = []
        for e in elems or []:
            if not isinstance(e, list) or len(e) != 2 or not isinstance(e[1], dict) or len(e[1]) != 1:
                elems = None
                break
            pairs.append(e)
        for lb, _l in live:
            if elems is None:
                x, y = self.fork(lb)
                out.append((x, "unknown", rule))
                cont.append(y)
                continue
            rest = [lb]
            for kv, verdict in pairs:
                nr = []
                for rb in rest:
                    for pb, m in self.match({"op": "==", "left": key, "right": {"set": [kv]}}, rb, rule):
                        if not m:
                            nr.append(pb)
                            continue
                        vk, vv = next(iter(verdict.items()))
                        if vk in ("jump", "goto"):
                            tgt = vv.get("target") if isinstance(vv, dict) else None
                            out.append((pb, (vk, tgt) if isinstance(tgt, str) else "unknown", rule))
                        elif vk in ("accept", "drop", "continue", "return"):
                            out.append((pb, vk, rule))
                        else:
                            out.append((pb, "unknown", rule))
                rest = nr
            cont.extend(rest)
        return out, cont

    def eval_chain(self, family, table, name, branches, depth):
        """(leaves [(branch, verdict, rule)], returned branches)."""
        if depth > MAX_DEPTH:
            return [(self.fork(b)[0], "unknown", None) for b in branches], []
        c = self.rs.chains.get((family, table, name))
        if c is None:
            return [(self.fork(b)[0], "unknown", None) for b in branches], []
        leaves, returned, cur = [], [], list(branches)
        for rule in c.rules:
            if not cur:
                break
            self.tick()
            nxt = []
            for b in cur:
                cont, out = self.eval_rule(rule, b)
                nxt.extend(cont)
                for ob, act, r in out:
                    if act in TERMINAL:
                        leaves.append((ob, act, r))
                    elif act == "continue":
                        nxt.append(ob)
                    elif act == "return":
                        returned.append(ob)
                    else:
                        lv, rt = self.eval_chain(family, table, act[1], [ob], depth + 1)
                        leaves.extend(lv)
                        (nxt if act[0] == "jump" else returned).extend(rt)
            cur = nxt
        returned.extend(cur)
        return leaves, returned

    def run_base(self, c, branches):
        """(continuing branches, finished [(branch, outcome)]) for one base chain."""
        go, fin = [], []
        leaves, returned = self.eval_chain(c.family, c.table, c.name, branches, 0)
        for b, act, r in leaves:
            if act == "accept":
                b = b.copy()
                b.trail = b.trail + ((r.ref() if r else (c.family, c.table, c.name, None)),)
                go.append(b)
            elif act in ("drop", "reject"):
                b = b.copy()
                b.why = r.ref() if r else None
                fin.append((b, "deny"))
            else:
                b = b.copy()
                b.why = r.ref() if r else None
                fin.append((b, "unknown"))
        for b in returned:
            if c.policy == "accept":
                go.append(b)
            else:
                b = b.copy()
                b.why = (c.family, c.table, c.name, "policy")
                fin.append((b, "deny"))
        return go, fin

    def pipeline(self, start):
        """Every (branch, outcome) for a new packet: accept|deny|unknown|away."""
        fin, active = [], [start]
        fam_ok = ("inet", "ip") if start.fam == 4 else ("inet", "ip6")
        for c in self.pre:
            if not active:
                break
            if c.family not in fam_ok:
                continue
            todo, skip = [], []
            for b in active:
                (skip if (c.type == "nat" and b.nat_done) else todo).append(b)
            if not todo:
                continue
            for b in todo:
                b.pre_ct = c.prio <= CONNTRACK_PRIO
            go, f = self.run_base(c, todo)
            for b in go:
                b.pre_ct = False
            fin.extend(f)
            active = skip + go
        # Routing: local delivery or not, and 127/8 from the wire.
        routed = []
        for b in active:
            if not self.host.is_local(b.fam, b.daddr):
                fin.append((b, "away"))
                continue
            if b.fam == 4 and is_loop4(b.daddr):
                rln = self.host.route_localnet(b.iif)
                if rln is False:
                    fin.append((b, "deny"))
                    continue
                if rln is None:
                    b = self.fork(b)[0]
            if b.fam == 6 and b.daddr == 1:
                fin.append((b, "deny"))
                continue
            routed.append(b)
        active = routed
        for c in self.inp:
            if not active:
                break
            if c.family not in fam_ok:
                continue
            go, f = self.run_base(c, active)
            fin.extend(f)
            active = go
        fin.extend((b, "accept") for b in active)
        return fin

    # one concrete packet (tests and the harness)
    def packet(self, fam, iif, saddr, daddr, l4, dport, sport=None, mac=None):
        """[(outcome, final daddr, final dport, certain)] for one packet."""
        self.reset()
        s = ip_int(saddr, fam)
        d = ip_int(daddr, fam)
        b = new_branch(fam, iif, d, l4, dport, IS([(s, s)]),
                       IS([(sport, sport)]) if sport is not None else None,
                       IS([(mac_int(mac), mac_int(mac))]) if mac else None)
        return [(o, x.daddr, x.dport, not x.unc) for x, o in self.pipeline(b)]


# --- listeners ---------------------------------------------------------------

class Listener(object):
    __slots__ = ("id", "proto", "addr", "port", "fams", "bind", "scope")


SPEC_RE = re.compile(r"^([0-9]{1,9}):(tcp|udp):([0-9A-Fa-f.:*a-z]+(%[A-Za-z0-9_.@-]{1,15})?):([0-9]{1,5})$")


def parse_listeners(spec):
    if len(spec) > MAX_SPEC:
        raise ValueError("--listeners is longer than %d bytes" % MAX_SPEC)
    out = []
    for item in [x for x in spec.split(",") if x]:
        m = SPEC_RE.match(item)
        if not m:
            raise ValueError("bad listener %r" % item[:80])
        port = int(m.group(5))
        if not 0 < port < 65536:
            raise ValueError("bad port in %r" % item[:80])
        L = Listener()
        L.id, L.proto, L.addr, L.port = m.group(1), m.group(2), m.group(3), port
        addr, _sep, scope = L.addr.partition("%")
        L.scope = scope or None
        if addr == "*":
            L.fams, L.bind = (4, 6), None
        elif addr == "0.0.0.0":
            L.fams, L.bind = (4,), None
        elif addr == "::":
            L.fams, L.bind = (6,), None
        else:
            try:
                a = ipaddress.ip_address(addr)
            except ValueError:
                raise ValueError("bad address in %r" % item[:80])
            if a.version == 6 and a.ipv4_mapped is not None:
                a = a.ipv4_mapped
            L.fams, L.bind = (a.version,), int(a)
        out.append(L)
        if len(out) > MAX_LISTENERS:
            raise ValueError("more than %d listeners" % MAX_LISTENERS)
    return out


def dnat_sources(ev, port, l4):
    """Original destination ports that a dnat/redirect turns into port, and
    whether some nat target could not be read."""
    srcs, unsure = set(), False
    for c in ev.rs.chains.values():
        for r in c.rules:
            nat = [e for e in r.expr if "dnat" in e or "redirect" in e]
            if not nat:
                continue
            v = next(iter(nat[0].values()))
            p = v.get("port") if isinstance(v, dict) else None
            if p is None:
                continue
            p = num(p)
            if p is None:
                unsure = True
                continue
            if p != port:
                continue
            for e in r.expr:
                m = e.get("match")
                if not isinstance(m, dict) or m.get("op", "==") not in ("==", "in"):
                    continue
                left = m.get("left")
                pl = left.get("payload") if isinstance(left, dict) else None
                if not isinstance(pl, dict) or pl.get("field") != "dport" \
                        or pl.get("protocol") not in ("th", l4):
                    continue
                got = ev.rhs_is(m.get("right"), "port", r)
                if got is None:
                    unsure = True
                    continue
                for lo, hi in got[0].iv[:64]:
                    srcs.add(lo)
                    if hi != lo:
                        unsure = True
    srcs.discard(port)
    return sorted(srcs)[:64], unsure


def candidates(host, L, fam, iif):
    """Destination addresses a packet for listener L can carry on iif."""
    out = []
    if L.scope and L.scope != iif:
        return out
    if L.bind is not None:
        n = L.bind
        if fam == 6 and n == 1:
            return out
        if fam == 4 and is_loop4(n):
            return [n] if host.route_localnet(iif) is not False else []
        if not host.is_local(fam, n):
            return out
        if fam == 6 and is_ll6(n) and not any(f == 6 and a == n and i == iif for f, a, i, _s in host.addrs):
            return out
        return [n]
    seen = set()
    for f, a, i, _s in host.addrs:
        if f != fam or a in seen or is_mc(fam, a):
            continue
        if fam == 6 and (a == 1 or (is_ll6(a) and i != iif)):
            continue
        if fam == 4 and is_loop4(a):
            if host.route_localnet(iif) is False:
                continue
        seen.add(a)
        out.append(a)
    return out


def iv_text(s, fam, limit=16):
    parts = []
    for lo, hi in s.iv[:limit]:
        if fam in (4, 6):
            cls = ipaddress.IPv4Address if fam == 4 else ipaddress.IPv6Address
            for net in ipaddress.summarize_address_range(cls(lo), cls(hi)):
                parts.append(str(net))
        elif fam == "mac":
            parts.append(mac_str(lo) if lo == hi else "%s-%s" % (mac_str(lo), mac_str(hi)))
        else:
            parts.append(str(lo) if lo == hi else "%d-%d" % (lo, hi))
    if len(s.iv) > limit or len(parts) > 4 * limit:
        parts = parts[:4 * limit] + ["..."]
    return ",".join(parts)


def evaluate_listener(ev, L, lan):
    """{"verdict", "ratelimited", "reason", "ways"} for one listener."""
    ev.reset()
    ways, maybe, reasons = [], False, []
    srcs, nat_unsure = dnat_sources(ev, L.port, L.proto)
    if nat_unsure:
        maybe = True
        reasons.append("a forwarded port could not be read")
    for fam in L.fams:
        for iif in lan:
            for d in candidates(ev.host, L, fam, iif):
                for odp in [L.port] + srcs:
                    start = new_branch(fam, iif, d, L.proto, odp)
                    for b, outcome in ev.pipeline(start):
                        if outcome == "unknown":
                            maybe = True
                            continue
                        if outcome != "accept" or b.dport != L.port:
                            continue
                        if L.bind is not None and b.daddr != L.bind:
                            continue
                        ways.append(b)
                        if b.unc:
                            maybe = True
    certain = [b for b in ways if not b.unc]
    wide = [b for b in certain if (b.dnat and b.odport != L.port) or not (b.src_dev or b.mac_dev)]
    if wide:
        verdict = "open"
    elif maybe:
        verdict = "unknown"
    elif certain:
        verdict = "limited"
    else:
        verdict = "closed"
    rl = bool(certain) and all(b.rl for b in certain)
    return {"verdict": verdict, "ratelimited": rl, "reason": "; ".join(reasons), "ways": ways}


def way_json(b):
    return {"family": "ipv%d" % b.fam, "iif": b.iif, "daddr": ip_str(b.daddr, b.fam),
            "saddr": iv_text(b.saddr, b.fam), "sport": iv_text(b.sport, "port"),
            "mac": iv_text(b.mac, "mac"), "dnat_from": b.odport if b.dnat else None,
            "certain": not b.unc, "ratelimited": b.rl,
            "single": bool(b.src_dev or b.mac_dev),
            "rules": [list(t) for t in b.trail]}


def report(rs, host, listeners, lan, clock=time.monotonic, deadline=None):
    """[(listener, result)] with result as evaluate_listener; never raises."""
    out = []
    ev = None
    try:
        ev = Evaluator(rs, host, clock=clock, deadline=deadline)
    except Exception as e:  # never raise out of report
        reason = "internal error: %s" % type(e).__name__
        return [(L, {"verdict": "unknown", "ratelimited": False, "reason": reason, "ways": []})
                for L in listeners]
    for L in listeners:
        try:
            res = evaluate_listener(ev, L, lan)
        except Budget as e:
            res = {"verdict": "unknown", "ratelimited": False, "reason": str(e), "ways": []}
        except RecursionError:
            res = {"verdict": "unknown", "ratelimited": False, "reason": "too deep", "ways": []}
        except Exception as e:  # never raise out of report
            res = {"verdict": "unknown", "ratelimited": False,
                   "reason": "internal error: %s" % type(e).__name__, "ways": []}
        if rs.unsure and res["verdict"] in ("closed", "limited"):
            res = dict(res, verdict="unknown", reason=rs.unsure[0])
        out.append((L, res))
    return out


# --- input and output --------------------------------------------------------

def read_capped(path, cap=MAX_INPUT):
    """Bytes of a file (gunzipped when it is gzip), at most cap; BadInput past it."""
    with open(path, "rb") as f:
        data = f.read(cap + 1)
    if len(data) > cap:
        raise BadInput("%s is larger than %d bytes" % ("input", cap))
    if data[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
                data = g.read(cap + 1)
        except (OSError, EOFError) as e:
            raise BadInput("bad gzip data: %s" % type(e).__name__)
        if len(data) > cap:
            raise BadInput("input is larger than %d bytes" % cap)
    return data


def parse_json_bytes(data):
    if len(data) > MAX_INPUT:
        raise BadInput("input is larger than %d bytes" % MAX_INPUT)
    try:
        return json.loads(data)
    except (ValueError, RecursionError) as e:
        raise BadInput("bad JSON: %s" % type(e).__name__)


def clean(s):
    """A TSV field: tab, CR, LF and anything outside printable ASCII become ?."""
    s = "".join(ch if (" " <= ch <= "~") else "?" for ch in str(s))
    return s[:FIELD_MAX]


def read_route_localnet(lan):
    out = {}
    for ifn in ["all"] + list(lan):
        try:
            with open("/proc/sys/net/ipv4/conf/%s/route_localnet" % ifn, "rb") as f:
                out[ifn + ".route_localnet"] = f.read(8).decode("ascii", "replace").strip()
        except OSError:
            pass
    return out


IFACE_RE = re.compile(r"^[A-Za-z0-9_.@:+-]{1,15}$")


def cmd_report(args):
    fmt = args.get("format", "tsv")
    notes, engine, reason = [], "nft", ""
    lan = [x for x in (args.get("lan") or "").split(",") if x]
    bad_if = [x for x in lan if not IFACE_RE.match(x)]
    lan = [x for x in lan if IFACE_RE.match(x)]
    if bad_if:
        notes.append("ignored %d LAN interface name(s) with odd characters" % len(bad_if))
    try:
        listeners = parse_listeners(args.get("listeners") or "")
    except ValueError as e:
        sys.stderr.write("fwreach: %s\n" % e)
        return 2
    rs = host = None
    try:
        mask = parse_mask(args.get("mask") or "")
    except ValueError as e:
        sys.stderr.write("fwreach: %s\n" % e)
        return 2
    try:
        if not args.get("ruleset-file"):
            raise BadInput("live collection is not available in this version")
        rs = load_ruleset(parse_json_bytes(read_capped(args["ruleset-file"])), mask)
        if not args.get("host-file"):
            raise BadInput("no host addresses")
        sysctl = None
        if args.get("sysctl-file"):
            sysctl = parse_json_bytes(read_capped(args["sysctl-file"], 1024 * 1024))
        else:
            sysctl = read_route_localnet(lan)
        host = Host.from_json(parse_json_bytes(read_capped(args["host-file"])), sysctl)
    except (BadInput, OSError) as e:
        engine, reason = "unavailable", str(e) if isinstance(e, BadInput) else "cannot read input"
    except Exception as e:  # never raise out of report
        engine, reason = "unavailable", "internal error: %s" % type(e).__name__
    if engine == "nft":
        results = report(rs, host, listeners, lan)
        notes.extend(rs.notes)
        reason = "; ".join(rs.unsure[:3])
    else:
        results = [(L, {"verdict": "unknown", "ratelimited": False, "reason": reason, "ways": []})
                   for L in listeners]
    if fmt == "json":
        doc = {"engine": {"state": engine, "reason": reason},
               "listeners": [{"id": L.id, "proto": L.proto, "addr": L.addr, "port": L.port,
                              "verdict": r["verdict"], "ratelimited": r["ratelimited"],
                              "reason": r["reason"], "ways": [way_json(b) for b in r["ways"][:256]]}
                             for L, r in results],
               "notes": notes}
        sys.stdout.write(json.dumps(doc, indent=1, sort_keys=True) + "\n")
        return 0
    lines = ["\t".join(["S", "engine", engine, clean(reason)])]
    for L, r in results:
        lines.append("\t".join(["L", L.id, r["verdict"], "1" if r["ratelimited"] else "0"]))
    for n in notes:
        lines.append("\t".join(["N", clean(n)]))
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


OPTS = {"listeners", "lan", "format", "ruleset-file", "host-file", "sysctl-file", "fwstate-file", "mask"}


def parse_args(argv):
    args, i = {}, 0
    while i < len(argv):
        a = argv[i]
        if not a.startswith("--") or a[2:] not in OPTS or i + 1 >= len(argv):
            raise ValueError("bad argument %r" % a[:40])
        args[a[2:]] = argv[i + 1]
        i += 2
    if args.get("format", "tsv") not in ("tsv", "json"):
        raise ValueError("--format must be tsv or json")
    if "listeners" not in args or "lan" not in args:
        raise ValueError("--listeners and --lan are required")
    return args


def _alarm(_sig, _frm):
    raise Budget("time budget")


def main(argv):
    if len(argv) < 2 or argv[1] not in ("report", "verify", "gate", "bindings"):
        sys.stderr.write(__doc__)
        return 2
    if argv[1] != "report":
        sys.stderr.write("fwreach: mode %s is not available in this version\n" % argv[1])
        return 2
    try:
        args = parse_args(argv[2:])
    except ValueError as e:
        sys.stderr.write("fwreach: %s\n" % e)
        return 2
    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, _alarm)
        signal.alarm(int(TIME_BUDGET) + 5)
    try:
        return cmd_report(args)
    except Budget:
        sys.stdout.write("S\tengine\tunavailable\ttime budget\n")
        return 0
    finally:
        if hasattr(signal, "SIGALRM"):
            signal.alarm(0)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
