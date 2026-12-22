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
script's folder off sys.path). Without --ruleset-file it collects live,
read-only: ``nft -j list ruleset``, ``ip -j addr show`` and firewalld's
D-Bus API through ``busctl --system --json=short --auto-start=no``, each
found on PATH, run without a shell, with a reduced environment, a timeout
and a cap on its output. With --ruleset-file it reads only the files named
(tests and the harness; the tool never passes them).

    fwreach.py report --listeners SPEC --lan IFACES [--format tsv|json]
                      [--ruleset-file F] [--host-file F] [--sysctl-file F]
                      [--proc-root DIR]
                      [--fwstate-file F] [--mask T:C:H,...]
                      [--zone ZONE --drop ENTRIES]

  SPEC    ID:proto:addr:port,... (ID digits, proto tcp|udp, addr a literal
          address with an optional %scope, an IPv6 one may be bracketed
          as "[::]:22", "*", "0.0.0.0" or "::"; a bad item makes only that
          listener "unknown", with an N note)
  IFACES  the LAN interfaces, comma-separated (none left after "lo" and odd
          names are dropped: every listener is "unknown")
  F       a file; gzip-compressed files are read too
  --mask  evaluate as if these rules were absent: TABLE:CHAIN:HANDLE, where
          TABLE is "family/name" or just "name"
  --fwstate-file  firewalld's state as tests/fw/dumpstate.py writes it
  --proc-root  read route_localnet under DIR/proc (the tool passes its
          test-only AUDIT_ROOT file-read prefix; never set on a real PC)
  --drop  evaluate as if ZONE had not these entries (their rules left out):
          ENTRIES is "port:P[-Q]/PROTO,protocol:NAME,service:NAME,..."; when
          they cannot be mapped to their rules, the JSON's "drop" says why
          (and the TSV an N line), and nothing is left out

The bsc-block fix (plan section 2; checks/network.sh writes the script):

    fwreach.py gate create|use [--policy bsc-block]
    fwreach.py verify --listeners SPEC --lan IFACES --closed P/PROTO,...
                      --before FILE [--known-dnat P/PROTO<FROMPORT,...]
                      [--policy bsc-block]
    fwreach.py bindings save|restore FILE

Narrowing a zone in place, and removing unused port entries (plan 2.7, 2.8):

    fwreach.py gate narrow --zone ZONE [--remove ENTRIES] [--add ENTRIES]
    fwreach.py verify --listeners SPEC --lan IFACES --before FILE --zone ZONE
                      [--removed ENTRIES] [--added ENTRIES] [--closed P/PROTO,...]

  gate narrow   as gate (firewalld 2.0+ on nftables), and ZONE is in the
            running firewall and the saved settings, not target ACCEPT, has
            every entry to remove and none to add (nor a port entry sharing
            ports with one that stays), in both; the entries to remove can
            be mapped to their rules
  verify --zone   FILE is "report --zone ZONE --drop REMOVED" from before
            the change: every listener is as it says, except those on a
            port an added entry opens (only not unknown); --closed ports
            have no way in; the entries are out of (added ones in) ZONE in
            both; exit 6 when not

  gate      may the fix go ahead? firewalld 2.0 or later is running on
            nftables with its table loaded; for create, no saved bsc-block
            and the running firewall equals the saved settings (bound
            interfaces and sources aside); for use, bsc-block is as this
            tool writes it, the same in both. Prints "ok MODE" (exit 0) or
            "refused WHY" (exit 1); N lines are notes.
  verify    after the change, against "report --format json" from before
            it: exit 0 ok; 3 a closed port still has a way in (other than a
            known forwarded port or a device that was kept); 4 another
            listener changed or a kept device lost its access; 5 something
            could not be told; 6 the policy differs between the running
            firewall and the saved settings, or is not as this tool writes it.
  bindings  save writes the interfaces and sources bound now to FILE;
            restore binds again, with firewall-cmd, those a reload dropped
            (the only mode that changes anything). Exit 1 when any is left.

TSV output, one record per line, tab-separated, every field cleaned (tab,
CR, LF and anything outside printable ASCII become "?", 300 characters at
most; zone and policy names other than ^[A-Za-z0-9_-]+$ are "?"-masked):

  S  engine     nft|unavailable  <reason>
  S  firewalld  running|stopped|unread  <version>  <backend>  <default-zone>
  Z  <zone>  <flags>  <target>  <ifaces>  <sources>  <single:0|1>
     <wide-entries>  <wide-rich>  <services>  <ports>  <protocols>
  E  <zone>  <port entry>  stale|manual  <why>
  D  <what differs between runtime and saved settings>
  L  <id>  open|limited|closed|unknown  <ratelimited:0|1>
  W  <id>  zone|policy|table|dnat|target|forward|unknown  <name>  <iface>
     <ipv4|ipv6>  <sources>  <what>
  K  <id>  <rich rule that keeps a single device's access>
  G  <id>  <a device that loses access when the port is blocked>
  U  <id>|zone:<zone>  outside|unsure  <table>  <chain>  <handle>  <rule>
  N  <note>

  Z    the default zone and every active zone. flags: default, active,
       unread, partly (some of its rules or services could not be read; what
       it is known to open is listed), restclosed (its target is ACCEPT,
       but a rule of its own rejects every port its entries do not
       name), oddname, toolong (a list field past 512 entries or 32 KiB;
       the zone is then unread too, and its list fields are never cut
       otherwise). single: bound only to sources that are each one
       device (a /24 or /64 is the whole network). wide-entries: port
       entries of 1000 ports or more, spelled and ordered as 1.6 read them
       from --list-all, kept when the evaluator finds a way in through the
       zone on some port of it (one port per class of ports the ruleset
       matches alike), or cannot tell. wide-rich:
       the same for accept rich rules from everyone or a network ("all":
       every port). Lists are space-separated.
  E    a narrow tcp/udp port entry of the default or an active zone that
       nothing listens on: "stale" when the zone lets the entry's low port
       in now and nothing lets any of its ports in once its rule is left
       out (removing it closes them all); "manual" when it cannot be
       mapped to its rule, or is a range of more than 64 ports.
  D    one item each, such as "zone public: ports". Interfaces and sources
       bound at run time are not counted.
  W    each way in for the L before it: what let it in (from the chain and
       firewalld's settings; a label only, the verdict never depends on
       it), from where ("any", "any except ...", addresses, "mac ...").
       "forward" is no way in to the listener itself: packets sent to its
       own port are sent on (DNAT) to another address, name (a container
       that publishes the port, or another device), what the port there
       ("port 8096/tcp"). What happens to them after that is not
       evaluated, so L is then at best "unknown", never closed or limited
       ("open" when the listener itself is reached too, as over IPv6).
       A " (maybe)" at the end of what: not for sure.
  K    for each single device that firewalld's settings let in to the port
       (keep_plan): the accept rich rule the bsc-block
       policy needs at priority -2 to keep its access
  G    the other devices the settings name (a rule, a zone binding) that get
       in now, by address or MAC; an N line "listener ID: why" when it is
       not clear which devices should keep access (then no K or G)
  U    for an "unknown" listener (or a zone whose wide ranges were kept
       because the walk was unsure), each rule that made it so: "outside"
       (outside what this tool reads, see below) or "unsure" (it reads
       what is not known at that point). table is "FAMILY NAME", "-" for
       a part of the ruleset with none; handle "-" for none; rule is what
       it says, roughly as nft lists it, names and values shown with
       anything but letters, digits and _ . : / @ + * - as "?" (log
       prefixes and comments are never shown), 120 characters at most.
       Such an "unknown" W way is not repeated as a W record.

  open     some accepted region is wider than a single device, or the port
           is reached through a forwarded port (DNAT)
  limited  accepted only from single devices (one address or one MAC)
  closed   no branch accepts
  unknown  nothing certain wider than a single device, but some branch
           may accept (an expression it cannot evaluate, a bound hit), or
           the port is sent on to another address (W forward)

JSON output (--format json) carries the same plus, for each way in, the
region and the accepting rules (family, table, chain, handle), a label per
way ("ipv4 198.18.0.2/32 zone home service ssh") and, for what was denied,
the label of what denied it.

Bounds (each makes the listeners affected "unknown", never "closed"): 16 MiB
of input, 100 000 rules, 1 000 000 set elements, jump depth 64, 20 000
region fragments and 4 096 branches per listener, 20 s in total.

What it reads (the catch-all): the tool targets a typical gaming and
media Bazzite desktop. It reads exactly a known set of rule shapes: every
shape firewalld writes on the input path of its own table (zones,
policies, services such as ssh, mdns, ssdp, kdeconnect, steam-streaming,
Sunshine's or Jellyfin's ports, rich rules, forward ports, marks,
rpfilter), what gaming and media software adds on its own (Tailscale's
ts-input, Waydroid's iptables-nft rules, a podman/netavark port forward
for a media server container), and a few plain hand-written ones (see
classify). Anything else in a chain the walk can reach (other matches or
statements, as Docker, libvirt, Kubernetes or a hand-written table may
use: tproxy, queue, xt, socket, ct mark, a nat map, ...) is outside what it
reads, as is a match on a set that rules fill as packets arrive (a set,
map or meter statement names it, or it is flagged dynamic): a
packet that gets to such a part of a rule (past the parts before it that
rule the packet out) may meet anything there, so the listener is
"unknown" ("may be reachable"), never closed or limited, and the rule is
named in a U record (table, chain, handle, what it says). The same for an
ingress chain statement other than a match, counter, log, limit, verdict,
jump or mark, and for parts of the ruleset that cannot be read: every
listener is then at best "unknown", with the cause named.

Within what it reads, some things stay unsure on purpose, named as
"unsure" (U) or a "maybe" way: established flows are not evaluated (only
new connections); IPv4 rp_filter is not (it can only make this
over-report); the reverse-path "fib saddr ... oif missing" test is taken
as false (a real LAN device has a route back). Packets are walked as
unicast: for a UDP listener on a wildcard address a "meta pkttype" match,
and any destination match (an address, or "fib daddr type") whose result
for a multicast address, 255.255.255.255 or an interface broadcast
address (listed by ip -j, or the subnet's own for a prefix up to /30)
may differ from the unicast one, may also go the other way, never with
certainty (mDNS, SSDP, LLMNR and WS-Discovery rules, and "fib daddr type
local drop", make the port "unknown", not "closed"); "ip6 nexthdr" is
unsure (an extension header may come first); a UDP listener bound to a multicast or
broadcast address is walked with that destination, never with certainty.
Tables flagged dormant are left out (the kernel does not hook their
chains). A mark an ingress chain sets is unknown from then on (rules
reading it are "unsure"), and "ct" matches before connection tracking
(priority -200) are too. Chains are walked at the priority they run at:
every nat prerouting chain at -100 (see NAT_PRIO). Chains at the same
priority are walked in every order they may run in (hook_orders: all
combinations over both hooks, up to MAX_ORDERS); when the orders disagree
(on the verdict, or on which devices they let in), a listener is unknown
and the chains are named; so is one closed or limited in the first order
when there are more. A set's catch-all element
(nft -j: "*") is outside what this tool reads.
A dnat, redirect or tproxy that may hand packets to a listener's port has
the ports it takes walked too (when it names none it can be read from,
the rule is named), and so has any rule on prerouting with a statement
outside what this tool reads that may rewrite the packet (rewrites: an
iptables REDIRECT, a payload change, a queue; not a mere match, log or
mark). A listener is then also walked from addresses that are not this
PC's, and one bound to one address from every address of this PC (a rule
matching "ip daddr" of another address may send them to it).
"""

import gzip
import hashlib
import io
import ipaddress
import itertools
import json
import os
import re
import selectors
import shutil
import signal
import subprocess
import sys
import time

MAX_INPUT = 16 * 1024 * 1024
MAX_RULES = 100000
MAX_SET_ELEMS = 1000000
MAX_DEPTH = 64
MAX_FRAGMENTS = 20000
MAX_BRANCHES = 4096
# One run's time: collecting (COLLECT_BUDGET), the walks of the report,
# zones and unused entries (TIME_BUDGET, shared), the keepers' walks
# (KEEP_BUDGET), and output, all inside ALARM (bash gives 60): the budgets
# add up to 45 s, leaving 10 s for start-up and output. verify looks for the
# keepers twice, so in the worst case it is stopped by ALARM: the fix is then
# taken back.
TIME_BUDGET = 15.0
KEEP_BUDGET = 10.0
ALARM = 55                # whole run (collection, evaluation, output); bash gives 60
MAX_LISTENERS = 512
MAX_SPEC = 64 * 1024
FIELD_MAX = 300
# A Z record's list fields are never cut: one past these bounds marks the
# zone "unread" (and "toolong"), so no zone fix is planned from a partial
# list.
ZLIST_MAX = 512           # entries in one list field
ZLIST_CHARS = 32 * 1024   # characters in one list field

FULL = {4: (0, (1 << 32) - 1), 6: (0, (1 << 128) - 1)}
MAC_FULL = (0, (1 << 48) - 1)
PORT_FULL = (0, 65535)
L4_NAMES = {"6": "tcp", "17": "udp", "1": "icmp", "58": "ipv6-icmp", "132": "sctp",
            "33": "dccp", "136": "udplite", "icmpv6": "ipv6-icmp"}
NFPROTO = {"2": "ipv4", "10": "ipv6", "ip": "ipv4", "ip6": "ipv6"}
TERMINAL = ("accept", "drop", "reject", "queue", "unknown")
# Statements that never change the verdict or the packet fields modelled.
NOOP_STMTS = ("counter", "log", "ct helper", "ct timeout", "ct expectation", "synproxy_none")
# Parts that only ask something: the rest of the rule is for the packets that
# pass them all, whatever order they are asked in (Evaluator.ask_all). With
# them, xt matches.
ASK_STMTS = ("match", "limit", "quota", "ct count") + NOOP_STMTS
# nat chains do not hook in at their own priority: nf_nat_core registers
# one hook per hook point (NF_IP_PRI_NAT_DST -100 on prerouting,
# NF_IP_PRI_NAT_SRC 100 on input) and runs every nat chain of that hook from
# it, ordered among themselves by their own priority. dnat and redirect are
# refused by the kernel outside prerouting and output (nft_nat_validate,
# nft_redir_validate).
NAT_PRIO = -100
NAT_SRC_PRIO = 100
STALE_RANGE_MAX = 64     # an unused port range is checked port by port up to this
CONFIRM_CLASSES = 512    # a wide range is confirmed on at most this many ports
CONNTRACK_PRIO = -200    # before this, ct state is not known yet
MAX_FOREIGN = 32         # addresses not this PC's that a listener is walked from (foreign_addrs)
MAX_ORDERS = 24          # orders of same-priority chains walked, per family (4 chains tied)


class Budget(Exception):
    """A bound was hit: the listener being evaluated is unknown."""


class Alarm(BaseException):
    """The run's one-shot time budget (SIGALRM): never caught on the way,
    only where main() turns it into "time budget"."""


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
    # At most 20 digits: anything longer is no value nft prints, and int()
    # of a very long digit string raises (so would int("08", 0)).
    if isinstance(v, str) and re.match(r"^(0x[0-9a-fA-F]{1,20}|[0-9]{1,20})\Z", v):
        return int(v[2:], 16) if v.startswith("0x") else int(v, 10)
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
    __slots__ = ("family", "table", "chain", "handle", "expr", "bad", "odd", "odds")

    def __init__(self, family, table, chain, handle, expr, bad=False):
        self.family, self.table, self.chain, self.handle = family, table, chain, handle
        self.expr, self.bad = expr, bad
        # The index of its first part outside what this tool reads (see
        # classify), or None, and of all of them: set once the ruleset is
        # loaded.
        self.odd, self.odds = 0 if bad else None, ()

    def ref(self):
        return (self.family, self.table, self.chain, self.handle)


def catch_all(v, depth=0):
    """v, a match's right side or a set or map element, is or holds a bare
    "*": a set's catch-all element, as nft -j writes it (never a name, nor
    an interface wildcard, which has letters before its "*"). It matches
    when no other element does; that is not modelled."""
    if v == "*":
        return True
    if depth > 4 or not isinstance(v, dict):
        return False
    if isinstance(v.get("elem"), dict):
        return catch_all(v["elem"].get("val"), depth + 1)
    for k in ("concat", "set"):
        if isinstance(v.get(k), list):
            return any(catch_all(e, depth + 1) for e in v[k])
    return False


class Ruleset(object):
    """The parsed ruleset: chains and sets keyed by (family, table, name)."""

    def __init__(self):
        self.chains, self.sets = {}, {}
        self.nrules, self.nelems = 0, 0
        self.unsure = []          # reasons the whole ruleset is only partly known
        # What makes it so, named: [(ref, text)], ref (family, table, chain,
        # handle) with "" for what has none (a part of the document).
        self.odd_all = []
        self.ingress_mark = False # an ingress chain may set the packet mark
        self.notes = []
        self.numbers = None       # ruleset_numbers, once worked out
        # The chains reachable from a base chain on each hook (classify).
        self.on_hook = {"prerouting": set(), "input": set()}

    def chain(self, family, table, name):
        k = (family, table, name)
        if k not in self.chains:
            self.chains[k] = Chain(family, table, name)
            self.chains[k].order = len(self.chains)
        return self.chains[k]


def _s(v):
    return v if isinstance(v, str) and 0 < len(v) <= 256 else None


NOREF = ("", "", "", None)


def _unsure(rs, why, ref=NOREF, text=None):
    """The whole ruleset is only partly known, for why; named by ref (and
    text, what it is) when there is a table or chain to name."""
    rs.unsure.append(why)
    rs.odd_all.append((ref, text or why))


def _filled_sets(v, fam, tbl, out, depth=0):
    """Add to out every set of the table a set, map or meter statement in v
    changes at run time ("add @ok { ip saddr }", "update @m ...")."""
    if depth > 16:
        raise BadInput("a rule is nested too deeply")
    if isinstance(v, list):
        for x in v:
            _filled_sets(x, fam, tbl, out, depth + 1)
        return
    if not isinstance(v, dict):
        return
    for k, x in v.items():
        if k in ("set", "map") and isinstance(x, dict) and "op" in x:
            ref = x.get(k)
            if isinstance(ref, str):
                out.add((fam, tbl, ref[1:] if ref.startswith("@") else ref))
        elif k == "meter" and isinstance(x, dict) and isinstance(x.get("name"), str):
            out.add((fam, tbl, x["name"]))
        _filled_sets(x, fam, tbl, out, depth + 1)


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
    dormant = set()
    filled = set()      # sets filled at run time: not a fixed list
    for o in items:
        if not isinstance(o, dict) or len(o) != 1:
            _unsure(rs, "malformed ruleset entry")
            continue
        kind, v = next(iter(o.items()))
        if kind == "table":
            # nft -j prints one flag as a string, more as a list. The
            # kernel registers no hook for a dormant table's chains.
            fl = v.get("flags", []) if isinstance(v, dict) else None
            if isinstance(fl, str):
                fl = [fl]
            fam, name = (_s(v.get("family")), _s(v.get("name"))) if isinstance(v, dict) else (None, None)
            if not (fam and name) or not isinstance(fl, list) or not all(isinstance(x, str) for x in fl):
                _unsure(rs, "the flags of a table cannot be read",
                        (fam or "", name or "", "", None) if fam and name else NOREF,
                        "its flags cannot be read" if fam and name else None)
            elif "dormant" in fl:
                dormant.add((fam, name))
            continue
        if kind in ("metainfo", "flowtable", "counter", "quota", "ct helper",
                    "limit", "ct timeout", "ct expectation", "secmark", "synproxy"):
            continue
        if not isinstance(v, dict):
            _unsure(rs, "malformed %s" % kind)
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
                if any(catch_all(e[0] if isinstance(e, list) and e else e) for e in elems):
                    elems = None        # not read: every rule that uses it is named
            if fam and tbl and name:
                fl = v.get("flags", [])
                fl = [fl] if isinstance(fl, str) else fl
                if not isinstance(fl, list) or "dynamic" in fl:
                    filled.add((fam, tbl, name))
                rs.sets[(fam, tbl, name)] = {"type": v.get("type"), "map": v.get("map"),
                                             "elem": elems}
            continue
        if kind == "chain":
            name = _s(v.get("name"))
            if not (fam and tbl and name):
                _unsure(rs, "malformed chain")
                continue
            c = rs.chain(fam, tbl, name)
            if "hook" not in v and any(k in v for k in ("type", "prio", "policy", "dev", "devices")):
                # Looks like a base chain but its hook cannot be read: it may
                # hook prerouting or input (or ingress), so nothing is certain.
                _unsure(rs, "base chain %s %s %s cannot be read" % (fam, tbl, name),
                        (fam, tbl, name, None), "its hook cannot be read")
                continue
            if "hook" in v:
                hook, prio, typ = v.get("hook"), v.get("prio"), v.get("type")
                pol = v.get("policy", "accept")
                if not isinstance(hook, str) or not isinstance(prio, int) or isinstance(prio, bool) \
                        or pol not in ("accept", "drop") or not isinstance(typ, str):
                    if not isinstance(hook, str) \
                            or (hook in ("prerouting", "input") and fam in ("inet", "ip", "ip6", "bridge")) \
                            or (hook == "ingress" and fam in ("inet", "netdev")) \
                            or fam not in KNOWN_FAMILIES:
                        _unsure(rs, "base chain %s %s %s cannot be read" % (fam, tbl, name),
                                (fam, tbl, name, None), "its hook, priority or policy cannot be read")
                    continue
                c.base, c.hook, c.prio, c.type, c.policy = True, hook, prio, typ, pol
            continue
        if kind == "rule":
            ch = _s(v.get("chain"))
            if not (fam and tbl and ch):
                _unsure(rs, "rule without a chain")
                continue
            h = v.get("handle")
            expr = v.get("expr", [])
            bad = not isinstance(expr, list) or not all(isinstance(e, dict) and len(e) == 1 for e in expr)
            r = Rule(fam, tbl, ch, h if isinstance(h, int) and not isinstance(h, bool) else None,
                     expr if not bad else [], bad)
            # Any rule (reachable or not, masked or not) may add to a set.
            _filled_sets(expr, fam, tbl, filled)
            if (fam, tbl, ch, r.handle) in masked or (None, tbl, ch, r.handle) in masked:
                continue
            rs.chain(fam, tbl, ch).rules.append(r)
            rs.nrules += 1
            continue
        if kind in ("element", "add", "insert", "delete", "replace", "create", "flush"):
            _unsure(rs, "ruleset has a %s command" % kind)
            continue
        # Unknown object types cannot change chains we do not see.
    for k in filled:
        # Its elements now are a snapshot: a packet may add to it (a port
        # knock, a meter) before the next one is matched. Not read, so every
        # match on it is outside what this tool reads, and named.
        if k in rs.sets:
            rs.sets[k] = dict(rs.sets[k], elem=None, filled=True)
    for k in [k for k in rs.chains if (k[0], k[1]) in dormant]:
        rs.nrules -= len(rs.chains[k].rules)
        del rs.chains[k]
    if dormant:
        rs.notes.append("dormant tables left out: %s" % ", ".join("%s %s" % t for t in sorted(dormant)))
    rs.ingress_mark, why, odd = ingress_effect(rs)
    if why:
        # Named: the ingress rules outside what this tool reads.
        rs.unsure.append(why)
        rs.odd_all.extend(odd)
    if any(isinstance(o, dict) and "rule" in o for o in items):
        for e in (r for c in rs.chains.values() for r in c.rules):
            if any("xt" in x for x in e.expr):
                rs.notes.append("the ruleset has iptables-nft (xt) expressions; their effect is unknown")
                break
    classify(rs)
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

    def __init__(self, addrs, route_localnet, bcasts=()):
        self.addrs = addrs                      # list of (fam, int, ifname, scope)
        self.rln = route_localnet               # {ifname or "all": "0"|"1"|other}
        self.bcasts = set(bcasts)               # IPv4 interface broadcast addresses
        self.prefixes = {}                      # {(fam, int, ifname): prefix length}, where ip -j says it
        # An IPv4 address (not loopback) with neither a usable prefix length
        # nor a broadcast address: its subnet's broadcast is not known.
        self.bcast_unread = False

    @classmethod
    def from_json(cls, doc, sysctl=None):
        addrs, bc, unread, prefixes = [], set(), False, {}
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
                if fam == 4 and a.get("broadcast") is not None:
                    x = ip_int(a.get("broadcast"), 4)
                    if x is not None:
                        bc.add(x)
                pl = a.get("prefixlen")
                if n is not None and isinstance(pl, int) and not isinstance(pl, bool) and 0 <= pl <= (32 if fam == 4 else 128):
                    prefixes[(fam, n, ifn)] = pl
                if fam == 4 and n is not None and isinstance(pl, int) and not isinstance(pl, bool) \
                        and 0 < pl <= 30 and not is_loop4(n):
                    # The subnet's directed broadcast, whether or not ip -j
                    # lists it (it does not always): a datagram sent there
                    # may still reach a socket on every address, so it is
                    # walked as a broadcast (fail safe).
                    bc.add(n | ((1 << (32 - pl)) - 1))
                elif fam == 4 and n is not None and not is_loop4(n) and a.get("broadcast") is None \
                        and not (isinstance(pl, int) and not isinstance(pl, bool) and pl > 30):
                    unread = True
        rln = {}
        if isinstance(sysctl, dict):
            for k, v in sysctl.items():
                if isinstance(k, str) and k.endswith(".route_localnet"):
                    rln[k[:-len(".route_localnet")]] = str(v)
        h = cls(addrs, rln, bc)
        h.bcast_unread, h.prefixes = unread, prefixes
        return h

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

    def is_bcast(self, fam, n):
        """A broadcast or multicast destination (UDP can be sent to it)."""
        return is_mc(fam, n) or (fam == 4 and (n == 0xffffffff or n in self.bcasts))

    def redirect_addr(self, fam, ifn, daddr):
        """The address "redirect" (nf_nat_redirect.c) sends a packet that
        arrived on ifn for daddr to, or None (the kernel drops it).

        IPv4: the first address of the device's in_device ifa_list.
        `ip -j addr show` lists that very list in its order (primaries
        first, then secondaries), so the first IPv4 address listed for ifn
        is the one, whatever its scope.
        IPv6: the first address on the device's addr_list whose scope is
        that of daddr ("netfilter: nat: fix ipv6 nat redirect with mapped
        and scoped addresses", late 2023, also in the stable series; every
        kernel Bazzite and Fedora ship has it). addr_list is what `ip -j`
        lists, in its order (the kernel keeps it sorted global before
        link-local), and an IPv6 address's scope follows from the address
        itself. No such address: the kernel drops the packet; None here
        (the redirect is unknown, never closed)."""
        mine = [a for f, a, i, _s in self.addrs if f == fam and i == ifn]
        if fam == 6:
            want = addr_scope6(daddr)
            mine = [a for a in mine if addr_scope6(a) == want]
        return mine[0] if mine else None


def is_loop4(n):
    return (n >> 24) == 127


def is_ll6(n):
    return (n >> 118) == (0xfe80 >> 6)


def is_mc(fam, n):
    return (n >> 28) == 0xe if fam == 4 else (n >> 120) == 0xff


# An address of no one (documentation ranges), for foreign_addrs.
NO_ONES = {4: "203.0.113.77", 6: "2001:db8::77"}
MC_RANGE = {4: (0xe0000000, 0xefffffff), 6: (0xff << 120, (1 << 128) - 1)}


def addr_scope6(n):
    """ipv6_addr_scope() of a unicast address: host, link, site or global."""
    if n == 1:
        return "host"
    if is_ll6(n):
        return "link"
    if (n >> 118) == (0xfec0 >> 6):
        return "site"
    return "global"


# --- packets and branches ----------------------------------------------------

class Branch(object):
    """One packet region: concrete fields plus symbolic saddr, sport and mac."""
    __slots__ = ("fam", "iif", "daddr", "l4", "dport", "odport", "saddr", "sport", "mac",
                 "mark", "dnat", "nat_done", "unc", "src_dev", "mac_dev", "rl", "trail",
                 "pre_ct", "why", "npre", "lims", "bcast", "ucause", "routed", "uwhy")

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
    b.npre = 0              # how many trail entries came before routing
    b.lims = ()             # rules whose limit the branch passed (either side)
    b.bcast = False         # UDP on a wildcard address: broadcast and multicast too
    b.ucause = None         # why unc: "bcast" (only broadcast/multicast) or "other"
    b.routed = False        # past routing (its destination address is final)
    b.uwhy = None           # (rule ref, "outside"|"unsure"): what first made it unsure
    return b


# --- the evaluator -----------------------------------------------------------

def eff_prio(c):
    """The priority a base chain really runs at (see NAT_PRIO)."""
    if c.type == "nat" and c.hook == "prerouting":
        return NAT_PRIO
    if c.type == "nat" and c.hook == "input":
        return NAT_SRC_PRIO
    return c.prio


def hook_orders(chains):
    """(orders, tied) for one hook's chains, as one family's packets meet
    them: every order they may run in (tuples; at most MAX_ORDERS + 1), and
    the chains whose place nft -j does not tell. Two chains at one priority
    run in the order they were registered in, which it does not list. The
    nat chains of a hook all run at one point (NAT_PRIO, NAT_SRC_PRIO),
    ordered among themselves by their own priority, so that whole block may
    be tied with a filter chain at that very priority. A chain without a
    rule does the same wherever it runs: never tied."""
    def slots(cs, prio):
        """[(priority, chains with rules, chains without)] in order."""
        out = []
        for k, g in itertools.groupby(sorted(cs, key=lambda c: (prio(c), c.order)), key=prio):
            g = list(g)
            out.append((k, [c for c in g if c.rules], tuple(c for c in g if not c.rules)))
        return out

    def product(parts):
        """Every way to run the parts one after the other (each a list of
        tuples)."""
        got = [()]
        for p in parts:
            got = [a + b for a in got for b in p][:MAX_ORDERS + 1]
        return got

    def perms(units):
        return [sum(p, ()) for p in itertools.islice(itertools.permutations(units), MAX_ORDERS + 1)]

    nat, tied, parts = [c for c in chains if c.type == "nat"], [], []
    for _k, busy, idle in slots(nat, lambda c: c.prio):
        parts.append([o + idle for o in perms([(c,) for c in busy])])
        if len(busy) > 1:
            tied += busy
    blocks = product(parts)             # the orders of the nat block, each one unit
    at, full = eff_prio(nat[0]) if nat else None, [c for c in nat if c.rules]
    rest = slots([c for c in chains if c.type != "nat"], eff_prio)
    if at is not None and at not in [k for k, _b, _i in rest]:
        rest = sorted(rest + [(at, [], ())], key=lambda x: x[0])
    parts = []
    for k, busy, idle in rest:
        units = [(c,) for c in busy]
        if k == at:
            parts.append([o + idle for b in blocks
                          for o in (perms(units + [b]) if full else [b + x for x in perms(units)])][:MAX_ORDERS + 1])
            busy = busy + full if busy else busy
        else:
            parts.append([o + idle for o in perms(units)])
        if len(busy) > 1:
            tied += [c for c in busy if c not in tied]
    return product(parts), tied


# Statements of an ingress chain that change nothing the walk models.
INGRESS_OK = ("match", "counter", "log", "limit", "quota", "accept", "drop", "continue",
              "return", "jump", "goto", "fwd", "dup")
# The nftables table families. The walk reads ip, ip6 and inet on
# prerouting and input; ingress_effect reads the chains of the others that
# packets to this PC meet first; arp (no TCP or UDP) and the outgoing hooks
# (output, postrouting, forward, egress: a drop there only makes this
# over-report) cannot open a port. A base chain of a family not here may be
# anything, and makes the ruleset unsure.
KNOWN_FAMILIES = ("ip", "ip6", "inet", "arp", "bridge", "netdev")
EARLY_HOOKS = {"netdev": ("ingress",), "inet": ("ingress",), "bridge": ("prerouting", "input")}


def early_chain(c):
    """c is a base chain the walk does not go through that packets to this
    PC may meet before it (ingress, or bridge prerouting or input when the
    LAN interface is a bridge port)."""
    return c.base and c.hook in EARLY_HOOKS.get(c.family, ())


def ingress_effect(rs):
    """(mark unknown, why the ruleset is unsure or None, the rules that make
    it so [(ref, text)]) from the chains on the ingress hook (netdev or
    inet), on bridge prerouting and input, and every chain they jump to.
    They run before prerouting (or, for bridge input, hand the packet up
    to it) and are not walked: a drop there only makes this over-report,
    but a mark they set is read by later rules (the mark is then unknown),
    and anything else (a payload, port or pkttype change) is outside what
    this tool reads. A base chain of a family this tool does not know is
    outside it too."""
    todo = [(c, c.hook) for c in rs.chains.values() if early_chain(c)]
    seen, mark, why, odd = set(), False, None, []
    for c in sorted(rs.chains.values(), key=lambda c: c.order):
        if c.base and c.family not in KNOWN_FAMILIES:
            why = why or "a base chain of table family %s, which this tool does not read" % c.family
            odd.append(((c.family, c.table, c.name, None), "a base chain of a table family this tool does not read"))
    while todo:
        c, hook = todo.pop()
        k = (c.family, c.table, c.name)
        if k in seen:
            continue
        seen.add(k)
        for r in c.rules:
            if r.bad:
                why = why or "a rule of chain %s %s %s (hook %s) cannot be read" % (k + (hook,))
                odd.append((r.ref(), rule_text(r)))
                continue
            for e in r.expr:
                st, v = next(iter(e.items()))
                if st in ("jump", "goto"):
                    t = v.get("target") if isinstance(v, dict) else None
                    tc = rs.chains.get((c.family, c.table, t)) if isinstance(t, str) else None
                    if tc is None:
                        why = why or "chain %s %s %s (hook %s) jumps where it cannot be followed" % (k + (hook,))
                        odd.append((r.ref(), rule_text(r)))
                        break
                    todo.append((tc, hook))
                    continue
                if st in INGRESS_OK:
                    continue
                if st == "mangle" and isinstance(v, dict) and v.get("key") == {"meta": {"key": "mark"}}:
                    mark = True
                    continue
                why = why or "chain %s %s %s (hook %s) has a %s statement" % (k + (hook, st))
                odd.append((r.ref(), rule_text(r)))
                break
    return mark, why, odd[:16]


# --- the catch-all: the rule shapes this tool reads --------------------------
#
# The tool targets a typical gaming and media Bazzite desktop. It reads
# exactly a known set of rule shapes: every shape firewalld writes on the
# input path of its own table (inet firewalld: zones, policies, services,
# ports, rich rules, forward ports, marks, rpfilter), the rules gaming and
# media software adds on its own (Tailscale's ts-input, Waydroid's and
# libvirt-style iptables-nft "iifname X udp dport 53 accept" rules, podman's
# netavark port forwards: dnat to one address, "meta mark set mark | 0x2000",
# "fib daddr type local jump ..."), and a few plain hand-written ones
# ("iif lo accept", "ct state established,related accept", "ct state
# invalid drop", "tcp dport 22 accept", "ip saddr 192.168.1.0/24 drop", a
# vmap on these, counter, log, limit, a base chain's policy). Each rule of a
# chain the walk can reach (from a base chain on prerouting or input) is
# classified once, when the ruleset is loaded: Rule.odd is the index of its
# first part outside the set. A packet its parts before that one rule out
# (or, when that part only asks something, those after it that do too) is
# not affected; one that gets there may meet anything, so it is
# "unknown" there (a leaf), and what follows is only "maybe". A listener is
# then never closed or limited for that rule, and the rule is named (U
# records): table, chain, handle and what it says.

KNOWN_META = ("iifname", "iif", "oifname", "oif", "nfproto", "l4proto", "protocol", "pkttype", "mark")
# "ip6 nexthdr" is read, but never as the transport protocol (see field).
KNOWN_PAYLOAD = {"ip": ("saddr", "daddr", "protocol"), "ip6": ("saddr", "daddr", "nexthdr"),
                 "tcp": ("dport", "sport"), "udp": ("dport", "sport"), "th": ("dport", "sport"),
                 "ether": ("saddr",)}
# Headers a TCP or UDP packet never has: any match on them is false.
OTHER_L4 = ("icmp", "icmpv6", "sctp", "dccp", "udplite", "igmp", "esp", "ah", "comp", "gre")
REJECT_TYPES = (None, "icmp", "icmpv6", "icmpx", "tcp reset")
VERDICTS = ("accept", "drop", "continue", "return")
MARK = {"meta": {"key": "mark"}}
CT_MARK = {"ct": {"key": "mark"}}
CT_STATUS = {"ct": {"key": "status"}}
META_L4 = {"meta": {"key": "l4proto"}}
IP_PROTO = {"payload": {"protocol": "ip", "field": "protocol"}}


def known_left(left, inner=False):
    """The left side of a match is one this tool reads exactly."""
    if not isinstance(left, dict) or len(left) != 1:
        return False
    k, v = next(iter(left.items()))
    if k == "concat":
        return not inner and isinstance(v, list) and 0 < len(v) <= 8 \
            and all(known_left(c, True) for c in v)
    if not isinstance(v, dict):
        return False
    if k == "meta":
        return set(v) == {"key"} and v["key"] in KNOWN_META
    if k == "payload":
        p, f = v.get("protocol"), v.get("field")
        return set(v) == {"protocol", "field"} and (p in OTHER_L4 or f in KNOWN_PAYLOAD.get(p, ()))
    if k == "ct":
        key = v.get("key")
        if key in ("state", "direction"):
            # Not "status": it is read only as "in" (see known_expr).
            return set(v) == {"key"}
        return key == "proto-dst" and v.get("dir") in (None, "original") and set(v) <= {"key", "dir"}
    if k == "fib":
        fl, res = v.get("flags"), v.get("result")
        if set(v) != {"flags", "result"} or not isinstance(fl, list) or not all(isinstance(x, str) for x in fl):
            return False
        fl = set(fl)
        if res == "type":
            return "daddr" in fl and fl <= {"daddr", "iif"}
        return res in ("oif", "oifname") and "saddr" in fl and fl <= {"saddr", "mark", "iif"}
    return False


def known_value(v, rule, rs, depth=0):
    """A right side (or set element) this tool reads: a literal, prefix,
    range, concatenation, anonymous set, or a named set it has the
    elements of."""
    if depth > 4:
        return False
    if isinstance(v, (bool, int)):
        return True
    if isinstance(v, str):
        if v.startswith("@"):
            st = rs.sets.get((rule.family, rule.table, v[1:]))
            return st is not None and st.get("elem") is not None
        return len(v) <= 256 and v != "*"       # see catch_all
    if not isinstance(v, dict) or len(v) != 1:
        return False
    k, x = next(iter(v.items()))
    if k == "set":
        if isinstance(x, list):
            return all(known_value(e, rule, rs, depth + 1) for e in x)
        return isinstance(x, (str, int)) and not isinstance(x, bool)
    if k == "prefix":
        return isinstance(x, dict) and set(x) == {"addr", "len"} and isinstance(x["addr"], str)
    if k == "range":
        return isinstance(x, list) and len(x) == 2 and all(isinstance(e, (str, int)) for e in x)
    if k == "concat":
        return isinstance(x, list) and all(known_value(e, rule, rs, depth + 1) for e in x)
    if k == "elem":
        return isinstance(x, dict) and known_value(x.get("val"), rule, rs, depth + 1)
    return False


def is_flag_list(left, right):
    """A ct state or ct status match whose right side is the plain JSON list
    form of its flags (libnftables writes a flag list that way)."""
    return isinstance(left, dict) and set(left) == {"ct"} and isinstance(left["ct"], dict) \
        and set(left["ct"]) == {"key"} and left["ct"]["key"] in ("state", "status") \
        and isinstance(right, list) and 0 < len(right) <= 16 \
        and all(isinstance(e, str) and 0 < len(e) <= 32 for e in right)


def known_mark(v, depth=0):
    """A value "meta mark set" may take: a number, the mark, or & | ^ of
    those (firewalld's mark action, netavark's "mark | 0x2000")."""
    if num(v) is not None:
        return True
    if v == MARK:
        return True
    if depth < 4 and isinstance(v, dict) and len(v) == 1:
        op, a = next(iter(v.items()))
        return op in ("&", "|", "^") and isinstance(a, list) and len(a) == 2 \
            and all(known_mark(x, depth + 1) for x in a)
    return False


def mark_value(v, cur, depth=0):
    """The mark "meta mark set v" gives when it is cur now (None: unknown)."""
    n = num(v)
    if n is not None:
        return n & 0xffffffff
    if v == MARK:
        return cur
    if depth < 4 and isinstance(v, dict) and len(v) == 1:
        op, a = next(iter(v.items()))
        if op in ("&", "|", "^") and isinstance(a, list) and len(a) == 2:
            x, y = mark_value(a[0], cur, depth + 1), mark_value(a[1], cur, depth + 1)
            if x is None or y is None:
                return None
            return {"&": x & y, "|": x | y, "^": x ^ y}[op] & 0xffffffff
    return None


def known_verdict(k, v, rule, rs):
    if k in VERDICTS:
        return v is None
    if k in ("jump", "goto"):
        t = v.get("target") if isinstance(v, dict) else None
        return isinstance(t, str) and (rule.family, rule.table, t) in rs.chains
    return False


def known_expr(e, rule, rs):
    """One part of a rule is in the known set."""
    k, v = next(iter(e.items()))
    if k == "match":
        if not isinstance(v, dict) or set(v) - {"op", "left", "right"}:
            return False
        op, left, right = v.get("op", "=="), v.get("left"), v.get("right")
        if is_flag_list(left, right):
            # "ct state established,related": a plain JSON list of flags,
            # with "in" (any of them). "!=" compares the whole value with
            # all of them together: the same as "none of them" for a state
            # only while the one state walked (new) is not listed.
            return op == "in" or (op == "!=" and left != CT_STATUS and "new" not in right)
        if left == CT_STATUS:
            # "ct status dnat", which nft lists with "in": that flag is
            # set. An explicit "==" or "!=" compares the whole value, which
            # holds other flags too (after a DNAT also DST_NAT_DONE), and a
            # set or map looks the whole value up: not read.
            return op == "in" and isinstance(right, str) and known_value(right, rule, rs) \
                and not right.startswith("@")
        if not known_left(left) or not known_value(right, rule, rs):
            return False
        if op in ("==", "!=", "in"):
            return True
        # Comparisons only on a concrete number.
        return op in ("<", ">", "<=", ">=") and (left == MARK or (
            "payload" in left and left["payload"].get("field") == "dport"))
    if k in VERDICTS or k in ("jump", "goto"):
        return known_verdict(k, v, rule, rs)
    if k == "counter":
        return v is None or isinstance(v, (dict, str))
    if k == "log":
        return v is None or isinstance(v, dict)
    if k == "limit":
        return isinstance(v, dict) and set(v) <= {"rate", "per", "burst", "inv", "rate_unit", "burst_unit"}
    if k == "ct helper":
        return isinstance(v, str)
    if k == "reject":
        return v is None or (isinstance(v, dict) and set(v) <= {"type", "expr"} and v.get("type") in REJECT_TYPES)
    if k == "mangle":
        # The connection's mark too (netavark's "ct mark set meta mark or
        # 0x1000" before its dnat): it changes nothing for the packet, and a
        # rule that reads it is not known.
        return isinstance(v, dict) and v.get("key") in (MARK, CT_MARK) and known_mark(v.get("value"))
    if k == "dnat":
        # To one address (and port) given in the rule: a port forward.
        if not isinstance(v, dict) or not set(v) <= {"addr", "port", "family"} or not v:
            return False
        if "addr" in v and not isinstance(v["addr"], str):
            return False
        return "port" not in v or num(v["port"]) is not None
    if k == "redirect":
        return v is None or (isinstance(v, dict) and set(v) == {"port"} and num(v["port"]) is not None)
    if k in ("snat", "masquerade"):
        # They change only the source (and only in nat chains): nothing modelled.
        return True
    if k == "vmap":
        if not isinstance(v, dict) or not known_left(v.get("key")):
            return False
        data = v.get("data")
        if isinstance(data, str) and data.startswith("@"):
            st = rs.sets.get((rule.family, rule.table, data[1:]))
            elems = st.get("elem") if st is not None else None
        else:
            elems = data.get("set") if isinstance(data, dict) else None
        if not isinstance(elems, list):
            return False
        for x in elems:
            if not (isinstance(x, list) and len(x) == 2 and known_value(x[0], rule, rs)
                    and isinstance(x[1], dict) and len(x[1]) == 1):
                return False
            vk, vv = next(iter(x[1].items()))
            if not known_verdict(vk, vv, rule, rs):
                return False
        return True
    return False


def _targets(v, out, depth=0):
    """Every chain name a jump or goto in v names (also in a vmap)."""
    if depth > 16:
        return
    if isinstance(v, dict):
        for k, x in v.items():
            if k in ("jump", "goto") and isinstance(x, dict) and isinstance(x.get("target"), str):
                out.add(x["target"])
            else:
                _targets(x, out, depth + 1)
    elif isinstance(v, list):
        for x in v:
            _targets(x, out, depth + 1)


def reachable(rs, todo):
    """The keys of the chains in todo and of every chain they lead to."""
    todo, seen = list(todo), set()
    while todo:
        c = todo.pop()
        k = (c.family, c.table, c.name)
        if k in seen:
            continue
        seen.add(k)
        names = set()
        for r in c.rules:
            for e in r.expr:
                _targets(e, names)
                for x in e.values():
                    if isinstance(x, dict) and isinstance(x.get("data"), str) and x["data"].startswith("@"):
                        st = rs.sets.get((r.family, r.table, x["data"][1:]))
                        _targets(st.get("elem") if st else None, names)
        todo.extend(rs.chains[k[:2] + (n,)] for n in names if k[:2] + (n,) in rs.chains)
    return seen


def classify(rs):
    """Rule.odd for every rule of a chain the walk can reach (see above)."""
    for hook, seen in rs.on_hook.items():
        seen |= reachable(rs, [c for c in rs.chains.values() if c.base and c.hook == hook and c.family in ("inet", "ip", "ip6")])
        for r in (r for k in seen for r in rs.chains[k].rules):
            r.odds = () if r.bad else tuple(i for i, e in enumerate(r.expr) if not known_expr(e, r, rs))
            r.odd = 0 if r.bad else next(iter(r.odds), None)


# Statements outside the known set that still cannot send a packet to another
# port or address: everything else there may (rewrites).
KEEPS_DEST = ("match", "reject", "log", "counter", "limit", "quota", "last", "notrack", "set", "map", "meter",
              "ct helper", "ct timeout", "ct expectation", "ct count", "secmark", "flow", "dup")
KEEPS_DEST_XT = ("LOG", "NFLOG", "MARK", "CONNMARK", "CT", "NOTRACK", "TCPMSS", "CHECKSUM", "CLASSIFY",
                 "DSCP", "TOS", "TTL", "HL", "SET", "TRACE", "REJECT")
NAT_STMTS = ("dnat", "redirect", "tproxy")


def only_asks(e):
    """One part of a rule only asks something of the packet (ASK_STMTS)."""
    k, v = next(iter(e.items()))
    return k in ASK_STMTS or (k == "xt" and isinstance(v, dict) and v.get("type") == "match")


def rewrites(rule, hook, rs):
    """The index of the first part of a rule outside what this tool reads
    that may send the packet to another port or address (an iptables
    REDIRECT, a payload change, a queue, a statement it does not know), or
    None. dnat, redirect and tproxy are read by nat_port. On the input hook
    only a payload change counts: nothing else there moves a packet to
    another socket."""
    if rule.odd is None:
        return None
    if rule.bad:
        return 0
    for i, e in enumerate(rule.expr[rule.odd:], rule.odd):
        k, v = next(iter(e.items()))
        if k in KEEPS_DEST or k in NAT_STMTS or known_expr(e, rule, rs):
            continue
        if k == "mangle":
            key = v.get("key") if isinstance(v, dict) else None
            if isinstance(key, dict) and ("meta" in key or "ct" in key):
                continue
            pl = key.get("payload") if isinstance(key, dict) else None
            if isinstance(pl, dict) and isinstance(pl.get("field"), str) and pl["field"] not in ("dport", "daddr"):
                continue
            return i
        if hook == "input":
            continue
        if k == "xt" and isinstance(v, dict) and (v.get("type") == "match" or (
                v.get("type") == "target" and v.get("name") in KEEPS_DEST_XT)):
            continue
        return i
    return None


# --- rules as words (for the user: what a rule outside the set says) --------

DISP_BAD = re.compile(r"[^A-Za-z0-9_.:/@+*-]")
TEXT_MAX = 120


def disp(v, n=40):
    """A name or value from the ruleset, shown: anything but letters,
    digits and _ . : / @ + * - becomes "?" (so text from this PC can never
    look like something else), cut to n characters."""
    t = DISP_BAD.sub("?", str(v))
    return t if len(t) <= n else t[:n] + "..."


def left_text(l):
    if not isinstance(l, dict) or len(l) != 1:
        return "?"
    k, v = next(iter(l.items()))
    if k == "concat" and isinstance(v, list):
        return " . ".join(left_text(x) for x in v[:8])
    if not isinstance(v, dict):
        return disp(k)
    if k == "meta":
        key = disp(v.get("key"))
        return key if key in ("iifname", "oifname", "iif", "oif") else "meta " + key
    if k == "payload":
        if "protocol" in v:
            return "%s %s" % (disp(v.get("protocol")), disp(v.get("field")))
        return "@%s,%s,%s" % (disp(v.get("base")), disp(v.get("offset")), disp(v.get("len")))
    if k == "ct":
        return "ct %s%s" % ((disp(v.get("dir")) + " ") if v.get("dir") else "", disp(v.get("key")))
    if k == "fib":
        fl = v.get("flags") if isinstance(v.get("flags"), list) else []
        return "fib %s %s" % (" . ".join(disp(x) for x in fl[:4]), disp(v.get("result")))
    for sub in ("key", "name", "option", "field"):
        if isinstance(v.get(sub), (str, int)):
            return "%s %s" % (disp(k), disp(v[sub]))
    return disp(k)


def value_text(v, depth=0):
    if depth > 4:
        return "..."
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, str)):
        return disp(v)
    if isinstance(v, list) and v and all(isinstance(e, str) for e in v):
        # A flag list ("established,related").
        return ",".join(disp(e) for e in v[:8]) + (",..." if len(v) > 8 else "")
    if isinstance(v, list) and len(v) == 2:
        right = expr_text(v[1]) if isinstance(v[1], dict) and len(v[1]) == 1 else value_text(v[1], depth + 1)
        return "%s : %s" % (value_text(v[0], depth + 1), right)
    if not isinstance(v, dict) or len(v) != 1:
        return "?"
    k, x = next(iter(v.items()))
    if k == "set":
        if isinstance(x, list):
            items = [value_text(e, depth + 1) for e in x[:4]] + (["..."] if len(x) > 4 else [])
            return "{ %s }" % ", ".join(items)
        return value_text(x, depth + 1)
    if k == "prefix" and isinstance(x, dict):
        return "%s/%s" % (value_text(x.get("addr"), depth + 1), value_text(x.get("len"), depth + 1))
    if k == "range" and isinstance(x, list) and len(x) == 2:
        return "%s-%s" % (value_text(x[0], depth + 1), value_text(x[1], depth + 1))
    if k == "elem" and isinstance(x, dict):
        return value_text(x.get("val"), depth + 1)
    if k == "concat" and isinstance(x, list):
        return " . ".join(value_text(e, depth + 1) for e in x[:8])
    if k in ("&", "|", "^") and isinstance(x, list) and len(x) == 2:
        return "%s %s %s" % (value_text(x[0], depth + 1), k, value_text(x[1], depth + 1))
    if k == "map" and isinstance(x, dict):
        return "%s map %s" % (left_text(x.get("key")), value_text(x.get("data"), depth + 1))
    return left_text(v)


def expr_text(e):
    """One part of a rule, roughly as nft lists it."""
    if not isinstance(e, dict) or len(e) != 1:
        return "?"
    k, v = next(iter(e.items()))
    if k == "match" and isinstance(v, dict):
        op = v.get("op", "==")
        op = "" if op in ("==", "in") else " " + disp(op)
        return "%s%s %s" % (left_text(v.get("left")), op, value_text(v.get("right")))
    if k in ("jump", "goto"):
        return "%s %s" % (k, disp(v.get("target") if isinstance(v, dict) else "?"))
    if k == "reject" and isinstance(v, dict):
        return "reject with %s" % " ".join(disp(v[x]) for x in ("type", "expr") if isinstance(v.get(x), str))
    if k == "limit" and isinstance(v, dict):
        return "limit rate %s%s/%s" % ("over " if v.get("inv") else "", disp(v.get("rate")), disp(v.get("per")))
    if k in ("dnat", "snat") and isinstance(v, dict):
        a, p = v.get("addr"), v.get("port")
        a = value_text(a) if a is not None else ""
        return "%s to %s%s" % (k, a, (":" + value_text(p)) if p is not None else "")
    if k in ("redirect", "tproxy") and isinstance(v, dict):
        p = v.get("port")
        return "%s to %s:%s" % (k, value_text(v.get("addr")) if v.get("addr") is not None else "",
                                value_text(p) if p is not None else "")
    if k == "mangle" and isinstance(v, dict):
        return "%s set %s" % (left_text(v.get("key")), value_text(v.get("value")))
    if k == "vmap" and isinstance(v, dict):
        return "%s vmap %s" % (left_text(v.get("key")), value_text(v.get("data")))
    if k == "xt" and isinstance(v, dict):
        return "xt %s %s" % (disp(v.get("type")), disp(v.get("name")))
    # log prefixes and comments are text from this PC: never shown.
    return disp(k)


def rule_text(rule):
    """What a rule says, short, for the user (cleaned, see disp)."""
    if rule is None:
        return ""
    if rule.bad:
        return "a rule that cannot be read"
    t = " ".join(expr_text(e) for e in rule.expr[:16]) + (" ..." if len(rule.expr) > 16 else "")
    return t if len(t) <= TEXT_MAX else t[:TEXT_MAX - 3] + "..."


class Evaluator(object):
    def __init__(self, rs, host, clock=time.monotonic, deadline=None):
        self.rs, self.host, self.clock = rs, host, clock
        self.deadline = deadline if deadline is not None else clock() + TIME_BUDGET
        self.frags = self.branches = 0
        self.is_cache = {}      # rhs_is of each named set, per kind
        self.foreign = {}       # foreign_addrs, per family
        self.foreign_cut = {}   # the families it has not all of them for: {family: the rules that make it so}
        self.foreign_many = []  # those rules, for the listener walked last
        # The mark every walk starts with: unknown once an ingress chain
        # may set it (ingress_effect).
        self.start_mark = None if rs.ingress_mark else 0
        pre, inp = [], []
        for c in rs.chains.values():
            if not c.base or c.family not in ("inet", "ip", "ip6"):
                continue
            if c.hook == "prerouting":
                pre.append(c)
            elif c.hook == "input":
                inp.append(c)
        # The (prerouting, input) orders the chains of each family may run
        # in: one, but for ties (hook_orders). The walk of number self.walk
        # takes one per family; walks 0 to nwalks - 1 take every one.
        self.walk, self.orders = 0, {}
        self.tied = []          # the chains whose order is not known, named
        self.tie_many = None    # why not every order is walked
        for fam, fams in ((4, ("inet", "ip")), (6, ("inet", "ip6"))):
            hooks = []
            for cs in (pre, inp):
                orders, tied = hook_orders([c for c in cs if c.family in fams])
                hooks.append(orders)
                for c in tied:
                    t = ((c.family, c.table, c.name, None), "unsure",
                         "runs at the same priority as another chain, in an order nft does not list")
                    if t not in self.tied:
                        self.tied.append(t)
            pairs = [(a, b) for a in hooks[0][:MAX_ORDERS + 1] for b in hooks[1][:MAX_ORDERS + 1]]
            if len(pairs) > MAX_ORDERS:
                self.tie_many = "more chains run at the same priority than every order of can be checked"
                pairs = pairs[:1]
            self.orders[fam] = pairs
        self.nwalks = max(len(o) for o in self.orders.values())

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

    def fork(self, b, rule=None, kind="outside"):
        """Two unsure copies of b; rule (kind "outside": a rule outside what
        this tool reads, "unsure": one that reads what is not known at that
        point) is named as what made them so, unless something did before."""
        self.branches += 1
        if self.branches > MAX_BRANCHES:
            raise Budget("too many branches")
        x, y = b.copy(), b.copy()
        x.unc = y.unc = True
        x.ucause = y.ucause = "other"
        if b.uwhy is None and rule is not None:
            x.uwhy = y.uwhy = (rule.ref(), kind)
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
            if key == "iif":
                # nft -j prints the interface's name; it is matched by
                # index, so never by a wildcard.
                return ("val", "ifexact", b.iif)
            if key in ("oifname", "oif"):
                # Prerouting and input have no output interface: the
                # kernel reads an empty name and index 0.
                return ("val", "iface" if key == "oifname" else "ifexact", "")
            if key == "nfproto":
                return ("val", ("name", "nfproto"), "ipv4" if b.fam == 4 else "ipv6")
            if key == "l4proto":
                return ("val", ("name", "l4proto"), b.l4)
            if key == "protocol":
                return ("val", ("name", "protocol"), "ip" if b.fam == 4 else "ip6")
            if key == "pkttype":
                return ("val", ("name", "pkttype"), "unicast")
            if key == "mark":
                return ("val", "num", b.mark) if b.mark is not None else ("unknown", "unsure")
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
                if fld == "protocol" and proto == "ip":
                    return ("val", ("name", "l4proto"), b.l4)
                if fld == "nexthdr":
                    # The first next header only: behind an extension
                    # header it is not the transport protocol, either way.
                    return ("unknown", "unsure")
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
                # Before connection tracking (priority -200) there is no state yet.
                return ("unknown", "unsure")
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
                if self.host.is_bcast(b.fam, b.daddr):
                    return ("val", ("name", "fibtype"), "multicast" if is_mc(b.fam, b.daddr) else "broadcast")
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
        """The right side as a list of elements, or None (also with a
        catch-all element among them)."""
        if isinstance(rhs, str) and rhs.startswith("@"):
            return self.set_elems(rhs, rule)
        if catch_all(rhs):
            return None
        if isinstance(rhs, list):
            # Only a flag list gets here (is_flag_list): any of them.
            return rhs if all(isinstance(e, str) for e in rhs) else None
        if isinstance(rhs, dict) and "set" in rhs:
            s = rhs["set"]
            if isinstance(s, list):
                return s
            if isinstance(s, (str, int)) and not isinstance(s, bool):
                return [s]
            return None
        return [rhs]

    def rhs_is(self, rhs, kind, rule):
        """(IS, all_single) for a numeric right side, or None. A named set's
        is worked out once per kind (a large blocklist set is met by every
        walk)."""
        key = None
        if isinstance(rhs, str) and rhs.startswith("@"):
            key = (rule.family, rule.table, rhs[1:], kind)
            if key in self.is_cache:
                return self.is_cache[key]
        elems = self.rhs_list(rhs, rule)
        out = None
        if elems is not None:
            pairs, single = [], True
            for e in elems:
                iv = elem_interval(e, kind)
                if iv is None:
                    pairs = None
                    break
                pairs.append((iv[0], iv[1]))
                single = single and iv[2]
            if pairs is not None:
                out = (IS.of(pairs), single)
        if key is not None:
            self.is_cache[key] = out
        return out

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
        elif kind in ("iface", "ifexact"):
            elems = self.rhs_list(rhs, rule)
            if elems is None:
                return None
            res = False
            for e in elems:
                if kind == "ifexact":
                    m = (e == value) if isinstance(e, str) and e else None
                else:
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
            if single and dim == "mac":
                # Only single MACs are single devices: a range of them is
                # not one device, however narrow.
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
            return self.unknown_split(b, rule)
        op, left, rhs = m.get("op", "=="), m.get("left"), m.get("right")
        if isinstance(left, dict) and "concat" in left:
            return self.match_concat(left["concat"], rhs, op, b, rule)
        f = self.field(left, b, rule)
        if f[0] == "never":
            return [(b, False)]
        if f[0] == "unknown":
            return self.unknown_split(b, rule, f[1] if len(f) > 1 else "outside")
        if f[0] == "val":
            t = self.test_val(f[1], f[2], rhs, op, rule)
            if t is None:
                return self.unknown_split(b, rule)
            if (f[1] == ("name", "pkttype") and b.l4 != "tcp") or (b.bcast and self.bcast_differs(f, rhs, op, rule, t, b.fam)):
                # Only unicast is walked, but a UDP socket on a wildcard
                # address gets broadcast and multicast datagrams too: the
                # other outcome is possible as well (never certain). So
                # for a pkttype match, and for any destination match
                # (address, or fib daddr type) whose result for a
                # broadcast or multicast destination may differ from the
                # unicast one walked (mDNS, SSDP, LLMNR, WS-Discovery, and
                # "fib daddr type local drop" ahead of an accept).
                self.branches += 1
                if self.branches > MAX_BRANCHES:
                    raise Budget("too many branches")
                y = b.copy()
                y.unc = True
                y.ucause = "bcast" if b.ucause in (None, "bcast") else "other"
                return [(b, t), (y, not t)]
            return [(b, t)]
        s = self.rhs_is(rhs, f[2], rule)
        parts = self.split(b, f[1], s, op) if s is not None else None
        if parts is None:
            return self.unknown_split(b, rule)
        out = []
        if parts[0] is not None:
            out.append((parts[0], True))
        if parts[1] is not None:
            out.append((parts[1], False))
        return out

    def bcast_differs(self, f, rhs, op, rule, t, fam):
        """Whether a destination match (address, or fib daddr type) may give
        a broadcast or multicast destination another result than t, the
        one for the unicast destination walked. Unsure: True."""
        if f[1] in (4, 6):
            got = self.rhs_is(rhs, f[1], rule)
            if got is None or op not in ("==", "in", "!="):
                return True
            s, res = got[0], set()
            mc = IS([MC_RANGE[f[1]]])
            hit = s.inter(mc)
            if not hit.empty():
                res.add(True)
            if not mc.sub(s).empty():
                res.add(False)
            if f[1] == 4:
                res.update(s.has(x) for x in [0xffffffff] + sorted(self.host.bcasts))
            if op == "!=":
                res = {not x for x in res}
            return bool(res - {t})
        if f[1] == ("name", "fibtype"):
            elems = self.rhs_list(rhs, rule)
            if elems is None or any(norm_name(e, "fibtype") in (None, "anycast") for e in elems):
                return True
            for v in (("broadcast", "multicast") if fam == 4 else ("multicast",)):
                r = self.test_val(f[1], v, rhs, op, rule)
                if r is None or r != t:
                    return True
            return False
        return False

    def match_concat(self, comps, rhs, op, b, rule):
        """Concatenation lookups (saddr . iifname, saddr . th dport, ...): at
        most one symbolic part; the concrete parts filter the elements."""
        if not isinstance(comps, list) or op not in ("==", "in", "!="):
            return self.unknown_split(b, rule)
        fields = [self.field(c, b, rule) for c in comps]
        unk = [f for f in fields if f[0] == "unknown"]
        if unk:
            return self.unknown_split(b, rule, unk[0][1] if len(unk[0]) > 1 else "outside")
        if (b.l4 != "tcp" and any(f[0] == "val" and f[1] == ("name", "pkttype") for f in fields)) \
                or (b.bcast and any(f[0] == "val" and f[1] in (4, 6, ("name", "fibtype")) for f in fields)):
            # Broadcast or multicast inside a concatenation: not walked.
            return self.unknown_split(b, rule, "unsure")
        if any(f[0] == "never" for f in fields):
            return [(b, False)]
        syms = [i for i, f in enumerate(fields) if f[0] == "sym"]
        if len(syms) > 1:
            return self.unknown_split(b, rule)
        elems = self.rhs_list(rhs, rule)
        if elems is None:
            return self.unknown_split(b, rule)
        pairs, single, hit = [], True, False
        for e in elems:
            if isinstance(e, dict) and "elem" in e and isinstance(e["elem"], dict):
                e = e["elem"].get("val")
            parts = e.get("concat") if isinstance(e, dict) else None
            if not isinstance(parts, list) or len(parts) != len(fields):
                return self.unknown_split(b, rule)
            ok, sym_iv = True, None
            for f, p in zip(fields, parts):
                if f[0] == "sym":
                    sym_iv = elem_interval(p, f[2])
                    if sym_iv is None:
                        return self.unknown_split(b, rule)
                    continue
                t = self.test_val(f[1], f[2], {"set": [p]}, "==", rule)
                if t is None:
                    return self.unknown_split(b, rule)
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

    def unknown_split(self, b, rule=None, kind="outside"):
        x, y = self.fork(b, rule, kind)
        return [(x, True), (y, False)]

    def ask(self, rule, i, b):
        """[(branch, passed)] for part i of a rule, one that only asks."""
        k, v = next(iter(rule.expr[i].items()))
        if k == "match":
            return self.match(v, b, rule)
        if k in NOOP_STMTS:
            return [(b, True)]
        if k != "limit":
            return self.unknown_split(b, rule)
        # Both sides (under the rate, and over it: "limit rate over" is the
        # same split the other way round) carry the mark: a copy of an accept
        # further on would not have this limit.
        self.branches += 1
        if self.branches > MAX_BRANCHES:
            raise Budget("too many branches")
        x, y = b.copy(), b.copy()
        x.lims = y.lims = b.lims + (rule.ref(),)
        return [(x, True), (y, False)]

    def ask_all(self, rule, run, b, lim):
        """(branches that pass, [(branch, limited)]; branches ruled out;
        leaves) for the parts run of a rule, that only ask something. All of
        them must pass, so what is sure is asked first: a packet that one of
        them certainly rules out is not left unsure (nor limited) by another.
        Then those sure for the unicast packet walked and not for a
        broadcast, then the others, and last the parts this tool does not
        read (what it makes of one is no answer)."""
        live, cont, out, todo = [], [], [], [(b, tuple(run), lim)]
        while todo:
            b, run, lim = todo.pop()
            if not run:
                live.append((b, lim))
                continue
            best = None
            for i in run:
                if i in rule.odds:
                    continue
                n, parts = self.branches, self.ask(rule, i, b)
                rank = 0 if self.branches == n else 1 if parts[0][0] is b else 2
                self.branches = n
                if best is None or rank < best[0]:
                    best = (rank, i, parts)
                if not rank:
                    break
            if best is None:
                i = run[0]
                if i == rule.odd:
                    # The catch-all, as in eval_rule.
                    x, b = self.fork(b, rule)
                    out.append((x, "unknown", rule))
                best = (0, i, self.ask(rule, i, b))
            rank, i, parts = best
            self.branches += bool(rank)
            lim = lim or "limit" in rule.expr[i]
            cont.extend(pb for pb, ok in parts if not ok)
            todo.extend((pb, tuple(x for x in run if x != i), lim) for pb, ok in reversed(parts) if ok)
        return live, cont, out

    # statements
    def nat(self, kind, v, b):
        """Apply dnat/redirect to b; returns the new branch (accepted in its
        chain), or None if the target cannot be read."""
        nb = b.copy()
        if kind == "redirect":
            a = self.host.redirect_addr(b.fam, b.iif, b.daddr)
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
        # nf_nat_setup_info sets the connection's dnat status only when the
        # address or port really changes ("redirect" of a packet already
        # sent to that address keeps "ct status dnat" false).
        nb.dnat = (nb.daddr, nb.dport) != (b.daddr, b.dport)
        nb.nat_done = True
        return nb

    def eval_rule(self, rule, b):
        """(fall-through branches, [(branch, action, rule)])."""
        cont, out = [], []
        if rule.bad:
            x, y = self.fork(b, rule)
            return [y], [(x, "unknown", rule)]
        live, asked = [(b, False)], 0
        for i, e in enumerate(rule.expr):
            if not live:
                break
            if i < asked:
                continue
            while asked < len(rule.expr) and only_asks(rule.expr[asked]):
                asked += 1
            if i < asked:
                nl = []
                for lb, lim in live:
                    a, c, o = self.ask_all(rule, range(i, asked), lb, lim)
                    nl.extend(a)
                    cont.extend(c)
                    out.extend(o)
                live = nl
                continue
            asked = i + 1
            if i == rule.odd:
                # The catch-all: this part is outside what this tool reads.
                # A packet that gets here may meet anything: unknown, named
                # (and what the walk makes of it from here is only "maybe").
                nl = []
                for lb, lim in live:
                    x, y = self.fork(lb, rule)
                    out.append((x, "unknown", rule))
                    nl.append((y, lim))
                live = nl
            k, v = next(iter(e.items()))
            if k in ("accept", "drop", "queue", "continue", "return"):
                for lb, lim in live:
                    if k == "accept" and lim:
                        lb = lb.copy()
                        lb.rl = True
                    out.append((lb, "unknown" if k == "queue" else k, rule))
                live = []
            elif k == "reject":
                # "reject with icmp ..." in an inet table carries an implied
                # "meta nfproto ipv4" (icmpv6: ipv6) that nft -j leaves out
                # of the listing: a packet of the other family goes on.
                # "reject with tcp reset" carries an implied "meta l4proto
                # tcp" (in every family), left out of the listing too.
                rtype = v.get("type") if isinstance(v, dict) else None
                only = {"icmp": 4, "icmpv6": 6}.get(rtype) if rule.family == "inet" else None
                for lb, _l in live:
                    if (only is not None and lb.fam != only) or (rtype == "tcp reset" and lb.l4 != "tcp"):
                        cont.append(lb)
                    else:
                        out.append((lb, "reject", rule))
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
                        x, y = self.fork(lb, rule)
                        out.append((x, "unknown", rule))
                        cont.append(y)
                    else:
                        out.append((nb, "accept", rule))
                live = skipped
            elif k in ("snat", "masquerade"):
                out.extend((lb, "accept", rule) for lb, _l in live)
                live = []
            elif k == "mangle" and isinstance(v, dict) and v.get("key") == MARK:
                nl = []
                for lb, lim in live:
                    lb = lb.copy()
                    lb.mark = mark_value(v.get("value"), lb.mark)
                    nl.append((lb, lim))
                live = nl
            elif k == "mangle" and isinstance(v, dict) and v.get("key") == CT_MARK and known_mark(v.get("value")):
                pass
            elif k == "vmap":
                out_l, cont_l = self.vmap(v, live, rule)
                out.extend(out_l)
                cont.extend(cont_l)
                live = []
            else:
                # xt targets, queue-like ones, osf, set updates, notrack,
                # anything new: the outcome on this branch is unknown, and
                # what follows is only "maybe".
                nl = []
                for lb, lim in live:
                    x, y = self.fork(lb, rule)
                    out.append((x, "unknown", rule))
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
                x, y = self.fork(lb, rule)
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
                ends, on = len(leaves) + len(returned), len(nxt)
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
                if len(leaves) + len(returned) == ends and all(x.mark == b.mark for x in nxt[on:]):
                    # The rule, and the chain it jumps to, did nothing to any
                    # of it: the packet goes on as it came, and what was not
                    # known on the way is no matter.
                    nxt[on:] = [b]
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

    def pipelines(self, start):
        """pipeline(start) in every order of same-priority chains, together."""
        try:
            for self.walk in range(self.nwalks):
                yield from self.pipeline(start)
        finally:
            self.walk = 0

    def pipeline(self, start):
        """Every (branch, outcome) for a new packet: accept|deny|unknown|away,
        in the chain order self.walk stands for."""
        fin, active = [], [start.copy()]
        orders = self.orders[start.fam]
        pre, inp = orders[self.walk % len(orders)]
        for c in pre:
            if not active:
                break
            todo, skip = [], []
            for b in active:
                (skip if (c.type == "nat" and b.nat_done) else todo).append(b)
            if not todo:
                continue
            for b in todo:
                b.pre_ct = eff_prio(c) <= CONNTRACK_PRIO
            go, f = self.run_base(c, todo)
            for b in go:
                b.pre_ct = False
            fin.extend(f)
            active = skip + go
        # Routing: local delivery or not, and 127/8 from the wire.
        routed = []
        for b in active:
            if not self.host.is_local(b.fam, b.daddr) \
                    and not (b.l4 == "udp" and self.host.is_bcast(b.fam, b.daddr)):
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
            b = b.copy()
            b.npre = len(b.trail)
            b.routed = True
            routed.append(b)
        active = routed
        for c in inp:
            if not active:
                break
            go, f = self.run_base(c, active)
            fin.extend(f)
            active = go
        fin.extend((b, "accept") for b in active)
        return fin

    # one concrete packet (tests and the harness)
    def packet(self, fam, iif, saddr, daddr, l4, dport, sport=None, mac=None):
        """[(outcome, final daddr, final dport, certain)] for one packet
        (whatever order same-priority chains run in)."""
        self.reset()
        s = ip_int(saddr, fam)
        d = ip_int(daddr, fam)
        b = new_branch(fam, iif, d, l4, dport, IS([(s, s)]),
                       IS([(sport, sport)]) if sport is not None else None,
                       IS([(mac_int(mac), mac_int(mac))]) if mac else None)
        b.mark = self.start_mark
        sure = self.tie_many is None
        return [(o, x.daddr, x.dport, sure and not x.unc) for x, o in self.pipelines(b)]


# --- listeners ---------------------------------------------------------------

class Listener(object):
    __slots__ = ("id", "proto", "addr", "port", "fams", "bind", "scope", "bad")

    def __init__(self):
        self.bad = None


# An item is ID:proto:ADDRESS:PORT. The port is split off at the last ":"
# (an IPv6 address has ":" in it too), and the address may be bracketed
# ("[::]", "[fe80::1%eth0]", "[fe80::1]%eth0"), which is how
# checks/network.sh writes every IPv6 one. The address is hex digits, "."
# and ":" (or "*"), checked by ipaddress; a %scope (an interface name) may
# follow it.
ITEM_RE = re.compile(r"^([0-9]{1,9}):(tcp|udp):(.+):([0-9]{1,5})\Z", re.S)
ADDR_RE = re.compile(r"^(?:\[([0-9A-Fa-f.:]+)(%[A-Za-z0-9_.@-]{1,15})?\]|([0-9A-Fa-f.:*]+))"
                     r"(%[A-Za-z0-9_.@-]{1,15})?\Z")
ID_RE = re.compile(r"^([0-9]{1,9}):(?:(tcp|udp):)?(?:.*:([0-9]{1,5}))?", re.S)


def parse_listener(item):
    """One --listeners item as a Listener; ValueError when it is not one."""
    m = ITEM_RE.match(item)
    if not m:
        raise ValueError("bad listener %r" % item[:80])
    port = int(m.group(4))
    if not 0 < port < 65536:
        raise ValueError("bad port in %r" % item[:80])
    a = ADDR_RE.match(m.group(3))
    if not a or (a.group(2) and a.group(4)):
        raise ValueError("bad address in %r" % item[:80])
    addr = a.group(1) if a.group(1) is not None else a.group(3)
    scope = (a.group(2) or a.group(4) or "")[1:]
    if a.group(1) is not None and ":" not in addr:
        raise ValueError("bad address in %r" % item[:80])    # only IPv6 is bracketed
    L = Listener()
    L.id, L.proto, L.port = m.group(1), m.group(2), port
    L.addr = addr + ("%" + scope if scope else "")
    L.scope = scope or None
    if addr == "*":
        L.fams, L.bind = (4, 6), None
    elif addr == "0.0.0.0":
        L.fams, L.bind = (4,), None
    elif addr == "::":
        L.fams, L.bind = (6,), None
    else:
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            raise ValueError("bad address in %r" % item[:80])
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        L.fams, L.bind = (ip.version,), int(ip)
    return L


def bad_listener(item, why):
    """A stand-in for an item parse_listener refused (its ID can be read):
    every family, any address, and the protocol and
    port when they can be read (port 0 when not), so that it is "unknown"
    and nothing takes its port for unused."""
    m = ID_RE.match(item)
    L = Listener()
    L.id, L.proto, L.addr, L.fams, L.bind, L.scope = m.group(1), m.group(2) or "", "?", (4, 6), None, None
    port = int(m.group(3)) if m.group(3) else 0
    L.port = port if 0 < port < 65536 else 0
    L.bad = clean(why)
    return L


def parse_listeners(spec, bad=None):
    """The listeners of SPEC. A bad item raises ValueError, or, when bad is
    a list and its ID can be read, is left out and its bad_listener and
    the reason are appended to bad. A spec that is too long, has too many
    items or one without an ID always raises."""
    if len(spec) > MAX_SPEC:
        raise ValueError("--listeners is longer than %d bytes" % MAX_SPEC)
    out = []
    items = [x for x in spec.split(",") if x]
    if len(items) > MAX_LISTENERS:
        raise ValueError("more than %d listeners" % MAX_LISTENERS)
    for item in items:
        try:
            out.append(parse_listener(item))
        except ValueError as e:
            if bad is None or not ID_RE.match(item):
                raise
            bad.append((bad_listener(item, str(e)), str(e)))
    return out


def nat_port(host, kind, v):
    """What a dnat/redirect statement does to the destination port:
    ("same",) it keeps it (or sends the packet to another host, where no
    local listener can get it), ("port", P) it sets P, ("unread",) it
    cannot be told (a map, a range, a concatenated addr . port map).
    tproxy hands the packet to a local socket on its port (or the packet's
    own) without changing the packet."""
    if kind == "tproxy":
        if not isinstance(v, dict):
            return ("unread",)
        if v.get("port") is None:
            return ("same",)
        n = num(v.get("port"))
        return ("port", n) if n is not None and 0 < n < 65536 else ("unread",)
    if not isinstance(v, dict):
        return ("same",) if kind == "redirect" and v is None else ("unread",)
    p = v.get("port")
    if p is None:
        a = v.get("addr")
        if a is None or kind == "redirect":
            return ("same",)
        if isinstance(a, str):
            return ("same",)
        # An address map: only plain addresses as its values keep the port
        # ("dnat ip to ip daddr . tcp dport map { ... : addr . port }" sets
        # both, with no "port" key).
        m = a.get("map") if isinstance(a, dict) else None
        data = m.get("data") if isinstance(m, dict) else None
        elems = data.get("set") if isinstance(data, dict) else None
        if isinstance(elems, list) and v.get("type_flags") is None and v.get("flags") is None \
                and all(isinstance(e, list) and len(e) == 2 and isinstance(e[1], str) for e in elems):
            return ("same",)
        return ("unread",)
    n = num(p)
    if n is None and isinstance(p, dict) and isinstance(p.get("range"), list) and len(p["range"]) == 2 \
            and num(p["range"][0]) is not None and num(p["range"][0]) == num(p["range"][1]):
        n = num(p["range"][0])
    if n is None or not 0 < n < 65536:
        return ("unread",)
    a = v.get("addr")
    if kind == "dnat" and isinstance(a, str):
        # A plain address that is not this host's: the packet goes away.
        ns = [(f, ip_int(a, f)) for f in (4, 6)]
        ns = [(f, x) for f, x in ns if x is not None]
        if ns and not any(host.is_local(f, x) for f, x in ns):
            return ("same",)
    return ("port", n)


def never_met(ev, m, l4, lan, rule):
    """A match no packet of protocol l4 from the LAN interfaces passes,
    whatever its ports: another protocol ("udp dport 53" for tcp), or only
    other interfaces."""
    op, left, right = m.get("op", "=="), m.get("left"), m.get("right")
    pl = left.get("payload") if isinstance(left, dict) else None
    if isinstance(pl, dict) and pl.get("protocol") in ("tcp", "udp") + OTHER_L4 and pl["protocol"] != l4:
        return True
    if left in (META_L4, IP_PROTO):
        return ev.test_val(("name", "l4proto"), l4, right, op, rule) is False
    for key, kind in (("iifname", "iface"), ("iif", "ifexact")):
        if left == {"meta": {"key": key}}:
            return all(ev.test_val(kind, i, right, op, rule) is False for i in lan)
    return False


def dnat_sources(ev, port, l4, lan, fams=(4, 6)):
    """(original destination ports that a dnat/redirect/tproxy turns into
    port, whether that cannot be told for sure, whether any such statement
    may hand a packet to port at all: one that keeps the port, sets port or
    cannot be read, the rules that make it unsure). tproxy counts as a
    redirect: it hands a packet sent to another port to the socket without
    changing it (the walk of that port meets the tproxy and is unknown), and
    so does any statement this tool does not read that may rewrite the
    packet (rewrites), such as an iptables REDIRECT. A rule whose target
    port is port, or cannot be read, must name the ports it takes in the
    same rule (a "dport ==" or "dport in" the sources can be read from);
    otherwise (no dport match, only "dport !=", a dport inside a
    concatenation, a dport matched in a chain that jumps to it) a packet to
    some other port could end at this one without being walked: unsure, so
    the listener is never said to be closed or limited for it. A dnat or
    redirect to port in a base chain on the input hook (the kernel refuses
    one there, so nft -j should never list it) is unsure too."""
    srcs, unsure, reach, refs = set(), False, False, []

    def odd(r):
        if r.ref() not in refs and len(refs) < 8:
            refs.append(r.ref())
    for key, c in ev.rs.chains.items():
        if c.family not in ("inet",) + tuple("ip" if f == 4 else "ip6" for f in fams):
            continue
        if c.base and c.hook not in ("prerouting", "input"):
            continue
        for r in c.rules:
            at = []         # where in the rule the packet may be sent to port
            for i, e in enumerate(r.expr):
                k, v = next(iter(e.items()))
                if k in NAT_STMTS:
                    t = nat_port(ev.host, k, v)
                    if t[0] == "unread" or (t[0] == "port" and t[1] == port):
                        at.append(i)
                    if t[0] != "port" or t[1] == port:
                        reach = True
            forbidden = bool(at) and c.base and c.hook == "input"
            for hook, on in ev.rs.on_hook.items():
                i = rewrites(r, hook, ev.rs) if key in on else None
                if i is not None:
                    reach = True
                    at.append(i)
            if not at:
                continue
            if forbidden:
                unsure = True
                odd(r)
                continue
            got_any = False
            before = [m for m in (e.get("match") for e in r.expr[:min(at)]) if isinstance(m, dict)]
            if any(never_met(ev, m, l4, lan, r) for m in before):
                continue
            for m in before:
                left = m.get("left")
                pl = left.get("payload") if isinstance(left, dict) else None
                if m.get("op", "==") not in ("==", "in") or not isinstance(pl, dict) or pl.get("field") != "dport" \
                        or pl.get("protocol") not in ("th", l4):
                    continue
                got = ev.rhs_is(m.get("right"), "port", r)
                if got is None:
                    unsure = True
                    odd(r)
                    continue
                got_any = True
                for lo, hi in got[0].iv[:64]:
                    srcs.add(lo)
                    if hi != lo:
                        unsure = True
                        odd(r)
                if len(got[0].iv) > 64:
                    unsure = True
                    odd(r)
            if not got_any:
                unsure = True
                odd(r)
    srcs.discard(port)
    if len(srcs) > 64:
        unsure = True
    return sorted(srcs)[:64], unsure, reach, refs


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
        if L.proto == "udp" and host.is_bcast(fam, n):
            # Bound to a multicast or broadcast address: datagrams sent
            # there (walked with that destination, never with certainty).
            return [n]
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


# Statements that leave a packet as it is: a base chain of nothing else
# (firewalld's dispatch by zone, while no zone forwards a port) forwards none.
PASSES = ("match", "counter", "log", "limit", "accept", "continue", "return", "jump", "goto")
# Where the kernel starts to treat addresses in another way (loopback,
# multicast and the reserved ones; link-local, site-local, multicast).
EDGES = {4: (127 << 24, 128 << 24, 224 << 24, 240 << 24, 0xffffffff), 6: (0xfe80 << 112, 0xfec0 << 112, 0xff00 << 112)}


def forwarding_rules(rs):
    """The rules of every base chain on prerouting that does anything to a
    packet, and of the chains it leads to."""
    keys = set()
    for c in rs.chains.values():
        if c.base and c.hook == "prerouting" and c.family in ("inet", "ip", "ip6"):
            ks = reachable(rs, [c])
            if c.policy != "accept" or any(r.odd is not None or any(next(iter(e)) not in PASSES for e in r.expr)
                                           for k in ks for r in rs.chains[k].rules):
                keys |= ks
    return [r for k, c in rs.chains.items() if k in keys for r in c.rules]


def foreign_addrs(ev, fam):
    """Addresses that are not this PC's, to walk when a dnat, redirect or
    tproxy may take a packet sent to one (a LAN device can send that to this
    PC as if it were its router): one no rule names, and one of each kind
    that the "daddr" matches of the rules that may matter for a forward
    (forwarding_rules) tell apart: addresses in the same of their networks
    and ranges meet the same rules. When there are more than MAX_FOREIGN, or
    a rule names them another way (a verdict map, a concatenation), fam is
    in ev.foreign_cut, with those rules, and the listener is unknown unless
    open."""
    if fam in ev.foreign:
        return ev.foreign[fam]
    daddr, no_one = {"payload": {"protocol": "ip" if fam == 4 else "ip6", "field": "daddr"}}, ip_int(NO_ONES[fam], fam)
    sets, refs, odd, cast = {}, [], [], False
    for r in forwarding_rules(ev.rs):
        for e in r.expr:
            k, v = next(iter(e.items()))
            left = v.get({"match": "left", "vmap": "key"}.get(k)) if isinstance(v, dict) else None
            # "fib daddr type broadcast" and the like name such addresses too;
            # "fib daddr type local" (Podman's) does not.
            for x in (left.get("concat") or (left,)) if isinstance(left, dict) else ():
                fib = x.get("fib") if isinstance(x, dict) else None
                if isinstance(fib, dict) and fib.get("result") == "type" and "daddr" in (fib.get("flags") or ()) \
                        and not (k == "match" and v.get("op") == "==" and v.get("right") == "local"):
                    cast = True
            if left == daddr or isinstance(left, dict) and daddr in (left.get("concat") or ()):
                got = ev.rhs_is(v.get("right"), fam, r) if k == "match" and left == daddr else None
                (refs if got else odd).append(r.ref())
                if got:
                    sets.setdefault(got[0], 1 << len(sets))
    # Every address where one kind may end and another start, with the sets
    # (as bits) that start or end there.
    at = dict.fromkeys(EDGES[fam] + (no_one,) + tuple(a + 1 for f, a, _i, _s in ev.host.addrs if f == fam)
                       + tuple(b + x for b in ev.host.bcasts if fam == 4 for x in (0, 1)), 0)
    for s, bit in sets.items():
        for a in (a for lo, hi in s.iv for a in (lo, hi + 1)):
            at[a] = at.get(a, 0) ^ bit
    out, inside = {}, 0
    for a in sorted(at):
        inside ^= at[a]
        # Loopback and broadcast ones too, when a rule names them: forwarded
        # before the kernel would drop them (IPv6's ::1 is dropped first).
        loop, bcast = fam == 4 and is_loop4(a), ev.host.is_bcast(fam, a) and (2 if is_mc(fam, a) else 1)
        kind = (inside, loop, bcast, addr_scope6(a) if fam == 6 else "global")
        if a <= FULL[fam][1] and (kind not in out or a == no_one) and (
                inside or cast and bcast or kind == (0, False, False, "global")) and (
                loop or (fam == 4 or a > 1) and not ev.host.is_local(fam, a)):
            out[kind] = a
    if odd or len(out) > MAX_FOREIGN:
        ev.foreign_cut[fam] = list(dict.fromkeys(odd or refs))[:8]
    ev.foreign[fam] = list(out.values())[:MAX_FOREIGN]
    return ev.foreign[fam]


def start_addrs(ev, L, fam, iif, nat):
    """[(address, extra)]: the candidates, and when a dnat, redirect or
    tproxy may hand packets to the listener's port (nat), also (extra) some
    addresses that are not this PC's (foreign_addrs), and for a listener
    bound to one address of this PC every address a packet for a wildcard
    listener could carry: a rule matching "ip daddr <another address>" may
    send it to the bound one. The walk keeps only the ways that end at an
    address the listener is on."""
    host = ev.host
    base = candidates(host, L, fam, iif)
    out = [(a, False) for a in base]
    if not nat or not base or (L.bind is not None and L.proto == "udp" and host.is_bcast(fam, L.bind)):
        return out
    out += [(a, True) for a in foreign_addrs(ev, fam)]
    ev.foreign_many += [x for x in ev.foreign_cut.get(fam, ()) if x not in ev.foreign_many]
    if L.bind is None:
        return out
    W = Listener()
    W.id, W.proto, W.addr, W.port, W.fams, W.bind, W.scope = L.id, L.proto, "*", L.port, L.fams, None, L.scope
    return out + [(a, True) for a in candidates(host, W, fam, iif) if a not in base]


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


def accepts(res):
    """What a result lets in for sure (and sends on), in a form that does not
    depend on how the walk split the regions: per family, interface, address,
    forwarded-from port and rate limit, the set of sources. A group split on
    more than one of source address, source port and MAC is kept as its
    parts: two such sets may be the same and compare as different, never the
    other way round."""
    groups = {}
    for b in res["ways"]:
        if not b.unc:
            groups.setdefault((b.fam, b.iif, b.daddr, b.odport if b.dnat else None, bool(b.rl)), []).append(b)
    for b in res.get("forwards") or []:
        groups.setdefault((b.fam, b.iif, b.daddr, b.dport, "forward", b.unc), []).append(b)
    out = {}
    for k, bs in groups.items():
        full = (IS([FULL[k[0]]]), FULL_SPORT, IS([MAC_FULL]))
        parts = set((b.saddr, b.sport, b.mac) for b in bs)
        split = [i for i in range(3) if any(p[i] != full[i] for p in parts)]
        if full in parts:
            out[k] = full
        elif len(split) == 1:
            i = split[0]
            out[k] = (i, IS.of([iv for p in parts for iv in p[i].iv]))
        else:
            out[k] = parts
    return out


def evaluate_listener(ev, L, lan):
    """{"verdict", "ratelimited", "reason", "ways", "forwards", "local",
    "unknowns", "denies"} for one listener: ways are the accepting branches;
    forwards those sent to its port and on to another address (DNAT), which
    make a verdict of closed or limited "unknown"; local the verdict without
    them; unknowns (family, iif, rule ref) where a branch ended in something
    it cannot evaluate; denies (family, rule ref) of certain drops and
    rejects (for explanations). With no LAN interface at all nothing can be
    said: unknown. When chains tie at one priority (hook_orders), every
    order is walked; when they do not all let the same devices in, or there
    are too many, unknown, with the chains named."""
    if not lan:
        return {"verdict": "unknown", "ratelimited": False, "reason": "no LAN interface to check from",
                "local": "unknown", "ways": [], "unknowns": [], "denies": [], "unsure": []}

    def tied(res, why, more=()):
        unsure = list(res["unsure"])
        for u in list(more) + ev.tied:
            if u not in unsure:
                unsure.append(u)
        return dict(res, verdict="unknown", local="unknown", unsure=unsure[:16],
                    reason="; ".join(x for x in (res["reason"], why) if x))
    try:
        ev.walk = 0
        res = _evaluate_listener(ev, L, lan)
        for ev.walk in range(1, ev.nwalks):
            alt = _evaluate_listener(ev, L, lan)
            if alt["verdict"] != res["verdict"] or accepts(alt) != accepts(res):
                return tied(res, "chains at the same priority may run in either order", alt["unsure"])
            # Open in both: what only this order leaves unsure is kept too.
            res = dict(res, **{k: list(dict.fromkeys(res[k] + alt[k])) for k in ("unsure", "unknowns")})
    finally:
        ev.walk = 0
    if ev.tie_many:
        if res["local"] in ("closed", "limited"):
            return tied(res, ev.tie_many)
        # Open in the one order walked: still said to be open (it is never
        # less than that by mistake), but its ways in may not be all.
        return dict(res, unsure=(res["unsure"] + ev.tied)[:16])
    return res


def _evaluate_listener(ev, L, lan):
    ev.reset()
    ev.foreign_many = []
    ways, maybe, reasons, unknowns, denies, unsure, forwards = [], False, [], [], [], [], []

    def named(u):
        if u is not None and u not in unsure and len(unsure) < 16:
            unsure.append(u)
    srcs, nat_unsure, nat_any, nat_refs = dnat_sources(ev, L.port, L.proto, lan, L.fams)
    if nat_unsure:
        maybe = True
        reasons.append("a forwarded port could not be read")
        for ref in nat_refs:
            named((ref, "outside"))
    walked = False
    for fam in L.fams:
        for iif in lan:
            for d, extra in start_addrs(ev, L, fam, iif, nat_any):
                walked = True
                for odp in [L.port] + srcs:
                    start = new_branch(fam, iif, d, L.proto, odp)
                    start.mark = ev.start_mark
                    start.bcast = L.proto == "udp" and L.bind is None and not extra
                    start.unc = (extra or L.bind is not None) and ev.host.is_bcast(fam, d) and L.proto == "udp"
                    start.ucause = "bcast" if start.unc else None
                    for b, outcome in ev.pipeline(start):
                        if extra and L.bind is not None and b.daddr != L.bind and (b.routed or b.nat_done):
                            # Sent to another address for good: never the
                            # bound listener's (nor its explanation).
                            continue
                        if outcome == "unknown":
                            maybe = True
                            named(b.uwhy or ((b.why, "outside") if b.why and b.why[3] != "policy" else None))
                            k = (b.fam, b.iif, b.why)
                            if k not in unknowns and len(unknowns) < 64:
                                unknowns.append(k)
                            continue
                        if outcome == "away":
                            # Its own port, sent on to another address (a
                            # container that publishes it): not the
                            # listener's, but not closed either.
                            if b.dnat and not extra and odp == L.port:
                                forwards.append(b)
                            continue
                        if outcome == "deny" and not b.unc:
                            if extra and b.daddr != L.bind:
                                continue
                            k = (b.fam, b.why)
                            if k not in denies and len(denies) < 64:
                                denies.append(k)
                            continue
                        if outcome != "accept" or b.dport != L.port:
                            continue
                        if L.bind is not None and b.daddr != L.bind:
                            continue
                        ways.append(b)
                        if b.unc:
                            maybe = True
                            named(b.uwhy)
    if not walked and (L.scope is None or L.scope in lan) and (
            L.bind is None or (not is_loopback_listener(L)
                               and not any(f in L.fams and i != "lo" for f, _a, i, _s in ev.host.addrs))):
        # A listener on every address, and not one address of this PC to
        # send to from the LAN: the addresses were not (all) read. A
        # listener bound to one address when no address of its family was
        # read on any interface but lo is the same: its address may be one
        # the read missed (closed only when addresses were read and its
        # address is not among them).
        maybe = True
        reasons.append("no address of this PC could be read for the LAN")
    if ev.foreign_many:
        maybe = True
        reasons.append("the rules that forward ports name more addresses than can be checked")
        for ref in ev.foreign_many:
            named((ref, "outside"))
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
    if verdict in ("closed", "limited") and L.proto == "udp" and 4 in L.fams and ev.host.bcast_unread \
            and (L.bind is None or not (ev.host.is_local(4, L.bind) or ev.host.is_bcast(4, L.bind))):
        # A datagram to the subnet's broadcast may pass where a unicast one
        # does not, and that broadcast could not be read: a socket on every
        # address gets it, and one on an address that is not this PC's may
        # be bound to that very broadcast.
        verdict = "unknown"
        reasons.append("the broadcast address of an IPv4 network of this PC could not be read")
    rl = bool(certain) and all(b.rl for b in certain)
    local = verdict
    if forwards and verdict in ("closed", "limited"):
        # Where it goes from there (the forward hook, the other device) is
        # not evaluated: it may be reachable.
        verdict = "unknown"
    return {"verdict": verdict, "local": local, "ratelimited": rl, "reason": "; ".join(reasons), "ways": ways,
            "forwards": forwards, "unknowns": unknowns, "denies": denies, "unsure": unsure}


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
        if rs.unsure and res["verdict"] != "open":
            # The whole ruleset is only partly known: never closed or
            # limited, and what makes it so is named.
            got = list(res.get("unsure") or [])
            res = dict(res, verdict="unknown", reason=rs.unsure[0] if res["verdict"] != "unknown" else res.get("reason") or rs.unsure[0],
                       unsure=got + [(ref, "outside", text) for ref, text in rs.odd_all[:8]])
        out.append((L, res))
    return out


# --- live collection ---------------------------------------------------------
#
# Three read-only commands, found on PATH (so tests can stub them), run with
# an argv list (no shell), a reduced environment, a timeout each and a cap
# on what is read: `nft -j list ruleset`, `ip -j addr show` and
# `busctl --system --json=short --auto-start=no call ...` (firewalld's
# D-Bus API; --auto-start=no so asking never starts a stopped firewalld).

CMD_TIMEOUT = 10.0
COLLECT_BUDGET = 20.0
ERR_CAP = 4096
BUS_CAP = 4 * 1024 * 1024
MAX_BUS_CALLS = 3000
MAX_NAMES = 256
MAX_BOUND = 1024                # interfaces, and sources, bound to one zone (read_bindings)
FWD_BUS = "org.fedoraproject.FirewallD1"
FWD_ROOT = "/org/fedoraproject/FirewallD1"
FWD_CONF = FWD_ROOT + "/config"


def child_env():
    env = {"PATH": os.environ.get("PATH") or "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
    bus = os.environ.get("DBUS_SYSTEM_BUS_ADDRESS")
    if bus:
        env["DBUS_SYSTEM_BUS_ADDRESS"] = bus
    return env


def run_capped(argv, cap=MAX_INPUT, timeout=CMD_TIMEOUT):
    """(status, stdout bytes, stderr text) of one read-only command. status is
    the exit code, or "missing", "error", "timeout" or "cap" (more than cap
    bytes on stdout; the command is killed)."""
    env = child_env()
    exe = shutil.which(argv[0], path=env["PATH"])
    if exe is None:
        return "missing", b"", ""
    try:
        p = subprocess.Popen([exe] + list(argv[1:]), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env=env, close_fds=True)
    except (OSError, ValueError):
        return "error", b"", ""
    out, err, n, ne, status = [], [], 0, 0, None
    end = time.monotonic() + timeout
    sel = selectors.DefaultSelector()
    try:
        sel.register(p.stdout, selectors.EVENT_READ, "o")
        sel.register(p.stderr, selectors.EVENT_READ, "e")
        while sel.get_map() and status is None:
            left = end - time.monotonic()
            if left <= 0:
                status = "timeout"
                break
            for key, _ev in sel.select(left):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    sel.unregister(key.fileobj)
                elif key.data == "o":
                    n += len(chunk)
                    if n > cap:
                        status = "cap"
                        break
                    out.append(chunk)
                elif ne < ERR_CAP:
                    err.append(chunk[:ERR_CAP - ne])
                    ne += len(chunk)
    except BaseException:       # the time budget's alarm: leave no child behind
        p.kill()
        status = "error"
        raise
    finally:
        sel.close()
        if status is not None:
            p.kill()
        try:
            rc = p.wait(timeout=max(0.5, end - time.monotonic()))
        except subprocess.TimeoutExpired:
            p.kill()
            rc = p.wait()
            status = status or "timeout"
        p.stdout.close()
        p.stderr.close()
    return (rc if status is None else status), b"".join(out), \
        b"".join(err).decode("utf-8", "replace")


def busctl_error(status, err):
    if status == "missing":
        return "busctl not found"
    if isinstance(status, str):
        return "busctl: %s" % status
    if re.search(r"ServiceUnknown|NameHasNoOwner|not provided by any|not activatable", err):
        return "no owner"
    return "busctl: exit %d: %s" % (status, (err.strip().splitlines() or [""])[0][:160])


class Collector(object):
    """Runs the read-only commands within one overall time budget."""

    def __init__(self, run=run_capped, clock=time.monotonic, budget=COLLECT_BUDGET):
        self.run, self.clock = run, clock
        self.end = clock() + budget
        self.calls = 0

    def cmd(self, argv, cap=MAX_INPUT):
        left = self.end - self.clock()
        if left <= 0:
            return "timeout", b"", ""
        return self.run(argv, cap, min(CMD_TIMEOUT, left))

    def bus(self, path, iface, method, sig=None, *params):
        """The parsed busctl answer, or {"error": reason}."""
        self.calls += 1
        if self.calls > MAX_BUS_CALLS:
            return {"error": "too many D-Bus calls"}
        argv = ["busctl", "--system", "--json=short", "--auto-start=no", "--timeout=5",
                "call", FWD_BUS, path, iface, method]
        if sig:
            argv += [sig] + [str(x) for x in params]
        st, out, err = self.cmd(argv, BUS_CAP)
        if st != 0:
            return {"error": busctl_error(st, err)}
        try:
            return json.loads(out)
        except (ValueError, RecursionError):
            return {"error": "busctl: bad JSON"}


def bus_names(ans):
    d = answer(ans)
    if not isinstance(d, list):
        return []
    # A name is passed to busctl as an argument: one starting with "-"
    # could read as an option, so it is not asked about (it stays unread).
    return [n for n in d if isinstance(n, str) and 0 < len(n) <= 256 and not n.startswith("-")][:MAX_NAMES + 1]


def service_names(s):
    """The services a zone or policy names: in its list, and in its rich rules."""
    rich = [rich_get(rich_parse(x) or [], ("service",))[1] for x in rich_rules(s)]
    return strs(s.get("services")) + [a["name"] for a in rich if a and a.get("name")]


def referenced_services(answers):
    return set(n for d in map(answer, answers) if isinstance(d, dict) for n in service_names(d))


def fetch_services(todo, get):
    out, todo = {}, sorted(n for n in todo if not n.startswith("-"))
    while todo and len(out) < MAX_NAMES:
        n = todo.pop()
        if n in out:
            continue
        out[n] = get(n)
        d = answer(out[n])
        if isinstance(d, dict):
            todo.extend(i for i in strs(d.get("includes")) if i not in out and not i.startswith("-"))
    return out


def collect_fwstate(c):
    """firewalld's runtime and permanent state over D-Bus, in the shape
    tests/fw/dumpstate.py writes (fwstate.json), without the oracle."""
    R, C, IF = FWD_ROOT, FWD_CONF, FWD_BUS
    rt = {"properties": c.bus(R, "org.freedesktop.DBus.Properties", "GetAll", "s", IF)}
    doc = {"format": 1, "runtime": rt, "permanent": {}}
    if "error" in rt["properties"]:
        return doc
    rt["default_zone"] = c.bus(R, IF, "getDefaultZone")
    rt["log_denied"] = c.bus(R, IF, "getLogDenied")
    rt["active_zones"] = c.bus(R, IF + ".zone", "getActiveZones")
    rt["direct"] = {"rules": c.bus(R, IF + ".direct", "getAllRules"),
                    "passthroughs": c.bus(R, IF + ".direct", "getAllPassthroughs"),
                    "chains": c.bus(R, IF + ".direct", "getAllChains")}
    rt["zones"] = dict((z, c.bus(R, IF + ".zone", "getZoneSettings2", "s", z))
                       for z in bus_names(c.bus(R, IF + ".zone", "getZones")))
    rt["policies"] = dict((p, c.bus(R, IF + ".policy", "getPolicySettings", "s", p))
                          for p in bus_names(c.bus(R, IF + ".policy", "getPolicies")))
    rt["ipsets"] = dict((i, {"settings": c.bus(R, IF + ".ipset", "getIPSetSettings", "s", i),
                             "entries": c.bus(R, IF + ".ipset", "getEntries", "s", i)})
                        for i in bus_names(c.bus(R, IF + ".ipset", "getIPSets")))
    rt["services"] = fetch_services(
        referenced_services(list(rt["zones"].values()) + list(rt["policies"].values())),
        lambda n: c.bus(R, IF, "getServiceSettings2", "s", n))
    pm = doc["permanent"]
    pm["properties"] = c.bus(C, "org.freedesktop.DBus.Properties", "GetAll", "s", IF + ".config")
    pm["direct"] = c.bus(C, IF + ".config.direct", "getSettings")

    def one(getter, sub, settings, n):
        obj = answer(c.bus(C, IF + ".config", getter, "s", n))
        if not isinstance(obj, str) or not re.match(r"^/org/fedoraproject/FirewallD1/config/[A-Za-z0-9_/]+$", obj):
            return {"error": "no object path"}
        return c.bus(obj, IF + ".config." + sub, settings)

    for kind, lister, getter, sub, settings in (
            ("zones", "getZoneNames", "getZoneByName", "zone", "getSettings2"),
            ("policies", "getPolicyNames", "getPolicyByName", "policy", "getSettings"),
            ("ipsets", "getIPSetNames", "getIPSetByName", "ipset", "getSettings")):
        pm[kind] = dict((n, one(getter, sub, settings, n))
                        for n in bus_names(c.bus(C, IF + ".config", lister)))
    pm["services"] = fetch_services(
        referenced_services(list(pm["zones"].values()) + list(pm["policies"].values())),
        lambda n: one("getServiceByName", "service", "getSettings2", n))
    return doc


# --- firewalld state ---------------------------------------------------------

SIG_RE = re.compile(r"^[a-z{}()]{1,64}$")


def unwrap(v, depth=0):
    """busctl --json=short values without their {"type", "data"} wrappers."""
    if depth > 32:
        raise BadInput("D-Bus answer nested too deeply")
    if isinstance(v, dict) and set(v) == {"type", "data"} and isinstance(v["type"], str) \
            and SIG_RE.match(v["type"]):
        return unwrap(v["data"], depth + 1)
    if isinstance(v, dict):
        return dict((k, unwrap(x, depth + 1)) for k, x in v.items())
    if isinstance(v, list):
        return [unwrap(x, depth + 1) for x in v]
    return v


def answer(a):
    """The first value of a busctl answer, unwrapped; None for an error."""
    if not isinstance(a, dict) or "error" in a or not isinstance(a.get("type"), str):
        return None
    d = a.get("data")
    if not isinstance(d, list) or not d:
        return None
    try:
        return unwrap(d[0])
    except BadInput:
        return None


def strs(v):
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def pairs(v):
    """[[a, b], ...] of strings (ports, source ports) from a settings value."""
    out = []
    for e in v if isinstance(v, list) else []:
        if isinstance(e, list) and len(e) == 2 and all(isinstance(x, str) for x in e):
            out.append((e[0], e[1]))
    return out


def rich_rules(s):
    """A zone's (rules_str) or a policy's (rich_rules) rich rules."""
    return strs(s.get("rules_str")) or strs(s.get("rich_rules"))


def ipset_info(settings, entries=None):
    """{"type", "options", "entries"} from an ipset settings tuple
    (version, short, description, type, options, entries); None if unreadable."""
    if not isinstance(settings, list) or len(settings) < 6:
        return None
    opts = settings[4] if isinstance(settings[4], dict) else {}
    ents = strs(entries) if isinstance(entries, list) else strs(settings[5])
    return {"type": settings[3] if isinstance(settings[3], str) else "",
            "options": dict((str(k), str(v)) for k, v in opts.items()), "entries": ents}


class FwState(object):
    """What firewalld says, runtime and permanent (saved)."""

    def __init__(self):
        self.state, self.reason, self.version, self.backend = "unread", "", "", ""
        self.default_zone = self.p_default_zone = None
        self.log_denied = self.p_log_denied = None
        self.active = {}
        self.zones, self.pzones, self.policies, self.ppolicies = {}, {}, {}, {}
        self.ipsets, self.pipsets, self.services, self.pservices = {}, {}, {}, {}
        self.direct = self.pdirect = None

    @classmethod
    def unread(cls, reason, state="unread"):
        st = cls()
        st.state, st.reason = state, reason
        return st

    @classmethod
    def from_doc(cls, doc):
        st = cls()
        if not isinstance(doc, dict) or not isinstance(doc.get("runtime"), dict):
            return cls.unread("not a firewalld state document")
        rt = doc["runtime"]
        pm = doc.get("permanent") if isinstance(doc.get("permanent"), dict) else {}
        props = answer(rt.get("properties"))
        if not isinstance(props, dict):
            err = rt.get("properties", {}).get("error") if isinstance(rt.get("properties"), dict) else None
            if err == "no owner":
                return cls.unread("firewalld is not running", "stopped")
            return cls.unread(str(err or "no answer from firewalld"))
        state = props.get("state")
        st.state = "running" if state == "RUNNING" else "unread"
        if st.state != "running":
            st.reason = "firewalld state is %s" % (state if isinstance(state, str) else "?")
        st.version = props.get("version") if isinstance(props.get("version"), str) else ""
        pprops = answer(pm.get("properties"))
        pprops = pprops if isinstance(pprops, dict) else {}
        for k in ("FirewallBackend", "DefaultZone", "LogDenied"):
            if not isinstance(pprops.get(k), str):
                pprops[k] = None
        # The collector reads one more than MAX_NAMES of each: a zone, policy
        # or ipset left out would be taken for one that is not there.
        for what, names in [("active zones", answer(rt.get("active_zones")))] + [
                (k, v.get(k)) for v in (rt, pm) for k in ("zones", "policies", "ipsets")]:
            if isinstance(names, dict) and len(names) > MAX_NAMES:
                return cls.unread("more than %d %s" % (MAX_NAMES, what))
        st.backend = pprops["FirewallBackend"] or ""
        st.p_default_zone, st.p_log_denied = pprops["DefaultZone"], pprops["LogDenied"]
        dz, ld = answer(rt.get("default_zone")), answer(rt.get("log_denied"))
        st.default_zone = dz if isinstance(dz, str) else None
        st.log_denied = ld if isinstance(ld, str) else None
        act = answer(rt.get("active_zones"))
        if isinstance(act, dict):
            for z, a in act.items():
                if isinstance(a, dict):
                    st.active[z] = {"interfaces": strs(a.get("interfaces")),
                                    "sources": strs(a.get("sources"))}
        for src, dst in ((rt.get("zones"), st.zones), (pm.get("zones"), st.pzones),
                         (rt.get("policies"), st.policies), (pm.get("policies"), st.ppolicies),
                         (rt.get("services"), st.services), (pm.get("services"), st.pservices)):
            if isinstance(src, dict):
                for n, a in src.items():
                    s = answer(a)
                    dst[n] = s if isinstance(s, dict) else None
        if isinstance(rt.get("ipsets"), dict):
            for n, a in rt["ipsets"].items():
                a = a if isinstance(a, dict) else {}
                st.ipsets[n] = ipset_info(answer(a.get("settings")), answer(a.get("entries")))
        if isinstance(pm.get("ipsets"), dict):
            for n, a in pm["ipsets"].items():
                st.pipsets[n] = ipset_info(answer(a))
        d = rt.get("direct") if isinstance(rt.get("direct"), dict) else {}
        parts = [answer(d.get(k)) for k in ("chains", "rules", "passthroughs")]
        st.direct = parts if all(isinstance(x, list) for x in parts) else None
        pd = answer(pm.get("direct"))
        st.pdirect = pd if isinstance(pd, list) and len(pd) == 3 else None
        return st

    def zone(self, z):
        return self.zones.get(z)

    def settings_of(self, kind, name):
        return (self.zones if kind in ("zone", "target") else self.policies).get(name)


# --- single devices ----------------------------------------------------------

def addr_single(s):
    """True when a source is one device: an address with no prefix, /32 or
    /128 (or a dotted netmask of all ones), or a MAC address."""
    if not isinstance(s, str):
        return False
    if mac_int(s) is not None:
        return True
    a, sep, p = s.partition("/")
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return False
    if not sep:
        return True
    bits = 32 if ip.version == 4 else 128
    if p.isdigit():
        return int(p) == bits
    if ip.version == 4:
        try:
            return int(ipaddress.IPv4Address(p)) == 0xffffffff
        except ValueError:
            return False
    return False


def ipset_devices(x):
    """An ipset's entries (ipset_info) are all single devices now. A
    hash:net one can get a network later: every check reads it again."""
    return x["type"] in ("hash:ip", "hash:mac", "hash:net") and x["options"].get("netmask", "32") in ("32", "128") \
        and all(addr_single(e) for e in x["entries"])


def ipset_single(st, name, empty=False):
    """The ipset holds single devices only, saved and as it runs now: the
    same type in both, no timeout, every entry one device (ipset_devices),
    and some saved entry (or empty)."""
    rt, pm = st.ipsets.get(name), st.pipsets.get(name)
    return bool(rt and pm) and rt["type"] == pm["type"] and (empty or bool(pm["entries"])) \
        and all(ipset_devices(x) and "timeout" not in x["options"] for x in (rt, pm))


def source_single(st, s):
    if isinstance(s, str) and s.startswith("ipset:"):
        return ipset_single(st, s[6:])
    return addr_single(s)


def sources_single(st, srcs):
    """Every source is one device (a /24 or /64 is the whole network)."""
    return bool(srcs) and all(source_single(st, s) for s in srcs)


# --- rich rules (a small reader; firewall.core.rich is optional) ------------

RICH_TOK = re.compile(r'\s*(NOT|[A-Za-z][A-Za-z0-9_-]*)(?:=(?:"([^"]*)"|([^\s"]+)))?')
RICH_SECTIONS = ("rule", "source", "destination", "service", "port", "protocol", "icmp-block",
                 "icmp-type", "masquerade", "forward-port", "source-port", "log", "nflog",
                 "audit", "accept", "reject", "drop", "mark", "limit", "tcp-mss-clamp")
RICH_ELEMENTS = ("service", "port", "protocol", "icmp-block", "icmp-type", "masquerade",
                 "forward-port", "source-port", "tcp-mss-clamp")
RICH_ACTIONS = ("accept", "reject", "drop", "mark")


def rich_parse(text):
    """[(section, {attr: value})] of a rich rule, or None if it cannot be read."""
    if not isinstance(text, str) or len(text) > 4096:
        return None
    out, pos = [], 0
    while text[pos:].strip():
        m = RICH_TOK.match(text, pos)
        if not m or m.end() == pos:
            return None
        pos = m.end()
        key = m.group(1)
        val = m.group(2) if m.group(2) is not None else m.group(3)
        if key == "NOT":
            if not out:
                return None
            out[-1][1]["NOT"] = True
        elif val is None:
            if key not in RICH_SECTIONS:
                return None
            out.append((key, {}))
        else:
            if not out:
                return None
            out[-1][1][key] = val
    if not out or out[0][0] != "rule":
        return None
    return out


def rich_get(parsed, names):
    for k, a in parsed:
        if k in names:
            return k, a
    return None, None


def rich_action(parsed):
    act, lim = None, None
    for i, (k, _a) in enumerate(parsed):
        if k in RICH_ACTIONS:
            act = k
            if i + 1 < len(parsed) and parsed[i + 1][0] == "limit":
                lim = parsed[i + 1][1]
    return act, lim


# --- zones -------------------------------------------------------------------

ZNAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")
WIDE_PROTOS = ("tcp", "udp", "sctp", "dccp")
SYNTH_IF = "bsc-unbound0"     # an interface no zone is bound to


def zname(n):
    """A zone or policy name for output: raw when ^[A-Za-z0-9_-]+$, else
    every other character as "?"."""
    if not isinstance(n, str) or not n:
        return "?"
    return clean("".join(ch if re.match(r"[A-Za-z0-9_-]", ch) else "?" for ch in n))


def port_text(p):
    return "%s/%s" % p


def service_ports(st, name):
    """The port entries of a service and of the services it includes."""
    out, todo, seen = [], [name], set()
    while todo:
        n = todo.pop(0)
        if n not in seen:
            seen.add(n)
            svc = st.services.get(n) or {}
            out += [port_text(p) for p in pairs(svc.get("ports"))]
            todo += strs(svc.get("includes"))
    return out


def zone_open(st, s, target=True):
    """Every port entry the zone opens, the way 1.6's _fw_zone_open spelled
    them: its own ports (as saved), each service's ports (services sorted, as
    --list-all prints them, with those they include), then "1-65535/P" for
    each whole protocol (sorted). "ALL" for target ACCEPT, unless target
    is False (then only what its own entries open)."""
    if target and s.get("target") == "ACCEPT":
        return "ALL"
    out = [port_text(p) for p in pairs(s.get("ports"))]
    for name in sorted(strs(s.get("services"))):
        out += service_ports(st, name)
    for p in sorted(strs(s.get("protocols"))):
        if p in WIDE_PROTOS:
            out.append("1-65535/" + p)
    return out


def wide_ranges(entries):
    """The port ranges of 1000 ports or more (1.6's _wide_ranges)."""
    out = []
    for e in entries if isinstance(entries, list) else []:
        rng = e.rpartition("/")[0]
        lo, sep, hi = rng.partition("-")
        if sep and lo.isdigit() and hi.isdigit() and int(hi) - int(lo) + 1 >= 1000:
            out.append(e)
    return out


def rich_wide(st, s):
    """Ranges a rich rule of the zone accepts from everyone or a network
    ("all" for every port), in rule order."""
    out = []
    for text in rich_rules(s):
        r = rich_parse(text)
        if r is None:
            continue
        act, _lim = rich_action(r)
        if act != "accept":
            continue
        _k, src = rich_get(r, ("source",))
        if src and not src.get("NOT"):
            one = src.get("address") or src.get("mac")
            if one is not None and addr_single(one):
                continue
            if src.get("ipset") is not None and ipset_single(st, src["ipset"]):
                continue
        el, a = rich_get(r, RICH_ELEMENTS)
        if el is None:
            cands = ["all"]
        elif el == "port":
            cands = wide_ranges(["%s/%s" % (a.get("port"), a.get("protocol"))])
        elif el == "service":
            cands = wide_ranges(service_ports(st, a.get("name")))
        elif el == "protocol" and a.get("value") in WIDE_PROTOS:
            cands = ["1-65535/" + a["value"]]
        else:
            cands = []
        for c in cands:
            if c not in out:
                out.append(c)
    return out


def zone_eval_ifaces(st, z, lan):
    """Interfaces whose new connections can get zone z."""
    act = st.active.get(z) or {}
    ifs = [i for i in act.get("interfaces", []) if IFACE_RE.match(i)]
    if act.get("sources") or z == st.default_zone:
        bound = set(i for a in st.active.values() for i in a.get("interfaces", []))
        ifs += [i for i in lan if i not in bound and i not in ifs]
    return ifs or [SYNTH_IF]


def synth_listener(proto, port):
    L = Listener()
    L.id, L.proto, L.addr, L.port, L.fams, L.bind, L.scope = "z", proto, "*", port, (4, 6), None, None
    return L


def entry_spans(entry):
    """[(proto, lo, hi)] of a wide entry ("all": every tcp and udp port)."""
    if entry == "all":
        return [(p, 1, 65535) for p in ("tcp", "udp")]
    rng, _s, proto = entry.rpartition("/")
    lo, _s, hi = rng.partition("-")
    if proto not in ("tcp", "udp") or not lo.isdigit() or not hi.isdigit():
        return []
    lo, hi = int(lo), int(hi)
    return [(proto, lo, hi)] if 0 < lo <= hi < 65536 else []


def ruleset_numbers(rs):
    """Every number from 0 to 65535 written anywhere in the ruleset's rules
    and sets (a port, a range end, a mark, anything): two ports with none
    of these between them are matched alike by every rule."""
    if rs.numbers is not None:
        return rs.numbers
    out, todo = set(), []
    todo.extend(r.expr for c in rs.chains.values() for r in c.rules)
    todo.extend(x.get("elem") for x in rs.sets.values())
    while todo:
        v = todo.pop()
        if isinstance(v, dict):
            todo.extend(v.values())
        elif isinstance(v, list):
            todo.extend(v)
        else:
            n = num(v)
            if n is not None and 0 <= n <= 65535:
                out.add(n)
    rs.numbers = out
    return out


def port_classes(numbers, lo, hi, cap=CONFIRM_CLASSES):
    """One port per class of lo..hi: lo, and each port where a number of
    the ruleset starts or ends a class (n, and n + 1 for "<= n" and range
    ends). None when there are more than cap."""
    cuts = set((lo,))
    for n in numbers:
        for x in (n, n + 1):
            if lo < x <= hi:
                cuts.add(x)
                if len(cuts) > cap:
                    return None
    return sorted(cuts)


def confirm_entry(ev, ex, z, entry, ifs, why=None):
    """True when the evaluator finds a way in through zone z on some port
    of entry, or cannot tell (fail safe). Every port is matched alike to
    the next number written in the ruleset, so one port of each such class
    is tried; with more classes than CONFIRM_CLASSES, or an entry that
    cannot be read, True. why gets the rules that made it unsure (the
    listeners' "unsure")."""
    spans = entry_spans(entry)
    if not spans:
        return True
    if ev.rs.unsure:
        if why is not None:
            why.extend((ref, "outside", text) for ref, text in ev.rs.odd_all[:8])
        return True
    nums = ruleset_numbers(ev.rs)
    for proto, lo, hi in spans:
        tries = port_classes(nums, lo, hi)
        if tries is None:
            return True
        for port in tries:
            res = evaluate_listener(ev, synth_listener(proto, port), ifs)
            if res["unknowns"] or res["local"] == "unknown":
                if why is not None:
                    why.extend(res.get("unsure") or [])
                return True
            for b in res["ways"]:
                if ex.zone_decides(b, z):
                    return True
    return False


def confirm_target(ev, ex, z, ifs):
    """True when the target of zone z, which is ACCEPT, lets a port in, or
    that cannot be told (fail safe). A rule of the zone may reject the rest
    before the target is reached: NetworkManager's nm-shared (a shared
    connection, a hotspot) ends in 'rule priority="32767" reject'. One port
    of each class the ruleset tells apart is tried; what cannot be told
    counts for a class of 1000 ports or more (a port of its own, such as one
    a rule not read here names, says nothing about the target)."""
    tries = None if ev.rs.unsure else port_classes(ruleset_numbers(ev.rs), 1, 65535)
    if tries is None:
        return True
    for proto in ("tcp", "udp"):
        for port, end in zip(tries, tries[1:] + [65536]):
            res = evaluate_listener(ev, synth_listener(proto, port), ifs)
            if end - port >= 1000 and (res["unknowns"] or res["local"] == "unknown") or any(
                    ex.zone_decides(b, z) and not ex.zone_decides(b, z, target=False) for b in res["ways"]):
                return True
    return False


def zone_records(st, ev, ex, lan, notes):
    """[dict] for the default zone and every active zone (the Z records)."""
    out = []
    names = set(st.active)
    if st.default_zone:
        names.add(st.default_zone)
    for z in sorted(names):
        s = st.zone(z)
        flags = []
        if z == st.default_zone:
            flags.append("default")
        if z in st.active:
            flags.append("active")
        if not isinstance(s, dict):
            flags.append("unread")
        elif len(st.services) >= MAX_NAMES or None in map(rich_parse, rich_rules(s)):
            # More services than fetch_services reads, or a rich rule that
            # cannot be read: those may open anything. What the zone is
            # known to open stays known.
            flags.append("partly")
        if not ZNAME_RE.match(z):
            flags.append("oddname")
        act = st.active.get(z) or {}
        rec = {"zone": z, "flags": flags, "target": "", "ifaces": act.get("interfaces", []),
               "sources": act.get("sources", []), "single": False, "wide": [], "wide_rich": [],
               "services": [], "ports": [], "protocols": [], "confirmed": False, "unsure": []}
        out.append(rec)
        if not isinstance(s, dict):
            continue
        srcs = strs(s.get("sources")) or rec["sources"]
        rec.update(target=s.get("target") if isinstance(s.get("target"), str) else "",
                   ifaces=strs(s.get("interfaces")) or rec["ifaces"], sources=srcs,
                   single=sources_single(st, srcs),
                   services=sorted(strs(s.get("services"))),
                   ports=[port_text(p) for p in pairs(s.get("ports"))],
                   protocols=sorted(strs(s.get("protocols"))))
        opened = zone_open(st, s)
        if opened == "ALL" and ev is not None:
            try:
                if not confirm_target(ev, ex, z, zone_eval_ifaces(st, z, lan)):
                    flags.append("restclosed")
                    opened = zone_open(st, s, target=False)
            except (Budget, RecursionError):
                notes.append("zone %s: its target was not confirmed (time or size bound)" % zname(z))
        wide = [] if opened == "ALL" else wide_ranges(opened)
        wrich = rich_wide(st, s)
        if ev is not None and (wide or wrich):
            ifs = zone_eval_ifaces(st, z, lan)
            try:
                why = []
                wide = [e for e in wide if confirm_entry(ev, ex, z, e, ifs, why)]
                wrich = [e for e in wrich if confirm_entry(ev, ex, z, e, ifs, why)]
                rec["confirmed"] = True
                for u in why:
                    if u not in rec["unsure"] and len(rec["unsure"]) < 8:
                        rec["unsure"].append(u)
            except (Budget, RecursionError):
                notes.append("zone %s: the wide ranges were not confirmed (time or size bound)" % zname(z))
        rec["wide"], rec["wide_rich"] = wide, wrich
    return out


# --- zone entries: narrowing a zone, unused port entries (plan 2.7, 2.8) ----
#
# An entry is "port:P/PROTO" or "port:P-Q/PROTO" (one of the zone's own port
# entries), "protocol:NAME" or "service:NAME". firewalld (2.x, nftables)
# turns each into plain accept rules in the zone's chain filter_IN_<zone>_allow:
# "tcp dport 22 accept", "ip6 daddr fe80::/64 udp dport 546 accept" (a
# service with a destination), "meta l4proto udp accept". To see what the
# zone lets in without some entries, those rules are left out of the
# evaluation ("report --zone Z --drop ENTRIES"). An entry is mapped only
# when the plain accept rules of its kind in that chain are exactly as many
# as the zone's settings make; otherwise it is not mapped, and the caller
# leaves it to manual steps.

PORT_ENTRY_RE = re.compile(r"^([0-9]{1,5})(?:-([0-9]{1,5}))?/(tcp|udp|sctp|dccp)\Z")
PROTO_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}\Z")
SVC_NAME_RE = re.compile(r"^[A-Za-z0-9_.+][A-Za-z0-9_.+-]{0,63}\Z")
MAX_ENTRIES = 256


def port_range(text):
    """(lo, hi) of "22" or "1025-65535", or None."""
    lo, sep, hi = (text or "").partition("-")
    if not lo.isdigit() or (sep and not hi.isdigit()) or len(lo) > 5 or len(hi) > 5:
        return None
    lo, hi = int(lo), int(hi) if sep else int(lo)
    return (lo, hi) if 0 < lo <= hi < 65536 else None


def parse_entries(text):
    """[(kind, value)] from "port:P[-Q]/PROTO,protocol:NAME,service:NAME"."""
    out = []
    for x in [x for x in (text or "").split(",") if x]:
        kind, sep, val = x.partition(":")
        ok = False
        if sep and kind == "port":
            m = PORT_ENTRY_RE.match(val)
            if m and port_range(val.rpartition("/")[0]) is not None:
                rng = port_range(val.rpartition("/")[0])
                val = ("%d" % rng[0] if rng[0] == rng[1] else "%d-%d" % rng) + "/" + m.group(3)
                ok = True
        elif sep and kind == "protocol":
            ok = bool(PROTO_NAME_RE.match(val))
        elif sep and kind == "service":
            ok = bool(SVC_NAME_RE.match(val))
        if not ok:
            raise ValueError("bad entry %r" % x[:60])
        if (kind, val) not in out:
            out.append((kind, val))
    if len(out) > MAX_ENTRIES:
        raise ValueError("more than %d entries" % MAX_ENTRIES)
    return out


def entry_text(e):
    return "%s:%s" % e


def _net_key(v):
    """Canonical network text ("224.0.0.251/32") of an address, a prefix
    (an nft {"prefix": ...} or "a/n"), or None."""
    if isinstance(v, dict) and isinstance(v.get("prefix"), dict):
        v = "%s/%s" % (v["prefix"].get("addr"), v["prefix"].get("len"))
    if not isinstance(v, str):
        return None
    try:
        return str(ipaddress.ip_network(v, strict=False))
    except ValueError:
        return None


def _port_key(text):
    r = port_range(text)
    if r is None:
        return None
    return "%d" % r[0] if r[0] == r[1] else "%d-%d" % r


def rule_key(rule):
    """The element a plain accept rule of a zone's _allow chain stands for:
    ("proto", NAME), or ("port", PROTO, "lo[-hi]", destination or None);
    None for any other rule."""
    ex = rule.expr if rule is not None else []
    if len(ex) not in (2, 3) or list(ex[-1]) != ["accept"]:
        return None
    ms = []
    for e in ex[:-1]:
        m = e.get("match")
        if not isinstance(m, dict) or m.get("op", "==") != "==" or not isinstance(m.get("left"), dict) \
                or len(m["left"]) != 1:
            return None
        ms.append(m)
    daddr = None
    if len(ms) == 2:
        pl = ms[0]["left"].get("payload")
        if not isinstance(pl, dict) or pl.get("field") != "daddr" or pl.get("protocol") not in ("ip", "ip6"):
            return None
        daddr = _net_key(ms[0].get("right"))
        if daddr is None:
            return None
        ms = ms[1:]
    left, right = ms[0]["left"], ms[0].get("right")
    pl, meta = left.get("payload"), left.get("meta")
    if isinstance(pl, dict) and pl.get("field") == "dport" and pl.get("protocol") in WIDE_PROTOS:
        v = port_value(right)
        return ("port", pl["protocol"], v, daddr) if v is not None else None
    if isinstance(meta, dict) and meta.get("key") == "l4proto" and daddr is None and not isinstance(right, dict):
        n = norm_name(right, "l4proto")
        return ("proto", n) if n else None
    return None


def service_keys(st, name, depth=0):
    """The rule keys a service makes in a zone (its includes too), or None
    when it has something this does not map (source ports, an odd
    destination, includes too deep, settings that cannot be read)."""
    s = st.services.get(name)
    if not isinstance(s, dict) or depth > 8:
        return None
    if pairs(s.get("source_ports")):
        return None
    dest = s.get("destination") if isinstance(s.get("destination"), dict) else {}
    dests = []
    for fam in sorted(dest):
        k = _net_key(dest[fam]) if fam in ("ipv4", "ipv6") else None
        if k is None:
            return None
        dests.append(k)
    out = []
    for port, proto in pairs(s.get("ports")):
        pk = _port_key(port)
        if pk is None or proto not in WIDE_PROTOS:
            return None
        out += [("port", proto, pk, d) for d in (dests or [None])]
    for p in strs(s.get("protocols")):
        if dests:
            return None
        out.append(("proto", p))
    for inc in strs(s.get("includes")):
        got = service_keys(st, inc, depth + 1)
        if got is None:
            return None
        out += got
    return out


def zone_keys(st, s):
    """({rule key: how many rules the zone's settings make}, set of keys a
    rich rule may also make in a way this does not count)."""
    cnt, unsure = {}, set()

    def add(keys):
        for k in keys:
            cnt[k] = cnt.get(k, 0) + 1

    for port, proto in pairs(s.get("ports")):
        add([("port", proto, _port_key(port), None)])
    for p in strs(s.get("protocols")):
        add([("proto", p)])
    for n in strs(s.get("services")):
        keys = service_keys(st, n)
        if keys is None:
            unsure.add(("service", n))
        else:
            add(keys)
    for text in rich_rules(s):
        r = rich_parse(text)
        if r is None:
            unsure.add("rich")
            continue
        act, lim = rich_action(r)
        if act != "accept" or rich_get(r, ("source",))[0] is not None or r[0][1].get("family"):
            continue        # another shape: a source or family match, or no accept
        el, a = rich_get(r, RICH_ELEMENTS)
        keys = []
        if el == "port" and _port_key(a.get("port")) is not None:
            keys = [("port", a.get("protocol"), _port_key(a.get("port")), None)]
        elif el == "protocol":
            keys = [("proto", a.get("value"))]
        elif el == "service":
            keys = service_keys(st, a.get("name")) or []
        if lim is not None:
            continue        # its rule has a limit: another shape
        if rich_get(r, ("destination",))[0] is not None:
            unsure.update(("port",) + k[1:3] if k[0] == "port" else k for k in keys)
            continue
        add(keys)
    return cnt, unsure


def has_entry(s, kind, val):
    if kind == "port":
        port, _s, proto = val.rpartition("/")
        return any(proto == p and _port_key(x) == port for x, p in pairs(s.get("ports")))
    if kind == "protocol":
        return val in strs(s.get("protocols"))
    return val in strs(s.get("services"))


def port_overlaps(val, s, skip=()):
    """The zone's own port entry (other than those in skip) that shares a
    port with the entry val ("P[-Q]/PROTO"), or None."""
    rng, _s, proto = val.rpartition("/")
    a = port_range(rng)
    for x, p in pairs(s.get("ports")):
        b = port_range(x)
        if p == proto and b and a and ("port", "%s/%s" % (_port_key(x), p)) not in skip \
                and b[0] <= a[1] and a[0] <= b[1]:
            return "%s/%s" % (x, p)
    return None


def allow_chain(rs, zone):
    return rs.chains.get(("inet", "firewalld", "filter_IN_%s_allow" % zone))


def entry_refs(rs, st, zone, entries):
    """(refs of the rules the entries make in the zone's _allow chain, None)
    or (None, why they cannot be mapped). The entries must be in the zone's
    running settings."""
    s = st.zone(zone) if ZNAME_RE.match(zone or "") else None
    if not isinstance(s, dict):
        return None, "zone %s could not be read" % zname(zone)
    need = {}
    for kind, val in entries:
        if not has_entry(s, kind, val):
            return None, "%s is not in zone %s" % (clean(entry_text((kind, val))), zname(zone))
        if kind == "port":
            port, _s, proto = val.rpartition("/")
            keys = [("port", proto, port, None)]
        elif kind == "protocol":
            keys = [("proto", val)]
        else:
            keys = service_keys(st, val)
            if keys is None:
                return None, "the rules of service %s in zone %s cannot be told apart" % (clean(val), zname(zone))
        for k in keys:
            need[k] = need.get(k, 0) + 1
    chain = allow_chain(rs, zone)
    if chain is None:
        # No rules for the zone in the running firewall (it filters
        # nothing now): leaving out its entries changes nothing.
        return [], None
    have = {}
    for r in chain.rules:
        k = rule_key(r)
        if k is not None:
            have.setdefault(k, []).append(r.ref())
    want, unsure = zone_keys(st, s)
    if "rich" in unsure:
        return None, "a rich rule of zone %s cannot be read" % zname(zone)
    refs = []
    for k, n in sorted(need.items(), key=lambda x: json.dumps(x[0])):
        if (k[0] == "port" and ("port",) + k[1:3] in unsure) or (k[0] == "proto" and k in unsure) \
                or any(u[0] == "service" for u in unsure):
            return None, "zone %s has rules for %s that cannot be told apart" % (zname(zone), _key_text(k))
        got = have.get(k, [])
        if len(got) != want.get(k, 0) or n > len(got):
            return None, "the rules for %s in zone %s are not as its settings say" % (_key_text(k), zname(zone))
        refs += got[:n]
    return refs, None


def _key_text(k):
    if k[0] == "proto":
        return "protocol %s" % clean(k[1])
    return "%s/%s%s" % (clean(k[2]), clean(k[1]), (" to %s" % k[3]) if k[3] else "")


def without_rules(rs, refs):
    """A copy of the ruleset without the rules refs (sets are shared)."""
    refs = set(refs)
    out = Ruleset()
    out.sets, out.nrules, out.nelems = rs.sets, rs.nrules - len(refs), rs.nelems
    out.unsure, out.notes, out.odd_all = list(rs.unsure), list(rs.notes), list(rs.odd_all)
    # An ingress chain may still set the mark: the walks start with it
    # unknown, as in the live report.
    out.ingress_mark, out.on_hook = rs.ingress_mark, rs.on_hook
    for k, c in rs.chains.items():
        n = Chain(c.family, c.table, c.name)
        n.base, n.type, n.hook, n.prio, n.policy, n.order = c.base, c.type, c.hook, c.prio, c.policy, c.order
        n.rules = [r for r in c.rules if r.ref() not in refs]
        out.chains[k] = n
    return out


def is_loopback_listener(L):
    if L.bind is None:
        return False
    return (4 in L.fams and is_loop4(L.bind)) or (6 in L.fams and L.bind == 1)


def stale_records(st, rs, host, ex, listeners, lan, clock, deadline, notes):
    """[dict] for the narrow tcp/udp port entries of the default and active
    zones that nothing listens on (on an address other than loopback):
    "stale" when the evaluator finds a way in through the zone on the
    entry's low port now and none to any of its ports once the entry's rule
    is left out; "manual" when the entry cannot be mapped to its rule or is
    a range too long to check port by port. Entries that
    close nothing, or where it cannot tell, are left out (plan 2.8)."""
    out = []
    if rs is None or rs.unsure or st.state != "running":
        return out
    names = set(st.active)
    if st.default_zone:
        names.add(st.default_zone)
    for z in sorted(names):
        s = st.zone(z)
        if not isinstance(s, dict) or s.get("target") == "ACCEPT":
            continue
        ifs = zone_eval_ifaces(st, z, lan)
        for port, proto in pairs(s.get("ports")):
            rng = port_range(port)
            if proto not in ("tcp", "udp") or rng is None or rng[1] - rng[0] + 1 >= 1000:
                continue
            if any(L.proto == proto and rng[0] <= L.port <= rng[1] and not is_loopback_listener(L)
                   for L in listeners):
                continue
            entry = "%s/%s" % (_port_key(port), proto)
            if opened_elsewhere(st, s, entry, rng[0]):
                continue        # removing it would change nothing
            refs, why = entry_refs(rs, st, z, [("port", entry)])
            if refs is None:
                out.append({"zone": z, "entry": entry, "state": "manual", "why": why})
                continue
            if rng[1] - rng[0] + 1 > STALE_RANGE_MAX:
                # Stale only when every port of it closes: too many to check.
                out.append({"zone": z, "entry": entry, "state": "manual",
                            "why": "a range of more than %d ports is not checked port by port" % STALE_RANGE_MAX})
                continue
            try:
                now = evaluate_listener(Evaluator(rs, host, clock=clock, deadline=deadline),
                                        synth_listener(proto, rng[0]), ifs)
                if now["unknowns"] or now["verdict"] == "unknown" \
                        or not any(ex.zone_decides(b, z, target=False) for b in now["ways"]):
                    continue
                # Closed once removed, every port of it: from every LAN
                # interface too, not only those of this zone (another zone
                # may open it).
                aev = Evaluator(without_rules(rs, refs), host, clock=clock, deadline=deadline)
                closes = True
                for port in range(rng[0], rng[1] + 1):
                    after = evaluate_listener(aev, synth_listener(proto, port), ifs + [i for i in lan if i not in ifs])
                    if after["verdict"] != "closed" or after["unknowns"]:
                        closes = False
                        break
            except (Budget, RecursionError):
                notes.append("zone %s: unused port entries were not all checked (time or size bound)" % zname(z))
                return out
            if closes:
                out.append({"zone": z, "entry": entry, "state": "stale", "why": ""})
    return out


def opened_elsewhere(st, s, entry, port):
    """True when the zone's settings open port (of the entry's protocol)
    some other way too: another own port entry, a service, or the whole
    protocol (an accept rich rule is left to the evaluator)."""
    proto = entry.rpartition("/")[2]
    others = [("port", "%s/%s" % (_port_key(x), p)) for x, p in pairs(s.get("ports"))
              if "%s/%s" % (_port_key(x), p) != entry]
    others += [("service", n) for n in strs(s.get("services"))]
    others += [("protocol", p) for p in strs(s.get("protocols"))]
    return any(p == proto and lo <= port <= hi for p, lo, hi in opened_ranges(st, others))


def opened_ranges(st, entries):
    """[(proto, lo, hi)] the entries open (services through their ports and
    includes, as firewalld runs them now)."""
    out = []
    for kind, val in entries:
        if kind == "port":
            rng, _s, proto = val.rpartition("/")
            r = port_range(rng)
            if r:
                out.append((proto, r[0], r[1]))
        elif kind == "protocol":
            out.append((val, 1, 65535))
        else:
            for k in service_keys(st, val) or []:
                if k[0] == "proto":
                    out.append((k[1], 1, 65535))
                elif port_range(k[2]):
                    out.append((k[1],) + port_range(k[2]))
    return out


# --- drift between runtime and saved settings --------------------------------

DRIFT_SKIP = ("interfaces", "sources")


def _norm(v):
    """Comparable form: empty values alike, list order ignored."""
    if v in (None, "", 0, False, [], {}):
        return None
    if isinstance(v, list):
        return sorted(json.dumps(_norm(x), sort_keys=True) for x in v)
    if isinstance(v, dict):
        return dict((k, _norm(x)) for k, x in v.items() if _norm(x) is not None)
    return v


def _diff_keys(a, b, skip=()):
    keys = sorted((set(a) | set(b)) - set(skip))
    return [k for k in keys if _norm(a.get(k)) != _norm(b.get(k))]


def drift(st):
    """[(what, keys)] where the running firewall differs from the saved
    settings. Interfaces and sources bound at run time (NetworkManager,
    Podman, libvirt) are left out."""
    out = []
    if st.state != "running":
        return out
    if st.p_default_zone is not None and st.default_zone != st.p_default_zone:
        out.append(("default zone", []))
    if st.p_log_denied is not None and st.log_denied is not None and st.log_denied != st.p_log_denied:
        out.append(("LogDenied", []))
    for kind, rt, pm, skip in (("zone", st.zones, st.pzones, DRIFT_SKIP),
                               ("policy", st.policies, st.ppolicies, ()),
                               ("service", st.services, st.pservices, ())):
        for n in sorted(set(rt) | set(pm)):
            what = "%s %s" % (kind, zname(n))
            if kind == "service" and (n not in rt or n not in pm):
                continue    # only referenced services are read, per view
            if n not in pm:
                # The empty bsc-block an undo leaves running until the next
                # reload does nothing, and the reload drops it.
                if kind == "policy" and n == BSC_POLICY and bsc_shape(rt[n]) is None and not rich_rules(rt[n]):
                    continue
                out.append((what, ["only in the running firewall"]))
            elif n not in rt:
                out.append((what, ["only in the saved settings"]))
            elif rt[n] is None or pm[n] is None:
                out.append((what, ["could not be read"]))
            else:
                keys = _diff_keys(rt[n], pm[n], skip)
                if keys:
                    out.append((what, keys))
    for n in sorted(set(st.ipsets) | set(st.pipsets)):
        what = "ipset %s" % zname(n)
        a, b = st.ipsets.get(n), st.pipsets.get(n)
        if n not in st.pipsets:
            out.append((what, ["only in the running firewall"]))
        elif n not in st.ipsets:
            out.append((what, ["only in the saved settings"]))
        elif a is None or b is None:
            out.append((what, ["could not be read"]))
        else:
            keys = _diff_keys(a, b)
            if keys:
                out.append((what, keys))
    if st.direct is not None and st.pdirect is not None:
        keys = [k for k, x, y in zip(("chains", "rules", "passthroughs"), st.direct, st.pdirect)
                if _norm(x) != _norm(y)]
        if keys:
            out.append(("direct", keys))
    elif st.direct is not None or st.pdirect is not None:
        out.append(("direct", ["could not be read"]))
    return out


KEY_NAMES = {"rules_str": "rich rules", "rich_rules": "rich rules"}


def drift_text(item):
    what, keys = item
    keys = [KEY_NAMES.get(k, k.replace("_", " ")) for k in keys]
    return "%s: %s" % (what, ", ".join(keys)) if keys else what


# --- explanations (deciding rule to words) -----------------------------------

CHAIN_PREFIXES = ("filter_IN", "nat_PRE", "mangle_PRE")
CHAIN_RE = re.compile(r"^(filter_IN|nat_PRE|mangle_PRE)_(.+)$")
CHAIN_SUFFIXES = ("_allow", "_deny", "_pre", "_post", "_log", "_to_HOST", "_dispatch")
FULL_SPORT = IS([PORT_FULL])


def load_rich():
    try:
        from firewall.core.rich import Rich_Rule   # optional, for canonical rule text
        return Rich_Rule
    except Exception:  # not installed, or a version that does not import
        return None


def decider(b):
    """The rule that let the branch in at the input hook (firewalld's own
    when it has one), or None when every chain fell through."""
    inp = b.trail[b.npre:]
    own = [r for r in inp if r[1] == "firewalld"]
    if own:
        return own[-1]
    return inp[-1] if inp else None


def one_device(b):
    """The way b is of single devices only (addresses or MACs)."""
    return bool(b.src_dev or b.mac_dev)


def _join(bs, dim):
    if len(bs) == 1:
        return bs[0]
    out = bs[0].copy()
    setattr(out, dim, IS.of([iv for b in bs for iv in getattr(b, dim).iv]))
    out.src_dev = (all if dim == "saddr" else any)(b.src_dev for b in bs)
    out.mac_dev = (all if dim == "mac" else any)(b.mac_dev for b in bs)
    return out


def merged_ways(ways):
    """The ways with the parts one rule lets in joined again. The walk cuts
    a region at every match on the source, also when the rest of that rule
    does not match ("ip saddr X tcp dport 22 reject", met by a packet to
    8000): X is then a part of its own, marked as a single device, though the
    rule that lets it in lets in everyone. Joined, a part is of single
    devices only when what its rule lets in here is."""
    groups, out = {}, []
    for b in ways:
        groups.setdefault((b.fam, b.iif, b.daddr, b.odport, b.dnat, b.unc, b.rl, b.lims, b.trail[:b.npre],
                           decider(b)), []).append(b)
    for bs in groups.values():
        n = 0
        while len(bs) > 1 and len(bs) != n:
            n = len(bs)
            for dim, rest in (("mac", ("saddr", "sport")), ("sport", ("saddr", "mac")), ("saddr", ("sport", "mac"))):
                same = {}
                for b in bs:
                    same.setdefault((getattr(b, rest[0]), getattr(b, rest[1])), []).append(b)
                bs = [_join(x, dim) for x in same.values()]
        out.extend(bs)
    return out


def rule_facts(rule):
    """What a rule matches on: dport text, l4 proto, sport text, saddr, daddr."""
    f = {"dport": None, "proto": None, "sport": None, "saddr": False, "daddr": False,
         "jump": False, "limit": None}
    for e in rule.expr if rule is not None else []:
        k, v = next(iter(e.items()))
        if k in ("jump", "goto"):
            f["jump"] = True
        elif k == "limit" and isinstance(v, dict):
            f["limit"] = v
        if k != "match" or not isinstance(v, dict) or v.get("op", "==") not in ("==", "in"):
            continue
        left, right = v.get("left"), v.get("right")
        if not isinstance(left, dict) or len(left) != 1:
            continue
        lk, lv = next(iter(left.items()))
        if lk == "payload" and isinstance(lv, dict):
            proto, fld = lv.get("protocol"), lv.get("field")
            if fld == "saddr" and proto in ("ip", "ip6", "ether"):
                f["saddr"] = True
            elif fld == "daddr" and proto in ("ip", "ip6"):
                f["daddr"] = True
            elif fld in ("dport", "sport") and proto in ("tcp", "udp", "th", "sctp", "dccp"):
                t = port_value(right)
                if t is not None:
                    f[fld] = t
                if proto != "th":
                    f["proto"] = proto
        elif lk == "meta" and isinstance(lv, dict) and lv.get("key") == "l4proto":
            n = norm_name(right, "l4proto") if not isinstance(right, dict) else None
            if n:
                f["proto"] = n
    return f


def port_value(v):
    """"22" or "1025-65535" for a single port or a range, else None."""
    if num(v) is not None:
        return str(num(v))
    if isinstance(v, dict) and isinstance(v.get("range"), list) and len(v["range"]) == 2:
        a, b = num(v["range"][0]), num(v["range"][1])
        if a is not None and b is not None:
            return "%d-%d" % (a, b)
    return None


class Explainer(object):
    """Names what let a way in (or kept it out): the chain gives the owner
    (a best-effort label; verdicts never depend on it, and the zone
    findings use zone_decides, by exact chain name), firewalld's settings
    give the element."""

    def __init__(self, rs, st, rich=None):
        self.rs, self.st = rs, st if st is not None else FwState.unread("none")
        self.Rich = rich
        self.rules, self.shared = {}, {}
        if rs is not None:
            for c in rs.chains.values():
                for r in c.rules:
                    self.rules[r.ref()] = r
        self.zones = set(self.st.zones) | set(self.st.active) | set(self.st.pzones)
        if self.st.default_zone:
            self.zones.add(self.st.default_zone)
        self.policies = set(self.st.policies) | set(self.st.ppolicies)

    def owner(self, ref):
        """(kind, name, part): kind zone|policy|table|firewalld."""
        if ref is None:
            return ("unknown", "", "")
        fam, table, chain = ref[0], ref[1], ref[2]
        if table != "firewalld":
            return ("table", "%s %s" % (fam, table), "")
        m = CHAIN_RE.match(chain)
        if not m:
            z = self.shared_zone(ref)
            return ("zone", z, "") if z is not None else ("firewalld", chain, "")
        rest, kind, known = m.group(2), "zone", self.zones
        if rest.startswith("policy_"):
            rest, kind, known = rest[7:], "policy", self.policies
        if rest in known:
            return (kind, rest, "")
        for suf in CHAIN_SUFFIXES:
            if rest.endswith(suf) and rest[:-len(suf)] in known:
                return (kind, rest[:-len(suf)], suf)
        for suf in CHAIN_SUFFIXES:
            if rest.endswith(suf):
                return (kind, rest[:-len(suf)], suf)
        return (kind, rest, "")

    def zone_decides(self, b, z, target=True):
        """Whether the rule that let branch b in is in one of zone z's own
        chains, by exact chain name (not the label owner() parses, which
        can pick another zone when one zone's name is another's plus a
        suffix: then both zones count, never neither). target=False
        leaves out the zone's target (a rule of its main chain, or of its
        _to_HOST one, that is not a jump)."""
        ref = decider(b)
        if ref is None or ref[1] != "firewalld" or not isinstance(ref[2], str):
            return False
        mains = {"%s_%s" % (p, z) for p in CHAIN_PREFIXES}
        if ref[2] not in mains and not any(ref[2] == m + suf for m in mains for suf in CHAIN_SUFFIXES):
            return target and self.shared_zone(ref) == z
        if target or ref[2] not in mains and not any(ref[2] == m + "_to_HOST" for m in mains):
            return True
        return bool(rule_facts(self.rules.get(ref)).get("jump"))

    def shared_zone(self, ref):
        """The zone whose target the rule is, when that is kept in the chain
        all zones share, as firewalld 2.3 does (filter_INPUT_POLICIES:
        "MATCH jump filter_IN_Z", then "MATCH accept"): the zone that chain
        jumps to with the same match. None for any other rule."""
        if ref not in self.shared:
            rule, z = self.rules.get(ref), None
            if rule is not None and not rule_facts(rule)["jump"]:
                match = [e for e in rule.expr if "match" in e]
                for other, r in self.rules.items():
                    if other[:3] != ref[:3] or [e for e in r.expr if "match" in e] != match:
                        continue
                    for e in r.expr:
                        to = e.get("jump") or e.get("goto")
                        m = CHAIN_RE.match(to["target"]) if isinstance(to, dict) and isinstance(to.get("target"), str) else None
                        if m and m.group(2) in self.zones:
                            z = m.group(2)
            self.shared[ref] = z
        return self.shared[ref]

    def decider_owner(self, b):
        ref = decider(b)
        o = self.owner(ref)
        if o[0] in ("zone", "policy") and o[2] in ("", "_to_HOST") and ref is not None \
                and not rule_facts(self.rules.get(ref)).get("jump"):
            return ("target", o[1], o[2]) if o[0] == "zone" else o
        return o

    @staticmethod
    def owner_text(o):
        kind, name = o[0], o[1]
        if kind in ("zone", "policy"):
            return "%s %s" % (kind, zname(name))
        if kind == "target":
            return "target of zone %s" % zname(name)
        if kind == "table":
            return "table %s" % clean(name)
        if kind == "firewalld":
            return "table inet firewalld"
        return "unknown"

    def service_with(self, port, proto, names, svcs, depth=0):
        """(service, through) whose ports include port/proto, or None."""
        for n in sorted(names):
            s = svcs.get(n) or {}
            if (port, proto) in pairs(s.get("ports")):
                return n, None
        if depth < 8:
            for n in sorted(names):
                inc = strs((svcs.get(n) or {}).get("includes"))
                got = self.service_with(port, proto, inc, svcs, depth + 1) if inc else None
                if got:
                    return n, got[0]
        return None

    def element(self, o, rule):
        """(element words, is_rich) for an accepting rule of zone or policy o."""
        s = self.st.settings_of(o[0], o[1])
        f = rule_facts(rule)
        if o[2] in ("_pre", "_post", "_deny", "_log"):
            return "rich rule", True
        if not isinstance(s, dict):
            return "", False
        if f["saddr"]:
            return "rich rule", True
        if f["dport"] is not None and f["proto"]:
            p = (f["dport"], f["proto"])
            if p in pairs(s.get("ports")):
                return ("port range %s/%s" if "-" in p[0] else "port %s/%s") % p, False
            got = self.service_with(p[0], p[1], strs(s.get("services")), self.st.services)
            if got:
                if got[1]:
                    return "service %s (through %s)" % (clean(got[0]), clean(got[1])), False
                return "service %s" % clean(got[0]), False
            return "rich rule", True
        if f["sport"] is not None and f["proto"]:
            if (f["sport"], f["proto"]) in pairs(s.get("source_ports")):
                return "source port %s/%s" % (f["sport"], f["proto"]), False
            return "rich rule", True
        if f["proto"]:
            if f["proto"] in strs(s.get("protocols")):
                return "protocol %s" % f["proto"], False
            return "rich rule protocol %s" % f["proto"], True
        return "rich rule", True

    def canonical(self, o, rule, action):
        """The one rich rule of o that fits the nft rule, in firewalld's
        canonical form, when firewall.core.rich is there; else None."""
        if self.Rich is None:
            return None
        s = self.st.settings_of(o[0], o[1])
        if not isinstance(s, dict):
            return None
        f = rule_facts(rule)
        found = []
        for text in rich_rules(s)[:256]:
            try:
                r = self.Rich(rule_str=text)
                act = type(r.action).__name__.replace("Rich_", "").lower() if r.action else None
                el = r.element
                if act != action or bool(r.source) != f["saddr"]:
                    continue
                en = type(el).__name__ if el is not None else None
                if f["dport"] is not None:
                    if en != "Rich_Port" or str(el.port) != f["dport"] or el.protocol != f["proto"]:
                        continue
                elif f["proto"] and f["sport"] is None:
                    if en != "Rich_Protocol" or el.value != f["proto"]:
                        continue
                found.append(str(r))
            except Exception:  # a rule the library cannot read is skipped
                continue
        return found[0] if len(found) == 1 else None

    def way(self, b, L):
        """{"kind", "name", "what", "core", "rule"} for one accepting branch;
        core is the label without family and sources."""
        if b.dnat and b.odport != L.port:
            nat = [r for r in b.trail[:b.npre]
                   if any("dnat" in e or "redirect" in e for e in getattr(self.rules.get(r), "expr", []))]
            o = self.owner(nat[-1] if nat else None)
            fp = "%d/%s" % (b.odport, L.proto)
            return {"kind": "dnat", "name": self.owner_text(o), "what": "forwarded port " + fp,
                    "core": "dnat from %s %s" % (fp, self.owner_text(o)), "rule": None}
        ref = decider(b)
        if ref is None:
            return {"kind": "table", "name": "-", "what": "no rule (every chain lets it through)",
                    "core": "no rule", "rule": None}
        o = self.decider_owner(b)
        rule = self.rules.get(ref)
        quals, words, canon = [], "", None
        if o[0] == "target":
            s = self.st.zone(o[1])
            t = s.get("target") if isinstance(s, dict) and isinstance(s.get("target"), str) else ""
            what = ("target %s" % clean(t)) if t else "target"
            kind, name, core = "target", zname(o[1]), self.owner_text(o)
        elif o[0] in ("zone", "policy"):
            words, rich = self.element(o, rule)
            if rich:
                canon = self.canonical(o, rule, "accept")
                if rule_facts(rule)["daddr"]:
                    quals.append("(to %s)" % ip_str(b.daddr, b.fam))
            kind, name, what = o[0], zname(o[1]), words
            core = self.owner_text(o) + (" " + words if words else "")
        else:
            kind, name = "table", (clean(o[1]) if o[0] == "table" else "inet firewalld")
            what = "chain %s" % clean(ref[2]) if o[0] == "firewalld" else "a rule there"
            core = self.owner_text(o)
        if b.sport != FULL_SPORT:
            quals.append("(only from source port %s)" % iv_text(b.sport, "port"))
        if quals:
            core += " " + " ".join(quals)
            what = (what + " " if what else "") + " ".join(quals)
        if canon:
            what += ": " + canon
        return {"kind": kind, "name": name, "what": what, "core": core, "rule": canon}

    def deny_label(self, fam, ref):
        if ref is None:
            return "ipv%d unknown" % fam
        o = self.owner(ref[:3])
        if ref[3] == "policy":
            return "ipv%d %s (chain policy)" % (fam, self.owner_text(o))
        rule = self.rules.get(ref)
        if o[0] in ("zone", "policy"):
            if o[2] in ("", "_to_HOST") and not rule_facts(rule)["jump"]:
                return "ipv%d %s" % (fam, self.owner_text(("target", o[1], "")) if o[0] == "zone"
                                     else self.owner_text(o) + " target")
            if o[2] in ("_pre", "_post", "_deny", "_allow"):
                return "ipv%d %s rich rule" % (fam, self.owner_text(o))
        return "ipv%d %s" % (fam, self.owner_text(o))

    def unknown_name(self, ref):
        return self.owner_text(self.owner(ref[:3] if ref else None))


def sources_text(fam, saddr, mac, mac_dev):
    """(text, narrow): "any", "any except ...", the addresses, or "mac ..."."""
    if mac_dev:
        return "mac " + iv_text(mac, "mac"), True
    full = IS([FULL[fam]])
    if saddr == full:
        return "any", False
    comp = full.sub(saddr)
    if comp.size() < saddr.size():
        return "any except " + iv_text(comp, fam), False
    return iv_text(saddr, fam), True


def way_records(ex, L, res):
    """W records for one listener: ways grouped by what let them in, with
    their source regions joined; then where its port is sent on to."""
    groups, order = {}, []
    for b in merged_ways(res.get("ways") or []):
        e = ex.way(b, L)
        key = (e["kind"], e["name"], b.iif, b.fam, e["what"], b.mac_dev, not b.unc)
        g = groups.get(key)
        if g is None:
            g = groups[key] = {"e": e, "saddr": b.saddr, "mac": b.mac, "single": one_device(b)}
            order.append(key)
            continue
        g["saddr"] = IS.of(list(g["saddr"].iv) + list(b.saddr.iv))
        g["mac"] = IS.of(list(g["mac"].iv) + list(b.mac.iv))
        g["single"] = g["single"] and one_device(b)
    out = []
    if len(order) > 64:
        # Not all listed: never blocked as if they were (_fwr_blockable).
        out.append({"kind": "unknown", "name": "more ways in than are listed", "iface": order[0][2], "family": "ipv%d" % order[0][3],
                    "sources": "any", "single": False, "certain": False, "what": "", "label": "more ways in", "rule": None})
    for key in order[:64]:
        g = groups[key]
        kind, name, iif, fam, what, mac_dev, certain = key
        src, narrow = sources_text(fam, g["saddr"], g["mac"], mac_dev)
        label = "ipv%d %s%s" % (fam, (src + " ") if narrow else "", g["e"]["core"])
        out.append({"kind": kind, "name": name, "iface": iif, "family": "ipv%d" % fam,
                    "sources": src, "single": g["single"], "certain": certain,
                    # "(maybe)" must outlive the cut of the field (clean).
                    "what": what if certain else (what[:FIELD_MAX - 8] + " (maybe)").strip(),
                    "label": label, "rule": g["e"]["rule"]})
    sent = {}
    for b in merged_ways(res.get("forwards") or []):
        g = sent.setdefault((b.iif, b.fam, b.daddr, b.dport, b.mac_dev, not b.unc), ([], [], []))
        g[0].extend(b.saddr.iv)
        g[1].extend(b.mac.iv)
        g[2].append(one_device(b))
    for (iif, fam, daddr, dport, mac_dev, certain), g in list(sent.items())[:16]:
        src, narrow = sources_text(fam, IS.of(g[0]), IS.of(g[1]), mac_dev)
        what = "port %d/%s" % (dport, L.proto)
        out.append({"kind": "forward", "name": ip_str(daddr, fam), "iface": iif, "family": "ipv%d" % fam,
                    "sources": src, "single": all(g[2]), "certain": certain,
                    "what": what if certain else what + " (maybe)",
                    "label": "ipv%d %sforwarded to %s %s" % (fam, (src + " ") if narrow else "",
                                                             ip_str(daddr, fam), what),
                    "rule": None})
    named = set(u[0] for u in res.get("unsure") or [])
    for fam, iif, ref in (res.get("unknowns") or [])[:16]:
        if ref in named:
            continue        # said by its U record
        name = ex.unknown_name(ref)
        out.append({"kind": "unknown", "name": name, "iface": iif, "family": "ipv%d" % fam,
                    "sources": "any", "single": False, "certain": False,
                    "what": "a rule it cannot evaluate", "label": "ipv%d unknown %s" % (fam, name),
                    "rule": None})
    return out


def unsure_records(ex, unsure):
    """What made a listener (or a zone) unsure, named: [{"kind", "table",
    "chain", "handle", "text"}]. kind "outside": a rule (or part of the
    ruleset) outside what this tool reads; "unsure": a rule that reads what
    is not known at that point (a mark an ingress chain may set, the
    connection state before connection tracking, a broadcast)."""
    out, seen = [], set()
    for u in unsure or []:
        ref, kind = u[0], u[1]
        if not isinstance(ref, tuple) or len(ref) != 4 or (ref, kind) in seen:
            continue
        seen.add((ref, kind))
        text = u[2] if len(u) > 2 else rule_text(ex.rules.get(ref) if ex is not None else None)
        fam, table, chain, handle = ref
        out.append({"kind": kind, "table": ("%s %s" % (disp(fam), disp(table, 64))) if table else "-",
                    "chain": disp(chain, 64) if chain else "-",
                    "handle": str(handle) if isinstance(handle, int) else "-",
                    "text": text or "-"})
    return out[:16]


# --- keepers (single devices that keep access when a port is blocked) --------

KEEP_RE = re.compile(r'^rule priority="-(1|2)" (family="ipv[46]" )?(source (address="[0-9A-Fa-f.:/]+"'
                     r'|mac="([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}"|ipset="[A-Za-z0-9_.-]+") )?'
                     r'port port="[0-9]{1,5}" protocol="(tcp|udp)" (accept|reject)'
                     r'( limit value="[0-9]{1,9}/[smhd]"( burst=[0-9]{1,8})?)?\Z')
LIMIT_UNITS = {"second": "s", "minute": "m", "hour": "h", "day": "d"}


def limit_text(rule):
    """' limit value="N/u" [burst=B]' from an nft limit statement, or None."""
    lim = rule_facts(rule)["limit"]
    if not isinstance(lim, dict) or lim.get("inv") or lim.get("rate_unit", "packets") != "packets":
        return None
    rate, per, burst = num(lim.get("rate")), LIMIT_UNITS.get(lim.get("per")), lim.get("burst")
    if rate is None or per is None or not 0 < rate < 10 ** 9:
        return None
    out = ' limit value="%d/%s"' % (rate, per)
    if num(burst) and 0 < num(burst) < 10 ** 8:
        out += " burst=%d" % num(burst)
    return out


# An interface that is not there now (a VPN or a cable plugged in later):
# firewalld sends it to the default zone, as nft does any name no rule names.
OTHER_IF = "bsc-other0"

MAX_WALK_IFS = 64


def _ifname_values(v, rs, fam, tbl, out, depth=0):
    """Add to out each interface name a match right side v names (a string,
    an anonymous set, a named set of the table)."""
    if depth > 4:
        return
    if isinstance(v, str):
        if v.startswith("@"):
            el = (rs.sets.get((fam, tbl, v[1:])) or {}).get("elem") or []
            for x in el if isinstance(el, list) else []:
                _ifname_values(x, rs, fam, tbl, out, depth + 1)
        else:
            out.add(v)
    elif isinstance(v, dict) and isinstance(v.get("set"), list):
        for x in v["set"]:
            _ifname_values(x, rs, fam, tbl, out, depth + 1)
    elif isinstance(v, dict) and "elem" in v:
        _ifname_values((v.get("elem") or {}).get("val") if isinstance(v.get("elem"), dict) else None,
                       rs, fam, tbl, out, depth + 1)


def walk_ifaces(ex, ev):
    """Every interface a packet may come in on that the rules or firewalld
    can tell apart: those with an address now, those a zone is bound to
    (live or saved: a Wi-Fi bound to the drop zone that is down now), each
    interface name a rule matches on (a wildcard "eth*" as a name it
    matches), and OTHER_IF for the rest. None when there are more than
    MAX_WALK_IFS (the caller does not copy then)."""
    names = set(i for _f, _a, i, _s in ev.host.addrs)
    st = ex.st
    for a in st.active.values():
        names.update(strs(a.get("interfaces")) if isinstance(a, dict) else [])
    for zs in (st.zones, st.pzones):
        for s in zs.values():
            if isinstance(s, dict):
                names.update(strs(s.get("interfaces")))
    for c in ev.rs.chains.values():
        for r in c.rules:
            for e in r.expr:
                k, v = next(iter(e.items()))
                if k != "match" or not isinstance(v, dict):
                    continue
                left = v.get("left")
                if isinstance(left, dict) and left.get("meta") in ({"key": "iifname"}, {"key": "iif"}):
                    _ifname_values(v.get("right"), ev.rs, r.family, r.table, names)
                if len(names) > 4 * MAX_WALK_IFS:
                    return None
    out = set()
    for n in names:
        if not isinstance(n, str):
            continue
        if n.endswith("*") and not n.endswith("\\*"):
            n = (n[:-1] + "bsc0")[:15]
        n = n.replace("\\*", "*")
        if n != "lo" and IFACE_RE.match(n):
            out.add(n)
    if len(out) > MAX_WALK_IFS:
        return None
    return sorted(out) + [OTHER_IF]


# Which single devices keep access to a port that is blocked
#
# What the person meant is written in firewalld's settings, so it is read
# there (named_devices), never worked out from the compiled rules: the order
# of those says nothing about it (a zone's port range comes before a rich
# rule of priority 0). A device is meant to reach the port when
#   (a) a rich accept rule, in a zone or policy that filters what comes in
#       now, has that one device as its source (an address, a MAC, an ipset
#       of single devices) and covers the port, whatever its priority; or
#   (b) the device itself is bound by source to a zone that allows the port,
#       and the home network does not arrive in that zone too (home_zones). A
#       container or VM network bound to it does not matter.
# The evaluator then only confirms it (device_access): the device gets in now
# for sure, wherever the copy would let it in (bsc-block is for every zone),
# with no limit the copy would leave out. A device that is shut out now keeps
# nothing. Where settings and rules do not agree, or a device gets in by a
# rule the settings do not explain, the port is left as it is, with the
# reason. The other devices the settings name that get in now lose access
# with everyone else; they are listed (G records).

MAX_NAMED = 64          # devices meant to reach one port
VIRTUAL_IF_RE = re.compile(r"^(lo|docker|br-|veth|virbr|vnet|podman|cni|flannel|waydroid|incusbr|lxcbr|lxdbr|tap|vmnet"
                           r"|vboxnet|tailscale|wg|tun|zt|ts)")     # as _virtual_iface, _vpn_iface (checks/network.sh)


def device_text(kind, val, fam):
    return mac_str(val) if kind == "mac" else ip_str(val, fam)


def source_devices(st, src, fam):
    """(devices, state) of a source, {"address"|"mac"|"ipset": text}:
    devices [(family or None, "address"|"mac", number)]; state "single" (these
    and nobody else), "wide" (others too), "unsure" (cannot be told)."""
    text = src.get("address") or src.get("mac")
    if text is not None:
        if not addr_single(text):
            return [], "wide"
        m = mac_int(text)
        if m is not None:
            return [(fam, "mac", m)], "single"
        f = 6 if ":" in text else 4
        return [(f, "address", ip_int(text.partition("/")[0], f))], "single"
    if src.get("ipset") is None:
        return [], "unsure"
    a, b = st.ipsets.get(src["ipset"]), st.pipsets.get(src["ipset"])
    if not a:
        return [], "unsure"
    out = [d for e in a["entries"] if addr_single(e) for d in source_devices(st, {"address": e}, fam)[0]]
    if not ipset_devices(a):
        return out, "wide"
    # Entries that time out, or are not the saved ones: not a fixed list.
    if not ipset_single(st, src["ipset"], empty=True) or sorted(b["entries"]) != sorted(a["entries"]):
        return out, "unsure"
    return out, "single"


def binding_source(text):
    return {"ipset": text[6:]} if text.startswith("ipset:") else {"address": text}


def _either(got):
    """The strongest of several answers of covers."""
    for x in ("yes", "unread", "part", "sport", "daddr"):
        if x in got:
            return x
    return "no"


def service_covers(st, name, port, proto, path=()):
    if name in path:
        return "no"         # one that includes itself: looked at already
    s = st.services.get(name)
    if not isinstance(s, dict) or len(path) > 8:
        return "unread"
    got = [covers(st, "port", {"port": p, "protocol": q}, port, proto) for p, q in pairs(s.get("ports"))]
    got += [covers(st, "protocol", {"value": p}, port, proto) for p in strs(s.get("protocols"))]
    if s.get("destination"):
        got = ["daddr" if x == "yes" else x for x in got]
    got += ["sport" for _p, q in pairs(s.get("source_ports")) if q == proto]
    return _either(got + [service_covers(st, i, port, proto, path + (name,)) for i in strs(s.get("includes"))])


def covers(st, el, a, port, proto):
    """Whether an element (of a rich rule, or a setting of a zone) is for
    port/proto: "yes", "no", "sport" (only from some source ports), "daddr"
    (only to some addresses), "unread"; settings_allow says "part" too."""
    if el is None:
        return "yes"
    if el == "port":
        r = port_range(a.get("port"))
        return "unread" if r is None else "yes" if a.get("protocol") == proto and r[0] <= port <= r[1] else "no"
    if el == "protocol":
        return "yes" if norm_name(a.get("value"), "l4proto") == proto else "no"
    if el == "service":
        return service_covers(st, a.get("name"), port, proto)
    return "sport" if el == "source-port" and a.get("protocol") == proto else "no"


def rich_covers(st, r, port, proto):
    c = covers(st, *(rich_get(r, RICH_ELEMENTS) + (port, proto)))
    return "daddr" if c == "yes" and rich_get(r, ("destination",))[0] is not None else c


def part_why(st, c, what, names):
    """Why what (a rule or a zone that names these services) is not known to
    allow the port to everyone it is for, by the answer c of covers."""
    if c != "unread":
        return "%s allows the port only %s" % (what, {"sport": "from some source ports", "daddr": "for some destination addresses"}.get(
            c, "for some connections"))
    todo, seen = list(names), set()
    while todo:
        n = todo.pop(0)
        if not isinstance(st.services.get(n), dict):
            return "the service %s in %s could not be read" % (disp(n, 64), what)
        seen.add(n)
        todo += [i for i in strs(st.services[n].get("includes")) if i not in seen]
    return what + " could not be read"


def rich_limit(lim):
    """The limit of a rich rule as a copy writes it ("" for none), or None."""
    if lim is None:
        return ""
    m = re.match(r"^([0-9]{1,9})/([smhd])[a-z]*\Z", lim.get("value") or "")
    if not m or (lim.get("burst") is not None and not re.match(r"^[0-9]{1,8}\Z", lim["burst"])):
        return None
    return ' limit value="%s/%s"%s' % (m.group(1), m.group(2), " burst=" + lim["burst"] if lim.get("burst") else "")


def same_limit(a, b):
    """The limit a of a setting is the limit b of its nft rule (nft adds its
    own burst when the setting has none)."""
    return a == b or (bool(a) and b is not None and " burst=" not in a and b.partition(" burst=")[0] == a)


def settings_allow(st, s, port, proto):
    """Whether a zone or policy with the settings s lets in to port/proto
    whoever it is for (as covers): its target, ports, services, protocols,
    and accept rules that are not for single devices."""
    if s.get("target") == "ACCEPT":
        return "yes"
    got = [covers(st, "port", {"port": p, "protocol": q}, port, proto) for p, q in pairs(s.get("ports"))]
    got += [covers(st, "protocol", {"value": p}, port, proto) for p in strs(s.get("protocols"))]
    got += [covers(st, "source-port", {"protocol": q}, port, proto) for _p, q in pairs(s.get("source_ports"))]
    got += [service_covers(st, n, port, proto) for n in strs(s.get("services"))]
    for r in [rich_parse(x) for x in rich_rules(s)]:
        if r is None:
            got.append("unread")
        elif rich_action(r)[0] == "accept":
            src = rich_get(r, ("source",))[1]
            if src is not None and not src.get("NOT") and source_devices(st, src, None)[1] == "single":
                continue        # for those devices, not for whoever the zone is for
            c = rich_covers(st, r, port, proto)
            # For a network only; or with a limit for all of them together.
            got.append("part" if c == "yes" and (src is not None or rich_action(r)[1] is not None) else c)
    return _either(got)


def zone_sources(st, z):
    s = st.zones.get(z) or {}
    return list(dict.fromkeys(strs(s.get("sources")) + (st.active.get(z) or {}).get("sources", [])))


def zone_ifaces(st, z):
    s = st.zones.get(z) or {}
    return set(strs(s.get("interfaces")) + (st.active.get(z) or {}).get("interfaces", []))


def addr_span(text):
    """(version, first, last) of an address, a network or a range A-B, or None."""
    a, sep, b = text.partition("-")
    try:
        n = (ipaddress.ip_address(a), ipaddress.ip_address(b)) if sep else ipaddress.ip_network(a, strict=False)
    except ValueError:
        return None
    return (n[0].version, int(n[0]), int(n[-1])) if n[0].version == n[-1].version else None


def home_zones(st, host, lan):
    """(zones the home network arrives in, {zone: why that cannot be told}):
    the zone of a LAN interface, and one that a network or range is bound to
    that overlaps the network of an address this PC has on the LAN."""
    home, maybe, bound, mine = set(), {}, set(), []
    for f, a, i, _s in host.addrs:
        if i in lan:
            bits = 32 if f == 4 else 128
            pl = host.prefixes.get((f, a, i))
            low = (1 << (bits - (bits if pl is None else pl))) - 1
            mine.append((f, a & ~low, a | low, pl is None))
    here = set(i for _f, _a, i, _s in host.addrs)
    for z in set(st.zones) | set(st.active):
        ifs = zone_ifaces(st, z)
        bound |= ifs
        if ifs & set(lan):
            home.add(z)
        away = sorted(i for i in ifs - here if not VIRTUAL_IF_RE.match(i))
        if away:
            maybe[z] = "zone %s is also for %s, which is not connected now and may be your home network" % (zname(z), clean(away[0]))
        for s in zone_sources(st, z):
            nets = [s]
            if s.startswith("ipset:"):
                x = st.ipsets.get(s[6:])
                nets = x["entries"] if x else []
                if not x:
                    maybe[z] = "an address list of zone %s could not be read" % zname(z)
            for n in nets:
                span = addr_span(n)
                if span is None and mac_int(n) is None:
                    maybe[z] = "an address list of zone %s has an entry this tool cannot read (%s)" % (zname(z), clean(n)[:64])
                elif span and span[1] < span[2]:
                    if any(f == span[0] and span[1] <= hi and lo <= span[2] for f, lo, hi, _u in mine):
                        home.add(z)
                    elif any(f == span[0] and unread for f, _lo, _hi, unread in mine):
                        maybe[z] = "zone %s is for %s too, and the size of your home network could not be read" % (zname(z), clean(n)[:64])
    if st.default_zone and (set(lan) - bound or not lan):
        home.add(st.default_zone)
    return home, maybe


class Named(object):
    """What firewalld's settings say about single devices and one port. The
    keys of the dicts are (family or None for both, "address"|"mac", number)."""

    def __init__(self):
        self.all = {}       # every device a rule or a zone binding names
        self.meant = {}     # those meant to reach the port: [(limit, None), (None, why it cannot be copied)]
        self.denied = {}    # those a rule rejects or drops on the port, or may: what is said of it
        self.zones = {}     # device: the zones it is bound to by itself
        self.why = []       # what cannot be told at all


def named_devices(st, host, lan, port, proto):
    out = Named()
    if st.state != "running":
        return out
    home, maybe = home_zones(st, host, lan)
    live = set(st.active) | set([st.default_zone] if st.default_zone else [])
    live |= set(z for z in st.zones if zone_sources(st, z) or zone_ifaces(st, z))
    parts = [("zone", z, st.zones.get(z)) for z in sorted(live)]
    into, pinto = {}, {}    # zone: the policies for what comes in from it (now, saved)
    for p, s in sorted(st.policies.items()):
        if not isinstance(s, dict):
            out.why.append("the settings of policy %s could not be read" % zname(p))
        elif "HOST" in strs(s.get("egress_zones")) and not s.get("disable"):
            zs = strs(s.get("ingress_zones"))
            if "ANY" in zs or live & set(zs):
                parts.append(("policy", p, s))
            for z in zs:
                into.setdefault(z, []).append(s)
    for s in st.ppolicies.values():
        if isinstance(s, dict) and "HOST" in strs(s.get("egress_zones")) and not s.get("disable"):
            for z in strs(s.get("ingress_zones")):
                pinto.setdefault(z, []).append(s)

    def name(devs):
        # A long list (a blocklist) names nobody in particular.
        out.all.update((d, True) for d in (devs if len(devs) <= MAX_NAMED else ()))

    def mean(devs, limit, why):
        out.all.update((d, True) for d in devs[:MAX_NAMED + 1])
        for d in devs:
            out.meant.setdefault(d, []).append((limit, why))

    def unsure(what, how):
        out.why.append("%s of %s names an address list whose devices cannot be told for sure" % (how, what))

    for kind, zone, s in parts:
        what = "%s %s" % (kind, zname(zone))
        if not isinstance(s, dict):
            out.why.append("the settings of %s could not be read" % what)
            continue
        # What a block keeps is saved: a permission that is not (it ends with
        # the session) is not kept; nor is a saved address whose zone lets it
        # in for the session only.
        pm = (st.pzones if kind == "zone" else st.ppolicies).get(zone) or {}
        saved = [rich_parse(x) for x in rich_rules(pm)] + [source_devices(st, binding_source(x), None) for x in strs(pm.get("sources"))]
        session = "allowed for this session only (not in the saved firewall settings)"
        for src in zone_sources(st, zone) if kind == "zone" else ():
            devs, state = source_devices(st, binding_source(src), None)
            name(devs)
            for d in devs:
                out.zones.setdefault(d, set()).add(zone)
            if state == "wide" or zone in home:
                continue        # one of a network, or blocked like everyone at home
            doors = [s] + into.get(zone, [])
            c = _either([settings_allow(st, x, port, proto) for x in doors])
            if c == "no":
                continue
            if state == "unsure":
                unsure(what, "a source")
            kept = (devs, state) in saved and (c != "yes" or "yes" in [
                settings_allow(st, x, port, proto) for x in [pm] + pinto.get(zone, [])])
            mean(devs, "" if c == "yes" and zone not in maybe and kept else None, maybe.get(zone) or (session if not kept else
                 part_why(st, c, what, [n for x in doors for n in service_names(x)])))
        for r in [rich_parse(x) for x in rich_rules(s)]:
            if r is None:
                out.why.append("a rich rule of %s could not be read" % what)
                continue
            src = rich_get(r, ("source",))[1]
            if src is None:
                continue
            devs, state = source_devices(st, src, {"ipv4": 4, "ipv6": 6}.get(r[0][1].get("family")))
            name(devs)
            act, lim = rich_action(r)
            c = rich_covers(st, r, port, proto)
            names = [a.get("name") for k, a in r if k == "service"]
            if src.get("NOT") and state == "single" and c != "no" and act in ("reject", "drop") and lim is None:
                mean(devs, None, part_why(st, c, "a rule that refuses everyone but it", names) if c == "unread"
                     else "a rule refuses everyone but it, and none allows it")
            if state == "wide" or src.get("NOT") or c == "no":
                continue
            if act in ("reject", "drop"):
                if lim is None:
                    out.denied.update((d, "another rule may refuse it: " + part_why(st, c, "it", names) if c == "unread"
                                       else "one rule allows it and another refuses it") for d in devs)
            elif act == "accept":
                if state == "unsure":
                    unsure(what, "a rule")
                text = rich_limit(lim)
                if r not in saved:
                    mean(devs, None, session)
                elif c != "yes":
                    mean(devs, None, part_why(st, c, "its rule", names))
                elif text is None or (text and len(devs) > 1):
                    mean(devs, None, "the limit of its rule cannot be copied exactly")
                else:
                    mean(devs, text, None)
    return out


def elsewhere(host, b):
    """None of the branch b's source addresses is in a network this PC has
    an address in."""
    for f, a, i, _s in host.addrs:
        pl = host.prefixes.get((f, a, i))
        if f == b.fam and pl is None:
            return False
        low = (1 << ((32 if f == 4 else 128) - (pl or 0))) - 1
        if f == b.fam and low and not b.saddr.inter(IS([(a & ~low, a | low)])).empty():
            return False
    return True


def device_access(ex, ev, L, dev):
    """(state, limits) for the device dev (family, kind, number) and L's port,
    on every interface (walk_ifaces: also those with no address now) and
    every address of this PC it may use there: "in" (for sure, everywhere,
    with the limits set), "part" (somewhere not, or not always), "unsure"."""
    fam, kind, val = dev
    one, host, need, seen = IS([(val, val)]), ev.host, set(), False
    ifs = walk_ifaces(ex, ev)
    if ifs is None or ev.tie_many:
        return "unsure", need
    for iif in ifs:
        for d in candidates(host, L, fam, iif):
            if fam == 4 and is_loop4(d) and host.route_localnet(iif) is not True:
                continue
            if L.proto == "udp" and host.is_bcast(fam, d):
                return "unsure", need       # bound to a multicast or broadcast address
            ev.reset()
            start = new_branch(fam, iif, d, L.proto, L.port, one if kind == "address" else None, None,
                               one if kind == "mac" else None)
            start.mark = ev.start_mark
            by, out = set(), []
            for x, o in ev.pipelines(start):
                if x.unc or o not in ("accept", "deny"):
                    return "unsure", need
                if o == "deny":
                    # A device named by its MAC has an address of the home
                    # network: that another table refuses others (Tailscale's
                    # does) takes nothing from it, with the copy as without.
                    if not (kind == "mac" and x.why and x.why[1] != "firewalld" and not x.lims and elsewhere(host, x)):
                        out.append(x)
                elif x.dport != L.port or (L.bind is not None and x.daddr != L.bind):
                    return "part", need
                elif any('"ct"' in json.dumps(ex.rules[r].expr) for r in x.trail if r in ex.rules):
                    return "unsure", need   # only some connection states
                else:
                    seen = True
                    if x.rl and set(x.lims) == set([decider(x)]):
                        by.add(decider(x))
            for x in out:
                # Over the rate of the rule that lets it in: that is its
                # limit. (Let in by that rule and then dropped by another
                # table is not.)
                r = x.lims[0] if len(set(x.lims)) == 1 else None
                if r not in by or r in x.trail:
                    return "part", need
                need.add(limit_text(ex.rules.get(r)))
    return ("in" if seen else "part"), need


def names_single(ev, rule):
    """The rule matches on single devices by their address or MAC."""
    for e in rule.expr if rule is not None else []:
        k, v = next(iter(e.items()))
        if not isinstance(v, dict) or not (k == "vmap" or (k == "match" and v.get("op", "==") in ("==", "in"))):
            continue
        left = v.get("left" if k == "match" else "key")
        if '"saddr"' not in json.dumps(left):
            continue
        pl = left.get("payload") if isinstance(left, dict) else None
        if k == "match" and isinstance(pl, dict):
            got = ev.rhs_is(v.get("right"), {"ip": 4, "ip6": 6}.get(pl.get("protocol"), "mac"), rule)
            if got is not None and not got[1]:
                continue
        return True
    return False


def unexplained(ex, ev, L, named, ways, joined):
    """Which single device gets in by a rule the settings do not explain (the
    first one; or that a rule is for too many to look at each), or None.
    ways: as evaluate_listener lists them; joined: merged_ways of them."""
    st = ex.st

    def first_odd(b, ok):
        """What is said of the first device of the way b that is not ok, or
        None (by its address or by its MAC, when the way is of both, is
        enough)."""
        odd = None
        for kind, s in [("address", b.saddr)] * b.src_dev + [("mac", b.mac)] * b.mac_dev:
            devs = [x for lo, hi in s.iv[:MAX_NAMED] for x in range(lo, min(hi, lo + MAX_NAMED) + 1)]
            bad = [x for x in devs
                   if (b.fam, kind, x) not in named.meant and (None, kind, x) not in named.meant and not ok((b.fam, kind, x))]
            if not bad and len(devs) == s.size():
                return None
            odd = odd or ("%s gets in now, but no rule or zone of its own in firewalld's settings says so"
                          % device_text(kind, bad[0], b.fam) if bad else
                          "one firewall rule lets in more than %d single devices, too many to check one by one" % MAX_NAMED)
        return odd

    ifaces = dict((i, z) for z in set(st.zones) | set(st.active) for i in zone_ifaces(st, z))

    def takes(z, b, d):
        """Zone z is for what comes in on b's interface, or for a network
        (an address list) the device may be in."""
        if ifaces.get(b.iif, st.default_zone) == z:
            return True
        for s in zone_sources(st, z):
            if s.startswith("ipset:"):
                return True
            span = addr_span(s)
            if span and d[1] == "address" and span[0] == b.fam and span[1] <= d[2] <= span[2]:
                return True
        return False

    for b in joined:
        if not one_device(b):
            continue
        # Everyone else gets in too, by another rule (one "from anyone but
        # this device"): then a rule for everyone lets this one in.
        wide = any(o.fam == b.fam and o.iif == b.iif and o.daddr == b.daddr and not one_device(o) for o in joined)
        ref = decider(b)
        o = ex.owner(ref)
        s = st.settings_of(o[0], o[1]) if o[0] in ("zone", "policy") else None
        plain = isinstance(s, dict) and not names_single(ev, ex.rules.get(ref)) \
            and settings_allow(st, s, L.port, L.proto) != "no"

        def ok(d):
            bound = named.zones.get(d) or named.zones.get((None,) + d[1:]) or ()
            return plain and (o[1] in bound if o[0] == "zone" and not takes(o[1], b, d) else wide or bound)
        odd = first_odd(b, ok)
        if odd is not None:
            return odd
    # A rule of another table that names a device, before one for everyone.
    for b in ways:
        if one_device(b) and any(r[1] != "firewalld" and names_single(ev, ex.rules.get(r)) for r in b.trail[b.npre:]):
            odd = first_odd(b, lambda _d: False)
            if odd is not None:
                return odd
    return None


def keep_plan(ex, ev, L, res, lan):
    """(keep, lose, why): the rules that keep the devices meant to reach L's
    port when bsc-block rejects it (copies at priority -2, with the source and
    the limit the setting has); the other devices the settings name that get
    in now; and why the port has to be left as it is (then the others are
    empty)."""
    ways = [b for b in res.get("ways") or [] if not (b.dnat and b.odport != L.port)]
    if not ways:
        return [], [], []
    named = named_devices(ex.st, ev.host, lan, L.port, L.proto)
    why, lose, got, joined = list(named.why), [], [], merged_ways(ways)
    # Not every way in was looked at: one may be a device's own.
    why += [x for x in (ev.tie_many, res.get("reason")) if x]

    def gets_in(f, kind, val):
        return any(b.fam == f and (b.mac if kind == "mac" else b.saddr).has(val) for b in ways)

    odd = unexplained(ex, ev, L, named, ways, joined)
    if odd is not None:
        why.append(odd)
    if len(named.meant) > MAX_NAMED:
        why.append("your firewall settings let in more than %d single devices one by one" % MAX_NAMED)
    # A MAC is one device whatever family its rules name.
    for ip, kind, val in dict.fromkeys((None if d[1] == "mac" else d[0],) + d[1:] for d in named.all) if not why else ():
        fams = [f for f in L.fams if ip in (None, f) and gets_in(f, kind, val)]     # none: shut out now
        text = device_text(kind, val, ip)
        # By family: what the settings mean for it with that family.
        meant = dict((f, named.meant.get((f, kind, val), []) + named.meant.get((None, kind, val), [])) for f in (4, 6))
        mine = {}
        # A MAC without a family is one rule for both, when it gets in with
        # both (also with the one this program does not listen on).
        for f in fams + [f for f in (4, 6) if f not in L.fams and fams and (None, kind, val) in named.meant]:
            if not meant[f]:
                continue
            here = f in L.fams
            state, need = device_access(ex, ev, L if here else synth_listener(L.proto, L.port), (f, kind, val))
            limits = [lim for lim, no in meant[f] if lim is not None]
            fit = sorted(x for x in limits if all(same_limit(x, n) for n in need))      # "" (no limit) first
            denied = named.denied.get((f, kind, val)) or named.denied.get((None, kind, val))
            if state == "in" and fit and not denied and (here or fit[0] in mine.values()):
                mine[f] = fit[0]
            elif not here:
                continue
            elif not limits:
                why.append("%s: %s" % (text, meant[f][0][1]))
            elif state != "in":
                why.append("%s is allowed, but %s" % (text, "gets in only on some interfaces or with some addresses now; "
                           "the block would have to let it in on all" if state == "part"
                           else "it cannot be told for sure whether it gets in now"))
            elif denied:
                why.append("%s: %s" % (text, denied))
            else:
                why.append("the rate limit %s has now cannot be copied exactly" % text)
        for f in fams:
            # Not an address that gets in only with some device's MAC, nor a
            # MAC that does only with one's address.
            if not meant[f] and any(b.fam == f and not (b.src_dev if kind == "mac" else b.mac_dev)
                                    and (b.mac if kind == "mac" else b.saddr).has(val) for b in joined):
                lose.append("%s over IPv%d" % (text, f) if any(meant[x] for x in fams) else text)
        both = kind == "mac" and len(mine) == 2 and mine[4] == mine[6] and (None, kind, val) in named.meant
        for f in [None] if both else [f for f in fams if f in mine]:
            r = 'rule priority="-2" %ssource %s="%s" port port="%d" protocol="%s" accept%s' % (
                'family="ipv%d" ' % f if f else "", kind, text, L.port, L.proto, mine[f or fams[0]])
            if not KEEP_RE.match(r):
                why.append("the rule for %s could not be written" % text)
            got.append(r)
    if len(set(k for k in ("address", "mac") for r in got if " limit " in r and " %s=" % k in r)) == 2:
        # One device could be both, and would get the rate of both.
        why.append("a rate limit for an address and one for a MAC address cannot both be copied exactly")
    if why:
        return [], [], list(dict.fromkeys(why))
    return got, list(dict.fromkeys(lose)), []


def keep_plans(ex, ev, results, lan):
    """{listener id: keep_plan} for the report's results. A block is for the
    port, whatever address a program listens on: a port where a copy made for
    one listener would let a device in to another one it cannot reach now is
    left as it is."""
    out = {}
    for L, res in results:
        try:
            out[L.id] = keep_plan(ex, ev, L, res, lan)
        except Exception as e:  # never raise out of report
            out[L.id] = [], [], ["which devices should keep access could not be worked out: %s" % type(e).__name__]
    for L, _r in results:
        for M, _r2 in results:
            if (M.port, M.proto) != (L.port, L.proto):
                continue
            for k in out[M.id][0]:
                fams = [f for f in L.fams if keep_key(k)[0] in (None, f)]
                if k not in out[L.id][0] and any(
                        not (f == 4 and is_loop4(d)) for f in fams for i in lan for d in candidates(ev.host, L, f, i)):
                    out[L.id] = [], [], out[L.id][2] or [
                        "a device that keeps access to this port would get in to another program on it too"]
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


def clean(s, cut=True):
    """A TSV field: tab, CR, LF and anything outside printable ASCII become ?."""
    s = "".join(ch if (" " <= ch <= "~") else "?" for ch in str(s))
    return s[:FIELD_MAX] if cut else s


def clean_list(items):
    """A space-separated TSV list field, not cut (see ZLIST_MAX)."""
    return clean(" ".join(str(x) for x in items[:ZLIST_MAX + 1]), cut=False)


def read_route_localnet(lan, root=""):
    """route_localnet of "all" and each LAN interface, from /proc (under
    root, the tests' file-read prefix, when given). A file that cannot be
    read is left out: unknown."""
    out = {}
    for ifn in ["all"] + list(lan):
        try:
            with open("%s/proc/sys/net/ipv4/conf/%s/route_localnet" % (root, ifn), "rb") as f:
                out[ifn + ".route_localnet"] = f.read(8).decode("ascii", "replace").strip()
        except OSError:
            pass
    return out


IFACE_RE = re.compile(r"^[A-Za-z0-9_.@:+-]{1,15}$")


def _status_text(name, status):
    return "%s: %s" % (name, status if isinstance(status, str) else "exit %d" % status)


def load_inputs(args, lan, mask, collector, raw):
    """(Ruleset, Host, FwState, engine reason or ""). Live when no
    --ruleset-file is given; otherwise only the files named are read. raw
    gets the documents read: ruleset, host, sysctl, fwstate."""
    rs = host = None
    reason = ""
    live = not args.get("ruleset-file")
    try:
        if args.get("sysctl-file"):
            sysctl = parse_json_bytes(read_capped(args["sysctl-file"], 1024 * 1024))
        else:
            root = args.get("proc-root") or ""
            if root and (not root.startswith("/") or "/../" in root + "/"):
                raise BadInput("--proc-root must be an absolute path")
            sysctl = read_route_localnet(lan, root.rstrip("/"))
        raw["sysctl"] = sysctl
        if live:
            status, out, _e = collector.cmd(["nft", "-j", "list", "ruleset"])
            if status != 0:
                raise BadInput(_status_text("nft", status))
            raw["ruleset"] = parse_json_bytes(out)
            rs = load_ruleset(raw["ruleset"], mask)
            status, out, _e = collector.cmd(["ip", "-j", "addr", "show"], BUS_CAP)
            if status != 0:
                raise BadInput(_status_text("ip", status))
            raw["host"] = parse_json_bytes(out)
        else:
            raw["ruleset"] = parse_json_bytes(read_capped(args["ruleset-file"]))
            rs = load_ruleset(raw["ruleset"], mask)
            if not args.get("host-file"):
                raise BadInput("no host addresses")
            raw["host"] = parse_json_bytes(read_capped(args["host-file"]))
        host = Host.from_json(raw["host"], sysctl)
    except (BadInput, OSError) as e:
        rs, reason = None, str(e) if isinstance(e, BadInput) else "cannot read input"
    except Exception as e:  # never raise out of report
        rs, reason = None, "internal error: %s" % type(e).__name__
    try:
        if live:
            raw["fwstate"] = collect_fwstate(collector)
            st = FwState.from_doc(raw["fwstate"])
        elif args.get("fwstate-file"):
            raw["fwstate"] = parse_json_bytes(read_capped(args["fwstate-file"]))
            st = FwState.from_doc(raw["fwstate"])
        else:
            st = FwState.unread("no firewalld state was given")
    except (BadInput, OSError) as e:
        st = FwState.unread(str(e) if isinstance(e, BadInput) else "cannot read the firewalld state")
    except Exception as e:  # never raise out of report
        st = FwState.unread("internal error: %s" % type(e).__name__)
    return rs, host, st, reason


def build_report(args, collector=None, rich=None, clock=time.monotonic):
    """Everything report prints, as a dict; never raises for bad input.
    rich: firewall.core.rich.Rich_Rule, None to look it up, False for none."""
    notes = []
    lan = [x for x in (args.get("lan") or "").split(",") if x]
    bad_if = [x for x in lan if not IFACE_RE.match(x)]
    # Loopback is always allowed and is not another device: never a LAN.
    lan = [x for x in lan if IFACE_RE.match(x) and x != "lo"]
    if bad_if:
        notes.append("ignored %d LAN interface name(s) with odd characters" % len(bad_if))
    bad = []
    # A bad item is only that listener's "unknown" (and a note), not the
    # whole report's failure; a spec too long or with too many is usage.
    listeners = parse_listeners(args.get("listeners") or "", bad)  # ValueError: usage
    for B, why in bad:
        notes.append("listener %s: not evaluated: %s" % (B.id, why))
    bad = [B for B, _why in bad]
    mask = parse_mask(args.get("mask") or "")                       # ValueError: usage
    drop_zone, drop = args.get("zone"), parse_entries(args.get("drop") or "")   # ValueError: usage
    if drop and not ZNAME_RE.match(drop_zone or ""):
        raise ValueError("--drop needs --zone with a plain zone name")
    raw = {}                # what was read, for verify (keep_before)
    rs, host, st, reason = load_inputs(args, lan, mask, collector or Collector(clock=clock), raw)
    engine = "nft" if rs is not None else "unavailable"
    dropped = None
    if drop:
        # What the zone lets in without these entries (plan 2.7, 2.8): the
        # whole report is of the ruleset without their rules.
        dropped = {"zone": drop_zone, "entries": [entry_text(e) for e in drop], "ok": False, "why": ""}
        if rs is None:
            dropped["why"] = "the ruleset could not be read"
        elif st.state != "running":
            dropped["why"] = "firewalld could not be read"
        else:
            refs, why = entry_refs(rs, st, drop_zone, drop)
            if refs is None:
                dropped["why"] = why
            else:
                rs = without_rules(rs, refs)
                dropped["ok"] = True
    if rich is None:
        rich = load_rich()
    ex = Explainer(rs, st, rich or None)
    deadline = clock() + TIME_BUDGET
    if rs is not None:
        results = report(rs, host, listeners, lan, clock=clock, deadline=deadline)
        notes.extend(rs.notes)
        reason = "; ".join(rs.unsure[:3])
    else:
        results = [(L, {"verdict": "unknown", "ratelimited": False, "reason": reason, "ways": []})
                   for L in listeners]
    if st.state != "running":
        notes.append("firewalld: %s" % (st.reason or st.state))
    elif st.backend and st.backend != "nftables":
        notes.append("firewalld uses the %s backend; set FirewallBackend=nftables for exact results"
                     % clean(st.backend))
    zones, dr, stale = [], [], []
    if st.state == "running":
        try:
            ev = Evaluator(rs, host, clock=clock, deadline=deadline) if rs is not None else None
            zones = zone_records(st, ev, ex, lan, notes)
        except Exception as e:  # never raise out of report
            notes.append("zones: internal error: %s" % type(e).__name__)
        if not drop:
            try:
                if any(not B.port or not B.proto for B in bad):
                    notes.append("unused port entries: not looked for, a listener's port could not be read")
                else:
                    stale = stale_records(st, rs, host, ex, listeners + bad, lan, clock, deadline, notes)
            except Exception as e:  # never raise out of report
                notes.append("unused port entries: internal error: %s" % type(e).__name__)
        dr = drift(st)
    out = []
    kev = None
    if rs is not None:
        try:
            kev = Evaluator(rs, host, clock=clock, deadline=clock() + KEEP_BUDGET)
        except Exception as e:  # never raise out of report
            notes.append("keepers: internal error: %s" % type(e).__name__)
    plans = keep_plans(ex, kev, results, lan) if kev is not None else {}
    for L, r in results:
        try:
            if rs is not None and r["verdict"] == "unknown":
                r = dict(r, named=unsure_records(ex, r.get("unsure")))
            ways = way_records(ex, L, r) if rs is not None else []
            keep, lose, why = plans.get(L.id, ([], [], []))
            r = dict(r, lose=lose)
            notes.extend("listener %s: %s" % (L.id, x) for x in why[:4])
            denied = sorted(set(ex.deny_label(f, ref) for f, ref in r.get("denies") or []))
        except Exception as e:  # never raise out of report
            notes.append("listener %s: explanations failed: %s" % (L.id, type(e).__name__))
            ways, keep, denied = [], [], []
        out.append((L, r, ways, keep, denied))
    for B in bad:
        out.append((B, {"verdict": "unknown", "ratelimited": False, "ways": [],
                        "reason": "bad listener: %s" % B.bad}, [], [], []))
    return {"engine": engine, "reason": reason, "fw": st, "zones": zones, "drift": dr,
            "listeners": out, "notes": notes, "ex": ex, "stale": stale, "drop": dropped,
            "raw": raw, "lan": lan, "ev": kev}


def report_json(doc):
    st = doc["fw"]
    return {"engine": {"state": doc["engine"], "reason": doc["reason"]},
            "firewalld": {"state": st.state, "reason": st.reason, "version": st.version,
                          "backend": st.backend, "default_zone": st.default_zone},
            "zones": [dict(z, unsure=unsure_records(doc.get("ex"), z.get("unsure"))) for z in doc["zones"]],
            "drift": [drift_text(d) for d in doc["drift"]],
            "stale": doc.get("stale") or [], "drop": doc.get("drop"),
            "listeners": [{"id": L.id, "proto": L.proto, "addr": L.addr, "port": L.port,
                           "verdict": r["verdict"], "ratelimited": r["ratelimited"],
                           "reason": r["reason"], "ways": [way_json(b) for b in r["ways"][:256]],
                           "explain": ways, "keepers": keep, "lose": r.get("lose") or [], "denied_by": denied,
                           "outside": r.get("named") or [], "sig": listener_sig(r)}
                          for L, r, ways, keep, denied in doc["listeners"]],
            "notes": doc["notes"],
            # As text: it is long, and only verify reads it (keep_before).
            "state": json.dumps(dict(doc["raw"], lan=doc["lan"]), separators=(",", ":"))}


def u_line(scope, u):
    return "\t".join(["U", scope, u["kind"], clean(u["table"]), clean(u["chain"]), clean(u["handle"]),
                      clean(u["text"])])


def report_tsv(doc):
    """The line protocol bash reads (one record per line, tab-separated,
    every field cleaned)."""
    st = doc["fw"]
    lines = ["\t".join(["S", "engine", doc["engine"], clean(doc["reason"])]),
             "\t".join(["S", "firewalld", st.state, clean(st.version), clean(st.backend),
                        zname(st.default_zone) if st.default_zone else ""])]
    for z in doc["zones"]:
        # The list fields are never cut (bash plans the zone fix from
        # them): past the bounds the zone is "unread" and nothing is planned.
        flags, lists = list(z["flags"]), []
        for k in ("ifaces", "sources", "wide", "wide_rich", "services", "ports", "protocols"):
            items = z.get(k) or []
            text = clean_list(items)
            if len(items) > ZLIST_MAX or len(text) > ZLIST_CHARS:
                flags += [f for f in ("unread", "toolong") if f not in flags]
                text = text[:ZLIST_CHARS]
            lists.append(text)
        lines.append("\t".join(["Z", zname(z["zone"]), ",".join(flags), clean(z["target"]),
                                lists[0], lists[1], "1" if z["single"] else "0"] + lists[2:]))
        # The wide ranges kept only because the walk was unsure: why.
        if z.get("wide") or z.get("wide_rich"):
            for u in unsure_records(doc.get("ex"), z.get("unsure")):
                lines.append(u_line("zone:" + zname(z["zone"]), u))
    for e in doc.get("stale") or []:
        lines.append("\t".join(["E", zname(e["zone"]), clean(e["entry"]), e["state"], clean(e["why"])]))
    if doc.get("drop") and not doc["drop"]["ok"]:
        lines.append("\t".join(["N", clean("--drop: %s" % doc["drop"]["why"])]))
    for d in doc["drift"]:
        lines.append("\t".join(["D", clean(drift_text(d))]))
    for L, r, ways, keep, _denied in doc["listeners"]:
        lines.append("\t".join(["L", L.id, r["verdict"], "1" if r["ratelimited"] else "0"]))
        for w in ways:
            lines.append("\t".join(["W", L.id, w["kind"], clean(w["name"]), clean(w["iface"]),
                                    w["family"], clean(w["sources"]), clean(w["what"])]))
        for k in keep:
            lines.append("\t".join(["K", L.id, clean(k)]))
        for x in r.get("lose") or []:
            lines.append("\t".join(["G", L.id, clean(x)]))
        for u in r.get("named") or []:
            lines.append(u_line(L.id, u))
    for n in doc["notes"]:
        lines.append("\t".join(["N", clean(n)]))
    return "\n".join(lines) + "\n"


def cmd_report(args, collector=None, rich=None):
    try:
        doc = build_report(args, collector, rich)
    except ValueError as e:
        sys.stderr.write("fwreach: %s\n" % e)
        return 2
    if args.get("format", "tsv") == "json":
        sys.stdout.write(json.dumps(report_json(doc), indent=1, sort_keys=True) + "\n")
    else:
        sys.stdout.write(report_tsv(doc))
    return 0


# --- the bsc-block fix: gate, verify, bindings (plan section 2) -------------
#
# The fix script (checks/network.sh, _bsc_block_script) calls these:
#   gate create|use     may the fix go ahead (2.1)? exit 0, or 1 and one line why
#   bindings save FILE  the runtime interface and source bindings, before the
#                       one reload the fix ever does (when it creates the policy)
#   bindings restore FILE  bind again what that reload dropped (firewall-cmd)
#   verify ...          after the change: is each port closed, did nothing
#                       else change, does every kept device still get in (2.4)

BSC_POLICY = "bsc-block"
BSC_PRIORITY = -32768
# What bsc-block may hold: a reject of one port (no priority, or -1 when a
# device keeps access), and the accept copies of single devices at -2.
BSC_RULE_RE = re.compile(
    r'^rule (priority="(?P<prio>-1|-2)" )?(family="(?P<fam>ipv4|ipv6)" )?'
    r'(source (address="(?P<addr>[0-9A-Fa-f.:/]+)"|mac="(?P<mac>(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})"'
    r'|ipset="(?P<ipset>[A-Za-z0-9_.-]+)") )?'
    r'port port="(?P<port>[0-9]{1,5})" protocol="(?P<proto>tcp|udp)" (?P<action>accept|reject)'
    r'(?P<limit> limit value="[0-9]{1,9}/[smhd]"( burst=[0-9]{1,8})?)?\Z')
# Settings of bsc-block that must be empty, and those that are only words.
BSC_EMPTY = ("services", "ports", "protocols", "source_ports", "icmp_blocks", "forward_ports",
             "masquerade", "disable", "icmp_block_inversion")
BSC_WORDS = ("version", "short", "description")
GATE_MODES = ("create", "use", "narrow")


def bsc_rule(r):
    """The parts of a rule bsc-block may hold, or None: an accept needs
    priority -2 and one device as its source; a reject is a whole port (no
    family, source or limit) at no priority or -1."""
    m = BSC_RULE_RE.match(r) if isinstance(r, str) else None
    if not m:
        return None
    prio, fam, addr, mac, ipset = m.group("prio"), m.group("fam"), m.group("addr"), m.group("mac"), m.group("ipset")
    port, proto, action, limit = int(m.group("port")), m.group("proto"), m.group("action"), m.group("limit")
    if not 0 < port < 65536:
        return None
    if action == "accept":
        if prio != "-2" or not (addr or mac or ipset):
            return None
        if addr:
            f = 4 if fam == "ipv4" else 6 if fam == "ipv6" else None
            if f is None or not addr_single(addr):
                return None
            a = addr.split("/", 1)[0]
            if ip_int(a, f) is None:
                return None
    elif prio == "-2" or fam or addr or mac or ipset or limit:
        return None
    return {"prio": prio, "family": fam, "addr": addr, "mac": mac, "ipset": ipset,
            "port": port, "proto": proto, "action": action}


def bsc_shape(s):
    """None when a policy's settings are as bsc-block is written (2.1),
    else what is not."""
    if not isinstance(s, dict):
        return "its settings could not be read"
    for k, v in s.items():
        if k in BSC_EMPTY or k in BSC_WORDS or k in ("target", "priority", "ingress_zones",
                                                      "egress_zones", "rich_rules", "rules_str"):
            continue
        if _norm(v) is not None:
            return "it has %s" % clean(k)
    for k in BSC_EMPTY:
        if _norm(s.get(k)) is not None:
            return "it has %s" % k.replace("_", " ")
    if s.get("target") != "CONTINUE":
        return "its target is %s" % clean(s.get("target"))
    if num(s.get("priority")) != BSC_PRIORITY:
        return "its priority is %s" % clean(s.get("priority"))
    if strs(s.get("ingress_zones")) != ["ANY"] or strs(s.get("egress_zones")) != ["HOST"]:
        return "it is not from ANY to HOST"
    for r in rich_rules(s):
        if bsc_rule(r) is None:
            return "it has a rule this tool does not write: %s" % clean(r)[:120]
    return None


def fw_version(text):
    """(major, minor) of a version string such as "2.5.2", or None."""
    m = re.match(r"^([0-9]{1,4})\.([0-9]{1,4})", text or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def has_fw_table(doc):
    """True when an nft -j ruleset holds table inet firewalld."""
    items = doc.get("nftables") if isinstance(doc, dict) else None
    for it in items if isinstance(items, list) else []:
        t = it.get("table") if isinstance(it, dict) else None
        if isinstance(t, dict) and t.get("family") == "inet" and t.get("name") == "firewalld":
            return True
    return False


def gate_common(st, ruleset_doc):
    """Why no fix may change the firewall now (plan 2.1, gate 1), or None."""
    if st.state == "stopped":
        return "firewalld is not running"
    if st.state != "running":
        return "firewalld could not be read (%s)" % clean(st.reason or st.state)
    v = fw_version(st.version)
    if v is None:
        return "the firewalld version could not be read"
    if v < (2, 0):
        return "firewalld %s is older than 2.0" % clean(st.version)
    if st.backend != "nftables":
        return "firewalld uses the %s backend, not nftables" % clean(st.backend or "unknown")
    if not has_fw_table(ruleset_doc):
        return "table inet firewalld is not in the ruleset"
    return None


def gate_narrow(st, ruleset_doc, zone, remove, add):
    """(ok, why, notes) for gate narrow (plan 2.7): the zone is there, the
    same way, in the running firewall and the saved settings; it does not
    accept everything; every entry to remove is in both, and every one to
    add in neither (nor a port entry that shares a port with one that
    stays: firewalld would merge them, and the undo could not split them
    again); and the entries to remove can be mapped to their rules."""
    why = gate_common(st, ruleset_doc)
    if why:
        return False, why, []
    if not ZNAME_RE.match(zone or ""):
        return False, "the zone name has other characters than letters, digits, _ and -", []
    if not remove and not add:
        return False, "nothing to change", []
    rt, pm = st.zones.get(zone), st.pzones.get(zone)
    for what, s in (("the running firewall", rt), ("the saved settings", pm)):
        if not isinstance(s, dict):
            return False, "zone %s is not in %s" % (zone, what), []
        if s.get("target") == "ACCEPT":
            return False, "zone %s accepts everything in %s: not narrowed" % (zone, what), []
        for e in remove:
            if not has_entry(s, *e):
                return False, "%s is not in zone %s in %s" % (clean(entry_text(e)), zone, what), []
        for e in add:
            if has_entry(s, *e):
                return False, "%s is in zone %s already in %s" % (clean(entry_text(e)), zone, what), []
            o = port_overlaps(e[1], s, remove) if e[0] == "port" else None
            if o:
                return False, "%s shares ports with %s of zone %s in %s" % (clean(entry_text(e)), clean(o), zone,
                                                                            what), []
    try:
        rs = load_ruleset(ruleset_doc)
    except BadInput as e:
        return False, "the ruleset cannot be read: %s" % clean(e), []
    refs, why = entry_refs(rs, st, zone, remove)
    if refs is None:
        return False, why, []
    return True, "", []


def gate_check(mode, st, ruleset_doc, policy=BSC_POLICY):
    """(ok, why, notes) for gate create|use (plan 2.1)."""
    notes = []
    why = gate_common(st, ruleset_doc)
    if why:
        return False, why, notes
    rt, pm = st.policies.get(policy), st.ppolicies.get(policy)
    if mode == "create":
        if policy in st.ppolicies:
            return False, "policy %s exists already" % policy, notes
        dr = drift(st)
        if dr:
            return False, "the running firewall differs from the saved settings: %s" \
                % "; ".join(drift_text(d) for d in dr[:12]), notes
        for z, a in sorted(st.active.items()):
            # firewalld binds the interfaces again itself after a reload, not
            # the addresses; bindings restore passes on no such zone name.
            left = [x for x in strs(a.get("sources")) if x not in strs((st.pzones.get(z) or {}).get("sources"))]
            if left and not ZNAME_RE.match(z):
                return False, "zone %s has %s for this session only, and the reload would lose that: the zone's name has " \
                    "characters this tool cannot use to put it back. Save the address in the zone first" % (zname(z), clean(left[0])), notes
    else:
        if policy not in st.ppolicies:
            return False, "policy %s is not in the saved settings" % policy, notes
        if policy not in st.policies:
            # Saved but not running: a block that was stopped between making
            # the policy and its reload. A firewall restart brings it in.
            return False, "policy %s is saved but not in the running firewall; restart the firewall " \
                "(sudo firewall-cmd --reload) and run the fix again" % policy, notes
        for what, s in (("running", rt), ("saved", pm)):
            why = bsc_shape(s)
            if why is not None:
                return False, "%s was changed by hand (%s, %s): not touched" % (policy, what, why), notes
        keys = _diff_keys(rt, pm)
        if keys:
            return False, "%s differs between the running firewall and the saved settings (%s): not touched" \
                % (policy, ", ".join(keys)), notes
    for n, s in sorted(st.policies.items()):
        if n == policy or not isinstance(s, dict):
            continue
        if num(s.get("priority")) == BSC_PRIORITY and "HOST" in strs(s.get("egress_zones")):
            notes.append("policy %s has the same priority (%d) as %s: their order is not defined"
                         % (zname(n), BSC_PRIORITY, policy))
    return True, "", notes


def load_gate_inputs(args, collector):
    """(FwState, ruleset document or None) for gate, live or from files."""
    if args.get("fwstate-file"):
        st = FwState.from_doc(parse_json_bytes(read_capped(args["fwstate-file"])))
    else:
        st = FwState.from_doc(collect_fwstate(collector))
    if args.get("ruleset-file"):
        doc = parse_json_bytes(read_capped(args["ruleset-file"]))
    else:
        status, out, _e = collector.cmd(["nft", "-j", "list", "ruleset"])
        doc = parse_json_bytes(out) if status == 0 else None
    return st, doc


def cmd_gate(mode, args, collector=None, out=None):
    out = out or sys.stdout
    try:
        st, doc = load_gate_inputs(args, collector or Collector())
        if mode == "narrow":
            ok, why, notes = gate_narrow(st, doc, args.get("zone"), parse_entries(args.get("remove")),
                                         parse_entries(args.get("add")))
        else:
            ok, why, notes = gate_check(mode, st, doc, args.get("policy", BSC_POLICY))
    except (BadInput, OSError) as e:
        ok, why, notes = False, "cannot read the firewall: %s" % (e if isinstance(e, BadInput) else "input"), []
    except Exception as e:  # a gate that cannot decide refuses
        ok, why, notes = False, "internal error: %s" % type(e).__name__, []
    for n in notes:
        out.write("N\t%s\n" % clean(n))
    if ok:
        out.write("ok\t%s\n" % mode)
        return 0
    out.write("refused\t%s\n" % clean(why))
    return 1


# --- verify -----------------------------------------------------------------

def parse_closed(text):
    """[(port, proto)] from "P/PROTO,..."."""
    out = []
    for x in [x for x in (text or "").split(",") if x]:
        m = re.match(r"^([0-9]{1,5})/(tcp|udp)\Z", x)
        if not m or not 0 < int(m.group(1)) < 65536:
            raise ValueError("bad port %r" % x[:40])
        if (int(m.group(1)), m.group(2)) not in out:
            out.append((int(m.group(1)), m.group(2)))
    if not out or len(out) > 512:
        raise ValueError("--closed needs 1 to 512 ports")
    return out


def parse_known_dnat(text):
    """{(port, proto, forwarded-from port)} from "P/PROTO<FROM,..."."""
    out = set()
    for x in [x for x in (text or "").split(",") if x]:
        m = re.match(r"^([0-9]{1,5})/(tcp|udp)<([0-9]{1,5})\Z", x)
        if not m or not 0 < int(m.group(1)) < 65536 or not 0 < int(m.group(3)) < 65536:
            raise ValueError("bad forwarded port %r" % x[:40])
        out.add((int(m.group(1)), m.group(2), int(m.group(3))))
    return out


def _ivs(s):
    return _sig_short([["%x" % lo, "%x" % hi] for lo, hi in s.iv])


def _sig_short(items):
    """items, or their hash when there are many: a change past any place
    where the list is cut would not be seen."""
    return items if len(items) <= 256 else ["sha256", hashlib.sha256(json.dumps(items).encode()).hexdigest()]


def listener_sig(res):
    """What lets a listener in, in a form that does not depend on how the
    walk split the regions (a rule for another port that matches on the
    source first splits them, a reload renumbers the rules): per family,
    interface, address, forwarded-from port, certainty and rate limit, the
    union of the source addresses, MACs and source ports accepted (and the
    same for what is sent on to another address: "forward ADDRESS")."""
    groups = {}
    for b in res.get("ways") or []:
        k = (b.fam, b.iif, ip_str(b.daddr, b.fam), b.odport if b.dnat else None, not b.unc, bool(b.rl))
        g = groups.setdefault(k, ([], [], []))
        g[0].extend(b.saddr.iv)
        g[1].extend(b.mac.iv)
        g[2].extend(b.sport.iv)
    for b in res.get("forwards") or []:
        k = (b.fam, b.iif, "forward " + ip_str(b.daddr, b.fam), b.dport, not b.unc, False)
        g = groups.setdefault(k, ([], [], []))
        g[0].extend(b.saddr.iv)
        g[1].extend(b.mac.iv)
        g[2].extend(b.sport.iv)
    out = []
    for k, g in groups.items():
        out.append(list(k) + [_ivs(IS.of(g[0])), _ivs(IS.of(g[1])), _ivs(IS.of(g[2]))])
    out.sort(key=lambda x: json.dumps(x, sort_keys=True))
    return _sig_short(out)


def _sig_key(sig):
    return json.dumps(sig if isinstance(sig, list) else None, sort_keys=True)


def keep_key(rule):
    """A bsc-block accept copy as what it lets in: (family or None, kind,
    number, port, protocol, limit), however its text is written; None for
    any other rule."""
    p = bsc_rule(rule)
    if p is None or p["action"] != "accept" or not (p["mac"] or p["addr"]):
        return None
    fam = {"ipv4": 4, "ipv6": 6}.get(p["family"])
    val = mac_int(p["mac"]) if p["mac"] else ip_int(p["addr"].split("/", 1)[0], fam)
    return (fam, "mac" if p["mac"] else "address", val, p["port"], p["proto"], rule.partition('" accept')[2])


def keep_before(before, closed):
    """{listener id: ([keep rules], why)} for the listeners on the closed
    ports, worked out again from the firewall as "report --format json" read
    it before the change: never taken from the list of kept devices in
    that report. BadInput when it cannot be."""
    raw = before.get("state")
    try:
        raw = json.loads(raw) if isinstance(raw, str) else None
        lan = strs(raw["lan"])
        rs, host = load_ruleset(raw["ruleset"]), Host.from_json(raw["host"], raw.get("sysctl") or {})
        st = FwState.from_doc(raw["fwstate"]) if "fwstate" in raw else FwState.unread("not read")
        Ls = [L for x in before.get("listeners") or [] for L in parse_listeners(
            "%s:%s:%s:%d" % (x["id"], x["proto"], "[%s]" % x["addr"] if ":" in x["addr"] else x["addr"], x["port"]))
              if (L.port, L.proto) in closed]
    except (BadInput, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise BadInput("the firewall as it was before the change cannot be read")
    end = time.monotonic() + KEEP_BUDGET
    plans = keep_plans(Explainer(rs, st), Evaluator(rs, host, deadline=end), report(rs, host, Ls, lan, deadline=end), lan)
    return dict((i, (keep, why)) for i, (keep, _lose, why) in plans.items())


def check_closed(doc, L, r, keeps, known, probs):
    """After the change: L's port (blocked) lets in the devices kept and
    nobody else, each by its address or MAC as kept, everywhere, at the
    rate its rule sets. Adds what is not so to probs."""
    ex, ev, name = doc.get("ex"), doc.get("ev"), "%d/%s" % (L.port, L.proto)
    keys = [(keep_key(k), k) for k in keeps]
    bad, maybe = [], r["verdict"] == "unknown"

    def kept(b):
        # The one accept that lets b in is as the copy: no wider source, no
        # other limit.
        for (fam, kind, val, _p, _q, lim), _k in keys:
            s = b.mac if kind == "mac" else b.saddr
            if fam in (None, b.fam) and s.sub(IS([(val, val)])).empty() \
                    and (not lim or (b.rl and same_limit(lim, limit_text(ex.rules.get(decider(b)))))):
                return True
        return False

    for b in r.get("ways") or []:
        if b.unc:
            maybe = True
        elif not (b.dnat and b.odport != L.port and (L.port, L.proto, b.odport) in known) and not kept(b):
            bad.append(b)
    if bad:
        try:
            labels = [w["label"] for w in way_records(ex, L, {"ways": bad})]
        except Exception:  # labels are words only
            labels = []
        probs[3].append("%s is still reachable%s" % (name, (": " + "; ".join(labels[:4])) if labels else ""))
    elif maybe:
        fwd = sorted(set(ip_str(b.daddr, b.fam) for b in r.get("forwards") or []))
        why = "; ".join(x for x in (r.get("reason"), fwd and "it is forwarded to " + ", ".join(fwd[:4])) if x)
        probs[5].append("%s: cannot tell whether it is closed%s" % (name, (" (%s)" % clean(why)) if why else ""))
    for (fam, kind, val, _p, _q, lim), k in keys if ev is not None else ():
        for f in [f for f in L.fams if fam in (None, f)]:
            state, need = device_access(ex, ev, L, (f, kind, val))
            if state != "in":
                probs[4].append("%s: a device that had access lost it: %s" % (name, clean(k)))
            elif len(need) != (1 if lim else 0) or not all(same_limit(lim, n) for n in need):
                probs[4].append("%s: a device that was kept has access with another rate limit: %s" % (name, clean(k)))


def with_closed_ports(spec, closed):
    """SPEC plus a "*" listener for each closed port nothing listens on (a
    port entry to remove, plan 2.8): the evaluator takes ports without
    sockets. Their ids start at 900000000."""
    have = set()
    ids = set()
    for L in parse_listeners(spec):
        have.add((L.port, L.proto))
        ids.add(L.id)
    extra, n = [], 900000000
    for port, proto in closed:
        if (port, proto) in have:
            continue
        while str(n) in ids:
            n += 1
        ids.add(str(n))
        extra.append("%d:%s:*:%d" % (n, proto, port))
    return ",".join([x for x in [spec] + extra if x])


def verify_check(before, doc, closed, known=(), policy=None, zone=None):
    """(exit status, [lines]) after a bsc-block change (plan 2.4):
    3 a closed port still has a way in that is not a known forwarded port
      or a device that keeps access (keep_before: worked out again from the
      firewall before the change, whatever the plan said), or the devices
      kept, their address or MAC, or their limit are not those;
    4 another listener changed, or a device that keeps access lost it;
    5 something could not be told (unknown, unread);
    6 the policy differs between the running firewall and the saved
      settings, or is not as this tool writes it (with zone: the zone does
      not have the change in both);
    0 none of these.
    zone (NAME, REMOVED, ADDED): after narrowing a zone (plan 2.7, 2.8).
    before is then "report --zone NAME --drop REMOVED", what the zone lets
    in without those entries: every listener must be as it says there,
    except those on a port an ADDED entry opens (they need only not be
    unknown); the entries are out of (and the added ones in) the zone, in
    the running firewall and the saved settings."""
    probs = {3: [], 4: [], 5: [], 6: []}
    known = set(known)
    closed = set(closed)
    if not isinstance(before, dict) or not isinstance(before.get("engine"), dict) \
            or before["engine"].get("state") != "nft":
        probs[5].append("the firewall was not read before the change")
        before = {}
    opened = []
    if zone is not None:
        zn, removed, added = zone
        d = before.get("drop") if isinstance(before.get("drop"), dict) else {}
        if before and removed and (d.get("zone") != zn or not d.get("ok")
                                   or sorted(d.get("entries") or []) != sorted(entry_text(e) for e in removed)):
            probs[5].append("the firewall was not read without the entries before the change%s"
                            % ((": " + clean(d.get("why"))) if d.get("why") else ""))
            before = {}
        opened = opened_ranges(doc["fw"], added)
    if doc["engine"] != "nft":
        probs[5].append("the firewall cannot be read now: %s" % clean(doc["reason"]))
    blist = {}
    for x in before.get("listeners") or []:
        if isinstance(x, dict) and isinstance(x.get("id"), str):
            blist[x["id"]] = x
    planned = {}
    if closed and zone is None and before:
        try:
            planned = keep_before(before, closed)
        except (BadInput, Budget) as e:
            probs[5].append(clean(e))
    for L, r, _ways, _keep, _denied in doc["listeners"]:
        name = "%d/%s" % (L.port, L.proto)
        b4 = blist.get(L.id)
        if (L.port, L.proto) in closed and zone is None:
            keeps, why = planned.get(L.id, ([], []))
            if why:
                probs[5].append("%s: cannot tell which devices should keep access: %s" % (name, clean(why[0])))
            if set(map(keep_key, strs((b4 or {}).get("keepers")))) != set(map(keep_key, keeps)):
                probs[3].append("%s: the devices to keep are not those the firewall settings name" % name)
            check_closed(doc, L, r, keeps, known, probs)
            continue
        if (L.port, L.proto) in closed:
            # Without the zone's entry, as it was worked out before.
            wide = r if b4 is None else dict(r, ways=[b for b in r.get("ways") or [] if b.unc or not one_device(b)])
            check_closed(doc, L, wide, [], known, probs)
            if b4 is None:
                continue
        if any(p == L.proto and lo <= L.port <= hi for p, lo, hi in opened):
            # Unknown only because a broadcast or multicast datagram may get
            # in (an added mdns or ssdp service lets in nothing else): that
            # is what the entry does, not something unread.
            bcast_only = not r.get("unknowns") and not r.get("reason") \
                and all(b.ucause == "bcast" for b in r.get("ways") or [] if b.unc)
            if r["verdict"] == "unknown" and not bcast_only:
                probs[5].append("%s (listener %s): cannot tell whether it is reachable now" % (name, L.id))
            continue
        if b4 is None:
            probs[5].append("%s (listener %s) was not read before the change" % (name, L.id))
            continue
        if b4.get("verdict") != r["verdict"] or bool(b4.get("ratelimited")) != bool(r["ratelimited"]) \
                or _sig_key(b4.get("sig")) != _sig_key(json.loads(json.dumps(listener_sig(r)))):
            what = "%s (listener %s) changed: %s before, %s now" % (name, L.id, clean(b4.get("verdict")),
                                                                  r["verdict"])
            (probs[5] if r["verdict"] == "unknown" else probs[4]).append(what)
    if zone is not None:
        st = doc["fw"]
        zn, removed, added = zone
        if st.state != "running":
            probs[5].append("firewalld could not be read: %s" % clean(st.reason or st.state))
        for what, s in (("the running firewall", st.zones.get(zn)), ("the saved settings", st.pzones.get(zn))):
            if st.state != "running":
                break
            if not isinstance(s, dict):
                probs[6].append("zone %s is not in %s" % (zn, what))
                continue
            for e in removed:
                if has_entry(s, *e):
                    probs[6].append("%s is still in zone %s in %s" % (clean(entry_text(e)), zn, what))
            for e in added:
                if e[0] == "port":
                    there = has_entry(s, *e) or _port_inside(e[1], s)
                else:
                    there = has_entry(s, *e)
                if not there:
                    probs[6].append("%s is not in zone %s in %s" % (clean(entry_text(e)), zn, what))
    if policy is not None:
        st = doc["fw"]
        if st.state != "running":
            probs[5].append("firewalld could not be read: %s" % clean(st.reason or st.state))
        else:
            rt, pm = st.policies.get(policy), st.ppolicies.get(policy)
            if policy not in st.policies or policy not in st.ppolicies:
                probs[6].append("policy %s is not in both the running firewall and the saved settings" % policy)
            else:
                for what, s in (("running", rt), ("saved", pm)):
                    why = bsc_shape(s)
                    if why is not None:
                        probs[6].append("policy %s (%s): %s" % (policy, what, why))
                keys = _diff_keys(rt, pm)
                if keys:
                    probs[6].append("policy %s differs between the running firewall and the saved settings: %s"
                                    % (policy, ", ".join(keys)))
                # It keeps the devices planned, by the same source and limit.
                want = set(keep_key(k) for keeps, _why in planned.values() for k in keeps)
                have = set(k for k in map(keep_key, rich_rules(rt or {})) if k and k[3:5] in closed)
                if have != want:
                    probs[3].append("policy %s does not keep exactly the devices the firewall settings name" % policy)
    for code in (3, 4, 5, 6):
        if probs[code]:
            return code, probs[3] + probs[4] + probs[5] + probs[6]
    return 0, []


def _port_inside(val, s):
    """The entry val ("P[-Q]/PROTO") is inside one of the zone's own port
    entries (firewalld merges a port next to or inside another)."""
    rng, _s, proto = val.rpartition("/")
    a = port_range(rng)
    for x, p in pairs(s.get("ports")):
        b = port_range(x)
        if p == proto and a and b and b[0] <= a[0] and a[1] <= b[1]:
            return True
    return False


def cmd_verify(args, collector=None, rich=None, out=None):
    out = out or sys.stdout
    zone = None
    if args.get("zone"):
        zone = (args["zone"], parse_entries(args.get("removed")), parse_entries(args.get("added")))
    closed = parse_closed(args["closed"]) if args.get("closed") or zone is None else []   # ValueError: usage
    known = parse_known_dnat(args.get("known-dnat"))           # ValueError: usage
    policy = args.get("policy")
    if policy is not None and not ZNAME_RE.match(policy):
        raise ValueError("bad policy name")
    try:
        # It holds the ruleset and the settings read then, as text.
        before = json.loads(read_capped(args["before"], 4 * MAX_INPUT))
    except (BadInput, OSError, ValueError, RecursionError):
        before = None
    a = dict(args, listeners=with_closed_ports(args["listeners"], closed))
    doc = build_report(a, collector, rich)
    code, lines = verify_check(before, doc, closed, known, policy, zone)
    for ln in lines:
        out.write("%s\n" % clean(ln))
    out.write("verify\t%s\n" % ("ok" if code == 0 else "failed %d" % code))
    return code


# --- bindings ---------------------------------------------------------------

SOURCE_RE = re.compile(r"^(ipset:[A-Za-z0-9_.-]{1,64}|([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f.:/]{2,64})\Z")


def source_ok(s):
    if not isinstance(s, str) or not SOURCE_RE.match(s):
        return False
    if s.startswith("ipset:") or mac_int(s) is not None:
        return True
    try:
        ipaddress.ip_network(s, strict=False)
    except ValueError:
        return False
    return True


def read_bindings(collector):
    """{zone: {"interfaces": [...], "sources": [...]}} bound now; BadInput
    when firewalld cannot be asked, or there is more than is kept: what is
    not saved could not be bound again after a reload."""
    a = collector.bus(FWD_ROOT, FWD_BUS + ".zone", "getActiveZones")
    if "error" in a:
        raise BadInput(a["error"])
    d = answer(a)
    if not isinstance(d, dict):
        raise BadInput("no answer from firewalld")
    if len(d) > MAX_NAMES:
        raise BadInput("too many active zones (more than %d)" % MAX_NAMES)
    out = {}
    for z, v in d.items():
        if not isinstance(z, str) or not isinstance(v, dict):
            raise BadInput("its answer cannot be read")
        out[z] = {"interfaces": strs(v.get("interfaces")), "sources": strs(v.get("sources"))}
        if any(len(x) > MAX_BOUND for x in out[z].values()):
            raise BadInput("too many interfaces or sources bound to a zone (more than %d)" % MAX_BOUND)
    return out


def write_private(path, data):
    """Write data to path, a file the fix script made with mktemp (or a
    new one); never through a symbolic link."""
    flags = os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(data)


def restore_plan(saved, now):
    """([firewall-cmd argv], [problems]) that bind again what was bound in
    saved and is not now."""
    cmds, probs = [], []
    for z in sorted(saved):
        v = saved[z] if isinstance(saved[z], dict) else {}
        cur = now.get(z) or {"interfaces": [], "sources": []}
        ifs, srcs = [[x for x in strs(v.get(k)) if x not in cur[k]] for k in ("interfaces", "sources")]
        if not ZNAME_RE.match(z):
            if ifs or srcs:
                probs.append("zone %s: odd name, not bound again: %s" % (zname(z), clean(" ".join(ifs + srcs))))
            continue
        for i in ifs:
            if not IFACE_RE.match(i) or i.startswith("-"):
                probs.append("zone %s: interface %s has an odd name, not bound again" % (z, clean(i)))
                continue
            cmds.append(["firewall-cmd", "--zone=" + z, "--change-interface=" + i])
        for s in srcs:
            if not source_ok(s):
                probs.append("zone %s: source %s is odd, not bound again" % (z, clean(s)))
                continue
            cmds.append(["firewall-cmd", "--zone=" + z, "--change-source=" + s])
    return cmds, probs


def cmd_bindings(what, path, collector=None, run=None, out=None):
    out = out or sys.stdout
    collector = collector or Collector()
    run = run or (lambda argv: run_capped(argv, ERR_CAP)[0])
    try:
        now = read_bindings(collector)
    except BadInput as e:
        out.write("bindings: what is bound to each zone cannot be read from firewalld: %s\n" % clean(e))
        return 1
    if what == "save":
        write_private(path, json.dumps({"format": 1, "zones": now}, sort_keys=True) + "\n")
        return 0
    try:
        saved = parse_json_bytes(read_capped(path, 4 * 1024 * 1024))
    except (BadInput, OSError):
        out.write("bindings: the saved bindings cannot be read\n")
        return 1
    zones = saved.get("zones") if isinstance(saved, dict) else None
    if not isinstance(zones, dict):
        out.write("bindings: the saved bindings cannot be read\n")
        return 1
    cmds, probs = restore_plan(zones, now)
    for argv in cmds:
        rc = run(argv)
        if rc != 0:
            probs.append("%s: %s" % (" ".join(argv[1:]), _status_text("firewall-cmd", rc)))
        else:
            out.write("bound again: %s\n" % clean(" ".join(argv[1:])))
    if cmds:
        try:
            again, _left = restore_plan(zones, read_bindings(collector))
            probs.extend("still not bound: %s" % " ".join(a[1:]) for a in again)
        except BadInput as e:
            probs.append("firewalld cannot be asked again: %s" % e)
    for p in probs:
        out.write("bindings: %s\n" % clean(p))
    return 1 if probs else 0


# --- command line -----------------------------------------------------------

OPTS = {"listeners", "lan", "format", "ruleset-file", "host-file", "sysctl-file", "fwstate-file", "mask",
        "zone", "drop", "proc-root"}
VERIFY_OPTS = OPTS | {"closed", "before", "known-dnat", "policy", "removed", "added"}
GATE_OPTS = {"policy", "ruleset-file", "fwstate-file", "zone", "remove", "add"}


def parse_opts(argv, allowed):
    args, i = {}, 0
    while i < len(argv):
        a = argv[i]
        if not a.startswith("--") or a[2:] not in allowed or i + 1 >= len(argv):
            raise ValueError("bad argument %r" % a[:40])
        args[a[2:]] = argv[i + 1]
        i += 2
    return args


def parse_args(argv):
    args = parse_opts(argv, OPTS)
    if args.get("format", "tsv") not in ("tsv", "json"):
        raise ValueError("--format must be tsv or json")
    if "listeners" not in args or "lan" not in args:
        raise ValueError("--listeners and --lan are required")
    return args


def parse_verify_args(argv):
    args = parse_opts(argv, VERIFY_OPTS)
    need = ("listeners", "lan", "before") if "zone" in args else ("listeners", "lan", "closed", "before")
    for k in need:
        if k not in args:
            raise ValueError("--listeners, --lan, --closed (or --zone) and --before are required")
    if "zone" in args:
        if not ZNAME_RE.match(args["zone"]) or "drop" in args:
            raise ValueError("bad --zone")
        if not parse_entries(args.get("removed")) and not parse_entries(args.get("added")):
            raise ValueError("--zone needs --removed or --added")
    elif "removed" in args or "added" in args:
        raise ValueError("--removed and --added need --zone")
    return args


def parse_gate_args(argv):
    if not argv or argv[0] not in GATE_MODES:
        raise ValueError("gate create|use|narrow")
    args = parse_opts(argv[1:], GATE_OPTS)
    if not ZNAME_RE.match(args.get("policy", BSC_POLICY)):
        raise ValueError("bad policy name")
    if argv[0] == "narrow":
        if not ZNAME_RE.match(args.get("zone", "")):
            raise ValueError("gate narrow needs --zone with a plain zone name")
        parse_entries(args.get("remove"))
        parse_entries(args.get("add"))
    elif {"zone", "remove", "add"} & set(args):
        raise ValueError("--zone, --remove and --add are for gate narrow")
    return argv[0], args


def parse_bindings_args(argv):
    if len(argv) != 2 or argv[0] not in ("save", "restore") or not argv[1].startswith("/"):
        raise ValueError("bindings save|restore /ABSOLUTE/FILE")
    return argv[0], argv[1]


def _alarm(_sig, _frm):
    raise Alarm("time budget")


def main(argv):
    if len(argv) < 2 or argv[1] not in ("report", "verify", "gate", "bindings"):
        sys.stderr.write(__doc__)
        return 2
    mode = argv[1]
    try:
        if mode == "report":
            parsed = parse_args(argv[2:])
        elif mode == "verify":
            parsed = parse_verify_args(argv[2:])
            if parsed.get("closed") or "zone" not in parsed:
                parse_closed(parsed["closed"])
            parse_known_dnat(parsed.get("known-dnat"))
        elif mode == "gate":
            parsed = parse_gate_args(argv[2:])
        else:
            parsed = parse_bindings_args(argv[2:])
    except ValueError as e:
        sys.stderr.write("fwreach: %s\n" % e)
        return 2
    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, _alarm)
        signal.alarm(ALARM)
    try:
        if mode == "report":
            return cmd_report(parsed)
        if mode == "verify":
            return cmd_verify(parsed)
        if mode == "gate":
            return cmd_gate(parsed[0], parsed[1])
        return cmd_bindings(parsed[0], parsed[1])
    except (Budget, Alarm):
        if mode == "report":
            sys.stdout.write("S\tengine\tunavailable\ttime budget\n")
            return 0
        sys.stdout.write("%s: time budget\n" % mode)
        return {"verify": 5, "gate": 1}.get(mode, 1)
    except ValueError as e:
        sys.stderr.write("fwreach: %s\n" % e)
        return 2
    finally:
        if hasattr(signal, "SIGALRM"):
            signal.alarm(0)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
