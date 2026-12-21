#!/usr/bin/python3 -I
"""A small stand-in for firewalld, for tests/fw/../smoke.sh only: it never
talks to D-Bus or nftables. It answers from a firewalld state fixture that
tests/fw/dumpstate.py wrote (fwstate.json or .json.gz) and its ruleset
(nft -j list ruleset), with the zones of a STATE file (JSON) on top:

    busctl-stub.py FWSTATE STATE BUSCTL-ARGS...
        as "busctl --system --json=short ... call org.fedoraproject.
        FirewallD1 ...": what lib/fwreach.py asks firewalld
    busctl-stub.py --fwcmd FWSTATE STATE FIREWALL-CMD-ARGS...
        "[--permanent] --zone=Z --query-|--add-|--remove-port|service|
        protocol=V": changes STATE as firewalld would (exit 0; a query exits
        1 when absent); a zone it does not have fails as firewalld does
        (INVALID_ZONE, exit 112); exit 2 for anything else (the caller
        answers it)
    busctl-stub.py --nft FWSTATE STATE RULESET
        the ruleset, with the plain accept rules of each zone in STATE
        written again from its running settings (as firewalld does)

STATE (missing or empty: none), written plainly (not as busctl's {"type",
"data"} pairs):
    {"default_zone": "FedoraWorkstation",
     "active_zones": {"FedoraWorkstation": {"interfaces": ["enp5s0"], "sources": []}},
     "zones": {"FedoraWorkstation": {...settings...}},    (running and saved)
     "runtime_zones": {...}, "permanent_zones": {...},  (one of them; --fwcmd
                                                          writes these)
     "services": {"kdeconnect": {"ports": [["1714-1764", "tcp"]]}}}
A busctl call it has no answer for fails as busctl does (exit 1, a message
on stderr).
"""

import copy
import gzip
import ipaddress
import json
import os
import re
import sys

BUS = "org.fedoraproject.FirewallD1"
ROOT = "/org/fedoraproject/FirewallD1"
CONF = ROOT + "/config"
PROPS = "org.freedesktop.DBus.Properties"


def load(path):
    with open(path, "rb") as f:
        raw = f.read()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    return json.loads(raw)


def load_state(path):
    if os.path.isfile(path) and os.path.getsize(path) > 0:
        return load(path)
    return {}


def wrap(sig, value):
    return {"type": sig, "data": [value]}


def plain(v):
    """A busctl value without its {"type", "data"} wrappers."""
    if isinstance(v, dict) and set(v) == {"type", "data"}:
        return plain(v["data"])
    if isinstance(v, dict):
        return dict((k, plain(x)) for k, x in v.items())
    if isinstance(v, list):
        return [plain(x) for x in v]
    return v


def zone_settings(doc, st, z, view):
    """A zone's settings (plain), as the state has them in view
    ("runtime" or "permanent")."""
    for key in (view + "_zones", "zones"):
        if z in (st.get(key) or {}):
            return copy.deepcopy(st[key][z])
    a = (doc.get(view, {}).get("zones") or {}).get(z)
    if isinstance(a, dict) and isinstance(a.get("data"), list) and a["data"]:
        return plain(a["data"][0])
    return None


def services(doc, st, view):
    out = dict((n, plain(a["data"][0])) for n, a in (doc.get(view, {}).get("services") or {}).items()
               if isinstance(a, dict) and isinstance(a.get("data"), list) and a["data"])
    out.update(st.get("services") or {})
    return out


def merged(doc, st):
    """The fixture with the state on top, as busctl would answer it."""
    rt, pm = doc.setdefault("runtime", {}), doc.setdefault("permanent", {})
    if "default_zone" in st:
        rt["default_zone"] = wrap("s", st["default_zone"])
        props = pm.get("properties", {}).get("data", [{}])[0]
        props["DefaultZone"] = {"type": "s", "data": st["default_zone"]}
    if "active_zones" in st:
        rt["active_zones"] = wrap("a{sa{sas}}", st["active_zones"])
    for view, v in (("runtime", rt), ("permanent", pm)):
        names = set(st.get("zones") or {}) | set(st.get(view + "_zones") or {})
        for z in names:
            v.setdefault("zones", {})[z] = wrap("a{sv}", zone_settings(doc, st, z, view))
        for n, s in (st.get("services") or {}).items():
            v.setdefault("services", {})[n] = wrap("a{sv}", s)
    return doc


def fail(msg):
    sys.stderr.write("Call failed: %s\n" % msg)
    sys.exit(1)


def answer(a):
    if not isinstance(a, dict) or "error" in a:
        fail((a or {}).get("error", "no answer") if isinstance(a, dict) else "no answer")
    sys.stdout.write(json.dumps(a) + "\n")
    sys.exit(0)


def busctl(doc, st, args):
    doc = merged(doc, st)
    rt, pm = doc.get("runtime", {}), doc.get("permanent", {})
    if "call" not in args:
        fail("only call is answered")
    rest = args[args.index("call") + 1:]
    if len(rest) < 4 or rest[0] != BUS:
        fail("ServiceUnknown: The name is not activatable")
    path, iface, method, params = rest[1], rest[2], rest[3], rest[5:]
    name = params[0] if params else None
    if path == ROOT:
        if iface == PROPS and method == "GetAll":
            answer(rt.get("properties"))
        if iface == BUS and method == "getDefaultZone":
            answer(rt.get("default_zone"))
        if iface == BUS and method == "getLogDenied":
            answer(rt.get("log_denied"))
        if iface == BUS and method == "getServiceSettings2":
            answer((rt.get("services") or {}).get(name))
        if iface == BUS + ".zone":
            if method == "getActiveZones":
                answer(rt.get("active_zones"))
            if method == "getZones":
                answer(wrap("as", sorted(rt.get("zones") or {})))
            if method == "getZoneSettings2":
                answer((rt.get("zones") or {}).get(name))
        if iface == BUS + ".policy":
            if method == "getPolicies":
                answer(wrap("as", sorted(rt.get("policies") or {})))
            if method == "getPolicySettings":
                answer((rt.get("policies") or {}).get(name))
        if iface == BUS + ".ipset":
            if method == "getIPSets":
                answer(wrap("as", sorted(rt.get("ipsets") or {})))
            x = (rt.get("ipsets") or {}).get(name) or {}
            if method == "getIPSetSettings":
                answer(x.get("settings"))
            if method == "getEntries":
                answer(x.get("entries"))
        if iface == BUS + ".direct":
            key = {"getAllRules": "rules", "getAllPassthroughs": "passthroughs", "getAllChains": "chains"}.get(method)
            if key:
                answer((rt.get("direct") or {}).get(key))
    kinds = {"zone": "zones", "policy": "policies", "ipset": "ipsets", "service": "services"}
    if path == CONF:
        if iface == PROPS and method == "GetAll":
            answer(pm.get("properties"))
        if iface == BUS + ".config.direct" and method == "getSettings":
            answer(pm.get("direct"))
        if iface == BUS + ".config":
            for kind, key in kinds.items():
                word = "IPSet" if kind == "ipset" else kind.capitalize()
                names = sorted(pm.get(key) or {})
                if method == "get%sNames" % word:
                    answer(wrap("as", names))
                if method == "get%sByName" % word:
                    if name not in names:
                        fail("INVALID_%s: %s" % (kind.upper(), name))
                    answer(wrap("o", "%s/%s/%d" % (CONF, kind, names.index(name))))
    for kind, key in kinds.items():
        pre = "%s/%s/" % (CONF, kind)
        if path.startswith(pre) and iface == BUS + ".config." + kind and method in ("getSettings", "getSettings2"):
            names = sorted(pm.get(key) or {})
            n = path[len(pre):]
            if not n.isdigit() or int(n) >= len(names):
                fail("UnknownObject")
            answer((pm.get(key) or {}).get(names[int(n)]))
    fail("UnknownMethod: %s %s %s" % (path, iface, method))


def rng(text):
    lo, _s, hi = text.partition("-")
    return int(lo), int(hi or lo)


def fwcmd(doc, st, path, args):
    """firewall-cmd's zone entry changes, on the state."""
    view = "runtime"
    if args and args[0] == "--permanent":
        view, args = "permanent", args[1:]
    if len(args) != 2 or not args[0].startswith("--zone="):
        return 2
    z = args[0][len("--zone="):]
    m = re.match(r"^--(query|add|remove)-(port|service|protocol)=(.+)$", args[1])
    if not m:
        return 2
    op, kind, val = m.groups()
    s = zone_settings(doc, st, z, view)
    if s is None:
        sys.stderr.write("Error: INVALID_ZONE: %s\n" % z)
        return 112
    key = {"port": "ports", "service": "services", "protocol": "protocols"}[kind]
    have = s.get(key) or []
    if kind == "port":
        p, _s, proto = val.rpartition("/")
        lo, hi = rng(p)
        cover = [e for e in have if e[1] == proto and rng(e[0])[0] <= lo and hi <= rng(e[0])[1]]
        exact = [e for e in have if e[1] == proto and rng(e[0]) == (lo, hi)]
        if op == "query":
            return 0 if cover else 1
        if op == "add":
            if not cover:
                have.append([p, proto])
        elif exact:
            have.remove(exact[0])
    else:
        if op == "query":
            return 0 if val in have else 1
        if op == "add" and val not in have:
            have.append(val)
        elif op == "remove" and val in have:
            have.remove(val)
    s[key] = have
    st.setdefault(view + "_zones", {})[z] = s
    with open(path + ".tmp", "w") as f:
        json.dump(st, f)
    os.replace(path + ".tmp", path)
    return 0


def match(left, right):
    return {"match": {"op": "==", "left": left, "right": right}}


def daddr(a):
    net = ipaddress.ip_network(a, strict=False)
    left = {"payload": {"protocol": "ip" if net.version == 4 else "ip6", "field": "daddr"}}
    if net.prefixlen == net.max_prefixlen:
        return match(left, str(net.network_address))
    return match(left, {"prefix": {"addr": str(net.network_address), "len": net.prefixlen}})


def dport(proto, text):
    lo, hi = rng(text)
    return match({"payload": {"protocol": proto, "field": "dport"}}, lo if lo == hi else {"range": [lo, hi]})


def service_rules(svcs, n, depth=0):
    s = svcs.get(n) or {}
    out = []
    dests = [d for _f, d in sorted((s.get("destination") or {}).items())] or [None]
    for p, proto in s.get("ports") or []:
        for d in dests:
            out.append(([daddr(d)] if d else []) + [dport(proto, p)])
    for p in s.get("protocols") or []:
        out.append([match({"meta": {"key": "l4proto"}}, p)])
    for inc in s.get("includes") or []:
        if depth < 8:
            out += service_rules(svcs, inc, depth + 1)
    return out


def plain_rule(expr):
    """True for a zone's plain accept rule (what its ports, services and
    protocols make), as lib/fwreach.py's rule_key reads them."""
    if not expr or expr[-1] != {"accept": None} or len(expr) not in (2, 3):
        return False
    return all("match" in e for e in expr[:-1])


def nft(doc, st, ruleset):
    rs = load(ruleset)
    items = rs.get("nftables", [])
    svcs = services(doc, st, "runtime")
    handle = 100000
    for z in sorted(set(st.get("zones") or {}) | set(st.get("runtime_zones") or {})):
        s = zone_settings(doc, st, z, "runtime") or {}
        chain = "filter_IN_%s_allow" % z
        at, keep = None, []
        for i, o in enumerate(items):
            r = o.get("rule") if isinstance(o, dict) else None
            if r and r.get("table") == "firewalld" and r.get("chain") == chain and plain_rule(r.get("expr")):
                at = len(keep) if at is None else at
                continue
            keep.append(o)
        if at is None:
            continue
        new = []
        for n in s.get("services") or []:
            new += service_rules(svcs, n)
        for p, proto in s.get("ports") or []:
            new.append([dport(proto, p)])
        for p in s.get("protocols") or []:
            new.append([match({"meta": {"key": "l4proto"}}, p)])
        rules = []
        for expr in new:
            handle += 1
            rules.append({"rule": {"family": "inet", "table": "firewalld", "chain": chain, "handle": handle,
                                   "expr": expr + [{"accept": None}]}})
        items = keep[:at] + rules + keep[at:]
    rs["nftables"] = items
    sys.stdout.write(json.dumps(rs) + "\n")
    return 0


def main(argv):
    if len(argv) >= 4 and argv[1] == "--fwcmd":
        return fwcmd(load(argv[2]), load_state(argv[3]), argv[3], argv[4:])
    if len(argv) >= 5 and argv[1] == "--nft":
        return nft(load(argv[2]), load_state(argv[3]), argv[4])
    if len(argv) < 4:
        fail("usage")
    busctl(load(argv[1]), load_state(argv[2]), argv[3:])
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
