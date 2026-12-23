"""A small stand-in for firewalld, for the unit tests: firewalld settings as
plain Python, turned into the two things lib/fwreach.py reads, the ruleset
(nft -j) and firewalld's own answers (as tests/fw/dumpstate.py records them).

It shares no code with lib/fwreach.py. The order of chains and rules is that
of firewalld 2.x (firewall/core/fw_policy.py and nftables.py), as in the
recorded rulesets in tests/fw/fixtures: policies below priority 0 before the
zone, sources before interfaces before the default zone; in each zone or
policy the chains pre (rich rules below priority 0), deny (rich rejects and
drops), allow (services, ports, then rich accepts, then protocols) and post.

Settings:
    {"default": ZONE,
     "zones": {NAME: {"target": "default"|"ACCEPT"|"DROP", "ifaces": [...],
                      "sources": [...], "ports": [("8000-8100", "tcp")],
                      "services": [...], "protocols": [...], "rules": [RULE]}},
     "policies": {NAME: the same without ifaces and sources, and
                  "priority": N, "ingress": [...], "egress": [...]},
     "services": {NAME: [("8096", "tcp")]},
     "ipsets": {NAME: ("hash:ip"|"hash:mac"|"hash:net", [entries])}}
RULE: {"prio": 0, "fam": 4|6|None, "src": ("address"|"mac"|"ipset", TEXT)|None,
       "not": False, "el": ("port"|"service"|"protocol"|"source-port", VALUE)|
       None, "act": "accept"|"reject"|"drop", "lim": (rate, "s|m|h|d")|None}
"""

UNITS = {"s": "second", "m": "minute", "h": "hour", "d": "day"}
REJECT = {"reject": {"type": "icmpx", "expr": "admin-prohibited"}}


def rule(act, el=None, src=None, prio=0, fam=None, lim=None, inv=False):
    if src and src[0] == "address" and fam is None:
        fam = 6 if ":" in src[1] else 4
    return {"prio": prio, "fam": fam, "src": src, "not": inv, "el": el, "act": act, "lim": lim}


def rule_text(r):
    """The rule as firewalld prints it."""
    out = "rule"
    if r["prio"]:
        out += ' priority="%d"' % r["prio"]
    if r["fam"]:
        out += ' family="ipv%d"' % r["fam"]
    if r["src"]:
        out += ' source %s%s="%s"' % (("NOT " if r["not"] else "",) + r["src"])
    if r["el"]:
        k, v = r["el"]
        out += {"port": ' port port="%s" protocol="%s"' % (tuple(v) if k == "port" else ("", "")),
                "source-port": ' source-port port="%s" protocol="%s"' % (tuple(v) if k == "source-port" else ("", "")),
                "service": ' service name="%s"' % (v,), "protocol": ' protocol value="%s"' % (v,)}[k]
    out += " " + r["act"]
    if r["lim"]:
        out += ' limit value="%d/%s"' % r["lim"]
    return out


def match(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}


def payload(proto, field):
    return {"payload": {"protocol": proto, "field": field}}


def port_right(p):
    lo, sep, hi = p.partition("-")
    return {"range": [int(lo), int(hi)]} if sep else int(lo)


def source_match(text, st, inv=False):
    """A zone source or a rule's source as a match."""
    op = "!=" if inv else "=="
    if text.startswith("ipset:"):
        kind, entries = st["ipsets"][text[6:]]
        if kind == "hash:mac":
            return match(payload("ether", "saddr"), "@" + text[6:], op)
        six = bool(entries) and ":" in entries[0]
        return match(payload("ip6" if six else "ip", "saddr"), "@" + text[6:], op)
    if text.count(":") == 5 and len(text) == 17:
        return match(payload("ether", "saddr"), text.lower(), op)
    addr, sep, n = text.partition("/")
    left = payload("ip6" if ":" in addr else "ip", "saddr")
    if "-" in text:
        return match(left, {"range": text.split("-")}, op)
    if not sep or int(n) == (128 if ":" in addr else 32):
        return match(left, addr, op)
    return match(left, {"prefix": {"addr": addr, "len": int(n)}}, op)


def element_matches(el, st):
    """The matches of an element: one list per nft rule it makes."""
    if el is None:
        return [[]]
    k, v = el
    if k in ("port", "source-port"):
        return [[match(payload(v[1], "dport" if k == "port" else "sport"), port_right(v[0]))]]
    if k == "protocol":
        return [[match({"meta": {"key": "l4proto"}}, v)]]
    return [m for p in st["services"][v] for m in element_matches(("port", p), st)]


def rich_exprs(r, st):
    head = [match({"meta": {"key": "nfproto"}}, "ipv%d" % r["fam"])] if r["fam"] and (r["src"] or ("mac",))[0] != "address" else []
    if r["src"]:
        k, v = r["src"]
        head.append(source_match("ipset:" + v if k == "ipset" else v, st, r["not"]))
    tail = [{"limit": {"rate": r["lim"][0], "burst": 5, "per": UNITS[r["lim"][1]]}}] if r["lim"] else []
    act = {"accept": {"accept": None}, "drop": {"drop": None}, "reject": REJECT}[r["act"]]
    return [head + m + tail + [act] for m in element_matches(r["el"], st)]


def body_chains(s, st, rules_first=False):
    """{suffix: [expr]} of a zone or a policy. rules_first: its rich rules of
    priority 0 were added before its ports (as when the port was added at run
    time after them)."""
    out = {"pre": [], "log": [], "deny": [], "allow": [], "post": []}
    plain = [e for n in s.get("services", ()) for e in rich_exprs(rule("accept", ("service", n)), st)]
    plain += [e for p in s.get("ports", ()) for e in rich_exprs(rule("accept", ("port", p)), st)]
    rich = []
    for r in sorted(s.get("rules", ()), key=lambda r: (r["prio"], rule_text(r))):
        where = "pre" if r["prio"] < 0 else "post" if r["prio"] > 0 else "allow" if r["act"] == "accept" else "deny"
        (rich if where == "allow" else out[where]).extend(rich_exprs(r, st))
    out["allow"] = (rich + plain if rules_first else plain + rich) + [
        e for p in s.get("protocols", ()) for e in rich_exprs(rule("accept", ("protocol", p)), st)]
    return out


def ruleset(st, others=(), rules_first=False):
    """The nft -j document. others: more objects (other tables), appended."""
    chains, rules, out = [], [], [{"metainfo": {"json_schema_version": 1}},
                                  {"table": {"family": "inet", "name": "firewalld", "handle": 1}}]

    def chain(name, exprs, **base):
        chains.append({"chain": dict({"family": "inet", "table": "firewalld", "name": name,
                                      "handle": len(chains) + 1}, **base)})
        rules.extend((name, e) for e in exprs)

    def body(name, s):
        parts = body_chains(s, st, rules_first)
        chain(name, [[{"jump": {"target": "%s_%s" % (name, x)}}] for x in parts])
        for x, exprs in parts.items():
            chain("%s_%s" % (name, x), exprs)

    ct = {"ct": {"key": "state"}}
    chain("filter_INPUT", [[match(ct, {"set": ["established", "related"]}, "in"), {"accept": None}],
                           [match({"ct": {"key": "status"}}, "dnat", "in"), {"accept": None}],
                           [match({"meta": {"key": "iifname"}}, "lo"), {"accept": None}],
                           [match(ct, "invalid", "in"), {"drop": None}],
                           [{"jump": {"target": "filter_INPUT_dispatch"}}], [REJECT]],
          type="filter", hook="input", prio=10, policy="accept")
    zones = st["zones"]
    to = [([source_match(s, st)], z) for z in sorted(zones) for s in zones[z].get("sources", ())]
    to += [([match({"meta": {"key": "iifname"}}, i)], z) for z in sorted(zones) for i in zones[z].get("ifaces", ())]
    to.append(([], st["default"]))
    chain("filter_INPUT_dispatch", [m + [{"jump": {"target": "filter_IN_%s_to_HOST" % z}}] for m, z in to])
    pol = sorted((p["priority"], n) for n, p in st.get("policies", {}).items() if "HOST" in p["egress"])
    for z in sorted(zones):
        mine = [(prio, n) for prio, n in pol if set(st["policies"][n]["ingress"]) & {"ANY", z}]
        end = {"ACCEPT": [[{"accept": None}]], "DROP": [[{"drop": None}]]}.get(zones[z].get("target", "default"), [[REJECT]])
        chain("filter_IN_%s_to_HOST" % z,
              [[{"jump": {"target": "filter_IN_policy_" + n}}] for prio, n in mine if prio < 0]
              + [[{"jump": {"target": "filter_IN_" + z}}]]
              + [[{"jump": {"target": "filter_IN_policy_" + n}}] for prio, n in mine if prio > 0] + end)
        body("filter_IN_" + z, zones[z])
    for _prio, n in pol:
        body("filter_IN_policy_" + n, st["policies"][n])
        if st["policies"][n].get("target") == "ACCEPT":
            rules.append(("filter_IN_policy_" + n, [{"accept": None}]))
    for n, (kind, entries) in st.get("ipsets", {}).items():
        elem = [{"prefix": {"addr": e.split("/")[0], "len": int(e.split("/")[1])}} if "/" in e else {"range": e.split("-")} if "-" in e
                else e for e in entries]
        out.append({"set": {"family": "inet", "table": "firewalld", "name": n, "handle": 5000,
                            "type": "ether_addr" if kind == "hash:mac" else "ipv6_addr" if entries and ":" in entries[0] else "ipv4_addr",
                            "elem": elem}})
    out += chains
    out += [{"rule": {"family": "inet", "table": "firewalld", "chain": c, "handle": 1000 + i, "expr": e}}
            for i, (c, e) in enumerate(rules)]
    return {"nftables": out + list(others)}


def _sv(sig, v):
    return {"type": sig, "data": v}


def _settings(s, more):
    d = {"target": _sv("s", {"DROP": "DROP", "ACCEPT": "ACCEPT"}.get(s.get("target"), s.get("target", "default"))),
         "ports": _sv("a(ss)", [list(p) for p in s.get("ports", ())]), "services": _sv("as", list(s.get("services", ()))),
         "protocols": _sv("as", list(s.get("protocols", ())))}
    d.update(more)
    return _sv("a{sv}", [d])


def fwstate(st, every=False):
    """What firewalld answers over D-Bus, running and saved alike: of its
    services those a zone, a policy or one of their rules names, as the live
    collector asks for no others (test_fwkeep.py compares the two). every:
    all of them, as firewalld has them."""
    zones, policies = {}, {}
    for z, s in st["zones"].items():
        zones[z] = _settings(s, {"interfaces": _sv("as", list(s.get("ifaces", ()))), "sources": _sv("as", list(s.get("sources", ()))),
                                 "rules_str": _sv("as", [rule_text(r) for r in s.get("rules", ())])})
    for p, s in st.get("policies", {}).items():
        policies[p] = _settings(dict(s, target=s.get("target", "CONTINUE")), {
            "priority": _sv("i", s["priority"]), "ingress_zones": _sv("as", list(s["ingress"])),
            "egress_zones": _sv("as", list(s["egress"])), "rich_rules": _sv("as", [rule_text(r) for r in s.get("rules", ())])})
    parts = list(st["zones"].values()) + list(st.get("policies", {}).values())
    used = set(n for s in parts for n in s.get("services", ())) | set(
        r["el"][1] for s in parts for r in s.get("rules", ()) if r["el"] and r["el"][0] == "service")
    services = {n: _sv("a{sv}", [{"ports": _sv("a(ss)", [list(p) for p in ports])}])
                for n, ports in st.get("services", {}).items() if every or n in used}
    ipsets = {n: _sv("(ssssa{ss}as)", [["", "", "", kind, {"family": "inet6" if e and ":" in e[0] else "inet"}, list(e)]])
              for n, (kind, e) in st.get("ipsets", {}).items()}
    active = {z: {"interfaces": list(s.get("ifaces", ())), "sources": list(s.get("sources", ()))}
              for z, s in st["zones"].items() if s.get("ifaces") or s.get("sources") or z == st["default"]}
    none = _sv("a(sss)", [[]])
    return {"format": 1,
            "runtime": {"properties": _sv("a{sv}", [{"state": _sv("s", "RUNNING"), "version": _sv("s", "2.5.2")}]),
                        "default_zone": _sv("s", [st["default"]]), "log_denied": _sv("s", ["off"]),
                        "active_zones": _sv("a{sa{sas}}", [active]), "zones": zones, "policies": policies,
                        "services": services,
                        "ipsets": {n: {"settings": x, "entries": _sv("as", [x["data"][0][5]])} for n, x in ipsets.items()},
                        "direct": {"rules": none, "passthroughs": none, "chains": none}},
            "permanent": {"properties": _sv("a{sv}", [{"FirewallBackend": _sv("s", "nftables"),
                                                       "DefaultZone": _sv("s", st["default"]), "LogDenied": _sv("s", "off")}]),
                          "zones": zones, "policies": policies, "services": services, "ipsets": ipsets,
                          "direct": _sv("(asasas)", [[[], [], []]])}}


# --- the bsc-block policy, as checks/network.sh writes it ---------------------

def blocked(st, port, proto, keep):
    """The settings with bsc-block: the accept copies (RULE dicts) and the
    reject of the port."""
    out = dict(st, policies=dict(st.get("policies", {})))
    out["policies"]["bsc-block"] = {
        "priority": -32768, "ingress": ["ANY"], "egress": ["HOST"], "target": "CONTINUE",
        "rules": list(keep) + [rule("reject", ("port", (str(port), proto)), prio=-1 if keep else 0)]}
    return out
