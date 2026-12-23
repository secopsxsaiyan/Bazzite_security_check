#!/usr/bin/python3 -I
"""Dump a running firewalld's state to JSON (firewall harness, CI only).

    dumpstate.py OUTFILE

Asks firewalld over D-Bus with `busctl --system --json=short`, the way the
tool will (plan section 1.2), for the runtime and the permanent ("config")
view: default zone, LogDenied, active zones, every zone, policy, ipset
(with runtime entries), the services those zones and policies refer to
(with their includes), and the direct rules. Also records
`firewall-cmd --list-all` text for the default and active zones and every
policy, used later only as an oracle for key order (phase 3).

DBUS_SYSTEM_BUS_ADDRESS selects the harness's private bus. A call that
fails is recorded as {"error": ...}; the dump never stops early.
"""

import json
import re
import subprocess
import sys

BUS = "org.fedoraproject.FirewallD1"
ROOT = "/org/fedoraproject/FirewallD1"
CONF = ROOT + "/config"
IF = "org.fedoraproject.FirewallD1"


def run(argv, timeout=15):
    try:
        cp = subprocess.run(argv, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, "%s: %s" % (type(e).__name__, e)
    if cp.returncode != 0:
        return None, "exit %d: %s" % (cp.returncode, cp.stderr.decode("utf-8", "replace").strip()[:500])
    return cp.stdout.decode("utf-8", "replace"), None


def busctl(*args):
    out, err = run(["busctl", "--system", "--json=short"] + list(args))
    if err is not None:
        return {"error": err}
    try:
        return json.loads(out)
    except ValueError as e:
        return {"error": "bad json: %s" % e, "raw": out[:2000]}


def call(path, iface, method, sig=None, *params):
    argv = ["call", BUS, path, iface, method]
    if sig:
        argv += [sig] + [str(p) for p in params]
    return busctl(*argv)


def data(answer):
    """The first returned value of a busctl answer, or None."""
    if isinstance(answer, dict) and isinstance(answer.get("data"), list) and answer["data"]:
        return answer["data"][0]
    return None


def names(answer):
    d = data(answer)
    return [n for n in d if isinstance(n, str)] if isinstance(d, list) else []


def referenced_services(settings_answers):
    """Service names that zone/policy settings (a{sv} answers) refer to, in
    their list or in a rich rule (firewalld writes service name="X")."""
    found = set()
    for ans in settings_answers:
        d = data(ans)
        if isinstance(d, dict):
            svc = d.get("services")
            if isinstance(svc, dict) and isinstance(svc.get("data"), list):
                found.update(n for n in svc["data"] if isinstance(n, str))
            for key in ("rules_str", "rich_rules"):
                rich = d.get(key)
                if isinstance(rich, dict) and isinstance(rich.get("data"), list):
                    found.update(n for r in rich["data"] if isinstance(r, str) for n in re.findall(r' service name="([^"]+)"', r))
    return found


def includes_of(answer):
    d = data(answer)
    if isinstance(d, dict):
        inc = d.get("includes")
        if isinstance(inc, dict) and isinstance(inc.get("data"), list):
            return [n for n in inc["data"] if isinstance(n, str)]
    return []


def fetch_services(todo, get):
    """get(name) for every referenced service and, recursively, its includes.
    Only referenced services are kept, so the fixtures stay small."""
    out, todo = {}, sorted(todo)
    while todo and len(out) < 500:
        n = todo.pop()
        if n in out:
            continue
        out[n] = get(n)
        todo.extend(i for i in includes_of(out[n]) if i not in out)
    return out


def text(argv):
    out, err = run(argv)
    return {"error": err} if err is not None else out


def runtime():
    r = {
        "properties": call(ROOT, "org.freedesktop.DBus.Properties", "GetAll", "s", IF),
        "default_zone": call(ROOT, IF, "getDefaultZone"),
        "log_denied": call(ROOT, IF, "getLogDenied"),
        "active_zones": call(ROOT, IF + ".zone", "getActiveZones"),
        "active_policies": call(ROOT, IF + ".policy", "getActivePolicies"),
        "zones": {}, "policies": {}, "ipsets": {}, "services": {},
        "direct": {
            "rules": call(ROOT, IF + ".direct", "getAllRules"),
            "passthroughs": call(ROOT, IF + ".direct", "getAllPassthroughs"),
            "chains": call(ROOT, IF + ".direct", "getAllChains"),
        },
    }
    zl = call(ROOT, IF + ".zone", "getZones")
    r["zone_names"] = zl
    for z in names(zl):
        r["zones"][z] = call(ROOT, IF + ".zone", "getZoneSettings2", "s", z)
    pl = call(ROOT, IF + ".policy", "getPolicies")
    r["policy_names"] = pl
    for p in names(pl):
        r["policies"][p] = call(ROOT, IF + ".policy", "getPolicySettings", "s", p)
    il = call(ROOT, IF + ".ipset", "getIPSets")
    r["ipset_names"] = il
    for i in names(il):
        r["ipsets"][i] = {
            "settings": call(ROOT, IF + ".ipset", "getIPSetSettings", "s", i),
            "entries": call(ROOT, IF + ".ipset", "getEntries", "s", i),
        }
    r["service_names"] = call(ROOT, IF, "listServices")
    r["services"] = fetch_services(
        referenced_services(list(r["zones"].values()) + list(r["policies"].values())),
        lambda n: call(ROOT, IF, "getServiceSettings2", "s", n))
    return r


def permanent():
    p = {
        "properties": call(CONF, "org.freedesktop.DBus.Properties", "GetAll", "s", IF + ".config"),
        "direct": call(CONF, IF + ".config.direct", "getSettings"),
        "zones": {}, "policies": {}, "ipsets": {}, "services": {},
    }
    def one(getter, sub, settings, n):
        obj = data(call(CONF, IF + ".config", getter, "s", n))
        if not isinstance(obj, str) or not obj.startswith(CONF + "/"):
            return {"error": "no object path"}
        return call(obj, IF + ".config." + sub, settings)

    for kind, lister, getter, sub, settings in (
            ("zones", "getZoneNames", "getZoneByName", "zone", "getSettings2"),
            ("policies", "getPolicyNames", "getPolicyByName", "policy", "getSettings"),
            ("ipsets", "getIPSetNames", "getIPSetByName", "ipset", "getSettings")):
        nl = call(CONF, IF + ".config", lister)
        p[kind + "_names"] = nl
        for n in names(nl):
            p[kind][n] = one(getter, sub, settings, n)
    p["service_names"] = call(CONF, IF + ".config", "getServiceNames")
    p["services"] = fetch_services(
        referenced_services(list(p["zones"].values()) + list(p["policies"].values())),
        lambda n: one("getServiceByName", "service", "getSettings2", n))
    return p


def oracle(rt):
    zones = set()
    dz = data(rt.get("default_zone"))
    if isinstance(dz, str):
        zones.add(dz)
    az = data(rt.get("active_zones"))
    if isinstance(az, dict):
        zones.update(k for k in az if isinstance(k, str))
    o = {"zones": {}, "policies": text(["firewall-cmd", "--list-all-policies"]),
         "permanent_zones": {}}
    for z in sorted(zones):
        o["zones"][z] = text(["firewall-cmd", "--zone=" + z, "--list-all"])
        o["permanent_zones"][z] = text(["firewall-cmd", "--permanent", "--zone=" + z, "--list-all"])
    return o


def main(argv):
    if len(argv) != 2:
        print("usage: dumpstate.py OUTFILE", file=sys.stderr)
        return 2
    rt = runtime()
    doc = {
        "format": 1,
        "version": text(["firewall-cmd", "--version"]),
        "state": text(["firewall-cmd", "--state"]),
        "runtime": rt,
        "permanent": permanent(),
        "list_all_oracle": oracle(rt),
    }
    with open(argv[1], "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
