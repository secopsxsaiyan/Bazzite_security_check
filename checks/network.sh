# shellcheck shell=bash
# Network exposure: the firewall zone of each real network connection, the
# services that listen on the network, and the SSH server.

readonly AUDIT_ZONE="bazzite-desktop"
# Where firewalld keeps the zones of its saved configuration (a test sets
# another folder).
_FW_ZONES_DIR="/etc/firewalld/zones"
# A firewalld service name as the checks read one: letters, digits and
# "_ . + -" (firewalld's own names include some with "+").
_FW_SVC_RE='^[A-Za-z0-9_.+-]+$'

# ====================== INTERFACES ======================
# _virtual_iface NAME — bridges and links that belong to containers, VMs or
# Waydroid; their zones are managed by those tools.
_virtual_iface() {
    case "$1" in
        lo|docker*|br-*|veth*|virbr*|vnet*|podman*|cni*|flannel*|waydroid*|incusbr*|lxcbr*|lxdbr*|tap*|vmnet*|vboxnet*) return 0 ;;
    esac
    return 1
}

# _vpn_iface NAME — overlay networks (Tailscale, WireGuard, ZeroTier, OpenVPN).
_vpn_iface() {
    case "$1" in tailscale*|wg*|tun*|zt*|ts*) return 0 ;; esac
    return 1
}

# _lan_ifaces — interfaces with a global address that face a real network.
_lan_ifaces() {
    local ifc
    while read -r ifc; do
        [[ -n "$ifc" ]] || continue
        _virtual_iface "$ifc" && continue
        _vpn_iface "$ifc" && continue
        printf '%s\n' "$ifc"
    done < <(ip -o addr show scope global 2>/dev/null | awk '{print $2}' | sed 's/@.*//' | sort -u || true)
    return 0
}

# ====================== FIREWALLD ======================
_fw_running() { _have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; }

_fw_default_zone() { firewall-cmd --get-default-zone 2>/dev/null || true; }

# _fw_zone_of IFACE — the zone filtering IFACE (the default zone when the
# interface is not bound to one).
_fw_zone_of() {
    local z
    z=$(firewall-cmd --get-zone-of-interface="$1" 2>/dev/null) || z=""
    [[ -n "$z" ]] || z=$(_fw_default_zone)
    printf '%s' "$z"
}

declare -gA _FW_ZONE_ALL=()
# _fw_zone_read ZONE — ZONE's "firewall-cmd --list-all" into _FW_ZONE_ALL,
# once. Status 1, with nothing cached, when firewall-cmd fails: a failed
# read is not kept as an empty zone (that would read as "opens nothing");
# the next call asks again.
_fw_zone_read() {
    local zall
    [[ -z "${_FW_ZONE_ALL[$1]+x}" ]] || return 0
    zall=$(firewall-cmd --zone="$1" --list-all 2>/dev/null) || return 1
    _FW_ZONE_ALL["$1"]="$zall"
}

# _fw_zone_field ZONE FIELD — one field of "firewall-cmd --list-all", from
# _FW_ZONE_ALL (read first when it is not there). Status 1, printing
# nothing, when the zone cannot be read.
_fw_zone_field() {
    _fw_zone_read "$1" || return 1
    awk -v f="$2" '{ line = $0; sub(/^[ \t]+/, "", line) } index(line, f ":") == 1 { sub(/^[^:]*:[ \t]*/, "", line); print line; exit }' <<< "${_FW_ZONE_ALL[$1]}" || true
}

# _fw_zone_load ZONE — read ZONE once into the caches (its --list-all and
# the ports it opens). Call it directly, not in $(...): a subshell's cache
# is lost when it ends. Status 1, with nothing cached, when firewall-cmd
# fails (see _fw_zone_read).
_fw_zone_load() {
    _fw_zone_read "$1" || return 1
    _fw_zone_open "$1" > /dev/null
}

# _fw_perm_verdict ZONE PORT PROTO [ENTRY] [RULES] [ADDRESSES] —
# _fw_port_verdict_at (the port listened on at ADDRESSES) as
# ZONE's saved (permanent) settings have it, without the port ENTRY when one
# is given, with the rich rules RULES (one per line) added when given (the
# ones the fix adds there): what the next reload brings back. "unread" when
# they cannot be read. Run it in $(...): it fills the caches of that
# subshell only.
# ENTRY may be several, space-separated (every entry the fix removes in the
# zone). Only the zone's own settings are the saved ones: the ports of its
# services come from the service definitions as firewalld runs them now
# (_fw_service_ports asks without --permanent), so a service whose saved
# definition was changed since the last reload is read as it runs.
_fw_perm_verdict() {
    local pall
    if ! pall=$(firewall-cmd --permanent --zone="$1" --list-all 2>/dev/null) || [[ -z "$pall" ]]; then
        echo unread; return 0
    fi
    if [[ -n "${4:-}" ]]; then
        pall=$(awk -v e="$4" 'BEGIN { m = split(e, x, /[ \t]+/); for (i = 1; i <= m; i++) if (x[i] != "") skip[x[i]] = 1 }
            { line = $0; sub(/^[ \t]+/, "", line) }
            index(line, "ports:") == 1 { n = split(line, w, /[ \t]+/); out = ""
                for (i = 1; i <= n; i++) if (!(w[i] in skip) && w[i] != "") out = out (out == "" ? "" : " ") w[i]
                print "  " out; next }
            { print }' <<< "$pall")
    fi
    [[ -n "${5:-}" ]] && pall=$(_fw_with_rules "$pall" "$5")
    _FW_ZONE_ALL["$1"]="$pall"; unset "_FW_ZONE_OPEN[$1]"
    _fw_port_verdict_at "$1" "$2" "$3" "${6:-}"
}

# _fw_with_rules TEXT RULES — a zone's "--list-all" TEXT with the rich
# rules RULES (one per line) added to its rich rules (a "rich rules:" line
# is added when it has none). The rules are passed through the environment:
# awk -v would read a backslash in them as an escape.
_fw_with_rules() {
    FW_ADD_RULES="$2" awk '
        function add(  n, i, r) { n = split(ENVIRON["FW_ADD_RULES"], r, "\n"); for (i = 1; i <= n; i++) if (r[i] != "") print "\t" r[i]; done = 1 }
        { print; line = $0; sub(/^[ \t]+/, "", line) }
        !done && index(line, "rich rules:") == 1 { add() }
        END { if (!done) { print "  rich rules: "; add() } }' <<< "$1"
}

declare -gA _FW_SVC_PORTS=()
# _fw_service_ports SERVICE — "port/proto" (or "a-b/proto") entries of a service.
_fw_service_ports() {
    if [[ -z "${_FW_SVC_PORTS[$1]+x}" ]]; then
        _FW_SVC_PORTS["$1"]=$(firewall-cmd --info-service="$1" 2>/dev/null \
            | awk '{ line = $0; sub(/^[ \t]+/, "", line) } index(line, "ports:") == 1 { sub(/^ports:[ \t]*/, "", line); print line; exit }' || true)
    fi
    printf '%s' "${_FW_SVC_PORTS[$1]}"
}

declare -gA _FW_ZONE_OPEN=()
# _fw_zone_open ZONE — every port entry the zone opens (own ports, those of
# its services, and every port of a protocol it allows as a whole),
# space-separated; "ALL" when its target accepts everything.
# Status 1, printing and caching nothing, when the zone cannot be read: an
# empty result is kept only for a zone that was read.
_fw_zone_open() {
    local z="$1" target svc p out=""
    if [[ -z "${_FW_ZONE_OPEN[$z]+x}" ]]; then
        _fw_zone_read "$z" || return 1
        target=$(_fw_zone_field "$z" target)
        if [[ "$target" == "ACCEPT" ]]; then
            out="ALL"
        else
            out="$(_fw_zone_field "$z" ports)"
            for svc in $(_fw_zone_field "$z" services); do
                out+=" $(_fw_service_ports "$svc")"
            done
            # "protocols: tcp" lets in every TCP port.
            for p in $(_fw_zone_field "$z" protocols); do
                [[ "$p" =~ ^(tcp|udp|sctp|dccp)$ ]] && out+=" 1-65535/${p}"
            done
        fi
        _FW_ZONE_OPEN["$z"]="$out"
    fi
    printf '%s' "${_FW_ZONE_OPEN[$z]}"
}

# _ports_cover OPEN PORT PROTO — true when PORT/PROTO falls in OPEN.
_ports_cover() {
    local open="$1" port="$2" proto="$3" e range p lo hi
    [[ "$open" == "ALL" ]] && return 0
    for e in $open; do
        range="${e%/*}"; p="${e##*/}"
        [[ "$p" == "$proto" ]] || continue
        lo="${range%-*}"; hi="${range#*-}"
        [[ "$lo" =~ ^[0-9]+$ && "$hi" =~ ^[0-9]+$ ]] || continue
        (( port >= lo && port <= hi )) && return 0
    done
    return 1
}

# _wide_ranges OPEN — port ranges of 1000 or more ports in OPEN.
_wide_ranges() {
    local e range lo hi
    for e in $1; do
        range="${e%/*}"
        [[ "$range" == *-* ]] || continue
        lo="${range%-*}"; hi="${range#*-}"
        [[ "$lo" =~ ^[0-9]+$ && "$hi" =~ ^[0-9]+$ ]] || continue
        (( hi - lo + 1 >= 1000 )) && printf '%s ' "$e"
    done
    return 0
}

check_firewall() {
    if ! _have firewall-cmd; then
        if _have nft && grep -qE 'hook input .*policy drop' < <(nft list ruleset 2>/dev/null); then
            check_note "firewalld is not installed, but an nftables input policy drops traffic"
            return 0
        fi
        finding high "No firewall is installed" \
"firewalld (Bazzite's firewall) is missing and no other firewall rules were found." \
"rpm-ostree install firewalld && systemctl reboot"
        finding_change "no firewall" "firewalld installed and running (manual, needs a reboot)"
        return 0
    fi
    if ! _fw_running; then
        if _have nft && grep -qE 'hook input .*policy drop' < <(nft list ruleset 2>/dev/null); then
            check_note "firewalld is stopped, but an nftables input policy drops traffic"
            return 0
        fi
        finding high "The firewall is turned off" \
"firewalld is not running, so every service that listens on the network - dev
servers, databases, game servers, file shares - can be reached by anyone on the
same network (other people's devices on public Wi-Fi, a compromised smart TV at
home, ...)." \
"sudo systemctl enable --now firewalld" \
            fix_enable_unit firewalld.service "$(_unit_state firewalld.service)"
        local cfg_zone
        cfg_zone=$(awk -F= '$1 == "DefaultZone" {gsub(/[ \t]/, "", $2); print $2}' "$(_r /etc/firewalld/firewalld.conf)" 2>/dev/null | tail -n1 || true)
        finding_change "firewalld stopped ($(_unit_state firewalld.service))" \
            "firewalld running and enabled, default zone ${cfg_zone:-as configured}" \
            "blocks unlisted services|From now on, incoming connections the zone${cfg_zone:+ '${cfg_zone}'} does not allow are blocked."
        return 0
    fi

    local def ifc z prob
    local -A seen=() used=()
    local -a bad_zones=() bad_ifaces=() bad_src=() desc=() few_src=() few_desc=() zsrc_list=() few_cand=()
    local -A few_cdesc=() unread=()
    # Zones of a connection, or the default zone, that could not be read:
    # what they let in is not known, so each is a problem of its own.
    local -a unread_chk=()
    local -A unread_said=()
    def=$(_fw_default_zone)
    check_note "firewalld is running; default zone: ${def}"
    # Zones bound to sources come first for devices with those addresses.
    _fw_src_load
    # A zone that cannot be read is not modelled at all: not reported as
    # tight (nothing is known about it), only said, once.
    for z in "${_FW_SRC_UNREAD[@]}"; do
        unread["$z"]=1
        check_note "zone ${z//[^[:graph:]]/?} could not be read (the addresses bound to it are not known)"
    done
    local srcs srcnote=""
    srcs=$(_fw_all_sources)
    local zs
    while IFS= read -r z; do
        [[ -n "$z" ]] || continue
        zs=$(_zone_shown "$z")
        check_note "zone ${z//[^[:graph:]]/?}: devices from ${_FW_SRC[$z]// /, } get it, before the zone of the connection"
        # A wide zone bound to addresses lets those devices in as much as
        # one on a connection: it counts the same way. Bound only to single
        # addresses, MAC addresses or ipsets (a NAS, a phone) it is an
        # allowance someone made on purpose: a finding of its own, low, by
        # hand. A network, even a /24, is every device on a home LAN.
        if ! _fw_zone_load "$z"; then
            [[ -n "${unread[$z]:-}" ]] || check_note "zone ${z//[^[:graph:]]/?} could not be read"
            unread["$z"]=1
            continue
        fi
        read -ra zsrc_list <<< "${_FW_SRC[$z]}"
        if ! prob=$(_fw_zone_problem "$z"); then
            srcnote+="${srcnote:+ }Devices from ${_FW_SRC[$z]// /, } get the zone ${zs} instead (it is bound to those addresses)."
        elif _few_sources "${zsrc_list[@]}"; then
            # A finding of its own only when no connection has the zone and
            # it is not the unused default zone (decided below).
            few_cand+=("$z")
            few_cdesc["$z"]="zone ${zs} (for devices from ${_FW_SRC[$z]// /, }) ${prob}"
        else
            bad_src+=("$z")
            seen["$z"]=1
            bad_zones+=("$z")
            desc+=("zone ${zs} (for devices from ${_FW_SRC[$z]// /, }) ${prob}")
        fi
    done < <(printf '%s\n' "${!_FW_SRC[@]}" | sort)
    while IFS= read -r ifc; do
        [[ -n "$ifc" ]] || continue
        z=$(_fw_zone_of "$ifc")
        [[ -n "$z" ]] || continue
        check_note "${ifc}: zone ${z}"
        used["$z"]=1
        if ! _fw_zone_load "$z"; then
            [[ -n "${unread[$z]:-}" ]] || check_note "zone ${z//[^[:graph:]]/?} could not be read"
            unread["$z"]=1
            [[ -n "${unread_said[$z]:-}" ]] || { unread_said["$z"]=1; unread_chk+=("$z"); }
            continue
        fi
        if prob=$(_fw_zone_problem "$z"); then
            bad_ifaces+=("$ifc")
            if [[ -z "${seen[$z]:-}" ]]; then
                seen["$z"]=1
                bad_zones+=("$z")
                desc+=("zone $(_zone_shown "$z") ${prob}")
            fi
        fi
    done < <(_lan_ifaces)
    # New connections (the next Wi-Fi you join) get the default zone, even
    # when no connection uses it right now - for example on an offline laptop.
    local unused_default=0
    if [[ -n "$def" ]] && ! _fw_zone_load "$def"; then
        [[ -n "${unread[$def]:-}" ]] || check_note "zone ${def//[^[:graph:]]/?} could not be read"
        unread["$def"]=1
        [[ -n "${unread_said[$def]:-}" ]] || { unread_said["$def"]=1; unread_chk+=("$def"); }
    fi
    if [[ -n "$def" && -z "${used[$def]:-}" && -z "${unread[$def]:-}" ]] && prob=$(_fw_zone_problem "$def"); then
        unused_default=1
        if [[ -z "${seen[$def]:-}" ]]; then
            seen["$def"]=1
            bad_zones+=("$def")
            desc+=("the default zone $(_zone_shown "$def"), which new connections get, ${prob}")
        fi
    fi
    # A wide zone bound to a few addresses that a connection also has, or
    # that is the default zone: the wide finding has it (and its fix moves
    # those addresses with it), so it is not said again as "a few devices".
    for z in "${few_cand[@]}"; do
        if [[ -n "${seen[$z]:-}" ]]; then
            srcnote+="${srcnote:+ }Devices from ${_FW_SRC[$z]// /, } get the zone $(_zone_shown "$z") too (it is also bound to those addresses)."
        else
            few_src+=("$z")
            few_desc+=("${few_cdesc[$z]}")
        fi
    done

    [[ ${#bad_zones[@]} -gt 0 ]] && _fw_wide_finding
    [[ ${#few_src[@]} -gt 0 ]] && _fw_few_finding
    local zn
    for z in "${unread_chk[@]}"; do
        zn="${z//[^[:graph:]]/?}"
        finding low "Could not check firewall zone ${zn}" \
"firewalld did not answer for the zone ${zn}$([[ "$z" == "$def" ]] && printf ' (the default zone)'), so what it lets in
from other devices is not known: it may open every port. The other checks
count a port behind it as reachable." \
"firewall-cmd --zone=$(_q "$z") --list-all"
        finding_change "zone ${zn} not read" "zone checked by hand (manual)"
        finding_keep_key "zone '${z}' not read"
    done
    return 0
}

# _fw_src_by_hand "LEFT" ZONE... — manual steps that move the sources of
# each ZONE to the zone fix_firewall_zone builds: first those the fix moves
# itself, then those it leaves (see _fw_src_movable, and the zones in the
# space-separated LEFT, which it leaves whole), each said as such.
_fw_src_by_hand() {
    local z fsrc moved="" left="" names="" zleft=" $1 "
    shift
    for z in "$@"; do
        for fsrc in ${_FW_SRC[$z]:-}; do
            if [[ "$z" =~ ^[A-Za-z0-9_-]+$ && "$zleft" != *" ${z} "* ]] && _fw_src_movable "$z" "$fsrc"; then
                moved+=$'\n'"firewall-cmd --permanent --zone=${z} --remove-source=$(_q "$fsrc")"
                moved+=$'\n'"firewall-cmd --permanent --zone=${AUDIT_ZONE} --add-source=$(_q "$fsrc")"
            else
                # A zone name with other characters (a space): the fix
                # leaves it; the step names it quoted.
                names+="${names:+, }${fsrc} (zone $(_zone_shown "$z"))"
                left+=$'\n'"firewall-cmd --permanent --zone=$(_q "$z") --remove-source=$(_q "$fsrc")"
                left+=$'\n'"firewall-cmd --permanent --zone=${AUDIT_ZONE} --add-source=$(_q "$fsrc")"
            fi
        done
    done
    [[ -n "$moved" ]] && printf '\n%s%s' "Move the addresses bound to a wide zone to it (then firewall-cmd --reload):" "$moved"
    [[ -n "$left" ]] && printf '\n%s%s' "The firewall fix leaves ${names} (the zone 'trusted', zones with other characters in the name or with reject or drop rules it cannot copy, ipsets and MAC addresses stay as they are). To move them by hand (then firewall-cmd --reload):" "$left"
    return 0
}

# _fw_wide_finding — check_firewall's finding for wide zones (its locals).
_fw_wide_finding() {
    local sev where z ifc
    if [[ ${#bad_ifaces[@]} -eq 0 && ${#bad_src[@]} -eq 0 ]]; then
        # Only the default zone, which no connection uses right now.
        sev=$(_ctx medium low)
        [[ "${desc[*]}" == *"accepts all incoming"* ]] && sev=$(_ctx high medium)
        where="no connection uses it right now, but the next network you join will"
    else
        if [[ "${desc[*]}" == *"accepts all incoming"* ]]; then sev="high"; else sev=$(_ctx high medium); fi
        where=""
        [[ ${#bad_ifaces[@]} -gt 0 ]] && where="on: ${bad_ifaces[*]}"
        for z in "${bad_src[@]}"; do
            where+="${where:+; }for devices from ${_FW_SRC[$z]// /, } (zone $(_zone_shown "$z"))"
        done
        [[ $unused_default -eq 1 ]] && where+="; the default zone applies to networks you join later"
        # Every device on those networks gets a zone bound to its address:
        # this zone is left to addresses behind a router (and new networks).
        # Not when a zone bound to addresses is the wide one itself.
        if [[ -n "$srcs" && ${#bad_src[@]} -eq 0 ]]; then
            local others=0
            for ifc in "${bad_ifaces[@]}"; do [[ "$(_others_local "$ifc" 1 1 "$srcs")" == 1 ]] && others=1; done
            if (( ! others )); then
                sev=$(_ctx medium low)
                where+="; no device on their own network gets it (every IPv4 network there is in ${srcs// /, }, and there is no IPv6 address), only addresses behind a router"
            fi
        fi
    fi
    # Addresses bound to a wide zone move to the new zone too. The fix is
    # offered when it changes something: a connection's zone, the default
    # zone, or addresses it moves (not when the only wide zones are ones it
    # leaves, such as 'trusted').
    # A zone whose name has other characters than letters, digits, "_" and
    # "-" is left out of the fix (as when closing ports): manual steps, said
    # in the finding. The fix gets the rest as one space-separated string.
    # A zone with a reject or drop rule that the fix cannot copy to the new
    # zone safely (_fw_rule_clean: a log prefix with a space, ...) is left
    # out too: the new zone would let in what that rule blocks. So is one
    # with a rule that shuts everyone out of every port (_fw_deny_catchall):
    # copied, it would block what the person ticks as well.
    local srcman fw_fixable=0 fsrc oddnote="" denynote="" iz
    local -a fixfn=() fzones=() fifaces=() oddw=() denyw=() denyz=()
    local -A fzset=()
    for z in "${bad_zones[@]}"; do
        if [[ ! "$z" =~ ^[A-Za-z0-9_-]+$ ]]; then oddw+=("$(_zone_shown "$z")"); continue; fi
        _fw_deny_rules "$z"
        if [[ ${#_FW_DENY_BAD[@]} -gt 0 || ${#_FW_DENY_ALL[@]} -gt 0 ]]; then denyw+=("$(_zone_shown "$z")"); denyz+=("$z"); continue; fi
        fzones+=("$z"); fzset["$z"]=1
    done
    for ifc in "${bad_ifaces[@]}"; do
        iz=$(_fw_zone_of "$ifc")
        [[ -n "$iz" && -n "${fzset[$iz]:-}" ]] && fifaces+=("$ifc")
    done
    [[ ${#oddw[@]} -gt 0 ]] && oddnote="The fix leaves zone(s) $(_join ', ' "${oddw[@]}") alone: the name has characters it does not pass to firewall-cmd. Change those by hand (manual steps)."
    [[ ${#denyw[@]} -gt 0 ]] && denynote="The fix leaves zone(s) $(_join ', ' "${denyw[@]}") alone: they have reject or drop rules it cannot copy to the new zone safely (such as a log prefix with spaces, or a rule that shuts everyone out of every port, which would block what you tick too). Change those by hand (manual steps)."
    srcman=$(_fw_src_by_hand "${denyz[*]}" "${bad_src[@]}")
    [[ ${#fifaces[@]} -gt 0 ]] && fw_fixable=1
    [[ $unused_default -eq 1 && -n "${fzset[$def]:-}" ]] && fw_fixable=1
    for z in "${bad_src[@]}"; do
        # Not those of a zone the fix leaves (its name has other characters,
        # or it has rules the fix cannot copy).
        [[ -n "${fzset[$z]:-}" ]] || continue
        for fsrc in ${_FW_SRC[$z]}; do _fw_src_movable "$z" "$fsrc" && fw_fixable=1; done
    done
    (( fw_fixable )) && fixfn=(fix_firewall_zone "$def" "${fzones[*]}" "${fifaces[@]}")
    finding "$sev" "The firewall lets in far more than this PC needs" \
"$(_join '; ' "${desc[@]}") (${where}).${srcnote:+
${srcnote}}${oddnote:+
${oddnote}}${denynote:+
${denynote}}
Fedora's desktop zone opens every port above 1024 for convenience. That means
any dev server, database, game server or tool that listens on the network is
reachable by every other device on the same network - including public Wi-Fi.
A zone that opens only what you use (Steam, KDE Connect, Sunshine, ...) keeps
everything working without that exposure." \
"Create a zone with only the services you use and make it the default:
firewall-cmd --permanent --new-zone=${AUDIT_ZONE}
firewall-cmd --permanent --zone=${AUDIT_ZONE} --add-service=mdns  (and others you need)
firewall-cmd --reload && firewall-cmd --set-default-zone=${AUDIT_ZONE}${srcman}
Or use the Firewall settings app (firewall-config)." \
        "${fixfn[@]}"
    if (( ! fw_fixable )); then
        finding_change "$(_join '; ' "${desc[@]}")" "those addresses in a zone that opens only what you choose (manual)"
    else
        finding_change "$(_join '; ' "${desc[@]}")" "zone '${AUDIT_ZONE}' that allows only what you tick" \
            "blocks the rest|Anything you leave unticked can no longer be reached from other devices. This PC can still connect out, and games and browsing are not affected."
        finding_affects \
            "remote_play?|The fix lists it and keeps it reachable from other devices if you tick it there." \
            "sunshine?|The fix lists it and keeps it reachable from other devices if you tick it there." \
            "kdeconnect?|The fix lists it and keeps it reachable from other devices if you tick it there." \
            "ssh?|The fix lists it and keeps it reachable from other devices if you tick it there." \
            "sharing?|The fix lists it and keeps it reachable from other devices if you tick it there." \
            "media?|The fix lists the media servers set up here and keeps them reachable from other devices if you tick them there." \
            "discovery?|The fix lists mDNS (ticked); leave it ticked to keep finding printers and other devices." \
            "game_server?|Ports you opened yourself stay ticked in the fix's list; anything you untick can no longer be reached by other players."
    fi
    # Each zone with what it opens and the connections that use it: another
    # range, service or connection counts again.
    local -a zkeys=("${desc[@]}")
    for z in "${bad_zones[@]}"; do zkeys+=("zone '${z}' services: $(_fw_zone_field "$z" services)"); done
    for ifc in "${bad_ifaces[@]}"; do zkeys+=("connection ${ifc}"); done
    for z in "${bad_src[@]}"; do zkeys+=("zone '${z}' sources: ${_FW_SRC[$z]}"); done
    finding_keep_key "${zkeys[@]}"
    return 0
}

# _fw_few_finding — check_firewall's finding for wide zones bound only to
# single addresses, MAC addresses or ipsets (_few_sources; its locals):
# someone let those devices in on purpose, so it is low, and only said how
# to change by hand.
_fw_few_finding() {
    local z fsrc
    local -a fkeys=("${few_desc[@]}")
    finding low "A few devices get a wide firewall zone" \
"$(_join '; ' "${few_desc[@]}"). Only devices with these addresses get it (it is
bound to them), most likely on purpose - a NAS, a phone, another PC of yours. If
one of them is taken over or its address is given to another device, that
device can reach every service this PC opens to it. The firewall fix leaves
these zones as they are." \
"If these devices should reach only what you choose, move their addresses to a
zone that opens only that - the zone ${AUDIT_ZONE} the firewall fix makes, or a
new one with the services they need:
firewall-cmd --permanent --new-zone=${AUDIT_ZONE}  (when it does not exist yet)$(
for z in "${few_src[@]}"; do for fsrc in ${_FW_SRC[$z]}; do printf '\nfirewall-cmd --permanent --zone=%s --remove-source=%s\nfirewall-cmd --permanent --zone=%s --add-source=%s' "$(_q "$z")" "$fsrc" "$AUDIT_ZONE" "$fsrc"; done; done)
firewall-cmd --reload"
    finding_change "$(_join '; ' "${few_desc[@]}")" "their addresses in a zone that opens only what they need (manual)"
    for z in "${few_src[@]}"; do fkeys+=("zone '${z}' sources: ${_FW_SRC[$z]}"); done
    finding_keep_key "${fkeys[@]}"
    return 0
}

# _fw_zone_problem ZONE — print why ZONE lets in too much (status 1 if it
# does not, or cannot be read). A rich rule that accepts everyone (see
# _fw_who_everyone) on every port, or on a wide range of ports (its own, a
# service's, or a whole protocol), counts as the zone's own ports and
# target would, when it really lets everyone in (_fw_port_verdict on the
# low port of the range: an earlier reject or drop may close it). A wide
# range that a reject or drop rule for everyone closes first
# (_fw_range_denied) does not count: firewalld checks those rules before
# the zone's ports and services.
_fw_zone_problem() {
    local target wide e wkeep="" r rwide="" all=0 p pr c
    local -a cands=()
    target=$(_fw_zone_field "$1" target) || return 1
    if [[ "$target" == "ACCEPT" ]]; then
        echo "accepts all incoming connections"
        return 0
    fi
    wide=$(_wide_ranges "$(_fw_zone_open "$1")")
    for e in $wide; do
        _fw_range_denied "$1" "${e%/*}" "${e##*/}" || wkeep+="${e} "
    done
    wide="$wkeep"
    while IFS= read -r r; do
        [[ -n "$r" ]] || continue
        _fw_rule_split "$r"
        # The wide ranges the rule is about ("" for every port): its port
        # range, those of its service, or its whole protocol.
        cands=()
        if _fw_elem port; then
            _fw_attr port || continue; p="$_FA_VAL"
            _fw_attr protocol || continue; pr="$_FA_VAL"
            [[ "$p" =~ ^[0-9]+(-[0-9]+)?$ && "$pr" =~ ^[a-z]+$ && -n "$(_wide_ranges "${p}/${pr}")" ]] || continue
            cands=("${p}/${pr}")
        elif _fw_elem service; then
            _fw_attr name || continue
            [[ "$_FA_VAL" =~ $_FW_SVC_RE ]] || continue
            read -ra cands <<< "$(_wide_ranges "$(_fw_service_ports "$_FA_VAL")")"
        elif _fw_elem protocol; then
            _fw_attr value || continue; pr="$_FA_VAL"
            [[ "$pr" =~ ^(tcp|udp|sctp|dccp)$ ]] || continue
            cands=("1-65535/${pr}")
        else
            cands=("")
        fi
        for c in "${cands[@]}"; do
            # A port to ask about: the low end of the range, or any port.
            if [[ -n "$c" ]]; then p="${c%/*}"; p="${p%-*}"; pr="${c##*/}"; else p=1; pr=tcp; fi
            _fw_rule_eval "$r" "$p" "$pr" || continue
            if [[ "$_FV_ACT" != accept ]] || ! _fw_who_everyone "$_FV_WHO"; then continue; fi
            _fw_verdict_wide "$(_fw_port_verdict "$1" "$p" "$pr")" || continue
            if [[ -n "$c" ]]; then
                _fw_range_denied "$1" "${c%/*}" "$pr" && continue
                [[ " ${rwide} " == *" ${c} "* ]] || rwide+="${rwide:+ }${c}"
            elif ! { _fw_range_denied "$1" 1-65535 tcp && _fw_range_denied "$1" 1-65535 udp; }; then
                all=1
            fi
        done
    done < <(_fw_rich_rules "$1")
    if (( all )); then
        echo "accepts all incoming connections (by a rich rule)"
        return 0
    fi
    [[ -n "$wide" || -n "$rwide" ]] || return 1
    if [[ -n "$wide" && -n "$rwide" ]]; then
        echo "opens ${wide% }, and ${rwide} by a rich rule"
    elif [[ -n "$wide" ]]; then
        echo "opens ${wide% }"
    else
        echo "opens ${rwide} by a rich rule"
    fi
}

# _fw_zone_extras ZONE — settings of ZONE that the zone built by
# fix_firewall_zone does not copy (it keeps services, ports and the reject
# and drop rules _fw_deny_rules can copy), one short description per line.
# Rich rules and forwarded ports follow their header on lines of their own,
# indented with a tab. Status 1 when the zone cannot be read.
_fw_zone_extras() {
    local r nrich=0
    # A zone that cannot be read: what it has is not known, and said.
    if ! _fw_zone_load "$1"; then echo "its settings (the zone could not be read)"; return 1; fi
    awk '
        /^\t/ { if ($0 ~ /[^ \t]/ && cur == "fwd") nfwd++; next }
        {
            cur = ""; line = $0; sub(/^[ \t]+/, "", line)
            i = index(line, ":"); if (i == 0) next
            k = substr(line, 1, i - 1); v = substr(line, i + 1); gsub(/^[ \t]+|[ \t]+$/, "", v)
            if (k == "forward-ports") { cur = "fwd"; if (v != "") nfwd++ }
            else if (k == "masquerade" && v == "yes") print "masquerading (NAT)"
            else if (k == "source-ports" && v != "") print "source ports " v
            else if (k == "protocols" && v != "") print "allowed protocols " v
        }
        END {
            if (nfwd) print nfwd " port forwarding rule(s)"
        }' <<< "${_FW_ZONE_ALL[$1]:-}" 2>/dev/null || true
    while IFS= read -r r; do
        [[ -n "$r" ]] || continue
        _fw_rule_split "$r"
        # A rule about loopback only changes nothing (_fw_split_loopback):
        # nothing is lost when it is not copied.
        _fw_split_loopback && continue
        if [[ " $_FR_BARE " =~ \ (reject|drop)(\ |$) ]] && _fw_rule_clean "$r" > /dev/null; then continue; fi
        nrich=$((nrich + 1))
    done < <(_fw_rich_rules "$1")
    (( nrich == 0 )) || echo "${nrich} rich rule(s)"
}

# _fw_rule_clean RULE — RULE written again from its words (_fw_rule_split),
# when it splits cleanly: it starts with "rule", has no backslash and no
# quote left open, every word is plain letters ("source", "NOT", "reject")
# and every value only letters, digits and ". : / _ -" (an address, a
# port, a type; a log prefix with a space is not). Status 1 otherwise: such
# a rule is never written to the root script.
_fw_rule_clean() {
    local t out="" q="${1//[^\"]/}"
    if [[ "$1" == *\\* ]] || (( ${#q} % 2 )); then return 1; fi
    _fw_rule_split "$1"
    [[ "${_FR_TOK[0]:-}" == rule ]] || return 1
    for t in "${_FR_TOK[@]}"; do
        if [[ "$t" == *=* ]]; then
            [[ "${t%%=*}" =~ ^[a-z][a-z-]*$ && "${t#*=}" =~ ^[A-Za-z0-9.:/_-]+$ ]] || return 1
            out+="${out:+ }${t%%=*}=\"${t#*=}\""
        else
            [[ "$t" =~ ^[A-Za-z][A-Za-z-]*$ ]] || return 1
            out+="${out:+ }${t}"
        fi
    done
    printf '%s' "$out"
}

# _fw_deny_rules ZONE — ZONE's reject and drop rich rules (the action word
# read outside quoted values): one that shuts everyone out of every port
# (_fw_deny_catchall) as listed into _FW_DENY_ALL (never copied: in the new
# zone it would block what the person ticks too), those _fw_rule_clean
# writes again into _FW_DENY_OK (as it writes them), the others as listed
# into _FW_DENY_BAD. Call it directly, not in $(...).
_FW_DENY_OK=(); _FW_DENY_BAD=(); _FW_DENY_ALL=()
_fw_deny_rules() {
    local r c
    _FW_DENY_OK=(); _FW_DENY_BAD=(); _FW_DENY_ALL=()
    while IFS= read -r r; do
        [[ -n "$r" ]] || continue
        _fw_rule_split "$r"
        [[ " $_FR_BARE " =~ \ (reject|drop)(\ |$) ]] || continue
        # One about loopback only blocks nothing (_fw_split_loopback): never
        # a catch-all, copied when it is clean, else left out harmlessly.
        if _fw_split_loopback; then
            if c=$(_fw_rule_clean "$r"); then _FW_DENY_OK+=("$c"); fi
            continue
        fi
        if _fw_deny_catchall "$r"; then _FW_DENY_ALL+=("$r")
        elif c=$(_fw_rule_clean "$r"); then _FW_DENY_OK+=("$c")
        else _FW_DENY_BAD+=("$r"); fi
    done < <(_fw_rich_rules "$1")
    return 0
}

# _fw_deny_covers RULE "ENTRIES" — the reject or drop RULE names a port, a
# service or a protocol (read outside quoted values) whose ports overlap
# one of the port entries ENTRIES ("22/tcp 1714-1764/udp"). A rule that
# names none of them (about every port) is not one here.
_fw_deny_covers() {
    local dc_r dc_e dc_lo dc_hi
    local -a dc_ents=()
    _fw_rule_split "$1"
    if _fw_elem port; then
        _fw_attr port || return 1; dc_r="$_FA_VAL"
        _fw_attr protocol || return 1
        dc_ents=("${dc_r}/${_FA_VAL}")
    elif _fw_elem service; then
        _fw_attr name || return 1
        [[ "$_FA_VAL" =~ $_FW_SVC_RE ]] || return 1
        read -ra dc_ents <<< "$(_fw_service_ports "$_FA_VAL")"
    elif _fw_elem protocol; then
        _fw_attr value || return 1
        dc_ents=("1-65535/${_FA_VAL}")
    else
        return 1
    fi
    for dc_r in "${dc_ents[@]}"; do
        [[ "${dc_r%/*}" =~ ^([0-9]{1,5})(-([0-9]{1,5}))?$ ]] || continue
        dc_lo=$((10#${BASH_REMATCH[1]})); dc_hi=$((10#${BASH_REMATCH[3]:-${BASH_REMATCH[1]}}))
        for dc_e in $2; do
            [[ "${dc_e##*/}" == "${dc_r##*/}" && "${dc_e%/*}" =~ ^([0-9]{1,5})(-([0-9]{1,5}))?$ ]] || continue
            (( 10#${BASH_REMATCH[1]} <= dc_hi && 10#${BASH_REMATCH[3]:-${BASH_REMATCH[1]}} >= dc_lo )) && return 0
        done
    done
    return 1
}

# _fw_item_ports TAG — the ports a checklist item of fix_firewall_zone opens
# (for an app, when firewalld has no predefined service for it; for a media
# server, always).
_fw_item_ports() {
    case "$1" in
        kdeconnect) echo "1714-1764/tcp 1714-1764/udp" ;;
        steam)      echo "27031-27036/udp 27036-27037/tcp 27040/tcp" ;;
        # 47990 (the admin web page) stays closed: pairing is done on this PC.
        sunshine)   echo "47984/tcp 47989/tcp 48010/tcp 47998-48000/udp 48002/udp 48010/udp" ;;
        localsend)  echo "53317/tcp 53317/udp" ;;
        # Media servers: their own ports, not firewalld's services of that
        # name (its plex service also opens 3005/tcp and 8324/tcp, for
        # players this PC is not). Jellyfin's DLNA (1900/udp) is a plugin
        # since 10.9; Plex, Emby and MiniDLNA have it built in.
        jellyfin)   echo "8096/tcp 8920/tcp 7359/udp" ;;
        emby)       echo "8096/tcp 8920/tcp 7359/udp 1900/udp" ;;
        plex)       echo "32400/tcp 32469/tcp 32410/udp 32412-32414/udp 1900/udp" ;;
        navidrome)  echo "4533/tcp" ;;
        minidlna)   echo "8200/tcp 1900/udp" ;;
    esac
}

# _fw_has_service NAME — firewalld knows the predefined service NAME.
_fw_has_service() { grep -qx "$1" < <(firewall-cmd --get-services 2>/dev/null | tr ' ' '\n'); }

# _fw_src_movable ZONE SOURCE — fix_firewall_zone moves SOURCE from ZONE to
# its new zone: an IPv4 or IPv6 address or network (checked strictly, see
# _fw_src_ip; a dotted netmask is fine), not one of the zone 'trusted'
# (bound there on purpose), nor an ipset or a MAC address. firewall-cmd
# --list-sources prints a MAC address bare ("aa:bb:cc:dd:ee:ff"): it is
# told apart from IPv6 first (six groups of two, which no IPv6 address
# is) and left alone, as the person is told.
_fw_src_movable() {
    [[ "$1" != trusted ]] || return 1
    _fw_src_mac "$2" && return 1
    _fw_src_ip "$2" > /dev/null
}

# _fw_src_mac SOURCE — SOURCE is a MAC address as firewalld lists it.
_fw_src_mac() { [[ "$1" =~ ^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$ ]]; }

# _fw_ip6_ok ADDRESS — ADDRESS is an IPv6 address: hex groups of 1-4
# digits, eight of them or fewer with one "::", the last two may be an
# IPv4 address (::ffff:192.0.2.1).
_fw_ip6_ok() {
    local a="$1" v4 g n=0 dbl=0
    local -a parts=()
    [[ "$a" == *:* && "$a" =~ ^[0-9A-Fa-f:.]+$ ]] || return 1
    if [[ "$a" == *.* ]]; then
        v4="${a##*:}"
        _fw_src_ip "$v4" > /dev/null && [[ "$v4" != */* ]] || return 1
        a="${a%"$v4"}0:0"
    fi
    [[ "$a" != *::*::* && "$a" != *:::* ]] || return 1
    [[ "$a" == *::* ]] && dbl=1
    [[ "$a" != :* || "$a" == ::* ]] || return 1
    [[ "$a" != *: || "$a" == *:: ]] || return 1
    IFS=: read -ra parts <<< "$a"
    for g in "${parts[@]}"; do
        [[ -n "$g" ]] || continue
        [[ "$g" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1
        n=$((n + 1))
    done
    if (( dbl )); then (( n <= 7 )); else (( n == 8 )); fi
}

# _fw_src_ip SOURCE — SOURCE is an IPv4 or IPv6 address, with or without a
# prefix length (IPv4 also a dotted netmask: "/255.255.255.0" is /24).
# Prints it as ADDRESS/PREFIX (the prefix a number: 32 or 128 without
# one); status 1 for anything else.
_fw_src_ip() {
    local s="$1" a p="" o
    a="${s%%/*}"
    [[ "$s" == */* ]] && p="${s#*/}"
    if [[ "$a" == *:* ]]; then
        _fw_ip6_ok "$a" || return 1
        [[ -n "$p" ]] || p=128
        [[ "$p" =~ ^[0-9]{1,3}$ ]] && (( 10#$p <= 128 )) || return 1
    else
        [[ "$a" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
        for o in "${BASH_REMATCH[@]:1}"; do (( 10#$o <= 255 )) || return 1; done
        if [[ -z "$p" ]]; then p=32
        elif [[ "$p" == *.* ]]; then p=$(_fw_mask_prefix "$p") || return 1
        else [[ "$p" =~ ^[0-9]{1,2}$ ]] && (( 10#$p <= 32 )) || return 1
        fi
    fi
    printf '%s/%s' "$a" "$((10#$p))"
}

# _fw_rebind_line ZONE SOURCE — the line that binds SOURCE to ZONE (its name
# as it is: quoted here) for this session only (after a reload): when
# firewalld refuses, it says which source was not bound again and sets
# _undo_fail, so the step ends with a failure (an undo step through
# _UNDO_TRAP, the fix through _FW_REBIND_CHECK at its end) instead of
# passing over it.
_fw_rebind_line() {
    printf 'firewall-cmd --zone=%s --add-source=%s || { echo %s >&2; _undo_fail=1; }' "$(_q "$1")" "$(_q "$2")" \
        "$(_q "Not bound again (for this session): ${2} to the zone '${1}'.")"
}
readonly _FW_REBIND_CHECK='if [ -n "${_undo_fail:-}" ]; then echo "Some addresses were not bound to their zone again (see above): bind them by hand, or restart the firewall." >&2; exit 1; fi'

# fix_firewall_zone OLD_DEFAULT "BAD_ZONES" IFACE... — build a zone from what
# is installed (the user ticks what to keep) and move the connections to it.
fix_firewall_zone() {
    local old_def="$1" zones_str="" z def_in=0 dr
    # Only zone names of letters, digits, "_" and "-" (the finding leaves
    # the others to manual steps): split on spaces safely.
    # The new zone keeps the reject and drop rules of the old ones (read
    # again here): a zone with one that cannot be copied safely, or that
    # cannot be read now, is left as it is (manual steps, said in a
    # warning), as are its connections and addresses.
    # A rule that shuts everyone out of every port (_fw_deny_catchall) is
    # never copied: the zone is left to manual steps too. A rule for a port,
    # service or protocol that covers an item the person ticks
    # (_fw_deny_covers) is not copied either, and said.
    local -a deny_add=() deny_left=() deny_all=() zone_unread=() deny_zones=()
    local -A deny_from=() deny_n=()
    for z in $2; do
        [[ "$z" =~ ^[A-Za-z0-9_-]+$ ]] || continue
        if ! _fw_zone_load "$z"; then zone_unread+=("'${z}'"); continue; fi
        _fw_deny_rules "$z"
        if [[ ${#_FW_DENY_BAD[@]} -gt 0 || ${#_FW_DENY_ALL[@]} -gt 0 ]]; then
            for dr in "${_FW_DENY_BAD[@]}"; do deny_left+=("${dr//[^[:print:]]/?} (zone '${z}')"); done
            for dr in "${_FW_DENY_ALL[@]}"; do deny_all+=("${dr//[^[:print:]]/?} (zone '${z}')"); done
            continue
        fi
        # Each copied rule counts for the zone it came from first (counted
        # once the rules that would block a ticked item are left out).
        for dr in "${_FW_DENY_OK[@]}"; do
            [[ -n "${deny_from[$dr]:-}" ]] && continue
            deny_from["$dr"]="$z"; deny_add+=("$dr")
        done
        zones_str+="${zones_str:+ }${z}"
        [[ "$z" == "$old_def" ]] && def_in=1
    done
    shift 2
    # Why zones are left to manual steps: said after the fix, or instead of
    # it when no zone is left to change (then nothing is asked or applied).
    local dl_why=""
    [[ ${#deny_left[@]} -gt 0 ]] && dl_why="reject or drop rules that cannot be copied to the new zone safely: $(_join '; ' "${deny_left[@]}")"
    [[ ${#deny_all[@]} -gt 0 ]] && dl_why+="${dl_why:+. }reject or drop rules that shut everyone out of every port (copied, they would block what you tick too): $(_join '; ' "${deny_all[@]}")"
    [[ ${#zone_unread[@]} -gt 0 ]] && dl_why+="${dl_why:+. }zone(s) that could not be read now: $(_join ', ' "${zone_unread[@]}")"
    if [[ -z "$zones_str" ]]; then
        local znote="Nothing was changed: the firewall fix leaves every zone it was given as it is, with its connections and addresses${dl_why:+, because of ${dl_why}}. Change them by hand (see the problem's steps)."
        print_status "WARN" "$znote"
        [[ -n "${CURRENT_FINDING:-}" ]] && F_FIXNOTE[CURRENT_FINDING]="$znote"
        ui_msg "$znote"
        return 1
    fi
    local -a ifaces=("$@") items=()
    local -A short=([dhcpv6-client]="DHCPv6" [mdns]="mDNS" [kdeconnect]="KDE Connect" [steam]="Steam Remote Play"
                    [sunshine]="Sunshine streaming" [ssh]="SSH" [samba]="Samba" [syncthing]="Syncthing" [localsend]="LocalSend"
                    [jellyfin]="Jellyfin" [plex]="Plex" [emby]="Emby" [navidrome]="Navidrome" [minidlna]="MiniDLNA")
    local kdc=0 steam=0 sun=0 sshd_on=0 smb=0 sync=0 lsend=0

    { _have kdeconnectd || [[ -x /usr/libexec/kdeconnectd ]] || pgrep -x kdeconnectd >/dev/null 2>&1; } && kdc=1
    _steam_installed && steam=1
    [[ -n "$DESKTOP_USER" ]] && _sunshine_installed "$DESKTOP_USER" && sun=1
    { _unit_active sshd.service || [[ "$(_unit_state sshd.service)" == "enabled" ]] || _unit_active sshd.socket; } && sshd_on=1
    _unit_active smb.service && smb=1
    { _have syncthing || _flatpak_installed com.github.zocker_160.SyncThingy; } && sync=1
    _flatpak_installed org.localsend.localsend_app && lsend=1

    items+=(dhcpv6-client "Automatic IPv6 address setup (DHCPv6) - recommended" on)
    items+=(mdns "Finding printers, Chromecasts and other devices (mDNS) - recommended" on)
    [[ $kdc -eq 1 ]] && items+=(kdeconnect "KDE Connect (phone integration, ports 1714-1764)" on)
    [[ $steam -eq 1 ]] && items+=(steam "Steam Remote Play host and LAN game transfers (27031-27040)" "$(_onoff "$((USE_STREAMING || USE_GAMING))")")
    [[ $sun -eq 1 ]] && items+=(sunshine "Sunshine game streaming to Moonlight (47984-48010, admin page stays local)" "$(_onoff "$USE_STREAMING")")
    [[ $sshd_on -eq 1 ]] && items+=(ssh "SSH logins to this PC (port 22)" "$(_onoff "$USE_SSH")")
    [[ $smb -eq 1 ]] && items+=(samba "Windows file sharing from this PC (Samba)" "$(_onoff "$USE_SHARING")")
    [[ $sync -eq 1 ]] && items+=(syncthing "Syncthing file sync (22000, 21027)" "$(_onoff "$USE_SHARING")")
    [[ $lsend -eq 1 ]] && items+=(localsend "LocalSend file transfers (53317)" on)
    # Media servers found here: their own ports, listed as they are opened
    # (firewalld's services of the same name open other ports too); for one
    # in a running container, the host ports it publishes (_media_open_ports).
    # A port its container publishes on a loopback address only is not
    # opened (only this PC reaches it), and said. A server only in
    # containers that publish no port to other devices (and do not use
    # the host's network), or that use another container's network (its
    # ports not known), is listed unticked, with its usual ports: always,
    # whatever was ticked before (XP_FRESH), as they may be another
    # program's. Of the ports a running container publishes, only the
    # server's usual ones start ticked (with the media use): the others (a
    # 22/tcp, a remapped 9000/tcp) are listed in an unticked row of their
    # own, the same way, and a wide range (1025-65535/tcp) is never opened.
    local mkey mwhy mhow mports mst mlo mlab mp musual mother mwide okey olab
    local -a mhowa=() mwide_only=()
    local -A mitem_ports=() mnoports=()
    while IFS=$'\t' read -r mkey mwhy mhow; do
        [[ -n "$mkey" ]] || continue
        mst=0
        read -ra mhowa <<< "$mhow"
        mports=$(_media_open_ports "$mkey" "${mhowa[@]}") || mst=$?
        mlo=$(_media_lo_ports "$mkey" "${mhowa[@]}")
        [[ -n "$mports" ]] || continue
        mlab=""; [[ -n "$mlo" ]] && mlab="; ${mlo// /, } published only on this PC (a loopback address), not opened"
        if [[ $mst -eq 2 ]]; then
            mitem_ports["$mkey"]="$mports"
            items+=("$mkey" "$(_media_name "$mkey") media server: its container publishes no ports to other devices${mlab} - tick it only if other devices should reach it on its usual ports (${mports// /, }), which may be another program's" off)
            short["$mkey"]="$(_media_name "$mkey") (container publishes no ports)"
            mnoports["$mkey"]=1
            continue
        elif [[ $mst -eq 3 ]]; then
            mitem_ports["$mkey"]="$mports"
            items+=("$mkey" "$(_media_name "$mkey") media server: its container uses another container's network, so the ports it uses are not known${mlab} - tick it only if other devices should reach it on its usual ports (${mports// /, }), which may be another program's" off)
            short["$mkey"]="$(_media_name "$mkey") (ports not known)"
            mnoports["$mkey"]=1
            continue
        fi
        musual=""; mother=""; mwide=""
        for mp in $mports; do
            if [[ -n "$(_wide_ranges "$mp")" ]]; then mwide+="${mwide:+ }${mp}"
            elif _media_usual_port "$mkey" "$mp"; then musual+="${musual:+ }${mp}"
            else mother+="${mother:+ }${mp}"; fi
        done
        [[ -n "$mwide" ]] && mlab+="; ${mwide// /, } published too, a range too wide to open here (open it by hand if needed)"
        olab="$mlab"
        if [[ -n "$musual" ]]; then
            mitem_ports["$mkey"]="$musual"
            items+=("$mkey" "$(_media_name "$mkey") media server (ports ${musual// /, }${mlab})" "$(_onoff "$USE_MEDIA")")
            olab=""
        fi
        # Only a wide range published (no usual port, no other port): no
        # row (nothing here would be opened), but the person is told.
        [[ -n "$musual" || -n "$mother" || -z "$mwide" ]] || mwide_only+=("$(_media_name "$mkey") media server: its container publishes only ${mwide// /, }")
        # Published by the container, not the server's usual ports: a row
        # of their own, unticked, this run's choice only (as above). With
        # no usual port, it is the server's own row.
        [[ -n "$mother" ]] || continue
        okey="other:${mkey}"; [[ -n "$musual" ]] || okey="$mkey"
        mitem_ports["$okey"]="$mother"
        items+=("$okey" "$(_media_name "$mkey") media server: ports ${mother// /, } published by its container, not the server's usual ports${olab} - tick only if other devices should reach it on them" off)
        short["$okey"]="$(_media_name "$mkey") (${mother// /, }, not its usual ports)"
        mnoports["$okey"]=1
    done < <(_media_servers)
    # A media server in a container that is not running now (stopped, or a
    # Quadlet or restart-policy one not started yet) serves nothing now, so
    # it is listed unticked: tick it to keep its ports (those it publishes,
    # else the server's usual ones) reachable for when it runs.
    local simg spub
    while IFS=$'\t' read -r mkey simg spub; do
        mports="${spub:-$(_fw_item_ports "$mkey")}"
        [[ -n "$mports" ]] || continue
        mitem_ports["stopped:${mkey}"]="$mports"
        items+=("stopped:${mkey}" "$(_media_name "$mkey") media server in a container that is not running now (${simg}; ports ${mports// /, }) - tick it if other devices should reach it when it runs" off)
        short["stopped:${mkey}"]="$(_media_name "$mkey") (container not running)"
    done < <(_ctr_stopped_media)

    # What the current zone(s) let in on purpose - their own services and
    # narrow port ranges (Fedora's samba-client, a game server port you
    # added) - stays ticked, so what works today keeps working. Ports an
    # item above already opens are not listed twice; those of a media
    # server listed unticked above (its ports not its own for sure) are
    # listed as any other open port.
    local proto port proc open key svc i p
    local -A done_ports=() have=([ssh]=1)
    for (( i = 0; i < ${#items[@]}; i += 3 )); do
        case "${items[$i]}" in steam) have[steam-streaming]=1 ;; *) have["${items[$i]}"]=1 ;; esac
        [[ -z "${mnoports[${items[$i]}]:-}" ]] || continue
        if [[ -n "${mitem_ports[${items[$i]}]:-}" ]]; then
            for p in ${mitem_ports[${items[$i]}]}; do done_ports["$p"]=1; done
        else
            for p in $(_fw_item_ports "${items[$i]}"); do done_ports["$p"]=1; done
        fi
    done
    for z in $zones_str; do
        _fw_zone_load "$z"
        for svc in $(_fw_zone_field "$z" services); do
            [[ -n "${have[$svc]:-}" ]] && continue
            have["$svc"]=1
            items+=("svc:${svc}" "Keep '${svc}' (allowed now by the zone '${z}')" on)
            short["svc:${svc}"]="$svc"
        done
        for key in $(_fw_zone_field "$z" ports); do
            [[ -n "${done_ports[$key]:-}" || -n "$(_wide_ranges "$key")" ]] && continue
            done_ports["$key"]=1
            short["port:${key}"]="$key"
            if [[ "$key" == "47990/tcp" ]]; then
                # Sunshine's admin page: pairing and settings work from this PC.
                items+=("port:${key}" "Keep ${key} open (Sunshine's admin page - allowed now by the zone '${z}', best kept closed)" off)
            else
                items+=("port:${key}" "Keep ${key} open (allowed now by the zone '${z}')" on)
            fi
        done
    done

    # Other services listening right now that the current zone lets in.
    local lpid
    while IFS=$'\t' read -r proto port proc lpid; do
        [[ -n "$port" ]] || continue
        key="${port}/${proto}"
        [[ -n "${done_ports[$key]:-}" ]] && continue
        done_ports["$key"]=1
        _listener_known "$proc" "$port" "$proto" "$lpid" >/dev/null && continue
        for z in $zones_str; do
            open=$(_fw_zone_open "$z")
            if _ports_cover "$open" "$port" "$proto" && [[ "$(_fw_port_verdict "$z" "$port" "$proto")" == open ]]; then
                items+=("port:${key}" "Keep ${key} open for $(_proc_label "$proc" "$lpid") (listening now - only if other devices must reach it)" off)
                short["port:${key}"]="${key} (${proc})"
                break
            fi
        done
    done < <(_listeners | awk -F'\t' '{print $1 "\t" $3 "\t" $4 "\t" $5}')

    # Each item says what unticking it stops when this PC uses it.
    local fkey fst fwhy a2
    for (( i = 0; i < ${#items[@]}; i += 3 )); do
        case "${items[$i]}" in
            steam) fkey=remote_play ;; kdeconnect|sunshine|ssh) fkey="${items[$i]}" ;;
            samba|syncthing|localsend) fkey=sharing ;; mdns) fkey=discovery ;;
            jellyfin|plex|emby|navidrome|minidlna) fkey=media ;;
            port:*) a2=$(_ports_affects "" x "${items[$i]#port:}"); fkey=$(_affect_key "${a2:-}") ;;
            *) fkey="" ;;
        esac
        [[ -n "$fkey" ]] || continue
        # A media server whose container publishes no ports stays unticked,
        # even when the media use is on: ticking it opens ports it may not own.
        [[ -z "${mnoports[${items[$i]}]:-}" ]] || continue
        fst=$(feature_status "$fkey"); fwhy=""; [[ "$fst" == *$'\t'* ]] && fwhy="${fst#*$'\t'}"
        case "${fst%%$'\t'*}" in
            in) items[i + 1]=$(ui_item "${items[$((i + 1))]}" "" high "Untick it and other devices can no longer use ${FEATURE_NAME[$fkey]} (in use here: ${fwhy})."); items[i + 2]=on ;;
            unknown) items[i + 1]=$(ui_item "${items[$((i + 1))]}" "" medium "Untick it only if you do not use ${FEATURE_NAME[$fkey]}${fwhy:+ (${fwhy})}.") ;;
        esac
    done
    # A tick keeps the item reachable: it is Expected, and saved as such
    # (ticked again the next time). Everything not ticked is blocked.
    local -a quads=() todo=()
    # A media server in a container not running now is remembered under the
    # server's own key (as when it runs), so the tick carries over. One
    # listed unticked for its ports (mnoports) is this run's choice only:
    # a tick saved for the server does not tick it, and its own is not saved.
    local fresh=""
    for (( i = 0; i < ${#items[@]}; i += 3 )); do
        quads+=("${items[$i]}" "${items[$i]#stopped:}" "${items[$((i + 1))]}" "${items[$((i + 2))]}")
        [[ -z "${mnoports[${items[$i]}]:-}" ]] || fresh+="${fresh:+ }${items[$i]}"
    done
    # Remembered apart from the problem's own items (a list of its own).
    XP_FRESH="$fresh" UI_CHOOSE_TITLE="What may other devices reach on this PC?" UI_CHOOSE_NOTE=0 UI_CHOOSE_OK="Continue" XP_LIST="what stays reachable" \
        expected_pick todo "Choose what other devices on your network may reach on this PC.
Everything not ticked is blocked for incoming connections (this PC can still
connect out to anything, and games and browsing are not affected).
Pre-selected from what is installed, how you said you use the PC and what you
ticked before. What you tick is remembered as Expected." "${quads[@]}" || return 1

    local -a add=() kept=() dropped=() missing=() add_new=()
    local t n_add n_ok
    local -A picked=() unpicked=() added=() tick_ent=()
    for t in "${todo[@]}"; do [[ -n "$t" ]] && unpicked["$t"]=1; done
    for (( i = 0; i < ${#items[@]}; i += 3 )); do
        [[ -n "${unpicked[${items[$i]}]:-}" ]] || picked["${items[$i]}"]=1
    done
    for (( i = 0; i < ${#items[@]}; i += 3 )); do
        t="${items[$i]}"
        if [[ -z "${picked[$t]:-}" ]]; then dropped+=("${short[$t]:-$t}"); continue; fi
        n_add=${#add[@]}
        case "$t" in
            kdeconnect)
                if _fw_has_service kdeconnect; then add+=("--add-service=kdeconnect")
                else for p in $(_fw_item_ports kdeconnect); do add+=("--add-port=${p}"); done; fi ;;
            steam)
                if _fw_has_service steam-streaming; then add+=("--add-service=steam-streaming" "--add-port=27040/tcp")
                else for p in $(_fw_item_ports steam); do add+=("--add-port=${p}"); done; fi ;;
            sunshine|localsend) for p in $(_fw_item_ports "$t"); do add+=("--add-port=${p}"); done ;;
            jellyfin|plex|emby|navidrome|minidlna|stopped:*|other:*)
                for p in ${mitem_ports[$t]:-}; do add+=("--add-port=${p}"); done ;;
            port:*) add+=("--add-port=${t#port:}") ;;
            svc:*) add+=("--add-service=${t#svc:}") ;;
            *) if _fw_has_service "$t"; then add+=("--add-service=${t}"); fi ;;
        esac
        # A port ticked twice (a media server's usual port, and the same
        # port's own row) is added once. Only the same entry counts: ranges
        # that overlap but differ ("8000-8100/tcp" and "8080/tcp") are both
        # added, which firewalld accepts. A port that is not a port entry the
        # zone may open by itself (_fw_port_entry: no wide range) or a
        # service name with other characters is never written to the root
        # script.
        if (( ${#add[@]} > n_add )); then
            add_new=("${add[@]:n_add}")
            add=("${add[@]:0:n_add}")
            n_ok=0
            for p in "${add_new[@]}"; do
                case "$p" in
                    --add-port=*) _fw_port_entry "${p#--add-port=}" || continue ;;
                    --add-service=*) [[ "${p#--add-service=}" =~ $_FW_SVC_RE ]] || continue ;;
                    *) continue ;;
                esac
                n_ok=$((n_ok + 1))
                # The port entries the item opens, to find copied reject and
                # drop rules that would block it again.
                case "$p" in
                    --add-port=*) tick_ent["${short[$t]:-$t}"]+=" ${p#--add-port=}" ;;
                    --add-service=*) tick_ent["${short[$t]:-$t}"]+=" $(_fw_service_ports "${p#--add-service=}")" ;;
                esac
                [[ -n "${added[$p]:-}" ]] || { added["$p"]=1; add+=("$p"); }
            done
            (( n_ok > 0 )) || { missing+=("${short[$t]:-$t}"); continue; }
            (( ${#add[@]} > n_add )) || { kept+=("${short[$t]:-$t}"); continue; }
        fi
        # firewalld may have no predefined service for a ticked item.
        if (( ${#add[@]} > n_add )); then kept+=("${short[$t]:-$t}"); else missing+=("${short[$t]:-$t}"); fi
    done

    # A copied reject or drop rule for a port, service or protocol that
    # covers a port of a ticked item (a port-22 reject with SSH ticked)
    # would block what the person chose to keep reachable: it is left out
    # of the new zone, and said. Rules that name no port (a remote address
    # shut out of everything) are copied as they are.
    local -a deny_keep=() deny_skip=() deny_wide=()
    local dhit tk dwho ddest
    for dr in "${deny_add[@]}"; do
        dhit=""; ddest=""
        # Which sources the rule shuts out, read as _fw_rule_eval reads
        # them (a /0 network or a 0.0.0.0 netmask is a whole family, an
        # inverted source "not:..."; "not" a /0 network shuts out nobody).
        # One that names its sources only (an address, a network, an ipset
        # or a MAC address, not inverted: _fw_who_named) blocks just those:
        # kept, even over a ticked item - leaving it out would let them in.
        # When those sources are more than single devices (a network, even
        # a /24: the whole home network), the ticked item stays blocked for
        # all of them: kept, and said. One for everyone, a whole family,
        # every address but some, or local addresses only (a destination
        # and no source) would block the ticked item for (almost) every
        # device. A limit does not change that: up to its rate the rule
        # still refuses every connection. A rule at a positive priority
        # (checked after the zone's ports and services) never blocks a
        # ticked item: copied as it is.
        _fw_rule_split "$dr"
        # One about loopback only blocks no ticked item (firewalld accepts
        # loopback first, _fw_split_loopback): copied as it is, never said.
        if _fw_split_loopback; then
            deny_keep+=("$dr")
            z="${deny_from[$dr]}"
            [[ -n "${deny_n[$z]:-}" ]] || deny_zones+=("$z")
            deny_n["$z"]=$(( ${deny_n[$z]:-0} + 1 ))
            continue
        fi
        _fw_rule_who; dwho="$_FV_WHO"
        if _fw_elem destination && { _fw_attr address || _fw_attr ipset; }; then
            ddest="$_FA_VAL"; (( _FE_NOT )) && ddest="all but ${ddest}"
        fi
        if (( ! _FV_NOBODY && $(_rule_priority "$dr") <= 0 )); then
            for tk in "${kept[@]}"; do
                [[ -n "${tick_ent[$tk]:-}" ]] && _fw_deny_covers "$dr" "${tick_ent[$tk]}" && dhit+="${dhit:+, }${tk}"
            done
        fi
        if [[ -n "$dhit" ]] && _fw_who_named "$dwho"; then
            _narrow_sources "$dwho" || deny_wide+=("${dr} (zone '${deny_from[$dr]}'; ticked: ${dhit})")
            dhit=""
        fi
        if [[ -n "$dhit" ]]; then
            deny_skip+=("${dr} (zone '${deny_from[$dr]}'; ticked: ${dhit}${ddest:+; it applied only to connections to ${ddest}})")
            continue
        fi
        deny_keep+=("$dr")
        z="${deny_from[$dr]}"
        [[ -n "${deny_n[$z]:-}" ]] || deny_zones+=("$z")
        deny_n["$z"]=$(( ${deny_n[$z]:-0} + 1 ))
    done
    deny_add=("${deny_keep[@]}")

    local script="" undo="" ifc uuid czone zone_exists=0 zfile="${_FW_ZONES_DIR}/${AUDIT_ZONE}.xml"
    grep -qx "$AUDIT_ZONE" < <(firewall-cmd --permanent --get-zones 2>/dev/null | tr ' ' '\n') && zone_exists=1
    # A zone of that name from an earlier run is rebuilt: its file is kept
    # first, and the undo writes it back (with its mode and owner) instead
    # of deleting the zone, so its services, ports and addresses return.
    if [[ $zone_exists -eq 1 ]]; then
        script+="$(_backup_cmd "$zfile")"$'\n'
        script+="firewall-cmd --permanent --delete-zone=${AUDIT_ZONE}"$'\n'
    fi
    script+="firewall-cmd --permanent --new-zone=${AUDIT_ZONE}"$'\n'
    script+="firewall-cmd --permanent --zone=${AUDIT_ZONE} --set-description='Home gaming/dev desktop: only what you chose in bazzite-sec-audit'"$'\n'
    if [[ ${#add[@]} -gt 0 ]]; then
        script+="firewall-cmd --permanent --zone=${AUDIT_ZONE}$(printf ' %q' "${add[@]}")"$'\n'
    fi
    # The old zones' reject and drop rules, as _fw_rule_clean wrote them
    # (the undo's zone file or zone removal takes them away again).
    for dr in "${deny_add[@]}"; do
        script+="firewall-cmd --permanent --zone=${AUDIT_ZONE} --add-rich-rule=$(_q "$dr")"$'\n'
    done
    # The rebuilt zone keeps the addresses bound to it before.
    local fsrc z2 unmove="" own_perm=""
    local -a src_moved=() src_left=() own_rt=()
    if [[ $zone_exists -eq 1 ]]; then
        own_perm=$(firewall-cmd --permanent --zone="$AUDIT_ZONE" --list-sources 2>/dev/null || true)
        for fsrc in $own_perm; do
            script+="firewall-cmd --permanent --zone=${AUDIT_ZONE} --add-source=$(_q "$fsrc")"$'\n'
        done
    fi
    # Addresses bound to one of the old zones get the new zone instead (the
    # reload applies it at once); the undo binds them to their zone again.
    # Not those of the zone 'trusted' (bound there on purpose), nor an
    # ipset or a MAC address: they stay, and the person is told how.
    # Bindings in the saved configuration move there; one made only for
    # this session (firewall-cmd without --permanent) moves only for this
    # session, after the reload, and the undo binds it back the same way.
    local rt_move="" rt_back="" perm
    local -a src_rt=()
    local -A in_perm=()
    _fw_src_load
    # Addresses bound to the old zone of this name for this session only:
    # the reload drops them, and its saved file does not have them, so the
    # fix and the undo bind them to it again (for this session only) after
    # their reload.
    local own_back=""
    if [[ $zone_exists -eq 1 ]]; then
        for fsrc in ${_FW_SRC[$AUDIT_ZONE]:-}; do
            [[ " ${own_perm//$'\n'/ } " == *" ${fsrc} "* ]] && continue
            own_rt+=("$fsrc")
            own_back+="$(_fw_rebind_line "$AUDIT_ZONE" "$fsrc")"$'\n'
        done
    fi
    for z2 in $zones_str; do
        [[ "$z2" != "$AUDIT_ZONE" ]] || continue
        perm=$(firewall-cmd --permanent --zone="$z2" --list-sources 2>/dev/null || true)
        in_perm=()
        for fsrc in $perm; do
            in_perm["$fsrc"]=1
            if ! _fw_src_movable "$z2" "$fsrc"; then
                src_left+=("$fsrc (zone '${z2}')")
                continue
            fi
            src_moved+=("$fsrc")
            script+="firewall-cmd --permanent --zone=$(_q "$z2") --remove-source=$(_q "$fsrc")"$'\n'
            script+="firewall-cmd --permanent --zone=${AUDIT_ZONE} --add-source=$(_q "$fsrc")"$'\n'
            unmove+="firewall-cmd --permanent --zone=${AUDIT_ZONE} --remove-source=$(_q "$fsrc") || true"$'\n'
            unmove+="firewall-cmd --permanent --zone=$(_q "$z2") --add-source=$(_q "$fsrc")"$'\n'
        done
        for fsrc in ${_FW_SRC[$z2]:-}; do
            [[ -z "${in_perm[$fsrc]:-}" ]] || continue
            if ! _fw_src_movable "$z2" "$fsrc"; then
                src_left+=("$fsrc (zone '${z2}')")
                continue
            fi
            src_moved+=("$fsrc"); src_rt+=("$fsrc")
            rt_move+="firewall-cmd --zone=$(_q "$z2") --remove-source=$(_q "$fsrc") || true"$'\n'
            rt_move+="$(_fw_rebind_line "$AUDIT_ZONE" "$fsrc")"$'\n'
            # Taken off the new zone first (firewalld binds an address to one
            # zone only), whatever the reload before it left there.
            rt_back+="firewall-cmd --zone=${AUDIT_ZONE} --remove-source=$(_q "$fsrc") || true"$'\n'
            rt_back+="$(_fw_rebind_line "$z2" "$fsrc")"$'\n'
        done
    done
    script+="firewall-cmd --reload"$'\n'"${own_back}${rt_move}"
    if (( def_in )); then
        script+="firewall-cmd --set-default-zone=${AUDIT_ZONE}"$'\n'
        undo+="firewall-cmd --set-default-zone=$(_q "$old_def")"$'\n'
    fi
    # Connections pinned to one of the old zones move explicitly.
    for ifc in "${ifaces[@]}"; do
        _have nmcli || break
        uuid=$(nmcli -g GENERAL.CON-UUID device show "$ifc" 2>/dev/null || true)
        [[ -n "$uuid" ]] || continue
        czone=$(nmcli -g connection.zone connection show "$uuid" 2>/dev/null || true)
        if [[ "$czone" =~ ^[A-Za-z0-9_-]+$ && " $zones_str " == *" $czone "* ]]; then
            script+="nmcli connection modify $(_q "$uuid") connection.zone ${AUDIT_ZONE}"$'\n'
            script+="firewall-cmd --zone=${AUDIT_ZONE} --change-interface=$(_q "$ifc")"$'\n'
            undo+="nmcli connection modify $(_q "$uuid") connection.zone $(_q "$czone")"$'\n'
            undo+="firewall-cmd --zone=$(_q "$czone") --change-interface=$(_q "$ifc")"$'\n'
        fi
    done
    undo+="${unmove}"
    if [[ $zone_exists -eq 1 ]]; then
        # The zone as it was: its file written back, read by the reload.
        undo+="$(_restore_cmd "$zfile")"$'\n'
    else
        undo+="firewall-cmd --permanent --delete-zone=${AUDIT_ZONE} || true"$'\n'
    fi
    undo+="firewall-cmd --reload"
    rt_back+="$own_back"
    [[ -n "$rt_back" ]] && undo+=$'\n'"${rt_back%$'\n'}"
    local allows="nothing (all incoming connections blocked)" newdef=""
    [[ ${#kept[@]} -gt 0 ]] && allows=$(_join ', ' "${kept[@]}")
    (( def_in )) && newdef=" (new default)"
    CHANGE_AFTER="zone '${AUDIT_ZONE}'${newdef} allows: ${allows}"
    [[ ${#src_moved[@]} -gt 0 ]] && CHANGE_AFTER+="; devices from $(_join ', ' "${src_moved[@]}") get it too"
    # The copied rules, with the zone each came from when there are several.
    if [[ ${#deny_zones[@]} -eq 1 ]]; then
        CHANGE_AFTER+="; keeps the old zone's ${#deny_add[@]} reject/drop rule(s)"
    elif [[ ${#deny_zones[@]} -gt 1 ]]; then
        local -a dfrom=()
        for z in "${deny_zones[@]}"; do dfrom+=("${deny_n[$z]} from zone '${z}'"); done
        CHANGE_AFTER+="; keeps the old zones' reject/drop rules: $(_join ', ' "${dfrom[@]}")"
    fi
    if [[ -n "$dl_why" ]]; then
        CHANGE_WARN+=("left to manual steps|Left as they are, with their connections and addresses (they still let in what they did), because of ${dl_why}. Change them by hand: copy the rules that should stay to the zone '${AUDIT_ZONE}' (firewall-cmd --permanent --zone=${AUDIT_ZONE} --add-rich-rule='RULE'), then move the connections to it.")
    fi
    if [[ ${#deny_wide[@]} -gt 0 ]]; then
        CHANGE_WARN+=("rules kept over ticked items|Copied to the zone '${AUDIT_ZONE}' as they are, although they cover what you ticked: $(_join '; ' "${deny_wide[@]}"). They name a network or a group of addresses, not single devices, so the ticked items stay blocked for every address those rules name. If those devices should reach them, remove the rule by hand (firewall-cmd --permanent --zone=${AUDIT_ZONE} --remove-rich-rule='RULE').")
    fi
    if [[ ${#deny_skip[@]} -gt 0 ]]; then
        CHANGE_WARN+=("rules not kept|Not copied to the zone '${AUDIT_ZONE}', because they would block what you ticked: $(_join '; ' "${deny_skip[@]}"). Those items stay reachable for every device the new zone applies to; if some devices should still be shut out of them, add a rule with their address by hand (firewall-cmd --permanent --zone=${AUDIT_ZONE} --add-rich-rule='RULE').")
    fi
    if [[ ${#src_left[@]} -gt 0 ]]; then
        CHANGE_WARN+=("addresses not moved|Not moved, so those devices still get their wide zone: $(_join ', ' "${src_left[@]}"). The fix leaves the zone 'trusted', ipsets and MAC addresses as they are. If they should get only what you ticked, move each one: firewall-cmd --permanent --zone=ZONE --remove-source=SOURCE, then firewall-cmd --permanent --zone=${AUDIT_ZONE} --add-source=SOURCE and firewall-cmd --reload.")
    fi
    if [[ ${#dropped[@]} -gt 0 ]]; then
        CHANGE_WARN+=("no longer reachable|No longer reachable from other devices: $(_join ', ' "${dropped[@]}").")
    fi
    if [[ ${#mwide_only[@]} -gt 0 ]]; then
        CHANGE_WARN+=("not opened: a wide range|Not opened in the new zone: $(_join '; ' "${mwide_only[@]}") - a range too wide to open here. Open the ports it needs by hand (firewall-config) if other devices should reach it.")
    fi
    if [[ ${#missing[@]} -gt 0 ]]; then
        CHANGE_WARN+=("not available|firewalld has no predefined service for: $(_join ', ' "${missing[@]}"). They stay blocked; open their ports in the Firewall app if you need them.")
    fi
    if [[ ${#src_rt[@]} -gt 0 ]]; then
        CHANGE_WARN+=("for this session only|Bound to their zone only until the next reload or restart (not saved), so moved only for this session: $(_join ', ' "${src_rt[@]}"). After a restart those devices get the zone of the connection.")
    fi
    if [[ $zone_exists -eq 1 ]]; then
        local rt_note=""
        [[ ${#own_rt[@]} -gt 0 ]] && rt_note=" Addresses bound to it for this session only (not saved) are bound to it again for this session, by the fix and by the undo: $(_join ', ' "${own_rt[@]}")."
        CHANGE_WARN+=("replaces zone|A zone named '${AUDIT_ZONE}' exists from an earlier run; it is rebuilt from what you ticked (the undo puts it back as it was saved).${rt_note}")
    fi
    # The new zone keeps services and ports only; say what else goes.
    local -a extras=()
    local x
    for z in $zones_str; do
        [[ "$z" == "$AUDIT_ZONE" ]] && continue
        while IFS= read -r x; do
            [[ -n "$x" ]] && extras+=("${x} (zone '${z}')")
        done < <(_fw_zone_extras "$z")
    done
    if [[ ${#extras[@]} -gt 0 ]]; then
        CHANGE_WARN+=("not carried over|The new zone only has the services and ports you ticked. These settings of the old zone are not copied: $(_join '; ' "${extras[@]}"). Add them to the zone '${AUDIT_ZONE}' in the Firewall app (firewall-config) if you still need them.")
    fi
    # Any session-only bind above that firewalld refused fails the fix here.
    [[ -n "${own_back}${rt_move}" ]] && script+="${_FW_REBIND_CHECK}"$'\n'
    apply_change "${script%$'\n'}" "$undo" \
        "You can change the allowed services later in the Firewall app (firewall-config) under the zone '${AUDIT_ZONE}', or undo this with --undo."
}

# ====================== LISTENING SERVICES ======================
# _listeners — "proto<TAB>address<TAB>port<TAB>process<TAB>pid" for every
# socket listening on a non-loopback address (DHCP client ports excluded):
# one line per protocol, port and program (two programs on one port are
# two lines; a program on several addresses, one of them its own, has the
# address "*").
# _listeners lo — the same, and the sockets on loopback addresses too, as
# lines of their own with a sixth field "lo" (lib/fwreach.py is asked about
# them: with route_localnet on, other devices can reach 127.0.0.0/8).
_listeners() {
    _have ss || return 0
    local lo=0
    [[ "${1:-}" == lo ]] && lo=1
    ss -H -tulpn 2>/dev/null | awk -v lo="$lo" '
        {
            proto = substr($1, 1, 3); addr = $5
            port = addr; sub(/^.*:/, "", port)
            host = addr; sub(/:[^:]*$/, "", host); gsub(/[\[\]]/, "", host)
            if (port !~ /^[0-9]+$/) next
            isl = ""
            if (host ~ /%lo$/ || host ~ /^127\./ || host == "::1" || host ~ /^::ffff:127\./) { if (!lo) next; isl = "lo" }
            if (proto == "udp" && (port == 68 || port == 546)) next
            proc = "?"; pid = ""
            if (match($0, /users:\(\("[^"]*",pid=[0-9]+/)) {
                s = substr($0, RSTART + 9, RLENGTH - 9)
                proc = s; sub(/".*/, "", proc)
                pid = s; sub(/.*pid=/, "", pid)
            }
            gsub(/[^A-Za-z0-9._@:+-]/, "?", proc)
            print proto "\t" host "\t" port "\t" proc "\t" pid "\t" isl
        }' | sort -s -t$'\t' -k1,1 -k3,3n -k4,4 -k6,6 | awk -F'\t' -v OFS='\t' '
        # One line per protocol, port and program (a loopback socket: per
        # address too, never "*"). A program on more than one address, one
        # of them its own (not 0.0.0.0, :: or *), has the address "*": a
        # rule for one local address (_fw_dest_is) must not make the port
        # look closed while it listens on another one too.
        function flush() {
            if (k == "") return
            if (multi && own) line[2] = "*"
            if (line[6] == "lo") print line[1], line[2], line[3], line[4], line[5], "lo"
            else print line[1], line[2], line[3], line[4], line[5]
        }
        {
            key = $1 "\t" $3 "\t" $4 "\t" $6 ($6 == "lo" ? "\t" $2 : "")
            if (key != k) { flush(); k = key; delete line; split($0, line, "\t"); multi = 0; own = 0 }
            else if ($2 != line[2]) multi = 1
            if ($2 != "0.0.0.0" && $2 != "::" && $2 != "*") own = 1
        }
        END { flush() }' || true
}

# _media_proc PROCESS — the media server (jellyfin, plex, emby, navidrome or
# minidlna) whose own server process this is; status 1 for anything else,
# players and clients included (Plexamp, Plex HTPC, Kodi). ss shows at most
# 15 characters of a name, with "?" for a space here: "Plex Media Server"
# is "Plex?Media?Serv", its DLNA server "Plex?DLNA?Serve".
_media_proc() {
    case "$1" in
        jellyfin)                               echo jellyfin ;;
        Plex?Media?Serv*|Plex?DLNA?Serve*)      echo plex ;;
        EmbyServer|emby-server)                 echo emby ;;
        navidrome)                              echo navidrome ;;
        minidlnad|minidlna)                     echo minidlna ;;
        *) return 1 ;;
    esac
}

# _media_open_ports KEY HOW... — the ports the firewall zone fix opens for
# the media server KEY found here, HOW as in _media_servers: a running
# container's host ports it publishes to other devices ("cport:ID:9000/tcp":
# "-p 9000:8096" serves 9000, not 8096; one published on a loopback
# address only is not one, see _media_lo_ports); the server's usual ports
# (_fw_item_ports) for a service or a Flatpak, and for a container that
# uses the host's network ("cnet:ID:host": its ports are the host's own).
# Space-separated. A server found only in containers that publish no port
# to other devices (none, or only on a loopback address) and do not use the
# host's network opens nothing by itself: its usual ports are printed for
# a tick by hand, with status 2 (they may well be another program's); with
# status 3 when one uses another container's network ("cnet:ID:other": the
# ports it uses are not known here).
_media_open_ports() {
    local key="$1" h g cx cpub chost hostp="" usual=0 bare=0 unk=0 p res="" rc=0
    local -A seen=()
    shift
    for h in "$@"; do
        case "$h" in
            unit:*|uunit:*|flatpak:*) usual=1 ;;
            cid:*)
                cx="${h#cid:}"; cpub=""; chost=0
                for g in "$@"; do
                    [[ "$g" == "cport:${cx}:"* ]] && cpub="${g#"cport:${cx}:"}"
                    [[ "$g" == "cnet:${cx}:host" ]] && chost=1
                    [[ "$g" == "cnet:${cx}:other" ]] && chost=2
                done
                if [[ -n "$cpub" && "$cpub" != - ]]; then hostp+=" ${cpub//,/ }"
                elif (( chost == 1 )); then usual=1
                elif (( chost == 2 )); then unk=1
                else bare=1; fi ;;
        esac
    done
    if [[ $usual -eq 0 && -z "$hostp" ]]; then
        if [[ $unk -eq 1 ]]; then rc=3; elif [[ $bare -eq 1 ]]; then rc=2; fi
    fi
    if [[ $usual -eq 1 || -z "$hostp" ]]; then hostp+=" $(_fw_item_ports "$key")"; fi
    for p in $hostp; do
        [[ -z "${seen[$p]:-}" ]] || continue
        seen["$p"]=1; res+="${res:+ }${p}"
    done
    printf '%s' "$res"
    return "$rc"
}

# _media_usual_port KEY PORT/PROTO — PORT/PROTO (a port or a range) is one
# of the media server KEY's usual ports (_fw_item_ports): one entry of
# those covers all of it.
_media_usual_port() {
    local e r lo hi proto="${2##*/}"
    r="${2%/*}"; lo="${r%-*}"; hi="${r#*-}"
    [[ "$lo" =~ ^[0-9]+$ && "$hi" =~ ^[0-9]+$ ]] || return 1
    for e in $(_fw_item_ports "$1"); do
        _ports_cover "$e" "$lo" "$proto" && _ports_cover "$e" "$hi" "$proto" && return 0
    done
    return 1
}

# _media_lo_ports KEY HOW... — the ports the media server KEY's running
# containers publish on a loopback address only ("clo:ID:8096/tcp", as
# "-p 127.0.0.1:8096:8096"): only this PC reaches them, so the zone fix does
# not open them. Space-separated, each once.
_media_lo_ports() {
    local h p res=""
    shift
    for h in "$@"; do
        [[ "$h" == clo:* ]] || continue
        h="${h#clo:}"; h="${h#*:}"
        for p in ${h//,/ }; do [[ " $res " == *" $p "* ]] || res+="${res:+ }${p}"; done
    done
    printf '%s' "$res"
}

# _media_name KEY — how a media server is called.
_media_name() {
    case "$1" in
        jellyfin) echo Jellyfin ;; plex) echo Plex ;; emby) echo Emby ;;
        navidrome) echo Navidrome ;; minidlna) echo MiniDLNA ;;
    esac
}

# _media_ports KEY — the ports a media server serves other devices on: those
# its firewall item opens, and for Jellyfin also DLNA (1900/udp, a plugin).
_media_ports() {
    _fw_item_ports "$1"
    [[ "$1" == jellyfin ]] && echo "1900/udp"
    return 0
}

# _ctr_forwarder PROCESS — the process forwards a container's published port.
_ctr_forwarder() {
    case "$1" in
        docker-proxy|rootlessport|pasta|pasta.avx2|conmon|slirp4netns) return 0 ;;
    esac
    return 1
}

# _media_found KEY — the media server KEY was found on this PC (see
# _media_servers).
_media_found() {
    local key
    while IFS=$'\t' read -r key _; do [[ "$key" == "$1" ]] && return 0; done < <(_media_servers)
    return 1
}

# _media_found_ports — the ports of every media server found on this PC,
# space-separated ("" when none was found).
_media_found_ports() {
    local key out=""
    while IFS=$'\t' read -r key _; do
        [[ -n "$key" ]] && out+=" $(_media_ports "$key" | tr '\n' ' ')"
    done < <(_media_servers)
    printf '%s' "${out# }"
}

# _ctr_media_for_port PORT PROTO [PID] — the media server found running in
# a container on this PC (see _media_servers) whose ports include
# PORT/PROTO and that the forwarder PID forwards for; status 1 for none.
# Only for a container's forwarded port: a server found as a service or a
# Flatpak is matched by its own process instead. The forwarder is matched
# to the container by ID where its control group (or its parent's, conmon
# for rootlessport) names one (libpod-ID.scope, libpod-conmon-ID.scope,
# docker-ID.scope); a forwarder of another container is not the server's.
# Without an ID it is the server's only when exactly one media container
# found here serves that port. A container serves the host ports it
# publishes (its "cport:" in _media_servers: "-p 9000:8096" serves 9000,
# not 8096); only when the engine did not list them, the server's usual
# ports count instead.
_ctr_media_for_port() {
    local key why how h g cx cpub id p line path ppid="" n=0 one=""
    local re='(libpod-conmon-|libpod-|docker-)([0-9a-f]{12,64})\.scope(/|$)'
    local -a ids=() howa=()
    if [[ "${3:-}" =~ ^[0-9]+$ ]]; then
        ppid=$(timeout 2 awk '/^PPid:/ { print $2; exit }' "$(_r "/proc/$3/status")" 2>/dev/null) || ppid=""
        [[ "$ppid" =~ ^[0-9]+$ && "$ppid" -gt 1 ]] || ppid=""
        for p in "$3" $ppid; do
            while IFS= read -r line; do
                path="${line#*:}"; path="${path#*:}"
                [[ "$path" =~ $re ]] && ids+=("${BASH_REMATCH[2]}")
            done < <(timeout 2 head -c 65536 -- "$(_r "/proc/${p}/cgroup")" 2>/dev/null || true)
        done
    fi
    while IFS=$'\t' read -r key why how; do
        [[ -n "$key" && " $how " == *" ctr "* ]] || continue
        read -ra howa <<< "$how"
        for h in "${howa[@]}"; do
            [[ "$h" =~ ^cid:([0-9a-f]{12,64})$ ]] || continue
            cx="${BASH_REMATCH[1]}"; cpub=""
            for g in "${howa[@]}"; do [[ "$g" == "cport:${cx}:"* ]] && cpub="${g#"cport:${cx}:"}"; done
            if [[ -n "$cpub" ]]; then
                [[ "$cpub" != - ]] && _ports_cover "${cpub//,/ }" "$1" "$2" || continue
            else
                _ports_cover "$(_media_ports "$key" | tr '\n' ' ')" "$1" "$2" || continue
            fi
            for id in "${ids[@]}"; do
                [[ "$id" == "$cx"* || "$cx" == "$id"* ]] && { echo "$key"; return 0; }
            done
            n=$((n + 1)); one="$key"
        done
    done < <(_media_servers)
    [[ ${#ids[@]} -eq 0 && $n -eq 1 ]] && { echo "$one"; return 0; }
    return 1
}

# _pid_in_media PID HOW... — the process belongs to a media server the way
# it was found (see _media_servers): its control group is the server's
# service ("unit:NAME": the system's, system.slice/NAME; "uunit:NAME": the
# desktop user's, user@UID.service/app.slice/NAME), its Flatpak app's
# ("flatpak:APP", in the desktop user's user@UID.service) or a container's
# ("ctr": Docker or root's Podman in system.slice or machine.slice, rootless
# Podman or Docker in the desktop user's user@UID.service, or a Quadlet's
# UNIT.service/libpod-payload-ID). The container's ID (from the scope's
# name or the payload's) must be one of the "cid:ID" given: with none given,
# no container counts (a container of another image could be named so).
# A program's name alone says
# nothing: any program can be called "jellyfin"; nor does a unit or scope
# of that name in another account's session.
_pid_in_media() {
    local pid="$1" h line path rest n cx user="" cre='(docker|libpod)-([0-9a-f]{12,64})\.scope(/|$)'
    local pay='libpod-payload-([0-9a-f]{12,64})(/|$)' cids=" "
    shift
    [[ "$pid" =~ ^[0-9]+$ && $# -gt 0 ]] || return 1
    [[ "${DESKTOP_UID:-}" =~ ^[0-9]+$ ]] && user="/user.slice/user-${DESKTOP_UID}.slice/user@${DESKTOP_UID}.service/"
    for h in "$@"; do [[ "$h" =~ ^cid:([0-9a-f]{12,64})$ ]] && cids+="${BASH_REMATCH[1]} "; done
    while IFS= read -r line; do
        # "ID:CONTROLLERS:PATH" (cgroup v2: "0::PATH").
        path="${line#*:}"; path="${path#*:}"
        [[ "$path" == /* ]] || continue
        for h in "$@"; do
            case "$h" in
                unit:*)
                    # The system's: system.slice/NAME.
                    n="${h#unit:}"
                    [[ -n "$n" && "$n" != */* ]] || continue
                    rest="${path#/system.slice/}"
                    [[ "$rest" != "$path" && "${rest%%/*}" == "$n" ]] && return 0 ;;
                uunit:*)
                    # The desktop user's: user@UID.service/app.slice/NAME,
                    # or NAME right under user@UID.service.
                    n="${h#uunit:}"
                    [[ -n "$n" && "$n" != */* && -n "$user" && "$path" == "$user"* ]] || continue
                    rest="${path#"$user"}/"
                    [[ "$rest" == "${n}/"* || "$rest" == "app.slice/${n}/"* ]] && return 0 ;;
                flatpak:*)
                    [[ -n "$user" && "$path" == "$user"* ]] || continue
                    rest="/${path#"$user"}/"
                    [[ "$rest" =~ /app-flatpak-([^/]+)-[0-9]+\.scope/ && "${BASH_REMATCH[1]}" == "${h#flatpak:}" ]] && return 0 ;;
                ctr)
                    # Docker's or Podman's own scope (docker-ID.scope,
                    # libpod-ID.scope; /docker/ID on cgroup v1): its ID must
                    # be that of a container found (either may be the short
                    # form); without IDs found, no container counts.
                    rest=""
                    if [[ "$path" =~ ^/(system|machine)\.slice/(.*/)?${cre} ]]; then rest="${BASH_REMATCH[4]}"
                    elif [[ "$path" =~ ^/docker/([0-9a-f]{12,64})(/|$) ]]; then rest="${BASH_REMATCH[1]}"
                    elif [[ -n "$user" && "$path" == "$user"* && "/${path#"$user"}" =~ /${cre} ]]; then rest="${BASH_REMATCH[2]}"
                    fi
                    if [[ -n "$rest" ]]; then
                        for cx in $cids; do [[ "$rest" == "$cx"* || "$cx" == "$rest"* ]] && return 0; done
                        continue
                    fi
                    # Podman's --cgroups=split (Quadlet): the container runs
                    # in UNIT.service/libpod-payload-ID, root's in
                    # system.slice, the desktop user's in app.slice; it
                    # counts only when ID is that of a container found.
                    rest=""
                    if [[ "$path" =~ ^/system\.slice/[^/]+\.service/${pay} ]]; then rest="${BASH_REMATCH[1]}"
                    elif [[ -n "$user" && "$path" == "$user"* && "${path#"$user"}" =~ ^app\.slice/[^/]+\.service/${pay} ]]; then rest="${BASH_REMATCH[1]}"
                    fi
                    if [[ -n "$rest" ]]; then
                        for cx in $cids; do [[ "$rest" == "$cx"* || "$cx" == "$rest"* ]] && return 0; done
                    fi ;;
            esac
        done
    done < <(timeout 2 head -c 65536 -- "$(_r "/proc/${pid}/cgroup")" 2>/dev/null || true)
    return 1
}

# _media_server_of PROCESS PID — the media server found on this PC (see
# _media_servers) that this process is: its name is the server's
# (_media_proc) and it runs in that server's service, Flatpak or container.
# Status 1 for anything else.
_media_server_of() {
    local k key why how
    local -a howa=()
    k=$(_media_proc "$1") || return 1
    while IFS=$'\t' read -r key why how; do
        [[ "$key" == "$k" ]] || continue
        read -ra howa <<< "$how"
        _pid_in_media "$2" "${howa[@]}" && { echo "$k"; return 0; }
    done < <(_media_servers)
    return 1
}

# _proc_owner PID — the account a process runs as.
_proc_owner() { stat -c %U "/proc/$1" 2>/dev/null; }

# _listener_known PROCESS PORT [PROTO [PID]] — print a friendly name for
# expected desktop services (status 1 for anything else).
_listener_known() {
    local p="$1" port="$2" proto="${3:-}" pid="${4:-}" k
    # Browsers, Electron apps (Discord, VS Code, Spotify) and Chromecast
    # support listen for mDNS answers; the mdns firewall service covers it.
    if [[ "$proto" == "udp" && "$port" == "5353" ]]; then
        echo "mDNS device discovery"
        return 0
    fi
    # A media server is there for other devices when this PC is one: its
    # own ports are expected, other ports it opens are not. Only a server
    # found on this PC, run by its own service, Flatpak or container.
    if _media_proc "$p" > /dev/null; then
        if [[ "${USE_MEDIA:-0}" -eq 1 ]] && k=$(_media_server_of "$p" "$pid") && _ports_cover "$(_media_ports "$k" | tr '\n' ' ')" "$port" "$proto"; then
            echo "$(_media_name "$k") media server"
            return 0
        fi
        return 1
    fi
    # A container's published port; one of a media server found in a
    # container here (_ctr_media_for_port: "-p 9000:8096" serves 9000) is
    # named as that server.
    if _ctr_forwarder "$p"; then
        if k=$(_ctr_media_for_port "$port" "$proto" "$pid"); then
            echo "Container port (see the containers check) - $(_media_name "$k") media server"
        else
            echo "Container port (see the containers check)"
        fi
        return 0
    fi
    case "$p" in
        steam|steamwebhelper)          echo "Steam" ;;
        kdeconnectd|kdeconnect*)       echo "KDE Connect" ;;
        sunshine|Sunshine)             echo "Sunshine (see the game streaming check)" ;;
        avahi-daemon)                  echo "mDNS device discovery" ;;
        cupsd|cups-browsed)            echo "Printing" ;;
        systemd-resolve)               echo "Name resolution (LLMNR)" ;;
        sshd|sshd-session)             echo "SSH (see the SSH check)" ;;
        NetworkManager|dhclient|dhcpcd) echo "Network setup (DHCP)" ;;
        chronyd)                       echo "Time sync" ;;
        dnsmasq)                       echo "VM network DNS/DHCP" ;;
        tailscaled|zerotier-one)       echo "VPN" ;;
        localsend*|LocalSend*)         echo "LocalSend" ;;
        spotify)                       echo "Spotify device discovery" ;;
        smbd|nmbd|samba-dcerpcd|wsdd|wsdd2) [[ "$USE_SHARING" -eq 1 ]] && echo "File sharing (Samba)" || return 1 ;;
        syncthing)                     [[ "$USE_SHARING" -eq 1 ]] && echo "Syncthing" || return 1 ;;
        systemd)
            case "$port" in 22) echo "SSH (socket-activated)" ;; *) return 1 ;; esac ;;
        *) return 1 ;;
    esac
    return 0
}

# _addr_iface ADDRESS — the interface that holds ADDRESS (empty for wildcards).
_addr_iface() {
    case "$1" in 0.0.0.0|::|\*|"") return 0 ;; esac
    ip -o addr show 2>/dev/null | awk -v a="$1" '{ split($4, x, "/"); if (x[1] == a) { print $2; exit } }' || true
}

# _listener_reach PROTO ADDRESS PORT — who the firewall lets reach this
# socket, one line per way in:
#   srcs<TAB>SOURCES                       (when zones are bound to sources)
#   src<TAB>ZONE<TAB>VERDICT<TAB>SOURCES   devices from SOURCES, by ZONE
#   unread<TAB>ZONE                        an active zone that could not be
#                                          read (_FW_SRC_UNREAD): the devices
#                                          bound to it are not known, so
#                                          they count as reaching it
#   if<TAB>ZONE<TAB>VERDICT<TAB>LOCAL<TAB>IFACE   everyone else on IFACE
# VERDICT is "open" or "only SOURCE..." (see _fw_port_verdict); closed ways
# are left out. LOCAL is 1 when devices on IFACE's own network get ZONE
# (see _others_local), 0 when only routed or other ranges do.
_listener_reach() {
    local proto="$1" addr="${2%%%*}" port="$3" ifc z v v4=1 v6=1 srcs
    local -a ifcs=()
    local -A zseen=()
    _fw_running || return 0
    _fw_src_load
    case "$addr" in
        0.0.0.0) v6=0 ;;
        ::|\*|"") ;;
        ::ffff:*) v6=0 ;;
        *:*) v4=0 ;;
        *) v6=0 ;;
    esac
    ifc=$(_addr_iface "$addr")
    if [[ -n "$ifc" ]]; then
        _virtual_iface "$ifc" && return 0
        ifcs=("$ifc")
    else
        mapfile -t ifcs < <(_lan_ifaces)
    fi
    [[ -n "${ifcs[0]:-}" ]] || return 0
    srcs=$(_fw_all_sources)
    [[ -n "$srcs" ]] && printf 'srcs\t%s\n' "$srcs"
    while IFS= read -r z; do
        [[ -n "$z" ]] || continue
        v=$(_fw_port_verdict "$z" "$port" "$proto" "$addr")
        [[ "$v" == closed ]] || printf 'src\t%s\t%s\t%s\n' "$z" "$v" "${_FW_SRC[$z]}"
    done < <(printf '%s\n' "${!_FW_SRC[@]}" | sort)
    # A zone that cannot be read may be bound to addresses and open the
    # port to them: fail safe, the port counts as reachable through it.
    for z in "${_FW_SRC_UNREAD[@]}"; do
        printf 'unread\t%s\n' "$z"
    done
    for ifc in "${ifcs[@]}"; do
        [[ -n "$ifc" ]] || continue
        z=$(_fw_zone_of "$ifc")
        [[ -n "$z" && -z "${zseen[$z]:-}" ]] || continue
        zseen["$z"]=1
        # A zone that cannot be read counts as open: the port is reported
        # as reachable (and the fix reads the zone again, leaving it to
        # manual steps when it still cannot), never passed over as closed.
        if _fw_zone_load "$z"; then v=$(_fw_port_verdict "$z" "$port" "$proto" "$addr"); else v=open; fi
        [[ "$v" == closed ]] || printf 'if\t%s\t%s\t%s\t%s\n' "$z" "$v" "$(_others_local "$ifc" "$v4" "$v6" "$srcs")" "$ifc"
    done
    return 0
}

# _narrow_sources SOURCE... — every SOURCE is a single device: the same
# test as _few_sources (a single address, a MAC address as "mac:..." of a
# rule or bare as a zone lists it, or an ipset of single devices): the
# person allowed these on purpose. A network, even an IPv4 /24 or an IPv6
# /64 (every device on a home network), an ipset that holds networks or
# cannot be read, a whole address family, a "not ...", a destination, or
# anything that is not a valid address is not narrow.
_narrow_sources() { _few_sources "$@"; }

# _few_sources SOURCE... — every SOURCE is one device: a single address
# (IPv4 /32, IPv6 /128, or no prefix; a dotted netmask read as its
# prefix), a MAC address or an ipset of such (_fw_ipset_few). A network,
# even a /24 (every device on a home LAN, the PC's own connected subnet
# included), is not "a few devices".
_few_sources() {
    local s cidr
    [[ $# -gt 0 ]] || return 1
    for s in "$@"; do
        case "$s" in
            mac:*) _fw_src_mac "${s#mac:}" || return 1; continue ;;
            ipset:*) _fw_ipset_few "${s#ipset:}" || return 1; continue ;;
            not:*|destination|IPv4|IPv6) return 1 ;;
        esac
        _fw_src_mac "$s" && continue
        cidr=$(_fw_src_ip "$s") || return 1
        [[ "$cidr" == */32 && "$cidr" != *:* ]] || [[ "$cidr" == */128 && "$cidr" == *:* ]] || return 1
    done
    return 0
}

# _fw_ipset_few NAME — the ipset NAME holds single devices only, as saved
# and as the firewall runs now (entries added at run time count too): its
# type is hash:ip or hash:mac, and every entry of both lists is one address
# (no prefix, or /32 or /128) or one MAC address. Any other type (hash:net,
# a range, ...), an entry that is a network, an ipset that cannot be read
# (saved or running), a netmask= option other than 32 or 128 (each entry
# then stands for a network) or a timeout= option (its entries are added
# for a while, not saved: nothing here says who they are) is not, nor is
# one with no saved entry (empty, or filled only at run time). The entries
# may go on over the lines after "entries:", up to the next field: only the
# fields firewall-cmd --info-ipset writes (type, options, entries; summary
# and description with -v) start one, so a wrapped MAC or IPv6 entry
# ("aa:bb:...", "ab::/16") is an entry. Read once per ipset per run
# (_FW_IPSET_FEW: "1" for yes, "0" for no); call it directly, not in
# $(...), for the answer to be kept.
declare -gA _FW_IPSET_FEW=()
_fw_ipset_few() {
    [[ -n "$1" ]] || return 1
    if [[ -z "${_FW_IPSET_FEW[$1]+x}" ]]; then
        if _fw_ipset_few_read "$1"; then _FW_IPSET_FEW["$1"]=1; else _FW_IPSET_FEW["$1"]=0; fi
    fi
    [[ "${_FW_IPSET_FEW[$1]}" == 1 ]]
}
_fw_ipset_few_read() {
    local info rt line key val type="" t isopts="" ents="" saved="" o e cidr pass
    info=$(firewall-cmd --permanent --info-ipset="$1" 2>/dev/null) || return 1
    rt=$(firewall-cmd --info-ipset="$1" 2>/dev/null) || return 1
    for pass in saved running; do
        key=""; t=""
        [[ "$pass" == running ]] && info="$rt"
        while IFS= read -r line; do
            if [[ "$line" =~ ^[[:space:]]*(type|options|entries|summary|description):([[:space:]]+(.*))?$ ]]; then
                key="${BASH_REMATCH[1]}"; val="${BASH_REMATCH[3]}"
                [[ "$key" == type && -z "$t" ]] && t="${val//[[:space:]]/}"
            else
                # The name on the first line, or a field going on over lines.
                val="$line"
            fi
            case "$key" in
                options) isopts+=" ${val}" ;;
                entries) ents+=" ${val}" ;;
            esac
        done <<< "$info"
        [[ "$t" == hash:ip || "$t" == hash:mac ]] || return 1
        [[ -z "$type" || "$t" == "$type" ]] || return 1
        type="$t"
        [[ "$pass" == saved ]] && saved="$ents"
    done
    [[ -n "${saved//[[:space:]]/}" ]] || return 1
    for o in $isopts; do
        case "$o" in
            netmask=*) [[ "${o#netmask=}" == 32 || "${o#netmask=}" == 128 ]] || return 1 ;;
            timeout=*) return 1 ;;
        esac
    done
    for e in $ents; do
        if [[ "$type" == hash:mac ]]; then
            _fw_src_mac "$e" || return 1
            continue
        fi
        cidr=$(_fw_src_ip "$e") || return 1
        [[ "$cidr" == */32 && "$cidr" != *:* ]] || [[ "$cidr" == */128 && "$cidr" == *:* ]] || return 1
    done
    return 0
}

# ====================== REACHABILITY (lib/fwreach.py) ======================
# Which listening sockets other devices can reach is what lib/fwreach.py
# finds in the live nftables ruleset (firewall redesign plan, section 1).
# It is run once per run, by root, for every socket (_fwr_load); its TSV
# records are kept here:
#   _FWR_LST[ID]   the socket: proto, address, port, process, pid and "lo"
#                  for a loopback one, or "x" for a port nothing listens on
#                  (the port fix asks about those too), tab-separated
#   _FWR_ID[KEY]   the first ID of "proto|address|port"
#   _FWR_V[ID]     open, limited (single devices only), closed or unknown
#   _FWR_W[ID]     its ways in (W records without "W" and the ID), one a line
#   _FWR_K[ID]     the accept of each single device that keeps access when
#                  the port is blocked (K records), one a line
#   _FWR_DRIFT     what differs between the running firewall and the saved
#                  settings (D records); _FWR_NOTES the helper's notes
#   _FWR_KEY       the sockets (and ports) it was asked about
#   _FWR_FWD       firewalld: running, stopped or unread (the bsc-block fix
#                  needs it running)
#   _FWR_ENGINE    "nft" when the ruleset was read; anything else (the
#                  helper failed, timed out, printed nothing) makes every
#                  socket "unknown": "may be reachable", never "closed",
#                  and no fix (_FWR_WHY says why)
# Older bash firewall model functions above and below are no longer used
# for listening sockets; the zone findings still use them until they move
# to the helper too (plan phases 6 and 7).
declare -ga _FWR_LST=() _FWR_DRIFT=() _FWR_NOTES=()
declare -gA _FWR_ID=() _FWR_V=() _FWR_W=() _FWR_K=() _FWR_ONE=()
_FWR_DONE=0
_FWR_KEY=""
_FWR_ENGINE=""
_FWR_FWD=""
_FWR_WHY=""
_FWR_SPEC=""
_FWR_LAN=""

# _fwr_run SPEC IFACES — the helper's TSV report for these sockets ("ID:proto:
# address:port,...") and LAN interfaces (comma-separated). Nothing when it
# fails: the callers treat that as "could not be read".
_fwr_run() {
    timeout 60 python3 -I "${SCRIPT_DIR}/lib/fwreach.py" report --listeners "$1" --lan "$2" 2>> "${RUN_LOG:-/dev/null}" || true
}

# _fwr_gate create|use — the helper's plan-time check that the bsc-block fix
# may go ahead (plan 2.1): "ok<TAB>MODE", or "refused<TAB>WHY"; "N<TAB>note"
# lines before it.
_fwr_gate() {
    timeout 60 python3 -I "${SCRIPT_DIR}/lib/fwreach.py" gate "$1" 2>> "${RUN_LOG:-/dev/null}" || true
}

# _fwr_spec_ok PROTO ADDRESS PORT — the socket can be passed to the helper
# (its --listeners form); one that cannot stays "unknown".
_fwr_spec_ok() {
    [[ "$1" =~ ^(tcp|udp)$ && "$2" =~ ^[0-9A-Fa-f.:*]+(%[A-Za-z0-9_.@-]{1,15})?$ && "$3" =~ ^[0-9]{1,5}$ ]] \
        && (( 10#$3 >= 1 && 10#$3 <= 65535 ))
}

# _fwr_lan — the LAN interfaces for the helper, comma-separated (_lan_ifaces;
# a name the helper would not take is left out).
_fwr_lan() {
    local ifc out=""
    while IFS= read -r ifc; do
        [[ "$ifc" =~ ^[A-Za-z0-9_.@:+-]{1,15}$ ]] && out+="${out:+,}${ifc}"
    done < <(_lan_ifaces)
    printf '%s' "$out"
}

# _fwr_reset — forget what the helper said (after a change to the firewall,
# and in a check run again after a fix).
_fwr_reset() {
    _FWR_DONE=0; _FWR_LST=(); _FWR_ID=(); _FWR_V=(); _FWR_W=(); _FWR_K=(); _FWR_ONE=()
    _FWR_DRIFT=(); _FWR_NOTES=(); _FWR_ENGINE=""; _FWR_WHY=""; _FWR_SPEC=""; _FWR_LAN=""; _FWR_KEY=""; _FWR_FWD=""
}

# _fwr_load [PORT/PROTO...] — ask the helper once per run about every
# listening socket (loopback ones too) and keep its answer (see above);
# again only when the sockets are not the same any more (or after
# _fwr_reset). Each PORT/PROTO given that nothing listens on is asked about
# as a socket on every address ("x"). Call it directly, not in $(...), so
# the answer is kept.
_fwr_load() {
    local line proto addr port proc pid lo n=0 pp spec="" sid lst
    local -a rec=()
    local -A have=() inspec=()
    lst=$(_listeners lo)
    [[ "$_FWR_DONE" == 1 && "$_FWR_KEY" == "${lst}"$'\n'"$*" ]] && return 0
    _fwr_reset
    _FWR_DONE=1
    _FWR_KEY="${lst}"$'\n'"$*"
    while IFS= read -r line; do
        IFS=$'\x1f' read -r proto addr port proc pid lo <<< "${line//$'\t'/$'\x1f'}"
        [[ -n "$port" ]] || continue
        n=$((n + 1))
        _FWR_LST[n]="$line"
        [[ -n "${_FWR_ID["${proto}|${addr}|${port}"]:-}" ]] || _FWR_ID["${proto}|${addr}|${port}"]=$n
        have["${port}/${proto}"]=1
    done <<< "$lst"
    for pp in "$@"; do
        [[ "$pp" =~ ^[0-9]{1,5}/(tcp|udp)$ && -z "${have[$pp]:-}" ]] || continue
        have["$pp"]=1
        n=$((n + 1))
        _FWR_LST[n]="${pp#*/}"$'\t*\t'"${pp%/*}"$'\t?\t\tx'
    done
    for ((sid = 1; sid <= n; sid++)); do
        IFS=$'\x1f' read -r proto addr port _ <<< "${_FWR_LST[sid]//$'\t'/$'\x1f'}"
        # At most 512 sockets (the helper's limit); the others stay unknown.
        (( ${#inspec[@]} < 512 )) && _fwr_spec_ok "$proto" "$addr" "$port" || continue
        inspec["$sid"]=1
        spec+="${spec:+,}${sid}:${proto}:${addr}:${port}"
    done
    _FWR_SPEC="$spec"
    _FWR_LAN=$(_fwr_lan)
    [[ -n "$spec" ]] || return 0
    while IFS= read -r line; do
        IFS=$'\x1f' read -r -a rec <<< "${line//$'\t'/$'\x1f'}"
        case "${rec[0]:-}" in
            S)
                case "${rec[1]:-}" in
                    engine) _FWR_ENGINE="${rec[2]:-}"; _FWR_WHY="${rec[3]:-}" ;;
                    firewalld) _FWR_FWD="${rec[2]:-}" ;;
                esac ;;
            L)
                [[ -n "${inspec[${rec[1]:-x}]:-}" ]] || continue
                case "${rec[2]:-}" in open|limited|closed|unknown) _FWR_V["${rec[1]}"]="${rec[2]}" ;; *) _FWR_V["${rec[1]}"]=unknown ;; esac ;;
            W) [[ -n "${inspec[${rec[1]:-x}]:-}" ]] && _FWR_W["${rec[1]}"]+="${line#W$'\t'"${rec[1]}"$'\t'}"$'\n' ;;
            K) [[ -n "${inspec[${rec[1]:-x}]:-}" ]] && _FWR_K["${rec[1]}"]+="${rec[2]:-}"$'\n' ;;
            D) _FWR_DRIFT+=("${rec[1]:-}") ;;
            N) _FWR_NOTES+=("${rec[1]:-}") ;;
        esac
    done < <(_fwr_run "$spec" "$_FWR_LAN")
    return 0
}

# _fwr_ways ID — the W records of socket ID, their fields split by \x1f
# (so an empty field is kept), one a line.
_fwr_ways() {
    local w="${_FWR_W[$1]:-}"
    printf '%s' "${w//$'\t'/$'\x1f'}"
}

# _fwr_sock ID — socket ID's fields (see _FWR_LST), split by \x1f.
_fwr_sock() {
    local w="${_FWR_LST[$1]:-}"
    printf '%s' "${w//$'\t'/$'\x1f'}"
}

# _fwr_verdict ID — what the helper said about socket ID: open, limited,
# closed or unknown (when the ruleset could not be read, or nothing was said).
_fwr_verdict() {
    if [[ "$_FWR_ENGINE" == nft ]]; then printf '%s' "${_FWR_V[$1]:-unknown}"; else printf 'unknown'; fi
}

# _fwr_owner KIND NAME — who let a way in, as the findings say it: "zone
# 'public'", "policy 'allow-x'", "the target of zone 'trusted'", "table ip
# foo"; empty when no rule did.
_fwr_owner() {
    case "$1" in
        zone)   printf 'zone %s' "$(_zone_shown "$2")" ;;
        policy) printf 'policy %s' "$(_zone_shown "$2")" ;;
        target) printf 'the target of zone %s' "$(_zone_shown "$2")" ;;
        table)  [[ "$2" == - ]] || printf 'table %s' "$2" ;;
        *)      printf '%s' "$2" ;;
    esac
}

# _fwr_how ID — who can reach socket ID and through what, for its line in
# the finding: "from any address (zone 'FedoraWorkstation', port range
# 1025-65535/tcp); through forwarded port 8080/tcp (zone public): remove the
# forward-port by hand". Ways the helper could not be sure of say "maybe".
_fwr_how() {
    local id="$1" kind name ifc fam src wh part own mby
    local -a parts=()
    local -A seenp=()
    if [[ "$_FWR_ENGINE" != nft ]]; then
        printf 'may be reachable (the firewall rules could not be read)'
        return 0
    fi
    while IFS=$'\x1f' read -r kind name ifc fam src wh; do
        [[ -n "$kind" ]] || continue
        # A way the helper is not sure of ("... (maybe)").
        mby=""
        if [[ "$wh" == *"(maybe)" ]]; then
            wh="${wh%"(maybe)"}"; wh="${wh% }"; mby="maybe "
        fi
        case "$kind" in
            dnat)    part="through ${wh} (${name}): remove the forward-port by hand" ;;
            unknown) part="maybe through a rule that cannot be evaluated (${name})" ;;
            *)
                own=$(_fwr_owner "$kind" "$name")
                case "$src" in
                    any) part="from any address" ;;
                    any\ except\ *) part="from any address except ${src#any except }" ;;
                    *) part="from ${src}" ;;
                esac
                if [[ -z "$own" && "$wh" == "no rule"* ]]; then
                    part+=": no firewall rule stops it"
                elif [[ -n "${own}${wh}" ]]; then
                    part+=" (${own}${own:+${wh:+, }}${wh})"
                fi ;;
        esac
        part="${mby}${part}"
        [[ -z "${seenp[$part]:-}" ]] || continue
        seenp["$part"]=1
        parts+=("$part")
    done <<< "$(_fwr_ways "$id")"
    # Not sure, and no way above says why: said once.
    if [[ "$(_fwr_verdict "$id")" == unknown && " ${parts[*]} " != *" maybe "* ]]; then
        parts=("may be reachable: some firewall rules cannot be evaluated" "${parts[@]}")
    fi
    _join '; ' "${parts[@]}"
}

# _fwr_blockable ID — socket ID is open and the bsc-block fix can close it:
# the helper read the ruleset and is sure of every way in (none "maybe",
# none it could not evaluate), and at least one way is not a forwarded port
# (firewalld lets those in before any policy: removed by hand).
_fwr_blockable() {
    local kind wh direct=0
    [[ "$(_fwr_verdict "$1")" == open ]] || return 1
    while IFS=$'\x1f' read -r kind _ _ _ _ wh; do
        [[ -n "$kind" ]] || continue
        [[ "$kind" == unknown || "$wh" == *"(maybe)" ]] && return 1
        [[ "$kind" == dnat ]] || direct=1
    done <<< "$(_fwr_ways "$1")"
    (( direct ))
}

# _fwr_dnat ID — "PORT/PROTO<FROM" for each forwarded port that reaches
# socket ID (the helper's W records of kind dnat), one a line.
_fwr_dnat() {
    local kind wh proto port
    IFS=$'\x1f' read -r proto _ port _ <<< "$(_fwr_sock "$1")"
    while IFS=$'\x1f' read -r kind _ _ _ _ wh; do
        [[ "$kind" == dnat && "$wh" =~ ^forwarded\ port\ ([0-9]{1,5})/(tcp|udp)$ ]] || continue
        printf '%s/%s<%s\n' "$port" "$proto" "${BASH_REMATCH[1]}"
    done <<< "$(_fwr_ways "$1")"
}

# _fwr_one PROTO ADDRESS PORT — ask the helper about one socket that the
# run's answer does not have; kept in _FWR_ONE. Call it directly.
_fwr_one() {
    local k="${1}|${2}|${3}" line v="" eng=""
    local -a rec=()
    _FWR_ONE["$k"]=unknown
    _fwr_spec_ok "$1" "$2" "$3" || return 0
    while IFS= read -r line; do
        IFS=$'\x1f' read -r -a rec <<< "${line//$'\t'/$'\x1f'}"
        case "${rec[0]:-}" in
            S) [[ "${rec[1]:-}" == engine ]] && eng="${rec[2]:-}" ;;
            L) [[ "${rec[1]:-}" == 1 ]] && v="${rec[2]:-}" ;;
        esac
    done < <(_fwr_run "1:${1}:${2}:${3}" "$(_fwr_lan)")
    [[ "$eng" == nft && "$v" =~ ^(open|limited|closed)$ ]] && _FWR_ONE["$k"]="$v"
    return 0
}

# _reachable PROTO ADDRESS PORT — true when some other device may reach this
# socket: the helper says open, limited or unknown (never "not reachable"
# when it cannot tell). A socket not in the run's answer is asked about on
# its own. Call it directly, not in $(...), so the answers are kept.
_reachable() {
    local k="${1}|${2}|${3}" id v
    _fwr_load
    id="${_FWR_ID[$k]:-}"
    if [[ -n "$id" ]]; then
        v=$(_fwr_verdict "$id")
    else
        [[ -n "${_FWR_ONE[$k]+x}" ]] || _fwr_one "$1" "$2" "$3"
        v="${_FWR_ONE[$k]}"
    fi
    [[ "$v" != closed ]]
}

# _listener_zones ADDRESS — the firewall zones that filter traffic to a
# socket on ADDRESS: the zone of the interface holding it, or of every real
# network interface for a wildcard address.
_listener_zones() {
    local ifc z
    local -A seen=()
    ifc=$(_addr_iface "${1%%%*}")
    if [[ -n "$ifc" ]]; then
        _virtual_iface "$ifc" && return 0
        _fw_zone_of "$ifc"; echo
        return 0
    fi
    while IFS= read -r ifc; do
        [[ -n "$ifc" ]] || continue
        z=$(_fw_zone_of "$ifc")
        [[ -n "$z" && -z "${seen[$z]:-}" ]] || continue
        seen["$z"]=1
        printf '%s\n' "$z"
    done < <(_lan_ifaces)
    return 0
}

# _fw_port_entry ENTRY — ENTRY is a single port or a narrow range
# ("8001/tcp", "6000-6010/udp") that a zone can open on its own, every
# port in 1-65535.
_fw_port_entry() {
    [[ "$1" =~ ^([0-9]+)(-([0-9]+))?/(tcp|udp|sctp|dccp)$ ]] || return 1
    local lo="${BASH_REMATCH[1]}" hi="${BASH_REMATCH[3]:-${BASH_REMATCH[1]}}"
    # Ports 1-65535 only, a range low to high, written without leading
    # zeros ("080" is not how firewalld lists a port; more than five digits
    # is never a port).
    [[ ! "$lo" =~ ^0[0-9] && ! "$hi" =~ ^0[0-9] ]] || return 1
    [[ ${#lo} -le 5 && ${#hi} -le 5 ]] || return 1
    (( 10#$lo >= 1 && 10#$hi <= 65535 && 10#$lo <= 10#$hi )) || return 1
    [[ -z "$(_wide_ranges "$1")" ]]
}

# _fw_rich_accepts ZONE PORT PROTO — an accept rich rule of ZONE lets
# PORT/PROTO in (from some or all sources). A rule that names no port,
# service or protocol accepts every port; it counts as covering.
_fw_rich_accepts() {
    local z="$1" port="$2" proto="$3" rule
    while IFS= read -r rule; do
        # The action word, read outside quoted values (a log prefix may say
        # "accept").
        _fw_rule_split "$rule"
        [[ " $_FR_BARE " =~ \ accept(\ |$) ]] || continue
        # One about loopback only lets no other device in (_fw_split_loopback).
        _fw_split_loopback && continue
        _fw_split_hits "$port" "$proto" && return 0
    done < <(awk '
        { line = $0; sub(/^[ \t]+/, "", line) }
        /^\t/ { if (in_rich && line != "") print line; next }
        { in_rich = (index(line, "rich rules:") == 1)
          if (in_rich) { v = line; sub(/^rich rules:[ \t]*/, "", v); if (v != "") print v } }' \
        <<< "${_FW_ZONE_ALL[$z]:-}" 2>/dev/null || true)
    return 1
}

# _fw_rich_rules ZONE — ZONE's rich rules, one per line. Status 1, printing
# nothing, when the zone cannot be read: callers that must not take that
# for "no rules" read the zone first (_fw_zone_load) and decide.
_fw_rich_rules() {
    _fw_zone_load "$1" || return 1
    awk '
        { line = $0; sub(/^[ \t]+/, "", line); sub(/[ \t]+$/, "", line) }
        /^\t/ { if (in_rich && line != "") print line; next }
        { in_rich = (index(line, "rich rules:") == 1)
          if (in_rich) { v = line; sub(/^rich rules:[ \t]*/, "", v); if (v != "") print v } }' \
        <<< "${_FW_ZONE_ALL[$1]:-}" 2>/dev/null || true
}

# _fw_zone_allows ZONE PORT PROTO — ZONE's own ports, services or whole
# protocols let PORT/PROTO in (its target and rich rules aside).
_fw_zone_allows() {
    local z="$1" port="$2" proto="$3" svc p
    _ports_cover "$(_fw_zone_field "$z" ports)" "$port" "$proto" && return 0
    for svc in $(_fw_zone_field "$z" services); do
        _ports_cover "$(_fw_service_ports "$svc")" "$port" "$proto" && return 0
    done
    for p in $(_fw_zone_field "$z" protocols); do [[ "$p" == "$proto" ]] && return 0; done
    return 1
}

# _fw_rule_split RULE — split a rich rule into words (_FR_TOK): a word
# outside quotes as it is ("source", "NOT", "accept"), an attribute as
# NAME=VALUE with its quotes taken off (a backslash in a quoted value keeps
# the next character), a quoted value with no name as "=VALUE". _FR_BARE is
# the rule with every value emptied (NAME=""), so a word inside a quoted
# value (a log prefix may say "source address=...", "reject" or
# "destination") is never read as an element or an action.
_FR_TOK=(); _FR_BARE=""
_fw_rule_split() {
    local s="$1 " c key="" val="" word="" i inq=0 esc=0 attr=0
    _FR_TOK=(); _FR_BARE=""
    for (( i = 0; i < ${#s}; i++ )); do
        c="${s:i:1}"
        if (( inq )); then
            if (( esc )); then val+="$c"; esc=0
            elif [[ "$c" == "\\" ]]; then esc=1
            elif [[ "$c" == '"' ]]; then inq=0
            else val+="$c"; fi
        elif [[ "$c" == '"' ]]; then
            inq=1
            (( attr )) || { attr=1; key="$word"; word=""; }
        elif [[ "$c" == [[:space:]] ]]; then
            if (( attr )); then _FR_TOK+=("${key}=${val}"); _FR_BARE+="${key}=\"\" "
            elif [[ -n "$word" ]]; then _FR_TOK+=("$word"); _FR_BARE+="${word} "; fi
            key=""; val=""; word=""; attr=0
        elif (( attr )); then val+="$c"
        elif [[ "$c" == "=" ]]; then attr=1; key="$word"; word=""
        else word+="$c"; fi
    done
    # A quote left open takes the rest of the rule as its value.
    if (( attr )); then _FR_TOK+=("${key}=${val}"); _FR_BARE+="${key}=\"\""; fi
    _FR_BARE="${_FR_BARE% }"
}

# _fw_elem NAME — find element NAME (a word outside quotes, so not one
# inside a log prefix) in the rule _fw_rule_split last split: sets _FE_NOT
# (1 when "NOT" follows it) and _FE_ATTR, the NAME=VALUE attributes after
# it. Status 1 when the rule has no such element.
_FE_NOT=0; _FE_ATTR=()
_fw_elem() {
    local i j n=${#_FR_TOK[@]}
    _FE_NOT=0; _FE_ATTR=()
    for (( i = 0; i < n; i++ )); do
        [[ "${_FR_TOK[i]}" == "$1" ]] || continue
        j=$((i + 1))
        if [[ "${_FR_TOK[j]:-}" =~ ^[Nn][Oo][Tt]$ ]]; then _FE_NOT=1; j=$((j + 1)); fi
        while (( j < n )) && [[ "${_FR_TOK[j]}" == ?*=* ]]; do
            _FE_ATTR+=("${_FR_TOK[j]}"); j=$((j + 1))
        done
        return 0
    done
    return 1
}

# _fw_attr NAME — the value of attribute NAME of the element _fw_elem
# found, in _FA_VAL; status 1 when it has none.
_FA_VAL=""
_fw_attr() {
    local a
    _FA_VAL=""
    for a in "${_FE_ATTR[@]}"; do
        [[ "${a%%=*}" == "$1" ]] || continue
        _FA_VAL="${a#*=}"; return 0
    done
    return 1
}

# _fw_rule_family — the family="ipv4" or "ipv6" of the rule _fw_rule_split
# last split ("ipv4", "ipv6"), in _FA_VAL; status 1 when it has none.
_fw_rule_family() {
    local t
    _FA_VAL=""
    for t in "${_FR_TOK[@]}"; do
        [[ "$t" =~ ^family=(ipv[46])$ ]] || continue
        _FA_VAL="${BASH_REMATCH[1]}"; return 0
    done
    return 1
}

# _fw_rule_hits RULE PORT PROTO — the rich rule is about PORT/PROTO:
# it names it (port, or a service that has it), its protocol, or no port,
# service or protocol at all (then it is about every port). The element is
# read outside quoted values (a log prefix may name one), and "source-port"
# or "forward-port" is not "port".
_fw_rule_hits() {
    _fw_rule_split "$1"
    _fw_split_hits "$2" "$3"
}

# _fw_split_hits PORT PROTO — _fw_rule_hits for the rule _fw_rule_split
# last split. A port element is read by its attributes, in any order; one
# without a port or a protocol does not decide (it is not about every port).
_fw_split_hits() {
    local port="$1" proto="$2" bare=" ${_FR_BARE} " p
    if _fw_elem port; then
        _fw_attr port || return 1
        [[ "$_FA_VAL" =~ ^[0-9]+(-[0-9]+)?$ ]] || return 1
        p="$_FA_VAL"
        _fw_attr protocol || return 1
        [[ "$_FA_VAL" =~ ^[a-z]+$ ]] || return 1
        _ports_cover "${p}/${_FA_VAL}" "$port" "$proto"
    elif _fw_elem service; then
        _fw_attr name || return 1
        [[ "$_FA_VAL" =~ $_FW_SVC_RE ]] || return 1
        _ports_cover "$(_fw_service_ports "$_FA_VAL")" "$port" "$proto"
    elif _fw_elem protocol; then
        _fw_attr value || return 1
        [[ "$_FA_VAL" == "$proto" ]]
    elif [[ "$bare" =~ \ (icmp-block|icmp-type|masquerade|forward-port|source-port|tcp-mss-clamp)[\ =] ]]; then
        return 1
    else
        return 0
    fi
}

# _fw_rule_eval RULE PORT PROTO — a rich rule that decides about PORT/PROTO:
# sets _FV_ACT (accept, reject or drop: the action word, read outside
# quoted values, as a log prefix may say "reject") and _FV_WHO (the
# sources it is limited to: "10.0.0.5", "not:10.0.0.0/8", "ipset:NAME",
# "mac:...", "IPv4", "IPv6" (a family alone, or a /0 source address),
# "destination"; empty for everyone). A netmask written out
# ("0.0.0.0/0.0.0.0") is read as its prefix length. Status 1
# when it does not decide: about other ports, no action (only a log), a
# reject or drop with a limit and no source (which may let some
# connections through), or a rule about no address (_FV_NOBODY).
_FV_ACT=""; _FV_WHO=""

# _fw_mask_prefix MASK — the prefix length of a dotted IPv4 netmask
# ("255.255.255.0" is 24); status 1 when it is not one (a gap in its bits).
_fw_mask_prefix() {
    local o b n=0 zero=0
    [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    for o in "${BASH_REMATCH[@]:1}"; do
        (( 10#$o <= 255 )) || return 1
        for (( b = 7; b >= 0; b-- )); do
            if (( (10#$o >> b) & 1 )); then (( zero )) && return 1; n=$((n + 1)); else zero=1; fi
        done
    done
    printf '%s' "$n"
}

# _fw_who_everyone WHO — an accept from WHO (see _fw_rule_eval) is as good
# as one from everyone: no source, one address family, every address but
# some, a destination only, or any network (_narrow_sources: single devices
# only; "0.0.0.0/1", "10.0.0.0/8", even a /24, a whole home network). A reject cannot shut out what such a rule
# lets in, so the port is not blocked by one and the rule is not copied.
_fw_who_everyone() {
    case "$1" in ""|IPv4|IPv6|not:*|destination) return 0 ;; esac
    ! _narrow_sources "$1"
}

# _fw_who_named WHO — WHO (see _fw_rule_eval) names the sources a rule is
# about: an address, a network, an ipset or a MAC address, not inverted and
# not a whole family. A reject or drop from WHO shuts out only those;
# any other ("", a family, "not ...", a destination only) shuts out every
# address, or every one but some.
_fw_who_named() {
    case "$1" in ""|IPv4|IPv6|not:*|destination) return 1 ;; esac
    return 0
}

# _fw_verdict_wide VERDICT — a _fw_port_verdict that lets everyone in:
# "open", or "only ..." from sources that are not single devices
# (_narrow_sources: a family, a network, "not ...").
_fw_verdict_wide() {
    [[ "$1" == open ]] && return 0
    [[ "$1" == "only "* ]] || return 1
    # shellcheck disable=SC2086
    ! _narrow_sources ${1#only }
}

# _fw_deny_whole WHO — a reject or drop from WHO (see _fw_rule_eval), the
# rule _fw_rule_split last split, shuts out every address of the families
# it is about: it names no source and no destination ("", both families),
# or one whole family and no destination ("IPv4" or "IPv6": a family
# alone, or a source address of "0.0.0.0/0" or "::/0"). A deny that names
# any other source - a single device, a /24 or a wider network, "not ...",
# an ipset or a MAC address - shuts out only those, so it never closes
# what the zone opens to everyone else.
_fw_deny_whole() {
    case "$1" in ""|IPv4|IPv6) ;; *) return 1 ;; esac
    ! _fw_elem destination
}

# _fw_split_spans LO HI PROTO — the rule _fw_rule_split last split is about
# every port of LO-HI/PROTO: it names no port, service or protocol, names
# that protocol, or a port range or one entry of its service spans them.
_fw_split_spans() {
    local lo="$1" hi="$2" proto="$3" bare=" ${_FR_BARE} " e p
    if _fw_elem port; then
        _fw_attr port || return 1; p="$_FA_VAL"
        _fw_attr protocol || return 1
        [[ "$_FA_VAL" == "$proto" && "$p" =~ ^([0-9]{1,5})(-([0-9]{1,5}))?$ ]] || return 1
        (( 10#${BASH_REMATCH[1]} <= lo && 10#${BASH_REMATCH[3]:-${BASH_REMATCH[1]}} >= hi ))
    elif _fw_elem service; then
        _fw_attr name || return 1
        [[ "$_FA_VAL" =~ $_FW_SVC_RE ]] || return 1
        for e in $(_fw_service_ports "$_FA_VAL"); do
            [[ "${e##*/}" == "$proto" && "${e%/*}" =~ ^([0-9]{1,5})(-([0-9]{1,5}))?$ ]] || continue
            (( 10#${BASH_REMATCH[1]} <= lo && 10#${BASH_REMATCH[3]:-${BASH_REMATCH[1]}} >= hi )) && return 0
        done
        return 1
    elif _fw_elem protocol; then
        _fw_attr value || return 1
        [[ "$_FA_VAL" == "$proto" ]]
    elif [[ "$bare" =~ \ (icmp-block|icmp-type|masquerade|forward-port|source-port|tcp-mss-clamp)[\ =] ]]; then
        return 1
    else
        return 0
    fi
}

# _fw_range_denied ZONE LO-HI PROTO — reject or drop rules of ZONE at
# priority 0 or below, with no limit, that shut out every address
# (_fw_deny_whole) from every port of LO-HI/PROTO (_fw_split_spans), with
# nothing letting everyone in to LO before them: firewalld checks those
# rules before the zone's ports and services, so the range is not open.
# Every address means one rule with no source, no destination and no
# family, or one rule for each family (IPv4 and IPv6, a family alone or a
# /0 source address), each with no accept from everyone
# (_fw_who_everyone) for LO before it (a lower priority, or the same one
# below 0). A single family leaves the other one in; a deny that names a
# source, even a /24 or a wider network, leaves everyone else in. Then
# _fw_port_verdict on LO, which reads deny rules the same way, confirms it
# (it must not let everyone in, _fw_verdict_wide).
_fw_range_denied() {
    local z="$1" lo="${2%-*}" hi="${2#*-}" proto="$3" d r pd pa dwho fams=" "
    local -a rules=()
    [[ "$lo" =~ ^[0-9]{1,5}$ && "$hi" =~ ^[0-9]{1,5}$ ]] || return 1
    mapfile -t rules < <(_fw_rich_rules "$z")
    for d in "${rules[@]}"; do
        [[ -n "$d" ]] || continue
        pd=$(_rule_priority "$d")
        (( pd <= 0 )) || continue
        _fw_rule_eval "$d" "$lo" "$proto" || continue
        [[ "$_FV_ACT" == reject || "$_FV_ACT" == drop ]] || continue
        dwho="$_FV_WHO"
        _fw_deny_whole "$dwho" || continue
        _fw_action_limit && [[ -z "$_FA_VAL" ]] || continue
        _fw_split_spans "$lo" "$hi" "$proto" || continue
        if [[ -n "$dwho" ]]; then
            for r in "${rules[@]}"; do
                [[ -n "$r" && "$r" != "$d" ]] || continue
                pa=$(_rule_priority "$r")
                (( pa < pd || (pa == pd && pd < 0) )) || continue
                _fw_rule_eval "$r" "$lo" "$proto" || continue
                [[ "$_FV_ACT" == accept ]] && _fw_who_everyone "$_FV_WHO" && continue 2
            done
            fams+="${dwho} "
            [[ "$fams" == *" IPv4 "* && "$fams" == *" IPv6 "* ]] || continue
        fi
        _fw_verdict_wide "$(_fw_port_verdict "$z" "$lo" "$proto")" && continue
        return 0
    done
    return 1
}

# _fw_deny_catchall RULE — RULE is a reject or drop at priority 0 or below,
# with no limit, that names no port and no service (it is about every port,
# or a whole protocol such as tcp) and no source of its own
# (_fw_who_named): no source, a whole family, every address but some
# ("source NOT address=..."), or local addresses only (a destination, with
# no source or an inverted one). Such a rule refuses every connection to
# what it is about, so copied to the zone fix_firewall_zone builds it would
# block what the person ticks too. A deny that names its sources (a remote
# address or network, even with a destination) is not one: it is copied
# like any other (_fw_rule_clean). "Not" a /0 network shuts out nobody
# (_fw_rule_eval does not count it): not one either.
_fw_deny_catchall() {
    local pr
    (( $(_rule_priority "$1") <= 0 )) || return 1
    for pr in tcp udp sctp dccp; do
        _fw_rule_eval "$1" 1 "$pr" || continue
        [[ "$_FV_ACT" == reject || "$_FV_ACT" == drop ]] || return 1
        if _fw_elem port || _fw_elem service; then return 1; fi
        _fw_action_limit && [[ -z "$_FA_VAL" ]] || return 1
        ! _fw_who_named "$_FV_WHO"
        return
    done
    return 1
}

_fw_rule_eval() {
    local bare
    _FV_ACT=""; _FV_WHO=""
    _fw_rule_split "$1"
    _fw_split_hits "$2" "$3" || return 1
    # A rule about loopback only decides nothing: firewalld accepts loopback
    # before any zone or rule (_fw_split_loopback).
    _fw_split_loopback && return 1
    bare=" ${_FR_BARE} "
    [[ "$bare" =~ \ (accept|reject|drop)(\ |$) ]] || return 1
    _FV_ACT="${BASH_REMATCH[1]}"
    _fw_rule_who
    (( _FV_NOBODY )) && return 1
    [[ -z "$_FV_WHO" && "$_FV_ACT" != accept && "$bare" == *" limit "* ]] && return 1
    return 0
}

# _fw_loopback_addr ADDRESS — ADDRESS (an address or a network, as a rich
# rule writes it: "127.0.0.1", "127.0.0.0/8", "127.0.0.0/255.0.0.0", "::1",
# "::1/128", "::ffff:127.0.0.1") lies wholly on loopback: inside
# 127.0.0.0/8, ::1 (any spelling: "0::1", "0:0::1", "0000:...:0001"), or an
# IPv4 loopback address written as ::ffff:127.x. A wider network
# ("127.0.0.0/7", "::/0") is not.
_fw_loopback_addr() {
    local a="${1,,}" p=""
    if [[ "$a" == */* ]]; then p="${a#*/}"; a="${a%%/*}"; fi
    if [[ "$p" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then p=$(_fw_mask_prefix "$p") || return 1; fi
    [[ -z "$p" || "$p" =~ ^[0-9]{1,3}$ ]] || return 1
    if [[ "$a" =~ ^127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
        (( 10#${p:-32} >= 8 && 10#${p:-32} <= 32 ))
    elif [[ "$a" =~ ^::ffff:127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
        (( 10#${p:-128} >= 104 && 10#${p:-128} <= 128 ))
    elif _fw_ip6_norm "$a" && [[ "$_IP6N" == 0:0:0:0:0:0:0:1 ]]; then
        (( 10#${p:-128} == 128 ))
    else
        return 1
    fi
}

# _fw_ip6_norm ADDRESS — sets _IP6N to the IPv6 ADDRESS written out in
# full, eight groups without leading zeros ("0::01" is "0:0:0:0:0:0:0:1").
# Status 1 (and _IP6N empty) when it is not one written that way (an IPv4
# part, "::ffff:1.2.3.4", is not read).
_IP6N=""
_fw_ip6_norm() {
    local a="${1,,}" x n i
    local -a ip6_h=() ip6_t=() ip6_g=()
    _IP6N=""
    [[ "$a" =~ ^[0-9a-f:]+$ ]] || return 1
    if [[ "$a" == *::* ]]; then
        [[ "${a#*::}" != *::* ]] || return 1
        IFS=: read -ra ip6_h <<< "${a%%::*}"
        IFS=: read -ra ip6_t <<< "${a#*::}"
        n=$(( 8 - ${#ip6_h[@]} - ${#ip6_t[@]} ))
        (( n >= 1 )) || return 1
        ip6_g=("${ip6_h[@]}")
        for (( i = 0; i < n; i++ )); do ip6_g+=(0); done
        ip6_g+=("${ip6_t[@]}")
    else
        [[ "$a" != :* && "$a" != *: ]] || return 1
        IFS=: read -ra ip6_g <<< "$a"
    fi
    (( ${#ip6_g[@]} == 8 )) || return 1
    n=""
    for x in "${ip6_g[@]}"; do
        [[ "$x" =~ ^[0-9a-f]{1,4}$ ]] || return 1
        printf -v x '%x' "$(( 16#$x ))"
        n+="${n:+:}${x}"
    done
    _IP6N="$n"
}

# _fw_route_localnet — route_localnet is on (not 0) in /proc/sys/net/ipv4/
# conf for "all", "default" or an interface other than lo: the kernel then
# routes packets for 127.0.0.0/8 that come in on that interface (Docker
# with userland-proxy off sets it on docker0, kube-proxy and k3s set it
# everywhere), so a rule about an IPv4 loopback address is an ordinary rule
# there. Every interface counts, not only those bound to a zone: a zone
# bound to sources takes packets from any of them. One that cannot be read
# counts as 0, the kernel's default. Read once per root (_r).
_FW_LN=0; _FW_LN_ROOT=""; _FW_LN_DONE=0
_fw_route_localnet() {
    local root f v
    root=$(_r /proc/sys/net/ipv4/conf)
    if (( ! _FW_LN_DONE )) || [[ "$_FW_LN_ROOT" != "$root" ]]; then
        _FW_LN=0; _FW_LN_ROOT="$root"; _FW_LN_DONE=1
        for f in "$root"/*/route_localnet; do
            [[ "$f" != */lo/route_localnet ]] || continue
            v=""
            { read -r v < "$f"; } 2>/dev/null || [[ -n "$v" ]] || continue
            [[ "$v" =~ ^[0-9]+$ ]] && (( 10#$v != 0 )) && { _FW_LN=1; break; }
        done
    fi
    (( _FW_LN ))
}

# _fw_split_loopback — the rule _fw_rule_split last split reaches loopback
# only: its source or its destination (an address, not inverted) is a
# loopback one (_fw_loopback_addr). firewalld's nftables backend accepts
# every packet on the loopback interface ("iifname lo accept" in
# filter_INPUT) before any zone or rich rule, and a packet to or from a
# loopback address never comes in on another interface, so such a rule
# changes nothing: a reject or drop blocks nothing (not a catch-all, not
# counted, copied as it is or left out harmlessly) and an accept lets no
# other device in (not a limited access). That holds for IPv4 only while
# route_localnet is off (_fw_route_localnet): when it is on, a rule about
# 127.0.0.0/8 (or ::ffff:127.x) is read as an ordinary rule. ::1 is never
# routed from another interface. Its globals (_FE_*, _FA_VAL) are those of
# the last element read.
_fw_split_loopback() {
    local el
    for el in source destination; do
        _fw_elem "$el" || continue
        (( ! _FE_NOT )) || continue
        _fw_attr address && _fw_loopback_addr "$_FA_VAL" || continue
        [[ "${_FA_VAL,,}" == *.* ]] && _fw_route_localnet && continue
        return 0
    done
    return 1
}

# _fw_rule_who — _FV_WHO (see _fw_rule_eval) of the rule _fw_rule_split
# last split, whatever port it is about. _FV_NOBODY is 1 when the rule is
# about no address at all: every address but a /0 network ("source NOT
# address=\"0.0.0.0/0\"", "::/0", any /0 spelling), which matches nothing.
_FV_NOBODY=0
_fw_rule_who() {
    local k kind="" plen a
    _FV_WHO=""; _FV_NOBODY=0
    # The source, destination and family are elements outside quoted values
    # (a log prefix may say "source address=..."); the value is the one of
    # that element. firewalld writes an inverted source as
    # "source NOT address=...".
    if _fw_elem source; then
        for k in address ipset mac; do _fw_attr "$k" && { kind="$k"; break; }; done
    fi
    if [[ -n "$kind" ]]; then
        case "$kind" in address) _FV_WHO="$_FA_VAL" ;; *) _FV_WHO="${kind}:${_FA_VAL}" ;; esac
        if [[ "$kind" == address && "$_FV_WHO" =~ ^([^/]+)/([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
            a="${BASH_REMATCH[1]}"
            plen=$(_fw_mask_prefix "${BASH_REMATCH[2]}") && _FV_WHO="${a}/${plen}"
        fi
        if (( _FE_NOT )); then
            [[ "$kind" == address && "$_FV_WHO" =~ /0+$ ]] && _FV_NOBODY=1
            _FV_WHO="not:${_FV_WHO}"
        # A /0 network ("0.0.0.0/0", "0/0", "::/0") is every address of its
        # family: not a limited source.
        elif [[ "$kind" == address && "$_FV_WHO" =~ /0+$ ]]; then
            if [[ "$_FV_WHO" == *:* ]]; then _FV_WHO="IPv6"; else _FV_WHO="IPv4"; fi
        fi
    elif _fw_elem destination; then _FV_WHO="destination"
    elif _fw_rule_family; then _FV_WHO="IPv${_FA_VAL#ipv}"
    fi
    _FV_WHO="${_FV_WHO//[^A-Za-z0-9.:\/_-]/}"
    return 0
}

# _fw_port_verdict ZONE PORT PROTO [ADDRESS] — what ZONE does with a new
# connection to PORT/PROTO, as firewalld's nftables backend orders it: rich
# rules with a negative priority (lowest first), then reject and drop
# rules, then what the zone allows (ports, services, protocols, accept
# rules), then rules with a positive priority, then the zone's target.
# Prints "open", "closed", or "only SOURCE..." when it is closed but rules
# accept it from some sources first (a source address or ipset, or one
# address family). The action word is read outside quoted values (a log
# prefix may say "reject"); a reject or drop rule with a limit is not
# counted, as it may let some connections through. Nor is one that names a
# source (a network too): it shuts out only those addresses. One for each
# whole address family (_fw_deny_whole) together count as one from no
# source; an accept for a whole family before them keeps that family in,
# unless it has a limit (past its rate the deny still shuts it out). A deny
# for a destination and no source shuts out every connection to that local
# address only: it closes the port when ADDRESS, the address a socket
# listens on, is that one address (_fw_dest_is). Without ADDRESS, or for a
# socket on every address (0.0.0.0, ::), it is not counted: the port may
# be reached on the PC's other addresses, so it is never called closed.
# Loopback is never modelled as blocked: firewalld always accepts loopback
# traffic (iifname "lo") before any zone or rule, so a rule whose source or
# destination is 127.0.0.0/8 or ::1 is not counted here at all
# (_fw_split_loopback, through _fw_rule_eval), and no fix adds one.
_fw_port_verdict() {
    local z="$1" port="$2" proto="$3" laddr="${4:-}" r pr act only="" target stage dfam="" famok=""
    local -a rules=() pre=() deny=() allow=() post=()
    mapfile -t rules < <(_fw_rich_rules "$z")
    for r in "${rules[@]}"; do
        [[ -n "$r" ]] || continue
        pr=$(_rule_priority "$r")
        _fw_rule_split "$r"
        act=""
        [[ " $_FR_BARE " =~ \ (accept|reject|drop)(\ |$) ]] && act="${BASH_REMATCH[1]}"
        if (( pr < 0 )); then pre+=("${pr}"$'\t'"${r}")
        elif (( pr > 0 )); then post+=("${pr}"$'\t'"${r}")
        elif [[ "$act" == reject || "$act" == drop ]]; then deny+=("0"$'\t'"${r}")
        else allow+=("0"$'\t'"${r}"); fi
    done
    for stage in pre deny allow post; do
        local -n _st="$stage"
        while IFS= read -r r; do
            [[ -n "$r" ]] || continue
            _fw_rule_eval "${r#*$'\t'}" "$port" "$proto" || continue
            if [[ -n "$_FV_WHO" ]]; then
                if [[ "$_FV_ACT" == accept ]]; then
                    only+="${only:+ }${_FV_WHO}"
                    # A whole family let in with no limit stays in.
                    if [[ "$_FV_WHO" == IPv4 || "$_FV_WHO" == IPv6 ]] && _fw_action_limit && [[ -z "$_FA_VAL" ]]; then
                        famok+=" ${_FV_WHO} "
                    fi
                    continue
                fi
                # A reject or drop (no limit) for one whole family
                # (_fw_deny_whole) shuts that family out; once both are, it
                # counts as one from no source. One that names a source does
                # not, nor one for a family an accept with no limit for that
                # whole family came before (that family is let in already).
                # One for a destination alone closes the port on the address
                # the socket listens on (_fw_dest_is).
                _fw_action_limit && [[ -z "$_FA_VAL" ]] || continue
                if [[ "$_FV_WHO" == destination ]]; then
                    _fw_dest_is "$laddr" || continue
                else
                    _fw_deny_whole "$_FV_WHO" || continue
                    [[ "$famok" == *" ${_FV_WHO} "* ]] && continue
                    dfam+=" ${_FV_WHO} "
                    [[ "$dfam" == *" IPv4 "* && "$dfam" == *" IPv6 "* ]] || continue
                fi
            fi
            [[ "$_FV_ACT" == accept ]] && { echo open; return 0; }
            [[ -n "$only" ]] && { printf 'only %s\n' "$only"; return 0; }
            echo closed; return 0
        done < <(printf '%s\n' "${_st[@]}" | sort -n -s -k1,1)
        unset -n _st
        if [[ "$stage" == allow ]] && _fw_zone_allows "$z" "$port" "$proto"; then echo open; return 0; fi
    done
    target=$(_fw_zone_field "$z" target)
    [[ "$target" == ACCEPT ]] && { echo open; return 0; }
    [[ -n "$only" ]] && { printf 'only %s\n' "$only"; return 0; }
    echo closed
}

# _fw_dest_is ADDRESS — the rule _fw_rule_split last split has a
# destination (not inverted, not an ipset) that holds ADDRESS: for IPv4
# that address or a network around it (a prefix or a mask: "/24",
# "/255.255.255.0", "/32", "/255.255.255.255"); for IPv6 that address
# only (no prefix or /128, any spelling: "fe80::1" is "fe80:0::01").
# ADDRESS is a socket's own address, not a wildcard (an IPv4 address
# written as "::ffff:..." counts as itself). Anything it cannot read does
# not hold it: the rule is not counted as closing the port.
_fw_dest_is() {
    local a="${1,,}" d p="" ia id m
    [[ "$a" =~ ^::ffff:([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)$ ]] && a="${BASH_REMATCH[1]}"
    case "$a" in ""|0.0.0.0|::|\*) return 1 ;; esac
    _fw_elem destination || return 1
    (( ! _FE_NOT )) || return 1
    _fw_attr address || return 1
    d="${_FA_VAL,,}"
    if [[ "$d" == */* ]]; then p="${d#*/}"; d="${d%%/*}"; fi
    if [[ "$a" == *.* ]]; then
        if [[ "$p" == *.* ]]; then p=$(_fw_mask_prefix "$p") || return 1; fi
        p="${p:-32}"
        [[ "$p" =~ ^[0-9]{1,2}$ ]] && (( 10#$p <= 32 )) || return 1
        ia=$(_fw_ip4_int "$a") && id=$(_fw_ip4_int "$d") || return 1
        m=$(( 10#$p == 0 ? 0 : (0xFFFFFFFF << (32 - 10#$p)) & 0xFFFFFFFF ))
        (( (ia & m) == (id & m) ))
    else
        [[ -z "$p" || "$p" =~ ^0*128$ ]] || return 1
        _fw_ip6_norm "$a" || return 1
        ia="$_IP6N"
        _fw_ip6_norm "$d" && [[ "$_IP6N" == "$ia" ]]
    fi
}

# _fw_ip4_int ADDRESS — the IPv4 ADDRESS as one number; status 1 when it
# is not one.
_fw_ip4_int() {
    [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    local o n=0
    for o in "${BASH_REMATCH[@]:1}"; do
        (( 10#$o <= 255 )) || return 1
        n=$(( n * 256 + 10#$o ))
    done
    printf '%s' "$n"
}

# _fw_port_verdict_at ZONE PORT PROTO [ADDRESSES] — _fw_port_verdict for a
# port its programs listen on at ADDRESSES (space-separated): closed only
# when it is closed on each of them; else the first verdict that is not.
# Without ADDRESSES, _fw_port_verdict without one.
_fw_port_verdict_at() {
    local a v=""
    local -a vat_a=()
    read -ra vat_a <<< "${4:-}"
    for a in "${vat_a[@]}"; do
        v=$(_fw_port_verdict "$1" "$2" "$3" "$a")
        [[ "$v" == closed ]] || { printf '%s\n' "$v"; return 0; }
    done
    [[ -n "$v" ]] || v=$(_fw_port_verdict "$1" "$2" "$3")
    printf '%s\n' "$v"
}

# _fw_verdict_key VERDICT — a _fw_port_verdict with its sources sorted (and
# each once), to compare two: "only A B" is "only B A".
_fw_verdict_key() {
    local -a vk_w=()
    [[ "$1" == "only "* ]] || { printf '%s' "$1"; return 0; }
    read -ra vk_w <<< "${1#only }"
    printf 'only %s' "$(printf '%s\n' "${vk_w[@]}" | sort -u | tr '\n' ' ')"
}

# _fw_lets_in ZONE PORT PROTO — ZONE lets every device it applies to reach
# PORT/PROTO. A zone that cannot be read counts as letting it in: a port
# said to be reachable is checked, one said to be closed is not.
_fw_lets_in() {
    _fw_zone_load "$1" || return 0
    [[ "$(_fw_port_verdict "$1" "$2" "$3")" == open ]]
}

# ---- zones bound to sources ----
# firewalld gives a connection from an address a zone is bound to (its
# "sources") that zone, before the zone of the interface it came in on.
declare -gA _FW_SRC=()
declare -ga _FW_SRC_UNREAD=()
_FW_SRC_DONE=0
# _fw_src_load — the active zones that have sources, into _FW_SRC (zone ->
# sources). Call it directly, not in $(...). An active zone that cannot be
# read goes to _FW_SRC_UNREAD instead: its sources are not known, so it is
# not in _FW_SRC (the devices it may hold count as getting the zone of
# their connection), and check_firewall says so.
_fw_src_load() {
    (( _FW_SRC_DONE )) && return 0
    _FW_SRC_DONE=1; _FW_SRC=(); _FW_SRC_UNREAD=()
    _fw_running || return 0
    local z src
    # A zone's line is not indented: its whole name, then " (default)" on
    # the default zone. A name with other characters (a space) is kept
    # whole (its first word is another zone's name, or none): the checks
    # see it and name it, and leave it to manual steps; it is only passed
    # to firewall-cmd quoted.
    while IFS= read -r z; do
        [[ "$z" == [[:space:]]* || -z "$z" ]] && continue
        z="${z% (default)}"
        if ! _fw_zone_load "$z"; then
            _FW_SRC_UNREAD+=("$z")
            continue
        fi
        src=$(_fw_zone_field "$z" sources)
        [[ -n "$src" ]] && _FW_SRC["$z"]="$src"
    done < <(firewall-cmd --get-active-zones 2>/dev/null || true)
    return 0
}

# _fw_all_sources — every source of a source zone, space-separated.
_fw_all_sources() {
    local z out=""
    while IFS= read -r z; do
        [[ -n "$z" ]] && out+="${out:+ }${_FW_SRC[$z]}"
    done < <(printf '%s\n' "${!_FW_SRC[@]}" | sort)
    printf '%s' "$out"
}

# _others_local IFACE V4 V6 SOURCES — 1 when a device on IFACE's own
# network can reach this PC from outside SOURCES (and so gets the
# interface's zone): over IPv6 (V6 1 and IFACE has an IPv6 address), or
# over IPv4 (V4 1 and one of IFACE's IPv4 networks is not inside SOURCES).
# 0 when only routed or other ranges are left.
_others_local() {
    local ifc="$1" v4="$2" v6="$3" srcs="$4" fam a
    local -a nets=()
    while read -r fam a; do
        [[ "$fam" == inet6 && "$v6" == 1 ]] && { echo 1; return 0; }
        [[ "$fam" == inet ]] && nets+=("$a")
    done < <(ip -o addr show 2>/dev/null | awk -v i="$ifc" '$2 == i && ($3 == "inet" || $3 == "inet6") && $4 !~ /^(127\.|::1)/ { print $3, $4 }' || true)
    [[ "$v4" == 1 && ${#nets[@]} -gt 0 ]] || { echo 0; return 0; }
    [[ -n "$srcs" ]] || { echo 1; return 0; }
    python3 -I -c '
import ipaddress, sys
nets, srcs = sys.argv[1].split(), []
for s in sys.argv[2].split():
    try: srcs.append(ipaddress.ip_network(s, strict=False))
    except ValueError: pass
def inside(n):
    n = ipaddress.ip_interface(n).network
    return any(n.version == s.version and n.subnet_of(s) for s in srcs)
print(0 if all(inside(n) for n in nets) else 1)' "${nets[*]}" "$srcs" 2>/dev/null || echo 1
}

# _fw_open_besides ZONE PORT PROTO [ENTRY...] — ZONE still lets PORT/PROTO
# in without the port ENTRYs: through another port entry, a service, a
# whole protocol, an accept-all target or an accept rich rule.
_fw_open_besides() {
    local z="$1" port="$2" proto="$3" e svc p
    shift 3
    local -A skip=()
    for e in "$@"; do skip["$e"]=1; done
    [[ "$(_fw_zone_field "$z" target)" == "ACCEPT" ]] && return 0
    for p in $(_fw_zone_field "$z" protocols); do [[ "$p" == "$proto" ]] && return 0; done
    for svc in $(_fw_zone_field "$z" services); do
        _ports_cover "$(_fw_service_ports "$svc")" "$port" "$proto" && return 0
    done
    for e in $(_fw_zone_field "$z" ports); do
        [[ -n "${skip[$e]:-}" ]] && continue
        _ports_cover "$e" "$port" "$proto" && return 0
    done
    _fw_rich_accepts "$z" "$port" "$proto"
}

# _proc_what PID — what a process is, when that can be told: "Flatpak app
# ID", "container NAME" or "unit NAME.service" ("" when nothing is known).
# Read from /proc as root. Its cgroup says which unit, scope or container
# it runs in; the name of a Flatpak app or of a unit an account starts
# itself is chosen by that account, so it is shown as what the process
# says ("says"), never as a fact. A Flatpak's .flatpak-info is read only
# for a process in an app-flatpak scope, only when it is a plain file (not
# a link, which would be followed in root's view of the files, nor a pipe
# or device), and at most 4 KiB within 2 seconds. Only letters, digits and
# ._@:- are kept, so nothing of it can be markup.
_proc_what() {
    local pid="$1" cg app="" id="" name="" uid="" u="" unit info
    [[ "$pid" =~ ^[0-9]+$ ]] || return 0
    cg=$(timeout 2 head -c 4096 -- "$(_r "/proc/${pid}/cgroup")" 2>/dev/null || true)
    if [[ "$cg" =~ app-flatpak-([A-Za-z0-9._-]+)-[0-9]+\.scope ]]; then
        app="${BASH_REMATCH[1]}"
        info=$(_r "/proc/${pid}/root/.flatpak-info")
        if [[ -f "$info" && ! -L "$info" ]]; then
            name=$(timeout 2 head -c 4096 -- "$info" 2>/dev/null | sed -n 's/^name=//p' | head -n1 || true)
            name="${name//[^A-Za-z0-9._-]/}"
            [[ -n "$name" ]] && app="$name"
        fi
        app="${app//[^A-Za-z0-9._-]/}"
        [[ -n "$app" ]] && { printf 'says Flatpak app %s' "$app"; return 0; }
    fi
    name=""
    if [[ "$cg" =~ (docker|libpod)-([0-9a-f]{12,64})\.scope ]]; then
        id="${BASH_REMATCH[2]}"
        if [[ "${BASH_REMATCH[1]}" == docker ]]; then
            _have docker && name=$(timeout 5 docker inspect -f '{{.Name}}' "$id" 2>/dev/null | head -n1 || true)
        elif _have podman; then
            [[ "$cg" =~ user@([0-9]+)\.service ]] && uid="${BASH_REMATCH[1]}"
            if [[ -n "$uid" && "$uid" != 0 ]]; then
                u=$(getent passwd "$uid" 2>/dev/null | cut -d: -f1 || true)
                [[ -n "$u" ]] && name=$(_as_user "$u" timeout 5 podman inspect -f '{{.Name}}' "$id" 2>/dev/null | head -n1 || true)
            else
                name=$(timeout 5 podman inspect -f '{{.Name}}' "$id" 2>/dev/null | head -n1 || true)
            fi
        fi
        name="${name#/}"; name="${name//[^A-Za-z0-9_.-]/}"
        # An account's own (rootless) container: named by that account.
        printf '%scontainer %s' "$([[ -n $uid && $uid != 0 ]] && echo 'says ')" "${name:-${id:0:12}}"
        return 0
    fi
    unit=$(grep -oE '[A-Za-z0-9@:._-]+\.service' <<< "$cg" | grep -v '^user@[0-9]*\.service$' | tail -n1 || true)
    if [[ -n "$unit" ]]; then
        # A unit under user@UID.service is one the account named itself.
        if [[ "$cg" == *user@*.service/* ]]; then printf 'says user unit %s' "$unit"; else printf 'unit %s' "$unit"; fi
    fi
    return 0
}

# _proc_label PROCESS PID — "PROCESS (pid PID, what it is)" for a port's
# line; never a "|" (it separates the fix's fields).
_proc_label() {
    local what out
    what=$(_proc_what "$2")
    out="${1}${2:+ (pid ${2}${what:+, ${what}})}"
    printf '%s' "${out//|//}"
}

# _proc_exe PID NAME — the program a process runs (the path of its
# executable as the kernel has it), else NAME: part of a port's Expected
# key, so another program on an Expected port counts again.
_proc_exe() {
    local exe=""
    [[ "$1" =~ ^[0-9]+$ ]] && exe=$(readlink -- "$(_r "/proc/$1/exe")" 2>/dev/null || true)
    exe="${exe% (deleted)}"
    # The path as it is (spaces, "?" and all); only control characters go,
    # and _item_key maps the entry separators (comma, brackets).
    exe="${exe//[[:cntrl:]]/?}"
    printf '%s' "${exe:-$2}"
}

# _port_item PORT/PROTO PID NAME — a reachable port as an item of its
# finding: the port and the program listening on it.
# (No "|": it separates the fields of the fix, which gets the same key.)
_port_item() {
    local k
    k="$1 $(_proc_exe "$2" "$3")"
    printf '%s' "${k//|//}"
}

# _zone_shown ZONE — a zone's name as the findings show it, in quotes: a
# character that is not a visible one (a space, a control character) as
# "?", so the same zone looks the same in every finding.
_zone_shown() { printf "'%s'" "${1//[^[:graph:]]/?}"; }

# _rejectable_in_zone ZONE PORT PROTO [ADDRESSES] — ZONE lets PORT/PROTO
# (listened on at ADDRESSES, see _fw_port_verdict_at) in through a
# range of ports or a whole protocol (a reject rule can block it there).
# Not when the zone does not let it in (blocked already, by an earlier fix),
# nor when a rule with a negative priority accepts it from everyone, from
# one address family, from every address but some ("source NOT ...") or for
# a destination only: firewalld checks that rule before the reject (at
# priority -1 or 0), so the reject would change nothing for most devices.
# Nor when an accept of some sources has a limit that cannot be copied
# (_fw_limited_accepts).
# A network (_narrow_sources counts single devices only: "0.0.0.0/1", the
# private "10.0.0.0/8", the public "1.0.0.0/8", even a home /24 or /64)
# counts as everyone too, as does an ipset that holds networks. Only an
# accept from a real, narrow source (a single address, an ipset
# of single devices or a MAC address) is harmless: it
# keeps those sources' access, or is copied before the reject
# (_fw_limited_accepts).
# Why it is not, when it is not, is in _RJ_WHY (for the fix's note; call it
# directly, not in $(...), to read it).
_rejectable_in_zone() {
    local z="$1" port="$2" proto="$3" laddrs="${4:-}" e p r hit=0
    _RJ_WHY="the zone name has characters that cannot be passed to firewall-cmd"
    [[ "$z" =~ ^[A-Za-z0-9_-]+$ ]] || return 1
    _RJ_WHY="the firewall rules changed since the check"
    [[ "$port" =~ ^[0-9]+$ && "$proto" =~ ^(tcp|udp)$ ]] || return 1
    _RJ_WHY="could not read the zone"
    _fw_zone_load "$z" || return 1
    _RJ_WHY="not open to other devices any more"
    [[ "$(_fw_port_verdict_at "$z" "$port" "$proto" "$laddrs")" == open ]] || return 1
    while IFS= read -r r; do
        [[ -n "$r" ]] || continue
        (( $(_rule_priority "$r") < 0 )) || continue
        _fw_rule_eval "$r" "$port" "$proto" || continue
        [[ "$_FV_ACT" == accept ]] || continue
        _RJ_WHY="a rule with a negative priority lets everyone in before any block"
        _fw_who_everyone "$_FV_WHO" && return 1
    done < <(_fw_rich_rules "$z")
    for e in $(_fw_zone_field "$z" ports); do
        [[ "$e" =~ ^([0-9]+)-([0-9]+)/ ]] && (( BASH_REMATCH[2] > BASH_REMATCH[1] )) || continue
        _ports_cover "$e" "$port" "$proto" && { hit=1; break; }
    done
    for p in $(_fw_zone_field "$z" protocols); do [[ "$p" == "$proto" ]] && hit=1; done
    _RJ_WHY="not opened by a range of ports any more"
    (( hit )) || return 1
    # An accept rule whose limit cannot be copied before the reject: the
    # person blocks the port by hand (manual steps).
    _RJ_WHY="an accept rule for some addresses cannot be copied before the block"
    _fw_limited_accepts "$z" "$port" "$proto" > /dev/null || return 1
    _RJ_WHY=""
}
_RJ_WHY=""

# _reject_rule PORT/PROTO [PRIORITY] — the rich rule that blocks PORT/PROTO
# from other devices (IPv4 and IPv6), with PRIORITY when one is given.
_reject_rule() {
    printf 'rule %sport port="%s" protocol="%s" reject' "${2:+priority=\"$2\" }" "${1%/*}" "${1#*/}"
}

# _rule_priority RULE — a rich rule's priority (0 when it has none). Only
# where firewalld writes it, right after "rule": a log prefix that says
# priority="-5" is text.
_rule_priority() {
    if [[ "$1" =~ ^rule\ priority=\"(-?[0-9]+)\" ]]; then printf '%s' "${BASH_REMATCH[1]}"; else printf '0'; fi
}

# _fw_action_limit — the limit of the action (accept, reject, drop) of the
# rule _fw_rule_split last split, as firewalld writes it back
# (' limit value="1/m"', with ' burst=N' when it has one), in _FA_VAL;
# empty when the action has no limit. A log's or audit's own limit is not
# this one. Status 1 when it has one firewalld would not take as it is
# read here: a rate of 1 or more per s, m, h or d (or second, minute,
# hour, day), not faster than 10000 a second nor 1/d, and a burst of
# 0 to 10000000.
_fw_action_limit() {
    local i n=${#_FR_TOK[@]} ltok v="" b="" r d secs
    _FA_VAL=""
    for (( i = 0; i < n; i++ )); do
        [[ "${_FR_TOK[i]}" =~ ^(accept|reject|drop)$ ]] && break
    done
    (( i < n )) || return 0
    [[ "${_FR_TOK[i + 1]:-}" == limit ]] || return 0
    for ltok in "${_FR_TOK[@]:i + 2}"; do
        [[ "$ltok" == ?*=* ]] || break
        case "${ltok%%=*}" in
            value) v="${ltok#*=}" ;;
            burst) b="${ltok#*=}" ;;
            *) return 1 ;;
        esac
    done
    [[ "$v" =~ ^([1-9][0-9]{0,8})/(s|m|h|d|second|minute|hour|day)$ ]] || return 1
    r="${BASH_REMATCH[1]}"; d="${BASH_REMATCH[2]:0:1}"
    case "$d" in s) secs=1 ;; m) secs=60 ;; h) secs=3600 ;; *) secs=86400 ;; esac
    (( 10000 * secs / r >= 1 )) || return 1
    [[ "${r}/${d}" != 1/d ]] || return 1
    if [[ -n "$b" ]]; then
        [[ "$b" =~ ^[0-9]{1,8}$ ]] || return 1
        (( 10#$b <= 10000000 )) || return 1
    fi
    _FA_VAL=" limit value=\"${r}/${d}\""
    [[ -n "$b" ]] && (( 10#$b > 0 )) && _FA_VAL+=" burst=$((10#$b))"
    return 0
}

# _fw_limited_accepts ZONE PORT PROTO — ZONE's accept rules for PORT/PROTO
# that only some sources get and that firewalld does not check before the
# reject rule at priority -1 (their priority is -1 or more), with what keeps
# those sources' access when the port is blocked: "WHO<TAB>RULE" per line,
# RULE being the same source, family and destination for this port and
# protocol alone, at priority -2. A rule for every port (no port, service
# or protocol: "source address=... accept") counts too; its copy is for
# this port alone. Only rules limited to a real source - a single address
# (_narrow_sources), an ipset of single devices or a MAC address - count:
# one limited only to a family, a destination, "not ...", a network
# ("0.0.0.0/1", the private "10.0.0.0/8", the public "1.0.0.0/8", even a
# home /24: its access ends when the port is blocked) or an ipset that
# holds networks is not an allowance of some sources. An accept with a limit
# (accept limit value="1/m") is copied with the same limit, so the port
# does not let those sources in more often once it is blocked; status 1
# when such a rule could not be copied (its limit could not be read,
# _fw_action_limit, or its source or destination could not be written back
# as it is): that rule is not copied, and the port is left to manual steps
# (_rejectable_in_zone).
_fw_limited_accepts() {
    local r pr fam src dst k inv alim nocopy=0
    while IFS= read -r r; do
        [[ -n "$r" ]] || continue
        pr=$(_rule_priority "$r")
        (( pr >= -1 )) || continue
        _fw_rule_eval "$r" "$2" "$3" || continue
        [[ "$_FV_ACT" == accept ]] || continue
        _fw_who_everyone "$_FV_WHO" && continue
        # The elements as _fw_rule_eval split them (outside quoted values).
        # A rule that cannot be written back as it is (no source element, a
        # value with other characters, a destination with no address or
        # ipset) is not copied, and the port is left to manual steps: the
        # reject would cut those sources off.
        _fw_elem source || { nocopy=1; continue; }
        src=""
        for k in address ipset mac; do _fw_attr "$k" && { src="${k}=\"${_FA_VAL}\""; break; }; done
        [[ -n "$src" && "$_FA_VAL" =~ ^[A-Za-z0-9.:/_-]+$ ]] || { nocopy=1; continue; }
        fam=""; _fw_rule_family && fam="$_FA_VAL"
        dst=""
        if _fw_elem destination; then
            inv=""; (( _FE_NOT )) && inv="NOT "
            for k in address ipset; do _fw_attr "$k" && { dst="destination ${inv}${k}=\"${_FA_VAL}\" "; break; }; done
            [[ -n "$dst" && "$_FA_VAL" =~ ^[A-Za-z0-9.:/_-]+$ ]] || { nocopy=1; continue; }
        fi
        # The accept's own limit, kept on the copy; a log or audit element
        # (with its own limit) is not copied.
        _fw_action_limit || { nocopy=1; continue; }
        alim="$_FA_VAL"
        printf '%s\trule priority="-2" %ssource %s %sport port="%s" protocol="%s" accept%s\n' \
            "$_FV_WHO" "${fam:+family=\"${fam}\" }" "$src" "$dst" "$2" "$3" "$alim"
    done < <(_fw_rich_rules "$1")
    (( ! nocopy ))
}

# _rule_at_priority RULE PRIORITY — RULE with that priority.
_rule_at_priority() {
    local m
    if [[ "$1" =~ ^rule\ priority=\"-?[0-9]+\" ]]; then
        m="${BASH_REMATCH[0]}"
        printf 'rule priority="%s"%s' "$2" "${1#"$m"}"
    else
        printf 'rule priority="%s"%s' "$2" "${1#rule}"
    fi
}

# _closable_in_zone ZONE PORT PROTO — the "zone|port/proto" entries of ZONE
# whose removal closes PORT/PROTO there (status 1 when that does not).
_closable_in_zone() {
    local z="$1" port="$2" proto="$3" e
    local -a mine=()
    _fw_zone_load "$z" || return 1
    for e in $(_fw_zone_field "$z" ports); do
        _ports_cover "$e" "$port" "$proto" || continue
        _fw_port_entry "$e" || return 1
        mine+=("$e")
    done
    [[ ${#mine[@]} -gt 0 ]] || return 1
    _fw_open_besides "$z" "$port" "$proto" "${mine[@]}" && return 1
    for e in "${mine[@]}"; do printf '%s|%s\n' "$z" "$e"; done
}

# _stale_port_entries — "zone|port/proto" entries the zones of real network
# connections open on their own while nothing listens on them, and whose
# removal would close the port. Ports of apps the firewall zone fix knows
# (Steam, Sunshine, ...) are left out: they only listen while the app runs.
_stale_port_entries() {
    _fw_running || return 0
    local ifc z e item p used proto lport lo eproto
    local -A zseen=() listening=()
    local app_ports="47990/tcp"
    for item in kdeconnect steam sunshine localsend; do
        app_ports+=" $(_fw_item_ports "$item")"
    done
    while IFS=$'\t' read -r proto _ lport _; do
        [[ -n "$lport" ]] && listening["${lport}/${proto}"]=1
    done < <(_listeners)
    while IFS= read -r ifc; do
        [[ -n "$ifc" ]] || continue
        z=$(_fw_zone_of "$ifc")
        [[ -n "$z" && -z "${zseen[$z]:-}" ]] || continue
        zseen["$z"]=1
        _fw_zone_load "$z" || continue
        for e in $(_fw_zone_field "$z" ports); do
            _fw_port_entry "$e" || continue
            [[ "$e" =~ ^([0-9]+)(-[0-9]+)?/([a-z]+)$ ]] || continue
            lo="${BASH_REMATCH[1]}"; eproto="${BASH_REMATCH[3]}"
            [[ "$eproto" == tcp || "$eproto" == udp ]] || continue
            _ports_cover "$app_ports" "$lo" "$eproto" && continue
            used=0
            for p in "${!listening[@]}"; do
                _ports_cover "$e" "${p%/*}" "${p#*/}" && { used=1; break; }
            done
            [[ $used -eq 1 ]] && continue
            # Still open some other way: closing this entry changes nothing.
            _fw_open_besides "$z" "$lo" "$eproto" "$e" && continue
            printf '%s|%s\n' "$z" "$e"
        done
    done < <(_lan_ifaces)
    return 0
}

check_listening_services() {
    if ! _have ss; then
        mark_skip "ss (iproute) is not installed"
        return 0
    fi
    local id proto addr port proc pid lo label what pkey m k v pp wlab how
    local -a exposed=() blocked=() known=() close=() manual=() ekeys=() limited=() corder=()
    local -A media=() media_root=() cids=() cwhat=() ckey=()
    # Looked up once here; _media_server_of reads it in subshells.
    _media_servers > /dev/null
    local llmnr=0
    local -A seen=()
    # What lib/fwreach.py says about every listening socket (once per run).
    _fwr_load
    for id in "${!_FWR_LST[@]}"; do
        IFS=$'\x1f' read -r proto addr port proc pid lo <<< "$(_fwr_sock "$id")"
        [[ -n "$port" && "$lo" != x ]] || continue
        v=$(_fwr_verdict "$id")
        # A loopback socket is this PC's own; it counts only when other
        # devices certainly reach it (route_localnet on).
        [[ "$lo" == lo && "$v" != open && "$v" != limited ]] && continue
        [[ -n "${seen[${proto}${port}${proc}]:-}" ]] && continue
        seen["${proto}${port}${proc}"]=1
        if [[ "$proc" == "systemd-resolve" && "$port" == "5355" ]]; then
            llmnr=1
            continue
        fi
        # A media server found here, by its own process (in its service,
        # Flatpak or container), or a container's published port on the
        # ports of a media server found in a container (Jellyfin in Podman).
        m=""
        if k=$(_media_server_of "$proc" "$pid"); then
            m=$(_media_name "$k")
            [[ -n "$pid" && "$(_proc_owner "$pid")" == root ]] && media_root["$m"]=1
        elif _ctr_forwarder "$proc" && k=$(_ctr_media_for_port "$port" "$proto" "$pid"); then
            m=$(_media_name "$k")
        fi
        [[ -n "$m" ]] && media["$m"]=1
        if label=$(_listener_known "$proc" "$port" "$proto" "$pid"); then
            known+=("${port}/${proto} ${label}")
            continue
        fi
        case "$v" in
            closed)
                blocked+=("${port}/${proto}  ${proc}")
                continue ;;
            limited)
                # Let in only from single devices the person allowed on
                # purpose: not a problem.
                limited+=("${port}/${proto} ${proc} only $(_fwr_how "$id")")
                continue ;;
        esac
        # Open, or not known for sure (may be reachable).
        what=$(_proc_label "$proc" "$pid")
        pkey=$(_port_item "${port}/${proto}" "$pid" "$proc")
        # The fix's list names the media server too.
        wlab="${what}${m:+ - ${m} media server}"
        how=$(_fwr_how "$id")
        [[ "$lo" == lo ]] && how="127.0.0.0/8 is routed to it from the network (route_localnet is on)${how:+; ${how}}"
        exposed+=("${port}/${proto}  ${what}  on ${addr}${m:+ - ${m} media server}${how:+: ${how}}")
        ekeys+=("$pkey")
        pp="${port}/${proto}"
        # The fix blocks the port with the bsc-block policy when the helper
        # is sure of every way in; a forwarded port, or a way it cannot
        # evaluate, is left to manual steps.
        if [[ "$_FWR_FWD" == running ]] && _fwr_blockable "$id"; then
            if [[ -z "${cids[$pp]+x}" ]]; then
                corder+=("$pp"); cwhat["$pp"]="${wlab//|//}"; ckey["$pp"]="${pkey//|//}"
            fi
            cids["$pp"]+="${cids[$pp]:+,}${id}"
        fi
        if [[ "$_FWR_FWD" != running ]] || ! _fwr_blockable "$id" || [[ -n "$(_fwr_dnat "$id")" ]]; then
            [[ " ${manual[*]} " == *" ${pp} "* ]] || manual+=("$pp")
        fi
    done
    for pp in "${corder[@]}"; do
        close+=("${pp}|${cwhat[$pp]}|${ckey[$pp]}|${cids[$pp]}")
    done
    [[ ${#known[@]} -gt 0 ]] && check_note "Expected: $(_join ', ' "${known[@]}")"
    [[ ${#limited[@]} -gt 0 ]] && check_note "Limited by your firewall rules: $(_join ', ' "${limited[@]}")"
    # Saved answers from before the media use: it stays off until chosen.
    if [[ "${USE_MEDIA:-0}" -eq 0 && "${MEDIA_UNASKED:-0}" -eq 1 && -n "$(_media_servers)" ]]; then
        check_note "A media server is set up here ($(_media_servers | cut -f2 | paste -sd';' - | sed 's/;/; /g')). Your saved answers are from before the \"Media server\" use, so it is off: turn it on in the setup (or --use media) if this PC serves media to other devices."
    fi
    if [[ ${#media[@]} -gt 0 ]]; then
        local mnames root_note=""
        mnames=$(printf '%s\n' "${!media[@]}" | sort | paste -sd, - | sed 's/,/, /g')
        [[ ${#media_root[@]} -gt 0 ]] && root_note=" $(printf '%s\n' "${!media_root[@]}" | sort | paste -sd, - | sed 's/,/, /g') runs as root: if it is broken into, so is the whole PC; its own user (as its packages and most container images set up) is safer."
        check_note "Media server (${mnames}): keep it updated and give every account a password. Its remote access (Plex Remote Access, a port forwarded on the router, UPnP) makes it reachable from the internet; leave that off unless you use it.${root_note}"
    fi
    if [[ ${#exposed[@]} -gt 0 ]]; then
        local -a eports=() fixargs=()
        local e after warn="" mtext=""
        # A media server is meant to be reached: without the media use, say
        # how to list it as expected; with it, this is not one of its ports.
        if [[ "${exposed[*]}" == *" media server"* ]]; then
            if [[ "${USE_MEDIA:-0}" -eq 1 ]]; then
                mtext="
A media server listens here on a port that is not one of its usual ones;
only its usual ports are listed as expected. Check whether it should be reachable."
            else
                mtext="
A media server is meant to be reached from other devices. If you use it,
choose \"Media server\" in the setup (or --use media) and it is listed as expected."
            fi
        fi
        for e in "${exposed[@]}"; do eports+=("${e%%  *}"); done
        # The helper could not read the firewall, or saw settings that
        # change at the next restart: said with the problem.
        if [[ "$_FWR_ENGINE" != nft ]]; then
            mtext+="
The firewall rules could not be read${_FWR_WHY:+ (${_FWR_WHY})}: these ports may be
reachable, and the fix does not block them."
        fi
        if [[ ${#_FWR_DRIFT[@]} -gt 0 ]]; then
            mtext+="
The saved firewall settings differ from what runs now ($(_join '; ' "${_FWR_DRIFT[@]:0:5}")); after a restart, what is reachable may differ."
        fi
        if [[ ${#close[@]} -gt 0 ]]; then
            fixargs=(fix_close_ports "${close[@]}")
            warn="other devices lose access|Other devices on your network can no longer connect to the ports you close. Programs on this PC (and containers using host networking) still can."
        fi
        # More than single devices (a network counts as everyone on it), or
        # may be: every device on the network, as far as anyone can tell.
        finding "$(_ctx high medium)" "${#exposed[@]} service(s) can be reached from your network" \
"These programs listen on the network and the firewall lets other devices reach them:
$(printf -- '- %s\n' "${exposed[@]}")
Dev servers, databases and debug ports often have no password because they
expect to be used from this PC only.${mtext}" \
"For each one: make it listen on 127.0.0.1 only (e.g. 'npm run dev -- --host 127.0.0.1',
'python -m http.server --bind 127.0.0.1', 'docker run -p 127.0.0.1:5432:5432 ...',
'ports: [\"127.0.0.1:5432:5432\"]' in a compose file), stop it if you don't need it,
or block the port in the firewall: the fix adds a reject rule for it to the
firewall policy bsc-block (see 'firewall-cmd --info-policy=bsc-block').
A forwarded port: remove its forward-port from the zone (Firewall app)." \
            "${fixargs[@]}"
        if [[ ${#close[@]} -gt 0 && ${#manual[@]} -eq 0 ]]; then
            after="blocked by the firewall, except the ports you tick as Expected; programs on this PC still reach them"
        elif [[ ${#close[@]} -gt 0 ]]; then
            after="firewall blocks the ports it can, except those you tick as Expected; $(_join ', ' "${manual[@]}"): listen on 127.0.0.1 only (manual)"
        else
            after="listening on 127.0.0.1 only, or blocked by the firewall (manual)"
        fi
        finding_change "reachable: $(_join ', ' "${eports[@]}")" "$after" "$warn"
        local -a aff=() cports=()
        local c
        for c in "${close[@]}"; do cports+=("${c%%|*}"); done
        # Closed ports first: finding_affects keeps the first entry per
        # feature, so "stops it" wins over a port left to manual steps.
        mapfile -t aff < <(_ports_affects "!" "Other devices can no longer reach it once its port is closed. Programs on this PC still can." "${cports[@]}"
                           _ports_affects "~" "The fix does not close this port; only the manual steps would." "${manual[@]}")
        finding_affects "${aff[@]}"
        # Expected covers these ports (a subset of the Expected ones): a new
        # port counts again.
        finding_keep_key "${ekeys[@]}"
    fi
    if [[ ${#blocked[@]} -gt 0 ]]; then
        check_note "Listening but blocked by the firewall: $(_join ', ' "${blocked[@]}")"
    fi

    # Ports opened by hand stay open after the program that needed them is
    # gone; the next program on that port is reachable at once.
    local -a stale=() stale_desc=() sfix=() sman=()
    local s sodd=""
    local -A soddz=()
    while IFS= read -r s; do
        [[ -n "$s" ]] || continue
        stale+=("${s}|nothing listening now|port")
        stale_desc+=("${s#*|} (zone $(_zone_shown "${s%%|*}"))")
        # A zone name the fix does not pass to firewall-cmd: by hand.
        if [[ "${s%%|*}" =~ ^[A-Za-z0-9_-]+$ ]]; then
            sfix+=("${s}|nothing listening now|port")
        else
            sman+=("${s#*|}")
            soddz["$(_zone_shown "${s%%|*}")"]=1
        fi
    done < <(_stale_port_entries)
    if [[ ${#soddz[@]} -gt 0 ]]; then
        sodd="
The fix leaves zone(s) $(printf '%s\n' "${!soddz[@]}" | sort | paste -sd, - | sed 's/,/, /g') alone: the name has
characters it does not pass to firewall-cmd. Close those ports by hand (manual steps)."
    fi
    if [[ ${#stale[@]} -gt 0 ]]; then
        local -a sargs=()
        [[ ${#sfix[@]} -gt 0 ]] && sargs=(fix_close_ports "${sfix[@]}")
        finding "$(_ctx low info)" "The firewall opens ${#stale[@]} port(s) that nothing uses" \
"These ports are open in the firewall, but no program listens on them now:
$(printf -- '- %s\n' "${stale_desc[@]}")
Whatever starts on one of them later - a dev server, a database - is reachable
from your network at once, without anyone deciding it should be.${sodd}" \
"firewall-cmd --permanent --zone=ZONE --remove-port=PORT/PROTO
firewall-cmd --reload" \
            "${sargs[@]}"
        if [[ ${#sfix[@]} -eq 0 ]]; then
            finding_change "open: $(_join ', ' "${stale_desc[@]}")" "closed in the firewall (manual)"
        elif [[ ${#sman[@]} -gt 0 ]]; then
            finding_change "open: $(_join ', ' "${stale_desc[@]}")" "closed, except those you tick as Expected; $(_join ', ' "${sman[@]}"): closed by hand (manual)" \
                "other devices lose access|A program you start on one of these ports later is only reachable from this PC until you open the port again."
        else
            finding_change "open: $(_join ', ' "${stale_desc[@]}")" "closed (open them again in the Firewall app when you need them)" \
                "other devices lose access|A program you start on one of these ports later is only reachable from this PC until you open the port again."
        fi
        local -a sports=() fports=() saff=()
        for s in "${stale[@]}"; do s="${s#*|}"; sports+=("${s%%|*}"); done
        for s in "${sfix[@]}"; do s="${s#*|}"; fports+=("${s%%|*}"); done
        # Ports the fix closes first: finding_affects keeps the first entry
        # per feature, so "!" wins over a port left to manual steps ("~").
        mapfile -t saff < <(_ports_affects "!" "Nothing uses the port right now, but it may be closed only because the program is not running (Steam, a game server). After the fix, other devices cannot reach it until you open the port again." "${fports[@]}"
                            _ports_affects "~" "The fix does not close this port; only the manual steps would." "${sman[@]}")
        finding_affects "${saff[@]}"
        finding_keep_key "${sports[@]}"
    fi

    if [[ $llmnr -eq 1 ]]; then
        finding "$(_ctx low info)" "LLMNR name resolution answers on the network" \
"systemd-resolved answers LLMNR queries (port 5355). On untrusted networks,
LLMNR can be abused to trick programs into sending login attempts to an
attacker. mDNS (.local names) keeps working without it." \
"Create /etc/systemd/resolved.conf.d/90-bazzite-sec-audit.conf with:
[Resolve]
LLMNR=no
then: sudo systemctl restart systemd-resolved" \
            fix_llmnr
        finding_change "LLMNR on (systemd-resolved answers on 5355)" "LLMNR=no (mDNS .local names keep working)" \
            "DNS restarts|systemd-resolved restarts; name lookups pause for a moment."
        finding_affects \
            "local_names!|Windows PCs can no longer find this PC by its bare name through LLMNR. .local names (mDNS) and IP addresses keep working."
    fi
    return 0
}

# _port_typical PORT/PROTO — what a port is usually used for ("" if unknown).
_port_typical() {
    local n="${1%%/*}"
    case "$n" in
        3000|3001|4200|5000|5173|8000|8001|8080|8081|8888|9000) echo "usually a development web server" ;;
        5432|5433) echo "usually PostgreSQL" ;; 3306) echo "usually MySQL / MariaDB" ;; 6379) echo "usually Redis" ;;
        27017) echo "usually MongoDB" ;; 11434) echo "usually Ollama" ;; 25565) echo "usually a Minecraft server" ;;
        19132) echo "usually Minecraft Bedrock" ;; 7777) echo "usually a game server (Terraria, ARK, ...)" ;;
        2456|2457) echo "usually a Valheim server" ;; 27015|27016) echo "usually a Steam game server" ;;
        8096|8920) echo "usually Jellyfin or Emby" ;; 7359) echo "usually Jellyfin or Emby discovery" ;;
        32400|32469) echo "usually Plex" ;; 32410|32411|32412|32413|32414) echo "usually Plex discovery" ;;
        4533) echo "usually Navidrome" ;; 22) echo "SSH" ;;
        # Vault and Duplicati use 8200 too: MiniDLNA only when it is here.
        8200) if _media_found minidlna; then echo "MiniDLNA (found on this PC)"; else echo "MiniDLNA's default port, also used by Vault and Duplicati"; fi ;;
    esac
}

# _port_close_risk PORT/PROTO — "RISK|WARNING" for closing a port: high
# when it belongs to a feature this PC uses (its row starts ticked, to stay
# open), medium when that cannot be told, low otherwise.
_port_close_risk() {
    local a key st why
    a=$(_ports_affects "!" "x" "$1")
    if [[ -n "$a" ]]; then
        key=$(_affect_key "$a"); st=$(feature_status "$key"); why=""
        [[ "$st" == *$'\t'* ]] && why="${st#*$'\t'}"
        case "${st%%$'\t'*}" in
            in)      echo "high|Closing it stops ${FEATURE_NAME[$key]} from other devices (in use here: ${why})."; return 0 ;;
            unknown) echo "medium|It belongs to ${FEATURE_NAME[$key]}${why:+ (${why})}; other devices lose it if you use that."; return 0 ;;
        esac
    fi
    echo "low|A program you start on this port later is only reachable from this PC until you open it again."
}

# ====================== THE BSC-BLOCK POLICY ======================
# Ports are blocked by one firewalld policy of this tool's own, bsc-block
# (design: firewall redesign plan, section 2): from ANY zone to HOST at
# priority -32768, so before every zone and every other policy, target
# CONTINUE. It holds one reject rich rule per blocked port and, before it,
# a copy of the accept of each single device that already had access to
# that port (it keeps that access). lib/fwreach.py checks, inside the
# script, that the change may go ahead (gate), keeps the interface and
# source bindings across the one reload (when the policy is created), and
# checks afterwards that each port is closed and nothing else changed
# (verify); otherwise the script takes back what it added.
# The functions here only write the scripts (text); nothing here runs
# firewall-cmd; fix_close_ports below offers them.

readonly _BSC_POLICY="bsc-block"
# The strict form of a rule bsc-block may hold (lib/fwreach.py BSC_RULE_RE),
# checked again before it is quoted into a root script.
readonly _BSC_RULE_RE='^rule (priority="-(1|2)" )?(family="ipv[46]" )?(source (address="[0-9A-Fa-f.:/]+"|mac="([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}"|ipset="[A-Za-z0-9_.-]+") )?port port="[0-9]{1,5}" protocol="(tcp|udp)" (accept|reject)( limit value="[0-9]{1,9}/[smhd]"( burst=[0-9]{1,8})?)?$'

# _bsc_rule_port RULE — "PORT/PROTO" of a bsc-block rule.
_bsc_rule_port() {
    local re=' port port="([0-9]{1,5})" protocol="(tcp|udp)" '
    [[ "$1" =~ $re ]] || return 1
    printf '%s/%s' "$((10#${BASH_REMATCH[1]}))" "${BASH_REMATCH[2]}"
}

# _bsc_rule_ok RULE — RULE is one bsc-block may hold: the copy of one
# device's accept at priority -2 (an address with its family, a MAC or an
# ipset), or the reject of a whole port (no family, source or limit) with
# no priority or -1. Anything else (quotes, "$", a backslash, a line break,
# a missing protocol, a network as the source) is refused.
_bsc_rule_ok() {
    local r="$1" pp a re='source address="([^"]*)"'
    [[ "$r" =~ $_BSC_RULE_RE ]] || return 1
    pp=$(_bsc_rule_port "$r") || return 1
    (( ${pp%/*} >= 1 && ${pp%/*} <= 65535 )) || return 1
    if [[ "$r" == *'" accept'* ]]; then
        [[ "$r" == 'rule priority="-2" '* && "$r" == *' source '* ]] || return 1
        if [[ "$r" =~ $re ]]; then
            a="${BASH_REMATCH[1]}"
            if [[ "$r" == *' family="ipv4" '* ]]; then
                [[ "$a" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/32)?$ ]] || return 1
            elif [[ "$r" == *' family="ipv6" '* ]]; then
                [[ "$a" == *:* && "$a" =~ ^[0-9A-Fa-f:.]+(/128)?$ ]] || return 1
            else
                return 1
            fi
        fi
        return 0
    fi
    [[ "$r" == 'rule port '*' reject' || "$r" == 'rule priority="-1" port '*' reject' ]]
}

# _bsc_reject_rule PORT/PROTO [KEEP] — the reject of a port; with KEEP (some
# device keeps access to it) at priority -1, after the accept copies at -2.
_bsc_reject_rule() {
    local p="${1%/*}" proto="${1#*/}"
    printf 'rule %sport port="%s" protocol="%s" reject' "$([[ -n "${2:-}" ]] && printf 'priority="-1" ')" "$p" "$proto"
}

# _bsc_rules_order RULE... — the rules checked and in the order they are
# added (the accept copies first, so no device is cut off while they go
# in), one per line; status 1 when any is refused, or the rules do not fit
# together (a port with an accept copy needs its reject at priority -1;
# each port has one reject).
_bsc_rules_order() {
    local r pp
    local -a acc=() rej=()
    local -A rejp=() keep=() seen=()
    for r in "$@"; do
        _bsc_rule_ok "$r" || return 1
        [[ -z "${seen["$r"]:-}" ]] || continue
        seen["$r"]=1
        pp=$(_bsc_rule_port "$r")
        if [[ "$r" == *'" accept'* ]]; then
            acc+=("$r"); keep["$pp"]=1
        else
            [[ -z "${rejp["$pp"]:-}" ]] || return 1
            rej+=("$r"); rejp["$pp"]="$r"
        fi
    done
    [[ ${#rej[@]} -gt 0 ]] || return 1
    for pp in "${!keep[@]}"; do
        [[ "${rejp["$pp"]:-}" == 'rule priority="-1" '* ]] || return 1
    done
    printf '%s\n' "${acc[@]}" "${rej[@]}"
}

# _bsc_block_script SPEC IFACES CLOSED KNOWN_DNAT RULE... — the fix script
# that blocks the ports CLOSED ("P/PROTO,...") with bsc-block (plan 2.2-2.4).
# SPEC and IFACES are what lib/fwreach.py report is given (the listeners and
# the LAN interfaces); KNOWN_DNAT ("P/PROTO<FROMPORT,...", may be empty) the
# forwarded ports the plan leaves to manual steps; RULE... the rejects of
# CLOSED (_bsc_reject_rule) and the accept copies of the devices that keep
# access (the K records). The script decides again whether bsc-block
# exists: if so, each rule is added now and to the saved settings, no
# reload ("gate use"); if not, the policy is created in the saved settings
# and the firewall reloaded once, with the bindings kept ("gate create").
# Then "verify"; on any failure an EXIT trap takes back, in reverse order,
# exactly what this run added (and a policy it created), and the script
# exits 1. Status 1 (nothing printed) when any argument is refused.
_bsc_block_script() {
    local b_spec="$1" b_lan="$2" b_ports="$3" b_dnat="$4" r i n pp lib tmp args p="--policy=${_BSC_POLICY}" qr
    shift 4
    local -a rules=()
    local -A cl=()
    [[ "$b_spec" =~ ^[0-9A-Za-z.:*%_@,-]+$ && "$b_lan" =~ ^[A-Za-z0-9_.@:+,-]*$ ]] || return 1
    [[ "$b_ports" =~ ^[0-9]{1,5}/(tcp|udp)(,[0-9]{1,5}/(tcp|udp))*$ ]] || return 1
    local dre='^[0-9]{1,5}/(tcp|udp)[<][0-9]{1,5}(,[0-9]{1,5}/(tcp|udp)[<][0-9]{1,5})*$'
    [[ -z "$b_dnat" || "$b_dnat" =~ $dre ]] || return 1
    mapfile -t rules < <(_bsc_rules_order "$@" || echo '-')
    [[ ${#rules[@]} -gt 0 && "${rules[-1]}" != - ]] || return 1
    # The rejects are exactly the ports in CLOSED.
    for pp in ${b_ports//,/ }; do cl["$((10#${pp%/*}))/${pp#*/}"]=0; done
    for r in "${rules[@]}"; do
        [[ "$r" == *' reject' ]] || continue
        pp=$(_bsc_rule_port "$r")
        [[ -n "${cl["$pp"]+x}" ]] || return 1
        cl["$pp"]=1
    done
    for pp in "${!cl[@]}"; do [[ "${cl["$pp"]}" == 1 ]] || return 1; done
    lib=$(_q "${SCRIPT_DIR}/lib/fwreach.py")
    tmp=$(_q "${RUN_TMP}")
    args="--listeners $(_q "$b_spec") --lan $(_q "$b_lan")"
    n=${#rules[@]}
    printf '%s\n' "_fwr() { timeout 60 python3 -I ${lib} \"\$@\"; }" \
        "_bsc_new=0 _bsc_done=0"
    for ((i = 1; i <= n; i++)); do printf '_bsc_t%d=0 _bsc_p%d=0\n' "$i" "$i"; done
    printf '%s\n' "_bsc_before=\$(mktemp ${tmp}/bsc-before.XXXXXX)" \
        "_bsc_bind=\$(mktemp ${tmp}/bsc-bind.XXXXXX)" \
        "# On any failure: take back, newest first, what this run added." \
        '_bsc_end() {' \
        '    _bsc_rc=$?' \
        '    if [ "$_bsc_done" != 1 ]; then'
    for ((i = n; i >= 1; i--)); do
        qr=$(_q "${rules[i - 1]}")
        printf '        [ "$_bsc_t%d" = 0 ] || firewall-cmd %s --remove-rich-rule=%s || true\n' "$i" "$p" "$qr"
        printf '        [ "$_bsc_p%d" = 0 ] || firewall-cmd --permanent %s --remove-rich-rule=%s || true\n' "$i" "$p" "$qr"
    done
    printf '%s\n' '        if [ "$_bsc_new" = 1 ]; then' \
        "            firewall-cmd --permanent --delete-policy=${_BSC_POLICY} || true" \
        "            echo $(_q "The new ${_BSC_POLICY} policy was taken out of the saved settings; its empty copy in the running firewall does nothing and goes away at the next reload or restart.") >&2" \
        '        fi' \
        "        echo $(_q "Nothing was blocked: what this change added was taken back.") >&2" \
        '        [ "$_bsc_rc" -ne 0 ] || _bsc_rc=1' \
        '    fi' \
        '    rm -f -- "$_bsc_before" "$_bsc_bind"' \
        '    exit "$_bsc_rc"' \
        '}' \
        'trap _bsc_end EXIT' \
        "_fwr report ${args} --format json > \"\$_bsc_before\"" \
        "if firewall-cmd --permanent --info-policy=${_BSC_POLICY} >/dev/null 2>&1; then" \
        "    # ${_BSC_POLICY} exists: each rule now and in the saved settings, no reload." \
        '    _fwr gate use || exit 1'
    for ((i = 1; i <= n; i++)); do
        qr=$(_q "${rules[i - 1]}")
        printf '    firewall-cmd %s --query-rich-rule=%s >/dev/null 2>&1 || { _bsc_t%d=1; firewall-cmd %s --add-rich-rule=%s; }\n' "$p" "$qr" "$i" "$p" "$qr"
        printf '    firewall-cmd --permanent %s --query-rich-rule=%s >/dev/null 2>&1 || { _bsc_p%d=1; firewall-cmd --permanent %s --add-rich-rule=%s; }\n' "$p" "$qr" "$i" "$p" "$qr"
    done
    printf '%s\n' 'else' \
        "    # The first time: the policy is made in the saved settings, then the one reload." \
        '    _fwr gate create || exit 1' \
        '    _bsc_new=1' \
        "    firewall-cmd --permanent --new-policy=${_BSC_POLICY}" \
        "    firewall-cmd --permanent ${p} --set-description=$(_q "Ports blocked by Bazzite Security Check (undo with --undo)")" \
        "    firewall-cmd --permanent ${p} --set-target=CONTINUE" \
        "    firewall-cmd --permanent ${p} --set-priority=-32768" \
        "    firewall-cmd --permanent ${p} --add-ingress-zone=ANY" \
        "    firewall-cmd --permanent ${p} --add-egress-zone=HOST"
    for ((i = 1; i <= n; i++)); do
        printf '    _bsc_p%d=1; firewall-cmd --permanent %s --add-rich-rule=%s\n' "$i" "$p" "$(_q "${rules[i - 1]}")"
    done
    printf '%s\n' '    _fwr bindings save "$_bsc_bind"' \
        "   $(for ((i = 1; i <= n; i++)); do printf ' _bsc_t%d=1' "$i"; done)" \
        '    firewall-cmd --reload' \
        "    _fwr bindings restore \"\$_bsc_bind\" || { echo $(_q "Some interfaces or addresses were not bound to their zone again after the reload (see above): bind them by hand, or restart the firewall.") >&2; exit 1; }" \
        'fi' \
        "_fwr verify ${args} --closed $(_q "$b_ports") --before \"\$_bsc_before\" --policy ${_BSC_POLICY}$([[ -n "$b_dnat" ]] && printf ' --known-dnat %s' "$(_q "$b_dnat")") || { echo $(_q "The check after the change failed (see above).") >&2; exit 1; }" \
        '_bsc_done=1'
}

# _bsc_undo_script RULE... — the undo of a _bsc_block_script with these
# rules (plan 2.5): each rule taken out, newest first, now and from the
# saved settings; then the policy is deleted from the saved settings once
# it holds nothing. firewall-cmd only (it does not need lib/, so it still
# works after the tool moves), and no reload: the empty policy left in
# the running firewall does nothing and goes away at the next reload.
_bsc_undo_script() {
    local i n p="--policy=${_BSC_POLICY}" qr l
    local -a rules=()
    mapfile -t rules < <(_bsc_rules_order "$@" || echo '-')
    [[ ${#rules[@]} -gt 0 && "${rules[-1]}" != - ]] || return 1
    n=${#rules[@]}
    printf '%s\n' "firewall-cmd --state >/dev/null 2>&1 || { echo $(_q "The firewall is not running: ${_BSC_POLICY} was not changed.") >&2; exit 1; }"
    for ((i = n; i >= 1; i--)); do
        qr=$(_q "${rules[i - 1]}")
        printf 'firewall-cmd %s --remove-rich-rule=%s || true\n' "$p" "$qr"
        printf 'firewall-cmd --permanent %s --remove-rich-rule=%s || true\n' "$p" "$qr"
    done
    printf 'if firewall-cmd --permanent --info-policy=%s >/dev/null 2>&1' "$_BSC_POLICY"
    for l in rich-rules ports services protocols forward-ports; do
        printf ' \\\n   && _bsc_l=$(firewall-cmd --permanent %s --list-%s) && [ -z "$_bsc_l" ]' "$p" "$l"
    done
    printf '%s\n' '; then' \
        "    firewall-cmd --permanent --delete-policy=${_BSC_POLICY}" \
        'fi'
}

# fix_close_ports "PORT/PROTO|WHAT|KEY|IDS"... — block ports for other devices
# with this tool's firewall policy bsc-block (plan section 2): one reject
# rule per port, now and in the saved settings, with a copy before it of
# the accept of each single device that already had access (it keeps that
# access). WHAT names the program, KEY is what the port is Expected as (the
# port and its program), IDS the sockets the check saw (for the record:
# every port is checked again here, as the firewall is now). The person
# ticks the ports that are Expected to stay open (those of a feature in use
# start ticked, as do ports marked Expected before); every other port is
# blocked. The script checks again that it may go ahead, and afterwards
# that each port is closed and nothing else changed; otherwise it takes
# back what it added (_bsc_block_script). The firewall is reloaded only
# the first time, when the policy is made.
# Lines of 1.6 ("ZONE|PORT/PROTO|WHAT|HOW|KEY|ADDRESSES") are still taken:
# ZONE and HOW are ignored. A port entry nothing listens on (the unused
# ports finding, WHAT "nothing listening now") is still removed from its
# zone the 1.6 way (_fix_close_entries) until that finding moves to the
# helper too (plan phase 6).
fix_close_ports() {
    local a f1 f2 f3 f5 e what key rc
    local -a order=() stale=()
    local -A what_of=() key_of=()
    for a in "$@"; do
        IFS='|' read -r f1 f2 f3 _ f5 _ <<< "$a"
        if [[ "$f1" =~ ^[0-9]{1,5}/(tcp|udp)$ ]]; then
            e="$f1"; what="$f2"; key="$f3"
        elif [[ "$f3" == "nothing listening now" ]]; then
            stale+=("$a")
            continue
        else
            # A 1.6 line (never one with an odd zone name: 1.6 did not write
            # those).
            [[ "$f1" =~ ^[A-Za-z0-9_-]+$ ]] || continue
            e="$f2"; what="$f3"; key="$f5"
            # A 1.6 line for a range entry: the port the program listens on
            # (its KEY starts with it).
            [[ "$e" =~ ^[0-9]{1,5}/(tcp|udp)$ ]] || e="${key%% *}"
        fi
        [[ "$e" =~ ^0*([0-9]{1,5})/(tcp|udp)$ ]] || continue
        e="$((10#${BASH_REMATCH[1]}))/${BASH_REMATCH[2]}"
        (( ${e%/*} >= 1 && ${e%/*} <= 65535 )) || continue
        [[ -n "${what_of[$e]+x}" ]] || order+=("$e")
        [[ -n "${what_of[$e]:-}" ]] || what_of["$e"]="${what//|//}"
        [[ -n "${key_of[$e]:-}" ]] || key_of["$e"]="${key:-$e}"
    done
    if [[ ${#order[@]} -eq 0 ]]; then
        [[ ${#stale[@]} -gt 0 ]] || return 1
        _fix_close_entries "${stale[@]}"
        return
    fi
    # The firewall as it is now, not as the check saw it (asked again by
    # the next check too); a row per port.
    local id proto port rule risk warn t row kaddr klim
    local -a items=() todo=()
    local -A ids_of=() keep_of=() kept_addrs=()
    _fwr_reset
    _fwr_load "${order[@]}"
    # Every socket on each port (loopback ones and "x" for no socket too).
    for id in "${!_FWR_LST[@]}"; do
        IFS=$'\x1f' read -r proto _ port _ <<< "$(_fwr_sock "$id")"
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        e="$((10#$port))/${proto}"
        ids_of["$e"]+="${ids_of[$e]:+ }${id}"
    done
    # The devices that keep access to each port (K records, checked again
    # before the script is written).
    for e in "${order[@]}"; do
        kaddr=""; klim=0
        for id in ${ids_of[$e]:-}; do
            while IFS= read -r rule; do
                [[ -n "$rule" ]] || continue
                [[ $'\n'"${keep_of[$e]:-}" == *$'\n'"${rule}"$'\n'* ]] && continue
                keep_of["$e"]+="${rule}"$'\n'
                [[ "$rule" =~ source\ (address|mac|ipset)=\"([^\"]*)\" ]] && kaddr+="${kaddr:+, }${BASH_REMATCH[2]}"
                [[ "$rule" == *" limit value="* ]] && klim=1
            done <<< "${_FWR_K[$id]:-}"
        done
        [[ -n "$kaddr" ]] && kept_addrs["$e"]="devices your rules allow (${kaddr}) keep access$( (( klim )) && printf ', at the rate your rules set')"
        IFS='|' read -r risk warn <<< "$(_port_close_risk "$e")"
        row="${what_of[$e]}${kept_addrs[$e]:+ · ${kept_addrs[$e]}}$(t=$(_port_typical "$e"); [[ -n $t ]] && printf ' · %s' "$t")"
        items+=("$e" "${key_of[$e]}" "$(ui_item "$e" "$row" "$risk" "$warn")" "$([[ $risk == high ]] && echo on || echo off)")
    done
    rc=1
    # Everything ticked: nothing to block (the ticks are saved).
    if UI_CHOOSE_TITLE="Which ports should other devices still reach?" UI_CHOOSE_OK="Block the others" \
        expected_pick todo "Choose the ports other devices on your network should still reach.
Other devices can no longer connect to a blocked port; programs on this PC
still can.
$(_expected_pick_text "is blocked in the firewall")" "${items[@]}" && [[ ${#todo[@]} -gt 0 ]]; then
        _fcp_block todo ids_of keep_of kept_addrs
        rc=$?
    fi
    _fwr_reset
    return "$rc"
}

# _fcp_block TODO IDS_OF KEEP_OF KEPT_ADDRS — block the ports in the array
# TODO for fix_close_ports, by what the helper says now (the _FWR_ caches):
# IDS_OF maps each port to its sockets, KEEP_OF to the accept copies of the
# devices that keep access (one a line), KEPT_ADDRS to how its row says so.
_fcp_block() {
    local -n _fb_todo="$1" _fb_ids="$2" _fb_keep="$3" _fb_kept="$4"
    local e id proto port lo v rule mode="" gate_out why line
    local -a rules=() blockp=() closed=() lmanual=() already=() single=()
    # Each port to block, decided by what the helper says now: open and sure
    # of every way in is blocked; closed (or only single devices) is said;
    # anything else is left to manual steps, with the reason.
    local nopen nlim nunsure nfwd nnote
    for e in "${_fb_todo[@]}"; do
        nopen=0; nlim=0; nunsure=0; nfwd=0; nnote=""
        for id in ${_fb_ids[$e]:-}; do
            v=$(_fwr_verdict "$id")
            [[ -n "$(_fwr_dnat "$id")" ]] && nfwd=1
            case "$v" in
                closed) ;;
                limited) nlim=1 ;;
                open)
                    # Open only through a forwarded port, or a way the
                    # helper is not sure of: not blocked by the fix.
                    if _fwr_blockable "$id"; then nopen=1; else nunsure=1; fi ;;
                *) nunsure=1 ;;
            esac
            # A device the helper could not copy would lose its access.
            for line in "${_FWR_NOTES[@]}"; do
                [[ "$line" == "listener ${id}: "* ]] && nnote="${line#"listener ${id}: "}"
            done
        done
        if [[ "$_FWR_ENGINE" != nft ]]; then
            lmanual+=("${e} (the firewall rules could not be read${_FWR_WHY:+: ${_FWR_WHY}})")
        elif (( nunsure && nfwd && ! nopen )); then
            lmanual+=("${e} (reached through a forwarded port: remove the forward-port by hand)")
        elif (( nunsure )); then
            lmanual+=("${e} (it may be reachable in a way the check cannot be sure of)")
        elif [[ -n "$nnote" ]]; then
            lmanual+=("${e} (${nnote})")
        elif (( nopen )) && [[ "$_FWR_FWD" != running ]]; then
            lmanual+=("${e} (firewalld $([[ "$_FWR_FWD" == stopped ]] && echo "is not running" || echo "could not be read"): the block is a firewalld policy)")
        elif (( nopen )); then
            blockp+=("$e")
            (( nfwd )) && lmanual+=("${e} (also reached through a forwarded port: remove the forward-port by hand)")
        elif (( nlim )); then
            single+=("$e")
        else
            already+=("$e")
        fi
    done
    # The rules: the copies for the kept devices, then each port's reject
    # (after them, at priority -1, when the port has copies). A rule that
    # is not of the strict form leaves its port to manual steps.
    local -a ok_ports=()
    local -a dnat_all=()
    for e in "${blockp[@]}"; do
        local -a kr=()
        local kbad=0
        while IFS= read -r rule; do
            [[ -n "$rule" ]] || continue
            _bsc_rule_ok "$rule" || { kbad=1; break; }
            kr+=("$rule")
        done <<< "${_fb_keep[$e]:-}"
        if (( kbad )); then
            lmanual+=("${e} (a device's access could not be copied before the block)")
            continue
        fi
        rules+=("${kr[@]}" "$(_bsc_reject_rule "$e" "$([[ ${#kr[@]} -gt 0 ]] && echo keep)")")
        ok_ports+=("$e")
        for id in ${_fb_ids[$e]:-}; do
            while IFS= read -r line; do
                [[ -n "$line" && " ${dnat_all[*]} " != *" ${line} "* ]] && dnat_all+=("$line")
            done < <(_fwr_dnat "$id")
        done
    done
    # May the change go ahead (plan 2.1)? Asked now, and again in the script.
    if [[ ${#ok_ports[@]} -gt 0 ]]; then
        if firewall-cmd --permanent --info-policy="${_BSC_POLICY}" > /dev/null 2>&1; then mode=use; else mode=create; fi
        gate_out=$(_fwr_gate "$mode")
        why=$(sed -n 's/^refused\t//p' <<< "$gate_out" | head -n1)
        if ! grep -q $'^ok\t' <<< "$gate_out"; then
            for e in "${ok_ports[@]}"; do lmanual+=("${e} (${why:-the firewall could not be checked})"); done
            ok_ports=(); rules=()
        else
            while IFS= read -r line; do
                [[ "$line" == N$'\t'* ]] && CHANGE_WARN+=("policy order|${line#N$'\t'}")
            done <<< "$gate_out"
        fi
    fi
    local script="" undo="" lnote="" spec="" it
    # The sockets the script checks: every one listening (nothing else may
    # change), and the ports blocked that nothing listens on.
    for it in ${_FWR_SPEC//,/ }; do
        id="${it%%:*}"
        IFS=$'\x1f' read -r proto _ port _ _ lo <<< "$(_fwr_sock "$id")"
        [[ "$lo" != x || " ${ok_ports[*]} " == *" $((10#$port))/${proto} "* ]] && spec+="${spec:+,}${it}"
    done
    if [[ ${#ok_ports[@]} -gt 0 ]]; then
        if ! script=$(_bsc_block_script "$spec" "$_FWR_LAN" "$(_join ',' "${ok_ports[@]}")" "$(_join ',' "${dnat_all[@]}")" "${rules[@]}") \
           || ! undo=$(_bsc_undo_script "${rules[@]}"); then
            for e in "${ok_ports[@]}"; do lmanual+=("${e} (the block could not be written safely)"); done
            ok_ports=(); script=""; undo=""
        fi
    fi
    for e in "${ok_ports[@]}"; do closed+=("${e}${_fb_kept[$e]:+ (${_fb_kept[$e]})}"); done
    # What the fix did not change, and why: said after it, and kept with
    # the problem (the report says it too). Written first by the root
    # script, so it is there even when a later step fails.
    [[ ${#lmanual[@]} -gt 0 ]] && lnote="Not blocked, left to manual steps: $(_join '; ' "${lmanual[@]}"). Some ports could not be blocked safely; the reason is given for each. Block them by hand (see the problem's steps)."
    [[ ${#already[@]} -gt 0 ]] && lnote+="${lnote:+ }Already closed: $(_join ', ' "${already[@]}")."
    [[ ${#single[@]} -gt 0 ]] && lnote+="${lnote:+ }Already let in only from single devices your rules allow: $(_join ', ' "${single[@]}")."
    if [[ -n "$lnote" ]]; then
        if [[ -z "$script" ]]; then
            print_status "WARN" "$lnote"
            [[ -n "${CURRENT_FINDING:-}" ]] && F_FIXNOTE[CURRENT_FINDING]="$lnote"
            [[ "$UI_MODE" == kde ]] && ui_msg "Nothing was changed. ${lnote}"
            return 1
        fi
        CHANGE_WARN+=("$([[ ${#lmanual[@]} -gt 0 ]] && echo "left to manual steps" || echo "already closed")|${lnote}")
        script="printf '%s\n' $(_q "$lnote") > \"\$_fix_note\""$'\n'"${script}"
    fi
    [[ -n "$script" ]] || return 1
    local nkept=0
    for e in "${ok_ports[@]}"; do [[ -n "${_fb_kept[$e]:-}" ]] && nkept=1; done
    (( nkept )) \
        && CHANGE_WARN+=("devices keep access|The devices your firewall rules already let in keep access to these ports: the block copies their allow rule before it, at the highest priority (it then comes before your other policies for that device and port).")
    [[ "$mode" == create ]] \
        && CHANGE_WARN+=("firewall reload|The first time, the firewall is reloaded once to add this tool's policy bsc-block; interfaces and addresses bound to a zone for this session only are bound again.")
    CHANGE_AFTER="blocked: $(_join ', ' "${closed[@]}")"
    # What blocking these ports (not the Expected ones) stops.
    CHANGE_AFFECT=$(_ports_affects "!" "Other devices can no longer reach it once its port is closed. Programs on this PC still can." "${ok_ports[@]}")
    CHANGE_AFFECT_SET=1
    apply_change "$script" "$undo" \
        "Undo this with --undo, or remove a port's rule from the policy bsc-block in the Firewall app (firewall-config)."
}

# _fix_close_entries "ZONE|PORT/PROTO|WHAT|HOW[|KEY[|ADDRESSES]]"... — the 1.6
# way, kept for the unused port entries until plan phase 6: block ports in the
# firewall, now and permanently: HOW "port" removes a port the zone opens by
# itself, "reject" adds a rich rule that blocks it where the zone opens it
# with others (a range like 1025-65535). The person ticks the ports that are
# Expected to stay open (those of a feature in use start ticked, as do
# ports marked Expected before); every other port is blocked. No reload:
# that would also drop other runtime-only changes.
# ADDRESSES (space-separated) are the ones the port is listened on: a rule
# for one local address closes it only when it is closed on each of them
# (_fw_port_verdict_at). Without them (a fix line saved by an earlier
# version), such a rule is not counted: the port is blocked as if it were
# open, which only adds a rule that changes nothing.
_fix_close_entries() {
    local -a items=() todo=() order=()
    local a z e what how risk warn t key zl ads
    # One row per port: closing it applies to every zone listed for it.
    local -A zones_of=() what_of=() key_of=() ads_of=()
    for a in "$@"; do
        # KEY: what the port is Expected as (the port and its program).
        IFS='|' read -r z e what how key ads <<< "$a"
        # Addresses only (a wildcard is "*"); anything else is dropped.
        [[ -z "${ads//[0-9A-Fa-f.:* ]/}" ]] || ads=""
        [[ "$z" =~ ^[A-Za-z0-9_-]+$ ]] || continue
        if [[ "$how" == reject ]]; then
            [[ "$e" =~ ^[0-9]{1,5}/(tcp|udp)$ ]] || continue
        else
            _fw_port_entry "$e" || continue
            how=port
        fi
        [[ -n "${zones_of[$e]+x}" ]] || order+=("$e")
        [[ " ${zones_of[$e]:-} " == *" ${z}:${how} "* ]] || zones_of["$e"]+="${zones_of[$e]:+ }${z}:${how}"
        [[ -n "${what_of[$e]:-}" ]] || what_of["$e"]="$what"
        [[ -n "${key_of[$e]:-}" ]] || key_of["$e"]="${key:-$e}"
        [[ -n "${ads_of["$e"]:-}" ]] || ads_of["$e"]="$ads"
    done
    # Each zone is read again as the firewall has it now, not as the check
    # saw it (the caches are dropped for it; ipsets and source zones too):
    # the rules may have changed since. Once, before the rows, so the rows
    # and the fix go by the same rules. A zone that cannot be read now is
    # left to manual steps.
    local -A zread=() zbad=()
    _FW_IPSET_FEW=(); _FW_SRC_DONE=0
    for e in "${order[@]}"; do
        for t in ${zones_of[$e]}; do
            z="${t%%:*}"
            [[ -z "${zread[$z]:-}" ]] || continue
            zread["$z"]=1
            unset "_FW_ZONE_ALL[$z]" "_FW_ZONE_OPEN[$z]"
            if ! _fw_zone_load "$z" || [[ -z "${_FW_ZONE_ALL[$z]:-}" ]]; then zbad["$z"]=1; fi
        done
    done
    for e in "${order[@]}"; do
        IFS='|' read -r risk warn <<< "$(_port_close_risk "$e")"
        zl=""
        local keepers="" klim=0 la
        for t in ${zones_of[$e]}; do
            zl+="${zl:+, }zone $(_zone_shown "${t%%:*}")$([[ ${t##*:} == reject ]] && printf ' (blocked with a firewall rule: it opens it in a range)')"
            if [[ -n "${zbad[${t%%:*}]:-}" ]]; then
                zl+=" (could not read the zone: left to manual steps)"
            elif [[ "${t##*:}" == reject ]]; then
                la=$(_fw_limited_accepts "${t%%:*}" "${e%/*}" "${e#*/}") || true
                keepers+="${keepers:+ }$(cut -f1 <<< "$la" | paste -sd' ' -)"
                # A copy with a limit: that rate now really applies (the
                # reject refuses the rest).
                [[ "$(cut -f2 <<< "$la")" == *" limit value="* ]] && klim=1
            fi
        done
        keepers=$(tr ' ' '\n' <<< "$keepers" | grep -v '^$' | sort -u | paste -sd, - | sed 's/,/, /g')
        [[ -n "$keepers" ]] && zl+=" · addresses your rules allow (${keepers}) keep access$( (( klim )) && printf ', at the rate your rules set')"
        items+=("$e" "${key_of[$e]}" \
            "$(ui_item "${e}" "${what_of[$e]} · ${zl}$(t=$(_port_typical "$e"); [[ -n $t ]] && printf ' · %s' "$t")" "$risk" "$warn")" \
            "$([[ $risk == high ]] && echo on || echo off)")
    done
    [[ ${#items[@]} -gt 0 ]] || return 1
    UI_CHOOSE_TITLE="Which ports should other devices still reach?" UI_CHOOSE_OK="Block the others" \
        expected_pick todo "Choose the ports other devices on your network should still reach.
Other devices can no longer connect to a blocked port; programs on this PC
still can.
$(_expected_pick_text "is blocked in the firewall")" "${items[@]}" || return 1
    # Everything ticked: nothing to block (the ticks are saved).
    [[ ${#todo[@]} -gt 0 ]] || return 1
    # Each port to block, once per zone it is closed in, with the port
    # checked again: the one the program listens on (the KEY starts with
    # it), else the entry's first port. The port entries this run removes.
    local -a pairs=()
    local -A rmset=()
    local lp lproto
    for e in "${todo[@]}"; do
        lp="${key_of[$e]%% *}"; lproto="${lp#*/}"; lp="${lp%%/*}"
        [[ "$lp" =~ ^[0-9]+$ ]] && _ports_cover "$e" "$lp" "$lproto" || lp="${e%%[-/]*}"
        for t in ${zones_of[$e]:-}; do
            pairs+=("${t%%:*}|${e}|${t##*:}|${lp}")
            [[ "${t##*:}" == port ]] && rmset["${t%%:*}|${e}"]=1
        done
    done

    # Every pair is decided first; then the port entries of pairs that went
    # to manual steps (nothing of theirs is removed) are taken out of
    # rmset, and every pair is decided again, until nothing changes: a port
    # still open through an entry that is left is not said to be blocked.
    # The firewall is asked once per question (_FCP_Q), not once per round.
    local script="" undo="" perm rt qz qe zs rule qr ents ent v pv ok rmz changed round=0
    local -a closed=() lmanual=() already=() pman=()
    local -A _FCP_Q=()
    # _fcp_q KEY CMD... — CMD's status, asked once per KEY in this fix.
    _fcp_q() {
        local k="$1"; shift
        if [[ -z "${_FCP_Q[$k]+x}" ]]; then "$@" > /dev/null 2>&1; _FCP_Q["$k"]=$?; fi
        return "${_FCP_Q[$k]}"
    }
    # _fcp_pv ZONE PORT PROTO ENTRIES [RULES] [ADDRESSES] — _fw_perm_verdict,
    # asked once per argument list.
    _fcp_pv() {
        local k="pv|$1|$2|$3|$4|${5:-}|${6:-}"
        [[ -n "${_FCP_Q[$k]+x}" ]] || _FCP_Q["$k"]=$(_fw_perm_verdict "$@")
        printf '%s' "${_FCP_Q[$k]}"
    }
    # _fcp_rm ZONE — this run's port entries for ZONE (rmset), space-separated.
    _fcp_rm() {
        local k out=""
        for k in "${!rmset[@]}"; do [[ "${k%%|*}" == "$1" ]] && out+="${out:+ }${k#*|}"; done
        printf '%s' "$out"
    }
    # _fcp_one — decide the pair z|e|how|lp (fix_close_ports' locals):
    # its steps into script and undo, its line into closed, lmanual or
    # already; a port pair left without any removal into pman.
    _fcp_one() {
        local -a lim=() adds=()
        local lr rv u_rt="" u_pm=""
        qz=$(_q "$z"); qe=$(_q "$e"); zs=$(_zone_shown "$z")
        # A port pair whose entry nothing below removes: out of rmset next
        # round (set back where the entry is removed).
        [[ "$how" == port ]] && pman+=("${z}|${e}")
        if [[ -n "${zbad[$z]:-}" ]]; then
            lmanual+=("${e} (zone ${zs}: could not read the zone)")
            return 0
        fi
        v=$(_fw_port_verdict_at "$z" "$lp" "${e#*/}" "${ads_of["$e"]:-}")
        # Closed now: "already closed" only when the saved settings keep it
        # closed too (the next reload brings those back), without every
        # entry of this zone this run removes. A port entry left only in
        # the saved settings is removed there, when that closes it.
        if [[ "$v" == closed ]]; then
            perm=0
            [[ "$how" == port ]] && _fcp_q "pq|$z|$e" firewall-cmd --permanent --zone="$z" --query-port="$e" && perm=1
            rmz=$(_fcp_rm "$z")
            (( perm )) && [[ " $rmz " != *" ${e} "* ]] && rmz+="${rmz:+ }${e}"
            pv=$(_fcp_pv "$z" "$lp" "${e#*/}" "$rmz" "" "${ads_of["$e"]:-}")
            if [[ "$pv" == closed && $perm -eq 1 ]]; then
                script+="firewall-cmd --permanent --zone=${qz} --remove-port=${qe}"$'\n'
                undo+="firewall-cmd --permanent --zone=${qz} --add-port=${qe}"$'\n'
                closed+=("${e} (zone ${zs}, in the saved settings)")
                # pman only grows and shrinks at its end (this pair's entry
                # is the last one), so unsetting the last index keeps it dense.
                [[ "$how" == port ]] && unset "pman[$(( ${#pman[@]} - 1 ))]"
            elif [[ "$pv" == closed ]]; then
                already+=("${e} (zone ${zs})")
            elif [[ "$pv" == unread ]]; then
                lmanual+=("${e} (zone ${zs}: closed now, but its saved settings could not be read)")
            elif [[ "$pv" == only* ]]; then
                lmanual+=("${e} (zone ${zs}: closed only until the next reload; the saved settings let it in from some addresses)")
            else
                lmanual+=("${e} (zone ${zs}: closed only until the next reload; the saved settings open it)")
            fi
            return 0
        fi
        if [[ "$how" == reject ]]; then
            # Checked again now, as the zone is: let in only from some
            # addresses by a rule (left as it is, by hand), or no longer
            # blockable with a rule (an accept of some sources that cannot
            # be copied before the reject, which would cut them off; an
            # accept from everyone that comes first; no range opens it any
            # more). Then the port is left to manual steps, with the reason.
            if [[ "$v" != open ]]; then
                lmanual+=("${e} (zone ${zs}: let in only from ${v#only } by a rule now)")
                return 0
            fi
            if ! _rejectable_in_zone "$z" "${e%/*}" "${e#*/}" "${ads_of["$e"]:-}"; then
                lmanual+=("${e} (zone ${zs}: ${_RJ_WHY:-the firewall rules changed since the check})")
                return 0
            fi
            # Sources the person's own accept rules let in keep access: those
            # rules are added again before the reject (a negative priority
            # runs first), and the reject gets a negative priority too, so it
            # comes after them. Nothing else of the zone changes.
            mapfile -t lim < <(_fw_limited_accepts "$z" "${e%/*}" "${e#*/}")
            for lr in "${lim[@]}"; do
                [[ -n "$lr" ]] && adds+=("${lr#*$'\t'}")
            done
            if [[ ${#adds[@]} -gt 0 ]]; then adds+=("$(_reject_rule "$e" -1)"); else adds=("$(_reject_rule "$e")"); fi
            # The saved settings get the rules too. When they cannot be
            # read, what they hold (and what the next reload brings back) is
            # not known; when, with the rules added, they still let the port
            # in other than the zone now will (an accept from everyone at a
            # lower priority only there, say), the next reload opens it
            # again. Either way the port is left to manual steps, as for an
            # entry.
            pv=$(_fcp_pv "$z" "$lp" "${e#*/}" "$(_fcp_rm "$z")" "$(printf '%s\n' "${adds[@]}")" "${ads_of["$e"]:-}")
            if [[ "$pv" == unread ]]; then
                lmanual+=("${e} (zone ${zs}: the saved settings could not be read)")
                return 0
            fi
            if [[ "$pv" != closed ]]; then
                rv=$(_FW_ZONE_ALL["$z"]=$(_fw_with_rules "${_FW_ZONE_ALL[$z]:-}" "$(printf '%s\n' "${adds[@]}")"); _fw_port_verdict_at "$z" "$lp" "${e#*/}" "${ads_of["$e"]:-}")
                if [[ "$(_fw_verdict_key "$pv")" != "$(_fw_verdict_key "$rv")" && "$pv" == open ]]; then
                    lmanual+=("${e} (zone ${zs}: open again at the next reload: the saved settings open it another way)")
                    return 0
                elif [[ "$(_fw_verdict_key "$pv")" != "$(_fw_verdict_key "$rv")" ]]; then
                    lmanual+=("${e} (zone ${zs}: open again at the next reload: the saved settings let it in from some addresses)")
                    return 0
                fi
            fi
            for rule in "${adds[@]}"; do
                qr=$(_q "$rule")
                _fcp_q "rq|$z|$rule" firewall-cmd --zone="$z" --query-rich-rule="$rule" \
                    || { script+="firewall-cmd --zone=${qz} --add-rich-rule=${qr}"$'\n'; u_rt="firewall-cmd --zone=${qz} --remove-rich-rule=${qr}"$'\n'"${u_rt}"; }
                _fcp_q "prq|$z|$rule" firewall-cmd --permanent --zone="$z" --query-rich-rule="$rule" \
                    || { script+="firewall-cmd --permanent --zone=${qz} --add-rich-rule=${qr}"$'\n'; u_pm="firewall-cmd --permanent --zone=${qz} --remove-rich-rule=${qr}"$'\n'"${u_pm}"; }
            done
            # The undo takes away exactly what was added, the reject first.
            undo+="${u_rt}${u_pm}"
            closed+=("${e} (zone ${zs}, blocked by a rule$([[ ${#adds[@]} -gt 1 ]] && printf '; the addresses your rules allow keep access'))")
            return 0
        fi
        perm=0; rt=0
        _fcp_q "pq|$z|$e" firewall-cmd --permanent --zone="$z" --query-port="$e" && perm=1
        _fcp_q "q|$z|$e" firewall-cmd --zone="$z" --query-port="$e" && rt=1
        if [[ $rt -eq 1 ]]; then
            # Removing the entries must still close the port it was
            # chosen for: not when the zone now opens it another way too (a
            # range such as 1025-65535/tcp, a service, an accept rule), nor
            # when another entry that opens it is not removed in this run
            # (this pair's own entry counts as removed: it is the one asked
            # about, even after an earlier round took it out of rmset).
            ents=$(_closable_in_zone "$z" "$lp" "${e#*/}") || ents=""
            ok=0
            [[ $'\n'"${ents}"$'\n' == *$'\n'"${z}|${e}"$'\n'* ]] && ok=1
            while IFS= read -r ent; do
                [[ -z "$ent" || "$ent" == "${z}|${e}" || -n "${rmset[$ent]:-}" ]] || ok=0
            done <<< "$ents"
            if [[ $ok -eq 0 ]]; then
                lmanual+=("${e} (zone ${zs}: it is open another way too now, such as a range of ports)")
                return 0
            fi
            # Nor when the saved settings, without this run's entries for
            # the zone, still open it: the next reload would open it again.
            # Nor when they cannot be read: the runtime entry is left as it
            # is, and the port to manual steps (what the next reload brings
            # back is not known).
            rmz=$(_fcp_rm "$z")
            [[ " $rmz " == *" ${e} "* ]] || rmz+="${rmz:+ }${e}"
            pv=$(_fcp_pv "$z" "$lp" "${e#*/}" "$rmz" "" "${ads_of["$e"]:-}")
            if [[ "$pv" == unread ]]; then
                lmanual+=("${e} (zone ${zs}: the saved settings could not be read)")
                return 0
            elif [[ "$pv" == open ]]; then
                lmanual+=("${e} (zone ${zs}: open again at the next reload: the saved settings open it another way)")
                return 0
            elif [[ "$pv" == only* ]]; then
                lmanual+=("${e} (zone ${zs}: open again at the next reload: the saved settings let it in from some addresses)")
                return 0
            fi
            script+="firewall-cmd --zone=${qz} --remove-port=${qe}"$'\n'
            undo+="firewall-cmd --zone=${qz} --add-port=${qe}"$'\n'
        elif [[ $perm -eq 0 ]]; then
            # The entry is gone, and the port is open some other way.
            lmanual+=("${e} (zone ${zs}: the firewall rules changed since the check)")
            return 0
        fi
        # From here the entry is removed: it stays in rmset. pman is only
        # ever shrunk from its end (this pair's entry, added last), so
        # unsetting the last index keeps it dense.
        unset "pman[$(( ${#pman[@]} - 1 ))]"
        if [[ $perm -eq 1 ]]; then
            script+="firewall-cmd --permanent --zone=${qz} --remove-port=${qe}"$'\n'
            undo+="firewall-cmd --permanent --zone=${qz} --add-port=${qe}"$'\n'
            # Only the saved entry: the port is open now another way.
            if [[ $rt -eq 0 ]]; then
                lmanual+=("${e} (zone ${zs}: it is open another way now; only the saved entry was removed)")
                return 0
            fi
        fi
        closed+=("${e} (zone ${zs})")
    }
    while :; do
        round=$((round + 1))
        script=""; undo=""; closed=(); lmanual=(); already=(); pman=()
        for t in "${pairs[@]}"; do
            IFS='|' read -r z e how lp <<< "$t"
            _fcp_one
        done
        changed=0
        for t in "${pman[@]}"; do
            [[ -n "${rmset[$t]:-}" ]] || continue
            unset "rmset[$t]"; changed=1
        done
        (( changed && round < 50 )) || break
    done
    unset -f _fcp_q _fcp_pv _fcp_rm _fcp_one
    # What the fix did not change, and why: said after it, and kept with
    # the problem (the report says it too). Written first by the root
    # script, so it is there even when a later step fails.
    local lnote=""
    [[ ${#lmanual[@]} -gt 0 ]] && lnote="Not blocked, left to manual steps: $(_join '; ' "${lmanual[@]}"). Some ports could not be blocked safely; the reason is given for each. Block them by hand (see the problem's steps)."
    [[ ${#already[@]} -gt 0 ]] && lnote+="${lnote:+ }Already closed: $(_join ', ' "${already[@]}")."
    if [[ -n "$lnote" ]]; then
        if [[ -z "$script" ]]; then
            print_status "WARN" "$lnote"
            [[ -n "${CURRENT_FINDING:-}" ]] && F_FIXNOTE[CURRENT_FINDING]="$lnote"
            [[ "$UI_MODE" == kde ]] && ui_msg "Nothing was changed. ${lnote}"
            return 1
        fi
        CHANGE_WARN+=("$([[ ${#lmanual[@]} -gt 0 ]] && echo "left to manual steps" || echo "already closed")|${lnote}")
        script="printf '%s\n' $(_q "$lnote") > \"\$_fix_note\""$'\n'"${script}"
    fi
    [[ -n "$script" ]] || return 1
    CHANGE_AFTER="blocked: $(_join ', ' "${closed[@]}")"
    # What blocking these ports (not the Expected ones) stops.
    CHANGE_AFFECT=$(_ports_affects "!" "Other devices can no longer reach it once its port is closed. Programs on this PC still can." "${todo[@]}")
    CHANGE_AFFECT_SET=1
    apply_change "${script%$'\n'}" "${undo%$'\n'}" \
        "Open a port again in the Firewall app (firewall-config), or undo this with --undo."
}

# fix_llmnr — a resolved drop-in that turns LLMNR off; written beside its
# place and put there (_root_replace, see _with_root_file_fn): never
# through a link, nor in a folder another account can change.
fix_llmnr() {
    local f=/etc/systemd/resolved.conf.d/90-bazzite-sec-audit.conf
    apply_change "$(_with_root_file_fn "mkdir -p /etc/systemd/resolved.conf.d
$(_backup_cmd "$f")
_root_file_ok $f || exit 1
tmp=\$(mktemp $f.XXXXXX)
{ printf '[Resolve]\nLLMNR=no\n' > \"\$tmp\" && chmod 644 \"\$tmp\"; } || { rm -f -- \"\$tmp\"; exit 1; }
_root_replace \"\$tmp\" $f || exit 1
systemctl try-restart systemd-resolved")" \
        "$(_restore_cmd "$f")
systemctl try-restart systemd-resolved"
}

# ====================== SSH SERVER ======================
readonly _SSH_DROPIN="/etc/ssh/sshd_config.d/10-bazzite-sec-audit.conf"

_users_with_keys() {
    local u h
    for u in "${REGULAR_USERS[@]}"; do
        h=$(_home_of "$u")
        [[ -s "${h}/.ssh/authorized_keys" ]] && printf '%s\n' "$u"
    done
    return 0
}

check_ssh_server() {
    local -a on=()
    local u
    for u in sshd.service sshd.socket; do
        if [[ "$(_unit_state "$u")" == "enabled" ]] || _unit_active "$u"; then
            on+=("$u")
        fi
    done
    if [[ ${#on[@]} -eq 0 ]]; then
        check_note "The SSH server is off (Bazzite's default)"
        return 0
    fi
    if [[ "$USE_SSH" -ne 1 ]]; then
        finding medium "The SSH server is on, but you don't log in remotely" \
"${on[*]} is enabled or running. You said you don't log in to this PC over SSH,
so it is an open door with no benefit: anyone who learns or guesses a password
of an account on this PC could log in from the network." \
"sudo systemctl disable --now ${on[*]}
(Bazzite: ujust toggle-ssh)" \
            fix_disable_units "${on[@]}"
        local sessions
        sessions=$(_ssh_sessions)
        finding_change "${on[*]}: $(_unit_state "${on[0]}"), $(_unit_active "${on[0]}" && echo running || echo stopped)" \
            "SSH server disabled and stopped" \
            "ends SSH logins|Logging in to this PC over SSH stops working. Sessions that are already open stay connected." \
            "$([[ "$sessions" -gt 0 ]] && echo "${sessions} open SSH connection(s)|${sessions} SSH connection(s) to this PC are open right now. They stay up, but cannot reconnect after this.")"
        finding_affects \
            "ssh!|Logging in and copying files (scp, sftp, rsync) to this PC over SSH stops until you turn the SSH server on again."
        return 0
    fi

    local conf root pw kbd empty fails keyusers
    conf=$(sshd -T 2>/dev/null || true)
    if [[ -z "$conf" ]]; then
        mark_skip "sshd -T could not read the effective SSH configuration"
        return 0
    fi
    root=$(awk '$1 == "permitrootlogin" {print $2; exit}' <<< "$conf")
    pw=$(awk '$1 == "passwordauthentication" {print $2; exit}' <<< "$conf")
    kbd=$(awk '$1 == "kbdinteractiveauthentication" {print $2; exit}' <<< "$conf")
    empty=$(awk '$1 == "permitemptypasswords" {print $2; exit}' <<< "$conf")
    fails=$(timeout 20 journalctl -t sshd -t sshd-session --since "-7d" --no-pager -q 2>/dev/null \
        | grep -cE 'Failed password|Invalid user' || true)
    check_note "SSH: root login ${root:-?}, passwords ${pw:-?}; ${fails:-0} failed logins in 7 days"

    if [[ "$empty" == "yes" ]]; then
        finding high "SSH accepts accounts with an empty password" \
"PermitEmptyPasswords is yes." "Set 'PermitEmptyPasswords no' in ${_SSH_DROPIN}" \
            fix_ssh_dropin "PermitEmptyPasswords no"
        finding_change "PermitEmptyPasswords yes" "PermitEmptyPasswords no" \
            "SSH reloads|sshd reloads its settings; open sessions stay connected."
        finding_affects \
            "ssh|Accounts without a password can no longer log in over SSH. Logins with a password or an SSH key keep working."
    fi
    if [[ "$root" == "yes" ]]; then
        finding high "SSH allows root to log in with a password" \
"PermitRootLogin is yes. Log in as your own user and use sudo instead." \
"Set 'PermitRootLogin no' in ${_SSH_DROPIN}" \
            fix_ssh_dropin "PermitRootLogin no"
        finding_change "PermitRootLogin yes" "PermitRootLogin no (log in as yourself, then sudo)" \
            "SSH reloads|sshd reloads its settings; open sessions stay connected."
        finding_affects \
            "ssh|root can no longer log in over SSH with a password; log in as yourself and use sudo."
    fi
    if [[ "$pw" == "yes" || "$kbd" == "yes" ]]; then
        keyusers=$(_users_with_keys | paste -sd, - || true)
        local detail="SSH accepts passwords, so it can be brute-forced${fails:+ (${fails} failed attempts in the last 7 days)}. Keys are both safer and more convenient."
        if [[ -n "$keyusers" ]]; then
            local -a nokey=()
            for u in "${REGULAR_USERS[@]}"; do
                [[ ",${keyusers}," == *",${u},"* ]] || nokey+=("$u")
            done
            finding medium "SSH accepts passwords" \
"${detail}
These accounts already have SSH keys set up: ${keyusers}.$([[ ${#nokey[@]} -gt 0 ]] && printf '\nNo key yet (they could no longer log in over SSH after this fix): %s.' "$(_join ', ' "${nokey[@]}")")" \
"Set 'PasswordAuthentication no' and 'KbdInteractiveAuthentication no' in ${_SSH_DROPIN}" \
                fix_ssh_dropin "PasswordAuthentication no" "KbdInteractiveAuthentication no"
            finding_change "PasswordAuthentication ${pw:-?}, KbdInteractiveAuthentication ${kbd:-?}" \
                "both no: SSH keys only (keys set up for: ${keyusers})" \
                "$([[ ${#nokey[@]} -gt 0 ]] && echo "locks out $(_join ', ' "${nokey[@]}")|$(_join ', ' "${nokey[@]}") have no SSH key yet and can no longer log in over SSH after this.")" \
                "SSH reloads|sshd reloads its settings; open sessions stay connected."
            finding_affects \
                "ssh|Only logins with an SSH key keep working; logging in over SSH with a password stops."
        else
            finding medium "SSH accepts passwords" \
"${detail}
No account has ~/.ssh/authorized_keys yet, so password logins are left on to
avoid locking you out - set up a key first." \
"On the computer you connect from:  ssh-keygen -t ed25519 && ssh-copy-id ${DESKTOP_USER:-YOUR_USER}@$(hostname 2>/dev/null)
Then set 'PasswordAuthentication no' in ${_SSH_DROPIN} and run this check again."
            finding_change "PasswordAuthentication ${pw:-?}, no account has an SSH key" "keys only, once a key is set up (manual)"
            finding_affects \
                "ssh|Only logins with an SSH key keep working; logging in over SSH with a password stops."
        fi
    fi
    return 0
}

# _ssh_sessions — number of established connections to the SSH server, on
# the ports it is configured for (sshd -T; 22 when it cannot tell).
_ssh_sessions() {
    _have ss || { echo 0; return 0; }
    local ports
    ports=$(sshd -T 2>/dev/null | awk '$1 == "port" && $2 ~ /^[0-9]+$/ { printf "%s ", $2 }' || true)
    ss -Htn 2>/dev/null | awk -v ports="${ports:-22}" '
        BEGIN { n = split(ports, p, " "); for (i = 1; i <= n; i++) want[p[i]] = 1 }
        $1 == "ESTAB" { port = $4; sub(/^.*:/, "", port); if (port in want) c++ }
        END { print c + 0 }' || echo 0
}

# fix_disable_units UNIT... — stop and disable system units.
fix_disable_units() {
    local q="" u
    for u in "$@"; do q+=" $(_q "$u")"; done
    apply_change "systemctl disable --now${q}" "systemctl enable --now${q}"
}

# fix_ssh_dropin "Directive value"... — set directives in this tool's sshd
# drop-in (read before Fedora's 50-redhat.conf, so it wins), validated with
# sshd -t before reloading.
fix_ssh_dropin() {
    local script line key sedx="" newlines=""
    # The new drop-in is written beside it (mode 600: a new one; an old one
    # keeps its own) and put in its place (_root_replace, see
    # _with_root_file_fn): never through a link, nor in a folder another
    # account can change. Its earlier lines for these directives go.
    for line in "$@"; do
        key="${line%% *}"
        sedx+=" -e '/^${key}[[:space:]]/Id'"
        newlines+=" '${line}'"
    done
    script="$(_backup_cmd "$_SSH_DROPIN")"$'\n'"_root_file_ok ${_SSH_DROPIN} || exit 1"$'\n'
    script+="tmp=\$(mktemp ${_SSH_DROPIN}.XXXXXX)"$'\n'
    script+="{ { [ ! -e ${_SSH_DROPIN} ] || sed${sedx} -- ${_SSH_DROPIN}; } && printf '%s\\n'${newlines}; } > \"\$tmp\" || { rm -f -- \"\$tmp\"; exit 1; }"$'\n'
    script+="_root_replace \"\$tmp\" ${_SSH_DROPIN} || exit 1"$'\n'
    local restore
    restore="$(_restore_cmd "$_SSH_DROPIN" | tr '\n' ';')"
    script+="sshd -t || { ${restore} $(_rollback_said "sshd -t rejected the change") exit 1; }"$'\n'
    # An earlier file in sshd_config.d can set the same directive first, and
    # then this SSH drop-in changes nothing: check what sshd will really use.
    script+="eff=\$(sshd -T 2>/dev/null) || eff=''"$'\n'
    script+="[ -n \"\$eff\" ] || { ${restore} $(_rollback_said "could not read the effective SSH configuration (sshd -T failed)") exit 1; }"$'\n'
    for line in "$@"; do
        script+="grep -qixF -- '${line,,}' <<< \"\$eff\" || { ${restore} $(_rollback_said "another file in /etc/ssh/sshd_config.d sets ${line%% *} first") exit 1; }"$'\n'
    done
    script+="systemctl try-reload-or-restart sshd.service"
    apply_change "$(_with_root_file_fn "$script")" "$(_restore_cmd "$_SSH_DROPIN")
systemctl try-reload-or-restart sshd.service" \
        "sshd -t checks the new settings and sshd -T confirms that they take effect; otherwise the file is put back as it was."
}
