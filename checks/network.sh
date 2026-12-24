# shellcheck shell=bash
# Network exposure: the firewall zone of each real network connection, the
# services that listen on the network, and the SSH server.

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

# _lan_ifaces — interfaces with a global or link-local address (devices
# next to this PC reach it over fe80:: too) that face a real network.
# Status 1 when the addresses cannot be read (nothing printed).
_lan_ifaces() {
    local ifc out
    out=$(ip -o addr show 2>/dev/null) || return 1
    while read -r ifc; do
        [[ -n "$ifc" ]] || continue
        _virtual_iface "$ifc" && continue
        _vpn_iface "$ifc" && continue
        printf '%s\n' "$ifc"
    done < <(awk '/ scope (global|link)( |$)/ {print $2}' <<< "$out" | sed 's/@.*//' | sort -u)
    return 0
}

# ====================== FIREWALLD ======================
_fw_running() { _have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; }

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

# _fz_covered ENTRIES LO HI PROTO — the port entries ENTRIES ("P/PROTO" or
# "P-Q/PROTO", space-separated) hold every port of LO..HI/PROTO between them.
_fz_covered() {
    local e cur="$2" moved=1
    while (( cur <= $3 && moved )); do
        moved=0
        for e in $1; do
            [[ "$e" =~ ^([0-9]+)(-([0-9]+))?/([a-z]+)$ && "${BASH_REMATCH[4]}" == "$4" ]] || continue
            if (( BASH_REMATCH[1] <= cur && ${BASH_REMATCH[3]:-${BASH_REMATCH[1]}} >= cur )); then
                cur=$(( ${BASH_REMATCH[3]:-${BASH_REMATCH[1]}} + 1 )); moved=1
            fi
        done
    done
    (( cur > $3 ))
}

# _fz_inside ENTRY LO HI PROTO — the port entry ENTRY lies inside LO..HI/PROTO.
_fz_inside() {
    [[ "$1" =~ ^([0-9]+)(-([0-9]+))?/([a-z]+)$ && "${BASH_REMATCH[4]}" == "$4" ]] || return 1
    (( BASH_REMATCH[1] >= $2 && ${BASH_REMATCH[3]:-${BASH_REMATCH[1]}} <= $3 ))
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

    local def ifc z prob zs src
    local -A seen=() used=()
    local -a bad_zones=() bad_ifaces=() bad_src=() desc=() few_src=() few_desc=() few_cand=()
    local -A few_cdesc=()
    # Zones of a connection, or the default zone, that could not be read:
    # what they let in is not known, so each is a problem of its own.
    local -a unread_chk=()
    local -A unread_said=()
    # What firewalld runs now, as lib/fwreach.py reads it (firewalld's
    # settings over D-Bus; each wide range confirmed on the live ruleset):
    # the default zone and every active zone (_fwr_load, Z records).
    _fwr_load
    if [[ "$_FWR_FWD" != running || ${#_FWR_ZN[@]} -eq 0 ]]; then
        check_note "firewalld is running, but its settings could not be read"
        finding low "Could not check the firewall zones" \
"firewalld is running, but its settings could not be read, so what it lets in
from other devices is not known: it may open every port. The other checks
treat its ports as reachable." \
"firewall-cmd --list-all-zones"
        finding_change "firewall zones not read" "zones checked by hand (manual)"
        finding_keep_key "firewall zones not read"
        return 0
    fi
    def="$_FWR_DEF"
    check_note "firewalld is running; default zone: ${def}"
    # Zones bound to sources come first for devices with those addresses.
    local srcs="" srcnote=""
    for z in "${_FWR_ZN[@]}"; do
        [[ -n "${_FWR_ZSRC[$z]:-}" ]] && srcs+="${srcs:+ }${_FWR_ZSRC[$z]}"
    done
    for z in "${_FWR_ZN[@]}"; do
        [[ -n "${_FWR_ZSRC[$z]:-}" ]] || continue
        zs=$(_zone_shown "$z"); src="${_FWR_ZSRC[$z]// /, }"
        check_note "zone ${z}: used for devices from ${src}, whichever connection they come in on"
        # A zone that cannot be read is not counted at all: not reported as
        # tight (nothing is known about it), only said.
        if _fwr_zone_unread "$z"; then
            check_note "zone ${z} could not be read"
            continue
        fi
        # A wide zone bound to addresses lets those devices in as much as
        # one on a connection: it counts the same way. Bound only to single
        # addresses, MAC addresses or ipsets of those (a NAS, a phone) it is
        # an allowance someone made on purpose: a finding of its own, low,
        # by hand. A network, even a /24, is every device on a home LAN.
        if ! prob=$(_fwr_zone_problem "$z"); then
            srcnote+="${srcnote:+ }Devices from ${src} get the zone ${zs} instead (it is bound to those addresses)."
        elif _fw_own_nets "${_FWR_ZSRC[$z]}"; then
            # Podman binds its containers' network to trusted: not other
            # devices, and moving it would cut the containers off.
            check_note "zone ${z}: only this PC's own containers or virtual machines (${src}) get it"
            srcnote+="${srcnote:+ }This PC's own containers or virtual machines (${src}) get the zone ${zs} instead."
        elif [[ "${_FWR_ZSINGLE[$z]:-0}" == 1 ]] || _fw_singles_and_own "${_FWR_ZSRC[$z]}"; then
            # A finding of its own only when no connection has the zone and
            # it is not the unused default zone (decided below).
            few_cand+=("$z")
            few_cdesc["$z"]="zone ${zs} (for devices from ${src}) ${prob}"
        else
            bad_src+=("$z")
            seen["$z"]=1
            bad_zones+=("$z")
            desc+=("zone ${zs} (for devices from ${src}) ${prob}")
        fi
    done
    # The connections' interfaces. When they cannot be read, every
    # interface a zone is bound to counts as a connection (each such zone is
    # checked), and that is said.
    local lan_list
    if ! lan_list=$(_lan_ifaces); then
        check_note "the network connections could not be read: every zone bound to an interface is checked, also one no connection uses"
        lan_list=$(for z in "${_FWR_ZN[@]}"; do for ifc in ${_FWR_ZIF[$z]:-}; do printf '%s\n' "$ifc"; done; done | sort -u)
    fi
    while IFS= read -r ifc; do
        [[ -n "$ifc" ]] || continue
        z=$(_fwr_zone_of "$ifc")
        [[ -n "$z" ]] || continue
        check_note "${ifc}: zone ${z}"
        used["$z"]=1
        if _fwr_zone_unread "$z"; then
            if [[ -z "${unread_said[$z]:-}" ]]; then
                unread_said["$z"]=1; unread_chk+=("$z")
                check_note "zone ${z} could not be read"
            fi
            continue
        fi
        if prob=$(_fwr_zone_problem "$z"); then
            bad_ifaces+=("$ifc")
            if [[ -z "${seen[$z]:-}" ]]; then
                seen["$z"]=1
                bad_zones+=("$z")
                desc+=("zone $(_zone_shown "$z") ${prob}")
            fi
        fi
    done <<< "$lan_list"
    # New connections (the next Wi-Fi you join) get the default zone, even
    # when no connection uses it right now - for example on an offline laptop.
    local unused_default=0
    if [[ -n "$def" ]] && _fwr_zone_unread "$def"; then
        if [[ -z "${unread_said[$def]:-}" ]]; then
            unread_said["$def"]=1; unread_chk+=("$def")
            check_note "zone ${def} could not be read"
        fi
    elif [[ -n "$def" && -z "${used[$def]:-}" ]] && prob=$(_fwr_zone_problem "$def"); then
        unused_default=1
        if [[ -z "${seen[$def]:-}" ]]; then
            seen["$def"]=1
            bad_zones+=("$def")
            desc+=("the default zone $(_zone_shown "$def"), which new connections get, ${prob}")
        fi
    fi
    # A wide zone bound to a few addresses that a connection also has, or
    # that is the default zone: the wide finding has it (its fix narrows
    # that zone), so it is not said again as "a few devices".
    for z in "${few_cand[@]}"; do
        if [[ -n "${seen[$z]:-}" ]]; then
            srcnote+="${srcnote:+ }Devices from ${_FWR_ZSRC[$z]// /, } get the zone $(_zone_shown "$z") too (it is also bound to those addresses)."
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
        zs="the zone ${zn}$([[ "$z" == "$def" ]] && printf ' (the default zone)')"
        if _fwr_zone_partly "$z"; then zs="Some of the rules of ${zs} could not be read"; else zs="Firewalld did not answer for ${zs}"; fi
        finding low "Could not check firewall zone ${zn}" \
"${zs}, so what it lets in
from other devices is not known: it may open every port. The other checks
treat its ports as reachable." \
"firewall-cmd --zone=$(_q "$z") --list-all"
        finding_change "zone ${zn} not read" "zone checked by hand (manual)"
        finding_keep_key "zone '${z}' not read"
    done
    # The saved settings come back at the next reload or restart: when they
    # are not what runs now, said whatever else is found (a wide saved zone
    # would open ports again even if nothing is reachable now).
    if [[ ${#_FWR_DRIFT[@]} -gt 0 ]]; then
        finding low "The saved firewall settings differ from what runs now" \
"The firewall's saved settings are not the ones in use now
($(_join '; ' "${_FWR_DRIFT[@]:0:5}")).
The saved ones come back when the firewall reloads or the PC restarts. Other
devices may then reach more, or less, than this check found." \
"sudo firewall-cmd --runtime-to-permanent   # keep what runs now
# or, to go back to the saved settings:
sudo firewall-cmd --reload"
        finding_change "saved firewall settings differ" "saved and running settings the same (manual)"
        finding_keep_key "firewall saved settings differ"
    fi
    return 0
}

# _fwr_zone_unread ZONE — lib/fwreach.py could not read ZONE (or said
# nothing about it), or not all its rules ("partly") while what it read is
# not wide: a wide zone stays one whatever its other rules say.
_fwr_zone_unread() {
    [[ -z "${_FWR_ZFLAGS[$1]+x}" || ",${_FWR_ZFLAGS[$1]}," == *,unread,* ]] && return 0
    _fwr_zone_partly "$1" && ! _fwr_zone_takes_all "$1" && [[ -z "${_FWR_ZWIDE[$1]:-}${_FWR_ZWRICH[$1]:-}" ]]
}

# _fwr_zone_takes_all ZONE — its target accepts every connection. Not when
# a rule of its own rejects the rest first ("restclosed"): NetworkManager's
# nm-shared (a shared connection, a hotspot) is such a zone.
_fwr_zone_takes_all() {
    [[ "${_FWR_ZTARGET[$1]:-}" == ACCEPT && ",${_FWR_ZFLAGS[$1]:-}," != *,restclosed,* ]]
}

# _fwr_zone_partly ZONE — some of the rules of ZONE could not be read.
_fwr_zone_partly() {
    [[ ",${_FWR_ZFLAGS[$1]:-}," == *,partly,* ]]
}

# _fwr_zone_of IFACE — the zone of the interface (the default zone when no
# zone has it).
_fwr_zone_of() {
    local z
    for z in "${_FWR_ZN[@]}"; do
        [[ " ${_FWR_ZIF[$z]:-} " == *" ${1} "* ]] && { printf '%s' "$z"; return 0; }
    done
    printf '%s' "$_FWR_DEF"
}

# _fw_own_nets SOURCES — every one of them is the network of a virtual
# interface of this PC (podman0, virbr0) and of no other connection: only
# containers and virtual machines here have such addresses.
_fw_own_nets() {
    local net dev s own=" " other=" "
    while read -r net dev; do
        [[ "$net" == */* && -n "$dev" ]] || continue
        # A tap device may be a VPN's: other people's PCs, not this one's.
        if [[ "$dev" != tap* ]] && _virtual_iface "$dev"; then own+="${net} "; else other+="${net} "; fi
    done < <({ ip -o route show proto kernel; ip -6 -o route show proto kernel; } 2>/dev/null \
        | awk '{ for (i = 2; i < NF; i++) if ($i == "dev") print $1, $(i + 1) }' || true)
    [[ -n "${1// /}" ]] || return 1
    for s in $1; do
        [[ "$own" == *" ${s} "* ]] || return 1
    done
    # None that a network of another connection overlaps.
    python3 -I -c '
import ipaddress, sys
a, b = ([ipaddress.ip_network(n, strict=False) for n in x.split()] for x in sys.argv[1:3])
sys.exit(any(m.version == n.version and m.overlaps(n) for m in a for n in b))' "$1" "$other" 2>/dev/null
}

# _fw_singles_and_own SOURCES — each is one address, or the network of this
# PC's own containers (a NAS in trusted, where Podman's network is too).
_fw_singles_and_own() {
    local s
    [[ -n "${1// /}" ]] || return 1
    for s in $1; do
        [[ "$s" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/32)?$ || "$s" =~ ^[0-9a-fA-F:]*:[0-9a-fA-F:]*(/128)?$ ]] || _fw_own_nets "$s" || return 1
    done
    return 0
}

# _own_row_program PROCESS — a known program people choose to run and that
# may listen on ports of its own (not a part of the system, such as avahi,
# NetworkManager or the SSH server, whose row names its ports).
_own_row_program() {
    case "$1" in
        steam|steamwebhelper|sunshine|Sunshine|spotify|kdeconnectd|kdeconnect*|localsend*|LocalSend*|syncthing|tailscaled|zerotier-one|smbd|nmbd|samba-dcerpcd|wsdd|wsdd2) return 0 ;;
    esac
    return 1
}

# _fwr_zone_problem ZONE — why ZONE lets in too much (status 1 when it does
# not, 2 when it could not be read), from its Z record: its target accepts
# everything, or wide ranges (its own port entries, a service's, a whole
# protocol) or accept rich rules from everyone or a network (a /24 is the
# whole home network) let every device in; each wide range was confirmed
# on the live ruleset (an earlier reject or drop may close it).
_fwr_zone_problem() {
    local w r
    _fwr_zone_unread "$1" && return 2
    if _fwr_zone_takes_all "$1"; then
        echo "accepts all incoming connections"
        return 0
    fi
    w=$(_fwr_zone_wide_uniq "$1"); r="${_FWR_ZWRICH[$1]:-}"
    if [[ " ${r} " == *" all "* ]]; then
        echo "accepts all incoming connections (by a rich rule)"
        return 0
    fi
    [[ -n "$w" || -n "$r" ]] || return 1
    if [[ -n "$w" && -n "$r" ]]; then
        echo "opens ${w}, and ${r} by a rich rule"
    elif [[ -n "$w" ]]; then
        echo "opens ${w}"
    else
        echo "opens ${r} by a rich rule"
    fi
}

# _fwr_zone_wide_uniq ZONE — ZONE's wide ranges, each once (a range two
# entries open, a port entry and a whole protocol or a service, is listed
# once per entry in the Z record).
_fwr_zone_wide_uniq() {
    local e out=""
    for e in ${_FWR_ZWIDE[$1]:-}; do
        [[ " ${out} " == *" ${e} "* ]] || out+="${out:+ }${e}"
    done
    printf '%s' "$out"
}

# _fwr_zone_wide_entries ZONE — the entries narrowing ZONE removes (plan
# 2.7): each of its own wide port entries ("port:1025-65535/tcp") and each
# protocol it allows as a whole ("protocol:tcp") that make it wide,
# space-separated, each once. A range opened both ways (ports=1-65535/tcp
# and protocols=tcp) gives both entries. A wide range that only a service
# or a rich rule opens is not one: it is left, and said (_fwr_zone_left).
_fwr_zone_wide_entries() {
    local e out=""
    for e in $(_fwr_zone_wide_uniq "$1"); do
        if [[ " ${_FWR_ZPORTS[$1]:-} " == *" ${e} "* ]]; then
            out+="${out:+ }port:${e}"
        fi
        if [[ "$e" =~ ^1-65535/([a-z]+)$ && " ${_FWR_ZPROTO[$1]:-} " == *" ${BASH_REMATCH[1]} "* \
              && " ${out} " != *" protocol:${BASH_REMATCH[1]} "* ]]; then
            out+="${out:+ }protocol:${BASH_REMATCH[1]}"
        fi
    done
    printf '%s' "$out"
}

# _fwr_zone_left ZONE — what keeps ZONE wide once narrowed: wide ranges of
# its services, and its accept rich rules from everyone or a network ("" for
# none). The Z record lists a range once per entry that opens it, so a range
# stays when it is listed more times than narrowing removes entries for it
# (a service opens the same range as a removed port entry).
_fwr_zone_left() {
    local e x n nrm rmset out="" rich="${_FWR_ZWRICH[$1]:-}"
    rmset=" $(_fwr_zone_wide_entries "$1") "
    for e in $(_fwr_zone_wide_uniq "$1"); do
        n=0; nrm=0
        for x in ${_FWR_ZWIDE[$1]:-}; do [[ "$x" == "$e" ]] && n=$((n + 1)); done
        [[ "$rmset" == *" port:${e} "* ]] && nrm=$((nrm + 1))
        [[ "$e" =~ ^1-65535/([a-z]+)$ && "$rmset" == *" protocol:${BASH_REMATCH[1]} "* ]] && nrm=$((nrm + 1))
        (( n > nrm )) || continue
        out+="${out:+, }${e} (a service)"
    done
    if [[ " ${rich} " == *" all "* ]]; then
        out+="${out:+, }every port (an accept rich rule)"
    elif [[ -n "$rich" ]]; then
        out+="${out:+, }${rich// /, } (an accept rich rule)"
    fi
    printf '%s' "$out"
}

# _fwr_zone_manual ZONE — why the zone fix leaves ZONE to manual steps
# (status 0), or status 1 when it narrows it: a name it does not pass to
# firewall-cmd, a target that accepts everything, a rule that could not be
# read, or nothing it can remove (only a service or a rich rule makes it
# wide).
_fwr_zone_manual() {
    if [[ ! "$1" =~ ^[A-Za-z0-9_-]+$ ]]; then
        echo "the name has characters the fix cannot use"
    elif _fwr_zone_takes_all "$1"; then
        echo "it accepts every connection (target ACCEPT): give it another target, or move its connections and addresses to another zone"
    elif [[ "${_FWR_ZTARGET[$1]:-}" == ACCEPT ]]; then
        echo "its target is ACCEPT, which the fix does not touch: take its wide entries out by hand"
    elif _fwr_zone_partly "$1"; then
        echo "some of its rules could not be read"
    elif [[ -z "$(_fwr_zone_wide_entries "$1")" ]]; then
        echo "only $(_fwr_zone_left "$1") makes it wide: change that"
    else
        return 1
    fi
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
            where+="${where:+; }for devices from ${_FWR_ZSRC[$z]// /, } (zone $(_zone_shown "$z"))"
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
                local own="which has a zone of its own"
                [[ "$srcs" == *" "* ]] && own="which have zones of their own"
                where+="; devices on your own network do not get it (their addresses are all in ${srcs// /, }, ${own}), only ones behind a router"
            fi
        fi
    fi
    # The fix narrows each wide zone in place (plan 2.7): its wide port
    # ranges and whole protocols go, and what the person ticks is added,
    # now and in the saved settings, with no reload. A zone it cannot narrow
    # is left to manual steps, said in the finding: a name with other
    # characters than letters, digits, "_" and "-", a target that accepts
    # everything (such as 'trusted'), or one made wide only by a service or
    # a rich rule. The fix gets the rest as one space-separated string.
    local fw_fixable=0 iz why mannote="" leftnote="" man="" e
    local -a fixfn=() fzones=() fifaces=() manw=() leftw=()
    local -A fzset=()
    for z in "${bad_zones[@]}"; do
        if why=$(_fwr_zone_manual "$z"); then manw+=("$(_zone_shown "$z"): ${why}"); continue; fi
        fzones+=("$z"); fzset["$z"]=1
        [[ -n "$(_fwr_zone_left "$z")" ]] && leftw+=("$(_zone_shown "$z"): $(_fwr_zone_left "$z")")
        for e in $(_fwr_zone_wide_entries "$z"); do
            if [[ "$e" == port:* ]]; then
                man+=$'\n'"firewall-cmd --zone=${z} --remove-port=${e#port:} && firewall-cmd --permanent --zone=${z} --remove-port=${e#port:}"
            else
                man+=$'\n'"firewall-cmd --zone=${z} --remove-protocol=${e#protocol:} && firewall-cmd --permanent --zone=${z} --remove-protocol=${e#protocol:}"
            fi
        done
    done
    for ifc in "${bad_ifaces[@]}"; do
        iz=$(_fwr_zone_of "$ifc")
        [[ -n "$iz" && -n "${fzset[$iz]:-}" ]] && fifaces+=("$ifc")
    done
    [[ ${#manw[@]} -gt 0 ]] && mannote="The fix leaves these zones alone (manual steps): $(_join '; ' "${manw[@]}")."
    [[ ${#leftw[@]} -gt 0 ]] && leftnote="These keep ports open too, and the fix does not change them (do it by hand): $(_join '; ' "${leftw[@]}")."
    # Wide ranges counted as open only because rules this tool does not
    # read decide what gets through: named.
    local -a outw=()
    for z in "${bad_zones[@]}"; do
        [[ -n "${_FWR_ZU[$z]:-}" ]] && outw+=("zone $(_zone_shown "$z"): $(_fwr_outside_text "${_FWR_ZU[$z]}")")
    done
    [[ ${#outw[@]} -gt 0 ]] && leftnote+="${leftnote:+
}This tool does not understand some of your firewall rules, so it counts these port ranges as open: $(_join '; ' "${outw[@]}")."
    [[ ${#fzones[@]} -gt 0 ]] && fw_fixable=1
    (( fw_fixable )) && fixfn=(fix_firewall_zone "$def" "${fzones[*]}" "${fifaces[@]}")
    [[ -n "$man" ]] || man=$'\n'"firewall-cmd --zone=ZONE --remove-port=1025-65535/tcp && firewall-cmd --permanent --zone=ZONE --remove-port=1025-65535/tcp"
    finding "$sev" "The firewall lets in far more than this PC needs" \
"$(_join '; ' "${desc[@]}") (${where}).${srcnote:+
${srcnote}}${mannote:+
${mannote}}${leftnote:+
${leftnote}}
Fedora's desktop zone opens every port above 1024 for convenience. That means
any dev server, database, game server or tool that listens on the network is
reachable by every other device on the same network - including public Wi-Fi.
A zone that opens only what you use (Steam, KDE Connect, Sunshine, ...) keeps
everything working without that exposure." \
"Remove the wide ranges from the zone, now and in the saved settings, then open
only what you use the same way (no reload needed):${man}
firewall-cmd --zone=${fzones[0]:-ZONE} --add-service=mdns && firewall-cmd --permanent --zone=${fzones[0]:-ZONE} --add-service=mdns  (and others you need)
Or use the Firewall settings app (firewall-config)." \
        "${fixfn[@]}"
    if (( ! fw_fixable )); then
        finding_change "$(_join '; ' "${desc[@]}")" "those zones open only what you choose (manual)"
    else
        local znames="" zw="zone" zv="opens"
        for z in "${fzones[@]}"; do znames+="${znames:+, }'${z}'"; done
        [[ ${#fzones[@]} -gt 1 ]] && { zw="zones"; zv="open"; }
        finding_change "$(_join '; ' "${desc[@]}")" "${zw} ${znames} ${zv} only what you tick" \
            "blocks the rest|Anything you leave unticked can no longer be reached from other devices through the zone. This PC can still connect out, and games and browsing are not affected."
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
    # range, service or connection counts again (the same keys as 1.6).
    local -a zkeys=("${desc[@]}")
    for z in "${bad_zones[@]}"; do zkeys+=("zone '${z}' services: ${_FWR_ZSVC[$z]:-}"); done
    for ifc in "${bad_ifaces[@]}"; do zkeys+=("connection ${ifc}"); done
    for z in "${bad_src[@]}"; do zkeys+=("zone '${z}' sources: ${_FWR_ZSRC[$z]:-}"); done
    finding_keep_key "${zkeys[@]}"
    return 0
}

# _fw_few_finding — check_firewall's finding for wide zones bound only to
# single addresses, MAC addresses or ipsets of those (their Z record; its
# locals): someone let those devices in on purpose, so it is low, and only
# said how to change by hand.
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
zone that opens only that (a new one, NEWZONE, with the services they need):
firewall-cmd --permanent --new-zone=NEWZONE$(
for z in "${few_src[@]}"; do for fsrc in ${_FWR_ZSRC[$z]:-}; do printf '\nfirewall-cmd --permanent --zone=%s --remove-source=%s\nfirewall-cmd --permanent --zone=NEWZONE --add-source=%s' "$(_q "$z")" "$(_q "$fsrc")" "$(_q "$fsrc")"; done; done)
firewall-cmd --reload"
    finding_change "$(_join '; ' "${few_desc[@]}")" "their addresses in a zone that opens only what they need (manual)"
    for z in "${few_src[@]}"; do fkeys+=("zone '${z}' sources: ${_FWR_ZSRC[$z]:-}"); done
    finding_keep_key "${fkeys[@]}"
    return 0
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

# _fw_svc_ports NAME — the well-known ports of a firewalld service a
# checklist item of fix_firewall_zone stands for, opened instead when this
# firewalld lacks the service (as for KDE Connect and Steam), so a ticked
# item never ends up closed. Not for mdns and dhcpv6-client: their services
# limit the destination (multicast, fe80::/64), which a plain port entry
# would not, so without the service the row is left to manual steps.
_fw_svc_ports() {
    case "$1" in
        ssh)           echo "22/tcp" ;;
        samba)         echo "139/tcp 445/tcp 137/udp 138/udp" ;;
        syncthing)     echo "22000/tcp 22000/udp 21027/udp" ;;
    esac
}

# _fw_has_service NAME — firewalld knows the predefined service NAME.
_fw_has_service() { grep -qxF -- "$1" < <(firewall-cmd --get-services 2>/dev/null | tr ' ' '\n'); }

# _fz_item_entries TAG [PORTS] — the zone entries a checklist item of
# fix_firewall_zone stands for, space-separated: "service:NAME" (a
# predefined service firewalld has; when it has not, the service's
# well-known ports, _fw_svc_ports) or "port:ENTRY" (PORTS for a media
# server row, its ports as published); only entries that pass _fw_port_entry
# or _FW_SVC_RE (anything else is never written to the root script).
_fz_item_entries() {
    local t="$1" p out=""
    local -a raw=()
    case "$t" in
        kdeconnect)
            if _fw_has_service kdeconnect; then raw=(service:kdeconnect)
            else for p in $(_fw_item_ports kdeconnect); do raw+=("port:${p}"); done; fi ;;
        steam)
            if _fw_has_service steam-streaming; then raw=(service:steam-streaming port:27040/tcp)
            else for p in $(_fw_item_ports steam); do raw+=("port:${p}"); done; fi ;;
        sunshine|localsend) for p in $(_fw_item_ports "$t"); do raw+=("port:${p}"); done ;;
        jellyfin|plex|emby|navidrome|minidlna|stopped:*|other:*) for p in ${2:-}; do raw+=("port:${p}"); done ;;
        port:*) raw=("$t") ;;
        svc:*) raw=("service:${t#svc:}") ;;
        ssh)
            for p in ${2:-22/tcp}; do
                if [[ "$p" == 22/tcp ]] && _fw_has_service ssh; then raw+=(service:ssh); else raw+=("port:${p}"); fi
            done ;;
        *) if _fw_has_service "$t"; then raw=("service:${t}")
           else for p in $(_fw_svc_ports "$t"); do raw+=("port:${p}"); done; fi ;;
    esac
    for p in "${raw[@]}"; do
        case "$p" in
            port:*) _fw_port_entry "${p#port:}" || continue ;;
            service:*) [[ "${p#service:}" =~ $_FW_SVC_RE && "${p#service:}" != [-]* ]] || continue ;;
            *) continue ;;
        esac
        [[ " ${out} " == *" ${p} "* ]] || out+="${out:+ }${p}"
    done
    printf '%s' "$out"
}

# _fwr_gate_narrow ZONE REMOVE ADD — lib/fwreach.py's check that ZONE may be
# narrowed (plan 2.7; REMOVE and ADD comma-separated entries): "ok<TAB>narrow"
# or "refused<TAB>WHY".
_fwr_gate_narrow() {
    local -a ga=(gate narrow --zone "$1")
    [[ -n "$2" ]] && ga+=(--remove "$2")
    [[ -n "$3" ]] && ga+=(--add "$3")
    timeout 60 python3 -I "${SCRIPT_DIR}/lib/fwreach.py" "${ga[@]}" 2>> "${RUN_LOG:-/dev/null}" || true
}

# The entries a zone change may name: one of the zone's own port entries,
# a protocol, or a service.
readonly _FZ_ENTRY_RE='^(port:[0-9]{1,5}(-[0-9]{1,5})?/(tcp|udp|sctp|dccp)|protocol:[a-z][a-z0-9-]{0,31}|service:[A-Za-z0-9_.+][A-Za-z0-9_.+-]{0,63})$'

# _fz_entries_ok LIST — LIST is empty or comma-separated entries (_FZ_ENTRY_RE).
_fz_entries_ok() {
    local e
    [[ -z "$1" ]] && return 0
    [[ "$1" != *,,* && "$1" != ,* && "$1" != *, ]] || return 1
    for e in ${1//,/ }; do [[ "$e" =~ $_FZ_ENTRY_RE ]] || return 1; done
}

# _fz_cmd ENTRY — "port=1025-65535/tcp", "protocol=tcp" or "service=mdns":
# the firewall-cmd option word after --query-, --add- or --remove-.
_fz_cmd() { printf '%s=%s' "${1%%:*}" "${1#*:}"; }

# _fc_defs — the firewall-cmd wrappers every root script the firewall
# fixes write starts with: each call has the helper's 60 s limit, and one
# that is stopped for it is named and fails (status 124 or 137; _fc_hung=1).
# _fc runs firewall-cmd; _fcr runs it with its output thrown away; _fcq asks
# a --query-: status 0 yes, 1 no, and anything else (no answer, an error)
# is named and the script exits 1 (its EXIT trap takes back what it did).
_fc_defs() {
    printf '%s\n' '_fc_max=60 _fc_hung=0 _fc_s=0' \
        '_fc_go() {' \
        '    _fc_t=$SECONDS _fc_hung=0 _fc_o=$1' \
        '    shift' \
        '    if [ "$_fc_o" = 1 ]; then timeout -k 5 "$_fc_max" firewall-cmd "$@" >/dev/null 2>&1 && return 0 || _fc_s=$?' \
        '    else timeout -k 5 "$_fc_max" firewall-cmd "$@" && return 0 || _fc_s=$?; fi' \
        '    case $_fc_s in 124|137) if [ $((SECONDS - _fc_t)) -ge "$_fc_max" ]; then' \
        '        _fc_hung=1; echo "firewall-cmd did not answer within ${_fc_max} seconds and was stopped: firewall-cmd $*" >&2; fi ;; esac' \
        '    return "$_fc_s"' \
        '}' \
        '_fc() { _fc_go 0 "$@"; }' \
        '_fcr() { _fc_go 1 "$@"; }' \
        '_fcq() {' \
        '    if _fcr "$@"; then return 0; elif [ "$_fc_s" = 1 ]; then return 1; fi' \
        '    echo "The firewall did not answer, so nothing more is changed: firewall-cmd $*" >&2' \
        '    exit 1' \
        '}'
}

# _zone_narrow_script SPEC IFACES ZONE REMOVE ADD CLOSED [ZONE REMOVE ADD
# CLOSED]... — the fix script that narrows zones in place (plan 2.7, 2.8):
# for each ZONE, REMOVE (comma-separated entries: its wide ranges, the
# entries of what the person unticked, an unused port entry) is taken out
# and ADD put in, each now and in the saved settings and each only when it
# is (or is not) there, with no reload. SPEC and IFACES are what
# lib/fwreach.py report is given; CLOSED ("P/PROTO,...", may be empty) the
# ports that must have no way in afterwards (every port of an unused port
# entry). Before each zone, "gate narrow" checks again that it may go ahead,
# and "report --drop" writes what the zone lets in without REMOVE; after
# it, "verify --zone" checks the firewall is just that (with ADD). On any
# failure an EXIT trap takes back, newest first, exactly what this run
# changed (naming each entry it could not put back), and the script exits 1. Status 1 (nothing printed) when any
# argument is refused.
_zone_narrow_script() {
    local n_spec="$1" n_lan="$2" lib tmp args z rm add cl e i n=0 g qz
    shift 2
    [[ "$n_spec" =~ ^[][0-9A-Za-z.:*%_@,-]*$ && "$n_lan" =~ ^[A-Za-z0-9_.@:+,-]*$ ]] || return 1
    (( $# > 0 && $# % 4 == 0 )) || return 1
    local -a groups=("$@") inv=()
    for ((g = 0; g < ${#groups[@]}; g += 4)); do
        z="${groups[g]}"; rm="${groups[g + 1]}"; add="${groups[g + 2]}"; cl="${groups[g + 3]}"
        [[ "$z" =~ ^[A-Za-z0-9_-]+$ ]] && _fz_entries_ok "$rm" && _fz_entries_ok "$add" || return 1
        [[ -n "${rm}${add}" ]] || return 1
        [[ -z "$cl" || "$cl" =~ ^[0-9]{1,5}/(tcp|udp)(,[0-9]{1,5}/(tcp|udp))*$ ]] || return 1
        # Each inverse that fails is named, and the end says not all was
        # taken back.
        for e in ${rm//,/ }; do
            n=$((n + 1))
            inv[n]="_fc --zone=${z} --add-$(_fz_cmd "$e") || _fz_left $(_q "not back in zone ${z} (the running firewall): ${e}")"
            n=$((n + 1))
            inv[n]="_fc --permanent --zone=${z} --add-$(_fz_cmd "$e") || _fz_left $(_q "not back in zone ${z} (the saved settings): ${e}")"
        done
        for e in ${add//,/ }; do
            n=$((n + 1))
            inv[n]="_fc --zone=${z} --remove-$(_fz_cmd "$e") || _fz_left $(_q "still in zone ${z} (the running firewall): ${e}")"
            n=$((n + 1))
            inv[n]="_fc --permanent --zone=${z} --remove-$(_fz_cmd "$e") || _fz_left $(_q "still in zone ${z} (the saved settings): ${e}")"
        done
    done
    lib=$(_q "${SCRIPT_DIR}/lib/fwreach.py")
    tmp=$(_q "${RUN_TMP}")
    args="--listeners $(_q "$n_spec") --lan $(_q "$n_lan")"
    _fc_defs
    printf '%s\n' "_fwr() { timeout 60 python3 -I ${lib} \"\$@\"; }" "_fz_done=0 _fz_bad=0"
    for ((i = 1; i <= n; i++)); do printf '_fz_c%d=0\n' "$i"; done
    printf '%s\n' "_fz_before=\$(mktemp ${tmp}/fz-before.XXXXXX)" \
        '_fz_left() { _fz_bad=1; echo "Could not be taken back: $1" >&2; }' \
        "# On any failure: take back, newest first, what this run changed." \
        '_fz_end() {' \
        '    _fz_rc=$?' \
        '    if [ "$_fz_done" != 1 ]; then'
    for ((i = n; i >= 1; i--)); do
        printf '        [ "$_fz_c%d" = 0 ] || %s\n' "$i" "${inv[i]}"
    done
    printf '%s\n' '        if [ "$_fz_bad" = 1 ]; then' \
        "            echo $(_q "Not everything this change did was taken back: the entries above are not as they were. Change them in the Firewall app (firewall-config), under Zones.") >&2" \
        '        else' \
        "            echo $(_q "Nothing was changed: what this change did was taken back.") >&2" \
        '        fi' \
        '        [ "$_fz_rc" -ne 0 ] || _fz_rc=1' \
        '    fi' \
        '    rm -f -- "$_fz_before"' \
        '    exit "$_fz_rc"' \
        '}' \
        'trap _fz_end EXIT'
    i=0
    for ((g = 0; g < ${#groups[@]}; g += 4)); do
        z="${groups[g]}"; rm="${groups[g + 1]}"; add="${groups[g + 2]}"; cl="${groups[g + 3]}"
        qz=$(_q "$z")
        printf '# Zone %s: no reload, each change now and in the saved settings.\n' "$z"
        printf '_fwr gate narrow --zone %s%s%s || exit 1\n' "$qz" \
            "$([[ -n "$rm" ]] && printf ' --remove %s' "$(_q "$rm")")" "$([[ -n "$add" ]] && printf ' --add %s' "$(_q "$add")")"
        printf '_fwr report %s%s --format json > "$_fz_before"\n' "$args" \
            "$([[ -n "$rm" ]] && printf ' --zone %s --drop %s' "$qz" "$(_q "$rm")")"
        for e in ${rm//,/ }; do
            i=$((i + 1))
            printf '_fcq --zone=%s --query-%s && { _fz_c%d=1; _fc --zone=%s --remove-%s; }\n' \
                "$qz" "$(_fz_cmd "$e")" "$i" "$qz" "$(_fz_cmd "$e")"
            i=$((i + 1))
            printf '_fcq --permanent --zone=%s --query-%s && { _fz_c%d=1; _fc --permanent --zone=%s --remove-%s; }\n' \
                "$qz" "$(_fz_cmd "$e")" "$i" "$qz" "$(_fz_cmd "$e")"
        done
        for e in ${add//,/ }; do
            i=$((i + 1))
            printf '_fcq --zone=%s --query-%s || { _fz_c%d=1; _fc --zone=%s --add-%s; }\n' \
                "$qz" "$(_fz_cmd "$e")" "$i" "$qz" "$(_fz_cmd "$e")"
            i=$((i + 1))
            printf '_fcq --permanent --zone=%s --query-%s || { _fz_c%d=1; _fc --permanent --zone=%s --add-%s; }\n' \
                "$qz" "$(_fz_cmd "$e")" "$i" "$qz" "$(_fz_cmd "$e")"
        done
        printf '_fwr verify %s --before "$_fz_before" --zone %s%s%s%s || { echo %s >&2; exit 1; }\n' "$args" "$qz" \
            "$([[ -n "$rm" ]] && printf ' --removed %s' "$(_q "$rm")")" "$([[ -n "$add" ]] && printf ' --added %s' "$(_q "$add")")" \
            "$([[ -n "$cl" ]] && printf ' --closed %s' "$(_q "$cl")")" "$(_q "The check after the change failed (see above).")"
    done
    printf '%s\n' '_fz_done=1'
}

# _zone_narrow_undo ZONE REMOVE ADD CLOSED... — the undo of a
# _zone_narrow_script with these groups: newest zone first, what was added
# is taken out, then what was removed is put back (in that order, so
# firewalld does not merge a put-back range with a port added inside it),
# now and in the saved settings. firewall-cmd only, and no reload. Each
# entry is asked about right after its step, now and in the saved
# settings: one still there that should be gone, or not back that should
# be (or that cannot be told), is named, and the undo exits 1.
_zone_narrow_undo() {
    local g z rm add e i w
    (( $# > 0 && $# % 4 == 0 )) || return 1
    local -a groups=("$@") fz_ents=()
    for ((g = 0; g < ${#groups[@]}; g += 4)); do
        z="${groups[g]}"; rm="${groups[g + 1]}"; add="${groups[g + 2]}"
        [[ "$z" =~ ^[A-Za-z0-9_-]+$ ]] && _fz_entries_ok "$rm" && _fz_entries_ok "$add" || return 1
    done
    _fc_defs
    printf '%s\n' "_fcr --state || { echo $(_q "The firewall is not running: nothing was changed back.") >&2; exit 1; }" \
        '_fz_left=0' \
        '# _fz_is WANT WHAT ENTRY ARG... — "firewall-cmd ARG..." (a --query-) answers' \
        '# WANT (0 there, 1 not there); otherwise ENTRY is named and _fz_left set.' \
        '_fz_is() {' \
        '    _fz_want=$1 _fz_w=$2 _fz_e=$3' \
        '    shift 3' \
        '    if _fcr "$@"; then _fz_s=0; else _fz_s=$?; fi' \
        '    [ "$_fz_s" = "$_fz_want" ] && return 0' \
        '    _fz_left=1' \
        '    if [ "$_fz_s" = 0 ]; then echo "Still in $_fz_w: $_fz_e" >&2' \
        '    elif [ "$_fz_s" = 1 ]; then echo "Not back in $_fz_w: $_fz_e" >&2' \
        '    else echo "Could not tell whether this is as it was in $_fz_w: $_fz_e" >&2; fi' \
        '}'
    for ((g = ${#groups[@]} - 4; g >= 0; g -= 4)); do
        z="${groups[g]}"; rm="${groups[g + 1]}"; add="${groups[g + 2]}"
        read -ra fz_ents <<< "${add//,/ }"
        for ((i = ${#fz_ents[@]} - 1; i >= 0; i--)); do
            e="${fz_ents[i]}"
            printf '_fc --zone=%s --remove-%s || true\n' "$z" "$(_fz_cmd "$e")"
            printf '_fc --permanent --zone=%s --remove-%s || true\n' "$z" "$(_fz_cmd "$e")"
        done
        for ((i = ${#fz_ents[@]} - 1; i >= 0; i--)); do
            e="${fz_ents[i]}"
            for w in "" "--permanent "; do
                printf '_fz_is 1 %s %s %s--zone=%s --query-%s\n' "$(_q "zone ${z} ($([[ -n $w ]] && echo "the saved settings" || echo "the running firewall"))")" \
                    "$(_q "$e")" "$w" "$z" "$(_fz_cmd "$e")"
            done
        done
        read -ra fz_ents <<< "${rm//,/ }"
        for ((i = ${#fz_ents[@]} - 1; i >= 0; i--)); do
            e="${fz_ents[i]}"
            printf '_fc --zone=%s --add-%s || true\n' "$z" "$(_fz_cmd "$e")"
            printf '_fc --permanent --zone=%s --add-%s || true\n' "$z" "$(_fz_cmd "$e")"
        done
        for ((i = ${#fz_ents[@]} - 1; i >= 0; i--)); do
            e="${fz_ents[i]}"
            for w in "" "--permanent "; do
                printf '_fz_is 0 %s %s %s--zone=%s --query-%s\n' "$(_q "zone ${z} ($([[ -n $w ]] && echo "the saved settings" || echo "the running firewall"))")" \
                    "$(_q "$e")" "$w" "$z" "$(_fz_cmd "$e")"
            done
        done
    done
    printf '%s\n' "[ \"\$_fz_left\" = 0 ] || { echo $(_q "The undo did not finish: the entries above are not as they were (or could not be checked). Change them in the Firewall app (firewall-config), under Zones.") >&2; exit 1; }"
}

# fix_firewall_zone OLD_DEFAULT "WIDE_ZONES" IFACE... — narrow each wide
# zone in place (plan 2.7; the arguments are those of 1.6, OLD_DEFAULT and
# the interfaces are no longer needed): the person ticks what other devices
# may reach (from what is installed, what the zone allows now and what
# listens now); the zone's wide port ranges and whole protocols go, so do
# its own services and port entries left unticked, and what is ticked is
# added, now and in the saved settings, with no reload. Rich rules,
# sources, forwarded ports and connections stay as they are. Each zone is
# checked again first (lib/fwreach.py gate narrow); afterwards the script
# checks the firewall is what the zone without those entries lets in, plus
# the ticked ones, and takes the change back otherwise.
fix_firewall_zone() {
    local z why zones_str=""
    local -a fz_left=()
    # The firewall as it is now, not as the check saw it.
    _fwr_reset
    _fwr_load
    if _fwr_refuse_unverifiable "closing the wide port ranges of the firewall zone"; then _fwr_reset; return 1; fi
    for z in $2; do
        [[ "$z" =~ ^[A-Za-z0-9_-]+$ ]] || continue
        if _fwr_zone_unread "$z"; then fz_left+=("zone '${z}' (it could not be read now)"); continue; fi
        if ! _fwr_zone_problem "$z" > /dev/null; then fz_left+=("zone '${z}' (it no longer opens too much)"); continue; fi
        if why=$(_fwr_zone_manual "$z"); then fz_left+=("zone '${z}' (${why})"); continue; fi
        zones_str+="${zones_str:+ }${z}"
    done
    if [[ -z "$zones_str" ]]; then
        local znote="Nothing was changed${fz_left[0]:+: $(_join '; ' "${fz_left[@]}")}. To change a zone by hand, see the problem's steps."
        print_status "WARN" "$znote"
        [[ -n "${CURRENT_FINDING:-}" ]] && F_FIXNOTE[CURRENT_FINDING]="$znote"
        ui_msg "$znote"
        _fwr_reset
        return 1
    fi
    local -a items=()
    local -A short=([dhcpv6-client]="DHCPv6" [mdns]="mDNS" [kdeconnect]="KDE Connect" [steam]="Steam Remote Play"
                    [sunshine]="Sunshine streaming" [ssh]="SSH" [samba]="Samba" [syncthing]="Syncthing" [localsend]="LocalSend"
                    [jellyfin]="Jellyfin" [plex]="Plex" [emby]="Emby" [navidrome]="Navidrome" [minidlna]="MiniDLNA")
    local kdc=0 steam=0 sun=0 sshd_on=0 smb=0 sync=0 lsend=0 sshp=""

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
    if [[ $sshd_on -eq 1 ]]; then
        sshp=$(_ssh_ports)
        items+=(ssh "SSH logins to this PC (port ${sshp// /, })" "$(_onoff "$USE_SSH")")
        items[-2]="${items[-2]//\/tcp/}"
    fi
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
    # An SSH server on another port than 22: firewalld's ssh service does
    # not open that one, so the row stands for the port itself.
    [[ -z "$sshp" || "$sshp" == 22/tcp ]] || mitem_ports[ssh]="$sshp"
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
    local proto port proc key svc i p
    # A zone service of a row above is not listed again (ssh only when its
    # row is offered: otherwise the zone's ssh is listed like any other).
    # own_ports: the ports each row stands for; the zone's own port entries
    # for them get no row of their own, and go with the row when unticked.
    local -A done_ports=() have=() own_ports=()
    for (( i = 0; i < ${#items[@]}; i += 3 )); do
        case "${items[$i]}" in steam) have[steam-streaming]=1 ;; *) have["${items[$i]}"]=1 ;; esac
        [[ -z "${mnoports[${items[$i]}]:-}" ]] || continue
        if [[ -n "${mitem_ports[${items[$i]}]:-}" ]]; then
            own_ports["${items[$i]}"]="${mitem_ports[${items[$i]}]}"
        else
            own_ports["${items[$i]}"]=$(_fw_item_ports "${items[$i]}")
            [[ -n "${own_ports[${items[$i]}]}" ]] || own_ports["${items[$i]}"]=$(_fw_svc_ports "${items[$i]}")
        fi
        for p in ${own_ports[${items[$i]}]}; do done_ports["$p"]=1; done
    done
    for z in $zones_str; do
        for svc in ${_FWR_ZSVC[$z]:-}; do
            [[ -n "${have[$svc]:-}" ]] && continue
            have["$svc"]=1
            items+=("svc:${svc}" "Keep '${svc}' (allowed now by the zone '${z}')" on)
            short["svc:${svc}"]="$svc"
        done
        for key in ${_FWR_ZPORTS[$z]:-}; do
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

    # Other services listening right now that the zone(s) let in: a socket
    # with a way in through one of them (lib/fwreach.py's W records).
    local lpid lid lo wk wn lfor lnote ctrs=0
    local -A ctr_rows=()        # rows of a container's port that is no media server's
    # The ports the rows above stand for (mDNS is any program's; firewalld's
    # steam-streaming service also opens 10400-10401).
    local rows_ports="5353/udp ${own_ports[*]}"
    [[ -z "${own_ports[steam]:-}" ]] || rows_ports+=" 10400-10401/udp"
    for lid in "${!_FWR_LST[@]}"; do
        IFS=$'\x1f' read -r proto _ port proc lpid lo <<< "$(_fwr_sock "$lid")"
        [[ -n "$port" && -z "$lo" ]] || continue
        key="${port}/${proto}"
        [[ -n "${done_ports[$key]:-}" ]] && continue
        if _ctr_forwarder "$proc"; then
            # A container's port is offered as any other, except a media
            # server's: its own row above has it.
            _ctr_media_for_port "$port" "$proto" "$lpid" > /dev/null && { done_ports["$key"]=1; continue; }
            (( ctrs )) || { _ctr_ps_load; ctrs=1; }
            lfor=$(_ctr_for "$port" "$proto")
        else
            # A program known here is left out when a row above stands for
            # the port; on another port (Spotify's have no row) it gets one
            # of its own, or narrowing would close it unsaid.
            if _listener_known "$proc" "$port" "$proto" "$lpid" >/dev/null \
                && { ! _own_row_program "$proc" || _ports_cover "$rows_ports" "$port" "$proto"; }; then
                done_ports["$key"]=1; continue
            fi
            lfor=""
        fi
        while IFS=$'\x1f' read -r wk wn _; do
            [[ "$wk" == zone || "$wk" == target ]] && [[ " ${zones_str} " == *" ${wn} "* ]] || continue
            done_ports["$key"]=1
            lnote="listening now - only if other devices must reach it"
            # Sunshine's admin page: pairing and settings work from this PC.
            [[ "$key" != 47990/tcp ]] || lnote="Sunshine's admin page, best kept closed"
            items+=("port:${key}" "Keep ${key} open for $(_proc_label "$proc" "$lpid")${lfor} (${lnote})" off)
            short["port:${key}"]="${key} (${proc})"
            [[ -z "$lfor" ]] || ctr_rows["port:${key}"]=1
            break
        done <<< "$(_fwr_ways "$lid")"
    done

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
        # Nor is another container's port ticked for having a number a
        # feature in use has (8096 while Jellyfin serves 9000).
        [[ -z "${mnoports[${items[$i]}]:-}" && -z "${ctr_rows[${items[$i]}]:-}" ]] || continue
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
ticked before. What you tick is remembered as Expected." "${quads[@]}" || { _fwr_reset; return 1; }

    # The entries of each item: a ticked one's are added where the zone lacks
    # them; an unticked one's are removed where the zone has them itself (a
    # service it allows, the same port entry), and so are the zone's own
    # port entries for the ports it stands for (KDE Connect's 1714-1764
    # added by hand, next to firewalld's kdeconnect service): they got no
    # row of their own. An entry of a ticked item is never removed.
    local -a kept=() dropped=() missing=() groups=() done_z=()
    local -A unpicked=() addset=() ents_of=()
    local t e r zrm zadd rest gate_out gwhy plo phi ppr
    for t in "${todo[@]}"; do [[ -n "$t" ]] && unpicked["$t"]=1; done
    # The ports whose packets are sent on to a container or another device
    # before any zone rule: no zone closes those.
    local -A fwd_of=()
    local -a fwdl=()
    local tports tfwd
    for lid in "${!_FWR_LST[@]}"; do
        IFS=$'\x1f' read -r proto _ port _ <<< "$(_fwr_sock "$lid")"
        fwhy=$(_fwr_sent "$lid")
        [[ -z "$fwhy" ]] || fwd_of["${port}/${proto}"]="$fwhy"
    done
    for (( i = 0; i < ${#items[@]}; i += 3 )); do
        t="${items[$i]}"
        ents_of["$t"]=$(_fz_item_entries "$t" "${mitem_ports[$t]:-}")
        if [[ -n "${unpicked[$t]:-}" ]]; then
            case "$t" in
                port:*) tports="${t#port:}" ;;
                svc:*)  tports="$(_fw_svc_ports "${t#svc:}") $(_fw_item_ports "${t#svc:}")" ;;
                *)      tports="${own_ports[$t]:-}" ;;
            esac
            tfwd=0
            for p in "${!fwd_of[@]}"; do
                _ports_cover "$tports" "${p%/*}" "${p#*/}" || continue
                tfwd=1
                [[ " ${fwdl[*]} " == *" ${p} (it is "* ]] || fwdl+=("${p} (it is ${fwd_of[$p]})")
            done
            (( tfwd )) || dropped+=("${short[$t]:-$t}")
            continue
        fi
        # firewalld may have no predefined service for a ticked item.
        if [[ -z "${ents_of[$t]}" ]]; then missing+=("${short[$t]:-$t}"); continue; fi
        kept+=("${short[$t]:-$t}")
        for e in ${ents_of[$t]}; do addset["$e"]=1; done
    done
    for z in $zones_str; do
        zrm=$(_fwr_zone_wide_entries "$z")
        for (( i = 0; i < ${#items[@]}; i += 3 )); do
            t="${items[$i]}"
            [[ -n "${unpicked[$t]:-}" ]] || continue
            # The zone's ssh service goes with the SSH row, whatever its port.
            for e in ${ents_of[$t]:-} $([[ "$t" != ssh ]] || echo service:ssh) $(for p in ${own_ports[$t]:-}; do _fw_port_entry "$p" && printf 'port:%s ' "$p"; done); do
                [[ -z "${addset[$e]:-}" && " ${zrm} " != *" ${e} "* ]] || continue
                case "$e" in
                    service:*) [[ " ${_FWR_ZSVC[$z]:-} " == *" ${e#service:} "* ]] || continue ;;
                    port:*) [[ " ${_FWR_ZPORTS[$z]:-} " == *" ${e#port:} "* ]] || continue ;;
                esac
                zrm+="${zrm:+ }${e}"
            done
        done
        # The port entries the zone keeps: a ticked port inside one of them
        # is open already (firewalld would refuse to add it again).
        rest=""
        for e in ${_FWR_ZPORTS[$z]:-}; do [[ " ${zrm} " == *" port:${e} "* ]] || rest+="${rest:+ }${e}"; done
        zadd=""
        for (( i = 0; i < ${#items[@]}; i += 3 )); do
            t="${items[$i]}"
            [[ -z "${unpicked[$t]:-}" ]] || continue
            for e in ${ents_of[$t]:-}; do
                case "$e" in
                    service:*) [[ " ${_FWR_ZSVC[$z]:-} " != *" ${e#service:} "* ]] || continue ;;
                    port:*)
                        [[ "${e#port:}" =~ ^([0-9]+)(-([0-9]+))?/([a-z]+)$ ]] || continue
                        plo="${BASH_REMATCH[1]}"; phi="${BASH_REMATCH[3]:-${BASH_REMATCH[1]}}"; ppr="${BASH_REMATCH[4]}"
                        _fz_covered "$rest" "$plo" "$phi" "$ppr" && continue
                        # An own entry the ticked range holds whole (own
                        # 47998/udp, Sunshine's 47998-48000/udp) is replaced
                        # by it (the undo puts it back): firewalld would
                        # otherwise merge the two. One that reaches past the
                        # range, or a ticked item's own, stays, and the gate
                        # says why the zone is left.
                        for r in $rest; do
                            _fz_inside "$r" "$plo" "$phi" "$ppr" && [[ -z "${addset[port:${r}]:-}" ]] || continue
                            [[ " ${zrm} " == *" port:${r} "* ]] || zrm+="${zrm:+ }port:${r}"
                        done
                        rest=$(for r in $rest; do [[ " ${zrm} " == *" port:${r} "* ]] || printf '%s ' "$r"; done)
                        rest="${rest% }" ;;
                esac
                [[ " ${zadd} " == *" ${e} "* ]] || zadd+="${zadd:+ }${e}"
            done
        done
        [[ -n "${zrm}${zadd}" ]] || continue
        # May the zone be narrowed (plan 2.7)? Asked now, and again in the script.
        gate_out=$(_fwr_gate_narrow "$z" "${zrm// /,}" "${zadd// /,}")
        if ! grep -q $'^ok\t' <<< "$gate_out"; then
            gwhy=$(sed -n 's/^refused\t//p' <<< "$gate_out" | head -n1)
            fz_left+=("zone '${z}' (${gwhy:-the firewall could not be checked})")
            continue
        fi
        groups+=("$z" "${zrm// /,}" "${zadd// /,}" "")
        done_z+=("'${z}'")
    done
    local script="" undo="" lnote=""
    if [[ ${#groups[@]} -gt 0 ]]; then
        if ! script=$(_zone_narrow_script "$_FWR_SPEC" "$_FWR_LAN" "${groups[@]}") \
           || ! undo=$(_zone_narrow_undo "${groups[@]}"); then
            script=""; undo=""
            for z in $zones_str; do fz_left+=("zone '${z}' (the change could not be written safely)"); done
        fi
    fi
    [[ ${#fz_left[@]} -gt 0 ]] && lnote="These stay as open as they were: $(_join '; ' "${fz_left[@]}"). Change them by hand (see the problem's steps)."
    if [[ -z "$script" ]]; then
        lnote="Nothing was changed. ${lnote:-The zones already open only what you ticked.}"
        print_status "WARN" "$lnote"
        [[ -n "${CURRENT_FINDING:-}" ]] && F_FIXNOTE[CURRENT_FINDING]="$lnote"
        ui_msg "$lnote"
        _fwr_reset
        return 1
    fi
    [[ -n "$lnote" ]] && CHANGE_WARN+=("left to manual steps|${lnote}")
    # Each zone as it is afterwards: what it keeps, and what is added.
    local -a zafter=()
    local g gz grm asv apt
    for ((g = 0; g < ${#groups[@]}; g += 4)); do
        gz="${groups[g]}"; grm=",${groups[g + 1]},"; asv=""; apt=""
        for e in ${_FWR_ZSVC[$gz]:-}; do [[ "$grm" == *",service:${e},"* ]] || asv+="${asv:+, }${e}"; done
        for e in ${_FWR_ZPORTS[$gz]:-}; do [[ "$grm" == *",port:${e},"* ]] || apt+="${apt:+, }${e}"; done
        for e in ${_FWR_ZPROTO[$gz]:-}; do [[ "$grm" == *",protocol:${e},"* ]] || apt+="${apt:+, }every ${e} port"; done
        for e in ${groups[g + 2]//,/ }; do
            case "$e" in
                service:*) asv+="${asv:+, }${e#service:}" ;;
                port:*) apt+="${apt:+, }${e#port:}" ;;
            esac
        done
        if [[ -z "${asv}${apt}" ]]; then
            zafter+=("zone '${gz}' allows nothing from other devices")
        else
            zafter+=("zone '${gz}' allows: ${asv:+services ${asv}}${asv:+${apt:+; }}${apt:+ports ${apt}}")
        fi
    done
    CHANGE_AFTER=$(_join '; ' "${zafter[@]}")
    local -a stillw=()
    for z in $zones_str; do
        [[ " ${done_z[*]} " == *" '${z}' "* && -n "$(_fwr_zone_left "$z")" ]] && stillw+=("zone '${z}': $(_fwr_zone_left "$z")")
    done
    if [[ ${#stillw[@]} -gt 0 ]]; then
        CHANGE_WARN+=("still let in|The fix does not close these, so other devices can still reach them: $(_join '; ' "${stillw[@]}"). Close them in the Firewall app (firewall-config) if you do not need them.")
    fi
    if [[ ${#dropped[@]} -gt 0 ]]; then
        CHANGE_WARN+=("no longer reachable|No longer reachable from other devices: $(_join ', ' "${dropped[@]}"). Connections that are open now stay until they close.")
    fi
    if [[ ${#fwdl[@]} -gt 0 ]]; then
        CHANGE_WARN+=("still forwarded|You left these unticked, but this fix cannot close them: $(_join '; ' "${fwdl[@]}"). To close one by hand, publish the container's port on 127.0.0.1 only, or remove the port forward.")
    fi
    if [[ ${#mwide_only[@]} -gt 0 ]]; then
        CHANGE_WARN+=("not opened: a wide range|Not opened in the zone: $(_join '; ' "${mwide_only[@]}") - a range too wide to open here. Open the ports it needs by hand (firewall-config) if other devices should reach it.")
    fi
    if [[ ${#missing[@]} -gt 0 ]]; then
        CHANGE_WARN+=("not available|The firewall has no ready-made entry for: $(_join ', ' "${missing[@]}"). They stay blocked; open their ports in the Firewall app if you need them.")
    fi
    [[ -n "$lnote" ]] && script="printf '%s\n' $(_q "$lnote") > \"\$_fix_note\""$'\n'"${script}"
    _fwr_reset
    apply_change "$script" "$undo" \
        "You can change what the zone allows later in the Firewall app (firewall-config), or undo this with --undo."
}

# _fix_stale_entries "ZONE|ENTRY|nothing listening now|port"... — remove
# port entries nothing listens on from their zone (plan 2.8; the lines of
# the unused ports finding, as 1.6 wrote them too): each is checked again
# now (lib/fwreach.py: nothing listens on it, and without it the port is
# closed); the person ticks the ones Expected to stay open (those of a
# feature in use start ticked, as do ports marked Expected before); the
# others are removed, now and in the saved settings, with no reload, and
# the script checks the port is closed afterwards (_zone_narrow_script).
_fix_stale_entries() {
    local a z e risk warn t st why lp pr plo phi
    local -a order=() items=() todo=()
    local -A zones_of=() state=() why_of=()
    for a in "$@"; do
        IFS='|' read -r z e _ <<< "$a"
        [[ "$z" =~ ^[A-Za-z0-9_-]+$ && "$e" =~ /(tcp|udp)$ ]] && _fw_port_entry "$e" || continue
        [[ -n "${zones_of[$e]+x}" ]] || order+=("$e")
        [[ " ${zones_of[$e]:-} " == *" ${z} "* ]] || zones_of["$e"]+="${zones_of[$e]:+ }${z}"
    done
    [[ ${#order[@]} -gt 0 ]] || return 1
    # The firewall as it is now (asked again by the next check too).
    _fwr_reset
    _fwr_load
    if _fwr_refuse_unverifiable "closing unused port entries"; then _fwr_reset; return 1; fi
    for t in "${_FWR_E[@]}"; do
        IFS=$'\x1f' read -r z e st why <<< "$t"
        state["${z}|${e}"]="$st"; why_of["${z}|${e}"]="$why"
    done
    for e in "${order[@]}"; do
        IFS='|' read -r risk warn <<< "$(_port_close_risk "$e")"
        local zl=""
        for z in ${zones_of[$e]}; do zl+="${zl:+, }zone $(_zone_shown "$z")"; done
        items+=("$e" "$e" \
            "$(ui_item "$e" "nothing listening now · ${zl}$(t=$(_port_typical "$e"); [[ -n $t ]] && printf ' · %s' "$t")" "$risk" "$warn")" \
            "$([[ $risk == high ]] && echo on || echo off)")
    done
    UI_CHOOSE_TITLE="Which ports should other devices still reach?" UI_CHOOSE_OK="Close the others" \
        expected_pick todo "Choose the ports other devices on your network should still reach.
Nothing listens on them now; a port you leave unticked is closed in the
firewall (open it again in the Firewall app when you need it).
$(_expected_pick_text "is closed in the firewall")" "${items[@]}" || { _fwr_reset; return 1; }
    # Everything ticked: nothing to close (the ticks are saved).
    [[ ${#todo[@]} -gt 0 ]] || { _fwr_reset; return 1; }
    local -a closed=() lmanual=() groups=() sz_ports=()
    local -A sz_rm=() sz_cl=() sz_ents=()
    for e in "${todo[@]}"; do
        for z in ${zones_of[$e]:-}; do
            case "${state["${z}|${e}"]:-}" in
                stale)
                    # Every port of a range must be closed afterwards (the
                    # helper says stale only for ranges of up to 64 ports).
                    pr="${e%/*}"; plo=$((10#${pr%-*})); phi=$((10#${pr#*-}))
                    if (( phi < plo || phi - plo >= 64 )); then
                        lmanual+=("${e} (zone $(_zone_shown "$z"): a range too long to check port by port)")
                        continue
                    fi
                    sz_rm["$z"]+="${sz_rm[$z]:+,}port:${e}"
                    for ((lp = plo; lp <= phi; lp++)); do
                        [[ ",${sz_cl[$z]:-}," == *",${lp}/${e##*/},"* ]] || sz_cl["$z"]+="${sz_cl[$z]:+,}${lp}/${e##*/}"
                    done
                    sz_ents["$z"]+="${sz_ents[$z]:+ }${e}" ;;
                manual) lmanual+=("${e} (zone $(_zone_shown "$z"): ${why_of["${z}|${e}"]:-it cannot be told apart from other rules of the zone})") ;;
                *) lmanual+=("${e} (zone $(_zone_shown "$z"): something uses it now, or removing it would not close the port)") ;;
            esac
        done
    done
    local gate_out gwhy
    local -a sz_zones=()
    mapfile -t sz_zones < <(printf '%s\n' "${!sz_rm[@]}" | sort)
    for z in "${sz_zones[@]}"; do
        [[ -n "$z" ]] || continue
        gate_out=$(_fwr_gate_narrow "$z" "${sz_rm[$z]}" "")
        if ! grep -q $'^ok\t' <<< "$gate_out"; then
            gwhy=$(sed -n 's/^refused\t//p' <<< "$gate_out" | head -n1)
            for e in ${sz_ents[$z]}; do lmanual+=("${e} (zone $(_zone_shown "$z"): ${gwhy:-the firewall could not be checked})"); done
            continue
        fi
        groups+=("$z" "${sz_rm[$z]}" "" "${sz_cl[$z]}")
        for e in ${sz_ents[$z]}; do
            closed+=("${e} (zone $(_zone_shown "$z"))")
            [[ " ${sz_ports[*]} " == *" ${e} "* ]] || sz_ports+=("$e")
        done
    done
    local script="" undo="" lnote=""
    if [[ ${#groups[@]} -gt 0 ]]; then
        if ! script=$(_zone_narrow_script "$_FWR_SPEC" "$_FWR_LAN" "${groups[@]}") \
           || ! undo=$(_zone_narrow_undo "${groups[@]}"); then
            script=""; undo=""
            for e in "${sz_ports[@]}"; do lmanual+=("${e} (the change could not be written safely)"); done
            closed=(); sz_ports=()
        fi
    fi
    # What the fix did not change, and why: said after it, and kept with
    # the problem (the report says it too). Written first by the root
    # script, so it is there even when a later step fails.
    [[ ${#lmanual[@]} -gt 0 ]] && lnote="Not closed, left to manual steps: $(_join '; ' "${lmanual[@]}"). Close them by hand (see the problem's steps)."
    if [[ -n "$lnote" ]]; then
        if [[ -z "$script" ]]; then
            print_status "WARN" "$lnote"
            [[ -n "${CURRENT_FINDING:-}" ]] && F_FIXNOTE[CURRENT_FINDING]="$lnote"
            [[ "$UI_MODE" == kde ]] && ui_msg "Nothing was changed. ${lnote}"
            _fwr_reset
            return 1
        fi
        CHANGE_WARN+=("left to manual steps|${lnote}")
        script="printf '%s\n' $(_q "$lnote") > \"\$_fix_note\""$'\n'"${script}"
    fi
    [[ -n "$script" ]] || { _fwr_reset; return 1; }
    CHANGE_AFTER="closed: $(_join ', ' "${closed[@]}")"
    # What closing these ports (not the Expected ones) stops.
    CHANGE_AFFECT=$(_ports_affects "!" "Other devices can no longer reach it once its port is closed (a connection open now stays until it closes). Programs on this PC still can." "${sz_ports[@]}")
    CHANGE_AFFECT_SET=1
    _fwr_reset
    apply_change "$script" "$undo" \
        "Open a port again in the Firewall app (firewall-config), or undo this with --undo."
}

# ====================== LISTENING SERVICES ======================
# _listeners — "proto<TAB>address<TAB>port<TAB>process<TAB>pid" for every
# socket listening on a non-loopback address (DHCP client ports excluded):
# one line per protocol, port and process (two programs on one port are
# two lines, also when both have the same name; a program on several addresses, one of them its own, has the
# address "*"). "*" is every address of both families: ss writes it for an
# IPv6 socket that takes IPv4 too, and it is also the address of a program
# on both 0.0.0.0 and [::], and of a lone [::] unless
# /proc/sys/net/ipv6/bindv6only says 1 (with 0, the default, or unread, it
# may take IPv4 as well: never taken for IPv6 only when it is not certain).
# _listeners lo — the same, and the sockets on loopback addresses too, as
# lines of their own with a sixth field "lo" (lib/fwreach.py is asked about
# them: with route_localnet on, other devices can reach 127.0.0.0/8).
# The process is the first one ss names. A program chooses its own name, and
# one with a quote in it can look like more of ss's text (sshd",pid=1,): then
# the name is "?" and the pid the last one, which ss itself wrote.
_listeners() {
    local lo=0 v6only out
    # Status 1 when they could not be listed: no list is not an empty one.
    out=$(ss -H -tulpn 2>/dev/null) || return 1
    [[ "${1:-}" == lo ]] && lo=1
    v6only=$(cat "$(_r /proc/sys/net/ipv6/bindv6only)" 2>/dev/null) || v6only=""
    awk -v lo="$lo" '
        {
            proto = substr($1, 1, 3); addr = $5
            port = addr; sub(/^.*:/, "", port)
            host = addr; sub(/:[^:]*$/, "", host); gsub(/[\[\]]/, "", host)
            if (port !~ /^[0-9]+$/) next
            isl = ""
            if (host ~ /%lo$/ || host ~ /^127\./ || host == "::1" || host ~ /^::ffff:127\./) { if (!lo) next; isl = "lo" }
            if (proto == "udp" && (port == 68 || port == 546)) next
            proc = "?"; pid = ""
            if (match($0, /users:\(\(".*$/)) {
                s = substr($0, RSTART + 9)
                if (s ~ /^[^"]+",pid=[0-9]+(,fd=[0-9]+)?\)(,\("[^"]*",pid=[0-9]+(,fd=[0-9]+)?\))*\)[ \t]*$/) {
                    proc = s; sub(/".*/, "", proc)
                    pid = substr(s, length(proc) + 7); sub(/[^0-9].*/, "", pid)
                } else if (match(s, /",pid=[0-9]+(,fd=[0-9]+)?\)\)[ \t]*$/)) {
                    pid = substr(s, RSTART + 6); sub(/[^0-9].*/, "", pid)
                }
            }
            gsub(/[^A-Za-z0-9._@:+-]/, "?", proc)
            print proto "\t" host "\t" port "\t" proc "\t" pid "\t" isl
        }' <<< "$out" | sort -s -t$'\t' -k1,1 -k3,3n -k4,4 -k6,6 -k5,5n | awk -F'\t' -v OFS='\t' -v v6only="$v6only" '
        # One line per protocol, port and process (a loopback socket: per
        # address too, never "*"). A program on more than one address, one
        # of them its own (not 0.0.0.0, :: or *), has the address "*": a
        # rule for one local address must not make the port
        # look closed while it listens on another one too. So has one on
        # both 0.0.0.0 and ::, or on * (ss: IPv6 that takes IPv4 too), and
        # one on :: alone unless bindv6only is 1: it may take IPv4 as well.
        function flush() {
            if (k == "") return
            if (line[6] != "lo" && ((multi && own) || any || (w4 && w6) || (w6 && v6only != "1"))) line[2] = "*"
            if (line[6] == "lo") print line[1], line[2], line[3], line[4], line[5], "lo"
            else print line[1], line[2], line[3], line[4], line[5]
        }
        {
            key = $1 "\t" $3 "\t" $4 "\t" $5 "\t" $6 ($6 == "lo" ? "\t" $2 : "")
            if (key != k) { flush(); k = key; delete line; split($0, line, "\t"); multi = 0; own = 0; any = 0; w4 = 0; w6 = 0 }
            else if ($2 != line[2]) multi = 1
            if ($2 == "0.0.0.0") w4 = 1
            else if ($2 == "::") w6 = 1
            else if ($2 == "*") any = 1
            else own = 1
        }
        END { flush() }'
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

# _ctr_forwarder PROCESS — the process forwards a container's published port
# (by its name; see _prog_is for whether it is that program).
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

# _proc_ruid PID — the real user ID of a process (nothing when not known).
_proc_ruid() {
    local k v
    [[ "$1" =~ ^[0-9]+$ ]] || return 0
    while read -r k v _; do
        [[ "$k" == Uid: ]] || continue
        printf '%s' "$v"
        return 0
    done 2>/dev/null < "$(_r "/proc/$1/status")"
    return 0
}

# ---------------------- is it that program? ----------------------
# A name proves nothing: any program can call itself "sshd" or "steam".

# _proc_prog PID — the file name of the program a process runs, as the
# kernel has it ("python3.14" for a script or a link named "steam"); status
# 1 when it cannot be read (the process has ended).
_proc_prog() {
    local exe
    [[ "$1" =~ ^[0-9]+$ ]] || return 1
    exe=$(readlink -- "$(_r "/proc/$1/exe")" 2>/dev/null) || return 1
    exe="${exe% (deleted)}"; exe="${exe##*/}"
    [[ -n "$exe" ]] || return 1
    printf '%s' "${exe//[^A-Za-z0-9._+-]/?}"
}

# _prog_is PID PATTERN... — the program's file name matches one of the
# patterns (whatever its case): status 0 yes, 1 no, 2 not known.
_prog_is() {
    local prog pat
    prog=$(_proc_prog "$1") || return 2
    shift
    # shellcheck disable=SC2053  # a pattern, on purpose
    for pat in "$@"; do [[ "${prog,,}" == $pat ]] && return 0; done
    return 1
}

# _daemon_is PROCESS PID — the process is the part of the system its name
# says: run by root or by that service's own system account (the real user
# ID, which no normal account's program has), from a root-owned program in
# /usr of that name, and not in a container (whose /usr is not this PC's).
# Status 0 yes, 1 no, 2 not known (/proc not readable: the process ended).
_daemon_is() {
    local p="$1" pid="$2" d uid own cg exe a n
    local -a accounts=() progs=("$1")
    # The accounts beside root; the program's file name where it differs.
    case "$p" in
        sshd|cupsd|NetworkManager|dhclient|tailscaled|smbd|nmbd|samba-dcerpcd|wsdd2) ;;
        avahi-daemon)    accounts=(avahi) ;;
        cups-browsed)    accounts=(cups-browsed cups lp) ;;
        systemd-resolve) accounts=(systemd-resolve); progs=(systemd-resolved) ;;
        dhcpcd)          accounts=(dhcpcd) ;;
        chronyd)         accounts=(chrony _chrony) ;;
        # Started by libvirt, NetworkManager, Waydroid, LXC or Incus.
        dnsmasq)         accounts=(dnsmasq nobody libvirt-dnsmasq lxc-dnsmasq incus lxd) ;;
        zerotier-one)    accounts=(zerotier-one) ;;
        wsdd)            accounts=(wsdd); progs=(wsdd 'python3*') ;;
        systemd)         [[ "$pid" == 1 ]] || return 1 ;;
        *) return 1 ;;
    esac
    [[ "$pid" =~ ^[0-9]+$ ]] || return 2
    d=$(_r "/proc/${pid}")
    uid=$(timeout 2 awk '/^Uid:/ { print $2; exit }' "$d/status" 2>/dev/null) || return 2
    [[ "$uid" =~ ^[0-9]+$ ]] || return 2
    if [[ "$uid" != 0 ]]; then
        # Never a person's account, whatever it is called.
        [[ "$uid" -lt "$(_uid_min)" || "$uid" -ge 60000 ]] || return 1
        for a in "${accounts[@]}" ""; do
            [[ -n "$a" ]] || return 1
            n=$(id -u -- "$a" 2>/dev/null) || continue
            [[ "$n" == "$uid" ]] && break
        done
    fi
    exe=$(readlink -- "$d/exe" 2>/dev/null) || return 2
    own=$(timeout 2 stat -L -c %u -- "$d/exe" 2>/dev/null) || return 2
    cg=$(timeout 2 head -c 65536 -- "$d/cgroup" 2>/dev/null) || return 2
    [[ "$exe" == /usr/* || "$exe" == /var/usrlocal/* ]] && [[ "$own" == 0 ]] || return 1
    [[ ! "$cg" =~ [0-9a-f]{64}|:/machine\.slice/|lxc\.payload ]] || return 1
    _prog_is "$pid" "${progs[@],,}"
}

# _daemon_usual_ports PROCESS — where that part of the system usually
# listens: what counts when /proc could not be read. (Otherwise a process
# that is what it says is expected on any port: its settings are root's.)
_daemon_usual_ports() {
    case "$1" in
        sshd|systemd)       echo "22/tcp" ;;
        cupsd|cups-browsed) echo "631/tcp 631/udp" ;;
        avahi-daemon)       echo "5353/udp" ;;
        systemd-resolve)    echo "53/tcp 53/udp 5355/tcp 5355/udp" ;;
        chronyd)            echo "123/udp 323/udp" ;;
        dnsmasq)            echo "53/tcp 53/udp 67/udp 547/udp" ;;
        tailscaled)         echo "41641/udp" ;;
        zerotier-one)       echo "9993/tcp 9993/udp" ;;
        smbd|samba-dcerpcd) echo "139/tcp 445/tcp" ;;
        nmbd)               echo "137/udp 138/udp" ;;
        wsdd|wsdd2)         echo "3702/tcp 3702/udp 5357/tcp" ;;
    esac
}

# _daemon_known PROCESS PID PORT/PROTO LABEL WHAT — LABEL when the process is
# that part of the system; else status 2, and why not (WHAT: "SSH server").
_daemon_known() {
    local rc=0
    _daemon_is "$1" "$2" || rc=$?
    # Not known: by the port (avahi, chrony and others also talk out from a
    # UDP port the kernel chose).
    if [[ $rc -eq 2 ]] && { _ports_cover "$(_daemon_usual_ports "$1")" "${3%/*}" "${3#*/}" || { [[ "$3" == */udp ]] && _tmp_port "${3%/*}"; }; }; then rc=0; fi
    if [[ $rc -eq 0 ]]; then
        echo "$4"
        return 0
    fi
    if [[ $rc -eq 2 ]]; then echo "it is named like ${5}, but this could not be checked"
    else echo "it is named like ${5}, but it is not the one that came with the system"; fi
    return 2
}

# _tmp_port PORT — PORT is one the kernel hands out by itself, for a
# program that did not ask for a certain one.
_tmp_port() {
    local lo="" hi=""
    read -r lo hi < <(cat "$(_r /proc/sys/net/ipv4/ip_local_port_range)" 2>/dev/null) || true
    [[ "$lo" =~ ^[0-9]{1,5}$ && "$hi" =~ ^[0-9]{1,5}$ ]] || { lo=32768; hi=60999; }
    (( 10#$1 >= 10#$lo && 10#$1 <= 10#$hi ))
}

# What _sunshine_ports said, once _fwr_load saw Sunshine listen: its settings
# are read once, not for every port.
_SUNSHINE_PORTS=""

# _sunshine_ports — the ports Sunshine serves on. All of them follow from
# its "port" setting (47989 unless the person changed it, 1029-65514).
_sunshine_ports() {
    local base="" o out=""
    [[ -z "${DESKTOP_USER:-}" ]] || base=$(_sunshine_conf_get "$DESKTOP_USER" "$(_sunshine_conf_dir "$DESKTOP_USER")/sunshine.conf" port)
    [[ "$base" =~ ^[1-9][0-9]{3,4}$ ]] && (( base >= 1029 && base <= 65514 )) || base=47989
    for o in -5/tcp 0/tcp 1/tcp 21/tcp 9/udp 10/udp 11/udp 13/udp 21/udp; do out+=" $((base + ${o%/*}))/${o#*/}"; done
    printf '%s' "${out# }"
}

# _app_known PROCESS PID PORT/PROTO — a program people run themselves: its
# name when the process runs a program of that name, on a port that program
# uses; else status 2 and what does not fit. Its files are mostly the
# account's own (Steam lives in the home folder), so this is no proof of what
# it is: it keeps other programs, and other ports, out of the expected ones.
# A UDP port the kernel chose is one a program talks out from (voice chat,
# streaming), so it is expected too; Spotify also takes such a TCP port (for
# Spotify Connect).
# Ports: firewalld's services; Steam's "Required Ports" and Remote Play help
# pages; Sunshine, LocalSend, Syncthing and KDE Connect documentation.
_app_known() {
    local p="$1" pid="$2" port="${3%/*}" proto="${3#*/}" name ports label="" tcptmp=0 rc=0
    local -a progs=()
    case "$p" in
        steam|steamwebhelper)
            name="Steam"; progs=(steam steamwebhelper)
            ports="$(_fw_item_ports steam) 10400-10405/udp 27000-27100/udp 3478/udp 4379-4380/udp" ;;
        kdeconnectd|kdeconnect*)
            name="KDE Connect"; progs=('kdeconnect*'); ports=$(_fw_item_ports kdeconnect) ;;
        sunshine|Sunshine)
            name="Sunshine"; label="Sunshine (see the game streaming check)"
            progs=('sunshine*'); ports="" ;;   # below
        localsend*|LocalSend*)
            name="LocalSend"; progs=('localsend*'); ports=$(_fw_item_ports localsend) ;;
        spotify)
            name="Spotify"; label="Spotify device discovery"; tcptmp=1
            progs=(spotify); ports="57621/tcp 57621/udp 1900/udp" ;;
        syncthing)
            name="Syncthing"; progs=('syncthing*'); ports=$(_fw_svc_ports syncthing) ;;
        # GNOME's file manager starts it for the account that looks for PCs.
        wsdd)
            name="Windows network discovery"; label="File sharing (Samba)"
            progs=(wsdd 'python3*'); ports="3702/udp 5357/tcp" ;;
        *) return 1 ;;
    esac
    _prog_is "$pid" "${progs[@]}" || rc=$?
    if [[ $rc -eq 1 ]]; then
        echo "it is named like ${name}, but the program it runs is $(_proc_prog "$pid" | head -c 60)"
        return 2
    fi
    # (From the account's settings: only for a program that is Sunshine.)
    [[ "$name" != Sunshine ]] || ports="${_SUNSHINE_PORTS:-$(_sunshine_ports)}"
    if _ports_cover "$ports" "$port" "$proto" || { [[ "$proto" == udp || $tcptmp -eq 1 ]] && _tmp_port "$port"; }; then
        echo "${label:-$name}"
        return 0
    fi
    echo "it is named like ${name}, which does not normally use this port"
    return 2
}

# _listener_known PROCESS PORT [PROTO [PID [ADDRESS]]] — print a friendly
# name for expected desktop services. Status 1 for anything else; status 2
# for a program that only has the name of one, or uses another port than it:
# what does not fit is printed instead. A port of
# Docker's or root's Podman needs ADDRESS, and _CTR_OUT loaded, to be left
# to the containers check (_ctr_listed).
_listener_known() {
    local p="$1" port="$2" proto="${3:-}" pid="${4:-}" k rc=0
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
    # A container's published port: Docker's and root's Podman's are the
    # containers check's, when that check runs; one of a media server found
    # in a container here (_ctr_media_for_port: "-p 9000:8096" serves 9000)
    # is named as that server, and is expected when this PC is one. Any other
    # (a rootless container's, always) is judged as every listening program is.
    if _ctr_forwarder "$p"; then
        # (Podman starts rootlessport from its own program in some versions.)
        _prog_is "$pid" "${p%.avx2}*" podman 'passt*' || rc=$?
        if [[ $rc -eq 1 ]]; then
            echo "it is named like a part of Docker or Podman, but it is a different program"
            return 2
        fi
        k=$(_ctr_media_for_port "$port" "$proto" "$pid") || k=""
        if [[ -n "${5:-}" ]] && _ctr_listed "$port" "$proto" "$5"; then
            echo "Container port (see the containers check)${k:+ - $(_media_name "$k") media server}"
        elif [[ -n "$k" && "${USE_MEDIA:-0}" -eq 1 ]]; then
            echo "$(_media_name "$k") media server in a container"
        else
            return 1
        fi
        return 0
    fi
    case "$p" in
        steam|steamwebhelper|kdeconnectd|kdeconnect*|sunshine|Sunshine|localsend*|LocalSend*|spotify)
            _app_known "$p" "$pid" "${port}/${proto}"; return ;;
        avahi-daemon)          _daemon_known "$p" "$pid" "${port}/${proto}" "mDNS device discovery" "the system's device discovery"; return ;;
        cupsd|cups-browsed)    _daemon_known "$p" "$pid" "${port}/${proto}" "Printing" "the printing service"; return ;;
        systemd-resolve)       _daemon_known "$p" "$pid" "${port}/${proto}" "Name resolution (LLMNR)" "the system's name resolution"; return ;;
        sshd)                  _daemon_known "$p" "$pid" "${port}/${proto}" "SSH (see the SSH check)" "the SSH server"; return ;;
        # It handles one login; the server's own port is sshd's.
        sshd-session)          echo "a port opened through an SSH login (port forwarding), not the SSH server's own"; return 2 ;;
        NetworkManager|dhclient|dhcpcd) _daemon_known "$p" "$pid" "${port}/${proto}" "Network setup (DHCP)" "the network setup"; return ;;
        chronyd)               _daemon_known "$p" "$pid" "${port}/${proto}" "Time sync" "the time sync service"; return ;;
        dnsmasq)               _daemon_known "$p" "$pid" "${port}/${proto}" "VM network DNS/DHCP" "the network service for virtual machines"; return ;;
        tailscaled|zerotier-one) _daemon_known "$p" "$pid" "${port}/${proto}" "VPN" "a VPN service"; return ;;
        smbd|nmbd|samba-dcerpcd|wsdd|wsdd2)
            [[ "$USE_SHARING" -eq 1 ]] || return 1
            if [[ "$p" == wsdd ]] && ! _daemon_is "$p" "$pid"; then _app_known "$p" "$pid" "${port}/${proto}"; return; fi
            _daemon_known "$p" "$pid" "${port}/${proto}" "File sharing (Samba)" "Windows file sharing"; return ;;
        syncthing)
            [[ "$USE_SHARING" -eq 1 ]] || return 1
            _app_known "$p" "$pid" "${port}/${proto}"; return ;;
        systemd)
            [[ "$port" == 22 ]] || return 1
            _daemon_known "$p" "$pid" "${port}/${proto}" "SSH (socket-activated)" "the system's service manager"; return ;;
        *) return 1 ;;
    esac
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
#   _FWR_V[ID]     open, limited (single devices only, or this PC's own
#                  containers), closed or unknown
#   _FWR_W[ID]     its ways in (W records without "W" and the ID), one a line;
#                  kind "forward": the port is sent on to another address (a
#                  container that publishes it, or another device) before
#                  any zone rule: never "closed" or "limited" then
#   _FWR_K[ID]     the accept of each single device that keeps access when
#                  the port is blocked (K records), one a line
#   _FWR_G[ID]     the other devices the firewall settings name that get in
#                  now and lose access then (G records), one a line
#   _FWR_U[ID]     for an "unknown" socket, each rule that made it so (U
#                  records: kind, table, chain, handle, what the rule says,
#                  split by \x1f), one a line: "outside" a rule outside what
#                  the helper reads (it targets a typical gaming and media
#                  PC: firewalld and what Tailscale, Waydroid or podman add),
#                  "unsure" one that reads what is not known at that point;
#                  _FWR_ZU[Z] the same for a zone whose wide ranges were
#                  counted as open only because of such rules
#   _FWR_DRIFT     what differs between the running firewall and the saved
#                  settings (D records); _FWR_NOTES the helper's notes
#   _FWR_KEY       the sockets (and ports) it was asked about
#   _FWR_FWD       firewalld: running, stopped or unread (the bsc-block fix
#                  needs it running)
#   _FWR_ENGINE    "nft" when the ruleset was read; anything else (the
#                  helper failed, timed out, printed nothing) makes every
#                  socket "unknown": "may be reachable", never "closed",
#                  and no fix (_FWR_WHY says why)
#   _FWR_ZN        the default zone and every active zone (Z records), in
#                  order; their names "?"-masked when they have other
#                  characters than letters, digits, "_" and "-"
#   _FWR_ZFLAGS[Z] default,active,unread,partly,oddname; _FWR_ZTARGET[Z] its target;
#   _FWR_ZIF, _FWR_ZSRC  its interfaces and sources (space-separated);
#   _FWR_ZSINGLE   1 when every source is one device; _FWR_ZWIDE and
#   _FWR_ZWRICH    the wide ranges it opens (own entries, services, whole
#                  protocols) and those its accept rich rules open ("all":
#                  every port), confirmed on the ruleset; _FWR_ZSVC,
#   _FWR_ZPORTS, _FWR_ZPROTO  its services, own port entries, protocols
#   _FWR_DEF       the default zone
#   _FWR_E         unused port entries (E records): "ZONE<US>ENTRY<US>stale"
#                  (removing it closes the port) or "...<US>manual<US>WHY"
declare -ga _FWR_LST=() _FWR_DRIFT=() _FWR_NOTES=() _FWR_ZN=() _FWR_E=()
declare -gA _FWR_ID=() _FWR_V=() _FWR_W=() _FWR_K=() _FWR_G=() _FWR_ONE=() _FWR_U=() _FWR_ZU=()
declare -gA _FWR_ZFLAGS=() _FWR_ZTARGET=() _FWR_ZIF=() _FWR_ZSRC=() _FWR_ZSINGLE=() _FWR_ZWIDE=()
declare -gA _FWR_ZWRICH=() _FWR_ZSVC=() _FWR_ZPORTS=() _FWR_ZPROTO=()
_FWR_DEF=""
_FWR_DONE=0
_FWR_KEY=""
_FWR_ENGINE=""
_FWR_FWD=""
_FWR_WHY=""
_FWR_SPEC=""
_FWR_LAN=""
_FWR_LEFT=0
_FWR_NOLIST=0      # 1 when the listening sockets could not be listed (ss failed)

# _fwr_run SPEC IFACES — the helper's TSV report for these sockets ("ID:proto:
# address:port,...") and LAN interfaces (comma-separated). Nothing when it
# fails: the callers treat that as "could not be read".
_fwr_run() {
    # route_localnet is read under AUDIT_ROOT, like the tool's other /proc
    # reads (empty on a real PC: the real /proc).
    timeout 60 python3 -I "${SCRIPT_DIR}/lib/fwreach.py" report --listeners "$1" --lan "$2" \
        ${AUDIT_ROOT:+--proc-root "$AUDIT_ROOT"} 2>> "${RUN_LOG:-/dev/null}" || true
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

# _fwr_spec_item ID PROTO ADDRESS PORT — one --listeners item; an IPv6
# address is bracketed ("1:tcp:[::]:22"), so the helper never has to tell
# its last ":" from the one before the port.
_fwr_spec_item() {
    if [[ "$3" == *:* ]]; then printf '%s:%s:[%s]:%s' "$1" "$2" "$3" "$4"
    else printf '%s:%s:%s:%s' "$1" "$2" "$3" "$4"; fi
}

# _fwr_lan — the LAN interfaces for the helper, comma-separated (_lan_ifaces;
# a name the helper would not take is left out). Empty when there are none
# or they cannot be read: the helper then says "unknown" for every socket.
_fwr_lan() {
    local ifc out=""
    while IFS= read -r ifc; do
        [[ "$ifc" =~ ^[A-Za-z0-9_.@:+-]{1,15}$ ]] && out+="${out:+,}${ifc}"
    done < <(_lan_ifaces)
    printf '%s' "$out"
}

# _fwr_unverifiable — why no firewall fix may change anything now (printed,
# status 0), or status 1 when one may. Asked after _fwr_load, before the
# person is asked anything. With no LAN interface the helper can say nothing
# about any port, so a change could not be checked afterwards (its check
# would fail and undo it); sockets left out of the helper's list would not
# be compared before and after.
_fwr_unverifiable() {
    if [[ -z "$_FWR_LAN" ]]; then
        printf '%s' "no network connection to other devices was found (this PC is offline, or has only VPN or virtual connections), so whether other devices can reach a port cannot be checked; connect to your network and run the fix again"
        return 0
    fi
    if (( _FWR_NOLIST )); then
        printf '%s' "the open ports could not be listed (ss failed), so the change could not be checked for them"
        return 0
    fi
    if (( _FWR_LEFT > 0 )); then
        printf '%s' "${_FWR_LEFT} of the listening sockets could not be checked (more than 512, or ones the check cannot read), so the change could not be checked for them"
        return 0
    fi
    return 1
}

# _fwr_refuse_unverifiable WHAT — when _fwr_unverifiable has a reason, say
# that nothing was changed (WHAT: what the fix would have done) and why, and
# return 0; else 1.
_fwr_refuse_unverifiable() {
    local why note
    why=$(_fwr_unverifiable) || return 1
    note="Nothing was changed: ${1} was not done, because ${why}."
    print_status "WARN" "$note"
    [[ -n "${CURRENT_FINDING:-}" ]] && F_FIXNOTE[CURRENT_FINDING]="$note"
    ui_msg "$note"
    return 0
}

# _fwr_reset — forget what the helper said (after a change to the firewall,
# and in a check run again after a fix).
_fwr_reset() {
    _SUNSHINE_PORTS=""
    _FWR_DONE=0; _FWR_LST=(); _FWR_ID=(); _FWR_V=(); _FWR_W=(); _FWR_K=(); _FWR_G=(); _FWR_ONE=(); _FWR_U=(); _FWR_ZU=()
    _FWR_DRIFT=(); _FWR_NOTES=(); _FWR_ENGINE=""; _FWR_WHY=""; _FWR_SPEC=""; _FWR_LAN=""; _FWR_KEY=""; _FWR_FWD=""
    _FWR_LEFT=0; _FWR_NOLIST=0
    _FWR_ZN=(); _FWR_E=(); _FWR_DEF=""
    _FWR_ZFLAGS=(); _FWR_ZTARGET=(); _FWR_ZIF=(); _FWR_ZSRC=(); _FWR_ZSINGLE=(); _FWR_ZWIDE=()
    _FWR_ZWRICH=(); _FWR_ZSVC=(); _FWR_ZPORTS=(); _FWR_ZPROTO=()
}

# _fwr_load [PORT/PROTO...] — ask the helper once per run about every
# listening socket (loopback ones too) and keep its answer (see above);
# again only when the sockets are not the same any more (or after
# _fwr_reset). Each PORT/PROTO given that nothing listens on is asked about
# as a socket on every address ("x"). Call it directly, not in $(...), so
# the answer is kept.
_fwr_load() {
    local line proto addr port proc pid lo n=0 pp spec="" sid lst z u
    local -a rec=()
    local -A have=() inspec=()
    local nols=0
    lst=$(_listeners lo) || nols=1
    [[ "$_FWR_DONE" == 1 && "$_FWR_KEY" == "${lst}"$'\n'"$*" ]] && return 0
    _fwr_reset
    _FWR_DONE=1
    _FWR_NOLIST=$nols
    _FWR_KEY="${lst}"$'\n'"$*"
    while IFS= read -r line; do
        IFS=$'\x1f' read -r proto addr port proc pid lo <<< "${line//$'\t'/$'\x1f'}"
        [[ -n "$port" ]] || continue
        n=$((n + 1))
        _FWR_LST[n]="$line"
        [[ -n "${_FWR_ID["${proto}|${addr}|${port}"]:-}" ]] || _FWR_ID["${proto}|${addr}|${port}"]=$n
        have["${port}/${proto}"]=1
        if [[ "${proc,,}" == sunshine && -z "$_SUNSHINE_PORTS" ]] && _prog_is "$pid" 'sunshine*'; then _SUNSHINE_PORTS=$(_sunshine_ports); fi
    done <<< "$lst"
    for pp in "$@"; do
        [[ "$pp" =~ ^[0-9]{1,5}/(tcp|udp)$ && -z "${have[$pp]:-}" ]] || continue
        have["$pp"]=1
        n=$((n + 1))
        _FWR_LST[n]="${pp#*/}"$'\t*\t'"${pp%/*}"$'\t?\t\tx'
    done
    for ((sid = 1; sid <= n; sid++)); do
        IFS=$'\x1f' read -r proto addr port _ <<< "${_FWR_LST[sid]//$'\t'/$'\x1f'}"
        # At most 512 sockets (the helper's limit); the others stay unknown
        # (and counted: no fix may go ahead, it could not check them).
        if ! { (( ${#inspec[@]} < 512 )) && _fwr_spec_ok "$proto" "$addr" "$port"; }; then
            _FWR_LEFT=$((_FWR_LEFT + 1))
            continue
        fi
        inspec["$sid"]=1
        spec+="${spec:+,}$(_fwr_spec_item "$sid" "$proto" "$addr" "$port")"
    done
    _FWR_SPEC="$spec"
    _FWR_LAN=$(_fwr_lan)
    # Asked even with no socket: the zones (Z records) come with the answer.
    while IFS= read -r line; do
        IFS=$'\x1f' read -r -a rec <<< "${line//$'\t'/$'\x1f'}"
        case "${rec[0]:-}" in
            S)
                case "${rec[1]:-}" in
                    engine) _FWR_ENGINE="${rec[2]:-}"; _FWR_WHY="${rec[3]:-}" ;;
                    firewalld) _FWR_FWD="${rec[2]:-}"; _FWR_DEF="${rec[5]:-}" ;;
                esac ;;
            Z)
                z="${rec[1]:-}"
                [[ -n "$z" && -z "${_FWR_ZFLAGS[$z]+x}" ]] || continue
                _FWR_ZN+=("$z")
                _FWR_ZFLAGS["$z"]="${rec[2]:-unread}"; _FWR_ZTARGET["$z"]="${rec[3]:-}"
                _FWR_ZIF["$z"]="${rec[4]:-}"; _FWR_ZSRC["$z"]="${rec[5]:-}"; _FWR_ZSINGLE["$z"]="${rec[6]:-0}"
                _FWR_ZWIDE["$z"]="${rec[7]:-}"; _FWR_ZWRICH["$z"]="${rec[8]:-}"; _FWR_ZSVC["$z"]="${rec[9]:-}"
                _FWR_ZPORTS["$z"]="${rec[10]:-}"; _FWR_ZPROTO["$z"]="${rec[11]:-}" ;;
            E) [[ "${rec[3]:-}" =~ ^(stale|manual)$ ]] && _FWR_E+=("${rec[1]:-}"$'\x1f'"${rec[2]:-}"$'\x1f'"${rec[3]}"$'\x1f'"${rec[4]:-}") ;;
            L)
                [[ -n "${inspec[${rec[1]:-x}]:-}" ]] || continue
                case "${rec[2]:-}" in open|limited|closed|unknown) _FWR_V["${rec[1]}"]="${rec[2]}" ;; *) _FWR_V["${rec[1]}"]=unknown ;; esac ;;
            W) [[ -n "${inspec[${rec[1]:-x}]:-}" ]] && _FWR_W["${rec[1]}"]+="${line#W$'\t'"${rec[1]}"$'\t'}"$'\n' ;;
            K) [[ -n "${inspec[${rec[1]:-x}]:-}" ]] && _FWR_K["${rec[1]}"]+="${rec[2]:-}"$'\n' ;;
            G) [[ -n "${inspec[${rec[1]:-x}]:-}" ]] && _FWR_G["${rec[1]}"]+="${rec[2]:-}"$'\n' ;;
            U)
                [[ "${rec[2]:-}" =~ ^(outside|unsure)$ ]] || continue
                u="${rec[2]}"$'\x1f'"${rec[3]:-}"$'\x1f'"${rec[4]:-}"$'\x1f'"${rec[5]:-}"$'\x1f'"${rec[6]:-}"$'\n'
                if [[ "${rec[1]:-}" == zone:?* ]]; then
                    z="${rec[1]#zone:}"
                    [[ "${_FWR_ZU[$z]:-}" == *"$u"* ]] || _FWR_ZU["$z"]+="$u"
                elif [[ -n "${inspec[${rec[1]:-x}]:-}" ]]; then
                    _FWR_U["${rec[1]}"]+="$u"
                fi ;;
            D) _FWR_DRIFT+=("${rec[1]:-}") ;;
            N) _FWR_NOTES+=("${rec[1]:-}") ;;
        esac
    done < <(_fwr_run "$spec" "$_FWR_LAN")
    for sid in "${!_FWR_V[@]}"; do
        [[ "${_FWR_V[$sid]}" != open ]] || ! _fwr_own_only "$sid" || _FWR_V["$sid"]=limited
    done
    return 0
}

# _fwr_own_only ID — every way in to socket ID is from single devices or
# from networks only this PC's own containers and virtual machines are on
# (_fw_own_nets), and one is: no other device on the network gets in by it.
# A way that is not sure, or from anything else, says no.
_fwr_own_only() {
    local kind src what s nets=""
    while IFS=$'\x1f' read -r kind _ _ _ src what; do
        [[ -n "$kind" ]] || continue
        [[ "$kind" =~ ^(zone|policy|target|table)$ && -n "$src" && "${src}${what}" != *maybe* ]] || return 1
        for s in ${src//,/ }; do
            [[ "$s" =~ ^[0-9a-fA-F.:]+/[0-9]{1,3}$ ]] || return 1
            [[ "$s" == */32 && "$s" != *:* || "$s" == */128 ]] || nets+="${nets:+ }${s}"
        done
    done <<< "$(_fwr_ways "$1")"
    [[ -n "$nets" ]] && _fw_own_nets "$nets"
}

# _fwr_ways ID — the W records of socket ID, their fields split by \x1f
# (so an empty field is kept), one a line.
_fwr_ways() {
    local w="${_FWR_W[$1]:-}"
    printf '%s' "${w//$'\t'/$'\x1f'}"
}

# _fwr_outside_text RECORDS — U records (as _FWR_U keeps them) in words,
# "; "-joined: "rule 12 in table inet foo, chain input (ct mark 1 accept)
# is outside what this tool reads". At most 3 are named, then "and N more".
_fwr_outside_text() {
    local kind tbl ch h txt part n=0 more=0
    local -a parts=()
    while IFS=$'\x1f' read -r kind tbl ch h txt; do
        [[ -n "$kind" ]] || continue
        if (( n >= 3 )); then more=$((more + 1)); continue; fi
        n=$((n + 1))
        if [[ "$tbl" == - ]]; then
            part="part of the firewall rules (${txt})"
        else
            part="rule${h:+ }${h#-} in table ${tbl}, chain ${ch}"
            [[ "$h" == - ]] && part="table ${tbl}, chain ${ch}"
            [[ "$ch" == - ]] && part="table ${tbl}"
            [[ -n "$txt" && "$txt" != - ]] && part+=" (${txt})"
        fi
        if [[ "$kind" == unsure ]]; then
            part+=" depends on something this tool cannot check"
        else
            part+=" is outside what this tool reads"
        fi
        parts+=("$part")
    done <<< "$1"
    (( more )) && parts+=("and ${more} more")
    _join '; ' "${parts[@]}"
}

# _fwr_outside ID — why socket ID may be reachable, by the rules that made
# the helper unsure (_fwr_outside_text); empty when none is named.
_fwr_outside() {
    _fwr_outside_text "${_FWR_U[$1]:-}"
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
# forward-port by hand". Ways the helper could not be sure of say "maybe";
# a port sent on to a container or another device says so (_fwr_sent).
_fwr_how() {
    local id="$1" kind name ifc fam src wh part own mby sent
    local -a parts=()
    local -A seenp=()
    if [[ "$_FWR_ENGINE" != nft ]]; then
        printf 'may be reachable (the firewall rules could not be read)'
        return 0
    fi
    while IFS=$'\x1f' read -r kind name ifc fam src wh; do
        [[ -n "$kind" && "$kind" != forward ]] || continue
        # A way the helper is not sure of ("... (maybe)").
        mby=""
        if [[ "$wh" == *"(maybe)" ]]; then
            wh="${wh%"(maybe)"}"; wh="${wh% }"; mby="maybe "
        fi
        case "$kind" in
            dnat)    part="through ${wh} (${name}): remove the forward-port by hand" ;;
            unknown) part="maybe through a firewall rule this tool cannot check (${name})" ;;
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
    sent=$(_fwr_sent "$id")
    [[ -n "$sent" ]] && parts+=("may $( (( ${#parts[@]} )) && printf 'also ')be reachable: ${sent}")
    # Not sure: the rules that made it so, named (U records); or, when
    # none is and nothing above says why, said once.
    if [[ "$(_fwr_verdict "$id")" == unknown ]]; then
        own=$(_fwr_outside "$id")
        if [[ -n "$own" ]]; then
            parts=("may be reachable: ${own}" "${parts[@]}")
        elif [[ -z "$sent" && " ${parts[*]} " != *" maybe "* ]]; then
            parts=("may be reachable: this tool cannot check some of the firewall rules" "${parts[@]}")
        fi
    fi
    _join '; ' "${parts[@]}"
}

# _fwr_sent ID — where the packets sent to socket ID's port go instead (the
# helper's W records of kind forward), in words; empty when nowhere. They
# are not input to this PC any more, so no zone rule and no policy for this
# PC (bsc-block) decides about them.
_fwr_sent() {
    local kind name src wh part
    local -a to=()
    while IFS=$'\x1f' read -r kind name _ _ src wh; do
        [[ "$kind" == forward ]] || continue
        part="${name} (${wh% (maybe)}$([[ "$src" == any ]] || printf ', for %s' "$src"))"
        [[ $'\n'"$(printf '%s\n' "${to[@]}")"$'\n' == *$'\n'"${part}"$'\n'* ]] || to+=("$part")
    done <<< "$(_fwr_ways "$1")"
    [[ ${#to[@]} -gt 0 ]] || return 0
    printf 'forwarded to a container or another device at %s, so the port rules for this PC do not decide who reaches it' "$(_join ' and ' "${to[@]}")"
}

# _fwr_blockable ID — socket ID is open and the bsc-block fix can close it:
# the helper read the ruleset and is sure of every way in (none "maybe",
# none it could not evaluate), and at least one way is not a forwarded port
# (firewalld lets those in before any policy: removed by hand). Not when
# (some of) its packets are sent on to another address: the policy would
# not stop those.
_fwr_blockable() {
    local kind wh direct=0
    [[ "$(_fwr_verdict "$1")" == open ]] || return 1
    while IFS=$'\x1f' read -r kind _ _ _ _ wh; do
        [[ -n "$kind" ]] || continue
        [[ "$kind" == unknown || "$kind" == forward || "$wh" == *"(maybe)" ]] && return 1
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

# _fwr_who keep|lose ID... — the single devices that keep (K records) or lose
# (G records) access when the port of these sockets is blocked, in words:
# "192.168.1.50 keeps access", "192.168.1.60, 192.168.1.61 lose access";
# at most 5 are named. Empty when there are none.
_fwr_who() {
    local how="$1" id line more="" verb rate=""
    local -a whol=()
    local -A seenw=()
    shift
    for id in "$@"; do
        while IFS= read -r line; do
            [[ "$how" == keep && "$line" == *" limit value="* ]] && rate=", at the rate your rules set"
            [[ "$how" == keep && "$line" =~ source\ (address|mac|ipset)=\"([^\"]*)\" ]] && line="${BASH_REMATCH[2]}"
            [[ -n "$line" && -z "${seenw[$line]:-}" ]] || continue
            seenw["$line"]=1; whol+=("$line")
        done <<< "$([[ "$how" == keep ]] && printf '%s' "${_FWR_K[$id]:-}" || printf '%s' "${_FWR_G[$id]:-}")"
    done
    [[ ${#whol[@]} -gt 0 ]] || return 0
    (( ${#whol[@]} > 5 )) && more=" and $(( ${#whol[@]} - 5 )) more"
    if [[ ${#whol[@]} -eq 1 ]]; then verb="${how}s"; else verb="$how"; fi
    printf '%s%s %s access%s' "$(_join ', ' "${whol[@]:0:5}")" "$more" "$verb" "$rate"
}

# _fwr_who_all ID... — both, "; "-joined.
_fwr_who_all() {
    local k l
    k=$(_fwr_who keep "$@"); l=$(_fwr_who lose "$@")
    printf '%s%s%s' "$k" "${k:+${l:+; }}" "$l"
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
    done < <(_fwr_run "$(_fwr_spec_item 1 "$1" "$2" "$3")" "$(_fwr_lan)")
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
    # A program on 0.0.0.0 or :: may be one on both ("*", _listeners): that
    # one, so a port open over the other family is not missed.
    [[ -z "$id" && ( "$2" == 0.0.0.0 || "$2" == :: ) ]] && id="${_FWR_ID["${1}|*|${3}"]:-}"
    if [[ -n "$id" ]]; then
        v=$(_fwr_verdict "$id")
    else
        [[ -n "${_FWR_ONE[$k]+x}" ]] || _fwr_one "$1" "$2" "$3"
        v="${_FWR_ONE[$k]}"
    fi
    [[ "$v" != closed ]]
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
                [[ -n "$u" ]] && name=$(_user_out 5 "$u" podman inspect -f '{{.Name}}' "$id" 2>/dev/null | head -n1 || true)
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

# _stale_port_entries — "zone|port/proto|stale" for each port entry the
# default zone or an active zone opens on its own while nothing listens on
# it, and whose removal would close the port (lib/fwreach.py's E records,
# plan 2.8); "zone|port/proto|manual|WHY" for one the check cannot map to
# its firewall rule (by hand). Ports of apps the firewall zone fix knows
# (Steam, Sunshine, ...) are left out: they only listen while the app runs.
# Uses what _fwr_load keeps (called here when the run has not yet).
_stale_port_entries() {
    _fw_running || return 0
    local t z e st why item p lo hi eproto ap
    local app_ports="47990/tcp"
    for item in kdeconnect steam sunshine localsend; do
        app_ports+=" $(_fw_item_ports "$item")"
    done
    _fwr_load
    for t in "${_FWR_E[@]}"; do
        IFS=$'\x1f' read -r z e st why <<< "$t"
        [[ "$e" =~ ^([0-9]+)(-([0-9]+))?/(tcp|udp)$ ]] || continue
        lo=$((10#${BASH_REMATCH[1]})); hi=$((10#${BASH_REMATCH[3]:-${BASH_REMATCH[1]}})); eproto="${BASH_REMATCH[4]}"
        # Left out only when every port of the entry is an app's: a range
        # that only starts with one (27031-28000/udp) is still offered.
        (( hi >= lo && hi - lo < 65536 )) || continue
        ap=1
        for ((p = lo; p <= hi; p++)); do
            _ports_cover "$app_ports" "$p" "$eproto" || { ap=0; break; }
        done
        (( ap )) && continue
        p="${z}|${e}|${st}"
        [[ "$st" == manual ]] && p+="|${why//|//}"
        printf '%s\n' "$p"
    done
    return 0
}

check_listening_services() {
    if ! _have ss; then
        mark_skip "ss (iproute) is not installed"
        return 0
    fi
    local id proto addr port proc pid lo label odd rc what pkey m k v vc pp wlab how sk cfor mlab ctrs=0
    local -a exposed=() blocked=() known=() close=() manual=() ekeys=() limited=() corder=() outside=() sentl=()
    local -A media=() media_root=() cids=() cwhat=() ckey=()
    # Looked up once here; _media_server_of reads it in subshells.
    _media_servers > /dev/null
    # (It may have been looked up before the checks, without an answer.)
    [[ -z "${DESKTOP_USER:-}" ]] || ! _user_flatpak_silent "$DESKTOP_USER" \
        || mark_partial "which Flatpak apps ${DESKTOP_USER} has (no answer in time)"
    local llmnr=0
    local -A seen=()
    # What lib/fwreach.py says about every listening socket (once per run).
    _fwr_load
    # An empty list must mean that nothing listens, not that ss failed.
    if (( _FWR_NOLIST )); then
        mark_skip "ss could not list the open ports, so they were not checked"
        return 0
    fi
    for id in "${!_FWR_LST[@]}"; do
        IFS=$'\x1f' read -r proto addr port proc pid lo <<< "$(_fwr_sock "$id")"
        [[ -n "$port" && "$lo" != x ]] || continue
        v=$(_fwr_verdict "$id")
        # A loopback socket is this PC's own; it counts only when other
        # devices may reach it (route_localnet on, or not read: then its
        # verdict is unknown, shown as "may be reachable", never hidden).
        [[ "$lo" == lo && "$v" == closed ]] && continue
        # The fields come from a \x1f-separated line: \x1f is in none of them.
        # One line per program and port, loopback or not, blocked, limited
        # or reachable: a socket blocked on one address never hides the same
        # program's reachable one, nor does one account's program hide
        # another's that has the same name.
        case "$v" in closed|limited) vc="$v" ;; *) vc=reach ;; esac
        sk="${proto}"$'\x1f'"${port}"$'\x1f'"${proc}"$'\x1f'"${lo}"$'\x1f'"${vc}"$'\x1f'"$(_proc_ruid "$pid")"
        [[ -n "${seen[$sk]:-}" ]] && continue
        seen["$sk"]=1
        if [[ "$proc" == "systemd-resolve" && "$port" == "5355" ]]; then
            # (Not known: it is on the port it always uses.)
            rc=0; _daemon_is "$proc" "$pid" || rc=$?
            if [[ $rc -ne 1 ]]; then llmnr=1; continue; fi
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
        cfor=""
        if _ctr_forwarder "$proc"; then
            # Which container it is: asked once, and only when a container
            # publishes a port.
            (( ctrs )) || { _ctr_ps_load; ctrs=1; }
            cfor=$(_ctr_for "$port" "$proto")
        fi
        if label=$(_listener_known "$proc" "$port" "$proto" "$pid" "$addr"); then
            # Listed once, whatever the verdicts of its sockets. A port that
            # is sent on to the container (root's Podman): where to is said.
            how=$(_fwr_sent "$id")
            sk="known"$'\x1f'"${proto}"$'\x1f'"${port}"$'\x1f'"${proc}"
            [[ -n "${seen[$sk]:-}" ]] || known+=("${port}/${proto} ${label}${how:+ (may be reachable: ${how})}")
            seen["$sk"]=1
            continue
        fi
        # Only named like an expected program: what does not fit is said.
        odd="${label:+ - ${label}}"
        case "$v" in
            closed)
                blocked+=("${port}/${proto}  ${proc}${cfor}${odd}")
                continue ;;
            limited)
                # Let in only from single devices the person allowed on
                # purpose: not a problem.
                limited+=("${port}/${proto} ${proc}${cfor}${odd} only $(_fwr_how "$id")")
                continue ;;
        esac
        # Open, or not known for sure (may be reachable).
        what="$(_proc_label "$proc" "$pid")${cfor}${odd}"
        pkey=$(_port_item "${port}/${proto}" "$pid" "$proc")
        # The fix's list names the media server too.
        mlab="${m:+ - ${m} media server${cfor:+ in a container}}"
        wlab="${what}${mlab}"
        how=$(_fwr_how "$id")
        if [[ "$lo" == lo && "$v" == unknown ]]; then
            how="other devices may reach it although it listens on this PC only (route_localnet is on or could not be read)${how:+; ${how}}"
        elif [[ "$lo" == lo ]]; then
            how="other devices can reach it although it listens on this PC only (route_localnet is on)${how:+; ${how}}"
        fi
        exposed+=("${port}/${proto}  ${what}  on ${addr}${mlab}${how:+: ${how}}")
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
        # May be reachable because of rules the helper does not read.
        [[ "$v" == unknown && -n "${_FWR_U[$id]:-}" && " ${outside[*]} " != *" ${pp} "* ]] && outside+=("$pp")
        # Sent on to a container or another device: no input rule stops it.
        [[ -n "$(_fwr_sent "$id")" && " ${sentl[*]} " != *" ${pp} "* ]] && sentl+=("$pp")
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
        local -a eports=() fixargs=() fids=()
        local e after warn="" mtext="" sent_steps=""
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
        if [[ ${#outside[@]} -gt 0 ]]; then
            mtext+="
$(_join ', ' "${outside[@]}"): may be reachable. This PC has firewall rules this tool
does not understand (named above). The fix leaves these ports to manual steps:
check those rules, or make the program listen on 127.0.0.1 only."
        fi
        if [[ ${#sentl[@]} -gt 0 ]]; then
            mtext+="
$(_join ', ' "${sentl[@]}"): this PC passes these connections on to a container or
another device before it looks at its own port rules, so this fix cannot block them
(see the manual steps)."
            sent_steps="
A port forwarded to a container or another device: publish the container's port on
127.0.0.1 only (-p 127.0.0.1:PORT:PORT), or remove that port forward."
        fi
        if [[ ${#_FWR_DRIFT[@]} -gt 0 ]]; then
            mtext+="
The saved firewall settings differ from what runs now ($(_join '; ' "${_FWR_DRIFT[@]:0:5}")); after a restart, what is reachable may differ."
        fi
        if [[ ${#close[@]} -gt 0 ]]; then
            fixargs=(fix_close_ports "${close[@]}")
            warn="other devices lose access|Other devices on your network can no longer connect to the ports you close. Programs on this PC (and containers using host networking) still can. Connections that are open now stay until they close."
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
or let the fix block the port in the firewall (to see what it blocks:
'firewall-cmd --info-policy=bsc-block').
A forwarded port: remove it in the Firewall app, under Port Forwarding of the zone
named above.${sent_steps}" \
            "${fixargs[@]}"
        if [[ ${#close[@]} -gt 0 && ${#manual[@]} -eq 0 ]]; then
            after="blocked by the firewall, except the ports you tick as Expected; programs on this PC still reach them"
        elif [[ ${#close[@]} -gt 0 ]]; then
            after="firewall blocks the ports it can, except those you tick as Expected; $(_join ', ' "${manual[@]}"): listen on 127.0.0.1 only (manual)"
        elif [[ "${manual[*]}" == "${sentl[*]}" ]]; then
            after="only reachable from this PC, or not forwarded any more (manual)"
        else
            after="listening on 127.0.0.1 only, or blocked by the firewall (manual)"
        fi
        [[ ${#sentl[@]} -gt 0 && "${close[*]:-}${manual[*]}" != "${sentl[*]}" ]] \
            && after+="; $(_join ', ' "${sentl[@]}"): published on 127.0.0.1 only, or not forwarded any more (manual)"
        [[ ${#outside[@]} -gt 0 ]] && after+="; $(_join ', ' "${outside[@]}"): firewall rules this tool does not read, checked by hand (manual)"
        # Who keeps access to a blocked port, and which devices the settings
        # name lose it: said for each port, before anything is chosen.
        local who
        for pp in "${corder[@]}"; do
            IFS=, read -ra fids <<< "${cids[$pp]}"
            who=$(_fwr_who_all "${fids[@]}")
            [[ -z "$who" ]] || after+="; ${pp}: ${who}"
        done
        finding_change "reachable: $(_join ', ' "${eports[@]}")" "$after" "$warn"
        local -a aff=() cports=()
        local c
        for c in "${close[@]}"; do cports+=("${c%%|*}"); done
        # Closed ports first: finding_affects keeps the first entry per
        # feature, so "stops it" wins over a port left to manual steps.
        mapfile -t aff < <(_ports_affects "!" "Other devices can no longer reach it once its port is closed (a connection open now stays until it closes). Programs on this PC still can." "${cports[@]}"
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
    local -a stale=() stale_desc=() sfix=() sman=() smanw=()
    local s sodd="" sz se sst swhy
    local -A soddz=()
    while IFS='|' read -r sz se sst swhy; do
        [[ -n "$se" ]] || continue
        s="${sz}|${se}"
        stale+=("${s}|nothing listening now|port")
        stale_desc+=("${se} (zone $(_zone_shown "$sz"))")
        # A zone name the fix does not pass to firewall-cmd, or an entry the
        # check cannot tell apart from the zone's other rules: by hand.
        if [[ ! "$sz" =~ ^[A-Za-z0-9_-]+$ ]]; then
            sman+=("$se")
            soddz["$(_zone_shown "$sz")"]=1
        elif [[ "$sst" == manual ]]; then
            sman+=("$se")
            smanw+=("${se} (zone $(_zone_shown "$sz"): ${swhy:-it cannot be told apart from other rules of the zone})")
        else
            sfix+=("${s}|nothing listening now|port")
        fi
    done < <(_stale_port_entries)
    if [[ ${#soddz[@]} -gt 0 ]]; then
        sodd="
The fix leaves zone(s) $(printf '%s\n' "${!soddz[@]}" | sort | paste -sd, - | sed 's/,/, /g') alone: the name has
characters it cannot use. Close those ports by hand (manual steps)."
    fi
    if [[ ${#smanw[@]} -gt 0 ]]; then
        sodd+="
The fix leaves these alone, as removing them could change other rules: $(_join '; ' "${smanw[@]}").
Close them by hand (manual steps)."
    fi
    if [[ ${#stale[@]} -gt 0 ]]; then
        local -a sargs=()
        [[ ${#sfix[@]} -gt 0 ]] && sargs=(fix_close_ports "${sfix[@]}")
        finding "$(_ctx low info)" "The firewall opens ${#stale[@]} port(s) that nothing uses" \
"These ports are open in the firewall, but no program listens on them now:
$(printf -- '- %s\n' "${stale_desc[@]}")
Whatever starts on one of them later - a dev server, a database - is reachable
from your network at once, without anyone deciding it should be.${sodd}" \
"firewall-cmd --zone=ZONE --remove-port=PORT/PROTO
firewall-cmd --permanent --zone=ZONE --remove-port=PORT/PROTO" \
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

# _port_close_risk PORT/PROTO [PROCESS PID] — "RISK|WARNING" for closing a
# port: high when it belongs to a feature this PC uses (its row starts
# ticked, to stay open), medium when that cannot be told, low otherwise. The
# port of a container (PROCESS forwards it) that is not the media server's
# is not one of the media server's ports, whatever its number.
_port_close_risk() {
    local a key st why
    a=$(_ports_affects "!" "x" "$1")
    if [[ -n "$a" ]]; then
        key=$(_affect_key "$a"); why=""
        if [[ "$key" == media ]] && _ctr_forwarder "${2:-}" && ! _ctr_media_for_port "${1%/*}" "${1#*/}" "${3:-}" > /dev/null; then
            echo "low|Other devices can no longer reach this container (it is not your media server's, though that often uses this port)."
            return 0
        fi
        st=$(feature_status "$key")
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
# an accept for each single device that firewalld's settings let in to
# that port (it keeps access; keep_plan in lib/fwreach.py says which).
# lib/fwreach.py checks, inside the script, that the change may go ahead
# (gate), keeps the interface and source bindings across the one reload
# (when the policy is created), and checks afterwards that each port lets in
# those devices and nobody else, and that nothing else changed (verify);
# otherwise the script takes back what it added.
# The functions here only write the scripts (text); nothing here runs
# firewall-cmd; fix_close_ports below offers them.

readonly _BSC_POLICY="bsc-block"
# How to take every block out by hand: the Firewall app has no page for
# firewalld policies.
readonly _BSC_BY_HAND="To remove every block this tool added: sudo firewall-cmd --permanent --delete-policy=${_BSC_POLICY}, then restart the PC."
# The strict form of a rule bsc-block may hold (lib/fwreach.py BSC_RULE_RE),
# checked again before it is quoted into a root script.
readonly _BSC_RULE_RE='^rule (priority="-(1|2)" )?(family="ipv[46]" )?(source (address="[0-9A-Fa-f.:/]+"|mac="([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}"|ipset="[A-Za-z0-9_.-]+") )?port port="[0-9]{1,5}" protocol="(tcp|udp)" (accept|reject)( limit value="[0-9]{1,9}/[smhd]"( burst=[0-9]{1,8})?)?$'

# _bsc_zones FILE, for the script below: zone bindings of this session that
# the reload dropped could not be put back (lib/fwreach.py has named them);
# FILE, which only root can read, lists them all. A restart drops such
# bindings too, so it is no cure.
readonly _BSC_ZONES_LEFT='_bsc_zones() { _bsc_zl=1; echo "Not every connection and address got its firewall zone back after the reload. Set the zones named above again in the Firewall app (firewall-config). They were set for this session only, so a restart does not bring them back. The whole list: sudo cat $1" >&2; }'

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

# _bsc_rec_ok PATH — PATH may name the record of a block (see below): an
# absolute path of plain characters, with no ".." in it.
_bsc_rec_ok() {
    [[ "$1" =~ ^/[A-Za-z0-9_./-]+$ && "/${1}/" != */../* ]]
}

# _bsc_block_script REC SPEC IFACES CLOSED KNOWN_DNAT RULE... — the fix script
# that blocks the ports CLOSED ("P/PROTO,...") with bsc-block (plan 2.2-2.4).
# REC is the file where it records which rules it added itself ("tN" now,
# "pN" in the saved settings, N the rule's place in _bsc_rules_order): the
# undo (_bsc_undo_script, same REC and rules) takes out only those, never a
# rule that was there already.
# SPEC and IFACES are what lib/fwreach.py report is given (the listeners and
# the LAN interfaces); KNOWN_DNAT ("P/PROTO<FROMPORT,...", may be empty) the
# forwarded ports the plan leaves to manual steps; RULE... the rejects of
# CLOSED (_bsc_reject_rule) and the accept copies of the devices that keep
# access (the K records). The script decides again whether bsc-block
# exists: if so, each rule is added now and to the saved settings, no
# reload ("gate use"); if not, the policy is created in the saved settings
# and the firewall reloaded once, with the bindings kept ("gate create").
# Then "verify"; on any failure an EXIT trap takes back, in reverse order,
# exactly what this run added (and a policy it created; after the reload,
# first the zone bindings, kept next to REC (or where they are) when they
# cannot be put back; the rules count as in the running firewall from before
# the reload on, so a script stopped during it leaves none behind unsaid),
# names what it could not take back, and the script exits 1; the record
# then names only what could not be taken back.
# Status 1 (nothing printed) when any argument is refused.
_bsc_block_script() {
    local b_rec="$1" b_spec="$2" b_lan="$3" b_ports="$4" b_dnat="$5" r i n pp lib tmp args p="--policy=${_BSC_POLICY}" qr qrec
    shift 5
    local -a rules=()
    local -A cl=()
    _bsc_rec_ok "$b_rec" || return 1
    [[ "$b_spec" =~ ^[][0-9A-Za-z.:*%_@,-]+$ && "$b_lan" =~ ^[A-Za-z0-9_.@:+,-]*$ ]] || return 1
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
    qrec=$(_q "$b_rec")
    args="--listeners $(_q "$b_spec") --lan $(_q "$b_lan")"
    n=${#rules[@]}
    _fc_defs
    printf '%s\n' "_fwr() { timeout 60 python3 -I ${lib} \"\$@\"; }" \
        "_bsc_new=0 _bsc_done=0 _bsc_rl=0 _bsc_rh=0 _bsc_rb=0 _bsc_bad=0 _bsc_zl=0 _bsc_rec=${qrec}"
    for ((i = 1; i <= n; i++)); do printf '_bsc_t%d=0 _bsc_p%d=0\n' "$i" "$i"; done
    printf '%s\n' "_bsc_before=\$(mktemp ${tmp}/bsc-before.XXXXXX)" \
        "# Not in the tool's own folder: it may have to outlive the tool (see below)." \
        '_bsc_bind=$(mktemp /var/tmp/bsc-bind.XXXXXX)' \
        '_bsc_lft() { _bsc_bad=1; echo "Could not be taken out of $1: $2" >&2; }' \
        "$_BSC_ZONES_LEFT" \
        "# On any failure: take back, newest first, what this run added." \
        '_bsc_end() {' \
        '    _bsc_rc=$?' \
        '    if [ "$_bsc_done" != 1 ]; then' \
        '        # After the reload, first the zone bindings it may have dropped.' \
        '        if [ "$_bsc_rl" = 1 ] && [ "$_bsc_rb" != 1 ]; then' \
        '            if _fwr bindings restore "$_bsc_bind"; then _bsc_rb=1' \
        '            elif cp -- "$_bsc_bind" "${_bsc_rec}.bindings"; then' \
        '                _bsc_zones "${_bsc_rec}.bindings"' \
        '            else' \
        '                _bsc_zones "$_bsc_bind"' \
        '                _bsc_bind=""' \
        '            fi' \
        '        fi'
    # _bsc_rh: 1 from the reload on, until it is known how it ended; 2 when
    # firewall-cmd said it failed. Then a running firewall without the policy
    # (INVALID_POLICY 140; NOT_RUNNING 252) has none of its rules.
    printf '%s\n' "        if [ \"\$_bsc_rh\" = 2 ] && ! _fcr --info-policy=${_BSC_POLICY}; then" \
        "            case \$_fc_s in 140|252)$(for ((i = 1; i <= n; i++)); do printf ' _bsc_t%d=0' "$i"; done) ;; esac" \
        '        fi'
    for ((i = n; i >= 1; i--)); do
        qr=$(_q "${rules[i - 1]}")
        # After a reload that was stopped (it may still finish) or failed, a
        # rule the running firewall says it does not have is not left over;
        # one it cannot say about is named.
        printf '        [ "$_bsc_t%d" = 0 ] || { _fc %s --remove-rich-rule=%s && _bsc_t%d=0; } || { [ "$_bsc_rh" != 0 ] && ! _fcr %s --query-rich-rule=%s && [ "$_fc_s" = 1 ] && _bsc_t%d=0; } || _bsc_lft %s %s\n' "$i" "$p" "$qr" "$i" "$p" "$qr" "$i" "$(_q "the running firewall")" "$qr"
        printf '        [ "$_bsc_p%d" = 0 ] || { _fc --permanent %s --remove-rich-rule=%s && _bsc_p%d=0; } || _bsc_lft %s %s\n' "$i" "$p" "$qr" "$i" "$(_q "the saved settings")" "$qr"
    done
    # The record keeps only what could not be taken back (for --undo).
    printf '        { :'
    for ((i = 1; i <= n; i++)); do
        printf '; [ "$_bsc_t%d" = 0 ] || echo t%d; [ "$_bsc_p%d" = 0 ] || echo p%d' "$i" "$i" "$i" "$i"
    done
    printf '; } > "$_bsc_rec" || true\n'
    printf '%s\n' '        if [ "$_bsc_new" = 1 ]; then' \
        "            if _fc --permanent --delete-policy=${_BSC_POLICY}; then" \
        "                echo $(_q "The new ${_BSC_POLICY} policy was taken out of the saved settings; its empty copy in the running firewall does nothing and goes away at the next reload or restart (with any rule named above as not taken out of it).") >&2" \
        '            else' \
        "                _bsc_lft $(_q "the saved settings") $(_q "the new ${_BSC_POLICY} policy")" \
        '            fi' \
        '        fi' \
        '        if [ "$_bsc_bad" = 1 ]; then' \
        "            echo $(_q "Not everything this change added was taken back (see above). ${_BSC_BY_HAND}") >&2" \
        '        elif [ "$_bsc_zl" = 1 ]; then' \
        "            echo $(_q "No port stays blocked, but the firewall is not as it was: some connections or addresses have lost their zone (see above).") >&2" \
        '        else' \
        "            echo $(_q "Nothing was blocked: what this change added was taken back.") >&2" \
        '        fi' \
        '        [ "$_bsc_rc" -ne 0 ] || _bsc_rc=1' \
        '    fi' \
        '    rm -f -- "$_bsc_before" ${_bsc_bind:+"$_bsc_bind"}' \
        '    exit "$_bsc_rc"' \
        '}' \
        'trap _bsc_end EXIT' \
        '# What this run adds is recorded before it is added (for --undo).' \
        'mkdir -p -- "$(dirname -- "$_bsc_rec")"' \
        ': > "$_bsc_rec"' \
        "_fwr report ${args} --format json > \"\$_bsc_before\"" \
        "if _fcr --permanent --info-policy=${_BSC_POLICY}; then" \
        "    # ${_BSC_POLICY} exists: each rule now and in the saved settings, no reload." \
        '    _fwr gate use || exit 1'
    for ((i = 1; i <= n; i++)); do
        qr=$(_q "${rules[i - 1]}")
        printf '    _fcq %s --query-rich-rule=%s || { _bsc_t%d=1; echo t%d >> "$_bsc_rec"; _fc %s --add-rich-rule=%s; }\n' "$p" "$qr" "$i" "$i" "$p" "$qr"
        printf '    _fcq --permanent %s --query-rich-rule=%s || { _bsc_p%d=1; echo p%d >> "$_bsc_rec"; _fc --permanent %s --add-rich-rule=%s; }\n' "$p" "$qr" "$i" "$i" "$p" "$qr"
    done
    printf '%s\n' 'else' \
        "    # No answer about ${_BSC_POLICY}: nothing is changed." \
        '    [ "$_fc_hung" = 0 ] || exit 1' \
        "    # The first time: the policy is made in the saved settings, then the one reload." \
        '    _fwr gate create || exit 1' \
        "    _fc --permanent --new-policy=${_BSC_POLICY} || exit 1" \
        '    _bsc_new=1' \
        "    _fc --permanent ${p} --set-description=$(_q "Ports blocked by Bazzite Security Check (undo with --undo)")" \
        "    _fc --permanent ${p} --set-target=CONTINUE" \
        "    _fc --permanent ${p} --set-priority=-32768" \
        "    _fc --permanent ${p} --add-ingress-zone=ANY" \
        "    _fc --permanent ${p} --add-egress-zone=HOST"
    for ((i = 1; i <= n; i++)); do
        printf '    _bsc_p%d=1; echo p%d >> "$_bsc_rec"; _fc --permanent %s --add-rich-rule=%s\n' "$i" "$i" "$p" "$(_q "${rules[i - 1]}")"
    done
    printf '%s\n' '    _fwr bindings save "$_bsc_bind" || exit 1' \
        '    _bsc_rl=1' \
        "    # From here on the rules may be in the running firewall, however the" \
        "    # reload ends (stopped by its time limit, it may still finish): on" \
        "    # record first, for the rollback and --undo." \
        "   $(for ((i = 1; i <= n; i++)); do printf ' _bsc_t%d=1' "$i"; done) _bsc_rh=1" \
        "    printf 't%d\\n'$(for ((i = 1; i <= n; i++)); do printf ' %d' "$i"; done) >> \"\$_bsc_rec\"" \
        '    _fc --reload || { [ "$_fc_hung" = 1 ] || _bsc_rh=2; exit 1; }' \
        '    _bsc_rh=0' \
        "    _fwr bindings restore \"\$_bsc_bind\" || { echo $(_q "After the reload, some connections or addresses did not get their firewall zone back (see above). Trying once more.") >&2; exit 1; }" \
        '    _bsc_rb=1' \
        'fi' \
        "_fwr verify ${args} --closed $(_q "$b_ports") --before \"\$_bsc_before\" --policy ${_BSC_POLICY}$([[ -n "$b_dnat" ]] && printf ' --known-dnat %s' "$(_q "$b_dnat")") || { echo $(_q "The check after the change failed (see above).") >&2; exit 1; }" \
        '_bsc_done=1'
}

# _bsc_undo_script REC RULE... — the undo of a _bsc_block_script with this
# record and these rules (plan 2.5): each rule the block added itself (as
# REC says; one that was there already stays) taken out, newest first, now
# and from the saved settings; then the policy is deleted from the saved
# settings once it holds nothing. firewall-cmd only (it does not need lib/,
# so it still works after the tool moves), and no reload: the empty policy
# left in the running firewall does nothing and goes away at the next
# reload. The zone bindings a block that failed could not put back
# (REC.bindings) are only named: by now they may be set otherwise on
# purpose, and a restart ends them. Each rule taken out is asked about afterwards, now and in the
# saved settings: one still there (or that cannot be told) is named, and
# the undo exits 1, as it does when it cannot be told whether the policy is
# empty. A policy that holds something else stays (that is not the block's).
# Without the record it changes nothing and exits 1.
_bsc_undo_script() {
    local u_rec="$1" i n p="--policy=${_BSC_POLICY}" qr l
    shift
    local -a rules=()
    _bsc_rec_ok "$u_rec" || return 1
    mapfile -t rules < <(_bsc_rules_order "$@" || echo '-')
    [[ ${#rules[@]} -gt 0 && "${rules[-1]}" != - ]] || return 1
    n=${#rules[@]}
    _fc_defs
    printf '%s\n' "_fcr --state || { echo $(_q "The firewall is not running: ${_BSC_POLICY} was not changed.") >&2; exit 1; }" \
        "_bsc_rec=$(_q "$u_rec")" \
        "[ -f \"\$_bsc_rec\" ] || { echo $(_q "The record of what the block added (${u_rec}) is missing: nothing was changed. ${_BSC_BY_HAND}") >&2; exit 1; }" \
        '# _bsc_added tN|pN — the block added rule N itself (now, or in the saved settings).' \
        '_bsc_added() { grep -qxF -- "$1" "$_bsc_rec"; }'
    for ((i = n; i >= 1; i--)); do
        qr=$(_q "${rules[i - 1]}")
        printf 'if _bsc_added t%d; then _fc %s --remove-rich-rule=%s || true; fi\n' "$i" "$p" "$qr"
        printf 'if _bsc_added p%d; then _fc --permanent %s --remove-rich-rule=%s || true; fi\n' "$i" "$p" "$qr"
    done
    printf '%s\n' '_bsc_left=0' \
        "# _bsc_gone WHERE RULE [--permanent] — RULE is out of ${_BSC_POLICY} (or the" \
        '# policy is not there at all); otherwise it is named and _bsc_left set.' \
        '_bsc_gone() {' \
        '    _bsc_w=$1 _bsc_r=$2' \
        '    shift 2' \
        "    if _fcr \"\$@\" ${p} --query-rich-rule=\"\$_bsc_r\"; then _bsc_s=0; else _bsc_s=\$?; fi" \
        '    [ "$_bsc_s" = 1 ] && return 0' \
        '    # No policy at all (an answer, not a stopped call): the rule is out too.' \
        "    if [ \"\$_bsc_s\" != 0 ] && ! _fcr \"\$@\" --info-policy=${_BSC_POLICY} && [ \"\$_fc_hung\" = 0 ]; then return 0; fi" \
        '    _bsc_left=1' \
        '    if [ "$_bsc_s" = 0 ]; then echo "Still in $_bsc_w: $_bsc_r" >&2' \
        '    else echo "Could not tell whether this is out of $_bsc_w: $_bsc_r" >&2; fi' \
        '}'
    for ((i = n; i >= 1; i--)); do
        qr=$(_q "${rules[i - 1]}")
        printf 'if _bsc_added t%d; then _bsc_gone %s %s; fi\n' "$i" "$(_q "the running firewall")" "$qr"
        printf 'if _bsc_added p%d; then _bsc_gone %s %s --permanent; fi\n' "$i" "$(_q "the saved settings")" "$qr"
    done
    # Empty: every list of it answers, with nothing (its forwards, source
    # ports and all), it does not masquerade and is not turned off (added in
    # firewalld 2.4: an older firewall-cmd says 2, no such option). These are
    # all of BSC_EMPTY in lib/fwreach.py that a policy has: ICMP inversion and
    # bound sources are a zone's, and firewall-cmd takes neither for a policy.
    printf '%s\n' '_bsc_e=1' \
        '# _bsc_empty LIST — status 0 when that list of the saved policy is empty or not; _bsc_e=0 when not, 2 when it did not answer.' \
        '_bsc_empty() {' \
        "    if _bsc_l=\$(_fc --permanent ${p} \"--list-\$1\"); then [ -z \"\$_bsc_l\" ] || [ \"\$_bsc_e\" = 2 ] || _bsc_e=0; else _bsc_e=2; fi" \
        '}' \
        "if _fcr --permanent --info-policy=${_BSC_POLICY}; then"
    for l in rich-rules ports source-ports services protocols icmp-blocks forward-ports; do
        printf '    _bsc_empty %s\n' "$l"
    done
    printf '%s\n' "    if _fcr --permanent ${p} --query-masquerade; then [ \"\$_bsc_e\" = 2 ] || _bsc_e=0; elif [ \"\$_fc_s\" != 1 ]; then _bsc_e=2; fi" \
        "    if _fcr --permanent ${p} --query-disable; then [ \"\$_bsc_e\" = 2 ] || _bsc_e=0; elif [ \"\$_fc_s\" != 1 ] && [ \"\$_fc_s\" != 2 ]; then _bsc_e=2; fi" \
        '    if [ "$_bsc_e" = 1 ]; then' \
        "        _fc --permanent --delete-policy=${_BSC_POLICY} || { _bsc_left=1; echo $(_q "The empty ${_BSC_POLICY} policy could not be deleted from the saved settings.") >&2; }" \
        '    fi' \
        '# No such policy (INVALID_POLICY): nothing to delete.' \
        'elif [ "$_fc_s" != 140 ]; then _bsc_e=2; fi' \
        "[ \"\$_bsc_e\" != 2 ] || { _bsc_left=1; echo $(_q "Could not tell whether the ${_BSC_POLICY} policy is empty: it was not deleted from the saved settings.") >&2; }" \
        "[ ! -f \"\${_bsc_rec}.bindings\" ] || echo $(_q "When this block failed, not every connection and address got its firewall zone back, and the undo does not change that. They were set for that session only: if the PC was restarted since, there is nothing to do. The zones as they were: sudo cat ${u_rec}.bindings") >&2" \
        "[ \"\$_bsc_left\" = 0 ] || { echo $(_q "The undo did not finish: what is named above is still in ${_BSC_POLICY} (or could not be checked). ${_BSC_BY_HAND}") >&2; exit 1; }"
}

# fix_close_ports "PORT/PROTO|WHAT|KEY|IDS"... — block ports for other devices
# with this tool's firewall policy bsc-block (plan section 2): one reject
# rule per port, now and in the saved settings, with a copy before it of
# the accept of each single device that keeps access (the settings let it
# in to that port); the port's row says who keeps and who loses it. WHAT
# names the program, KEY is what the port is Expected as (the port and its
# program), IDS the sockets the check saw (for the record: every port is
# checked again here, as the firewall is now). The person ticks the ports
# that are Expected to stay open (those of a feature in use start ticked, as
# do ports marked Expected before); every other port is blocked. The script
# checks again that it may go ahead, and afterwards that each port is closed
# and nothing else changed; otherwise it takes back what it added
# (_bsc_block_script). The firewall is reloaded only the first time, when the
# policy is made.
# Lines of 1.6 ("ZONE|PORT/PROTO|WHAT|HOW|KEY|ADDRESSES") are still taken:
# ZONE and HOW are ignored. Lines of the unused ports finding
# ("ZONE|ENTRY|nothing listening now|port") remove that entry from its zone
# instead (_fix_stale_entries).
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
        _fix_stale_entries "${stale[@]}"
        return
    fi
    # The firewall as it is now, not as the check saw it (asked again by
    # the next check too); a row per port.
    local id proto port proc pid rule risk warn t row
    local -a items=() todo=() idl=()
    local -A ids_of=() keep_of=() who_of=() ctr_of=()
    _fwr_reset
    _fwr_load "${order[@]}"
    if _fwr_refuse_unverifiable "blocking ports"; then _fwr_reset; return 1; fi
    # Every socket on each port (loopback ones and "x" for no socket too).
    for id in "${!_FWR_LST[@]}"; do
        IFS=$'\x1f' read -r proto _ port proc pid _ <<< "$(_fwr_sock "$id")"
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        e="$((10#$port))/${proto}"
        ids_of["$e"]+="${ids_of[$e]:+ }${id}"
        _ctr_forwarder "$proc" && ctr_of["$e"]="${proc} ${pid}"
    done
    # The devices that keep access to each port (K records, checked again
    # before the script is written), and those the settings name that lose
    # it: said in the port's row.
    for e in "${order[@]}"; do
        read -ra idl <<< "${ids_of[$e]:-}"
        for id in "${idl[@]}"; do
            while IFS= read -r rule; do
                [[ -n "$rule" && $'\n'"${keep_of[$e]:-}" != *$'\n'"${rule}"$'\n'* ]] && keep_of["$e"]+="${rule}"$'\n'
            done <<< "${_FWR_K[$id]:-}"
        done
        who_of["$e"]=$(_fwr_who_all "${idl[@]}")
        read -r proc pid <<< "${ctr_of[$e]:-}" || true
        IFS='|' read -r risk warn <<< "$(_port_close_risk "$e" "$proc" "$pid")"
        row="${what_of[$e]}${who_of[$e]:+ · ${who_of[$e]}}$(t=$(_port_typical "$e"); [[ -n $t ]] && printf ' · %s' "$t")"
        items+=("$e" "${key_of[$e]}" "$(ui_item "$e" "$row" "$risk" "$warn")" "$([[ $risk == high ]] && echo on || echo off)")
    done
    rc=1
    # Everything ticked: nothing to block (the ticks are saved).
    if UI_CHOOSE_TITLE="Which ports should other devices still reach?" UI_CHOOSE_OK="Block the others" \
        expected_pick todo "Choose the ports other devices on your network should still reach.
Other devices can no longer connect to a blocked port; programs on this PC
still can.
$(_expected_pick_text "is blocked in the firewall")" "${items[@]}" && [[ ${#todo[@]} -gt 0 ]]; then
        _fcp_block todo ids_of keep_of who_of
        rc=$?
    fi
    _fwr_reset
    return "$rc"
}

# _fcp_block TODO IDS_OF KEEP_OF WHO_OF — block the ports in the array
# TODO for fix_close_ports, by what the helper says now (the _FWR_ caches):
# IDS_OF maps each port to its sockets, KEEP_OF to the accept copies of the
# devices that keep access (one a line), WHO_OF to who keeps and who loses
# it, in words.
_fcp_block() {
    local -n _fb_todo="$1" _fb_ids="$2" _fb_keep="$3" _fb_who="$4"
    local e id proto port lo v rule mode="" gate_out why line
    local -a rules=() blockp=() closed=() lmanual=() already=() single=()
    # Each port to block, decided by what the helper says now: open and sure
    # of every way in is blocked; closed (or only single devices) is said;
    # anything else is left to manual steps, with the reason.
    local nopen nlim nunsure nfwd nnote nout nsent
    for e in "${_fb_todo[@]}"; do
        nopen=0; nlim=0; nunsure=0; nfwd=0; nnote=""; nout=""; nsent=""
        for id in ${_fb_ids[$e]:-}; do
            v=$(_fwr_verdict "$id")
            [[ -n "$(_fwr_dnat "$id")" ]] && nfwd=1
            [[ -n "$nsent" ]] || nsent=$(_fwr_sent "$id")
            case "$v" in
                closed) ;;
                limited) nlim=1 ;;
                open)
                    # Open only through a forwarded port, or a way the
                    # helper is not sure of: not blocked by the fix.
                    if _fwr_blockable "$id"; then nopen=1; else nunsure=1; fi ;;
                *) nunsure=1
                   [[ -n "$nout" ]] || nout=$(_fwr_outside "$id") ;;
            esac
            # It is not clear which devices should keep access.
            for line in "${_FWR_NOTES[@]}"; do
                [[ -z "$nnote" && "$line" == "listener ${id}: "* ]] && nnote="${line#"listener ${id}: "}"
            done
        done
        if [[ "$_FWR_ENGINE" != nft ]]; then
            lmanual+=("${e} (the firewall rules could not be read${_FWR_WHY:+: ${_FWR_WHY}})")
        elif [[ -n "$nout" ]]; then
            lmanual+=("${e} (it may be reachable: ${nout})")
        elif [[ -n "$nsent" ]]; then
            lmanual+=("${e} (it may be reachable: ${nsent}; publish it on 127.0.0.1 only, or remove that port forward)")
        elif (( nunsure && nfwd && ! nopen )); then
            lmanual+=("${e} (reached through a forwarded port: remove the forward-port by hand)")
        elif (( nunsure )); then
            lmanual+=("${e} (the check cannot tell for sure how other devices reach it)")
        elif (( nopen )) && [[ -n "$nnote" ]]; then
            lmanual+=("${e} (${nnote})")
        elif (( nopen )) && [[ "$_FWR_FWD" != running ]]; then
            lmanual+=("${e} (firewalld $([[ "$_FWR_FWD" == stopped ]] && echo "is not running" || echo "could not be read"), and the block needs it)")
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
            lmanual+=("${e} (a device you allowed could not be kept connected)")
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
    local script="" undo="" lnote="" spec="" it bsc_rec=""
    local -a specs=()
    # The sockets the script checks: every one listening (nothing else may
    # change), and the ports blocked that nothing listens on. Split on
    # commas only ("1:tcp:*:3000" is never a file name pattern).
    IFS=, read -ra specs <<< "$_FWR_SPEC"
    for it in "${specs[@]}"; do
        id="${it%%:*}"
        IFS=$'\x1f' read -r proto _ port _ _ lo <<< "$(_fwr_sock "$id")"
        [[ "$lo" != x || " ${ok_ports[*]} " == *" $((10#$port))/${proto} "* ]] && spec+="${spec:+,}${it}"
    done
    if [[ ${#ok_ports[@]} -gt 0 ]]; then
        # A record of its own for each apply (a retry in the same run must
        # not overwrite the record an earlier step's undo reads).
        : "${_BSC_APPLY_N:=0}"
        _BSC_APPLY_N=$((_BSC_APPLY_N + 1))
        while [[ -e "$(_bk_path "/bsc-block.${_BSC_APPLY_N}.added")" ]]; do _BSC_APPLY_N=$((_BSC_APPLY_N + 1)); done
        bsc_rec=$(_bk_path "/bsc-block.${_BSC_APPLY_N}.added")
        if ! script=$(_bsc_block_script "$bsc_rec" "$spec" "$_FWR_LAN" "$(_join ',' "${ok_ports[@]}")" "$(_join ',' "${dnat_all[@]}")" "${rules[@]}") \
           || ! undo=$(_bsc_undo_script "$bsc_rec" "${rules[@]}"); then
            for e in "${ok_ports[@]}"; do lmanual+=("${e} (the block could not be written safely)"); done
            ok_ports=(); script=""; undo=""
        fi
    fi
    for e in "${ok_ports[@]}"; do closed+=("${e}${_fb_who[$e]:+ (${_fb_who[$e]})}"); done
    # What the fix did not change, and why: said after it, and kept with
    # the problem (the report says it too). Written first by the root
    # script, so it is there even when a later step fails.
    [[ ${#lmanual[@]} -gt 0 ]] && lnote="Not blocked, left to manual steps: $(_join '; ' "${lmanual[@]}"). The fix cannot block these safely, for the reasons given. To block one by hand, see the problem's steps."
    [[ ${#already[@]} -gt 0 ]] && lnote+="${lnote:+ }Already closed: $(_join ', ' "${already[@]}")."
    [[ ${#single[@]} -gt 0 ]] && lnote+="${lnote:+ }Already open only to single devices you allowed or this PC's own containers: $(_join ', ' "${single[@]}")."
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
    # Who keeps access, and who loses it though the settings name it.
    local nkept="" nlost="" who
    local -a idl=()
    for e in "${ok_ports[@]}"; do
        read -ra idl <<< "${_fb_ids[$e]:-}"
        who=$(_fwr_who keep "${idl[@]}"); [[ -z "$who" ]] || nkept+="${nkept:+; }${e}: ${who}"
        who=$(_fwr_who lose "${idl[@]}"); [[ -z "$who" ]] || nlost+="${nlost:+; }${e}: ${who}"
    done
    [[ -z "$nkept" ]] \
        || CHANGE_WARN+=("devices keep access|${nkept}. Your firewall settings allow these devices to use the port, so the block makes an exception for them. It is checked before firewalld's other rules.")
    [[ -z "$nlost" ]] \
        || CHANGE_WARN+=("devices you named lose access|${nlost}. Your firewall settings mention these devices, but have no rule that lets just them use this port. To keep one connected, first add that rule in the Firewall app: a rich rule for its address and this port.")
    [[ "$mode" == create ]] \
        && CHANGE_WARN+=("firewall reload|The first time you block a port, the firewall reloads once to add this tool's own list of blocked ports (policy bsc-block). Firewall zones set for this session only are put back afterwards.")
    CHANGE_AFTER="blocked: $(_join ', ' "${closed[@]}")"
    # What blocking these ports (not the Expected ones) stops.
    CHANGE_AFFECT=$(_ports_affects "!" "Other devices can no longer reach it once its port is closed (a connection open now stays until it closes). Programs on this PC still can." "${ok_ports[@]}")
    CHANGE_AFFECT_SET=1
    apply_change "$script" "$undo" \
        "To open a port again, undo this with --undo. ${_BSC_BY_HAND}"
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

# _ssh_ports — the ports other devices log in to over SSH ("22/tcp
# 10117/tcp"): those sshd listens on now, or its socket unit; else those it
# is configured for (sshd -T; 22 when it cannot tell). Needs _fwr_load.
# A port sshd-session listens on is a forward of one login, not the server,
# and a program that only calls itself sshd is not it either (_daemon_is):
# the firewall fix would open its port as "SSH logins".
_ssh_ports() {
    local lid proto port proc pid lo p out=""
    for lid in "${!_FWR_LST[@]}"; do
        IFS=$'\x1f' read -r proto _ port proc pid lo <<< "$(_fwr_sock "$lid")"
        [[ "$proto" == tcp && "$proc" == sshd && -z "$lo" && "$port" =~ ^[0-9]+$ ]] && _daemon_is sshd "$pid" && out+="${port}"$'\n'
    done
    if [[ -z "$out" ]] && _unit_active sshd.socket; then
        out=$(systemctl show -P Listen sshd.socket 2>/dev/null | sed -nE 's/^(.*:)?([0-9]+) \(Stream\)$/\2/p' || true)
    fi
    [[ -n "$out" ]] || out=$(sshd -T 2>/dev/null | awk '$1 == "port" && $2 ~ /^[0-9]+$/ { print $2 }' || true)
    out=$(sort -nu <<< "$out" | sed '/^$/d')
    for p in ${out:-22}; do printf '%s/tcp\n' "$p"; done | paste -sd' ' -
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
fix_disable_units() { _units_off_change "systemctl" "$@"; }

# _units_off_change SYSTEMCTL UNIT... — stop and disable UNITs, with
# SYSTEMCTL ("systemctl", or that of an account's own services). How each
# one was is written down by the fix itself, right before it changes
# anything, and the undo puts back exactly that: a service that ran but did
# not start with the PC runs again and still does not. Only what is on is
# turned off, so a masked or static unit stays what it is. The undo of a fix
# that stopped half way does the same (nothing, when it did not get as far
# as writing it down).
_units_off_change() {
    local ctl="$1" q="" u rec n=1
    shift
    for u in "$@"; do q+=" $(_q "$u")"; done
    # A record of its own for each time it is applied: a second try must not
    # overwrite what the first one's undo reads.
    while rec=$(_bk_path "/units.${n}.was"); [[ -e "$rec" ]]; do n=$((n + 1)); done
    rec=$(_q "$rec")
    apply_change "# How each service is now, for undo: starts by itself or not, runs or not.
mkdir -p $(_q "$(_bk_path "")")
for u in${q}; do
  starts=\$(${ctl} is-enabled \"\$u\" 2>/dev/null) || :
  runs=\$(${ctl} is-active \"\$u\" 2>/dev/null) || :
  [ -n \"\$starts\" ] && [ -n \"\$runs\" ] || { echo \"The state of \$u could not be read; nothing was changed.\" >&2; exit 1; }
  echo \"\$u \$starts \$runs\"
done > ${rec}.tmp
mv -f -- ${rec}.tmp ${rec}
while read -r u starts runs; do
  case \"\$starts\" in
    enabled) ${ctl} disable \"\$u\" ;;
    enabled-runtime) ${ctl} disable --runtime \"\$u\" ;;
  esac
done < ${rec}
${ctl} stop${q}" \
        "if [ -e ${rec} ]; then
while read -r u starts runs; do
  case \"\$starts\" in
    enabled) ${ctl} enable \"\$u\" || _undo_fail=1 ;;
    enabled-runtime) ${ctl} enable --runtime \"\$u\" || _undo_fail=1 ;;
  esac
done < ${rec}
while read -r u starts runs; do
  case \"\$runs\" in
    active|activating|reloading|refreshing)
      # One that is masked but still ran: unmasked only while it is started.
      r=; [ \"\$starts\" != masked-runtime ] || r=--runtime
      case \"\$starts\" in masked*) ${ctl} unmask \$r \"\$u\" || _undo_fail=1 ;; esac
      ${ctl} start \"\$u\" || _undo_fail=1
      case \"\$starts\" in masked*) ${ctl} mask \$r \"\$u\" || _undo_fail=1 ;; esac ;;
  esac
done < ${rec}
fi" \
        "Undo puts back what was on before: whether it starts by itself, and whether it runs."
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
