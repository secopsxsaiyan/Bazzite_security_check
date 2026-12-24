# shellcheck shell=bash
# How the PC is used (detected, remembered, asked) and the setup wizard.

USE_GAMING=1; USE_STREAMING=0; USE_DEV=0; USE_SSH=0; USE_SHARING=0; USE_MEDIA=0; USE_PORTABLE=0
DEEP=0
FIX_MODE="confirm"           # confirm | report
REPORT_DIR=""
_SET_USE=0; _SET_DEEP=0; _SET_FIX=0; _SET_REPORT_DIR=0
declare -gA DETECTED=()      # why a use case was pre-selected
MEDIA_UNASKED=0              # saved answers from before the media use: it stays off until chosen

# ====================== DETECTION ======================
_sunshine_enabled() {
    local u="$1" unit
    for unit in app-dev.lizardbyte.app.Sunshine.service homebrew.sunshine.service sunshine.service; do
        [[ "$(_user_unit_state "$u" "$unit")" == "enabled" ]] && return 0
        _user_unit_active "$u" "$unit" && return 0
    done
    return 1
}

_flatpak_installed() {
    local rc=0
    flatpak info "$1" >/dev/null 2>&1 && return 0
    [[ -n "$DESKTOP_USER" ]] || return 1
    _user_flatpak 20 "$DESKTOP_USER" info --user "$1" >/dev/null 2>&1 || rc=$?
    # No answer is not "not installed": a check that asked says so.
    if _timed_out "$rc" && [[ -n "$CURRENT_CHECK" ]]; then mark_partial "which Flatpak apps ${DESKTOP_USER} has (no answer in time)"; fi
    return "$rc"
}

# _ctr_images — the image of every running container (a stopped one
# serves nothing, so it neither turns the media use on nor opens ports): root's
# Docker (when it runs) and Podman, and the desktop user's Podman. Each
# Podman is asked only when it has been used (its storage exists, or its
# socket or service is on): asking creates that storage. The names come
# from the user's own store and end up in root's dialogs and reports: only
# A-Z a-z 0-9 . _ / : @ - are kept (anything else becomes "_"), and at
# most 120 characters. Each line is "IMAGE<TAB>ID<TAB>PORTS<TAB>NET<TAB>LO",
# the container's ID (12 to 64 hex digits) left out when the engine did not
# give one; PORTS, NET and LO only with an ID, when the engine listed the
# ports. PORTS: the host ports it publishes to other devices, as
# "9000/tcp 7359/udp" ("-" for none), whatever port they lead to inside
# it; a port published only on a loopback address (127.0.0.0/8, ::1:
# "-p 127.0.0.1:8096:8096") is not one of them, but is in LO ("-" for
# none). NET is "host" when the container uses the host's network (its
# ports are then the host's own, and none is listed as published),
# "other" when it uses another container's network (its ports are that
# one's, not known here) unless that one uses the host's (then "host"),
# else "-": asked with one "inspect" of all of an engine's containers. A
# container is running when its State is not one of created, exited,
# dead, paused, stopping, removing and the like (those are "stopped"):
# "ps" lists a paused one too, and it is left out. With -a, every
# container (stopped ones too), each engine asked once ("ps" only, NET is
# "-"): each line starts with "running" or "stopped" and a tab.
_ctr_images() {
    local f='{{.State}} {{.Image}} {{.ID}} @@{{.Ports}}' st=0 all=""
    if [[ "${1:-}" == -a ]]; then all=-a; st=1; fi
    {
        _have docker && _unit_active docker.service && _ctr_ps "$f" "$all" timeout 10 docker
        if _have podman; then
            if [[ -d /var/lib/containers/storage ]] || _unit_active podman.socket || _unit_active podman.service; then
                _ctr_ps "$f" "$all" timeout 10 podman
            fi
            [[ -n "$DESKTOP_USER" ]] && _user_podman_used && _ctr_ps "$f" "$all" _user_out 10 "$DESKTOP_USER" podman
        fi
    } | LC_ALL=C awk -v st="$st" '{
            # The network mode first (from _ctr_ps), then the state.
            net = $1; if (net != "host" && net != "other") net = "-"
            sub(/^[ \t]*[^ \t]+[ \t]*/, "")
            # The state: without -a, a container that is not running is left out.
            state = ($1 ~ /^(created|exited|dead|configured|stopped|initialized|paused|stopping|removing)$/) ? "stopped" : "running"
            sub(/^[ \t]*[^ \t]+[ \t]*/, "")
            if (st == 0 && state == "stopped") next
            # The published ports ("0.0.0.0:9000->8096/tcp, [::]:9000->8096/tcp,
            # 127.0.0.1:8920->8920/tcp") come after " @@": their host side,
            # as PORT/PROTO; one on a loopback address only apart.
            ports = ""; lo = ""; has = 0; k = index($0, " @@")
            if (k > 0) {
                has = 1; raw = substr($0, k + 3); $0 = substr($0, 1, k - 1)
                n = split(raw, it, ",")
                for (j = 1; j <= n; j++) {
                    e = it[j]; gsub(/[ \t]/, "", e)
                    if (e !~ /->/) continue
                    h = e; sub(/->.*/, "", h)
                    a = ""; if (h ~ /:/) { a = h; sub(/:[^:]*$/, "", a); gsub(/\[|\]/, "", a) }
                    sub(/.*:/, "", h)
                    pr = e; sub(/.*\//, "", pr)
                    if (h !~ /^[0-9]+(-[0-9]+)?$/ || pr !~ /^(tcp|udp|sctp)$/) continue
                    if (a ~ /^127\./ || a == "::1" || a ~ /^::ffff:127\./) {
                        if (index(" " lo " ", " " h "/" pr " ") == 0) lo = lo (lo == "" ? "" : " ") h "/" pr
                    } else if (index(" " ports " ", " " h "/" pr " ") == 0) ports = ports (ports == "" ? "" : " ") h "/" pr
                }
                # Published on another address too: other devices reach it.
                m = split(lo, lp, " "); lo = ""
                for (j = 1; j <= m; j++) if (index(" " ports " ", " " lp[j] " ") == 0) lo = lo (lo == "" ? "" : " ") lp[j]
            }
            # The trailing hex ID is split off before the name is cleaned
            # (cleaning would not change it, but the name must not take it
            # with it), and an image name has no spaces: the last field
            # is the ID, everything before it the image.
            id = ""
            if (NF > 1 && $NF ~ /^[0-9a-f]+$/ && length($NF) >= 12 && length($NF) <= 64) { id = $NF; sub(/[ \t]+[^ \t]+[ \t]*$/, "") }
            gsub(/[^A-Za-z0-9._\/:@-]/, "_")
            print (st == 1 ? state "\t" : "") substr($0, 1, 120) (id == "" ? "" : "\t" id (has ? "\t" (ports == "" ? "-" : ports) "\t" net "\t" (lo == "" ? "-" : lo) : ""))
        }' | LC_ALL=C sort -u || true
}

# _ctr_ps FORMAT ALL ENGINE... — one engine's "ps" lines (FORMAT; every
# container with ALL "-a"), each with the container's network mode in
# front: "host" when it uses the host's network, "other" when it uses
# another container's ("container:ID"; "host" when that one, listed too,
# uses the host's), else "-". Without -a the modes come from one "inspect"
# of all the containers listed (none per container); with -a they are not
# asked ("-"). ENGINE is the command that runs the engine (with a time
# limit, and as the desktop user for theirs).
_ctr_ps() {
    local f="$1" out line id mode tgt
    local -a psall=() ids=()
    local -A net=()
    [[ "$2" == -a ]] && psall=(-a)
    shift 2
    out=$("$@" ps "${psall[@]}" --format "$f" 2>/dev/null) || true
    [[ -n "$out" ]] || return 0
    if [[ ${#psall[@]} -eq 0 ]]; then
        while IFS= read -r line; do
            line="${line%% @@*}"; id="${line##* }"
            [[ "$id" =~ ^[0-9a-f]{12,64}$ ]] && ids+=("$id")
        done <<< "$out"
        if [[ ${#ids[@]} -gt 0 ]]; then
            while read -r id mode _; do
                [[ "$id" =~ ^[0-9a-f]{12,64}$ ]] && net["${id:0:12}"]="$mode"
            done < <("$@" inspect --format '{{.Id}} {{.HostConfig.NetworkMode}}' "${ids[@]}" 2>/dev/null || true)
        fi
    fi
    while IFS= read -r line; do
        id="${line%% @@*}"; id="${id##* }"
        mode="-"
        if [[ "$id" =~ ^[0-9a-f]{12,64}$ ]]; then
            mode="${net[${id:0:12}]:--}"
            # Another container's network: that one's mode, one level.
            if [[ "$mode" == container:* ]]; then
                tgt="${mode#container:}"
                if [[ "$tgt" =~ ^[0-9a-f]{12,64}$ && "${net[${tgt:0:12}]:-}" == host ]]; then mode=host; else mode=other; fi
            fi
            [[ "$mode" == host || "$mode" == other ]] || mode="-"
        fi
        printf '%s %s\n' "$mode" "$line"
    done <<< "$out"
}

# _img_media_key IMAGE — "KEY<TAB>Name" of the media server IMAGE is made
# from (see _img_named); status 1 for any other image.
_img_media_key() {
    if   _img_named "$1" jellyfin;        then printf 'jellyfin\tJellyfin\n'
    elif _img_named "$1" pms-docker plex; then printf 'plex\tPlex\n'
    elif _img_named "$1" embyserver emby; then printf 'emby\tEmby\n'
    elif _img_named "$1" navidrome;       then printf 'navidrome\tNavidrome\n'
    elif _img_named "$1" minidlna;        then printf 'minidlna\tMiniDLNA\n'
    else return 1
    fi
}

# _ctr_stopped_media — the media servers that are in a container that is
# not running now (stopped, or not started yet: a Quadlet or restart-policy
# container) and not found running here in another way (_media_servers),
# one per line as "KEY<TAB>IMAGE<TAB>PORTS" (the host ports it publishes
# when the engine lists them, as in _ctr_images; else empty). Such a
# container serves nothing now, so
# its ports are not opened by themselves; the firewall zone fix lists them
# unticked, so they can be kept reachable by hand. One that publishes its
# ports on a loopback address only is left out: no other device would
# reach it when it runs.
_ctr_stopped_media() {
    local state img cid rest key name
    local -A seen=()
    while IFS=$'\t' read -r key rest; do [[ -n "$key" ]] && seen["$key"]=1; done < <(_media_servers)
    # One "ps -a" per engine; its state column says which are not running.
    local clo
    while IFS=$'\t' read -r state img cid rest _ clo; do
        [[ "$state" == stopped && "$cid" =~ ^[0-9a-f]{12,64}$ ]] || continue
        # Published only on a loopback address: no other device reaches
        # it when it runs, so there is nothing to keep reachable.
        [[ "$rest" == - && -n "$clo" && "$clo" != - ]] && continue
        IFS=$'\t' read -r key name < <(_img_media_key "$img") || continue
        [[ -n "$key" && -z "${seen[$key]:-}" ]] || continue
        seen["$key"]=1
        [[ "$rest" =~ ^[0-9a-z/\ -]+$ && "$rest" != - ]] || rest=""
        printf '%s\t%s\t%s\n' "$key" "$img" "$rest"
    done < <(_ctr_images -a)
}

# _user_podman_used — the desktop user has used Podman: their container
# storage exists or their Podman socket is there.
_user_podman_used() {
    local uid="${DESKTOP_UID:-}"
    [[ -n "$uid" ]] || uid=$(id -u "$DESKTOP_USER" 2>/dev/null) || uid=""
    [[ -n "${DESKTOP_HOME:-}" && -d "${DESKTOP_HOME}/.local/share/containers/storage" ]] && return 0
    [[ -n "$uid" && -S "/run/user/${uid}/podman/podman.sock" ]]
}

# _img_named IMAGE NAME... — the image's own name (without registry, owner,
# tag or digest) is one of NAME: "lscr.io/linuxserver/jellyfin:latest" is
# jellyfin, "ghcr.io/x/jellyfin-web" is not.
_img_named() {
    local i="${1,,}" n
    shift
    i="${i%%@*}"
    [[ "${i##*/}" == *:* ]] && i="${i%:*}"
    i="${i##*/}"
    for n in "$@"; do [[ "$i" == "$n" ]] && return 0; done
    return 1
}

# _media_servers — the media servers set up on this PC, one per line:
# "KEY<TAB>why<TAB>HOW" (KEY jellyfin, plex, emby, navidrome or minidlna;
# HOW how it was found, space-separated: "unit:NAME.service" for a system
# service, "uunit:NAME.service" for one of the desktop user's,
# "flatpak:APP", "ctr" for a running container made from the server's
# image, with "cid:ID" for each such container's ID and "cport:ID:PORTS"
# for the host ports it publishes to other devices, when known; then
# "clo:ID:PORTS" for those it publishes on a loopback address only, and
# "cnet:ID:host" when it uses the host's network, "cnet:ID:other" when it
# uses another container's, so its ports are not known). A container counts
# only with its ID: without one nothing could be matched to it, so it is
# not found (and none of its ports is opened). Looked up once per run: a
# service (running or set to start), a Flatpak, or a running container.
# "why" is the first way it was found.
_MEDIA_FOUND=""; _MEDIA_LOOKED=0
_media_servers() {
    if [[ "$_MEDIA_LOOKED" -eq 0 ]]; then
        local -A why=() how=()
        local -a order=()
        local out="" e key unit name app img cid cports w h
        for e in jellyfin:jellyfin:Jellyfin plex:plexmediaserver:Plex emby:emby-server:Emby \
                 navidrome:navidrome:Navidrome minidlna:minidlna:MiniDLNA; do
            IFS=: read -r key unit name <<< "$e"
            w=""; h=""
            if _unit_active "${unit}.service" || [[ "$(_unit_state "${unit}.service")" == enabled ]]; then
                w="${name} is set up as a service (${unit}.service)"; h="unit:${unit}.service"
            fi
            if [[ -n "$DESKTOP_USER" ]] && { _user_unit_active "$DESKTOP_USER" "${unit}.service" \
                     || [[ "$(_user_unit_state "$DESKTOP_USER" "${unit}.service")" == enabled ]]; }; then
                [[ -n "$w" ]] || w="${name} is set up as a service of ${DESKTOP_USER}"
                h+="${h:+ }uunit:${unit}.service"
            fi
            [[ -n "$w" ]] || continue
            order+=("$key"); why["$key"]="$w"; how["$key"]="$h"
        done
        for e in jellyfin:org.jellyfin.JellyfinServer:Jellyfin emby:media.emby.EmbyServer:Emby; do
            IFS=: read -r key app name <<< "$e"
            _flatpak_installed "$app" || continue
            [[ -n "${why["$key"]+x}" ]] || { order+=("$key"); why["$key"]="${name} is installed (Flatpak)"; }
            how["$key"]+="${how["$key"]:+ }flatpak:${app}"
        done
        while IFS=$'\t' read -r img cid cports cnet clo; do
            [[ -n "$img" ]] || continue
            key=""; name=""
            IFS=$'\t' read -r key name < <(_img_media_key "$img") || true
            # Its processes are matched only by the container's ID: a
            # container without one is not taken for the server.
            [[ -n "$key" && "$cid" =~ ^[0-9a-f]{12,64}$ ]] || continue
            [[ -n "${why["$key"]+x}" ]] || { order+=("$key"); why["$key"]="${name} runs in a container (${img//[[:cntrl:]]/ })"; }
            [[ " ${how["$key"]:-} " == *" ctr "* ]] || how["$key"]+="${how["$key"]:+ }ctr"
            how["$key"]+=" cid:${cid}"
            # The host ports it publishes, when the engine listed them
            # ("cport:ID:9000/tcp,7359/udp"; "-" for none).
            [[ "$cports" =~ ^(-|[0-9a-z/ -]+)$ ]] && how["$key"]+=" cport:${cid}:${cports// /,}"
            # Those it publishes on a loopback address only ("clo:ID:..."),
            # and whether it uses the host's network ("cnet:ID:host") or
            # another container's ("cnet:ID:other").
            [[ "$clo" =~ ^([0-9a-z/ -]+)$ && "$clo" != - ]] && how["$key"]+=" clo:${cid}:${clo// /,}"
            [[ "$cnet" == host || "$cnet" == other ]] && how["$key"]+=" cnet:${cid}:${cnet}"
        done < <(_ctr_images)
        for key in "${order[@]}"; do out+="${key}"$'\t'"${why[$key]}"$'\t'"${how[$key]:-}"$'\n'; done
        _MEDIA_FOUND="$out"; _MEDIA_LOOKED=1
    fi
    printf '%s' "$_MEDIA_FOUND"
}

detect_usecases() {
    DETECTED=()
    if _have steam || _have bazzite-steam || _flatpak_installed com.valvesoftware.Steam \
       || _flatpak_installed net.lutris.Lutris || _flatpak_installed com.heroicgameslauncher.hgl; then
        DETECTED[gaming]="Steam or a game launcher is installed"
    fi
    if [[ -n "$DESKTOP_USER" ]] && _sunshine_enabled "$DESKTOP_USER"; then
        DETECTED[streaming]="Sunshine is set to start"
    fi
    if _have docker || [[ -S /run/docker.sock ]]; then
        DETECTED[dev]="Docker is installed"
    elif _have code || _flatpak_installed com.visualstudio.code || _flatpak_installed com.vscodium.codium \
         || compgen -G "${DESKTOP_HOME:-/nonexistent}/.local/share/JetBrains/*" >/dev/null 2>&1; then
        DETECTED[dev]="a code editor or IDE is installed"
    elif [[ -n "$DESKTOP_HOME" ]] && compgen -G "${DESKTOP_HOME}/.local/share/containers/storage/overlay-containers/*" >/dev/null 2>&1; then
        DETECTED[dev]="you have Podman/Distrobox containers"
    fi
    local s
    for s in sshd.service sshd.socket; do
        if [[ "$(_unit_state "$s")" == "enabled" ]] || _unit_active "$s"; then
            DETECTED[ssh]="the SSH server is turned on"
            break
        fi
    done
    for s in smb.service syncthing.service nfs-server.service; do
        if _unit_active "$s"; then DETECTED[sharing]="${s%.service} is running"; break; fi
    done
    if [[ -z "${DETECTED[sharing]:-}" && -n "$DESKTOP_USER" ]] \
       && _user_unit_active "$DESKTOP_USER" syncthing.service; then
        DETECTED[sharing]="Syncthing is running"
    fi
    # Looked up here, not in a subshell, so the answer is kept for the run.
    _media_servers > /dev/null
    s="${_MEDIA_FOUND%%$'\n'*}"
    s="${s#*$'\t'}"
    [[ -n "$s" ]] && DETECTED[media]="${s%%$'\t'*}"
    if [[ "$IS_PORTABLE_HW" -eq 1 ]]; then
        DETECTED[portable]="this PC reports itself as a ${CHASSIS}"
    fi

    [[ -n "${DETECTED[gaming]:-}" ]] && USE_GAMING=1
    [[ -n "${DETECTED[streaming]:-}" ]] && USE_STREAMING=1
    [[ -n "${DETECTED[dev]:-}" ]] && USE_DEV=1
    [[ -n "${DETECTED[ssh]:-}" ]] && USE_SSH=1
    [[ -n "${DETECTED[sharing]:-}" ]] && USE_SHARING=1
    [[ -n "${DETECTED[media]:-}" ]] && USE_MEDIA=1
    [[ -n "${DETECTED[portable]:-}" ]] && USE_PORTABLE=1
    return 0
}

# ====================== SAVED ANSWERS ======================
_profile_file() { printf '%s/profile.conf' "$STATE_DIR"; }

# load_profile — answers from the last wizard run (only known keys and
# well-formed values are taken; the file is root's).
load_profile() {
    local f key val media=0
    f=$(_profile_file)
    [[ -f "$f" && ! -L "$f" && "$(_owner "$f")" == "root" ]] || return 0
    while IFS='=' read -r key val; do
        [[ "$key" == USE_MEDIA && "$val" =~ ^[01]$ ]] && media=1
        case "$key" in
            USE_GAMING|USE_STREAMING|USE_DEV|USE_SSH|USE_SHARING|USE_MEDIA|USE_PORTABLE)
                [[ "$_SET_USE" -eq 0 && "$val" =~ ^[01]$ ]] && printf -v "$key" '%s' "$val" ;;
            DEEP)
                [[ "$_SET_DEEP" -eq 0 && "$val" =~ ^[01]$ ]] && DEEP="$val" ;;
            FIX_MODE)
                [[ "$_SET_FIX" -eq 0 && "$val" =~ ^(confirm|report)$ ]] && FIX_MODE="$val" ;;
            REPORT_DIR)
                [[ "$_SET_REPORT_DIR" -eq 0 && "$val" == /* && "$val" != *$'\n'* ]] && REPORT_DIR="$val" ;;
        esac
    done < "$f"
    # Saved before the media use existed: a media server found here does
    # not turn it on by itself. The wizard offers it ticked; a check-up
    # without the wizard keeps it off and says how to turn it on.
    if [[ "$_SET_USE" -eq 0 && $media -eq 0 ]]; then
        USE_MEDIA=0; MEDIA_UNASKED=1
    fi
    HAVE_PROFILE=1
}

# _media_preselect — the wizard starts with the media use ticked: it is
# on, or it was never asked and a media server was found.
_media_preselect() {
    [[ "$USE_MEDIA" -eq 1 ]] || { [[ "$MEDIA_UNASKED" -eq 1 && -n "${DETECTED[media]:-}" ]]; }
}

# save_profile — the answers, written to a new file of its own next to
# the profile (mktemp: a file or link already there under a fixed name is
# never written through) and then put in place (mv -T: never into a
# folder of that name), as save_settings.
save_profile() {
    local f tmp
    MEDIA_UNASKED=0
    f=$(_profile_file)
    mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR"
    tmp=$(mktemp "${f}.XXXXXX") || return 1
    if {
        printf 'USE_GAMING=%s\nUSE_STREAMING=%s\nUSE_DEV=%s\nUSE_SSH=%s\nUSE_SHARING=%s\nUSE_MEDIA=%s\nUSE_PORTABLE=%s\n' \
            "$USE_GAMING" "$USE_STREAMING" "$USE_DEV" "$USE_SSH" "$USE_SHARING" "$USE_MEDIA" "$USE_PORTABLE"
        printf 'DEEP=%s\nFIX_MODE=%s\nREPORT_DIR=%s\n' "$DEEP" "$FIX_MODE" "$REPORT_DIR"
    } > "$tmp" && mv -fT -- "$tmp" "$f"; then
        return 0
    fi
    rm -f -- "$tmp"
    return 1
}

# _default_report_dir — ~/Documents/bazzite-security-check for the desktop
# user (their localised Documents folder), else the state directory.
_default_report_dir() {
    local docs=""
    if [[ -n "$DESKTOP_USER" ]]; then
        docs=$(_user_out 10 "$DESKTOP_USER" xdg-user-dir DOCUMENTS 2>/dev/null || true)
        [[ "$docs" == /* && -d "$docs" ]] || docs="$DESKTOP_HOME"
        printf '%s/bazzite-security-check' "$docs"
    else
        printf '%s/reports' "$STATE_DIR"
    fi
}

# _report_dir_usable DIR — the desktop user can create DIR and write to it
# (the report copy is written as that user). Without a desktop user, reports
# stay in the state folder anyway.
_report_dir_usable() {
    [[ -n "$DESKTOP_USER" ]] || return 0
    _as_desktop_user_limited 20 sh -c 'mkdir -p -- "$1" && test -w "$1"' sh "$1" 2>/dev/null
}

_onoff() { if [[ "$1" -eq 1 ]]; then echo on; else echo off; fi; }

_usecase_summary() {
    local -a u=()
    [[ "$USE_GAMING" -eq 1 ]] && u+=("gaming")
    [[ "$USE_STREAMING" -eq 1 ]] && u+=("game streaming")
    [[ "$USE_DEV" -eq 1 ]] && u+=("development")
    [[ "$USE_SSH" -eq 1 ]] && u+=("remote SSH")
    [[ "$USE_SHARING" -eq 1 ]] && u+=("LAN file sharing")
    [[ "$USE_MEDIA" -eq 1 ]] && u+=("media server")
    [[ "$USE_PORTABLE" -eq 1 ]] && u+=("leaves the house")
    [[ ${#u[@]} -gt 0 ]] || u=("general desktop")
    _join ", " "${u[@]}"
}

# ====================== LAST FULL CHECK ======================
_last_run_file() { printf '%s/last-run.conf' "$STATE_DIR"; }

LAST_RUN_ID=""; LAST_SCORE=""; LAST_GRADE=""

# load_last_run — the date and score of the last full check (root's file;
# only well-formed values are taken).
load_last_run() {
    local f key val
    f=$(_last_run_file)
    [[ -f "$f" && ! -L "$f" && "$(_owner "$f")" == "root" ]] || return 0
    while IFS='=' read -r key val; do
        case "$key" in
            RUN_ID) [[ "$val" =~ ^[0-9]{8}-[0-9]{6}$ ]] && LAST_RUN_ID="$val" ;;
            SCORE)  [[ "$val" =~ ^[0-9]{1,3}$ ]] && LAST_SCORE="$val" ;;
            GRADE)  [[ "$val" =~ ^[A-F]$ ]] && LAST_GRADE="$val" ;;
        esac
    done < "$f"
    [[ -n "$LAST_RUN_ID" && -n "$LAST_SCORE" && -n "$LAST_GRADE" ]] || { LAST_RUN_ID=""; LAST_SCORE=""; LAST_GRADE=""; }
}

# save_last_run — remember this run's score, when it ran every standard
# check (a run limited with --check/--skip is not comparable). Written
# the way save_profile writes the profile.
save_last_run() {
    [[ ${#RUN_ONLY[@]} -eq 0 && ${#SKIP_CHECKS[@]} -eq 0 ]] || return 0
    local f tmp
    f=$(_last_run_file)
    tmp=$(mktemp "${f}.XXXXXX") || return 1
    if printf 'RUN_ID=%s\nSCORE=%s\nGRADE=%s\n' "$RUN_ID" "$SCORE_NOW" "$GRADE_NOW" > "$tmp" && mv -fT -- "$tmp" "$f"; then
        return 0
    fi
    rm -f -- "$tmp"
    return 1
}

# _run_date RUN_ID — "2026-11-04 05:31".
_run_date() { printf '%s-%s-%s %s:%s' "${1:0:4}" "${1:4:2}" "${1:6:2}" "${1:9:2}" "${1:11:2}"; }

# ====================== WIZARD ======================
_wcancel() { print_status "INFO" "Cancelled."; exit 0; }

# The wizard's pages, in the style of a Plasma setup assistant: a small
# bold "STEP 1 OF 4 · YOUR PC" line, a large title and a one-line subtitle,
# then the content. Only the default text colour carries words, so every
# page reads the same in Breeze Light and Breeze Dark.
_WIZ_STEPS=("Welcome" "Your PC" "Options" "Report" "Review")

# _wiz_page STEP TITLE SUBTITLE BODY — one page (STEP indexes _WIZ_STEPS).
_wiz_page() {
    local n="$1" eyebrow="WELCOME"
    (( n > 0 )) && eyebrow="STEP ${n} OF $(( ${#_WIZ_STEPS[@]} - 1 )) · ${_WIZ_STEPS[$n]^^}"
    printf '<html><p><small><b>%s</b></small></p><h2>%s</h2><p><i>%s</i></p>%s</html>' \
        "$eyebrow" "$2" "$3" "$4"
}

# _wiz_row LABEL VALUE — a row of a page's key/value table (VALUE is HTML).
_wiz_row() { printf '<tr><td><b>%s</b>&nbsp;&nbsp;</td><td>%s</td></tr>' "$1" "$2"; }

# _overview_html — the welcome page: what this PC is and what was found on
# it, before anything is checked.
_overview_html() {
    local disk det="" k last body
    case "$DISK_ENCRYPTED" in
        yes) disk="<font color=\"${C_OK}\">✔</font> encrypted (LUKS)" ;;
        no)  disk="<font color=\"${C_MEDIUM}\">⚠</font> not encrypted" ;;
        *)   disk="could not tell" ;;
    esac
    for k in gaming streaming dev ssh sharing media portable; do
        [[ -n "${DETECTED[$k]:-}" ]] && det+="${det:+<br>}• $(_html "${DETECTED[$k]}")"
    done
    if [[ -n "$LAST_RUN_ID" ]]; then
        last="$(_run_date "$LAST_RUN_ID") · <b><font color=\"$(_grade_color "$LAST_GRADE")\">${LAST_SCORE}/100</font></b> (grade ${LAST_GRADE})"
    else
        last="none yet"
    fi
    body="<p>Checks updates, the firewall, network services, SSH, accounts, screen locking, secrets in your home folder, game streaming and more. Server rules that would get in your way are left out.</p>"
    body+="<p><font color=\"${C_OK}\">✔</font> <b>Nothing changes without your OK</b>, and every change can be undone later.</p>"
    body+="<table cellpadding=\"3\">"
    body+="$(_wiz_row "This PC" "$(_html "$(hostname 2>/dev/null)") · $(_html "${OS_PRETTY:-unknown OS}")")"
    [[ -n "$IMAGE_NAME" ]] && body+="$(_wiz_row "System image" "$(_html "${IMAGE_NAME}:${IMAGE_TAG:-?}${IMAGE_VERSION:+ (${IMAGE_VERSION})}")")"
    body+="$(_wiz_row "Hardware" "$(_html "${CHASSIS}${VIRT:+, virtual machine (${VIRT})}")")"
    body+="$(_wiz_row "Disk" "$disk")"
    body+="$(_wiz_row "Desktop" "$(_html "$( [[ $DESKTOP_ENV == kde ]] && echo "KDE Plasma" || echo "$DESKTOP_ENV")${DESKTOP_USER:+, user ${DESKTOP_USER}}")")"
    body+="$(_wiz_row "Found here" "${det:-nothing that changes the checks}")"
    body+="$(_wiz_row "Last full check" "$last")"
    body+="</table>"
    _wiz_page 0 "Security check-up" "For a home gaming and development PC · about a minute" "$body"
}

# _grade_color GRADE — the Breeze colour of a score grade.
_grade_color() {
    case "$1" in
        A|B) printf '%s' "$C_OK" ;;
        C)   printf '%s' "$C_LOW" ;;
        D)   printf '%s' "$C_MEDIUM" ;;
        *)   printf '%s' "$C_HIGH" ;;
    esac
}

# _hint KEY — " — detected: why" for a use case found on this PC.
_hint() {
    local h="${DETECTED[$1]:-}"
    [[ -n "$h" ]] && printf ' — detected: %s' "$h"
}

# _wiz_usecases — page 1: how the PC is used, pre-selected from what is installed.
_wiz_usecases() {
    local sel t
    sel=$(UI_CHOOSE_NOTE=0 UI_CHOOSE_LOWONLY=0 UI_CHOOSE_ALLOW_NONE=1 UI_CHOOSE_OK="Next" UI_CHOOSE_TITLE="How do you use this PC?" ui_checklist "$(_wiz_page 1 "How do you use this PC?" "Selected from what is installed. Click a row to change it." \
"<p>The check adapts to your answers: a service you use is reviewed, one you don't use is offered to be turned off, and a PC that leaves the house gets stricter ratings.</p>")" \
        gaming    "Gaming — Steam, Lutris, Heroic$(_hint gaming)"                              "$(_onoff "$USE_GAMING")" \
        streaming "Streaming games to other devices — Sunshine, Steam Remote Play$(_hint streaming)" "$(_onoff "$USE_STREAMING")" \
        dev       "Software development — containers, local dev servers$(_hint dev)"            "$(_onoff "$USE_DEV")" \
        ssh       "Logging in from other devices over SSH$(_hint ssh)"                           "$(_onoff "$USE_SSH")" \
        sharing   "Sharing files at home — Samba, Syncthing, KDE Connect$(_hint sharing)"       "$(_onoff "$USE_SHARING")" \
        media     "Running a media server for other devices — Jellyfin, Plex, Emby, Navidrome, MiniDLNA$(_hint media)" "$(_media_preselect && echo on || echo off)" \
        portable  "A laptop or handheld that leaves the house$(_hint portable)"                 "$(_onoff "$USE_PORTABLE")") \
        || _wcancel
    USE_GAMING=0; USE_STREAMING=0; USE_DEV=0; USE_SSH=0; USE_SHARING=0; USE_MEDIA=0; USE_PORTABLE=0
    while IFS= read -r t; do
        case "$t" in
            gaming) USE_GAMING=1 ;; streaming) USE_STREAMING=1 ;; dev) USE_DEV=1 ;;
            ssh) USE_SSH=1 ;; sharing) USE_SHARING=1 ;; media) USE_MEDIA=1 ;; portable) USE_PORTABLE=1 ;;
        esac
    done <<< "$sel"
}

# _wiz_options — page 2: fixes and depth.
_wiz_options() {
    local sel t
    sel=$(UI_CHOOSE_NOTE=0 UI_CHOOSE_LOWONLY=0 UI_CHOOSE_ALLOW_NONE=1 UI_CHOOSE_OK="Next" UI_CHOOSE_TITLE="Options" ui_checklist "$(_wiz_page 2 "Options" "Both can be changed next time." \
"<p><b>Offer fixes:</b> after the check-up you pick fixes from a list; each one is shown and confirmed before it runs. Deselect it for a report only.</p><p><b>Deep check:</b> also SUID files, autostart entries, /etc changes and a ClamAV scan of Downloads.</p>")" \
        fix  "Offer fixes (recommended)" \
             "$([[ $FIX_MODE == confirm ]] && echo on || echo off)" \
        deep "Deep check · several minutes" \
             "$(_onoff "$DEEP")") \
        || _wcancel
    FIX_MODE="report"; DEEP=0
    while IFS= read -r t; do
        case "$t" in fix) FIX_MODE="confirm" ;; deep) DEEP=1 ;; esac
    done <<< "$sel"
}

# _wiz_report — page 3: where the report goes.
_wiz_report() {
    local choice
    [[ -n "$REPORT_DIR" ]] || REPORT_DIR=$(_default_report_dir)
    if ! ui_yesno "$(_wiz_page 3 "Report" "An HTML and a Markdown report are saved after the check-up." \
"<p>Folder:</p><p>&nbsp;&nbsp;<b>$(_html "$REPORT_DIR")</b></p><p><i>Reports can contain host and user names; review one before sharing it.</i></p>")" \
        "Save here" "Choose another folder…" "y"; then
        choice=$(ui_dir "Report folder" "$REPORT_DIR") || choice=""
        if [[ "$choice" == /* ]]; then
            if _report_dir_usable "$choice"; then
                REPORT_DIR="$choice"
            else
                ui_error "${DESKTOP_USER} cannot write to ${choice}, so the report could not be saved there. Keeping ${REPORT_DIR}."
            fi
        fi
    fi
}

# _wiz_review_html — page 4: the answers, before anything runs.
_wiz_review_html() {
    local body="<table cellpadding=\"3\">"
    body+="$(_wiz_row "Use" "$(_html "$(_usecase_summary)")")"
    body+="$(_wiz_row "Depth" "$([[ $DEEP -eq 1 ]] && echo "Deep · several minutes" || echo "Standard · about a minute")")"
    body+="$(_wiz_row "Fixes" "$([[ $FIX_MODE == confirm ]] && echo "offered after the check-up - you pick them and confirm each one" || echo "none - report only")")"
    body+="$(_wiz_row "Report" "$(_html "$REPORT_DIR")")"
    body+="</table><p>Your answers are remembered for next time. Afterwards you see the result of every check.</p>"
    _wiz_page 4 "Ready to check this PC" "Nothing has been checked or changed yet." "$body"
}

# _wizard_input — the Kirigami wizard's input: what this PC is, what was
# detected, and the current answers.
_wizard_input() {
    local k det=() use=()
    for k in gaming streaming dev ssh sharing media portable; do
        [[ -n "${DETECTED[$k]:-}" ]] && det+=("$k" "${DETECTED[$k]}")
    done
    [[ "$USE_GAMING" -eq 1 ]] && use+=(gaming); [[ "$USE_STREAMING" -eq 1 ]] && use+=(streaming)
    [[ "$USE_DEV" -eq 1 ]] && use+=(dev); [[ "$USE_SSH" -eq 1 ]] && use+=(ssh)
    [[ "$USE_SHARING" -eq 1 ]] && use+=(sharing); _media_preselect && use+=(media)
    [[ "$USE_PORTABLE" -eq 1 ]] && use+=(portable)
    local disk="${DISK_ENCRYPTED:-unknown}" last=""
    [[ -n "$LAST_RUN_ID" ]] && last="$(_run_date "$LAST_RUN_ID") · ${LAST_SCORE}/100 (grade ${LAST_GRADE})"
    python3 -I -c '
import json, sys
a = sys.argv[1:]
i = a.index("--det"); j = a.index("--use")
facts = dict(zip(a[0:i:2], a[1:i:2]))
det = dict(zip(a[i + 1:j:2], a[i + 2:j:2]))
print(json.dumps({"facts": facts, "detected": det,
                  "answers": {"use": a[j + 1:-3], "fix": a[-3] == "confirm", "deep": a[-2] == "1", "report_dir": a[-1]}}))' \
        os "${OS_PRETTY:-unknown}" image "${IMAGE_NAME:+${IMAGE_NAME}:${IMAGE_TAG:-?}${IMAGE_VERSION:+ (${IMAGE_VERSION})}}" \
        hardware "${CHASSIS}${VIRT:+, virtual machine (${VIRT})}" disk "$disk" last "$last" \
        --det "${det[@]}" --use "${use[@]}" "$FIX_MODE" "$DEEP" "$REPORT_DIR"
}

# _wizard_answer JSON — the wizard's answer, checked: prints shell-safe
# lines "use LIST", "fix 0|1", "deep 0|1", "action start|settings" and
# "dir PATH" (status 1 for anything else).
_wizard_answer() {
    python3 -I -c '
import json, sys
try:
    d = json.loads(sys.argv[1])
except ValueError:
    sys.exit(1)
known = {"gaming", "streaming", "dev", "ssh", "sharing", "media", "portable"}
use, fix, deep, act, rd = d.get("use"), d.get("fix"), d.get("deep"), d.get("action"), d.get("report_dir")
if not (isinstance(use, list) and all(u in known for u in use) and isinstance(fix, bool)
        and isinstance(deep, bool) and act in ("start", "settings")
        and isinstance(rd, str) and rd.startswith("/") and "\n" not in rd and "\x00" not in rd and len(rd) < 4096):
    sys.exit(1)
print("use", ",".join(sorted(set(use))))
print("fix", int(fix)); print("deep", int(deep)); print("action", act)
print("dir", rd)' "$1"
}

# _wizard_app — the Kirigami wizard. Status 0 done, 1 cancelled, 3 or 4 it
# cannot run here (the kdialog wizard is used instead).
_wizard_app() {
    local out rc key val action=""
    while :; do
        [[ -n "$REPORT_DIR" ]] || REPORT_DIR=$(_default_report_dir)
        out=$(ui_app wizard "$(_wizard_input)")
        rc=$?
        # 3: the front end could not run here; do not try it again.
        [[ $rc -eq 3 ]] && _QML_OK=no
        [[ $rc -eq 0 ]] || return "$rc"
        # An answer that does not pass the checks: use the kdialog wizard.
        if ! out=$(_wizard_answer "$out"); then
            log "wizard: front-end answer rejected; using the kdialog wizard"
            _QML_OK=no
            return 3
        fi
        while read -r key val; do
            case "$key" in
                use)
                    USE_GAMING=0; USE_STREAMING=0; USE_DEV=0; USE_SSH=0; USE_SHARING=0; USE_MEDIA=0; USE_PORTABLE=0
                    [[ ",$val," == *,gaming,* ]] && USE_GAMING=1; [[ ",$val," == *,streaming,* ]] && USE_STREAMING=1
                    [[ ",$val," == *,dev,* ]] && USE_DEV=1; [[ ",$val," == *,ssh,* ]] && USE_SSH=1
                    [[ ",$val," == *,sharing,* ]] && USE_SHARING=1; [[ ",$val," == *,media,* ]] && USE_MEDIA=1
                    [[ ",$val," == *,portable,* ]] && USE_PORTABLE=1 ;;
                fix)    if [[ "$val" == 1 ]]; then FIX_MODE="confirm"; else FIX_MODE="report"; fi ;;
                deep)   DEEP="$val" ;;
                action) action="$val" ;;
                dir)
                    if [[ "$val" != "$REPORT_DIR" ]]; then
                        if _report_dir_usable "$val"; then REPORT_DIR="$val"
                        else ui_error "${DESKTOP_USER} cannot write to ${val}, so the report could not be saved there. Keeping ${REPORT_DIR}."; fi
                    fi ;;
            esac
        done <<< "$out"
        [[ "$action" == settings ]] || return 0
        # Settings from the welcome page: show them, then the wizard again.
        run_settings
    done
}

run_wizard() {
    local rc=0
    _wizard_app || rc=$?
    case "$rc" in
        0) return 0 ;;
        1) _wcancel ;;
    esac
    ui_yesno "$(_overview_html)" "Get started" "Quit" "y" || _wcancel
    while :; do
        _wiz_usecases
        _wiz_options
        _wiz_report
        ui_choice3 "$(_wiz_review_html)" "" "Start the check-up" "Change answers…" "Quit" "" y
        rc=$?
        case "$rc" in
            0) return 0 ;;
            # Back to page 1 (with no one left to ask, start as answered).
            1) ui_interactive || return 0 ;;
            *) _wcancel ;;
        esac
    done
}
