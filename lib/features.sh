# shellcheck shell=bash
# What each finding's fix can affect, and the problems marked Expected.
#
# A check names the Bazzite features a finding (and its fix) touches with
# finding_affects, each as "KEY|what changes for it". KEY may end in a mark
# for how the fix touches the feature:
#   KEY!  the fix stops the feature (a fix like that starts unticked when
#         this PC uses the feature)
#   KEY?  the fix asks what to keep for it
#   KEY+  the fix is what the feature needs
#   KEY~  the fix leaves it as it is (manual steps would change it)
#   KEY   the fix changes how the feature works
# Every place that shows a finding - the fix list, the Apply dialog, a
# check's page, the dashboard row, the report - then says which features are
# affected and whether this PC uses them ("in use here: ..."), so the person
# can decide whether to touch the setting. Only a fix marked "!" for a
# feature in use starts unticked.
#
# A problem can also be marked Expected (see EXPECTED below).

# Feature names, for the person.
declare -grA FEATURE_NAME=(
    [remote_play]="Steam Remote Play and LAN game transfers"
    [sunshine]="Sunshine game streaming (Moonlight)"
    [kdeconnect]="KDE Connect"
    [ssh]="SSH logins to this PC"
    [sharing]="File sharing (Samba, Syncthing, LocalSend)"
    [media]="Media server (Jellyfin, Plex, Emby, ...)"
    [discovery]="Finding printers and devices (mDNS)"
    [local_names]="Finding this PC by name from Windows PCs"
    [game_server]="Game servers you host"
    [docker]="Docker"
    [containers]="Containers you run"
    [performance]="Game performance"
    [anticheat]="Games with Easy Anti-Cheat"
    [lockdown]="Hibernation and unsigned kernel modules"
    [couch]="Controller-only play and watching videos"
    [dev_tools]="Developer tools and scripts"
    [flatpak_apps]="Flatpak apps"
    [remote_desktop]="Remote desktop"
)

KEPT_FILE=""                    # the Expected entries' file, once STATE_DIR is ready (kept_load)
declare -gA KEPT=()             # "CHECK<TAB>KEY" -> "DATE<TAB>FEATURES<TAB>SEVERITY"
declare -ga F_AFFECT=()         # per finding: "KEY|sentence" lines
declare -ga F_KEYX=()           # per finding: its items, part of its Expected key
declare -gA _FEATURE_SEEN=()    # cache: KEY -> "in<TAB>why", "out" or "unknown<TAB>hint"

# finding_affects KEY|SENTENCE... — for the finding just added: the features
# its fix (or the manual steps) affect, and what changes for each. Unknown
# keys are ignored; each key once.
finding_affects() {
    local i=$(( ${#F_SEV[@]} - 1 )) a key
    (( i >= 0 )) || return 0
    for a in "$@"; do
        key="${a%%|*}"; key="${key%[+?!~]}"
        [[ -n "$key" && -n "${FEATURE_NAME[$key]:-}" && "$a" == *"|"* ]] || continue
        [[ $'\n'"${F_AFFECT[i]:-}" =~ $'\n'"${key}"[+?!~]?\| ]] && continue
        F_AFFECT[i]+="${F_AFFECT[i]:+$'\n'}${a//$'\n'/ }"
    done
    return 0
}

# finding_keep_key ITEM... — for the finding just added: the items it lists
# (ports, apps, files, ...), each whole, exactly as its fix's item list
# names it. It is then Expected while every item it reports is marked
# Expected, and a new item makes it count again.
finding_keep_key() {
    local i=$(( ${#F_SEV[@]} - 1 )) a
    (( i >= 0 )) || return 0
    F_KEYX[i]=$(for a in "$@"; do a="${a//$'\r'/}"; [[ -n "$a" ]] && _item_key "$a" && echo; done | grep -v '^$' | sort -u | paste -sd, -)
    return 0
}

# finding_no_expected — the finding just added cannot be marked Expected:
# nothing it reports tells one occurrence from the next (no item to key it
# on), so marking it would hide any later one too.
finding_no_expected() {
    local i=$(( ${#F_SEV[@]} - 1 ))
    (( i >= 0 )) && F_NOEXP[i]=1
    return 0
}

# _steam_installed — Steam (native, Bazzite's, or the Flatpak) is installed.
_steam_installed() {
    _have steam || _have bazzite-steam || _flatpak_installed com.valvesoftware.Steam
}

# _feature_detect KEY — print why this PC uses feature KEY (status 0), or
# status 1 when it does not look set up, or status 2 when this cannot be
# told from here.
_feature_detect() {
    case "$1" in
        remote_play)
            # Steam is on every Bazzite image; that alone does not mean
            # Remote Play is used (the setup's game streaming answer does).
            _steam_installed && { echo "Steam is installed"; return 2; } ;;
        anticheat)
            _steam_installed && { echo "Steam is installed"; return 0; } ;;
        performance|couch)
            _steam_installed && { echo "Steam is installed"; return 0; }
            [[ -n "${DETECTED[gaming]:-}" ]] && { echo "${DETECTED[gaming]}"; return 0; } ;;
        sunshine)
            if [[ -n "$DESKTOP_USER" ]] && _sunshine_installed "$DESKTOP_USER"; then
                if _sunshine_enabled "$DESKTOP_USER"; then echo "Sunshine is installed and set to start"
                else echo "Sunshine is installed"; fi
                return 0
            fi ;;
        kdeconnect)
            { _have kdeconnectd || [[ -x /usr/libexec/kdeconnectd ]] || pgrep -x kdeconnectd >/dev/null 2>&1; } \
                && { echo "KDE Connect is installed"; return 0; } ;;
        ssh)
            # The server being on is not use; keys someone can log in with are.
            local h
            for h in /root /var/home/* /home/*; do
                [[ -s "$h/.ssh/authorized_keys" && ! -L "$h/.ssh/authorized_keys" ]] \
                    && { echo "${h##*/} has keys for SSH logins (authorized_keys)"; return 0; }
            done ;;
        sharing)
            [[ -n "${DETECTED[sharing]:-}" ]] && { echo "${DETECTED[sharing]}"; return 0; }
            _flatpak_installed org.localsend.localsend_app && { echo "LocalSend is installed"; return 0; } ;;
        media)
            [[ -n "${DETECTED[media]:-}" ]] && { echo "${DETECTED[media]}"; return 0; } ;;
        discovery)
            _unit_active avahi-daemon.service && { echo "avahi-daemon is running"; return 0; } ;;
        docker)
            { _have docker || [[ -S /run/docker.sock ]]; } && { echo "Docker is installed"; return 0; } ;;
        containers)
            { _have docker || [[ -S /run/docker.sock ]]; } && { echo "Docker is installed"; return 0; }
            if [[ -n "${DESKTOP_HOME:-}" ]] && compgen -G "${DESKTOP_HOME}/.local/share/containers/storage/overlay-containers/*" >/dev/null 2>&1; then
                echo "you have Podman or Distrobox containers"; return 0
            fi ;;
        lockdown)
            grep -qw 'resume=[^ ]*' /proc/cmdline 2>/dev/null && { echo "hibernation is set up"; return 0; }
            { _have dkms || compgen -G '/etc/akmods/*' >/dev/null 2>&1; } && { echo "kernel modules are built on this PC (DKMS/akmods)"; return 0; } ;;
        dev_tools)
            [[ -n "${DETECTED[dev]:-}" ]] && { echo "${DETECTED[dev]}"; return 0; } ;;
        flatpak_apps)
            echo "the apps listed are installed"; return 0 ;;
        remote_desktop)
            # KDE's (krdpserver), GNOME's, xrdp, RustDesk, AnyDesk: running
            # or set to start, for the system or the desktop user.
            local unit p
            for unit in xrdp.service gnome-remote-desktop.service rustdesk.service anydesk.service; do
                if _unit_active "$unit"; then echo "${unit} is running"; return 0; fi
                [[ "$(_unit_state "$unit")" == enabled ]] && { echo "${unit} is set to start"; return 0; }
            done
            if [[ -n "${DESKTOP_USER:-}" ]]; then
                for unit in app-org.kde.krdpserver.service plasma-krdp_server.service gnome-remote-desktop.service; do
                    if _user_unit_active "$DESKTOP_USER" "$unit"; then echo "${unit} runs for ${DESKTOP_USER}"; return 0; fi
                    [[ "$(_user_unit_state "$DESKTOP_USER" "$unit")" == enabled ]] && { echo "${unit} is set to start for ${DESKTOP_USER}"; return 0; }
                done
            fi
            # A process by that name counts only when it runs that very
            # program, a root's file from the system (/usr) or a system
            # Flatpak: any account can start a program it calls "xrdp" (a
            # link named xrdp to python3 is such a process too). Otherwise it
            # cannot be told. (pgrep sees the first 15 characters of a name.)
            local pid exe odd="" want
            local -A prog=([krdpserver]=krdpserver [xrdp]=xrdp [gnome-remote-de]=gnome-remote-desktop-daemon
                           [rustdesk]=rustdesk [anydesk]=anydesk)
            for p in krdpserver xrdp gnome-remote-de rustdesk anydesk; do
                want="${prog[$p]}"
                for pid in $(pgrep -x "$p" 2>/dev/null); do
                    [[ "$pid" =~ ^[0-9]+$ ]] || continue
                    exe=$(readlink -- "$(_r "/proc/${pid}/exe")" 2>/dev/null || true); exe="${exe% (deleted)}"
                    if [[ "${exe##*/}" == "$want" && "$(stat -L -c %U -- "$(_r "/proc/${pid}/exe")" 2>/dev/null)" == root ]] \
                       && [[ "$exe" == /usr/* || "$exe" == /var/lib/flatpak/* || "$exe" == /app/* ]]; then
                        echo "${p} is running"; return 0
                    fi
                    odd="$p"
                done
            done
            [[ -n "$odd" ]] && { echo "a program named ${odd} is running, but not one installed with the system"; return 2; } ;;
        local_names|game_server)
            return 2 ;;
    esac
    return 1
}

# _feature_use KEY — the use case of the wizard that covers feature KEY.
_feature_use() {
    case "$1" in
        remote_play|sunshine) [[ "$USE_STREAMING" -eq 1 ]] && echo "game streaming" ;;
        ssh) [[ "$USE_SSH" -eq 1 ]] && echo "SSH" ;;
        sharing) [[ "$USE_SHARING" -eq 1 ]] && echo "file sharing" ;;
        media) [[ "$USE_MEDIA" -eq 1 ]] && echo "media server" ;;
        docker|containers|dev_tools) [[ "$USE_DEV" -eq 1 ]] && echo "development" ;;
        # Not game_server: gaming is the default answer and says nothing
        # about hosting a server.
        performance|anticheat|couch) [[ "$USE_GAMING" -eq 1 ]] && echo "gaming" ;;
    esac
    return 0
}

# feature_status KEY — "in<TAB>why" (this PC uses it), "out" (not set up
# here) or "unknown<TAB>hint" (cannot be told). Cached for the run.
feature_status() {
    local key="$1" why rc use
    if [[ -z "${_FEATURE_SEEN[$key]:-}" ]]; then
        why=$(_feature_detect "$key"); rc=$?
        use=$(_feature_use "$key")
        if [[ $rc -eq 0 ]]; then
            _FEATURE_SEEN["$key"]="in"$'\t'"${why}"
        elif [[ -n "$use" ]]; then
            _FEATURE_SEEN["$key"]="in"$'\t'"you chose ${use} in the setup"
        elif [[ $rc -eq 2 ]]; then
            _FEATURE_SEEN["$key"]="unknown"$'\t'"${why}"
        else
            _FEATURE_SEEN["$key"]="out"
        fi
    fi
    printf '%s' "${_FEATURE_SEEN[$key]}"
}

# _affect_key ENTRY / _affect_mark ENTRY — the feature key of a
# finding_affects entry, and its mark ("!", "?", "+" or empty).
_affect_key() { local REPLY; _affect_key_v "$1"; printf '%s' "$REPLY"; }
_affect_key_v() { REPLY="${1%%|*}"; REPLY="${REPLY%[+?!~]}"; }
_affect_mark() { local REPLY; _affect_mark_v "$1"; printf '%s' "$REPLY"; }
_affect_mark_v() { REPLY="${1%%|*}"; if [[ "$REPLY" == *[+?!~] ]]; then REPLY="${REPLY: -1}"; else REPLY=""; fi; }

# _affects_in_use I — finding I's fix stops a feature this PC uses.
_affects_in_use() {
    local a REPLY
    while IFS= read -r a; do
        [[ -n "$a" ]] && _affect_mark_v "$a" && [[ "$REPLY" == "!" ]] || continue
        _affect_key_v "$a"
        [[ "$(feature_status "$REPLY")" == in* ]] && return 0
    done <<< "${F_AFFECT[$1]:-}"
    return 1
}

# _affects_maybe_in_use I — finding I's fix stops a feature this PC uses or
# may use (it cannot be told, as with Steam's Remote Play): such a problem
# can be marked Expected, though its fix is not unticked.
_affects_maybe_in_use() {
    local a st
    while IFS= read -r a; do
        [[ -n "$a" && "$(_affect_mark "$a")" == "!" ]] || continue
        st=$(feature_status "$(_affect_key "$a")")
        [[ "$st" == in* || "$st" == unknown* ]] && return 0
    done <<< "${F_AFFECT[$1]:-}"
    return 1
}

# affects_list I — finding I's affected features, those in use first, one
# per line: "KEY<TAB>NAME<TAB>STATUS<TAB>WHY<TAB>MARK<TAB>SENTENCE" (STATUS
# in, out or unknown; WHY "-" when there is none; MARK "!", "?", "+", "~"
# or "-"). No field is empty: "read" with a tab IFS would merge empty ones.
affects_list() { local REPLY; _affects_list_v "$1"; printf '%s' "$REPLY"; }
_affects_list_v() {
    local a key mark st why rank
    local -a rows=("" "" "")   # in use, unknown, out
    while IFS= read -r a; do
        [[ -n "$a" ]] || continue
        _affect_key_v "$a"; key="$REPLY"
        _affect_mark_v "$a"; mark="$REPLY"
        st=$(feature_status "$key")
        why=""; [[ "$st" == *$'\t'* ]] && why="${st#*$'\t'}"; why="${why//$'\t'/ }"
        st="${st%%$'\t'*}"
        case "$st" in in) rank=0 ;; unknown) rank=1 ;; *) rank=2 ;; esac
        rows[rank]+="$key"$'\t'"${FEATURE_NAME[$key]}"$'\t'"$st"$'\t'"${why:--}"$'\t'"${mark:--}"$'\t'"${a#*|}"$'\n'
    done <<< "${F_AFFECT[$1]:-}"
    REPLY="${rows[0]}${rows[1]}${rows[2]}"
}

# _mark_text MARK — how the fix touches the feature, for the person.
_mark_text() { local REPLY; _mark_text_v "$1"; echo "$REPLY"; }
_mark_text_v() {
    case "$1" in
        "!") REPLY="stops it" ;; "?") REPLY="you choose in the fix" ;; "+") REPLY="helps it" ;;
        "~") REPLY="left as it is" ;; *) REPLY="changes it" ;;
    esac
}

# _affect_status_text STATUS WHY — how the person reads a feature's status.
_affect_status_text() { local REPLY; _affect_status_text_v "$1" "$2"; echo "$REPLY"; }
_affect_status_text_v() {
    case "$1" in
        in) REPLY="in use here: $2" ;;
        unknown) if [[ -n "$2" && "$2" != "-" ]]; then REPLY="$2 - whether you use it can't be told; you know best"
                 else REPLY="can't be told from here - you know best"; fi ;;
        *) REPLY="not set up on this PC" ;;
    esac
}

# affects_tags I — short tags for the fix list: the features in use the
# fix stops ("Sunshine game streaming (Moonlight)").
affects_tags() {
    local key name st why mark s out=""
    while IFS=$'\t' read -r key name st why mark s; do
        [[ "$st" == in && "$mark" == "!" ]] && out+="${out:+, }${name}"
    done < <(affects_list "$1")
    printf '%s' "$out"
}

# affects_html I — "What this affects" for dialogs (rich text).
affects_html() {
    local key name st why mark s col h="" rest=""
    while IFS=$'\t' read -r key name st why mark s; do
        [[ -n "$key" ]] || continue
        if [[ "$st" == out ]]; then
            rest+="${rest:+, }$(_html "$name")"
            continue
        fi
        col="$C_INFO"; [[ "$st" == in && "$mark" == "!" ]] && col="$C_MEDIUM"
        h+="<li><b>$(_html "$name")</b> - $(_html "$(_mark_text "$mark")") <font color=\"${col}\">($(_html "$(_affect_status_text "$st" "$why")"))</font><br>$(_html "$s")</li>"
    done < <(affects_list "$1")
    [[ -n "$h$rest" ]] || return 0
    printf '<p><b>What this affects on Bazzite:</b></p><ul>%s%s</ul>' "$h" \
        "$([[ -n $rest ]] && printf '<li><i>Also touches, not set up on this PC: %s</i></li>' "$rest")"
}

# affects_json I — finding I's affected features as a JSON list for the
# Kirigami windows: name, how the fix touches it, where (in use here ...),
# status, mark, whether the fix stops it, and the sentence.
affects_json() {
    local key name st why mark sent stops out="" REPLY
    _affects_list_v "$1"
    while IFS=$'\t' read -r key name st why mark sent; do
        [[ -n "$key" ]] || continue
        stops=false; [[ "$mark" == "!" ]] && stops=true
        _json_str_v "$name"; out+="${out:+,}{\"name\":${REPLY}"
        _mark_text_v "$mark"; _json_str_v "$REPLY"; out+=",\"how\":${REPLY}"
        _affect_status_text_v "$st" "$why"; _json_str_v "$REPLY"; out+=",\"where\":${REPLY}"
        _json_str_v "$st"; out+=",\"status\":${REPLY}"
        _json_str_v "$mark"; out+=",\"mark\":${REPLY},\"stops\":${stops}"
        _json_str_v "$sent"; out+=",\"sentence\":${REPLY}}"
    done <<< "$REPLY"
    printf '[%s]' "$out"
}

# _affects_text_v I — the same as plain lines "NAME (status): sentence".
_affects_text_v() {
    local key name st why mark s how out=""
    _affects_list_v "$1"
    while IFS=$'\t' read -r key name st why mark s; do
        [[ -n "$key" ]] || continue
        _mark_text_v "$mark"; how="$REPLY"
        _affect_status_text_v "$st" "$why"
        out+="${name} - ${how} (${REPLY}): ${s}"$'\n'
    done <<< "$REPLY"
    REPLY="$out"
}

# _ports_affects MARK SENTENCE PORT/PROTO... — finding_affects arguments for
# the features known ports belong to (each once), with MARK and SENTENCE.
_ports_affects() {
    local m="$1" s="$2" p n key
    local -A seen=()
    shift 2
    for p in "$@"; do
        p="${p%% *}"; n="${p%%/*}"; n="${n%%-*}"
        [[ "$n" =~ ^[0-9]+$ ]] || continue
        key=""
        if   (( n >= 27031 && n <= 27040 )); then key=remote_play
        elif (( n >= 47984 && n <= 48010 && n != 47990 )); then key=sunshine   # 47990: admin page, not streaming
        elif (( n >= 1714 && n <= 1764 ));   then key=kdeconnect
        elif (( n == 22 ));                  then key=ssh
        elif (( n == 445 || n == 139 || n == 53317 || n == 22000 || n == 21027 )); then key=sharing
        elif (( n == 5353 ));                then key=discovery
        elif (( n == 3389 || n == 7070 || (n >= 21115 && n <= 21119) )); then key=remote_desktop   # RDP, AnyDesk, RustDesk
        # Jellyfin and Emby (web, HTTPS, discovery), Plex (web, DLNA, GDM
        # discovery), Navidrome, MiniDLNA, and DLNA discovery (SSDP, 1900):
        # only the ports of a media server found on this PC (8200 is also
        # Vault's and Duplicati's, 8096 any program's).
        elif (( n == 8096 || n == 8920 || n == 7359 || n == 32400 || n == 32469 || (n >= 32410 && n <= 32414) \
                || n == 4533 || n == 8200 || n == 1900 )); then
            [[ "$p" == */* ]] && declare -F _media_found_ports > /dev/null \
                && _ports_cover "$(_media_found_ports)" "$n" "${p#*/}" && key=media
        elif (( n == 25565 || n == 19132 || n == 2456 || n == 2457 || n == 7777 || n == 27015 || n == 27016 )); then key=game_server
        fi
        [[ -n "$key" && -z "${seen[$key]:-}" ]] || continue
        seen["$key"]=1
        printf '%s%s|%s\n' "$key" "$m" "$s"
    done
}

# ====================== EXPECTED ======================
# A problem can be marked Expected ("this is how I want it"): from then on it
# does not lower the score and is not offered as a fix, but it is still shown
# with its check, as Expected. Any finding that counts can be marked. The
# marks are in KEPT_FILE ($STATE_DIR/expected, root only), one per line:
#   CHECK_ID<TAB>KEY<TAB>DATE<TAB>FEATURES<TAB>SEVERITY
# KEY is the finding's title with numbers replaced by "#" (so "3 day(s)" and
# "4 day(s)" are the same problem). A finding that lists items (ports, apps,
# files, packages: finding_keep_key) adds them as " [item,item]": its entries
# hold the items that are Expected, and the finding is Expected while every
# item it reports is among them. An item that is gone this run stays
# Expected; a new item makes the problem count again. A problem also counts
# again when it gets more severe than it was when marked (an entry without a
# severity accepts any). A problem that counts again says what changed.
#
# Before this file the same entries were called "kept on purpose" and lived in
# $STATE_DIR/kept. That file is read while there is no "expected" file, and
# the first save writes "expected" and removes it: old entries carry over.
# Items an earlier version wrote the old way (_item_key_old) are matched
# check by check, until _kept_migrate has re-keyed or confirmed every entry
# of that check in a run where it ran: the check is then listed in
# $STATE_DIR/expected-keys (one check per line; "all" for every check, as
# for a file this version started), and from then on its items are read
# as written (a literal "a;b" is never "a,b").
#
# The item list of a fix (the ports to close, the apps to restrict, ...)
# means the same: what is ticked is Expected and stays as it is, everything
# else is fixed. The ticks are saved as Expected items (expected_pick).

KEPT_FROM=""                    # the file the entries were read from
KEPT_OLD_KEYS=0                 # 1: some checks' entries may still have items the old way
declare -gA KEPT_KEYS_DONE=()   # checks whose entries are on this version's form (expected-keys)
KEPT_FILE_STATE=missing         # missing | ok | locked (not used, never written)
KEPT_FILE_WHY=""                # locked: why
KEPT_BAD=0                      # lines that could not be read
CHECKS_RAN=0                    # 1 once the checks of this run are done
declare -ga F_EXP_PREV=()       # an Expected finding's state before it was marked
declare -ga F_EXP_FROM=()       # the most severe level its entries accept ("" any)
declare -ga F_EXP_DATE=()       # the earliest date of its entries
declare -ga F_EXP_ITEMS=()      # every item of its entries
declare -ga F_EXP_FEATS=()      # the features its entries name
declare -ga F_EXP_NOTE=()       # a problem that counts again: what changed

# _finding_key TITLE — the stable part of a finding's title. Numbers that
# stand alone (counts, ages) become "#", so "3 day(s)" and "4 day(s)" are
# the same problem; digits that are part of a name ('player1', 'copr:foo2')
# stay, as in the history (_delta_key). A problem about several things says
# which with finding_keep_key (its items), so that a new one counts again.
_finding_key() {
    local k
    k=$(_delta_key "" "${1//$'\t'/ }")
    printf '%s' "${k# | }"
}

# _finding_key_legacy TITLE — the key earlier versions wrote: every number
# as "#" (read only to carry their entries over).
_finding_key_legacy() {
    local t="${1//$'\t'/ }"
    t="${t//$'\n'/ }"
    sed -E 's/[0-9]+/#/g' <<< "$t"
}

# _item_key TEXT — TEXT as one item of an entry: "%", the separators of
# entries, fields and items (comma, brackets) and every control character
# (tab, line break, 0x1f, ...) are written as %XX, so two items never get
# the same key and the file stays one entry per line. Byte by byte, the
# same in every locale: a byte of a UTF-8 character ("é", U+0085) is no
# control character and stays as it is.
_item_key() {
    local -x LC_ALL=C
    local t="$1" out="" c i
    if [[ "$t" != *[%,\[\][:cntrl:]]* ]]; then printf '%s' "$t"; return 0; fi
    for (( i = 0; i < ${#t}; i++ )); do
        c="${t:i:1}"
        case "$c" in
            %|,|\[|\]|[[:cntrl:]]) printf -v c '%%%02X' "'$c" ;;
        esac
        out+="$c"
    done
    printf '%s' "$out"
}

# _item_text KEY — the text of an item key (%XX decoded), to show it.
_item_text() {
    local -x LC_ALL=C
    local k="$1"
    [[ "$k" == *%[0-9A-F][0-9A-F]* ]] || { printf '%s' "$k"; return 0; }
    k="${k//\\/\\\\}"
    printf '%b' "${k//%/\\x}" | tr -d '\000-\010\016-\037\177' | tr '\t\r\n\013\014' '     '
}

# _item_key_old KEY — the key earlier versions wrote for the same text
# (tab and line breaks as spaces, "," as ";", brackets as parentheses):
# entries saved by them are carried over (_kept_migrate).
_item_key_old() {
    local t
    [[ "$1" == *%* ]] || { printf '%s' "$1"; return 0; }
    t=$(k="${1//\\/\\\\}"; printf '%b.' "${k//%/\\x}")
    t="${t%.}"
    t="${t//[$'\t\r\n']/ }"
    t="${t//,/;}"; t="${t//\[/(}"; t="${t//\]/)}"
    printf '%s' "$t"
}

# _items_text LIST — the items of a comma-separated list of item keys, as
# text: "a, b".
_items_text() {
    local -a _it=()
    local _p _o=""
    IFS=, read -ra _it <<< "$1"
    for _p in "${_it[@]}"; do [[ -n "$_p" ]] && _o+="${_o:+, }$(_item_text "$_p")"; done
    printf '%s' "$_o"
}

# _kept_base I — finding I's entry key without items: CHECK<TAB>KEY.
_kept_base() { printf '%s\t%s' "${F_CHECK[$1]}" "$(_finding_key "${F_TITLE[$1]}")"; }

# _kept_key I — finding I's key in the file (without the check id).
_kept_key() {
    local k
    k=$(_finding_key "${F_TITLE[$1]}")
    [[ -n "${F_KEYX[$1]:-}" ]] && k+=" [${F_KEYX[$1]}]"
    printf '%s' "$k"
}

# _entry_items KEY — the items of an entry key ("a,b" of "BASE [a,b]").
_entry_items() {
    [[ "$1" == *" ["*"]" ]] || return 0
    local l="${1##* [}"
    printf '%s' "${l%]}"
}

# _csv_has LIST ITEM — ITEM is one of the comma-separated LIST, compared
# byte for byte (a "?", "*" or "[" in an item is a character, not a
# pattern: "a?b" is not "axb").
_csv_has() {
    local -a _ch=()
    local _c
    IFS=, read -ra _ch <<< "$1"
    for _c in "${_ch[@]}"; do [[ "$_c" == "$2" ]] && return 0; done
    return 1
}

# kept_load — read the Expected entries (once STATE_DIR exists). A file that
# is a link, not a regular file, not root's or unreadable is not used, and
# never written ("locked").
kept_load() {
    KEPT=(); KEPT_BAD=0; KEPT_FILE_STATE=missing; KEPT_FILE_WHY=""; KEPT_OLD_KEYS=0; KEPT_KEYS_DONE=()
    KEPT_FILE="${STATE_DIR}/expected"; KEPT_FROM="$KEPT_FILE"
    if [[ ! -e "$KEPT_FILE" && ! -L "$KEPT_FILE" ]] && [[ -e "${STATE_DIR}/kept" || -L "${STATE_DIR}/kept" ]]; then
        KEPT_FROM="${STATE_DIR}/kept"
    fi
    [[ -e "$KEPT_FROM" || -L "$KEPT_FROM" ]] || return 0
    if [[ -L "$KEPT_FROM" ]]; then KEPT_FILE_WHY="a symbolic link"
    elif [[ ! -f "$KEPT_FROM" ]]; then KEPT_FILE_WHY="not a regular file"
    elif [[ "$(_owner "$KEPT_FROM")" != root ]]; then KEPT_FILE_WHY="not owned by root"
    elif ! { : < "$KEPT_FROM"; } 2>/dev/null; then KEPT_FILE_WHY="unreadable"
    fi
    if [[ -n "$KEPT_FILE_WHY" ]]; then
        KEPT_FILE_STATE=locked
        log "expected: ${KEPT_FROM} not used: ${KEPT_FILE_WHY}"
        return 0
    fi
    KEPT_FILE_STATE=ok
    local c k d f v line mk="${STATE_DIR}/expected-keys"
    KEPT_OLD_KEYS=1
    if [[ "$KEPT_FROM" == "$KEPT_FILE" && -f "$mk" && ! -L "$mk" ]]; then
        while IFS= read -r line || [[ -n "$line" ]]; do
            [[ "$line" =~ ^(check_[a-z0-9_]+|all)$ ]] && KEPT_KEYS_DONE["$line"]=1
        done < "$mk"
        # Empty, as an earlier build of this version wrote it: every check.
        [[ ${#KEPT_KEYS_DONE[@]} -eq 0 || -n "${KEPT_KEYS_DONE[all]:-}" ]] && KEPT_OLD_KEYS=0
    fi
    # Fields may be empty; tab is whitespace to "read", which would merge
    # them, so split on a non-whitespace separator. A last line without a
    # line break counts too.
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -n "$line" ]] || continue
        IFS=$'\x1f' read -r c k d f v <<< "${line//$'\t'/$'\x1f'}"
        if ! [[ "$c" =~ ^check_[a-z0-9_]+$ && -n "$k" ]]; then KEPT_BAD=$((KEPT_BAD + 1)); continue; fi
        [[ "$v" =~ ^(high|medium|low)$ ]] || v=""
        KEPT["${c}"$'\t'"${k}"]="${d}"$'\t'"${f}"$'\t'"${v}"
    done < "$KEPT_FROM"
    (( KEPT_BAD == 0 )) || log "expected: ${KEPT_BAD} line(s) of ${KEPT_FROM} could not be read"
    return 0
}

# _kept_save LINE... — write the Expected entries (root only, replaced at
# once). Refused for a locked file and for a line that is not
# CHECK<TAB>KEY<TAB>DATE<TAB>FEATURES<TAB>SEVERITY. The old "kept" file goes
# once its entries are saved in the new one.
_kept_save() {
    [[ -n "$KEPT_FILE" && "$KEPT_FILE_STATE" != locked ]] || return 1
    [[ -L "$KEPT_FILE" ]] && return 1
    [[ -e "$KEPT_FILE" && ! -f "$KEPT_FILE" ]] && return 1
    local line c k d f v tmp fresh=0
    [[ "$KEPT_FILE_STATE" == missing ]] && fresh=1
    for line in "$@"; do
        [[ -n "$line" ]] || continue
        [[ "$line" != *$'\n'* && "${line//[^$'\t']/}" == $'\t\t\t\t' ]] || return 1
        IFS=$'\x1f' read -r c k d f v <<< "${line//$'\t'/$'\x1f'}"
        [[ "$c" =~ ^check_[a-z0-9_]+$ && -n "$k" && "$v" =~ ^(high|medium|low|)$ ]] || return 1
    done
    tmp=$(umask 077; mktemp "${KEPT_FILE}.tmp.XXXXXX") || return 1
    { for line in "$@"; do [[ -z "$line" ]] || printf '%s\n' "$line"; done > "$tmp"; } || { rm -f -- "$tmp"; return 1; }
    mv -fT -- "$tmp" "$KEPT_FILE" || { rm -f -- "$tmp"; return 1; }
    # A file this version starts has no entry of an earlier one: every
    # item is read as it is written from now on.
    (( fresh )) && _kept_keys_mark all
    if [[ "$KEPT_FROM" != "$KEPT_FILE" && -f "$KEPT_FROM" && ! -L "$KEPT_FROM" ]]; then
        rm -f -- "$KEPT_FROM"
        log "expected: the entries of ${KEPT_FROM} are now in ${KEPT_FILE}"
    fi
    KEPT_FROM="$KEPT_FILE"; KEPT_FILE_STATE=ok
    return 0
}

# _kept_old_form CHECK — CHECK's entries may still have items an earlier
# version wrote the old way (_item_key_old): match those too.
_kept_old_form() { (( KEPT_OLD_KEYS )) && [[ -z "${KEPT_KEYS_DONE[$1]:-}" ]]; }

# _kept_keys_mark CHECK... — the entries of CHECKs ("all": of every check)
# are on this version's form: record it in expected-keys. Status 1 when it
# could not be written (they are then matched both ways next time too).
_kept_keys_mark() {
    local mk="${STATE_DIR}/expected-keys" c tmp n=0
    for c in "$@"; do
        [[ "$c" =~ ^(check_[a-z0-9_]+|all)$ && -z "${KEPT_KEYS_DONE[$c]:-}" ]] || continue
        KEPT_KEYS_DONE["$c"]=1; n=$((n + 1))
    done
    [[ -n "${KEPT_KEYS_DONE[all]:-}" ]] && KEPT_OLD_KEYS=0
    (( n > 0 )) || return 0
    if [[ -L "$mk" || ( -e "$mk" && ! -f "$mk" ) ]] \
       || ! tmp=$(umask 077; mktemp "${mk}.tmp.XXXXXX" 2>/dev/null); then
        log "expected: could not write ${mk}"
        return 1
    fi
    if ! { printf '%s\n' "${!KEPT_KEYS_DONE[@]}" | sort > "$tmp"; } 2>/dev/null || ! mv -fT -- "$tmp" "$mk" 2>/dev/null; then
        rm -f -- "$tmp"
        log "expected: could not write ${mk}"
        return 1
    fi
    return 0
}

# _orig_sev I — finding I's severity (an Expected finding keeps its own).
_orig_sev() { printf '%s' "${F_SEV[$1]}"; }

# _sev_allows STORED SEV — a problem marked at STORED severity stays
# Expected at SEV (not more severe; no STORED: always).
_sev_allows() { [[ -z "$1" ]] || (( $(_sev_rank "$2") >= $(_sev_rank "$1") )); }

# _kept_related I — the entries about finding I, one per line as
# "cover<TAB>KEY" (it alone has every item the finding reports now) or
# "sub<TAB>KEY" (an entry of the same problem with other items). Without
# items: the exact key.
_kept_related() {
    [[ ${#KEPT[@]} -gt 0 ]] || return 0
    local base k list p cover
    local -a cur=()
    base=$(_kept_base "$1")
    if [[ -z "${F_KEYX[$1]:-}" ]]; then
        [[ -n "${KEPT[$base]:-}" ]] && printf 'cover\t%s\n' "$base"
        return 0
    fi
    IFS=, read -ra cur <<< "${F_KEYX[$1]}"
    for k in "${!KEPT[@]}"; do
        # $base is a literal prefix (a "*" or "[" in a title is text).
        [[ "$k" == "$base"\ \[*\] ]] || continue
        list=$(_entry_items "$k")
        cover=1
        for p in "${cur[@]}"; do _csv_has "$list" "$p" || { cover=0; break; }; done
        if (( cover )); then printf 'cover\t%s\n' "$k"; else printf 'sub\t%s\n' "$k"; fi
    done
    return 0
}

# _kept_view I — what the entries about finding I add up to, as
# "SEV<TAB>DATE<TAB>ITEMS<TAB>FEATURES" ("-" for none): the most severe
# level one of them accepts (one without a level accepts any: "high"), the
# earliest date, every item and every feature they name.
_kept_view() {
    local kind k ed ef ev sev="" date="" items="" feats=""
    while IFS=$'\t' read -r kind k; do
        [[ -n "$k" ]] || continue
        IFS=$'\x1f' read -r ed ef ev <<< "${KEPT[$k]//$'\t'/$'\x1f'}"
        [[ "$k" == *" ["*"]" ]] && items+="${items:+,}$(_entry_items "$k")"
        [[ -n "$ed" && ( -z "$date" || "$ed" < "$date" ) ]] && date="$ed"
        [[ -n "$ef" && ", ${feats}, " != *", ${ef}, "* ]] && feats+="${feats:+, }${ef}"
        [[ -n "$ev" ]] || ev=high
        [[ -z "$sev" ]] || (( $(_sev_rank "$ev") < $(_sev_rank "$sev") )) && sev="$ev"
    done < <(_kept_related "$1")
    [[ -n "$items" ]] && items=$(tr ',' '\n' <<< "$items" | grep -v '^$' | sort -u | paste -sd, -)
    printf '%s\t%s\t%s\t%s' "${sev:--}" "${date:--}" "${items:--}" "${feats:--}"
}

# _kept_match I — finding I is Expected: an entry accepts its severity now,
# and (for a finding with items) the entries that accept it have every item
# it reports. Prints one of those entries.
_kept_match() {
    local kind k v sev union="" first="" p
    local -a cur=()
    sev=$(_orig_sev "$1")
    while IFS=$'\t' read -r kind k; do
        [[ -n "$k" ]] || continue
        v="${KEPT[$k]##*$'\t'}"
        _sev_allows "$v" "$sev" || continue
        if [[ -z "${F_KEYX[$1]:-}" ]]; then printf '%s' "$k"; return 0; fi
        union+=",$(_entry_items "$k")"
        first="${first:-$k}"
    done < <(_kept_related "$1")
    [[ -n "$first" ]] || return 1
    IFS=, read -ra cur <<< "${F_KEYX[$1]}"
    for p in "${cur[@]}"; do _csv_has "$union" "$p" || return 1; done
    printf '%s' "$first"
}

# _kept_expected_of I — the items of finding I that are Expected (in an
# entry that accepts its severity now), comma-separated.
_kept_expected_of() {
    local kind k v sev union="" p out=""
    local -a cur=()
    [[ -n "${F_KEYX[$1]:-}" ]] || return 0
    sev=$(_orig_sev "$1")
    while IFS=$'\t' read -r kind k; do
        [[ -n "$k" ]] || continue
        v="${KEPT[$k]##*$'\t'}"
        _sev_allows "$v" "$sev" && union+=",$(_entry_items "$k")"
    done < <(_kept_related "$1")
    IFS=, read -ra cur <<< "${F_KEYX[$1]}"
    for p in "${cur[@]}"; do _csv_has "$union" "$p" && out+="${out:+,}${p}"; done
    printf '%s' "$out"
}

# _kept_changed_text I — finding I has entries but counts again: what
# changed since it was marked Expected (it got more severe, new items).
_kept_changed_text() {
    local v d items f sev out="" p
    local -a cur=() new=()
    IFS=$'\t' read -r v d items f <<< "$(_kept_view "$1")"
    sev=$(_orig_sev "$1")
    if [[ "$v" != - ]] && ! _sev_allows "$v" "$sev"; then
        out="it is $(_sev_label "$sev") now, and was marked Expected at $(_sev_label "$v")."
    fi
    if [[ -n "${F_KEYX[$1]:-}" ]]; then
        [[ "$items" == - ]] && items=""
        IFS=, read -ra cur <<< "${F_KEYX[$1]}"
        for p in "${cur[@]}"; do _csv_has "$items" "$p" || new+=("$(_item_text "$p")"); done
        [[ ${#new[@]} -gt 0 ]] && out+="${out:+ }new: $(_join ', ' "${new[@]}")$([[ -n $items ]] && printf ' (Expected: %s)' "$(_items_text "$items")")."
    fi
    [[ -n "$out" ]] || out="it no longer matches what was marked."
    [[ "$d" != - ]] && d=" on ${d}" || d=""
    printf 'Changed since you marked it Expected%s: %s' "$d" "$out"
}

_KEPT_MIGRATE=1     # 0 in a re-check: never write the file there

# _kept_migrate — carry entries of earlier versions over, once: an entry
# without items for a problem that now lists items (the sudo rules, the
# infected files, ...) is not carried over (which items it meant is not
# known; kept_apply notes it on the problem: _kept_itemless_old); an item that is now named with more ("8080/tcp" for a port that is now
# "8080/tcp /usr/bin/node", with its program) becomes the items of this run
# that start with it; an item written the old way (";" for ",", "(" for
# "[", spaces for tabs: _item_key_old) becomes this run's item it stands for;
# an entry under the old key, where every number was "#" ('player#'), moves
# to the problem's key now ('player1') when exactly one problem of this
# run has that old key. Saved at once; nothing else changes.
_kept_migrate() {
    (( _KEPT_MIGRATE && ${#KEPT[@]} > 0 )) && [[ "$KEPT_FILE_STATE" == ok ]] || return 0
    local i base leg old k
    local -A from=() bases_of=() seen=()
    for i in "${!F_TITLE[@]}"; do
        base=$(_kept_base "$i"); leg="${F_CHECK[$i]}"$'\t'"$(_finding_key_legacy "${F_TITLE[$i]}")"
        [[ "$leg" != "$base" && -z "${seen[$base]:-}" ]] && bases_of["$leg"]+="x"
        seen["$base"]=1
    done
    for i in "${!F_TITLE[@]}"; do
        base=$(_kept_base "$i"); leg="${F_CHECK[$i]}"$'\t'"$(_finding_key_legacy "${F_TITLE[$i]}")"
        old=""
        if [[ -n "${KEPT[$base]+x}" ]]; then old="$base"
        elif [[ "$leg" != "$base" && -n "${KEPT[$leg]+x}" && "${bases_of[$leg]:-}" == x ]]; then old="$leg"; fi
        [[ -n "$old" ]] || continue
        if [[ -n "${F_KEYX[$i]:-}" ]]; then
            # An entry without items, for a problem that now lists items:
            # which of them it meant is not known (a listener or rule added
            # since would be one of them), so it covers none. It stays as it
            # is (Settings can remove it); kept_apply notes on the problem
            # that it was marked earlier, so its items can be ticked.
            continue
        elif [[ "$old" != "$base" ]]; then
            from["$base"]="$old"
        fi
    done
    # Items of an earlier version, named with less than now.
    local -A cur=() renamed=()
    local p q n2 changed
    local -a olds=() curs=()
    for i in "${!F_TITLE[@]}"; do
        [[ -n "${F_KEYX[$i]:-}" ]] && cur["$(_kept_base "$i")"]+=",${F_KEYX[$i]}"
    done
    for k in "${!KEPT[@]}"; do
        [[ "$k" == *" ["*"]" ]] || continue
        base="${k% \[*\]}"
        [[ -n "${cur[$base]:-}" ]] || continue
        IFS=, read -ra olds <<< "$(_entry_items "$k")"
        IFS=, read -ra curs <<< "${cur[$base]#,}"
        n2=""; changed=0
        for p in "${olds[@]}"; do
            [[ -n "$p" ]] || continue
            if ! _csv_has "${cur[$base]#,}" "$p"; then
                local hit=""
                # An item an earlier version wrote with ";" for "," (and so
                # on): this run's item with the same text.
                _kept_old_form "${base%%$'\t'*}" && for q in "${curs[@]}"; do
                    [[ "$q" == *%* && "$(_item_key_old "$q")" == "$p" ]] && hit+=",${q}"
                done
                # A short item ("8080/tcp") becomes the one item of this run
                # it starts ("8080/tcp /usr/bin/node"); with two or more (two
                # programs on 8080) it stays, and the problem counts. A
                # container's port was never listed by an earlier version, so
                # the item meant another program: it stays too.
                if [[ -z "$hit" && "$p" != *" "* ]]; then
                    local one="" nm=0
                    for q in "${curs[@]}"; do [[ "${q:0:$(( ${#p} + 1 ))}" == "$p " ]] && ! _ctr_forwarder "${q##*/}" && { one=",${q}"; nm=$((nm + 1)); }; done
                    (( nm == 1 )) && hit="$one"
                fi
                if [[ -n "$hit" ]]; then n2+="$hit"; changed=1; continue; fi
            fi
            n2+=",${p}"
        done
        (( changed )) || continue
        n2=$(tr ',' '\n' <<< "$n2" | grep -v '^$' | sort -u | paste -sd, -)
        renamed["$k"]="${base} [${n2}]"
    done
    for k in "${!renamed[@]}"; do
        KEPT["${renamed[$k]}"]="${KEPT[$k]}"; unset 'KEPT[$k]'
        log "expected: items of an earlier version now read: ${renamed[$k]//$'\t'/ | }"
    done
    if [[ ${#from[@]} -eq 0 && ${#renamed[@]} -eq 0 ]]; then
        _kept_confirm_keys cur
        return 0
    fi
    local -a rows=()
    for base in "${!from[@]}"; do
        old="${from[$base]}"
        [[ -n "${KEPT[$old]+x}" ]] || continue
        KEPT["$base"]="${KEPT[$old]}"
        unset 'KEPT[$old]'
        log "expected: an entry of an earlier version now covers: ${base//$'\t'/ | }"
    done
    for k in "${!KEPT[@]}"; do rows+=("${k}"$'\t'"${KEPT[$k]}"); done
    if _kept_save "${rows[@]}"; then
        _kept_confirm_keys cur
    else
        log "expected: could not save the carried-over entries"
    fi
    return 0
}

# _kept_confirm_keys CURVAR — after _kept_migrate (its entries saved): every
# check that ran whose entries all have items of this version's form is
# recorded as such (_kept_keys_mark). An item is: one this run reports for
# that problem (CURVAR: base -> ",items"), or one with none of the
# characters the old way may stand for (";", "(", ")", "%", a space). A
# SUID file's item ("PATH (owner mode ...)") is confirmed only by being
# found again. Checks that did not run keep the old matching.
_kept_confirm_keys() {
    (( KEPT_OLD_KEYS )) || return 0
    local -n _kc_cur="$1"
    local c i k b p
    local -a _kc_items=() done_now=()
    local -A ran=() unsure=()
    for c in "${!CHECK_STATUS[@]}"; do [[ "${CHECK_STATUS[$c]}" =~ ^(pass|fail)$ ]] && ran["$c"]=1; done
    for i in "${!F_CHECK[@]}"; do [[ -z "${CHECK_STATUS[${F_CHECK[$i]}]+x}" ]] && ran["${F_CHECK[$i]}"]=1; done
    for k in "${!KEPT[@]}"; do
        c="${k%%$'\t'*}"
        [[ -n "${ran[$c]:-}" && "$k" == *" ["*"]" ]] || continue
        b="${k% \[*\]}"
        IFS=, read -ra _kc_items <<< "$(_entry_items "$k")"
        for p in "${_kc_items[@]}"; do
            [[ -n "$p" ]] || continue
            _csv_has "${_kc_cur[$b]:-}" "$p" && continue
            [[ "$p" == *[\;\(\)%\ ]* ]] && { unsure["$c"]=1; break; }
        done
    done
    for c in "${!ran[@]}"; do [[ -n "${unsure[$c]:-}" ]] || done_now+=("$c"); done
    [[ ${#done_now[@]} -gt 0 ]] && _kept_keys_mark "${done_now[@]}"
    return 0
}

# kept_apply — mark the Expected findings: they no longer lower the score,
# are not offered as fixes, and keep everything else (severity, fix,
# details) so that un-marking them in this session brings them back as they
# were. A finding with entries that is not Expected any more gets a line
# saying what changed. Run after the checks, and again (after
# _kept_unapply) when the marks change.
kept_apply() {
    local i d f a p v
    # Detect the features the findings affect once, in this shell, so the
    # lists drawn later (often in subshells) reuse the result.
    for i in "${!F_AFFECT[@]}"; do
        while IFS= read -r a; do
            [[ -n "$a" ]] && feature_status "$(_affect_key "$a")" >/dev/null
        done <<< "${F_AFFECT[$i]}"
    done
    _kept_migrate
    for i in "${!F_SEV[@]}"; do
        F_EXP_NOTE[i]=""
        [[ "${F_STATE[$i]}" =~ ^(open|skipped|failed)$ && "${F_SEV[$i]}" != "info" && "${F_VERIFY[$i]:-}" != "gone" ]] || continue
        if [[ -n "${F_NOEXP[$i]:-}" ]]; then
            _kept_any_entry "$i" && F_EXP_NOTE[i]="$_KEPT_NOEXP_NOTE"
            continue
        fi
        if _kept_match "$i" >/dev/null; then
            IFS=$'\t' read -r v d p f <<< "$(_kept_view "$i")"
            F_EXP_PREV[i]="${F_STATE[$i]}"
            F_EXP_FROM[i]="${v#-}"; F_EXP_DATE[i]="${d#-}"; F_EXP_ITEMS[i]="${p#-}"; F_EXP_FEATS[i]="${f#-}"
            F_STATE[i]="expected"
        elif [[ -n "$(_kept_related "$i")" ]]; then
            F_EXP_NOTE[i]=$(_kept_changed_text "$i")
        elif _kept_itemless_old "$i" > /dev/null; then
            if _fix_lists_items "$i"; then
                F_EXP_NOTE[i]="Marked Expected in an earlier version, which did not list its items: tick the ones that are expected."
            else
                F_EXP_NOTE[i]="Marked Expected in an earlier version; mark it again if it is still expected."
            fi
        fi
    done
    _kept_recount
}

# Said on a problem that cannot be Expected (finding_no_expected) when an
# entry marks it Expected: made before, it no longer counts.
readonly _KEPT_NOEXP_NOTE="Marked Expected before, which no longer applies: this problem cannot be Expected, because it has no list of files (or other items) to tell one occurrence from the next."

# _kept_any_entry I — an entry names finding I's problem (with or without
# items, under its key now or the old all-"#" one).
_kept_any_entry() {
    [[ ${#KEPT[@]} -gt 0 ]] || return 1
    local base leg k
    base=$(_kept_base "$1"); leg="${F_CHECK[$1]}"$'\t'"$(_finding_key_legacy "${F_TITLE[$1]}")"
    [[ -n "${KEPT[$base]+x}" || -n "${KEPT[$leg]+x}" ]] && return 0
    for k in "${!KEPT[@]}"; do [[ "$k" == "$base"\ \[*\] ]] && return 0; done
    return 1
}

# _kept_itemless_old I — finding I lists items, and an entry of an earlier
# version names the problem without items (under its key now or the old
# all-"#" one): it was marked Expected before its items were listed. Prints
# that entry's key.
_kept_itemless_old() {
    [[ -n "${F_KEYX[$1]:-}" ]] || return 1
    local base leg
    base=$(_kept_base "$1"); leg="${F_CHECK[$1]}"$'\t'"$(_finding_key_legacy "${F_TITLE[$1]}")"
    if [[ -n "${KEPT[$base]+x}" ]]; then printf '%s' "$base"
    elif [[ "$leg" != "$base" && -n "${KEPT[$leg]+x}" ]]; then printf '%s' "$leg"
    else return 1
    fi
}

# The fix functions that show a list where items are ticked as Expected
# (they call expected_pick). A fix that starts to call it is added here
# (the smoke test compares this list with the sources). _fix_stale_entries
# is fix_close_ports' way for unused port entries.
readonly -a _ITEM_LIST_FIXES=(
    fix_close_ports _fix_stale_entries fix_firewall_zone fix_containers_localhost fix_flatpak_restrict
    fix_kargs_delete fix_sysctl fix_layered_remove fix_chmod_files
    fix_remove_world_write fix_strip_suid
)

# _fix_lists_items I — finding I's fix shows a list where items are ticked
# as Expected (its function is one of _ITEM_LIST_FIXES).
_fix_lists_items() {
    local fn="${F_FIX[$1]:-}" x
    fn="${fn%% *}"
    [[ -n "$fn" ]] || return 1
    for x in "${_ITEM_LIST_FIXES[@]}"; do [[ "$x" == "$fn" ]] && return 0; done
    return 1
}

# _kept_unapply — every Expected finding back to the state it had.
_kept_unapply() {
    local i
    for i in "${!F_STATE[@]}"; do
        F_EXP_NOTE[i]=""
        [[ "${F_STATE[$i]}" == expected ]] || continue
        F_STATE[i]="${F_EXP_PREV[$i]:-open}"
        F_EXP_PREV[i]=""; F_EXP_FROM[i]=""; F_EXP_DATE[i]=""; F_EXP_ITEMS[i]=""; F_EXP_FEATS[i]=""
    done
    _kept_recount
}

# _kept_recount — a check fails while one of its findings counts (not a
# note, not Expected); otherwise it passes.
_kept_recount() {
    local id i
    local -A bad=()
    for i in "${!F_CHECK[@]}"; do
        [[ "${F_SEV[$i]}" != "info" && "${F_STATE[$i]}" != "expected" ]] && bad["${F_CHECK[$i]}"]=1
    done
    for id in "${!CHECK_STATUS[@]}"; do
        case "${CHECK_STATUS[$id]}" in pass|fail) ;; *) continue ;; esac
        if [[ -n "${bad[$id]:-}" ]]; then
            CHECK_FAILED["$id"]=1; CHECK_STATUS["$id"]="fail"
        else
            unset 'CHECK_FAILED[$id]'; CHECK_STATUS["$id"]="pass"
        fi
    done
    return 0
}

# _expectable I — finding I can be marked Expected (or is): it counts now,
# or it is Expected. Never one that refuses it (finding_no_expected).
_expectable() {
    [[ -z "${F_NOEXP[$1]:-}" ]] || return 1
    [[ "${F_STATE[$1]}" == expected ]] && return 0
    [[ "${F_STATE[$1]}" =~ ^(open|skipped|failed)$ && "${F_SEV[$1]}" != "info" && "${F_VERIFY[$1]:-}" != "gone" ]]
}

# _keep_candidates — the findings the Expected list offers: every problem
# that counts now, and the Expected ones. Prints "INDEX<TAB>on|off" (on:
# Expected now).
_keep_candidates() {
    local i
    for i in "${!F_SEV[@]}"; do
        _expectable "$i" || continue
        if [[ "${F_STATE[$i]}" == expected ]]; then printf '%s\ton\n' "$i"; else printf '%s\toff\n' "$i"; fi
    done
}

# kept_offered — the Expected list has something to show: a problem that
# counts, or an Expected one. (Entries no problem of this run matches are
# listed in Settings.)
kept_offered() { [[ -n "$(_keep_candidates)" ]]; }

# kept_count — how many findings are Expected in this run.
kept_count() {
    local s n=0
    for s in "${F_STATE[@]}"; do [[ "$s" == expected ]] && n=$((n + 1)); done
    echo "$n"
}

# _kept_features I — the features in use (or maybe in use) that finding I's
# fix stops, for the list and the file.
_kept_features() {
    local key name st why mark s out=""
    while IFS=$'\t' read -r key name st why mark s; do
        [[ ( "$st" == in || "$st" == unknown ) && "$mark" == "!" ]] && out+="${out:+, }${name}"
    done < <(affects_list "$1")
    printf '%s' "${out//$'\t'/ }"
}

# _kept_entry_for I — the entry that marks finding I Expected: every item of
# its entries and its own, the most severe level any of them accepted (or
# its own), the earliest date, the features.
_kept_entry_for() {
    local i="$1" items sev date feats vs vd vp vf k today
    today=$(date +%Y-%m-%d)
    items="${F_KEYX[$i]:-},${F_EXP_ITEMS[$i]:-}"
    sev=$(_orig_sev "$i"); date="${F_EXP_DATE[$i]:-$today}"
    feats=$(_kept_features "$i")
    IFS=$'\t' read -r vs vd vp vf <<< "$(_kept_view "$i")"
    for vs in "${F_EXP_FROM[$i]:-}" "${vs#-}"; do
        [[ -n "$vs" ]] && (( $(_sev_rank "$vs") < $(_sev_rank "$sev") )) && sev="$vs"
    done
    [[ "$vd" != - && "$vd" < "$date" ]] && date="$vd"
    [[ "$vp" != - ]] && items+=",${vp}"
    [[ -z "$feats" && "$vf" != - ]] && feats="$vf"
    k=$(_kept_base "$i")
    if [[ -n "${F_KEYX[$i]:-}" ]]; then
        items=$(tr ',' '\n' <<< "$items" | grep -v '^$' | sort -u | paste -sd, -)
        k+=" [${items}]"
    fi
    printf '%s\t%s\t%s\t%s' "$k" "$date" "${feats//$'\t'/ }" "$sev"
}

# expected_change [add I...] [drop I...] — mark findings Expected (add) or
# not any more (drop: every entry about them goes), save, and let it take
# effect at once: score, dashboard and reports. Entries about anything else
# stay as they are, byte for byte. Status 1 when the file could not be
# saved (nothing changed).
expected_change() {
    local mode="" i k kind
    local -a add=() rows=()
    local -A dropk=()
    for i in "$@"; do
        case "$i" in add|drop) mode="$i"; continue ;; esac
        [[ "$i" =~ ^[0-9]+$ && -n "${F_CHECK[$i]:-}" ]] || continue
        [[ "$mode" == add && -n "${F_NOEXP[$i]:-}" ]] && continue
        while IFS=$'\t' read -r kind k; do [[ -n "$k" ]] && dropk["$k"]=1; done < <(_kept_related "$i")
        # An entry of an earlier version without items: replaced by the
        # items marked now (or gone with them).
        k=$(_kept_itemless_old "$i") && dropk["$k"]=1
        [[ "$mode" == add ]] && add+=("$i")
    done
    for k in "${!KEPT[@]}"; do
        [[ -n "${dropk[$k]:-}" ]] && continue
        rows+=("${k}"$'\t'"${KEPT[$k]}")
    done
    for i in "${add[@]}"; do rows+=("$(_kept_entry_for "$i")"); done
    if ! _kept_save "${rows[@]}"; then
        ui_error "Could not save the Expected list in ${KEPT_FILE:-${STATE_DIR}/expected}. Nothing was changed."
        return 1
    fi
    log "expected: ${#add[@]} marked, $(( ${#dropk[@]} )) entr(y/ies) replaced or removed"
    _kept_changed
}

# expected_remove_keys KEY... — remove these entries (Settings), save, and
# let it take effect at once.
expected_remove_keys() {
    local k
    local -a rows=()
    local -A gone=()
    for k in "$@"; do [[ -n "${KEPT[$k]+x}" ]] && gone["$k"]=1; done
    [[ ${#gone[@]} -gt 0 ]] || return 0
    for k in "${!KEPT[@]}"; do
        [[ -n "${gone[$k]:-}" ]] || rows+=("${k}"$'\t'"${KEPT[$k]}")
    done
    if ! _kept_save "${rows[@]}"; then
        ui_error "Could not save the Expected list in ${KEPT_FILE}. Nothing was changed."
        return 1
    fi
    for k in "${!gone[@]}"; do log "expected: removed ${k//$'\t'/ | }"; done
    _kept_changed
}

# _kept_changed — the marks changed: read them again and, once the checks
# ran, let them take effect (score, dashboard, reports).
_kept_changed() {
    kept_load
    (( CHECKS_RAN )) || return 0
    _kept_unapply
    kept_apply
    compute_score
    update_score_now
    _dash_index
    write_reports
}

# _expected_item_saved I ITEM — ITEM of finding I's item list was marked
# Expected earlier, at a severity that still accepts the finding's own: an
# item of a problem that got more severe does not start ticked (ticking it
# again is the new decision, saved at the new severity).
_expected_item_saved() {
    [[ "$1" =~ ^[0-9]+$ && -n "${F_CHECK[$1]:-}" ]] || return 1
    local base k ik sev
    base="$(_kept_base "$1")${_XP_LIST:+ (${_XP_LIST})}"
    ik=$(_item_key "$2")
    sev=$(_orig_sev "$1")
    for k in "${!KEPT[@]}"; do
        # $base is a literal prefix (a "*" or "[" in a title is text).
        [[ "$k" == "$base"\ \[*\] ]] || continue
        # A list apart from the problem's own items ("what stays reachable")
        # does not make it Expected: its ticks are kept whatever the level.
        [[ -n "$_XP_LIST" ]] || _sev_allows "${KEPT[$k]##*$'\t'}" "$sev" || continue
        _csv_has "$(_entry_items "$k")" "$ik" && return 0
        # Saved by an earlier version, the old way (until this version
        # first saves the entries).
        _kept_old_form "${F_CHECK[$1]}" && [[ "$ik" == *%* ]] && _csv_has "$(_entry_items "$k")" "$(_item_key_old "$ik")" && return 0
    done
    return 1
}

_XP_DIRTY=0      # item marks were saved in this fix session
# Ticks of an item list wait here until the fix is applied (review_fixes):
# a fix skipped or cancelled on its "Apply" page saves none of them.
_XP_P_I=""; _XP_P_OFF=""; _XP_P_LIST=""
declare -ga _XP_P_KEYS=()
# A fix whose list is not the problem's own items (the firewall zone's
# "what stays reachable") sets XP_LIST for expected_pick: its ticks are
# remembered under the problem's key with " (XP_LIST)" added, apart from
# the items that make the problem Expected.
_XP_LIST=""

# expected_items_save I OFFERED TICKED... — after the item list of finding
# I's fix: OFFERED (one item per line) were shown, TICKED are Expected.
# Items marked earlier that were not shown stay Expected; shown ones that
# were not ticked are not Expected any more. Status 1 when it could not be
# saved.
expected_items_save() {
    local i="$1" offered="$2" k base t ed ef ev date="" feats="" sev="" today items=""
    shift 2
    [[ "$i" =~ ^[0-9]+$ && -n "${F_CHECK[$i]:-}" ]] || return 0
    [[ -n "$KEPT_FILE" ]] || kept_load
    [[ "$KEPT_FILE_STATE" != locked ]] || return 1
    local -a rows=() old=()
    local -A shown=() want=()
    base="$(_kept_base "$i")${_XP_LIST:+ (${_XP_LIST})}"
    # An item shown is also shown under the key an earlier version wrote
    # for it: unticked now, that old entry goes too.
    while IFS= read -r t; do
        [[ -n "$t" ]] || continue
        t=$(_item_key "$t"); shown["$t"]=1
        _kept_old_form "${F_CHECK[$i]}" && [[ "$t" == *%* ]] && shown["$(_item_key_old "$t")"]=1
    done <<< "$offered"
    for t in "$@"; do [[ -n "$t" ]] && want["$(_item_key "$t")"]=1; done
    for k in "${!KEPT[@]}"; do
        # $base is a literal prefix (a "*" or "[" in a title is text).
        if [[ "$k" != "$base"\ \[*\] ]]; then rows+=("${k}"$'\t'"${KEPT[$k]}"); continue; fi
        IFS=$'\x1f' read -r ed ef ev <<< "${KEPT[$k]//$'\t'/$'\x1f'}"
        [[ -n "$ed" && ( -z "$date" || "$ed" < "$date" ) ]] && date="$ed"
        [[ -z "$feats" ]] && feats="$ef"
        if [[ -z "$ev" ]]; then sev=any
        elif [[ "$sev" != any ]] && { [[ -z "$sev" ]] || (( $(_sev_rank "$ev") < $(_sev_rank "$sev") )); }; then sev="$ev"; fi
        IFS=, read -ra old <<< "$(_entry_items "$k")"
        for t in "${old[@]}"; do [[ -n "$t" && -z "${shown[$t]:-}" ]] && want["$t"]=1; done
    done
    [[ "$sev" == any ]] && sev=""
    if [[ -z "$date" ]]; then
        today=$(date +%Y-%m-%d); date="$today"
        sev=$(_orig_sev "$i"); [[ "$sev" == info ]] && sev=""
    elif [[ -n "$sev" ]] && (( $(_sev_rank "$(_orig_sev "$i")") < $(_sev_rank "$sev") )) && [[ "$(_orig_sev "$i")" != info ]]; then
        # Ticked again at a more severe level (such an item does not start
        # ticked, so the tick is a new choice): Expected at that level.
        sev=$(_orig_sev "$i")
    fi
    items=$(for t in "${!want[@]}"; do printf '%s\n' "$t"; done | sort -u | paste -sd, -)
    [[ -n "$items" ]] && rows+=("${base} [${items}]"$'\t'"${date}"$'\t'"${feats}"$'\t'"${sev}")
    if ! _kept_save "${rows[@]}"; then
        log "expected: could not save the Expected items of \"${F_TITLE[$i]}\""
        return 1
    fi
    log "expected: items of \"${F_TITLE[$i]}\": ${items:-none}"
    _XP_DIRTY=1
    kept_load
}

# expected_pick VAR TEXT TAG ITEM LABEL ON ... — the item list of a fix,
# where a tick means Expected: TAG is the item's tag, ITEM what is saved
# for it, LABEL its line (ui_item) and ON whether it is in use here (then
# it starts ticked, as does an item marked Expected earlier). Saves the
# ticks as Expected items of the finding under review and sets the array
# VAR to the tags that are not ticked: the ones to fix. Status 1 when the
# list was closed. UI_CHOOSE_TITLE and UI_CHOOSE_OK may be set for it.
# XP_FRESH may name tags (space-separated) that are this run's choice only:
# a tick saved earlier for their ITEM does not tick them, and their own
# tick or untick is not saved (nor does it change what was saved for ITEM).
expected_pick() {
    local -n _xp_out="$1"
    local _xp_text="$2" _xp_t _xp_on _xp_offered="" _xp_chosen
    shift 2
    local -a _xp_items=() _xp_tags=() _xp_exp=()
    local -A _xp_key=() _xp_picked=() _xp_fresh=()
    _XP_LIST="${XP_LIST:-}"
    while [[ $# -ge 4 ]]; do
        _xp_on="$4"
        if [[ " ${XP_FRESH:-} " == *" $1 "* ]]; then
            _xp_fresh["$1"]=1
        else
            _expected_item_saved "${CURRENT_FINDING:-x}" "$2" && _xp_on=on
            _xp_offered+="$2"$'\n'
        fi
        _xp_items+=("$1" "$3" "$_xp_on"); _xp_tags+=("$1"); _xp_key["$1"]="$2"
        shift 4
    done
    _xp_out=()
    [[ ${#_xp_tags[@]} -gt 0 ]] || { _XP_LIST=""; return 1; }
    _xp_chosen=$(UI_CHOOSE_ALLOW_NONE=1 UI_CHOOSE_LOWONLY=0 UI_CHOOSE_KEEP=1 UI_CHOOSE_OK="${UI_CHOOSE_OK:-Fix the others}" \
        ui_checklist "$_xp_text" "${_xp_items[@]}") || { _XP_LIST=""; return 1; }
    while IFS= read -r _xp_t; do [[ -n "$_xp_t" ]] && _xp_picked["$_xp_t"]=1; done <<< "$_xp_chosen"
    for _xp_t in "${_xp_tags[@]}"; do
        if [[ -z "${_xp_picked[$_xp_t]:-}" ]]; then _xp_out+=("$_xp_t")
        elif [[ -z "${_xp_fresh[$_xp_t]:-}" ]]; then _xp_exp+=("${_xp_key[$_xp_t]}"); fi
    done
    if [[ ${#_xp_out[@]} -eq 0 ]]; then
        # Everything ticked: there is nothing to apply, so the main button
        # was the person's yes.
        if ! expected_items_save "${CURRENT_FINDING:-x}" "$_xp_offered" "${_xp_exp[@]}"; then
            _XP_LIST=""
            ui_error "Could not save the Expected list in ${KEPT_FILE:-${STATE_DIR}/expected}. Nothing was changed."
            return 1
        fi
    else
        # Saved once the fix is applied (_expected_pending_commit).
        _XP_P_I="${CURRENT_FINDING:-x}"; _XP_P_OFF="$_xp_offered"; _XP_P_KEYS=("${_xp_exp[@]}"); _XP_P_LIST="$_XP_LIST"
    fi
    _XP_LIST=""
    return 0
}

# _expected_pending_commit / _expected_pending_drop — the ticks of the last
# item list: saved (the fix was applied) or forgotten.
_expected_pending_commit() {
    _XP_LIST="$_XP_P_LIST"
    if [[ -n "$_XP_P_I" ]] && ! expected_items_save "$_XP_P_I" "$_XP_P_OFF" "${_XP_P_KEYS[@]}"; then
        ui_error "The fix was applied, but the items ticked as Expected could not be saved in ${KEPT_FILE:-${STATE_DIR}/expected}: they count again at the next check-up."
    fi
    _XP_LIST=""
    _expected_pending_drop
}
_expected_pending_drop() { _XP_P_I=""; _XP_P_OFF=""; _XP_P_KEYS=(); _XP_P_LIST=""; }

# _expected_pick_text WHAT — the line under an item list's own text.
_expected_pick_text() {
    printf 'A ticked item is Expected: it stays as it is and no longer counts. Every other item %s.' "$1"
}

# manage_expected — the Expected list (the dashboard's "Expected…"): every
# problem that counts and every Expected one; ticked means Expected. Saved
# and in effect at once.
manage_expected() {
    local -a items=() picked=() offered=()
    local i on row note
    while IFS=$'\t' read -r i on; do
        [[ -n "$i" ]] || continue
        row="$(_sev_label "$(_orig_sev "$i")") · ${F_TITLE[$i]//$'\n'/ }"
        note="${CHECK_TITLE[${F_CHECK[$i]}]:-${F_CHECK[$i]}}"
        [[ "$on" == on && -n "${F_EXP_DATE[$i]:-}" ]] && note+=" · Expected since ${F_EXP_DATE[$i]}"
        [[ -n "${F_EXP_NOTE[$i]:-}" ]] && note+=" · ${F_EXP_NOTE[$i]}"
        items+=("$i" "$(ui_item "$row" "$note")" "$on")
        offered+=("$i")
    done < <(_keep_candidates)
    if [[ ${#items[@]} -eq 0 ]]; then
        ui_msg "There is nothing to mark Expected: no problem counts in this check-up."
        return 0
    fi
    local out
    out=$(UI_CHOOSE_TITLE="Expected problems" UI_CHOOSE_OK="Save" UI_CHOOSE_ALLOW_NONE=1 UI_CHOOSE_NOTE=0 UI_CHOOSE_LOWONLY=0 \
        ui_checklist "<html><h3>Expected problems</h3><p>Tick the problems that are how you want this PC to be. An Expected problem does not lower the score and is not offered as a fix, in this check-up and in later ones; it is still listed with its check. It counts again if it gets worse (more severe, or a new port or item).</p><p>Untick one to count it again.</p></html>" "${items[@]}") || return 0
    mapfile -t picked <<< "$out"
    local -A want=() is_offered=()
    local -a add=() unmark=()
    for i in "${offered[@]}"; do is_offered["$i"]=1; done
    for i in "${picked[@]}"; do [[ "$i" =~ ^[0-9]+$ && -n "${is_offered[$i]:-}" ]] && want["$i"]=1; done
    for i in "${offered[@]}"; do
        if [[ -n "${want[$i]:-}" ]]; then [[ "${F_STATE[$i]}" == expected ]] || add+=("$i")
        elif [[ "${F_STATE[$i]}" == expected ]]; then unmark+=("$i"); fi
    done
    [[ ${#add[@]} -gt 0 || ${#unmark[@]} -gt 0 ]] || return 0
    expected_change drop "${unmark[@]}" add "${add[@]}" || return 0
    ui_msg "Saved: $(kept_count) problem(s) are Expected. The score and the report are updated."
}

# ---- the list of entries (Settings) ----
declare -ga _XR_ORDER=()            # row ids, in display order
declare -gA _XR_KEYS=() _XR_TITLE=() _XR_CHECK=() _XR_SINCE=() _XR_ITEMS=() _XR_STATUS=()

_XR_SIG=""                          # what the rows were built from
# _expected_rows — one row per problem the entries are about (entries of
# one check and title together), also for entries no finding of this run
# matches. Built in the calling shell: the answer is checked against it.
# Built again only when anything a row is made from changed since: the
# entries, the findings (check, title, items, state, note) or the checks.
_expected_rows() {
    [[ -n "$KEPT_FILE" ]] || kept_load
    local sig
    sig="${KEPT_FILE}|${CHECKS_RAN}|${CHECK_ORDER[*]}"$'\x1e'"${!KEPT[*]}"$'\x1e'"${KEPT[*]}"$'\x1e'"${F_TITLE[*]}"$'\x1e'"${F_STATE[*]}"$'\x1e'"${F_EXP_NOTE[*]}"$'\x1e'"${F_VERIFY[*]}"
    # With the indexes: the items of a finding moved to another index (a
    # sparse list) are another row.
    sig+=$'\x1e'"${!F_CHECK[*]}|${F_CHECK[*]:-}"$'\x1e'"${!F_KEYX[*]}|${F_KEYX[*]:-}"$'\x1e'"${!CHECK_TITLE[*]}"$'\x1e'"${CHECK_TITLE[*]}"
    [[ -n "$_XR_SIG" && "$sig" == "$_XR_SIG" ]] && return 0
    _XR_SIG="$sig"
    _XR_ORDER=(); _XR_KEYS=(); _XR_TITLE=(); _XR_CHECK=(); _XR_SINCE=(); _XR_ITEMS=(); _XR_STATUS=()
    local k c base ed ef ev id n=0 i st items
    local -A group=() first=()
    local -a bases=()
    for k in "${!KEPT[@]}"; do
        base="${k% \[*\]}"
        [[ -n "${group[$base]+x}" ]] || bases+=("$base")
        group["$base"]+="${k}"$'\n'
    done
    while IFS= read -r base; do
        [[ -n "$base" ]] || continue
        id="x${n}"; n=$((n + 1))
        c="${base%%$'\t'*}"
        _XR_ORDER+=("$id"); _XR_KEYS["$id"]="${group[$base]%$'\n'}"
        _XR_CHECK["$id"]="${CHECK_TITLE[$c]:-Unknown check (${c})}"
        _XR_TITLE["$id"]="${base#*$'\t'}"; _XR_TITLE["$id"]="${_XR_TITLE[$id]//#/…}"
        items=""; _XR_SINCE["$id"]=""
        while IFS= read -r k; do
            [[ -n "$k" ]] || continue
            IFS=$'\x1f' read -r ed ef ev <<< "${KEPT[$k]//$'\t'/$'\x1f'}"
            [[ -n "$ed" && ( -z "${_XR_SINCE[$id]}" || "$ed" < "${_XR_SINCE[$id]}" ) ]] && _XR_SINCE["$id"]="$ed"
            [[ "$k" == *" ["*"]" ]] && items+="${items:+,}$(_entry_items "$k")"
        done <<< "${group[$base]}"
        [[ -n "$items" ]] && items=$(tr ',' '\n' <<< "$items" | grep -v '^$' | sort -u | paste -sd, -)
        _XR_ITEMS["$id"]=$(_items_text "$items")
        st=""
        if (( CHECKS_RAN )); then
            for i in "${!F_CHECK[@]}"; do
                [[ "$(_kept_base "$i")" == "$base" ]] || continue
                _XR_TITLE["$id"]="${F_TITLE[$i]//$'\n'/ }"
                if [[ "${F_STATE[$i]}" == expected ]]; then st="Expected: it does not lower the score in this check-up."
                elif [[ -n "${F_EXP_NOTE[$i]:-}" ]]; then st="Counts again. ${F_EXP_NOTE[$i]}"
                elif [[ "${F_STATE[$i]}" == fixed || "${F_VERIFY[$i]:-}" == gone ]]; then st="Fixed in this check-up. It applies again if the problem comes back."
                elif [[ -z "${F_KEYX[$i]:-}" && -n "$items" ]]; then st="Remembered for its fix: these stay as they are when it runs."
                else st="Found in this check-up."; fi
                break
            done
            if [[ -z "$st" && "$base" == *" (what stays reachable)" ]]; then
                st="Remembered for a fix's list: what is ticked there the next time."
            fi
            if [[ -z "$st" ]]; then
                if ! _known_check "$c"; then st="This version of Security Check has no such check (an update renamed or removed it)."
                elif [[ " ${CHECK_ORDER[*]} " != *" $c "* ]]; then st="Not checked in this check-up."
                else st="Not found in this check-up. It applies again if the problem comes back."; fi
            fi
        else
            st="Shown with its problem after a check-up."
        fi
        _XR_STATUS["$id"]="$st"
    done < <(for base in "${bases[@]}"; do printf '%s\n' "$base"; done | sort)
    return 0
}

# _expected_rows_json — the rows as a JSON list (for Settings).
_expected_rows_json() {
    local id out=""
    for id in "${_XR_ORDER[@]}"; do
        out+="${out:+,}{\"id\":$(_json_str "$id"),\"title\":$(_json_str "${_XR_TITLE[$id]}"),\"check\":$(_json_str "${_XR_CHECK[$id]}")"
        out+=",\"since\":$(_json_str "${_XR_SINCE[$id]}"),\"items\":$(_json_str "${_XR_ITEMS[$id]}"),\"status\":$(_json_str "${_XR_STATUS[$id]}")}"
    done
    printf '[%s]' "$out"
}

# expected_remove_rows ID... — remove the entries of these rows (only ids
# _expected_rows made).
expected_remove_rows() {
    local id k
    local -a keys=()
    for id in "$@"; do
        [[ "$id" =~ ^x[0-9]{1,5}$ && -n "${_XR_KEYS[$id]+x}" ]] || continue
        while IFS= read -r k; do [[ -n "$k" ]] && keys+=("$k"); done <<< "${_XR_KEYS[$id]}"
    done
    [[ ${#keys[@]} -gt 0 ]] || return 0
    expected_remove_keys "${keys[@]}"
}
