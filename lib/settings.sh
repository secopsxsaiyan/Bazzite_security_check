# shellcheck shell=bash
# Settings: the theme of Security Check's windows, whether to look for a
# new release at start, and whether ClamAV gets extra (third-party)
# signatures. Kept in $STATE_DIR/settings.conf (root's); only known keys
# with valid values are read back.

readonly APP_REPO="secopsxsaiyan/Bazzite_security_check"
UI_THEME="system"      # system | light | dark
UPDATE_CHECK=0         # 1: look for a new release when an interactive run starts
# 1: the deep check offers to add free third-party signature lists to
# freshclam.conf (Sanesecurity through mirror.seichter.de, InterServer: no
# formal licence and not signature-verified, so only when the user asks for
# them); 0 and they were added: it offers to take them out. See
# _clamav_extra_check.
CLAMAV_EXTRA_SIGS=0

_settings_file() { printf '%s/settings.conf' "$STATE_DIR"; }

load_settings() {
    local f key val
    f=$(_settings_file)
    [[ -f "$f" && ! -L "$f" && "$(_owner "$f")" == "root" ]] || return 0
    while IFS='=' read -r key val; do
        case "$key" in
            THEME)        [[ "$val" =~ ^(system|light|dark)$ ]] && UI_THEME="$val" ;;
            UPDATE_CHECK) [[ "$val" =~ ^[01]$ ]] && UPDATE_CHECK="$val" ;;
            CLAMAV_EXTRA_SIGS) [[ "$val" =~ ^[01]$ ]] && CLAMAV_EXTRA_SIGS="$val" ;;
        esac
    done < "$f"
    return 0
}

# save_settings — written to a new file of its own in STATE_DIR (mktemp: a
# file or link already there under a fixed name is never written through)
# and then put in place (mv -T: never into a folder of that name).
save_settings() {
    local f tmp
    f=$(_settings_file)
    tmp=$(mktemp "${STATE_DIR}/settings.conf.XXXXXX") || return 1
    if printf 'THEME=%s\nUPDATE_CHECK=%s\nCLAMAV_EXTRA_SIGS=%s\n' "$UI_THEME" "$UPDATE_CHECK" "$CLAMAV_EXTRA_SIGS" > "$tmp" \
       && mv -fT -- "$tmp" "$f"; then
        return 0
    fi
    rm -f -- "$tmp"
    return 1
}

# _json KEY VALUE... — a JSON object of string values (for the front end).
_json() {
    python3 -I -c 'import json, sys; a = sys.argv[1:]; print(json.dumps(dict(zip(a[::2], a[1::2]))))' "$@"
}

# _settings_input — the settings window's input (JSON): the version, the
# settings and the Expected entries (each removable).
_settings_input() {
    _expected_rows
    python3 -I -c '
import json, sys
a = sys.argv[1:]
d = dict(zip(a[:10:2], a[1:10:2]))
d["expected"] = json.loads(a[10])
print(json.dumps(d))' version "$SCRIPT_VERSION" repo "$APP_REPO" theme "$UI_THEME" update_check "$UPDATE_CHECK" \
        extra_sigs "$CLAMAV_EXTRA_SIGS" "$(_expected_rows_json)"
}

# _settings_answer JSON — the settings window's answer, checked: prints
# "THEME UPDATE_CHECK EXTRA_SIGS ACTION", then the Expected rows to remove,
# one per line (status 1 for anything else). The caller keeps only rows it
# offered.
_settings_answer() {
    python3 -I -c '
import json, re, sys
try:
    d = json.loads(sys.argv[1])
except ValueError:
    sys.exit(1)
if not isinstance(d, dict):
    sys.exit(1)
t, c, x, a = d.get("theme"), d.get("update_check"), d.get("extra_sigs"), d.get("action")
r = d.get("remove_expected", [])
if t not in ("system", "light", "dark") or not isinstance(c, bool) or not isinstance(x, bool) or a not in ("save", "update"):
    sys.exit(1)
if not isinstance(r, list) or len(r) > 5000 or not all(isinstance(e, str) and re.fullmatch(r"x[0-9]{1,5}", e) for e in r):
    sys.exit(1)
print(t, int(c), int(x), a)
for e in dict.fromkeys(r):
    print(e)' "$1"
}

# run_settings — show the settings, save them, and install an update when
# asked to. The Kirigami window when it can run, else kdialog questions.
run_settings() {
    local out rc theme check extra action
    local -a ans=() remove=()
    _expected_rows
    out=$(ui_app settings "$(_settings_input)")
    rc=$?
    [[ $rc -eq 3 ]] && _QML_OK=no
    if [[ $rc -eq 0 ]]; then
        if mapfile -t ans < <(_settings_answer "$out") && [[ -n "${ans[0]:-}" ]]; then
            read -r theme check extra action <<< "${ans[0]}"
            remove=("${ans[@]:1}")
        else
            log "settings: front-end answer rejected; asking with kdialog"
            _QML_OK=no; rc=3
        fi
    fi
    if [[ $rc -eq 0 ]]; then
        :
    elif [[ $rc -eq 3 || $rc -eq 4 ]]; then
        # No Kirigami front end here (4: not tried).
        theme=$(ui_radiolist "Theme of Security Check's windows:" \
            system "Follow the system" "$([[ $UI_THEME == system ]] && echo on || echo off)" \
            light "Light" "$([[ $UI_THEME == light ]] && echo on || echo off)" \
            dark "Dark" "$([[ $UI_THEME == dark ]] && echo on || echo off)") || return 0
        check=0
        ui_yesno "Look for a new release of Security Check when it starts?" "Yes" "No" \
            "$([[ $UPDATE_CHECK -eq 1 ]] && echo y || echo n)" && check=1
        extra=0
        ui_yesno "Use extra virus signatures (third-party, free, opt-in)? Now: $([[ $CLAMAV_EXTRA_SIGS -eq 1 ]] && echo on || echo off).

Adds free signature lists from Sanesecurity (through its mirror
mirror.seichter.de) and InterServer (sigs.interserver.net) to ClamAV's own
(set up by the fixes of the deep check). They find more phishing, scams and
known malware files, but have no formal licence (Sanesecurity's are
donation-ware) and can give more false alarms.

They are not signature-verified: freshclam does not check where they come
from, so those two servers are trusted as they are. No ignore list (such
as Sanesecurity's sigwhitelist.ign2) is added: one could switch detections
off. Turned off again, the deep check offers to take them out." "Yes" "No" \
            "$([[ $CLAMAV_EXTRA_SIGS -eq 1 ]] && echo y || echo n)" && extra=1
        action=save
        ui_yesno "Check for an update now? (Security Check ${SCRIPT_VERSION})" "Check now" "Not now" "n" && action=update
        # The Expected entries, each removable (also those no problem of
        # this check-up matches).
        if [[ ${#_XR_ORDER[@]} -gt 0 ]]; then
            local id
            local -a items=()
            for id in "${_XR_ORDER[@]}"; do
                items+=("$id" "$(ui_item "${_XR_TITLE[$id]}" "${_XR_CHECK[$id]}${_XR_ITEMS[$id]:+ · ${_XR_ITEMS[$id]}}${_XR_SINCE[$id]:+ · since ${_XR_SINCE[$id]}} · ${_XR_STATUS[$id]}")" off)
            done
            mapfile -t remove < <(UI_CHOOSE_TITLE="Expected problems" UI_CHOOSE_OK="Remove" UI_CHOOSE_ALLOW_NONE=1 UI_CHOOSE_NOTE=0 UI_CHOOSE_LOWONLY=0 \
                ui_checklist "<html><h3>Expected problems</h3><p>Tick the entries to remove: their problems count again. Leave them unticked to keep them.</p></html>" "${items[@]}")
        fi
    else
        return 0
    fi
    UI_THEME="$theme"; UPDATE_CHECK="$check"; CLAMAV_EXTRA_SIGS="$extra"
    save_settings
    ui_theme_changed
    log "settings: theme=${UI_THEME} update_check=${UPDATE_CHECK} extra_sigs=${CLAMAV_EXTRA_SIGS}"
    [[ ${#remove[@]} -gt 0 && -n "${remove[0]}" ]] && expected_remove_rows "${remove[@]}"
    [[ "$action" == update ]] && { update_run; [[ $? -eq 10 ]] && exit 0; }
    return 0
}
