# shellcheck shell=bash
# Settings: the theme of Security Check's windows and whether to look for a
# new release at start. Kept in $STATE_DIR/settings.conf (root's); only
# known keys with valid values are read back.

readonly APP_REPO="secopsxsaiyan/Bazzite_security_check"
UI_THEME="system"      # system | light | dark
UPDATE_CHECK=0         # 1: look for a new release when an interactive run starts

_settings_file() { printf '%s/settings.conf' "$STATE_DIR"; }

load_settings() {
    local f key val
    f=$(_settings_file)
    [[ -f "$f" && ! -L "$f" && "$(_owner "$f")" == "root" ]] || return 0
    while IFS='=' read -r key val; do
        case "$key" in
            THEME)        [[ "$val" =~ ^(system|light|dark)$ ]] && UI_THEME="$val" ;;
            UPDATE_CHECK) [[ "$val" =~ ^[01]$ ]] && UPDATE_CHECK="$val" ;;
        esac
    done < "$f"
    return 0
}

save_settings() {
    local f
    f=$(_settings_file)
    printf 'THEME=%s\nUPDATE_CHECK=%s\n' "$UI_THEME" "$UPDATE_CHECK" > "$f.tmp" && mv -f -- "$f.tmp" "$f"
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
d = dict(zip(a[:8:2], a[1:8:2]))
d["expected"] = json.loads(a[8])
print(json.dumps(d))' version "$SCRIPT_VERSION" repo "$APP_REPO" theme "$UI_THEME" update_check "$UPDATE_CHECK" "$(_expected_rows_json)"
}

# _settings_answer JSON — the settings window's answer, checked: prints
# "THEME UPDATE_CHECK ACTION", then the Expected rows to remove, one per
# line (status 1 for anything else). The caller keeps only rows it offered.
_settings_answer() {
    python3 -I -c '
import json, re, sys
try:
    d = json.loads(sys.argv[1])
except ValueError:
    sys.exit(1)
if not isinstance(d, dict):
    sys.exit(1)
t, c, a = d.get("theme"), d.get("update_check"), d.get("action")
r = d.get("remove_expected", [])
if t not in ("system", "light", "dark") or not isinstance(c, bool) or a not in ("save", "update"):
    sys.exit(1)
if not isinstance(r, list) or len(r) > 5000 or not all(isinstance(x, str) and re.fullmatch(r"x[0-9]{1,5}", x) for x in r):
    sys.exit(1)
print(t, int(c), a)
for x in dict.fromkeys(r):
    print(x)' "$1"
}

# run_settings — show the settings, save them, and install an update when
# asked to. The Kirigami window when it can run, else kdialog questions.
run_settings() {
    local out rc theme check action
    local -a ans=() remove=()
    _expected_rows
    out=$(ui_app settings "$(_settings_input)")
    rc=$?
    [[ $rc -eq 3 ]] && _QML_OK=no
    if [[ $rc -eq 0 ]]; then
        if mapfile -t ans < <(_settings_answer "$out") && [[ -n "${ans[0]:-}" ]]; then
            read -r theme check action <<< "${ans[0]}"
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
    UI_THEME="$theme"; UPDATE_CHECK="$check"
    save_settings
    ui_theme_changed
    log "settings: theme=${UI_THEME} update_check=${UPDATE_CHECK}"
    [[ ${#remove[@]} -gt 0 && -n "${remove[0]}" ]] && expected_remove_rows "${remove[@]}"
    [[ "$action" == update ]] && { update_run; [[ $? -eq 10 ]] && exit 0; }
    return 0
}
