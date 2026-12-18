# shellcheck shell=bash
# Settings: the theme of Security Check's windows, whether to look for a
# new release at start, and whether ClamAV gets extra (third-party)
# signatures. Kept in $STATE_DIR/settings.conf (root's); only known keys
# with valid values are read back.

readonly APP_REPO="secopsxsaiyan/Bazzite_security_check"
UI_THEME="system"      # system | light | dark
UPDATE_CHECK=0         # 1: look for a new release when an interactive run starts
# 1: the deep check offers to add free third-party signature lists to
# freshclam.conf (Sanesecurity, InterServer: no formal licence, so only
# when the user asks for them); 0 and they were added: it offers to take
# them out. See _clamav_extra_check.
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

save_settings() {
    local f
    f=$(_settings_file)
    printf 'THEME=%s\nUPDATE_CHECK=%s\nCLAMAV_EXTRA_SIGS=%s\n' "$UI_THEME" "$UPDATE_CHECK" "$CLAMAV_EXTRA_SIGS" > "$f.tmp" && mv -f -- "$f.tmp" "$f"
}

# _json KEY VALUE... — a JSON object of string values (for the front end).
_json() {
    python3 -I -c 'import json, sys; a = sys.argv[1:]; print(json.dumps(dict(zip(a[::2], a[1::2]))))' "$@"
}

# _settings_answer JSON — the settings window's answer, checked: prints
# "THEME UPDATE_CHECK EXTRA_SIGS ACTION" (status 1 for anything else).
_settings_answer() {
    python3 -I -c '
import json, sys
try:
    d = json.loads(sys.argv[1])
except ValueError:
    sys.exit(1)
if not isinstance(d, dict):
    sys.exit(1)
t, c, x, a = d.get("theme"), d.get("update_check"), d.get("extra_sigs"), d.get("action")
if t not in ("system", "light", "dark") or not isinstance(c, bool) or not isinstance(x, bool) or a not in ("save", "update"):
    sys.exit(1)
print(t, int(c), int(x), a)' "$1"
}

# run_settings — show the settings, save them, and install an update when
# asked to. The Kirigami window when it can run, else kdialog questions.
run_settings() {
    local out rc theme check extra action
    out=$(ui_app settings "$(_json version "$SCRIPT_VERSION" repo "$APP_REPO" theme "$UI_THEME" update_check "$UPDATE_CHECK" extra_sigs "$CLAMAV_EXTRA_SIGS")")
    rc=$?
    [[ $rc -eq 3 ]] && _QML_OK=no
    if [[ $rc -eq 0 ]] && ! read -r theme check extra action < <(_settings_answer "$out"); then
        log "settings: front-end answer rejected; asking with kdialog"
        _QML_OK=no; rc=3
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

Adds free signature lists from Sanesecurity and InterServer to ClamAV's own
(set up by the fixes of the deep check). They find more phishing, scams and
known malware files, but have no formal licence (Sanesecurity's are
donation-ware) and can give more false alarms. Turned off again, the deep
check offers to take them out." "Yes" "No" \
            "$([[ $CLAMAV_EXTRA_SIGS -eq 1 ]] && echo y || echo n)" && extra=1
        action=save
        ui_yesno "Check for an update now? (Security Check ${SCRIPT_VERSION})" "Check now" "Not now" "n" && action=update
    else
        return 0
    fi
    UI_THEME="$theme"; UPDATE_CHECK="$check"; CLAMAV_EXTRA_SIGS="$extra"
    save_settings
    ui_theme_changed
    log "settings: theme=${UI_THEME} update_check=${UPDATE_CHECK} extra_sigs=${CLAMAV_EXTRA_SIGS}"
    [[ "$action" == update ]] && { update_run; [[ $? -eq 10 ]] && exit 0; }
    return 0
}
