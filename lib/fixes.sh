# shellcheck shell=bash
# Offering fixes: the person picks fixes from a list, then each one is shown
# with what it changes (now -> after), its side effects, the exact commands
# and how to undo it, and runs only after it is confirmed. Applied fixes are
# checked again, so the dashboard and report say whether they worked. Every
# applied fix leaves an undo step in $STATE_DIR/undo/<run>/ (see --undo).

CURRENT_FINDING=""
FIX_APPLIED=0; FIX_SKIPPED=0; FIX_FAILED=0
NEEDS_REBOOT=0
declare -ga REBOOT_REASONS=()
declare -gA REBOOT_OF=()        # finding -> the reboot reason its fix added
declare -ga SESSION_DONE=()     # findings reviewed in the current fix session
# A fix function whose outcome depends on choices the person made in it (the
# firewall services, which packages) sets these before apply_change.
CHANGE_AFTER=""
declare -ga CHANGE_WARN=()
# A fix that changes only some of its problem's items (the others ticked as
# Expected) sets CHANGE_AFFECT_SET=1 and CHANGE_AFFECT to what those items
# affect ("KEY|sentence" lines, as finding_affects): the Apply page shows
# that, not everything the problem touches.
CHANGE_AFFECT=""; CHANGE_AFFECT_SET=0

# ====================== INTERRUPTIONS ======================
# A fix runs in its own session (see _no_tty), so Ctrl-C, a closed terminal
# or a kill of this tool does not stop it: it runs to its end. The tool must
# then still be there to write the undo step. Between _signals_hold and
# _signals_release a signal is only noted; it takes effect at the release.
_SIGNALS_HELD=0
_SIGNAL_PENDING=0

_on_signal() {
    if [[ $_SIGNALS_HELD -gt 0 ]]; then
        _SIGNAL_PENDING=1
        return 0
    fi
    _PROGRESS_STEPS=0
    ui_progress_stop
    echo
    print_status "WARN" "Interrupted."
    exit 130
}

_signals_hold() { _SIGNALS_HELD=$((_SIGNALS_HELD + 1)); }

_signals_release() {
    [[ $_SIGNALS_HELD -gt 0 ]] && _SIGNALS_HELD=$((_SIGNALS_HELD - 1))
    if [[ $_SIGNALS_HELD -eq 0 && $_SIGNAL_PENDING -eq 1 ]]; then
        _SIGNAL_PENDING=0
        _on_signal
    fi
    return 0
}

# ====================== CHMOD AS ROOT ======================
# Shell functions for fix and undo scripts that change a file's mode as
# root. A path is only as fixed as the folders above it: an account that
# owns one of them can swap it for a link, and the chmod (or, days later,
# its undo) would then land on a file of that account's choosing.
# _root_chmod MODE PATH therefore changes PATH only when every folder above
# it is a real folder that root alone can change (a shared folder like /tmp
# does not count: the file's owner can replace the file there).
readonly _ROOT_CHMOD_FN='# chmod as administrator, only where no other account can swap the file.
_root_only_above() {
    local d="" rest s
    case "$1" in /*) rest="${1#/}" ;; *) return 1 ;; esac
    while :; do
        s=$(stat -c "%u %a %F" -- "${d:-/}" 2>/dev/null) || s=""
        case "$s" in
            "0 "*" directory")
                s="${s#0 }"; s="0${s%% *}"
                [ $(( s & 022 )) -eq 0 ] || s="" ;;
            *) s="" ;;
        esac
        [ -n "$s" ] || { echo "not changed: $1 (the folder ${d:-/} can be changed by another account; do it by hand)" >&2; return 1; }
        case "$rest" in */*) d="$d/${rest%%/*}"; rest="${rest#*/}" ;; *) return 0 ;; esac
    done
}
_root_chmod() {
    # The folder rule (_root_only_above) is what keeps a normal account
    # from swapping the file for a link between the -L test and chmod:
    # only root can change a folder above it.
    _root_only_above "$2" || return 1
    [ ! -L "$2" ] || { echo "not changed: $2 (it is a link now)" >&2; return 1; }
    chmod "$1" -- "$2"
}'
# The tool itself uses _root_only_above to leave such files out of a fix.
eval "$_ROOT_CHMOD_FN"

# _chmod_lines OWNER NEWMODE OLDMODE PATH — set _CL_FIX and _CL_UNDO to the
# lines that change PATH's mode and put it back: as the owner for a file of
# a normal account (which can then do no more than that account could), as
# root through _root_chmod otherwise. _CL_ROOT is 1 when the lines need
# _ROOT_CHMOD_FN in front of the script.
_chmod_lines() {
    local u="$1" new="$2" old="$3" p="$4"
    if [[ -n "$u" && "$u" != "root" && "$u" != "UNKNOWN" ]]; then
        _CL_FIX="[ -L $(_q "$p") ] || runuser -u $(_q "$u") -- chmod $(_q "$new") -- $(_q "$p")"
        _CL_UNDO="[ -L $(_q "$p") ] || runuser -u $(_q "$u") -- chmod $(_q "$old") -- $(_q "$p")"
        _CL_ROOT=0
    else
        _CL_FIX="_root_chmod $(_q "$new") $(_q "$p")"
        _CL_UNDO="_root_chmod $(_q "$old") $(_q "$p")"
        _CL_ROOT=1
    fi
}

# _chmod_by_hand OWNER PATH — PATH exists and its mode would be changed as
# root, but an account other than root can change a folder above it: the
# tool leaves it to the person.
_chmod_by_hand() {
    [[ -n "$1" && "$1" != "root" && "$1" != "UNKNOWN" ]] && return 1
    [[ -e "$2" || -L "$2" ]] || return 1
    ! _root_only_above "$2" 2>/dev/null
}

# ====================== BACKUPS ======================
# _bk_path FILE — where this run keeps the backup of FILE for the fix under
# review (one folder per finding, so two fixes touching the same file each
# keep their own "before" copy and undo in the right order).
_bk_path() { printf '%s/backups/%s/f%s%s' "$STATE_DIR" "$RUN_ID" "${CURRENT_FINDING:-0}" "$1"; }

# _root_dir_check DIR — a shell test (for the lines below) that DIR and
# every folder above it, up to /, is a real folder only root can change:
# owned by root, not writable by group or others (a shared folder like /tmp,
# sticky or not, does not count), and not a link. Otherwise another account
# could swap the file in it, or the folder itself, between the check and
# the copy.
_root_dir_check() {
    printf '%s' '{ _d='"$(_q "$1")"'; while :; do case "$_d" in /*) ;; *) break ;; esac; _p=$(stat -c '"'%u %a %F'"' -- "$_d" 2>/dev/null) && [ "${_p%% *}" = 0 ] && [ "${_p##* }" = directory ] && _p=${_p#* } && [ $(( 0${_p%% *} & 022 )) -eq 0 ] || break; if [ "$_d" = / ]; then _d=; break; fi; _d=$(dirname -- "$_d"); done; [ -z "$_d" ]; }'
}

# _ROOT_FILE_FN — shell functions for fix and undo scripts that rewrite a
# configuration file as root (with _ROOT_CHMOD_FN's _root_only_above):
# _root_file_ok FILE — FILE is not a link, and root alone can change every
#   folder above it (otherwise the file could be swapped for a link to
#   another file between a check and the write);
# _root_replace TMP FILE — put TMP (written in FILE's folder) in FILE's
#   place, with FILE's owner, mode and label; the file is replaced, never
#   written through. Checked again right before: refused, TMP is deleted
#   and FILE stays as it is;
# _clam_db_ok DIR — files in DIR may be deleted as root: DIR is a real
#   folder of root or clamupdate that group and others cannot write, and
#   root alone can change every folder above it.
readonly _ROOT_FILE_FN="${_ROOT_CHMOD_FN}"'
_root_file_ok() {
    [ ! -L "$1" ] || { echo "not changed: $1 (it is a link)" >&2; return 1; }
    _root_only_above "$1"
}
_root_replace() {
    _root_file_ok "$2" || { rm -f -- "$1"; return 1; }
    if [ -e "$2" ]; then
        { chown --reference="$2" -- "$1" && chmod --reference="$2" -- "$1"; } || { rm -f -- "$1"; return 1; }
        chcon --reference="$2" -- "$1" 2>/dev/null || :
    fi
    mv -fT -- "$1" "$2"
}
_clam_db_ok() {
    local s
    s=$(stat -c "%U %a %F" -- "$1" 2>/dev/null) || s=""
    case "$s" in
        "root "*" directory"|"clamupdate "*" directory")
            s="${s#* }"; s="0${s%% *}"
            [ $(( s & 022 )) -eq 0 ] || s="" ;;
        *) s="" ;;
    esac
    if [ -n "$s" ] && [ ! -L "$1" ] && _root_only_above "$1" 2>/dev/null; then return 0; fi
    echo "not deleted: the lists'"'"' files in $1 (another account can change that folder; delete them by hand)" >&2
    return 1
}'

# _with_root_file_fn SCRIPT — SCRIPT with _ROOT_FILE_FN's functions: the
# lines first (the confirmation shows the start of a script), the
# functions after them.
_with_root_file_fn() {
    printf 'changes() {\n%s\n}\n%s\nchanges' "$1" "$_ROOT_FILE_FN"
}

# _undo_block LINES — LINES (a file edit of _ROOT_FILE_FN lines, whose
# refusals "exit") as one part of an undo step: run in a subshell, so a
# refused or failed edit sets _undo_fail and the rest of the undo (another
# file, a restart) still runs; the step fails at its end (_UNDO_TRAP). Fix
# scripts use the lines as they are: there a refusal stops the fix.
_undo_block() {
    printf '(\n%s\n) || _undo_fail=1\n' "$1"
}

# _UNDO_TRAP — the first line of every undo step: a file restore refused
# on the way (_restore_cmd sets _undo_fail and goes on, so the rest of the
# step - a reload, addresses bound again - still runs) fails the step at
# its end.
readonly _UNDO_TRAP='trap '"'"'_rc=$?; [ -z "${_undo_fail:-}" ] || exit 1; exit "$_rc"'"'"' EXIT'

# _backup_cmd FILE [OWNER] — shell lines that back FILE up (or remember it
# did not exist), for use inside a fix script. With OWNER (for files in a
# user's home) FILE is read as that user, so a symlink planted in its place
# cannot make root copy a file the user may not read. The copy only takes
# its final name once complete: a failed read stops the fix and leaves no
# (empty or partial) backup that a rollback would write back. Without
# OWNER, a symbolic link in FILE's place stops the fix (root would copy, and
# later write back, what it points to), and the copy never follows one; nor
# does a folder above it that another account can change (see
# _root_dir_check): the fix stops.
_backup_cmd() {
    local f="$1" owner="${2:-}" b
    b=$(_bk_path "$f")
    printf 'mkdir -p %s\n' "$(_q "$(dirname -- "$b")")"
    if [[ -n "$owner" ]]; then
        printf 'if runuser -u %s -- test -e %s; then runuser -u %s -- cat -- %s > %s.tmp || exit 1; mv -f -- %s.tmp %s; else : > %s.absent; fi\n' \
            "$(_q "$owner")" "$(_q "$f")" "$(_q "$owner")" "$(_q "$f")" "$(_q "$b")" "$(_q "$b")" "$(_q "$b")" "$(_q "$b")"
    else
        printf 'if [ -L %s ]; then echo %s >&2; exit 1; elif ! %s; then echo %s >&2; exit 1; elif [ -e %s ]; then cp -a --no-dereference -- %s %s.tmp || exit 1; mv -f -- %s.tmp %s; else : > %s.absent; fi\n' \
            "$(_q "$f")" "$(_q "${f} is a symbolic link: not changed")" "$(_root_dir_check "$(dirname -- "$f")")" \
            "$(_q "$(dirname -- "$f") can be changed by another account (or is a link): ${f} not changed")" \
            "$(_q "$f")" "$(_q "$f")" "$(_q "$b")" "$(_q "$b")" "$(_q "$b")" "$(_q "$b")"
    fi
}

# _restore_cmd FILE [OWNER] — shell lines that put FILE back as it was
# before. With OWNER the file is written as that user (root never writes
# into a folder the user controls); a write or delete that fails sets
# _undo_fail too. Without OWNER, neither the backup nor
# FILE is read or written through a symbolic link, nor written in a folder
# another account can change (see _root_dir_check); the file is replaced,
# never written through (cp --remove-destination). A refused restore says
# so, sets _undo_fail and lets the rest of the undo run: the step fails at
# its end (_UNDO_TRAP).
_restore_cmd() {
    local f="$1" owner="${2:-}" b
    b=$(_bk_path "$f")
    if [[ -n "$owner" ]]; then
        printf 'if [ -e %s ]; then runuser -u %s -- tee -- %s < %s > /dev/null || _undo_fail=1; elif [ -e %s.absent ]; then runuser -u %s -- rm -f -- %s || _undo_fail=1; fi\n' \
            "$(_q "$b")" "$(_q "$owner")" "$(_q "$f")" "$(_q "$b")" "$(_q "$b")" "$(_q "$owner")" "$(_q "$f")"
    else
        printf 'if [ -L %s ] || [ -L %s ]; then echo %s >&2; _undo_fail=1; elif ! %s; then echo %s >&2; _undo_fail=1; elif [ -e %s ]; then cp -aT --no-dereference --remove-destination -- %s %s || _undo_fail=1; elif [ -e %s.absent ]; then rm -f -- %s || _undo_fail=1; fi\n' \
            "$(_q "$b")" "$(_q "$f")" "$(_q "${f} or its backup is a symbolic link: not restored")" \
            "$(_root_dir_check "$(dirname -- "$f")")" "$(_q "$(dirname -- "$f") can be changed by another account (or is a link): ${f} not restored")" \
            "$(_q "$b")" "$(_q "$b")" "$(_q "$f")" "$(_q "$b")" "$(_q "$f")"
    fi
}

# _rollback_said WHAT — the shell line, after a rollback inside a fix
# script (_restore_cmd lines), that says WHAT went wrong and whether the
# file was put back: "restored" only when no restore was refused on the
# way (_undo_fail empty), "NOT restored" otherwise.
_rollback_said() {
    printf 'if [ -z "${_undo_fail:-}" ]; then echo %s >&2; else echo %s >&2; fi;' \
        "$(_q "${1}; restored")" "$(_q "${1}; NOT restored (see above): check the file by hand")"
}

# ====================== APPLY ======================
# _fix_warnings I UNDO REBOOT — the side effects of finding I's fix, one
# "tag|text" per line: those the check named, those the fix function added
# for the choices made in it, a reboot and a missing undo (each tag once).
_fix_warnings() {
    local i="$1" undo="$2" reboot="$3" w tag
    local -A seen=()
    local -a all=()
    [[ -n "${F_WARN[$i]:-}" ]] && mapfile -t all <<< "${F_WARN[$i]}"
    all+=("${CHANGE_WARN[@]}")
    [[ -n "$reboot" ]] && all+=("$W_REBOOT")
    [[ -z "$undo" ]] && all+=("$W_NOUNDO")
    for w in "${all[@]}"; do
        [[ -n "$w" ]] || continue
        tag=$(_warn_tag "$w")
        [[ -n "${seen[$tag]:-}" ]] && continue
        seen["$tag"]=1
        printf '%s\n' "$w"
    done
    return 0
}

# _now_after_html NOW AFTER [AFTER_LABEL] — the two-row "Now / After" table.
_now_after_html() {
    [[ -n "$1$2" ]] || return 0
    printf '<table cellpadding="3">'
    [[ -n "$1" ]] && printf '<tr><td><b>Now</b></td><td>%s</td></tr>' "$(_html "$1")"
    [[ -n "$2" ]] && printf '<tr><td><b>%s</b></td><td><font color="%s">%s</font></td></tr>' \
        "${3:-After}" "$C_OK" "$(_html "$2")"
    printf '</table>'
}

# _warnings_html WARNING... — a "Before you apply" list.
_warnings_html() {
    [[ $# -gt 0 ]] || return 0
    local w
    printf '<p><font color="%s"><b>⚠ Before you apply:</b></font></p><ul>' "$C_MEDIUM"
    for w in "$@"; do
        printf '<li><b>%s</b> - %s</li>' "$(_html "$(_warn_tag "$w")")" "$(_html "$(_warn_text "$w")")"
    done
    printf '</ul>'
}

# _warnings_json WARNING... — "tag|text" side effects as a JSON list.
_warnings_json() {
    local w out=""
    for w in "$@"; do
        [[ -n "$w" ]] && out+="${out:+,}{\"tag\":$(_json_str "$(_warn_tag "$w")"),\"text\":$(_json_str "$(_warn_text "$w")")}"
    done
    printf '[%s]' "$out"
}

# _confirm_answer JSON — the Kirigami confirm window's answer: prints 0
# (apply), 1 (skip) or 2 (stop); status 1 for anything else.
_confirm_answer() {
    python3 -I -c '
import json, sys
try:
    d = json.loads(sys.argv[1])
except ValueError:
    sys.exit(1)
c = d.get("choice") if isinstance(d, dict) else None
m = {"apply": 0, "skip": 1, "stop": 2}
if c not in m:
    sys.exit(1)
print(m[c])' "$1"
}

# apply_change SCRIPT UNDO [NOTE] [REBOOT_REASON]
# Show the finding under review - what the setting is now and what it will
# be, its side effects, the commands SCRIPT runs and whether UNDO can
# reverse them - and run SCRIPT only when confirmed.
# Returns 0 applied, 1 skipped, 2 stop reviewing, 3 failed.
apply_change() {
    local script="$1" undo="$2" note="${3:-}" reboot="${4:-}"
    local i="$CURRENT_FINDING" sev title detail now after html rc
    local -a warns=()
    sev="${F_SEV[$i]}"
    title="${F_TITLE[$i]}"
    detail="${F_DETAIL[$i]}"
    now="${F_NOW[$i]:-}"
    after="${CHANGE_AFTER:-${F_AFTER[$i]:-}}"
    mapfile -t warns < <(_fix_warnings "$i" "$undo" "$reboot")
    [[ -n "${warns[0]:-}" ]] || warns=()
    CHANGE_AFTER=""; CHANGE_WARN=()
    local affect_was="${F_AFFECT[$i]:-}" affect_set="$CHANGE_AFFECT_SET"
    if (( affect_set )); then F_AFFECT[i]="$CHANGE_AFFECT"; fi
    CHANGE_AFFECT=""; CHANGE_AFFECT_SET=0

    html="<h3>$(_badge "$sev") &nbsp;$(_html "$title")</h3>"
    html+="$(_now_after_html "$now" "$after")"
    html+="<p>$(_rich "$detail")</p>"
    html+="$(affects_html "$i")"
    html+="$(_warnings_html "${warns[@]}")"
    html+="<p><b>Commands</b> (run as administrator - this tool already has administrator rights, so you are not asked for your password again):</p>$(_pre "$script" 30)"
    if [[ -n "$undo" ]]; then
        html+="<p><font color=\"${C_OK}\">✔</font> <b>Can be undone</b> later: dashboard → Undo, or run the tool with <tt>--undo</tt>.</p>"
    else
        html+="<p><font color=\"${C_HIGH}\">✖</font> <b>No automatic undo.</b></p>"
    fi
    [[ -n "$note" ]] && html+="<p><i>$(_rich "$note")</i></p>"

    rc=255
    # The Kirigami window when it can run: the same parts, in the theme.
    if _qml_ok; then
        local json out
        json="{\"sev\":$(_json_str "$sev"),\"title\":$(_json_str "$title"),\"now\":$(_json_str "$now"),\"after\":$(_json_str "$after")"
        json+=",\"detail\":$(_json_str "$detail"),\"affects\":$(affects_json "$i"),\"warnings\":$(_warnings_json "${warns[@]}")"
        json+=",\"commands\":$(_json_str "$script"),\"undo\":$([[ -n $undo ]] && echo true || echo false),\"note\":$(_json_str "$(_ui_plain "<html>${note}")")}"
        out=$(ui_app confirm "$json")
        case $? in
            0) rc=$(_confirm_answer "$out") || { log "confirm: front-end answer rejected"; rc=255; } ;;
            1) rc=1 ;;   # closing the window skips this fix
        esac
    fi
    if (( affect_set )); then F_AFFECT[i]="$affect_was"; fi
    if [[ "$rc" == 255 ]]; then
        # Apply changes the PC: never the button a stray Enter presses.
        ui_choice3 "$html" "" "Apply" "Skip" "Stop reviewing" \
            "$([[ ${#warns[@]} -gt 0 ]] && echo warn || echo careful)"
        rc=$?
    fi
    case "$rc" in
        0) ;;
        1) log "Skipped fix: ${title}"; return 1 ;;
        *) return 2 ;;
    esac
    _run_change "$title" "$script" "$undo" "$reboot"
}

# _run_change TITLE SCRIPT UNDO [REBOOT_REASON]
# SCRIPT may write a line for the person to read after it worked (what it
# left for them to do by hand) to the file named in $_fix_note: it is shown
# once the fix is done, and logged, and kept with the finding being fixed
# (F_FIXNOTE), so the report says it too.
_run_change() {
    local title="$1" script="$2" undo="$3" reboot="${4:-}" out rc=0 tmpfile notef="" note=""
    log "Applying fix: ${title}"
    log "--- script ---"$'\n'"${script}"
    ui_busy_start "Applying: ${title}…"

    # The script file lives in this run's private folder. Without one there
    # is no safe place for it (a guessable name in /tmp could be someone
    # else's file), so the fix is not run at all.
    if [[ -z "${RUN_TMP:-}" || ! -d "$RUN_TMP" ]] \
       || ! tmpfile=$(mktemp "${RUN_TMP}/bazzite-fix.XXXXXX") \
       || ! notef=$(mktemp "${RUN_TMP}/bazzite-note.XXXXXX") \
       || ! printf '%s\n' 'set -euo pipefail' 'umask 022' "_fix_note=$(_q "$notef")" "$script" > "$tmpfile"; then
        [[ -z "$notef" ]] || rm -f -- "$notef"
        [[ -z "${tmpfile:-}" ]] || rm -f -- "$tmpfile"
        ui_busy_stop
        print_status "ERR" "Fix not run: ${title}"
        ui_error "Could not create a private temporary file for \"${title}\", so nothing was changed."
        return 3
    fi
    # umask 022: files the fix creates (drop-ins, Flatpak data) must stay
    # readable by the services and accounts that use them. _no_tty: programs
    # the fix runs as another account get no access to this terminal.
    # An interruption waits until the fix has ended and its undo step is
    # on record: the fix itself is not stopped by one.
    # What it prints goes to the log through this shell, cut to size (see
    # _run_logged): a fix can run a program as another account too.
    _signals_hold
    _run_logged "fix: " bash "$tmpfile" || rc=$?
    out=$_RUN_OUT
    rm -f -- "$tmpfile"
    note=$(head -c 2000 -- "$notef" 2>/dev/null | tr -d '\000') || note=""
    rm -f -- "$notef"
    log "--- end of the output (exit ${rc}) ---"
    local kept=""
    if [[ $rc -eq 0 ]]; then
        [[ -n "$undo" ]] && _undo_record "$title" "$undo"
    elif [[ -n "$undo" ]]; then
        # Failed: the undo step is kept for --undo before anything else
        # happens (an interruption, or the rollback question below), and
        # marked rolled back only if the rollback works.
        _undo_record "${title} (did not complete)" "$undo"
        kept="$_UNDO_LAST"
        log "failed fix: its undo step was kept"
    fi
    ui_busy_stop
    _signals_release
    # What the fix left to do by hand stays with its finding, whether it
    # worked or not: the report says it with the finding's state.
    if [[ -n "$note" && -n "$CURRENT_FINDING" ]]; then
        local fnote="${note//$'\n'/ }"
        F_FIXNOTE[CURRENT_FINDING]="${F_FIXNOTE[$CURRENT_FINDING]:-}${F_FIXNOTE[$CURRENT_FINDING]:+ }${fnote% }"
    fi
    if [[ $rc -eq 0 ]]; then
        if [[ -n "$reboot" ]]; then
            NEEDS_REBOOT=1
            REBOOT_REASONS+=("$reboot")
            if [[ -n "$CURRENT_FINDING" ]]; then
                F_VERIFY[CURRENT_FINDING]="reboot"
                REBOOT_OF["$CURRENT_FINDING"]="$reboot"
            fi
        fi
        print_status "OK" "Applied: ${title}"
        if [[ -n "$note" ]]; then
            print_status "WARN" "${title}: ${note}"
            [[ "$UI_MODE" == kde ]] && ui_msg "\"${title}\" was applied. ${note}"
        fi
        return 0
    fi
    print_status "ERR" "Fix failed: ${title}"
    [[ -n "$note" ]] && print_status "WARN" "${title}: ${note}"
    ui_error "The change \"${title}\" did not complete (exit ${rc}).

Output:
$(tail -n 15 <<< "$out")"
    [[ -n "$undo" ]] || return 3
    if ui_yesno "Put back what this fix may already have changed?" "Roll back" "Leave it" "y" careful; then
        local undo_rc=0
        # As in run_undo: the rollback and the mark that it ran go together.
        # The mark is ".rolledback", not ".done": a "done" step tells
        # _sync_undone that a working fix was undone.
        _signals_hold
        _undo_run bash -c "${_UNDO_TRAP}"$'\n'"$undo" || undo_rc=$?
        [[ $undo_rc -eq 0 && -n "$kept" && -f "$kept" ]] && mv -f -- "$kept" "${kept%.sh}.rolledback"
        _signals_release
        if [[ $undo_rc -eq 0 ]]; then
            print_status "OK" "Rolled back: ${title}"
            return 3
        fi
        ui_error "Rolling back \"${title}\" failed too - see the run log: ${RUN_LOG}
Its undo step was kept: Undo on the dashboard, or --undo, can try again."
        return 3
    fi
    # Left as it is (also when nobody could answer): the undo step stays
    # on record, so --undo can put it back later.
    print_status "INFO" "The undo step of \"${title}\" was kept: Undo on the dashboard, or --undo, can put it back later."
    [[ "$UI_MODE" == kde ]] && ui_msg "\"${title}\" was left as it is. Its undo step was kept: Undo on the dashboard, or --undo, can put it back later."
    return 3
}

# _run_logged PREFIX CMD... — run a fix or an undo step (see _no_tty) and
# write the end of what it printed to the run log, each line marked PREFIX;
# returns CMD's status and leaves that end in _RUN_OUT. A fix or an undo
# step can run a program as another account, so it never gets the log file
# itself (see _log_foreign), and what it prints is limited where it is
# read, not afterwards: "tail" keeps the last _RUN_OUT_MAX bytes and reads
# to the end, so a step that prints without end costs no memory and a step
# that prints a lot is not ended by a closed pipe. Of those bytes the last
# _LOG_FOREIGN_LINES lines are logged: when a step fails, the reason is
# at the end.
_RUN_OUT_MAX=400000
_RUN_OUT=""
_run_logged() {
    local prefix="$1" out rc=0 n
    shift
    _RUN_OUT=$(set -o pipefail
               _no_tty "$@" 2>&1 < /dev/null | tail -c "$_RUN_OUT_MAX" | tr -d '\000') || rc=$?
    out=$_RUN_OUT
    n=$(wc -l <<< "$out")
    if (( n > _LOG_FOREIGN_LINES )); then
        _log_foreign "$prefix" "(the last ${_LOG_FOREIGN_LINES} lines of the output)"
        out=$(tail -n "$_LOG_FOREIGN_LINES" <<< "$out")
    fi
    _log_foreign "$prefix" "$out"
    return "$rc"
}

# _undo_run CMD... — run an undo step; returns its status (see _run_logged).
_undo_run() { _run_logged "undo: " "$@"; }

# ====================== CHOOSING AND REVIEWING ======================
# _fix_candidates — findings with a fix that is not applied yet (open, or
# skipped/failed earlier in this run; not Expected), most severe first.
_fix_candidates() {
    local i fn
    for i in "${!F_FIX[@]}"; do
        [[ -n "${F_FIX[$i]}" && "${F_STATE[$i]}" != "fixed" && "${F_STATE[$i]}" != "expected" && "${F_VERIFY[$i]}" != "gone" ]] || continue
        fn="${F_FIX[$i]%% *}"
        declare -F "$fn" >/dev/null || continue
        printf '%s\t%s\n' "$(_sev_rank "${F_SEV[$i]}")" "$i"
    done | sort -n -k1,1 -s | cut -f2
}

# _clip TEXT MAX — TEXT shortened to MAX characters.
_clip() {
    if (( ${#1} > $2 )); then printf '%s…' "${1:0:$(( $2 - 1 ))}"; else printf '%s' "$1"; fi
}

# _fix_row I — one line of the fix list: severity, title, now -> after and
# the tags of its side effects.
_fix_row() {
    local i="$1" row tags="" w
    row="$(_sev_label "${F_SEV[$i]}") · ${F_TITLE[$i]//$'\n'/ }"
    if [[ -n "${F_NOW[$i]}${F_AFTER[$i]}" ]]; then
        row+="  —  $(_clip "${F_NOW[$i]:-?}" 55) → $(_clip "${F_AFTER[$i]:-?}" 55)"
    fi
    while IFS= read -r w; do
        [[ -n "$w" ]] && tags+="${tags:+, }$(_warn_tag "$w")"
    done < <(_fix_warnings "$i" "x" "")
    [[ -n "$tags" ]] && row+="  ⚠ ${tags}"
    tags=$(affects_tags "$i")
    [[ -n "$tags" ]] && row+="  ★ stops ${tags} (in use here)"
    case "${F_STATE[$i]}" in
        skipped) row+="  (skipped earlier)" ;;
        failed)  row+="  (failed earlier)" ;;
    esac
    printf '%s' "$row"
}

# _fix_item I — finding I in the fix list (ui_item): its title, the
# setting now → after, how risky the fix is and why - high when it stops
# a feature this PC uses, medium with side effects (a reboot, a restart,
# no undo), low otherwise.
_fix_item() {
    local i="$1" tags="" w t risk=low warn="" stops
    while IFS= read -r w; do
        [[ -n "$w" ]] || continue
        t=$(_warn_tag "$w")
        tags+="${tags:+ · }${t^}: $(_warn_text "$w")"
    done < <(_fix_warnings "$i" "x" "")
    [[ -n "$tags" ]] && { risk=medium; warn="$tags"; }
    stops=$(affects_tags "$i")
    if [[ -n "$stops" ]]; then
        risk=high; warn="Stops ${stops} (in use here).${warn:+ $warn}"
    elif _affects_maybe_in_use "$i"; then
        # A feature whose use cannot be told (Remote Play): not low risk.
        risk=medium; warn="May stop $(_kept_features "$i") if you use it.${warn:+ $warn}"
    fi
    ui_item "$(_sev_label "${F_SEV[$i]}") · ${F_TITLE[$i]//$'\n'/ }$(case "${F_STATE[$i]}" in skipped) echo " (skipped earlier)" ;; failed) echo " (failed earlier)" ;; esac)" \
        "$([[ -n "${F_NOW[$i]}${F_AFTER[$i]}" ]] && printf '%s → %s' "${F_NOW[$i]:-?}" "${F_AFTER[$i]:-?}")" "$risk" "$warn"
}

# _choose_fixes — the fix list: print the findings the person ticks.
_choose_fixes() {
    local -a cand=() items=()
    local i on n_warn=0 n_use=0
    mapfile -t cand < <(_fix_candidates)
    [[ -n "${cand[0]:-}" ]] || return 1
    for i in "${cand[@]}"; do
        on=off
        [[ "${F_STATE[$i]}" == "open" && "${F_SEV[$i]}" =~ ^(high|medium)$ ]] && on=on
        # A fix that changes a feature this PC uses is the person's call.
        if _affects_in_use "$i"; then on=off; n_use=$((n_use + 1)); fi
        [[ -n "$(_fix_warnings "$i" "x" "")" ]] && n_warn=$((n_warn + 1))
        items+=("$i" "$(_fix_item "$i")" "$on")
    done
    ui_checklist "<html><h3>Choose what to fix</h3><p>${#cand[@]} problem(s) can be fixed from here. The high and medium ones are ticked$([[ $n_use -gt 0 ]] && echo ", except ${n_use} that would stop a feature this PC uses (marked ★)"). Each line shows the setting now → after the fix.</p><p>Nothing runs yet: every ticked fix is shown again with its exact commands and side effects, and runs only when you press <b>Apply</b> there.$([[ $n_warn -gt 0 ]] && echo " <font color=\"${C_MEDIUM}\">⚠</font> marks ${n_warn} fix(es) with side effects (a reboot, a restarted service, no undo, ...).")</p></html>" \
        "${items[@]}"
}

# review_fixes INDEX... — offer these findings' fixes, in this order. An
# INDEX that is not a plain number is ignored: bash evaluates array
# subscripts as arithmetic, which would run code hidden in one.
review_fixes() {
    local i rc
    for i in "$@"; do
        [[ "$i" =~ ^[0-9]+$ ]] || continue
        [[ -n "${F_FIX[$i]:-}" && "${F_STATE[$i]}" != "fixed" && "${F_STATE[$i]}" != "expected" ]] || continue
        CURRENT_FINDING="$i"
        local -a fx=()
        # F_FIX is only ever written by finding(), which quotes every word
        # with printf %q: eval gives back exactly those words (a plain
        # "read" would split arguments that contain spaces).
        eval "fx=(${F_FIX[$i]})"
        if [[ ${#fx[@]} -eq 0 ]] || ! declare -F "${fx[0]}" >/dev/null; then
            continue
        fi
        SESSION_DONE+=("$i")
        F_VERIFY[i]=""
        CHANGE_AFTER=""; CHANGE_WARN=(); CHANGE_AFFECT=""; CHANGE_AFFECT_SET=0
        _expected_pending_drop
        rc=0
        "${fx[@]}" || rc=$?
        _ui_sync
        # Items ticked as Expected in its list count only for a fix that was
        # applied.
        if [[ $rc -eq 0 ]]; then _expected_pending_commit; else _expected_pending_drop; fi
        case "$rc" in
            0) F_STATE[i]="fixed" ;;
            1) F_STATE[i]="skipped" ;;
            2) F_STATE[i]="skipped"; break ;;
            *) F_STATE[i]="failed" ;;
        esac
    done
    CURRENT_FINDING=""
    _count_fixes
    return 0
}

# _count_fixes — FIX_APPLIED/SKIPPED/FAILED from the findings' states.
_count_fixes() {
    local s
    FIX_APPLIED=0; FIX_SKIPPED=0; FIX_FAILED=0
    for s in "${F_STATE[@]}"; do
        case "$s" in
            fixed)   FIX_APPLIED=$((FIX_APPLIED + 1)) ;;
            skipped) FIX_SKIPPED=$((FIX_SKIPPED + 1)) ;;
            failed)  FIX_FAILED=$((FIX_FAILED + 1)) ;;
        esac
    done
}

# run_fix_session [INDEX...] — pick fixes from the list (or review the
# given findings), apply the confirmed ones, check them again, and update
# the score and the reports.
run_fix_session() {
    local -a order=()
    SESSION_DONE=()
    if [[ $# -gt 0 ]]; then
        order=("$@")
    else
        # ui_checklist only returns findings the list offered.
        mapfile -t order < <(_choose_fixes)
        _ui_sync
        [[ ${#order[@]} -gt 0 ]] || return 0
    fi
    _XP_DIRTY=0
    review_fixes "${order[@]}"
    [[ ${#SESSION_DONE[@]} -gt 0 ]] || return 0
    verify_fixes
    # Items ticked as Expected in a fix's list take effect now (a problem
    # whose items are all Expected is Expected).
    if (( _XP_DIRTY )); then _XP_DIRTY=0; _kept_changed; fi
    update_score_now
    write_reports
    _session_summary
}

# ====================== CHECKING FIXES AGAIN ======================
# _recheck CHECK — run CHECK again (in a subshell, so nothing of this run
# changes) and print "status<TAB>…" first (ok, or incomplete when it could
# not finish), then "delta-key<TAB>title" for each finding it makes now.
_recheck() {
    local id="$1"
    (
        FINDINGS_FILE=""; VERBOSE=0; QUIET=1
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=()
        F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=(); F_NOEXP=(); F_FIXNOTE=()
        F_EXP_PREV=(); F_EXP_FROM=(); F_EXP_DATE=(); F_EXP_ITEMS=(); F_EXP_FEATS=(); F_EXP_NOTE=()
        CHECK_NOTE=(); CHECK_NA=(); CHECK_SKIPPED=(); CHECK_FAILED=(); CHECK_ERRORS=()
        _FW_ZONE_ALL=(); _FW_ZONE_OPEN=(); _FW_SVC_PORTS=(); _FW_SRC=(); _FW_SRC_DONE=0; _FW_IPSET_FEW=()
        # What lib/fwreach.py said before the fix: asked again.
        ! declare -F _fwr_reset > /dev/null || _fwr_reset
        CURRENT_CHECK="$id"
        _run_isolated "$id" > /dev/null 2>&1
        if [[ -n "${CHECK_SKIPPED[$id]:-}" || "${CHECK_ERRORS[$id]:-0}" -gt 0 ]]; then
            printf 'status\tincomplete\n'
        else
            printf 'status\tok\n'
        fi
        # What is Expected is not found again (the items a fix's list
        # ticked as Expected are what is left of its problem).
        # An Expected one is said as "x:KEY<TAB>its items", so that the fix
        # can say what it fixed and what is left as Expected.
        CHECK_STATUS=(); _KEPT_MIGRATE=0; kept_apply > /dev/null 2>&1
        local i
        for i in "${!F_TITLE[@]}"; do
            if [[ "${F_STATE[$i]}" == "expected" ]]; then
                printf 'x:%s\t%s\n' "$(_delta_key "$id" "${F_TITLE[$i]//$'\t'/ }")" "${F_KEYX[$i]:-}"
                continue
            fi
            # What is still there, apart from what is Expected (saved
            # earlier or ticked in this run's list).
            local exp="" left="" p
            local -a its=()
            if [[ -n "${F_KEYX[$i]:-}" ]]; then
                exp=$(_kept_expected_of "$i")
                IFS=, read -ra its <<< "${F_KEYX[$i]}"
                for p in "${its[@]}"; do _csv_has "$exp" "$p" || left+="${left:+, }$(_item_text "$p")"; done
            fi
            printf '%s\t%s%s\n' "$(_delta_key "$id" "${F_TITLE[$i]//$'\t'/ }")" "${F_TITLE[$i]//$'\n'/ }" \
                "$([[ -n $left ]] && printf ' (still: %s%s)' "$left" "$([[ -n $exp ]] && printf '; Expected: %s' "$(_items_text "$exp")")")"
        done
    )
}

# Checks whose result depends on what another check's fix changes: they
# run again too, so their findings are not shown from before the fix.
declare -gA _CHECK_DEPENDENTS=(
    [check_firewall]="check_listening_services check_game_streaming check_containers"
)

# verify_fixes — check the fixes applied in this session again. Each one
# ends up verified (the finding is gone), still (the check still finds it),
# reboot (takes effect after a reboot) or unchecked (deep checks, which
# take too long, or a check that could not finish). Other findings of the
# checks run again that are no longer found are marked gone.
verify_fixes() {
    local i id key line status d
    local -A checks=()
    for i in "${SESSION_DONE[@]}"; do
        [[ "${F_STATE[$i]}" == "fixed" ]] || continue
        [[ "${F_VERIFY[$i]}" == "reboot" ]] && continue
        case "${F_CHECK[$i]}" in check_deep_*) F_VERIFY[i]="unchecked"; continue ;; esac
        checks["${F_CHECK[$i]}"]=1
        for d in ${_CHECK_DEPENDENTS[${F_CHECK[$i]}]:-}; do
            [[ "${CHECK_STATUS[$d]:-}" =~ ^(pass|fail)$ ]] && checks["$d"]=1
        done
    done
    [[ ${#checks[@]} -gt 0 ]] || return 0
    ui_busy_start "Checking that the changes worked…"
    for id in "${!checks[@]}"; do
        local -A found=() xitems=()
        status=""
        while IFS=$'\t' read -r key line; do
            [[ -n "$key" ]] || continue
            if [[ "$key" == "status" ]]; then status="$line"
            elif [[ "$key" == x:* ]]; then xitems["${key#x:}"]="$line"
            else found["$key"]="$line"; fi
        done < <(_recheck "$id")
        for i in "${SESSION_DONE[@]}"; do
            [[ "${F_CHECK[$i]}" == "$id" && "${F_STATE[$i]}" == "fixed" && "${F_VERIFY[$i]}" != "reboot" ]] || continue
            key=$(_delta_key "$id" "${F_TITLE[$i]//$'\t'/ }")
            if [[ "$status" != "ok" ]]; then
                F_VERIFY[i]="unchecked"
            elif [[ -n "${found[$key]:-}" ]]; then
                F_VERIFY[i]="still"
                F_RECHECK[i]="${found[$key]}"
            else
                F_VERIFY[i]="verified"
                F_RECHECK[i]=""
                # What is left of it is Expected (ticked in its list): say
                # what was fixed and what is Expected.
                [[ -n "${xitems[$key]+x}" ]] && F_RECHECK[i]=$(_fixed_and_expected "${F_KEYX[$i]:-}" "${xitems[$key]}")
            fi
            log "Re-check of ${id} after fixing \"${F_TITLE[$i]}\": ${F_VERIFY[$i]}"
        done
        # Findings of this check that were not fixed directly.
        if [[ "$status" == "ok" ]]; then
            for i in "${!F_CHECK[@]}"; do
                [[ "${F_CHECK[$i]}" == "$id" && "${F_STATE[$i]}" != "fixed" ]] || continue
                key=$(_delta_key "$id" "${F_TITLE[$i]//$'\t'/ }")
                if [[ -z "${found[$key]:-}" && -z "${xitems[$key]+x}" ]]; then
                    F_VERIFY[i]="gone"
                elif [[ "${F_VERIFY[$i]}" == "gone" ]]; then
                    F_VERIFY[i]=""
                fi
            done
        fi
        unset found
    done
    ui_busy_stop
}

# _fixed_and_expected BEFORE LEFT — "fixed: A, B; Expected: C" from the
# items a problem had (BEFORE) and those its re-check left, all Expected.
_fixed_and_expected() {
    local p
    local -a before=() fixed=()
    IFS=, read -ra before <<< "$1"
    for p in "${before[@]}"; do [[ -n "$p" ]] && ! _csv_has "$2" "$p" && fixed+=("$p"); done
    printf '%s%s' "$([[ ${#fixed[@]} -gt 0 ]] && printf 'fixed: %s; ' "$(_join ', ' "${fixed[@]}")")" "Expected: ${2//,/, }"
}

# _verify_label I — what the re-check said about finding I's applied fix.
_verify_label() {
    case "${F_VERIFY[$1]}" in
        verified)  echo "checked again: fixed${F_RECHECK[$1]:+ (${F_RECHECK[$1]})}" ;;
        still)     echo "checked again: still found${F_RECHECK[$1]:+ (${F_RECHECK[$1]})}" ;;
        reboot)    echo "takes effect after a reboot" ;;
        *)         echo "applied (not checked again)" ;;
    esac
}

# _session_summary — what this fix session did, and the score now.
_session_summary() {
    local i html="" icon col applied=0 skipped=0 failed=0
    for i in "${SESSION_DONE[@]}"; do
        case "${F_STATE[$i]}" in
            fixed)
                applied=$((applied + 1))
                case "${F_VERIFY[$i]}" in
                    verified) icon="✔"; col="$C_OK" ;;
                    still)    icon="⚠"; col="$C_MEDIUM" ;;
                    *)        icon="↻"; col="$C_LOW" ;;
                esac
                html+="<p><font color=\"${col}\">${icon}</font> $(_html "${F_TITLE[$i]}") - <i>$(_html "$(_verify_label "$i")")</i></p>" ;;
            failed)
                failed=$((failed + 1))
                html+="<p><font color=\"${C_HIGH}\">✖</font> $(_html "${F_TITLE[$i]}") - <i>failed (see the run log)</i></p>" ;;
            *)
                skipped=$((skipped + 1))
                html+="<p><font color=\"${C_INFO}\">–</font> $(_html "${F_TITLE[$i]}") - <i>skipped</i></p>" ;;
        esac
    done
    local score="Score: ${SCORE_NOW}/100 (grade ${GRADE_NOW})"
    [[ "$SCORE_NOW" != "$SCORE" ]] && score="Score: ${SCORE} → <b>${SCORE_NOW}</b>/100 (grade ${GRADE_NOW}), counting fixes that were checked again"
    ui_page "<html><h3>Fixes: ${applied} applied · ${skipped} skipped · ${failed} failed</h3>${html}<p>${score}</p>$([[ $NEEDS_REBOOT -eq 1 ]] && echo "<p><font color=\"${C_MEDIUM}\"><b>Reboot to finish:</b></font> $(_html "$(_join '; ' "${REBOOT_REASONS[@]}")")</p>")<p>Changed your mind? Use <b>Undo</b> on the dashboard.</p></html>"
}

# ====================== UNDO ======================
# _undo_dir — this run's undo folder.
_undo_dir() { printf '%s/undo/%s' "$STATE_DIR" "$RUN_ID"; }

# _undo_record TITLE SCRIPT — keep the undo step of an applied fix.
_undo_record() {
    local dir n f
    dir=$(_undo_dir)
    mkdir -p "$dir" && chmod 700 "$dir"
    # Steps already undone (.done) or rolled back (.rolledback) keep their
    # number.
    n=$(find "$dir" -maxdepth 1 -name '[0-9][0-9]-undo.*' 2>/dev/null | wc -l)
    f=$(printf '%s/%02d-undo.sh' "$dir" $((n + 1)))
    {
        printf '#!/usr/bin/env bash\n# TITLE: %s\n# Applied: %s\n# FINDING: %s\n%s\nset -uo pipefail\n' \
            "${1//$'\n'/ }" "$(date '+%Y-%m-%d %H:%M')" "${CURRENT_FINDING:-}" "$_UNDO_TRAP"
        printf '%s\n' "$2"
    } > "$f"
    chmod 700 "$f"
    _UNDO_LAST="$f"
    _write_undo_all "$dir"
}

# _write_undo_all DIR — a standalone script that runs DIR's undo steps,
# newest first, asking before each (for use from a terminal).
_write_undo_all() {
    local dir="$1"
    cat > "$dir/undo-all.sh" << 'EOF'
#!/usr/bin/env bash
# Undo the changes made by one run of bazzite-sec-audit, newest first.
# Run as root: sudo ./undo-all.sh   (add --yes to skip the questions)
set -uo pipefail
dir=$(cd "$(dirname "$0")" && pwd)
yes=0; [[ "${1:-}" == "--yes" ]] && yes=1
[[ $EUID -eq 0 ]] || { echo "Run as root: sudo $0" >&2; exit 1; }
steps=("$dir"/[0-9][0-9]-undo.sh)
for (( i = ${#steps[@]} - 1; i >= 0; i-- )); do
    f="${steps[$i]}"
    [[ -f "$f" ]] || continue
    title=$(sed -n 's/^# TITLE: //p' "$f")
    if [[ $yes -eq 0 ]]; then
        read -r -p "Undo: ${title}? [y/N] " a || a=""
        [[ "${a,,}" == y* ]] || continue
    fi
    if bash "$f"; then mv -f "$f" "${f%.sh}.done"; echo "Undone: ${title}"; else echo "FAILED: ${title}" >&2; fi
done
EOF
    chmod 700 "$dir/undo-all.sh"
}

# _undo_body FILE — the commands of an undo step, without its header.
_undo_body() { sed '1,/^set -uo pipefail$/d' "$1"; }

# _undo_available — some run has undo steps that were not undone yet.
_undo_available() { compgen -G "$STATE_DIR/undo/*/[0-9][0-9]-undo.sh" >/dev/null; }

# _sync_undone — fixes of this run that were undone (from the dashboard)
# are open again. Each undone step counts once, so a fix applied again
# after an undo stays applied.
declare -gA _UNDO_SYNCED=()
_sync_undone() {
    local f i
    for f in "$(_undo_dir)"/[0-9][0-9]-undo.done; do
        [[ -f "$f" && -z "${_UNDO_SYNCED[$f]:-}" ]] || continue
        _UNDO_SYNCED["$f"]=1
        i=$(sed -n 's/^# FINDING: //p' "$f")
        [[ "$i" =~ ^[0-9]+$ && "${F_STATE[$i]:-}" == "fixed" ]] || continue
        F_STATE[i]="open"
        F_VERIFY[i]="undone"
        # What its re-check marked gone (here and in dependent checks) is back
        # as it was before the fix.
        local j c
        for c in "${F_CHECK[$i]}" ${_CHECK_DEPENDENTS[${F_CHECK[$i]}]:-}; do
            for j in "${!F_CHECK[@]}"; do
                [[ "${F_CHECK[$j]}" == "$c" && "${F_VERIFY[$j]}" == "gone" ]] && F_VERIFY[j]=""
            done
        done
        # Undone before a reboot: nothing is left to reboot for.
        if [[ -n "${REBOOT_OF[$i]:-}" ]]; then
            local -a keep=()
            local r dropped=0
            for r in "${REBOOT_REASONS[@]}"; do
                if [[ $dropped -eq 0 && "$r" == "${REBOOT_OF[$i]}" ]]; then dropped=1; else keep+=("$r"); fi
            done
            REBOOT_REASONS=("${keep[@]}")
            unset 'REBOOT_OF[$i]'
            [[ ${#REBOOT_REASONS[@]} -gt 0 ]] || NEEDS_REBOOT=0
        fi
    done
    _count_fixes
    update_score_now
}

# run_undo — pick an earlier run and undo its changes, one confirmation each.
run_undo() {
    local base="$STATE_DIR/undo" r count label choice f title
    local -a items=() runs=()
    local d i undo_rc
    for d in "$base"/*/; do [[ -d "$d" ]] && runs+=("$(basename "$d")"); done
    for (( i = ${#runs[@]} - 1; i >= 0; i-- )); do
        r="${runs[$i]}"
        count=$(find "$base/$r" -maxdepth 1 -name '[0-9][0-9]-undo.sh' 2>/dev/null | wc -l)
        [[ "$count" -gt 0 ]] || continue
        label="${r:0:4}-${r:4:2}-${r:6:2} ${r:9:2}:${r:11:2} - ${count} change(s)"
        items+=("$r" "$label" "$([[ ${#items[@]} -eq 0 ]] && echo on || echo off)")
    done
    if [[ ${#items[@]} -eq 0 ]]; then
        ui_msg "There is nothing to undo: no changes made by this tool are on record."
        return 0
    fi
    # ui_radiolist only returns one of the runs offered, never a path.
    choice=$(ui_radiolist "Which run's changes do you want to undo?" "${items[@]}") || return 0
    [[ -d "$base/$choice" ]] || return 0
    # Undo restores files as they were before that run. A newer run may have
    # changed the same file since; undoing the older one first loses that.
    local newer=0
    for r in "${runs[@]}"; do
        [[ "$r" > "$choice" ]] || continue
        compgen -G "$base/$r/[0-9][0-9]-undo.sh" >/dev/null && newer=$((newer + 1))
    done
    if [[ $newer -gt 0 ]] && ! ui_yesno "${newer} newer run(s) also made changes that are still in place.
Undoing an older run first can overwrite them when both changed the same
file. Undo the newest run first unless you are sure.

Undo this older run anyway?" "Undo anyway" "Cancel" "n" warn; then
        return 0
    fi
    local undone=0 failed=0
    local -a steps=()
    for f in "$base/$choice"/[0-9][0-9]-undo.sh; do [[ -f "$f" ]] && steps+=("$f"); done
    for (( i = ${#steps[@]} - 1; i >= 0; i-- )); do
        f="${steps[$i]}"
        title=$(sed -n 's/^# TITLE: //p' "$f")
        ui_choice3 "<h3>Undo: $(_html "$title")</h3>$(_pre "$(_undo_body "$f")" 30)" \
            "Undo: ${title}"$'\n'"$(_undo_body "$f" | sed 's/^/    /')" \
            "Undo it" "Keep it" "Stop" careful
        case $? in
            0) ;;
            1) continue ;;
            *) break ;;
        esac
        # As with a fix: an interruption waits until the step has ended
        # and is marked as done (it would be offered, and run, again).
        _signals_hold
        undo_rc=0
        _undo_run bash "$f" || undo_rc=$?
        if [[ $undo_rc -eq 0 ]]; then
            mv -f -- "$f" "${f%.sh}.done"
            _signals_release
            undone=$((undone + 1))
            print_status "OK" "Undone: ${title}"
        else
            _signals_release
            failed=$((failed + 1))
            ui_error "Undoing \"${title}\" failed - see ${RUN_LOG}"
        fi
    done
    ui_msg "Undo finished: ${undone} change(s) undone$([[ $failed -gt 0 ]] && echo ", ${failed} failed").
Some changes (kernel arguments, image rebase) take effect after a reboot."
}
