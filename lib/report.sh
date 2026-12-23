# shellcheck shell=bash
# Reports: Markdown and a self-contained HTML page, the terminal summary and
# the closing dialog.

REPORT_MD=""
REPORT_HTML=""
REPORT_FALLBACK=0     # 1: the report folder could not be written; only the root copy exists

# _finding_state_label I — where finding I stands after this run's fixes;
# for a fixed, failed or skipped one, with what the fix left to do by hand
# (F_FIXNOTE).
_finding_state_label() { local REPLY; _finding_state_label_v "$1"; echo "$REPLY"; }
_finding_state_label_v() {
    local i="$1" s
    if [[ "${F_STATE[$i]}" != "fixed" && "${F_VERIFY[$i]}" == "gone" ]]; then
        REPLY="Gone - no longer found after this run's fixes (checked again)"
        return 0
    fi
    case "${F_STATE[$i]}" in
        fixed)
            case "${F_VERIFY[$i]}" in
                verified) s="Fixed during this run - checked again: gone${F_RECHECK[$i]:+ (${F_RECHECK[$i]})}" ;;
                still)    s="Fix applied during this run, but the check still finds it${F_RECHECK[$i]:+: ${F_RECHECK[$i]}}" ;;
                reboot)   s="Fixed during this run - takes effect after a reboot" ;;
                *)        s="Fixed during this run (not checked again)" ;;
            esac
            s+="${F_FIXNOTE[$i]:+. ${F_FIXNOTE[$i]}}" ;;
        expected) s="Expected${F_EXP_DATE[$i]:+ since ${F_EXP_DATE[$i]}}${F_EXP_FEATS[$i]:+ (for ${F_EXP_FEATS[$i]})} - not counted" ;;
        skipped) s="Fix offered, skipped${F_FIXNOTE[$i]:+. ${F_FIXNOTE[$i]}}" ;;
        failed)  s="Fix attempted, failed${F_FIXNOTE[$i]:+. ${F_FIXNOTE[$i]}}" ;;
        *)
            if [[ -n "${F_EXP_NOTE[$i]:-}" ]]; then s="Counts again. ${F_EXP_NOTE[$i]}"
            elif [[ "${F_VERIFY[$i]}" == "undone" ]]; then s="Open (fixed during this run, then undone)"
            elif [[ -n "${F_FIX[$i]}" ]]; then s="Open - can be fixed by this tool"
            else s="Open"; fi ;;
    esac
    _chomp_v "$s"
}

# _score_line — the score, and the score after verified fixes when it changed.
_score_line() {
    if [[ "$SCORE_NOW" != "$SCORE" ]]; then
        printf '%s/100 (grade %s) when checked → %s/100 (grade %s) after the fixes that were checked again' \
            "$SCORE" "$GRADE" "$SCORE_NOW" "$GRADE_NOW"
    else
        printf '%s/100 (grade %s)' "$SCORE" "$GRADE"
    fi
}

# _open_counts — open findings by severity (verified fixes left out).
_open_counts() {
    printf '%s high · %s medium · %s low · %s info' \
        "$(_open_count high)" "$(_open_count medium)" "$(_open_count low)" "$(_open_count info)"
}

_status_label_v() {
    case "$1" in
        pass) REPLY="Passed" ;; fail) REPLY="Findings" ;; na) REPLY="Not applicable" ;;
        skipped) REPLY="Skipped" ;; error) REPLY="Did not complete" ;; *) REPLY="-" ;;
    esac
}

# _by_severity_v INDEX... — REPLY is these finding indexes, one per line,
# most severe first; those of one severity stay in the order given.
_by_severity_v() {
    local i
    local -a rows=("" "" "" "")   # by _sev_rank
    for i in "$@"; do
        _sev_rank_v "${F_SEV[$i]}"
        rows[REPLY]+="$i"$'\n'
    done
    REPLY="${rows[0]}${rows[1]}${rows[2]}${rows[3]}"
}

# _sorted_findings — finding indexes, most severe first.
_sorted_findings() { local REPLY; _by_severity_v "${!F_SEV[@]}"; printf '%s' "$REPLY"; }

_profile_line() {
    printf '%s · %s · fixes: %s' "$(_usecase_summary)" "$(_depth_label)" \
        "$([[ $FIX_MODE == confirm ]] && echo "offered with confirmation" || echo "report only")"
}

_not_checked_text() {
    cat << 'EOF'
This check is tuned for a home gaming and development desktop. It deliberately
does NOT ask for these server-hardening rules, because they cost more than they
protect on a personal machine (or would break games and tools):

- Password complexity/lockout rules, login banners, GRUB passwords, AIDE/auditd.
- noexec mounts on /tmp or /home (breaks Proton, Steam runtime and build tools).
- kernel.yama.ptrace_scope, kernel.dmesg_restrict, kernel.kptr_restrict (break
  debuggers, profilers and some game tools).
- Disabling user namespaces (Flatpak, Steam's pressure-vessel and Distrobox need them).
- vm.max_map_count, split-lock and other gaming tunables Bazzite sets on purpose.
- IP forwarding (containers and VMs need it) and IPv6.
EOF
}

# Every variable the report shows (or decides by). Together with the host
# name and undo-all.sh they tell whether the report on disk is still right.
# (_CF only sorts F_CHECK and F_SEV. The smoke test compares this list with
# what the functions that write the report read.)
readonly -a _REPORT_VARS=(
    F_SEV F_CHECK F_TITLE F_DETAIL F_MANUAL F_FIX F_STATE F_NOW F_AFTER F_WARN F_VERIFY F_RECHECK F_FIXNOTE
    F_AFFECT F_EXP_NOTE F_EXP_DATE F_EXP_FEATS F_EXP_ITEMS _FEATURE_SEEN DETECTED
    CHECK_ORDER CHECK_TITLE CHECK_STATUS CHECK_NOTE CHECK_NA CHECK_SKIPPED _CSTATE
    SCORE GRADE SCORE_NOW GRADE_NOW FIX_MODE FIX_APPLIED FIX_SKIPPED FIX_FAILED
    NEEDS_REBOOT REBOOT_REASONS HAD_PREVIOUS_RUN DELTA_NEW DELTA_GONE
    USE_GAMING USE_STREAMING USE_DEV USE_SSH USE_SHARING USE_MEDIA USE_PORTABLE DEEP
    OS_PRETTY IMAGE_NAME IMAGE_TAG IMAGE_VERSION CHASSIS VIRT DISK_ENCRYPTED SCRIPT_VERSION
    RUN_ID RUN_LOG STATE_DIR REPORT_DIR DESKTOP_USER DESKTOP_HOME
)
_REPORT_SAVED=""      # _report_state when every copy was last written; empty: write again

# _not_checked_note CHECK — for the table of checks, into REPLY: what of
# CHECK was not checked. A check with a result says "Not checked:" before it;
# for a skipped one the result column says it.
_not_checked_note() {
    REPLY="${CHECK_SKIPPED[$1]:-}"
    [[ -z "$REPLY" || "${CHECK_STATUS[$1]:-}" == skipped ]] || REPLY="Not checked: ${REPLY}"
}

# _report_state — everything the report shows, as one text to compare.
_report_state() {
    declare -p "${_REPORT_VARS[@]}" 2>/dev/null
    hostname 2>/dev/null
    [[ -f "$(_undo_dir)/undo-all.sh" ]] && echo "undo-all.sh"
    return 0
}

# _report_current STATE MD HTML — the last write_reports wrote every copy,
# with the same STATE, and they are all still there. MD and HTML are root's
# copies. The desktop user's are compared by the user, not by root (the
# folder is theirs): one that was deleted or changed is written again.
_report_current() {
    [[ -n "$_REPORT_SAVED" && "$1" == "$_REPORT_SAVED" && -s "$2" && -s "$3" ]] || return 1
    [[ "$REPORT_MD" == "$2" ]] || { _same_as_desktop_user "$REPORT_MD" < "$2" && _same_as_desktop_user "$REPORT_HTML" < "$3"; }
}

# write_reports — write the reports, unless those on disk already show how
# things stand now.
write_reports() {
    local base tmp_md tmp_html state text REPLY saved=1
    base="bazzite-security-${RUN_ID}"
    tmp_md="$STATE_DIR/reports/${base}.md"
    tmp_html="$STATE_DIR/reports/${base}.html"
    state=$(_report_state)
    _report_current "$state" "$tmp_md" "$tmp_html" && return 0
    _REPORT_SAVED=""
    mkdir -p "$STATE_DIR/reports"
    # Each written in one go: its status then tells whether all of it was
    # written (the disk may be full). One that could not be put together to
    # its end is written as far as it got, and not taken as saved.
    text=$(_write_markdown) || saved=0
    printf '%s\n' "$text" > "$tmp_md" || saved=0
    text=$(_write_html) || saved=0
    printf '%s\n' "$text" > "$tmp_html" || saved=0
    REPORT_MD="$tmp_md"
    REPORT_HTML="$tmp_html"

    # A copy the desktop user owns, in their report folder. It is written by
    # the user, not by root: the folder is theirs, so a symlink in its path
    # must not let root create files elsewhere.
    if [[ -n "$DESKTOP_USER" && -n "$REPORT_DIR" && "$REPORT_DIR" != "$STATE_DIR/reports" ]]; then
        if _as_desktop_user_limited 60 mkdir -p -- "$REPORT_DIR" 2>/dev/null \
           && _write_as_desktop_user "$REPORT_DIR/${base}.md" < "$tmp_md" \
           && _write_as_desktop_user "$REPORT_DIR/${base}.html" < "$tmp_html"; then
            REPORT_MD="$REPORT_DIR/${base}.md"
            REPORT_HTML="$REPORT_DIR/${base}.html"
            REPORT_FALLBACK=0
        else
            saved=0
            [[ "$REPORT_FALLBACK" -eq 1 ]] || print_status "WARN" "Could not write to ${REPORT_DIR}; the report is in ${STATE_DIR}/reports"
            REPORT_FALLBACK=1
        fi
    fi
    [[ "$saved" -eq 0 ]] || _REPORT_SAVED="$state"
}

# _write_as_desktop_user DEST — write stdin to DEST (mode 600) as the desktop user.
# With a time limit (see _as_user): the folder is that account's, and one that
# never answers must not hold up the weekly check. (Not _as_desktop_user_limited,
# which gives the program no input.)
_write_as_desktop_user() {
    local _AS_USER_SECS=60
    _as_desktop_user sh -c 'umask 077; cat > "$1"' sh "$1"
}

# _same_as_desktop_user FILE — FILE, read as the desktop user, is a regular
# file with the same content as stdin.
_same_as_desktop_user() {
    local _AS_USER_SECS=60
    _as_desktop_user sh -c '[ -f "$1" ] && cmp -s -- - "$1"' sh "$1"
}

# _md TEXT — TEXT as plain text in the Markdown report. Findings quote file
# names, settings and command output that other accounts and programs
# choose; a viewer that renders Markdown must show them, not act on them:
# no HTML (which could run a script or load a page), no links or images
# (a plain [name] stays as it is), no code span that swallows the rest of
# the line.
_md() { local LC_ALL=C REPLY; _md_v "$1."; printf '%s' "${REPLY%.}"; }   # "." as in _html
_md_v() {
    local LC_ALL=C s="$1" bs='\'
    s=${s//"$bs"/"$bs$bs"}
    s=${s//"<"/"$bs<"}
    s=${s//'`'/"$bs"'`'}
    s=${s//"!["/"!${bs}["}
    s=${s//"]("/"]${bs}("}
    s=${s//"]:"/"]${bs}:"}
    _chomp_v "$s"
}

# _md_fence TEXT — a code fence longer than any run of backticks in TEXT, so
# nothing in TEXT can close the block.
_md_fence() { local REPLY; _md_fence_v "$1"; printf '%s' "$REPLY"; }
_md_fence_v() {
    REPLY='```'
    while [[ "$1" == *"$REPLY"* ]]; do REPLY+='`'; done
}

_write_markdown() {
    local i w sorted found open kept check state
    _by_severity_v "${!F_SEV[@]}"; sorted="$REPLY"
    found="$(_sev_count high) high · $(_sev_count medium) medium · $(_sev_count low) low · $(_sev_count info) info"
    open=$(_open_counts); kept=$(kept_count)
    printf '# Bazzite Security Check - %s\n\n' "$(_md "$(hostname 2>/dev/null)")"
    printf '| | |\n|---|---|\n'
    printf '| Date | %s |\n' "$(date '+%Y-%m-%d %H:%M')"
    printf '| System | %s%s |\n' "${OS_PRETTY:-unknown}" "${IMAGE_NAME:+ (image ${IMAGE_NAME}:${IMAGE_TAG:-?}${IMAGE_VERSION:+, ${IMAGE_VERSION}})}"
    printf '| Hardware | %s%s%s |\n' "$CHASSIS" "${VIRT:+, virtual machine (${VIRT})}" \
        "$([[ $DISK_ENCRYPTED == yes ]] && echo ', encrypted disk')"
    printf '| Profile | %s |\n' "$(_profile_line)"
    printf '| **Score** | **%s** |\n' "$(_score_line)"
    printf '| Findings | %s |\n' "$found"
    [[ "$kept" -gt 0 ]] && printf '| Expected | %s (not counted) |\n' "$kept"
    [[ "$open" != "$found" ]] && printf '| Still open | %s |\n' "$open"
    if [[ "$FIX_APPLIED$FIX_SKIPPED$FIX_FAILED" != "000" ]]; then
        printf '| Fixes | %s applied · %s skipped · %s failed |\n' "$FIX_APPLIED" "$FIX_SKIPPED" "$FIX_FAILED"
    fi
    printf '\n'
    if [[ "${HAD_PREVIOUS_RUN:-0}" -eq 1 ]]; then
        printf '## Since the last check\n\n'
        for w in "${DELTA_GONE[@]}"; do _md_v "$w"; printf -- '- Resolved: %s\n' "$REPLY"; done
        for w in "${DELTA_NEW[@]}"; do _md_v "$w"; printf -- '- New: %s\n' "$REPLY"; done
        [[ ${#DELTA_GONE[@]} -eq 0 && ${#DELTA_NEW[@]} -eq 0 ]] && printf -- '- No changes.\n'
        printf '\n'
    fi
    if [[ "$NEEDS_REBOOT" -eq 1 ]]; then
        printf '> **Reboot needed** to finish: %s\n\n' "$(_join '; ' "${REBOOT_REASONS[@]}")"
    fi

    printf '## Findings\n\n'
    if [[ ${#F_SEV[@]} -eq 0 ]]; then
        printf 'Nothing to report - well done.\n\n'
    elif [[ ${#F_SEV[@]} -eq "$kept" ]]; then
        printf 'Every finding is Expected and not counted (see below).\n\n'
    fi
    while IFS= read -r i; do
        [[ -n "$i" && "${F_STATE[$i]}" != "expected" ]] || continue
        _sev_label_v "${F_SEV[$i]}"; printf '### [%s] ' "$REPLY"
        _md_v "${F_TITLE[$i]}"; printf '%s\n\n' "$REPLY"
        _md_v "${CHECK_TITLE[${F_CHECK[$i]}]:-${F_CHECK[$i]}}"; check="$REPLY"
        _finding_state_label_v "$i"; _md_v "$REPLY"; state="$REPLY"
        printf '*%s* · %s\n\n' "$check" "$state"
        if [[ -n "${F_NOW[$i]}" ]]; then
            _md_v "${F_NOW[$i]}"; printf -- '- **Now:** %s\n' "$REPLY"
        fi
        if [[ -n "${F_AFTER[$i]}" ]]; then
            _after_label_v "$i"; printf -- '- **%s:** ' "$REPLY"
            _md_v "${F_AFTER[$i]}"; printf '%s\n' "$REPLY"
        fi
        [[ -n "${F_NOW[$i]}${F_AFTER[$i]}" ]] && printf '\n'
        _md_v "${F_DETAIL[$i]}"; printf '%s\n\n' "$REPLY"
        if [[ -n "${F_AFFECT[$i]:-}" ]] && _still_open "$i"; then
            printf '**What this affects on Bazzite:**\n\n'
            _affects_text_v "$i"
            while IFS= read -r w; do
                [[ -n "$w" ]] || continue
                _md_v "$w"; printf -- '- %s\n' "$REPLY"
            done <<< "$REPLY"
            printf '\n'
        fi
        if [[ -n "${F_FIX[$i]}" && "${F_STATE[$i]}" != "fixed" && -n "${F_WARN[$i]}" ]]; then
            printf '**Before applying the fix:**\n\n'
            while IFS= read -r w; do
                [[ -n "$w" ]] || continue
                _md_v "${w%%|*}"; printf -- '- %s: ' "$REPLY"   # "tag|text"
                _md_v "${w#*|}"; printf '%s\n' "$REPLY"
            done <<< "${F_WARN[$i]}"
            printf '\n'
        fi
        if [[ -n "${F_MANUAL[$i]}" && "${F_STATE[$i]}" != "fixed" ]]; then
            _md_fence_v "${F_MANUAL[$i]}"
            printf '**How to fix it yourself:**\n\n%s\n%s\n%s\n\n' "$REPLY" "${F_MANUAL[$i]}" "$REPLY"
        fi
    done <<< "$sorted"

    if [[ "$kept" -gt 0 ]]; then
        printf '## Expected (not counted)\n\n'
        printf 'Problems you marked Expected: they do not lower the score and are not offered as fixes. Each counts again if it gets worse.\n\n'
        while IFS= read -r i; do
            [[ -n "$i" && "${F_STATE[$i]}" == "expected" ]] || continue
            _sev_label_v "${F_SEV[$i]}"; printf -- '- [%s] ' "$REPLY"
            _md_v "${F_TITLE[$i]//$'\n'/ }"; printf '%s ' "$REPLY"
            _finding_state_label_v "$i"; _md_v "$REPLY"
            printf '(%s; %s%s)\n' "${CHECK_TITLE[${F_CHECK[$i]}]:-${F_CHECK[$i]}}" "$REPLY" \
                "$([[ -n ${F_EXP_ITEMS[$i]:-} ]] && printf '; Expected: %s' "$(_md "$(_items_text "${F_EXP_ITEMS[$i]}")")")"
        done <<< "$sorted"
        printf '\n'
    fi
    printf '## All checks\n\n| Check | Result | Notes |\n|---|---|---|\n'
    local id note
    for id in "${CHECK_ORDER[@]}"; do
        note="${CHECK_NOTE[$id]:-}"
        [[ -n "${CHECK_NA[$id]:-}" ]] && note+="${note:+; }${CHECK_NA[$id]}"
        _not_checked_note "$id"; note+="${REPLY:+${note:+; }${REPLY}}"
        note="${note//$'\n'/; }"
        _md_v "$note"; note="${REPLY//|/\\|}"
        _status_label_v "${CHECK_STATUS[$id]:-}"
        printf '| %s | %s | %s |\n' "${CHECK_TITLE[$id]}" "$REPLY" "$note"
    done
    printf '\n## Not checked on purpose\n\n'
    _not_checked_text
    printf '\n## Undo and files\n\n'
    # undo-all.sh exists only once this run has applied a fix.
    if [[ -f "$(_undo_dir)/undo-all.sh" ]]; then
        printf -- '- Undo changes made by this tool: run it again with `--undo` (or `sudo %s`).\n' \
            "$(_undo_dir)/undo-all.sh"
    else
        printf -- '- Undo changes made by this tool: run it again with `--undo`.\n'
    fi
    printf -- '- Run log: `%s`\n' "$RUN_LOG"
    printf -- '- History (root only): `%s`\n\n' "$STATE_DIR"
    printf '_Generated by bazzite-sec-audit %s._\n' "$SCRIPT_VERSION"
}

# _report_group I — the report section of finding I: attention (high or
# medium open), look (low open), expected, notes (info) or fixed.
_report_group() { local REPLY; _report_group_v "$1"; echo "$REPLY"; }
_report_group_v() {
    if ! _still_open "$1"; then REPLY=fixed
    elif [[ "${F_STATE[$1]}" == expected ]]; then REPLY=expected
    elif [[ "${F_SEV[$1]}" == info ]]; then REPLY=notes
    elif [[ "${F_SEV[$1]}" == low ]]; then REPLY=look
    else REPLY=attention; fi
}

# _after_label_v I — what finding I's "after" is: the fix's result, or the
# goal of the manual steps.
_after_label_v() { if [[ -n "${F_FIX[$1]}" ]]; then REPLY="After the fix"; else REPLY="Goal"; fi; }

# _report_todo_v I — the one thing to do about finding I.
_report_todo_v() {
    local i="$1" first="${F_MANUAL[$1]%%$'\n'*}"
    if [[ -n "${F_FIX[$i]}" && "$FIX_MODE" != "confirm" && -n "${F_MANUAL[$i]}" ]]; then
        # Report-only run: no fix is offered in it.
        _clip_v "$first" 140
        REPLY="By hand: ${REPLY} (or run Security Check with fixes offered)"
    elif [[ -n "${F_FIX[$i]}" ]]; then
        _check_area_v "${F_CHECK[$i]}"
        REPLY="Fix it in Security Check: dashboard → ${REPLY} → ${CHECK_TITLE[${F_CHECK[$i]}]:-${F_CHECK[$i]}} (shown with its commands first; can be undone)."
    elif [[ -n "${F_MANUAL[$i]}" ]]; then
        _clip_v "$first" 160
        REPLY="By hand: ${REPLY}"
    else
        REPLY='Read the details below.'
    fi
}

# _report_card I — finding I as a card: what it is, now / after, what to
# do, what it affects, side effects; long details and the manual steps fold.
_report_card() {
    local i="$1" sev="${F_SEV[$1]}" cls w nlines head rest
    local -a lines=()
    cls="$sev"; _still_open "$i" || cls+=" fixed"; [[ "${F_STATE[$i]}" == expected ]] && cls+=" expected"
    _html_v "${F_TITLE[$i]}"; printf '<div class="f %s" id="f%s"><h3>%s</h3>' "$cls" "$i" "$REPLY"
    _sev_label_v "$sev"; printf '<div class="meta">%s · ' "$REPLY"
    _html_v "${CHECK_TITLE[${F_CHECK[$i]}]:-${F_CHECK[$i]}}"; printf '%s · ' "$REPLY"
    _finding_state_label_v "$i"; _html_v "$REPLY"; printf '%s</div>' "$REPLY"
    if [[ -n "${F_NOW[$i]}${F_AFTER[$i]}" ]]; then
        printf '<table class="na">'
        if [[ -n "${F_NOW[$i]}" ]]; then
            _html_v "${F_NOW[$i]}"; printf '<tr><th>Now</th><td>%s</td></tr>' "$REPLY"
        fi
        if [[ -n "${F_AFTER[$i]}" ]]; then
            _after_label_v "$i"; printf '<tr><th>%s</th>' "$REPLY"
            _html_v "${F_AFTER[$i]}"; printf '<td>%s</td></tr>' "$REPLY"
        fi
        printf '</table>'
    fi
    if _still_open "$i" && [[ "${F_STATE[$i]}" != expected ]]; then
        _report_todo_v "$i"; _html_v "$REPLY"
        printf '<div class="todo"><b>What to do</b>%s</div>' "$REPLY"
    fi
    # Long lists (files, apps) fold after the first lines.
    mapfile -t lines <<< "${F_DETAIL[$i]}"; nlines=${#lines[@]}
    if (( nlines > 10 )); then
        head=$(head -n 6 <<< "${F_DETAIL[$i]}"); rest=$(tail -n +7 <<< "${F_DETAIL[$i]}")
        _reflow_html_v "$head"; printf '<p>%s</p><details>' "$REPLY"
        _reflow_html_v "$rest"
        printf '<summary>Show the other %s lines</summary><p>%s</p></details>' "$(( nlines - 6 ))" "$REPLY"
    else
        _reflow_html_v "${F_DETAIL[$i]}"; printf '<p>%s</p>' "$REPLY"
    fi
    if [[ -n "${F_AFFECT[$i]:-}" ]] && _still_open "$i"; then
        printf '<div class="meta">What this affects on Bazzite:</div><ul class="affects">'
        _affects_text_v "$i"
        while IFS= read -r w; do
            [[ -n "$w" ]] || continue
            _html_v "$w"; printf '<li>%s</li>' "$REPLY"
        done <<< "$REPLY"
        printf '</ul>'
    fi
    if [[ -n "${F_FIX[$i]}" && "${F_STATE[$i]}" != "fixed" && -n "${F_WARN[$i]}" ]]; then
        printf '<div class="meta">Before applying the fix:</div><ul class="warn">'
        while IFS= read -r w; do
            [[ -n "$w" ]] || continue
            _html_v "${w%%|*}"; printf '<li><b>%s</b> - ' "$REPLY"   # "tag|text"
            _html_v "${w#*|}"; printf '%s</li>' "$REPLY"
        done <<< "${F_WARN[$i]}"
        printf '</ul>'
    fi
    if [[ -n "${F_MANUAL[$i]}" && "${F_STATE[$i]}" != "fixed" ]]; then
        _html_v "${F_MANUAL[$i]}"
        printf '<details><summary>How to fix it yourself</summary><pre>%s</pre></details>' "$REPLY"
    fi
    printf '</div>\n'
}

_write_html() {
    local i id note sorted kept
    _by_severity_v "${!F_SEV[@]}"; sorted="$REPLY"
    kept=$(kept_count)
    cat << 'EOF'
<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Bazzite Security Check</title>
<style>
:root{--bg:#f6f5fa;--card:#fff;--fg:#1d1b26;--muted:#5f5b6e;--line:#e2dfeb;--accent:#8a2be2;
--high:#c62828;--medium:#d97706;--low:#2563eb;--info:#6b7280;--ok:#15803d;--code:#f0eef6}
@media (prefers-color-scheme:dark){:root{--bg:#14121a;--card:#1e1b27;--fg:#ece9f5;--muted:#a8a3b8;
--line:#332e40;--accent:#b57bff;--high:#ef5350;--medium:#f59e0b;--low:#60a5fa;--info:#9ca3af;--ok:#4ade80;--code:#2a2636}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.55 system-ui,-apple-system,"Noto Sans",sans-serif}
main{max-width:960px;margin:0 auto;padding:24px 16px 48px}
h1{font-size:1.6rem;margin:0 0 4px}h2{margin:32px 0 12px;font-size:1.2rem}
.sub{color:var(--muted);margin:0 0 20px}
.top{display:flex;gap:16px;flex-wrap:wrap;align-items:stretch}
.score{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px 22px;min-width:180px;text-align:center}
.score b{display:block;font-size:2.6rem;line-height:1.1;color:var(--accent)}
.facts{flex:1;min-width:260px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px 18px}
.facts div{display:flex;gap:10px;padding:3px 0}.facts div:not(.pills) span:first-child{color:var(--muted);min-width:90px;flex-shrink:0}
.pills{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
.pill{border-radius:999px;padding:2px 10px;font-size:.85rem;color:#fff}
.p-high{background:var(--high)}.p-medium{background:var(--medium)}.p-low{background:var(--low)}.p-info{background:var(--info)}
.f{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--info);border-radius:10px;padding:12px 16px;margin:10px 0}
.f.high{border-left-color:var(--high)}.f.medium{border-left-color:var(--medium)}.f.low{border-left-color:var(--low)}
.f h3{margin:0 0 4px;font-size:1.02rem}.meta{color:var(--muted);font-size:.85rem;margin-bottom:6px}
.f.fixed{opacity:.75}.f.fixed h3::after{content:" ✓ fixed";color:var(--ok);font-size:.85rem}
.f.expected{opacity:.85}.f.expected h3::after{content:" ✓ Expected";color:var(--ok);font-size:.85rem}
p{margin:6px 0;overflow-wrap:anywhere}
pre{background:var(--code);border-radius:8px;padding:10px 12px;font-size:.85rem;margin:6px 0;
white-space:pre-wrap;overflow-wrap:anywhere}
td{overflow-wrap:anywhere}.note p{white-space:pre-wrap}
table{width:100%;border-collapse:collapse;background:var(--card);border-radius:10px;overflow:hidden;font-size:.9rem}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
.s-pass{color:var(--ok)}.s-fail{color:var(--high)}.s-na,.s-skipped{color:var(--muted)}.s-error{color:var(--medium)}
.note{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 16px}
.reboot{border-color:var(--medium)}
table.na{background:none;margin:6px 0;width:auto}table.na th{color:var(--muted);font-weight:normal;padding:2px 12px 2px 0;border:0}
table.na td{padding:2px 0;border:0}
ul.warn{margin:4px 0 6px;padding-left:20px}ul.warn li::marker{content:"⚠  ";color:var(--medium)}
@media (max-width:600px){th:nth-child(3),td:nth-child(3){display:none}}
nav{display:flex;gap:14px;flex-wrap:wrap;margin:14px 0 0;font-size:.9rem}nav a{color:var(--accent);text-decoration:none}
.next{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:6px 0;margin:0}
.next li{list-style:none;display:flex;gap:12px;align-items:flex-start;padding:10px 18px;border-bottom:1px solid var(--line)}
.next li:last-child{border-bottom:0}.next a{color:var(--fg);font-weight:600;text-decoration:none}.next a:hover{text-decoration:underline}
.next .do{color:var(--muted);font-size:.9rem;display:block;font-weight:normal}
.tag{border-radius:6px;padding:1px 7px;font-size:.75rem;font-weight:700;color:#fff;flex-shrink:0;margin-top:3px}
.t-high{background:var(--high)}.t-medium{background:var(--medium)}.t-low{background:var(--low)}.t-info{background:var(--info)}
.areas{display:flex;gap:8px;flex-wrap:wrap;margin:14px 0 0}
.area{border:1px solid var(--line);border-radius:999px;padding:3px 12px;font-size:.85rem;background:var(--card)}
.area.bad{border-color:var(--high);color:var(--high)}.area.warn{border-color:var(--low);color:var(--low)}
.area.ok{border-color:var(--ok);color:var(--ok)}
.todo{border-radius:8px;padding:8px 12px;margin:8px 0;background:var(--code)}
.todo b{display:block;font-size:.85rem;color:var(--accent);margin-bottom:2px}
details{margin:6px 0}summary{cursor:pointer;color:var(--accent);font-size:.9rem}
.empty{color:var(--muted)}
</style></head><body><main>
EOF
    printf '<h1>Bazzite Security Check</h1><p class="sub">%s · %s</p>\n' \
        "$(_html "$(hostname 2>/dev/null)")" "$(date '+%Y-%m-%d %H:%M')"
    printf '<div class="top"><div class="score"><b>%s</b>out of 100 · grade %s%s</div><div class="facts">\n' \
        "$SCORE_NOW" "$GRADE_NOW" "$([[ $SCORE_NOW != "$SCORE" ]] && printf '<br><small>%s when checked; fixes checked again count</small>' "$SCORE")"
    printf '<div><span>System</span><span>%s</span></div>\n' \
        "$(_html "${OS_PRETTY:-unknown}${IMAGE_NAME:+ (${IMAGE_NAME}:${IMAGE_TAG:-?})}")"
    printf '<div><span>Version</span><span>%s</span></div>\n' "$(_html "${IMAGE_VERSION:--}")"
    printf '<div><span>Profile</span><span>%s</span></div>\n' "$(_html "$(_profile_line)")"
    if [[ "$FIX_APPLIED$FIX_SKIPPED$FIX_FAILED" != "000" ]]; then
        printf '<div><span>Fixes</span><span>%s applied · %s skipped · %s failed</span></div>\n' \
            "$FIX_APPLIED" "$FIX_SKIPPED" "$FIX_FAILED"
    fi
    printf '<div class="pills"><span class="pill p-high">%s high</span><span class="pill p-medium">%s medium</span>' \
        "$(_open_count high)" "$(_open_count medium)"
    printf '<span class="pill p-low">%s low</span><span class="pill p-info">%s info</span>%s</div></div></div>\n' \
        "$(_open_count low)" "$(_open_count info)" "$([[ $SCORE_NOW != "$SCORE" ]] && echo ' <span class="sub">open now</span>')"

    if [[ "$NEEDS_REBOOT" -eq 1 ]]; then
        printf '<h2>Reboot needed</h2><div class="note reboot">%s</div>\n' \
            "$(_html "$(_join '; ' "${REBOOT_REASONS[@]}")")"
    fi
    if [[ "${HAD_PREVIOUS_RUN:-0}" -eq 1 ]]; then
        printf '<h2>Since the last check</h2><div class="note">'
        [[ ${#DELTA_GONE[@]} -gt 0 ]] && printf '✔ Resolved: %s<br>' "$(_html "$(_join '; ' "${DELTA_GONE[@]}")")"
        [[ ${#DELTA_NEW[@]} -gt 0 ]] && printf '⚠ New: %s<br>' "$(_html "$(_join '; ' "${DELTA_NEW[@]}")")"
        [[ ${#DELTA_GONE[@]} -eq 0 && ${#DELTA_NEW[@]} -eq 0 ]] && printf 'No changes.'
        printf '</div>\n'
    fi

    # Areas at a glance and a short way through the page.
    printf '<div class="areas">'
    local area ast
    _area_states_v
    while IFS=$'\t' read -r area ast; do
        [[ -n "$area" ]] || continue
        _state_icon_v "$ast"; printf '<span class="area %s">%s ' "$ast" "$REPLY"
        _html_v "$area"; printf '%s</span>' "$REPLY"
    done <<< "$REPLY"
    printf '</div>\n<nav><a href="#next">What to do next</a><a href="#attention">Needs attention</a><a href="#look">Worth a look</a>%s<a href="#notes">Notes</a><a href="#checks">All checks</a><a href="#undo">Undo</a></nav>\n' \
        "$([[ "$kept" -gt 0 ]] && echo '<a href="#expected">Expected</a>')"

    # What to do next: the open problems, most severe first, each with the
    # one thing to do about it.
    printf '<h2 id="next">What to do next</h2>\n'
    local n=0
    while IFS= read -r i; do
        [[ -n "$i" ]] && _still_open "$i" && [[ "${F_SEV[$i]}" =~ ^(high|medium|low)$ && "${F_STATE[$i]}" != expected ]] || continue
        (( n == 0 )) && printf '<ol class="next">'
        n=$((n + 1))
        _sev_label_v "${F_SEV[$i]}"; printf '<li><span class="tag t-%s">%s</span>' "${F_SEV[$i]}" "$REPLY"
        _html_v "${F_TITLE[$i]}"; printf '<span><a href="#f%s">%s</a>' "$i" "$REPLY"
        _report_todo_v "$i"; _html_v "$REPLY"; printf '<span class="do">%s</span></span></li>' "$REPLY"
        (( n >= 10 )) && break
    done <<< "$sorted"
    if (( n > 0 )); then printf '</ol>\n'
    elif [[ "$kept" -gt 0 ]]; then printf '<div class="note">Nothing needs doing: what is left is Expected and not counted.</div>\n'
    else printf '<div class="note">Nothing needs doing - well done.</div>\n'; fi

    # The findings, by how urgent they are.
    local group gid gtitle any
    for group in attention look expected notes fixed; do
        case "$group" in
            attention) gtitle="Needs attention" ;;
            look)      gtitle="Worth a look" ;;
            expected)  gtitle="Expected (not counted)" ;;
            notes)     gtitle="Notes" ;;
            fixed)     gtitle="Fixed in this run" ;;
        esac
        any=0
        while IFS= read -r i; do
            [[ -n "$i" ]] && _report_group_v "$i" && [[ "$REPLY" == "$group" ]] || continue
            (( any )) || printf '<h2 id="%s">%s</h2>\n' "$group" "$gtitle"
            any=1
            _report_card "$i"
        done <<< "$sorted"
        (( any )) || [[ "$group" == fixed || "$group" == expected ]] || printf '<h2 id="%s">%s</h2><div class="note empty">None.</div>\n' "$group" "$gtitle"
    done

    printf '<h2 id="checks">All checks</h2><table><tr><th>Check</th><th>Result</th><th>Notes</th></tr>\n'
    for id in "${CHECK_ORDER[@]}"; do
        note="${CHECK_NOTE[$id]:-}"
        [[ -n "${CHECK_NA[$id]:-}" ]] && note+="${note:+; }${CHECK_NA[$id]}"
        _not_checked_note "$id"; note+="${REPLY:+${note:+; }${REPLY}}"
        _html_v "${CHECK_TITLE[$id]}"; printf '<tr><td>%s</td>' "$REPLY"
        _status_label_v "${CHECK_STATUS[$id]:-}"; printf '<td class="s-%s">%s</td>' "${CHECK_STATUS[$id]:-na}" "$REPLY"
        _reflow_html_v "$note"; printf '<td>%s</td></tr>\n' "$REPLY"
    done
    printf '</table>\n<h2>Not checked on purpose</h2><div class="note"><p>%s</p></div>\n' \
        "$(_html "$(_not_checked_text)")"
    local undo_all=""
    [[ -f "$(_undo_dir)/undo-all.sh" ]] && undo_all=", or <code>sudo $(_html "$(_undo_dir)/undo-all.sh")</code>"
    printf '<h2 id="undo">Undo</h2><div class="note">Run the tool again with <code>--undo</code> to reverse changes it made%s.<br>Run log: <code>%s</code></div>\n' \
        "$undo_all" "$(_html "$RUN_LOG")"
    printf '<p class="sub">Generated by bazzite-sec-audit %s</p></main></body></html>\n' "$SCRIPT_VERSION"
}

# _term_color SCORE — green, yellow or red for the terminal summary.
_term_color() {
    if (( $1 >= 80 )); then printf '%s' "$GREEN"; elif (( $1 >= 60 )); then printf '%s' "$YELLOW"; else printf '%s' "$RED"; fi
}

print_summary() {
    printf '\n%s══════════════════════════════════════════════════════%s\n' "$BOLD" "$RESET"
    printf '  Score: %s%s%s/100 (grade %s)   %s high · %s medium · %s low · %s info\n' \
        "$(_term_color "$SCORE")$BOLD" "$SCORE" "$RESET" "$GRADE" \
        "$(_sev_count high)" "$(_sev_count medium)" "$(_sev_count low)" "$(_sev_count info)"
    [[ "$(kept_count)" -gt 0 ]] && printf '  Expected (not counted): %s\n' "$(kept_count)"
    if [[ "$SCORE_NOW" != "$SCORE" ]]; then
        printf '  After the fixes that were checked again: %s%s%s/100 (grade %s); still open: %s\n' \
            "$(_term_color "$SCORE_NOW")$BOLD" "$SCORE_NOW" "$RESET" "$GRADE_NOW" "$(_open_counts)"
    fi
    if [[ "$FIX_APPLIED$FIX_SKIPPED$FIX_FAILED" != "000" ]]; then
        printf '  Fixes: %s applied · %s skipped · %s failed\n' "$FIX_APPLIED" "$FIX_SKIPPED" "$FIX_FAILED"
    fi
    if [[ "${HAD_PREVIOUS_RUN:-0}" -eq 1 ]]; then
        [[ ${#DELTA_GONE[@]} -gt 0 ]] && printf '  %s✔ Resolved since last check:%s %s\n' "$GREEN" "$RESET" "$(_join '; ' "${DELTA_GONE[@]}")"
        [[ ${#DELTA_NEW[@]} -gt 0 ]] && printf '  %s⚠ New since last check:%s %s\n' "$YELLOW" "$RESET" "$(_join '; ' "${DELTA_NEW[@]}")"
    fi
    [[ "$NEEDS_REBOOT" -eq 1 ]] && printf '  %sReboot needed:%s %s\n' "$YELLOW" "$RESET" "$(_join '; ' "${REBOOT_REASONS[@]}")"
    printf '  Report: %s\n          %s\n' "$REPORT_HTML" "$REPORT_MD"
    printf '%s══════════════════════════════════════════════════════%s\n' "$BOLD" "$RESET"
}

# final_dialog — closing summary when the dashboard was skipped
# (--no-dashboard); offers to open the HTML report.
final_dialog() {
    [[ "$UI_MODE" == "kde" ]] || return 0
    local text
    text="Score: $(_score_line)
Still open: $(_open_counts)"
    if [[ "$FIX_APPLIED$FIX_SKIPPED$FIX_FAILED" != "000" ]]; then
        text+=$'\n'"Fixes: ${FIX_APPLIED} applied, ${FIX_SKIPPED} skipped, ${FIX_FAILED} failed"
        [[ "$FIX_APPLIED" -gt 0 ]] && text+=$'\n'"Changed your mind? Run the tool with --undo."
    fi
    [[ "$NEEDS_REBOOT" -eq 1 ]] && text+=$'\n\n'"Reboot to finish: $(_join '; ' "${REBOOT_REASONS[@]}")"
    if [[ "$REPORT_FALLBACK" -eq 1 ]]; then
        text+=$'\n\n'"The report could not be saved in ${REPORT_DIR} (${DESKTOP_USER} cannot write there), so it is only in ${STATE_DIR}/reports, which only root can read. Run the tool with --wizard to choose another folder."
        ui_msg "$text"
        return 0
    fi
    text+=$'\n\n'"Report: ${REPORT_HTML}"
    if ui_yesno "$text" "Open the report" "Close" "y"; then
        _open_report
    fi
}
