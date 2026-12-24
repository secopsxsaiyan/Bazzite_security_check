# shellcheck shell=bash
# The dashboard: after the checks, one window with the score, the open
# problems, a status line for every area and a row for every check. Pick a
# check to see what it found and the settings it saw; pick an action to fix
# problems, open the report or undo changes. It stays open until Finish.

# _check_area CHECK — the area a check belongs to.
_check_area() { local REPLY; _check_area_v "$1"; echo "$REPLY"; }
_check_area_v() {
    case "${1#check_}" in
        image_signature|system_updates|layered_packages|repos) REPLY="System" ;;
        flatpak|flatpak_sandbox) REPLY="Apps" ;;
        firmware|secure_boot|disk_encryption|kernel_args|selinux|sysctl) REPLY="Boot" ;;
        firewall|listening_services|ssh_server) REPLY="Network" ;;
        accounts|sudo|autologin) REPLY="Accounts" ;;
        screen_lock|home_permissions|secrets) REPLY="Desktop" ;;
        containers|game_streaming) REPLY="Dev & gaming" ;;
        deep_*) REPLY="Deep" ;;
        *) REPLY="Other" ;;
    esac
}

# Per-check caches for drawing the dashboard: the finding indexes of each
# check (fixed once the checks have run) and each check's state (refreshed
# for every redraw, since fixes change it).
declare -gA _CF=() _CSTATE=()
_CF_READY=0

# _dash_index — fill _CF in one pass over the findings, most severe first.
_dash_index() {
    local i REPLY
    _CF=()
    _by_severity_v "${!F_CHECK[@]}"
    while IFS= read -r i; do
        [[ -n "$i" ]] && _CF["${F_CHECK[$i]}"]+="${i}"$'\n'
    done <<< "$REPLY"
    _CF_READY=1
}

# _check_findings CHECK — CHECK's finding indexes, most severe first.
_check_findings() { local REPLY; _check_findings_v "$1"; printf '%s' "$REPLY"; }
_check_findings_v() {
    if [[ "$_CF_READY" -eq 1 ]]; then
        REPLY="${_CF[$1]:-}"
        return 0
    fi
    local i
    local -a mine=()
    for i in "${!F_CHECK[@]}"; do [[ "${F_CHECK[$i]}" == "$1" ]] && mine+=("$i"); done
    _by_severity_v "${mine[@]}"
}

# _check_state CHECK — one word for where CHECK stands now:
#   bad (high/medium open)  warn (low open)  reboot (fixed, needs a reboot)
#   fixed  note (only info)  ok  na  skipped  error
_check_state() { local REPLY; _check_state_v "$1"; echo "$REPLY"; }
_check_state_v() {
    local id="$1" i bad=0 warn=0 note=0 reboot=0 fixed=0
    case "${CHECK_STATUS[$id]:-}" in
        na|skipped|error) REPLY="${CHECK_STATUS[$id]}"; return 0 ;;
    esac
    _check_findings_v "$id"
    while IFS= read -r i; do
        [[ -n "$i" ]] || continue
        if [[ "${F_VERIFY[$i]}" == "gone" ]]; then fixed=1; continue; fi
        if [[ "${F_STATE[$i]}" == "expected" ]]; then note=1; continue; fi
        if [[ "${F_STATE[$i]}" == "fixed" && "${F_VERIFY[$i]}" != "still" ]]; then
            if [[ "${F_VERIFY[$i]}" == "reboot" ]]; then reboot=1; else fixed=1; fi
            continue
        fi
        case "${F_SEV[$i]}" in
            high|medium) bad=1 ;;
            low) warn=1 ;;
            *) note=1 ;;
        esac
    done <<< "$REPLY"
    if   (( bad ));    then REPLY=bad
    elif (( warn ));   then REPLY=warn
    elif (( reboot )); then REPLY=reboot
    elif (( fixed ));  then REPLY=fixed
    elif (( note ));   then REPLY=note
    else REPLY=ok; fi
}

# _shown_state_v CHECK — CHECK's state from this redraw's cache, or now.
_shown_state_v() {
    REPLY="${_CSTATE[$1]:-}"
    [[ -n "$REPLY" ]] || _check_state_v "$1"
}

_state_icon() { local REPLY; _state_icon_v "$1"; echo "$REPLY"; }
_state_icon_v() {
    case "$1" in
        bad) REPLY="✖" ;; warn) REPLY="⚠" ;; reboot) REPLY="↻" ;; fixed|ok) REPLY="✔" ;;
        note) REPLY="ℹ" ;; na) REPLY="–" ;; *) REPLY="?" ;;
    esac
}

_state_color() {
    case "$1" in
        bad) echo "$C_HIGH" ;; warn) echo "$C_MEDIUM" ;; reboot) echo "$C_LOW" ;;
        fixed|ok) echo "$C_OK" ;; *) echo "$C_INFO" ;;
    esac
}

# _check_row CHECK — the dashboard row: icon, title and what stands now.
_check_row() { local REPLY; _check_row_v "$1"; printf '%s' "$REPLY"; }
_check_row_v() {
    local id="$1" st i sum="" fixable=0 still=0 kept=0
    local -A n=()
    _shown_state_v "$id"; st="$REPLY"
    _check_findings_v "$id"
    while IFS= read -r i; do
        [[ -n "$i" ]] || continue
        [[ "${F_VERIFY[$i]}" == "gone" ]] && continue
        [[ "${F_STATE[$i]}" == "expected" ]] && { kept=$((kept + 1)); continue; }
        if [[ "${F_STATE[$i]}" == "fixed" ]]; then
            [[ "${F_VERIFY[$i]}" == "still" ]] || continue
            still=1
        elif [[ -n "${F_FIX[$i]}" && "$FIX_MODE" == "confirm" ]]; then
            fixable=1
        fi
        n["${F_SEV[$i]}"]=$(( ${n[${F_SEV[$i]}]:-0} + 1 ))
    done <<< "$REPLY"
    case "$st" in
        bad|warn)
            local s
            for s in high medium low; do
                [[ -n "${n[$s]:-}" ]] && sum+="${sum:+, }${n[$s]} ${s}"
            done
            [[ $fixable -eq 1 ]] && sum+=" · fix available"
            [[ $still -eq 1 ]] && sum+=" · fix applied, still found" ;;
        reboot)  sum="fixed - active after a reboot" ;;
        fixed)   sum="fixed in this run" ;;
        note)    sum="${n[info]:-1} note(s)"
                 [[ $kept -gt 0 ]] && sum="${kept} Expected${n[info]:+, ${n[info]} note(s)}" ;;
        ok)      sum="OK" ;;
        na)      _clip_v "${CHECK_NA[$id]:-}" 60; sum="not applicable: ${REPLY}" ;;
        skipped) _clip_v "${CHECK_SKIPPED[$id]:-}" 60; sum="not checked: ${REPLY}" ;;
        error)   sum="did not complete (see the run log)" ;;
    esac
    _state_icon_v "$st"
    REPLY="${REPLY}  ${CHECK_TITLE[$id]}  —  ${sum}"
}

# _check_affects_v CHECK — for the dashboard row: the features in use that the
# fixes of CHECK's open findings would stop, or ask about (Expected ones
# are not offered as fixes).
# Only features known to be in use are named here; ones whose use cannot
# be told (Remote Play with only Steam installed) are named on the check's
# page and in the Apply dialog.
_check_affects_v() {
    local i key name st why mark x stop="" ask="" out=""
    local -A seen=() names=()
    _check_findings_v "$1"
    while IFS= read -r i; do
        [[ -n "$i" && "${F_STATE[$i]}" != "expected" ]] && _still_open "$i" || continue
        _affects_list_v "$i"
        while IFS=$'\t' read -r key name st why mark x; do
            [[ "$st" == in ]] || continue
            case "$mark" in
                "!") seen["$key"]='!' ;;
                "?") [[ -n "${seen[$key]:-}" ]] || seen["$key"]='?' ;;
            esac
            names["$key"]="$name"
        done <<< "$REPLY"
    done <<< "$REPLY"
    REPLY=""
    [[ ${#seen[@]} -gt 0 ]] || return 0
    # "Stops" wins over "asks" for a feature two findings touch.
    # Sorted by name so the row reads the same every time.
    while IFS=$'\t' read -r name key; do
        [[ -n "$key" ]] || continue
        if [[ "${seen[$key]}" == '!' ]]; then stop+="${stop:+, }${name}"; else ask+="${ask:+, }${name}"; fi
    done < <(for key in "${!seen[@]}"; do printf '%s\t%s\n' "${names[$key]}" "$key"; done | sort)
    [[ -n "$stop" ]] && out="fix would stop ${stop}"
    [[ -n "$ask" ]] && out+="${out:+; }fix asks what to keep for ${ask}"
    [[ -n "$out" ]] && REPLY="In use here: ${out}"
    return 0
}

# _state_rank_v STATE — how bad a check state is (for an area's summary).
_state_rank_v() {
    case "$1" in bad) REPLY=5 ;; warn) REPLY=4 ;; reboot) REPLY=3 ;; error|skipped) REPLY=2 ;; note) REPLY=1 ;; *) REPLY=0 ;; esac
}

# _area_states — "AREA<TAB>STATE" per area, in check order: the worst
# state of its checks (notes and n/a count as ok).
_area_states() { local REPLY; _area_states_v; printf '%s' "$REPLY"; }
_area_states_v() {
    local id a st rank out=""
    local -a order=()
    local -A worst=()
    for id in "${CHECK_ORDER[@]}"; do
        _check_area_v "$id"; a="$REPLY"
        [[ -n "${worst[$a]+x}" ]] || { order+=("$a"); worst["$a"]=ok; }
        _shown_state_v "$id"; st="$REPLY"
        _state_rank_v "$st"; rank="$REPLY"
        _state_rank_v "${worst[$a]}"
        (( rank > REPLY )) && worst["$a"]="$st"
    done
    for a in "${order[@]}"; do
        st="${worst[$a]}"
        [[ "$st" == "note" || "$st" == "na" ]] && st=ok
        out+="$a"$'\t'"$st"$'\n'
    done
    REPLY="$out"
}

# _areas_html — one coloured status per area, the worst of its checks.
_areas_html() {
    local a st out=""
    while IFS=$'\t' read -r a st; do
        [[ -n "$a" ]] || continue
        out+="${out:+ &nbsp;·&nbsp; }$(_html "$a") <font color=\"$(_state_color "$st")\"><b>$(_state_icon "$st")</b></font>"
    done < <(_area_states)
    printf '%s' "$out"
}

# _dashboard_html — the header above the list: score, PC, open problems.
_dashboard_html() {
    local h col s chips="" fixed=0 verified=0 reboot=0 i
    if (( SCORE_NOW >= 80 )); then col="$C_OK"; elif (( SCORE_NOW >= 60 )); then col="$C_MEDIUM"; else col="$C_HIGH"; fi
    for s in high medium low info; do
        chips+="<font color=\"$(_sev_color "$s")\">●</font> $(_open_count "$s") ${s} &nbsp; "
    done
    for i in "${!F_STATE[@]}"; do
        [[ "${F_STATE[$i]}" == "fixed" ]] || continue
        fixed=$((fixed + 1))
        case "${F_VERIFY[$i]}" in verified) verified=$((verified + 1)) ;; reboot) reboot=$((reboot + 1)) ;; esac
    done
    local info was=""
    info="<b>$(_html "$(hostname 2>/dev/null)")</b> · $(_html "${OS_PRETTY:-unknown OS}")"
    [[ -n "$IMAGE_NAME" ]] && info+=" · image $(_html "${IMAGE_NAME}:${IMAGE_TAG:-?}")"
    info+="<br>$(_html "$(_usecase_summary)") · $(_html "$(_depth_label)")"
    info+="<br><b>Open:</b> ${chips}"
    if (( fixed > 0 )); then
        info+="<br><b>Fixed in this run:</b> ${fixed} (${verified} checked again and gone"
        [[ $reboot -gt 0 ]] && info+=", ${reboot} after a reboot"
        info+=")"
    fi
    [[ "$SCORE_NOW" != "$SCORE" ]] && was="${SCORE} when checked"
    if [[ "$UI_MODE" == "kde" ]]; then
        h="<html><table width=\"100%\" cellpadding=\"6\"><tr>"
        h+="<td align=\"center\" valign=\"middle\" width=\"150\"><span style=\"font-size:28pt; font-weight:600; color:${col}\">${SCORE_NOW}</span><br>of 100 · grade ${GRADE_NOW}"
        [[ -n "$was" ]] && h+="<br><small>${was}</small>"
        h+="</td><td valign=\"middle\">${info}</td></tr></table>"
    else
        h="<html><h3>Bazzite Security Check</h3><p><b>Score: ${SCORE_NOW}/100 (grade ${GRADE_NOW})</b>${was:+ - ${was}}</p><p>${info}</p>"
    fi
    h+="<p>$(_areas_html)</p>"
    if [[ "$NEEDS_REBOOT" -eq 1 ]]; then
        h+="<p><font color=\"${C_MEDIUM}\"><b>↻ Reboot to finish:</b></font> $(_html "$(_join '; ' "${REBOOT_REASONS[@]}")")</p>"
    fi
    if [[ "${HAD_PREVIOUS_RUN:-0}" -eq 1 ]]; then
        if [[ ${#DELTA_NEW[@]} -gt 0 || ${#DELTA_GONE[@]} -gt 0 ]]; then
            h+="<p><b>Since the last check:</b> ${#DELTA_GONE[@]} resolved, ${#DELTA_NEW[@]} new"
            [[ ${#DELTA_NEW[@]} -gt 0 ]] && h+=" ($(_html "$(_clip "$(_join '; ' "${DELTA_NEW[@]}")" 160)"))"
            h+="</p>"
        else
            h+="<p><b>Since the last check:</b> no changes.</p>"
        fi
    fi
    if [[ "$FIX_MODE" != "confirm" ]]; then
        h+="<p><i>Report only: nothing on this PC will be changed in this run.</i></p>"
    fi
    if [[ "$REPORT_FALLBACK" -eq 1 ]]; then
        h+="<p><font color=\"${C_MEDIUM}\">⚠</font> The report could not be saved in $(_html "$REPORT_DIR") (${DESKTOP_USER} cannot write there); it is in $(_html "$STATE_DIR/reports"), which only root can read. Run the tool with --wizard to choose another folder.</p>"
    elif [[ "$UI_MODE" != "kde" ]]; then
        h+="<p>Report: $(_html "$REPORT_HTML")</p>"
    fi
    h+="<p>Pick a check to see what it found and the settings it saw, or an action.</p></html>"
    printf '%s' "$h"
}

# _finding_html I — one finding on a check's page.
_finding_html() {
    local i="$1" h state
    local -a warns=()
    h="<p>$(_badge "${F_SEV[$i]}") &nbsp;<b>$(_html "${F_TITLE[$i]}")</b>"
    state=$(_finding_state_label "$i")
    h+="<br><i>$(_html "$state")</i></p>"
    h+="$(_now_after_html "${F_NOW[$i]}" "${F_AFTER[$i]}" "$([[ -n ${F_FIX[$i]} ]] && echo "After the fix" || echo "Goal")")"
    h+="<p>$(_rich "${F_DETAIL[$i]}")</p>"
    _still_open "$i" && h+="$(affects_html "$i")"
    if _still_open "$i"; then
        if [[ -n "${F_FIX[$i]}" ]]; then
            mapfile -t warns < <(_fix_warnings "$i" "x" "")
            [[ -n "${warns[0]:-}" ]] || warns=()
            h+="$(_warnings_html "${warns[@]}")"
        fi
        if [[ -n "${F_MANUAL[$i]}" ]]; then
            h+="<p><b>How to fix it yourself:</b></p>$(_pre "${F_MANUAL[$i]}" 20)"
        fi
    fi
    printf '%s' "$h"
}

# _fix_possible I — finding I has a fix this run can offer (once it is not
# Expected any more, for an Expected one).
_fix_possible() {
    [[ "$FIX_MODE" == "confirm" && -n "${F_FIX[$1]}" && "${F_STATE[$1]}" != "fixed" && "${F_VERIFY[$1]}" != "gone" ]] \
        && declare -F "${F_FIX[$1]%% *}" >/dev/null
}

# _check_fixable I — finding I's fix can be offered now (not Expected).
_check_fixable() { [[ "${F_STATE[$1]}" != "expected" ]] && _fix_possible "$1"; }

# _pill_default I — the choice a problem's Fix | Expected | Ignore starts
# with: Expected when it is; Fix for a high or medium problem with a fix,
# unless the fix would stop a feature this PC uses (as the fix list ticks);
# otherwise Ignore.
_pill_default() { local REPLY; _pill_default_v "$1"; echo "$REPLY"; }
_pill_default_v() {
    if [[ "${F_STATE[$1]}" == "expected" ]]; then REPLY=expected
    elif _check_fixable "$1" && [[ "${F_SEV[$1]}" =~ ^(high|medium)$ ]] && ! _affects_in_use "$1"; then REPLY=fix
    else REPLY=ignore; fi
}

# _finding_json I [CHECK] — finding I for a Kirigami page (with its check's
# title when CHECK is 1): what its fix changes and affects, and its Fix |
# Expected | Ignore choice ("pill": it has one; "expected": marked before).
_finding_json() {
    local i="$1" pill=false fixable=false expected=false open=0 out REPLY
    local -a warns=()
    _expectable "$i" && pill=true
    _fix_possible "$i" && fixable=true
    [[ "${F_STATE[$i]}" == expected ]] && expected=true
    _still_open "$i" && open=1
    if (( open )) && [[ -n "${F_FIX[$i]}" ]]; then
        mapfile -t warns < <(_fix_warnings "$i" "x" "")
        [[ -n "${warns[0]:-}" ]] || warns=()
    fi
    _json_str_v "${F_SEV[$i]}";   out="{\"id\":\"$i\",\"sev\":${REPLY}"
    _json_str_v "${F_TITLE[$i]}"; out+=",\"title\":${REPLY}"
    if [[ "${2:-0}" == 1 ]]; then
        _json_str_v "${CHECK_TITLE[${F_CHECK[$i]}]:-${F_CHECK[$i]}}"; out+=",\"check\":${REPLY}"
    fi
    # A problem that counts again says what changed on a line of its own.
    if [[ -n "${F_EXP_NOTE[$i]:-}" && "${F_STATE[$i]}" == open ]]; then REPLY="Counts again"
    else _finding_state_label_v "$i"; fi
    _json_str_v "$REPLY";          out+=",\"status\":${REPLY}"
    _json_str_v "${F_NOW[$i]}";    out+=",\"now\":${REPLY}"
    _json_str_v "${F_AFTER[$i]}";  out+=",\"after\":${REPLY}"
    _after_label_v "$i"
    _json_str_v "$REPLY";          out+=",\"after_label\":${REPLY}"
    _json_str_v "${F_DETAIL[$i]}"; out+=",\"detail\":${REPLY}"
    out+=",\"affects\":$(if (( open )); then affects_json "$i"; else echo '[]'; fi),\"warnings\":$(_warnings_json "${warns[@]}")"
    REPLY=""; (( open )) && _chomp_v "${F_MANUAL[$i]}"
    _json_str_v "$REPLY"; out+=",\"manual\":${REPLY},\"fixable\":${fixable},\"pill\":${pill},\"expected\":${expected}"
    REPLY=""; [[ $pill == true ]] && _pill_default_v "$i"
    _json_str_v "$REPLY"; out+=",\"choice\":${REPLY}"
    _json_str_v "${F_EXP_NOTE[$i]:-}"; out+=",\"changed\":${REPLY}}"
    printf '%s' "$out"
}

# _check_input CHECK — the Kirigami check page's input (JSON): the check,
# what it saw and each finding with what its fix changes and affects.
_check_input() {
    local id="$1" st i n out="" notes="" REPLY
    st=$(_check_state "$id")
    while IFS= read -r n; do
        [[ -n "$n" ]] && _json_str_v "$n" && notes+="${notes:+,}${REPLY}"
    done <<< "${CHECK_NOTE[$id]:-}${CHECK_NA[$id]:+$'\n'Not applicable: ${CHECK_NA[$id]}}${CHECK_SKIPPED[$id]:+$'\n'Not checked: ${CHECK_SKIPPED[$id]}}"
    _check_findings_v "$id"
    while IFS= read -r i; do
        [[ -n "$i" ]] && out+="${out:+,}$(_finding_json "$i")"
    done <<< "$REPLY"
    printf '{"id":%s,"title":%s,"area":%s,"state":%s,"summary":%s,"notes":[%s],"findings":[%s]}\n' \
        "$(_json_str "$id")" "$(_json_str "${CHECK_TITLE[$id]}")" "$(_json_str "$(_check_area "$id")")" "$(_json_str "$st")" \
        "$(_json_str "$(_check_row "$id" | sed 's/^.*  —  //')")" "$notes" "$out"
}

# _review_findings — the problems the review page lists: those that count
# now, most severe first, then the Expected ones.
_review_findings() {
    local i
    while IFS= read -r i; do
        [[ -n "$i" ]] && _expectable "$i" && [[ "${F_STATE[$i]}" != expected ]] && echo "$i"
    done < <(_sorted_findings)
    for i in "${!F_STATE[@]}"; do [[ "${F_STATE[$i]}" == expected ]] && echo "$i"; done
    return 0
}

# _review_count — how many problems the review page lists that count now
# (what its "N problem(s) count" says, and the dashboard's button).
_review_count() {
    local i n=0
    while IFS= read -r i; do
        [[ -n "$i" && "${F_STATE[$i]}" != expected ]] && n=$((n + 1))
    done < <(_review_findings)
    echo "$n"
}

# _review_input — the review page (the check page's layout, every problem
# of the run): each problem with its check and its Fix | Expected | Ignore.
_review_input() {
    local i out="" n=0 x=0 st=ok
    while IFS= read -r i; do
        [[ -n "$i" ]] || continue
        out+="${out:+,}$(_finding_json "$i" 1)"
        if [[ "${F_STATE[$i]}" == expected ]]; then x=$((x + 1)); else
            n=$((n + 1))
            case "${F_SEV[$i]}" in high|medium) st=bad ;; low) [[ $st == bad ]] || st=warn ;; esac
        fi
    done < <(_review_findings)
    printf '{"id":"review","review":true,"title":%s,"area":"","state":%s,"summary":%s,"notes":[],"findings":[%s]}\n' \
        "$(_json_str "Review problems")" "$(_json_str "$st")" \
        "$(_json_str "${n} problem(s) count$([[ $x -gt 0 ]] && echo ", ${x} Expected") · choose Fix, Expected or Ignore for each")" "$out"
}

# _check_answer JSON — the check (or review) page's answer: prints "back",
# or "apply" then "ID<TAB>CHOICE" per problem (CHOICE fix, expected, ignore
# or none: an Expected one un-chosen); status 1 for anything else. The
# caller keeps only ids it offered.
_check_answer() {
    python3 -I -c '
import json, re, sys
try:
    d = json.loads(sys.argv[1])
except ValueError:
    sys.exit(1)
a = d.get("action") if isinstance(d, dict) else None
c = d.get("choices") if isinstance(d, dict) else None
if a == "back":
    print("back")
elif a == "apply" and isinstance(c, dict) and len(c) <= 5000 \
        and all(isinstance(k, str) and re.fullmatch(r"[0-9]{1,6}", k) and v in ("fix", "expected", "ignore", "none") for k, v in c.items()):
    print("apply")
    for k, v in c.items():
        print(k + "\t" + v)
else:
    sys.exit(1)' "$1"
}

# _apply_choices ID<TAB>CHOICE... — the Apply of a check or review page, for
# the problems it offered (_AC_OFFERED): Expected marks are saved (and
# removed for an Expected problem no longer chosen so), then the problems
# chosen for Fix are offered through the fix review, most severe first.
declare -gA _AC_OFFERED=()
_apply_choices() {
    local line id c
    local -a add=() drop=() fix=() go=()
    for line in "$@"; do
        IFS=$'\t' read -r id c <<< "$line"
        [[ "$id" =~ ^[0-9]+$ && -n "${_AC_OFFERED[$id]:-}" ]] || continue
        if [[ "${F_STATE[$id]}" == expected ]]; then
            [[ "$c" == expected ]] || drop+=("$id")
        elif [[ "$c" == expected ]]; then
            add+=("$id")
        fi
        [[ "$c" == fix ]] && _fix_possible "$id" && fix+=("$id")
    done
    if (( ${#add[@]} + ${#drop[@]} > 0 )); then
        expected_change drop "${drop[@]}" add "${add[@]}" || return 0
    fi
    while IFS=$'\t' read -r _ id; do
        [[ -n "$id" ]] && _check_fixable "$id" && go+=("$id")
    done < <(for id in "${fix[@]}"; do printf '%s\t%s\n' "$(_sev_rank "${F_SEV[$id]}")" "$id"; done | sort -n -k1,1 -s)
    [[ ${#go[@]} -gt 0 ]] && run_fix_session "${go[@]}"
    return 0
}

# run_review — the dashboard's "Review problems" button in the Kirigami
# window: every problem with its Fix | Expected | Ignore, one Apply. Falls
# back to the fix list where the window cannot run.
run_review() {
    local out rc i
    local -a ans=()
    _AC_OFFERED=()
    while IFS= read -r i; do [[ -n "$i" ]] && _AC_OFFERED["$i"]=1; done < <(_review_findings)
    if [[ ${#_AC_OFFERED[@]} -gt 0 ]] && _qml_ok; then
        out=$(ui_app check "$(_review_input)")
        rc=$?
        if [[ $rc -eq 0 ]] && mapfile -t ans < <(_check_answer "$out") && [[ -n "${ans[0]:-}" ]]; then
            [[ "${ans[0]}" == apply ]] && _apply_choices "${ans[@]:1}"
            _ui_sync
            return 0
        fi
        [[ $rc -eq 1 ]] && { _ui_sync; return 0; }
        [[ $rc -eq 0 ]] && log "review page: front-end answer rejected"
        _QML_OK=no
    fi
    run_fix_session
}

# show_check CHECK — a check's page: its result, the settings it saw and
# each finding; the ones that can be fixed are ticked or not one by one.
show_check() {
    local id="$1" st html i out rc
    local -a fixable=() fidx=() pick=() ans=()
    mapfile -t fidx < <(_check_findings "$id")
    [[ -n "${fidx[0]:-}" ]] || fidx=()
    for i in "${fidx[@]}"; do _check_fixable "$i" && fixable+=("$i"); done
    # The Kirigami page when it can run: each problem with its Fix |
    # Expected | Ignore, one Apply.
    if _qml_ok; then
        _AC_OFFERED=()
        for i in "${fidx[@]}"; do _expectable "$i" && _AC_OFFERED["$i"]=1; done
        out=$(ui_app check "$(_check_input "$id")")
        rc=$?
        if [[ $rc -eq 0 ]] && mapfile -t ans < <(_check_answer "$out") && [[ -n "${ans[0]:-}" ]]; then
            [[ "${ans[0]}" == apply ]] && _apply_choices "${ans[@]:1}"
            _ui_sync
            return 0
        fi
        [[ $rc -eq 1 ]] && { _ui_sync; return 0; }
        [[ $rc -eq 0 ]] && log "check page: front-end answer rejected"
    fi
    st=$(_check_state "$id")
    html="<html><h3><font color=\"$(_state_color "$st")\">$(_state_icon "$st")</font> $(_html "${CHECK_TITLE[$id]}")</h3>"
    html+="<p><i>$(_html "$(_check_area "$id")") · $(_html "$(_check_row "$id" | sed 's/^.*  —  //')")</i></p>"
    if [[ -n "${CHECK_NOTE[$id]:-}${CHECK_NA[$id]:-}${CHECK_SKIPPED[$id]:-}" ]]; then
        html+="<p><b>What the check saw:</b></p><ul>"
        while IFS= read -r i; do
            [[ -n "$i" ]] && html+="<li>$(_html "$i")</li>"
        done <<< "${CHECK_NOTE[$id]:-}${CHECK_NA[$id]:+$'\n'Not applicable: ${CHECK_NA[$id]}}${CHECK_SKIPPED[$id]:+$'\n'Not checked: ${CHECK_SKIPPED[$id]}}"
        html+="</ul>"
    fi
    [[ ${#fidx[@]} -gt 0 ]] || html+="<p>Nothing to report.</p>"
    for i in "${fidx[@]}"; do
        html+="<hr>$(_finding_html "$i")"
    done
    html+="</html>"
    if [[ ${#fixable[@]} -gt 0 ]]; then
        if ui_yesno "$html" "Fix…" "Back" "n"; then
            # Several fixes: pick them one by one (each with its own tick).
            if [[ ${#fixable[@]} -gt 1 ]]; then
                local -a items=()
                for i in "${fixable[@]}"; do items+=("$i" "$(_fix_row "$i")" "$(_affects_in_use "$i" && echo off || echo on)"); done
                mapfile -t pick < <(UI_CHOOSE_TITLE="Fix which problems of ${CHECK_TITLE[$id]}?" ui_checklist "Each one is shown again with its commands before it runs." "${items[@]}")
                [[ -n "${pick[0]:-}" ]] && run_fix_session "${pick[@]}"
            else
                run_fix_session "${fixable[@]}"
            fi
        fi
    else
        ui_page "$html"
    fi
    _ui_sync
}

# _open_report — open the HTML report in the desktop user's browser.
_open_report() {
    if [[ "$REPORT_FALLBACK" -eq 1 || -z "$DESKTOP_USER" ]]; then
        ui_msg "The report is in ${REPORT_HTML}, which only root can read."
        return 0
    fi
    # Open it in the background (xdg-open may run the browser itself); say
    # where the report is when no program for web pages is set up.
    if ! _have xdg-mime || [[ -n "$(_user_out 20 "$DESKTOP_USER" xdg-mime query default text/html 2>/dev/null)" ]]; then
        _as_desktop_user setsid -f xdg-open "$REPORT_HTML" >/dev/null 2>&1 || true
    else
        log "report: no handler for text/html"
        ui_msg "The report could not be opened in a browser. Open it yourself: ${REPORT_HTML}"
    fi
}

# run_dashboard — show the dashboard until Finish.
# _one_line TEXT — TEXT without tabs or line breaks (one field of a line).
_one_line() { local REPLY; _one_line_v "$1"; printf '%s' "$REPLY"; }
_one_line_v() { REPLY="${1//$'\t'/ }"; REPLY="${REPLY//$'\r'/ }"; REPLY="${REPLY//$'\n'/ }"; }

# _dashboard_input NFIX — the Kirigami dashboard's input (JSON): the score,
# the PC, open problems, area states, notices, actions and every check
# with its state and summary.
_dashboard_input() {
    local nfix="$1" id s i REPLY fixed=0 verified=0 reboot=0
    for i in "${!F_STATE[@]}"; do
        [[ "${F_STATE[$i]}" == "fixed" ]] || continue
        fixed=$((fixed + 1))
        case "${F_VERIFY[$i]}" in verified) verified=$((verified + 1)) ;; reboot) reboot=$((reboot + 1)) ;; esac
    done
    {
        printf 'score\t%s\nscore_was\t%s\ngrade\t%s\n' "$SCORE_NOW" "$SCORE" "$GRADE_NOW"
        printf 'host\t%s\nos\t%s\n' "$(_one_line "$(hostname 2>/dev/null)")" "$(_one_line "${OS_PRETTY:-unknown OS}")"
        [[ -n "$IMAGE_NAME" ]] && printf 'image\t%s\n' "$(_one_line "${IMAGE_NAME}:${IMAGE_TAG:-?}")"
        printf 'use\t%s\ndepth\t%s\n' "$(_one_line "$(_usecase_summary)")" "$(_one_line "$(_depth_label)")"
        for s in high medium low info; do printf 'open_%s\t%s\n' "$s" "$(_open_count "$s")"; done
        printf 'fixed\t%s\nverified\t%s\nfixed_reboot\t%s\n' "$fixed" "$verified" "$reboot"
        [[ "$NEEDS_REBOOT" -eq 1 ]] && printf 'reboot_reasons\t%s\n' "$(_one_line "$(_join '; ' "${REBOOT_REASONS[@]}")")"
        if [[ "${HAD_PREVIOUS_RUN:-0}" -eq 1 ]]; then
            printf 'prev\t1\ngone\t%s\nnew\t%s\n' "${#DELTA_GONE[@]}" "${#DELTA_NEW[@]}"
            [[ ${#DELTA_NEW[@]} -gt 0 ]] && printf 'new_titles\t%s\n' "$(_one_line "$(_clip "$(_join '; ' "${DELTA_NEW[@]}")" 200)")"
        fi
        [[ "$FIX_MODE" != "confirm" ]] && printf 'report_only\t1\n'
        [[ "$REPORT_FALLBACK" -eq 1 ]] && printf 'report_note\t%s\n' "$(_one_line "The report could not be saved in ${REPORT_DIR} (${DESKTOP_USER} cannot write there); it is in ${STATE_DIR}/reports.")"
        printf 'nfix\t%s\nundo\t%s\n' "$nfix" "$(_undo_available && echo 1 || echo 0)"
        # The button opens the review page, which lists every problem that
        # counts (with a fix or not: Expected and Ignore are offered for
        # every one): it says that number.
        [[ "$FIX_MODE" == "confirm" ]] && printf 'nreview\t%s\n' "$(_review_count)"
        printf 'keep\t%s\nkept\t%s\n' "$(kept_offered && echo 1 || echo 0)" "$(kept_count)"
        _area_states_v
        while IFS= read -r s; do [[ -n "$s" ]] && printf 'area\t%s\n' "$s"; done <<< "$REPLY"
        for id in "${CHECK_ORDER[@]}"; do
            printf 'check\t%s' "$id"
            _one_line_v "${CHECK_TITLE[$id]}";     printf '\t%s' "$REPLY"
            _check_area_v "$id";                   printf '\t%s' "$REPLY"
            _shown_state_v "$id";                  printf '\t%s' "$REPLY"
            _check_affects_v "$id"; _one_line_v "$REPLY"; printf '\t%s' "$REPLY"
            _check_row_v "$id"; _one_line_v "${REPLY#*  —  }"; printf '\t%s\n' "$REPLY"
        done
    } | python3 -I -c '
import json, sys
d = {"areas": [], "checks": [], "open": {}}
ints = {"score", "score_was", "fixed", "verified", "fixed_reboot", "gone", "new", "nfix", "nreview", "kept"}
for line in sys.stdin.read().split("\n"):
    f = line.split("\t")
    if not f[0]:
        continue
    if f[0] == "area" and len(f) >= 3:
        d["areas"].append({"name": f[1], "state": f[2]})
    elif f[0] == "check" and len(f) >= 7:
        d["checks"].append({"id": f[1], "title": f[2], "area": f[3], "state": f[4], "affects": f[5], "summary": "\t".join(f[6:])})
    elif f[0].startswith("open_") and len(f) >= 2:
        d["open"][f[0][5:]] = int(f[1]) if f[1].isdigit() else 0
    elif len(f) >= 2:
        v = "\t".join(f[1:])
        if f[0] in ints:
            v = int(v) if v.isdigit() else 0
        elif f[0] in ("prev", "report_only", "undo", "keep"):
            v = v == "1"
        d[f[0]] = v
print(json.dumps(d))'
}

# _dashboard_answer JSON — the dashboard's answer, checked: prints the
# action ("fix", "report", "undo", "settings", "finish", "keep" or "check:ID" for a
# known check); status 1 for anything else.
_dashboard_answer() {
    local a
    a=$(python3 -I -c '
import json, re, sys
try:
    d = json.loads(sys.argv[1])
except ValueError:
    sys.exit(1)
a = d.get("action") if isinstance(d, dict) else None
if a in ("fix", "report", "undo", "settings", "finish", "keep"):
    print(a)
elif a == "check" and isinstance(d.get("check"), str) and re.fullmatch(r"check_[a-z0-9_]+", d["check"]):
    print("check:" + d["check"])
else:
    sys.exit(1)' "$1") || return 1
    [[ "$a" != check:* ]] || _known_check "${a#check:}" || return 1
    printf '%s\n' "$a"
}

# _dashboard_offered ACTION NFIX — ACTION was on offer: fixing only when
# fixes are offered in this run and there is one, undoing only when there
# are undo steps. (The kdialog list only returns what it offered.)
_dashboard_offered() {
    case "$1" in
        # The review page also has problems without a fix (Expected,
        # Ignore); the kdialog list offers fixes only (run_dashboard).
        fix)  [[ "$FIX_MODE" == "confirm" ]] && { [[ "${2:-0}" -gt 0 ]] || [[ "$(_review_count)" -gt 0 ]]; } ;;
        undo) _undo_available ;;
        keep) kept_offered ;;
        report) [[ "$UI_MODE" == "kde" ]] ;;
        *) return 0 ;;
    esac
}

# _dashboard_app_choice NFIX — show the Kirigami dashboard; prints the
# checked action. Status 3 or 4: it cannot run here (use kdialog).
_dashboard_app_choice() {
    local out rc
    out=$(ui_app dashboard "$(_dashboard_input "$1")")
    rc=$?
    [[ $rc -eq 3 ]] && _QML_OK=no
    case "$rc" in
        0)
            local a
            if ! a=$(_dashboard_answer "$out") || ! _dashboard_offered "$a" "$1"; then
                log "dashboard: front-end answer rejected (${a:-invalid})"; _QML_OK=no; return 3
            fi
            printf '%s\n' "$a" ;;
        1) echo finish ;;
        *) return "$rc" ;;
    esac
}

run_dashboard() {
    local choice id nfix REPLY
    local -a items=()
    _dash_index
    while ui_interactive; do
        _ui_sync
        items=()
        _CSTATE=()
        for id in "${CHECK_ORDER[@]}"; do _check_state_v "$id"; _CSTATE["$id"]="$REPLY"; done
        nfix=$(_fix_candidates | grep -c . || true)
        if [[ "$FIX_MODE" == "confirm" && "$nfix" -gt 0 ]]; then
            items+=(fix "▶  Review and fix problems  —  ${nfix} can be fixed here")
        fi
        [[ "$UI_MODE" == "kde" ]] && items+=(report "≡  Open the full report")
        _undo_available && items+=(undo "↺  Undo changes made by this tool…")
        kept_offered && items+=(keep "✓  Expected problems (not counted)…  —  $(kept_count) Expected")
        items+=(settings "⚙  Settings: theme and updates…")
        for id in "${CHECK_ORDER[@]}"; do
            _check_row_v "$id"; items+=("check:${id}" "$REPLY")
        done
        # The Kirigami dashboard when it can run, else the kdialog list.
        if choice=$(_dashboard_app_choice "$([[ $FIX_MODE == confirm ]] && echo "$nfix" || echo 0)"); then
            [[ "$choice" == finish ]] && break
        else
            _QML_OK=no
            choice=$(ui_menu "$(_dashboard_html)" "Open" "Finish" "${items[@]}") || break
        fi
        _CSTATE=()
        case "$choice" in
            # Each action only when it was offered (the kdialog list and the
            # Kirigami answer both pass through here).
            fix)     _dashboard_offered fix "$nfix" && run_review ;;
            report)  _dashboard_offered report && _open_report ;;
            undo)    _dashboard_offered undo && { run_undo; _sync_undone; write_reports; } ;;
            settings) run_settings ;;
            keep)    _dashboard_offered keep && manage_expected ;;
            check:*) _known_check "${choice#check:}" && show_check "${choice#check:}" ;;
        esac
    done
    _CSTATE=()
    _ui_sync
    return 0
}
