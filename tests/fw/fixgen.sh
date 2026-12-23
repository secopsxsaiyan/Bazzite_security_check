#!/usr/bin/env bash
# The exact fix and undo scripts of the bsc-block fix (plan section 2) and
# of the zone fixes (plan 2.7, 2.8), for the firewall harness
# (tests/fw/harness.sh: PLAN, APPLY and UNDO lines).
#
#   fixgen.sh block --listeners SPEC --lan IFACES --closed P/PROTO,...
#                   --tmp DIR --script FILE --undo FILE [--report TSV]
#   fixgen.sh narrow --listeners SPEC --lan IFACES --zone ZONE --keep ENTRIES
#                   --tmp DIR --script FILE --undo FILE [--report TSV]
#   fixgen.sh stale --listeners SPEC --lan IFACES --zone ZONE --entry P/PROTO
#                   --tmp DIR --script FILE --undo FILE [--report TSV]
#
# narrow: the zone's wide ranges and whole protocols go (its Z record, as
# fix_firewall_zone reads it), and so do its services and port entries not
# in ENTRIES (left unticked); the entries in ENTRIES ("service:ssh,
# port:5000/tcp") the zone lacks are added; stale: the unused port entry
# goes (it must be an E record "stale" of the report). Both write the
# scripts with _zone_narrow_script and _zone_narrow_undo.
#
# It plans as the tool will (plan phase 5): lib/fwreach.py report (TSV) for
# SPEC, live, or the TSV file given with --report; the keepers (K records)
# and forwarded ports (W dnat records) of the listeners on the ports to
# close; one reject per port. A port the tool would leave to manual steps is
# refused (fg_offered: the decision of fix_close_ports itself, on the same
# records). The scripts come from checks/network.sh
# (_bsc_block_script, _bsc_undo_script), written as the tool writes them:
# FILE the fix as _run_change runs it, the undo as _undo_record keeps it.
# It only writes text; running the scripts is the harness's part (CI only).
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
die() { echo "fixgen: $*" >&2; exit 2; }

fg_mode=${1:-}
[[ $fg_mode == block || $fg_mode == narrow || $fg_mode == stale ]] \
    || die "usage: fixgen.sh block|narrow|stale --listeners SPEC --lan IFACES ... --tmp DIR --script FILE --undo FILE [--report TSV]"
shift
fg_spec='' fg_lan='' fg_closed='' fg_tmp='' fg_out_script='' fg_out_undo='' fg_report='' fg_zone='' fg_keep='' fg_entry=''
while [[ $# -gt 0 ]]; do
    [[ $# -ge 2 ]] || die "missing value for $1"
    case $1 in
        --listeners) fg_spec=$2 ;;
        --lan) fg_lan=$2 ;;
        --closed) fg_closed=$2 ;;
        --tmp) fg_tmp=$2 ;;
        --script) fg_out_script=$2 ;;
        --undo) fg_out_undo=$2 ;;
        --report) fg_report=$2 ;;
        --zone) fg_zone=$2 ;;
        --keep) fg_keep=$2 ;;
        --entry) fg_entry=$2 ;;
        *) die "unknown option $1" ;;
    esac
    shift 2
done
[[ -n $fg_spec && -n $fg_lan && -n $fg_out_script && -n $fg_out_undo ]] || die "missing options"
case $fg_mode in
    block) [[ -n $fg_closed ]] || die "missing --closed" ;;
    narrow) [[ -n $fg_zone ]] || die "missing --zone" ;;
    stale) [[ -n $fg_zone && -n $fg_entry ]] || die "missing --zone or --entry" ;;
esac
[[ $fg_tmp == /* && -d $fg_tmp ]] || die "--tmp must be an existing folder (absolute)"

# shellcheck source=../../lib/common.sh
source "$ROOT/lib/common.sh"
# shellcheck source=../../lib/fixes.sh
source "$ROOT/lib/fixes.sh"
# shellcheck source=../../checks/network.sh
source "$ROOT/checks/network.sh"
# What the tool sets before a fix runs: where it is installed and its
# private folder for this run.
SCRIPT_DIR=$ROOT
RUN_TMP=$fg_tmp

if [[ $fg_mode != block ]]; then
    if [[ -n $fg_report ]]; then
        mapfile -t fg_recs < "$fg_report"
    else
        mapfile -t fg_recs < <(timeout 60 python3 -I "$ROOT/lib/fwreach.py" report --listeners "$fg_spec" --lan "$fg_lan")
    fi
    fg_rm='' fg_add='' fg_cl='' fg_found=0
    for fg_line in "${fg_recs[@]}"; do
        IFS=$'\x1f' read -r -a fg_f <<< "${fg_line//$'\t'/$'\x1f'}"
        case ${fg_f[0]:-} in
            Z)
                [[ ${fg_f[1]:-} == "$fg_zone" ]] || continue
                fg_found=1
                # As _fwr_load keeps them, for _fwr_zone_wide_entries.
                _FWR_ZWIDE["$fg_zone"]=${fg_f[7]:-}; _FWR_ZPORTS["$fg_zone"]=${fg_f[10]:-}
                _FWR_ZPROTO["$fg_zone"]=${fg_f[11]:-}; _FWR_ZSVC["$fg_zone"]=${fg_f[9]:-} ;;
            E)
                [[ $fg_mode == stale && ${fg_f[1]:-} == "$fg_zone" && ${fg_f[2]:-} == "$fg_entry" ]] || continue
                [[ ${fg_f[3]:-} == stale ]] || die "entry $fg_entry of zone $fg_zone: ${fg_f[3]:-} ${fg_f[4]:-}"
                fg_rm="port:${fg_entry}"
                fg_cl="${fg_entry%%[-/]*}/${fg_entry##*/}" ;;
        esac
    done
    [[ $fg_found == 1 ]] || die "no Z record for zone $fg_zone"
    if [[ $fg_mode == narrow ]]; then
        fg_rm=$(_fwr_zone_wide_entries "$fg_zone")
        fg_rm=${fg_rm// /,}
        # The zone's own services and port entries not in ENTRIES are the
        # rows left unticked: they go too, as in fix_firewall_zone.
        for fg_e in ${_FWR_ZSVC[$fg_zone]:-}; do
            [[ ",${fg_keep}," == *",service:${fg_e},"* ]] || fg_rm+="${fg_rm:+,}service:${fg_e}"
        done
        for fg_e in ${_FWR_ZPORTS[$fg_zone]:-}; do
            [[ ",${fg_keep}," == *",port:${fg_e},"* || ",${fg_rm}," == *",port:${fg_e},"* ]] \
                || fg_rm+="${fg_rm:+,}port:${fg_e}"
        done
        IFS=',' read -r -a fg_items <<< "$fg_keep"
        for fg_it in "${fg_items[@]}"; do
            case $fg_it in
                service:*) [[ " ${_FWR_ZSVC[$fg_zone]} " == *" ${fg_it#service:} "* ]] && continue ;;
                port:*) [[ " ${_FWR_ZPORTS[$fg_zone]} " == *" ${fg_it#port:} "* && ",${fg_rm}," != *",${fg_it},"* ]] && continue ;;
            esac
            fg_add+="${fg_add:+,}${fg_it}"
        done
    else
        [[ -n $fg_rm ]] || die "entry $fg_entry of zone $fg_zone is not an unused port entry (no E record)"
    fi
    fg_script=$(_zone_narrow_script "$fg_spec" "$fg_lan" "$fg_zone" "$fg_rm" "$fg_add" "$fg_cl") \
        || die "the fix script was refused (remove ${fg_rm}, add ${fg_add})"
    fg_undo=$(_zone_narrow_undo "$fg_zone" "$fg_rm" "$fg_add" "$fg_cl") || die "the undo script was refused"
    printf '%s\n' 'set -euo pipefail' 'umask 022' "_fix_note=$(_q "$fg_tmp/fix-note")" "$fg_script" > "$fg_out_script"
    {
        printf '#!/usr/bin/env bash\n# TITLE: %s\n%s\nset -uo pipefail\n' "$fg_mode $fg_zone" "$_UNDO_TRAP"
        printf '%s\n' "$fg_undo"
    } > "$fg_out_undo"
    printf 'remove\t%s\nadd\t%s\n' "$fg_rm" "$fg_add"
    exit 0
fi

# Listener id -> PORT/PROTO, and the ports to close.
declare -A fg_port_of=() fg_want=()
IFS=',' read -r -a fg_items <<< "$fg_spec"
for fg_it in "${fg_items[@]}"; do
    [[ $fg_it =~ ^([0-9]+):(tcp|udp):.*:([0-9]+)$ ]] || die "bad listener $fg_it"
    fg_port_of["${BASH_REMATCH[1]}"]="$((10#${BASH_REMATCH[3]}))/${BASH_REMATCH[2]}"
done
fg_order=()
IFS=',' read -r -a fg_items <<< "$fg_closed"
for fg_it in "${fg_items[@]}"; do
    [[ $fg_it =~ ^([0-9]{1,5})/(tcp|udp)$ ]] || die "bad port $fg_it"
    fg_pp="$((10#${BASH_REMATCH[1]}))/${BASH_REMATCH[2]}"
    [[ -n ${fg_want["$fg_pp"]:-} ]] || fg_order+=("$fg_pp")
    fg_want["$fg_pp"]=1
done

if [[ -n $fg_report ]]; then
    mapfile -t fg_recs < "$fg_report"
else
    mapfile -t fg_recs < <(timeout 60 python3 -I "$ROOT/lib/fwreach.py" report --listeners "$fg_spec" --lan "$fg_lan")
fi

# fg_offered — "blocked: PORT/PROTO, ..." as _fcp_block says it of the ports
# to close, and what it leaves to manual steps and why. Only the decision:
# the gate is asked by the fix script, and nothing is changed here.
# shellcheck disable=SC2034,SC2317,SC2329  # used by network.sh: by name, and in place of its own functions
fg_offered() (
    _listeners() {
        local it
        local -a its=()
        IFS=',' read -r -a its <<< "$fg_spec"
        for it in "${its[@]}"; do
            [[ $it =~ ^[0-9]+:(tcp|udp):(.*):([0-9]+)$ ]] || continue
            printf '%s\t%s\t%s\tharness\t1\n' "${BASH_REMATCH[1]}" "$(tr -d '[]' <<< "${BASH_REMATCH[2]}")" "${BASH_REMATCH[3]}"
        done
    }
    _fwr_lan() { printf '%s' "$fg_lan"; }
    _fwr_run() { printf '%s\n' "${fg_recs[@]}"; }
    _fwr_gate() { printf 'ok\tuse\n'; }
    firewall-cmd() { return 1; }
    _ports_affects() { :; }
    _bk_path() { printf '%s%s' "$fg_tmp" "$1"; }
    print_status() { printf '%s\n' "$2"; }
    apply_change() { printf '%s\n' "$CHANGE_AFTER" "${CHANGE_WARN[@]}"; }
    _fwr_load
    # (The records are by the ids of SPEC.)
    [[ $_FWR_SPEC == "$fg_spec" ]] || { echo "the listeners are not numbered from 1 up: $fg_spec"; return; }
    declare -A fg_ids=() fg_keeps=() fg_whos=()
    CHANGE_WARN=() UI_MODE=none
    for it in "${!_FWR_LST[@]}"; do
        fg_ids["${fg_port_of["$it"]}"]+=" $it"
        fg_keeps["${fg_port_of["$it"]}"]+=${_FWR_K[$it]:-}
    done
    _fcp_block fg_order fg_ids fg_keeps fg_whos || true
)
fg_say=$(fg_offered)
for fg_pp in "${fg_order[@]}"; do
    [[ ", ${fg_say#blocked: }" == *", $fg_pp"* && $fg_say == "blocked: "* ]] || die "the tool does not offer to block $fg_pp: $fg_say"
done

declare -A fg_keep_of=() fg_seen=()
fg_keepers=() fg_dnat=()
for fg_line in "${fg_recs[@]}"; do
    IFS=$'\t' read -r -a fg_f <<< "$fg_line"
    case ${fg_f[0]:-} in
        K)
            fg_pp=${fg_port_of["${fg_f[1]}"]:-}
            [[ -n $fg_pp && -n ${fg_want["$fg_pp"]:-} ]] || continue
            [[ -z ${fg_seen["${fg_f[2]}"]:-} ]] || continue
            fg_seen["${fg_f[2]}"]=1
            fg_keepers+=("${fg_f[2]}")
            fg_keep_of["$fg_pp"]=1 ;;
        W)
            fg_pp=${fg_port_of["${fg_f[1]}"]:-}
            [[ -n $fg_pp && -n ${fg_want["$fg_pp"]:-} && ${fg_f[2]} == dnat ]] || continue
            if [[ ${fg_f[-1]} =~ ^forwarded\ port\ ([0-9]{1,5})/(tcp|udp)$ ]]; then
                fg_d="${fg_pp}<${BASH_REMATCH[1]}"
                [[ " ${fg_dnat[*]} " == *" $fg_d "* ]] || fg_dnat+=("$fg_d")
            fi ;;
    esac
done

fg_rules=("${fg_keepers[@]}")
for fg_pp in "${fg_order[@]}"; do
    fg_rules+=("$(_bsc_reject_rule "$fg_pp" "${fg_keep_of["$fg_pp"]:-}")")
done
fg_dnat_list=$(IFS=,; printf '%s' "${fg_dnat[*]}")

# The record of what the fix added (one per fix script: the undo takes out
# only those rules).
fg_rec="${fg_out_script}.added"
[[ $fg_rec == /* ]] || fg_rec="$PWD/$fg_rec"
fg_script=$(_bsc_block_script "$fg_rec" "$fg_spec" "$fg_lan" "$fg_closed" "$fg_dnat_list" "${fg_rules[@]}") \
    || die "the fix script was refused (rules: ${fg_rules[*]})"
fg_undo=$(_bsc_undo_script "$fg_rec" "${fg_rules[@]}") || die "the undo script was refused"

printf '%s\n' 'set -euo pipefail' 'umask 022' "_fix_note=$(_q "$fg_tmp/fix-note")" "$fg_script" > "$fg_out_script"
{
    printf '#!/usr/bin/env bash\n# TITLE: %s\n%s\nset -uo pipefail\n' "block ${fg_closed}" "$_UNDO_TRAP"
    printf '%s\n' "$fg_undo"
} > "$fg_out_undo"
printf 'rule\t%s\n' "${fg_rules[@]}"
[[ -z $fg_dnat_list ]] || printf 'known-dnat\t%s\n' "$fg_dnat_list"
