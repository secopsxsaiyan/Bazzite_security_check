#!/usr/bin/env bash
# Firewall harness: a private firewalld, real packets, one case at a time.
#
# CI ONLY. It runs as root inside a throwaway privileged container, in a
# fresh network and mount namespace made by tests/fw/ci-run.sh:
#     unshare -nm --propagation private bash tests/fw/harness.sh MODE OUTDIR
# Never run it on a real PC. It refuses to start unless BSC_FW_SANDBOX=1 and
# its network namespace holds nothing but "lo".
#
# MODE is "all" or "v1" (the cases marked V1). For every case file in
# tests/fw/cases/ it starts firewalld with a fresh copy of the config, runs
# the case's SETUP lines, dumps the ruleset and firewalld's state, sends the
# PROBE lines from a "LAN client" namespace joined by a veth pair, and checks
# what came back (tests/fw/check.py). Results and fixtures go to OUTDIR:
#     OUTDIR/fixtures/<ID>/{ruleset.json.gz,fwstate.json.gz,host.json,
#                           sysctl.json,case.json,observed.json}
#     (later probe steps of a case in OUTDIR/fixtures/<ID>/step<N>/)
#     OUTDIR/results.tsv, OUTDIR/summary.md
# The exit status is non-zero when any case that is not doc-only failed.
#
# Layout (plan section 3.1; report section 4.2):
#   host side  vh  02:b5:c0:00:00:01  198.18.0.1/24 198.18.1.1/24
#                                     fd00:b5c::1/64 fe80::1/64
#   client     vp  02:b5:c0:00:00:02  198.18.0.2/24 198.18.0.3/24
#                                     fd00:b5c::2/64 fd00:b5c::3/64 fe80::2/64
#   listeners  tests/fw/srv.py, TCP+UDP, v4+v6, on 22 80 546 2222 3773
#              5000 40000 (8080 and 9090 deliberately not)
#
# The bsc-block fix (plan phase 4, cases B*) and the zone fixes (plan
# phase 6: "PLAN NAME narrow ZONE KEEP", "PLAN NAME stale ZONE ENTRY"):
# PLAN writes the fix and undo scripts with tests/fw/fixgen.sh from the
# live state; APPLY and UNDO run
# them as the tool does, with firewall-cmd wrapped so its calls (and so its
# reloads) are counted; ASSERT runs a check that must succeed. Each goes to
# WORK/actions.tsv (index, exit status, reloads, the case line), judged by
# check.py; their output to OUTDIR/fixtures/<ID>/fix/.
set -euo pipefail

MODE=${1:?usage: harness.sh all|v1 OUTDIR}
OUT=${2:?usage: harness.sh all|v1 OUTDIR}
HERE=$(cd "$(dirname "$0")" && pwd)
CASES="$HERE/cases"
PORTS=(22 80 546 2222 3773 5000 40000)
HOST_MAC=02:b5:c0:00:00:01
CLIENT_MAC=02:b5:c0:00:00:02
export HOST_MAC CLIENT_MAC

die() { echo "harness: $*" >&2; exit 2; }

[[ $MODE == all || $MODE == v1 ]] || die "MODE must be all or v1"
[[ ${BSC_FW_SANDBOX:-} == 1 ]] || die "refusing to run outside the CI sandbox (see tests/fw/ci-run.sh)"
[[ $EUID -eq 0 ]] || die "needs root inside the sandbox"
mapfile -t _links < <(ip -o link show | awk -F': ' '{print $2}')
[[ ${#_links[@]} -eq 1 && ${_links[0]} == lo ]] \
    || die "not in a fresh network namespace (links: ${_links[*]}); run it through ci-run.sh"

mkdir -p "$OUT/fixtures"
: > "$OUT/results.tsv"
W=$(mktemp -d /tmp/bsc-fw.XXXXXX)
FW_PID='' CL_PID='' SRV_PID='' DBUS_PID='' HOLD_PID=''

stop_fw() {
    if [[ -n $FW_PID ]]; then
        kill -TERM "$FW_PID" 2>/dev/null || true
        local i
        for ((i = 0; i < 100; i++)); do
            kill -0 "$FW_PID" 2>/dev/null || break
            sleep 0.2
        done
        kill -KILL "$FW_PID" 2>/dev/null || true
        wait "$FW_PID" 2>/dev/null || true
        FW_PID=''
    fi
}

stop_hold() {
    if [[ -n $HOLD_PID ]]; then
        kill "$HOLD_PID" 2>/dev/null || true
        wait "$HOLD_PID" 2>/dev/null || true
        HOLD_PID=''
    fi
}

cleanup() {
    local rc=$?
    set +e
    stop_hold
    stop_fw
    [[ -n $SRV_PID ]] && kill "$SRV_PID" 2>/dev/null
    [[ -n $CL_PID ]] && kill "$CL_PID" 2>/dev/null
    [[ -n $DBUS_PID ]] && kill "$DBUS_PID" 2>/dev/null
    nft flush ruleset 2>/dev/null
    ip link del vh 2>/dev/null
    umount /run/firewalld 2>/dev/null
    rm -rf "$W"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# --- the sandbox -----------------------------------------------------------

ip link set lo up
mkdir -p /run/firewalld
mount -t tmpfs tmpfs /run/firewalld
# ICMP error rate limits turn a reject into a timeout (report 4.3); they
# are per network namespace. rp_filter is not modelled by the evaluator.
sysctl -qw net.ipv4.icmp_ratelimit=0 net.ipv6.icmp.ratelimit=0
sysctl -qw net.ipv4.icmp_msgs_per_sec=100000 net.ipv4.icmp_msgs_burst=100000 2>/dev/null || true
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0

export DBUS_SYSTEM_BUS_ADDRESS="unix:abstract=bsc-fw-$$"
cat > "$W/dbus.conf" <<'EOF'
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <auth>EXTERNAL</auth>
  <listen>unix:path=/tmp/bsc-fw-dummy</listen>
  <policy context="default">
    <allow user="*"/>
    <allow own="*"/>
    <allow send_destination="*"/>
    <allow send_type="*"/>
    <allow receive_type="*"/>
  </policy>
</busconfig>
EOF
dbus-daemon --config-file="$W/dbus.conf" --address="$DBUS_SYSTEM_BUS_ADDRESS" \
    --fork --print-pid > "$W/dbus.pid"
DBUS_PID=$(head -n 1 "$W/dbus.pid")
[[ $DBUS_PID =~ ^[0-9]+$ ]] || die "dbus-daemon did not start"

# The "LAN client": a child network namespace held open by sleep.
unshare -n sleep infinity &
CL_PID=$!
_own_ns=$(readlink /proc/self/ns/net)
for ((i = 0; i < 50; i++)); do
    [[ $(readlink "/proc/$CL_PID/ns/net" 2>/dev/null) != "$_own_ns" ]] && break
    sleep 0.1
done
[[ $(readlink "/proc/$CL_PID/ns/net") != "$_own_ns" ]] || die "client namespace not created"
C() { nsenter -t "$CL_PID" -n -- "$@"; }

ip link add vh address "$HOST_MAC" type veth peer name vp address "$CLIENT_MAC"
ip link set vp netns "$CL_PID"
sysctl -qw net.ipv6.conf.vh.addr_gen_mode=1 net.ipv6.conf.vh.accept_dad=0 net.ipv6.conf.vh.accept_ra=0
ip addr add 198.18.0.1/24 dev vh
ip addr add 198.18.1.1/24 dev vh
ip -6 addr add fd00:b5c::1/64 dev vh nodad
ip -6 addr add fe80::1/64 dev vh nodad
ip link set vh up
C ip link set lo up
C sysctl -qw net.ipv6.conf.vp.addr_gen_mode=1 net.ipv6.conf.vp.accept_dad=0 net.ipv6.conf.vp.accept_ra=0
C ip addr add 198.18.0.2/24 dev vp
C ip addr add 198.18.0.3/24 dev vp
C ip -6 addr add fd00:b5c::2/64 dev vp nodad
C ip -6 addr add fd00:b5c::3/64 dev vp nodad
C ip -6 addr add fe80::2/64 dev vp nodad
C ip link set vp up
C ip route add 198.18.1.0/24 dev vp src 198.18.0.2

python3 -I "$HERE/srv.py" "$W/srv.ready" "${PORTS[@]}" > "$W/srv.log" 2>&1 &
SRV_PID=$!
for ((i = 0; i < 50; i++)); do
    [[ -s $W/srv.ready ]] && break
    kill -0 "$SRV_PID" 2>/dev/null || die "srv.py failed: $(cat "$W/srv.log")"
    sleep 0.1
done
[[ -s $W/srv.ready ]] || die "srv.py did not get ready"

# The firewalld.conf every case starts from.
if [[ -f /usr/lib/firewalld/firewalld.conf ]]; then
    cp -L /usr/lib/firewalld/firewalld.conf "$W/firewalld.conf.base"
elif [[ -f /etc/firewalld/firewalld.conf ]]; then
    cp -L /etc/firewalld/firewalld.conf "$W/firewalld.conf.base"
else
    die "no firewalld.conf in the image"
fi
[[ -f /usr/lib/firewalld/zones/FedoraWorkstation.xml ]] || die "the image has no FedoraWorkstation zone"
# firewall-cmd as the fix scripts find it: every call is logged (APPLY and
# UNDO count the reloads), then the real one runs.
FWCMD_REAL=$(command -v firewall-cmd) || die "no firewall-cmd in the image"
mkdir -p "$W/fwbin"
{
    printf '%s\n' '#!/bin/bash' 'printf "%s\n" "$*" >> "${BSC_FWCMD_LOG:-/dev/null}"'
    printf 'exec %q "$@"\n' "$FWCMD_REAL"
} > "$W/fwbin/firewall-cmd"
chmod 755 "$W/fwbin/firewall-cmd"
FW_LOGOPT=()
if grep -q -- '--log-target' < <(firewalld --help 2>&1); then
    FW_LOGOPT=(--log-target file)
fi

# --- one case --------------------------------------------------------------

conf_set() {  # conf_set FILE KEY VALUE
    local f=$1 k=$2 v=$3
    [[ $k =~ ^[A-Za-z0-9_]+$ && $v != *$'\n'* && $v != *'|'* ]] || return 1
    if grep -q "^${k}=" "$f"; then
        sed -i "s|^${k}=.*|${k}=${v}|" "$f"
    else
        printf '%s=%s\n' "$k" "$v" >> "$f"
    fi
}

dump_state() {  # dump_state DIR
    local d=$1 dev
    # A dump that fails or is empty fails the case: judging an old or empty
    # one would prove nothing.
    nft -j list ruleset > "$d/ruleset.json" 2> "$d/nft.err" \
        || case_error "nft -j list ruleset failed in $(basename "$d"): $(head -c 300 "$d/nft.err" | tr '\n' ' ')"
    [[ -s $d/ruleset.json ]] || case_error "nft -j list ruleset printed nothing in $(basename "$d")"
    timeout 60 python3 -I "$HERE/dumpstate.py" "$d/fwstate.json" 2> "$d/dumpstate.err" \
        || case_error "dumpstate.py failed in $(basename "$d"): $(head -c 300 "$d/dumpstate.err" | tr '\n' ' ')"
    [[ -s $d/fwstate.json ]] || case_error "dumpstate.py wrote nothing in $(basename "$d")"
    # Live mode (plan phase 3): the helper itself, reading nft, ip and
    # firewalld's D-Bus here; replay.py compares it with the offline report
    # from the files just written.
    # A live run that fails, says anything on stderr or prints nothing
    # fails the case (check.py then also finds no live.json to compare).
    if [[ -n $CASE_SPEC ]]; then
        local lrc=0
        timeout 60 python3 -I "$HERE/../../lib/fwreach.py" report --listeners "$CASE_SPEC" \
            --lan vh --format json > "$d/live.json" 2> "$d/live.err" || lrc=$?
        if [[ $lrc -ne 0 || ! -s $d/live.json || -s $d/live.err ]]; then
            case_error "live fwreach.py report failed in $(basename "$d") (exit $lrc): $(head -c 300 "$d/live.err" | tr '\n' ' ')"
        fi
    fi
    ip -j addr show > "$d/host.json"
    {
        printf '{'
        local sep=''
        for dev in all default lo vh; do
            printf '%s"%s.route_localnet": "%s"' "$sep" "$dev" \
                "$(cat "/proc/sys/net/ipv4/conf/$dev/route_localnet" 2>/dev/null || echo '?')"
            sep=', '
        done
        printf '}\n'
    } > "$d/sysctl.json"
}

keep_fixture() {  # keep_fixture STEPDIR FIXDIR
    local s=$1 f=$2
    mkdir -p "$f"
    gzip -n -c "$s/ruleset.json" > "$f/ruleset.json.gz" 2>/dev/null || true
    [[ -f $s/fwstate.json ]] && gzip -n -c "$s/fwstate.json" > "$f/fwstate.json.gz"
    cp "$s/host.json" "$s/sysctl.json" "$f/"
    [[ -s $s/live.json ]] && cp "$s/live.json" "$f/"
    return 0
}

# Globals of the case being run.
CID='' CW='' STEP=0 BATCH='' CASE_ERR='' CASE_SPEC='' ACT=0

case_error() {
    [[ -n $CASE_ERR ]] || { CASE_ERR=$1; printf '%s\n' "$1" > "$CW/error"; }
}

fix_dir() {  # fix_dir STEP -> the fixture folder of that step
    if [[ $1 -eq 1 ]]; then
        printf '%s' "$OUT/fixtures/$CID"
    else
        printf '%s' "$OUT/fixtures/$CID/step$1"
    fi
}

flush_probes() {
    [[ -s $BATCH ]] || return 0
    STEP=$((STEP + 1))
    local sd="$CW/step$STEP" first
    mkdir -p "$sd"
    mv "$BATCH" "$sd/lines"
    : > "$BATCH"
    dump_state "$sd"
    keep_fixture "$sd" "$(fix_dir "$STEP")"
    first=$(awk 'NR==1{print $2}' "$sd/lines")
    if [[ $first == host* ]]; then
        timeout 300 python3 -I "$HERE/probe.py" batch --no-capture \
            --lines "$sd/lines" --out "$sd/obs.json" > "$sd/probe.log" 2>&1 \
            || case_error "probe.py failed in step $STEP: $(tail -n 3 "$sd/probe.log")"
    else
        timeout 300 nsenter -t "$CL_PID" -n -- python3 -I "$HERE/probe.py" batch --iface vp \
            --dmac "$HOST_MAC" --lines "$sd/lines" --out "$sd/obs.json" > "$sd/probe.log" 2>&1 \
            || case_error "probe.py failed in step $STEP: $(tail -n 3 "$sd/probe.log")"
    fi
}

do_hold() {  # do_hold SRC tcp PORT
    local src=$1 proto=$2 port=$3 dst=198.18.0.1 i
    [[ $proto == tcp ]] || { case_error "HOLD supports tcp only"; return; }
    [[ $src == *:* ]] && dst=fd00:b5c::1
    mkdir -p "$CW/hold"
    nsenter -t "$CL_PID" -n -- python3 -I "$HERE/probe.py" hold --src "$src" --dst "$dst" \
        --port "$port" --ctl "$CW/hold" > "$CW/hold.log" 2>&1 &
    HOLD_PID=$!
    for ((i = 0; i < 100; i++)); do
        [[ -e $CW/hold/ready || -e $CW/hold/result ]] && break
        sleep 0.1
    done
    [[ -e $CW/hold/ready ]] || case_error "HOLD: the flow did not open ($(cat "$CW/hold/result" 2>/dev/null))"
}

do_held() {  # do_held LINE
    local line=$1 i
    STEP=$((STEP + 1))
    local sd="$CW/step$STEP"
    mkdir -p "$sd"
    printf '%s\n' "$line" > "$sd/lines"
    dump_state "$sd"
    keep_fixture "$sd" "$(fix_dir "$STEP")"
    if [[ -z $HOLD_PID ]]; then
        printf '{"class": "ERROR", "detail": "HELD without HOLD"}\n' > "$sd/held.json"
        return
    fi
    touch "$CW/hold/go"
    for ((i = 0; i < 100; i++)); do
        [[ -e $CW/hold/result ]] && break
        sleep 0.1
    done
    if [[ -e $CW/hold/result ]]; then
        cp "$CW/hold/result" "$sd/held.json"
    else
        printf '{"class": "ERROR", "detail": "no result from the held flow"}\n' > "$sd/held.json"
    fi
    stop_hold
}

do_plan() {  # do_plan NAME PORTS | NAME narrow ZONE KEEP | NAME stale ZONE ENTRY
    local name=$1 ports=$2 kind z x
    local -a opts=()
    [[ $name =~ ^[A-Za-z0-9_-]+$ ]] || { case_error "PLAN: bad name $name"; return; }
    mkdir -p "$CW/fixtmp" "$CW/fix"
    printf '+ PLAN %s %s\n' "$name" "$ports" >> "$CW/setup.log"
    read -r kind z x <<< "$ports"
    case $kind in
        narrow) opts=(narrow --zone "$z" --keep "${x:-}") ;;
        stale) opts=(stale --zone "$z" --entry "${x:-}") ;;
        *) opts=(block --closed "$ports") ;;
    esac
    timeout 120 bash "$HERE/fixgen.sh" "${opts[@]}" --listeners "$CASE_SPEC" --lan vh \
        --tmp "$CW/fixtmp" --script "$CW/fix/fix-$name.sh" --undo "$CW/fix/undo-$name.sh" \
        >> "$CW/setup.log" 2>&1 \
        || case_error "PLAN $name $ports failed: $(tail -n 2 "$CW/setup.log" | tr '\n' ' ')"
}

do_run() {  # do_run APPLY|UNDO NAME LINE: run a planned fix or its undo
    local kind=$1 name=$2 line=$3 f rc=0 reloads
    ACT=$((ACT + 1))
    if [[ $kind == APPLY ]]; then f="$CW/fix/fix-$name.sh"; else f="$CW/fix/undo-$name.sh"; fi
    if [[ ! $name =~ ^[A-Za-z0-9_-]+$ || ! -f $f ]]; then
        case_error "$kind $name: no PLAN $name before it"
        return
    fi
    : > "$W/fwcmd.log"
    BSC_FWCMD_LOG="$W/fwcmd.log" PATH="$W/fwbin:$PATH" timeout 300 bash "$f" \
        > "$CW/fix/act$ACT.log" 2>&1 < /dev/null || rc=$?
    reloads=$(grep -cx -- '--reload' "$W/fwcmd.log" || true)
    cp "$W/fwcmd.log" "$CW/fix/act$ACT.firewall-cmd"
    printf '%s\t%s\t%s\t%s\n' "$ACT" "$rc" "${reloads:-0}" "$line" >> "$CW/actions.tsv"
}

do_assert() {  # do_assert LINE SHELL ("rc=N SHELL": check.py wants exit N)
    local line=$1 sh=$2 rc=0
    ACT=$((ACT + 1))
    mkdir -p "$CW/fix"
    if [[ $sh =~ ^rc=[0-9]+[[:space:]]+(.*)$ ]]; then
        sh=${BASH_REMATCH[1]}
    fi
    timeout 120 bash -euo pipefail -c "$sh" > "$CW/fix/act$ACT.log" 2>&1 < /dev/null || rc=$?
    printf '%s\t%s\t-\t%s\n' "$ACT" "$rc" "$line" >> "$CW/actions.tsv"
}

start_fw() {  # start_fw ETCDIR LOG
    local i
    firewalld --nofork --nopid --system-config "$1" "${FW_LOGOPT[@]}" --log-file "$2" \
        > "$2.out" 2>&1 &
    FW_PID=$!
    for ((i = 0; i < 300; i++)); do
        if ! kill -0 "$FW_PID" 2>/dev/null; then
            FW_PID=''
            return 1
        fi
        [[ $(firewall-cmd --state 2>/dev/null) == running ]] && return 0
        sleep 0.2
    done
    return 1
}

trim() {  # trim TEXT -> TEXT without leading blanks
    printf '%s' "${1#"${1%%[![:space:]]*}"}"
}

run_case() {  # run_case CASEFILE
    local f=$1 raw line kw rest dz=FedoraWorkstation etc k v p
    local -a confs=()
    CID=$(basename "$f" .case)
    CW="$W/cases/$CID"
    STEP=0 CASE_ERR='' ACT=0
    CASE_SPEC=$(awk '$1 == "LISTEN" { print $2 }' "$f" | paste -sd, -)
    mkdir -p "$CW" "$OUT/fixtures/$CID"
    BATCH="$CW/batch"
    : > "$BATCH"
    : > "$CW/actions.tsv"

    while IFS= read -r -u 3 raw || [[ -n $raw ]]; do
        line=$(trim "$raw")
        kw=${line%% *}
        rest=$(trim "${line#"$kw"}")
        case $kw in
            DEFAULTZONE) dz=$rest ;;
            CONF) confs+=("$rest") ;;
        esac
    done 3< "$f"

    # Fresh state: no leftover tables, flows or per-case sysctls.
    nft flush ruleset
    conntrack -F >/dev/null 2>&1 || true
    sysctl -qw net.ipv4.conf.vh.route_localnet=0 net.ipv4.conf.all.route_localnet=0

    etc="$CW/etc"
    mkdir -p "$etc"/{zones,policies,ipsets,services,helpers,icmptypes}
    cp "$W/firewalld.conf.base" "$etc/firewalld.conf"
    conf_set "$etc/firewalld.conf" DefaultZone "$dz" || case_error "bad DEFAULTZONE"
    for line in "${confs[@]}"; do
        k=${line%%=*} v=${line#*=}
        conf_set "$etc/firewalld.conf" "$k" "$v" || case_error "bad CONF line: $line"
    done

    if [[ -z $CASE_ERR ]] && ! start_fw "$etc" "$CW/firewalld.log"; then
        case_error "firewalld did not start: $(tail -n 5 "$CW/firewalld.log" "$CW/firewalld.log.out" 2>/dev/null | tr '\n' ' ')"
    fi

    if [[ -z $CASE_ERR ]]; then
        # The case file is read on fd 3, and every command gets /dev/null as
        # stdin, so nothing a case runs can eat the rest of the file.
        while IFS= read -r -u 3 raw || [[ -n $raw ]]; do
            line=$(trim "$raw")
            [[ -z $line || $line == '#'* ]] && continue
            kw=${line%% *}
            rest=$(trim "${line#"$kw"}")
            [[ -z $CASE_ERR ]] || break
            case $kw in
                PROBE)
                    printf '%s\n' "$line" >> "$BATCH" ;;
                ZONE)
                    flush_probes
                    read -r k v <<< "$rest"
                    { firewall-cmd --permanent --zone="$v" --add-interface="$k" \
                        && firewall-cmd --zone="$v" --change-interface="$k"; } >> "$CW/setup.log" 2>&1 \
                        || case_error "ZONE $rest failed: $(tail -n 2 "$CW/setup.log" | tr '\n' ' ')" ;;
                SETUP)
                    flush_probes
                    printf '+ %s\n' "$rest" >> "$CW/setup.log"
                    timeout 120 bash -euo pipefail -c "$rest" >> "$CW/setup.log" 2>&1 \
                        || case_error "SETUP failed: $rest: $(tail -n 2 "$CW/setup.log" | tr '\n' ' ')" ;;
                CSETUP)
                    flush_probes
                    printf '+ (client) %s\n' "$rest" >> "$CW/setup.log"
                    timeout 120 nsenter -t "$CL_PID" -n -- bash -euo pipefail -c "$rest" \
                        >> "$CW/setup.log" 2>&1 \
                        || case_error "CSETUP failed: $rest: $(tail -n 2 "$CW/setup.log" | tr '\n' ' ')" ;;
                HOLD)
                    flush_probes
                    read -r k v p <<< "$rest"
                    do_hold "$k" "$v" "$p" ;;
                HELD)
                    flush_probes
                    do_held "$line" ;;
                PLAN)
                    flush_probes
                    read -r k v <<< "$rest"
                    do_plan "$k" "$v" ;;
                APPLY|UNDO)
                    flush_probes
                    read -r k v <<< "$rest"
                    do_run "$kw" "$k" "$line" ;;
                ASSERT)
                    flush_probes
                    do_assert "$line" "$rest" ;;
                *) ;;  # metadata: read by check.py
            esac
        done 3< "$f" < /dev/null
        [[ -n $CASE_ERR ]] || flush_probes
    fi

    stop_hold
    stop_fw
    nft flush ruleset
    conntrack -F >/dev/null 2>&1 || true
    cp "$CW/setup.log" "$OUT/fixtures/$CID/setup.log" 2>/dev/null || true
    [[ -f $CW/firewalld.log ]] && cp "$CW/firewalld.log" "$OUT/fixtures/$CID/firewalld.log"
    if [[ -d $CW/fix ]]; then
        mkdir -p "$OUT/fixtures/$CID/fix"
        cp "$CW/actions.tsv" "$CW"/fix/* "$OUT/fixtures/$CID/fix/" 2>/dev/null || true
    fi
    python3 -I "$HERE/check.py" case "$f" "$CW" "$OUT" || true
}

mapfile -t CASE_FILES < <(python3 -I "$HERE/check.py" list "$CASES" "$MODE")
[[ ${#CASE_FILES[@]} -gt 0 ]] || die "no case files for mode $MODE"
echo "harness: ${#CASE_FILES[@]} cases ($MODE)"
# The summary fails on any case listed here that has no result row.
for f in "${CASE_FILES[@]}"; do
    basename "$f" .case
done > "$OUT/cases.txt"
for f in "${CASE_FILES[@]}"; do
    run_case "$f"
done
cp "$OUT/results.tsv" "$OUT/fixtures/results.tsv"
[[ -f $OUT/versions.txt ]] && cp "$OUT/versions.txt" "$OUT/fixtures/versions.txt"
python3 -I "$HERE/check.py" summary "$OUT"
