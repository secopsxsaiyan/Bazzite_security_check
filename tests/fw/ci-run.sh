#!/usr/bin/env bash
# Entry point of the firewall harness inside its CI container.
#
# CI ONLY: .github/workflows/ci.yml (job fw-harness) runs it as
#     docker run --rm --privileged -v "$PWD:/src:ro" -v OUT:/out IMAGE \
#         bash /src/tests/fw/ci-run.sh MODE /out LEG
# in a throwaway Fedora container. It installs packages with dnf, so it
# refuses to run anywhere but in a container (/run/.containerenv or
# /.dockerenv). MODE is "all" or "v1"; LEG names the leg in the summary.
set -euo pipefail

MODE=${1:?usage: ci-run.sh all|v1 OUTDIR [LEG]}
OUT=${2:?usage: ci-run.sh all|v1 OUTDIR [LEG]}
LEG=${3:-$MODE}
HERE=$(cd "$(dirname "$0")" && pwd)

die() { echo "ci-run: $*" >&2; exit 2; }
[[ -e /.dockerenv || -e /run/.containerenv ]] || die "refusing to run outside a container"
[[ $EUID -eq 0 ]] || die "needs root in the container"
mkdir -p "$OUT"

# The repo in /src is read-only, and Python must not write __pycache__ there.
export PYTHONDONTWRITEBYTECODE=1

dnf install -y -q --setopt=install_weak_deps=False --disablerepo=fedora-cisco-openh264 \
    firewalld python3-firewall nftables iproute dbus-daemon util-linux procps-ng \
    iptables-nft conntrack-tools python3 gzip gawk sed grep findutils

{
    printf 'leg=%s\n' "$LEG"
    printf 'mode=%s\n' "$MODE"
    printf 'image=%s\n' "${BSC_FW_IMAGE:-unknown}"
    printf 'os=%s\n' "$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | tr -d '"')"
    printf 'kernel=%s\n' "$(uname -r)"
    for p in firewalld python3-firewall nftables iptables-nft iproute dbus-daemon python3; do
        printf '%s=%s\n' "$p" "$(rpm -q "$p" 2>/dev/null || echo missing)"
    done
    printf 'firewalld-version=%s\n' "$(firewall-cmd --version 2>/dev/null || echo '?')"
} > "$OUT/versions.txt"
cat "$OUT/versions.txt"

# Preflight: a kernel that cannot do what the cases need is an environment
# error, not a pass (plan section 5). Run in a scratch network namespace.
preflight() {
    nft add table inet bsc_pre
    nft add chain inet bsc_pre c '{ type filter hook input priority 0; }'
    nft add rule inet bsc_pre c ct state new limit rate 1/second accept
    nft add rule inet bsc_pre c fib daddr type local reject with icmpx admin-prohibited
    nft add rule inet bsc_pre c tcp dport 1 reject with tcp reset
    nft add chain inet bsc_pre n '{ type nat hook prerouting priority -100; }'
    nft add rule inet bsc_pre n tcp dport 2 redirect to :3
    nft delete table inet bsc_pre
    ip link add bscpre0 type veth peer name bscpre1
    ip link del bscpre0
}
export -f preflight
unshare -n bash -euo pipefail -c preflight > "$OUT/preflight.log" 2>&1 \
    || { cat "$OUT/preflight.log"; die "kernel preflight failed (nftables, conntrack, nat or veth)"; }

# The evaluator's unit tests (plan section 3.5), on the committed fixtures,
# with this image's Python. check.py also replays each fresh case through
# lib/fwreach.py (the differential step).
# test_fwstate.py runs its firewall.core.rich test here (python3-firewall);
# test_fwfix.py the bsc-block gate, verify, bindings and script tests;
# test_fwzone.py the zone narrowing and unused port entry ones;
# test_fwmeta.py random rulesets against a second interpreter.
for t in test_fwreach.py test_fwstate.py test_fwfix.py test_fwzone.py test_fwmeta.py; do
    if [[ -f $HERE/$t ]]; then
        python3 -I "$HERE/$t"
    fi
done

export BSC_FW_SANDBOX=1
exec unshare -nm --propagation private bash "$HERE/harness.sh" "$MODE" "$OUT"
