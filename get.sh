#!/usr/bin/env bash
# Get Bazzite Security Check without git, and start it.
#
# Pinned to a release (get.sh of that release's tag, and that release):
#
#   curl -fsSL https://raw.githubusercontent.com/secopsxsaiyan/Bazzite_security_check/v1.7.0/get.sh | bash -s -- --version 1.7.0
#   curl -fsSL https://raw.githubusercontent.com/secopsxsaiyan/Bazzite_security_check/v1.7.0/get.sh | bash -s -- --version 1.7.0 --install
#
# Latest (get.sh as the main branch holds it, and the latest release):
#
#   curl -fsSL https://raw.githubusercontent.com/secopsxsaiyan/Bazzite_security_check/main/get.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/secopsxsaiyan/Bazzite_security_check/main/get.sh | bash -s -- --install
#
# It downloads the latest release from GitHub (or --version X.Y.Z): the
# archive, SHA256SUMS and SHA256SUMS.sig. The signature over SHA256SUMS must
# be good for the release key below (the same key as the file
# release-signers and the in-app updater), and the archive must match its
# line in SHA256SUMS. Then it unpacks the archive, accepting only plain files
# and folders inside the tool's own folder, into ~/bazzite-sec-audit and runs
# the tool there:
#
#   (no options)      a check-up (the tool asks for administrator rights)
#   --install         install it as an app (menu entry, command)
#   --download-only   only put it in ~/bazzite-sec-audit
#   --version X.Y.Z   that release instead of the latest (the latest is
#                     never taken when it is older than the copy in place
#                     or the installed app)
#   other options     are passed to the tool (see its --help)
#
# Needs only what Bazzite has: bash, curl, ssh-keygen, sha256sum, python3.
# Run it as yourself, not as root.
set -euo pipefail

# Everything is inside main, so bash has read the whole script before any
# of it runs (it may be coming through a pipe).
main() {
    local repo="secopsxsaiyan/Bazzite_security_check"
    local namespace="bazzite-sec-audit-release" principal="release@bazzite-sec-audit"
    local dest="${HOME:?}/bazzite-sec-audit" marker=".got-by-get-sh"
    local version="" download_only=0 tmp="" v_re='^[0-9]+(\.[0-9]+){1,3}$'
    local -a tool_args=()
    # The release key: the same lines as the file release-signers (make lint
    # and tests/smoke.sh check that they are equal).
    local signers
    signers=$(cat << 'KEYS'
release@bazzite-sec-audit namespaces="bazzite-sec-audit-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHxphJ1ufbIfsjqWScW/EAOQS59fLiEqEkVJVBle4QdE
KEYS
)

    say() { printf '%s\n' "$*"; }
    die() { printf 'get.sh: %s\n' "$*" >&2; exit 1; }
    # _older A B — version A is lower than version B (numbers, by part).
    _older() {
        local -a va=() vb=()
        local i
        IFS=. read -ra va <<< "$1"; IFS=. read -ra vb <<< "$2"
        for i in 0 1 2 3; do
            (( 10#${va[i]:-0} < 10#${vb[i]:-0} )) && return 0
            (( 10#${va[i]:-0} > 10#${vb[i]:-0} )) && return 1
        done
        return 1
    }

    while (($#)); do
        case "$1" in
            --version) (($# >= 2)) || die "--version needs a version, for example --version 1.6.0"
                       version="$2"; shift 2 ;;
            --version=*) version="${1#--version=}"; shift ;;
            --download-only) download_only=1; shift ;;
            -h|--help)
                # Piped into bash there is no file: BASH_SOURCE is empty
                # (and set -u would stop at it), so the short form is said.
                sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "${BASH_SOURCE[0]:-}" 2>/dev/null \
                    || say "get.sh [--install | --download-only | --version X.Y.Z | tool options]"
                exit 0 ;;
            *) tool_args+=("$1"); shift ;;
        esac
    done

    [[ ${EUID:-$(id -u)} -ne 0 ]] || die "run this as yourself, not as root (the tool asks for administrator rights when it needs them)."
    local t
    for t in curl ssh-keygen sha256sum python3 mktemp; do
        command -v "$t" > /dev/null || die "$t is missing; it is needed to download and verify the release."
    done

    local -a curl_opts=(-fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 10)
    version="${version#v}"
    if [[ -z "$version" ]]; then
        say "Looking for the latest release of Security Check…"
        version=$(curl "${curl_opts[@]}" --max-time 30 --max-filesize 1000000 \
                      -H 'Accept: application/vnd.github+json' \
                      "https://api.github.com/repos/${repo}/releases/latest" 2>/dev/null \
                  | python3 -I -c '
import json, sys
try:
    t = json.load(sys.stdin).get("tag_name", "")
except ValueError:
    sys.exit(1)
print(t[1:] if t.startswith("v") else t)' 2>/dev/null) || version=""
        # The API has a rate limit; the release page redirects to the tag too.
        if [[ ! "$version" =~ $v_re ]]; then
            version=$(curl "${curl_opts[@]}" --max-time 30 -o /dev/null -w '%{url_effective}' \
                          "https://github.com/${repo}/releases/latest" 2>/dev/null) || version=""
            version="${version##*/}"; version="${version#v}"
        fi
        [[ "$version" =~ $v_re ]] || die "could not find the latest release on GitHub. Check the network and try again."
        # "Latest" is what GitHub says, unsigned: never take it to go back
        # from a copy already on this PC - the one in $dest, or the app
        # installed with --install (in /usr/local/libexec) - whichever is
        # newer (asked for by name, it is fine).
        local have="" where="" h c
        for c in "$dest" /usr/local/libexec/bazzite-sec-audit; do
            [[ -f "$c/bazzite-sec-audit.sh" && ! -L "$c/bazzite-sec-audit.sh" && ! -L "$c" ]] || continue
            h=$(sed -nE 's/^(readonly[[:space:]]+)?SCRIPT_VERSION="?([0-9]+(\.[0-9]+){1,3})"?[[:space:]]*$/\2/p' \
                    "$c/bazzite-sec-audit.sh" 2>/dev/null | head -n1) || h=""
            [[ "$h" =~ $v_re ]] || continue
            if [[ -z "$have" ]] || _older "$have" "$h"; then have="$h"; where="$c"; fi
        done
        if [[ -n "$have" ]] && _older "$version" "$have"; then
            die "GitHub names ${version} as the latest release, older than the ${have} in ${where}. Nothing was changed. To install ${version} anyway: --version ${version}"
        fi
    fi
    [[ "$version" =~ $v_re ]] || die "not a version: $version (for example 1.6.0)"

    # The temporary folder sits next to $dest, on the same file system, so
    # that the new copy and the old one are only renamed, never copied.
    tmp=$(mktemp -d "$(dirname -- "$dest")/.bazzite-sec-audit-get.XXXXXX") || die "could not create a temporary folder in $(dirname -- "$dest")."
    # A global for the trap (it may run outside main): the path is never
    # put into the trap's text, so any character in it is safe.
    GET_TMP="$tmp"
    trap 'rm -rf -- "${GET_TMP:-}"' EXIT
    trap 'exit 130' INT TERM

    local tarball="bazzite-sec-audit-${version}.tar.gz" top="bazzite-sec-audit-${version}" f
    say "Downloading Security Check ${version} from github.com/${repo}…"
    for f in "$tarball" SHA256SUMS SHA256SUMS.sig; do
        curl "${curl_opts[@]}" --max-time 300 --max-filesize 50000000 -o "$tmp/$f" \
            "https://github.com/${repo}/releases/download/v${version}/${f}" \
            || die "could not download ${f} of release ${version}. Nothing was changed."
    done

    # The signature over SHA256SUMS, by the release key, for releases only.
    printf '%s\n' "$signers" > "$tmp/release-signers"
    local out
    if ! out=$(ssh-keygen -Y verify -f "$tmp/release-signers" -I "$principal" -n "$namespace" \
                   -s "$tmp/SHA256SUMS.sig" < "$tmp/SHA256SUMS" 2>&1); then
        die "the signature of release ${version} is not good. Nothing was changed."
    fi
    say "Signature: ${out}"
    # Exactly one line names the archive, and the archive matches it.
    local want got
    want=$(awk -v f="$tarball" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS")
    [[ "$want" =~ ^[0-9a-f]{64}$ ]] || die "SHA256SUMS of release ${version} does not name the archive once. Nothing was changed."
    got=$(sha256sum -- "$tmp/$tarball" | cut -d' ' -f1)
    [[ "$got" == "$want" ]] || die "the archive of release ${version} does not match its checksum. Nothing was changed."
    say "Checksum: ${tarball} matches SHA256SUMS (sha256 ${got})"

    # Only plain files and folders inside the tool's own folder.
    python3 -I - "$tmp/$tarball" "$tmp/src" "$top" << 'PY' || die "the archive of release ${version} does not look right. Nothing was changed."
import os, sys, tarfile
archive, dest, top = sys.argv[1:4]
with tarfile.open(archive) as t:
    for m in t.getmembers():
        if not (m.name == top or m.name.startswith(top + "/")) or not (m.isfile() or m.isdir()) or ".." in m.name.split("/"):
            sys.exit(1)
    t.extractall(dest, filter="data")
p = os.path.join(dest, top)
if not all(os.path.exists(os.path.join(p, n)) for n in ("bazzite-sec-audit.sh", "lib", "checks", "ui", "release-signers")):
    sys.exit(1)
PY
    printf '%s\n' "$version" > "$tmp/src/$top/$marker"

    # Replace only a copy this script placed; a git clone is kept aside.
    # The old copy is renamed into $tmp first and deleted (with $tmp) only
    # once the new one is in place; if that fails, it is renamed back.
    local aside="" old=""
    if [[ -L "$dest" ]]; then
        die "$dest is a link. Move it away and run this again."
    fi
    # No Ctrl+C between the two renames (it would leave neither copy).
    trap '' INT TERM
    if [[ -e "$dest" ]]; then
        if [[ -f "$dest/$marker" && -f "$dest/bazzite-sec-audit.sh" ]]; then
            old="$tmp/old"
            mv -- "$dest" "$old" || die "could not move the old copy in $dest aside. Nothing was changed."
        elif [[ -d "$dest/.git" && -f "$dest/bazzite-sec-audit.sh" && -f "$dest/release-signers" ]]; then
            aside="${dest}.git-clone"
            [[ ! -e "$aside" && ! -L "$aside" ]] || die "$dest is a git clone and $aside exists too. Move one of them away and run this again."
            mv -- "$dest" "$aside" || die "could not move the git clone in $dest aside."
        else
            die "$dest exists and is not a copy made by this script or a git clone of Security Check. Move it away and run this again."
        fi
    fi
    if ! mv -T -- "$tmp/src/$top" "$dest"; then
        if [[ -n "$old" ]]; then
            if [[ ! -e "$dest" ]] && mv -T -- "$old" "$dest"; then
                die "could not put Security Check ${version} in $dest. The previous copy is back in place."
            fi
            trap - EXIT
            die "could not put Security Check ${version} in $dest, nor move the previous copy back: it is in $old."
        elif [[ -n "$aside" ]]; then
            if [[ ! -e "$dest" ]] && mv -T -- "$aside" "$dest"; then
                die "could not put Security Check ${version} in $dest. Your git clone is back in place."
            fi
            die "could not put Security Check ${version} in $dest. Your git clone is in $aside."
        fi
        die "could not put Security Check ${version} in $dest."
    fi
    trap 'exit 130' INT TERM
    [[ -z "$aside" ]] || say "Your git clone of Security Check was moved to $aside."
    say "Security Check ${version} is in $dest"

    rm -rf -- "$tmp"; trap - EXIT
    if ((download_only)); then
        say "Start it with: $dest/bazzite-sec-audit.sh"
        exit 0
    fi
    # Run through a pipe (curl | bash), the tool should still read the
    # keyboard for its questions.
    if [[ ! -t 0 ]] && (: < /dev/tty) 2> /dev/null; then
        exec < /dev/tty
    fi
    cd -- "$dest"
    exec ./bazzite-sec-audit.sh "${tool_args[@]}"
}

main "$@"
