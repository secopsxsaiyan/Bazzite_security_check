# shellcheck shell=bash
# Deep mode: slower sweeps. /usr comes from the signed, read-only image, so
# these look at what can change on this PC: /etc, /var (which holds /home)
# and /opt.

# File systems whose files are on another computer (or on the host of a
# virtual machine): slow to walk, and not this PC's to fix. "fuse" without
# a name is what WebDAV and FTP mounts report. A local drive is none of
# these: NTFS and exFAT through FUSE say "fuseblk".
_DEEP_NET_FS=(
    nfs nfs4 cifs smb3 smbfs ncpfs afs coda ceph 9p virtiofs lustre beegfs orangefs davfs
    fuse fuse.sshfs fuse.rclone fuse.smbnetfs fuse.kio-fuse fuse.gvfsd-fuse fuse.portal
    fuse.davfs fuse.davfs2 fuse.curlftpfs fuse.s3fs fuse.goofys fuse.gcsfuse fuse.mount-s3 fuse.geesefs
    fuse.google-drive-ocamlfuse fuse.onedriver fuse.juicefs fuse.JuiceFS fuse.seaweedfs
    fuse.ceph-fuse fuse.ceph fuse.glusterfs fuse.moosefs fuse.mfs fuse.lizardfs fuse.ipfs
)

# _deep_net_mounts OUT — the mount points of those file systems, from the
# list of mounts. Not with find's -fstype: it cannot tell the file system
# of a btrfs subvolume (Bazzite's /var), and then reads the whole list of
# mounts again for every file.
_DEEP_MOUNTINFO=/proc/self/mountinfo
_deep_net_mounts() {
    local -n _nm="$1"
    local _mp _rest _p
    local -A _type=()
    _nm=()
    while read -r _ _ _ _ _mp _rest; do
        [[ -n "$_mp" ]] || continue
        _rest="${_rest#* - }"
        # The last mount on a folder is the one that is seen.
        _type["$_mp"]="${_rest%% *}"
    done 2>/dev/null < "$_DEEP_MOUNTINFO" || true
    for _mp in "${!_type[@]}"; do
        [[ " ${_DEEP_NET_FS[*]} " == *" ${_type[$_mp]} "* ]] || continue
        _p="${_mp//\\040/ }"; _p="${_p//\\011/$'\t'}"; _p="${_p//\\012/$'\n'}"; _p="${_p//\\134/\\}"
        _nm+=("$_p")
    done
}

# Folders that are big, belong to container/VM tools, or are caches; other
# computers' files; and btrfs snapshots (old copies of the same files:
# snapper's and btrbk's folders, and Timeshift's - in them, only what is a
# subvolume of its own, which has inode 256). /var and /var/home are file
# systems of their own on Bazzite, and games are often on a second drive:
# the walk never stops at a mount as such.
_DEEP_SUBVOLUME=256
_deep_prune_args() {
    local -n _o="$1"
    local -a _net=()
    local _m
    _o=( -type d \( -path /var/lib/containers -o -path /var/lib/docker -o -path /var/lib/flatpak
            -o -path /var/lib/waydroid -o -path /var/lib/libvirt -o -path /var/lib/incus
            -o -path /var/cache -o -path /var/log -o -path /var/tmp -o -path /var/lib/ostree
            -o -path /var/home/linuxbrew -o -path '*/.local/share/containers' -o -path '*/.local/share/Steam'
            -o -path '*/.steam' -o -path '*/steamapps' -o -path '*/.var/app' -o -path '*/.cache'
            -o -path '*/node_modules' -o -path '*/.wine' -o -path '*/compatdata'
            -o \( -inum "$_DEEP_SUBVOLUME" \( -path '*/.snapshots/*' -o -path '*/btrbk_snapshots/*' \
                  -o -path '*/timeshift-btrfs/snapshots/*' \) \) )
    _deep_net_mounts _net
    for _m in "${_net[@]}"; do
        # -path takes a pattern: the path as it is.
        _m="${_m//\\/\\\\}"; _m="${_m//\*/\\*}"; _m="${_m//\?/\\?}"; _m="${_m//\[/\\[}"
        _o+=(-o -path "$_m")
    done
    _o+=( \) -prune -o )
}

_DEEP_ROOTS=(/etc /var /opt)
_DEEP_WALK_LIMIT=600   # seconds
_DEEP_SHOWN=50         # paths listed (and offered for a fix) in one finding

# _DEEP_WALK_PY — run find (argv 2...) and sort what it reports. Its records
# end with NUL, so a line break in a name cannot make two paths of one. Only
# the argv[1] most important paths of each kind are kept, whatever find
# reports: root's files first, then other system accounts', then people's.
# The rest is counted, with a fingerprint of it that does not depend on the
# order. "P" is a folder that only its owner can enter; find reports a
# folder before what is in it, and all of that before anything else.
# Prints, each ending with NUL: KIND|OWNER|MODE|PATH lines, KIND=TOTAL|REST
# lines, and last "end|WHY|CLOSED|FILES|FOLDERS": why the walk is incomplete
# ("", time, error), folders root may not open, and what is only on paper
# writable by everyone. Without that last line the walk did not finish.
readonly _DEEP_WALK_PY='
import hashlib, os, pwd, subprocess, sys, threading
shown = int(sys.argv[1])
env = dict(os.environ, LC_ALL="C")
p = subprocess.Popen(sys.argv[2:], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
# A file that went away meanwhile is no error, nor is a folder mounted
# inside itself.
GONE = (b"No such file or directory", b"Not a directory")
SHUT = (b"Permission denied", b"Operation not permitted", b"Transport endpoint is not connected",
        b"Stale file handle", b"Host is down", b"No route to host", b"Connection timed out", b"Required key not available")
errs = {"known": 0, "shut": 0, "other": 0}
def errors():
    for line in iter(lambda: p.stderr.readline(65536), b""):
        if not line.endswith(b"\n"): continue
        line = line.rstrip()
        if line.endswith(GONE) or b"ile system loop detected" in line: errs["known"] += 1
        elif line.endswith(SHUT): errs["shut"] += 1
        else: errs["other"] += 1
t = threading.Thread(target=errors)
t.start()
top = {b"S": [], b"W": [], b"D": []}
total = dict.fromkeys(top, 0)
prints = dict.fromkeys(top, 0)
paper = {b"W": 0, b"D": 0}
closed = None
def mark(kind, e):
    # A SUID file is the file it was, as in _suid_item; others are their path.
    what = b" ".join(e[2:]) + b" " + e[1] if kind == b"S" else e[1]
    return int.from_bytes(hashlib.sha256(what).digest(), "big")
def cut(kind):
    top[kind].sort()
    del top[kind][shown:]
def record(r):
    global closed
    kind, uid, mode, ino, size, ctime, path = r.split(b" ", 6)
    if kind == b"P":
        if closed is None or not path.startswith(closed + b"/"): closed = path
        return
    if kind != b"S" and closed is not None and (path == closed or path.startswith(closed + b"/")):
        paper[kind] += 1
        return
    n = int(uid)
    e = (0 if n == 0 and (kind != b"S" or int(mode, 8) & 0o4000) else 1 if n < 1000 else 2, path, uid, mode, ino, size, ctime)
    total[kind] += 1
    prints[kind] += mark(kind, e)
    top[kind].append(e)
    if len(top[kind]) > 50 * shown: cut(kind)
buf = b""
while True:
    chunk = p.stdout.read1(1 << 20)
    if not chunk: break
    recs = (buf + chunk).split(b"\0")
    buf = recs.pop()
    for r in recs: record(r)
rc = p.wait()
t.join()
out = sys.stdout.buffer
for kind in top:
    cut(kind)
    for e in top[kind]:
        prints[kind] -= mark(kind, e)
        try: owner = os.fsencode(pwd.getpwuid(int(e[2])).pw_name)
        except KeyError: owner = b"UNKNOWN"
        out.write(b"|".join((kind, owner, e[3], e[1])) + b"\0")
    out.write(kind + b"=%d|%016x\0" % (total[kind], prints[kind] % (1 << 64)))
why = ""
if rc in (124, 137): why = "time"
elif rc not in (0, 1) or errs["other"] or (rc == 1 and not errs["known"] + errs["shut"]): why = "error"
out.write(b"end|%s|%d|%d|%d\0" % (why.encode(), errs["shut"], paper[b"W"], paper[b"D"]))
'

# _deep_walk — one walk for the SUID/SGID, writable-file and writable-folder
# lists, done once per run, whichever of the checks comes first. A check
# that asks a second time (it is run again) gets a new walk. Fills:
#   _DW_S _DW_W _DW_D  the paths to list, as OWNER|MODE|PATH
#   _DW_TOTAL _DW_REST by kind (S, W, D): how many there are, and the
#                      fingerprint of those not listed
#   _DW_WHY            why the walk is incomplete ("" when it is complete)
#   _DW_SHUT           folders that even root could not open
#   _DW_PAPER_W/_D     files and folders with write access for everyone
#                      that nobody else can reach
_DW_USED=""
declare -ga _DW_S=() _DW_W=() _DW_D=()
declare -gA _DW_TOTAL=() _DW_REST=()
_DW_WHY="" _DW_SHUT=0 _DW_PAPER_W=0 _DW_PAPER_D=0
_deep_walk() {
    local id="${CURRENT_CHECK:-unknown}" r end="" rec='%U %m %i %s %C@ %p\0'
    if [[ -n "$_DW_USED" && " ${_DW_USED} " != *" ${id} "* ]]; then
        _DW_USED+=" ${id}"
        return 0
    fi
    local -a prune=() all=()
    _DW_USED="$id"
    _DW_S=(); _DW_W=(); _DW_D=(); _DW_TOTAL=([S]=0 [W]=0 [D]=0); _DW_REST=([S]="" [W]="" [D]="")
    _DW_WHY=""; _DW_SHUT=0; _DW_PAPER_W=0; _DW_PAPER_D=0
    _deep_prune_args prune
    # (KILL after TERM: find may wait for a drive that does not answer.)
    mapfile -d '' -t all < <(python3 -I -c "$_DEEP_WALK_PY" "$_DEEP_SHOWN" \
        timeout -k 10 "$_DEEP_WALK_LIMIT" find "${_DEEP_ROOTS[@]}" "${prune[@]}" \
        \( \( -type d ! -perm /0011 -printf "P ${rec}" \) , \( -type f -perm /6000 -printf "S ${rec}" \) \
           , \( -type f -perm -0002 -printf "W ${rec}" \) \
           , \( -type d -perm -0002 ! -perm -1000 -printf "D ${rec}" \) \) 2>/dev/null || true)
    for r in "${all[@]}"; do
        case "$r" in
            S\|*) _DW_S+=("${r#*|}") ;;
            W\|*) _DW_W+=("${r#*|}") ;;
            D\|*) _DW_D+=("${r#*|}") ;;
            [SWD]=*) end="${r#*=}"; _DW_TOTAL["${r:0:1}"]="${end%%|*}"; _DW_REST["${r:0:1}"]="${end#*|}"; end="" ;;
            end\|*) end="$r"; IFS='|' read -r _ _DW_WHY _DW_SHUT _DW_PAPER_W _DW_PAPER_D <<< "$r" ;;
        esac
    done
    [[ -n "$end" ]] || _DW_WHY="error"
    log "deep walk: ${_DW_TOTAL[S]} SUID/SGID, ${_DW_TOTAL[W]} writable file(s), ${_DW_TOTAL[D]} writable folder(s); out of reach: ${_DW_PAPER_W} file(s), ${_DW_PAPER_D} folder(s); could not open ${_DW_SHUT}; ${_DW_WHY:-complete}"
    return 0
}

# _deep_split KIND PATHS ODD [ENTRIES] — the listed paths of KIND into the
# array PATHS, their OWNER|MODE|PATH into ENTRIES. Paths with control
# characters go to ODD instead, shell-quoted so they can be shown; no fix
# is offered for them.
_deep_split() {
    local -n _src="_DW_$1" _paths="$2" _odd="$3"
    local -a _none=()
    local -n _entries="${4:-_none}"
    local _e _p
    _paths=(); _odd=(); _entries=()
    for _e in "${_src[@]}"; do
        _p="${_e#*|}"; _p="${_p#*|}"
        if [[ "$_p" == *[[:cntrl:]]* ]]; then _odd+=("$(printf '%q' "$_p")"); else _paths+=("$_p"); _entries+=("$_e"); fi
    done
}

# _deep_more KIND FINDARGS — a paragraph when a finding lists only some of
# what was found.
_deep_more() {
    local n=$(( _DW_TOTAL[$1] - _DEEP_SHOWN ))
    (( n > 0 )) || return 0
    printf '\n\nOnly %s of %s are listed, the ones that matter most first (those of root, then of\nsystem services, then of people). Once these are fixed, the next deep check\nlists the next ones. To see all of them:\n  sudo find %s %s\n' \
        "$_DEEP_SHOWN" "${_DW_TOTAL[$1]}" "$(_join ' ' "${_DEEP_ROOTS[@]}")" "$2"
}

# _deep_rest_key KIND — what is not listed, as one item for Expected (its
# number and fingerprint): marking the finding Expected covers what was
# there then, and another file among them makes it count again. Into the
# caller's array "rest": empty when everything is listed.
_deep_rest_key() {
    local n=$(( _DW_TOTAL[$1] - _DEEP_SHOWN ))
    rest=()
    (( n <= 0 )) || rest=("${n} more not listed (fingerprint ${_DW_REST[$1]})")
}

# _deep_unfinished WHAT FOUND — for a check whose walk did not get to its
# end (or not everywhere): said in the check, which never counts as passed.
# With nothing found it was not checked; what was found (FOUND of them)
# could all be Expected, so a problem of its own says that there may be more.
_deep_unfinished() {
    local why=""
    [[ "$_DW_SHUT" -eq 0 ]] || check_note "${_DW_SHUT} file(s) or folder(s) could not be opened, even as administrator, and were left out (usually a cloud or network folder that an app connected)."
    case "$_DW_WHY" in
        "")   return 0 ;;
        time) why="it was stopped after $(( _DEEP_WALK_LIMIT / 60 )) minutes, before it finished (a very large or slow drive can cause this)" ;;
        *)    why="some folders could not be read, or it stopped with an error (a drive with problems can cause this)" ;;
    esac
    if [[ "$2" -eq 0 ]]; then
        mark_skip "the search for $1 is incomplete: ${why}"
        return 0
    fi
    # (What it did not find this time is not "resolved" either.)
    mark_partial "some folders (the search did not finish)"
    finding low "The search for $1 is incomplete" \
"The search went through /etc, /var and /opt, but ${why}.
There may be more than what is listed for this check." \
"Run the deep check again while the PC is not busy. If this comes back, check
your drives (KDE's Info Center shows their health)."
    # Nothing tells what was missed this time from what is missed next time.
    finding_no_expected
}

# _odd_names_text NAME... — a paragraph about paths with control characters.
_odd_names_text() {
    [[ $# -gt 0 ]] || return 0
    printf 'These have line breaks or other control characters in their name, which is itself suspicious; handle them by hand:\n'
    printf -- '- %s\n' "$@"
}

# _suid_item PATH — a SUID/SGID file as an item of its finding: the path
# with its owner, mode, inode, size and change time. Another file put under
# the same name (or the same file changed) is a new item and counts again.
_suid_item() {
    local s
    s=$(stat -c '%U %a %i %s %Z' -- "$1" 2>/dev/null) || s="?"
    printf '%s (%s)' "$1" "$s"
}

# ====================== SUID / SGID ======================
check_deep_suid() {
    local -a files=() odd=() found=() items=() fix=() rest=()
    local f n
    _deep_walk
    _deep_split S files odd found
    n=${_DW_TOTAL[S]}
    if [[ $n -gt 0 ]]; then
        for f in "${found[@]}"; do items+=("${f#*|}"); done
        [[ ${#items[@]} -gt 0 ]] && fix=(fix_strip_suid "${items[@]}")
        finding medium "${n} SUID/SGID program(s) outside the system image" \
"Programs that run with their owner's rights (usually root) were found outside
the read-only, signed /usr:
$([[ ${#files[@]} -gt 0 ]] && printf -- '- %s\n' "${files[@]}")
$(_odd_names_text "${odd[@]}")
Bazzite ships none there. They may come from a game installer, an AppImage
extracted by hand or a tool you installed - or they can be a backdoor.$(_deep_more S "-type f -perm /6000")" \
"Check where each came from; if not needed: sudo chmod u-s,g-s FILE" \
            "${fix[@]}"
        finding_change "${n} SUID/SGID file(s) in /etc, /var or /opt" "the $([[ $n -gt $_DEEP_SHOWN ]] && echo "listed ")files not ticked as Expected lose the SUID/SGID bit" \
            "programs may break|A program that needs the bit (some game helpers, sandboxes, VPN clients) stops working until you undo it."
        local -a skeys=()
        for f in "${files[@]}"; do skeys+=("$(_suid_item "$f")"); done
        _deep_rest_key S; finding_keep_key "${skeys[@]}" "${odd[@]}" "${rest[@]}"
    fi
    _deep_unfinished "SUID/SGID files" "$n"
    return 0
}

# fix_strip_suid MODE|PATH... — take the SUID/SGID bit from the files not
# ticked as Expected. Only files marked Expected before start ticked: the
# search covers /etc, /var and /opt, outside the system image, where a SUID
# file is suspicious whoever owns it (root's folders there are 0755, so an
# attacker's backdoor looks the same as a helper). Expected is the user's
# own choice, never a guess from the owner or the name.
fix_strip_suid() {
    local -a list=() pick=()
    local e m p
    for e in "$@"; do
        IFS='|' read -r m p <<< "$e"
        # Neither the name nor the owner says who put the file there: every
        # file starts unticked (expected_pick ticks the ones marked before).
        if [[ "${p##*/}" =~ ^(passwd|sudo|su|pkexec|mount|umount|newgrp|chsh|chfn|gpasswd|fusermount3?|unix_chkpwd|ping|polkit-agent-helper-1|newuidmap|newgidmap|ssh-keysign)$ ]]; then
            list+=("$e" "$(_suid_item "$p")" "$(ui_item "$p" "mode ${m}" high "A system tool that needs the bit (logins, sudo, mounting): taking it away breaks it for normal accounts.")" off)
        elif [[ "$p" =~ [Ss]team|vpn|VPN|sandbox|chrome|chromium|electron|bwrap ]]; then
            list+=("$e" "$(_suid_item "$p")" "$(ui_item "$p" "mode ${m}" high "Looks like a sandbox, game or VPN helper that needs the bit: it will likely stop working.")" off)
        else
            list+=("$e" "$(_suid_item "$p")" "$(ui_item "$p" "mode ${m}" medium "A program that needs the bit stops working until you undo this.")" off)
        fi
    done
    UI_CHOOSE_TITLE="Which files keep the SUID/SGID bit?" UI_CHOOSE_OK="Remove it from the others" \
        expected_pick pick "Which files keep the SUID/SGID bit?
Only files you marked Expected before start ticked. \"Remove it from the
others\" removes the bit from every file left unticked: tick each one that
must keep it.
$(_expected_pick_text "loses the bit")" "${list[@]}" || return 1
    [[ ${#pick[@]} -gt 0 && -n "${pick[0]}" ]] || return 1
    local script="" undo="" u root=0
    local -a names=() byhand=()
    for e in "${pick[@]}"; do
        IFS='|' read -r m p <<< "$e"
        # As its owner for a normal account's file; as root only where no
        # other account can swap the file or a folder above it - also in
        # the undo, which runs as root later.
        u=$(_owner "$p")
        if _chmod_by_hand "$u" "$p"; then byhand+=("$p"); continue; fi
        _chmod_lines "$u" u-s,g-s "$m" "$p"
        script+="${_CL_FIX}"$'\n'
        undo+="${_CL_UNDO}"$'\n'
        [[ $_CL_ROOT -eq 1 ]] && root=1
        names+=("$p")
    done
    _deep_chmod_apply "no SUID/SGID bit" "$script" "$undo" "$root" "${#names[@]}" "${names[@]}" "${byhand[@]}"
}

# _deep_chmod_apply AFTER SCRIPT UNDO ROOT N NAME... BYHAND... — offer the
# chmod lines of a deep-check fix (AFTER, when given, heads the list of
# files in the "after" row). The first N of the names are changed;
# the rest are files the tool will not change as root (see _chmod_by_hand).
_deep_chmod_apply() {
    local after="$1" script="$2" undo="$3" root="$4" n="$5" note=""
    shift 5
    local -a names=("${@:1:n}") byhand=("${@:n+1}")
    if [[ ${#byhand[@]} -gt 0 ]]; then
        note="Not changed by this tool, because another account can change a folder above them (it could point the change at a different file): $(_join ', ' "${byhand[@]}"). Change these by hand if they should be changed."
    fi
    if [[ ${#names[@]} -eq 0 ]]; then
        [[ -n "$note" ]] && ui_msg "$note"
        return 1
    fi
    if [[ "$root" -eq 1 ]]; then
        # The changes first, the helper they use after them: the
        # confirmation shows the start of the script.
        script="changes() {"$'\n'"${script}}"$'\n'"${_ROOT_CHMOD_FN}"$'\n'"changes"$'\n'
        undo="changes() {"$'\n'"${undo}}"$'\n'"${_ROOT_CHMOD_FN}"$'\n'"changes"$'\n'
    fi
    [[ -n "$after" ]] && CHANGE_AFTER="${after}: $(_join ', ' "${names[@]}")"
    apply_change "${script%$'\n'}" "${undo%$'\n'}" "$note"
}

# ====================== WORLD-WRITABLE ======================
check_deep_world_writable() {
    local -a files=() dirs=() odd=() odd_dirs=() items=() fix=() rest=()
    local n nd
    _deep_walk
    _deep_split W files odd items
    _deep_split D dirs odd_dirs
    dirs+=("${odd_dirs[@]}")
    n=${_DW_TOTAL[W]}; nd=${_DW_TOTAL[D]}
    if [[ $n -gt 0 ]]; then
        [[ ${#items[@]} -gt 0 ]] && fix=(fix_remove_world_write "${items[@]}")
        finding medium "${n} file(s) anyone can change" \
"Every account and service on this PC can modify:
$([[ ${#files[@]} -gt 0 ]] && printf -- '- %s\n' "${files[@]}")
$(_odd_names_text "${odd[@]}")
If one of them is a script or config that something runs, that is a way to take
over whatever runs it.$(_deep_more W "-type f -perm -0002")" \
"chmod o-w FILE   (for each file above)" \
            "${fix[@]}"
        finding_change "${n} file(s) writable by every account" "other accounts can no longer change $([[ $n -gt $_DEEP_SHOWN ]] && echo "the listed ones" || echo "them") (except files ticked as Expected)"
        _deep_rest_key W; finding_keep_key "${files[@]}" "${odd[@]}" "${rest[@]}"
    fi
    if [[ $nd -gt 0 ]]; then
        finding low "${nd} folder(s) anyone can write to without protection" \
"These folders are world-writable without the sticky bit, so any account can
delete or replace files of other accounts in them:
$(printf -- '- %s\n' "${dirs[@]}")$(_deep_more D "-type d -perm -0002 ! -perm -1000")" \
"chmod o-w DIR  (or chmod +t DIR if it is meant to be shared, like /tmp)"
        _deep_rest_key D; finding_keep_key "${dirs[@]}" "${rest[@]}"
    fi
    if [[ $(( _DW_PAPER_W + _DW_PAPER_D )) -gt 0 ]]; then
        check_note "Not counted: ${_DW_PAPER_W} file(s) and ${_DW_PAPER_D} folder(s) that allow changes by everyone, but are inside a private folder (such as a home folder only its owner can open), so other accounts cannot reach them."
    fi
    _deep_unfinished "files and folders anyone can change" "$(( n + nd ))"
    return 0
}

# fix_remove_world_write OWNER|MODE|PATH... — take write access for every
# account from the files not ticked as Expected.
fix_remove_world_write() {
    local e u m p script="" undo="" root=0
    local -a names=() byhand=() list=() pick=()
    for e in "$@"; do
        IFS='|' read -r u m p <<< "$e"
        list+=("$e" "$p" "$(ui_item "$p" "mode ${m}, owner ${u}" medium "A program that shares this file with other accounts on purpose can no longer let them change it.")" off)
    done
    UI_CHOOSE_TITLE="Which files may every account still change?" UI_CHOOSE_OK="Fix the others" \
        expected_pick pick "Which files may every account still change?
$(_expected_pick_text "can then only be changed by its owner")" "${list[@]}" || return 1
    [[ ${#pick[@]} -gt 0 && -n "${pick[0]}" ]] || return 1
    for e in "${pick[@]}"; do
        IFS='|' read -r u m p <<< "$e"
        # As in fix_strip_suid: as the owner, or as root only on a path
        # that no other account can swap - now and when it is undone.
        if _chmod_by_hand "$u" "$p"; then byhand+=("$p"); continue; fi
        _chmod_lines "$u" o-w "$m" "$p"
        script+="${_CL_FIX}"$'\n'
        undo+="${_CL_UNDO}"$'\n'
        [[ $_CL_ROOT -eq 1 ]] && root=1
        names+=("$p")
    done
    _deep_chmod_apply "" "$script" "$undo" "$root" "${#names[@]}" "${names[@]}" "${byhand[@]}"
}

# ====================== AUTOSTART / PERSISTENCE ======================
# Hidden folders that toolchains and launchers really install programs into.
readonly _KNOWN_DOT_DIRS="local config var steam cargo rustup nix-profile npm-global nvm bun deno volta pyenv rbenv asdf sdkman dotnet linuxbrew bashrc.d"
# Hidden files in a home folder that shells and the desktop really run.
readonly _KNOWN_DOT_FILES="bashrc bash_profile bash_login bash_logout bash_aliases profile zshrc zprofile zshenv zlogin zlogout kshrc xinitrc xprofile xsession xsessionrc env envrc fzf.bash fzf.zsh fehbg"

# _AUTOSTART_AWK — find the commands in an autostart file (stdin) that run
# from temporary or hidden places, or download and run code. The first line
# printed is the first command of the file; each further one is a suspicious
# command. "mode" says what the file is:
#   desktop   Exec= lines
#   unit      every Exec...= line of a systemd unit (ExecStartPre, ...)
#   login     a script Plasma runs at login or logout
#   usercron  an account's crontab
#   cron      a file of /etc/cron.d (with an account name before the command)
#   profile   a shell script of /etc/profile.d
# In the last two, and in the lines of a unit or .desktop file after its
# first command, only what is run counts, not every path that is named:
# such lines make folders in /tmp, clean it up and read settings from
# hidden folders all the time.
# One pass over the text, whatever is in it: an account writes these files,
# and a pattern that goes back and forth over 1 MB would hold up the check.
readonly _AUTOSTART_AWK='
function set_of(list, out,   n, i, a) { n = split(list, a, " "); for (i = 1; i <= n; i++) out[a[i]] = 1 }
BEGIN {
    set_of(dirs, DIR); set_of(files, FILE)
    set_of("sh bash zsh dash ksh ash fish python python3 perl ruby node php eval source .", RUNS)
    set_of("sudo doas env nohup setsid exec command builtin nice ionice time timeout stdbuf systemd-run systemd-inhibit dbus-run-session xargs if then else elif while until do { !", WRAPS)
    wide = (mode != "cron" && mode != "profile")
    first = ""; nfirst = 0; nbad = 0; buf = ""
}
# A hidden folder in the path that no toolchain or launcher uses. Each one
# counts on its own: ~/.config/... does not excuse ~/.local/share/.x/run.
function hidden_dir(s,   n, i, a) {
    n = split(s, a, "/")
    for (i = 2; i < n; i++)
        if (a[i] ~ /^\.[^ \t"\047;|&()<>]+$/ && a[i] != ".." && !(substr(a[i], 2) in DIR)) return 1
    return 0
}
# A program or script at path p is started from a suspicious place.
function bad_path(p,   base) {
    if (p ~ /^\/(tmp|var\/tmp|dev\/shm)\/./) return 1
    # (Shell scripts and scheduled jobs read settings from hidden files.)
    if (src && mode != "unit" && mode != "desktop" || p !~ /\//) return 0
    if (hidden_dir(p)) return 1
    base = p; sub(/.*\//, "", base)
    return (base ~ /^\../ && base != ".." && !(substr(base, 2) in FILE))
}
# Go through the commands of a line, and look at what each one starts: also
# behind sudo, env and the like, and the script given to a shell.
function runs_bad(s,   n, i, w, x, base, want, wrapped, script, depth, after, tick, assign) {
    gsub(/[0-9]*>&[ \t]*-?/, " > ", s); gsub(/&>>?/, " > ", s); gsub(/>\|/, " > ", s)
    if (mode == "profile" || mode == "login") sub(/^[ \t]*[^ \t()"\047$]+\)/, "", s)   # the pattern of a "case"
    gsub(/\[\[[^]`(]*\]\]/, " : ", s)
    gsub(/[A-Za-z_][A-Za-z0-9_]*\+?="([^"$`]|\$[^(])*"/, " A= ", s)
    gsub(/=\([^)]*\)/, "= ", s)
    gsub(/["\047\\]/, "", s)
    gsub(/[;|&]/, " ; ", s); gsub(/`/, " ` ", s); gsub(/\$?\(/, " ( ", s); gsub(/\)/, " ) ", s)
    gsub(/\/(\.?\/)+/, "/", s)
    n = split(s, w, /[ \t]+/)
    want = 1; src = 0; wrapped = 0; script = 0; depth = 0; tick = 0; assign = 0
    for (i = 1; i <= n; i++) {
        x = w[i]
        if (x == "") continue
        if (x == ";") { want = 1; src = 0; wrapped = 0; script = 0; assign = 0; continue }
        # What stands after "$(...)" is another word of the same command.
        if (x == "(" || x == "`" && !tick) {
            after[++depth] = (want && assign); want = 1; src = 0; wrapped = 0; script = 0; assign = 0
            if (x == "`") tick = 1
            continue
        }
        if (x == ")" || x == "`") {
            want = depth ? after[depth--] : 1
            src = 0; wrapped = 0; script = 0; assign = 0
            if (x == "`") tick = 0
            continue
        }
        if (!want) continue
        assign = 0
        if (x ~ /^[0-9]*[<>]/) { if (x ~ /[<>]$/ && w[i + 1] !~ /^[;(]$/) i++; continue }
        if (x ~ /^[A-Za-z_][A-Za-z0-9_]*\+?=/) { assign = 1; continue }
        if (x ~ /^[-+]/) {
            # An option of sudo, bash, ...; else a test: ( -f FILE )
            if (!wrapped && !script) want = 0
            else if (wrapped && x ~ /^-[ugUDp]$/) i++
            continue
        }
        if (wrapped && x ~ /^([0-9]+\.?[0-9]*|\.[0-9]+)[smhd]?$/) continue
        if (bad_path(x)) return 1
        base = x; sub(/.*\//, "", base)
        if (base in WRAPS) { wrapped = 1; continue }
        if (base in RUNS) { wrapped = 0; script = 1; src = (base == "." || base == "source"); continue }
        want = 0
    }
    return 0
}
# The command of a crontab line ("" for a setting).
function cron_command(s) {
    if (s ~ /^[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*=/) return ""
    if (s ~ /^[ \t]*@/) sub(/^[ \t]*@[A-Za-z]+[ \t]+/, "", s)
    else sub(/^[ \t]*[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+/, "", s)
    if (mode == "cron") sub(/^[^ \t]+[ \t]+/, "", s)
    return s
}
function look(s, raw,   sus) {
    if (s ~ /^[ \t]*$/) return
    if (mode == "desktop" || mode == "unit") {
        if (!nfirst++) first = raw
        wide = (nfirst == 1)
    }
    # A download (or its text) goes straight into a shell.
    sus = s ~ /(curl|wget).*[^|]\|&?[ \t]*((sudo|env|nohup|exec)[ \t]+(-[^ \t]+[ \t]+)*)*([^ \t|;&]*\/)?(ba|z|da|k|a|fi)?sh([^A-Za-z0-9_.\/-]|$)/ \
       || s ~ /(sh|source|\.)[ \t]+(-[^ \t]+[ \t]+)*<\([ \t]*(curl|wget)/ \
       || s ~ /(sh[ \t]+-[a-z]*c|eval)[ \t]+["\047]*(\$\(|`)[ \t]*(curl|wget)/ \
       || s ~ /base64[ \t]+(-d|--decode)/
    if (!sus && wide) sus = s ~ /(^|[ \t"\047])(\/tmp\/|\/var\/tmp\/|\/dev\/shm\/)/ || hidden_dir(s)
    if (!sus) sus = runs_bad(mode ~ /cron/ ? cron_command(s) : s)
    if (sus) bad[++nbad] = raw
}
function script_line(s) { look(s, s); buf = "" }
mode == "desktop" {
    sub(/\r$/, "")
    if (sub(/^[ \t]*Exec[ \t]*=[ \t]*/, "")) look($0, $0)
    next
}
mode == "unit" {
    # A line that ends with "\" goes on after the comments that follow it.
    if ($0 ~ /^[ \t]*[#;]/) next
    if ($0 ~ /\\$/ && length(buf) < 65536) { buf = buf substr($0, 1, length($0) - 1) " "; next }
    unit_line(buf $0); buf = ""
    next
}
function unit_line(s,   raw) {
    if (!sub(/^[ \t]*Exec(Condition|StartPre|StartPost|Start|Reload|StopPre|StopPost|Stop)[ \t]*=[ \t]*/, "", s)) return
    raw = s
    sub(/^[-@:+!|]+[ \t]*/, "", s)
    gsub(/%h/, "~", s); gsub(/%T/, "/tmp", s); gsub(/%V/, "/var/tmp", s)
    look(s, raw)
}
/^[ \t]*(#|$)/ && buf == "" { next }
mode ~ /cron/ { look($0, $0); next }
{
    if ($0 ~ /\\$/ && length(buf) < 65536) { buf = buf substr($0, 1, length($0) - 1) " "; next }
    script_line(buf $0)
}
END {
    if (buf != "") { if (mode == "unit") unit_line(buf); else script_line(buf) }
    print substr(first, 1, 1000)
    for (i = 1; i <= nbad; i++) print bad[i]
}'

# _autostart_scan MODE — look through the text in _AS_TEXT (see
# _AUTOSTART_AWK): its first command into _AS_FIRST, the suspicious ones
# into _AS_BAD. A text made to keep the search busy is suspicious itself;
# after three of them (_AS_SLOW), an account's other files are not waited
# for either.
_AUTOSTART_SCAN_LIMIT=10  # seconds; an ordinary file takes a few milliseconds
_AS_SLOW=0
_autostart_scan() {
    local out="" rc=124
    local -a lines=()
    [[ $_AS_SLOW -ge 3 ]] || { rc=0; out=$(printf '%s\n' "$_AS_TEXT" | LC_ALL=C timeout -k 1 "$_AUTOSTART_SCAN_LIMIT" awk -v mode="$1" \
        -v dirs="$_KNOWN_DOT_DIRS" -v files="$_KNOWN_DOT_FILES" "$_AUTOSTART_AWK" 2>/dev/null) || rc=$?; }
    _AS_FIRST=""; _AS_BAD=()
    if [[ $rc -eq 124 || $rc -eq 137 ]]; then
        _AS_SLOW=$((_AS_SLOW + 1))
        _AS_BAD=("(it takes far too long to check, which is not normal for such a file)")
        return 0
    fi
    [[ -n "$out" ]] || return 0
    mapfile -t lines <<< "$out"
    _AS_FIRST="${lines[0]}"
    _AS_BAD=("${lines[@]:1}")
}

# _as_load — the text on stdin into _AS_TEXT, whole: a NUL byte, which bash
# would drop, counts as a character (padding made of them is still padding).
# _AS_BIG is 1 when the text reaches the size at which reading stops.
_as_load() {
    local LC_ALL=C max="${_USER_CAT_MAX:-1048576}"
    # (The dot keeps the line breaks at the end, which "$(...)" removes.)
    _AS_TEXT=$(head -c "$max" | tr '\000' '\001'; printf .)
    _AS_TEXT="${_AS_TEXT%.}"
    _AS_BIG=0
    [[ ${#_AS_TEXT} -lt $max ]] || _AS_BIG=1
}

# _content_hash — the start of a SHA-256 of stdin (its first MiB): part of
# an Expected item, so a file that changes counts again.
_content_hash() { head -c 1048576 | sha256sum | cut -c1-16; }

# _autostart_add LABEL ITEM MODE FILE — for check_deep_autostart: list the
# file just loaded, and report it when a command in it is suspicious. ITEM
# (with a hash of the content) is its key for Expected. A file so large that
# it was not read to its end is never a real autostart entry: what is after
# the part that was read could be anything.
_autostart_add() {
    local entry="$1" shown more=""
    if [[ $_AS_BIG -eq 1 ]]; then
        entry+=" → far too large for such a file (1 MB or more), so it was not checked"
        all+=("$entry"); bad+=("$entry")
        badk+=("$2 ($(printf '%s' "$_AS_TEXT" | _content_hash))")
        return 0
    fi
    _autostart_scan "$3"
    shown="$_AS_FIRST"
    if [[ ${#_AS_BAD[@]} -gt 0 ]]; then
        shown="${_AS_BAD[0]}"
        [[ ${#_AS_BAD[@]} -eq 1 ]] || more=" (and $(( ${#_AS_BAD[@]} - 1 )) more)"
    fi
    [[ ${#shown} -le 300 ]] || shown="${shown:0:300}…"
    [[ -n "$_AS_TEXT" || ! -s "$4" ]] || entry+=" (could not be read)"
    all+=("${entry}${_AS_FIRST:+ → ${_AS_FIRST:0:300}}")
    if [[ ${#_AS_BAD[@]} -gt 0 ]]; then
        bad+=("${entry} → ${shown}${more}")
        badk+=("$2 ($(printf '%s' "$_AS_TEXT" | _content_hash))")
    fi
    return 0
}

check_deep_autostart() {
    local u h f mode line n _AS_TEXT="" _AS_BIG=0 _AS_FIRST="" _AS_SLOW=0
    local -a all=() bad=() badk=() _AS_BAD=()
    for u in "${REGULAR_USERS[@]}"; do
        h=$(_home_of "$u"); _AS_SLOW=0
        # Files in a home folder are read as that account, once (see
        # _user_cat), and only regular files: a pipe or a device put there
        # would never end.
        for f in "$h"/.config/autostart/*.desktop; do
            [[ -f "$f" ]] || continue
            _as_load < <(_user_cat "$u" "$f")
            [[ $_AS_BIG -eq 0 && "$(_ini_parse "Desktop Entry" Hidden <<< "$_AS_TEXT")" =~ ^[Tt][Rr][Uu][Ee]$ ]] && continue
            _autostart_add "${u}: autostart ${f##*/}" "${u}: ${f}" desktop "$f"
        done
        for f in "$h"/.config/plasma-workspace/env/* "$h"/.config/plasma-workspace/shutdown/*; do
            [[ -f "$f" ]] || continue
            _as_load < <(_user_cat "$u" "$f")
            _autostart_add "${u}: Plasma login/logout script ${f#"$h"/}" "${u}: ${f}" login "$f"
        done
        for f in "$h"/.config/systemd/user/*.wants/*; do
            [[ -e "$f" || -L "$f" ]] || continue
            if [[ -e "$f" && ! -f "$f" ]]; then
                all+=("${u}: user service ${f##*/} (not a regular file, not read)")
                continue
            fi
            _as_load < <(_user_cat "$u" "$f")
            _autostart_add "${u}: user service ${f##*/}" "${u}: ${f}" unit "$f"
        done
        f="/var/spool/cron/${u}"
        if [[ -f "$f" && -s "$f" ]]; then
            _as_load < "$f"
            n=$(grep -cvE '^[[:space:]]*(#|$)' <<< "$_AS_TEXT" || true)
            all+=("${u}: crontab (${n} job(s))")
            if [[ $_AS_BIG -eq 1 ]]; then
                bad+=("${u}: crontab → far too large (1 MB or more), so it was not checked")
                badk+=("${u}: crontab ($(printf '%s' "$_AS_TEXT" | _content_hash))")
            else
                _autostart_scan usercron
                for line in "${_AS_BAD[@]}"; do
                    bad+=("${u}: cron → ${line}"); badk+=("${u}: cron → ${line}")
                done
            fi
        fi
    done
    # System-wide additions that do not come from the image.
    local d
    _AS_SLOW=0
    for d in /etc/systemd/system /etc/xdg/autostart /etc/cron.d /etc/profile.d; do
        case "$d" in
            /etc/systemd/system) mode=unit ;;
            /etc/xdg/autostart)  mode=desktop ;;
            /etc/cron.d)         mode=cron ;;
            *)                   mode=profile ;;
        esac
        for f in "$d"/*; do
            [[ -f "$f" && ! -L "$f" ]] || continue
            [[ -e "/usr${f}" ]] && continue
            # This tool's own weekly check (--install-timer).
            [[ "$f" == "/etc/systemd/system/${UNIT_NAME}".* ]] && continue
            _as_load < "$f"
            _autostart_add "system: ${f}" "system: ${f}" "$mode" "$f"
        done
    done

    if [[ ${#bad[@]} -gt 0 ]]; then
        finding high "Autostart entries run code from suspicious places" \
"$(printf -- '- %s\n' "${bad[@]}")
Malware commonly persists like this: running from /tmp or from a hidden file or
folder, or downloading a script and piping it into a shell." \
"Look at each entry; if you don't recognise it, disable it (System Settings →
Autostart, systemctl --user disable UNIT, crontab -e) and scan your files."
        # Each entry by its file and what is in it: another entry, or this
        # one changed, counts again.
        finding_keep_key "${badk[@]}"
    fi
    if [[ ${#all[@]} -gt 0 ]]; then
        finding info "${#all[@]} autostart/persistence entr(y/ies) to review" \
"Programs that start automatically, outside the system image:
$(printf -- '- %s\n' "${all[@]}")
Steam (added by Bazzite), Discord and similar are normal here; anything you
don't recognise deserves a look." \
"System Settings → Autostart (user entries), systemctl list-unit-files --state=enabled"
    fi
    return 0
}

# ====================== /etc CHANGES ======================
check_deep_etc_changes() {
    if [[ "$IS_OSTREE" -ne 1 ]] || ! _have ostree; then
        mark_na "not an OSTree system"
        return 0
    fi
    local out
    local -a lines=()
    out=$(timeout 120 ostree admin config-diff 2>/dev/null || true)
    if [[ -z "$out" ]]; then
        check_note "No changes to /etc compared with the image (or ostree could not tell)"
        return 0
    fi
    # Changes every installation has.
    mapfile -t lines < <(grep -vE '[[:space:]](passwd|group|shadow|gshadow|subuid|subgid|machine-id|hostname|localtime|adjtime|locale\.conf|vconsole\.conf|resolv\.conf|\.pwd\.lock|\.updated|ld\.so\.cache|fstab|crypttab|kernel/cmdline|NetworkManager/system-connections/.*|ssh/ssh_host_.*|pki/.*|udev/hwdb\.bin|selinux/targeted/.*|lvm/.*|sysconfig/.*|systemd/system/.*\.wants/.*|sddm\.conf\.d/zz-bazzite-autologin\.conf|nvidia/.*|dconf/db/.*)$' <<< "$out" || true)
    [[ -n "${lines[0]:-}" ]] || lines=()
    check_note "$(grep -c . <<< "$out" || true) file(s) in /etc differ from the image; ${#lines[@]} listed below (changes every installation has, such as passwords and machine IDs, are left out)"
    [[ ${#lines[@]} -gt 0 ]] || return 0

    # Sort each change into an area; every area has a risk grade (what a
    # change there can do) and becomes its own finding, high risk first.
    local line path area kind
    local -A by_area=() count=()
    for line in "${lines[@]}"; do
        path="${line#?}"; path="${path#"${path%%[![:space:]]*}"}"
        area=$(_etc_area "$path")
        # One bullet per file (bullets keep their own line in dialogs).
        case "${line:0:1}" in A) kind="added" ;; D) kind="deleted" ;; *) kind="changed" ;; esac
        by_area["$area"]+="- ${kind}: /etc/${path}"$'\n'
        count["$area"]=$(( ${count[$area]:-0} + 1 ))
    done
    local entry id grade name why list n
    for entry in "${_ETC_AREAS[@]}"; do
        IFS='|' read -r id grade name why _ <<< "$entry"
        n="${count[$id]:-0}"
        [[ $n -gt 0 ]] || continue
        mapfile -t list <<< "${by_area[$id]%$'\n'}"
        finding info "${grade^} risk: ${n} change(s) to ${name}" \
"${why}
Changed on this PC, compared with the system image:
$(printf '%s\n' "${list[@]:0:40}")$([[ $n -gt 40 ]] && printf -- '- … and %d more\n' $(( n - 40 )))

$(case "$grade" in
    high) echo "Check that you (or software you trust) made each of these. An unexpected one here is how malware and intruders keep access." ;;
    medium) echo "Usually deliberate tuning; check the ones you do not recognise." ;;
    *) echo "Rarely a security concern; listed so nothing is hidden." ;;
  esac)" \
"Show one change:
  diff /usr/etc/FILE /etc/FILE
Show an added file:
  cat /etc/FILE
Find what owns an added file:
  rpm -qf /etc/FILE
Put back the image's version:
  sudo cp -a /usr/etc/FILE /etc/FILE
Remove an added file you do not want:
  sudo rm /etc/FILE"
    done
    return 0
}

# _ETC_AREAS — "id|grade|area name|why it matters|path pattern" (an
# extended regular expression matched against the path under /etc).
_ETC_AREAS=(
    "sudo|high|sudo rules|These decide who can become administrator, and whether a password is asked.|^(sudoers|sudo\.conf)"
    "auth|high|login, password and automatic login settings|These decide how logins and passwords are checked; a change can let anyone in.|^(pam\.d/|authselect/|login\.defs$|sddm\.conf|sddm\.conf\.d/|gdm/|plasmalogin\.conf\.d/|security/(pam|access|faillock|pwquality|opasswd|namespace|time\.conf|group\.conf|sepermit|console))"
    "polkit|high|administrator prompts (polkit)|Polkit rules decide which actions need the administrator password.|^polkit-1/"
    "sshd|high|the SSH server|The SSH server settings decide who can log in over the network.|^ssh/sshd_config"
    "boot|high|boot, kernel options and kernel modules|These run or change code before and while the system starts; a modprobe rule can run any program as root.|^(default/grub|grub\.d|dracut\.conf|kernel/|modprobe\.d|modules-load\.d)(/|$|\.)"
    "services|high|services, timers, scheduled jobs and startup scripts|These start programs as root at boot, on a schedule or on an event.|^(systemd/system(/|\.control)|systemd/user/|systemd/system-generators/|containers/systemd/|cron|anacrontab|xdg/autostart/|rc\.d/|rc\.local|binfmt\.d/|dbus-1/system\.d/|NetworkManager/dispatcher\.d/)"
    "loader|high|what every program or shell loads|These add code or settings to every program or login shell.|^(ld\.so\.preload|ld\.so\.conf|profile|profile\.d/|bashrc|environment|zshrc|zprofile)(/|$|\.)"
    "packages|high|software sources and image trust|These decide where software and system images come from and whether their signatures are checked.|^(yum\.repos\.d|containers/(policy\.json|registries)|pki/rpm-gpg|ostree/remotes\.d|dnf/)"
    "udev|high|device rules|udev rules can run programs as root when a device is plugged in.|^udev/rules\.d/"
    "network|medium|network, DNS and firewall settings|These decide where this PC's traffic goes and what can reach it.|^(hosts|ssh/ssh_config|NetworkManager/|firewalld/|nftables|systemd/(resolved|networkd|network/)|dnscrypt|wireguard/|nsswitch\.conf)"
    "kernel|medium|kernel, audit and crypto settings|These tune kernel protections, logging and allowed encryption.|^(sysctl|audit(/|$)|crypto-policies/|selinux/|tmpfiles\.d/|systemd/(system\.conf|logind|journald|coredump)|security/limits)"
    "other|low|other settings|Printing, firmware updates, power profiles, displays and similar.|"
)

# _etc_area PATH — the id of the first _ETC_AREAS entry whose pattern
# matches PATH ("other" when none does).
_etc_area() {
    local entry id pat
    for entry in "${_ETC_AREAS[@]}"; do
        IFS='|' read -r id _ _ _ pat <<< "$entry"
        [[ -n "$pat" ]] || continue
        [[ "$1" =~ $pat ]] && { printf '%s' "$id"; return 0; }
    done
    printf 'other'
}

# ====================== MALWARE SCAN ======================
readonly _CLAMUI_APP="io.github.linx_systems.ClamUI"
_CLAMAV_SCAN_LIMIT=1800     # seconds for one account's folders
readonly _CLAMAV_DEFS_OLD=7          # days before the definitions count as old
# clamd for ClamUI: Fedora's instance and its settings (package clamd).
readonly _CLAMD_UNIT="clamd@scan.service"
readonly _CLAMD_CONF="/etc/clamd.d/scan.conf"
# ClamUI's privileged helper (package clamui-privileged-helper): it writes
# freshclam.conf and clamd.conf for ClamUI's Preferences, through polkit.
# It is taken only from ClamUI's GitHub release, and only when its
# signature is good: made by ClamUI's signing key, whose public half comes
# with this tool (lib/keys), with this fingerprint. The tests point the key
# and the fingerprint elsewhere after sourcing.
readonly _CLAMUI_HELPER="/usr/bin/clamui-apply-preferences"
readonly _CLAMUI_HELPER_PKG="clamui-privileged-helper"
readonly _CLAMUI_RELEASES="https://github.com/linx-systems/clamui/releases/download"
readonly _CLAMUI_API="https://api.github.com/repos/linx-systems/clamui/releases/tags"
_CLAMUI_KEY="${SCRIPT_DIR:-.}/lib/keys/clamui-signing-key.asc"
_CLAMUI_KEY_FPR="037273A518BE90BA6EA27B3CDEF2A3E473DE1E26"
# Extra signatures (Settings: off unless the user turns them on). Free
# third-party lists without a formal licence: Sanesecurity's are
# donation-ware, InterServer publishes none. Lists that need an account
# or a key (URLhaus, SecuriteInfo, MalwarePatrol) are never added: the
# deep check only says which are set up or not (_clamav_keyed_check). In
# freshclam.conf they are one block between these two lines, so that it
# can be taken out again exactly.
readonly _CLAMAV_EXTRA_BEGIN="# Added by Security Check (extra signatures): third-party lists, turned on in its Settings"
readonly _CLAMAV_EXTRA_END="# End of the extra signatures added by Security Check"
readonly -a _CLAMAV_EXTRA_URLS=(
    https://mirror.seichter.de/sanesecurity/rogue.hdb
    https://mirror.seichter.de/sanesecurity/malwarehash.hsb
    https://mirror.seichter.de/sanesecurity/blurl.ndb
    https://mirror.seichter.de/sanesecurity/phish.ndb
    https://mirror.seichter.de/sanesecurity/foxhole_generic.cdb
    https://mirror.seichter.de/sanesecurity/foxhole_filename.cdb
    https://sigs.interserver.net/interserver256.hdb
)
# Lists earlier versions added and this one no longer does: Sanesecurity's
# ignore list switches detections off, and it comes from a source nothing
# verifies. A block that still has one differs from what this version
# writes (the rewrite takes it out and deletes its file); taking the block
# out deletes its file too.
readonly -a _CLAMAV_EXTRA_RETIRED=(
    https://mirror.seichter.de/sanesecurity/sigwhitelist.ign2
)

# _clamav_db_dir — where freshclam keeps the virus definitions
# (DatabaseDirectory in /etc/freshclam.conf, else ClamAV's default). Fixes
# delete files there as root, so a directory given there counts only when
# it is a real directory (not a link) with no ".." in its path, owned by
# root or clamupdate and not writable by group or others, below folders
# that root alone owns and can change (a shared folder like /tmp, sticky
# or not, does not count); otherwise ClamAV's default is used. The fix
# scripts check it again right before they delete anything (_clam_db_ok).
_clamav_db_dir() {
    local d
    d=$(sed -n 's/^[[:space:]]*DatabaseDirectory[[:space:]]\{1,\}\([^[:space:]]*\).*/\1/p' "$(_r /etc/freshclam.conf)" 2>/dev/null | tail -n 1)
    [[ "$d" == \"*\" ]] && d="${d:1:${#d}-2}"
    d="${d%/}"
    if [[ "$d" == /?* && "$d" != *$'\n'* && "${d}/" != *"/../"* ]] && _clamav_db_dir_safe "$d"; then
        printf '%s' "$d"
    else
        printf '/var/lib/clamav'
    fi
}

# _clamav_db_dir_safe DIR — DIR (below AUDIT_ROOT) is a folder files may be
# deleted from as root, as _clamav_db_dir says.
_clamav_db_dir_safe() {
    local d="$1" p s
    [[ -d "$(_r "$d")" && ! -L "$(_r "$d")" ]] || return 1
    s=$(stat -c '%U %a' -- "$(_r "$d")" 2>/dev/null) || return 1
    [[ "${s%% *}" == root || "${s%% *}" == clamupdate ]] || return 1
    (( (8#${s##* } & 8#022) == 0 )) || return 1
    p="$d"
    while [[ "$p" != / ]]; do
        p="${p%/*}"; [[ -n "$p" ]] || p=/
        [[ -d "$(_r "$p")" && ! -L "$(_r "$p")" ]] || return 1
        s=$(stat -c '%u %a' -- "$(_r "$p")" 2>/dev/null) || return 1
        [[ "${s%% *}" == 0 ]] && (( (8#${s##* } & 8#022) == 0 )) || return 1
    done
    return 0
}

# _clamav_defs_age DIR — days since the daily definitions in DIR were last
# written. Status 1 with "none" (no definitions at all) or "partial" (the
# main or the daily set is missing: ClamAV needs both) instead.
_clamav_defs_age() {
    local dir f t newest=0 main=0 any=0
    dir=$(_r "$1")
    for f in "$dir/main.cvd" "$dir/main.cld"; do
        [[ -f "$f" && ! -L "$f" && -s "$f" ]] && { main=1; any=1; }
    done
    for f in "$dir/daily.cvd" "$dir/daily.cld"; do
        [[ -f "$f" && ! -L "$f" && -s "$f" ]] || continue
        any=1
        t=$(stat -c %Y -- "$f" 2>/dev/null) || continue
        (( t > newest )) && newest=$t
    done
    if (( main == 0 || newest == 0 )); then
        (( any )) && printf 'partial' || printf 'none'
        return 1
    fi
    t=$(( ( $(date +%s) - newest ) / 86400 ))
    (( t < 0 )) && t=0
    printf '%s' "$t"
}

# _clamav_official_dbs — the definitions freshclam takes from ClamAV's own
# mirrors: main, daily and bytecode, and safebrowsing or valhalla when an
# ExtraDatabase line asks for them; not those freshclam.conf leaves out
# (ExcludeDatabase, "Bytecode no"). The definitions fix updates only these
# (--update-db): freshclam refuses the whole update for a name it does not
# know there, and "custom" would fetch the extra sources again.
_clamav_official_dbs() {
    local x conf
    local -A out=()
    conf=$(_r /etc/freshclam.conf)
    for x in main daily bytecode; do out["$x"]=1; done
    while IFS= read -r x; do
        x="${x,,}"
        [[ "$x" == safebrowsing || "$x" == valhalla ]] && out["$x"]=1
    done < <(sed -n 's/^[[:space:]]*ExtraDatabase[[:space:]]\{1,\}\([^[:space:]]\{1,\}\)[[:space:]]*$/\1/p' "$conf" 2>/dev/null)
    while IFS= read -r x; do
        unset 'out[${x,,}]'
    done < <(sed -n 's/^[[:space:]]*ExcludeDatabase[[:space:]]\{1,\}\([A-Za-z0-9._-]\{1,\}\)[[:space:]]*$/\1/p' "$conf" 2>/dev/null)
    grep -qiE '^[[:space:]]*Bytecode[[:space:]]+(no|false|off)[[:space:]]*$' "$conf" 2>/dev/null && unset 'out[bytecode]'
    for x in main daily bytecode safebrowsing valhalla; do
        [[ -n "${out[$x]:-}" ]] && printf '%s\n' "$x"
    done
    return 0
}

# _freshclam_cmd — the freshclam command of the definitions fix.
_freshclam_cmd() {
    local d c="freshclam"
    while IFS= read -r d; do c+=" --update-db=${d}"; done < <(_clamav_official_dbs)
    printf '%s' "$c"
}

# _clamav_custom_urls — the extra signature sources freshclam.conf lists
# (DatabaseCustomURL), one per line, in the file's order (one pair of
# surrounding quotes removed, as freshclam does).
_clamav_custom_urls() {
    local u
    while IFS= read -r u; do
        [[ "$u" == \"*\" && ${#u} -gt 2 ]] && u="${u:1:${#u}-2}"
        printf '%s\n' "$u"
    done < <(sed -n 's/^[[:space:]]*DatabaseCustomURL[[:space:]]\{1,\}\([^[:space:]]\{1,\}\)[[:space:]]*$/\1/p' "$(_r /etc/freshclam.conf)" 2>/dev/null)
    return 0
}

# _clamav_custom_file URL — the name freshclam saves URL's database under:
# all after the last "/", a query or fragment included.
_clamav_custom_file() {
    printf '%s' "${1##*/}"
}

# _clamav_url_label URL — URL as the report shows it: the host and the
# file name only. A user name and password before the host, and the path
# between host and file (which can hold an access key), are left out.
_clamav_url_label() {
    local u="${1%%[?#]*}" rest host
    rest="${u#*://}"
    host="${rest%%/*}"
    host="${host##*@}"
    if [[ "$rest" == */*/* ]]; then
        printf '%s/…/%s' "$host" "${u##*/}"
    elif [[ "$rest" == */* ]]; then
        printf '%s/%s' "$host" "${u##*/}"
    else
        printf '%s' "$host"
    fi
}

# _clamav_fc_log — the recent messages of clamav-freshclam.service.
_clamav_fc_log() {
    journalctl -u clamav-freshclam.service --since "-3 days" -n 3000 --no-pager -q -o cat 2>/dev/null || true
}

# _clamav_custom_failed URL... — "URL<TAB>reason<TAB>gone" for each URL
# whose last download in freshclam's log failed (a later success clears
# it). gone is 1 when the source is not coming back: the server says the
# file is gone (404, 410), or it failed in two updates or more and never
# worked in the log (a refusal, 403, or something that is not a database);
# else a failure may be passing (a busy server). A rate limit (429) is
# always passing. A log line is about URL only when it ends with it,
# since one source's address can be the start of another's; a time stamp
# at the start of a line (LogTime: "Sat Nov 21 00:52:05 2026 -> x.ndb
# updated"; after the level in "WARNING: <time> -> ...") is skipped. The updates are told apart by
# freshclam's "update process started" line.
_clamav_custom_failed() {
    _clamav_fc_log | python3 -I -c '
import re, sys
urls = sys.argv[1:]
files = {u: u.rsplit("/", 1)[-1] for u in urls}
state, runs, worked, run, last = {}, {}, set(), 0, None
stamp = re.compile(r"^[A-Z][a-z]{2} [A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d \d{4} -> ")
for line in sys.stdin:
    line = stamp.sub("", line.strip(), count=1)
    if "update process started" in line:
        run += 1
        continue
    # A refusal or a rate limit is told on the line after the failed download.
    m = re.search(r"received error code (\d+)", line)
    if m and last:
        state[last] = "HTTP " + m.group(1)
        last = None
        continue
    last = None
    for u in urls:
        if line.endswith(" " + u):
            m = re.search(r"Unexpected response \((\d+)\)", line)
            if m:
                state[u] = "HTTP " + m.group(1)
            elif "file not found: " in line:
                state[u] = "HTTP 404"
            elif "Update failed for custom database URL" in line or "Can\x27t download" in line:
                if not state.get(u, "ok").startswith("HTTP"):
                    state[u] = "download failed"
                if "Can\x27t download" in line:
                    last = u
            elif "Unexpected error when attempting to update from custom database URL" in line:
                state[u] = "not a database"
            else:
                continue
            runs.setdefault(u, set()).add(run)
        elif files[u] and "custom database" in line and re.match(re.escape(files[u]) + r" (database )?(is up-to-date|updated)", line):
            state[u] = "ok"
            runs[u] = set()
            worked.add(u)
for u in urls:
    r = state.get(u, "ok")
    if r != "ok":
        gone = r in ("HTTP 404", "HTTP 410") or (r != "HTTP 429" and u not in worked and len(runs.get(u, ())) >= 2)
        print(u + "\t" + r + "\t" + ("1" if gone else "0"))' "$@" 2>/dev/null || true
}

# _clamav_custom_check DIR URL... — the extra sources. One that is not
# coming back is a finding whose fix turns it off; one that failed only
# lately is a note. Either way freshclam stopped there (unless it was only
# rate-limited, 429, after which it goes on), so the sources listed after
# the first such failure are no longer updated: both name them. A source
# that is only missing is a note too.
_clamav_custom_check() {
    local dir="$1" u r g n=0 labels="" after="" manual="" missing="" passing="" first="" firstgone=""
    shift
    local -a urls=("$@") gone=()
    local -A why=()
    while IFS=$'\t' read -r u r g; do
        [[ -n "$u" ]] || continue
        why["$u"]="$r"
        # Its file is there: it worked before, unless the server said it is gone.
        [[ "$g" == 1 && "$r" != "HTTP 404" && "$r" != "HTTP 410" && -f "$(_r "$dir")/$(_clamav_custom_file "$u")" ]] && g=0
        if [[ "$g" == 1 ]]; then gone+=("$u"); else passing+="${passing:+, }$(_clamav_url_label "$u") (${r})"; fi
        why["$u:g"]="$g"
    done < <(_clamav_custom_failed "${urls[@]}")
    for u in "${urls[@]}"; do
        # freshclam goes on after a rate limit (429), and stops at any other failure.
        if [[ -n "${why[$u]:-}" && "${why[$u]}" != "HTTP 429" ]]; then
            [[ -z "$first" ]] && firstgone="${why[$u:g]}"
            first=1
        elif [[ -n "${why[$u]:-}" ]]; then
            :
        elif [[ -n "$first" ]]; then
            after+="${after:+, }$(_clamav_url_label "$u")"
        elif [[ ! -f "$(_r "$dir")/$(_clamav_custom_file "$u")" ]]; then
            missing+="${missing:+, }$(_clamav_url_label "$u")"
        fi
    done
    [[ -n "$missing" ]] && check_note "Extra signature sources in freshclam.conf not in ${dir} yet: ${missing} (see: journalctl -u clamav-freshclam.service)"
    if [[ -n "$passing" ]]; then
        check_note "The last update could not download ${passing}; it may work next time.$([[ ${#gone[@]} -eq 0 && -n $after ]] && echo " freshclam stopped there, so these were not updated: ${after}." || true)"
    fi
    (( ${#gone[@]} > 0 )) || return 0
    manual="sudoedit /etc/freshclam.conf"$'\n'"# In it, put a # in front of:"
    for u in "${gone[@]}"; do
        n=$(( n + 1 ))
        labels+="${labels:+$'\n'}$(_clamav_url_label "$u") (${why[$u]})"
        manual+=$'\n'"#   DatabaseCustomURL $(_clamav_url_label "$u")"
    done
    manual+=$'\n'"sudo systemctl try-restart clamav-freshclam.service"
    finding low "freshclam cannot download ${n} extra signature source(s)" \
"freshclam.conf lists extra virus signature sources (DatabaseCustomURL). These
can no longer be downloaded:
${labels}$([[ -n $after ]] && printf '\nfreshclam stops at a source that fails, so these, listed after it, are no longer updated:\n%s' "$after" || true)
Each update of the definitions ends in an error while they stay listed." \
        "$manual" fix_clamav_custom_off "${gone[@]}"
    local -a gkeys=()
    for u in "${gone[@]}"; do gkeys+=("$(_clamav_url_label "$u")"); done
    finding_keep_key "${gkeys[@]}"
    finding_change "${n} extra source(s) fail to download" "turned off in /etc/freshclam.conf$([[ -n $after && $firstgone == 1 && -z $passing ]] && echo "; the others are updated again" || true)"
    return 0
}

# fix_clamav_custom_off URL... — put a # in front of these extra sources
# in /etc/freshclam.conf (the file keeps its owner, mode and label), then
# let the running update service read it again. It fails, changing
# nothing, when none of the lines is there any more.
fix_clamav_custom_off() {
    local f=/etc/freshclam.conf u qurls="" script
    for u in "$@"; do qurls+=" $(_q "$u")"; done
    script="$(_backup_cmd "$f")
urls=\$(printf '%s\n'${qurls})
_root_file_ok $f || exit 1
tmp=\$(mktemp $f.XXXXXX)
URLS=\"\$urls\" awk 'BEGIN { n = split(ENVIRON[\"URLS\"], u, \"\\n\"); for (i = 1; i <= n; i++) off[u[i]] = 1; done = 0 }
{ s = \$0; sub(/^[ \\t]+/, \"\", s)
  if (s ~ /^DatabaseCustomURL[ \\t]/) { v = s; sub(/^DatabaseCustomURL[ \\t]+/, \"\", v); sub(/[ \\t\\r]+\$/, \"\", v)
    if (v ~ /^\".*\"\$/ && length(v) > 2) v = substr(v, 2, length(v) - 2)
    if (v in off) { print \"# Turned off by Security Check (it could not be downloaded): \" \$0; done++; next } }
  print }
END { if (!done) exit 3 }' $f > \"\$tmp\" || { rc=\$?; rm -f -- \"\$tmp\"; exit \"\$rc\"; }
_root_replace \"\$tmp\" $f || exit 1
systemctl try-restart clamav-freshclam.service || echo \"clamav-freshclam.service did not restart; it reads the file when it next starts.\""
    apply_change "$(_with_root_file_fn "$script")" "$(_restore_cmd "$f")
systemctl try-restart clamav-freshclam.service || echo \"clamav-freshclam.service did not restart; it reads the file when it next starts.\"" \
        "Only these lines change; the other extra sources stay as they are. The commands show the full addresses, as they are in the file."
}

# _clamav_not_set_up CLAMUI HOST MISSING... — part of ClamAV is not
# installed: the scanner (clamscan, package clamav), freshclam, which
# keeps its virus definitions up to date, or (with ClamUI) the daemon
# clamd. With ClamUI that matters most: ClamUI is only a window over the
# system's ClamAV. On Bazzite the fix layers the packages in one go; the
# definitions and clamd's start follow after the restart.
_clamav_not_set_up() {
    local clamui="$1" host="$2" sev title detail next="it offers to download the virus definitions."
    shift 2
    local -a missing=("$@")
    if [[ "${missing[*]}" == clamd ]]; then
        # Only faster scans: nothing that lowers the score.
        sev=info
        title="ClamUI scans without the ClamAV daemon: clamd is not installed"
        detail="ClamUI scans with the ClamAV daemon (clamd, package clamd) when it runs, and
otherwise with clamscan, which loads all the virus definitions again for
every scan: slower, and it needs much memory each time."
        next="it offers to start clamd for ClamUI."
    elif [[ "$host" -eq 1 ]]; then
        sev=low
        title="ClamAV's virus definitions cannot be updated: freshclam is not installed"
        detail="clamscan is installed, but freshclam (package clamav-freshclam) is not, so the
virus definitions are never updated$([[ $clamui -eq 1 ]] && echo ", by ClamUI either" || true). The scan misses what is newer than them.$([[ " ${missing[*]} " == *" clamd "* ]] && echo " ClamUI's daemon (clamd) is not installed either." || true)"
    elif [[ "$clamui" -eq 1 ]]; then
        sev=medium
        title="ClamUI is installed, but ClamAV is not set up on the system"
        detail="ClamUI is only the window: it scans with the system's ClamAV (clamscan) and
updates the virus definitions with the system's freshclam. Not installed:
${missing[*]}. So ClamUI cannot scan anything."
    else
        sev=info
        title="The malware scan needs ClamAV, which is not installed"
        detail="The deep check scans Downloads, the Desktop and the temporary folders with
ClamAV, which is not installed, so that part was left out. ClamTk from
Flathub brings its own ClamAV; ClamUI uses the system's (this fix)."
    fi
    if [[ "$IS_OSTREE" -eq 1 ]]; then
        finding "$sev" "$title" "$detail" "sudo rpm-ostree install ${missing[*]}
systemctl reboot
# Then run the check again: ${next}" \
            fix_clamav_install "${missing[@]}"
        finding_change "not installed: ${missing[*]}" "layered on the system image: ${missing[*]} (after a restart)" "$W_DOWNLOAD" "$W_REBOOT"
    else
        finding "$sev" "$title" "$detail" "sudo dnf install ${missing[*]}$([[ "${missing[*]}" == clamd ]] && echo $'\n'"# Then run the check again: ${next}" || echo $'\n'"sudo freshclam")"
    fi
    return 0
}

# fix_clamav_install PACKAGE... — layer ClamAV's packages on the system
# image, all in one transaction (clamd too, when ClamUI is there).
fix_clamav_install() {
    local q="" p next="to download the virus definitions and to keep them up to date"
    for p in "$@"; do q+=" $(_q "$p")"; done
    [[ " $* " == *" clamd "* ]] && next+=", and to start clamd for ClamUI"
    [[ "$*" == clamd ]] && next="to start clamd for ClamUI"
    apply_change "rpm-ostree install${q}" "rpm-ostree uninstall${q}" \
"Layered packages stay through system updates and are updated with them. After the restart, run the check again: it offers ${next}." \
        "layer ClamAV on the system image"
}

# _freshclam_plan STATE — what fix_clamav_defs does with
# clamav-freshclam.service in this state (systemctl is-enabled): "on"
# (it starts with the system), "runtime" (on only until the restart; the
# fix turns it on for good), "masked", "masked-runtime", "none" (not
# installed) or "off".
_freshclam_plan() {
    case "$1" in
        enabled|static|indirect|alias|generated|transient) echo on ;;
        enabled-runtime) echo runtime ;;
        masked|masked-runtime) echo "$1" ;;
        missing|not-found|bad|"") echo none ;;
        *) echo off ;;
    esac
}

# _freshclam_after STATE — the commands that start (or turn on)
# clamav-freshclam.service after freshclam ran; nothing when it is not
# installed.
_freshclam_after() {
    local unit="clamav-freshclam.service"
    case "$(_freshclam_plan "$1")" in
        on)             printf 'systemctl start %s' "$unit" ;;
        masked)         printf 'systemctl unmask %s && systemctl enable --now %s' "$unit" "$unit" ;;
        masked-runtime) printf 'systemctl unmask --runtime %s && systemctl enable --now %s' "$unit" "$unit" ;;
        none)           ;;
        *)              printf 'systemctl enable --now %s' "$unit" ;;
    esac
}

# fix_clamav_defs SERVICE_STATE — download the virus definitions now and
# keep them up to date with clamav-freshclam.service. freshclam and the
# service take the same lock, so the service is stopped while freshclam
# runs. It is started (or turned on) afterwards even when the download
# failed: the fix then fails with freshclam's status, but the automatic
# updates are not left off. A failure to start it fails the fix too.
fix_clamav_defs() {
    local unit="clamav-freshclam.service" script="rc=0"$'\n' undo="" after
    after=$(_freshclam_after "$1")
    case "$(_freshclam_plan "$1")" in
        on)             undo="systemctl start ${unit}" ;;
        masked)         undo="systemctl disable --now ${unit}"$'\n'"systemctl mask ${unit}" ;;
        masked-runtime) undo="systemctl disable --now ${unit}"$'\n'"systemctl mask --runtime ${unit}" ;;
        runtime)        undo="systemctl disable ${unit}"$'\n'"systemctl enable --runtime ${unit}" ;;
        off)            undo="systemctl disable --now ${unit}" ;;
    esac
    [[ -n "$after" ]] && script+="systemctl stop ${unit} 2>/dev/null || true"$'\n'
    script+="$(_freshclam_cmd) || rc=\$?"
    [[ -n "$after" ]] && script+=$'\n'"{ ${after}; } || { s=\$?; [ \"\$rc\" -ne 0 ] || rc=\$s; }"
    script+=$'\n'"exit \"\$rc\""
    apply_change "$script" "$undo" \
        "$(case "$(_freshclam_plan "$1")" in
               on)   echo "Undo only starts the service again; the downloaded definitions stay." ;;
               none) ;;
               *)    echo "Undo puts the automatic updates back as they were; the downloaded definitions stay." ;;
           esac)"
}

# _clamav_defs_finding SEV TITLE DETAIL DIR NOW — a finding whose fix
# downloads the definitions (and turns on their automatic update); NOW is
# what the definitions in DIR are like at present. The manual steps are
# the fix's commands.
_clamav_defs_finding() {
    local sev="$1" title="$2" detail="$3" dir="$4" now="$5" svc after manual="" a
    svc=$(_unit_state clamav-freshclam.service)
    a=$(_freshclam_after "$svc")
    after="definitions downloaded now"
    case "$(_freshclam_plan "$svc")" in
        on|none) ;;
        *) after+=", then updated automatically (clamav-freshclam.service)" ;;
    esac
    [[ -n "$a" ]] && manual+="# The service holds the lock freshclam needs: stop it first."$'\n'"sudo systemctl stop clamav-freshclam.service"$'\n'
    manual+="sudo $(_freshclam_cmd)"
    [[ -n "$a" ]] && manual+=$'\n'"sudo ${a//&& /&& sudo }"
    finding "$sev" "$title" "$detail" "$manual" fix_clamav_defs "$svc"
    finding_change "${dir}: ${now}" "$after" "$W_DOWNLOAD"
}

# ---- clamd for ClamUI
readonly _W_CLAMD_MEMORY="uses memory|clamd keeps all the virus definitions in memory while it runs: about 1 GB, more with extra signatures."

# (_sq, quoting for commands people read, is in devgaming.sh.)

# _clamd_socket — where clamd listens, from scan.conf: "live PATH" for a
# LocalSocket line that is on (the last one, as clamd reads it), else
# "off PATH" for the first one with a # in front (Fedora's scan.conf has
# that line twice: only the first is turned on, or clamd would see the
# option twice). Nothing when there is neither, or the path is not an
# absolute one of plain characters (it goes into commands people paste;
# _clamd_sock_ok).
readonly _CLAMD_SOCK_RE='^/[0-9A-Za-z._@+/-]+$'
# _clamd_sock_ok PATH — PATH is an absolute path of plain characters, with
# no "." or ".." part and no "//" (it names the place it seems to).
_clamd_sock_ok() {
    [[ "$1" =~ $_CLAMD_SOCK_RE && "$1/" != *"/./"* && "$1/" != *"/../"* && "$1/" != *"//"* ]]
}
_clamd_socket() {
    local f p
    f=$(_r "$_CLAMD_CONF")
    p=$(sed -n 's/^[[:space:]]*LocalSocket[[:space:]]\{1,\}\([^[:space:]]\{1,\}\)[[:space:]]*$/\1/p' "$f" 2>/dev/null | tail -n 1)
    if [[ -n "$p" ]]; then
        _clamd_sock_ok "$p" && printf 'live %s' "$p"
        return 0
    fi
    p=$(sed -n 's/^#[[:space:]]*LocalSocket[[:space:]]\{1,\}\([^[:space:]]\{1,\}\)[[:space:]]*$/\1/p' "$f" 2>/dev/null | head -n 1)
    _clamd_sock_ok "$p" && printf 'off %s' "$p"
    return 0
}

# _clamd_defs_guard DB — shell lines that stop a fix, before it changes
# anything, while DB lacks the main or the daily definitions: clamd does
# not start without both. Only regular files count, never links (as in
# _clamav_defs_age).
_clamd_defs_guard() {
    local d n
    local -A defs_t=()
    d=$(_q "$1")
    for n in main.cvd main.cld daily.cvd daily.cld; do
        defs_t["$n"]="{ [ -f ${d}/${n} ] && [ ! -L ${d}/${n} ] && [ -s ${d}/${n} ]; }"
    done
    printf '%s\n' "# clamd does not start without the virus definitions (main and daily)." \
        "if ! { ${defs_t[main.cvd]} || ${defs_t[main.cld]}; } || ! { ${defs_t[daily.cvd]} || ${defs_t[daily.cld]}; }; then echo \"ClamAV's virus definitions (main and daily) are not there yet, and clamd does not start without them. Download them first (the fix for the definitions), then run the check again. Nothing was changed.\"; exit 1; fi"
}

# _clamd_notify_add / _clamd_notify_del — shell lines that add to
# freshclam.conf the line that makes freshclam tell clamd about new
# definitions (NotifyClamd, after a comment that marks it as this tool's),
# and that take exactly those two lines out again. The file keeps its
# owner, mode and label; it is replaced (never written through a link),
# and only while root alone can change the folders above it (checked when
# the lines run: _ROOT_FILE_FN, see _with_root_file_fn).
readonly _CLAMD_NOTIFY_MARK="# Added by Security Check: tell clamd when new virus definitions arrive"
_clamd_notify_add() {
    local f=/etc/freshclam.conf
    printf '%s\n' "_root_file_ok ${f} || exit 1" \
        "if ! grep -qE '^[[:space:]]*NotifyClamd[[:space:]]' ${f}; then" \
        "    tmp=\$(mktemp ${f}.XXXXXX)" \
        "    { cat -- ${f}; if [ -n \"\$(tail -c 1 ${f})\" ]; then echo; fi; printf '%s\\n' $(_sq "$_CLAMD_NOTIFY_MARK") 'NotifyClamd ${_CLAMD_CONF}'; } > \"\$tmp\" || { rm -f -- \"\$tmp\"; exit 1; }" \
        "    _root_replace \"\$tmp\" ${f} || exit 1" \
        "fi"
}
_clamd_notify_del() {
    local f=/etc/freshclam.conf
    printf '%s\n' "_root_file_ok ${f} || exit 1" \
        "tmp=\$(mktemp ${f}.XXXXXX)" \
        "awk -v m=$(_sq "$_CLAMD_NOTIFY_MARK") '\$0 == m { skip = 1; next } skip && /^NotifyClamd[ \\t]/ { skip = 0; next } { skip = 0; print }' ${f} > \"\$tmp\" || { rc=\$?; rm -f -- \"\$tmp\"; exit \"\$rc\"; }" \
        "_root_replace \"\$tmp\" ${f} || exit 1"
}

# _clamd_socket_off SOCKET — shell lines that put the # back in front of
# the first line of scan.conf that turns on SOCKET ("LocalSocket SOCKET",
# as fix_clamd_setup leaves it), and change nothing else: settings ClamUI
# or the user changed in the file afterwards stay. Nothing to do (no such
# line) is no failure. The file keeps its owner, mode and label (and is
# replaced, as in _clamd_notify_del).
_clamd_socket_off() {
    local c="$_CLAMD_CONF"
    printf '%s\n' "_root_file_ok ${c} || exit 1" \
        "tmp=\$(mktemp ${c}.XXXXXX)" \
        "awk -v p=$(_sq "$1") '!done && /^LocalSocket[ \\t]/ { s = \$0; sub(/^LocalSocket[ \\t]+/, \"\", s); sub(/[ \\t]+\$/, \"\", s); if (s == p) { print \"#\" \$0; done = 1; next } } { print }' ${c} > \"\$tmp\" || { rc=\$?; rm -f -- \"\$tmp\"; exit \"\$rc\"; }" \
        "_root_replace \"\$tmp\" ${c} || exit 1"
}

# fix_clamd_setup EDIT NOTIFY START STATE ACTIVE DB [SOCKET] — set clamd up
# for ClamUI: turn on the first "#LocalSocket SOCKET" line of scan.conf,
# the one with that path (another socket commented out before it stays
# off; EDIT 1; SOCKET is needed then), add NotifyClamd to freshclam.conf
# (NOTIFY 1), and turn on and (re)start clamd@scan (START 1; STATE is its
# systemctl is-enabled state, ACTIVE 1 when it was running). Nothing
# changes while DB lacks the definitions. Undo puts the service back as it
# was, then puts the # back in front of that one LocalSocket line only
# (the rest of scan.conf stays as it is then), and takes the NotifyClamd
# lines this fix added out again.
fix_clamd_setup() {
    local edit="$1" notify="$2" start="$3" state="$4" active="$5" db="$6" sock="${7:-}"
    local c="$_CLAMD_CONF" u="$_CLAMD_UNIT" script undo="" plan
    if [[ "$edit" -eq 1 ]] && ! _clamd_sock_ok "$sock"; then return 3; fi
    plan=$(_freshclam_plan "$state")
    script=$(_clamd_defs_guard "$db")
    if [[ "$edit" -eq 1 ]]; then
        script+=$'\n'"$(_backup_cmd "$c")
_root_file_ok ${c} || exit 1
tmp=\$(mktemp ${c}.XXXXXX)
awk -v p=$(_sq "$sock") 'NR == FNR { if (\$0 ~ /^[ \\t]*LocalSocket[ \\t]/) live = 1; next }
!live && !done && /^#[ \\t]*LocalSocket[ \\t]+[^ \\t]+[ \\t]*\$/ { s = \$0; sub(/^#[ \\t]*LocalSocket[ \\t]+/, \"\", s); sub(/[ \\t]+\$/, \"\", s); if (s == p) { sub(/^#[ \\t]*/, \"\"); done = 1 } }
{ print }
END { if (!live && !done) exit 3 }' ${c} ${c} > \"\$tmp\" || { rc=\$?; rm -f -- \"\$tmp\"; exit \"\$rc\"; }
_root_replace \"\$tmp\" ${c} || exit 1"
    fi
    [[ "$notify" -eq 1 ]] && script+=$'\n'"$(_clamd_notify_add)"
    if [[ "$start" -eq 1 ]]; then
        case "$plan" in
            masked)         script+=$'\n'"systemctl unmask ${u}"; undo="systemctl disable --now ${u}"$'\n'"systemctl mask ${u}" ;;
            masked-runtime) script+=$'\n'"systemctl unmask --runtime ${u}"; undo="systemctl disable --now ${u}"$'\n'"systemctl mask --runtime ${u}" ;;
            runtime)        undo="systemctl disable ${u}"$'\n'"systemctl enable --runtime ${u}" ;;
            on)             ;;
            *)              undo="systemctl disable ${u}" ;;
        esac
        # clamd loads the definitions before it answers: this can take a minute.
        script+=$'\n'"systemctl enable ${u}"$'\n'"systemctl restart ${u}"
        [[ "$active" -eq 1 ]] || undo+="${undo:+$'\n'}systemctl stop ${u}"
    fi
    [[ "$notify" -eq 1 ]] && script+=$'\n'"systemctl try-restart clamav-freshclam.service || echo \"clamav-freshclam.service did not restart; it reads the file when it next starts.\""
    # In the undo a refused file (a link put there since) is said and
    # fails the step, but the other file and the restarts still go ahead.
    [[ "$edit" -eq 1 ]] && undo+="${undo:+$'\n'}$(_undo_block "$(_clamd_socket_off "$sock")")"
    [[ "$notify" -eq 1 ]] && undo+="${undo:+$'\n'}$(_undo_block "$(_clamd_notify_del)")"$'\n'"systemctl try-restart clamav-freshclam.service || true"
    [[ "$start" -eq 1 && "$active" -eq 1 ]] && undo+=$'\n'"systemctl try-restart ${u} || true"
    if [[ "$edit" -eq 1 || "$notify" -eq 1 ]]; then
        script=$(_with_root_file_fn "$script"); undo=$(_with_root_file_fn "$undo")
    fi
    apply_change "$script" "$undo" \
        "$([[ $start -eq 1 ]] && echo "Starting clamd can take a minute: it loads all the virus definitions first. ClamUI uses it from its next scan (its scan backend \"auto\" picks clamd when it answers). On-access scanning (clamav-clamonacc.service) is not turned on.")"
}

# _in_group USER GROUP — USER is a member of GROUP (as id -nG lists it:
# the account database, not the groups of a session already running).
_in_group() {
    [[ " $(id -nG -- "$1" 2>/dev/null) " == *" $2 "* ]]
}

# fix_clamd_group USER GROUP IN_ETC — let USER reach clamd's socket: add
# USER to GROUP, which owns the socket's folder. On Fedora Atomic the
# group is defined in /usr/lib/group only (IN_ETC 0), and usermod changes
# /etc/group, so its line is copied there first: written beside it with
# the line added and put in its place (_root_replace, see
# _with_root_file_fn), never written through, and not when /etc/group is a
# link or a folder above it is open to other accounts. Undo takes USER out of
# GROUP only when this fix adds it: a USER who is a member already when
# the fix runs is left as it is, with no undo step.
fix_clamd_group() {
    local u="$1" g="$2" in_etc="$3" script=""
    # Only a ClamAV group, and a user name as useradd makes one (a saved
    # fix line or a changed caller cannot pass anything else).
    case "$g" in virusgroup|clamav|clamscan) ;; *) return 1 ;; esac
    _clamd_user_ok "$u" && [[ "$in_etc" =~ ^[01]$ ]] || return 1
    if _in_group "$u" "$g"; then
        apply_change "echo $(_q "${u} is in the group ${g} already: nothing to change.")" "" \
            "${u} was in the group ${g} already, so nothing was changed. If ClamUI still cannot reach clamd, log out and in again."
        return
    fi
    if [[ "$in_etc" -ne 1 ]]; then
        local gpat gq
        gpat=$(_sq "^${g}:"); gq=$(_q "$g")
        script=$(printf '%s\n' \
            "if ! grep -q ${gpat} /etc/group; then" \
            '_root_file_ok /etc/group || exit 1' \
            'tmp=$(mktemp /etc/group.XXXXXX) || exit 1' \
            "{ awk 1 /etc/group && getent group ${gq}; } > \"\$tmp\" || { rm -f -- \"\$tmp\"; exit 1; }" \
            '_root_replace "$tmp" /etc/group || exit 1' \
            'fi')$'\n'
    fi
    script+="usermod -aG $(_q "$g") $(_q "$u")"
    [[ "$in_etc" -eq 1 ]] || script=$(_with_root_file_fn "$script")
    apply_change "$script" "case \" \$(id -nG $(_q "$u") 2>/dev/null) \" in *$(_q " $g ")*) gpasswd -d $(_q "$u") $(_q "$g") || true ;; esac" \
        "${u} has to log out and in again (or restart the PC) before ClamUI can use clamd. Undo takes ${u} out of the group again (if it is still in it).$([[ $in_etc -eq 1 ]] || echo " The group's line copied to /etc/group stays (it is the system's own), and so does one usermod may add to /etc/gshadow.")"
}

# _clamd_user_ok NAME — NAME is an account name as useradd makes one (with
# --badname too: capitals, a dot as in "jane.doe"), at most 32 characters,
# so it can be passed to usermod.
_clamd_user_ok() {
    [[ "$1" =~ ^[A-Za-z_][A-Za-z0-9._-]*\$?$ && ${#1} -le 32 ]]
}

# _clamd_reach_check SOCKET — the desktop user (who runs ClamUI) can open
# clamd's socket. Fedora keeps it in a folder only clamd's group may
# enter; the fix adds the user to that group (only a ClamAV group). A user
# in that group already who still cannot open it has another cause (the
# socket's or the folder's own permissions): reported, never a usermod. An
# account name the fix does not pass to usermod (_clamd_user_ok) gets the
# manual steps only.
_clamd_reach_check() {
    local sock="$1" u="${DESKTOP_USER:-}" dir grp in_etc=0
    [[ -n "$u" ]] || return 0
    _as_user_limited 10 "$u" test -w "$sock" 2>/dev/null && return 0
    dir=$(dirname -- "$sock")
    grp=$(stat -c %G -- "$(_r "$dir")" 2>/dev/null || true)
    case "$grp" in
        virusgroup|clamav|clamscan) ;;
        *) check_note "${u} cannot open clamd's socket ${sock}, so ClamUI scans with clamscan (see: ls -ld ${dir})"; return 0 ;;
    esac
    if _in_group "$u" "$grp"; then
        finding info "ClamUI cannot reach clamd, although ${u} is in the group ${grp}" \
"clamd runs, and ${u} is in the group ${grp}, which owns the folder of its
socket ${sock}. Still ${u} cannot open the socket, so the group is not what
is missing: the socket or its folder does not let the group in (their
permissions, or a clamd.conf that sets them). ClamUI scans with clamscan
instead, which loads all the virus definitions again for every scan." \
"# See who may open the folder and the socket:
ls -ld $(_sq "$dir") $(_sq "$sock")
# The folder needs the group's x, the socket the group's w. clamd sets the
# socket's from LocalSocketGroup and LocalSocketMode in ${_CLAMD_CONF}.
# If ${u} was added to ${grp} only lately, log out and in again first."
        return 0
    fi
    grep -q "^${grp}:" "$(_r /etc/group)" 2>/dev/null && in_etc=1
    local -a gfix=()
    _clamd_user_ok "$u" && gfix=(fix_clamd_group "$u" "$grp" "$in_etc")
    finding info "ClamUI cannot reach clamd: ${u} is not in the group ${grp}" \
"clamd runs, but its socket ${sock} is in a folder (${dir}) that only the
group ${grp} may open. ClamUI runs as ${u}, so it cannot reach clamd and
scans with clamscan instead, which loads all the virus definitions again
for every scan." \
"$([[ $in_etc -eq 1 ]] || echo "# On Fedora Atomic the group is only in /usr/lib/group: copy it to /etc/group first."$'\n'"grep -q $(_sq "^${grp}:") /etc/group || getent group $(_sq "$grp") | sudo tee -a /etc/group"$'\n')sudo usermod -aG $(_sq "$grp") $(_sq "$u")
# Then log out and in again." \
        "${gfix[@]}"
    finding_change "${u} cannot open ${sock}" "${u} in the group ${grp} (from the next login)" \
        "log in again|${u} has to log out and in again (or restart the PC) before it takes effect."
}

# _clamd_check DB DEFS — ClamUI with clamd installed: is clamd@scan set up
# (its socket on in scan.conf, the service turned on for good) and
# running, can the desktop user reach it,
# and does freshclam tell it about new definitions? clamd is not needed, so this is
# never more than "info". DEFS 0: DB lacks the definitions, without which
# clamd does not start, so the finding has no fix yet (its fix would only
# fail and leave an undo step behind): it is offered in the run after the
# definitions are there. On-access scanning is only a note: it needs
# choices (which folders) and can slow the PC.
_clamd_check() {
    local db="$1" defs="${2:-1}" conf line sock svc active=0 enabled=0 edit=0 notify=0 what now after manual=""
    conf=$(_r "$_CLAMD_CONF")
    if [[ ! -f "$conf" ]]; then
        check_note "clamd is installed, but ${_CLAMD_CONF} is missing, so ${_CLAMD_UNIT} cannot run (ClamUI scans with clamscan)"
        return 0
    fi
    line=$(_clamd_socket)
    if [[ -z "$line" ]]; then
        check_note "${_CLAMD_CONF} has no LocalSocket line to turn on, so ClamUI cannot reach clamd (it scans with clamscan)"
        return 0
    fi
    if grep -qE '^[[:space:]]*Example([[:space:]]|$)' "$conf"; then
        check_note "${_CLAMD_CONF} still has its \"Example\" line, so clamd does not start; take it out to let ClamUI use clamd"
        return 0
    fi
    sock="${line#* }"
    [[ "${line%% *}" == off ]] && edit=1
    if [[ -f "$(_r /etc/freshclam.conf)" ]] && ! grep -qE '^[[:space:]]*NotifyClamd[[:space:]]' "$(_r /etc/freshclam.conf)"; then
        notify=1
    fi
    svc=$(_unit_state "$_CLAMD_UNIT")
    case "$(_freshclam_plan "$svc")" in
        none) check_note "clamd is installed, but ${_CLAMD_UNIT} is not there (${svc})"; return 0 ;;
    esac
    _unit_active "$_CLAMD_UNIT" && active=1
    # Set up means on for good too (systemctl is-enabled): one that only
    # runs now (started by hand, or on until the restart) is gone after it.
    [[ "$(_freshclam_plan "$svc")" == on ]] && enabled=1
    if [[ $edit -eq 0 && $active -eq 1 && -S "$(_r "$sock")" ]]; then
        check_note "clamd runs (${_CLAMD_UNIT}, socket ${sock}): ClamUI scans with it"
        _clamd_reach_check "$sock"
        # (Checked on Fedora: with antivirus_can_scan_system off, clamd
        # still scans what ClamUI passes it as open files; only a scan by
        # path fails, for clamd's own account, whatever the boolean.)
        check_note "ClamUI hands files to clamd already open (clamdscan --fdpass or --stream), so SELinux's antivirus_can_scan_system can stay off. A clamdscan by path cannot scan files in home folders: clamd runs as its own account (clamscan), which may not open them."
        [[ "$(_freshclam_plan "$(_unit_state clamav-clamonacc.service)")" == on ]] \
            || check_note "On-access scanning (clamav-clamonacc.service) is off. It is left to you: it needs OnAccessIncludePath lines in ${_CLAMD_CONF}, and it checks every file as it is opened, which can slow games and builds."
        if [[ $enabled -eq 0 ]]; then
            manual=""
            [[ "$svc" == masked ]] && manual+="sudo systemctl unmask ${_CLAMD_UNIT}"$'\n'
            [[ "$svc" == masked-runtime ]] && manual+="sudo systemctl unmask --runtime ${_CLAMD_UNIT}"$'\n'
            manual+="sudo systemctl enable ${_CLAMD_UNIT}"
            [[ $notify -eq 1 ]] && manual+=$'\n'"# Let freshclam tell clamd about new definitions: add this line to /etc/freshclam.conf"$'\n'"#   NotifyClamd ${_CLAMD_CONF}"$'\n'"sudoedit /etc/freshclam.conf"$'\n'"sudo systemctl try-restart clamav-freshclam.service"
            finding info "clamd runs for ClamUI, but does not start with the system" \
"clamd runs now (${_CLAMD_UNIT}, socket ${sock}), so ClamUI scans with it,
but the service is not turned on (${svc}): after the next restart it does
not start, and ClamUI scans with clamscan again, which loads all the virus
definitions for every scan.$([[ $notify -eq 1 ]] && echo "
/etc/freshclam.conf has no NotifyClamd line either, so clamd keeps the old
definitions after an update until it checks for new ones by itself." || true)" \
                "$manual" fix_clamd_setup 0 "$notify" 1 "$svc" 1 "$db"
            finding_change "${_CLAMD_UNIT}: ${svc}, running" "${_CLAMD_UNIT} on and running$([[ $notify -eq 1 ]] && echo "; freshclam tells clamd about new definitions" || true)"
        elif [[ $notify -eq 1 ]]; then
            finding info "freshclam does not tell clamd about new virus definitions" \
"clamd runs for ClamUI, but /etc/freshclam.conf has no NotifyClamd line, so
clamd goes on with the old definitions after an update until it next checks
for new ones by itself (every 10 minutes by default) or restarts." \
"sudoedit /etc/freshclam.conf
# At its end, add:
#   NotifyClamd ${_CLAMD_CONF}
sudo systemctl try-restart clamav-freshclam.service" \
                fix_clamd_setup 0 1 0 "$svc" 1 "$db"
            finding_change "no NotifyClamd in /etc/freshclam.conf" "NotifyClamd ${_CLAMD_CONF}: clamd loads new definitions at once"
        fi
        return 0
    fi
    if [[ $edit -eq 1 ]]; then
        what="not set up: its socket (LocalSocket) is turned off in ${_CLAMD_CONF}"
    elif [[ $active -eq 0 ]]; then
        what="$([[ $(_freshclam_plan "$svc") == on ]] && echo "on, but not running (see: journalctl -u ${_CLAMD_UNIT})" || echo "off (${svc})")"
    else
        what="running, but its socket ${sock} is missing (see: journalctl -u ${_CLAMD_UNIT})"
    fi
    now="${_CLAMD_UNIT}: ${svc}, $([[ $active -eq 1 ]] && echo running || echo "not running")$([[ $edit -eq 1 ]] && echo "; LocalSocket off" || true)"
    after="LocalSocket ${sock}; ${_CLAMD_UNIT} on and running$([[ $notify -eq 1 ]] && echo "; freshclam tells clamd about new definitions" || true)"
    [[ $edit -eq 1 ]] && manual+="# Take the # away from the FIRST \"#LocalSocket ${sock}\" line only (it is there twice):"$'\n'"sudoedit ${_CLAMD_CONF}"$'\n'
    [[ $notify -eq 1 ]] && manual+="# Let freshclam tell clamd about new definitions: add this line to /etc/freshclam.conf"$'\n'"#   NotifyClamd ${_CLAMD_CONF}"$'\n'"sudoedit /etc/freshclam.conf"$'\n'
    [[ "$svc" == masked ]] && manual+="sudo systemctl unmask ${_CLAMD_UNIT}"$'\n'
    [[ "$svc" == masked-runtime ]] && manual+="sudo systemctl unmask --runtime ${_CLAMD_UNIT}"$'\n'
    manual+="sudo systemctl enable ${_CLAMD_UNIT}"$'\n'"sudo systemctl restart ${_CLAMD_UNIT}"
    local detail="ClamUI scans with the ClamAV daemon (clamd) when it answers, and otherwise
with clamscan, which loads all the virus definitions again for every scan:
slower, and it needs much memory each time. clamd is installed, but
${_CLAMD_UNIT} is ${what}."
    if [[ "$defs" -eq 0 ]]; then
        finding info "ClamUI cannot use clamd: ${_CLAMD_UNIT} is not running" \
"${detail}
clamd does not start without the virus definitions: once they are
downloaded, run the check again and it offers to set clamd up." \
            "# First download the virus definitions (see the finding about them), then:"$'\n'"$manual"
    else
        finding info "ClamUI cannot use clamd: ${_CLAMD_UNIT} is not running" "$detail" \
            "$manual" fix_clamd_setup "$edit" "$notify" 1 "$svc" "$active" "$db" "$sock"
    fi
    finding_change "$now" "$after" "$_W_CLAMD_MEMORY"
    return 0
}

# ---- ClamUI's privileged helper

# _clamui_version — the installed ClamUI's version ("0.6.2"), from the
# system's Flatpak installation only: a root fix that installs a helper
# does not take the version from what an account installed for itself.
# Nothing when it cannot be read or is not a plain version number.
_clamui_version() {
    local v
    v=$(flatpak --system info "$_CLAMUI_APP" 2>/dev/null < /dev/null \
         | sed -n 's/^[[:space:]]*Version:[[:space:]]*\([^[:space:]]\{1,\}\)[[:space:]]*$/\1/p' | head -n 1)
    [[ "$v" =~ ^[0-9]+(\.[0-9]+){1,3}$ ]] && printf '%s' "$v"
    return 0
}

# _clamui_arch — the machine as ClamUI's release names it (x86_64,
# aarch64); nothing for one it has no helper for.
_clamui_arch() {
    local m
    m=$(uname -m 2>/dev/null || true)
    case "$m" in x86_64|aarch64) printf '%s' "$m" ;; esac
    return 0
}

# _clamui_helper_rpm — "VERSION NEVRA" of the installed helper package
# (nothing when rpm does not know it).
_clamui_helper_rpm() {
    local n
    n=$(rpm -q --qf '%{VERSION} %{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' "$_CLAMUI_HELPER_PKG" 2>/dev/null | head -n 1 || true)
    [[ "$n" =~ ^[0-9][0-9A-Za-z.+~_]*\ ${_CLAMUI_HELPER_PKG}-[0-9A-Za-z.+~_-]+$ ]] && printf '%s' "$n"
    return 0
}

# _layered_local PACKAGE booted|pending — the NEVRA of PACKAGE layered from
# a local RPM file (requested-local-packages): in the running image, or in
# an image ahead of it that waits for the restart.
_layered_local() {
    [[ -n "${RPMOSTREE_JSON:-}" ]] || return 0
    python3 -I -c '
import json, re, sys
name, which = sys.argv[1], sys.argv[2]
try:
    d = json.loads(sys.stdin.read())
except ValueError:
    sys.exit(0)
if not isinstance(d, dict):
    sys.exit(0)
deps = d.get("deployments")
deps = [x for x in (deps if isinstance(deps, list) else []) if isinstance(x, dict)]
booted = next((i for i, x in enumerate(deps) if x.get("booted")), 0)
if which == "booted":
    pick = [x for x in deps if x.get("booted")]
else:
    pick = [x for i, x in enumerate(deps) if x.get("staged") or i < booted]
pat = re.compile(re.escape(name) + r"-[0-9][^-\s]*-[^-\s]+\.[A-Za-z0-9_]+")
for x in pick:
    req = x.get("requested-local-packages")
    for p in (req if isinstance(req, list) else []):
        if isinstance(p, str) and pat.fullmatch(p):
            print(p)
            sys.exit(0)' "$1" "$2" <<< "$RPMOSTREE_JSON" 2>/dev/null || true
}

# _clamui_helper_manual VERSION ARCH [OLD] — the manual steps, as strict as
# the fix: HTTPS only; the one helper file of the release for ARCH (none,
# or more than one, stops); the key is the one that comes with Security
# Check (_CLAMUI_KEY, downloaded only when that file is missing), and it
# is ClamUI's (the pinned fingerprint, and no other key); a good signature by it (gpg's "[GNUPG:]" status
# lines); its line in the release's SHA256SUMS; the package's name and
# version; then install - each step only when the one before it was good
# (they run in a subshell that stops at the first that is not).
_clamui_helper_manual() {
    local v="$1" a="$2" old="${3:-}" base inst fpr="$_CLAMUI_KEY_FPR" pkg="$_CLAMUI_HELPER_PKG"
    base="${_CLAMUI_RELEASES}/v${v}"
    if [[ "$IS_OSTREE" -eq 1 ]]; then
        inst="sudo rpm-ostree install${old:+ --uninstall=$(_q "$old")} \"./\$rpm\" && systemctl reboot"
    else
        inst="sudo dnf install \"./\$rpm\""
    fi
    printf '%s\n' "# From ClamUI's release on GitHub, checked against ClamUI's signing key;" \
        "# each step runs only when the one before it was good." \
        "cd \"\$(mktemp -d)\" && (" \
        "stop() { echo \"\$*: stop here.\"; exit 1; }" \
        "get() { curl -fsSL --proto '=https' --proto-redir '=https' \"\$@\"; }" \
        "# The one helper file for ${a} in the release's list of files:" \
        "rpm=\$(get ${_CLAMUI_API}/v${v} | grep -oE '\"name\": *\"${pkg}-${v//./\\.}-[0-9]+\\.${a}\\.rpm\"' | sed 's/.*\"\\(.*\\)\"\$/\\1/' | sort -u)" \
        "[ \"\$(printf '%s\\n' \"\$rpm\" | grep -c .)\" = 1 ] || stop \"ClamUI's release ${v} has no single helper file for ${a}\"" \
        "get -o \"\$rpm\" \"${base}/\$rpm\" && get -o \"\$rpm.asc\" \"${base}/\$rpm.asc\" && get -o SHA256SUMS ${base}/SHA256SUMS || stop \"A download failed\"" \
        "# ClamUI's key as it comes with Security Check; downloaded from ClamUI only when that file is not there:" \
        "if [ -r $(_q "$_CLAMUI_KEY") ]; then cp -- $(_q "$_CLAMUI_KEY") key.asc; else get -o key.asc https://raw.githubusercontent.com/linx-systems/clamui/master/signing-key.asc; fi || stop \"ClamUI's key could not be copied or downloaded\"" \
        "mkdir -m 700 gnupg && gpg --batch --homedir gnupg --import key.asc 2> /dev/null || stop \"key.asc could not be read\"" \
        "# Only ClamUI's key, ${fpr}, and nothing else:" \
        "[ \"\$(gpg --batch --homedir gnupg --with-colons --fingerprint | awk -F: '\$1 == \"pub\" { p = 1; next } p && \$1 == \"fpr\" { printf \"%s \", \$10; p = 0 }')\" = '${fpr} ' ] || stop \"key.asc is not ClamUI's signing key (${fpr})\"" \
        "# A good signature by that key (gpg's VALIDSIG line names it), none bad or expired:" \
        "gpg --batch --homedir gnupg --status-fd 1 --verify \"\$rpm.asc\" \"\$rpm\" 2> /dev/null | awk -v f='${fpr}' '\$1 == \"[GNUPG:]\" && \$2 == \"VALIDSIG\" && \$NF == f { ok = 1 } \$1 == \"[GNUPG:]\" && \$2 ~ /^(BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG)\$/ { bad = 1 } END { exit !(ok && !bad) }' || stop \"The signature of \$rpm is not good\"" \
        "# Its one line in the release's SHA256SUMS, and the package itself:" \
        "want=\$(awk -v f=\"\$rpm\" '\$2 == f || \$2 == \"*\" f { print \$1 }' SHA256SUMS)" \
        "[ \"\$(printf '%s\\n' \"\$want\" | grep -c .)\" = 1 ] && [ \"\$(sha256sum -- \"\$rpm\" | cut -d' ' -f1)\" = \"\$want\" ] || stop \"\$rpm does not match its checksum in SHA256SUMS\"" \
        "[ \"\$(rpm -qp --nosignature --qf '%{NAME} %{VERSION}' \"\$rpm\" 2> /dev/null)\" = '${pkg} ${v}' ] || stop \"\$rpm is not ClamUI's helper ${v}\"" \
        "$inst" \
        ")"
}

# The fix's script (see fix_clamui_helper); @NAME@ are filled in, quoted.
# The helper's file is found in the release's list of files (GitHub's API)
# by its exact form: the package, VERSION, a release number, the machine.
read -r -d '' _CLAMUI_HELPER_SCRIPT << 'EOS' || true
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
get() { curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 600 --max-filesize 200000000 "$@"; }
# gpg with a throwaway home: only ClamUI's key, which comes with Security Check.
# The key is checked first: the pinned one, neither expired nor revoked.
mkdir -m 700 "$d/gnupg"
g() { gpg --batch --no-options --homedir "$d/gnupg" "$@"; }
fpr=$(g --show-keys --with-colons @KEY@ 2>/dev/null | awk -F: '$1 == "pub" { p = 1; next } p && $1 == "fpr" { print $10; p = 0 }' || true)
if [ "$fpr" != @FPR@ ]; then echo "The ClamUI signing key that comes with Security Check is not the expected one ("@FPR@"). Nothing was installed."; exit 1; fi
g --quiet --import @KEY@ 2>/dev/null
kst=$(g --with-colons --list-keys @FPR@ 2>/dev/null | awk -F: -v now="$(date +%s)" '$1 == "pub" { if ($2 == "r") print "revoked"; else if ($2 == "e" || ($7 ~ /^[0-9]+$/ && $7 + 0 <= now + 0)) print "expired"; exit }' || true)
if [ -n "$kst" ]; then echo "ClamUI's signing key that comes with Security Check ("@FPR@") has $kst, so a signature by it is not good any more. Nothing was installed. A newer Security Check may come with ClamUI's new key."; exit 1; fi
get -H 'Accept: application/vnd.github+json' -o "$d/release.json" @API@ \
    || { echo "Could not read the list of files of ClamUI's release "@VER@" from GitHub. Nothing was installed."; exit 1; }
rpm=$(python3 -I -c '
import json, re, sys
pat = re.compile(re.escape(sys.argv[2] + "-" + sys.argv[3] + "-") + r"[0-9]+\." + re.escape(sys.argv[4]) + r"\.rpm")
try:
    assets = json.load(open(sys.argv[1])).get("assets") or []
except (ValueError, AttributeError):
    sys.exit(1)
names = [a.get("name") for a in assets if isinstance(a, dict)]
found = [n for n in names if isinstance(n, str) and pat.fullmatch(n)]
if len(found) != 1:
    sys.exit(1)
print(found[0])' "$d/release.json" @PKG@ @VER@ @ARCH@) \
    || { echo "ClamUI's release "@VER@" has no single helper file for "@ARCH@". Nothing was installed."; exit 1; }
for f in "$rpm" "$rpm.asc" SHA256SUMS; do
    get -o "$d/$f" @BASE@/"$f" || { echo "Could not download $f of ClamUI "@VER@" from GitHub. Nothing was installed."; exit 1; }
done
g --status-fd 1 --verify "$d/$rpm.asc" "$d/$rpm" > "$d/status" 2>/dev/null || true
# An expired signing (sub)key: said as such.
if awk '$1 == "[GNUPG:]" && ($2 == "EXPKEYSIG" || $2 == "KEYEXPIRED") { x = 1 } END { exit !x }' "$d/status"; then
    echo "The signature of $rpm is not good: ClamUI's signing key ("@FPR@") that made it has expired. Nothing was installed. A newer Security Check may come with ClamUI's new key."; exit 1
fi
# Good only with a VALIDSIG line for the pinned key (its last field: the
# primary key, also for a signing subkey) and no bad, expired or revoked
# signature or key.
if ! awk -v f=@FPR@ '$1 == "[GNUPG:]" && $2 == "VALIDSIG" && $NF == f { ok = 1 }
    $1 == "[GNUPG:]" && ($2 == "BADSIG" || $2 == "ERRSIG" || $2 == "EXPSIG" || $2 == "EXPKEYSIG" || $2 == "REVKEYSIG") { bad = 1 }
    END { exit !(ok && !bad) }' "$d/status"; then
    echo "The signature of $rpm is not good: it was not made by ClamUI's signing key ("@FPR@"), it or the key has expired or was revoked, or the file was changed. Nothing was installed."; exit 1
fi
want=$(awk -v f="$rpm" '$2 == f || $2 == "*" f { print $1 }' "$d/SHA256SUMS")
got=$(sha256sum -- "$d/$rpm" | cut -d' ' -f1)
if [ "$(printf '%s\n' "$want" | grep -c .)" != 1 ] || [ "$got" != "$want" ]; then echo "$rpm does not match its checksum in the release's SHA256SUMS. Nothing was installed."; exit 1; fi
if [ "$(rpm -qp --nosignature --qf '%{NAME} %{VERSION}' "$d/$rpm" 2>/dev/null)" != @PKG@" "@VER@ ]; then echo "$rpm is not ClamUI's helper "@VER@". Nothing was installed."; exit 1; fi
# A copy of the checked file stays in Security Check's own folder (root's
# only), with its checksum beside it: undoing a later update puts this
# version back from it, once the copy still has that checksum. Without
# that copy nothing is layered.
if install -d -m 700 @KEEP@ && install -m 600 "$d/$rpm" @KEEP@/"$rpm" \
   && [ "$(sha256sum -- @KEEP@/"$rpm" | cut -d' ' -f1)" = "$got" ] \
   && (umask 077 && printf '%s\n' "$got" > @KEEP@/"$rpm.sha256"); then :; else echo "Could not keep a copy of $rpm, so undoing a later update could not put this version back. Nothing was installed."; exit 1; fi
@INSTALL@ "$d/$rpm" || exit 1
# The copies still needed stay: this one, the one this fix's undo puts
# back (@KEPTNAME@), and any an undo step not run yet names (an earlier
# update's undo); the others go.
for f in @KEEP@/*.rpm; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    b=${f##*/}
    if [ "$b" = "$rpm" ] || [ "$b" = @KEPTNAME@ ]; then continue; fi
    # (named exactly as an undo step writes it: its whole "kept=" line)
    if grep -qsxF -- "kept=$(printf '%q' "$f")" @UNDOS@/*/[0-9][0-9]-undo.sh; then continue; fi
    rm -f -- "$f" "$f.sha256"
done
EOS

# The undo: take out the helper VERSION for ARCH layered from a file (in
# the running image or the one waiting for the restart, as _layered_local
# picks them; never the rollback image, whose packages a later update no
# longer requests); nothing when the fix layered nothing. When the fix
# replaced OLD and a copy of OLD's file was kept (KEPT), OLD is layered
# again from it in the same step, if the copy is still that package.
read -r -d '' _CLAMUI_HELPER_UNDO << 'EOS' || true
pk=$(rpm-ostree status --json 2>/dev/null | python3 -I -c '
import json, re, sys
pat = re.compile(re.escape(sys.argv[1] + "-" + sys.argv[2] + "-") + r"[0-9]+\." + re.escape(sys.argv[3]))
try:
    d = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
if not isinstance(d, dict):
    sys.exit(0)
deps = d.get("deployments")
deps = [x for x in (deps if isinstance(deps, list) else []) if isinstance(x, dict)]
booted = next((i for i, x in enumerate(deps) if x.get("booted")), 0)
found = set()
for i, x in enumerate(deps):
    if not (x.get("booted") or x.get("staged") or i < booted):
        continue
    req = x.get("requested-local-packages")
    found.update(p for p in (req if isinstance(req, list) else []) if isinstance(p, str) and pat.fullmatch(p))
print(" ".join(sorted(found)))' @PKG@ @VER@ @ARCH@ || true)
kept=@KEPT@
if [ -n "$pk" ]; then
    # The copy is checked again: still the file it was when it was kept
    # (the checksum beside it), and still that package.
    if [ -n "$kept" ] && [ -f "$kept" ] && [ ! -L "$kept" ] && [ -f "$kept.sha256" ] && [ ! -L "$kept.sha256" ] \
       && [ "$(sha256sum -- "$kept" | cut -d' ' -f1)" = "$(head -n 1 -- "$kept.sha256")" ] \
       && [ "$(rpm -qp --nosignature --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' "$kept" 2>/dev/null)" = @OLD@ ]; then
        set --
        for p in $pk; do set -- "$@" "--uninstall=$p"; done
        rpm-ostree install "$@" "$kept"
    else
        [ -z "$kept" ] || echo "The copy of the older helper ($kept) is gone, changed since it was kept, or not that package any more: it is not put back."
        set --
        for p in $pk; do set -- "$@" "$p"; done
        rpm-ostree uninstall "$@"
    fi
fi
EOS

# fix_clamui_helper VERSION ARCH [OLD] — download ClamUI's helper VERSION
# from ClamUI's GitHub release, check it, and layer it on the system image
# (in place of OLD, the NEVRA of an older one layered from a file). Its
# file is the one asset of the release named like the helper of VERSION
# for ARCH. It is layered only when the detached signature is good and
# made by the pinned key (gpg's VALIDSIG line names its fingerprint; gpg's
# exit status alone is not enough), the RPM matches its line in the
# release's SHA256SUMS and is the helper of that version. The key comes
# with this tool; gpg works in a throwaway folder, deleted with the
# downloads at the end. Any failure stops the fix before rpm-ostree runs,
# so nothing is layered - also when the copy below cannot be kept. A copy of the file it layers is kept in
# STATE_DIR/clamui-helper (with its SHA-256 beside it, NAME.rpm.sha256);
# when OLD's copy is there, the undo puts OLD back if the copy still has
# that checksum. Other copies are deleted, unless an undo step not run yet
# names one.
fix_clamui_helper() {
    local v="$1" a="$2" old="${3:-}" script undo inst="rpm-ostree install" keep="${STATE_DIR}/clamui-helper" kept="" back
    [[ "$v" =~ ^[0-9]+(\.[0-9]+){1,3}$ && "$a" =~ ^(x86_64|aarch64)$ ]] || return 3
    [[ -z "$old" || "$old" =~ ^${_CLAMUI_HELPER_PKG}-[0-9A-Za-z.+~_-]+$ ]] || return 3
    [[ -n "$old" ]] && inst+=" --uninstall=$(_q "$old")"
    [[ -n "$old" && -f "${keep}/${old}.rpm" && ! -L "${keep}/${old}.rpm" && -f "${keep}/${old}.rpm.sha256" ]] && kept="${keep}/${old}.rpm"
    script="$_CLAMUI_HELPER_SCRIPT"
    script="${script//@API@/"$(_q "${_CLAMUI_API}/v${v}")"}"
    script="${script//@BASE@/"$(_q "${_CLAMUI_RELEASES}/v${v}")"}"
    script="${script//@KEY@/"$(_q "$_CLAMUI_KEY")"}"
    script="${script//@FPR@/"$(_q "$_CLAMUI_KEY_FPR")"}"
    script="${script//@INSTALL@/"$inst"}"
    script="${script//@KEEP@/"$(_q "$keep")"}"
    script="${script//@KEPTNAME@/"$(_q "${kept##*/}")"}"
    script="${script//@UNDOS@/"$(_q "${STATE_DIR}/undo")"}"
    undo="# Only when this fix layered it."$'\n'"$_CLAMUI_HELPER_UNDO"
    undo="${undo//@KEPT@/"$(_q "$kept")"}"
    undo="${undo//@OLD@/"$(_q "$old")"}"
    local x
    for x in script undo; do
        printf -v "$x" '%s' "${!x//@PKG@/"$(_q "$_CLAMUI_HELPER_PKG")"}"
        printf -v "$x" '%s' "${!x//@VER@/"$(_q "$v")"}"
        printf -v "$x" '%s' "${!x//@ARCH@/"$(_q "$a")"}"
    done
    back=""
    if [[ -n "$kept" ]]; then back=" Undo takes the new helper out and puts ${old} back, from the copy of its file kept when it was installed."
    elif [[ -n "$old" ]]; then back=" Undo takes the new helper out; the older one is not put back (no copy of its file was kept)."
    fi
    apply_change "$script" "$undo" \
        "The helper changes only ClamAV's settings, and asks for your password each time (polkit). It is updated by running this check again after ClamUI's next version.${back}" \
        "layer ClamUI's helper on the system image"
}

# _clamui_key_problem — why ClamUI's signing key that comes with this tool
# cannot check the helper (its fingerprint is not the pinned one, or it
# has expired or was revoked); nothing when it can, or when gpg or the
# file is not there to tell (the fix checks the key again, and refuses).
_clamui_key_problem() {
    local h out
    command -v gpg > /dev/null 2>&1 && [[ -r "$_CLAMUI_KEY" ]] || return 0
    h=$(mktemp -d) || return 0
    out=$(gpg --batch --no-options --homedir "$h" --show-keys --with-colons -- "$_CLAMUI_KEY" 2>/dev/null < /dev/null || true)
    rm -rf -- "$h"
    awk -F: -v f="$_CLAMUI_KEY_FPR" -v now="$(date +%s)" '
$1 == "pub" { n++; v = $2; x = $7; p = 1; next }
p && $1 == "fpr" { fp = fp $10 " "; p = 0 }
END {
    if (n != 1 || fp != f " ") { print "the ClamUI signing key that comes with Security Check is not the expected one (" f ")"; exit }
    if (v == "r") { print "ClamUI'"'"'s signing key that comes with Security Check (" f ") was revoked"; exit }
    if (v == "e" || (x ~ /^[0-9]+$/ && x + 0 <= now + 0)) print "ClamUI'"'"'s signing key that comes with Security Check (" f ") has expired"
}' <<< "$out"
    return 0
}

# _clamui_helper_check — ClamUI (with the system's ClamAV): its helper for
# Preferences → Database, Scanner and On-Access is installed, and of
# ClamUI's version. The fix takes it from ClamUI's signed release.
_clamui_helper_check() {
    local v a hv="" nevra="" old pend title detail kp
    v=$(_clamui_version)
    a=$(_clamui_arch)
    pend=$(_layered_local "$_CLAMUI_HELPER_PKG" pending)
    if [[ -f "$(_r "$_CLAMUI_HELPER")" ]]; then
        read -r hv nevra <<< "$(_clamui_helper_rpm)"
        [[ -n "$v" && -n "$hv" && "$hv" != "$v" ]] || return 0
        check_note "ClamUI's helper is version ${hv}, ClamUI ${v}"
        # Only ever forward: never a helper older than the one installed.
        _version_newer "$v" "$hv" || return 0
        [[ -n "$pend" ]] && { check_note "Layered, waiting for the restart: ${pend}"; return 0; }
        # Only a helper layered from a file (as this fix does) is replaced.
        old=$(_layered_local "$_CLAMUI_HELPER_PKG" booted)
        [[ "$IS_OSTREE" -eq 1 && -n "$old" && -n "$a" ]] || return 0
        kp=$(_clamui_key_problem)
        [[ -z "$kp" ]] || { check_note "ClamUI's helper ${v} is not offered: ${kp}, so its signature cannot be checked (a newer Security Check may come with ClamUI's new key)"; return 0; }
        finding info "ClamUI's helper (${hv}) does not match ClamUI (${v})" \
"ClamUI's helper for changing ClamAV's settings (${_CLAMUI_HELPER}) is
version ${hv}, ClamUI is ${v}. ClamUI expects the helper of its own
version; an older one may not know all of its settings." \
            "$(_clamui_helper_manual "$v" "$a" "$old")" fix_clamui_helper "$v" "$a" "$old"
        finding_change "${_CLAMUI_HELPER_PKG} ${hv}" "${_CLAMUI_HELPER_PKG} ${v}, its signature checked (after a restart)" "$W_DOWNLOAD" "$W_REBOOT"
        return 0
    fi
    [[ -n "$pend" ]] && { check_note "Layered, waiting for the restart: ${pend}"; return 0; }
    title="ClamUI's helper for changing ClamAV settings is not installed"
    if [[ -z "$v" || -z "$a" ]]; then
        check_note "${title}; $([[ -z $v ]] && echo "ClamUI's version could not be read from the system's Flatpak installation" || echo "ClamUI has no helper for this kind of PC"), so it is not offered"
        return 0
    fi
    detail="ClamUI changes ClamAV's settings (Preferences → Database, Scanner and
On-Access) through a small helper that runs as administrator after asking
for your password: ${_CLAMUI_HELPER} (package ${_CLAMUI_HELPER_PKG}). It
is not installed, so those pages cannot save. Scanning and the updates of
the virus definitions work without it."
    kp=$(_clamui_key_problem)
    if [[ -n "$kp" ]]; then
        finding info "$title" "${detail}
It is not installed for you: ${kp}, so the helper's signature cannot be
checked. A newer Security Check may come with ClamUI's new key." "$(_clamui_helper_manual "$v" "$a")"
    elif [[ "$IS_OSTREE" -eq 1 ]]; then
        finding info "$title" "$detail" "$(_clamui_helper_manual "$v" "$a")" fix_clamui_helper "$v" "$a"
        finding_change "not installed" "${_CLAMUI_HELPER_PKG} ${v} from ClamUI's GitHub release, its signature checked, layered on the system image (after a restart)" "$W_DOWNLOAD" "$W_REBOOT"
    else
        finding info "$title" "$detail" "$(_clamui_helper_manual "$v" "$a")"
    fi
    return 0
}

# ---- extra signatures (opt-in, Settings)

# _clamav_extra_split — freshclam.conf's DatabaseCustomURL addresses, one
# per line: "in<TAB>URL" inside the block this tool added, "out<TAB>URL"
# elsewhere; and "damaged" when the block has no end line.
_clamav_extra_split() {
    awk -v b="$_CLAMAV_EXTRA_BEGIN" -v e="$_CLAMAV_EXTRA_END" '
$0 == b { inb = 1; next }
inb && $0 == e { inb = 0; next }
{ s = $0; sub(/^[ \t]+/, "", s)
  if (s ~ /^DatabaseCustomURL[ \t]/) { v = s; sub(/^DatabaseCustomURL[ \t]+/, "", v); sub(/[ \t\r]+$/, "", v)
    if (v ~ /^".*"$/ && length(v) > 2) v = substr(v, 2, length(v) - 2)
    print (inb ? "in" : "out") "\t" v } }
END { if (inb) print "damaged" }' "$(_r /etc/freshclam.conf)" 2>/dev/null || true
}

# _clamav_extra_add URL... / _clamav_extra_del — shell lines that append
# the block with these sources to freshclam.conf (failing when it is there
# already), and that take the block out again, from its first line to its
# end line and nothing else (failing when it is not there, or has no end).
# The file keeps its owner, mode and label; it is replaced (never written
# through a link), and only while root alone can change the folders above
# it (checked when the lines run, see _with_root_file_fn).
_clamav_extra_add() {
    local f=/etc/freshclam.conf u lines
    lines=$(_sq "$_CLAMAV_EXTRA_BEGIN")
    for u in "$@"; do lines+=" $(_sq "DatabaseCustomURL ${u}")"; done
    lines+=" $(_sq "$_CLAMAV_EXTRA_END")"
    printf '%s\n' "_root_file_ok ${f} || exit 1" \
        "if grep -qxF $(_sq "$_CLAMAV_EXTRA_BEGIN") ${f}; then echo \"${f} has the extra signatures already.\"; exit 3; fi" \
        "tmp=\$(mktemp ${f}.XXXXXX)" \
        "{ cat -- ${f}; if [ -n \"\$(tail -c 1 ${f})\" ]; then echo; fi; printf '%s\\n' ${lines}; } > \"\$tmp\" || { rm -f -- \"\$tmp\"; exit 1; }" \
        "_root_replace \"\$tmp\" ${f} || exit 1"
}
_clamav_extra_del() {
    local f=/etc/freshclam.conf
    printf '%s\n' "_root_file_ok ${f} || exit 1" \
        "tmp=\$(mktemp ${f}.XXXXXX)" \
        "awk -v b=$(_sq "$_CLAMAV_EXTRA_BEGIN") -v e=$(_sq "$_CLAMAV_EXTRA_END") '\$0 == b { skip = 1; found = 1; next } skip && \$0 == e { skip = 0; next } !skip { print } END { if (!found || skip) exit 3 }' ${f} > \"\$tmp\" || { rc=\$?; rm -f -- \"\$tmp\"; exit \"\$rc\"; }" \
        "_root_replace \"\$tmp\" ${f} || exit 1"
}

# _clamav_extra_block — the block as it is in freshclam.conf: its lines
# from the first line to its end line (nothing when it is not there).
_clamav_extra_block() {
    awk -v b="$_CLAMAV_EXTRA_BEGIN" -v e="$_CLAMAV_EXTRA_END" '
!done && $0 == b { inb = 1 }
inb { print }
inb && $0 == e { inb = 0; done = 1 }' "$(_r /etc/freshclam.conf)" 2>/dev/null || true
}

# _clamav_extra_lines URL... — the block as this tool writes it.
_clamav_extra_lines() {
    local u
    printf '%s\n' "$_CLAMAV_EXTRA_BEGIN"
    for u in "$@"; do printf 'DatabaseCustomURL %s\n' "$u"; done
    printf '%s\n' "$_CLAMAV_EXTRA_END"
}

# _clamav_extra_replace LINE... — shell lines that put these lines in the
# place of the block (its first line to its end line), and change nothing
# else in freshclam.conf (failing when the block is not there, or has no
# end). The file keeps its owner, mode and label (and is replaced, as in
# _clamav_extra_add).
_clamav_extra_replace() {
    local f=/etc/freshclam.conf l lines=""
    for l in "$@"; do lines+=" $(_sq "$l")"; done
    printf '%s\n' "_root_file_ok ${f} || exit 1" \
        "blk=\$(mktemp ${f}.XXXXXX)" \
        "tmp=\$(mktemp ${f}.XXXXXX)" \
        "printf '%s\\n'${lines} > \"\$blk\"" \
        "awk -v b=$(_sq "$_CLAMAV_EXTRA_BEGIN") -v e=$(_sq "$_CLAMAV_EXTRA_END") 'NR == FNR { nb = nb \$0 \"\\n\"; next } !done && \$0 == b { printf \"%s\", nb; skip = 1; found = 1; next } skip && \$0 == e { skip = 0; done = 1; next } !skip { print } END { if (!found || skip) exit 3 }' \"\$blk\" ${f} > \"\$tmp\" || { rc=\$?; rm -f -- \"\$tmp\" \"\$blk\"; exit \"\$rc\"; }" \
        "rm -f -- \"\$blk\"" \
        "_root_replace \"\$tmp\" ${f} || exit 1"
}

readonly _CLAMAV_EXTRA_RESTART="systemctl try-restart clamav-freshclam.service || echo \"clamav-freshclam.service did not restart; it reads the file when it next starts.\""
# clamd keeps the signatures it loaded until it reloads them: after the
# lists' files are deleted, a running clamd is told to load the rest again.
readonly _CLAMAV_EXTRA_RELOAD="if systemctl is-active --quiet ${_CLAMD_UNIT}; then systemctl reload-or-restart ${_CLAMD_UNIT} || echo \"clamd did not reload; it drops the removed lists when it next starts or checks for new definitions.\"; fi"

# What the extra lists are not: signed. Said wherever they are offered.
readonly _CLAMAV_EXTRA_TRUST="Unlike ClamAV's own definitions, these lists are not signature-verified: freshclam does not check where they come from, so the Sanesecurity mirror mirror.seichter.de and sigs.interserver.net are trusted as they are. No ignore list (such as Sanesecurity's sigwhitelist.ign2) is added: one from such a source could switch detections off."

# fix_clamav_extra_on URL... — add the extra sources to freshclam.conf.
# Undo takes exactly that block out again.
fix_clamav_extra_on() {
    apply_change "$(_with_root_file_fn "$(_clamav_extra_add "$@")"$'\n'"${_CLAMAV_EXTRA_RESTART}")" \
        "$(_with_root_file_fn "$(_undo_block "$(_clamav_extra_del)")"$'\n'"${_CLAMAV_EXTRA_RESTART}")" \
        "freshclam downloads them with ClamAV's own definitions, from its next update on. They are free, but not ClamAV's: Sanesecurity's lists are donation-ware without a formal licence, and InterServer publishes no licence. ${_CLAMAV_EXTRA_TRUST} They catch more phishing, scams and known malware files, and can give more false alarms. To take them out again: turn them off in Settings and run the deep check."
}

# _clamav_extra_retired URL — URL is a list an earlier version added and
# this one no longer does (_CLAMAV_EXTRA_RETIRED).
_clamav_extra_retired() {
    local u
    for u in "${_CLAMAV_EXTRA_RETIRED[@]}"; do [[ "$u" == "$1" ]] && return 0; done
    return 1
}

# _clamav_db_rms DB LINES — LINES (rm lines for files in DB, each on a line
# of its own after a line break) run only when DB passes _clam_db_ok right
# before them; otherwise they are skipped, with a message ("not deleted"),
# and _CLAMAV_DB_KEPT at the script's end says so again, as the fix's
# after-note (_fix_note, see _run_change: shown when the fix is done and
# kept in the report with the finding): the fix never reports files
# deleted that are still there. The rest of the change is made and stays
# (the fix ends with status 0): a failed fix would offer to roll it back,
# which turns the lists on again.
_clamav_db_rms() {
    printf '\nif _clam_db_ok %s; then%s\nelse _clam_kept=%s\nfi' "$(_q "$1")" "$2" "$(_q "$1")"
}
readonly _CLAMAV_DB_KEPT='if [ -n "${_clam_kept:-}" ]; then _clam_msg="The rest of the change was made, but the files of the lists in ${_clam_kept} were not deleted (another account can change that folder): delete them by hand."; echo "$_clam_msg" >&2; if [ -n "${_fix_note:-}" ]; then printf "%s\n" "$_clam_msg" > "$_fix_note"; fi; fi'


# fix_clamav_extra_rewrite DB URL... — write the block again with these
# sources, in its place, when it differs from what this tool writes
# (changed by hand, or by an older version). Nothing outside the block
# changes, except that the files (in DB) of retired lists the block had
# are deleted, and a running clamd reloads (freshclam keeps the file of a
# source it no longer lists, and ClamAV would go on loading it). Undo puts
# the block back as it was before the fix, not those files: freshclam
# downloads them again at its next update (until then the detections an
# ignore list switched off stay on), as the confirmation says.
fix_clamav_extra_rewrite() {
    local db="$1" u w rms="" reload="" f
    local -a gone=()
    shift
    local -a was=()
    mapfile -t was < <(_clamav_extra_block)
    [[ ${#was[@]} -ge 2 && "${was[0]}" == "$_CLAMAV_EXTRA_BEGIN" && "${was[-1]}" == "$_CLAMAV_EXTRA_END" ]] || return 3
    local -a now=()
    mapfile -t now < <(_clamav_extra_lines "$@")
    local -A keepu=() outu=()
    for u in "$@"; do keepu["$u"]=1; done
    while IFS=$'\t' read -r w u; do [[ "$w" == out ]] && outu["$u"]=1; done < <(_clamav_extra_split)
    while IFS=$'\t' read -r w u; do
        [[ "$w" == in ]] && _clamav_extra_retired "$u" && [[ -z "${keepu[$u]:-}" && -z "${outu[$u]:-}" ]] || continue
        f=$(_clamav_custom_file "$u")
        rms+=$'\n'"    rm -f -- $(_q "${db}/${f}")"; gone+=("$f")
    done < <(_clamav_extra_split)
    if [[ -n "$rms" ]]; then
        rms=$(_clamav_db_rms "$db" "$rms")
        reload=$'\n'"${_CLAMAV_EXTRA_RELOAD}"
        CHANGE_WARN+=("undo leaves files out|Undo lists $(_join ', ' "${gone[@]}") in freshclam.conf again but does not bring back the deleted file: the detections it switched off stay on until freshclam's next update downloads it again.")
    fi
    [[ -z "$rms" ]] || reload+=$'\n'"${_CLAMAV_DB_KEPT}"
    apply_change "$(_with_root_file_fn "$(_clamav_extra_replace "${now[@]}")${rms}"$'\n'"${_CLAMAV_EXTRA_RESTART}${reload}")" \
        "$(_with_root_file_fn "$(_undo_block "$(_clamav_extra_replace "${was[@]}")")"$'\n'"${_CLAMAV_EXTRA_RESTART}")" \
        "Only the block of extra signatures was written again; the rest of /etc/freshclam.conf is as it was.$([[ -n $rms ]] && echo " The files of lists it no longer has are deleted from ${db} (checked right before: if another account can change that folder they are not, and the fix says so when it ends); undo lists them again, and freshclam downloads them at its next update (until then their detections stay on)." || true) ${_CLAMAV_EXTRA_TRUST}"
}

# fix_clamav_extra_off DB URL... — take the block out of freshclam.conf and
# delete the files of its sources (URL: those in the block) from DB, only
# for sources of this tool's list that freshclam.conf does not also name
# elsewhere; then a running clamd reloads, so it drops them too. Undo puts
# the block back; freshclam downloads the files again.
fix_clamav_extra_off() {
    local db="$1" u w rms=""
    shift
    local -A known=() out=()
    for u in "${_CLAMAV_EXTRA_URLS[@]}" "${_CLAMAV_EXTRA_RETIRED[@]}"; do known["$u"]=1; done
    while IFS=$'\t' read -r w u; do [[ "$w" == out ]] && out["$u"]=1; done < <(_clamav_extra_split)
    for u in "$@"; do
        [[ -n "${known[$u]:-}" && -z "${out[$u]:-}" ]] || continue
        rms+=$'\n'"    rm -f -- $(_q "${db}/$(_clamav_custom_file "$u")")"
    done
    local kept_check="" rm_note=""
    if [[ -n "$rms" ]]; then
        rms=$(_clamav_db_rms "$db" "$rms")
        kept_check=$'\n'"${_CLAMAV_DB_KEPT}"
        rm_note=" The lists' files in ${db} are deleted only if root alone can change that folder (checked right before); otherwise they are not, and the fix says so when it ends."
    fi
    apply_change "$(_with_root_file_fn "$(_clamav_extra_del)${rms}"$'\n'"${_CLAMAV_EXTRA_RESTART}"$'\n'"${_CLAMAV_EXTRA_RELOAD}${kept_check}")" \
        "$(_with_root_file_fn "$(_undo_block "$(_clamav_extra_add "$@")")"$'\n'"${_CLAMAV_EXTRA_RESTART}")" \
        "ClamAV's own definitions stay.${rm_note} A running clamd (ClamUI's) reloads its definitions, so it drops the lists at once. Undo lists the extra sources again; freshclam downloads them at its next update."
}

# _clamav_extra_check DB — the Settings choice "Extra virus signatures"
# (CLAMAV_EXTRA_SIGS) against freshclam.conf: on and not set up, a fix
# adds this tool's block (only the sources not listed already); on and the
# block differs from what this version writes, a fix writes the block
# again (only it); off and set up, a fix takes it out. Sources the user
# listed outside the block are never touched.
_clamav_extra_check() {
    local db="$1" conf w u has=0 damaged=0 manual
    local -a add=() inb=()
    local -A listed=()
    conf=$(_r /etc/freshclam.conf)
    if [[ ! -f "$conf" ]]; then
        [[ "${CLAMAV_EXTRA_SIGS:-0}" -eq 1 ]] && check_note "Extra virus signatures are on in Settings, but /etc/freshclam.conf is missing, so they were not added"
        return 0
    fi
    grep -qxF -- "$_CLAMAV_EXTRA_BEGIN" "$conf" && has=1
    while IFS=$'\t' read -r w u; do
        case "$w" in
            in)      inb+=("$u") ;;
            out)     listed["$u"]=1 ;;
            damaged) damaged=1 ;;
        esac
    done < <(_clamav_extra_split)
    if [[ $damaged -eq 1 ]]; then
        check_note "The extra signatures in /etc/freshclam.conf have lost their end line (\"${_CLAMAV_EXTRA_END}\"), so they are left as they are: change them by hand"
        return 0
    fi
    if [[ "${CLAMAV_EXTRA_SIGS:-0}" -eq 1 ]]; then
        for u in "${_CLAMAV_EXTRA_URLS[@]}"; do [[ -n "${listed[$u]:-}" ]] || add+=("$u"); done
        if [[ $has -eq 1 ]]; then
            # The block as this tool writes it (its sources not listed
            # elsewhere), or changed: by hand, or by an older version.
            if [[ "$(_clamav_extra_block)" == "$(_clamav_extra_lines "${add[@]}")" ]]; then
                check_note "Extra virus signatures (third-party, turned on in Settings): ${#inb[@]} list(s) from Sanesecurity (mirror.seichter.de) and InterServer, not signature-verified"
                return 0
            fi
            local -A want=() got=()
            local lost="" extra=""
            for u in "${add[@]}"; do want["$u"]=1; done
            local retired=""
            for u in "${inb[@]}"; do
                got["$u"]=1; [[ -n "${want[$u]:-}" ]] || extra+=$'\n'"  ${u}"
                [[ -z "${want[$u]:-}" ]] && _clamav_extra_retired "$u" && retired+="${retired:+, }$(_clamav_custom_file "$u")"
            done
            for u in "${add[@]}"; do [[ -n "${got[$u]:-}" ]] || lost+=$'\n'"  ${u}"; done
            manual="sudoedit /etc/freshclam.conf"$'\n'"# Between \"${_CLAMAV_EXTRA_BEGIN}\""$'\n'"# and \"${_CLAMAV_EXTRA_END}\", keep only these lines:"
            for u in "${add[@]}"; do manual+=$'\n'"#   DatabaseCustomURL ${u}"; done
            for u in "${inb[@]}"; do
                [[ -z "${want[$u]:-}" ]] && _clamav_extra_retired "$u" && manual+=$'\n'"sudo rm -f -- $(_q "${db}/$(_clamav_custom_file "$u")")"
            done
            manual+=$'\n'"sudo systemctl try-restart clamav-freshclam.service"
            finding info "The extra virus signatures in /etc/freshclam.conf differ from Security Check's list" \
"The block of extra signatures that Security Check added to
/etc/freshclam.conf is not what this version writes there: it was changed
by hand, or written by an older version.$([[ -n $lost ]] && echo "
Missing from it:${lost}" || true)$([[ -n $extra ]] && echo "
In it, but not in Security Check's list:${extra}" || true)$([[ -z $lost && -z $extra ]] && echo "
Its sources are the same; other lines in it differ." || true)$([[ -n $retired ]] && echo "
This version no longer adds ${retired}: an ignore list switches detections
off, and nothing verifies where it comes from. The fix takes it out and
deletes its file from ${db}." || true)
The fix writes only that block again, with this version's lists; the rest
of the file stays as it is. Lines of your own belong outside the block." \
                "$manual" fix_clamav_extra_rewrite "$db" "${add[@]}"
            finding_change "freshclam.conf: the extra signatures' block changed (${#inb[@]} source(s))" \
                "freshclam.conf: the block as Security Check writes it (${#add[@]} source(s): Sanesecurity, InterServer)"
            return 0
        fi
        if [[ ${#add[@]} -eq 0 ]]; then
            check_note "Extra virus signatures are on in Settings; freshclam.conf lists them all already"
            return 0
        fi
        manual="sudoedit /etc/freshclam.conf"$'\n'"# At its end, add:"
        for u in "${add[@]}"; do manual+=$'\n'"#   DatabaseCustomURL ${u}"; done
        manual+=$'\n'"sudo systemctl try-restart clamav-freshclam.service"
        finding info "Extra virus signatures are turned on in Settings, but not set up yet" \
"You turned on extra virus signatures in Settings: free lists from third
parties, added to ClamAV's own. Sanesecurity's (phishing, scams, known
malware files) are donation-ware without a formal licence; InterServer's
(known malware files) have no published licence. freshclam downloads them,
from the Sanesecurity mirror mirror.seichter.de and from
sigs.interserver.net, and ClamUI and the deep check scan with them. They
can give more false alarms than ClamAV's own.
They are not signature-verified: unlike ClamAV's own definitions, freshclam
does not check where they come from, so those two servers are trusted as
they are. No ignore list (such as Sanesecurity's sigwhitelist.ign2) is
added: one from such a source could switch detections off." \
            "$manual" fix_clamav_extra_on "${add[@]}"
        finding_change "freshclam.conf: ClamAV's own definitions$([[ ${#listed[@]} -gt 0 ]] && echo " and ${#listed[@]} extra source(s) of yours" || true)" \
            "freshclam.conf: ${#add[@]} free third-party lists added (Sanesecurity via mirror.seichter.de, InterServer; not signature-verified)"
    elif [[ $has -eq 1 ]]; then
        finding info "Extra virus signatures are turned off in Settings, but still set up" \
"Extra virus signatures are turned off in Settings, but the third-party lists
this tool added are still in /etc/freshclam.conf, so freshclam still
downloads them and ClamAV scans with them." \
"sudoedit /etc/freshclam.conf
# Delete the lines from \"# Added by Security Check (extra signatures)...\"
# to \"${_CLAMAV_EXTRA_END}\".
sudo systemctl try-restart clamav-freshclam.service" \
            fix_clamav_extra_off "$db" "${inb[@]}"
        finding_change "freshclam.conf: ${#inb[@]} third-party list(s) added by Security Check" "taken out of freshclam.conf; their files deleted from ${db}"
    fi
    return 0
}

# ---- extra signatures that need the user's own key (never added)

# The lists the check counts, in the order the report names them. It
# knows MalwarePatrol too, only to name it when it is set up already: it
# takes no new home users (since October 2024), so it is never suggested.
readonly -a _CLAMAV_KEYED_FEEDS=(URLhaus SecuriteInfo)
readonly -a _CLAMAV_KEYED_KNOWN=(URLhaus SecuriteInfo MalwarePatrol)

# _clamav_keyed_feed URL — the keyed list URL is from (by its host), or
# nothing.
_clamav_keyed_feed() {
    local h="${1#*://}"
    h="${h%%[/?#]*}"; h="${h##*@}"; h="${h%%:*}"; h="${h,,}"; h="${h%.}"
    case "$h" in
        urlhaus.abuse.ch|urlhaus-api.abuse.ch)      printf 'URLhaus' ;;
        securiteinfo.com|*.securiteinfo.com)        printf 'SecuriteInfo' ;;
        malwarepatrol.net|*.malwarepatrol.net)      printf 'MalwarePatrol' ;;
    esac
}

# _clamav_keyed_check — the lists that need a key of the user's own
# (URLhaus, SecuriteInfo) against freshclam.conf. Both not there: with
# "Extra virus signatures" on in Settings (CLAMAV_EXTRA_SIGS), an info
# finding that tells how to add them by hand (no fix: the key is
# personal); with it off, only a note that they exist. The lists set up
# (MalwarePatrol too) are a note. A configured address is shown as its
# host only: its path or query holds the key.
_clamav_keyed_check() {
    local u n h out="" absent="" counted=0
    local -A have=()
    [[ -f "$(_r /etc/freshclam.conf)" ]] || return 0
    while IFS= read -r u; do
        n=$(_clamav_keyed_feed "$u")
        [[ -n "$n" && -z "${have[$n]:-}" ]] || continue
        h="${u#*://}"; h="${h%%[/?#]*}"; h="${h##*@}"
        have["$n"]="$h"
    done < <(_clamav_custom_urls)
    for n in "${_CLAMAV_KEYED_KNOWN[@]}"; do
        [[ -n "${have[$n]:-}" ]] && out+="${out:+, }${n} (${have[$n]})"
    done
    for n in "${_CLAMAV_KEYED_FEEDS[@]}"; do
        if [[ -n "${have[$n]:-}" ]]; then counted=$(( counted + 1 )); else absent+="${absent:+, }${n}"; fi
    done
    if (( counted > 0 )); then
        check_note "Extra virus signatures with your own key: ${out}$([[ -n $absent ]] && echo "; not set up: ${absent}" || true)"
        return 0
    fi
    [[ -n "$out" ]] && check_note "Extra virus signatures with your own key: ${out}"
    if [[ "${CLAMAV_EXTRA_SIGS:-0}" -ne 1 ]]; then
        check_note "Extra virus signatures that need a free key of your own can be added by hand: URLhaus, SecuriteInfo (see \"Extra virus signatures\" in the README)"
        return 0
    fi
    finding info "Extra virus signatures that need your own key are not set up" \
"Two free extra virus signature lists need a sign-up and a key of your own.
This tool never adds them, because the key is personal. Neither is in
/etc/freshclam.conf yet:
- URLhaus (abuse.ch): addresses of sites that spread malware, updated every
  minute. Needs a free abuse.ch account and its Auth-Key. Free under
  abuse.ch's fair-use terms; commercial use may need a paid plan.
- SecuriteInfo: more malware, phishing and spam signatures. Needs a free
  account (its ID). The free Basic plan has only malware over a year old;
  newer signatures and commercial use need a paid plan.
Like all extra lists, they can give more false alarms than ClamAV's own." \
"sudoedit /etc/freshclam.conf
# At its end, add the lines you want, with your own key in place of the
# capitals:
#   URLhaus: copy the address from https://urlhaus.abuse.ch/api/ (ClamAV signatures), like
#   DatabaseCustomURL https://urlhaus-api.abuse.ch/v2/files/exports/YOUR-AUTH-KEY/urlhaus.ndb
#   SecuriteInfo: your account page lists the files of your plan, like
#   DatabaseCustomURL https://www.securiteinfo.com/get/signatures/YOUR-ID/securiteinfo.hdb
#   DatabaseCustomURL https://www.securiteinfo.com/get/signatures/YOUR-ID/securiteinfo.ign2
sudo systemctl restart clamav-freshclam.service"
    return 0
}

# _clamav_scan_counts OUTPUT — "FILES ERRORS INFECTED" from the summary
# clamscan prints at the end of OUTPUT (the files it scanned, those it
# could not read or scan, and those it found infected), or nothing when
# OUTPUT has no summary. clamscan prints it whenever it gets to the end,
# also after an error; with no summary it never ran or did not finish.
# Only the text after the last summary header is read: a file name with a
# line break in it comes before the real summary and cannot stand in for it.
_clamav_scan_counts() {
    local out="$1" sum files errors infected
    [[ "$out" == *$'\n----------- SCAN SUMMARY -----------\n'* ]] || return 0
    # The lines after the last such line (a summary has about a dozen), in
    # one pass, as _clamav_before_summary.
    sum=$(LC_ALL=C awk '$0 == "----------- SCAN SUMMARY -----------" && NR > 1 { n = NR; split("", l); next }
        n && NR <= n + 20 { l[NR - n] = $0 } END { for (i = 1; i in l; i++) print l[i] }' <<< "$out")
    files=$(sed -n 's/^Scanned files: \([0-9]\{1,9\}\)$/\1/p' <<< "$sum" | head -n 1)
    [[ -n "$files" ]] || return 0
    errors=$(sed -n 's/^Total errors: \([0-9]\{1,9\}\)$/\1/p' <<< "$sum" | head -n 1)
    infected=$(sed -n 's/^Infected files: \([0-9]\{1,9\}\)$/\1/p' <<< "$sum" | head -n 1)
    printf '%s %s %s\n' "$((10#$files))" "$((10#${errors:-0}))" "$((10#${infected:-0}))"
}

# _clamav_stop_line OUTPUT — the error that made clamscan stop (or scan
# nothing), from the text before its summary: an "ERROR:" line of clamscan
# itself, or libclamav without a temporary folder. (clamscan may log an
# error about the date after the summary; that does not stop anything.)
_clamav_stop_line() {
    local out
    out=$(_clamav_before_summary "$1")
    # (A hit's line, which starts with a file name, is never taken.)
    grep -v ' FOUND$' <<< "$out" | grep -m 1 -E "^ERROR:|^LibClamAV Error: Can't create temporary directory" | cut -c1-200 || true
}

# _clamav_before_summary TEXT — what a scan printed before its (last)
# summary; all of it when there is none. In one pass: bash's own ${x%...}
# takes minutes on a megabyte.
_clamav_before_summary() {
    LC_ALL=C awk '{ l[NR] = $0 } $0 == "----------- SCAN SUMMARY -----------" && NR > 1 { last = NR }
        END { n = last ? last - 1 : NR; for (i = 1; i <= n; i++) print l[i] }' <<< "$1"
}

# _clamav_scan_as USER CMD... — run a scan as USER and print what it says:
# at most _CLAMAV_OUT_MAX bytes (some 40,000 infected files; the scan ends
# there, without its summary, so it counts as not finished). Status 124 when
# the time limit stopped it. The limit is root's (see _as_user) and ends the scan by force, which gives 137, as does
# a scanner that ran out of memory: the time tells them apart. The reader has
# a limit too, as in _user_out: a program of USER's that kept the output open
# must not hold up the check.
_CLAMAV_OUT_MAX=4194304
_clamav_scan_as() {
    local t0=$SECONDS
    local -a st
    _as_user_limited "$_CLAMAV_SCAN_LIMIT" "$@" 2>&1 | timeout "$(( _CLAMAV_SCAN_LIMIT + 5 ))" head -c "$_CLAMAV_OUT_MAX"
    st=("${PIPESTATUS[@]}")
    if [[ ${st[1]} -eq 124 ]] || (( st[0] == 137 && SECONDS - t0 >= _CLAMAV_SCAN_LIMIT )); then return 124; fi
    return "${st[0]}"
}

check_deep_malware() {
    local -a scanner=() targets=() missing=()
    local clamui=0 host=0 db="" age="" svc
    _flatpak_installed "$_CLAMUI_APP" && clamui=1
    _have clamscan || missing+=(clamav)
    _have freshclam || missing+=(clamav-freshclam)
    # ClamUI scans with clamd when it runs: its package is set up with the rest.
    [[ $clamui -eq 1 ]] && ! _have clamd && missing+=(clamd)
    if _have clamscan; then
        scanner=(clamscan); host=1
    elif _flatpak_installed com.gitlab.davem.ClamTk; then
        scanner=(flatpak run --command=clamscan com.gitlab.davem.ClamTk)
    fi
    # What is missing matters with ClamUI (which needs the system's
    # ClamAV), for the system's clamscan without freshclam, and when there
    # is no scanner at all. ClamTk alone brings both (clamd is only asked
    # for with ClamUI).
    # A package already layered in the image that waits for the restart is
    # not offered again; the note says so.
    local pending="" p
    local -a still=()
    if [[ ${#missing[@]} -gt 0 ]] && [[ $clamui -eq 1 || $host -eq 1 || ${#scanner[@]} -eq 0 ]]; then
        pending=$(_layered_pending "${missing[@]}")
        for p in "${missing[@]}"; do
            [[ " ${pending} " == *" ${p} "* ]] || still+=("$p")
        done
        [[ -n "$pending" ]] && check_note "Layered, waiting for the restart: ${pending}"
        [[ ${#still[@]} -gt 0 ]] && _clamav_not_set_up "$clamui" "$host" "${still[@]}"
    fi
    # ClamUI's helper for its Preferences: needs only ClamUI (the system's
    # Flatpak), so it is offered with the packages, after their fix: both
    # are layered before the one restart.
    [[ $clamui -eq 1 ]] && _clamui_helper_check
    if [[ ${#scanner[@]} -eq 0 && " ${pending} " == *" clamav "* ]]; then
        mark_skip "ClamAV is in the system update that waits for a restart; restart the PC, then run the check again"
        return 0
    fi
    if [[ ${#scanner[@]} -eq 0 ]]; then
        mark_skip "ClamAV is not installed$([[ $clamui -eq 0 ]] && echo " (ClamTk from Flathub brings its own; ClamUI needs the system's ClamAV)" || true)"
        return 0
    fi
    if [[ "$host" -eq 1 ]]; then
        db=$(_clamav_db_dir)
        svc=$(_unit_state clamav-freshclam.service)
        if ! age=$(_clamav_defs_age "$db"); then
            local what="no virus definitions"
            [[ "$age" == partial ]] && what="an incomplete set of virus definitions (main and daily are both needed)"
            if ! _have freshclam; then
                mark_skip "ClamAV has ${what} in ${db}, and freshclam, which downloads them, is not installed"
                return 0
            fi
            _clamav_defs_finding medium "$([[ $age == partial ]] && echo "ClamAV's virus definitions are incomplete" || echo "ClamAV has no virus definitions")" \
"ClamAV is installed, but ${db} holds ${what}, so it cannot
scan$([[ $clamui -eq 1 ]] && echo " - in ClamUI either" || true). The malware scan was left out." "$db" "$what"
            # clamd does not start without the definitions: until they are
            # there, its finding has only the manual steps (no fix).
            _clamav_extra_check "$db"
            [[ $clamui -eq 1 ]] && _have clamd && _clamd_check "$db" 0
            _clamav_keyed_check
            mark_skip "ClamAV has ${what} in ${db}"
            return 0
        fi
        check_note "Virus definitions: updated $([[ $age -eq 0 ]] && echo "today" || echo "${age} day(s) ago") (clamav-freshclam.service: ${svc})$([[ $clamui -eq 1 ]] && echo "; ClamUI uses this ClamAV" || true)"
        if _have freshclam; then
            local -a curls=()
            mapfile -t curls < <(_clamav_custom_urls)
            [[ ${#curls[@]} -gt 0 ]] && _clamav_custom_check "$db" "${curls[@]}"
            _clamav_extra_check "$db"
        fi
        [[ $clamui -eq 1 ]] && _have clamd && _clamd_check "$db" 1
        if (( age > _CLAMAV_DEFS_OLD )) && _have freshclam; then
            _clamav_defs_finding low "ClamAV's virus definitions are ${age} days old" \
"New malware is added to the definitions every day; with definitions ${age} days old
the scan misses what came since. They are not being updated$([[ $(_freshclam_plan "$svc") == on ]] && echo " although clamav-freshclam.service is on (see: journalctl -u clamav-freshclam.service)" || echo " automatically (clamav-freshclam.service is ${svc})")." \
                "$db" "last updated ${age} days ago"
        fi
        _have freshclam && _clamav_keyed_check
    fi
    local u h d shared
    local -A by_user=()
    for u in "${REGULAR_USERS[@]}"; do
        h=$(_home_of "$u")
        # (It runs a file of the account, which may never end or leave a
        # program behind that keeps the output open: neither is waited for,
        # and a name that was printed counts.)
        d=""
        IFS= read -r -d '' -t 15 d < <(_as_user_limited 10 "$u" xdg-user-dir DOWNLOAD 2>/dev/null) || true
        d="${d%$'\n'}"
        [[ "$d" == /* && "$d" != *$'\n'* && -d "$d" ]] || d="$h/Downloads"
        for d in "$d" "$h/Desktop" "$h/.local/bin" "$h/bin" "$h/.config/autostart"; do
            [[ -d "$d" ]] || continue
            targets+=("$d")
            by_user["$u"]+="${by_user[$u]:+$'\n'}${d}"
        done
    done
    shared="${DESKTOP_USER:-${REGULAR_USERS[0]:-}}"
    if [[ -n "$shared" ]]; then
        targets+=(/tmp /var/tmp)
        by_user["$shared"]+="${by_user[$shared]:+$'\n'}/tmp"$'\n'"/var/tmp"
    fi
    if [[ ${#targets[@]} -eq 0 ]]; then
        mark_skip "no account to run the scan as"
        return 0
    fi
    print_status "INFO" "Scanning $(_join ', ' "${targets[@]}") with ClamAV (can take a while)…"
    # The scanner never runs as root: it parses files that any account (or
    # a download) controls, and a folder name an account reports must not
    # send a root process anywhere. Each account's folders are scanned as
    # that account; the shared temporary folders as the desktop user (or
    # the first account). It stays on the file system of each folder:
    # a drive, a network share or an app image mounted below one is left
    # out (an app's own mount in /tmp can be large).
    # The summary at the end of each scan counts the files scanned and the
    # files that could not be (with -i those are not listed one by one).
    local out="" pre="" rc=0 part prc owner counts nfiles=0 nerrors=0 ninfected=0 counted=1 stopped="" stopped_as=""
    local -a opts=(-r -i --cross-fs=no --max-filesize=200M --max-scansize=400M) dbopt=()
    # clamscan does not read freshclam.conf: it is told where freshclam
    # puts the definitions (the ones checked above).
    [[ "$host" -eq 1 && -n "$db" ]] && dbopt=("--database=${db}")
    if [[ "${scanner[0]}" == "flatpak" ]]; then
        out=$(_clamav_scan_as "$DESKTOP_USER" "${scanner[@]}" "${opts[@]}" "${targets[@]}") || rc=$?
        counts=$(_clamav_scan_counts "$out")
        if [[ -n "$counts" ]]; then read -r nfiles nerrors ninfected <<< "$counts"; else counted=0; fi
        stopped=$(_clamav_stop_line "$out")
        pre=$(_clamav_before_summary "$out")
    else
        for owner in "${!by_user[@]}"; do
            local -a mine=()
            mapfile -t mine <<< "${by_user[$owner]}"
            prc=0
            part=$(_clamav_scan_as "$owner" "${scanner[@]}" "${opts[@]}" "${dbopt[@]}" "${mine[@]}") || prc=$?
            out+="${part}"$'\n'
            # What each scan printed before its summary (clamscan may log a
            # date error after it).
            pre+="$(_clamav_before_summary "$part")"$'\n'
            if [[ -z "$stopped" ]]; then
                stopped=$(_clamav_stop_line "$part")
                [[ -n "$stopped" ]] && stopped_as="$owner"
            fi
            counts=$(_clamav_scan_counts "$part")
            if [[ -n "$counts" ]]; then
                local f e n
                read -r f e n <<< "$counts"
                nfiles=$(( nfiles + f )); nerrors=$(( nerrors + e )); ninfected=$(( ninfected + n ))
            else
                counted=0
            fi
            # A stopped scan (124) is told apart from the rest.
            if (( prc == 124 )) || (( rc != 124 && prc > rc )); then rc=$prc; fi
        done
    fi
    local found first said
    found=$(grep -E ' FOUND$' <<< "$out" || true)
    # ClamAV's own error lines start with "LibClamAV Error:" or "ERROR:".
    # "ERROR:" comes from clamscan itself when it cannot go on (options,
    # definitions, engine, memory). Without a temporary folder, libclamav
    # says so for every file and clamscan goes on, counting each file as
    # scanned (exit 0): nothing was really scanned either. A file it could
    # not read or scan only adds to the summary's "Total errors" (exit 2).
    # (Only from before each summary, as for the stop. The text of a hit's
    # line is a file name.)
    first=$(grep -v ' FOUND$' <<< "$pre" | grep -m 1 -iE '^(LibClamAV Error|ERROR):' | cut -c1-200 || true)
    said=$(grep -m 1 . <<< "$out" | cut -c1-200 || true)
    if [[ -n "$found" ]]; then
        finding high "ClamAV found $(grep -c . <<< "$found") infected file(s)" \
"${found}" \
"Delete the files (or check them on virustotal.com if you think it is a false
alarm), then change passwords used on this PC if one of them was run."
        # Each file with what ClamAV calls it: another file counts again.
        local -a fkeys=()
        mapfile -t fkeys <<< "$found"
        finding_keep_key "${fkeys[@]}"
        if (( rc == 124 )); then
            check_note "The scan was stopped after $(( _CLAMAV_SCAN_LIMIT / 60 )) minutes, before it finished: other files may not have been scanned."
        elif [[ -n "$stopped" ]]; then
            check_note "ClamAV stopped with an error before it scanned every folder${stopped_as:+ of ${stopped_as}} (${stopped}): other files may not have been scanned."
        elif [[ $counted -eq 0 ]]; then
            check_note "The scan of some folders did not finish (no summary from ClamAV): other files may not have been scanned."
        fi
    elif [[ $ninfected -gt 0 ]] || [[ $rc -eq 1 && $counted -eq 1 ]]; then
        # clamscan says it found something (its summary, or exit 1 from a
        # scan that got to its end) but no line says what: never "nothing
        # found". (Exit 1 without a summary is a scanner that did not start,
        # such as "flatpak run" failing: see below.)
        finding high "ClamAV found $([[ $ninfected -gt 0 ]] && echo "${ninfected} " || true)infected file(s)" \
"clamscan reported infected files (exit ${rc}$([[ $ninfected -gt 0 ]] && echo ", ${ninfected} in its summary" || true)), but its list of them could not be read.
Without that list it cannot be marked Expected: nothing tells these files from
others found later." \
"Run the check again, or scan these folders with ClamUI or ClamTk, to see which
files: $(_join ', ' "${targets[@]}"). Then delete them (or check them on
virustotal.com if you think it is a false alarm), and change passwords used on
this PC if one of them was run."
        # No list of files: nothing to key it on (a count, or the report's
        # hash, cannot tell these files from others found later), so it
        # cannot be marked Expected.
        finding_no_expected
    elif (( rc == 124 )); then
        mark_skip "the scan was stopped after $(( _CLAMAV_SCAN_LIMIT / 60 )) minutes, before it finished (it scans $(_join ', ' "${targets[@]}"); many files there make it slow)"
    elif [[ $rc -ne 0 && $rc -ne 1 && $nfiles -eq 0 ]] \
         && grep -qiE '^(LibClamAV Error|ERROR):.*(databas|cl_load|cli_load|cvd|cld|malformed|engine)' <<< "$out"; then
        # (Definitions that do not load leave nothing scanned: an engine
        # error about one file of a scan that went on is not that.)
        if [[ "$host" -eq 1 ]] && _have freshclam; then
            _clamav_defs_finding medium "ClamAV cannot load its virus definitions" \
"The scan stopped because ClamAV could not load the definitions in ${db}
(${first:-exit ${rc}}). They may be damaged or half written; a fresh download
replaces them." "$db" "definitions that do not load"
        fi
        mark_skip "ClamAV could not load its virus definitions (${first:-exit ${rc}})$([[ $host -eq 0 ]] && echo "; open ClamTk once to download them" || true)$([[ $host -eq 1 ]] && ! _have freshclam && echo "; freshclam, which downloads them, is not installed" || true)"
    elif [[ -n "$stopped" ]]; then
        # Not "nothing found": clamscan gave up, so the folders were not
        # (all) scanned.
        mark_skip "ClamAV stopped with an error before it scanned the folders${stopped_as:+ of ${stopped_as}} (${stopped})"
    elif [[ $counted -eq 0 ]]; then
        # Every scan that gets to its end prints a summary: without one, a
        # scan did not run (the scanner could not start) or did not finish.
        mark_skip "the scan did not finish: ClamAV gave no summary (exit ${rc}${said:+: ${said}})"
    elif [[ $rc -ne 0 && $rc -ne 2 ]]; then
        mark_skip "the scan did not finish (exit ${rc}${first:+: ${first}})"
    elif [[ $rc -eq 2 && $nfiles -eq 0 ]]; then
        mark_skip "ClamAV could not read any file in $(_join ', ' "${targets[@]}")${first:+ (${first})}"
    else
        # Exit 2 without an error that stops clamscan: files the scanning
        # account may not read (other accounts' private files in /tmp), or
        # that ClamAV could not open or scan, were left out.
        local left=""
        if [[ $rc -eq 2 && $nerrors -gt 0 ]]; then
            left=" (${nerrors} file(s) could not be read or scanned and were left out${first:+; ClamAV said: ${first}})"
        elif [[ $rc -eq 2 ]]; then
            left=" (files or folders that could not be read were left out${first:+; ClamAV said: ${first}})"
        elif [[ -n "$first" ]]; then
            left=" (ClamAV said: ${first})"
        fi
        check_note "ClamAV scanned ${nfiles} file(s) in: $(_join ', ' "${targets[@]}") - nothing found${left}"
    fi
    return 0
}
