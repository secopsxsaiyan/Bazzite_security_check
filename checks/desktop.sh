# shellcheck shell=bash
# The desktop session and home folders: screen locking, SSH keys, tokens and
# other secrets developers leave lying around.

# ====================== SCREEN LOCK ======================
_kwriteconfig() {
    if _have kwriteconfig6; then echo kwriteconfig6
    elif _have kwriteconfig5; then echo kwriteconfig5
    fi
}

check_screen_lock() {
    if [[ "$DESKTOP_ENV" != "kde" ]]; then
        mark_na "not a KDE Plasma desktop"
        return 0
    fi
    local u h text rc autolock timeout resume e key type new old unit
    local -a issues=() sets=() now=() after=()
    local checked=0
    for u in "${REGULAR_USERS[@]}"; do
        h=$(_home_of "$u")
        [[ -d "$h/.config" ]] || continue
        checked=$((checked + 1))
        # Read once. Not there, or not readable for the account: Plasma uses
        # its defaults. Anything else that kept it from being read says
        # nothing about the lock.
        rc=0
        text=$(_user_read "$u" "$h/.config/kscreenlockerrc" | tr -d '\0') || rc=$?
        if [[ $rc -gt 1 ]]; then
            mark_partial "the screen lock settings of ${u} (kscreenlockerrc in ${h}/.config could not be read)"
            continue
        fi
        # (Real values are short; the text goes into the report.)
        autolock=$(_ini_parse Daemon Autolock <<< "$text"); autolock="${autolock:0:64}"
        timeout=$(_ini_parse Daemon Timeout <<< "$text"); timeout="${timeout:0:64}"
        resume=$(_ini_parse Daemon LockOnResume <<< "$text"); resume="${resume:0:64}"
        # Plasma's defaults: lock after 5 minutes, and on waking from sleep.
        check_note "${u}: $([[ ${autolock,,} == false ]] && echo "never locks by itself" || echo "locks after ${timeout:-5} min$([[ -z $timeout ]] && echo " (default)")"); $([[ ${resume,,} == false ]] && echo "does not lock on waking" || echo "locks on waking")"
        issues=(); sets=()
        if [[ "${autolock,,}" == "false" ]]; then
            issues+=("the screen never locks by itself")
            sets+=("Autolock|bool|true|${autolock}")
        elif [[ "$timeout" =~ ^[0-9]+$ ]] && (( timeout > 30 )); then
            issues+=("it locks only after ${timeout} minutes")
            sets+=("Timeout|int|10|${timeout}")
        fi
        if [[ "${resume,,}" == "false" ]]; then
            issues+=("it does not lock when waking from sleep")
            sets+=("LockOnResume|bool|true|${resume}")
        fi
        [[ ${#issues[@]} -gt 0 ]] || continue
        now=(); after=()
        for e in "${sets[@]}"; do
            IFS='|' read -r key type new old <<< "$e"
            unit=""
            [[ "$key" == "Timeout" ]] && unit=" min"
            now+=("${key}=${old:-default}${unit}")
            after+=("${key}=${new}${unit}")
        done
        finding "$(_ctx medium low)" "${u}'s screen does not lock reliably" \
"For ${u}: $(_join '; ' "${issues[@]}").
An unlocked desktop gives anyone who walks by your browser sessions, chats and
files. Games and videos in fullscreen keep the screen awake on their own, so
auto-lock does not interrupt them." \
"System Settings → Security & Privacy → Screen Locking:
lock automatically after 10 minutes, and after waking from sleep" \
            fix_screen_lock "$u" "${sets[@]}"
        finding_change "${u}: $(_join ', ' "${now[@]}")" "${u}: $(_join ', ' "${after[@]}")"
        finding_affects \
            "couch|The screen can lock while you play with only a controller or watch a video, if that app does not keep the screen awake."
    done
    [[ $checked -gt 0 ]] || mark_na "no user has a Plasma configuration yet"
    return 0
}

# fix_screen_lock USER KEY|TYPE|NEW|OLD... — write kscreenlockerrc as USER.
fix_screen_lock() {
    local u="$1" kw script="" undo="" e key type new old uid
    shift
    kw=$(_kwriteconfig)
    [[ -n "$kw" ]] || { ui_error "kwriteconfig6 is not installed; change it in System Settings instead."; return 3; }
    uid=$(id -u "$u")
    for e in "$@"; do
        IFS='|' read -r key type new old <<< "$e"
        script+="runuser -u $(_q "$u") -- ${kw} --file kscreenlockerrc --group Daemon --key ${key} --type ${type} ${new}"$'\n'
        if [[ -n "$old" ]]; then
            undo+="runuser -u $(_q "$u") -- ${kw} --file kscreenlockerrc --group Daemon --key ${key} --type ${type} $(_q "$old")"$'\n'
        else
            undo+="runuser -u $(_q "$u") -- ${kw} --file kscreenlockerrc --group Daemon --key ${key} --delete"$'\n'
        fi
    done
    # Ask the running screen locker to re-read its settings (best effort).
    script+="runuser -u $(_q "$u") -- env DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${uid}/bus busctl --user call org.freedesktop.ScreenSaver /ScreenSaver org.kde.screensaver configure >/dev/null 2>&1 || true"
    apply_change "$script" "${undo%$'\n'}" "If the change does not show up right away, it applies at the next login."
}

# ====================== SECRETS ======================
# Plain-text credential files: path (relative to home) | what | pattern that
# shows a secret is stored in it.
readonly -a _SECRET_FILES=(
    ".git-credentials|Git passwords/tokens|."
    ".config/gh/hosts.yml|GitHub CLI token|oauth_token:"
    ".aws/credentials|AWS access keys|aws_secret_access_key"
    ".npmrc|npm registry token|(_authToken|_password)"
    ".pypirc|PyPI password|password"
    ".docker/config.json|Docker registry login|\"auth\"[[:space:]]*:[[:space:]]*\"[^\"]"
    ".netrc|.netrc passwords|password"
    ".kube/config|Kubernetes credentials|(token:|client-key-data:)"
    ".config/rclone/rclone.conf|rclone cloud credentials|(pass|token)[[:space:]]*="
    ".cargo/credentials.toml|crates.io token|token"
)

_PRIVKEY_RE='^-----BEGIN ([A-Z0-9]+ )?PRIVATE KEY-----'

# _other_readable PATH — readable by accounts other than the owner (o+r).
_other_readable() {
    local m
    m=$(_mode "$1")
    [[ "$m" =~ ^[0-7]+$ ]] && (( (8#$m & 8#004) != 0 ))
}

# _user_grep USER FILE GREP_ARGS... — whether FILE (read as USER, see
# _user_read) has a match: status 0 yes, 1 no (or nothing USER can read),
# 2 not known (not read in time, or too large to read whole).
_user_grep() {
    local u="$1" f="$2"
    local -a st
    shift 2
    _user_read "$u" "$f" | grep "$@" > /dev/null
    st=("${PIPESTATUS[@]}")
    [[ ${st[1]} -ne 0 ]] || return 0
    [[ ${st[0]} -le 1 ]] || return 2
    return 1
}

# The most seconds given to the keys and credential files of one account
# (each file has its own limit as well).
_SECRETS_SECS=120

check_secrets() {
    local u h home_open f rel what pat m n rc until found big
    local -a perm_items=() perm_lines=() plain=() nopass=()
    for u in "${REGULAR_USERS[@]}"; do
        h=$(_home_of "$u")
        [[ -d "$h" ]] || continue
        home_open=0
        m=$(_mode "$h")
        [[ "$m" =~ ^[0-7]+$ ]] && (( (8#$m & 8#001) != 0 )) && home_open=1

        until=$(( SECONDS + _SECRETS_SECS ))
        # SSH private keys: permissions and passphrases.
        if [[ -d "$h/.ssh" && ! -L "$h/.ssh" ]]; then
            for f in "$h/.ssh"/*; do
                [[ -f "$f" && ! -L "$f" ]] || continue
                (( SECONDS < until )) || { mark_partial "some files in ${h}/.ssh (they could not be read in time)"; break; }
                [[ "$f" == *.pub || "${f##*/}" == known_hosts* || "${f##*/}" == authorized_keys* || "${f##*/}" == config ]] && continue
                # Read as the account (see _user_cat). A key root owns
                # (copied in with sudo) is read by root, through _root_cat,
                # and its text never goes to a process of the account.
                local key_root=0
                [[ "$(stat -c %u -- "$f" 2>/dev/null)" == 0 ]] && key_root=1
                if [[ $key_root -eq 1 ]]; then
                    grep -qE "$_PRIVKEY_RE" < <(_root_cat "$f" | head -c 4096) || continue
                else
                    rc=0
                    found=$(_user_out 5 "$u" head -c 4096 -- "$f" 2>/dev/null | tr -d '\0') || rc=$?
                    _cut_short "$rc" && mark_partial "some files in ${h}/.ssh (they could not be read in time)"
                    grep -qE "$_PRIVKEY_RE" < <(printf '%s\n' "$found") || continue
                fi
                if _other_readable "$f"; then
                    perm_items+=("${u}|$(_mode "$f")|${f}")
                    perm_lines+=("${f} (mode $(_mode "$f"))")
                fi
                if _have ssh-keygen; then
                    local pub
                    # Piped: ssh-keygen refuses its owner a key file other
                    # accounts can read, which this check must still see.
                    if [[ $key_root -eq 1 ]]; then
                        pub=$(_root_cat "$f" | timeout 5 ssh-keygen -y -P "" -f /dev/stdin 2>/dev/null) || pub=""
                        [[ -n "$pub" && "$pub" != sk-* ]] && nopass+=("${f}")
                    else
                        rc=0
                        pub=$(_user_out 5 "$u" sh -c 'cat -- "$1" | ssh-keygen -y -P "" -f /dev/stdin' sh "$f" 2>/dev/null) || rc=$?
                        if _cut_short "$rc"; then
                            mark_partial "some files in ${h}/.ssh (they could not be read in time)"
                        elif [[ $rc -eq 0 && "$pub" != sk-* ]]; then
                            nopass+=("${f}")
                        fi
                    fi
                fi
            done
        fi

        # Credential files of developer tools.
        local entry
        for entry in "${_SECRET_FILES[@]}"; do
            IFS='|' read -r rel what pat <<< "$entry"
            f="$h/$rel"
            [[ -f "$f" && ! -L "$f" ]] || continue
            if _other_readable "$f"; then
                perm_items+=("${u}|$(_mode "$f")|${f}")
                perm_lines+=("${f} - ${what} (mode $(_mode "$f"))")
            fi
            (( SECONDS < until )) || { mark_partial "some credential files of ${u} (they could not be read in time)"; break; }
            rc=0
            _user_grep "$u" "$f" -E -- "$pat" || rc=$?
            if [[ $rc -eq 0 ]]; then
                [[ "$rel" == ".docker/config.json" ]] && _user_grep "$u" "$f" -- '"credsStore"' && continue
                plain+=("~${u}/${rel} (${what})")
            elif [[ $rc -eq 2 ]]; then
                mark_partial "${f} (it could not be read whole)"
            fi
        done

        # .env files with secrets that other accounts can read. Found and
        # read in one go, under one limit; one over 1 MiB is only counted
        # (its line starts with "?"). The search's status comes last: a line
        # that a limit cut off has no line break and is dropped by "read".
        found=$(_user_out 60 "$u" find "$h" -maxdepth 5 \
                    \( -name node_modules -o -name .git -o -name .cache -o -name .var -o -name .local \
                       -o -name .steam -o -name steamapps -o -name .wine -o -name .cargo -o -name .rustup \
                       -o -name .npm -o -name go -o -name Games -o -name .mozilla \) -prune \
                    -o -type f \( -name '.env' -o -name '.env.*' \) ! -name '*.example' ! -name '*.sample' \
                       ! -name '*.template' ! -path $'*\n*' -perm -o=r \
                       \( -size +1048576c -printf '?%p\n' -o -exec grep -lsiE --line-buffered -- \
                          '^(export[[:space:]]+)?[A-Z0-9_]*(SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*[[:space:]]*=[[:space:]]*[^[:space:]]' \
                          {} + \) 2>/dev/null; echo "end $?") || true
        rc="${found##*end }"; found="${found%end *}"; big=0
        _cut_short "$rc" && mark_partial "some .env files of ${u} (the search took too long)"
        while IFS= read -r f; do
            [[ -n "$f" ]] || continue
            [[ "$f" != \?* ]] || { big=$((big + 1)); continue; }
            perm_items+=("${u}|$(_mode "$f")|${f}")
            perm_lines+=("${f} - .env with secrets (mode $(_mode "$f"))")
        done < <(printf '%s' "$found")
        [[ $big -eq 0 ]] || mark_partial "${big} .env file(s) of ${u} (too large)"

        if [[ ${#perm_items[@]} -gt 0 ]]; then
            n=${#perm_items[@]}
            local -A modes=()
            local item
            for item in "${perm_items[@]}"; do modes["$(cut -d'|' -f2 <<< "$item")"]=1; done
            finding "$([[ $home_open -eq 1 ]] && echo medium || echo low)" "${n} private key or credential file(s) of ${u} are readable by others" \
"$(printf -- '- %s\n' "${perm_lines[@]}")
$([[ $home_open -eq 1 ]] && echo "${u}'s home folder lets other accounts in, so they can read these files right now." || echo "${u}'s home folder is private, which hides them for now - but they should be private on their own too (backups, shared folders, a later permission change).")" \
"chmod 600 FILE   (for each file above, as ${u})" \
                fix_chmod_files "${perm_items[@]}"
            finding_change "${n} file(s) readable by other accounts (mode $(_join ', ' "${!modes[@]}"))" "mode 600: only ${u} can read them"
            local -a pkeys=()
            for item in "${perm_items[@]}"; do pkeys+=("${item##*|}"); done
            finding_keep_key "${pkeys[@]}"
            unset modes
        fi
        perm_items=(); perm_lines=()
    done

    if [[ ${#nopass[@]} -gt 0 ]]; then
        finding "$(_ctx medium low)" "${#nopass[@]} SSH private key(s) have no passphrase" \
"$(printf -- '- %s\n' "${nopass[@]}")
Anything that can copy the file - malware running as you, a stolen backup or
drive - can use the key (GitHub pushes, servers, ...)." \
"ssh-keygen -p -f KEY   (adds a passphrase; KDE Wallet can remember it via ksshaskpass,
so you only type it once per login)"
        finding_change "${#nopass[@]} key(s) without a passphrase" "passphrase set (ssh-keygen -p - manual)"
        finding_keep_key "${nopass[@]}"
        finding_affects \
            "dev_tools|git, backup scripts and other tools using these keys ask for the passphrase (an SSH agent or KDE Wallet can remember it)."
    fi
    if [[ ${#plain[@]} -gt 0 ]]; then
        finding info "Developer tools store tokens in plain text" \
"$(printf -- '- %s\n' "${plain[@]}")
Malicious packages (npm, pip, game mods) look for exactly these files. Where a
tool can use the KDE Wallet / Secret Service instead, prefer that." \
"git:    git config --global credential.helper libsecret   (or use gh auth / SSH keys)
gh:     gh auth login  (stores the token in the keyring when available)
docker: set \"credsStore\": \"secretservice\" in ~/.docker/config.json
others: keep them, but rotate the tokens if you ever suspect malware"
    fi
    return 0
}

# fix_chmod_files OWNER|MODE|PATH... — chmod 600 as the file's owner (so a
# path swapped for a symlink cannot reach anyone else's files).
fix_chmod_files() {
    local e u m p script="" undo=""
    local -a list=() pick=()
    for e in "$@"; do
        IFS='|' read -r u m p <<< "$e"
        list+=("$e" "$p" "$(ui_item "$p" "mode ${m}, owner ${u}" low "Other accounts can no longer read it.")" off)
    done
    UI_CHOOSE_TITLE="Which files may other accounts still read?" UI_CHOOSE_OK="Make the others private" \
        expected_pick pick "Which files may other accounts still read?
$(_expected_pick_text "gets mode 600 (only its owner can read it)")" "${list[@]}" || return 1
    [[ ${#pick[@]} -gt 0 && -n "${pick[0]}" ]] || return 1
    for e in "${pick[@]}"; do
        IFS='|' read -r u m p <<< "$e"
        script+="[ -L $(_q "$p") ] || runuser -u $(_q "$u") -- chmod 600 -- $(_q "$p")"$'\n'
        undo+="[ -L $(_q "$p") ] || runuser -u $(_q "$u") -- chmod $(_q "$m") -- $(_q "$p")"$'\n'
    done
    apply_change "${script%$'\n'}" "${undo%$'\n'}"
}
