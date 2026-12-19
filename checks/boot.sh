# shellcheck shell=bash
# Boot chain and kernel: Secure Boot, disk encryption, kernel arguments,
# SELinux and a small set of kernel hardening settings that are safe for
# games and development tools.

# ====================== SECURE BOOT ======================
_secure_boot_state() {
    local out v
    if _have mokutil; then
        out=$(mokutil --sb-state 2>&1 || true)
        case "$out" in
            *"validation is disabled"*) echo "disabled"; return 0 ;;
            *"SecureBoot enabled"*)     echo "enabled"; return 0 ;;
            *"SecureBoot disabled"*)    echo "disabled"; return 0 ;;
        esac
    fi
    v=$(od -An -t u1 -j4 -N1 "$(_r /sys/firmware/efi/efivars)"/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null | tr -d ' ' || true)
    case "$v" in 1) echo "enabled" ;; 0) echo "disabled" ;; *) echo "unknown" ;; esac
}

check_secure_boot() {
    if [[ ! -d "$(_r /sys/firmware/efi)" ]]; then
        mark_na "the PC boots in legacy BIOS mode (no UEFI)"
        return 0
    fi
    local st sev
    st=$(_secure_boot_state)
    case "$st" in
        enabled)
            check_note "Secure Boot is on" ;;
        disabled)
            sev=$(_ctx medium low)
            [[ -n "$VIRT" ]] && sev="info"
            finding "$sev" "Secure Boot is off" \
"Secure Boot makes the firmware refuse to start a boot loader or kernel that
was tampered with (boot-kits survive reinstalls of apps and are invisible to the
running system). Bazzite supports it with its own signing key. Some anti-cheat
systems (Easy Anti-Cheat Linux v2) also check for it." \
"1. ujust enroll-secure-boot-key  (enrolls Bazzite's key)
2. Reboot; in the blue MOK manager choose 'Enroll MOK' and type the
   one-time password shown by the command (on Bazzite: universalblue)
3. Turn on Secure Boot in your UEFI/BIOS setup
Anti-cheat readiness: ujust check-anticheat"
            finding_change "Secure Boot off" "Secure Boot on with Bazzite's key (manual, in the firmware setup)" ;;
        *)
            mark_skip "could not read the Secure Boot state" ;;
    esac
    return 0
}

# ====================== DISK ENCRYPTION ======================
check_disk_encryption() {
    case "$DISK_ENCRYPTED" in
        yes)
            check_note "Home folders are on an encrypted (LUKS) volume" ;;
        no)
            if [[ -n "$VIRT" ]]; then
                finding info "The disk is not encrypted (virtual machine)" \
"This VM's disk is not encrypted inside the guest; the host's disk encryption
protects it, if enabled." ""
                finding_change "guest disk not encrypted" "protected by the host's encryption"
                return 0
            fi
            finding "$(_ctx medium low)" "The disk is not encrypted" \
"Your home folder is stored unencrypted. Anyone who takes the $([[ $USE_PORTABLE -eq 1 ]] && echo "laptop or handheld" || echo "PC or its drive (theft, repair shop, selling it later)") can
read browser sessions, saved passwords, SSH keys, API tokens and documents
without knowing your password. Game libraries do not matter here - the home
folder does." \
"Encryption can only be turned on when installing:
1. Back up your home folder (Pika Backup, Déjà Dup or rsync)
2. Reinstall Bazzite and tick \"Encrypt my data\" in the installer
3. Optional: unlock with the TPM - ujust setup-luks-tpm-unlock"
            finding_change "home folders stored unencrypted" "encrypted with LUKS (needs a reinstall - manual)" ;;
        *)
            mark_skip "could not tell which device holds /var/home" ;;
    esac
    return 0
}

# ====================== KERNEL ARGUMENTS ======================
readonly _WEAK_KARGS=(mitigations=off nospectre_v1 nospectre_v2 nospectre_bhb nopti pti=off
    kpti=0 spectre_v2=off spectre_v2_user=off spectre_bhi=off spec_store_bypass_disable=off
    nospec_store_bypass_disable l1tf=off mds=off tsx_async_abort=off mmio_stale_data=off
    retbleed=off srbds=off gather_data_sampling=off reg_file_data_sampling=off
    spec_rstack_overflow=off)

_configured_kargs() {
    local k=""
    if [[ "${IS_OSTREE:-0}" -eq 1 ]]; then
        _have rpm-ostree || return 1
        k=$(timeout 30 rpm-ostree kargs 2>/dev/null) || return 1
        [[ -n "${k// /}" ]] || return 1
        printf '%s' "$k"
        return 0
    fi
    k=$(cat "$(_r /proc/cmdline)" 2>/dev/null) || return 1
    printf '%s' "$k"
}

check_kernel_args() {
    local configured running a w img=""
    local -a found=() vuln=() args=()
    configured=$(_configured_kargs || true)
    running=$(cat "$(_r /proc/cmdline)" 2>/dev/null || true)
    read -ra args <<< "$configured $running"
    for a in "${args[@]}"; do
        for w in "${_WEAK_KARGS[@]}"; do
            if [[ "$a" == "$w" ]] && [[ " ${found[*]} " != *" $a "* ]]; then
                found+=("$a")
            fi
        done
    done
    [[ ${#found[@]} -gt 0 ]] || check_note "No kernel argument turns CPU vulnerability protections off"
    if [[ ${#found[@]} -gt 0 ]]; then
        if grep -qsE "$(_join '|' "${found[@]}")" "$(_r /usr/lib/bootc/kargs.d)"/*.toml 2>/dev/null; then
            img="These arguments come (at least partly) from the system image itself (/usr/lib/bootc/kargs.d), so an update may bring them back."
        fi
        finding medium "CPU vulnerability protections are turned off" \
"The kernel is started with: ${found[*]}
This switches off protections against Spectre/Meltdown-style CPU flaws, which
let one program (or JavaScript in a web page) read memory it should not see,
such as passwords and session cookies. On current CPUs the gaming benefit is
usually a few percent at most. ${img}" \
"rpm-ostree kargs$(printf ' --delete-if-present=%s' "${found[@]}")
systemctl reboot" \
            fix_kargs_delete "${found[@]}"
        finding_change "kernel started with: ${found[*]}" "those arguments removed (CPU protections on)" \
            "$W_REBOOT" \
            "slightly slower|Some games may run a few percent slower. You can undo this if one does." \
            "$([[ -n $img ]] && echo "may come back|These arguments come from the system image, so an update may add them again.")"
        finding_affects \
            "performance|Some games may run a few percent slower with the protections on. You can undo this if one does."
        finding_keep_key "${found[@]}"
    fi

    local f v
    for f in "$(_r /sys/devices/system/cpu/vulnerabilities)"/*; do
        [[ -f "$f" ]] || continue
        v=$(cat "$f" 2>/dev/null || true)
        [[ "$v" == Vulnerable* ]] && vuln+=("${f##*/}: ${v}")
    done
    if [[ ${#vuln[@]} -gt 0 && ${#found[@]} -eq 0 ]]; then
        finding info "The CPU reports unmitigated vulnerabilities" \
"$(printf '%s\n' "${vuln[@]}")
Often this means the CPU microcode is outdated (fixed by a BIOS/UEFI update) or
that a protection is not available for this CPU." \
"Update your BIOS/UEFI from the board or laptop maker (or: fwupdmgr update)."
        finding_change "$(_join ', ' "${vuln[@]%%:*}") reported as vulnerable" "mitigated after a firmware/microcode update (manual)"
    fi
    return 0
}

# fix_kargs_delete ARG... — remove the kernel arguments not ticked as
# Expected (applies after a reboot).
fix_kargs_delete() {
    local del="" add="" a
    local -a list=() pick=()
    for a in "$@"; do list+=("$a" "$a" "$(ui_item "$a" "" medium "Some games may run a few percent slower without it.")" off); done
    UI_CHOOSE_TITLE="Which kernel arguments do you keep?" UI_CHOOSE_OK="Remove the others" \
        expected_pick pick "Which kernel arguments that turn CPU protections off do you keep?
$(_expected_pick_text "is removed (after a reboot)")" "${list[@]}" || return 1
    [[ ${#pick[@]} -gt 0 && -n "${pick[0]}" ]] || return 1
    for a in "${pick[@]}"; do
        del+=" --delete-if-present=$(_q "$a")"
        add+=" --append-if-missing=$(_q "$a")"
    done
    apply_change "rpm-ostree kargs${del}" "rpm-ostree kargs${add}" "" \
        "turn CPU vulnerability protections back on"
}

# ====================== ANTI-CHEAT READINESS ======================
# Easy Anti-Cheat for Linux v2 (ujust check-anticheat) on non-handheld gaming
# PCs checks four kernel arguments: lockdown=integrity, iommu.passthrough=0,
# intel_iommu=on, and sysctl.kernel.kexec_load_disabled=1 (taking effect after
# a reboot), with no conflicting IOMMU arguments and IOMMU enabled in firmware.
# Confidentiality lockdown is a stricter superset of integrity and is never
# removed automatically. Other checks in "ujust check-anticheat" (well-known
# MOKs, TPM 2.0, measured boot, signed kernel/modules, and BPF LSM) are left to
# ujust check-anticheat; Secure Boot is checked by check_secure_boot.
readonly _EAC_LOCKDOWN_KARG="lockdown=integrity"
readonly _EAC_CONF_LOCKDOWN_KARG="lockdown=confidentiality"
readonly _EAC_IOMMU_PT_KARG="iommu.passthrough=0"
readonly _EAC_INTEL_IOMMU_KARG="intel_iommu=on"
readonly _EAC_KEXEC_KARG="sysctl.kernel.kexec_load_disabled=1"
# Passthrough arguments can be removed automatically; *_iommu=off arguments
# are often hardware workarounds and are reported as manual-only.
readonly _EAC_PT_IOMMU_KARGS=(iommu=pt iommu.passthrough=1 amd_iommu=pt)
readonly _EAC_OFF_IOMMU_KARGS=(iommu=off amd_iommu=off intel_iommu=off)

# _lockdown_mode — the active kernel lockdown mode (none, integrity,
# confidentiality), empty when the kernel does not say.
_lockdown_mode() {
    sed -n 's/.*\[\([a-z]*\)\].*/\1/p' "$(_r /sys/kernel/security/lockdown)" 2>/dev/null | head -n1 || true
}

# _is_valve_hardware — Valve / Steam Deck hardware whose firmware does not
# fully support Secure Boot (enabling Secure Boot can stop it from booting,
# matching ujust check-anticheat).
_is_valve_hardware() {
    local vh vendor
    vh="$(_r /usr/libexec/hwsupport/valve-hardware)"
    if [[ -x "$vh" ]]; then
        "$vh" >/dev/null 2>&1 && return 0
    fi
    vendor=$(cat "$(_r /sys/class/dmi/id/sys_vendor)" 2>/dev/null || true)
    [[ "$vendor" == "Valve" ]]
}

# _is_handheld — supported handheld hardware (/usr/libexec/hwsupport/handheld-hardware),
# Valve vendor, or SMBIOS handheld chassis (30-32: tablet/convertible/detachable,
# matching ujust check-anticheat). Falls back to IS_DECK only when
# handheld-hardware is absent (so a desktop/HTPC running a Deck image where
# the helper exits non-zero is not treated as a handheld). Does not use
# USE_PORTABLE, which also covers laptops.
_is_handheld() {
    local hw vendor chassis_t has_hw=0
    hw="$(_r /usr/libexec/hwsupport/handheld-hardware)"
    if [[ -x "$hw" ]]; then
        has_hw=1
        "$hw" >/dev/null 2>&1 && return 0
    fi
    [[ "${CHASSIS:-}" == handset || "${CHASSIS:-}" == tablet ]] && return 0
    vendor=$(cat "$(_r /sys/class/dmi/id/sys_vendor)" 2>/dev/null || true)
    chassis_t=$(cat "$(_r /sys/class/dmi/id/chassis_type)" 2>/dev/null || true)
    [[ "$vendor" == "Valve" || "$chassis_t" =~ ^3[012]$ ]] && return 0
    [[ "$has_hw" -eq 0 && "${IS_DECK:-0}" -eq 1 ]]
}

_eac_sb_phrase() {
    if [[ "$1" == unknown ]]; then
        echo "Secure Boot state could not be determined"
    else
        echo "Secure Boot is $1"
    fi
}

_eac_sb_hint() {
    if [[ "$1" == unknown ]]; then
        echo "verify Secure Boot is on first; see the Secure Boot check"
    else
        echo "turn Secure Boot on first; see the Secure Boot check"
    fi
}

# _eac_iommu_hazard REMOVING_PT RECOVER_TEXT — build the IOMMU/DMA hazard note
# tailored to whether conflicting passthrough/disable args are being removed.
_eac_iommu_hazard() {
    local removing_pt="$1" recover="$2" pt_clause
    if [[ "$removing_pt" -eq 1 ]]; then
        pt_clause="Removing conflicting IOMMU passthrough/disable arguments drops the workaround for AMD dGPU amdgpu init failures (no display, Bazzite issue 6422) and affects VFIO setups (rd.driver.pre=vfio-pci, vfio_pci.ids=) that depend on iommu=pt."
    else
        pt_clause="Disabling IOMMU passthrough can trigger AMD dGPU amdgpu init failures (no display, Bazzite issue 6422) and affects VFIO setups (rd.driver.pre=vfio-pci, vfio_pci.ids=) that rely on passthrough."
    fi
    printf '%s %s %s' \
        "Enabling IOMMU with passthrough off changes how PCIe, USB, and Thunderbolt/dock devices access memory and can slightly affect I/O or game performance." \
        "$pt_clause" \
        "On a motherboard with a buggy ACPI DMAR table, intel_iommu=on can prevent booting — ${recover}"
}

check_anticheat_ready() {
    if [[ "$USE_GAMING" -ne 1 ]]; then
        mark_na "only checked when the PC is used for gaming"
        return 0
    fi
    local mode kexec kexec_sysctl running configured raw_configured="" sb sb_phrase sb_hint bad arg
    local has_cmdline=0 cmdline_unreadable=0 kargs_unreadable=0
    local no_sb=0 staged_lockdown_sb_off=0 staged_hh_lockdown=0 hh_lockdown_running=0 hh_lockdown_only_staged=0
    local block_reboot=0 no_iommu_hw=0 hh_lockdown=0 runtime_mismatch=0 can_kargs=0 handheld=0 valve_hw=0
    local has_lockdown=0 has_iommu_change=0 iommu_autofix=0 iommu_pt_removed=0 has_kexec=0
    local -a need=() drop=() manual_off=() manual_pt=() hh_staged_args=() sb_staged_args=() what=() pending=()

    mode=$(_lockdown_mode)
    kexec_sysctl="$(_r /proc/sys/kernel/kexec_load_disabled)"
    kexec=$(cat "$kexec_sysctl" 2>/dev/null || true)
    if [[ -r "$(_r /proc/cmdline)" ]]; then
        has_cmdline=1
        running=" $(cat "$(_r /proc/cmdline)" 2>/dev/null || true) "
    else
        running=" "
        cmdline_unreadable=1
        what+=("/proc/cmdline could not be read, so active kernel arguments could not be verified")
    fi
    if [[ "${IS_OSTREE:-0}" -eq 1 ]]; then
        if ! raw_configured=$(_configured_kargs) || [[ -z "${raw_configured// /}" ]]; then
            kargs_unreadable=1
            block_reboot=1
            raw_configured=""
            what+=("next-boot kernel arguments could not be read from rpm-ostree kargs, so staged changes (including any staged lockdown argument) cannot be verified")
        fi
    else
        raw_configured=$(_configured_kargs || true)
    fi
    configured=" ${raw_configured} "
    sb=$(_secure_boot_state)
    sb_phrase=$(_eac_sb_phrase "$sb")
    sb_hint=$(_eac_sb_hint "$sb")
    [[ "${IS_OSTREE:-0}" -eq 1 ]] && _have rpm-ostree && can_kargs=1
    _is_handheld && handheld=1
    _is_valve_hardware && valve_hw=1

    # 1. Kernel lockdown (integrity mode via lockdown=integrity; confidentiality
    # is a stricter superset and is kept intact). Handhelds should hold off on
    # lockdown (it breaks on-the-fly TDP controls).
    if [[ "$handheld" -eq 1 ]]; then
        if [[ "$has_cmdline" -eq 1 && "$running" == *" ${_EAC_LOCKDOWN_KARG} "* && ( "$kargs_unreadable" -eq 1 || "$configured" == *" ${_EAC_LOCKDOWN_KARG} "* ) && ( "$mode" == integrity || "$mode" == confidentiality ) ]]; then
            check_note "Kernel lockdown: ${mode} (${_EAC_LOCKDOWN_KARG})"
        else
            hh_lockdown=1
            if [[ "$kargs_unreadable" -eq 0 ]]; then
                [[ "$configured" == *" ${_EAC_LOCKDOWN_KARG} "* ]] && hh_staged_args+=("$_EAC_LOCKDOWN_KARG")
                [[ "$configured" == *" ${_EAC_CONF_LOCKDOWN_KARG} "* ]] && hh_staged_args+=("$_EAC_CONF_LOCKDOWN_KARG")
            fi
            for arg in "${hh_staged_args[@]}"; do
                if [[ "$has_cmdline" -eq 1 && "$running" == *" ${arg} "* ]]; then
                    hh_lockdown_running=1
                else
                    hh_lockdown_only_staged=1
                fi
            done
            if [[ ${#hh_staged_args[@]} -gt 0 ]]; then
                staged_hh_lockdown=1
                block_reboot=1
                local hh_state hh_sb_note=""
                if [[ "$hh_lockdown_running" -eq 1 && "$hh_lockdown_only_staged" -eq 0 ]]; then
                    if [[ "$mode" == confidentiality || "$mode" == integrity ]]; then
                        hh_state="is already active (mode '${mode}') and still configured for the next boot"
                    else
                        hh_state="is already on the running command line (mode '${mode:-unavailable}') and still configured for the next boot"
                    fi
                elif [[ "$hh_lockdown_running" -eq 1 ]]; then
                    hh_state="is active and/or staged for the next boot"
                else
                    hh_state="is already staged for the next boot"
                fi
                if [[ "$sb" != enabled ]]; then
                    if [[ "$valve_hw" -eq 1 ]]; then
                        hh_sb_note="; Valve/Steam Deck firmware does not support Secure Boot (do not enable Secure Boot)"
                    else
                        no_sb=1
                        staged_lockdown_sb_off=1
                        hh_sb_note=" while ${sb_phrase} (without Secure Boot it can stop MOK-signed drivers from loading)"
                    fi
                fi
                what+=("${hh_staged_args[*]} ${hh_state}${hh_sb_note} — remove it before rebooting; on handhelds lockdown breaks on-the-fly TDP controls")
            elif [[ "$has_cmdline" -eq 1 && "$running" == *" ${_EAC_LOCKDOWN_KARG} "* && ( "$mode" == integrity || "$mode" == confidentiality ) ]]; then
                what+=("${_EAC_LOCKDOWN_KARG} is active on this boot (mode '${mode}'), but has been removed from next-boot kernel arguments — this tool will not add lockdown back on a handheld (it breaks on-the-fly TDP controls)")
            elif [[ "$mode" == integrity || "$mode" == confidentiality ]]; then
                if [[ "$has_cmdline" -eq 0 ]]; then
                    what+=("kernel lockdown is in '${mode}' mode, but /proc/cmdline could not be read to verify ${_EAC_LOCKDOWN_KARG} — this tool will not change lockdown on a handheld (it breaks on-the-fly TDP controls)")
                else
                    what+=("kernel lockdown is active ('${mode}') without ${_EAC_LOCKDOWN_KARG} on the kernel command line — this tool will not change lockdown on a handheld (it breaks on-the-fly TDP controls)")
                fi
            elif [[ "$has_cmdline" -eq 1 && ( "$running" == *" ${_EAC_LOCKDOWN_KARG} "* || "$running" == *" ${_EAC_CONF_LOCKDOWN_KARG} "* ) ]]; then
                what+=("a lockdown argument is on the running kernel command line, but kernel lockdown mode is '${mode:-unavailable}' — this tool will not change lockdown on a handheld (it breaks on-the-fly TDP controls)")
            else
                what+=("kernel lockdown is off (mode '${mode:-unavailable}') — handheld users should hold off on enabling lockdown for now (it breaks on-the-fly TDP controls); this tool will not change it on a handheld")
            fi
        fi
    else
        # Detect any newly staged lockdown argument while Secure Boot is not
        # enabled (rebooting through MOK Manager to enroll keys would boot into
        # lockdown without Secure Boot and can stop MOK-signed drivers loading).
        if [[ "$sb" != enabled && "$kargs_unreadable" -eq 0 ]]; then
            for arg in "$_EAC_LOCKDOWN_KARG" "$_EAC_CONF_LOCKDOWN_KARG"; do
                if [[ "$configured" == *" ${arg} "* && ( "$has_cmdline" -eq 0 || "$running" != *" ${arg} "* ) ]]; then
                    sb_staged_args+=("$arg")
                fi
            done
            if [[ ${#sb_staged_args[@]} -gt 0 ]]; then
                staged_lockdown_sb_off=1
                block_reboot=1
            fi
        fi

        local staged_int_reported=0
        if [[ "$running" == *" ${_EAC_LOCKDOWN_KARG} "* ]]; then
            if [[ "$kargs_unreadable" -eq 0 && "$configured" != *" ${_EAC_LOCKDOWN_KARG} "* ]]; then
                if [[ "$sb" != enabled ]]; then
                    no_sb=1
                    what+=("${_EAC_LOCKDOWN_KARG} was removed from next-boot kernel arguments, and ${sb_phrase} (${sb_hint})")
                else
                    need+=("$_EAC_LOCKDOWN_KARG")
                    what+=("${_EAC_LOCKDOWN_KARG} is missing from the next-boot kernel arguments")
                fi
            elif [[ "$mode" == integrity || "$mode" == confidentiality ]]; then
                check_note "Kernel lockdown: ${mode} (${_EAC_LOCKDOWN_KARG})"
            else
                # Already configured: never push a no-op append whose undo
                # would delete the user's pre-existing lockdown=integrity.
                runtime_mismatch=$((runtime_mismatch + 1))
                if [[ -z "$mode" ]]; then
                    what+=("${_EAC_LOCKDOWN_KARG} is configured, but /sys/kernel/security/lockdown could not be read (lockdown mode is 'unavailable')")
                else
                    what+=("${_EAC_LOCKDOWN_KARG} is configured, but the active kernel lockdown mode is '${mode}' (expected 'integrity' or 'confidentiality')")
                fi
            fi
        elif [[ "$kargs_unreadable" -eq 0 && "$configured" == *" ${_EAC_LOCKDOWN_KARG} "* ]]; then
            if [[ "$sb" != enabled ]]; then
                no_sb=1
                staged_int_reported=1
                what+=("${_EAC_LOCKDOWN_KARG} is staged for the next boot, but ${sb_phrase} (remove the staged lockdown argument before rebooting to enable Secure Boot so MOK-signed drivers keep loading; see the Secure Boot check)")
            else
                pending+=("kernel lockdown")
            fi
        elif [[ "$sb" != enabled ]]; then
            # Without Secure Boot (or when shim validation is disabled) the
            # kernel does not trust Machine Owner Keys, so lockdown could stop
            # MOK-signed drivers (NVIDIA/akmods) from loading - and EAC needs
            # Secure Boot anyway. Secure Boot comes first.
            no_sb=1
            if [[ "$has_cmdline" -eq 0 ]]; then
                what+=("${_EAC_LOCKDOWN_KARG} is not in the next-boot kernel arguments (the running command line could not be read), and ${sb_phrase} (${sb_hint})")
            elif [[ "$mode" == integrity || "$mode" == confidentiality ]]; then
                what+=("${_EAC_LOCKDOWN_KARG} is missing from kernel arguments (active mode '${mode}'), and ${sb_phrase} (${sb_hint})")
            else
                what+=("kernel lockdown is off, and ${sb_phrase} (${sb_hint})")
            fi
        else
            need+=("$_EAC_LOCKDOWN_KARG")
            if [[ "$has_cmdline" -eq 0 ]]; then
                what+=("${_EAC_LOCKDOWN_KARG} is not in the next-boot kernel arguments (the running command line could not be read)")
            elif [[ "$mode" == integrity || "$mode" == confidentiality ]]; then
                what+=("${_EAC_LOCKDOWN_KARG} is not on the kernel command line (active mode '${mode}'; Easy Anti-Cheat requires ${_EAC_LOCKDOWN_KARG})")
            else
                what+=("kernel lockdown is off (mode '${mode:-unavailable}'; integrity needed)")
            fi
        fi

        if [[ "$staged_lockdown_sb_off" -eq 1 && " ${sb_staged_args[*]} " == *" ${_EAC_CONF_LOCKDOWN_KARG} "* ]]; then
            no_sb=1
            if [[ "$staged_int_reported" -eq 0 ]]; then
                what+=("${_EAC_CONF_LOCKDOWN_KARG} is staged for the next boot (running mode '${mode:-unavailable}'), but ${sb_phrase} (remove the staged lockdown argument before rebooting to enable Secure Boot so MOK-signed drivers keep loading; see the Secure Boot check)")
            fi
        fi
    fi

    # 2. IOMMU (not required on handheld devices).
    if [[ "$handheld" -eq 1 ]]; then
        check_note "IOMMU: not required on handheld devices"
    else
        local iommu_kargs_active=1
        [[ "$has_cmdline" -eq 0 ]] && iommu_kargs_active=0
        for bad in "${_EAC_OFF_IOMMU_KARGS[@]}"; do
            if [[ "$running" == *" ${bad} "* ]]; then
                iommu_kargs_active=0
                if [[ "$kargs_unreadable" -eq 1 || "$configured" == *" ${bad} "* ]]; then
                    manual_off+=("$bad")
                    what+=("IOMMU is explicitly disabled (${bad}; not removed automatically because it is often a hardware workaround)")
                else
                    pending+=("remove ${bad}")
                fi
            elif [[ "$kargs_unreadable" -eq 0 && "$configured" == *" ${bad} "* ]]; then
                iommu_kargs_active=0
                manual_off+=("$bad")
                what+=("IOMMU-disable argument is staged for the next boot (${bad}; not removed automatically)")
            fi
        done
        for bad in "${_EAC_PT_IOMMU_KARGS[@]}"; do
            if [[ "$running" == *" ${bad} "* ]]; then
                iommu_kargs_active=0
                if [[ "$kargs_unreadable" -eq 1 || "$configured" == *" ${bad} "* ]]; then
                    if [[ ${#manual_off[@]} -gt 0 ]]; then
                        manual_pt+=("$bad")
                        what+=("conflicting IOMMU passthrough argument is set (${bad}; left manual alongside ${manual_off[*]})")
                    else
                        drop+=("$bad"); what+=("conflicting IOMMU passthrough argument is set (${bad})")
                    fi
                else
                    pending+=("remove ${bad}")
                fi
            elif [[ "$kargs_unreadable" -eq 0 && "$configured" == *" ${bad} "* ]]; then
                iommu_kargs_active=0
                if [[ ${#manual_off[@]} -gt 0 ]]; then
                    manual_pt+=("$bad")
                    what+=("conflicting IOMMU passthrough argument is staged for the next boot (${bad}; left manual alongside ${manual_off[*]})")
                else
                    drop+=("$bad"); what+=("conflicting IOMMU passthrough argument is staged for the next boot (${bad})")
                fi
            fi
        done
        # If an explicit *_iommu=off argument is still configured, keep all
        # IOMMU changes manual so the fix cannot remove a hardware workaround
        # or hang the next boot.
        if [[ ${#manual_off[@]} -eq 0 ]]; then
            if [[ "$running" == *" ${_EAC_IOMMU_PT_KARG} "* ]]; then
                if [[ "$kargs_unreadable" -eq 0 && "$configured" != *" ${_EAC_IOMMU_PT_KARG} "* ]]; then
                    need+=("$_EAC_IOMMU_PT_KARG"); what+=("${_EAC_IOMMU_PT_KARG} is missing from the next-boot kernel arguments")
                else
                    check_note "IOMMU passthrough is disabled (${_EAC_IOMMU_PT_KARG})"
                fi
            elif [[ "$kargs_unreadable" -eq 0 && "$configured" == *" ${_EAC_IOMMU_PT_KARG} "* ]]; then
                iommu_kargs_active=0
                pending+=("IOMMU passthrough off")
            else
                iommu_kargs_active=0
                need+=("$_EAC_IOMMU_PT_KARG")
                if [[ "$has_cmdline" -eq 0 ]]; then
                    what+=("${_EAC_IOMMU_PT_KARG} is not in the next-boot kernel arguments (the running command line could not be read)")
                else
                    what+=("IOMMU passthrough is not disabled (${_EAC_IOMMU_PT_KARG} missing)")
                fi
            fi
            if [[ "$running" == *" ${_EAC_INTEL_IOMMU_KARG} "* ]]; then
                if [[ "$kargs_unreadable" -eq 0 && "$configured" != *" ${_EAC_INTEL_IOMMU_KARG} "* ]]; then
                    need+=("$_EAC_INTEL_IOMMU_KARG"); what+=("${_EAC_INTEL_IOMMU_KARG} is missing from the next-boot kernel arguments")
                else
                    check_note "Intel IOMMU is enabled (${_EAC_INTEL_IOMMU_KARG})"
                fi
            elif [[ "$kargs_unreadable" -eq 0 && "$configured" == *" ${_EAC_INTEL_IOMMU_KARG} "* ]]; then
                iommu_kargs_active=0
                pending+=("Intel IOMMU on")
            else
                iommu_kargs_active=0
                need+=("$_EAC_INTEL_IOMMU_KARG")
                if [[ "$has_cmdline" -eq 0 ]]; then
                    what+=("${_EAC_INTEL_IOMMU_KARG} is not in the next-boot kernel arguments (the running command line could not be read)")
                else
                    what+=("Intel IOMMU is not enabled (${_EAC_INTEL_IOMMU_KARG} missing)")
                fi
            fi
            if [[ -d "$(_r /sys/class/iommu)" ]] && ! compgen -G "$(_r /sys/class/iommu)/*" >/dev/null; then
                if [[ "$iommu_kargs_active" -eq 1 ]]; then
                    no_iommu_hw=1
                    if grep -qs GenuineIntel "$(_r /proc/cpuinfo)" 2>/dev/null; then
                        what+=("IOMMU is not active in hardware (enable VT-d in your UEFI/BIOS setup)")
                    else
                        what+=("IOMMU is not active in hardware (enable IOMMU / AMD-Vi in your UEFI/BIOS setup)")
                    fi
                elif [[ "$block_reboot" -eq 1 ]]; then
                    if [[ "$staged_lockdown_sb_off" -eq 1 ]]; then
                        check_note "IOMMU is not active under /sys/class/iommu: after removing the staged lockdown argument and enabling Secure Boot, make sure VT-d (Intel) or IOMMU / AMD-Vi (AMD) is enabled in UEFI/BIOS"
                    else
                        check_note "IOMMU is not active under /sys/class/iommu: verify next-boot kernel arguments with rpm-ostree kargs and check VT-d (Intel) or IOMMU / AMD-Vi (AMD) in UEFI/BIOS before rebooting"
                    fi
                elif [[ "$has_cmdline" -eq 0 ]]; then
                    check_note "IOMMU is not active under /sys/class/iommu (active boot arguments could not be read from /proc/cmdline; verify VT-d or AMD-Vi in UEFI/BIOS once booted with the IOMMU arguments)"
                elif [[ ${#need[@]} -eq 0 && ${#drop[@]} -eq 0 ]]; then
                    check_note "IOMMU is not active yet: after rebooting, make sure VT-d (Intel) or IOMMU / AMD-Vi (AMD) is enabled in UEFI/BIOS"
                fi
            fi
        fi
    fi

    local hh_lock_adj="staged"
    [[ "$hh_lockdown_running" -eq 1 && "$hh_lockdown_only_staged" -eq 0 ]] && hh_lock_adj="configured"

    # 3. Kexec disabled (sysctl.kernel.kexec_load_disabled=1; a missing sysctl
    # file means the kernel was built without kexec support).
    if [[ "$running" == *" ${_EAC_KEXEC_KARG} "* ]]; then
        if [[ "$kargs_unreadable" -eq 0 && "$configured" != *" ${_EAC_KEXEC_KARG} "* ]]; then
            need+=("$_EAC_KEXEC_KARG"); what+=("${_EAC_KEXEC_KARG} is missing from the next-boot kernel arguments")
        elif [[ ! -e "$kexec_sysctl" ]]; then
            check_note "kexec is disabled (not supported by this kernel; ${_EAC_KEXEC_KARG})"
        elif [[ "$kexec" == 1 ]]; then
            check_note "kexec is disabled (${_EAC_KEXEC_KARG})"
        else
            # Already configured: do not push a no-op append whose undo
            # would delete the user's pre-existing kexec karg.
            runtime_mismatch=$((runtime_mismatch + 1))
            if [[ "$kexec" == 0 ]]; then
                if [[ "$staged_hh_lockdown" -eq 1 ]]; then
                    what+=("${_EAC_KEXEC_KARG} is configured, but kernel.kexec_load_disabled is still 0 (check /etc/sysctl.d overrides; remove the ${hh_lock_adj} lockdown argument before rebooting so handheld TDP controls keep working)")
                elif [[ "$staged_lockdown_sb_off" -eq 1 ]]; then
                    what+=("${_EAC_KEXEC_KARG} is configured, but kernel.kexec_load_disabled is still 0 (check /etc/sysctl.d overrides; remove the staged lockdown argument before rebooting)")
                elif [[ "$kargs_unreadable" -eq 1 ]]; then
                    what+=("${_EAC_KEXEC_KARG} is on the running command line, but kernel.kexec_load_disabled is still 0 (check /etc/sysctl.d overrides and verify rpm-ostree kargs before rebooting)")
                else
                    what+=("${_EAC_KEXEC_KARG} is configured, but kernel.kexec_load_disabled is still 0 (check /etc/sysctl.d overrides or reboot)")
                fi
            else
                what+=("${_EAC_KEXEC_KARG} is configured, but /proc/sys/kernel/kexec_load_disabled could not be read (value '${kexec:-unavailable}')")
            fi
        fi
    elif [[ "$kargs_unreadable" -eq 0 && "$configured" == *" ${_EAC_KEXEC_KARG} "* ]]; then
        pending+=("kexec off")
    else
        need+=("$_EAC_KEXEC_KARG")
        if [[ "$has_cmdline" -eq 0 ]]; then
            what+=("${_EAC_KEXEC_KARG} is not in the next-boot kernel arguments (the running command line could not be read)")
        elif [[ "$kexec" == 1 || ! -e "$kexec_sysctl" ]]; then
            what+=("${_EAC_KEXEC_KARG} is not on the kernel command line (required by Easy Anti-Cheat)")
        else
            what+=("kexec is allowed (kernel.kexec_load_disabled = ${kexec:-unavailable})")
        fi
    fi

    if [[ ${#pending[@]} -gt 0 ]]; then
        if [[ "$staged_hh_lockdown" -eq 1 ]]; then
            check_note "Staged for the next boot (remove the ${hh_lock_adj} lockdown argument before rebooting so handheld TDP controls keep working): $(_join ', ' "${pending[@]}")"
        elif [[ "$staged_lockdown_sb_off" -eq 1 ]]; then
            check_note "Staged for the next boot (remove the staged lockdown argument before rebooting to enable Secure Boot): $(_join ', ' "${pending[@]}")"
        elif [[ "$kargs_unreadable" -eq 1 ]]; then
            check_note "Next-boot kernel arguments could not be verified: $(_join ', ' "${pending[@]}")"
        elif [[ "$has_cmdline" -eq 0 ]]; then
            check_note "Present in next-boot kernel arguments (running /proc/cmdline unreadable): $(_join ', ' "${pending[@]}")"
        else
            check_note "Set, takes effect after a reboot: $(_join ', ' "${pending[@]}")"
        fi
    fi
    [[ ${#need[@]} -gt 0 || ${#drop[@]} -gt 0 || ${#manual_off[@]} -gt 0 || $no_sb -eq 1 || $no_iommu_hw -eq 1 || $hh_lockdown -eq 1 || $runtime_mismatch -gt 0 || $cmdline_unreadable -eq 1 || $kargs_unreadable -eq 1 || $staged_lockdown_sb_off -eq 1 ]] || return 0

    [[ " ${need[*]} " == *" ${_EAC_LOCKDOWN_KARG} "* ]] && has_lockdown=1
    [[ " ${need[*]} " == *" ${_EAC_KEXEC_KARG} "* ]] && has_kexec=1
    if [[ " ${need[*]} " == *" ${_EAC_IOMMU_PT_KARG} "* || " ${need[*]} " == *" ${_EAC_INTEL_IOMMU_KARG} "* || ${#drop[@]} -gt 0 ]]; then
        has_iommu_change=1
        [[ "$can_kargs" -eq 1 && "$block_reboot" -eq 0 ]] && iommu_autofix=1
    fi
    [[ ${#drop[@]} -gt 0 || ${#manual_off[@]} -gt 0 || ${#manual_pt[@]} -gt 0 ]] && iommu_pt_removed=1
    [[ ${#manual_off[@]} -gt 0 || ${#manual_pt[@]} -gt 0 ]] && has_iommu_change=1

    local iommu_recover="" iommu_hazard=""
    if [[ "$has_iommu_change" -eq 1 ]]; then
        if [[ "$iommu_autofix" -eq 1 ]]; then
            iommu_recover="choose the previous ostree entry in the boot menu (or run --undo) to roll back."
        elif [[ "$can_kargs" -eq 1 ]]; then
            iommu_recover="choose the previous ostree entry in the boot menu to roll back."
        else
            iommu_recover="boot the previous bootloader entry (or edit the kernel command line at boot) to recover."
        fi
        iommu_hazard=$(_eac_iommu_hazard "$iommu_pt_removed" "$iommu_recover")
    fi

    local why="" manual="" n=${#what[@]}
    local -a why_parts=()
    [[ "$cmdline_unreadable" -eq 1 ]] && why_parts+=("/proc/cmdline could not be read, so active boot arguments cannot be verified.")
    [[ "$kargs_unreadable" -eq 1 ]] && why_parts+=("rpm-ostree kargs could not be read, so next-boot kernel arguments (including any staged lockdown argument) are unknown; automatic kernel-argument edits and reboot instructions are withheld until rpm-ostree kargs succeeds.")
    if [[ "$staged_hh_lockdown" -eq 1 ]]; then
        if [[ "$hh_lockdown_running" -eq 1 && "$hh_lockdown_only_staged" -eq 0 ]]; then
            why_parts+=("A lockdown argument (${hh_staged_args[*]}) is already active/configured in the next-boot kernel arguments on this handheld; lockdown breaks on-the-fly TDP controls, so other kernel-argument changes are left manual until it is removed before rebooting.")
        elif [[ "$hh_lockdown_running" -eq 1 ]]; then
            why_parts+=("Lockdown arguments (${hh_staged_args[*]}) are active and/or staged in the next-boot kernel arguments on this handheld; lockdown breaks on-the-fly TDP controls, so other kernel-argument changes are left manual until they are removed before rebooting.")
        else
            why_parts+=("A lockdown argument (${hh_staged_args[*]}) is already staged in the next-boot kernel arguments on a handheld; rebooting now would activate lockdown and break on-the-fly TDP controls, so other kernel-argument changes are left manual until the staged lockdown argument is removed.")
        fi
    elif [[ "$staged_lockdown_sb_off" -eq 1 ]]; then
        why_parts+=("A lockdown argument (${sb_staged_args[*]}) is staged in the next-boot kernel arguments while ${sb_phrase}; rebooting now (including through MOK Manager to enroll Secure Boot keys) would activate lockdown without Secure Boot and can stop MOK-signed drivers from loading, so remove it first before rebooting.")
    fi
    [[ "$has_lockdown" -eq 1 ]] && why_parts+=("Lockdown also hardens the PC: even root can no longer change the running kernel (raw memory access, unsigned modules).")
    [[ "$hh_lockdown" -eq 1 && "$staged_hh_lockdown" -eq 0 ]] && why_parts+=("On handheld devices, enabling kernel lockdown currently breaks on-the-fly TDP controls, so this tool does not add lockdown=integrity automatically.")
    if [[ ${#manual_off[@]} -gt 0 ]]; then
        why_parts+=("Because ${manual_off[*]} is configured (often to work around hardware that fails to boot or initialize display with IOMMU on), IOMMU kernel arguments are left for you to change by hand.")
    elif [[ "$has_iommu_change" -eq 1 ]]; then
        why_parts+=("With IOMMU enabled and passthrough off, devices use DMA remapping instead of direct memory access (also make sure VT-d or AMD-Vi is enabled in your UEFI/BIOS; intel_iommu=on is ignored on AMD CPUs).")
    elif [[ "$no_iommu_hw" -eq 1 ]]; then
        why_parts+=("The IOMMU kernel arguments are active, but no IOMMU device appears under /sys/class/iommu, so firmware virtualization/IOMMU support is still off.")
    fi
    [[ "$has_kexec" -eq 1 ]] && why_parts+=("With kexec off, nothing can swap in another kernel without a real reboot.")
    [[ "$runtime_mismatch" -gt 0 ]] && why_parts+=("One or more required arguments are already configured but the running kernel did not report the expected active state; no redundant kernel-argument edit is offered so undo cannot remove an existing setting.")
    why=$(_join ' ' "${why_parts[@]}")

    [[ $kargs_unreadable -eq 1 ]] && manual+="Check next-boot kernel arguments with 'rpm-ostree kargs' (and verify no lockdown argument is staged while Secure Boot is off) before rebooting."$'\n'
    if [[ "$staged_hh_lockdown" -eq 1 ]]; then
        if [[ "$can_kargs" -eq 1 ]]; then
            manual+="Remove the ${hh_lock_adj} lockdown argument before rebooting so handheld TDP controls keep working:"$'\n'
            manual+="rpm-ostree kargs$(printf ' --delete-if-present=%s' "${hh_staged_args[@]}")"$'\n'
        else
            manual+="Remove the ${hh_lock_adj} lockdown argument (${hh_staged_args[*]}) from your bootloader configuration before rebooting so handheld TDP controls keep working."$'\n'
        fi
    elif [[ "$staged_lockdown_sb_off" -eq 1 ]]; then
        if [[ "$can_kargs" -eq 1 ]]; then
            manual+="Remove the staged lockdown argument before rebooting to enroll Bazzite's key or enable Secure Boot:"$'\n'
            manual+="rpm-ostree kargs$(printf ' --delete-if-present=%s' "${sb_staged_args[@]}")"$'\n'
        else
            manual+="Remove the staged lockdown argument (${sb_staged_args[*]}) from your bootloader configuration before rebooting to enroll Bazzite's key or enable Secure Boot."$'\n'
        fi
    fi
    if [[ $no_sb -eq 1 && $valve_hw -eq 0 ]]; then
        if [[ "$sb" == unknown ]]; then
            manual+="Verify Secure Boot is enabled in the firmware (UEFI) settings and Bazzite's key is enrolled (ujust enroll-secure-boot-key); then run this check again."$'\n'
        else
            manual+="Turn Secure Boot on in the firmware (UEFI) settings and enroll Bazzite's key (ujust enroll-secure-boot-key); then run this check again."$'\n'
        fi
    fi
    [[ $hh_lockdown -eq 1 && "$staged_hh_lockdown" -eq 0 ]] && manual+="Hold off on enabling kernel lockdown on handhelds until Bazzite supports TDP control with lockdown."$'\n'
    if [[ $no_iommu_hw -eq 1 ]]; then
        if [[ "$staged_lockdown_sb_off" -eq 1 ]]; then
            manual+="After removing the staged lockdown argument, enable VT-d (Intel) or IOMMU / AMD-Vi (AMD) in your UEFI/BIOS setup while enabling Secure Boot."$'\n'
        elif [[ "$kargs_unreadable" -eq 1 ]]; then
            manual+="Enable VT-d (Intel) or IOMMU / AMD-Vi (AMD) in your UEFI/BIOS setup once you have verified rpm-ostree kargs."$'\n'
        else
            manual+="Enable VT-d (Intel) or IOMMU / AMD-Vi (AMD) in your UEFI/BIOS setup, then reboot."$'\n'
        fi
    fi
    if [[ $runtime_mismatch -gt 0 ]]; then
        if [[ "$staged_hh_lockdown" -eq 1 ]]; then
            manual+="Check /sys/kernel/security/lockdown, /proc/sys/kernel/kexec_load_disabled, and any /etc/sysctl.d overrides (remove the ${hh_lock_adj} lockdown argument before rebooting)."$'\n'
        elif [[ "$staged_lockdown_sb_off" -eq 1 ]]; then
            manual+="Check /sys/kernel/security/lockdown, /proc/sys/kernel/kexec_load_disabled, and any /etc/sysctl.d overrides (remove the staged lockdown argument before rebooting)."$'\n'
        elif [[ "$kargs_unreadable" -eq 1 ]]; then
            manual+="Check /sys/kernel/security/lockdown, /proc/sys/kernel/kexec_load_disabled, /etc/sysctl.d overrides, and rpm-ostree kargs before rebooting."$'\n'
        else
            manual+="Check /sys/kernel/security/lockdown, /proc/sys/kernel/kexec_load_disabled, and any /etc/sysctl.d overrides, then reboot."$'\n'
        fi
    fi
    if [[ ${#manual_off[@]} -gt 0 ]]; then
        local -a manual_del=("${manual_off[@]}" "${manual_pt[@]}")
        if [[ "$staged_lockdown_sb_off" -eq 1 ]]; then
            manual+="Remove the staged lockdown argument before rebooting. "
        elif [[ "$kargs_unreadable" -eq 1 ]]; then
            manual+="Verify next-boot kernel arguments with rpm-ostree kargs before rebooting. "
        fi
        if [[ "$can_kargs" -eq 1 ]]; then
            manual+="If your hardware works with IOMMU enabled, remove the conflicting arguments and add the IOMMU arguments yourself:"$'\n'
            manual+="rpm-ostree kargs$(printf ' --delete-if-present=%s' "${manual_del[@]}") --append-if-missing=${_EAC_IOMMU_PT_KARG} --append-if-missing=${_EAC_INTEL_IOMMU_KARG}"$'\n'
        else
            manual+="If your hardware works with IOMMU enabled, remove (${manual_del[*]}) and add (${_EAC_IOMMU_PT_KARG} ${_EAC_INTEL_IOMMU_KARG}) in your bootloader configuration."$'\n'
        fi
        manual+="Warning: ${iommu_hazard}"$'\n'
    fi
    if [[ ${#need[@]} -gt 0 || ${#drop[@]} -gt 0 ]]; then
        if [[ "$can_kargs" -eq 1 ]]; then
            if [[ "$staged_hh_lockdown" -eq 1 ]]; then
                manual+="After removing the ${hh_lock_adj} lockdown argument (${hh_staged_args[*]}), run:"$'\n'
                manual+="rpm-ostree kargs"
                [[ ${#drop[@]} -gt 0 ]] && manual+="$(printf ' --delete-if-present=%s' "${drop[@]}")"
                [[ ${#need[@]} -gt 0 ]] && manual+="$(printf ' --append-if-missing=%s' "${need[@]}")"
                manual+=$'\n'
            elif [[ "$staged_lockdown_sb_off" -eq 1 ]]; then
                manual+="After removing the staged lockdown argument (${sb_staged_args[*]}) and enabling Secure Boot, run:"$'\n'
                manual+="rpm-ostree kargs"
                [[ ${#drop[@]} -gt 0 ]] && manual+="$(printf ' --delete-if-present=%s' "${drop[@]}")"
                [[ ${#need[@]} -gt 0 ]] && manual+="$(printf ' --append-if-missing=%s' "${need[@]}")"
                manual+=$'\n'
            elif [[ "$kargs_unreadable" -eq 1 ]]; then
                manual+="Once 'rpm-ostree kargs' is readable (and safe to boot with Secure Boot), update any missing kernel arguments:"$'\n'
                manual+="rpm-ostree kargs"
                [[ ${#drop[@]} -gt 0 ]] && manual+="$(printf ' --delete-if-present=%s' "${drop[@]}")"
                [[ ${#need[@]} -gt 0 ]] && manual+="$(printf ' --append-if-missing=%s' "${need[@]}")"
                manual+=$'\n'
            else
                manual+="rpm-ostree kargs"
                [[ ${#drop[@]} -gt 0 ]] && manual+="$(printf ' --delete-if-present=%s' "${drop[@]}")"
                [[ ${#need[@]} -gt 0 ]] && manual+="$(printf ' --append-if-missing=%s' "${need[@]}")"
                manual+=$'\n'"systemctl reboot"$'\n'
            fi
        else
            if [[ "$staged_hh_lockdown" -eq 1 ]]; then
                manual+="This system does not use rpm-ostree; remove the ${hh_lock_adj} lockdown argument (${hh_staged_args[*]}) first, then update your bootloader kernel arguments:"$'\n'
            elif [[ "$staged_lockdown_sb_off" -eq 1 ]]; then
                manual+="This system does not use rpm-ostree; remove the staged lockdown argument (${sb_staged_args[*]}) and enable Secure Boot first, then update your bootloader kernel arguments:"$'\n'
            else
                manual+="This system does not use rpm-ostree; update your bootloader kernel arguments and reboot:"$'\n'
            fi
            [[ ${#need[@]} -gt 0 ]] && manual+="  add: ${need[*]}"$'\n'
            [[ ${#drop[@]} -gt 0 ]] && manual+="  remove: ${drop[*]}"$'\n'
        fi
        [[ "$has_iommu_change" -eq 1 && ${#manual_off[@]} -eq 0 ]] && manual+="Warning: ${iommu_hazard}"$'\n'
    fi
    manual+="Check afterwards with: ujust check-anticheat"

    local -a fixargs=()
    if [[ "$can_kargs" -eq 1 && "$block_reboot" -eq 0 && ( ${#need[@]} -gt 0 || ${#drop[@]} -gt 0 ) ]]; then
        fixargs=(fix_anticheat_kargs)
        for bad in "${drop[@]}"; do fixargs+=("delete:${bad}"); done
        fixargs+=("${need[@]}")
    fi

    local title_tail="${n} kernel setting(s) missing"
    if [[ ${#need[@]} -eq 0 && ${#drop[@]} -eq 0 && ${#manual_off[@]} -eq 0 && $no_sb -eq 0 && $hh_lockdown -eq 0 && $staged_lockdown_sb_off -eq 0 ]]; then
        if [[ $no_iommu_hw -eq 1 && $runtime_mismatch -eq 0 && $cmdline_unreadable -eq 0 && $kargs_unreadable -eq 0 ]]; then
            title_tail="${n} setting(s) missing"
        else
            title_tail="${n} item(s) need attention"
        fi
    fi

    finding low "Games using Easy Anti-Cheat for Linux may refuse to start: ${title_tail}" \
"Easy Anti-Cheat's Linux v2 readiness check (ujust check-anticheat) fails on:
$(printf -- '- %s\n' "${what[@]}")
${why}" \
"$manual" "${fixargs[@]}"
    # What is missing: something else missing counts again.
    finding_keep_key "${what[@]}"

    # F_WARN is only rendered by the dashboard/reports when an automatic fix is
    # offered (manual-only findings carry their warnings in F_DETAIL/F_MANUAL).
    local -a fwarns=()
    if [[ ${#fixargs[@]} -gt 0 ]]; then
        fwarns+=("$W_REBOOT")
        if [[ "$has_lockdown" -eq 1 ]]; then
            fwarns+=("lockdown limits|With lockdown, kernel modules not signed with an enrolled key no longer load, hibernation (suspend to disk) is turned off, and tools that write CPU registers or raw memory (undervolting and some overclocking or RGB tools) stop working. Sleep (suspend to RAM) keeps working.")
        fi
        if [[ "$iommu_autofix" -eq 1 ]]; then
            fwarns+=("IOMMU and DMA|${iommu_hazard}")
        fi
        if [[ "$has_kexec" -eq 1 ]]; then
            fwarns+=("no kexec|kdump crash dumps and fast reboots with 'systemctl kexec' stop working.")
        fi
    fi

    local after=""
    if [[ ${#fixargs[@]} -eq 0 ]]; then
        local -a mafter=()
        [[ $cmdline_unreadable -eq 1 ]] && mafter+=("readable /proc/cmdline to verify active kernel arguments (manual)")
        [[ $kargs_unreadable -eq 1 ]] && mafter+=("readable rpm-ostree kargs to verify next-boot kernel arguments (manual)")
        if [[ $staged_hh_lockdown -eq 1 ]]; then
            mafter+=("${hh_lock_adj} lockdown removed on handheld before rebooting (manual)")
        elif [[ $staged_lockdown_sb_off -eq 1 ]]; then
            mafter+=("remove staged lockdown (${sb_staged_args[*]}), then enable Secure Boot (manual)")
        elif [[ $no_sb -eq 1 && $valve_hw -eq 0 ]]; then
            mafter+=("Secure Boot on, then lockdown=integrity (manual)")
        fi
        [[ $hh_lockdown -eq 1 && $staged_hh_lockdown -eq 0 ]] && mafter+=("hold off on lockdown on handhelds (manual)")
        [[ $no_iommu_hw -eq 1 ]] && mafter+=("IOMMU enabled in UEFI/BIOS (manual)")
        if [[ $runtime_mismatch -gt 0 ]]; then
            if [[ "$block_reboot" -eq 1 ]]; then
                mafter+=("kernel/sysctl runtime state verified before booting (manual)")
            else
                mafter+=("kernel/sysctl runtime state verified and rebooted (manual)")
            fi
        fi
        if [[ ${#manual_off[@]} -gt 0 ]]; then
            local -a manual_del=("${manual_off[@]}" "${manual_pt[@]}")
            mafter+=("remove ${manual_del[*]} and enable IOMMU if hardware supports it (manual)")
        fi
        if [[ ${#need[@]} -gt 0 || ${#drop[@]} -gt 0 ]]; then
            if [[ "$staged_hh_lockdown" -eq 1 ]]; then
                mafter+=("remaining kernel arguments applied after removing ${hh_lock_adj} lockdown (manual)")
            elif [[ "$staged_lockdown_sb_off" -eq 1 ]]; then
                mafter+=("remaining kernel arguments applied after removing staged lockdown and enabling Secure Boot (manual)")
            elif [[ "$kargs_unreadable" -eq 1 ]]; then
                mafter+=("kernel arguments updated once rpm-ostree kargs is readable (manual)")
            else
                mafter+=("bootloader kernel arguments updated and rebooted (manual)")
            fi
        fi
        after=$(_join '; ' "${mafter[@]}")
    else
        if [[ ${#need[@]} -gt 0 && ${#drop[@]} -gt 0 ]]; then
            after="kernel started with: ${need[*]}; removed: ${drop[*]}"
        elif [[ ${#need[@]} -gt 0 ]]; then
            after="kernel started with: ${need[*]}"
        else
            after="conflicting kernel arguments removed: ${drop[*]}"
        fi
        [[ $cmdline_unreadable -eq 1 ]] && after+="; verify active kernel arguments once /proc/cmdline is readable (manual)"
        [[ $no_sb -eq 1 && $valve_hw -eq 0 ]] && after+="; lockdown after Secure Boot is on (manual)"
        [[ $hh_lockdown -eq 1 ]] && after+="; hold off on lockdown on handhelds (manual)"
        [[ ${#manual_off[@]} -gt 0 ]] && after+="; ${manual_off[*]}${manual_pt:+ ${manual_pt[*]}} left manual"
        [[ $no_iommu_hw -eq 1 ]] && after+="; enable IOMMU in UEFI/BIOS (manual)"
        [[ $runtime_mismatch -gt 0 ]] && after+="; verify kernel/sysctl runtime state (manual)"
    fi

    finding_change "$(_join '; ' "${what[@]}")" "$after" "${fwarns[@]}"
    if [[ ${#fixargs[@]} -eq 0 ]]; then
        finding_affects "anticheat+|This is what the steps are for: games whose Easy Anti-Cheat checks these settings can start."
    else
        finding_affects "anticheat+|This is what the fix is for: games whose Easy Anti-Cheat checks these kernel settings can start."
    fi
    # Only the lockdown argument stops hibernation and unsigned modules.
    [[ "$has_lockdown" -eq 1 ]] \
        && finding_affects "lockdown!|Kernel lockdown turns hibernation off and stops kernel modules that are not signed with an enrolled key from loading."
    if [[ "$iommu_autofix" -eq 1 || ( ${#fixargs[@]} -eq 0 && "$has_iommu_change" -eq 1 ) ]]; then
        finding_affects "performance|Turning IOMMU on with passthrough off adds DMA remapping overhead, which can slightly affect I/O or game performance."
    fi
    return 0
}

# fix_anticheat_kargs ARG... — add the kernel arguments Easy Anti-Cheat
# needs and remove allowlisted conflicting passthrough arguments ("delete:ARG");
# applies after a reboot. Hardware-workaround *_iommu=off arguments and
# lockdown=confidentiality are intentionally excluded from the delete allowlist.
fix_anticheat_kargs() {
    local fwd="" rev="" a k iommu_touched=0
    local -A added=() removed=()
    for a in "$@"; do
        if [[ "$a" == delete:* ]]; then
            k="${a#delete:}"
            case "$k" in
                iommu=pt|iommu.passthrough=1|amd_iommu=pt) ;;
                *) continue ;;
            esac
            [[ -z "${removed[$k]:-}" ]] || continue
            removed["$k"]=1
            iommu_touched=1
            fwd+=" --delete-if-present=$(_q "$k")"
            rev+=" --append-if-missing=$(_q "$k")"
        else
            case "$a" in
                "$_EAC_LOCKDOWN_KARG"|"$_EAC_IOMMU_PT_KARG"|"$_EAC_INTEL_IOMMU_KARG"|"$_EAC_KEXEC_KARG") ;;
                *) continue ;;
            esac
            if [[ "$a" == "$_EAC_LOCKDOWN_KARG" && "${IS_OSTREE:-0}" -eq 1 ]]; then
                if _is_handheld || [[ "$(_secure_boot_state)" != enabled ]]; then
                    continue
                fi
            fi
            [[ -z "${added[$a]:-}" ]] || continue
            added["$a"]=1
            [[ "$a" == "$_EAC_IOMMU_PT_KARG" || "$a" == "$_EAC_INTEL_IOMMU_KARG" ]] && iommu_touched=1
            fwd+=" --append-if-missing=$(_q "$a")"
            rev+=" --delete-if-present=$(_q "$a")"
        fi
    done
    [[ -n "$fwd" ]] || return 1
    local -a what=()
    [[ -n "${added[$_EAC_LOCKDOWN_KARG]:-}" ]] && what+=("turn on kernel lockdown")
    [[ -n "${added[$_EAC_IOMMU_PT_KARG]:-}" ]] && what+=("disable IOMMU passthrough")
    [[ -n "${added[$_EAC_INTEL_IOMMU_KARG]:-}" ]] && what+=("enable Intel IOMMU")
    [[ ${#removed[@]} -gt 0 ]] && what+=("remove conflicting IOMMU passthrough arguments")
    [[ -n "${added[$_EAC_KEXEC_KARG]:-}" ]] && what+=("turn kexec off")
    local note="Reboot for the new kernel arguments to take effect, then check with: ujust check-anticheat"
    if [[ "$iommu_touched" -eq 1 ]]; then
        note+=" (if boot fails or display does not initialize after changing IOMMU arguments, choose the previous ostree entry in the boot menu)"
    fi
    apply_change "rpm-ostree kargs${fwd}" "rpm-ostree kargs${rev}" \
        "$note" \
        "$(_join ', ' "${what[@]}") (Easy Anti-Cheat)"
}

# ====================== SELINUX ======================
# _avc_denials — SELinux denials logged since boot, each counted from one
# place: the journal's audit records (when journald collects them, it gets
# every one), else the larger of the kernel messages (without auditd, or
# from before it started) and auditd's own log.
_avc_denials() {
    local n k=0 a=0
    n=$(timeout 20 journalctl -b --no-pager -q _TRANSPORT=audit 2>/dev/null | grep -c 'avc:  denied' || true)
    if ! [[ "$n" =~ ^[1-9][0-9]*$ ]]; then
        k=$(timeout 20 journalctl -k -b --no-pager -q 2>/dev/null | grep -c 'avc:  denied' || true)
        if _have ausearch; then
            a=$(timeout 20 ausearch -m AVC,USER_AVC -ts boot 2>/dev/null | grep -c 'avc:  denied' || true)
        fi
        [[ "$k" =~ ^[0-9]+$ ]] || k=0
        [[ "$a" =~ ^[0-9]+$ ]] || a=0
        n=$(( k > a ? k : a ))
    fi
    printf '%s' "$n"
}

check_selinux() {
    if ! _have getenforce; then
        mark_skip "SELinux tools are not installed"
        return 0
    fi
    local mode cfg cmd denials
    mode=$(getenforce 2>/dev/null || true)
    cfg=$(awk -F= '$1 == "SELINUX" {print $2}' "$(_r /etc/selinux/config)" 2>/dev/null | tail -n1 || true)
    cmd=$(cat "$(_r /proc/cmdline)" 2>/dev/null || true)
    case "$mode" in
        Enforcing)
            check_note "SELinux is enforcing"
            if [[ -n "$cfg" && "$cfg" != "enforcing" ]]; then
                finding low "SELinux will not be enforcing after the next reboot" \
"SELinux is enforcing now, but /etc/selinux/config says SELINUX=${cfg}." \
"Set SELINUX=enforcing in /etc/selinux/config" \
                    fix_selinux_config
                finding_change "running: Enforcing; /etc/selinux/config: SELINUX=${cfg}" "SELINUX=enforcing in /etc/selinux/config"
            fi ;;
        Permissive)
            denials=$(_avc_denials)
            finding high "SELinux is not protecting the system (permissive)" \
"SELinux only logs what it would block. It is one of the main walls between a
compromised app (a browser, a game, a mod) and the rest of the system.
${denials:-0} access(es) were logged as 'would be denied' since boot.
$([[ "$cmd" == *enforcing=0* ]] && echo "The kernel is started with enforcing=0.")" \
"sudo setenforce 1
Set SELINUX=enforcing in /etc/selinux/config
$([[ "$cmd" == *enforcing=0* ]] && echo "rpm-ostree kargs --delete-if-present=enforcing=0")
If something breaks: journalctl -t setroubleshoot, or ask in the Bazzite help channels." \
                fix_selinux_enforce "$([[ "$cmd" == *enforcing=0* ]] && echo karg)" "$denials"
            finding_change "Permissive (only logs; config: SELINUX=${cfg:-?})" "Enforcing now, and SELINUX=enforcing for later boots" \
                "$([[ ${denials:-0} -gt 0 ]] && echo "${denials} would-be denials|${denials} action(s) were logged as 'would be denied' since boot. The programs behind them may stop working once SELinux enforces; undo the change if one does.")" \
                "$([[ "$cmd" == *enforcing=0* ]] && echo "kernel argument|enforcing=0 is also removed from the kernel command line; that part applies from the next boot.")" ;;
        Disabled)
            finding high "SELinux is disabled" \
"SELinux is turned off completely. Turning it back on needs a full relabel of
the file system at the next boot (takes a few minutes)." \
"Set SELINUX=enforcing in /etc/selinux/config
$([[ "$cmd" == *selinux=0* ]] && echo "rpm-ostree kargs --delete-if-present=selinux=0")
Then relabel: sudo fixfiles -F onboot && systemctl reboot"
            finding_change "Disabled" "Enforcing (needs a relabel and a reboot - manual)" ;;
        *)
            mark_skip "unknown SELinux mode '${mode}'" ;;
    esac
    return 0
}

# _selinux_enforcing_cmd — shell lines that set SELINUX=enforcing in
# /etc/selinux/config: the edited copy is written beside it and put in its
# place (_root_replace, see _with_root_file_fn), never written through.
_selinux_enforcing_cmd() {
    local f=/etc/selinux/config
    printf '%s\n' "_root_file_ok ${f} || exit 1" \
        "tmp=\$(mktemp ${f}.XXXXXX)" \
        "sed 's/^SELINUX=.*/SELINUX=enforcing/' -- ${f} > \"\$tmp\" || { rm -f -- \"\$tmp\"; exit 1; }" \
        "_root_replace \"\$tmp\" ${f} || exit 1"
}

fix_selinux_config() {
    local f=/etc/selinux/config
    apply_change "$(_with_root_file_fn "$(_backup_cmd "$f")
$(_selinux_enforcing_cmd)")" "$(_restore_cmd "$f")"
}

# fix_selinux_enforce [karg] DENIALS — switch to enforcing now and for good.
fix_selinux_enforce() {
    local karg="$1" denials="${2:-0}" f=/etc/selinux/config script undo note=""
    script="setenforce 1
$(_backup_cmd "$f")
$(_selinux_enforcing_cmd)"
    undo="setenforce 0
$(_restore_cmd "$f")"
    if [[ "$karg" == "karg" ]]; then
        script+=$'\n'"rpm-ostree kargs --delete-if-present=enforcing=0"
        undo+=$'\n'"rpm-ostree kargs --append-if-missing=enforcing=0"
    fi
    if [[ "${denials:-0}" -gt 0 ]]; then
        note="If something stops working after this, undo it and look at: journalctl -b | grep 'avc:  denied'"
    fi
    apply_change "$(_with_root_file_fn "$script")" "$undo" "$note"
}

# ====================== SYSCTL ======================
# Only protections that are on by default in Bazzite/Fedora: a finding means
# something weakened them. Gaming/debugging trade-offs are left alone (see the
# report's "not checked on purpose").
readonly _SYSCTL_DROPIN="/etc/sysctl.d/99-zz-bazzite-sec-audit.conf"
declare -gA _SYSCTL_WANT=(
    [kernel.randomize_va_space]="=2"
    [fs.protected_hardlinks]="=1"
    [fs.protected_symlinks]="=1"
    [fs.protected_regular]=">=1"
    [fs.protected_fifos]=">=1"
    [kernel.unprivileged_bpf_disabled]=">=1"
    [net.ipv4.tcp_syncookies]=">=1"
    [net.ipv4.conf.all.accept_source_route]="=0"
)
declare -gA _SYSCTL_FIXVAL=(
    [kernel.randomize_va_space]=2 [fs.protected_hardlinks]=1 [fs.protected_symlinks]=1
    [fs.protected_regular]=1 [fs.protected_fifos]=1 [kernel.unprivileged_bpf_disabled]=2
    [net.ipv4.tcp_syncookies]=1 [net.ipv4.conf.all.accept_source_route]=0
)

_sysctl_value() {
    local p="/proc/sys/${1//.//}"
    cat "$(_r "$p")" 2>/dev/null || sysctl -n "$1" 2>/dev/null || true
}

# _sysctl_source KEY — the configuration file that sets KEY last, if any.
# Files are read in the order systemd-sysctl uses: sorted by file name
# across the folders, a name in /etc hiding the same name in /run and /usr
# (a link to /dev/null masks it). On Fedora /etc/sysctl.conf is read through
# the 99-sysctl.conf link, so it counts at that place; one no link reads is
# read last by sysctl --system, so it comes last here.
_sysctl_source() {
    local key="$1" d f name last="" conf_read=0
    local -A by_name=()
    for d in /etc/sysctl.d /run/sysctl.d /usr/local/lib/sysctl.d /usr/lib/sysctl.d; do
        for f in "$(_r "$d")"/*.conf; do
            [[ -e "$f" || -L "$f" ]] || continue
            name="${f##*/}"
            [[ -n "${by_name[$name]:-}" ]] || by_name["$name"]="$f"
        done
    done
    for name in "${!by_name[@]}"; do
        [[ "${by_name[$name]}" -ef "$(_r /etc/sysctl.conf)" ]] && conf_read=1
    done
    while IFS= read -r f; do
        [[ -n "$f" && -f "$f" ]] || continue
        grep -qsE "^[[:space:]]*-?${key//./[./]}[[:space:]]*=" "$f" && last="${f#"${AUDIT_ROOT:-}"}"
    done < <(for name in "${!by_name[@]}"; do printf '%s\t%s\n' "$name" "${by_name[$name]}"; done \
                 | LC_ALL=C sort -t$'\t' -k1,1 | cut -f2-
             [[ $conf_read -eq 1 ]] || printf '%s\n' "$(_r /etc/sysctl.conf)")
    printf '%s' "$last"
}

check_sysctl() {
    local key want val min ok src
    local -a bad=() keys=() now=() after=() srcs=() seen=()
    for key in $(printf '%s\n' "${!_SYSCTL_WANT[@]}" | sort); do
        want="${_SYSCTL_WANT[$key]}"
        val=$(_sysctl_value "$key")
        [[ "$val" =~ ^-?[0-9]+$ ]] || continue
        seen+=("${key}=${val}")
        ok=1
        if [[ "$want" == ">="* ]]; then
            min="${want#>=}"
            (( val >= min )) || ok=0
        else
            [[ "$val" == "${want#=}" ]] || ok=0
        fi
        if [[ $ok -eq 0 ]]; then
            src=$(_sysctl_source "$key")
            bad+=("${key} = ${val} (should be ${want#=}${src:+; set in ${src}})")
            keys+=("$key")
            now+=("${key}=${val}")
            after+=("${key}=${_SYSCTL_FIXVAL[$key]}")
            [[ -n "$src" && " ${srcs[*]} " != *" ${src} "* ]] && srcs+=("$src")
        fi
    done
    [[ ${#seen[@]} -gt 0 ]] && check_note "Current values: $(_join ', ' "${seen[@]}")"
    if [[ ${#bad[@]} -gt 0 ]]; then
        finding low "${#bad[@]} kernel protection(s) weaker than the default" \
"$(printf '%s\n' "${bad[@]}")
These are on by default in Bazzite and cost nothing in games, so something
switched them off." \
"Put the default values in ${_SYSCTL_DROPIN} and run: sudo sysctl --system" \
            fix_sysctl "${keys[@]}"
        finding_change "$(_join ', ' "${now[@]}")" "$(_join ', ' "${after[@]}")" \
            "$([[ ${#srcs[@]} -gt 0 ]] && echo "overrides a file|This overrides what $(_join ', ' "${srcs[@]}") sets. If you changed that on purpose, tick it as Expected in the fix.")"
        finding_keep_key "${keys[@]}"
    fi
    return 0
}

fix_sysctl() {
    local key body="" existing=""
    local -a list=() pick=()
    for key in "$@"; do
        [[ -n "${_SYSCTL_FIXVAL[$key]:-}" ]] || continue
        list+=("$key" "$key" "$(ui_item "$key" "set to ${_SYSCTL_FIXVAL[$key]}" low "")" off)
    done
    UI_CHOOSE_TITLE="Which kernel settings do you keep as they are?" UI_CHOOSE_OK="Restore the others" \
        expected_pick pick "Which kernel settings do you keep as they are?
$(_expected_pick_text "gets its default value back")" "${list[@]}" || return 1
    [[ ${#pick[@]} -gt 0 && -n "${pick[0]}" ]] || return 1
    set -- "${pick[@]}"
    existing=$(grep -vE "^[[:space:]]*($(_join '|' "${@//./[.]}"))[[:space:]]*=" "$(_r "$_SYSCTL_DROPIN")" 2>/dev/null || true)
    [[ -n "$existing" ]] || existing="# Written by bazzite-sec-audit: restores default kernel protections."
    body="$existing"
    for key in "$@"; do body+=$'\n'"${key} = ${_SYSCTL_FIXVAL[$key]}"; done
    # The file's earlier lines are kept: written as one quoted word, so
    # nothing in them can end up as a command.
    # Written beside it and put in its place (_root_replace), readable by
    # all as sysctl files are.
    apply_change "$(_with_root_file_fn "$(_backup_cmd "$_SYSCTL_DROPIN")
_root_file_ok ${_SYSCTL_DROPIN} || exit 1
tmp=\$(mktemp ${_SYSCTL_DROPIN}.XXXXXX)
{ chmod 644 -- \"\$tmp\" && printf '%s\n' $(_q "$body") > \"\$tmp\"; } || { rm -f -- \"\$tmp\"; exit 1; }
_root_replace \"\$tmp\" ${_SYSCTL_DROPIN} || exit 1
sysctl -p ${_SYSCTL_DROPIN}")" \
        "$(_restore_cmd "$_SYSCTL_DROPIN")
sysctl --system" \
        "${_SYSCTL_DROPIN} is read last, so its values win over the other sysctl files."
}
