# Expected problems and item lists

This page is for people who work on Security Check. It lists every problem
that carries a list of items, says which of them use the "tick what is
Expected, fix the rest" list, and records how blocking a port inside a
firewall range was checked.

## How it works

- A problem marked **Expected** is saved in `/var/lib/bazzite-sec-audit/expected`
  (root only). It does not lower the score and is not offered as a fix, but it
  is still listed with its check. It counts again when it gets more severe, or
  when it reports an item that was not marked.
- A problem with a list of items stores the items that are Expected. It is
  Expected while every item it reports is among them.
- In the item list of a fix, a **tick means Expected**: that item stays as it
  is, and is saved as Expected. Everything not ticked is fixed. Ticked at the
  start: what this PC uses (feature detection, the risk of the change) and
  what was marked Expected before.
- The file used to be `/var/lib/bazzite-sec-audit/kept`. It is read while
  there is no `expected` file, and replaced by it at the first save.

## Inventory

| Check | Problem | Items | Fix | Item list |
| --- | --- | --- | --- | --- |
| Services reachable from the network | N service(s) can be reached from your network | ports, with the process, PID and what it is (systemd unit, Flatpak app, container) | `fix_close_ports` | **Converted.** Ports of a feature in use start ticked. A port the zone opens on its own is removed; a port inside a range the zone opens (Fedora's 1025-65535) gets a reject rich rule. |
| Services reachable from the network | The firewall opens N port(s) that nothing uses | port entries | `fix_close_ports` | **Converted.** |
| Firewall | The firewall lets in far more than this PC needs | services and ports to keep reachable | `fix_firewall_zone` | **Converted.** It was already "tick what stays reachable"; ticks are now saved and ticked again the next time. The problem itself (a wide range in the zone) is not made Expected by its items. |
| Flatpak app permissions | N Flatpak app(s) are not really sandboxed | apps | `fix_flatpak_restrict` | **Converted.** Apps likely to break (medium and high risk) start ticked; low-risk apps are restricted. |
| Layered packages | N package(s) layered on top of the system image | packages | `fix_layered_remove` | **Converted.** High-risk packages (drivers, running services, Security Check's own window) start ticked. |
| Kernel arguments | CPU vulnerability protections are turned off | kernel arguments | `fix_kargs_delete` | **Converted** (the fix had no list before). |
| Kernel hardening settings | N kernel protection(s) weaker than the default | sysctl keys | `fix_sysctl` | **Converted** (the fix had no list before). |
| Docker and containers | N container(s) are reachable from your network | containers (and the Docker default) | `fix_containers_localhost` | **Converted.** Nothing starts ticked: Security Check cannot tell which container serves other devices. |
| Keys and secrets | N private key or credential file(s) are readable by others | files | `fix_chmod_files` | **Converted** (the fix had no list before). |
| SUID/SGID files (deep) | N SUID/SGID program(s) outside the system image | files | `fix_strip_suid` | **Converted.** System tools and sandbox, game or VPN helpers start ticked. |
| World-writable files (deep) | N file(s) anyone can change | files | `fix_remove_world_write` | **Converted** (the fix had no list before). |
| Docker and containers | N rootless container(s) are reachable from your network | containers | none | No fix. Its items count for Expected: a new container counts again. |
| World-writable files (deep) | N folder(s) anyone can write to | folders | none | No fix. Items count for Expected. |
| Keys and secrets | N SSH private key(s) have no passphrase | keys | none | No fix (a passphrase is set by hand). Not converted. |
| Autostart (deep) | Autostart entries run code from suspicious places; N entries to review | entries | none | No fix (and the second is only a note). Not converted. |
| SSH server | The SSH server is on, but you don't log in remotely | `sshd.service`, `sshd.socket` | `fix_disable_units` | **Not converted**: both units are one SSH server; turning off one of them alone keeps it on. |
| Game streaming | Sunshine starts automatically, but you don't stream games | Sunshine's units | `fix_user_units_off` | **Not converted**: the units are one program. |
| Flatpak updates | updates for the system and each account | installations | `fix_flatpak_update` | **Not converted**: an update is not something to keep; updating is all or nothing per installation. |
| Malware scan (deep) | ClamAV packages to install | packages | `fix_clamav_install` | **Not converted**: the fix adds packages, it does not remove anything. |
| Screen locking | settings of one account | lock settings | `fix_screen_lock` | **Not converted**: the settings form one lock policy. |
| User accounts | one problem per account | - | per account | Nothing to convert: each account is its own problem, marked Expected on its own. |

## A port inside a firewall range: the reject rich rule

Fedora's desktop zone opens 1025-65535 for TCP and UDP. Removing a port
there is not possible, so the fix adds, for each port that is not Expected:

```
firewall-cmd --zone=ZONE --add-rich-rule='rule port port="8080" protocol="tcp" reject'
firewall-cmd --permanent --zone=ZONE --add-rich-rule='rule port port="8080" protocol="tcp" reject'
```

and its undo removes both with `--remove-rich-rule`. Without a family the
rule applies to IPv4 and IPv6.

**Why the rule wins over the range.** firewalld's nftables backend gives
each zone the sub-chains `pre`, `log`, `deny`, `allow` and `post`, jumped to
in that order (`firewall/core/nftables.py`, `for chain_suffix in ["pre",
"log", "deny", "allow", "post"]`). A rich rule with a `reject` or `drop`
action and priority 0 goes to `deny` (`_rich_rule_chain_suffix`); ports,
protocols and services go to `allow` (`build_policy_ports_rules`,
`build_policy_protocol_rules`).

**Checked on 2026-12-17** with firewalld 2.3.2 (nftables backend) in a
Fedora 43 container, with a zone that opens 1025-65535/tcp, the rule above
for 8080, and programs listening on 8080 and 8081. The zone's chains:

```
chain filter_IN_fwtestzone {
    jump filter_IN_fwtestzone_pre
    jump filter_IN_fwtestzone_log
    jump filter_IN_fwtestzone_deny
    jump filter_IN_fwtestzone_allow
    jump filter_IN_fwtestzone_post
    meta l4proto { icmp, ipv6-icmp } accept
}
chain filter_IN_fwtestzone_deny {
    tcp dport 8080 reject
}
chain filter_IN_fwtestzone_allow {
    tcp dport 1025-65535 accept
}
```

From a second container on the same network: 8080 was refused and 8081
connected. After `--remove-rich-rule` (the undo), 8080 connected again.
