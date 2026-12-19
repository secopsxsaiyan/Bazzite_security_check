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
  what was marked Expected before, unless the problem got more severe since
  then: its items do not start ticked, and ticking one again is a new choice,
  saved at the new severity. One exception: in the firewall zone fix,
  a media server whose container publishes no ports (or uses another
  container's network) always starts unticked, even if it was ticked in an
  earlier run while its container published ports. Its tick counts for that
  run only and is not saved (`XP_FRESH` in `expected_pick`), and the tick
  saved for the server stays for when its container publishes ports again.
- The file used to be `/var/lib/bazzite-sec-audit/kept`. It is read while
  there is no `expected` file, and replaced by it at the first save.
- A problem marked Expected in an earlier check-up shows a single
  "✓ Expected" pill. Pressing it opens Fix, Expected and Ignore with none
  chosen; left that way, Apply removes the mark, and the problem counts again.
- Item keys are compared byte for byte: a "?", "*" or "[" in a file name or
  program path is a character, never a pattern. A program path keeps its
  bytes (spaces too). In the file, "%", the separators (comma, brackets) and
  control characters are written as `%XX` (`a,b` is `a%2Cb`), so two items
  never share a key and each entry stays one line; they are shown decoded.
  Items an earlier version wrote with ";" for ",", "(" and ")" for brackets
  and spaces for tabs are carried over to the new form at the first
  check-up that lists the same item.
- When a port is blocked with a reject rule in a zone that has accept rules
  of its own for that port limited to some sources (for example
  `rule family="ipv4" source address="10.0.0.5" port port="8080" protocol="tcp" accept`),
  those sources keep access: for each such rule, an accept for the same
  source (and family) and this port alone is added at priority -2, and the
  reject at priority -1, so firewalld checks them in that order before
  anything else of the zone. Rules at priority -1 or more are copied (one at
  -1 would tie with the reject). Only rules about the port (a port, a
  service or a protocol that covers it, or no port at all: an accept of
  every port for an address) with a real source (a single address, a MAC
  address, or an ipset that holds only single devices) count; the copy
  names this port alone, with the rule's family and destination. One
  limited only to a family, a destination, "not ..." (firewalld writes
  `source NOT address=...`), a network (even a home /24) or an ipset that
  holds networks is not copied: that network's access ends when the port
  is blocked. A limit on the accept (`accept limit value="1/m"`, with its
  burst) is kept on the copy, so those sources keep access at the rate
  that rule sets. That limit now really applies: before, the range let
  them in anyway once the limit was reached; after, the reject refuses
  what goes over it. A log or audit element is not copied. When such a
  rule cannot be copied as it is (its limit cannot be read as firewalld
  writes it, or its source or destination has other characters than
  letters, digits and `.:/_-`), the port is not blocked with a rule: it
  gets manual steps, as the reject would cut those sources off. The fix
  checks this again as the zone is when it runs; a port that can no
  longer be blocked this way is left, and the note after the fix says so.
  The item's row says "addresses your rules allow (10.0.0.5) keep access"
  (", at the rate your rules set" when a copied rule has a limit). Undo
  removes exactly the rules that were added, now and permanently. After
  that, the port counts as open only to those single devices (a network an
  accept rule named no longer gets in).
- A rule with a negative priority that accepts the port from everyone comes
  before any reject the fix could add, so such a port is not blocked with a
  rule: it gets manual steps.
- A rule's element is read outside quoted values (a log prefix that says
  `port port=` or `masquerade` is only text), and `source-port` or
  `forward-port` is not the port a connection goes to.

## Inventory

| Check | Problem | Items | Fix | Item list |
| --- | --- | --- | --- | --- |
| Services reachable from the network | N service(s) can be reached from your network | ports, with the process, PID and what it is (systemd unit, Flatpak app, container) | `fix_close_ports` | **Converted.** Ports of a feature in use start ticked. A port the zone opens on its own is removed; a port inside a range the zone opens (Fedora's 1025-65535) gets a reject rich rule. A port whose zone's saved settings cannot be read is left as it is, with manual steps. |
| Services reachable from the network | The firewall opens N port(s) that nothing uses | port entries | `fix_close_ports` | **Converted.** |
| Firewall | The firewall lets in far more than this PC needs | each zone with what it opens and its services, the connections using it | `fix_firewall_zone` | **Converted.** It was already "tick what stays reachable"; those ticks are remembered apart, under "(what stays reachable)", and ticked again the next time. They do not make the problem Expected; its own items do. The old zone's reject and drop rules are copied to the new zone, except one for a port, service or protocol that covers a ticked item (a port-22 reject with SSH ticked) for everyone, a whole address family, an inverted source (`source NOT address=...`) or local addresses only (a destination, no source): it is left out, and a warning names it and the local address. A limit does not change that: up to its rate the rule still refuses the connections. A rule that names its sources (an address, a network, an ipset or a MAC address) is kept even over a ticked item; when those are a network rather than single devices, a warning says the ticked item stays blocked for them. One at a positive priority is kept too. A zone with a rule that refuses every connection to every port (no source, a whole family, an inverted source, or a destination with no source or an inverted one) is left to manual steps; one that shuts out a remote network is copied, and `source NOT address="0.0.0.0/0"` shuts out nobody. |
| Firewall | A few devices get a wide firewall zone | each zone with what it opens, and the addresses bound to it | none | No fix (manual steps only): a wide zone bound only to single addresses, MAC addresses or ipsets of single devices was set up on purpose. A zone bound to a network (even a /24, every device on a home LAN) is not a few devices: it counts as the wide-zone problem. Another address or a wider zone counts again. |
| Flatpak app permissions | N Flatpak app(s) are not really sandboxed | apps | `fix_flatpak_restrict` | **Converted.** Apps likely to break (medium and high risk) start ticked; low-risk apps are restricted. |
| Layered packages | N package(s) layered on top of the system image | packages | `fix_layered_remove` | **Converted.** High-risk packages (drivers, running services, Security Check's own window) start ticked. |
| Kernel arguments | CPU vulnerability protections are turned off | kernel arguments | `fix_kargs_delete` | **Converted** (the fix had no list before). |
| Kernel hardening settings | N kernel protection(s) weaker than the default | sysctl keys | `fix_sysctl` | **Converted** (the fix had no list before). |
| Docker and containers | N container(s) are reachable from your network | containers (and the Docker default) | `fix_containers_localhost` | **Converted.** Nothing starts ticked: Security Check cannot tell which container serves other devices. |
| Keys and secrets | N private key or credential file(s) are readable by others | files | `fix_chmod_files` | **Converted** (the fix had no list before). |
| SUID/SGID files (deep) | N SUID/SGID program(s) outside the system image | files, each with owner, mode, inode, size and ctime | `fix_strip_suid` | **Converted.** Every file starts unticked (only one marked Expected before stays ticked). The search covers /etc, /var and /opt, outside the system image, where a SUID file is suspicious whoever owns it: root's folders there are 0755, so a backdoor planted as root looks the same as a real helper, and neither its name nor its owner says which. Expected is the user's own choice. |
| World-writable files (deep) | N file(s) anyone can change | files | `fix_remove_world_write` | **Converted** (the fix had no list before). |
| Docker and containers | N rootless container(s) are reachable from your network | containers | none | No fix. Its items count for Expected: a new container counts again. |
| World-writable files (deep) | N folder(s) anyone can write to | folders | none | No fix. Items count for Expected. |
| Keys and secrets | N SSH private key(s) have no passphrase | key files | none | No fix (a passphrase is set by hand). Items count for Expected: a new key counts again. |
| Autostart (deep) | Autostart entries run code from suspicious places | each entry's file with a hash of its content (a cron line as it is) | none | No fix. Another entry, or one that changed, counts again. The "N entries to review" note does not count. |
| SSH server | The SSH server is on, but you don't log in remotely | `sshd.service`, `sshd.socket` | `fix_disable_units` | **Not converted**: both units are one SSH server; turning off one of them alone keeps it on. |
| Game streaming | Sunshine starts automatically, but you don't stream games | Sunshine's units | `fix_user_units_off` | **Not converted**: the units are one program. |
| Flatpak updates | updates for the system and each account | installations | `fix_flatpak_update` | **Not converted**: an update is not something to keep; updating is all or nothing per installation. |
| Malware scan (deep) | ClamAV packages to install | packages | `fix_clamav_install` | **Not converted**: the fix adds packages, it does not remove anything. |
| Screen locking | settings of one account | lock settings | `fix_screen_lock` | **Not converted**: the settings form one lock policy. |
| User accounts | one problem per account | - | per account | Nothing to convert: each account is its own problem, marked Expected on its own. |
| sudo rules | sudo works without a password (one problem per rule, all with this title) | the file and the rule | `fix_sudo_line` | One rule per problem, no list. Its rule is its item: marking one rule Expected does not cover a rule added later. |
| sudo rules | A polkit rule approves admin actions without asking (one per file) | the file and a hash of what is in it | none | No fix. Another file, or this one changed, counts again. |
| Malware scan (deep) | ClamAV found N infected file(s) | each file with what ClamAV calls it | none | No fix. Another infected file counts again. When the scan report lists no files, the problem cannot be Expected (nothing tells one occurrence from the next); one marked Expected before counts again, with a note saying so. |
| Malware scan (deep) | freshclam cannot download N extra signature source(s) | sources | `fix_clamav_custom_off` | Turns off every failing source; no list (a failing source is not something to keep). Items count for Expected. |
| Layered packages | N removed and M replaced base package(s) | packages | none | No fix. Items count for Expected. |
| Docker and containers | The Docker API listens on the network (port N) | ports | none | No fix. Items count for Expected. |
| System updates | The system is pinned to a fixed build / to Fedora N | the tag | `fix_rebase` / none | One tag; another tag counts again. |
| Firmware updates | Firmware updates are available | each device with its version and the newest release | none | No fix. Another device or a newer release counts again. |
| Anti-cheat readiness | Games using Easy Anti-Cheat ... may refuse to start | what is missing | `fix_anticheat_kargs` | Its fix sets everything at once; no list. Something else missing counts again. |
| User accounts | X's home folder is open to other accounts | the folder with its mode | `fix_home_mode` | One folder per problem; a wider mode counts again. |

Item keys say what makes an item worse: a port is keyed with the program that listens on it (the path of its executable), a container with what it publishes, a SUID file with its owner, mode, inode, size and ctime. Items are whole: two spaces in a rule or file name are part of it. Numbers that are part of a name stay in a problem's key (`player1` is not `player2`); numbers that stand alone (counts, ages) do not.

Ticks in an item list are saved when the fix is applied, or at once when every item is ticked (then there is nothing to apply). A fix skipped or cancelled on its "Apply" page saves none.

Entries of earlier versions carry over at the first check-up, with one exception: an entry without items, for a problem that now lists items, covers none of them, because which ones were marked is not known (something added since would otherwise be Expected unseen). That problem counts again with the note "Marked Expected in an earlier version, which did not list its items: tick the ones that are expected"; marking its items replaces the old entry. An entry whose key had every number as "#" moves to the name it belongs to, unless two problems of the check-up could be meant (then it stays, and can be removed in Settings).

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

A port blocked like this is not reachable for Security Check either: `_fw_port_verdict` reads the zone's rules in firewalld's order (see "Who can reach a port" below), so the reject rule closes the port unless a rule checked before it lets the port in. For the same reason a wide range (1025-65535) that reject or drop rules shut for every address at priority 0 or below does not make the zone wide: one rule with no source, no destination and no family, or one rule for each address family (`family="ipv4"` and `family="ipv6"` alone, or a source of `0.0.0.0/0` and `::/0`). A rule for a single family leaves the other one in, and a rule that names any other source (a single address, or a network such as a /24) only shuts out those addresses, so the zone stays wide; and a rich accept of a wide range only does when no rule before it shuts its first port. A reject or drop with a limit does not count as closing it, and the action word is read outside quoted values (a log prefix that says "reject" or "accept" is only text). Blocked ports are not reported again, not offered again, and the re-check after the fix finds them gone.

firewalld always lets this PC reach itself (loopback) before any zone or rule, so rules about 127.0.0.0/8 or ::1 are read as changing nothing, and no fix ever blocks loopback. Its nftables backend accepts every packet with `iifname "lo"` in `filter_INPUT` before it jumps to any zone (`firewall/core/nftables.py`). A reject or drop whose source or destination is a loopback address is never a rule that shuts everyone out (the zone fix copies it as it is, with no manual steps and no warning), and an accept from a loopback address is not access for some devices. Programs listening only on 127.0.0.0/8 or ::1 are never reported or blocked. `::1` counts in any spelling (`0::1`, `0:0::1`, `0000:...:0001`).

This rests on one assumption about the kernel: a packet for 127.0.0.0/8 that comes in on another interface is dropped. That stops being true when `net.ipv4.conf.<interface>.route_localnet` is 1 (Docker with `userland-proxy` off sets it on `docker0`; kube-proxy and k3s set it everywhere). So Security Check reads `/proc/sys/net/ipv4/conf/{all,default,<interface>}/route_localnet` for every interface but `lo` (every one, not only those bound to a zone: a zone bound to sources takes packets from any interface). While they are all 0, or cannot be read (the kernel's default, and what firewalld assumes), an IPv4 loopback rule changes nothing as above; otherwise it is read as an ordinary rule (an accept for `destination address="127.0.0.1"` lets the port in). `::1` is never routed from another interface and is not affected.

## Who can reach a port

firewalld gives a connection from an address that a zone is bound to (its
`sources`, e.g. FedoraServer with 10.0.0.0/8 and 192.168.0.0/16) that zone,
before the zone of the interface it came in on. For each listening port
Security Check asks every such zone, then the interface's zone, and reads
each zone's rules in firewalld's order (`_fw_port_verdict`): rich rules with
a negative priority, reject and drop rules, what the zone allows (ports,
services, protocols, accept rules), rules with a positive priority, the
target. A rule limited to some addresses (a source, ipset, MAC or one
family) does not decide for everyone: an accept of that kind makes the port
"only from" those addresses. A reject or drop of that kind is passed over,
except that one for each whole family (IPv4 and IPv6) together close the
port as a rule with no source does. One for a destination and no source
closes it for a program listening on an address inside that destination
(an IPv4 network by its prefix or mask; for IPv6 that one address only),
never for one on every address; a program on more than one of the PC's
own addresses is listed as on `*`, and the port-blocking fix sees the port
closed only when it is closed on every address it is listened on. The interface's zone counts for devices on its
own network only when they can get it: over IPv6 (the program listens on
IPv6 and the interface has an IPv6 address) or from an IPv4 network of the
interface that no source zone covers; otherwise only addresses behind a
router get it.

On a PC with FedoraServer bound to 10.0.0.0/8 and 192.168.0.0/16, wlp3s0 in
FedoraWorkstation (1025-65535 open) on 10.10.69.0/24 without IPv6, and in
FedoraServer port 3389 open and 9120 accepted only from 10.10.69.141 then
rejected, the problem reads:

```
- 3389/tcp  xrdp (pid …)  on 0.0.0.0: from 10.0.0.0/8, 192.168.0.0/16 (zone 'FedoraServer'); from addresses outside 10.0.0.0/8, 192.168.0.0/16 (zone 'FedoraWorkstation'): no device on wlp3s0's own network has one, so only through a router
- 9120/tcp  hermes (pid …)  on 0.0.0.0: only from 10.10.69.141, with an accept rule (zone 'FedoraServer', for 10.0.0.0/8, 192.168.0.0/16); from addresses outside 10.0.0.0/8, 192.168.0.0/16 (zone 'FedoraWorkstation'): no device on wlp3s0's own network has one, so only through a router
```

The fix closes 3389 in FedoraServer (its own entry) and with a reject rule
in FedoraWorkstation, and 9120 only with a reject rule in
FedoraWorkstation; the accept rule for 10.10.69.141 stays.

A port that every zone lets in only from single devices named in accept
rules (single addresses, `/32` or `/128`, a MAC address or an ipset of
single addresses) is a choice, not a problem: it is listed as a note
("Limited by your firewall rules: 9120/tcp hermes only from 10.10.69.141
…") and is not an item of the problem. A network still counts, even a home
IPv4 /24 or IPv6 /64 (every device on that network), as does a /8 or a
whole address family. Blocking such a port does not copy an accept for a
network before the reject: that network's access ends (mark the port
Expected to keep it).

A zone bound to addresses that cannot be read may let its devices in: a
listening port counts as reachable through it ("maybe from the addresses
bound to zone 'X', which could not be read"), with manual steps. A
connection's zone or the default zone that cannot be read is a low problem
of its own, "Could not check firewall zone X", with the command that shows
it (`firewall-cmd --zone=X --list-all`).

The fix's list has one row per port, closed in every zone listed for it,
with one Expected key. After the fix the re-check counts what is left of
Expected items as fixed and says so: "checked again: fixed (fixed: 8765/tcp
/usr/bin/python3; Expected: 3389/tcp /usr/bin/krdpserver)".

