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
- When a port is blocked, single devices with an allow rule for it, or in a
  zone of their own that allows it, keep access (see "How a port is blocked"
  below). A network that had access, even a home /24, loses it; mark the port
  Expected to keep it.

## Inventory

| Check | Problem | Items | Fix | Item list |
| --- | --- | --- | --- | --- |
| Services reachable from the network | N service(s) can be reached from your network | ports, with the process, PID and what it is (systemd unit, Flatpak app, container) | `fix_close_ports` | **Converted.** Ports of a feature in use start ticked. Every other port is blocked by this tool's firewall policy `bsc-block`, in every zone at once, also a port inside a range a zone opens (Fedora's 1025-65535). A port reached only through a forwarded port, or one the check is not sure about, is left to manual steps; a port open both directly and through a forwarded port is blocked on the direct path, and the forward gets manual steps. A port this PC sends on to a container or another device gets manual steps too (see "Ports forwarded to a container"). |
| Services reachable from the network | The firewall opens N port(s) that nothing uses | port entries | `fix_close_ports` | **Converted.** An entry is listed only when removing it closes the port. The fix removes it from its zone, now and in the saved settings, with no reload. |
| Firewall | The firewall lets in far more than this PC needs | each zone with what it opens and its services, the connections using it | `fix_firewall_zone` | **Converted.** It was already "tick what stays reachable"; those ticks are remembered apart, under "(what stays reachable)", and ticked again the next time. They do not make the problem Expected; its own items do. The fix narrows each wide zone in place (no new zone, no reload): its wide port ranges and whole protocols go, so do its own services and port entries left unticked (an unticked app's own ports too, such as 1714-1764 added by hand for KDE Connect), and what is ticked is added, now and in the saved settings. A program that listens on a port no other row stands for gets a row of its own, unticked; ticking it keeps the port it uses now. A wide range counts unless no port of it lets anyone in through the zone, and so does a zone that accepts by default (target ACCEPT): the one NetworkManager uses for a shared connection or a hotspot rejects all but DHCP, DNS, SSH and ping by a rule of its own, and is not listed. The change is checked on the live rules afterwards and taken back when the result is not what was planned. Its rich rules, sources, forwarded ports and connections stay as they are. A zone that accepts everything (target ACCEPT), one made wide only by a service (or one it includes) or a rich rule, or one with other characters in its name is left to manual steps, said in the problem. |
| Firewall | A few devices get a wide firewall zone | each zone with what it opens, and the addresses bound to it | none | No fix (manual steps only): a wide zone bound only to single addresses, MAC addresses or ipsets of single devices (of any type, by what is in them now) was set up on purpose. A zone bound to a network (even a /24, every device on a home LAN) is not a few devices: it counts as the wide-zone problem, unless only this PC's own containers or virtual machines have those addresses (Podman's network in `trusted`). Another address or a wider zone counts again. |
| Flatpak app permissions | N Flatpak app(s) are not really sandboxed | apps | `fix_flatpak_restrict` | **Converted.** Apps likely to break (medium and high risk) start ticked; low-risk apps are restricted. |
| Layered packages | N package(s) layered on top of the system image | packages | `fix_layered_remove` | **Converted.** High-risk packages (drivers, running services, Security Check's own window) start ticked. |
| Kernel arguments | CPU vulnerability protections are turned off | kernel arguments | `fix_kargs_delete` | **Converted** (the fix had no list before). |
| Kernel hardening settings | N kernel protection(s) weaker than the default | sysctl keys | `fix_sysctl` | **Converted** (the fix had no list before). |
| Docker and containers | N container(s) are reachable from your network | containers (and the Docker default) | `fix_containers_localhost` | **Converted.** Nothing starts ticked: Security Check cannot tell which container serves other devices. |
| Keys and secrets | N private key or credential file(s) are readable by others | files | `fix_chmod_files` | **Converted** (the fix had no list before). |
| SUID/SGID files (deep) | N SUID/SGID program(s) outside the system image | files, each with owner, mode, inode, size and ctime | `fix_strip_suid` | **Converted.** Every file starts unticked (only one marked Expected before stays ticked). The search covers /etc, /var and /opt, outside the system image, where a SUID file is suspicious whoever owns it: root's folders there are 0755, so a backdoor planted as root looks the same as a real helper, and neither its name nor its owner says which. Expected is the user's own choice. N is the real total; the 50 most important are listed (see below). |
| World-writable files (deep) | N file(s) anyone can change | files | `fix_remove_world_write` | **Converted** (the fix had no list before). |
| World-writable files (deep) | N folder(s) anyone can write to | folders | none | No fix. Items count for Expected. |
| SUID/SGID and world-writable files (deep) | The search for ... is incomplete | none | none | Cannot be Expected: nothing tells what this search missed from what the next one misses. |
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

The SUID/SGID and world-writable problems list at most 50 paths, those of root first. When there are more, the rest is one more item: "N more not listed (fingerprint ...)". Marking the problem Expected covers what was there then; another path among the rest (or another SUID file under the same name) changes the fingerprint, and the problem counts again. Files and folders inside a private folder (no access for group or others) are not in the world-writable problems at all, only counted in the check's note.

Item keys say what makes an item worse: a port is keyed with the program that listens on it (the path of its executable), a container with what it publishes, a SUID file with its owner, mode, inode, size and ctime. Items are whole: two spaces in a rule or file name are part of it. Numbers that are part of a name stay in a problem's key (`player1` is not `player2`); numbers that stand alone (counts, ages) do not.

Ticks in an item list are saved when the fix is applied, or at once when every item is ticked (then there is nothing to apply). A fix skipped or cancelled on its "Apply" page saves none.

Entries of earlier versions carry over at the first check-up, with one exception: an entry without items, for a problem that now lists items, covers none of them, because which ones were marked is not known (something added since would otherwise be Expected unseen). That problem counts again with the note "Marked Expected in an earlier version, which did not list its items: tick the ones that are expected"; marking its items replaces the old entry. An entry whose key had every number as "#" moves to the name it belongs to, unless two problems of the check-up could be meant (then it stays, and can be removed in Settings).

## How a port is blocked: the bsc-block policy

A port can be open through a zone's own port entry, a service, a range
(Fedora's desktop zone opens 1025-65535 for TCP and UDP), a whole protocol,
an accept rule or the zone's target. The port fix changes none of those.
It blocks the port with one firewalld policy of this tool's own,
`bsc-block`:

- ingress zone `ANY` and egress zone `HOST`: it covers every zone at once,
  for connections to this PC;
- priority -32768, so firewalld checks it before every zone and every other
  policy;
- target `CONTINUE`: a connection it does not refuse goes on to the zones
  as before.

For each port that is not Expected it holds one rule, without a family, so
for IPv4 and IPv6:

```
rule port port="8080" protocol="tcp" reject
```

Which single devices keep access to a blocked port is read from firewalld's
settings as they run now, not worked out from the compiled rules. A device
(an address, one MAC address, or each member of an ipset that holds only
single devices now, whatever its type) keeps access when one of these is so:

- a rich accept rule in a zone or policy in use names it for this port (a
  port, a range, a service, a protocol, or no element at all), whatever the
  rule's priority;
- the device itself is bound to a zone that allows the port, and your home
  network does not arrive in that zone too: it is not the zone of a network
  connection, and no network or address range that overlaps your home network
  is bound to it. A container or VM network in the same zone (Podman binds
  its own to `trusted`) makes no difference. The firewall check does not
  count a zone only such a network is bound to.

Before the reject, the policy then holds a copy of that for this port alone:
an address stays an address, a MAC address stays a MAC address, and a limit
of the rule is copied too. Because the policy comes first, the copy also
comes before your other policies for that device and port.

The live rules have to confirm it. A device that is shut out now keeps
nothing. The port is left to manual steps, with the reason, when a device
the settings mean to let in

- is also rejected or dropped on this port by a rule that names it;
- is allowed for this session only: its rule, its address in the zone, or
  what lets that zone in, is not in the saved settings too. The block is saved, so it would make that
  permanent;
- is in a zone that a network or range is bound to as well, and the size of
  your home network cannot be read;
- gets in only on some interfaces or with some addresses (the policy is for
  every zone, so the copy would let it in on all of them; interfaces with no
  address now count too), or it is not certain that it gets in;
- has a rate limit, a source port or an address of this PC in its rule that
  a copy cannot carry exactly, or a service that cannot be read;

and when a single device gets in that no setting explains (a table of your
own, a rule added by hand to firewalld's), one rule lets in more than 64
of them, or not every way in could be checked.

Everyone else loses access, also a device that has a rule for another port
only, or that is bound to the zone your home network is in. The problem, the
port's row and the fix say for each port which devices keep access, and which
of those your settings name lose it ("192.168.1.50 keeps access; 192.168.1.60
loses access"). A network that had access, even a home /24, loses it; mark the
port Expected to keep it.

The first time, the policy is made in the saved settings and the firewall
is reloaded once to load it. Interfaces and addresses bound to a zone for
this session only are bound again after that reload. This happens only
while the saved settings and what runs now are the same (see "After a
restart" below). Later fixes add their rules to the existing policy, now and
in the saved settings, with no reload.

Before it changes anything, the fix's script checks again that it may go
ahead (for example, that nobody changed the policy by hand). Afterwards it asks the live rules again: each
blocked port must let in exactly the devices that the settings from before
the change name, each by the same address or MAC address and at the same
rate, and nobody else, and nothing else may have changed. Otherwise it takes
back what it added and says why. Undo (`--undo`) removes exactly the rules
it added (it keeps a record of them; a rule that was there already stays),
now and in the saved settings, then the policy once it is empty, using
`firewall-cmd` only. When a rule is still there afterwards (or that cannot
be told), the undo names it and fails; so it does when it cannot tell
whether the policy is empty, or cannot delete it. A policy that holds
something this tool did not add stays.

The Firewall app (firewall-config) does not show policies. To see what is
blocked: `sudo firewall-cmd --policy=bsc-block --list-rich-rules`. To remove
every block this tool added by hand, run this and restart the PC:

    sudo firewall-cmd --permanent --delete-policy=bsc-block

The session's interfaces and addresses are saved before the reload (with
more than 256 zones in use, or 1024 of them in one zone, nothing is
reloaded or changed) and put back first when the change is taken back. When
they cannot be, the fix says that the firewall is not as it was, and names
them and the file that lists them; `--undo` only names that file again, and
a restart does not bring them back. An address that a zone with an unusual
name (other characters than letters, digits, `_` and `-`) has for the
session only stops the fix before the reload. Each `firewall-cmd` in
these scripts, their rollback and their undo has a 60-second limit; one that
does not answer is named and counts as a failure. The rules count as in the
running firewall from before the reload on, so when the fix is stopped
during it, the rollback (or `--undo`) takes them out there too; what cannot
be taken out is named.

These ports are not blocked this way; they get manual steps with the reason:

- a port reached through a forwarded port (firewalld lets those in before
  any policy): remove the forward-port by hand. When the port is also open
  directly, the direct way is blocked and only the forward is left to these
  steps;
- a port this PC sends on to a container or another device: the policy is
  for connections to this PC, and those are not (see "Ports forwarded to a
  container" below);
- a port the check is not sure about ("may be reachable", below);
- every port, when the firewall rules could not be read.

A port entry that nothing listens on ("The firewall opens N port(s) that
nothing uses") is listed only when removing it closes the port (for a
range, every port in it; a range of more than 64 ports gets manual steps).
Its fix removes the entry from its zone, now and in the saved settings,
with no reload, and checks that every port of it is closed afterwards. An
entry is left out as an app's (Steam, KDE Connect, ...) only when every port
of it is the app's.

## How the firewall zone fix narrows a zone

The fix changes the wide zone itself: its wide port ranges and whole
protocols go, so do its own services and port entries you untick, and what
you tick is added, now and in the saved settings, with no reload.

- A port entry of the zone that a ticked range holds whole (47998/udp under
  Sunshine's 47998-48000/udp) is replaced by that range; one that reaches
  past it leaves the zone to manual steps, with the reason.
- The zone's `ssh` service is listed like its other services when no SSH
  server is set up here, so unticking it removes it.
- The SSH row stands for the ports the SSH server listens on, and names them.
  One other than 22 is opened as a port, as firewalld's `ssh` service only
  opens 22.
- A ticked SSH, Samba or Syncthing row gets its well-known ports when
  firewalld has no service of that name. An mDNS or DHCPv6 row does not: a
  plain port entry would drop the service's multicast or link-local limit, so
  it is said to stay blocked.
- When the network connections cannot be read, every zone bound to an
  interface is checked as a connection's zone, and the check says so.
- An entry that cannot be put back when the change is taken back, or undone,
  is named, and the undo then fails.

## Who can reach a port

Security Check reads the firewall as it runs. `lib/fwreach.py` evaluates
the live nftables rules (`nft -j list ruleset`, as root) for each
listening port, from each interface that faces a real network (not those
of containers, VMs or VPNs; one with only a link-local address counts, as
devices on that link can reach it), in the order the kernel uses: every
`ip`, `ip6` and `inet` table on the way in, not only firewalld's. Chains
that packets meet before those (the ingress hook, and bridge `prerouting`
and `input` when the network interface is a bridge port) are read as
described below; a table of a family the check does not know makes every
port unknown. iptables-legacy rules (not part of `nft list ruleset`) are not
read. firewalld's settings, read over
D-Bus, only explain the result (which zone, service, port entry or rule let
the port in); the verdict never depends on them, and nothing reads the text
of `firewall-cmd --list-all`. A program listening on both IPv4 and IPv6, or
on an IPv6 address that may take IPv4 too (`[::]` unless
`net.ipv6.bindv6only` is 1), is checked for both.

Each port gets one verdict:

- **open**: other devices can reach it from any address, from a network,
  over another interface, or through a forwarded port. A /24 (IPv6: a /64)
  is your whole home network, so it counts as open, as does anything wider.
- **limited**: only single devices, or this PC's own containers and virtual
  machines (Podman's network in `trusted`), can reach it (an address as /32 or /128,
  one MAC address, not a range of them, or an ipset that holds only single
  devices). That is a
  choice, not a problem: it is listed as a note ("Limited by your firewall
  rules: 9120/tcp hermes only from 10.10.69.141/32 (zone 'FedoraServer',
  rich rule)") and is not an item of the problem.
- **closed**: no rule lets it in.
- **unknown**: nothing lets everyone in for sure, but a rule the check
  cannot evaluate might, or the port is sent on to a container or another
  device (see "Ports forwarded to a container"). It is never shown as closed or limited: it reads "may be
  reachable", counts as reachable, and the fix does not touch it. Every
  port is unknown when the rules cannot be read. So is a port another port
  may be forwarded or redirected to when the check cannot tell which ports
  that rule takes (no port named in the rule itself, a "not this port"
  match, a map of address and port). Every port is unknown when no
  interface facing a network is found (or the addresses cannot be read).
  A UDP port on every address behind a rule on the packet type, or behind
  any rule on the destination (an address, or `fib daddr type`) that a
  multicast or broadcast datagram could pass where a unicast one does not
  (firewalld's mdns, ssdp, llmnr and ws-discovery services, or `fib daddr
  type local drop`), is never called closed or limited by that rule: it is
  "may be reachable". The subnet's broadcast address counts even when `ip`
  does not list it. The same goes for a UDP port bound to a
  multicast address, or to an address that may be a broadcast address the
  check could not read. A port a transparent proxy (`tproxy`) may hand packets
  to is "may be reachable" too. A program bound to one address is checked
  from every address of this PC as well when a forwarded port may end at
  it: a rule for another address of this PC may send packets to that one
  (also to 127.0.0.1, with `route_localnet` on). Then every program is also
  checked from addresses that are not this PC's, which a device on the
  network can send here too (one of each network or range the rules name);
  when that is more than 32, or the rules name them together with something
  else, the port is unknown unless open, and the rules are named. A program bound to one
  address is unknown, not closed, when no address of this PC could be read.
  A program on a loopback address (127.0.0.1) is listed when `route_localnet`
  is on, or could not be read ("may be reachable"). A table that is switched
  off (dormant) is left out, as the kernel does. In the chains packets meet
  before the firewall's own (the ingress hook, bridge `prerouting` and
  `input`), a `drop`, `counter`, `log` or `limit` leaves the verdicts as they
  are (a drop there can only make a port less reachable, so the check may
  over-report, never under-report); a mark set there makes rules on the mark
  unknown; any other statement (a port or address rewrite, a packet type
  change) makes every port unknown. Chains on one hook at the same
  priority run in an order `nft` does not show: every order is checked (all
  combinations, when several priorities or hooks have such chains), a port
  they disagree on (the verdict, or which devices get in) is unknown, and
  the chains are named. With more than 24
  orders a port is unknown unless open. firewalld's settings count as not
  read when it has more than 256 zones, policies or ipsets.

### Ports of a rootless container

A rootless container's port is held by a program of your account
(`rootlessport`, `pasta` or `slirp4netns`), and packets come in to it as to any
other program. So it gets the same verdicts, and `bsc-block` can block it:

```
- 8096/tcp  rootlessport (pid …) for USER's container jellyfin  on 0.0.0.0 - Jellyfin media server in a container: from any address (zone 'FedoraWorkstation', port range 1025-65535/tcp)
```

Its Expected key is the port with that program, whichever container it is for.
An earlier version never listed such a port, so a mark it saved for the bare
port number was for another program and does not cover it. Nor does a mark
for the containers problem "N rootless container(s) are reachable from your
network" of version 1.6: it named no container. The ports count again, and
the containers check says so.

It is judged here on every PC, with Docker, development use or without: an
item of the reachable-ports problem, with its fix; expected when it is a media
server's and the "media server" use is on; or a note when it is blocked, or
limited to single devices. The containers check only names your rootless
containers that publish ports, and points here. A container on a port a media
server often uses (8096) does not start ticked in the port fix unless it is
that media server's.

### Ports forwarded to a container

A container that root's Podman or Docker runs, and that publishes a port
(Jellyfin with `-p 8096:8096`), gets its packets through a forward: the
engine's own firewall rules send what comes in for 8096 on to the container's
address, before any rule of a firewall zone. The program listening on 8096
here (`conmon`) gets none of it. So whatever the zone says about 8096 does not
decide who reaches the container, and `bsc-block` cannot stop it. The check
says so and never calls such a port closed or limited:

```
- 8096/tcp  conmon (pid …) for container jellyfin  on 0.0.0.0 - Jellyfin media server in a container: may be reachable: forwarded to a container or another device at 10.88.0.2 (port 8096/tcp), so the port rules for this PC do not decide who reaches it
```

What happens to the packets after that is not evaluated, hence "may be". When
IPv4 is forwarded and IPv6 reaches a program here, both are said.

The containers check lists it when it runs (Docker is installed, or this PC is
used for development) and the port is published on every address; here is then
only a note that points to it. Else it is an item here. To keep other devices
out, publish the port on this PC only (`-p 127.0.0.1:8096:8096`) and create the
container again. Unticking such a port in the firewall zone fix does not close
it, and the fix says so.

### Rules the check does not read

The check targets a typical gaming and media Bazzite desktop. It reads
exactly what firewalld writes (its zones and policies, services such as
ssh, mdns, ssdp, kdeconnect and steam-streaming, Sunshine's, Jellyfin's or
Plex's ports, rich rules, forwarded ports, marks), what gaming and media
software adds on its own (Tailscale's `ts-input`, Waydroid's rules, a
Podman container's published port), and a few plain rules written by hand
(`iif lo accept`, `ct state established,related accept`, `ct state invalid
drop`, `tcp dport 22 accept`, `ip saddr 192.168.1.0/24 drop`, counter, log,
limit, a chain's policy; a flag list such as `established,related` in
either of its JSON forms). Anything else a packet to a listening port can
get to (a rule with other matches or actions, such as `ct mark`, `socket`,
`tproxy`, `queue` or an iptables `xt` match, as Docker, libvirt or
Kubernetes may write) is outside what it reads; their rules of the plain
shapes above are read as usual. So are a set that rules fill as packets
arrive (a port knock's `add @set`, a meter, a set flagged `dynamic`: what
it holds now says nothing about the next packet), a set or map with a
catch-all element (`*`; an interface name such as `virbr*` is read), `ip6 nexthdr` (an
extension header may come before the transport header) and a chain that
looks like a base chain but whose hook cannot be read. The port is then "may be reachable",
never closed or limited, and the problem names the rule.

A rule packets meet before routing (`prerouting`) may also send another
port's packets to this one, as an iptables `REDIRECT` does. When it does
something there the check does not read, every listening port may be the one
it sends them to: "may be reachable" if a packet to a port the rule names
gets that far, or whenever the rule names no port that can be read. A rule
that only filters, logs, counts or marks is not counted so, and on the
`input` hook only a change of the packet's own port or address is. The
problem names the rule there too:

```
- 8080/tcp  node (pid …)  on 0.0.0.0: may be reachable: rule 7 in table inet mytable, chain input (ct mark 1 accept) is outside what this tool reads
```

The rule is shown roughly as `nft list ruleset` shows it (find it with
`nft -a list chain inet mytable input`); names and values with other
characters than letters, digits and `_ . : / @ + * -` show those as `?`,
and log prefixes and comments are never shown. The port fix leaves such a
port to manual steps and says why; a wide zone whose ranges count as open
only because of such a rule says so too. A rule that rules the packet out
before the part the check does not read (a `tcp dport 8080` in front of it,
for port 22) does not change the verdict, unless it may send that packet on
to port 22 as above.

The problem says who can reach each port and through what, for example:

```
- 3389/tcp  xrdp (pid …)  on 0.0.0.0: from 10.0.0.0/8,192.168.0.0/16 (zone 'FedoraServer', port 3389/tcp); from any address except 10.0.0.0/8,192.168.0.0/16 (zone 'FedoraWorkstation', port range 1025-65535/tcp)
```

Zones bound to addresses ("sources", such as FedoraServer above) count:
firewalld gives a connection from those addresses that zone before the
zone of the interface it came in on. A port open through a forwarded port
says so (`through forwarded port 8080/tcp (zone 'public')`).

This PC can always reach itself (loopback): firewalld accepts it before any
zone or rule, and no fix ever blocks it. A program listening only on
127.0.0.0/8 or ::1 is not reported, unless
`net.ipv4.conf.<interface>.route_localnet` is 1 (Docker with
`userland-proxy` off sets it on `docker0`; kube-proxy and k3s set it
everywhere). Then the kernel routes 127.0.0.0/8 from that interface, and
such a port is reported when other devices can reach it. `::1` is never
routed from another interface.

A connection's zone or the default zone that cannot be read is a low
problem of its own, "Could not check firewall zone X", with the command
that shows it (`firewall-cmd --zone=X --list-all`).

The fix's list has one row per port, blocked in every zone at once, with
one Expected key. With no interface facing a network (an offline laptop),
or with listening sockets the check could not take (more than 512, or `ss`
could not list them), the
port fix, the zone fix and the unused-entry fix change nothing and say
why: they could not check the result afterwards. When `bsc-block` is in the
saved settings but not running (a fix stopped before its reload), the port
fix asks you to restart the firewall (`sudo firewall-cmd --reload`) and run
it again. After the fix the re-check counts what is left of
Expected items as fixed and says so: "checked again: fixed (fixed: 8765/tcp
/usr/bin/python3; Expected: 3389/tcp /usr/bin/krdpserver)".

### After a restart

The verdicts are for the firewall as it runs now. firewalld also has saved
settings, which come back at the next reload or restart. When the two
differ (a port added with `firewall-cmd --add-port` without `--permanent`,
say), the firewall check says so in a low problem of its own, "The saved
firewall settings differ from what runs now", whatever else it finds (its
manual steps: `firewall-cmd --runtime-to-permanent` to keep what runs, or
`--reload` to go back to the saved settings), and the reachable-ports
problem repeats it: "The saved firewall settings differ from what runs now
(…); after a restart, what is reachable may differ." Interfaces
bound for this session only do not count, nor does the empty `bsc-block`
policy an undo leaves running until then. While they differ, the port fix
does not create `bsc-block`, since its one reload would bring back the
saved settings: the ports get manual steps with that reason. The policy's
own rules are checked in both, so a blocked port stays blocked after a
restart.
