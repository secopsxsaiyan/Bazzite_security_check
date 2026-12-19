# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.7.0] - 2026-12-17

### Added

- Fix, Expected or Ignore for every problem. In the window, *Review problems*
  (the dashboard's main button, which counts them; also there when no problem
  has an automatic fix) and each check's page show three choices per problem
  (a greyed-out Fix says why when pointed at). **Expected**
  means "this is how I want it": the problem no longer lowers the score and is
  not offered as a fix, but it stays in the results, marked Expected. It counts
  again when it gets worse (more severe, or a new port or item), and then says
  what changed; once more severe, its items no longer start ticked in the
  fix's item list. **Ignore** leaves it for this check-up. One Apply saves the
  Expected marks and then shows the chosen fixes. Any problem can be marked
  Expected, not only one whose fix would stop a feature you use.
- Settings lists every Expected problem, also ones this check-up did not find,
  each with a Remove button.
- Reports have an "Expected (not counted)" section.
- An open port shows the program behind it: name, process ID, and its
  service, Flatpak app or container when that can be told.
- A port inside a range the firewall zone opens (Fedora's 1025-65535) can now
  be blocked: with a firewall rule for that port alone, now and after a
  restart. Undo removes the rule. Before, such a port had manual steps only.
  Addresses your own accept rules let in keep access: each such rule (also
  one for every port, or one at priority -1) is added again for that port
  before the reject, and undo removes those too. When a rule with a negative
  priority lets the port in from everyone, from one address family (IPv4 or
  IPv6, also written as a `0.0.0.0/0` or `::/0` source or a netmask written
  out, `0.0.0.0/0.0.0.0`), from any network, even a home IPv4 /24 or IPv6
  /64 (`0.0.0.0/1`, `10.0.0.0/8`, `192.168.1.0/24`; only single devices count
  as limited sources, so none of these is copied either: closing the port
  ends a /24's access, or you mark the port Expected),
  from every address but some (`source NOT ...`) or for a destination
  only, a reject would change nothing for most devices, so the port has
  manual steps. An accept with a limit is copied with that limit, so those
  addresses keep access at the rate the rule sets (the reject now refuses
  the rest). An accept that cannot be copied as it is (a limit that cannot
  be read, a source or destination with other characters) leaves the port
  to manual steps; the fix checks this again when it runs and says which
  ports it left. A firewall zone whose name has characters other than
  letters, digits, `_` and `-` is left to manual steps by the port fixes and
  the zone fix, and named in the problem.
- A firewall zone whose own target is "default" but that has a rich rule
  accepting everyone (no source, one address family, or any network, a home
  /24 too) on every port, on a whole protocol, on a wide range of ports
  (1025-65535), or for a service that opens such a range is reported as a
  wide zone too, when that rule really lets them in (no earlier reject or
  drop rule shuts the port). A wide range that reject or drop rules shut
  for every address at priority 0 or below is not counted: firewalld checks
  those rules first. Every address means one rule with no source, no
  destination and no family, or one rule for each family (IPv4 and IPv6,
  alone or as `0.0.0.0/0` and `::/0`); a rule for one family, or one that
  names any other source (a single address, a /24 or a wider network),
  leaves the zone wide.
- The firewall zone fix copies the old zone's reject and drop rules to the
  new zone, so addresses you blocked stay blocked (undo takes them away with
  the rest; rules from several zones are listed with the zone each came
  from). A zone with such a rule that cannot be copied safely (a log prefix
  with a space, for example, or a rule that refuses every connection to
  every port - no source, a whole family, every address but some
  (`source NOT address=...`) or local addresses only (a destination,
  also with an inverted source) - which would block what you tick too) is
  left as it is, with manual steps, and named in the problem and in the
  fix. A rule that shuts out a remote network is copied like any other,
  and `source NOT address="0.0.0.0/0"` (any /0) shuts out nobody. A rule
  for a port, service or protocol that covers something you tick, for
  everyone, a whole address family (also as `0.0.0.0/0.0.0.0`), every
  address but some, or local addresses only (a destination, no source) - a
  port-22 reject with SSH ticked - is not copied, since it would block
  what you chose to keep reachable; a warning names it (and the local
  address it was about). A limit does not change that: up to its rate the
  rule still refuses the connections. One that names its sources (an
  address, a network, an ipset or a MAC address) is copied: it still shuts
  out only those; when they are a network rather than single devices (a
  /24 is your whole home network), a warning says the ticked item stays
  blocked for those addresses. One at a positive priority (firewalld checks
  it after what the zone lets in) is copied too. When every zone is left
  that way, the fix changes nothing and says why.
- What a fix leaves to do by hand is kept with its problem in the report
  also when the fix failed or was skipped.
- In the window, a problem's title and other text from the PC is spoken
  exactly as it is shown, and each problem's title is a heading.
- A "media server" use (`--use media`, and "Media server" in the wizard) for
  a PC that serves films and music to other devices. It is pre-selected when
  Jellyfin, Plex, Emby, Navidrome or MiniDLNA runs as a system or user
  service, when the Jellyfin or Emby Flatpak is installed, or when a running
  Docker or Podman container with an ID the engine gave is made from their
  image (a stopped container serves nothing and does not count; the image's own name, so
  `jellyfin-web` does not count; image names are cut to plain characters
  and 120 of them before they are shown). With it, each server's own ports
  are expected (only a server found here, run by its own service, Flatpak
  or container: a system service only in `system.slice`, a user service only
  in the desktop user's `app.slice`, a Flatpak or a rootless container
  of the desktop user, not of another account, and a container (a Docker or
  Podman scope, or a Podman Quadlet's `--cgroups=split`) only when its ID is
  that of a container found (a container without an ID is not found, and
  none of its ports is opened); a program's name alone does
  not count; not players such as
  Plexamp or Kodi, and not other ports it opens), the firewall zone fix
  lists each server found with the ports it opens (its own ports, not
  firewalld's `plex` or `jellyfin` services, which open others too) and
  ticks it, and fixes that would close the ports of a server found here
  (1900/udp for DLNA included) start unticked. Port 8200 is named MiniDLNA
  only when MiniDLNA is found (Vault and Duplicati use it too). Without the
  use, a reachable media server is still reported, now named as one, with
  how to mark it as expected. A container port published on the ports of a
  server found in a container is named too, when its forwarder belongs to
  that container (by the container ID in its or its parent's control group)
  or, without an ID there, when only one media container found here uses
  that port. Saved answers from an earlier
  version do not turn the use on: the wizard offers it ticked, and the
  check-up notes how to turn it on. When a media server listens, a note says to keep it
  updated, use passwords, leave remote access (Plex Remote Access, router
  port forwarding, UPnP) off unless it is needed, and names a server that
  runs as root.
- `get.sh`: one command to run a check-up or install the app without git,
  which stock Bazzite does not include (`curl … | bash`, `… | bash -s --
  --install`; see "Use it" in the README). It downloads the latest release
  (or `--version`), verifies the SSH signature over SHA256SUMS with its own
  copy of the release key and the archive's checksum, unpacks only the
  tool's own folder into `~/bazzite-sec-audit` (never a `..` or a link),
  replaces only a copy it placed (a git clone there is moved aside), and
  refuses to run as root. A "latest" release older than the copy already in
  `~/bazzite-sec-audit` or the app installed with `--install` is refused
  (`--version X` installs it anyway). The old copy is renamed aside on the same file
  system and deleted only once the new one is in place; if that fails, it
  is put back. `--help` works also when the script is piped into bash.
  The README leads with it pinned to a release's tag
  (`…/v1.7.0/get.sh | bash -s -- --version 1.7.0`), the form to prefer: that
  `get.sh` does not change with the `main` branch; the form that follows
  `main` comes after.
  `make lint` and the smoke test check that its key equals `release-signers`.
- ClamUI setup in the deep check. With the ClamUI Flatpak installed, the
  ClamAV packages are layered with `clamd` in one rpm-ostree step; after the
  restart a fix sets up `clamd@scan.service` for ClamUI (turns on only the
  first `#LocalSocket` line in `/etc/clamd.d/scan.conf` with the socket's
  path, never another socket commented out before it, adds
  `NotifyClamd` to `/etc/freshclam.conf`, turns on and starts clamd only
  once the virus definitions are there; until then the finding has manual
  steps only). clamd counts as set up only when `clamd@scan.service` is
  enabled (`systemctl is-enabled`): one that only runs now is offered the
  fix to turn it on. The fix's undo is line by line: it puts the `#` back
  in front of that one `LocalSocket` line and takes out only the
  `NotifyClamd` lines it added, so later changes to those files (by ClamUI
  or by hand) stay. Another fix adds the desktop user to `virusgroup` when clamd's socket cannot
  be reached (an account in that group already that still cannot reach it
  is reported, without a fix; undo takes the account out of the group only
  when the fix added it; on Fedora Atomic the group's line is first copied
  from `/usr/lib/group` to `/etc/group`, written beside it and put in its
  place, never through a link). On-access scanning, and why SELinux's
  `antivirus_can_scan_system` can stay off (ClamUI passes files with
  `--fdpass`/`--stream`), are only notes.
- ClamUI's privileged helper (`clamui-privileged-helper`, for ClamUI's
  Preferences): a fix downloads the helper of the installed ClamUI's version
  (read from the system's Flatpak installation) from ClamUI's GitHub release,
  its file found in the release's asset list by a strict name pattern, and
  layers it only after `gpg` (in a throwaway home) reports a VALIDSIG by
  ClamUI's pinned signing key, with no expired or revoked signature or key
  (`037273A518BE90BA6EA27B3CDEF2A3E473DE1E26`, shipped in
  `lib/keys/clamui-signing-key.asc`) and the RPM matches the release's
  SHA256SUMS. Before anything is downloaded, the shipped key file's
  fingerprint must be the pinned one and the key must not have expired or
  been revoked; the fix says so plainly when it has, and the check then does
  not offer it. A helper older than ClamUI is offered an update only when it
  was layered from a file, as the fix does; any other is only named in a
  note (never a downgrade). The fix keeps a copy of the RPM it layers
  (root's only, in `/var/lib/bazzite-sec-audit/clamui-helper`): the undo of
  a later update layers that copy again; without one it only takes the new
  helper out, and the fix says so. When the copy cannot be kept, nothing is
  layered. Its SHA-256 is kept beside it, and the undo layers the copy only
  while it still has that checksum. The copies that stay are the one just
  layered, the one its undo puts back, and any an undo step not run yet
  still names; the others are deleted.
- Settings → Virus scanning → "Extra virus signatures (third-party, free,
  opt-in)", off by default (also in the kdialog and terminal settings). When
  on, the deep check offers to add Sanesecurity's and InterServer's free
  lists to `/etc/freshclam.conf` as one marked block; when off again, to take
  that block out and delete its files. They are opt-in because they have no
  formal licence (Sanesecurity: donation-ware; InterServer: none published)
  and give more false alarms. Sanesecurity's come from its mirror
  `mirror.seichter.de`. The lists are not signature-verified: freshclam
  does not check where they come from, so the mirror and
  `sigs.interserver.net` are trusted as they are; Settings, the README and
  the fix say so. No ignore list is added: Sanesecurity's
  `sigwhitelist.ign2` can switch detections off, so a block that still has
  it counts as changed, and its fix takes it out and deletes its file (undo
  lists it again but cannot bring the file back: the fix says that its
  detections stay on until freshclam's next update downloads it). A block that differs from what this version writes
  (edited by hand, or by an older version) is reported, and the fix writes
  only the block again. When the lists are taken out, a running clamd
  reloads so it drops them. Lists that need a key are never added.
- The deep check notes signature lists that need your own key, told apart
  by host in `/etc/freshclam.conf`: with neither URLhaus nor SecuriteInfo
  there and "Extra virus signatures" on in Settings, an info finding with
  the lines to add by hand (no fix, since the key is personal); with the
  setting off, only a note that they can be added (see the README);
  otherwise a note says which are set up. MalwarePatrol
  (no new home users since October 2024) is never suggested, only named in
  the note when it is set up. Only the host of a configured address is
  shown, never its key.

### Changed

- The firewall zone fix narrows the wide zone in place instead of building a
  zone `bazzite-desktop`: its wide port ranges (Fedora's 1025-65535) and whole
  protocols go, so do its own services and ports you untick, and what you
  tick is added, now and after a restart, with no firewall reload. The
  zone's rich rules, addresses, forwarded ports and connections stay as they
  are, so nothing is "not carried over" or moved. The check reads the zones
  from firewalld itself and checks the change on the live rules afterwards;
  when the result is not what was planned, the change is taken back. Undo
  puts the ranges back. A zone that accepts everything, or that only a rich
  rule or a service makes wide, is left to manual steps.
- Ports the firewall opens that nothing uses are found from firewalld's
  settings and the live rules (removing the entry must close the port); the
  fix removes the entry now and after a restart, with no reload, checks the
  port is closed, and undo adds it back.
- A property-based fuzz test (fast-check) of the window's text helpers runs in
  CI (Node 22.12 or newer).
- CI uploads its SARIF results with `github/codeql-action/upload-sarif`
  4.39.7 (pinned by commit).
- CI and the release workflow lint with ShellCheck 0.12.0, downloaded at a
  pinned SHA-256, instead of Ubuntu's 0.9.0. The newer version found five
  `grep -q` calls at the end of a pipe in the smoke test, which can fail at
  random under `pipefail` (the cause of an occasional
  `front-end-uninstall-status-wired` failure), and four unquoted associative
  array keys. They are fixed.
- "Kept on purpose" is now "Expected". The marks are stored in
  `/var/lib/bazzite-sec-audit/expected`; the old `kept` file is read and
  replaced by it the first time the marks are saved, so nothing is lost.
- Fixes that work on a list of items (open and unused firewall ports, the
  firewall zone, Flatpak permissions, layered packages, kernel arguments,
  kernel settings, containers, readable key files, SUID files, world-writable
  files) now ask what is Expected: a ticked item stays as it is and is
  remembered, everything else is fixed. What this PC uses starts ticked, but
  a SUID file never does: outside the system image a backdoor that root's
  account planted looks the same as a real helper, so only you mark one
  Expected, and the list says that its button takes the bit from every file
  left unticked. The list of every such problem, and why a few lists stay as they were, is in
  `docs/expected.md`.
- Unmarking a problem takes effect at once (before: from the next check-up).
- A problem about several things (sudo rules, polkit rules, infected files,
  suspicious autostart entries and their content, SSH keys without a
  passphrase, removed base packages, firewall zones, firmware updates, missing
  anti-cheat settings, home folder modes, ...) is Expected only for the things
  it had when it was marked:
  a new one counts again. Such a problem marked Expected with an earlier
  version, which did not list its things, counts again with a note (which
  ones were meant is not known): to tick the ones that are expected when its
  fix lists them, else to mark it again if it is still expected. Numbers in names stay part of a problem
  ('player1' is not 'player2'). Ports are Expected with the program on them,
  containers with what they publish, SUID files as the file they were. Ports
  you kept on purpose with an earlier version stay Expected for the program
  that uses them at the first check-up. In the file, "%", commas, brackets
  and control characters of an item are written as `%XX`, byte by byte and
  the same in every language setting (accented letters stay as they are), so
  two items never share a key; items saved the earlier way carry over check
  by check: a check's entries are read as written once a check-up where it
  ran has carried over or found again every item of it (an entry of a check
  that did not run keeps its items the earlier way until that check runs).
  A port kept with an earlier version, now used by two programs, is carried
  over to neither, and the problem counts. Infected files that ClamAV
  counted but did not list cannot be marked Expected: nothing tells them
  from files found later, and the problem says so.
- Firewall rules are read in the order firewalld applies them (rules with a
  negative priority first, then reject rules, then what the zone allows, then
  the rest): a port blocked by a reject rule is closed, one that a rule lets
  in only from some addresses says so (a `0.0.0.0/0` or `::/0` source is a
  whole address family, not "some addresses"), and a rule with a log, a limit or a
  positive priority no longer counts as blocking. An inverted source is
  read as firewalld writes it (`source NOT address=...`), and a log prefix
  or a `source-port` or `forward-port` rule no longer looks like a rule for
  the port.
  A reject or drop rule for one local address and no source closes a port
  that listens on exactly that address; one that listens on every address
  still counts as reachable (on the PC's other addresses). An accept for a
  whole address family with a limit no longer keeps that family in past a
  later reject or drop for it.
- Zones bound to addresses ("sources", such as Fedora Server's for
  10.0.0.0/8) are taken into account: a port says who can reach it ("from
  10.0.0.0/8, 192.168.0.0/16 (zone 'FedoraServer')", "only from
  10.10.69.141", "from addresses outside … only through a router"). A port
  that no device on this PC's own network can reach freely is a low problem,
  and so is a wide zone that only addresses behind a router get. The port
  fix closes a port in each zone that lets everyone in, and the firewall
  problem names the zone bound to addresses. A wide zone bound to addresses
  (one that accepts everything, as `trusted`, or opens 1025-65535) is a
  problem of its own, as severe as on a connection, named with its
  addresses; the zone fix moves those addresses to the new zone (undo moves
  them back), except for the zone `trusted`, an ipset or a MAC address,
  which it names with the commands to move them by hand (the manual steps
  say the same). Addresses bound only until the next reload are moved for
  this session only, and undo takes them off the new zone and binds them
  back the same way. When the only
  wide zones are ones the fix leaves, it is not offered. A wide zone bound
  only to single devices (an address, `/32` or `/128`, an ipset or a MAC
  address; a netmask written out, as `/255.255.255.255`, is read as its
  prefix) is an allowance made on purpose:
  a low problem of its own, with manual steps only, unless a connection or
  the default zone has that zone too (then the wide problem names those
  addresses, once). A zone bound to a network, even a /24 (on a home LAN
  every device, this PC's own network included), is the wide problem, with
  the fix. Only a valid IPv4 or IPv6 address or network is moved;
  a MAC address, which firewalld lists bare, is left and named. A zone named
  `bazzite-desktop` from an earlier run is rebuilt by the fix, and undo puts
  its file back as it was saved instead of deleting it (addresses bound to
  it for this session only are bound to it again after the reload, by the
  fix and by the undo, and the fix says so). Fixes run as root refuse to
  back up, and their undo to write back, a file that is a symbolic link or
  sits in a folder another account can change (one not owned by root, or
  writable by its group or others, or a link); the undo replaces the file
  instead of writing through it. A refused write-back no longer stops the
  rest of the undo (a reload, addresses bound again): the undo goes on and
  then reports that it failed.
- A port that the firewall lets in only from single devices you named (an
  accept rule for one address, a MAC address or an ipset of single
  addresses) is a note, not a problem. A rule for a network, even a home
  /24, lets in every device there: the port is a problem.
- The port fix's list has one row per port, closed in every zone that lets
  it in. After the fix, ports left as Expected count as fixed, and the
  summary says which ports were blocked and which are Expected.
- Remote desktop (KDE's, GNOME's, xrdp, RustDesk, AnyDesk) is a feature:
  while it runs or is set to start, its port starts ticked as Expected, and
  blocking it is marked high risk.
- Ticks in an item list are saved only when the fix is applied (or when
  everything is ticked).
- Without the window, the dashboard's *Expected problems…* marks and unmarks
  whole problems; the report page is unchanged.
- The front end's helper script `ui/qml/util.js` is now the ECMAScript module
  `ui/qml/util.mjs`. Its `.pragma library` line is QML-only syntax, so
  CodeQL's JavaScript analysis failed on it and the file was never scanned.
  QML shares a module between its importers just as it shared the library.
- Anti-cheat readiness (`check_anticheat_ready`) now checks and sets all four
  required Easy Anti-Cheat Linux v2 kernel arguments (`lockdown=integrity`,
  `iommu.passthrough=0`, `intel_iommu=on`, and
  `sysctl.kernel.kexec_load_disabled=1`) on non-handheld gaming PCs across both
  `/proc/cmdline` and next-boot `rpm-ostree kargs` (catching runtime-only state
  and staged deletions), keeps stricter `lockdown=confidentiality` intact, and
  checks `/sys/class/iommu` for firmware-disabled VT-d / AMD-Vi.
- Conflicting IOMMU passthrough arguments (`iommu=pt`, `iommu.passthrough=1`,
  `amd_iommu=pt`) are removed automatically when safe while hardware-workaround
  disable arguments (`iommu=off`, `amd_iommu=off`, `intel_iommu=off`) remain
  manual-only, with IOMMU/DMA (`amdgpu`/VFIO/DMAR rollback) and `performance`
  warnings shown on both automatic and manual paths (including non-ostree).
- Safer Secure Boot, handheld, and fail-closed handling: `_secure_boot_state`
  now treats shim `validation is disabled` as Secure Boot disabled; handhelds
  (including `/usr/libexec/hwsupport/handheld-hardware`, Valve/Steam Deck, and
  SMBIOS chassis 30–32) skip IOMMU and lockdown enablement (and Steam Deck
  owners are never told to enable Secure Boot); staged lockdown with Secure
  Boot off, unreadable `/proc/cmdline` or `rpm-ostree kargs`, and runtime
  mismatches withhold automatic fixes/reboots and avoid redundant no-op edits.

### Fixed

- An Expected (kept) problem was reported as "resolved" in every later
  check-up.
- A last line without a line break in the kept file was lost, a kept file that
  was not root's was still read, and saving into a folder named `kept`
  reported success.
- Two programs listening on the same port were reported as one.
- A firewall zone that could not be read was taken as one that opens
  nothing, and kept that way for the rest of the check even once it could be
  read. Now the firewall check says the zone could not be read and leaves it
  out, and a listening port behind it counts as reachable. A connection's
  zone or the default zone that cannot be read is a low problem of its own
  ("Could not check firewall zone ..."), with the command to look at it. A
  zone bound to addresses that cannot be read makes a listening port count
  as reachable too (its devices may get in), with manual steps.
- A port outside 1-65535 (99999/tcp), a range written high to low, or a port
  written with leading zeros (`080/tcp`) was accepted as a port a zone may
  open.
- The port fix removed a port that is open now even when the firewall's
  saved settings could not be read; the next reload might open it again.
  Now it leaves that port as it is, with manual steps, and says why. The
  same goes for a port it would block with a reject rule, and for one whose
  saved settings, with that rule added, would still let it in (an accept
  rule at a lower priority that only they hold, say).
- The port fix could report a port as blocked while an entry it left to
  manual steps still opened it; entries left are now checked against the
  others again. It also leaves a port to manual steps when the saved
  firewall settings would open it again at the next reload, counts a port as
  "already closed" only when the saved settings keep it closed without every
  entry the fix removes in that zone, and says when they let it in from
  some addresses. Its note gives the reason for each port it left, instead
  of always saying the rules changed since the check.
- A media server whose container publishes only a wide range of ports was
  left out of the zone fix's list without a word; the fix now says which
  range it does not open.
- The Markdown report escapes a finding's check and state line.
- The window's screen-reader text for rich dialogs (`plain()` in
  `ui/qml/util.mjs`) removes tags until none is left and decodes entities,
  also decimal and hex ones (`&#60;`, `&#x3c;`), in one pass, so `&amp;lt;`
  stays `&lt;` and `&amp;#60;` stays `&#60;`. CodeQL now scans the QML helpers as
  JavaScript, and this was its finding.
- Checks that piped a command into `grep -q` could fail at random and report,
  for example, "No firewall"; they now read the command's output whole.
- The deep check takes `DatabaseDirectory` from `/etc/freshclam.conf` only
  when it is a real folder (not a link, no `..` in its path) owned by root or
  `clamupdate`, that group and others cannot write, below folders that root
  alone owns and can change (a shared folder such as `/tmp`, sticky or not,
  does not count); otherwise ClamAV's default `/var/lib/clamav` is used, since
  fixes delete files there as root. The extra-signature fixes check that
  folder again right before they delete anything; when that check fails they
  delete nothing and, instead of reporting the files deleted, say once the fix
  is done that they were not deleted and must be deleted by hand. The rest of
  the change stays made (the fix no longer ends with a failure, which offered
  to roll it back and so turned the lists on again).
- Backups and restores of root's files check every folder up to `/`, not only
  the file's own: a folder of root's below one that others may write is
  refused.
- The ClamAV fixes and their undo steps (clamd's `scan.conf`, `NotifyClamd`,
  the extra signatures, a failing extra source), the sudo rule fix, the LLMNR
  fix, the SSH server fix, the automatic login fixes, the SELinux fixes, the
  kernel settings fix, the repository setting fix and Docker's default address
  fix (`daemon.json`) no longer write a configuration file in place:
  they refuse a link in its place or a folder above it that another account
  can change, checked again right before the write (and when the undo runs),
  and replace the file (keeping its owner, mode and label).
- An undo step of the ClamAV fixes that finds a file it may not change (a link
  put there since) says so and fails, but still does the rest: the other
  file, and restarting the services.
- An undo that cannot delete a file of root's that the fix created fails.
- Settings, the saved answers (`profile.conf`) and the last run's score are
  saved through a new temporary file of their own, then moved into place.
- clamd's fix counts the virus definitions only when they are regular files,
  not links.
- The manual steps for ClamUI's helper are as strict as the fix: HTTPS only,
  exactly one helper file in the release, the key is ClamUI's (its
  fingerprint, and no other key), a good signature by it, its line in the
  release's `SHA256SUMS`, and the package's name and version, before they
  install anything; they stop at the first step that fails.
- Undoing ClamUI's helper quotes the package names it takes out; an older
  helper copy is kept only when an undo step names that exact file.
- A rollback inside a fix (visudo or sshd rejecting the change) says
  "restored" only when the file was put back, and "NOT restored" otherwise;
  an undo that cannot write back or delete a file in an account's home
  fails.
- When the firewall refuses to bind an address to a zone for this session
  (bound again after a reload, or moved to the new zone), the fix or undo
  says which one, names the zone as it is, and ends with a failure.
- An ipset bound to a wide zone counts as "a few devices" only when it holds
  single addresses or MAC addresses (`hash:ip`, `hash:mac`), without a
  `netmask=` other than 32 or 128 and without a `timeout=`; one with a
  network, of another type, or that cannot be read is the wide problem.
  Entries listed over several lines are all read, also a MAC or IPv6
  address at the start of a line. An ipset with no saved entries (empty, or
  filled only while the firewall runs) is not a few devices, and the entries
  the running firewall has count too.
- A port that a rule accepts only from an ipset counts as limited to a few
  addresses only when that ipset holds single addresses or MAC addresses as
  above. One from an ipset of networks (`hash:net` with `192.168.0.0/16`, say)
  is reported as reachable, and blocking a port no longer copies such an
  accept rule before the block.
- A container's port is matched to a media server by the host ports that
  container publishes (Jellyfin with `-p 9000:8096` serves 9000), not by the
  server's usual ports, so another container on 8096 is not taken for it.
  The firewall zone fix lists and opens those published ports for a media
  server in a running container too (its usual ports only when the engine
  lists none), and the listening-services check names such a port as the
  server's. A port published on a loopback address only
  (`-p 127.0.0.1:8096:8096`) is not opened, and the list says so. A server
  whose container publishes no port to other devices (and does not use the
  host's network) is listed unticked ("publishes no ports"), instead of
  opening its usual ports, which may be another program's. It always starts
  unticked, even if it was ticked in an earlier run while its container
  published ports, and a tick of it counts for that run only. Those usual
  ports, when the old zone opens them or something listens on them, get
  their own rows as any other open port. One on another container's network
  is listed unticked the same way (its ports are not known), unless that
  container uses the host's network; one on the host's network gets its
  usual ports.
- The firewall zone fix lists a media server in a container that is not
  running now (stopped, or a Quadlet or restart-policy one not started yet)
  unticked, with its ports, so it can be kept reachable by hand. A tick is
  remembered under the server itself, so it carries over once the container
  runs. Each container engine is asked once for that list. A paused,
  stopping or being-removed container counts as not running (also where
  running containers are looked for, which "ps" lists them with), and one
  that publishes its ports on a loopback address only is left out.
- Whether an ipset holds a few devices is read once per run.
- A problem that cannot be marked Expected (it has no list of items) but was
  marked before says that the old mark no longer applies, instead of
  dropping it silently.
- The screen-reader name of a problem's card in the window is its title as
  plain text (tags removed, entities decoded).
- firewalld always lets this PC reach itself (loopback) before any zone or
  rule, so rules about 127.0.0.0/8 or ::1 are read as changing nothing, and
  no fix ever blocks loopback. While `route_localnet` is on for an
  interface (Docker without its userland proxy, k3s), the kernel routes
  127.0.0.0/8 from it, and IPv4 loopback rules are read as ordinary rules.

## [1.6.0] - 2026-11-21

### Added

- An off-screen test of the real windows, `make test-ui`
  (`tests/ui-offscreen.py`): it shows every page in the real front end,
  answers it with the keyboard and the mouse, through every button, row and
  tick box, and checks each answer line; a QML warning fails it. CI runs it
  as the new "UI test" job, in a Fedora container.
- `docs/ui.md` describes the front end for developers: the protocol between
  the root side and the window, what a page is, and how to add one.
- Installing the app (`--install`) offers to add what Security Check's
  window needs when it is missing: `python3-pyside6` (Bazzite's KDE images
  have Kirigami but not PySide6) and, if needed, Kirigami, with the Qt
  libraries they need. On Bazzite and other Fedora Atomic images they are
  layered with rpm-ostree and used after the next restart; on Fedora they
  come from dnf. The question is a change to the PC: Enter answers "Not
  now", and with nobody to answer (or a dialog that fails) nothing is added.
  An app installed or updated by an older version asks once when a check-up
  starts with KDE dialogs (not in a report-only run; again after a failed
  install). `--uninstall` offers to remove what was added (default: keep
  it); with dnf, not when other installed programs need it. When removing
  them fails, the app stays installed unless "Remove anyway" is chosen,
  and `--uninstall` then ends with status 1. The check-up's fix that
  removes layered packages marks these two as high risk on KDE and says that
  without them Security Check goes back to plain KDE dialogs (only for a
  package that is really layered: a request for one the image already has
  changes nothing when removed).
- New README screenshots of the 1.6.0 window, including a fix waiting to be
  confirmed.

### Changed

- The deep check's malware scan helps set ClamAV up instead of only
  skipping. When ClamUI is installed but the system's ClamAV is not (ClamUI
  scans with it), when freshclam is missing, or when there are no or only
  old virus definitions, the check says so and offers a fix: on Bazzite it
  layers ClamAV with rpm-ostree, and it downloads the definitions and turns
  on their automatic update (clamav-freshclam.service). A scan stopped by
  the time limit now says that, instead of blaming the virus database, and
  the scan no longer follows other drives or app images mounted inside the
  scanned folders.
- Extra virus signature sources in freshclam.conf (DatabaseCustomURL): when
  freshclam's log shows that one can no longer be downloaded, the deep check
  says so, names the sources freshclam then never reaches (it stops at a
  source that fails, unless it is only rate-limited), and offers to put a #
  in front of the failing ones. The report shows only the host and file name
  of a source, as its address can hold an access key. Downloading the
  definitions as a fix updates only ClamAV's own sets, so a broken extra
  source does not make it fail.
- The malware scan no longer says "nothing found" when ClamAV did not
  really scan. When clamscan stops with an error of its own (an option it
  does not take, no memory), when libclamav has no temporary folder to work
  in, when the scanner did not start or did not finish (no summary from
  clamscan), or when not one file could be read, the scan is reported as
  skipped, with ClamAV's message. When clamscan reports infected files
  without listing them, that is a finding. After a scan that did finish,
  the report says how many files were scanned and how many could not be
  read or scanned, from clamscan's summary, instead of a general "files
  were left out".
- Security Check now has one window for the whole run. The setup wizard, the
  dashboard, a check's page, the lists of fixes, the "Apply this fix?" page
  and Settings are pages of that window, and questions, messages and errors
  appear over the current page. Before, every page was a new window and the
  app went away between them. While the tool works between two pages (a fix
  being applied, a download) the last page stays, dimmed, with a spinner and
  what is being done. Only the scan's progress bar is still a small window of
  its own, with its tray icon.
- Every page was reworked to one layout: a header, the content, and a bar at
  the bottom with one main button that stands out. Every control can be
  reached with the keyboard and has a name for screen readers. The wizard
  has four steps (the report folder moved into Options), the check and
  "Apply this fix?" pages show what a fix affects in the same way, and texts
  are marked for translation (no translations ship yet).
- A question or message that comes before any page (for example from
  "Install", "Uninstall" or "Update" in the menu) shows as a small window of
  its own size, which grows into the main window when the first page comes.
  On the way it is never given a width or height of 0, which a Wayland
  desktop answers by closing the program.
- Closing the window answers the current page as "cancelled", as before. It
  never stops a fix that is being applied.
- Enter does the page's main action and Esc goes back or cancels on every
  page, except that Esc does nothing on the result page (going back from a
  check must not end the run) and that Enter alone never applies a fix (see
  below). Enter in a text field stays with that field,
  and Enter on a focused button presses that button. In a list of fixes
  and on the wizard's option cards, Space ticks the row or card and Enter
  goes on.
- A key or click meant for one page cannot answer the next. A page that has
  just appeared ignores keys, the buttons' Alt+letter shortcuts and clicks
  for a moment, and a key or mouse button that is still held down from the
  page before cannot answer it however long it is held: the page takes
  input once everything has been let go. A held-down key counts once, on
  the page it was pressed on.
- PageUp, PageDown, Home, End and the arrow keys scroll every page and
  dialog, so text that does not fit can be read without a mouse.
- The "Apply this fix?" page starts with the keyboard focus on no button,
  and Enter applies the fix only while the Apply button itself has the
  keyboard focus. A fix is applied by a click on Apply, by Alt+A, or by
  Enter or Space after moving to the button (Shift+Tab goes straight to
  it): an Enter or Space meant for the page before cannot apply a fix. Esc
  cancels as on every page.
- Easier to read and to use without a mouse. Coloured text (severity and
  risk labels, counts, the score, warnings, the value after a fix) is now
  dark enough to read in the light theme and the dark one; the colour stays
  in the fill, the frame and the icon. Tick boxes and the link in Settings
  show a ring when they have the keyboard focus. On the result page the
  area chips and the list of checks are one Tab stop each, and the arrow
  keys move inside them. The main button underlines its Alt key while Alt
  is held, and a button has the same Alt key on every "Apply this fix?"
  page. Screen readers get the messages in boxes and the text of a
  dialog as plain text. A dialog whose buttons do not fit next to each
  other stacks them. The control with the keyboard focus is always in view:
  a finding that is taller than the window shows its tick box and title,
  not its end. The focus ring, the placeholder of the report folder and the
  tick of a finished step are dark enough in the light theme. A card, row or
  button is read out once, not a second time label by label. Home and End
  work in a dialog's list, and a block of commands shows its cursor.
- Pages hold up with a larger font: the score ring and the step numbers grow
  with the text, a hint that has no room next to the buttons goes above
  them, and the progress window is high enough for its Hide button.
- Changing the theme in Settings switches the open window at once.
- CI uploads ShellCheck and Scorecard results to code scanning on pull
  requests, so the `Protect main` ruleset can pass without an administrator
  bypass. The ruleset and its thresholds are unchanged.

### Security

- Programs the tool starts as the desktop user (the windows, kdialog, the
  browser for the report) and the fixes it runs no longer get a copy of the
  run's lock. Such a program could release the lock while the run was going
  on, or keep it after the run, so that the next one stopped with "Another
  security check is already running".
- The run log is never handed to a program of another account. What the
  window and an undo step print is copied into the log by the tool itself,
  cut to size: at most 256 KiB from the window, and the end of an undo
  step's output (where the reason for a failure is) rather than all of it.
- When the tool closes its window it signals only processes it has checked
  to be the ones it started (by process id and start time), and the window's
  own processes are signalled as the desktop user, not as root. A process
  that merely got the same id later cannot be hit.
- The tool no longer waits for ever on a window that has gone: one that
  ended while a program it started still held one of its pipes or kept
  writing. It carries on with KDE dialogs. When the tool ends, also after
  Ctrl-C pressed twice, a window that hangs or is stopped does not hold it
  up: it always removes its private folder and gives up its lock.
- A stray Enter or Space can no longer start a change in a question window.
  Where "Yes" changes the PC there and then (applying a fix in the plain
  dialog, each undo step, "Undo anyway", rolling back a failed fix, install,
  remove, update), no button or the "No" button is the one Enter presses.
  kdialog presses its first button (its "Yes" place) on Enter in every
  question, warnings included, and cannot be told otherwise, so there the
  "No" answer (Skip, Keep it, Leave it, Cancel) is put in that place and
  the answer is read back the other way round; Esc or closing it is never
  "Yes". The plain questions whose default is "No" get the same. On the
  terminal Enter is "No" for these questions too, and when nobody can be
  asked (no terminal, or a dialog that failed) their answer is "No". So
  `--install`, `--uninstall`, `--install-timer`, `--remove-timer`,
  `--undo` and `--update` no longer run unattended: without a terminal or
  the desktop they say that nothing was changed and exit with status 1
  (also `--undo` with nothing to undo), and when their window stops
  working on the way they end with status 1 too. A fix that fails keeps
  its undo step for `--undo` from the moment it failed (also when the tool
  is interrupted at the rollback question) until a rollback works.
- What a fix prints is copied into the run log like an undo step's output:
  only the end of it, cut to size and marked `fix:`. What kdialog or a
  one-page window prints is read only up to the size of an answer.
- Started with SIGPIPE ignored (the weekly check's systemd service does
  that), the tool starts itself again with the signal at its default.
  Before, `find | head` in the deep checks went on through every folder in
  that case, up to its time limit. CI runs the smoke test in both states.

## [1.5.0] - 2026-11-14

### Added

- OpenSSF Scorecard workflow (weekly, on pushes to `main` and on demand) with a
  README badge. Every action is pinned to a commit.
- OpenSSF Best Practices badge for project 16708.
- Releases carry a build provenance attestation (`.intoto.jsonl`) for the
  source archive, which `gh attestation verify` can check.

### Security

- Deep check fixes for SUID/SGID and world-writable files change a mode as
  administrator only where root alone can change every folder above the
  file. Files of a normal account are changed as that account; a root-owned
  file in a folder another account can change is left to you and named.
  Before, an account that owned a folder above a file could swap it for a
  link, and the fix or its undo would set the mode on a file of its choosing.
- A fix that is interrupted (Ctrl-C, a closed terminal, the tool killed)
  still gets its undo step: the fix runs to its end either way, and the tool
  now waits for it. The same holds for an undo step being marked as done.
- Setting a password refuses an answer with a line break, which would have
  handed `chpasswd` a second account.
- The Markdown report shows file names, settings and command output as plain
  text: no HTML, links, images or code spans from them.
- Recreating a container from compose files that a normal account can
  change warns before you apply: those files decide what starts as
  administrator.
- Started from a folder that an account other than root owns, the tool says
  so when it asks for administrator rights and points to `--install`.

## [1.4.0] - 2026-11-12

### Changed

- A check's page is a Kirigami window in the wizard's style: what the
  check saw, and each finding as a card with the setting now and after the
  fix, what it affects on Bazzite, its side effects and the manual steps
  (long details fold out). Every finding that can be fixed has its own
  tick box, with Select all.
- Choosing what a fix changes (Flatpak apps, firewall ports and services,
  containers, layered packages, SUID files, the fix list) is a Kirigami
  window: each item has its own tick box, a risk (low, medium, high) and a
  warning in its own words, with Select all, Select none and Low risk only.
  A port that belongs to a feature this PC uses is high risk and starts
  unticked; unticking a service the PC uses in the firewall list warns.
- Confirming a fix is a Kirigami window too: now and after, what it
  affects, side effects, the exact commands and whether it can be undone.
- Every other dialog (messages, questions, errors, the fix summary, the
  undo and preset lists) is a Kirigami window in the same style; kdialog and
  the terminal stay as fallbacks.
- Layered packages show what each package is and are high risk when one of
  its services runs now (or for drivers, ClamAV, LACT, ...); firewall ports
  say what they are usually for (a dev web server, PostgreSQL, a game
  server, ...).
- Closing the confirm window skips that fix (it no longer ends the review).
- The fix list only offers "Low risk only" where a tick means a change; the
  firewall list (where a tick keeps something open) has no such button.
- The kdialog and terminal versions show each item's risk and warning in
  its line.

### Fixed

- "Open the full report" did nothing: the browser was started without the
  desktop session's variables (and without Flatpak apps on its path), so no
  browser was found. It now opens, and says where the report is if it
  cannot.

### Changed (report)

- The HTML report starts with "What to do next" (each open problem with the
  one thing to do: fix it in the app, or the first manual step), then the
  findings grouped as Needs attention, Worth a look, Notes and Fixed. Long
  lists fold, manual steps fold, and a bar links to each part.
- Dashboard: a cut-off "In use here" line shows in full as a tooltip; a
  check with only medium problems reads orange, not red.
- Kept list: names every feature of the kept entries, says when a problem
  came back because a new port opened, and no longer shows an empty date.

## [1.3.0] - 2026-11-12

### Added

- Every finding and fix names the Bazzite features it affects (Steam Remote
  Play, Sunshine, KDE Connect, SSH, file sharing, game servers, Docker and
  containers, anti-cheat, hibernation, game performance, Flatpak apps, ...),
  how the fix touches each one (stops it, changes it, you choose in the
  fix, or helps it) and whether this PC uses it ("in use here: Steam is
  installed"). Shown in the fix list, the Apply dialog, each check's page,
  the dashboard rows and the report. Suggested by a user who wanted that
  context before touching a setting kept for Steam Remote Play.
- A fix that would stop a feature this PC uses starts unticked in the fix
  list.
- Kept on purpose: the dashboard lists the problems whose fix would stop a
  feature you use; a kept problem no longer lowers the score and is not
  offered as a fix from the next check on. Untick it to count it again.
  The list is in `/var/lib/bazzite-sec-audit/kept` (root only).

## [1.2.0] - 2026-11-12

### Changed

- The project moved to
  [secopsxsaiyan/Bazzite_security_check](https://github.com/secopsxsaiyan/Bazzite_security_check).
  Releases are published there and signed with a new release key
  (`release-signers`). Copies of 1.1.0 trust the earlier key and look for
  updates in the old repository, so install 1.2.0 once by hand (see the
  README); later updates then come through Settings → Updates.
- The dashboard after the checks is a Kirigami window in the wizard's
  style: a score ring with the grade, the PC and open findings by
  severity, a coloured pill per area, notices (reboot needed, fixed in this
  run, since the last check, report only), action buttons (review and fix,
  open the report, undo, settings) and the checks grouped by area with
  their state and summary. Its answer is validated before use; the kdialog
  list stays as the fallback.
- While checks run (and while a fix is applied), a Kirigami progress window
  matching the wizard replaces the kdialog progress bar, with the app icon
  in the system tray. Closing or hiding it lets the work go on; the tray
  icon shows the progress.
- The progress bar counts finished checks and goes up to 90% while checks
  run, so it never reads 100% while one is still running. The malware scan
  (ClamAV) holds at 90% with a spinner and a note that it can take several
  minutes; 100% comes when everything is done.

## [1.1.0] - 2026-11-11

### Added

- A modern Kirigami front end (PySide6 + Kirigami, both part of Bazzite's
  KDE images) for the setup wizard and the new Settings window: a step
  indicator, cards with switches for how the PC is used (with a "Detected"
  badge), a review page, and Back/Next navigation. It runs as the desktop
  user; the administrator side only accepts answers it can validate. Where
  PySide6 or Kirigami are missing, the kdialog wizard is used as before.
- Settings (wizard welcome page, dashboard, or `--settings`): the theme of
  Security Check's windows (follow the system, light or dark - also applied
  to the kdialog dialogs), and an optional update check at start.
- Updates from GitHub releases (Settings → Updates, or `--update`): the
  release archive is installed as the app only when the SSH signature over
  its SHA256SUMS verifies against the release key that ships with the tool
  (`release-signers`) and the archive matches its checksum. A release
  workflow publishes each `vX.Y.Z` tag with the archive, SHA256SUMS and the
  signature.
- An app icon, used in the application menu, the window title bar and a
  system tray icon that shows the progress while a check runs.

- When the PC is used for gaming, a new check (Anti-cheat readiness) looks
  for the two kernel settings Easy Anti-Cheat for Linux v2 needs that
  Bazzite leaves off: kernel lockdown in integrity mode and kexec disabled
  (what `ujust check-anticheat` reports as FAIL). The fix adds
  `sysctl.kernel.kexec_load_disabled=1`, and `lockdown=integrity` only when
  Secure Boot is on (otherwise it asks for Secure Boot first, since without
  it MOK-signed drivers could stop loading), to the kernel arguments (after
  a reboot) and warns what lockdown blocks:
  unsigned modules, hibernation, and tools that write CPU registers or raw
  memory. Arguments already set are reported as waiting for a reboot.
- `--install` installs the tool as an app: "Security Check" in every user's
  application menu (with an Undo action) and the `bazzite-sec-audit`
  command. Both run a root-owned copy in `/usr/local/libexec`, and ask for
  the administrator password when started. Run `--install` again after an
  update; `--uninstall` removes it. `--install-launcher` now does the same:
  its per-user entry ran the tool as root from a home folder, and an older
  entry is removed because it would hide the app's.
- The "services reachable from your network" finding has a fix when the
  firewall zone opens those ports by itself: it closes them (now and
  permanently, without a reload), and the undo opens them again.
- A new info finding lists ports a firewall zone opens while nothing listens
  on them, with the same fix.

### Changed

- Containers reachable from the network (Docker and rootful Podman) can now
  be fixed by the tool, one checklist item per container. Compose services
  (Docker Compose and podman-compose, including its podman-compose@ units
  and relative file names) get `127.0.0.1:` added to their port lines in
  every compose file of the project, edited as the files' owner, and are
  recreated with the owner's HOME and the project's env file by a compose
  program installed for the whole system (Docker with a root-only
  `DOCKER_CONFIG`). A plain `podman run` container is stopped and kept as
  `NAME-before-fix` (restart policy off) while a new one runs with the same
  options. Every picked container is checked before anything changes and
  every recreate is checked afterwards (running, no all-interface port).
  The undo only touches what the fix got to: the kept container is put back
  only when it is the original (same ID), and a compose service is
  recreated only when the fix reached its `up`. Cases the tool cannot repeat safely stay manual with
  the reason: anonymous volumes, `--rm`, pods, `-P`, a bare `-p PORT`, port
  ranges, combined flags, no `--name`, relative paths, env files and `-e`
  without a value, `~` or shell variables in the compose file, ports in
  other compose forms (including IPv6), and systemd/Quadlet containers.
- The Flatpak sandbox fix grades every app by how likely the change breaks
  it (low, medium or high, with the reason), lists low-risk apps first, and
  starts from a choice: low-risk apps only (recommended), all, or none.
  "All files" (`host`) becomes the home folder in the same mode, so
  viewers, players and office apps keep opening your files; `host-os` and
  `host-etc` (system folders only) are removed without adding home. A system
  app the desktop user also overrides (Flatseal) is restricted in that user
  override too, since it wins over the system one.
- Commands shown before a fix wrap long lines at spaces (marked ↵), so the dialog
  stays on screen instead of growing wider than it and hiding its text.
- `/etc` changes compared with the image are split by area, one finding
  each with a risk grade (high: sudo, login/PAM, polkit, SSH server, boot
  and kernel modules, services and timers, program loader and shell
  startup, software sources, device rules; medium: network/DNS/firewall,
  kernel/audit/crypto; low: everything else), high risk first, one file
  per line ("added: /etc/...").
- The setup wizard looks and flows like a Plasma setup assistant. Each page
  starts with a small "STEP 1 OF 4 · YOUR PC" line, a large title and a
  one-line subtitle, in the default text colour so it reads the same in Breeze
  Light and Dark. Option labels are short enough not to be cut off, and the
  review page has **Change answers…**, which goes back to step 1. The last
  score is shown in its grade's colour. On a terminal, Enter on the review
  page still starts the check.

### Fixed

- The manual LLMNR instructions name the drop-in file the fix writes
  (`90-bazzite-sec-audit.conf`).
- Removing the weekly check keeps the installed copy while the app uses it,
  and the other way round.
- Fixes get their arguments exactly as the check gave them again. Arguments
  with spaces were split, so the sudo fix commented a rule out instead of
  changing `NOPASSWD:` to `PASSWD:`, and several other fixes failed.
- Fix scripts run with umask 022, so the files they create (the LLMNR
  drop-in, Flatpak overrides and updates) are readable by the services and
  accounts that use them.
- A fix is not run when no private temporary folder is available, instead of
  using a guessable file name in `/tmp`.
- The error dialog, the fix list's text and the fix summary are as they were
  before (line breaks, escaping, the undo hint).
- A password typed on the terminal keeps its leading and trailing spaces.

### Security

- Files in home folders (screen lock settings, SSH keys, credential files,
  `.env` files, autostart entries, Sunshine and Flatpak settings) are read as
  the account that owns the home, never as root.
- ClamAV runs as the account whose folders it scans, not as root.
- Programs run as another account no longer share the administrator's
  terminal.
- Paths found by the deep sweeps are read NUL-separated; a line break in a
  file name cannot make another path appear in a finding or a fix.
- Repository section names, file names and existing sysctl lines are quoted
  in generated fix scripts.
- `--install-timer` copies files, not links, to the root-owned folder.
- The weekly check hands its report only to an administrator's session.
- A note is printed when the test settings (`AUDIT_ROOT`, ...) are active.

### Added

- sudo rules that allow every command with exclusions, or a shell-capable
  command (`env`, `bash`, `python`, ...), without a password are findings.
- System accounts with an empty password are findings.
- A signed image whose `policy.json` entry accepts anything is a finding.

## [1.0.0] - 2026-11-04

First release.

### Added

- A KDE wizard (or terminal prompts with `--no-gui`) that asks how the PC is
  used, pre-selected from what is installed, and remembers the answers.
- 23 standard checks across the system image, apps, boot and kernel,
  network, accounts, desktop, and dev and gaming tools, plus 5 deep sweeps
  (`--deep`): SUID/SGID files, world-writable files, autostart entries,
  `/etc` changes compared with the image, and a ClamAV scan.
- A dashboard with the score, a status per area and per check, and the
  settings each check saw.
- A fix checklist, most severe first. Each fix shows the setting now and
  after, its side effects and its exact commands, runs only after
  **Apply**, is checked again afterwards, and records an undo step.
- `--undo`, and a per-run `undo-all.sh`, to reverse applied fixes newest
  first.
- HTML and Markdown reports in the user's Documents folder, with what
  changed since the last check.
- `--install-launcher` for a menu entry, and `--install-timer` for a weekly
  report-only check with a desktop notification.
- `make lint` (ShellCheck) and `make test` (a simulated Bazzite PC with
  stubbed tools), run by GitHub Actions on every push and pull request.

### Security

- Root never writes reports, restores backups or runs an undo step through
  a symlink in a user's folder. Changes to `sshd` and `sudoers` are
  validated and rolled back if they fail.

[Unreleased]: https://github.com/secopsxsaiyan/Bazzite_security_check/compare/v1.7.0...HEAD
[1.7.0]: https://github.com/secopsxsaiyan/Bazzite_security_check/releases/tag/v1.7.0
[1.6.0]: https://github.com/secopsxsaiyan/Bazzite_security_check/releases/tag/v1.6.0
[1.5.0]: https://github.com/secopsxsaiyan/Bazzite_security_check/releases/tag/v1.5.0
[1.4.0]: https://github.com/secopsxsaiyan/Bazzite_security_check/releases/tag/v1.4.0
[1.3.0]: https://github.com/secopsxsaiyan/Bazzite_security_check/releases/tag/v1.3.0
[1.2.0]: https://github.com/secopsxsaiyan/Bazzite_security_check/releases/tag/v1.2.0
[1.1.0]: https://github.com/secopsxsaiyan/bazzite-sec-audit/releases/tag/v1.1.0
[1.0.0]: https://github.com/secopsxsaiyan/bazzite-sec-audit/releases/tag/v1.0.0
