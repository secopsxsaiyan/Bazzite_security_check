<p align="center">
  <img src="ui/icons/bazzite-security-check.svg" width="96" alt="Security Check icon">
</p>

<h1 align="center">Bazzite Security Check</h1>

<p align="center">
  <strong>A security check-up for a Bazzite home gaming and development desktop.</strong>
</p>

<p align="center">
  <a href="https://github.com/secopsxsaiyan/Bazzite_security_check/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/secopsxsaiyan/Bazzite_security_check/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/secopsxsaiyan/Bazzite_security_check/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/secopsxsaiyan/Bazzite_security_check?sort=semver"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/secopsxsaiyan/Bazzite_security_check"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/secopsxsaiyan/Bazzite_security_check/badge"></a>
  <a href="https://www.bestpractices.dev/projects/16708"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/16708/badge"></a>
  <a href="LICENSE"><img alt="License: GPL-3.0" src="https://img.shields.io/badge/license-GPL--3.0-blue"></a>
</p>

A KDE wizard asks how you use the PC. The checks then adapt to that and to what is actually installed, and a dashboard shows the result of every check. For each problem you choose **Fix**, **Expected** (this is how you want it) or **Ignore** (for now); each fix shows the setting now and after the fix, its side effects and its exact commands, runs only after you confirm it, is checked again afterwards, and can be undone later.

It is a desktop-friendly counterpart to [ubuntu-sec-audit](https://github.com/secopsxsaiyan/ubuntu-sec-audit), which audits servers against NIST/CIS. This tool leaves out server rules that cost more than they protect on a personal machine, and it never applies a change in bulk.

<p align="center">
  <img src="docs/screenshots/wizard.png" width="49%" alt="The setup wizard">
  <img src="docs/screenshots/dashboard-dark.png" width="49%" alt="The check-up result: the score, what changed since the last check-up, and the start of the list of checks">
</p>

## Features

- **Adapts to the PC.** Gaming, game streaming, development, SSH, file sharing, media server and portable (laptop) use each change what is checked and how strict it is, and the wizard pre-selects what it detects.
- **Fixes you approve one by one.** Every fix shows the current setting, the result, side effects and the exact commands. Nothing changes without your OK, each fix is verified afterwards, and `--undo` reverts it.
- **Native Plasma look.** One Kirigami window for the whole run: the wizard, dashboard, fixes and settings are pages of it, questions appear over the current page, and only the scan's progress bar is a small window of its own. It follows the system theme or a forced light/dark theme; plain kdialog or the terminal when PySide6 or Kirigami is not available (installing the app offers to add them).
- **Knows what a fix touches.** Each fix names the Bazzite features it affects (Steam Remote Play, Sunshine, KDE Connect, SSH, containers, ...) and whether this PC uses them. A fix that would stop a feature you use starts unticked, and you can keep a setting on purpose so later checks stop counting it.
- **Reports you can keep.** An HTML and Markdown report per run, a score with a grade, and what changed since the last check.
- **Signed updates.** Settings → Updates installs a new release only after its SSH signature and SHA-256 checksums are verified.
- **Optional weekly check.** A report-only background run with a desktop notification.

<p align="center">
  <img src="docs/screenshots/confirm.png" width="70%" alt="A fix to confirm: the setting now and after, what it affects on this PC, its exact commands, and that it can be undone">
</p>
<p align="center">
  <img src="docs/screenshots/progress.png" width="540" alt="The progress window holding at 90% during the malware scan">
</p>

## Requirements

- Bazzite (KDE or GNOME) or another Fedora Atomic desktop image. On other systems it says so and asks before checking anything.
- Administrator rights (it asks through pkexec or sudo).
- Optional: PySide6 (`python3-pyside6`) and Kirigami for the Plasma window. Bazzite's KDE images have Kirigami but not PySide6; `--install` offers to add it (on Bazzite it is layered with rpm-ostree and used after the next restart). ClamAV for the `--deep` malware scan: the system's `clamav` and `clamav-freshclam` (which ClamUI also needs), or ClamTk from Flathub. When the system's ClamAV or its virus definitions are missing, the deep check offers to set them up, and with ClamUI everything ClamUI uses (see [ClamAV and ClamUI](#clamav-and-clamui)).

## Use it

Paste one of these into a terminal (Konsole), as yourself, not as root.
They are pinned to a release: `get.sh` is the one of that release's tag, and
it fetches that release. For 1.7.0 (put the newest tag from the
[releases](https://github.com/secopsxsaiyan/Bazzite_security_check/releases)
in its place, in both spots):

Run a check-up once (nothing is installed):

```bash
curl -fsSL https://raw.githubusercontent.com/secopsxsaiyan/Bazzite_security_check/v1.7.0/get.sh | bash -s -- --version 1.7.0
```

Install it as an app, then start it from the application menu:

```bash
curl -fsSL https://raw.githubusercontent.com/secopsxsaiyan/Bazzite_security_check/v1.7.0/get.sh | bash -s -- --version 1.7.0 --install
```

`get.sh` then verifies the release's signature and checksum before it
unpacks anything (see below).

Latest (follows `main`: `get.sh` is whatever the `main` branch holds when
you run it, and it takes the latest release):

```bash
curl -fsSL https://raw.githubusercontent.com/secopsxsaiyan/Bazzite_security_check/main/get.sh | bash
curl -fsSL https://raw.githubusercontent.com/secopsxsaiyan/Bazzite_security_check/main/get.sh | bash -s -- --install
```

All of them download the latest release (or the one named with `--version`)
into `~/bazzite-sec-audit` and start it there; it asks for your
administrator password itself. `get.sh` itself is fetched over TLS (HTTPS)
from GitHub and is not signed: it is the small starter you can read below. It then checks the release it
downloads before it is even unpacked: the SSH signature over the release's
`SHA256SUMS` must be good for the project's release key (the same key the
app's updater trusts, carried inside `get.sh`), and the archive must match
its SHA-256 checksum there. If either is wrong, it stops without unpacking
or changing anything. It never takes a "latest" release older than the copy
in `~/bazzite-sec-audit` or the installed app (ask for one by name with
`--version`). To read it first:

```bash
curl -fsSL https://raw.githubusercontent.com/secopsxsaiyan/Bazzite_security_check/main/get.sh -o get.sh
less get.sh
bash get.sh            # or: bash get.sh --install
```

Do you use ClamUI? Run the deep check once (`--deep`, for example
`bash get.sh --deep` or `~/bazzite-sec-audit/bazzite-sec-audit.sh --deep`):
it offers to set up ClamAV, clamd and ClamUI's helper (see
[ClamAV and ClamUI](#clamav-and-clamui)). This needs the first release after
1.6.0: `get.sh` downloads the latest release, and 1.6.0 does not have the
ClamUI setup (or `get.sh`) yet.

With git (for developers). Stock Bazzite does not include git; use a
toolbox or distrobox, or layer it with `rpm-ostree install git`.

```bash
git clone https://github.com/secopsxsaiyan/Bazzite_security_check.git ~/bazzite-sec-audit
~/bazzite-sec-audit/bazzite-sec-audit.sh
```

`get.sh` replaces only a copy it placed itself. It moves a git clone in
`~/bazzite-sec-audit` to `~/bazzite-sec-audit.git-clone`, and leaves any
other folder of that name alone.

### Install it as an app

```bash
~/bazzite-sec-audit/bazzite-sec-audit.sh --install
```

(`get.sh --install` does the same.) Recommended once you have tried it. Run
from `~/bazzite-sec-audit`, the tool runs as administrator from a folder your
account can change, so a program running as you could alter it first; the
tool says so when it asks for administrator rights. The installed app does
not have that weakness.

This adds **Security Check** to the application menu (System) and the
`bazzite-sec-audit` command for every user on the PC. When you start it, KDE
asks for your administrator password, then the check-up runs as usual. The app
runs a copy owned by root in `/usr/local/libexec/bazzite-sec-audit`, so nothing
running as you can change what later runs as administrator. To update it,
install updates from Settings → Updates (or `--update`): a new release is
installed only after its signature and checksums are verified. `--uninstall`
removes the app; reports, history and undo steps are kept.

When the Plasma window cannot run because `python3-pyside6` (or Kirigami) is
missing, `--install` offers to add it, with the Qt libraries it needs (about
20 packages): with rpm-ostree on Bazzite and other Fedora Atomic images
(layered packages, used after the next restart), with dnf on Fedora. Nothing
is added without a "yes" (Enter answers "Not now"). An app
installed or updated by an older version asks once when a check-up starts
(not in a report-only run). `--uninstall` offers to remove what was added
(default: keep); if removing them fails, the app stays installed unless you
choose to remove it anyway. If a system update ever fails because of the layered
packages, remove them with `rpm-ostree uninstall python3-pyside6` (and
`kf6-kirigami`, if it was added too). The check-up's "Layered packages" fix
can remove them too, and on KDE warns that Security Check then goes back to
plain KDE dialogs (for a package that is really layered, not a request for
one the image already has).

The setup wizard, the dashboard, the fixes and Settings are pages of one
Kirigami (Plasma) window when PySide6 and Kirigami are installed (see
above); without them, or if that window fails, the same
questions come as kdialog windows or on the terminal. Settings chooses the
theme of Security Check's window (follow the system, light or dark), and
whether ClamAV gets extra virus signatures (off unless you turn it on; see
[ClamAV and ClamUI](#clamav-and-clamui)).

For a background check once a week (report only, with a notification), add
`--install-timer`.

## What it checks

| Area | Checks |
| --- | --- |
| System | image signature, system updates, layered packages and overrides, package repositories |
| Apps | Flatpak updates and remotes, Flatpak app permissions |
| Boot | firmware updates, Secure Boot, disk encryption, kernel arguments and CPU mitigations |
| Kernel | SELinux, kernel hardening settings (sysctl) |
| Network | firewall, services reachable from the network, SSH server |
| Accounts | user accounts and passwords, sudo rules, automatic login |
| Desktop | screen locking, home folder permissions, keys and secrets in home folders |
| Dev & gaming | Docker and containers, game streaming (Sunshine), anti-cheat readiness |
| Deep (`--deep`) | SUID/SGID files, files and folders every account can change (not those inside private folders), autostart entries and scheduled jobs, `/etc` changes compared with the image, ClamAV malware scan (and ClamAV's setup: packages, virus definitions and their automatic update) |

`bazzite-sec-audit.sh --list-checks` prints the ids for `--check` and `--skip`, and `--help` lists every option.

### ClamAV and ClamUI

[ClamUI](https://flathub.org/apps/io.github.linx_systems.ClamUI) is only a
window: it scans with the system's ClamAV. When ClamUI is installed, the deep
check (`--deep`) offers fixes for what it needs on the PC. Each one is shown
first and runs only when you confirm it, as every fix does:

1. **Packages.** `clamav`, `clamav-freshclam` and `clamd` (the ClamAV
   daemon), layered in one rpm-ostree step. They are used after a restart.
2. **Virus definitions.** After the restart: download them now and keep them
   up to date (`clamav-freshclam.service`).
3. **clamd.** ClamUI scans with clamd when it answers, which is much faster
   than `clamscan` (that loads all the definitions again for every scan). The
   fix turns on clamd's socket in `/etc/clamd.d/scan.conf` (only the first of
   its two `#LocalSocket` lines), adds `NotifyClamd` to `/etc/freshclam.conf`
   so clamd loads new definitions at once, and turns on and starts
   `clamd@scan.service`. clamd counts as set up only when the service is
   turned on (`systemctl is-enabled`), so that it starts again after a
   restart: one that only runs now is offered the fix to turn it on. Its
   undo puts the `#` back in front of that one `LocalSocket` line only and
   takes out only the `NotifyClamd` lines it added, so later changes to
   those files (by ClamUI or by you) stay.
   It is offered only once the definitions are there: clamd does not start
   without them. clamd keeps the definitions in memory, about 1 GB. On Fedora the
   socket is in a folder only the group `virusgroup` may open; when your
   account cannot reach it, a fix adds it to that group (log in again
   afterwards; its undo takes the account out only if the fix added it). If
   your account is in that group already and still cannot reach it, the
   check says so and offers no fix: the cause is the socket's or folder's
   permissions. On-access scanning (`clamav-clamonacc.service`) is never
   turned on for you: it needs your choice of folders and can slow games.
   SELinux's `antivirus_can_scan_system` can stay off: ClamUI hands files
   to clamd already open (`--fdpass` or `--stream`). A `clamdscan` by path
   cannot scan files in home folders, since clamd runs as its own account.
4. **ClamUI's helper.** ClamUI's Preferences → Database, Scanner and
   On-Access save ClamAV's settings through a small helper that asks for your
   password (`/usr/bin/clamui-apply-preferences`, package
   `clamui-privileged-helper`). The fix downloads the helper of your ClamUI's
   version (from the system's Flatpak installation) from
   [ClamUI's releases](https://github.com/linx-systems/clamui/releases),
   finding its file in the release's list of files,
   and layers it only if its signature was made by ClamUI's signing key
   (fingerprint `0372 73A5 18BE 90BA 6EA2 7B3C DEF2 A3E4 73DE 1E26`; the key
   comes with Security Check in `lib/keys/`) and the file matches the
   release's checksum. The release's `SHA256SUMS` is not signed itself; what
   is checked against the pinned key is the RPM's own detached signature
   (its `.asc` file in the release). Anything else stops the fix and nothing
   is layered. A copy of the checked RPM is kept in Security Check's own
   folder (`/var/lib/bazzite-sec-audit/clamui-helper`, root's only): when a
   later update replaces that helper, its undo layers the kept copy again.
   Without a kept copy (a helper layered before this), the undo only takes
   the new helper out, and the fix says so.
   An expired or revoked signature or key is refused too: before anything
   is downloaded, the fix checks that the key file's fingerprint is the
   pinned one and that the key has not expired or been revoked, and says
   so plainly when it has (the check then does not offer the fix). A helper older
   than ClamUI is offered an update only when it was layered from a file,
   as this fix does; any other older helper (from a package repository, for
   example) is only named in the check's notes. A newer one is never
   replaced.

Every fix has an undo step (Undo on the dashboard, or `--undo`).

**Extra virus signatures.** ClamAV's own signatures (from Cisco Talos,
through freshclam) are always used. Settings → Virus scanning → "Extra virus
signatures (third-party, free, opt-in)" adds free lists from
[Sanesecurity](https://sanesecurity.com/) (phishing, scams, known malware
files) and [InterServer](https://sigs.interserver.net/) (known malware
files). They are off unless you turn them on, because they are not ClamAV's
and their terms are informal: Sanesecurity's lists are donation-ware without
a formal licence, and InterServer publishes no licence. They also give more
false alarms than ClamAV's own.

They are not signature-verified. ClamAV's own definitions are signed and
freshclam checks them; these lists are plain files, and freshclam does not
check where they come from. Sanesecurity's come from its mirror
`mirror.seichter.de`, InterServer's from `sigs.interserver.net`, and both
servers are trusted as they are. No ignore list is added (Sanesecurity's
`sigwhitelist.ign2`, which earlier builds added, can switch detections off:
whoever controls the mirror could use it to hide a file from ClamAV). A block
that still lists it is reported, and its fix takes it out and deletes its
file.

When the setting is on, the deep check offers to add them to
`/etc/freshclam.conf` as one marked block (`# Added by Security Check (extra
signatures)` … `# End of the extra signatures added by Security Check`);
sources you listed yourself are left as they are. When the block is there
but differs from what this version writes (changed by hand, or by an older
version), the deep check says so and offers to write only the block again.
To turn them off, untick the setting and run the deep check again: it offers
to take the block out and delete their files, and a running clamd reloads
so that it drops them too.

Lists that need a sign-up and a key of your own are never added, because the
key is personal. When neither URLhaus nor SecuriteInfo is in
`/etc/freshclam.conf` and "Extra virus signatures" is on in Settings, the
deep check lists them as information (it never lowers the score, and there
is no fix), with the `DatabaseCustomURL` lines to add; with the setting off
it only notes that they can be added (as below). When one or both are there
it only notes which are set up. It tells
them apart by the address's host, and shows only the host, never the key:

- [URLhaus](https://urlhaus.abuse.ch/api/) (abuse.ch): sites that spread
  malware. Free abuse.ch account and Auth-Key; free under abuse.ch's
  [fair-use terms](https://abuse.ch/terms-of-use/), commercial use may need
  a paid plan. Host `urlhaus-api.abuse.ch` (or the older `urlhaus.abuse.ch`).
- [SecuriteInfo](https://www.securiteinfo.com/): malware, phishing and spam
  signatures. Free account (its ID); the free Basic plan has only malware
  over a year old, and newer signatures and commercial use need a paid plan.
  Host `www.securiteinfo.com`
  (`…/get/signatures/YOUR-ID/securiteinfo.hdb`).

MalwarePatrol takes no new home users since October 2024, so it is never
suggested; a MalwarePatrol line you have already (host
`lists.malwarepatrol.net`) is only named in the note, without its receipt
number.

After you add a line: `sudo systemctl restart clamav-freshclam.service`.

## What a fix can affect

Fixes that touch a Bazzite feature say so, in the fix list, the "Apply this fix?" page, each check's page and the report. For each one it says how the fix touches it (**stops it**, **changes it**, **you choose** in the fix, **helps it**, or **left as it is** when only the manual steps would change it) and whether this PC uses it, for example *"in use here: Steam is installed"*.

| Feature | Checks that can touch it | How "in use" is detected |
| --- | --- | --- |
| Steam Remote Play and LAN game transfers | firewall zone, open and unused firewall ports | you chose game streaming; Steam being installed alone is shown as "can't be told" |
| Sunshine game streaming (Moonlight) | firewall, Sunshine autostart, admin page, UPnP | Sunshine is installed, or you chose game streaming |
| KDE Connect | firewall zone, firewall ports | KDE Connect is installed |
| SSH logins to this PC | SSH server and its settings, firewall | an account has `authorized_keys`, or you chose SSH |
| File sharing (Samba, Syncthing, LocalSend) | firewall zone, firewall ports | the service is running or LocalSend is installed, or you chose file sharing |
| Media server (Jellyfin, Plex, Emby, ...) | firewall zone, open and unused firewall ports | Jellyfin, Plex, Emby, Navidrome or MiniDLNA runs as a service, Jellyfin or Emby is installed as a Flatpak, or a container uses their image; or you chose media server |
| Finding printers and devices (mDNS) | firewall zone, port 5353 | avahi-daemon is running |
| Game servers you host | firewall ports, containers reachable from the network | cannot be told; you decide (choosing gaming does not count) |
| Docker | docker group, Docker API | the docker command or socket exists, or you chose development |
| Containers you run | containers reachable from the network | Docker is installed or Podman/Distrobox containers exist, or you chose development |
| Games with Easy Anti-Cheat | anti-cheat readiness | Steam is installed |
| Hibernation and unsigned kernel modules | anti-cheat readiness (kernel lockdown) | hibernation is set up, or DKMS/akmods build modules |
| Game performance | CPU vulnerability protections, anti-cheat readiness (IOMMU) | Steam is installed, or you chose gaming |
| Controller-only play and videos | screen locking | Steam is installed, or you chose gaming |
| Developer tools and scripts | sudo without a password, SSH keys without a passphrase | development tools were detected, or you chose development |
| Flatpak apps | Flatpak app permissions | the apps listed |
| Finding this PC by name from Windows PCs | LLMNR | cannot be told; you decide |
| Remote desktop (KDE's, GNOME's, xrdp, RustDesk, AnyDesk) | ports reachable from the network (3389, 7070, 21115-21119) | its service runs or is set to start (also KDE's `krdpserver` for your account), or the program is running |

**Fix, Expected or Ignore.** In the window, *Review problems* (the dashboard's main button) and each check's page show every problem with three choices:

- **Fix** runs its fix, shown first with its commands. It is greyed out when there is no automatic fix; the manual steps are on the card.
- **Expected** means this is how you want this PC to be. From then on the problem does not lower the score and is not offered as a fix, but it is still listed with its check, marked *✓ Expected*. It counts again if it gets worse: more severe, or a new port or item. The card then says what changed.
- **Ignore** leaves it for now. It still counts, and comes back at the next check-up.

Problems start on Fix when they are high or medium and have a fix (unless the fix would stop a feature this PC uses), otherwise on Ignore. A problem marked Expected earlier shows only *✓ Expected*; press it to choose again. One **Apply** saves the Expected marks and then shows the chosen fixes one by one. Settings lists every Expected problem, also ones this check-up did not find, and each can be removed there. Without the window, *Expected problems…* on the dashboard marks and unmarks whole problems. The marks are stored in `/var/lib/bazzite-sec-audit/expected`, which only root can change; problems you kept on purpose with an earlier version carry over.

**Lists of items.** Some fixes work on a list: ports, apps, packages, files. There you tick what is Expected, and everything you leave unticked is fixed. What this PC uses starts ticked (for example Steam's ports when you stream games), and so does what you ticked before. For an open port the list shows the program behind it: its name and process ID, and its service, Flatpak app or container when that can be told. A port inside a range the firewall opens (Fedora's 1025-65535) is blocked with a firewall rule of its own, which Undo removes again.

## Install from a release

Each [release](https://github.com/secopsxsaiyan/Bazzite_security_check/releases) has the source archive, `SHA256SUMS` and an SSH signature of the checksums. To verify one by hand, with [`release-signers`](release-signers) from this repository:

```bash
v=1.7.0
ssh-keygen -Y verify -f release-signers -I release@bazzite-sec-audit \
  -n bazzite-sec-audit-release -s SHA256SUMS.sig < SHA256SUMS
sha256sum -c SHA256SUMS
tar -xzf bazzite-sec-audit-$v.tar.gz && bazzite-sec-audit-$v/bazzite-sec-audit.sh --install
```

Installed copies update themselves the same way from Settings → Updates.

Releases after 1.4.0 also carry a build provenance attestation (`bazzite-sec-audit-$v.intoto.jsonl`), which shows the archive was built by this repository's release workflow:

```bash
gh attestation verify bazzite-sec-audit-$v.tar.gz --repo secopsxsaiyan/Bazzite_security_check
```

## Privacy and report sharing

Reports can contain hostnames, usernames, filesystem paths, service names, firewall rules, and other sensitive local details. Before you post a report or attach it to an issue, review it and redact anything you do not want to share publicly.

- Do not attach raw reports to public issues unless they are redacted.
- If you are reporting a bug, include only the smallest relevant excerpt.
- See [SECURITY.md](SECURITY.md) for private vulnerability reporting.

## Contributing and security

- Bugs and ideas: open an [issue](https://github.com/secopsxsaiyan/Bazzite_security_check/issues/new/choose). Redact reports first (see above).
- Changes: see [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
- Vulnerabilities: report them privately as described in [SECURITY.md](SECURITY.md), never in a public issue.
- Changes per version: [CHANGELOG.md](CHANGELOG.md).

## License

[GPL-3.0](LICENSE).
