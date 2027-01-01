# Windows monitoring candidate

**Before setup** · [Check the existing Start shortcuts](../docs/windows-field-guide.md#check-both-shortcuts). For an eligible installation use [the packaged updater](../docs/windows-field-guide.md#packaged-desktop-updater). Keep the application and feed outcomes separate. For a first sample without protected components choose [desktop Demo](../docs/windows-field-guide.md#desktop-only-setup).

**Reading an alert?** [Interpret the counters](../docs/operator-guide.md#why-can-there-be-alerts-and-zero-blocks) before treating an observation as a login or a rule as proof of prevention.

This source candidate adds a native Windows 11 x64 desktop monitor and optional
background protection. Linux remains the reference platform. The existing
synthetic Windows core evaluation and release acceptance gates remain available.
This candidate requires independent review and fresh workstation lifecycle
acceptance before release.

## Double-click setup

Use a reviewed copy under your ordinary Windows account. The two launchers
and the setup scripts they invoke leave the existing PowerShell execution
policy in effect. A missing signature or policy refusal means **stop**.
Leave the ZIP and extracted files protected. Ask the administrator for an
approved copy and verify its source and revision before trying again.

- **Start-MEGALODON-Windows.cmd** opens the installed desktop. If it cannot
  update itself, you can decline setup to open it. A first launch offers setup.
- **Setup-MEGALODON-Windows.cmd** opens setup directly. Choose **2** for
  the app alone, **1** for the app with protection or **3** to cancel.

The protection option has additional requirements below. A successful
launch alone cannot establish that background tasks run.

A downloaded ZIP has no Git history, so a copy installed from it cannot use
**Update now**. Setup offers to download current `main` from GitHub instead and
install that. It needs Git for Windows and offers to install it. Answer **N**
to install the folder you reviewed. A Git checkout is always used as it is.
App-only setup on a protected PC keeps Live mode and moves both shortcuts.

## Starting MEGALODON and its support apps

The first start puts a **MEGALODON** icon on the desktop. It opens the Start
menu entry, so it follows every update. A deleted icon stays deleted, and
**Setup** can make a new one.

| Support app | How it starts |
| --- | --- |
| Suricata and Npcap | With Windows, as the background monitor. If its reports stop, **Sensors → Start protection** starts it after Windows asks for permission. A task that was turned off stays off until you run setup again. |
| Ollama | With MEGALODON in Live, hidden, only if it is installed and not answering. **Setup** can turn this off. The window checks that it answers, and [Guardian](../docs/guardian-advice.md) asks it for advice once you choose a model. |
| Wireshark, Nmap, ClamAV, osquery | You open them. MEGALODON does not depend on them. |

Demo starts none of these. **Setup → Check updates at start** is off until you
choose it. It asks GitHub which commit `main` is at and installs nothing.

## One installation command

From a complete reviewed checkout or extracted GitHub source archive, open
ordinary 64-bit Windows PowerShell in the repository root and run:

```powershell
powershell.exe -NoProfile -File .\windows\Install-MEGALODON.ps1 -EnableProtection
```

The installer uses the signed, hash-pinned standalone CPython 3.14.11 x64
installer from Python.org for the native monitor. It installs a private
runtime without requiring WinGet or changing the existing Python 3.13 core
evaluation. It creates a private environment, installs the current checked-out MEGALODON core,
checks the dependencies and sample monitor, and creates Start menu shortcuts.
No Git installation is needed when using an extracted source archive.
Windows policy and signature requirements apply to every script.

**EnableProtection** explicitly requests the signed, hash-pinned Suricata 8.0.9
and Npcap 1.90 installers, a boot monitoring task, daily ET Open updates,
limited outbound firewall containment and Microsoft's cloud reputation Network
Protection in Block mode. Windows requests administrative consent. Npcap
requires its own interactive license acceptance and administrator-only
WinPcap-compatible setup. Leave raw Wi-Fi monitoring disabled. A compatible
existing driver and engine are reused. A different engine hash, disabled
firewall profile or unavailable Defender prerequisites stops protection setup.
Different security products retain their existing configuration.

The reviewed installer bytes, engine version and hashes are in the setup
scripts. If upstream releases change, review and update these pins. The engine
must pass its rule validation before background protection starts. Run the
command without the EnableProtection switch for the desktop and synthetic
evaluation alone.

Publisher documentation includes the [Suricata download page](https://suricata.io/download/),
the [Npcap installation and licensing guide](https://npcap.com/guide/npcap-users-guide.html)
and the [Microsoft Network Protection prerequisites](https://learn.microsoft.com/en-us/defender-endpoint/enable-network-protection).

## Using the monitor

Start **MEGALODON** from the Start menu. Choose **Live** or **Demo** in the
desktop window. Live shows Windows TCP/UDP endpoint snapshots, application
names/PIDs, listening ports, per-adapter receive/send rates, and local listener
review signals. Pause freezes window-local readings. Demo uses synthetic
MEGALODON events and detectors. An optional locally saved history stores only
aggregate endpoint counts.

The window uses the Linux dashboard's styles and globe. It opens in Microsoft
Edge without tabs or an address bar, with its own profile, and falls back to
Chrome or the default browser. The app stops a few seconds after the last
window closes. Background protection keeps running.

| Room | What it shows |
| --- | --- |
| HUD | Connections by app or approximate place, adapter speed, counts, CPU, memory and firewall state |
| Findings | Boot alert groups, inspection alerts, Defender blocks, firewall rules and session changes, each explained |
| Guardian | [Advice](../docs/guardian-advice.md) on what was found, what to do first, decoy files as traps, and an optional local model |
| Sensors | When each source last reported, rule updates, packet inspection and the full protection log |
| Setup | Protection and update state, companion apps, Windows tools, map locations, security feeds and saved counts |
| Reports | A copy of the current session to print or save |
| Evidence | Connections, Listeners, UDP and History tables with filter, sort, details and CSV |
| INTEL | World incident map, security news, the list of security websites, offline port and address lookup, and the remote addresses in use |
| Help | Common tasks and what differs from Linux |

Press **Ctrl+F** to filter Evidence and **Esc** to clear the filter.

The page is served on 127.0.0.1 at a random port. Every request needs a key made
for that launch, the exact host name and, for buttons, the page's own origin.
Buttons can only name an item in a fixed list. They cannot pass a path or command.

**Security feeds** are off until you press **Turn on security feeds** in INTEL,
the HUD or Setup. They bring the Linux incident map and news to Windows. While
MEGALODON is open it then reads five fixed publishers:

| Publisher | What it adds | How often |
| --- | --- | --- |
| ransomware.live | Ransomware claims on the map | Every 6 hours, or as chosen |
| EuRepoC (zenodo.org) | Researched state-linked incidents on the map | Weekly |
| CISA KEV (through GitHub) | Flaws already used in attacks | Every 6 hours |
| NCSC UK | Headlines | Every 6 hours |
| CERT-EU | Headlines | Every 6 hours |

Each publisher sees an ordinary web request from your internet address. Nothing
about this PC is sent. Saved copies are in `%LOCALAPPDATA%\MEGALODON\windows\feeds`
and stay there after you turn updates off. A report on the map or in the news
is not an alert about this PC. If a publisher's certificate comes from an authority
this PC has not met yet, MEGALODON lets Windows check that address once and then tries
again. Windows may add an authority it already trusts, as any Windows app can cause. A
certificate that Windows refuses stays refused. A failed publisher is named as failed, and its last
saved copy stays.

**Map locations** are off until you turn them on. That downloads the free DB-IP
City Lite file from `download.db-ip.com` and asks `api64.ipify.org` for this
PC's public address. Addresses your apps use are looked up locally and never
sent. Turning it off deletes the file. Places are approximate.

**Classic window.** Run the installed `pythonw.exe -I -B -m megalodon_windows --classic`
for the earlier window. It also opens if no browser window appears.

### Check for password stealer leftovers

**Setup → Password stealer leftovers → Turn on** looks for three things that one password stealer leaves behind:

| It looks for | Where |
| --- | --- |
| A startup entry named `WindowsSystemService` | The Run, RunOnce and policy Run keys, and both Startup folders |
| Any startup entry that runs from a temporary folder | The same places. A shortcut is read for its target. |
| An extra `app` folder inside Discord | `resources` in each `app-…` folder of Discord, its PTB, Canary and Development versions |

It is off until you turn it on, in Live. It then looks at once and every ten minutes while MEGALODON is open. It
only reads, as your ordinary account, and never removes, opens or sends anything. What it finds appears in Findings.
Only the part of a command that lies in a temporary folder is shown, because commands can hold passwords.
A file name that cannot be told from what follows it is cut, and ends in “…”.

Each line says **Found**, **Not seen** or **Unknown**. A key, folder or shortcut that cannot be read makes the answer
unknown, and the card names it. Scripts in a Startup folder are named and not opened.

**Not seen does not mean clean.** Scheduled tasks, services and other ways to start are not checked, and a stealer can
take passwords and leave nothing. An installer that waits for a restart can look like the second row, and Discord mods
use the same folder as the third. Discord's folder layout comes from its usual Windows setup and has not been confirmed
on a real PC with this version.

### Read two Windows logs for signs of password theft

**Setup → Signs of password theft in Windows logs → Turn on** covers the last day. It is off until you turn it on.
The switch is one number in your own part of the Windows registry. While it is off, or you are signed out, the
background monitor does not read the Security log. Turning it off also removes what the monitor had found.

| Sign | Log | What it needs |
| --- | --- | --- |
| Chrome refused a program that asked for its key | Application, event 257 from Chrome | Nothing. Read every ten minutes while MEGALODON is open. |
| A scheduled task was made and deleted within a minute | Security, events 4698 and 4699 | Protection, set up again from this version, and one Windows setting. The background monitor reads it every five minutes. |

An administrator turns that setting on once, in PowerShell. MEGALODON never changes it:

```powershell
auditpol.exe /set /subcategory:"{0CCE9227-69AE-11D9-BED3-505054503030}" /success:enable
```

The same line with `/success:disable` turns it off. The long code is Windows' own name for **Other Object Access
Events**, and works in every language.

Kept are the times, the task's name and the program it starts. Its arguments, the account and the text of Chrome's
event are not. The card says **Unknown**, with the reason, when the setting is off, the log cannot be read or the
monitor stopped reporting. **Known since** is later than a day ago when Windows has already overwritten the log, when
there was too much to read, or when the monitor first saw the setting on after that. Nothing is known about the time
before it.

Both are leads. Installers and updates also make short-lived tasks, and how often that happens on an ordinary PC has
not been measured. A program that only copies the password files leaves no trace in either log. Nothing is paused,
blocked or removed. [Why these two logs](../docs/windows-log-plan.md)

### Review recurring boot alerts

In **Live → Findings**, an item marked **×N** groups the same signature ID
among the latest 20 boot alerts. The time is the newest retained match.
Select it to see the group. Read the chart
from oldest to newest. Each bar counts matches in one tenth of the displayed
span. Matches within one recorded second share one bar. Scroll for individual
local times, UTC offsets and severities. A full window can omit earlier matches.
The average gap measures time between alert records, not network attempts.

For [SID 2001219](https://forum.suricata.io/t/question-about-ssh-scan-rule/2981),
the detail view also shows whether the latest local TCP snapshot includes a
port 22 listener. Missing TCP data leaves the result incomplete unless a listener
was observed. The sample cannot establish who sent the traffic, earlier exposure,
a successful login or why a firewall rule was applied. Compare the separate rule
rows for recorded actions. Grouping adds no storage, probes or enforcement.

### Optional inspection

Choose **Inspect packets** to start a separate explicit,
non-promiscuous inspection of the selected adapter. Inspection can examine
visible packet and protocol data. TLS and other encrypted contents remain
encrypted, short connections may be missed, and a snapshot does not establish
connection initiation or Internet direction.

The background monitor runs independently of the desktop window, including
before sign-in. It selects an active physical adapter and uses administrator-
only Npcap access. It writes bounded alert metadata and packet-count statistics
in an administrator-owned Program Files directory. Packet bodies, raw PCAPs,
DNS/HTTP logs, credential collection, file extraction, and remote telemetry
upload are excluded.

## Update rules now

**Two independent results** · [Eligible Git installations](../docs/windows-field-guide.md#packaged-desktop-updater) also check the desktop against GitHub main. Review the proposed commit before accepting. This stages a private desktop as your ordinary account. Reopen from Start after success. Archive installations retain manual desktop setup. Protection components and daily rule scheduling stay separate. [#1701](https://github.com/bartytime4life/MEGALODON/issues/1701) tracks remaining lifecycle checks.

In **Live → Sensors** or **Setup**, select **Update now** and approve the Windows
administrator prompt. This requires an installation with **EnableProtection**.
Each click checks Emerging Threats Open for Suricata rules and destination
indicators, even after a successful check earlier that day. The daily task
stays enabled. Only one refresh can run at a time.

The button shows **Updating…** during the check. On success, the window shows
the local check time and counts. **Already current** means the downloaded
rules and indicators matched the installed set and passed validation again.
**Published** shows when the publisher released the archive. A failed
download or validation leaves the previous snapshot in place. You can retry
immediately.

The boot monitor picks up validated changes automatically. If a separate
**Inspect packets** session is running, stop and restart that session to
load changed rules.

## Automatic containment and updates

The boot monitor uses validated Emerging Threats Open alert rules. The
firewall action is eligible only for an exact public IPv4 command-and-control
destination from a single-address botcc signature, matching revision and a
fresh alert, corroborated by a matching established local TCP socket. Local,
private, reserved, gateway and DNS addresses are excluded. Other alerts remain
review observations. The firewall rules scope outbound TCP by local address,
remote address and remote port, with a maximum of eight active temporary
rules. A separate task clears expired MEGALODON rules every minute, including
at boot. Each rule lasts ten minutes. An applied rule is distinct from a
recorded packet drop or a confirmed Defender block.

The update task checks the fixed HTTPS ET Open endpoint at 3:00 a.m. local time
and at startup if that calendar day has not been checked successfully. It
retries three times, at 30-minute intervals, after failed attempts. The
updater bounds archive and decompression size, reads only the configured
alert categories, excludes unsupported or side-effectful rule keywords,
validates changed generations with Suricata and publishes a protected
hash-checked rules and indicator manifest. The monitor reloads changed
generations after validation and retains the last good snapshot on failure.
The 7-day freshness guard pauses new automatic containment when the feed is
stale. Inspection and independent Defender protection remain available.

If the Windows clock moves backwards beyond the timestamp tolerance, the
monitor pauses containment from a future-dated snapshot. The next refresh
fetches and validates the publisher's rules again, even on the same calendar
day, and preserves the last published timestamp as a minimum. If the publisher
timestamp itself is ahead of the clock, the refresh waits for a correct clock.
Monitoring maintenance uses elapsed time, and temporary rules dated more than
ten minutes into the future are cleared.

## Stopping background protection

From administrator PowerShell in the repository root:

```powershell
powershell.exe -NoProfile -File .\windows\Stop-Protection.ps1
```

This disables only the three MEGALODON tasks and removes the product's own
temporary firewall rules. Windows Defender policy and the Npcap driver are
managed independently. Rerun the reviewed setup with EnableProtection to
resume background monitoring. The installer preserves earlier core
environments and data while preparing a fresh candidate installation.

## Validation and limitations

The native monitor source tests are designed to run with CPython 3.14 on Windows using the
project's installed test environment:

```powershell
python -I -B .\windows\tests\test_monitor.py
python -I -B .\windows\tests\test_inspection.py
python -I -B .\windows\tests\test_window.py
powershell.exe -NoProfile -File .\windows\tests\Test-BootPolicy.ps1
```

The desktop-only staging test creates two temporary Python environments.
It opens the Demo entry point with a substitute window, checks 149 synthetic
events and six findings, then tries a second environment missing the monitor
package. The first copy must still open in Demo mode with identical counts.
This simulates an incomplete copy. It does not run the PowerShell installer,
switch a Start menu shortcut or establish automatic rollback.

For a separate Windows 11 x64 acceptance run, record the reviewed revision,
OS build, runtime and shortcut target on a disposable standard account.
Use desktop-only setup without `-EnableProtection`. Verify Demo on relaunch
and compare tasks and protection settings before and after. Keep interrupted
upgrade, rollback and uninstall results separate from synthetic test results.

The default tests use synthetic observations. The inspection suite's
installed-engine fixture checks are separately selected with --installed.
Native and live flags require a separately authorized prepared host.
Results on the earlier local Windows prototype do not qualify this
repository candidate or its fresh-install lifecycle. The project remains
on release hold pending independent review and native installation, update,
rollback and uninstall evidence.
