![MEGALODON operator field guide. Start with a sample and trace a finding.](assets/docs/2026-12-23/guide.svg)

# MEGALODON

**Malware Elimination Gateway And Layered Operations Defense Online Network**

MEGALODON helps you review network activity on your computer. Pick a finding, check which observations support it and record what remains unknown. You can do this without a model.

| I want to… | Start here | What to expect |
| --- | --- | --- |
| **Install for the first time** | [Linux desktop](INSTALL.md#linux-reference-desktop) · [Windows 11](docs/windows-field-guide.md) · [Mac evaluation](docs/source-evaluation-setup.md) | Linux is the reference desktop. Windows and Mac offer core evaluation. Windows also has a separate native monitor candidate. |
| **Update a working copy** | [Update MEGALODON](docs/updating.md) · [Check both Windows launchers](docs/windows-field-guide.md#check-both-shortcuts) | Identify the selected copy first. The desktop and detection rules have separate results. |
| **Understand an alert** | [Read the counters](docs/operator-guide.md#why-can-there-be-alerts-and-zero-blocks) · [Visual tour](docs/wiki/visual-tour.md) | Follow an observation to its source before deciding whether to act. |
| **Check a feature** | [Feature guide](docs/operator-guide.md#what-you-can-use-today) · [Supporting apps](docs/software-downloads.md) · [Troubleshooting](docs/operator-guide.md#when-something-looks-wrong) | Distinguish installation, current data and demonstrated behavior. |
| **Practice or test** | [15 lessons](docs/wiki/learning-path.md) · [Offline worksheet](docs/operator-guide.md#offline-practice) · [Workstation checks](docs/workstation-validation.md) | Try a sample before live work. Record each platform separately. |

**Scope** · Stage 0 offline · General AI **UNBOUND** · Release **HOLD**. Optional setup, updates and host operations have separate requirements. [Current evidence](docs/current-state.md) · [ARTEX, MISP, CVE and libsignal](docs/current-state.md#research-and-integration-boundaries) · [Benchmarks](docs/wiki/engineering-case-studies.md) · [December 22 changes](docs/documentation-refresh-2026-12-22-part-2.md)

## See the workspace

<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/workspace-hud-mobile.png">
  <img src="assets/docs/workspace-hud-desktop.png" alt="The HUD with synthetic records. A globe shows six connections beside a local briefing that warns the network view may be incomplete." width="1200">
</picture>

| [Findings](docs/findings-review.md) | [Reports](docs/efficient-recording-reports.md) | [INTEL](docs/cve-records.md) |
| :--- | :--- | :--- |
| <img src="assets/docs/workspace-findings.png" alt="Findings with a synthetic port scan selected, its investigation timeline and the rules-based Evidence assistant. Model analysis is paused." width="380"> | <img src="assets/docs/workspace-reports.png" alt="A 24-hour local report with 1,630 synthetic packet records, three findings and activity bars." width="380"> | <img src="assets/docs/workspace-intel.png" alt="INTEL Stories replaying a week of synthetic flow rows, with empty days marked by dashes." width="380"> |
| What was seen, when, and what is still missing. | A day of records, with coverage marked as limited. | A week of local evidence. A dash means no rows came back. |

Captured December 22 from source [`82c7c357`](https://github.com/bartytime4life/MEGALODON/commit/82c7c3579faecbb430df25a0cf163880384da08a). Every record is synthetic, the addresses are reserved for documentation or private use and the map locations are invented. A second run at `0a23b800`, the source the setup commands install, matched apart from times and synthetic counts. [How these were made](assets/docs/README.md#december-22-workspace-captures) · [Desktop](assets/docs/workspace-hud-desktop.png) · [Phone](assets/docs/workspace-hud-mobile.png)

**Why did this connection get flagged?** Start with a saved finding. Follow its linked event to the recording, check what the recorder missed, then decide what the evidence supports. The read-only dashboard keeps this review local.

| **01  Record** | **02  Investigate** | **03  Explain** |
| :--- | :--- | :--- |
| [Bounded metadata](docs/wiki/technical-deep-dive.md#the-evidence-path) | [Finding inspector](docs/findings-review.md#intrusion-detection) | [History and reports](docs/wiki/operator-guide.md#reports-and-history) |
| Check the source and time window. | Match the event and recording before drawing conclusions. | Include gaps and uncertainty in the handoff. |

> [!IMPORTANT]
> **Which version will I get?** The commands below install `0a23b800` (**0.2.0**), `main` on December 22. An installed copy keeps its version until you [update it](docs/updating.md). The package number alone cannot identify a running copy or verify a release. [Compare the builds](docs/current-state.md#which-build-am-i-reading).

**GitHub setup commands** · [Linux desktop](#linux-bash) · [Mac evaluation](#macos-terminal) · [Windows evaluation](#windows-powershell)

Start from any folder with Git and Python. Each command block checks its pinned revision before launch. Review the source pin and [prerequisites](INSTALL.md#before-you-start) before running them.

**Installation pin** · The setup blocks select `0a23b800`, the December 22 `main` merge of [#1698](https://github.com/bartytime4life/MEGALODON/pull/1698), 78 changes after the earlier pin `93441c30`. CI, the native Linux installer lifecycle and the Windows synthetic runs passed on its tree. The Mac runs for this exact tree were still queued on December 22; the last complete Mac pass was seven changes earlier. [Evidence and gaps](docs/release-notes-v0.2.0.md#evidence-behind-the-december-22-setup-pin). The pin is not a signed release.

**What is new since December 17?** [Changes through December 22](docs/current-state.md#december-22-source) · [Changes through December 21](docs/current-state.md#december-21-source). The pinned source contains `Setup-MEGALODON-Mac.command` for the [local Mac app](docs/source-evaluation-setup.md#set-up-the-local-mac-app) and the [Windows monitoring candidate](windows/WINDOWS-MONITOR.md). The Mac and Windows commands below start the core evaluation only.

[December 16 source checks](docs/current-state.md#december-16-status-and-evidence) · [Explore the HUD](docs/wiki/visual-tour.md) · [Compare 12 app cards](docs/software-downloads.md#choose-a-setup-route) · [See the project timeline](#how-megalodon-got-here)

### From a single finding to the evidence behind it

**M**alware **E**limination **G**ateway **A**nd **L**ayered **O**perations
**D**efense **O**nline **N**etwork.

MEGALODON turns bounded network metadata and separately scoped host observations
into a local Linux investigation workspace. Follow a finding to its recorded
event, inspect the ingestion receipt, compare retained history, and create a
visual report. Local AI preparation remains subject to the release's model hold;
explicit operator workflows keep action authority separate.

**Linux reference · Python 3.11+ · SQLite · Apache-2.0**
**Core use needs no subscription, cloud account, model or GPU.** Optional tools
have their own dependencies, licenses and operational requirements.

**Optional file inspection:** choose a downloaded Linux, Windows or macOS
program in the Linux HUD, then select **Inspect** for local structural and
identification clues. Your own YARA rules in `~/.config/megalodon/yara-rules/`
are compiled and matched in the same sandbox and reported as rule names only.
[Setup, coverage and safety boundaries](docs/file-inspection.md).
The program is never launched or unpacked; results give no safety verdict.

<p>
  <a href="docs/gui-quick-start.md"><strong>Start on Linux</strong></a> ·
  <a href="https://github.com/bartytime4life/MEGALODON/wiki"><strong>Explore the Wiki</strong></a> ·
  <a href="docs/current-state.md"><strong>Capabilities & evidence</strong></a> ·
  <a href="docs/cybersecurity-coverage.md"><strong>Coverage chart</strong></a> ·
  <a href="docs/wiki/technical-deep-dive.md"><strong>Technical deep dive</strong></a> ·
  <a href="docs/documentation-map.md"><strong>Every document</strong></a>
</p>

## Pick your first task

<details>
<summary><strong>Which copy should I open?</strong> Expand the platform map</summary>

```mermaid
flowchart TD
    A["Choose your workspace"] --> B["Ubuntu / Linux"]
    A --> C["macOS"]
    A --> D["Windows"]
    B --> E{"Already installed?"}
    E -->|Yes| F["Verify the managed HUD"]
    E -->|No| G["Check prerequisites"]
    C --> H["Finder app or prepared shortcut"]
    D --> I["Guided setup"]
    H --> J["Synthetic core evaluation"]
    I --> J
    classDef desktop fill:#133c45,color:#eafffc,stroke:#49d9be
    classDef sample fill:#202f54,color:#edf4ff,stroke:#87adff
    class F,G desktop
    class H,I,J sample
```

[Ubuntu preflight](docs/megalodon-tester.md#before-installation) · [Verify the desktop](docs/workstation-validation.md) · [Mac icons and folder prompts](docs/source-evaluation-setup.md#which-mac-icon-should-i-open) · [Windows evaluation](INSTALL.md#windows-core-evaluation)

</details>

| Your starting point | Open in the HUD | What to look for |
| --- | --- | --- |
| A saved finding | **Findings → Inspect linked packet** when available | The matching recording and row. Follow the conversation, then return to the saved packet. |
| A new computer | **Setup → Overview → This computer** on Linux | Check Python, SQLite and the selected store before adding tools. |
| An app you want to use | **Setup → Apps** | Search by task, expand one card and check the installation method before confirming anything. |
| A report to share | **Reports → Saved reports → Save report summary · JSON** | Review UTC dates, counts and coverage. [Keep full reports private](docs/efficient-recording-reports.md#everyday-use). |

**Linux setup at a glance** · 1 required runtime card · 11 optional cards · 0 companion installs needed to open the HUD.

[Compare all 12 cards](docs/software-downloads.md#choose-a-setup-route) · [Understand the buttons](docs/hud-workflow.md#read-the-controls) · [Check the evidence](docs/current-state.md#december-17-source-and-mac-evaluation)

## Get MEGALODON

| Choose your platform | Start here |
| --- | --- |
| **Ubuntu / Linux desktop** | [Install the private desktop app](INSTALL.md#linux-reference-desktop) · [Open the HUD](docs/gui-quick-start.md) |
| **Windows 11 x64** | [Windows monitoring candidate and one-command setup](windows/WINDOWS-MONITOR.md) · [Guided core evaluation](docs/source-evaluation-setup.md) |
| **macOS Intel or Apple Silicon** | [Local Finder app](docs/source-evaluation-setup.md#set-up-the-local-mac-app) · [Update the Mac app and tools](docs/updating.md#macos-core-evaluation) · [Guided core evaluation](docs/source-evaluation-setup.md) · [Terminal instructions](INSTALL.md#macos-core-evaluation) · [Mac apps by feature](docs/macos-install-readiness.md#which-apps-do-i-need) · [Prepare and check your Mac](docs/macos-install-readiness.md) |

### Install directly from GitHub

[Linux desktop](#linux-bash) · [Mac evaluation](#macos-terminal) · [Windows evaluation](#windows-powershell)

Open a terminal **in any folder** and copy one complete block. No ZIP or
Downloads path is needed. First check [prerequisites](INSTALL.md#before-you-start)
and independently review [the selected source revision](https://github.com/bartytime4life/MEGALODON/commit/0a23b800bffc484f646acb30cefed652ba1e1716).
These commands require Git and Python. Run as an ordinary user with a private,
local home directory. Each run creates a new `MEGALODON.*` source folder,
prints its location and checks the commit before starting setup. Keep the
folder. The pin stays fixed when `main` moves and is not a signed release.

Already have a ZIP? Extract it first. Open the folder containing `pyproject.toml`
and follow the [installation instructions](INSTALL.md)
for your platform. A missing `./scripts/install-local.sh` at the home prompt
usually means you are outside the checkout.

#### Linux Bash

Use Python 3.11+ with pip, venv and SQLite. This installs or reinstalls the
per-user desktop app. To update an existing managed app, use the
[maintenance prompt](#manage-the-linux-desktop) instead.

```bash
(
  set -eu
  umask 077
  rev=0a23b800bffc484f646acb30cefed652ba1e1716
  folder="$(mktemp -d "$HOME/MEGALODON.XXXXXXXX")"
  cd "$folder"
  echo "Source folder: $PWD"
  git init -q
  git remote add origin https://github.com/bartytime4life/MEGALODON.git
  git fetch --depth=1 --no-tags origin "$rev"
  git checkout -q --detach "$rev"
  test "$(git rev-parse HEAD)" = "$rev"
  ./scripts/install-local.sh install
)
```

Open **MEGALODON** from the application menu. To type `megalodon` commands from
the guides, [check or add the terminal command](INSTALL.md#run-megalodon-commands-in-a-terminal).
The revision pinned above predates the managed command, so use the alias there.

#### macOS Terminal

Use native CPython 3.11 through 3.15 on Apple Silicon or Intel. This starts
[guided core evaluation](docs/source-evaluation-setup.md) in Bash from zsh or Bash.

```bash
(
  set -eu
  umask 077
  rev=0a23b800bffc484f646acb30cefed652ba1e1716
  folder="$(mktemp -d "$HOME/MEGALODON.XXXXXXXX")"
  cd "$folder"
  echo "Source folder: $PWD"
  git init -q
  git remote add origin https://github.com/bartytime4life/MEGALODON.git
  git fetch --depth=1 --no-tags origin "$rev"
  git checkout -q --detach "$rev"
  test "$(git rev-parse HEAD)" = "$rev"
  /bin/bash ./Start-MEGALODON-Evaluation.command
)
```

#### Windows PowerShell

> [!IMPORTANT]
> **Already have a Start entry?** [Inspect both targets first](docs/windows-field-guide.md#check-both-shortcuts). Keep the previous copy. Use [the installed updater](docs/windows-field-guide.md#packaged-desktop-updater) when available. The pinned core example below predates that desktop updater. For a first native window, use [desktop Demo](docs/windows-field-guide.md#desktop-only-setup).

The separate [Windows monitoring candidate](windows/WINDOWS-MONITOR.md#one-installation-command)
offers a single PowerShell setup command for the native desktop, explicit
packet inspection, bounded containment, daily rule updates and boot monitoring.
The source folder created below contains it, so you can follow that guide from there.

The candidate merged to `main` in [#1685](https://github.com/bartytime4life/MEGALODON/pull/1685) for evaluation.
It is not a release. A clean Windows 11 installation has no recorded result, and
independent review is still needed. Its **Protection** page now has **Update Now**
and grouped boot alerts. The command below starts only the synthetic Windows
core evaluation.

Use Windows 11 x64 with Git for Windows and `py -3.13`. Check the
[Windows folder permissions](docs/platform-baseline.md#5-w1-windows-installation-and-evaluation)
before continuing.

```powershell
& {
  $ErrorActionPreference = 'Stop'
  $rev = '0a23b800bffc484f646acb30cefed652ba1e1716'
  $folder = Join-Path $HOME ("MEGALODON." + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $folder | Out-Null
  Write-Host "Source folder: $folder"
  git -C $folder init -q
  if ($LASTEXITCODE) { throw 'Git initialization failed.' }
  git -C $folder remote add origin https://github.com/bartytime4life/MEGALODON.git
  if ($LASTEXITCODE) { throw 'Git remote setup failed.' }
  git -C $folder fetch --depth=1 --no-tags origin $rev
  if ($LASTEXITCODE) { throw 'Download failed.' }
  git -C $folder checkout -q --detach $rev
  if ($LASTEXITCODE) { throw 'Checkout failed.' }
  $head = git -C $folder rev-parse HEAD
  if ($LASTEXITCODE -or $head -ne $rev) { throw 'Revision check failed.' }
  & (Join-Path $folder 'Start-MEGALODON-Evaluation.cmd')
  if ($LASTEXITCODE) { throw 'Evaluation setup did not finish.' }
}
```

On Mac and Windows, review the setup prompt before typing
`INSTALL CORE EVALUATION`. These launchers prepare a private Python
environment for synthetic evaluation. They do not install the Linux HUD.

### Manage the Linux desktop

**Install or reinstall** using [GitHub from any folder](#linux-bash) or
[an existing checkout](INSTALL.md#linux-reference-desktop).

**Update the app on Ubuntu** · Save your work, then choose [**Setup → Overview → Update center → Update MEGALODON**](docs/updating.md#linux-application-only). In GNOME Terminal, type **1** to check GitHub, review the commit and test links, then type **Y** to install. Enter alone cancels.

**Missing or disabled button?** Right-click **MEGALODON → Update** in the Linux application menu or run this command from any folder. Older builds can open the Ubuntu assistant instead. If the prompt only asks for a SHA, follow the [older prompt instructions](docs/updating.md#linux-application-only).

```bash
"$HOME/.local/bin/megalodon-manage" maintenance update
```

**Uninstall** the desktop app. Close active work and verify your backup. Right-click **MEGALODON → Uninstall**, or open the removal prompt below. Standard removal retains your settings and saved evidence.

```bash
"$HOME/.local/bin/megalodon-manage" maintenance uninstall
```

> [!TIP]
> **GitHub still checking?** Wait for the [main CI run](https://github.com/bartytime4life/MEGALODON/actions/workflows/ci.yml?query=branch%3Amain) to pass, then reopen the prompt. [Open Ubuntu assistant](docs/updating.md#ubuntu-update-center) is a separate option for system packages and tool checks.
>
> The desktop menu actions ask you to confirm in a terminal. In the browser HUD, **Setup → Overview → Desktop updates → Software maintenance** opens the guides. Missing menu actions, a missing `pipx`, or two source checkouts? [Identify your installation](docs/updating.md#first-identify-your-linux-installation-no-changes). If the installed manager does not recognize `maintenance`, use the [one-time reviewed-source bootstrap](docs/updating.md#older-manager-one-time-reviewed-source-bootstrap), without overwriting your existing development work.

[Installation guide](INSTALL.md) · [Update MEGALODON](docs/updating.md) · [Uninstall MEGALODON](UNINSTALL.md) · [Release downloads](https://github.com/bartytime4life/MEGALODON/releases). macOS offers core evaluation. Windows offers core evaluation and an unreleased [monitoring candidate](windows/WINDOWS-MONITOR.md). The [unsigned CI kits](docs/native-installer-kits.md) are candidate packaging evidence.

### Lifecycle, at a glance

<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/maintenance-lifecycle-mobile.png">
  <source media="(prefers-reduced-motion: reduce)" srcset="assets/docs/maintenance-lifecycle.png">
  <img src="assets/docs/maintenance-lifecycle.gif" alt="Choose a shell, check the commit, install or update the Linux desktop, and back up before removal." width="1200">
</picture>

[Still image](assets/docs/maintenance-lifecycle.png) · [Narrow still](assets/docs/maintenance-lifecycle-mobile.png). One short play, then a still. This explains the source workflow; it does not perform maintenance. [Visual sources and retained historical captures](assets/docs/README.md).

## Understand what happened

![How to open an exact finding from a saved packet, recheck its recording on return, or inspect capture bytes in Wireshark desktop.](assets/docs/packet-review-workflow.png)

Choose **Live network → Inspect packets** and read **Evidence quality** alongside the receipt counters. **Open exact finding** follows a qualified match. **Return to saved packet** checks that the recording and row still match before reopening it. [HUD steps](docs/hud-workflow.md) · [Findings guide](docs/findings-review.md).

### Inside a recorded investigation

<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/investigation-timeline-390.png">
  <img src="assets/docs/investigation-timeline-1440.png" alt="Findings timeline with a recorded finding, its linked packet and the latest returned packet. The recording reports drops and one skipped metadata row." width="573">
</picture>

This December 6 synthetic capture shows why the recording receipt matters. Two packets were returned, and the recording reports drops. The timeline still shows which packet was linked to the finding. [Desktop capture](assets/docs/investigation-timeline-1440.png) · [Mobile capture](assets/docs/investigation-timeline-390.png) · [Synthetic browser run](https://github.com/bartytime4life/MEGALODON/actions/runs/47727897368/job/146330286364).

| See the situation | Inspect the evidence | Choose the next step |
| --- | --- | --- |
| Local resources, source status, connection atlas and retained history | Linked findings, event metadata, run receipts and recorded times | Source-specific reports, local advice and separately authorized fixed workflows |
| [Monitoring guide](docs/live-connection-globe.md) | [Finding inspector](docs/control-room-contract.md#qualified-finding-evidence-inspector) | [Operator guide](docs/wiki/operator-guide.md) |

The [December 22 visual edition](docs/wiki/visual-assets.md) takes its workspace captures from [`82c7c357`](https://github.com/bartytime4life/MEGALODON/commit/82c7c3579faecbb430df25a0cf163880384da08a) and its guardian diagram and project timeline from [`0a23b800`](https://github.com/bartytime4life/MEGALODON/commit/0a23b800bffc484f646acb30cefed652ba1e1716). The other diagrams keep their December 21 drawing from [`c430a545`](https://github.com/bartytime4life/MEGALODON/commit/c430a545d643f5200def2ae86b3c301e20ebe116). Coverage assessment dates, benchmark dates and original screenshot revisions remain separate from the rendering date.

**What changed in the package?** The [open-source component review](docs/open-source-review.md) compares two synthetic inventories. One image accounts for the difference between 89 and 88 bundled files. The guide includes a [local comparison command](docs/open-source-review.md#offline-release-comparison) and the evidence needed before a release decision.

## What works today

**Follow one saved observation.** Open **Findings → Intrusion Detection** to compare recorded traffic, sensors, catalog references and response records. The center shows severity when you select an observation. The drawing below comes from the HUD source and contains no live data.

![Four inspection stations around the severity display](assets/docs/2026-12-16/stations.svg)

[Read the four stations](docs/findings-review.md#intrusion-detection) · [Why four ordinary activities matched](docs/current-state.md#what-the-simulator-counts) · [How guide search works without a model](docs/current-state.md#where-the-answer-came-from)

[December 22 change log](docs/documentation-refresh-2026-12-22.md) and [part 2](docs/documentation-refresh-2026-12-22-part-2.md) · [December 17 change log](docs/documentation-refresh-2026-12-17.md) · [December 17 evening log](docs/documentation-refresh-2026-12-17-evening.md) · [December 15 issue snapshot](docs/documentation-refresh-2026-12-15.md#milestones-and-open-work) · [December 16 test evidence](docs/current-state.md#december-16-status-and-evidence)

At [`b707c30e`](https://github.com/bartytime4life/MEGALODON/tree/b707c30efc4d72306d71cd410d7902a2492ab943), the [HUD overview](docs/horizon.md) shows a single live map. Switch to **Links** to compare the same groups or open **Monitoring** for connection details. In [Findings](docs/findings-review.md), an earlier judgment disappears from the current view when its source changes. The history remains available.

[Local AI Setup](docs/local-ai-integrations.md) can save role preferences and test a fixed READY response. General AI analysis remains **UNBOUND / HOLD**. For optional desktop tools, check the distinct [Mac downloads](docs/macos-install-readiness.md) and [Windows publisher links](docs/windows-core-acceptance.md).

<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/cybersecurity-coverage-mobile.png">
  <img src="assets/docs/cybersecurity-coverage.png" alt="Coverage by cybersecurity function. Of 36 equally weighted outcomes, 15 are implemented, 15 partial or held, and 6 proposed." width="1200">
</picture>

The [December 6 coverage ledger](docs/cybersecurity-coverage.md) was reviewed at `819deb8e`, including the [rules-based Evidence assistant](docs/findings-review.md#ask-for-another-perspective). For example, **RS-01** covers packet-to-finding review, while **RC-02** still needs owner-installed recovery evidence. The [function totals](docs/cybersecurity-coverage.md#outcome-counts) are also available as text.

| Capability | Implemented behavior | Meaningful boundary |
| --- | --- | --- |
| [Metadata analysis](docs/jsonl-admission.md) | Validates bounded network metadata, applies three fixed core heuristics and records linked decisions in private SQLite | The audit excludes packet payloads. Source coverage and observation windows limit conclusions |
| [Threat-feed refresh](docs/threat-feeds.md) | `megalodon feeds refresh` updates a labeled private watchlist from operator-chosen IP/CIDR, domain, hosts-file and JA3 feeds. `feeds status` reports freshness. `feeds lifetimes` estimates how long each feed keeps an indicator (Kaplan-Meier) and suggests a decay `lifetime_days`. `feeds warninglists --update` fetches MISP warninglists (CC0) so public resolvers, private ranges, popular sites and shorteners in a feed are dropped or labelled | Conditional fetches and last-good cache preserve available indicators. A warninglist hit means common, not safe. A match is an investigation lead |
| [Slow-attack detection](docs/threat-detection.md) | `SEQUENTIAL_SCAN` (a random walk over first-contact outcomes), `SLOW_EXFILTRATION` (a CUSUM of upload bytes over an allowance), `DNS_TUNNEL_VOLUME` (with opt-in DNS names) add up evidence that window rules miss at slow paces. `LATERAL_NEW_EDGE` reports the first SSH, SMB, RDP or WinRM connection between two internal hosts after a day of learning, and `DIRECT_IP_CONNECT` (with DNS names) a connection to an address no visible DNS answer named. Hourly baselines add [`VOLUME_SPIKE`](docs/layered-activity-review.md). [Labelled synthetic receipts](docs/detector-accuracy-receipts.md#the-bundled-slow-attack-result) list each rule's misses and false alarms | Synthetic cases only; the receipts map where rules are blind, not operational accuracy. DNS-name rules stay off unless `dns_names` is enabled |
| [Rhythm check](docs/rhythm-check.md) | `megalodon rhythm check` fits a comb to stored contact starts and reports jittered, gappy or slow beacons the interval rule misses (`BEACON_COMB`) and expected rhythms that went silent (`RHYTHM_SILENT`). The scheduler runs it hourly; `megalodon report` lists its findings and `--alert` sends each new one once | Read-only, last 72 hours of the audit store. A steady rhythm is not malicious by itself; list known services as expected rhythms |
| [Web server crashes](docs/host-tripwires.md#web-worker-crashes-web-crashes) | `megalodon web-crashes check` reads the nginx and Apache error logs and the kernel log for workers that died on fault signals in the last 24 hours (`WEB_WORKER_CRASH`, bursts `WEB_CRASH_REPEAT`). The scheduler runs it hourly; `megalodon report` and the HUD list its findings and `--alert` sends each new one once | Read-only; the logs usually need root or the adm group, and an unreadable one is reported as a gap. No crash does not mean no attack |
| [Log integrity](docs/log-integrity.md) | `megalodon logwatch baseline/check/accept` reviews system logs and journal files for deletion, truncation, replacement, changes to reviewed content or widened access | Reviewed content ranges and file metadata define coverage. Newly appended lines await review |
| [Linux installation tester](docs/megalodon-tester.md) | Compare installed package bytes, replay synthetic scenarios and optionally verify the managed HUD, audit reader and saved Ollama response | Checks run locally. The explicit READY test leaves general AI analysis on hold |
| [Self-test drill](docs/self-test-drill.md) | `megalodon drill --fixtures-only` exercises network metadata in memory and three temporary host fixtures. The standard drill adds SQLite audit verification and supported native watcher checks | The JSON report distinguishes passed, failed and skipped checks. Live sensor and alert-delivery acceptance require separate evidence |
| [Persistence watch](docs/persistence-watch.md) | `megalodon persistence baseline/check/accept/scan` reviews startup hooks, scheduled jobs, keys, account and privilege changes. The check also reports selected suspicious signs already present at baseline | Evidence depends on readable paths and a trusted baseline. Findings carry metadata and sign labels for review |
| [Listener watch](docs/listener-watch.md) | `megalodon listeners baseline/check/watch/accept` reports new ports, changed owners and wider binds. The live watch can observe short-lived listeners | Namespace and owner visibility depend on permissions and available observations. A close-only event lacks program attribution |
| [Program integrity](docs/binary-integrity.md) | `megalodon binaries verify` compares installed programs and commonly backdoored libraries (PAM, loader, libc, libkeyutils, liblzma) with their dpkg checksums, no baseline needed; `baseline/check/accept` also catch unpackaged programs and edited package records | dpkg only for package checks; a kernel rootkit can lie to it |
| [Process ancestry watch](docs/process-ancestry.md) | `megalodon ancestry watch/check` reports web servers, databases, mail servers, local AI servers (Ollama, llama.cpp `llama-server`, Qdrant) and interpreter-run applications that listen on a port or Unix socket (gunicorn, `node server.js`, `java -jar`) when they start shells, interpreters or tools such as `curl`, `nc` and `id`, the way web shells and exploited services do, as each program starts | Read-only; root for every process and short-lived commands; `watch --trace-execs` (eBPF) for commands gone before the watch reads them |
| [Exec graph](docs/exec-graph.md) | `megalodon exec-graph check/show` learns which programs each program starts, from the running processes or the command log, and reports a new parent-child pair only where the parent's children had settled (Good-Turing missing mass) | Read-only; command lines are not kept; a snapshot sees only live processes, the command log sees every start; learns what it is shown |
| [Rootkit cross-checks](docs/rootkit-check.md) | `megalodon rootkit check` compares two views of processes, kernel modules, ports, folders and preloaded libraries and reports what one hides from the other | No baseline; a rootkit that hooks every view is not seen |
| [Device watch](docs/device-watch.md) | `megalodon devices baseline/check/watch/accept` reports new USB keyboards (keystroke injection), network adapters (implants), storage, removable disks and Thunderbolt devices; `watch` hears each device as it is plugged in, and with `--respond` (the scheduled `devices` job) a new USB keyboard or network adapter can be cut off at once and let back with `enforce undo` | Cut off moments after, not before; never the only keyboard; identifiers are what a device claims |
| [Web-root watch](docs/webroot-watch.md) | `megalodon webroot baseline/check/watch/accept` reports scripts dropped into upload folders, code hidden in images and other served files, new and changed scripts, and known web-shell shapes; `watch` judges each file as it is written and reports a script dropped and soon deleted | Shapes, not proof; `watch` needs Linux inotify |
| [Egress watch](docs/egress-watch.md) | `megalodon egress learn/check/watch/allow` learns which programs connect out and reports a new program connecting out, a known one using a new port, and any program run from a temporary folder, a deleted file or memory that connects out; `watch` names each destination from DNS answers and TLS server names and reports watchlisted and generated-looking names; as root, containers' connections too, named and learned apart, and connections too short for a scan, heard as they close | Process, namespace and name coverage depends on permissions and retained observations; a container's destination is blocked inside that container's own network namespace; connections shorter than a scan are heard as they close, as root, by destination, or with `watch --trace-connects` (eBPF) by their program; encrypted lookups and hellos hide names |
| [eBPF watch](docs/ebpf-watch.md) | `megalodon ebpf baseline/check/accept` lists loaded eBPF programs through the kernel's bpf() interface and reports new, changed and hidden programs, programs held by dropped tools, new pins and unprivileged eBPF | Root; a rootkit hooking every view is not seen |
| [Container watch](docs/container-watch.md) | `megalodon containers baseline/check/accept` reports processes that left their container, containers that become privileged or get the runtime socket, host folders, the host's process or network namespace or a dangerous capability, overwritten escape hooks, the runtime API on port 2375, open runtime sockets and new docker or lxd group members; `watch` (eBPF) reports each program started in the host's namespace from a container as it starts | Root; reads /proc, asks the Docker socket only for names; `check` can miss an escape over within a second, `watch` sees programs started |
| [Hardening drift](docs/hardening-drift.md) | `megalodon hardening baseline/check/accept` reports hardening review checks that get weaker, file capabilities that lead to root (such as `cap_setuid` on a copy of Python), and folders or programs on root's search path that an ordinary account can write to | Reads settings and file attributes; walks local file systems for up to two minutes |
| [Trusted certificates](docs/trust-store.md) | `megalodon trust baseline/check/accept` reports system roots added (traced to the distribution, a local addition or an edited bundle), roots added to browser NSS databases, programs pointed at their own certificate bundle (`SSL_CERT_FILE`, `WGETRC`, `NODE_EXTRA_CA_CERTS`, wgetrc, curlrc, pip, npm, git) and certificate checks turned off | Reads files and browser databases read-only; p11-kit stores, Java keystores and process environments are not read |
| [Package sources](docs/package-sources.md) | `megalodon packages baseline/check/accept` reports apt, dnf, pip, npm, flatpak and snap sources whose signatures or certificates are not checked or checked less strictly, pip extra indexes (dependency confusion), including those in virtual environments, project `.npmrc` files, requirements files, `pyproject.toml` and `Pipfile`, lockfiles that download from a host no registry names, snaps installed with `--dangerous`, signing keys added or moved to where apt trusts them for every source, sources pointed at another server or key, package manager hooks added, and source lists or keyrings an ordinary account can change | Reads files; system, account, project and virtual-environment settings and lockfiles, not yarn's or pnpm's own settings; no key expiry or revocation |
| [Exposed secrets](docs/exposed-secrets.md) | `megalodon secrets scan/baseline/check/accept` finds private keys and credential files other accounts can read, tokens in readable files and shell histories, passwords on command lines, and `.env` files, script copies, dumps and `.git` folders under web roots; it never shows a secret's value | Shapes, not proof; text up to 1 MiB; root to search every home folder |
| [Security report](docs/security-report.md) | Read the current account’s saved check results, findings and suggested next steps in text, HTML or JSON. The report distinguishes account evidence from observed system schedule metadata. | Each result carries the scope and freshness of the check that produced it. |
| [Incident timeline](docs/incident-timeline.md) | `megalodon timeline list/show` tells each incident the response engine built as one story: findings from every check, the decisions made, and the actions enforcement carried out, refused or undid, with the evidence collected; `--entity` follows one address, process, file or account across incidents, and `--format html` exports a static page | Only what the engine saw; local to this machine |
| [Command log](docs/command-log.md) | `megalodon commands init/record/verify/show` records every program the kernel starts (who, from which login, on which terminal, in which folder, with which arguments) in a log signed with a key that changes after every line; the first key is kept off the machine, so lines written before an intruder got root cannot be changed, removed or reordered without `verify` showing it, and the heartbeat carries the last line off the machine | Root; lines after a compromise can be forged; programs that exit within microseconds may be recorded without their arguments, unless recorded with `record --trace-execs` (eBPF) |
| [Evidence off the machine](docs/evidence-shipping.md) | `megalodon evidence push` copies command log lines and evidence bundles to the fleet collector as they are written, signed with the heartbeat key; the collector keeps the first copy of each and reports a line or bundle sent again with other content, and `megalodon fleet evidence --verify` checks the copies with the command log key, up to the line the last heartbeat named | What was written after an intruder got root and before the next push (at most five minutes with the scheduler) |
| [Process memory](docs/memory-capture.md) | `megalodon memory sweep/inspect/capture` finds code that lives only in memory (ELF images in anonymous memory, code run from memfd, temporary or deleted files) and saves a process's memory into a sealed evidence bundle that `evidence verify` checks | Root; reads /proc/PID/mem without stopping the process; captures can hold secrets |
| [Fleet view](docs/fleet.md) | `megalodon fleet enroll/serve/status` collects every machine's signed heartbeats and token-authenticated alerts in one place (or in two or more, each independent) and shows each machine as ok, needing attention or silent; `fleet timeline` joins machines' incident timelines (sent by `timeline push`, signed with each heartbeat key) when they share an address, a watchlisted or generated-looking domain name, or a dropped tool's path in a temporary folder or memory, within a day | Machines can report to more than one collector, each with its own copy, but collectors do not merge; TLS required off loopback; the view is shown to the collector only |
| [Enforcement](docs/enforcement.md) | `megalodon enforce init/run/list/undo` carries out the response engine's decisions: only the actions and playbooks its policy lists, under the pinned response policy, recent and still allowed by the guards. It pauses exact processes (for a set time, if a playbook says so), adds expiring nftables blocks, quarantines files, disables new services, jobs and startup entries, and locks accounts, each with an undo | Off by default; root; entries that existed before and were changed are never disabled |
| [Guardian requests](docs/guardian.md) | `megalodon guardian` lets an outside assistant ask for one listed, reversible action on a numbered target of an incident. You approve each exact request on the [HUD screen](docs/guardian.md#approve-on-screen) or with `guardian show` and `guardian approve`, and enforcement carries it out | Off by default. No agent or model is included or accepted, and an [agent connection](docs/guardian-connection.md) is documented for a lab. `guardian rehearse` uses synthetic findings |
| [Malware check](docs/malware-check.md) | `megalodon malware check` scans named folders with ClamAV and your YARA rules, scans each match again on its own, and with `--respond` hands it to the response engine. An optional [daily check](docs/malware-check.md#run-it-every-day) alerts you to new matches and does nothing else | On demand until you save folders and install the timer. No match does not show that a file is harmless. ClamAV needs current signatures |
| [Known-vulnerable software](docs/known-vulnerable-software.md) | `megalodon vulns check` reads waiting security updates from apt or dnf's local data, a newer kernel than the one running, and programs still running code an update replaced, and puts first the services that listen beyond the machine with a fix waiting. On Ubuntu it also [names the exact CVEs](docs/known-vulnerable-software.md#name-the-exact-cves) in the installed versions, exploited ones first | Only as fresh as the last package-list refresh; with no lists it says it cannot tell. CVE names need Ubuntu's notices, which you fetch with `megalodon vulns notices update`; packages only, not pip, npm or containers |
| [CVE records](docs/cve-records.md) | `megalodon cve lookup/refresh` keeps checked summaries of CVE Program records for the CVEs you name: CISA's SSVC decision points (exploitation, automatable, technical impact), the KEV date, CVSS, CWE, affected versions and suppliers' own product status (Red Hat, Siemens); INTEL's **Show CVE details** shows them on Ubuntu notices | A record describes a flaw, not this machine; affected versions are shown, not compared; fetches only exact record addresses |
| [MISP export](docs/misp-export.md) | `megalodon misp export FILE` writes the newest stored findings' public addresses and domains as one MISP event file for your own MISP, tagged `tlp:amber` and `exercise:generic` for sample or lab data; `misp sightings FILE` writes feed-indicator matches as MISP sightings; `misp share-check FILE` refuses an event with no or a too-strict TLP, an exercise tag, non-public addresses or blocked tags and types before you share it | A new local file only; nothing is sent; `to_ids` is always false because findings are unverified |
| [EPSS scores](docs/epss.md) | `megalodon epss import/update/lookup` keeps one checked edition of FIRST's daily exploitation-likelihood scores and ranks CVE IDs, typed or read from a saved notice, by score and percentile | A population estimate: not presence, reachability or safety on this machine; `update` is the only step that connects |
| [Open doors](docs/open-doors.md) | `megalodon doors check` recognises notebook servers, container APIs, debuggers, Open WebUI, Redis, VNC, Ollama and libvirt among the machine's listeners, and asks each one harmless question to see whether it lets anyone in with no login: open to the network, or open to any local account while it runs as root | This machine's network namespace only; only the services it knows |
| [Rhythm check](docs/rhythm-check.md) | `megalodon rhythm check` fits a Dirac comb to each host's outbound contacts in the stored record or a Zeek conn.log, reports beacons the interval rule misses (jitter, missed callbacks, sleeps over an hour) and expected rhythms that went silent, and can draw them as a static comb strip page | Synthetic evaluation only; regular rhythms are not malicious by themselves, so list known services as expected |
| [APK review](docs/apk-review.md) | `megalodon apk check` reads an Android app file offline and reports debug signing, debuggable builds, backup, cleartext traffic and services, receivers and providers open to every app | Signatures are not verified and resources are not resolved; a clean result is not a safety verdict |
| [Firmware key check](docs/firmware-keys.md) | `megalodon firmware keys` opens firmware images, update bundles and archives offline and reports private keys inside them, keys shared between files, and RSA keys under 2048 bits | Reads squashfs root filesystems (gzip, xz, lzma, lzo, lz4; zstd on Python 3.14+); keys with no structure and unopened formats (UBI, JFFS2) are gaps; a clean result covers only what was read |
| [Boot integrity](docs/boot-integrity.md) | `megalodon boot baseline/check/accept` checks kernels against their packages, matches initramfs and bootloader changes against package-manager activity, and reports weakened Secure Boot, lockdown, module signing and kernel command lines | Files, not what the firmware loaded |
| [Measured boot](docs/measured-boot.md) | `megalodon tpm baseline/check/accept` replays the firmware's TPM event log per bank, compares it with the PCRs and the baseline, and binds each result to the log digest, format and parser version | Root; Linux 5.12+ for PCR values; PCRs 10-15 are not findings; nothing is attested |
| [Clock quality](docs/clock-quality.md) | `megalodon clock check` reads whether the clock is synchronized and from where, measures steps against the boot clock in both directions, and labels uncertain intervals in `megalodon timeline` and `megalodon report` | Steps across a restart are not measured; an unreadable source stays unknown |
| [Crypto inventory](docs/crypto-inventory.md) | `megalodon crypto inventory` lists SSH host keys and algorithms, the crypto policy, package signing keys and configured service certificates, each with its NIST IR 8547 era and expiry; `megalodon crypto keys` and the inventory test RSA public keys for shared primes (batch GCD), close primes (Fermat), small factors and ROCA | Configuration, not what services present; a label is not compliance; no factor is shown and a clean result does not prove a key sound |
| [Login watch](docs/login-watch.md) | `megalodon logins learn/check` learns where, how and when each account logs in and reports successful logins that do not fit: new networks, new SSH keys, unusual hours, service accounts logging in, root over the network, first use of `sudo` | Reads auth.log, secure, journal or wtmp; the baseline is only as good as its logs |
| [Credential access watch](docs/credential-watch.md) | `megalodon credentials watch/check/allow` reports programs other than the expected readers opening SSH keys, browser password and cookie stores, cloud and developer tokens, keyrings, wallets and `/etc/shadow`, and info-stealer sweeps across several kinds | Root fanotify supplies process IDs for delivered events; optional exec tracing can identify short-lived readers. Coverage and attribution can be incomplete. Credential contents are excluded |
| [Tamper detection](docs/tamper-detection.md) | `megalodon tamper baseline/check/accept` reports changes to MEGALODON's code, its scheduled units and its configuration, and stopped, disabled or overdue watches; `megalodon heartbeat send/monitor` posts signed, numbered heartbeats off the machine and reports silence, forgery and replay | A root intruder can change the local baseline; the off-machine record of silence and state changes is what stays |
| [Host report and guided review](docs/security-report.md) | `megalodon report` reads retained checks, incidents and setup. `megalodon review` shows the supported next steps and can run a fixed choice after confirmation | Coverage can be incomplete or stale. Report generation and operator action have different authority |
| [Scheduling](docs/scheduling.md) | `megalodon schedule plan/install/remove` runs each host check on a systemd timer and each live watch (listeners, devices, web root, credentials, egress, ransomware and, as root, process ancestry, the command log and container escapes) as an always-running service, with `--alert`, the eBPF traces where they load, and the response engine's pass and, as root, enforcement; nothing is written without `--yes`, and a system install refuses when root's units would run code another account can change | Removes only its own units; without systemd, prints crontab lines |
| [Evidence collection](docs/evidence-collection.md) | `megalodon evidence collect` writes a bounded bundle of available process, socket, session and file evidence, with optional program copies. Verification checks bundle contents against the manifest and an independently retained digest when supplied | Host bundles can contain sensitive artifacts. Keep local by default and review any explicitly configured delivery |
| [Response engine](docs/response-engine.md) | Correlates findings into incidents and records guarded, reversible action plans under an owner-written policy. Consequential actions need fresh event times; corroboration-required actions need fresh network and host evidence naming the exact target | Shadow decisions only; [enforcement](docs/enforcement.md) rechecks saved support and age, is separately opt-in, and retains existing guards and undo |
| [Automated campaigns](docs/automated-campaigns.md) | Groups distinct rule/target attempts within a bounded window: HIGH at eight attempts of three kinds by default; CRITICAL across two reported sensor labels or five kinds. Also groups participating addresses within a configured network, with a playbook to collect evidence, block and notify | Counts attempts separately from sensor coverage; campaigns remain derived findings; shared ranges can join unrelated actors; allowlist your own scanners |
| [Ransomware watch](docs/ransomware-watch.md) | `megalodon ransomware watch` raises a CRITICAL alarm while files in chosen folders turn from recognized formats into encrypted data, flags ransom notes, names the processes writing them by PID and start time, and forwards to off-machine alerts; with `--respond` (the scheduled `ransomware` job) each finding is decided and enforced at once, so the writers can be paused within seconds; `selftest` proves the chain | Linux inotify; files encrypted before the alarm are not restored; pauses only what the enforcement policy allows |
| [Off-machine alerts](docs/off-machine-alerts.md) | Opt-in forwarding of saved findings to webhooks (JSON, Slack, Discord, ntfy phone push) and RFC 5424 syslog, with `megalodon alerts test` | Best effort: after saving, background-only, rate-limited, secrets in owner-private files; no receipts or lifecycle |
| [Threat signals](docs/threat-detection.md) | Brute force, internal host sweep, port scans paced too slowly for the core rule, outbound exfiltration volume, C2-style beaconing, decoy port/address tripwires, opt-in DNS domain checks (generated names, tunnel-style churn, domain watchlist, offline public/private suffix boundaries), opt-in TLS JA3/JA4/SNI fingerprinting, opt-in ARP and IPv6 neighbour spoofing, rogue DHCP/DHCPv6 server and rogue IPv6 router detection, opt-in DNS bypass detection (plain DNS, DNS over TLS or HTTPS that skips the local resolvers) and a local IP/CIDR/domain watchlist (with STIX import) beside the core rules | Bounded, uncalibrated review signals; block planning names the remote party and stays plan-only |
| [Host tripwires](docs/host-tripwires.md) | Canary bait files that report reading, change or deletion; agent lures, notes to AI agents naming an account no one has and a page no page links to, so a login tried as it or a request for the page (`LURE_FOLLOWED`) shows an AI agent at work; plain lures, which state an account and a page of their own as facts, for agents that refuse instructions found in files (`LURE_USED`); auth-log review for brute force, password spraying, success-after-failures, sudo abuse and new privileged accounts; web access-log review for one address asking for many pages that are not there (`WEB_PATH_SCAN`), many parameter names of one page (`WEB_PARAM_SCAN`) object numbers in order (`WEB_ID_WALK`), the same state-changing request many times in one second (`WEB_RACE_BURST`) or a long run of failed-backend answers (`WEB_UPSTREAM_FAILING`) | Explicit operator commands; logs and file access times have documented blind spots |
| Visual investigation | **Defense overview** with four cards (protect this PC, monitor network, review findings, Local AI), then the guided next step, direct evidence routes and optional app disclosure; Findings, Sensors, Setup, Reports, Evidence and Help | Sensor alert context is separate from saved Findings; source and time windows limit conclusions |
| History and reporting | Segmented evidence, indexed baseline comparisons, selection-bound visual reports and fixed schedules | Missing intervals remain missing; packet and flow units stay separate; resource averages round at the final display step |
| Optional sources | TShark, closed Zeek logs, strict Suricata admission and separate background observations | Importer, installed tool and qualified producer are distinct. The [TShark note](docs/offline-analysis.md#tshark-464-on-ubuntu-26041) separates the baseline version-line failure, PR #1024's correction and the remaining AppArmor read limit |
| Host review | Lynis, AIDE, hardening posture, persistence, passive gateway review and own-account program/socket review | Scoped observations; root-only and unobserved activity can be missed |
| File inspection | Explicit signed-in submission, bounded structural and identification clues, your own YARA rules matched in the sandbox, partial-coverage reports | Optional confined runtime; no launch, unpacking or malware/safety verdict |
| Local AI preparation | Installed-model selection, explicit file verification, pinned staging and a separate fixed response diagnostic. The HUD's Local AI panel shows **General AI analysis is paused** and links to model setup | Operational inference remains **UNBOUND**; maintenance or a diagnostic response does not accept a model |
| Recovery readiness | AIDE evidence gaps; backup/test receipt hashes checked against separate operator trust | **No host-file restore; `restore_eligible` remains false** |
| Explicit Linux workflows | Protected configuration, bounded scans, temporary IP containment and [host input protection](docs/host-protection.md) | Host policy automatically drops unsolicited inbound traffic only during an explicitly authorized finite lease; core detector responses remain plans |
| Security science | Offline worked examples for precision, recall, false alarms and Wilson uncertainty; defensive evidence lessons | Hypothetical counts only; no calibration or detector/action authority |
| Desktop lifecycle | Private per-user install, update/rollback and managed HUD service | Login startup is opt-in; saved monitoring has its own scope |
| Separate snapshot viewer (dated record) | Address-free summary import, held in tab memory; [publication scope](site/README.md) | No live PC connection or host control; current availability is not established here |

Choose a task: [trace a finding](docs/wiki/investigation-journeys.md#1-what-does-this-finding-actually-show),
[understand a connection](docs/wiki/investigation-journeys.md#2-where-does-the-connection-picture-come-from),
or [review host changes](docs/wiki/investigation-journeys.md#3-did-a-host-change-make-recovery-necessary-or-possible).
The current [Findings guide](docs/findings-review.md) and [Setup guide](docs/setup-console.md)
explain the newer controls.

Read [the source-linked capability map](docs/current-state.md) for exact paths,
check identities and open producer/model/platform gates.

The HUD opens on **Defense overview**. Its cards, **Protect this PC**,
**Monitor network**, **Review findings** and **Local AI**, open existing views.
Under **Live network**, **Your next step** recommends a read-only route from the
current validated snapshot: refresh unavailable observations, review packet
capture settings, inspect sensor summaries, or explore connection context.
Saved Findings and Reports remain accessible when capture is stopped. **Refresh
observations** reads the local snapshot; **Resume view** resumes dashboard refresh.
Neither starts a collector. Expand **Supporting apps · optional tools and status
details** when you need the inventory. [Guided workflow](docs/dashboard-operations.md#read-the-interface-in-evidence-order).

## How MEGALODON got here

<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/project-evolution-mobile.png">
  <img src="assets/docs/project-evolution.png" alt="Commits per week on main from 6 September to 22 December 2026, 1,313 in total, with fourteen dated markers for when the corresponding guides first reached main." width="1200">
</picture>

MEGALODON began on September 6, 2026. Through [the December 22 cutoff](https://github.com/bartytime4life/MEGALODON/commit/0a23b800bffc484f646acb30cefed652ba1e1716), the first-parent history of `main` contains 1,313 commits over 108 days. That tree contained 314 Markdown files. The [December 15 change log](docs/documentation-refresh-2026-12-15.md) lists 24 commits up to that day's cutoff. The [December 17 change log](docs/documentation-refresh-2026-12-17.md) follows the next 34 first-parent commits through `56a24439`, and the [December 17 evening log](docs/documentation-refresh-2026-12-17-evening.md) the seven after that through `4f368b5e`. The [December 22 change log](docs/documentation-refresh-2026-12-22.md) covers the next 61 and [part 2](docs/documentation-refresh-2026-12-22-part-2.md) the latest 11. See the [complete catalog](docs/documentation-map.md) for the updated file list. September built the metadata core, the HUD and the Wiki. October added Findings review and Setup. November brought host protection, the response engine, enforcement and the fleet view. December added the coverage ledger, the packet inspector, desktop maintenance, Mac evaluation, labelled accuracy receipts, the ARTEX-informed web-probe and AI-exposure signals, slow-attack and lateral-movement rules, the rhythm check, the HUD host checks, supplier evidence in INTEL, the asset register, the Windows monitoring candidate, the malware check and guardian requests. [December 8 snapshot](docs/documentation-refresh-2026-12-08.md#the-project-so-far) · [Weekly counts](docs/project-evolution.tsv) · [Narrow chart](assets/docs/project-evolution-mobile.png).

## Open it on Linux

**Already installed?** Open **MEGALODON** from the application menu or run
`~/.local/bin/megalodon-hud`. This reuses the managed desktop service.

**Trying the source without installing?** Use a separate test workspace with
no running desktop HUD. Run from the root of a **reviewed checkout** as your ordinary user:

```bash
./scripts/start-local.sh --check && ./scripts/start-local.sh
```

If preflight succeeds, the source HUD serves the checkout at its
printed loopback address; keep the foreground terminal open. It does not install
packages, generate samples or enable capture. Python 3.11+ with SQLite is required.

For a persistent per-user installation, read
[what the installer changes](docs/local-pc-setup.md), then use
`./Start-MEGALODON.sh`. Installed launches start or reuse the local user service;
login autostart and optional supporting tools remain separate choices.

[Visual quick start](docs/gui-quick-start.md) ·
[Installation and troubleshooting](docs/local-pc-setup.md) ·
[Synthetic learning recipes](#installation-and-first-run)

## How evidence moves

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="assets/docs/signal-path.png">
  <img src="assets/docs/signal-path.gif" alt="Animated schematic of typed metadata admission, fixed rules with three example thresholds, private SQLite evidence and local inspection. Invalid input is refused; a valid record does not authenticate its source." width="1200">
</picture>

[Still image](assets/docs/signal-path.png). Synthetic direction-of-evidence motion
plays once for 4.8 seconds and stops. This schematic is not measured traffic,
throughput or an application recording.

`PacketEvent` validates timestamps, addresses, ports, flags, lengths and reviewed
provenance before persistence. Fixed rules record reviewable patterns; event,
detection and ingestion receipts link the observation to its source. Read
projections use bounded queries; the core telemetry reader is read-only.
Current Linux HUD setup and action routes have separate protections.

| Rule | Default trigger | Interpretation |
| --- | --- | --- |
| `SYN_FLOOD` | 100 TCP SYN-without-ACK events from one source / 10 seconds | Burst pattern; not proof of a denial-of-service attack |
| `PORT_SCAN` | 20 distinct TCP candidate-probe destination ports from one source / 5 seconds; ACK and RST excluded | Port-access pattern; authorized inventory can look similar |
| `DNS_TUNNELING` | DNS/UDP query-length metadata ≥ 50 | Length heuristic; no query content or tunneling proof |

The separate [threat-signal layer](docs/threat-detection.md) adds `BRUTE_FORCE`,
`HOST_SWEEP`, `DATA_EXFILTRATION`, `BEACONING` and `IOC_MATCH` in the same atomic
transaction without changing these three specification rules or their corpus.

These are the default specification thresholds, not calibrated production accuracy.
Per-source bounds and cooldowns constrain the detector state.
[Admission, atomicity, storage and read budgets](docs/wiki/technical-deep-dive.md).

## Useful in the real world

| Task | What MEGALODON contributes | What still needs judgment |
| --- | --- | --- |
| Investigate unexpected desktop connections | Approximate atlas, own-account program/socket context, linked historical metadata | A destination or executable hash alone cannot establish malicious intent |
| Review changes after an update | AIDE and persistence differences, baseline identity and timestamps | Legitimate packages and edits can produce the same changes |
| Learn network detection in an owned lab | Deterministic synthetic scenarios and inspectable rule behavior | Synthetic results do not predict operational precision or recall |
| Prepare a local investigation handoff | Source-separated history and visual reports with coverage limits | Review exports for private data before sharing |
| Assess recovery preparation | Visible gaps and admission of independently pinned external receipts | Receipts do not prove clean backups or make restoration safe |

[Practical walkthroughs](docs/wiki/practical-applications.md) explain each task,
the evidence to inspect and where to stop. These are applications of implemented
features, not customer deployments or certifications.

## AI that explains; an operator who decides

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="assets/docs/model-authority.png">
  <img src="assets/docs/model-authority.gif" alt="Rules-based Evidence assistant, general model analysis held at UNBOUND/HOLD, and separate operator authorization." width="1200">
</picture>

[Still image](assets/docs/model-authority.png). Brief motion repeats twice and stops; all labels remain visible.

The literal-loopback provider checks listener posture before inventory access,
and selected-model identity is separate from a successful response. The model
cannot select arbitrary commands, endpoints or tools. Its closed proposals do
not execute themselves. The canonical Qwen Airlock record remains **UNBOUND /
operator decision NOT_RECORDED**; runtime selection does not complete its
containment and evaluation gates.
[Local AI contracts and limits](docs/wiki/integrations-and-qwen.md).

Operational generation remains [UNBOUND in this release](docs/qwen-runtime-unbound.md)
for every model family. Discovery, file maintenance and the fixed response
diagnostic are separate preparation workflows.

### An assistant may ask. You approve.

<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/guardian-request-mobile.png">
  <img src="assets/docs/guardian-request.png" alt="Four steps. An assistant asks for one listed action on a numbered target. MEGALODON checks it. You approve or deny it. Enforcement checks again, acts and keeps a way to undo." width="1200">
</picture>

[Guardian requests](docs/guardian.md) are off until you turn them on. They let an outside assistant ask for one listed, reversible action, and nothing happens without your approval of that exact request. Try the refusals safely with `megalodon guardian rehearse`. No agent or model is included or accepted. NVIDIA NOCA, the reason for this design, has not been connected or tested with MEGALODON.

## Recovery evidence with honest limits

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="assets/docs/recovery-evidence.png">
  <img src="assets/docs/recovery-evidence.gif" alt="Explanatory recovery boundary: AIDE change observations, backup and isolated-test receipts checked against operator trust, and host restoration held with restore eligibility false." width="1200">
</picture>

[Still image](assets/docs/recovery-evidence.png). Brief motion repeats twice and stops; all labels remain visible.

The read-only Setup view distinguishes baseline/comparison observations from
backup evidence. A separate operator-controlled trust record pins the raw-byte
hashes of two private receipts: backup and isolated restore test. That trust
record is not itself independently hash-pinned. An owner who can rewrite all
three files can forge the evidence. Identity, chronology and expiry checks do
not remove that trust limit. The validator opens no backup and runs no restore test. Host recovery stays unavailable;
causality and conflicts remain unresolved. The separate
[audit-database recovery](docs/sqlite-recovery-contract.md) and
[reference-library rollback](docs/reference-library-recovery.md) have their own scopes.
[Full external-evidence contract](docs/host-backup-evidence.md).

## Read deeper

| For operators | For engineers and reviewers |
| --- | --- |
| [Field guide](docs/README.md) · [Host security](docs/host-security.md) | [Specification](SPECIFICATION.md) · [Security review](SECURITY_REVIEW.md) |
| [Reporting](docs/efficient-recording-reports.md) · [Background tools](docs/background-tools.md) | [Technical deep dive](docs/wiki/technical-deep-dive.md) · [HTTP contract](docs/dashboard-http-contract.md) |
| [Roadmap and limits](docs/wiki/roadmap-and-limits.md) | [Engineering case studies](docs/wiki/engineering-case-studies.md) · [Contribute](CONTRIBUTING.md) |

At the historical **October 27 source basis**, CI, CodeQL and the Qwen zero-effect
workflow succeeded. Its Linux browser run was **cancelled**, so it supplies no
browser-pass claim. These results do not describe the November 11 source pin.
[Exact run IDs and limits](docs/current-state.md#october-27-source-head-checks)
remain separate from checks on this documentation candidate or an installed PC.
Native platform parity, operational detection accuracy and independent model
acceptance remain open evidence gates. The name expresses the defensive mission;
it is not a promise of comprehensive malware elimination.

Visuals contain public source constants and a historical synthetic capture.
[Still images and provenance](assets/docs/README.md) are available for every animation.
No private coordination content or workstation observations are used as public
examples. [Current documentation scope and validation](docs/documentation-refresh-2026-12-08.md).
The [October 27](docs/documentation-refresh-2026-10-27.md) and
[October 22](docs/documentation-polish-2026-10-22.md) records retain their dated meaning.

<details>
<summary><strong>Detailed operator and CLI reference</strong> — installation, safety defaults, recipes, contracts and platform notes</summary>

## Current local application

Use the HUD for monitoring, **Setup** for apps and configuration, **Reports** for
visual reports, and **Evidence** for history and space. Reports default to 9 AM
local time; storage defaults to 14 days / 20 GiB. Historical chart pages and
reports span retained segments and verified compact summaries. Packet counts,
sensor flow observations and interface rates remain separate.

**Setup → Local AI → Knowledge and automatic review** controls the local security library and
review assistance. The offline starter contains attributed ATT&CK, ATLAS,
D3FEND, OWASP GenAI and CISA KEV references. Approved public sources are checked
at 8 AM local time; private observations remain on this PC. Hourly baselines
and saved explanation records appear in Findings, device inspection and reports;
new operational model explanations remain held by the UNBOUND release fence.
Device and connection changes still require approval. See
[security knowledge and patterns](docs/security-knowledge.md) for coverage,
storage limits, source provenance and interpretation.

`--update` builds a verified private release, preserves supported selected extras,
flushes and stops a running managed HUD, activates and checks the new service,
and restores the previous selection if readiness fails. The four newest releases
plus the current/previous selection are retained; unused, manifest-owned older
releases can be retired. See [upgrade behavior](docs/local-pc-setup.md#verified-upgrades).

The advanced CLI chapters below describe separately selected workflows and legacy
contracts. Current installed-HUD behavior is specified in the
[HTTP contract](docs/dashboard-http-contract.md), [managed history](docs/managed-evidence.md),
[reports](docs/efficient-recording-reports.md), and [background tools](docs/background-tools.md).

## Install on this Linux PC

Open the repository folder and double-click **Start-MEGALODON.sh**. Choose
**Run in Terminal** if your file manager asks. The first run installs MEGALODON
for your Linux user; subsequent runs open the same local workspace. From a terminal:

```bash
./Start-MEGALODON.sh
```

You can also open **MEGALODON** from the application menu after installation.
Normal launches start or reuse the local background service, then open the HUD
in your browser. The launch terminal can close once the workspace opens. If
your Linux session has no user service manager, the launcher uses a foreground
HUD and explains that its terminal must remain open. To install a newer checkout,
use `./Start-MEGALODON.sh --update` from that reviewed checkout (it does not
fetch GitHub); `--check` only checks the installation.
For the desktop alone, use the [confirmed desktop update](docs/updating.md#linux-application-only).
For an eligible checkout and separately scheduled checks, [review the multi-copy updater](docs/updating.md#update-them-all-at-once) and its preview first. It skips dirty and non-main working copies.

The installer creates a private application environment, stable launchers, an
application-menu entry, and an owner-private settings file. It refuses root and
`sudo`, does not install optional tools, and never starts sensors, capture, or
automatic login startup. Python may download the package's declared build
requirements while installing this checkout. Pip destination overrides and pip
configuration files are ignored so the package cannot be redirected outside the
private application release.

To keep the installed local HUD available after signing in, run
`./scripts/hud-autostart.sh enable` from the reviewed checkout. The user-only
service starts the same loopback HUD at login; the application-menu entry then
opens its already running page. Use `./scripts/hud-autostart.sh disable` to stop
and remove automatic startup. The installer removes this managed service on
uninstall. This starts the fixed local companion collectors with the HUD; it
resumes capture only when background monitoring was previously enabled. It does
not enable a new remote feed or unrelated companion services.

The local HUD also collects [live PC resource and network counters](docs/live-pc-telemetry.md)
automatically: MEGALODON/companion CPU and RAM gauges, CPU and interface-rate
history, per-app disk activity, and socket counts. This Linux monitor needs no
extra package or signup. Packet-evidence charts retain their separate data sources.

**HUD → Start background tools**, above the resource strip, enables CLI packet/flow collection,
starts configured services and refreshes collectors without opening extra application windows. The same workflow is available from a terminal:

```bash
./scripts/start-support-apps.sh
```

Use `--check` to read startup status without starting anything. Installed
Wireshark, Zenmap and ClamTk windows are optional Advanced actions. Configured
Suricata and Ollama services run in the background; first-time setup may use a system authorization prompt.
Nmap, ClamAV and osquery use the current HUD's existing collection scope.
Missing tools are skipped and each result is shown. See
[support startup](docs/local-pc-setup.md#start-support-apps).

**Setup → Traffic** provides capture permissions, interface selection and
managed Wireshark start/stop controls. **Setup → Apps** holds installed-tool
controls, saved Nmap/ClamAV scope, signature updates and companion checks; model
preparation is in **Local AI**. The HUD's **Setup** button opens this workspace. The same
actions are available through `./scripts/configure-support-apps.sh --help`.
See [local support configuration](docs/support-configuration.md) for the fixed
actions, per-user permissions and capture limits.

The local **Live connection atlas** animates observed send/receive directions at
approximate IP locations. **Enable background monitoring** saves automatic capture
resumption; **Set up IP locations** separately enables the free DB-IP database
and public internet-exit lookup. See [live connection globe](docs/live-connection-globe.md)
for geographic accuracy, source coverage, resource bounds and stop controls.
See [background tool workflows](docs/background-tools.md) for CLI automation, sensor summaries and local Qwen setup.

For optional companion dependencies, use
`./scripts/manage-companion.sh nmap plan` in this reviewed checkout, then
`./scripts/manage-companion.sh nmap install` to preview the fixed recipe.
`./scripts/manage-companion.sh nmap uninstall` previews the exact package
removal; `uninstall --apply` needs an interactive terminal and typed tool ID.
Replace `nmap` with a supported companion. Some vendor, role, container and
firewall tools deliberately have no automatic removal recipe. See
[companion workflow](docs/hud-workflow.md).

Check the installed desktop and list its supported commands from any directory:

```bash
~/.local/bin/megalodon-manage status
~/.local/bin/megalodon-manage --help
```

**Only if a managed launcher is missing**, run this separately to restore it.
If the manager itself is missing, use `./scripts/install-local.sh repair` from
the root of a reviewed checkout. Repair does not fetch an update.

```bash
~/.local/bin/megalodon-manage repair
```

For removal, use the [confirmed desktop uninstall](UNINSTALL.md#linux-desktop--standard-removal).
The removal guide also covers older managers and interrupted-uninstall recovery.

Running the installer from a newer reviewed checkout upgrades the application
only after the new private release passes an import check. A failed upgrade
keeps the selected release intact. Uninstall removes managed code and desktop
artifacts while preserving local data and settings.

The [native Linux lifecycle qualification](docs/installer-lifecycle-evidence.md)
uses real private releases in disposable paths to check same-source replacement,
repair, failed-upgrade rollback, and uninstall preservation. It does not establish
cross-version upgrade compatibility or acceptance of an operator's host.

## Run the checkout without installing

For a temporary source launch, run:

```bash
./scripts/start-local.sh
```

Open the printed localhost address and go to **Setup → Apps → Installed apps**. Each
optional tool has a status light next to its name: green means presence observed,
amber means setup incomplete, red means not found, and grey means unknown or
stale. These observations do not prove health, a data connection, or configured
AI readiness. The lights refresh in the background while
the tab is visible. Observation is the default; guides and terminal commands
remain available. On Linux, deliberately launch `hud --enable-tool-management`
as your ordinary user to enable fixed **Install**, **Start service** and
**Open desktop app** actions. The enabled HUD obtains its per-launch session
token through a guarded same-origin request; manual token entry is an advanced
fallback. For Ubuntu packages, read the package notice and click **Install**.
Enter your password only in the operating system dialog if prompted.
Service starts and desktop launches retain a separate confirmation
([details](docs/tool-heartbeat.md)). **Setup → Overview → This computer** reports the
running environment and selected data file. Use **Help** to find the next step.
Keep the
terminal open; **Ctrl+C** stops the HUD. The launcher selects an available
Python 3.11+ environment and uses this checkout's data path. It does not install
packages, create sample data, start capture, or enable automatic startup.

**Apps → Start installed services** shows the fixed local service-start controls
for Suricata and Ollama when the HUD observes them as
installed. The same enabled session and confirmation apply there. Other
app cards retain their setup guidance or explicit web-console navigation;
opening a console does not start its service or connect its data.

**Setup → Apps → Install or open Wireshark and ClamTk** links to the
optional desktop apps in Advanced. Missing Wireshark and ClamTk viewers
offer **Install** on supported Linux desktops. This section also offers fixed Wireshark, Zenmap and ClamTk
launch buttons when those Linux GUI apps and a desktop session are available.
The same enabled session and confirmation apply. These buttons open
the GUI only; they do not start a scan, capture, sensor or service, and MEGALODON
does not verify that a window appeared.

**[Start with the visual guide](docs/gui-quick-start.md)** ·
**[Find software downloads](docs/software-downloads.md)** ·
**[Fix a startup problem](docs/local-pc-setup.md#troubleshooting)**

Only Python 3.11+ with SQLite support is needed to open the HUD from this
checkout. SQLite comes with the standard Python build; optional tools are
organized by purpose. The [local PC setup guide](docs/local-pc-setup.md) covers
environment selection, data choices and the optional terminal preflight
`./scripts/start-local.sh --check`.

## Safety defaults

The [offline anomaly pipeline](docs/anomaly-pipeline.md) preserves deterministic
evidence; operational model explanations remain subject to the
[UNBOUND release fence](docs/qwen-runtime-unbound.md). Its [result-integrity checks](docs/advisory-result-integrity.md)
reject non-normal completions and misleading text controls, while preserving
deterministic evidence on malformed AI results. Anomaly dashboard display,
installed-model acceptance and measured detection accuracy remain separate gates.

Choose an installed Ollama model in **Setup → Local AI** for saved preparation
and the separate fixed response diagnostic. Selection does not activate
operational generation. See [model selection](docs/local-model-selection.md)
for verification, compute options and local-only limits.

The retained [local AI control plane](docs/ai-control-plane.md) defines fixed
metadata tools, bounded reports and auditable proposals. Explicit tools retain
their separately documented scope; ordinary AI questions and operational
generation refuse under the UNBOUND fence before broker dispatch or inference
receipts. Opting in does not lift that fence or enable firewall application.
The [2026-09-21 host observation](docs/ai-host-observation-2026-09-21.md)
records only that dated host's Ollama exposure and GPU uncertainty.

- observe only: a fresh configuration does not mutate the firewall;
- metadata only: packet payloads and payload-derived hashes are not represented;
- closed event extensions: `PacketEvent.metadata` is limited to reviewed adapter
  provenance and cannot carry arbitrary payload-like fields;
- local only: the dashboard defaults to `127.0.0.1:8797`; authorized AI-question
  requests currently return 503 under UNBOUND before reading the body or creating
  the audit store. Existing HTTP authentication runs before that refusal;
- isolated dashboard storage: on POSIX, reading telemetry requires an existing compatible private
  database opened with SQLite `mode=ro`, `query_only`, and a deny-by-default SQL
  authorizer; it cannot create or migrate the audit database;
- separate tool management: disabled by default, Linux/non-root only, and gated
  by an enabled launch plus a separate per-launch session token obtained through
  the guarded local page. Fixed
  package/model downloads and service starts can change the host; package
  installation can start services. These actions do not expand telemetry or
  firewall authority;
- no private telemetry upload to cloud analytics, SIEM or SOAR; explicit public
  reference refreshes, opted-in location lookups, support downloads and external
  companion consoles have separately documented egress. Bundled reference
  verification and synthetic evaluation perform no runtime download or update;
- no shell interpolation: untrusted event values never become shell code;
- finite response: block plans require validated global targets and an expiry;
- contained application: retained firewall `--apply` options explicitly refuse
  before configuration, host, executable, privilege, or process handling;
- allowlist first: loopback, private IPv4, and unique-local IPv6 are protected by
  default.

Read [`SECURITY_REVIEW.md`](SECURITY_REVIEW.md) for the threat assessment and
[`SPECIFICATION.md`](SPECIFICATION.md) for the implemented MVP contract and
production-readiness gaps.

The local HUD at **http://127.0.0.1:8797/** is MEGALODON's application.
The separate hosted PC Snapshot Console imports an address-free summary in tab
memory; it has no live host connection. Its source and publication history remain under [`site/`](site/README.md) and
[`docs/site-source-alignment.md`](docs/site-source-alignment.md).

## Documentation map

Use one document as the authority for each kind of decision. Issue and PR pages
record delivery state; they do not override the checked-in contracts.

| Need | Canonical document |
| --- | --- |
| Product boundary, desktop install, commands, and first run | This README and [local PC setup](docs/local-pc-setup.md) |
| Click-by-click setup, checks, downloads, and navigation | [Visual quick start](docs/gui-quick-start.md) |
| Existing local workflow entry points and their authority limits | [Operator workflow index](docs/operator-workflows.md) |
| Required software and optional tools, with official links | [Software downloads](docs/software-downloads.md) |
| Router/switch families, capture placement and visibility limits | [Router compatibility](docs/router-compatibility.md), [switch compatibility](docs/switch-compatibility.md); also in Setup → Traffic |
| Runtime behavior and acceptance boundary | [`SPECIFICATION.md`](SPECIFICATION.md) |
| Threat model and production controls | [`SECURITY_REVIEW.md`](SECURITY_REVIEW.md) |
| Red/blue/purple validation and future AI gates | [`docs/red-blue-security-guide.md`](docs/red-blue-security-guide.md) |
| Platform choices and installation evidence | [`docs/platform-baseline.md`](docs/platform-baseline.md) |
| Native Windows core acceptance matrix | [`docs/windows-core-acceptance.md`](docs/windows-core-acceptance.md) |
| Offline analyst operation and report semantics | [`docs/offline-analysis.md`](docs/offline-analysis.md) |
| Scoped Stage 0 source/wheel evidence; full-suite parity remains unproved | [`docs/stage0-package-parity.md`](docs/stage0-package-parity.md) |
| Resource-informed advancement decisions | [`docs/resource-informed-advancement.md`](docs/resource-informed-advancement.md) |
| Static integration vocabulary | [`docs/integration-hub.md`](docs/integration-hub.md) |
| Offline reference data and synthetic detector evaluation | [`docs/reference-data.md`](docs/reference-data.md) |
| Hypothetical alert workload and base-rate assumptions | [`docs/alert-workload-lab.md`](docs/alert-workload-lab.md) |
| Automation design and Stage 0 schema | [`docs/automation-contract.md`](docs/automation-contract.md) and [`contracts/automation/v1`](contracts/automation/v1/README.md) |
| Local Qwen advisory boundary | [`megalodon/qwen_advisory.py`](megalodon/qwen_advisory.py), [`megalodon/provider_containment.py`](megalodon/provider_containment.py), [`docs/local-model-advisory-contract.md`](docs/local-model-advisory-contract.md), [`docs/model-containment-review.md`](docs/model-containment-review.md), [`docs/qwen-provider-hardening.md`](docs/qwen-provider-hardening.md), and [`contracts/local-model-advisory/v1`](contracts/local-model-advisory/v1/README.md) |
| Future alert lifecycle and delivery boundary | [`docs/alert-lifecycle-contract.md`](docs/alert-lifecycle-contract.md) and [`contracts/alert-lifecycle/v1`](contracts/alert-lifecycle/v1/README.md) |
| Threat context and SIEM/SOAR exchange boundary | [`docs/external-exchange-contract.md`](docs/external-exchange-contract.md), [`docs/threat-context-reader.md`](docs/threat-context-reader.md), [`contracts/external-exchange/v1`](contracts/external-exchange/v1/README.md), and [`megalodon/siem_export.py`](megalodon/siem_export.py) |
| Suricata record, reader, durable-consumer, and reconciliation gates | [`contracts/suricata-eve/v1`](contracts/suricata-eve/v1/README.md), [`reader`](contracts/suricata-eve/v1/reader/README.md), [`consumer`](contracts/suricata-eve/v1/consumer/README.md), and [`reconciliation`](contracts/suricata-eve/v1/reconciliation/README.md) |
| Detector and storage evidence receipts | [`docs/detector-acceptance.md`](docs/detector-acceptance.md) and [`docs/storage-failure-policy.md`](docs/storage-failure-policy.md) |
| SQLite backup/restore contract, engine, and explicit operator workflow | [`docs/sqlite-recovery-contract.md`](docs/sqlite-recovery-contract.md), [`contracts/sqlite-recovery/v1`](contracts/sqlite-recovery/v1/README.md), [`megalodon/sqlite_recovery.py`](megalodon/sqlite_recovery.py), and [`megalodon/sqlite_recovery_workflow.py`](megalodon/sqlite_recovery_workflow.py) |
| Ubuntu 24.04 non-publishing release-evidence packet | [`docs/ubuntu-release-evidence.md`](docs/ubuntu-release-evidence.md) and [`contracts/release-evidence/v1`](contracts/release-evidence/v1/README.md) |
| Per-event ingestion atomicity and orphan recovery | [`docs/ingestion-integrity.md`](docs/ingestion-integrity.md) |
| Claim corrections and evidence scope | [`docs/evidence-alignment-review.md`](docs/evidence-alignment-review.md) |
| September 21 repository, Console, and telemetry reconciliation | [`docs/document-alignment-2026-09-21.md`](docs/document-alignment-2026-09-21.md) |
| Retired hosted console | [`site/README.md`](site/README.md); former assets remain recoverable in Git |
| Repository hygiene guard (tracked-file/secret-marker scan) | [`docs/repository-hygiene.md`](docs/repository-hygiene.md) |
| Real-browser Linux dashboard acceptance evidence | [`docs/dashboard-browser-acceptance.md`](docs/dashboard-browser-acceptance.md) |
| Optional Scapy capture failure reporting | [`docs/capture-failure-policy.md`](docs/capture-failure-policy.md) |
| `python -m megalodon posture` command output | [`docs/local-posture.md`](docs/local-posture.md) |
| Storage layout: tracked vs. runtime-only, and how the stores connect | [`docs/storage-layout.md`](docs/storage-layout.md) |
| License decision, dependency boundary, and review triggers | [`docs/license-decision-2026-09-20.md`](docs/license-decision-2026-09-20.md) |

## Choose a configuration

Start with the work you need, rather than installing every listed utility.
These are combinations of existing commands and documented evaluation targets,
not new named profiles, automatic installers, or a universal security suite.

| Workflow | Components and output | Availability and boundary |
| --- | --- | --- |
| Learn or develop with synthetic data | Core Python package; sample/JSONL metadata, fixed detections, SQLite; optional local UI | Implemented on Linux; native Windows core evaluation only. No capture tool, driver, firewall privilege, GPU, or cloud account required |
| Verify bundled reference data or exercise detector boundaries | Separate `megalodon-evaluate` command; pinned IANA context and deterministic synthetic corpus | Read-only, offline, in-memory evaluation. It does not use the service store, alter Stage 0 ingestion, or establish operational detection accuracy |
| Replay authorized metadata, without live capture | `run --source jsonl`; audit database; optional local UI | Existing Linux core path. Windows evaluation uses synthetic fixtures only until native acceptance; arbitrary sensor logs are not this input contract |
| Observe an explicitly selected interface | Core plus the optional Scapy `capture` extra | Linux capture path; separate capture authority and permission review. Not enabled by installation or sample replay |
| Analyze saved packet captures | Separate `megalodon.offline --source tshark`; private local reports | Linux-only adapter and fixed system TShark path; non-root isolated analyst environment. Windows desktop Wireshark use is separate, not adapter support |
| Analyze separately produced connection logs | Separate offline `zeek-json` or `zeek-tsv` adapter; flow reports | Linux-only importer; separate background Zeek sampling also exists. Packet, flow, and alert counts are different units |
| Read one completed STIX 2.1 context bundle | `megalodon.threat_context.read_completed_bundle`; immutable bounded context plus a receipt | Linux-only, non-root, capability-free, owner-private completed file with an exact operator-supplied SHA-256 digest. No TAXII, pattern execution, persistence, detection, attribution, model, or action authority |
| Convert one completed Suricata 8.0.7 alert-only EVE file | `megalodon.offline.suricata_eve.read_completed_raw_eve`; existing immutable alert publication and receipt | Exact SHA-256, private single-link file, closed run identity, and guarded Linux deadline. Mixed firehose records, payload/packet/application expansions, persistence, sensor launch, watcher, and IPS are refused |
| Validate a completed Suricata contract-envelope file | `megalodon.offline.suricata.read_completed_file`; the same immutable alert publication and receipt | Main thread of a single-threaded Linux process, reusing the guarded `SIGALRM` deadline; one private file, no persistence, dashboard projection, sensor launch, watcher, or IPS |
| Persist one validated Suricata publication | `megalodon.offline.suricata_consumer.consume_publication`; explicit pre-created private store | One fixed-capacity local transaction with durable replay identity, terminal receipt, and exact commit readback. No migration, retention, watcher, CLI, dashboard projection, sensor launch, model call, network access, or response action |
| Reconcile one unknown Suricata consumer attempt | `megalodon.offline.suricata_consumer.reconcile_publication`; exact immutable publication and attempt ID | Explicit query-only readback returns only `committed`, `not_committed`, or `indeterminate`. It never retries, repairs, migrates, creates, deletes, projects, or acts |
| Inspect integration or response plans | Static `capabilities` / `hub-plan`, or the separate nftables planner | Catalog/hub output executes nothing. Firewall plans are Linux-backend plans and record local audit decisions; legacy CLI application is refused; the separate HUD supports operator-reviewed five-minute local containment |

The core can run **headless**: `run` does not start `dashboard`. A local desktop
can use both commands, and the dashboard can be started later against the same
configured SQLite database. Offline reports remain a separate data path; only
one explicitly selected completed run can supply a startup-only UI summary.
Installing an upstream tool does not create a MEGALODON importer or orchestrator.

## Platform and environment choices

[`docs/platform-baseline.md`](docs/platform-baseline.md) remains the canonical
installation and configuration guide: feature matrix, software/license choices,
pinned recipes, storage permissions, and acceptance gates. This README is the
entry point, not a replacement platform contract.

| Environment | What can be considered | Evidence / support boundary |
| --- | --- | --- |
| Linux workstation or headless host | Core metadata workflows, optional capture, separate offline analysis, and optional operator-reviewed local containment | Current reference implementation. CI uses Ubuntu 24.04 / Python 3.11; L1 proposes Ubuntu 24.04 x86-64 / Python 3.12. Neither validates every installed tool or host; legacy firewall CLI apply remains unsupported |
| Other Linux distributions or architectures | Evaluate the same bounded workflows where prerequisites and safety checks hold | Not certified by the Ubuntu CI lane. Validate Python, filesystem/privilege behavior, tool paths, and each selected integration; do not remove guards to make a recipe run |
| Native Windows 11 x64 | W1: Python 3.13 synthetic sample/JSONL, SQLite, and loopback UI evaluation; separately operated companion tools | **Synthetic evaluation only.** The hosted synthetic-core lane passed at the PR #998 tree. Native capture, offline adapters, firewall, and installation acceptance are outside that lane |
| A separately prepared Linux VM | Linux workflow inside the guest; W2 documents a Windows-host evaluation option | **PROPOSED configuration / guest validation required.** Not native host support, complete host-traffic visibility, or host-firewall authority; other host/guest pairings need their own evidence |
| WSL2 | Development evaluation under the documented W2 limits | Not the hostile-capture isolation baseline or proof of Windows-host monitoring/enforcement |
| macOS, BSD, and other native systems | Read the `other` catalog and identify future port/acceptance work | A hosted macOS M1 synthetic sample passed at the PR #998 tree. The catalog adds no general native support or network adapter acceptance for these platforms |
| Containers and unattended operation | Installed Linux HUD has a managed per-user service and optional login startup | See [local startup](docs/local-pc-setup.md#optional-start-the-installed-hud-at-login). Container deployment, system-wide unattended services, privilege, mounts, networking and isolation require separate review |

The catalog distinguishes `implemented`, `optional`, `evaluation_only`,
`contract_only`, `manual_only`, `guest_only`, `proposed`, and `unsupported`.
Inspect alternative profiles from an already working runtime:

```text
python -m megalodon capabilities --platform linux
python -m megalodon capabilities --platform windows
python -m megalodon capabilities --platform other
python -m megalodon hub-plan --platform windows
```

`--platform` selects a **static description**, not a runtime backend, host probe,
portability test, or permission to execute a tool. The default follows the Python
runtime's platform family, so a Linux guest describes Linux, not its host.
See [`docs/integration-hub.md`](docs/integration-hub.md) for the closed workflow map.
For an explicit Linux executable-presence check, run
`python -m megalodon readiness`. Its bounded JSON report can be selected locally
in the Defense Console. It executes no companion tool and reports presence,
not installation integrity, compatibility, or running status. See
[`docs/tool-readiness.md`](docs/tool-readiness.md) for exact bounds and limitations.
The baseline excludes Npcap from its open-source dependencies and omits native
Windows live capture; manual saved-capture analysis is a different workflow.

## Implemented capabilities

| Area | Capability in this revision |
| --- | --- |
| Inputs | Built-in sample metadata, bounded JSONL replay, and optional Linux interface-specific Scapy capture |
| Detection | Fixed `SYN_FLOOD`, `PORT_SCAN`, and `DNS_TUNNELING` metadata heuristics with bounded per-source state and cooldowns |
| Audit | SQLite events, detections, and action decisions using parameterized WAL writes; each accepted event decision and its run counters commit atomically |
| Dashboard | Local loopback HUD with live traffic, connection globe, resources, IP inspection and historical traffic in the HUD; Sensors shows background workflows; Setup holds configuration and downloads. Explicit local actions use separate request checks and audit records. Completed offline and admitted Suricata evidence retains its separate projection contract; opening a companion window does not establish telemetry |
| Firewall boundary | Legacy isolated `inet megalodon` plans remain inert. Separate HUD containment uses `inet megalodon_guard`, an exact preview, OS authorization, five-minute timeout, readback and release; model output cannot apply it |
| Offline analysis | Separate, Linux-only non-root TShark PCAP/PCAPNG replay and Zeek JSON/TSV `conn.log` import with private redacted reports |
| Capability catalog | Static, read-only Linux/Windows/other status for 12 selected free/open-source tools and planned interface slots; performs no host probe or installation |
| Local posture receipt | Bounded package-level profile and reference-data status; no host probe, database, capture, listener, or host mutation |
| Integration hub | Closed, machine-readable workflow plans for every selected utility; plan-only and non-executing |
| Suricata completed-file intake | Single-threaded Linux main-thread APIs for one checksum-bound private 8.0.7 alert-only EVE file or one closed-envelope file; both return the same consumer-compatible immutable batch and terminal receipt, with no mixed firehose, persistence, dashboard write, watcher, or sensor operation |
| Suricata durable evidence | Closed transaction/replay/receipt and reconciliation contracts; strict immutable-publication validation; fixed 512 MiB capacity policy with no freelist credit; explicit create-only exact-schema store; atomic run/alert/receipt commit; exact commit readback; and explicit read-only unknown-commit classification. No existing-store migration, reconciliation command, automatic consumer startup, watcher, or retention; the read-only view below is separate |
| Suricata evidence view | Explicit `dashboard --suricata-db /absolute/private/store.sqlite3` loads a separate bounded read-only startup snapshot. Shows source-qualified recent runs and external alerts; unavailable stays distinct from empty. No polling of this store, consumer invocation, sensor health inference, or response control. See [projection contract](docs/suricata-evidence-projection.md) |
| Automation design | Stage 0 normative-draft JSON Schema, accepted/rejected fixtures, and deterministic schema tests, plus a bounded read-only RRULE parser and `automation-preview` CLI with explicit DST classification. The separate [local companion worker](docs/companion-automation.md) runs three fixed, host-scoped inventory jobs by default in `hud` mode; the general automation contract has no scheduler, ledger, persistence, model call, or executor |
| Local Qwen advisory | Original run-count, [offline anomaly](docs/anomaly-triage.md), [companion](docs/companion-automation.md) and [IP-inspector](docs/visual-operations-defense.md) explanation policies remain in source. The current [UNBOUND fence](docs/qwen-runtime-unbound.md) refuses operational generation for every model family; deterministic evidence remains available. Saved selection and the explicit fixed READY diagnostic are separate preparation workflows and grant no response authority |
| Qwen provider posture (read-only) | `megalodon.provider_containment.qwen_provider_posture()` observes, via `/proc` only, whether the fixed loopback destination is bound, whether it is also reachable beyond loopback, and (permission-gated, best-effort) its owning UID/PID/cgroup/net-namespace; never contacts the provider, never gates or feeds back into an advisory request, and reports denial/uncertainty honestly rather than guessing |
| Anomaly evidence | [One-shot baseline triage](docs/anomaly-pipeline.md) reports supported new ports and distribution shifts, abstaining on stale, incomplete or incompatible windows. Operational Qwen explanations remain UNBOUND; deterministic evidence does not require inference. Descriptive, uncalibrated candidates only |
| Alert lifecycle contract | Draft projection, transition, outbox-intent, and receipt shapes with deterministic fixtures, plus a bounded in-memory decision engine (`megalodon/alert_lifecycle.py`) validated against those fixtures; no persistence, notifier, delivery adapter, credential path, or wiring into detection ingestion, storage, the dashboard, or the CLI |
| SQLite backup/restore | A standalone contract engine plus explicit `database-backup` / `database-restore` commands using SQLite's online-backup API only, descriptor-safe admission, new destinations, bounded manifests, full integrity/foreign-key verification, and one closed terminal receipt; focused Linux tests cover real lock, SIGINT, destination-race, and per-file-limit failures, without adding dashboard/scheduler wiring, retention, activation, or operational acceptance |
| SIEM export projection | Pure ECS 9.5.0 / OCSF 1.9.0 record projection plus a bounded new-file-only writer (`megalodon/siem_export.py`), each non-standard value carried in that standard's own vendor-extension mechanism; no `event.original`, network delivery, credential, dashboard, or storage wiring |
| Reference and evaluation | Manifest-pinned, privacy-minimized IANA service/port and protocol context plus a bounded synthetic detector corpus; separate read-only CLI with no network, store, persistence, action, or subprocess path |
| CI | Ubuntu 24.04 / Python 3.11 install, dependency check, compilation, pytest, and non-mutating CLI smokes, plus Python 3.12 sdist/wheel builds, an extracted-sdist full test, and installed-package smokes, on pushes to `main` and pull requests |

## Requirements and programs used

| Requirement | Purpose | Status |
| --- | --- | --- |
| Python 3.11 or newer | CLI, validation, detectors, SQLite store, dashboard, and offline adapters | Package minimum, not proof of every Python/OS combination |
| Python `venv` and `pip` | Isolated editable installation | Recommended |
| SQLite (`sqlite3`) | Local audit database | Included in the Python standard library; the dashboard refuses SQLite older than 3.22.0 because read-only WAL support is required |
| Scapy `>=2.5,<3` | Optional Linux live metadata capture | Install with the `capture` extra only for that workflow |
| Qwen through a local Ollama provider | Optional preparation and the explicit fixed READY diagnostic | Operator-installed and separately run. Operational generation and AI questions remain [UNBOUND](docs/qwen-runtime-unbound.md) across model families. The fixed diagnostic may load the saved model but sends no telemetry and does not accept it. [`docs/qwen-provider-hardening.md`](docs/qwen-provider-hardening.md) remains an operator-applied host recipe. |
| TShark at `/usr/bin/tshark` | Optional Linux offline `.pcap`/`.pcapng` adapter | Reviewed system package; not a Python dependency or a portable executable-path setting |
| Zeek | Optional offline `conn.log` producer and separate bounded background samples | The offline adapter never invokes Zeek. When background monitoring is enabled, the local HUD can run unprivileged, finite Zeek CLI samples; installation presence alone is not a live feed. |
| Suricata | Optional external producer for the closed alert envelope | The Linux file reader and durable consumer never invoke or require the Suricata binary; they accept only the separately prepared contract envelope/publication |
| ClamAV | Explicitly scoped local scans or completed-report watching | Optional local HUD companion; aggregate counts only, no file-content intake, quarantine or upload. Fixed FreshClam setup/start controls are a separate explicit workflow |
| osquery | Fixed local DEB package count or completed-result watching | Optional automatic local HUD companion; no package names, arbitrary query pack, daemon, or remote enrollment |
| Nmap | Explicit private IPv4 target scan or completed XML watching | Optional automatic local HUD companion; defaults to loopback, with at most 256 addresses when explicitly configured, and aggregate host/port-state counts only |
| nftables | Legacy plan review and separate HUD temporary containment | Plan mode needs no privilege. Optional HUD apply requires OS authorization and affects only its managed table |
| pytest `>=9.0.3,<10`, jsonschema `>=4.23,<5`, PyYAML `>=6.0.3,<7` | Repository tests and contract validation | Install with the `test` extra; reviewed CI currently pins pytest 9.2.0 and Pluggy 1.7.0 |

The core declares no required third-party Python runtime packages. The wheel
also carries MapLibre GL JS and reference data. [What ships with MEGALODON?](docs/open-source-review.md)
separates bundled files, optional Python packages, build tools and programs
you install separately. See [NOTICE](NOTICE) for attribution.

Git is
needed for a source checkout; no analyzer, antivirus, capture driver, or firewall
package is required for the synthetic core demonstration. The list above is a
menu of roles, not an install-all bundle. Install only the extras needed for the
selected, reviewed workflow, using that environment's Python:

```bash
python -m pip install -e .                 # core MVP
python -m pip install -e ".[test]"        # development and validation
python -m pip install -e ".[capture]"     # optional Scapy capture
python -m pip install -e ".[capture,test]" # both optional groups
```


## Ubuntu 24.04 companion-tool setup

This is an **operator-managed installation guide**, not a MEGALODON installer.
Install only what an approved workflow requires. These recipes do not explicitly start MEGALODON capture, scanning, sensor,
scheduling or firewall workflows, add a remote listener, or upload telemetry.
Package managers may start distribution services. Inspect their prompts and
the separate [support configuration](docs/support-configuration.md) before
proceeding. Installation does not promote a capability's acceptance status.

| Tool | MEGALODON relationship after installation | Do not configure or start for MEGALODON |
| --- | --- | --- |
| SQLite and Python | Core local store and runtime | Nothing beyond private local storage |
| Scapy | Optional Linux live-metadata capture extra | Packet crafting/injection or unattended capture |
| TShark | Implemented Linux-only offline packet adapter at /usr/bin/tshark | Live-capture permission or a public capture directory |
| Zeek | Implemented offline importer for the closed conn.log profile | A service, cluster, or automatic producer |
| Suricata | Implemented pinned 8.0.7 alert-only raw-EVE converter, closed-envelope reader, and explicit transaction into one pre-created private durable store | Rule updates, mixed EVE firehose, sensor mode, IPS mode, watcher, or its service |
| ClamAV | Opt-in fixed local scan/report watch; counts only | A daemon, automatic update, quarantine, or deletion |
| osquery | Opt-in fixed DEB count/report watch; no package names | A daemon, arbitrary query pack, or remote enrollment |
| nftables | Legacy plan-only CLI; separate operator-reviewed HUD containment | Automatic blocking or arbitrary ruleset loading; use the fixed HUD preview/confirmation workflow for a temporary managed block |

The static catalog remains the source of truth. From the activated project
environment, inspect it without probing or launching any companion tool:

~~~bash
python -m megalodon capabilities --platform linux
python -m megalodon hub-plan --platform linux
~~~

### 1. Install the base packages without starting services

Run this on **Ubuntu 24.04** in an ordinary terminal. It is deliberately
failure-checked and stops if the machine already has a package-install policy
guard. The temporary guard prevents package post-install scripts from starting
a service while software is being installed; it is removed even when the
command fails.

~~~bash
(
  set -euo pipefail

  guard=/usr/sbin/policy-rc.d
  if sudo test -e "$guard"; then
    echo "An existing package service-start guard is present at $guard; review it and stop."
    exit 1
  fi

  cleanup() { sudo rm -f "$guard"; }
  trap cleanup EXIT HUP INT TERM

  printf '%s\n' '#!/bin/sh' 'exit 101' | sudo tee "$guard" >/dev/null
  sudo chmod 0755 "$guard"

  printf '%s\n' 'wireshark-common wireshark-common/install-setuid boolean false' |
    sudo debconf-set-selections

  sudo apt-get update
  sudo apt-get install -y --no-install-recommends \
    ca-certificates curl gpg git \
    python3 python3-venv python3-pip \
    sqlite3 tshark nftables \
    cmake make gcc g++ flex libfl-dev bison libpcap-dev libssl-dev libzmq3-dev \
    python3-dev swig zlib1g-dev software-properties-common

  sqlite3 --version
  /usr/bin/tshark --version | sed -n '1p'
  nft --version
)
~~~

Keep the TShark capture-permission answer at **No**. MEGALODON's offline
adapter does not need live-capture permission, and installation should not
grant it. ClamAV is an optional separately installed companion, not a prerequisite for this
guide. Do not install it from this recipe: Ubuntu packaging can add its
signature-update service, which exceeds MEGALODON's no-service/no-egress
boundary.

### 2. External producer packages remain operator-managed

**Installing Suricata:** use the [offline configuration guide](docs/installing-suricata.md)
and its [configuration script](scripts/configure-suricata-offline.py). The script
previews by default; `--write` creates a new private configuration/rules/receipt
bundle only. It never installs packages, changes `/etc`, starts a service, or
executes Suricata. Empty rules mean no detection coverage. Native validation
and producer acceptance remain separate.

Suricata and osquery remain **unmanaged** companion tools. This repository
does not approve adding third-party APT repositories, signing keys, package
sources, services, rule updaters, schedules, or configuration files for either
tool. Their packages can create service units and other host state even when a
service is not started.

If a separate, approved evaluation needs one of these tools, use that tool's
current vendor documentation and a host-specific package/repository review.
Record the exact repository, signing-key fingerprint, package version, service
state, and removal/rollback plan outside MEGALODON. Do not infer runtime
support from an installed binary: MEGALODON has one pinned, checksum-bound 8.0.7
alert-only EVE converter, a completed contract-envelope reader, an explicit
create-only durable-store schema initializer, and an operator-invoked
transaction for one immutable publication. It still has no producer control,
mixed-firehose intake, watcher, scheduler, or IPS path;
The narrow opt-in osquery DEB count in the [local companion worker](docs/companion-automation.md)
is separate from broader endpoint inventory, query packs, and enrollment, which remain proposed.

### 3. Build Zeek as a private, non-service producer

For the Ubuntu HUD sampler, use [Install Zeek and configure the sampler](docs/zeek-hud.md).
The HUD builds 8.0.12. The manual 8.0.10 recipe below remains specific to
the separate offline producer profile.

Ubuntu 24.04's standard package sources may not provide a usable Zeek executable.
Build the reviewed release as the current user under the local prefix shown
below; do not use a system prefix, create a service, or initialize ZeekControl.
The Zeek project documents the prerequisites and supported source-build flow.

Zeek's [official downloads page](https://zeek.org/get-zeek/) links the 8.0.10
source archive, states that source releases are signed, and links the release
OpenPGP key. The recipe below pins that linked primary-key fingerprint and the
signing subkey used by the 8.0.10 detached signature. It uses a private keyring,
checks the repository-reviewed digest, and requires a valid signature from that
exact primary key before extraction. The SHA-256 value was calculated from the
successfully verified artifact; the OpenPGP signature, not that locally recorded
digest, authenticates the release. Record the version, digest, primary-key
fingerprint, and successful `VALIDSIG` result with the case evidence.

~~~bash
(
  set -euo pipefail
  umask 077

  ZEEK_VERSION=8.0.10
  ZEEK_SHA256=dbb1cb6c1eac27a8883ee4bd229a378b2f1253fa18e16cdeaaef8a00f124ddf1
  ZEEK_PRIMARY_FINGERPRINT=962FD2187ED5A1DD82FC478A33F15EAEF8CB8019
  ZEEK_SIGNING_FINGERPRINT=E9690B2B7D8AC1A19F921C4AC68B494DF56ACC7E
  source_root="$HOME/src/zeek-build"
  prefix="$HOME/.local/zeek-$ZEEK_VERSION"
  archive="$source_root/zeek-$ZEEK_VERSION.tar.gz"
  signature="$archive.asc"
  source_dir="$source_root/zeek-$ZEEK_VERSION"
  verification_dir="$source_root/verification-$ZEEK_VERSION"
  release_key="$verification_dir/zeek-release-key.asc"
  gpg_status="$verification_dir/gpg-status.txt"
  gpg_home="$verification_dir/gnupg"

  [ ! -e "$prefix" ] && [ ! -L "$prefix" ] ||
    { echo "Zeek prefix already exists; do not overwrite it."; exit 1; }
  [ ! -e "$source_dir" ] && [ ! -L "$source_dir" ] ||
    { echo "Zeek source directory already exists; do not overwrite it."; exit 1; }
  [ ! -e "$archive" ] && [ ! -L "$archive" ] ||
    { echo "Zeek archive already exists; verify or remove it deliberately."; exit 1; }
  [ ! -e "$signature" ] && [ ! -L "$signature" ] ||
    { echo "Zeek signature already exists; verify or remove it deliberately."; exit 1; }
  [ ! -e "$verification_dir" ] && [ ! -L "$verification_dir" ] ||
    { echo "Zeek verification directory already exists; do not overwrite it."; exit 1; }

  install -d -m 700 "$source_root"
  install -d -m 700 "$verification_dir" "$gpg_home"
  curl -fL --proto '=https' --tlsv1.2 --remove-on-error \
    -o "$archive" "https://download.zeek.org/zeek-$ZEEK_VERSION.tar.gz"
  curl -fL --proto '=https' --tlsv1.2 --remove-on-error \
    -o "$signature" "https://download.zeek.org/zeek-$ZEEK_VERSION.tar.gz.asc"
  curl -fL --proto '=https' --tlsv1.2 --remove-on-error \
    -o "$release_key" \
    "https://keys.openpgp.org/vks/v1/by-fingerprint/$ZEEK_PRIMARY_FINGERPRINT"

  printf '%s  %s\n' "$ZEEK_SHA256" "$archive" | sha256sum -c -
  actual_primary_fingerprint="$(
    gpg --homedir "$gpg_home" --batch --with-colons \
      --import-options show-only --import "$release_key" |
      awk -F: '$1 == "fpr" { print $10; exit }'
  )"
  [ "$actual_primary_fingerprint" = "$ZEEK_PRIMARY_FINGERPRINT" ] ||
    { echo "Zeek release-key fingerprint mismatch; stop."; exit 1; }

  gpg --homedir "$gpg_home" --batch --import "$release_key"
  gpg --homedir "$gpg_home" --batch --status-fd 1 \
    --verify "$signature" "$archive" | tee "$gpg_status"
  awk -v signer="$ZEEK_SIGNING_FINGERPRINT" \
      -v primary="$ZEEK_PRIMARY_FINGERPRINT" \
    '$1 == "[GNUPG:]" && $2 == "VALIDSIG" &&
     $3 == signer && $NF == primary { valid = 1 }
     END { exit !valid }' "$gpg_status" ||
    { echo "Zeek signature was not made by the pinned release key; stop."; exit 1; }

  tar -xzf "$archive" -C "$source_root"
  cd "$source_dir"
  ./configure --prefix="$prefix"
  make -j"$(nproc)"
  make install

  "$prefix/bin/zeek" --version
)
~~~

For the current shell only, expose the private Zeek build with:

~~~bash
export PATH="$HOME/.local/zeek-8.0.10/bin:$PATH"
zeek --version
~~~

Persist a PATH change only after verifying the version and prefix. MEGALODON
never launches Zeek through this offline importer: it imports a separately
produced, closed-profile conn.log for offline analysis. The separately configured
HUD sampler can invoke finite Zeek CLI samples. Preserve original producer
output; an unsupported record
must be treated as an input-contract problem, not silently altered in place.
See [Zeek's 8.0.10 source-build documentation](https://docs.zeek.org/en/v8.0.10/building-from-source.html).

### 4. Install and configure the MEGALODON Python environment

Create the virtual environment inside an already reviewed checkout. This
creates a private configuration copy with a database outside a project,
synced, or shared directory. It leaves every integration disabled by default.

~~~bash
(
  set -euo pipefail
  umask 077
  cd "$HOME/Projects/MEGALODON"

  [ "$(id -u)" -ne 0 ] || { echo "Use a non-root account."; exit 1; }
  [ ! -e .venv312 ] && [ ! -L .venv312 ] ||
    { echo ".venv312 already exists; reuse it or choose a new name."; exit 1; }

  python3 -m venv .venv312
  .venv312/bin/python -m pip install --upgrade pip
  .venv312/bin/python -m pip install -e '.[capture,test]'
  .venv312/bin/python -m pip check

  install -d -m 700 "$HOME/.config/megalodon" "$HOME/.local/share/megalodon"
  config="$HOME/.config/megalodon/local-settings.toml"
  [ ! -e "$config" ] && [ ! -L "$config" ] ||
    { echo "Local settings already exist; do not overwrite them."; exit 1; }
  install -m 600 /dev/null "$config"

  .venv312/bin/python - "$config" <<'PY'
from pathlib import Path
import sys

source = Path("config/settings.toml").read_text(encoding="utf-8")
old = 'db_path = "data/megalodon.db"'
new = f'db_path = "{Path.home()}/.local/share/megalodon/megalodon.db"'
if source.count(old) != 1:
    raise SystemExit("Expected default db_path not found exactly once; stop.")
Path(sys.argv[1]).write_text(source.replace(old, new), encoding="utf-8")
PY
  chmod 600 "$config"

  .venv312/bin/python -m pytest -q
  .venv312/bin/python -m megalodon capabilities --platform linux
  .venv312/bin/python -m megalodon hub-plan --platform linux
  .venv312/bin/python -m megalodon run \
    --config "$config" --source sample --max-events 13
)
~~~

If .venv312 already exists, do not recreate it. Refresh only the package and
run the same safe checks:

~~~bash
cd "$HOME/Projects/MEGALODON"
.venv312/bin/python -m pip install -e '.[capture,test]'
.venv312/bin/python -m pip check
.venv312/bin/python -m pytest -q
~~~

### 5. Bounded adapter verification

The checks below verify only the two implemented offline integrations. They
operate on already authorized, locally stored evidence and do not initiate
capture or start an upstream program:

~~~bash
cd "$HOME/Projects/MEGALODON"
MEGALODON_TEST_TSHARK=1 \
  .venv312/bin/python -m pytest -q tests/test_offline.py -k system_tshark_headers_only

export PATH="$HOME/.local/zeek-8.0.10/bin:$PATH"
zeek --version
.venv312/bin/python -m megalodon.offline --help
~~~

For an explicit offline run, follow
[docs/offline-analysis.md](docs/offline-analysis.md) and use a fresh, private
output directory. The adapter intentionally fails closed on missing, oversized,
malformed, or out-of-profile inputs. It is not a live-capture, packet-decoding,
or arbitrary-log ingestion tool.

### 6. Start the local dashboard only when needed

After a successful local run, this starts a foreground, loopback-only
dashboard. It does not expose a network service beyond the local machine; stop
it with Ctrl+C.

~~~bash
cd "$HOME/Projects/MEGALODON"
.venv312/bin/python -m megalodon dashboard \
  --config "$HOME/.config/megalodon/local-settings.toml" \
  --host 127.0.0.1 --port 8797
~~~

Open <http://127.0.0.1:8797/> locally. Do not use remote-listening options,
port forwarding, a reverse proxy, or a tunnel. Re-run the static catalog after
any tool update; successful installation does not expand the supported
integration boundary.


## Installation and first run

**Downloaded source on Windows or macOS?** The reviewed checkout now has
guided, ordinary-user **core evaluation** entry files:
`Start-MEGALODON-Evaluation.cmd` (Windows x64) and
`Start-MEGALODON-Evaluation.command` (macOS Intel/Apple Silicon).
These do not install a native desktop application. Read
[the source evaluation setup guide](docs/source-evaluation-setup.md) first.


For a **new checkout**, use the pinned, failure-checked
[Linux recipe](docs/platform-baseline.md#4-l1-linux-installation-and-validation)
or [Windows evaluation recipe](docs/platform-baseline.md#5-w1-windows-installation-and-evaluation).
Check the recipe's recorded revision before use; it is not a floating-current-main
installation claim. Do not overwrite an existing checkout or virtual environment.

The following are shorter **synthetic core** examples from the root of an
already reviewed checkout, with a suitable Python installed and no existing
`.venv`. Record `git rev-parse HEAD`. Run as an ordinary user in private local
storage, not as root/Administrator or in a cloud-synced/shared folder. Follow the
baseline's POSIX permission or Windows NTFS ACL checks first.

### Linux reference — Bash

```bash
(
  set -euo pipefail
  umask 077
  [ "$(id -u)" -ne 0 ] || { echo 'Use a non-root account.'; exit 1; }
  [ ! -e .venv ] && [ ! -L .venv ] || { echo '.venv already exists; stop.'; exit 1; }
  python3 -m venv .venv
  .venv/bin/python -m pip install -e .
  .venv/bin/python -m megalodon run --source sample --max-events 13
  .venv/bin/python -m megalodon run --source sample --demo-threat --max-events 114
  .venv/bin/python -m megalodon dashboard --host 127.0.0.1 --port 8797
)
```

### Native Windows evaluation — PowerShell

**UNVERIFIED W1 recipe, synthetic data only.** Use the baseline's standard
CPython 3.13 and `py` launcher. Stop on failure; do not change execution policy,
install a capture driver, disable protection, or elevate to make it work.

```powershell
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath '.venv') { throw '.venv already exists; stop.' }
py -3.13 -m venv .venv
if ($LASTEXITCODE -ne 0) { throw 'Virtual environment creation failed.' }
& .\.venv\Scripts\python.exe -m pip install -e .
if ($LASTEXITCODE -ne 0) { throw 'Package installation failed.' }
& .\.venv\Scripts\python.exe -m megalodon run --source sample --max-events 13
if ($LASTEXITCODE -ne 0) { throw 'Synthetic sample failed.' }
& .\.venv\Scripts\python.exe -m megalodon run --source sample --demo-threat --max-events 114
if ($LASTEXITCODE -ne 0) { throw 'Synthetic detection sample failed.' }
& .\.venv\Scripts\python.exe -m megalodon dashboard --host 127.0.0.1 --port 8797
if ($LASTEXITCODE -ne 0) { throw 'Dashboard failed.' }
```

Skip the final dashboard command for headless use. When started, it remains in
the foreground; stop it with Ctrl+C. In later generic examples, `python` means
the selected virtual environment's interpreter: `.venv/bin/python` on Linux or
`& .\.venv\Scripts\python.exe` in Windows PowerShell. A virtual environment can
be used without activation; see the [Python venv documentation](https://docs.python.org/3/library/venv.html).
Bash pipelines and Linux-only adapter/firewall examples are not Windows recipes.

### Start the HUD with one command

From the environment where this MEGALODON revision is installed:

```bash
python -m megalodon hud
```

Open **http://127.0.0.1:8797** on the same computer. No account, subscription,
configuration file, companion installation, or readiness-report export is needed
to open the workspace. Existing default audit data is read automatically.
Sign-in is off by default. To require it for a launch, add `--require-sign-in`;
the terminal will show a random password. The installed HUD can instead use a
reusable password you choose with `~/.local/bin/megalodon-manage password set`.
This creates no account. The
[local PC guide](docs/local-pc-setup.md) covers the local workspace. If
that store does not exist, the HUD opens with **unavailable** measurements and
working tool controls and reference lookup; it creates no database or demo data.
Real network evidence still requires a separately operated supported input.

To start the one supported live metadata writer alongside this checkout's HUD,
use `./scripts/start-hud-data.sh --interface IFACE`. Choose an existing Linux
interface you are authorized to observe. The script requires Scapy and existing
capture permission in its selected Python environment, uses a finite accepted
event ceiling, and stops the HUD when capture stops. Run
`./scripts/start-hud-data.sh --interface IFACE --check` first to inspect local
prerequisites without starting either process. `--config` selects the same
existing settings file for both processes; `--geoip-db` and `--suricata-db` add
existing private evidence sources to the HUD. The latter is a startup snapshot,
not a live Suricata feed. This launcher does not start companion services,
install packages, or grant capture permission. See
[local PC setup](docs/local-pc-setup.md#start-live-metadata-and-the-hud-together).

See the [operator workflow index](docs/operator-workflows.md) for the documented
local entry points and authority limits, and
[visual HUD, summary export and uniform tool setup](docs/hud-workflow.md) for
the local summary and `python -m megalodon.tool_setup` workflows.

**Setup → Apps → Installed apps** shows current presence observations, official setup links,
saved companion-console addresses and explicit app actions. **Setup → Advanced →
Software reference and publisher guides** retains the supporting reference material.
Choose
**View in HUD** on any app card to use its configured web console in the App
viewer. Nothing loads until you choose it. If the app refuses embedding or needs
external sign-in, use **Open outside HUD**. Desktop GUIs such as Wireshark and
Zenmap require a separately configured web viewer; MEGALODON cannot embed native
windows. The app's own controls retain that app's permissions. Viewing its UI does
not connect its telemetry to the HUD.

**HUD** opens the [live connection overview](docs/horizon.md). **Monitoring** uses the same connection reader. Stored history has a separate time window. Its activity
detail and **Findings** retain the detailed records. The shared metadata feed refreshes the newest 500 stored event candidates every five seconds
by default while the tab is visible. A configured capture or metadata writer must
be operating separately for new records to appear. Last Fetched and the latest
observation are separate timestamps; neither establishes whole-network coverage.
Sample, unlinked and unqualified receipts are excluded. Endpoint addresses,
ports, reported byte counts and source/run provenance appear in Activity detail.

Under **History**, the stored activity globe's rolling hour view shows the newest bounded stored metadata
within the past 60 minutes and refreshes while the tab is visible. Sweep the
time control back to review a minute, or choose **Live** to follow the current
rolling minute, including when that minute has no returned records. The globe scans gently until a mapped detector-linked source
needs review, then focuses on each recent signal for no more than eight seconds
(less during a burst) before moving on.
when traffic is unavailable, only the geographic reference rotates, with no activity marker.
Rotation uses frame timing and stops when the tab is hidden, motion is reduced,
or the HUD is paused. The bars compare event counts in the returned candidates;
unlinked findings do not prove traffic is safe, and a missing minute does not
prove there was no traffic. The history response contains at most 500 stored
event candidates and 200 linked finding candidates, so a busy hour can be only
partly represented.

Two traffic volume meters use that same validated history response. The normal
lane counts records with no returned linked finding; the danger/critical lane
counts records linked to HIGH or CRITICAL findings. Each record is counted once
at its highest returned severity. LOW/MEDIUM records have a separate review
count. These are metadata records per minute, not packet rates or bandwidth;
neither lane is an operational verdict on maliciousness or safety.

Both meters share the largest returned minute's count as their scale. Low,
moderate and high volume mean up to one third, up to two thirds, and above two
thirds of that scale. The normal lane may be incomplete when findings are capped.
The existing configured refresh interval defaults to five seconds and pauses
with the dashboard or hidden tab. The UI distinguishes the last successful
refresh from the latest returned observation. Failed/old refreshes retain labeled
previous readings; unavailable input shows no measurement. Historical selection
changes both meters to that minute. This refreshes stored evidence only; it does
not start a capture or establish sensor liveness. The separate hosted snapshot
viewer has no local telemetry connection; imported summaries describe their saved window, not live meter activity.

To place public source IPs automatically on the globe, install the optional
local reader (`python -m pip install '.[geo]'` from this checkout), obtain a
City-style MMDB region file under its provider's terms, and launch
`python -m megalodon hud --geoip-db /absolute/private/GeoLite2-City.mmdb`.
The containing directory must be owned by the launching user and mode `0700`;
the file must be owned by that user, mode `0600`, regular, and no larger than
128 MiB. The HUD reads it once at startup, makes no download or external IP
lookup, and returns only coarse 5-degree coordinates to its local browser.
Each displayed view asks for at most 20 distinct public source IPs, with linked
signals first; other addresses remain unmapped unless the reviewed CSV covers them.
Geolocation is approximate and does not identify a person, device or true
network origin. The existing reviewed CSV stays available as a per-tab override
for exact IPs, including local addresses. If no MMDB is configured, the timeline
still works and the globe names the missing location source. GeoLite2 users
should follow [MaxMind's attribution and data terms](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/).

Choose **Last hour**, **Today (UTC)** or **Custom UTC**, then **Apply time range**
to read database history, up to 31 days per range. **Older page** and **Newer page**
move through 500-candidate pages, including pages containing only excluded rows.
The selected history page stays fixed during automatic refresh. **Return to
latest** resumes the current view. Findings are capped at 200 per page, and
retention or concurrent writes can change pages on reread. Reports describe the
selected page, not the complete range or network. Preview and download the local
JSON from **Reports**; **Evidence** contains the separate legacy audit inspector.

The optional **Choose existing data for the next launch** form prepares a quoted
command for a settings file, completed offline run, or Suricata store. It never
opens a path or launches the command. Stop with **Ctrl+C**, then restart when you
change inputs or want a new presence snapshot. The original `dashboard` command
keeps its strict existing-store requirement and performs no presence check.
See [HUD operation](docs/dashboard-operations.md) for details.

### Local dashboard and storage

Open <http://127.0.0.1:8797/> after starting the dashboard. The first sample run
is benign. `--demo-threat` adds synthetic SYN-flood and long-DNS-query metadata
so detections appear in the audit store and UI; it is not a diagnosis of the
host network.

The default database is `data/megalodon.db`. Repeated runs append to the same
database until the operator deliberately uses another configuration/database,
reaches the configured storage high-water stop (256 MiB by default), or an
operator applies a reviewed retention procedure. The store marks its current layout with
SQLite `user_version = 3`. New databases include a versioned ingestion-run
ledger and detection/action links. On POSIX, the writer creates a missing leaf directory with mode `0700`
and database with mode `0600`; it refuses symlinked ancestors, hard-linked or
foreign-owned databases, and an immediate database directory with group/other
access. Every ancestor must be owned by root or the runtime user and must not be
group/world-writable unless it is a trusted sticky directory. Both writer and
reader require a stable `/proc/self/fd` or `/dev/fd` SQLite path on POSIX so the
opened inode cannot drift from SQLite's journal path. Existing exact v1,
unversioned-v1, or v2 databases require the explicit
`database-migrate` command; ordinary startup does not migrate them. The command
first creates and verifies a sibling backup ending in `.pre-v3.bak`, never
overwrites an existing backup, and then applies the schema migration in one
transaction. Its JSON receipt reports only `backup: created`, not the configured
filesystem path. The backup is created mode `0600` on POSIX; Windows confidentiality
still depends on the private-directory/NTFS ACL acceptance tracked separately.
POSIX migration also requires an operator-owned mode-`0700` parent and mode-`0600`
regular, single-link database, and keeps no-follow source/backup descriptors bound
through backup verification. Stop other MEGALODON processes before migrating and
retain the backup until the new database has been operationally verified.
Partial, altered, extended, or newer application schemas are refused rather than
repaired or downgraded.

The dashboard command refuses a disabled configuration before reading an offline
projection or opening storage. When enabled, it requires that database to exist
with the exact current schema and private path boundary. A no-sidecar immutable
schema preflight prevents failed compatibility checks from creating SQLite
coordination files. An unserved normal connection then establishes and validates
any required private WAL coordination before the final `mode=ro` connection can
serve committed WAL rows. On supported POSIX hosts, the opened descriptor pins
the database inode while SQLite's own `database_list` must resolve it to the
configured private path. The parent directory's entry generation must remain
stable from final open through every served read; replacement or sidecar-entry
changes force a fixed refusal and a generic HTTP `503` rather than a path-bearing
traceback. `PRAGMA query_only=ON` and a closed SQL authorizer block writes, DDL,
`ATTACH`, internal row-ID reads, and private-column reads. Summary counts come from
one SQLite statement, and recent detections select and order only by public data:
`detected_at`, `rule_id`, `severity`, `src_ip`, and `message`. Compatible WAL
reads may create or update private `-wal`/`-shm` coordination files inside the
verified mode-`0700` directory; they do not change the main database, schema,
`user_version`, or journal mode. Native Windows ACL enforcement remains unproved; closed issue #27 delivered
the acceptance handoff, not native execution evidence.

For an existing POSIX installation, stop every MEGALODON process before the
first post-upgrade open. Inspect the literal configured directory, database, and
any `-wal`/`-shm` files: each must be owned by the runtime user, must not be a
symlink or non-regular file, and the database/sidecars must have exactly one hard
link. Only after those checks, a conventional `data/megalodon.db` installation
can be normalized with `chmod 700 -- data` and
`chmod 600 -- data/megalodon.db`. Do not apply those commands to an unverified,
shared, linked, or redirected path; preserve unexpected sidecars for recovery
review or copy the stopped database to a newly created private location. Writer
startup normalizes an already owner-controlled database and sidecars to mode
`0600`, but deliberately refuses to change an existing public parent directory.
Use a dedicated private database directory: while a dashboard reader is serving,
any directory-entry addition, removal, or rename requires a reader restart.
The [`storage-failure-policy`](docs/storage-failure-policy.md) keeps SQLite audit
and standalone offline-report retention separate and defines fail-closed
outcomes. Its internal Python API previews and applies at most one finite,
identity-bound SQLite batch at a time, refuses stale previews or active/ambiguous
ingestion runs, and emits path-free receipts. It selects no cutoff or deletion
value and exposes no CLI, scheduler, or automatic job.

The [SQLite recovery v1 contract](docs/sqlite-recovery-contract.md) separately
defines closed explicit requests, bounds, terminal reasons, and path-free
receipts for a SQLite online backup and restore into a new destination.
[`megalodon/sqlite_recovery.py`](megalodon/sqlite_recovery.py) implements it
as a standalone callable engine. The stricter
[`sqlite_recovery_workflow`](megalodon/sqlite_recovery_workflow.py) provides
explicit `database-backup` and `database-restore` commands backed only by
SQLite's online-backup API. Both commands require a new owner-private
destination and emit one path-free terminal receipt. Backup also creates a new,
bounded manifest; restore validates that manifest and an operator-supplied
artifact digest before creating its destination. There is no in-place restore,
overwrite, network access, automatic cleanup, retention, migration, repair,
configuration change, activation, or dashboard write path.

Each `run` command writes a closed lifecycle receipt before consuming input.
Natural exhaustion records `completed/source_exhausted`; an operator event limit
records `incomplete/event_limit_reached`; handled interruption and bounded
failures have distinct reasons. Every accepted event, all detections, one
non-executing action decision per detection, their links, and the event/detection/
action counters commit in one transaction. Detector windows and cooldowns advance
only after that transaction succeeds. Raw exceptions, input paths, command lines,
packet contents, and credentials are not stored in the run ledger or echoed by
the run failure diagnostic. A row left `running` means completion is unknown and
blocks another run until explicit, target-pinned reconciliation. See
[`docs/ingestion-integrity.md`](docs/ingestion-integrity.md) for the exact state,
migration, ambiguous-commit, and recovery boundaries.

On the Linux analysis profile, add one completed offline run to the read-only
dashboard by selecting its absolute private report directory when the server starts:

```bash
python -m megalodon dashboard \
  --offline-run "$HOME/Analysis/case001/run001"
```

The dashboard loads and validates the summary inputs once; it does not browse
directories, watch files, read or serve record rows, launch an analyzer, expose
candidate evidence details, or add a control endpoint. All dashboard binds are
loopback-only; the legacy `--allow-remote` flag now refuses startup. Restart
the dashboard to select another run.

Every dashboard `GET` request also requires one `Host` header that names the
exact numeric loopback listener, optionally with its actual port. `localhost` is
accepted only for a `127.0.0.1` listener. Missing, duplicate, foreign,
non-canonical, and wrong-port values are rejected before routing or audit-store
reads, limiting DNS-rebinding exposure. This check does not turn a proxy,
tunnel, or port forward into a supported remote-access path.

The recent-detection triage view operates only on the bounded array returned by
`/api/events`. It combines local search, grouped or exact severity, a dynamically
derived exact-rule filter, and at most 12 chronological timestamp bins. Invalid
timestamps remain visible in an otherwise unfiltered table but are excluded
from the timeline with an explicit count. Returned-row, high/critical-row, and
distinct-rule chips describe that array only; they are not full-history rates.
Filters exist only in browser memory and do not alter SQLite, write files, or
add an export path. Polling is suspended while the page is hidden, requests time
out after five seconds, and an in-flight refresh is never overlapped. The safe
built-in defaults can be replaced by an explicit `--config` file or overridden
for one launch:

```bash
python -m megalodon dashboard --refresh-seconds 12 --event-limit 125
```

`refresh_seconds` accepts 2–300 and `event_limit` accepts 1–200. The dashboard
serves its CSS and JavaScript from same-origin, no-store asset endpoints so its
content-security policy does not require inline-script or inline-style access.
The recent-events API projects only detection time, rule ID, severity, source IP,
and message. Destination IP, evidence, recommendation, and suppression details
remain in the local audit store and are not served to the browser.

The Deep analysis workspace also reads at most eight newest ingestion-run
receipts from `/api/ingestion-runs`. Each item preserves the recorded source,
status, counts, receipt version, terminal reason, failure code, and start/finish
times without reading event rows or inventing missing values. This view is a
bounded receipt inspector, not evidence that a sensor is live, the source was
complete beyond its receipt, or protection is active.

The dashboard also exposes a manual **Reference Library** panel backed by the
installed, manifest-verified IANA snapshot. It accepts one normalized transport
plus decimal port or one decimal IP protocol number, returns at most eight
registration rows, and shows bundle/source provenance and an interpretation
warning. The panel is deliberately separate from detection evidence: a
registration is not proof of an observed service, safety, malicious intent, or
an alert. `/api/reference/status`, `/api/reference/port`, and
`/api/reference/protocol` are GET-only, loopback-bound, no-store reads; they
have no update, database, notifier, subprocess, firewall, or external-network
path. Invalid, repeated, unknown, non-canonical, or out-of-range query fields
fail closed, while a later failed lookup marks any preserved result stale.

After each successful summary fetch, the page compares the stored
`high_or_critical` count with the preceding successful value. It reports an
initial baseline or a sequential increase/decrease only. This is not unique-new
alert detection, deduplication, acknowledgement, assignment, resolution,
incident state, or evidence that capture/ingestion is healthy. Summary and event
rows come from separate HTTP reads and are never presented as one coherent
snapshot. A partial or malformed refresh preserves the prior rows, filters,
last-success timestamp, and count baseline while marking the display stale.

## Commands

| Command | Effect |
| --- | --- |
| `capabilities [--platform linux\|windows\|other]` | Print a static support/free-software catalog without probing or changing the host |
| `hub-plan [--platform ...] [--workflow ...]` | Print a closed integration workflow plan; never probes, installs, launches, networks, or mutates |
| `automation-preview --dtstart LOCAL --timezone ZONE --rrule RULE [--dst-policy POLICY] [--limit N]` | Print at most 366 read-only recurrence instants with explicit DST status; creates no schedule or job |
| `run --source sample [--demo-threat] [--max-seconds N]` | Process built-in synthetic metadata; optionally apply the Linux source-lifetime deadline |
| `run --source jsonl --max-events N [--max-seconds N] [--input FILE]` | Replay validated JSONL from a file or stdin under an explicit finite accepted-event ceiling and optional Linux source-lifetime deadline |
| `run --source scapy --interface IFACE --max-events N` | Perform optional Linux live metadata capture under an explicit finite accepted-event ceiling; the threaded adapter refuses `--max-seconds` |
| `database-migrate [--config PATH]` | Explicitly back up and migrate an exact v1 or v2 audit database to v3; never overwrites its backup |
| `database-reconciliation-status [--config PATH]` | Read bounded metadata for `running` or reconciliation-required run receipts; does not mutate them |
| `database-reconcile RUN_ID --started-at UTC [--config PATH]` | After stopping ingestion, mark one exactly pinned running receipt as reconciliation-required while preserving evidence |
| `dashboard` | Serve the loopback dashboard from an existing compatible database through the separate read-only projection |
| `firewall-plan IP` | Validate a target and print a non-mutating, time-limited block plan |
| `firewall-install` | Print the isolated nftables table plan; the retained `--apply` option explicitly refuses and executes nothing |
| `block IP --reason TEXT` | Print one block plan; the retained `--apply` option explicitly refuses and executes nothing |
| `python -m megalodon.offline ...` | Run the separate Linux-only private offline-analysis workflow |
| `megalodon-evaluate reference verify` | Validate every declared bundled IANA shard, count, digest, and record before reporting the snapshot summary |
| `megalodon-evaluate reference port TRANSPORT PORT` | Return bounded registration context for one validated service/port key |
| `megalodon-evaluate reference protocol NUMBER` | Return bounded registration context for one validated IP protocol number |
| `megalodon-evaluate corpus [--scenario ID]` | Validate the complete bundled synthetic corpus and run the fixed detector in memory, optionally reporting one scenario |
| `megalodon-evaluate base-rate --population N --unit UNIT --prevalence-ppm P --sensitivity-ppm S --false-positive-ppm F` | Project hypothetical true/false alert counts and exact PPV from explicit assumptions; no telemetry, model request or measured-accuracy claim |

The operational main CLI subcommands accept optional `--config PATH`; omitting
it uses the complete safe built-in settings and works from an installed wheel.
The static
`capabilities` and `hub-plan` commands do not read configuration.
`run --max-events N` provides an accepted-event stop limit from 1 through 10,000,000.
It is required for JSONL/stdin and Scapy sources; the repository-owned sample
generator is finite and may omit it. Zero and missing limits on non-sample
sources fail before the audit store or source is opened. So do `--input` without
the jsonl source, `--interface` without the scapy source, and `--demo-threat`
without the sample source, whether the source comes from `--source` or the
configuration. Use `python -m megalodon --help` and
`python -m megalodon.offline --help` for the complete operational argument
surface, and `megalodon-evaluate --help` for the separate evaluation surface.

On supported Linux runtimes, `run --max-seconds N` adds an optional one-shot deadline from
1 through 86,400 seconds around event-source acquisition, iteration, event
processing, and source cleanup. Expiry fails closed with the existing
`CAPTURE_ERROR` class after cleanup is attempted and preserves the committed
prefix in a `failed/failed` receipt. Supplying the option on a runtime without
`SIGALRM`, `ITIMER_REAL`, `pthread_sigmask`, `sigpending`, and `/proc/self/task`
inspection is refused before configuration, storage, or source work. A blocked
or pre-existing pending `SIGALRM`, or a process with more than one OS thread, is refused at the same boundary because the
timer and handler are process-wide while signal masks are thread-local; both are
checked again inside the signal-protected setup boundary before handler or timer
installation. A pending alarm is checked again after arming and delivered under
the deadline handler as `CAPTURE_ERROR` if the new deadline already expired.
An interruption while entering the setup mask restores the observed pre-call
mask; an interrupted protected pending-signal inspection restores that mask;
interrupted handler installation is conservatively restored; and an
interrupted timer-arm call is conservatively cancelled during teardown. An
interrupted competing-timer restoration is read back: a confirmed restored
timer is preserved, while an incomplete swap cancels the MEGALODON timer and
restores the displaced timer before the prior handler returns.
An already active process interval timer also causes a pre-I/O refusal; the
timer value returned while arming is checked so a concurrent timer is restored
and refused rather than discarded; `SIGALRM` is blocked across that handler and
timer swap. Teardown blocks `SIGALRM` before cancellation and keeps the deadline
handler installed until the original mask is restored, so a just-pending alarm
cannot reach the prior handler. A deadline dispatched while cleanup masking begins
is preserved, teardown completes, and the interruption is then re-raised.
An interruption dispatched as setup unmasking returns is recorded so teardown
reblocks before cancellation. An interruption during post-cancel timer
inspection is also preserved until the remaining mask and handler decisions
complete.
Cancellation restores that handler only after
cancellation succeeds or timer inactivity is confirmed; a failed disarm with a
still-live or uninspectable timer retains the deadline handler. Threaded Scapy capture refuses
the option because a worker created after setup cannot inherit the proven
single-thread boundary. The option does not
claim a Windows deadline, interrupt kernel-level
uninterruptible sleep, or bound configuration, store setup, final receipt, or
summary work outside the source-ownership region.

The bundled reference snapshot contains 12,577 normalized IANA service/port
records and 152 protocol-number records in deterministic data shards no larger
than 76 KiB. Registrations are analyst context hints: they do not establish the
service observed on a port, endorsement, safety, malicious intent, or a detector
verdict. The separate corpus contains 6,492 metadata-only events across 12
scenarios, uses only RFC 5737 IPv4 and RFC 3849 IPv6 documentation addresses,
and is labeled `synthetic-only` and `uncalibrated`. Manifests, the complete
declared shard set, counts, digests, and records are validated before lookup or
detector execution. See [`docs/reference-data.md`](docs/reference-data.md).

## Event input

JSONL replay accepts one JSON object per line:

```json
{"observed_at":"2026-09-06T15:00:00Z","src_ip":"8.8.8.8","dst_ip":"192.0.2.10","protocol":"TCP","src_port":40000,"dst_port":22,"tcp_flags":["SYN"],"byte_count":60}
```

```bash
python -m megalodon run --source jsonl --input examples/events.jsonl --max-events 100
cat examples/events.jsonl | python -m megalodon run --source jsonl --max-events 100
```

The adapter caps each JSONL record at 64 KiB and refuses the first blank or
comment line beyond a fixed 65,536-line skipped-input budget. Internal callers
may lower, but cannot raise, those limits. Every physical line, including blank
and comment lines, counts toward a fixed 256 MiB aggregate input budget; the
first line that crosses it is refused before classification or parsing. Together with the required
accepted-event ceiling, this bounds the number of physical lines examined after
reads return and the cumulative bytes returned by them. Without the optional Linux `--max-seconds` control, it does not
interrupt a blocking read or impose an elapsed-time deadline. IP addresses,
ports, timestamps, flags, text, byte counts, detector
evidence, action details, severities, and action statuses are typed and bounded
before persistence. SQLite-facing counts cannot
exceed its signed 64-bit integer range, and mutable JSON fields are revalidated
at the storage boundary. Successful CLI output reports run-scoped `processed`
and `detections` counts plus a separate `totals` object for the whole database.
Detector state is capped at 4,096 tracked sources and 4,096 events per source
window by default. Port-scan distinctness is maintained incrementally with one
bounded frequency index per tracked source; expiry, capacity eviction, and
source eviction update the queue and index together instead of rebuilding a set
from the full window for every TCP event. These are processing and memory
bounds, not evidence that a source is scanning or that traffic was blocked.

For optional Linux live capture (`eth0` is an example, not an assumed interface):

```bash
python -m pip install -e ".[capture]"
python -m megalodon run --source scapy --interface eth0 --max-events 100000
```

Live capture requires the normal Linux permissions for the selected interface.
The adapter extracts addresses, ports, protocol, TCP flags, sizes, and DNS-name
length; it does not persist or print payloads. Scapy's compact TCP flag value is
decoded from its numeric bitmask into the closed FIN/SYN/RST/PSH/ACK/URG/ECE/CWR
event vocabulary; unsupported bits discard that malformed packet. The callback
queue holds at most 1,024 metadata events. Its first overflow stops publication
with a fixed error instead of blocking the capture callback, growing memory, or
silently continuing after loss. Use only on traffic the operator is authorized
to observe.

## Detection rules

| Rule | Default trigger | Severity | Response |
| --- | --- | --- | --- |
| `SYN_FLOOD` | At least 100 TCP SYN-without-ACK events from one source in 10 seconds | HIGH | Alert; with [enforcement](docs/enforcement.md) on, the attacker-at-the-door playbook blocks the source for 30 minutes |
| `PORT_SCAN` | At least 20 distinct TCP candidate-probe destination ports from one source in 5 seconds; ACK and RST excluded | MEDIUM | Alert only |
| `DNS_TUNNELING` | DNS/UDP query metadata length of at least 50 | CRITICAL | Alert; with enforcement on, blocked for 60 minutes when a second source agrees |

[`config/rules.toml`](config/rules.toml) documents these fixed rules. It is a
reference, not an arbitrary rule-expression engine. Runtime thresholds and
bounds use safe built-in defaults or an explicitly selected
[`config/settings.toml`](config/settings.toml).

## Settings and configuration composition

To customize a workflow, start with a private copy of the complete
[`config/settings.toml`](config/settings.toml) and change only the settings
needed. These are ordinary TOML files, not a profile inheritance/merge system.
Pass `--config PATH` **after**
the operational subcommand; use the same configuration for `run` and `dashboard`
when they should share an audit database. CLI source/interface and dashboard
view options override the corresponding settings for that invocation.

| Choice | Configuration mechanism | Boundary |
| --- | --- | --- |
| Synthetic demo or JSONL replay | `[capture].source` or `run --source`; JSONL file via `--input`, otherwise stdin | `--max-events N` is a CLI stop limit; it is not a total disk quota |
| Headless or local UI | Run only the processing command; start `dashboard` separately when needed | `[dashboard].enabled` controls serving, not automatic startup; retain loopback-only binding |
| Separate lab/case audit stores | A complete private TOML per context with a distinct `[app].db_path` | Repeated runs append; retention is operator-owned, not an automatic purge |
| Offline packet/flow reports | Separate offline command with explicit input root and new output directory | Not configured by the service TOML, not SQLite ingestion, and not input to automatic response |
| Observe or review a response plan | Preserve conservative `[blocking]` defaults; use the separate Linux planner for manual review | A plan is not application. Firewall CLI plan commands can write SQLite audit records without changing firewall state |

Default configuration and database paths are relative to the **working directory**,
not the TOML file's directory. Use a deliberate working directory or literal
absolute paths; TOML does not expand `~`, `$HOME`, or `%LOCALAPPDATA%`. On Windows,
use forward slashes or TOML literal strings for paths. Do not add imaginary
`platform`, `suricata`, or `windows_firewall` keys: changing text settings cannot
supply a missing backend. Keep the existing allowlist and bounded defaults unless
a separately reviewed change requires otherwise.

| Section | Important defaults | Notes |
| --- | --- | --- |
| `[app]` | `db_path = "data/megalodon.db"`, `log_level = "INFO"` | Writer startup creates a missing private leaf directory; dashboard startup never creates the directory or database |
| `[storage]` | `max_database_bytes = 268435456` | Writer stops event intake before observed SQLite main/WAL/SHM size plus its one-write reserve crosses the configured high-water budget; it never purges or redirects evidence |
| `[capture]` | `source = "sample"`, empty `interface` | The CLI can override the source and interface per run |
| `[detection]` | 10-second/100-event SYN threshold; 5-second/20-port scan threshold; DNS length 50; cooldown 30 seconds | TOML integers only; windows max at 3,600s, cooldown at 86,400s, DNS length at 65,535, and both state ceilings at 65,536. Thresholds cannot exceed the per-source event ceiling |
| `[blocking]` | `enabled = false`, `dry_run = true`, `auto_block = false`, timeout 900 seconds, `public_only = true` | Timeout is a TOML integer from 1–604,800s; `auto_block = true` is rejected unless `dry_run = true`; detections can plan but cannot apply |
| `[dashboard]` | `enabled = true`, `host = "127.0.0.1"`, `port = 8797`, `refresh_seconds = 5`, `event_limit = 50` | Polling accepts 2–300 seconds; recent rows accept 1–200; only numeric IPv4 loopback or the literal `localhost` alias is accepted; `--allow-remote` refuses startup |

The dashboard accepts dotted-decimal IPv4 addresses in `127.0.0.0/8`. The
literal `localhost` is mapped directly to `127.0.0.1`, without DNS resolution.
Other hostnames, wildcard/LAN/public addresses, and IPv6 (including mapped and
scoped forms) are refused by this IPv4 server. The legacy `--allow-remote` flag
is retained only to give a fixed startup refusal, even with a loopback host.
Remove it and use `--host 127.0.0.1`. The supported launcher opens the HUD
without sign-in by default, including when an installed password is configured.
Use `--require-sign-in` to require a random single-launch password printed only
on an interactive terminal. The installed HUD can instead use an owner-chosen
password stored as a private salted verifier; the chosen password is never
printed. Keep that terminal private. Any local process may read the default
HUD's local HTTP page and API while it is running. AI and companion actions retain
their separate operator tokens. Local password authentication is not a remote
service security design; do not expose the server through proxies, tunnels or port
forwarding. Firewall allowlist changes,
and public-target policy changes require separate review. Legacy CLI firewall
application remains unsupported; the separately protected Linux HUD workflows
have their own [operator and authorization boundary](docs/visual-operations-defense.md).

## Dashboard UI and API

The current responsive dark-theme HUD starts with a state-derived next step,
three read-only evidence routes and an expandable optional-app inventory.
**Setup** uses Overview, Traffic, Local AI, Apps, Storage and Advanced categories.
Reference results follow the submitted query; device reviews and report
documents follow the current selection. Failed status reads show unavailable
summaries, and disabled learning is labeled **Local learning paused**.

The separate bounded stored-telemetry projection retains:

- summary cards for stored events, detections, action records, and high/critical
  counts, with action records explicitly distinguished from live application;
- a five-column recent-detections table: time, severity, rule, source, and message;
- combined local search, priority/exact-severity and exact-rule filters, plus a
  maximum 12-bin timeline over valid timestamps in the returned set;
- returned-set scope chips and a sequential stored high/critical count-change
  signal that explicitly does not claim unique alerts or incident state;
- manual refresh, clear-filter controls, and pause/resume polling;
- bounded five-second polling by default, suspended while the page is hidden;
- an optional schema-checked, privacy-bounded summary of one explicitly selected
  completed offline run;
- a truthful operator-status strip that separates dashboard API reachability
  from unmeasured capture/ingestion health and marks preserved data stale; and
- DOM text-node rendering rather than raw HTML insertion.

Key read routes (the complete list is in the dashboard contract in SPECIFICATION.md):

| Route | Response |
| --- | --- |
| `GET /` | Static dashboard HTML |
| `GET /assets/dashboard.css`, `GET /assets/dashboard.js` | Same-origin no-store assets |
| `GET /api/config` | Immutable polling, row-budget, and offline-summary availability metadata |
| `GET /api/summary` | SQLite event, detection, action, and severity counts from one read snapshot |
| `GET /api/traffic` | Up to 500 qualified metadata event candidates and 200 linked finding candidates; endpoints, ports, flags, exact reported bytes and run provenance; no payloads |
| `GET /api/traffic-history?start=UTC&end=UTC&before=ID` | Same bounded projection for a UTC range up to 31 days; optional exclusive event-ID cursor and next-page receipt |
| `GET /api/events?limit=N` | Five-field recent-detection projections with strict query validation and a 200-row ceiling |
| `GET /api/offline-summary` | Availability plus one startup-validated, capped offline summary; never record rows or capture paths |

Responses use `Cache-Control: no-store`, self-only scripts and data requests, an
HTTP(S) frame allowance for explicitly selected app consoles, opener/resource isolation headers,
`X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`. These telemetry
GET routes cannot perform host actions. The current Linux HUD separately offers
protected configuration, explicit file inspection, model maintenance, bounded
scans and temporary containment workflows. Each retains its own input,
confirmation and authorization checks; navigation and refresh grant no action
authority. See the [complete HTTP contract](docs/dashboard-http-contract.md).
[Issue #7](https://github.com/bartytime4life/MEGALODON/issues/7) preserves the
original stored-dashboard implementation handoff.

## Linux firewall boundary

This optional backend is not a prerequisite for metadata analysis. Inspect plans
without root or firewall mutation; these CLI commands still record local audit rows:

```bash
python -m megalodon firewall-plan 8.8.8.8 --reason "manual review"
python -m megalodon firewall-install
python -m megalodon block 8.8.8.8 --reason "manual review"
```

Detection-driven policy can record a proposed block only when configured. It
never supplies confirmation or invokes `nft`. The retained
`firewall-install --apply` and `block IP --apply` options explicitly refuse
before reading configuration, probing the host, resolving an executable,
checking privilege, or creating a process. No host mutation is attempted and no
`applied` receipt is written; plan and audit receipts remain the only supported
firewall outcomes in the evaluation-release candidate.

Preserve the host's existing firewall manager and endpoint protection on every
platform. An nftables plan is not a Windows Firewall or macOS/BSD firewall rule.
Live application may be restored only through a separately reviewed change that
adds durable intent before mutation, terminal outcome and reconciliation states,
finite expiry, and operator recovery. It must also bind process construction to
a reviewed absolute executable and fixed environment, then pass disposable
Linux network-namespace tests for failure handling, PATH hijacking, expiry,
readback, rollback, and recovery. Plan-mode success alone does not satisfy this
restoration gate.

## Isolated offline analysis

The offline command is separate from `megalodon run` and must run on Linux as a
non-root, capability-free account. It neither writes the SQLite service database
nor drives live dashboard polling or firewall policy. A completed report can
separately supply the startup-only, operator-selected dashboard summary; record
rows are not ingested or served.

```bash
python -m megalodon.offline \
  --source tshark \
  --input-root /absolute/private/input \
  --input capture.pcap \
  --output /absolute/private/new-run-directory \
  --case case001 \
  --max-records 10000 \
  --timeout 30
```

Use `--source zeek-json` or `--source zeek-tsv` with
`--zeek-version X.Y.Z` for a separately produced `conn.log`. An optional reviewed
`baseline.json` under the input root can be selected with
`--reference-baseline RELATIVE_PATH`.

Compare two existing baselines without running an analyzer or creating reports:
`python -m megalodon.offline.compare --input-root /absolute/private/input --reference before.json --current after.json`.
The bounded JSON receipt shows sample sizes, protocol shares, and changed
destination-port shares using exact counts. Matching adapter and record units
are required; contradictory per-protocol counts fail closed in comparison,
candidate analysis, and the dashboard. The result is uncalibrated descriptive
context, with no threat probability or network action. See the
[comparison contract](docs/offline-analysis.md#read-only-baseline-comparison).

The command accepts one nonempty regular input file up to 64 MiB, uses fixed
adapter schemas and limits, and creates a new mode-0700 output directory with
mode-0600 files:

- `records.jsonl` and `records.csv` with deterministic per-run host labels and
  relative times;
- `baseline.json` with source-qualified deterministic distributions;
- `candidates.jsonl` with bounded `NEW_DESTINATION_PORT`, `REGULAR_INTERVAL`, and
  `PORT_53_BURST` review candidates;
- `manifest.json`, written last as the completion marker.

Redaction is not anonymization and does not authorize sharing. No exporter is
implemented. See [`docs/offline-analysis.md`](docs/offline-analysis.md) for the
full isolation model, fixed limits, typed adapter fields, report semantics,
failure behavior, and optional installed-TShark compatibility probe.

## Automation contract and read-only preview

[`contracts/automation/v1`](contracts/automation/v1/README.md) contains the
dependency-closed Stage 0 contract now present on `main`: JSON Schema Draft
2020-12 definitions plus positive/negative fixtures for draft definitions,
activated definitions, and immutable run snapshots.

The separate `megalodon/automation_schedule.py` engine and
`automation-preview` CLI calculate bounded recurrence instants and classify DST
for a documented RRULE subset. For example:

```bash
python -m megalodon automation-preview \
  --dtstart 2026-09-28T09:00:00 --timezone America/Chicago \
  --rrule 'FREQ=WEEKLY;BYDAY=MO,WE' --limit 4
```

This is a normative draft data contract plus a read-only preview, not a
scheduler. It does not persist automation definitions/runs, invoke models,
supply a publication channel beyond the CLI response, expose an automation
control API, or execute jobs. Network and firewall capabilities are fixed to
`false`, `requested_actions` is empty, and no arbitrary
command, path, endpoint, or tool field exists. See
[`docs/automation-contract.md`](docs/automation-contract.md) for the proposed
staged design.

## Development status and remaining evidence

The [current status](docs/current-state.md#december-2-status-and-evidence)
records open Zeek, Stage 0, lab and model-library work, plus the closed Qwen tracking
issue and the still-UNBOUND runtime. It also separates fixture, native and owner
acceptance evidence.

Historical tickets in this selected table retain their closed dispositions;
issues #196, #221, and #231 were read back as closed/completed on 2026-09-16.
Closure records a bounded disposition, not every operational property named in
an original issue. Review live GitHub state before acting because branches,
checks, reviews, and remaining evidence can change.

| Issue | Delivered or closed disposition | Still not established |
| --- | --- | --- |
| [#3 — independent-review enforcement](https://github.com/bartytime4life/MEGALODON/issues/3) | Closed `not planned`: the owner-directed, AI-reviewed workflow retains strict CI and explicit PR-numbered owner merge decisions | A server-enforced independent-human approval floor |
| [#7 — dashboard acceptance](https://github.com/bartytime4life/MEGALODON/issues/7) | Closed `completed`: loopback, privacy, read-only, HTTP, and headed-browser acceptance are on `main` | Native Windows and screen-reader acceptance |
| [#9 — Suricata EVE contract](https://github.com/bartytime4life/MEGALODON/issues/9) and [#24 — bounded reader contract](https://github.com/bartytime4life/MEGALODON/issues/24) | Closed `completed`: closed record schemas, bounded-reader policy, fixtures, receipts, oracles, and the narrow Linux completed-file reader are on `main` | Raw-EVE conversion, installed-producer compatibility, sensor operation, IPS, or response |
| [#212 — durable-consumer contract](https://github.com/bartytime4life/MEGALODON/issues/212) | Closed contract delivery: transactional policy and receipts, accepted/rejected fixtures, and synthetic SQLite rollback/reconciliation oracle | Operational acceptance, migration, dashboard projection, sensor operation, IPS, or response |
| [#215 — durable-store schema](https://github.com/bartytime4life/MEGALODON/issues/215) | Closed delivery: explicit create-only production schema initializer and read-only exact-layout validator | Existing-store migration, retention, dashboard projection, sensor operation, IPS, or response |
| [#221 — durable-consumer capacity and transaction](https://github.com/bartytime4life/MEGALODON/issues/221) | Fixed 512 MiB/no-freelist-credit capacity policy and one atomic publication transaction with replay checks and exact commit readback | CLI/background entry point, dashboard projection, installed-producer and operational acceptance |
| [#231 — commit-unknown reconciliation](https://github.com/bartytime4life/MEGALODON/issues/231) | Closed delivery: explicit read-only API with exact committed/absence proof, fail-closed indeterminate results, and descriptor-pinned OFD snapshot locking | CLI/background entry point, dashboard projection, installed-producer and operational acceptance |
| [#25 — installed TShark compatibility](https://github.com/bartytime4life/MEGALODON/issues/25) | Closed `completed`: one prepared-host UID-1000 header-only probe passed at [`main@7ad539c`](https://github.com/bartytime4life/MEGALODON/commit/7ad539ccd33687725d18ee8a8cedcc84073c3609) with `/usr/bin/tshark` from Wireshark 4.2.2 package `4.2.2-1.1build3` | Arbitrary-capture containment, live capture, installation authority, or compatibility of another release/revision |
| [#26 — detector acceptance](https://github.com/bartytime4life/MEGALODON/issues/26) | Closed `completed`: deterministic bounded synthetic evaluation and evidence-quality reporting are on `main` | Representative accuracy, calibrated thresholds, or operational interpretation |
| [#27 — Windows core acceptance](https://github.com/bartytime4life/MEGALODON/issues/27) | Closed `completed`: the Linux-preserving Windows capability and acceptance handoff is recorded | Native Windows, NTFS ACL, browser, and exact-platform execution receipts |
| [#28 — retention and storage failure policy](https://github.com/bartytime4life/MEGALODON/issues/28) | Closed `completed`: data-class/failure matrices and bounded preview-bound retention transactions are on `main` | Selected operator retention values, automatic cleanup, secure erasure, or native failure recovery |
| [#256 — SQLite recovery contract](https://github.com/bartytime4life/MEGALODON/issues/256) | Contract, standalone engine, explicit operator workflow, and focused Linux lock/SIGINT/path-race/file-limit tests are present; backup/restore remain online-backup-only, new-destination, fixed-bound, and receipted | Native power-loss/physical-disk-full/high-write-WAL/Windows evidence, operator acceptance, independent review, configuration activation, release, or deployment |
| [#65 — firewall containment](https://github.com/bartytime4life/MEGALODON/issues/65) | Closed `completed`: retained apply routes fail closed before host inspection or subprocess creation; plan-only receipts remain | A live backend or crash-consistent restoration design |
| [#66 — dashboard read isolation](https://github.com/bartytime4life/MEGALODON/issues/66) | Closed `completed`: a least-data reader validates private storage and constrains SQL to the dashboard projection | Native Windows ACL evidence or remote dashboard authority |
| [#67 — atomic ingestion receipts](https://github.com/bartytime4life/MEGALODON/issues/67) | Closed `completed`: per-event evidence commits, terminal reasons, rollback behavior, and bounded orphan reconciliation are on `main` | Exactly-once intake, native power-loss recovery, alert lifecycle, or delivery |
| [#68 — whole-service resource bounds](https://github.com/bartytime4life/MEGALODON/issues/68) | Closed `completed`: detector accounting, storage high-water refusal, Scapy lifecycle bounds, and finite retention batches are on `main` | Installed-Scapy loss evidence, native long-running exhaustion results, selected retention values, or notifier behavior |
| [#196 — POSIX ingestion deadline](https://github.com/bartytime4life/MEGALODON/issues/196) | Closed delivery: optional source-lifetime alarm, fixed failure receipt, blocking-stdin proof, cleanup-order tests, and refusal to replace an active process timer | Windows/portable interruption, uninterruptible native/kernel stalls, whole-command deadlines, installed-capture loss evidence, and sustained native capacity |
| [#69 — CI dependency and artifact hygiene](https://github.com/bartytime4life/MEGALODON/issues/69) | Closed `completed`: repository hygiene, hashed constrained CI inputs, isolated-build constraints, and exact-tree checks are on `main` | Automatic update trust, release provenance, or independent approval |
| [#154 — Qwen Airlock preflight](https://github.com/bartytime4life/MEGALODON/issues/154) and [#165 — literal-loopback provider boundary](https://github.com/bartytime4life/MEGALODON/issues/165) | Closed `completed`: pinned metadata-only admission and the bounded internal `127.0.0.1:11434` provider adapter are on `main` | An operator-verified model artifact/Ollama lifecycle, CLI or dashboard exposure, persistence, background execution, or action authority |

Issue and branch records are coordination and evidence surfaces, not release or
deployment approval. A closed ticket must not be read as broader authority than
its recorded acceptance and non-effects.

The [unified roadmap reconciliation](docs/unified-roadmap-currentness.md)
separates supplied architecture proposals from this pinned implementation,
including capacity versus retention, provider containment, and native-platform
acceptance.

## Validation

Repository-native checks for the existing **Linux reference lane** are below.
Install the `test` extra in that environment first. Windows requires its separate
core/ACL/UI/unsupported-operation acceptance work; do not treat this full suite
as a portable Windows recipe or suppress Linux-specific failures to claim parity.

```bash
python -m compileall -q megalodon tests
python -m pytest
python -m megalodon capabilities --platform linux
python -m megalodon capabilities --platform windows
python -m megalodon hub-plan --platform linux
python -m megalodon run --source sample --max-events 13
python -m megalodon run --source sample --demo-threat --max-events 114
python -m megalodon firewall-plan 8.8.8.8 --reason "CLI smoke"
megalodon-evaluate reference verify
megalodon-evaluate reference port tcp 443
megalodon-evaluate reference protocol 6
megalodon-evaluate corpus
```

The reference and corpus commands validate their complete respective bundles
before performing bounded lookups or an in-memory detector run. The separate
[Alert Workload Lab](docs/alert-workload-lab.md) consumes only explicit numerical
assumptions and a declared unit, returning hypothetical counts and exact ratios.
These evaluation commands do not fetch updates, use SQLite,
persist output, invoke a response action, or start a subprocess. The smoke
commands use synthetic data and a non-mutating firewall plan. They do
not prove live-capture compatibility, installed-TShark behavior, firewall safety
on a specific host, corpus representativeness, calibrated detection accuracy,
independent review, or production readiness. Printing a Windows/other catalog
on Linux is not execution on those platforms. Record the exact revision,
OS/architecture, Python and dependency versions, selected extras, passed
checks, and skips for every configuration claim.

## Project layout

```text
.github/workflows/           hosted CI
config/                      conservative typed defaults and fixed-rule reference
contracts/automation/v1/     inert automation schema, fixtures, and contract notes
contracts/alert-lifecycle/v1/ inert alert lifecycle schema, fixtures, and contract notes
contracts/external-exchange/v1/ offline threat-context, local SIEM projection, and inert SOAR handoff contract
contracts/sqlite-recovery/v1/ SQLite backup/restore policy, fixtures, and terminal receipts
contracts/suricata-eve/v1/   alert, bounded-reader, and durable-consumer contracts
docs/                        platform baseline, integration hub, automation design, offline analyst guide
examples/                    bounded JSONL replay fixture
megalodon/                   validation, capability/hub catalogs, capture, detection, storage, policy, CLI, UI
megalodon/offline/           isolated TShark/Zeek adapters, Suricata reader/consumer, and private reports
megalodon/reference/         pinned offline IANA context and synthetic evaluation corpus
megalodon/threat_context.py  bounded completed-file STIX context reader; no feed or action path
site/                        static Defense Console source mirror and Sites identity
tests/                       safety, behavior, offline, and schema contract tests
SECURITY_REVIEW.md           architecture threat assessment and required controls
SPECIFICATION.md             implemented MVP contract and acceptance boundary
```

Runtime-only storage is deliberately not part of that tracked tree: it is
created by an explicit command, excluded by `.gitignore`, and never assumed
to exist by a fresh clone.

```text
data/                        audit database + WAL/SHM sidecars (app.db_path); created by the first writer run
captures/, logs/             operator-supplied adapter inputs (TShark/Zeek/Suricata); never created automatically
offline-runs/                parent for offline-analysis --output report sets, one mode-0700 leaf per run
reports/                     optional operator export destination; MEGALODON does not write here
(operator-chosen path)       Suricata consumer store selected with --suricata-db; no repository default
```

See [`docs/storage-layout.md`](docs/storage-layout.md) for the full map of
which command writes each path, which reader opens it read-only, and the
configured size bounds.

## Current limits

This remains a defensive MVP. Fixed detections are heuristics, and current test
results are not a real-world detection-accuracy or drive-lifetime guarantee.
The supported application is the local Linux HUD. Managed retention, compact
history, background tool collection, local report scheduling and verified
installer rollback are implemented. Their live coverage and limitations appear
in each view. Remote administration, arbitrary model actions, remote counterattack,
distributed sensor management and automatic threat-feed delivery are unsupported.
Native Windows/macOS, screen-reader, rendered browser and printed-report
acceptance remain separate from Linux unit and package checks.

The bundled IANA snapshot is not runtime service discovery or a vulnerability
feed, and it has no automatic update path. The synthetic corpus tests deterministic
boundary behavior; it is not representative traffic, a benchmark against named
products, an accuracy claim, or evidence that an alert is malicious.

Before operational deployment, use representative authorized replay data to
measure false positives; validate live capture and TShark separately; define
retention and data-sharing policies; use only the reviewed local defense workflow and verify its release outcome; and
obtain independent security/operations review.

## License

MEGALODON is licensed under the [Apache License, Version 2.0](LICENSE)
(SPDX `Apache-2.0`). Distribution metadata also identifies the separate
MPL-2.0 suffix data and CC0 reference/test data, with their license texts and
notices; see [domain-boundary data](docs/public-suffix-boundaries.md).
The owner decision, alternatives, implementation scope,
and review triggers are recorded in
[`docs/license-decision-2026-09-20.md`](docs/license-decision-2026-09-20.md).

The optional `capture` extra declares `scapy>=2.5,<3`. Scapy is loaded only
when the operator selects the Scapy capture path, and it is not bundled into
MEGALODON's wheel. Scapy remains under its own license; the MEGALODON license
does not relicense it. Redistributors must review the exact Scapy version and
their distribution arrangement. The bundled IANA registry snapshot retains
its separate `CC0-1.0` source and license record in
[`docs/reference-data.md`](docs/reference-data.md).

This repository record is not legal advice and does not publish a package or
release.

</details>
