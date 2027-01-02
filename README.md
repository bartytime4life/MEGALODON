<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/fieldbook/mobile.jpg">
  <img src="assets/docs/fieldbook/cover.jpg" alt="MEGALODON · Local network defense" width="1200">
</picture>

# MEGALODON

**Malware Elimination Gateway And Layered Operations Defense Online Network**

**An alert appeared. What happened next?** Follow a finding from a network observation to the local audit trail. See which sensors were reporting, what triggered the alert and whether a response succeeded.

**[Read a finding](#read-an-alert)** · **[Trace the evidence](docs/engineering-atlas.md#from-observation-to-outcome)** · **[Explore the project history](docs/wiki/project-history.md#after-the-last-chart-point)**

For a slow Windows desktop, begin with a [synthetic workstation visit](windows/InstalledDesktopCheck.md#multi-component-workstation-visit). Native sampling requires explicit consent.

The core runs without an account, a cloud service or an AI model. You decide what gets blocked, shared or sent.

**[Try the offline exercises](docs/wiki/field-exercises.md)** · **[Install](#get-megalodon)** · **[Tour the screens](docs/wiki/visual-tour.md)** · **[Get help](docs/help-center.md)** · **[Wiki](https://github.com/bartytime4life/MEGALODON/wiki)**

| If you want to… | Start here |
| --- | --- |
| Understand an alert at home | [Walk through the five screens](docs/wiki/visual-tour.md#read-one-session-five-ways) |
| See how somebody on your network could become root | [Look at the map](docs/ways-in.md) |
| Investigate high CPU or memory | [Try synthetic diagnostics or measure one process over time](docs/workstation-validation.md#measure-one-process-over-time) |
| Compare reports for a team | [Evaluate coverage and cost](docs/performance-lab.md) |
| Practice without installing anything | [Solve six cases](docs/wiki/decision-lab.md) |
| Inspect the implementation | [Engineering atlas](docs/engineering-atlas.md) · [Feature evidence](docs/feature-evidence.tsv) · [Fixture size](docs/stage0-package-parity.md#fixture-size-preview) |

**Which build are you looking at?** The [setup commands](#get-megalodon) install the source from January 2. A copy installed earlier can lack what these guides show. [Read what changed](CHANGELOG.md) · [See the evidence for the newest changes](docs/current-state.md#january-2-source). Check the running copy before following a newer guide.

| 32 | 30 | 40 | 0 |
| :---: | :---: | :---: | :---: |
| network patterns explained in plain words | computer checks in one report | jobs you can schedule | Python packages needed by the core |

> [!NOTE]
> **Where it stands today.** Linux is the reference desktop. Windows and Mac are open for evaluation. This is source to evaluate, not a finished release: release is on **HOLD**, general AI analysis is **UNBOUND** (switched off), and Stage 0 stays offline. [See what has been shown to work](docs/client-brief.md#what-has-been-shown-to-work).

## Read an alert

**Practice case · 12 alerts, zero recorded blocks.** Start with one alert and follow its time window. A count alone cannot tell you whether anyone tried to block a connection.

| Look at | Ask | If evidence is missing |
| --- | --- | --- |
| Sensor | Was it reporting during that interval? | Mark coverage unknown. |
| Finding | Which observation matched the rule? | Keep the alert open for review. |
| Response | Does a matching record show an attempt and its outcome? | Leave the outcome unknown. |

[Work through a case](docs/wiki/decision-lab.md) · [Read the audit trail](docs/engineering-atlas.md#read-the-audit-trail)

## See it

**Reading an alert?** [Follow repeated SSH alerts](docs/ssh-incident-review.md) · [Check which sensors were running](docs/attack-stages.md) · [Distinguish decisions from actions](docs/incident-timeline.md)

**One synthetic session, three different counts.** The map shows six connections. INTEL summarizes 180 flows. Reports counts 1,594 packet records. [See what each number measures](docs/wiki/visual-tour.md#read-one-session-five-ways).

<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/fieldbook/workspace-hud-mobile.jpg">
  <img src="assets/docs/fieldbook/workspace-hud-desktop.jpg" alt="The Linux HUD with synthetic records. A globe shows six connections beside a local briefing that warns the network view may be incomplete." width="1200">
</picture>

| Findings | Reports | INTEL |
| :--- | :--- | :--- |
| [<img src="assets/docs/fieldbook/workspace-findings.jpg" alt="Findings with a synthetic port scan selected and its investigation timeline." width="380">](docs/findings-review.md) | [<img src="assets/docs/fieldbook/workspace-reports.jpg" alt="Network activity with 1,594 synthetic packet records and three findings." width="380">](docs/efficient-recording-reports.md) | [<img src="assets/docs/fieldbook/workspace-intel.jpg" alt="INTEL shows 180 recorded flows and three eligible hours in the selected window." width="380">](docs/cve-records.md) |
| What was seen, when, and what is missing. | A day of records you can hand to someone. | Look up a flaw, address or port on this PC. |

<details>
<summary><strong>See the Windows window</strong></summary>

![The Windows HUD in Demo mode. A sample PC sits at the center of lines to made-up addresses, beside a briefing that says this is sample data.](assets/docs/client/windows-hud.jpg)

[Windows field guide](docs/windows-field-guide.md) · [Findings and Help screens](docs/windows-field-guide.md#what-the-window-looks-like)

</details>

Every screen shows sample data. The Linux screens were captured on December 27 from [`69ce93a8`](https://github.com/bartytime4life/MEGALODON/commit/69ce93a878e112974e4909e5ad736518ce90bc6d) and the Windows screen on December 23 from [`59b5952`](https://github.com/bartytime4life/MEGALODON/commit/59b5952), drawn in a Linux browser. [How the pictures were made](assets/docs/README.md)

[Explore all eight tabs](docs/wiki/screen-index.md) · [Read the case library](docs/wiki/case-library.md) · [Practice with records](docs/wiki/advanced-practice.md) · [Browse research sources](docs/research-library.md)

## Compare the platforms

| Platform | What to evaluate | Evidence to check |
| --- | --- | --- |
| Linux | [Reference desktop](docs/gui-quick-start.md) | Confirm the selected data store, time window and sensor status. |
| Windows | [Desktop and boot monitor](docs/windows-field-guide.md) | Identify the active shortcut. Check the boot monitor separately before comparing counts. |
| macOS | [Readiness and setup](docs/macos-install-readiness.md) | A launcher check cannot confirm that every optional tool works. |

## How it works

<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/client/how-it-works-narrow.svg">
  <img src="assets/docs/client/how-it-works.svg" alt="Five steps on this computer: watch, trim, check, keep and show. You decide what happens next. Reference data comes in when you ask. Alerts go out only if you set them up." width="1200">
</picture>

[Follow one finding from start to finish](docs/how-it-works.md)

## What it looks for

<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/client/network-rules-narrow.svg">
  <img src="assets/docs/client/network-rules.svg" alt="Thirty-two network patterns in five groups: looking around, getting in, pretending, calling out and taking data." width="1200">
</picture>

It also checks the computer itself: startup entries, open services, sign-ins, exposed secrets, waiting security fixes, malware, certificates and more. [All 32 checks](docs/how-it-works.md#checks-on-this-computer)

<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/features/what-changed-narrow.svg">
  <img src="assets/docs/features/what-changed.svg" alt="Twelve days of changes, December 22 to January 2. 131 merged changes, told as 73 things added, 27 changed, 36 fixed, 2 for security and 26 for docs and tests." width="1200">
</picture>

*Counted from the [changelog](CHANGELOG.md), through [`1893b45e`](https://github.com/bartytime4life/MEGALODON/commit/1893b45e8fd0aaeadbbe2653376cd6bbd74c514f).*

**Added since December 22.** The setup commands include all of these. If you installed before January 2, [update](docs/updating.md) first. All were tested with made-up data only.

| You can now… | Guide |
| --- | --- |
| Check the computer once and get one page that is safe to send | [Checkup](docs/checkup.md) |
| See who can become root, and which SSH keys can sign in | [Root access](docs/root-access.md) · [Keys](docs/login-keys.md) |
| Copy named files back from a verified backup into a new folder | [File restore](docs/file-restore.md) |
| See which open service to close first | [Exposure rank](docs/exposure-rank.md) |
| Notice new or changed browser and editor extensions | [Extensions check](docs/extensions-check.md) |
| Check one saved email for signs of forgery | [Mail check](docs/mail-check.md) |
| Learn when somebody follows a trap on your web site | [Trap trail](docs/trap-trail.md) |
| Write findings to a file your security log tool can read | [SIEM export](docs/siem-export.md) |

## Works with your tools

<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/client/app-suite-narrow.svg">
  <img src="assets/docs/client/app-suite.svg" alt="Companion apps grouped by job: read the network, check this PC, act with approval, explain on hold, look things up and pass it on." width="1200">
</picture>

[What each app adds, its license, how to install it and how to remove it](docs/app-suite.md)

## Get MEGALODON

| Your computer | What you get | Start |
| --- | --- | --- |
| **Ubuntu or another Linux desktop** | The full workspace | [Install below](#linux-bash) · [First five minutes](docs/gui-quick-start.md) |
| **Windows 11 x64** | A desktop window with a safe Demo and optional protection | [Set up the window](docs/windows-field-guide.md#desktop-only-setup) · [Add protection](windows/WINDOWS-MONITOR.md) |
| **Mac, Intel or Apple silicon** | The core with sample data | [Build the Finder app](docs/source-evaluation-setup.md#set-up-the-local-mac-app) · [Terminal](#macos-terminal) |

Already have it? [Update MEGALODON](docs/updating.md) or [Uninstall MEGALODON](UNINSTALL.md).

### Install directly from GitHub

[Linux desktop](#linux-bash) · [Mac evaluation](#macos-terminal) · [Windows evaluation](#windows-powershell)

Open a terminal **in any folder** and copy one complete block. No ZIP or
Downloads path is needed. First check [prerequisites](INSTALL.md#before-you-start)
and independently review [the selected source revision](https://github.com/bartytime4life/MEGALODON/commit/1893b45e8fd0aaeadbbe2653376cd6bbd74c514f).
These commands require Git and Python. Run as an ordinary user with a private,
local home directory. Each run creates a new `MEGALODON.*` source folder,
prints its location and checks the commit before starting setup. Keep the
folder. The pin stays fixed when `main` moves and is not a signed release.

**Which version is this?** The blocks install `1893b45e`, version **0.2.0**, from January 2. It is a source version, not a release. [What was checked](docs/release-notes-v0.2.0.md#evidence-behind-the-january-2-setup-pin). To move to the newest source later, [update](docs/updating.md).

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
  rev=1893b45e8fd0aaeadbbe2653376cd6bbd74c514f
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

Open **MEGALODON** from the application menu. This version also adds a
`megalodon` command for the guides. If your terminal cannot find it, [sign out and
back in, or add an alias](INSTALL.md#run-megalodon-commands-in-a-terminal).

#### macOS Terminal

Use native CPython 3.11 through 3.15 on Apple Silicon or Intel. This starts
[guided core evaluation](docs/source-evaluation-setup.md) in Bash from zsh or Bash.

```bash
(
  set -eu
  umask 077
  rev=1893b45e8fd0aaeadbbe2653376cd6bbd74c514f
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

**If Windows rejects a script**, stop and keep the file blocked. Record the exact message and check the [Windows guide](docs/windows-field-guide.md) with the workstation owner. Leave signing policy in place.

**Want the desktop window?** Use the [Windows setup file](docs/windows-field-guide.md#desktop-only-setup) instead: press **2** for the app alone, or **1** to add [protection](windows/WINDOWS-MONITOR.md#one-installation-command). A clean Windows 11 installation has no recorded result yet.

The block below starts a smaller test of the core with sample data. Use Windows 11 x64 with Git for Windows and `py -3.13`. Check the [folder permissions](docs/platform-baseline.md#5-w1-windows-installation-and-evaluation) first. If MEGALODON is already in your Start menu, [look at that copy first](docs/windows-field-guide.md#check-both-shortcuts).

```powershell
& {
  $ErrorActionPreference = 'Stop'
  $rev = '1893b45e8fd0aaeadbbe2653376cd6bbd74c514f'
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

<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/client/install-footprint-narrow.svg">
  <img src="assets/docs/client/install-footprint.svg" alt="What install adds, what update swaps, what uninstall removes and what uninstall keeps on a Linux desktop." width="1200">
</picture>

**Install or reinstall** with [the block above](#linux-bash) or from [a copy you already downloaded](INSTALL.md#linux-reference-desktop).

**Update.** In the HUD, choose **Setup → Overview → Update center → Update MEGALODON**. Or right-click **MEGALODON → Update** in the application menu, or run:

```bash
"$HOME/.local/bin/megalodon-manage" maintenance update
```

**Uninstall.** Close the HUD and back up anything you want to keep. Right-click **MEGALODON → Uninstall**, or run:

```bash
"$HOME/.local/bin/megalodon-manage" maintenance uninstall
```

Type `UNINSTALL MEGALODON` to confirm, or press Enter to cancel. Your settings and saved evidence stay. [What is removed, what stays and how to remove the rest](UNINSTALL.md)

**`maintenance` not recognized?** Your copy is older. Use the [one-time reviewed-source bootstrap](docs/updating.md#older-manager-one-time-reviewed-source-bootstrap). **Not sure which copy you have?** [Identify it first](docs/updating.md#first-identify-your-linux-installation-no-changes).

## Run it every day

<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/client/day-of-checks-narrow.svg">
  <img src="assets/docs/client/day-of-checks.svg" alt="A 24-hour clock of 42 jobs: 9 live watches, 7 every one to five minutes, 6 every fifteen minutes, 14 every hour and 6 once a day." width="1200">
</picture>

Nothing is scheduled until you ask. `megalodon schedule plan` shows what would run and what each job still needs. [Set up the schedule](docs/scheduling.md)

## You stay in charge

<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/guardian-request-mobile.png">
  <img src="assets/docs/guardian-request.png" alt="Four steps. An assistant asks for one listed action on a numbered target. MEGALODON checks it. You approve or deny it. Enforcement checks again, acts and keeps a way to undo." width="1200">
</picture>

An assistant may ask for one listed action. Only your approval of that exact request allows it. The feature is off until you turn it on, and no AI agent is included. Try it safely with `megalodon guardian rehearse`. [Guardian requests](docs/guardian.md)

## Proof, and its limits

| Shown to work | Still open |
| --- | --- |
| Install, uninstall and reinstall on Linux, with saved data kept. [January 2 run](docs/client-brief.md#install-and-removal-run) | A clean Windows 11 installation has no recorded result |
| All 32 network rules fire on their own synthetic example. [Detector receipts](docs/detector-acceptance.md) | Accuracy on real networks has not been measured |
| 16 of 36 tracked security outcomes are implemented. [Coverage ledger](docs/cybersecurity-coverage.md) | 16 are partial or held and 4 are proposed |

A finding is a reason to look, not proof of an attack. No findings does not mean the computer is clean. [Where the rules miss](docs/how-it-works.md#where-the-rules-miss)

## Find your way

| I want to… | Open |
| --- | --- |
| Fix a problem or look up a word | [Help center](docs/help-center.md) |
| Understand an alert | [Read a finding](docs/findings-review.md) |
| Type commands | [All commands](docs/command-reference.md) |
| Learn step by step | [15 lessons](docs/wiki/learning-path.md) |
| Read settings, storage and the Ubuntu tool setup in full | [Reference manual](docs/reference-manual.md) |
| Build Zeek for Ubuntu | [3. Build Zeek as a private, non-service producer](docs/reference-manual.md#3-build-zeek-as-a-private-non-service-producer) |
| Harden or test a lab | [Red and blue guide](docs/red-blue-security-guide.md) |
| Back up or recover the database | [Recovery guide](docs/sqlite-recovery-contract.md) and its [`contracts/sqlite-recovery/v1`](contracts/sqlite-recovery/v1) files |
| See what changed | [Changelog](CHANGELOG.md) |
| Check a claim | [Current evidence](docs/current-state.md) · [Security review](SECURITY_REVIEW.md) · [Specification](SPECIFICATION.md) |
| Report a security problem | [Security policy](SECURITY.md) |
| Contribute | [Contributing](CONTRIBUTING.md) · [Every document](docs/documentation-map.md) |

## From the first commit to the incident timeline

The first README and the first Python source arrived on September 6, 2026. By December 27 a reviewer could trace an incident through findings, decisions and recorded actions, then check where monitoring had gaps.

<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/2026-12-27/history-narrow.svg">
  <img src="assets/docs/2026-12-27/history.svg" alt="Commits on main through December 27, 2026. September 393, October 234, November 254 and December 497. Total 1,378." width="1160">
</picture>

[Walk through the milestones](docs/wiki/project-history.md) · [Browse every main commit](docs/history/2026-12-27/main.tsv) · [Check the inventory](docs/history/2026-12-27/README.md)

<details>
<summary><strong>Weekly chart through December 29</strong></summary>

<picture>
  <source media="(max-width: 600px)" srcset="assets/docs/project-evolution-mobile.png">
  <img src="assets/docs/project-evolution.png" alt="Commits per week on main from 6 September to 29 December 2026, 1,402 in total, with sixteen dated markers for when the corresponding guides first reached main." width="1200">
</picture>

[Read the timeline](docs/reference-manual.md#how-megalodon-got-here)

</details>

## License

MEGALODON is licensed under the [Apache License, Version 2.0](LICENSE). Bundled reference data and every companion app keep their own licenses. [License details](docs/reference-manual.md#license) · [License decision](docs/license-decision-2026-09-20.md)
