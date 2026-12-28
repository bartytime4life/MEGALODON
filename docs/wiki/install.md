# Install MEGALODON

**Repeated Windows setup.** App-only setup offers to stop when the Start receipt matches the clean source revision. For an extracted ZIP, if you choose GitHub and have a recorded build, setup checks the main revision before cloning. Choose N on a matching build to avoid the download and rebuild. A changed or unverifiable checkout stops setup. Choose Y only for an intentional rebuild. Protection setup follows its own path. Check the Demo shortcut or both Live shortcuts and the running build using the [workstation visit](https://github.com/bartytime4life/MEGALODON/blob/main/windows/InstalledDesktopCheck.md#multi-component-workstation-visit).

**Check the extracted tools.** Run the [quick synthetic check](https://github.com/bartytime4life/MEGALODON/blob/main/docs/workstation-validation.md#measure-one-process-over-time) from a complete reviewed checkout. It tests local reporting. Check the actual installed build separately before sampling.

[Project home](https://github.com/bartytime4life/MEGALODON/blob/main/README.md) · [Update](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md) · [Uninstall](uninstall.md) · [App suite](app-suite.md) · [Help center](help-center.md)

**The quick way:** copy one block from the [front page](https://github.com/bartytime4life/MEGALODON/blob/main/README.md#get-megalodon). This page explains what it does, covers other routes and helps when something stops.

For offline reporting keep the [diagnostic files](https://github.com/bartytime4life/MEGALODON/blob/main/docs/workstation-validation.md#measure-one-process-over-time) together. A missing helper calls for a fresh complete extraction in a separate folder. Keep prior copies and reports. On Windows verify [the selected installation](https://github.com/bartytime4life/MEGALODON/blob/main/windows/InstalledDesktopCheck.md) before comparing application and rule update outcomes.

## Choose one route

| Starting point | Open | Success looks like |
| --- | --- | --- |
| Already installed | [Identify the selected copy](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md) | You know which shortcut, source or manager you are updating. |
| New Linux desktop | [Linux installer](#linux-reference-desktop) | Open the HUD and check Setup → Overview. |
| New Windows 11, source sample | [Core evaluation](#windows-core-evaluation) | You can open the sample after prerequisite checks. |
| New Windows 11, native window | [Desktop Demo](https://github.com/bartytime4life/MEGALODON/blob/main/docs/windows-field-guide.md#desktop-only-setup) | The per-user Start shortcut opens Demo twice. [Optional protection](https://github.com/bartytime4life/MEGALODON/blob/main/windows/WINDOWS-MONITOR.md) adds privileged components. |
| New Mac, source sample | [Mac evaluation](#macos-core-evaluation) | The prepared checkout opens the intended sample. |

**Shell check** · Use the shell named above each command. PowerShell cannot run a Mac launcher by prefixing it with `sh`. On Linux, a manager subcommand such as `install` needs the manager executable. [Resolve common errors](https://github.com/bartytime4life/MEGALODON/blob/main/docs/operator-guide.md#when-something-looks-wrong).

> [!TIP]
> **First install or update?** On Ubuntu, [check prerequisites](https://github.com/bartytime4life/MEGALODON/blob/main/docs/megalodon-tester.md#before-installation) before installing. On macOS or Windows, begin with [core evaluation](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md). If a shortcut already opens a dashboard, identify that copy before installing another one.
>
> The README commands install **0.2.0** from December 22. An older copy may lack buttons these guides mention. [Compare revisions](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#which-build-am-i-reading) before troubleshooting a missing one.

Already using the Linux desktop? [Identify the installed copy](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md) before starting another installation. Run the [workstation checks](https://github.com/bartytime4life/MEGALODON/blob/main/docs/workstation-validation.md) against that copy to distinguish installation failures from source test results.

**Already installed?** Before repeating setup, [locate the first failing check](https://github.com/bartytime4life/MEGALODON/blob/main/docs/workstation-validation.md#locate-the-first-failing-check). For a missing Mac shortcut, [check which copy you opened](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md#which-mac-icon-should-i-open). For Windows, [save a manual review](https://github.com/bartytime4life/MEGALODON/blob/main/docs/windows-core-acceptance.md) separately from native test results.

**Choose your platform** · [Linux desktop](#linux-reference-desktop) · [Windows core](#windows-core-evaluation) · [Mac core](#macos-core-evaluation)

For Linux, start with the desktop. Once it opens, [choose optional software by task](https://github.com/bartytime4life/MEGALODON/blob/main/docs/software-downloads.md#choose-a-setup-route). For Mac and Windows, use the [guided evaluation launchers](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md) in a fresh, private source folder.

[Repository](https://github.com/bartytime4life/MEGALODON/blob/main/README.md) · [Updates](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md) · [Uninstall](uninstall.md) · [Releases](https://github.com/bartytime4life/MEGALODON/releases)

Start with **one reviewed copy** in an ordinary user-owned local directory.
The native desktop reference is Linux. Windows and macOS instructions below are
for synthetic core evaluation only; installation does not confer platform
acceptance. Neither a source archive nor a CI artifact is an approved release.

Already installed on Ubuntu? Choose **Setup → Overview → Update center → Update MEGALODON**. In the terminal, type **1** to check GitHub, then **Y** after reviewing the offered revision. If your build predates this button, use the [Linux terminal command](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md#linux-application-only). [Update and removal flow](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md#linux-desktop-maintenance-at-a-glance).

**Check the source revision.** The [GitHub commands](https://github.com/bartytime4life/MEGALODON/blob/main/README.md#install-directly-from-github) select `0a23b800` from December 22, 78 changes after the earlier pin `93441c30`. The [change logs](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-12-22-part-2.md) list what is new and the [release notes](https://github.com/bartytime4life/MEGALODON/blob/main/docs/release-notes-v0.2.0.md#evidence-behind-the-december-22-setup-pin) show which checks passed. The core evaluation can run without optional tools. Check the selected revision before troubleshooting an absent button.

**Check what you are installing.** The [inventory guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/open-source-review.md) distinguishes built-in map and reference files from optional packages, external programs and model weights. A publisher link or a package listed in a guide cannot confirm what is on this computer.

## Before you start

- Use the official repository, choose an independently reviewed commit/tag,
  and compare the checkout identity with that selection. A moving branch or
  checksum from the same untrusted download is not independent authentication.
- Keep the checkout and its environment together; avoid shared or cloud-synced
  storage and do not overwrite an existing checkout.
- Have Python 3.11+ with pip, venv and SQLite. The documented evaluation lanes
  use CPython 3.13 on Windows and 3.15, 3.14, 3.13, 3.12 or 3.11 on macOS.
- No account, subscription, capture driver, AI model, or companion tool is
  required for the core evaluation. Do not elevate, disable OS protections,
  or bypass publisher warnings.

**Starting from your home folder?** Fetch the source and start setup directly from GitHub with [Linux Bash](https://github.com/bartytime4life/MEGALODON/blob/main/README.md#linux-bash), [macOS Terminal](https://github.com/bartytime4life/MEGALODON/blob/main/README.md#macos-terminal) or [Windows PowerShell](https://github.com/bartytime4life/MEGALODON/blob/main/README.md#windows-powershell). No ZIP extraction required.

Choose **Code → Download ZIP** on the reviewed GitHub commit, extract into a
new local folder, or use Git to create a new checkout and verify its commit.
A ZIP needs independent review of its identity/contents before execution.
The [Releases page](https://github.com/bartytime4life/MEGALODON/releases) is the
only planned public binary distribution location; no native asset is promised.

## Linux reference desktop

Before a first install, run this optional check from the reviewed checkout with
the Python and account you intend to use. It checks Python prerequisites and
[directory permissions](https://github.com/bartytime4life/MEGALODON/blob/main/docs/megalodon-tester.md#directory-permissions) without creating
folders, changing permissions or installing packages.

```bash
python3 -IB tools/megalodon_tester.py --preflight
```

If `ensurepip` or `venv` is unavailable, Debian and Ubuntu provide `python3-venv`
for the system Python. For a different packaged interpreter, match its version
(for example, `python3.14-venv`). Repeat the check with the same interpreter.
To use a specific Python, run the check with its absolute path and set
`MEGALODON_PYTHON` to that path for the install.

The installer repeats its own ownership and permission checks. If preflight
reports group or other write access on `~/.local/bin` (for example, mode `0775`),
inspect it with `ls -ld "$HOME/.local/bin"`.
Only for a personal, user-owned directory with no intended shared writes,
remove group and other write access on that directory alone. Do not change
permissions recursively. Retry the installation from the same checkout.

For a first install, run the **whole line** from the directory containing
`pyproject.toml` as your ordinary desktop user. Typing `install` alone runs a
Linux file utility. For an existing desktop, [check the installed manager](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md#first-identify-your-linux-installation-no-changes) first.

```bash
./scripts/install-local.sh install
```

A first Linux installation prepares an empty private audit database at
`$XDG_DATA_HOME/megalodon/data/megalodon.db` (the default data home is
`~/.local/share`). The installer validates the schema before publishing the
file and never inserts sample events. Reinstallation preserves existing
evidence. An incompatible default file or orphaned SQLite sidecar stops
first-time setup for review. Custom database paths stay under user control.

Upgrades and repairs leave missing databases alone so lost history cannot
silently appear as a healthy empty store. In **Setup → Storage**, check
**Configured audit database**. A missing file on an older installation may
mean it has never recorded data. Check backups and the configured location
before starting a new history.

Open **MEGALODON** from the application menu, or double-click
**Start-MEGALODON.sh** and choose Run in Terminal. The latter installs if
needed and opens the workspace. Installation may retrieve Python build
requirements and the optional location reader. It does not grant capture
permissions, install companion tools, enable login startup or run the HUD.
To inspect the installed manager from any directory without opening the workspace:

```bash
"$HOME/.local/bin/megalodon-manage" status
"$HOME/.local/bin/megalodon-manage" --help
```

A ready status identifies this user's managed desktop app. If typing `megalodon` in a shell returns “not found”, see [Run megalodon commands in a terminal](#run-megalodon-commands-in-a-terminal). Recent managers also show the selected release ID. After installation, right-click **MEGALODON** in the application menu for **Update** or **Uninstall** on revisions that include these actions. Each opens its own confirmation prompt. If `maintenance` is not listed in the installed manager's help, use the [one-time reviewed-source bootstrap](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md#older-manager-one-time-reviewed-source-bootstrap). [Update guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md#linux-application-only) · [Removal guide](uninstall.md#linux-desktop--standard-removal).

### What setup adds

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/4e2912834eb0ff739e469d684182bd05e8530317/assets/docs/client/install-footprint-narrow.svg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/4e2912834eb0ff739e469d684182bd05e8530317/assets/docs/client/install-footprint.svg" alt="What install adds, what update swaps, what uninstall removes and what uninstall keeps on a Linux desktop." width="1200">
</picture>

| Added | Where | Who can read it |
| --- | --- | --- |
| The app, in its own Python environment (about 41 MB) | `~/.local/share/megalodon/releases` | You |
| An empty private database | `~/.local/share/megalodon/data/megalodon.db` | You |
| Settings | `~/.config/megalodon/settings.toml` | You |
| A menu entry and icon | `~/.local/share/applications` and `~/.local/share/icons` | Your desktop |
| Commands `megalodon`, `megalodon-hud` and `megalodon-manage` | `~/.local/bin` | Your account |

It does not use root, turn on a service, start capture, install another app or open a port. Older pinned versions add two commands instead of three.

**Checked on December 23, 2026** from source [`59b5952`](https://github.com/bartytime4life/MEGALODON/commit/59b5952) in a Linux container: 7.3 seconds, then `status` said **ready**. Your time depends on your computer and connection. [Full result](for-evaluators.md#install-and-removal-run)

### Your first ten minutes

1. Open **MEGALODON** from the application menu.
2. Go to **Setup → Overview → This computer** and check that Python and SQLite are ready.
3. Run the self-test. It uses made-up data in temporary folders: `megalodon drill --fixtures-only`
4. Read [how a finding is made](how-it-works.md#the-path-of-one-finding).
5. Add one app if you need it. [Which ones do I need?](app-suite.md#which-ones-do-i-need)

### Run megalodon commands in a terminal

Many guides show commands such as `megalodon report`. Desktop installs from
revisions that include this section add `~/.local/bin/megalodon` beside
`megalodon-hud` and `megalodon-manage`. It runs the selected release, so it
follows updates and rollbacks. Check it in a new terminal. The version should
match your installed copy:

```bash
megalodon --version
```

**`megalodon: command not found` right after a first install?** Ubuntu adds
`~/.local/bin` to `PATH` at sign-in only if the folder already existed. Sign out
and back in, or run `~/.local/bin/megalodon --version` directly. The installer
says so when it notices.

**Installed before this command existed?** Run
`./scripts/install-local.sh install` from a newer reviewed checkout. The
application-menu **Update** also works, but the first one runs your older
manager, which installs the new release without the command; run **Update**
once more to add it. `repair` restores only what the installed copy already
manages, so it does not add the command. Until `~/.local/bin/megalodon` exists,
including on an install from an older pinned revision, use an alias for your
own account:

```bash
echo 'alias megalodon="$HOME/.local/share/megalodon/current/venv/bin/megalodon"' >> ~/.bashrc
```

If you set `XDG_DATA_HOME`, use that folder in place of `~/.local/share`. The
alias runs the same program as the managed command, so you can delete the line
once `~/.local/bin/megalodon --version` works.

**Already have your own `megalodon` in `~/.local/bin`?** The installer leaves it
unchanged, does not manage or remove it, and prints a note. Delete or rename it
and install again if you want the managed command.

**Commands that read your saved traffic need your settings file.** Without it they
look for a database in the current folder and can stop with
`DASHBOARD_STORE:NO_DIRECTORY`. Add `--config` to any command that lists it in
its `--help`:

```bash
megalodon rhythm check --config ~/.config/megalodon/settings.toml
```

#### Commands that start with sudo

Host watches, [scheduling](https://github.com/bartytime4life/MEGALODON/blob/main/docs/scheduling.md) and the
[agent connection](https://github.com/bartytime4life/MEGALODON/blob/main/docs/guardian-connection.md) run as root. Do not run your desktop
copy with `sudo`: any program running as you could change that copy and then
run as root. Make a separate copy that only root can change. It needs Git
and a system Python 3.11 or newer.

```bash
sudo git clone https://github.com/bartytime4life/MEGALODON.git /opt/megalodon
```

```bash
sudo git -C /opt/megalodon checkout -q --detach 0a23b800bffc484f646acb30cefed652ba1e1716
```

```bash
printf '%s\n' '#!/bin/sh' 'exec /usr/bin/env PYTHONPATH=/opt/megalodon /usr/bin/python3 -s -P -m megalodon "$@"' | sudo tee /usr/local/bin/megalodon >/dev/null
```

```bash
sudo chmod 755 /usr/local/bin/megalodon
```

Check it with `sudo megalodon --version`. Then `sudo megalodon schedule plan`
should show an empty `untrusted` list. Root keeps its own settings and
baselines under `/root`. The desktop updater does not touch this copy. To update
it, fetch and check out a newer reviewed commit in `/opt/megalodon`. To remove
it, first run `sudo megalodon schedule remove --yes` if you scheduled anything,
then delete `/opt/megalodon` and `/usr/local/bin/megalodon`.

See [local PC setup](https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-pc-setup.md) for prerequisites, diagnostics and
explicit optional integrations, and [installer lifecycle evidence](https://github.com/bartytime4life/MEGALODON/blob/main/docs/installer-lifecycle-evidence.md)
for the tested scope and exclusions.

## Windows core evaluation

**Looking for the desktop window?** [Compare Windows installation routes](https://github.com/bartytime4life/MEGALODON/blob/main/docs/windows-field-guide.md). Desktop-only setup uses private Python 3.14.11. The core sample below uses 3.13. Optional protection has a separate consent step.

The [Windows monitoring candidate](https://github.com/bartytime4life/MEGALODON/blob/main/windows/WINDOWS-MONITOR.md) is a separate
source evaluation workflow with a one-command installer and an explicit
protection opt-in. Follow its recorded prerequisites and acceptance limits.

For guided setup, double-click `Start-MEGALODON-Evaluation.cmd` in your reviewed checkout after completing the Windows prerequisites. It asks before creating a new private environment. [Guided setup and prerequisite check](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md).

For the manual route, use the [Windows baseline and ACL checks](https://github.com/bartytime4life/MEGALODON/blob/main/docs/platform-baseline.md#5-w1-windows-installation-and-evaluation)
first. In PowerShell, from the reviewed checkout, use a new `.venv` only:

```powershell
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath '.venv') { throw 'Existing .venv; stop.' }
py -3.13 -m venv .venv
if ($LASTEXITCODE -ne 0) { throw 'Environment creation failed.' }
& .\.venv\Scripts\python.exe -m pip install .
if ($LASTEXITCODE -ne 0) { throw 'Installation failed.' }
& .\.venv\Scripts\python.exe -m pip check
if ($LASTEXITCODE -ne 0) { throw 'Dependency check failed.' }
& .\.venv\Scripts\python.exe -m megalodon --help
if ($LASTEXITCODE -ne 0) { throw 'Core check failed.' }
```

This does not install a native Windows desktop application. Use the
[Windows acceptance contract](https://github.com/bartytime4life/MEGALODON/blob/main/docs/windows-core-acceptance.md) for the
permitted synthetic evaluation scope; no native driver, service or firewall
translation is included.

## macOS core evaluation

For repeat launches, [build the local Finder app](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md#set-up-the-local-mac-app)
by opening `Setup-MEGALODON-Mac.command` in a reviewed checkout that includes it.
This route uses Swift and includes the core setup below.

Use one native Python with SQLite and venv. You can skip the optional apps
for synthetic evaluation. [Choose Mac software by feature](https://github.com/bartytime4life/MEGALODON/blob/main/docs/macos-install-readiness.md#which-apps-do-i-need).

[Mac software, OS readiness and limitations](https://github.com/bartytime4life/MEGALODON/blob/main/docs/macos-install-readiness.md) · [Official Python downloads](https://www.python.org/downloads/macos/).

For guided setup, open `Start-MEGALODON-Evaluation.command` in your reviewed checkout. The guide covers Python 3.15, 3.14, 3.13, 3.12 or 3.11, Apple Silicon and Intel, and the read-only prerequisite check. [Guided setup](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md).

> [!NOTE]
> Python 3.15, 3.14, 3.13, 3.12 and 3.11 are qualified on macOS. Prefer 3.15 or 3.14:
> python.org still publishes macOS installers for both. python.org's last macOS installers for
> 3.13, 3.12 and 3.11 are 3.13.17, 3.12.10 and 3.11.9; later security releases of
> those are source-only, while Homebrew `python@3.13`, `python@3.12` and
> `python@3.11` track them. Python 3.11 reaches end of life in October 2027.
> On Apple Silicon use a native arm64 Python, not one running under Rosetta.
> If Finder will not open the `.command` file from a downloaded ZIP, run
> `bash ./Start-MEGALODON-Evaluation.command` in Terminal; do not bypass
> Gatekeeper. [Mac details](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md#macos-details).

Use a fresh, reviewed source folder for the [macOS acceptance contract](https://github.com/bartytime4life/MEGALODON/blob/main/docs/macos-core-acceptance.md).
In Terminal, type `cd ` followed by a space, drag that folder from Finder
into Terminal and press Return. Run this from the checkout root as your
ordinary account. The launcher selects one supported Python and prompts
before creating the environment.

```bash
(
  set -eu
  umask 077
  if [ "$PWD" = "$HOME" ] || [ ! -f ./pyproject.toml ] || [ ! -f ./tools/source_evaluation_setup.py ]; then
    echo "Stop. Open the reviewed MEGALODON source folder first." >&2
    exit 1
  fi
  if [ -e .venv ] || [ -L .venv ]; then
    echo "Stop. Use a fresh checkout or open the existing evaluation." >&2
    exit 1
  fi
  /bin/bash ./Start-MEGALODON-Evaluation.command
)
```

If an earlier paste reported `Read-only file system: '/include'`, stop.
Interactive zsh can pass an inline comment and its slashes as additional
environment paths. Do not retry with elevated privileges. Check the working
directory and preserve existing environments. For a working installation,
run `./Open-MEGALODON-Evaluation.command` from its original checkout.

macOS 15 and macOS 26, Apple Silicon and Intel, are separate qualification
targets, and so are Python 3.15, 3.14, 3.13, 3.12 and 3.11 on each. This installs
only the Python core, not a notarized app bundle, launch agent or capture tool.
Use the acceptance contract for the synthetic evaluation scope.

After the guided source setup, use `Open-MEGALODON-Evaluation.command` to open a fresh, confirmed synthetic read-only dashboard. [Mac guided setup and evaluation](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md#open-the-mac-core-evaluation-after-setup).

## Installation troubleshooting

The Linux desktop installer does not require pipx. If `pipx` is missing,
first [identify the existing installation](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md#first-identify-your-linux-installation-no-changes).
Do not install another package manager or create a second copy merely to update.

Stop on any error. Check the chosen Python version and available disk space;
do not run a failed installer as Administrator/root or modify the system
Python to make it work. A prior private environment or installation should
be reviewed before retrying. For missing desktop launchers, run
`~/.local/bin/megalodon-manage repair` from any directory. If the manager
itself is missing, run `./scripts/install-local.sh repair` from the reviewed checkout root. For updates, use the
[method matching the existing installation](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md), rather than
creating duplicate copies. Full removal instructions are [here](uninstall.md).

If you intentionally set `MEGALODON_PYTHON`, use one absolute path to a usable
Python 3.11+ interpreter with SQLite, TOML and venv support. An invalid explicit
choice is refused rather than silently installing with another interpreter.
Leave it unset to use ordinary interpreter discovery.

## Public installer acceptance

Native distribution requires exact-source builds, target-OS installation,
upgrade and removal receipts, appropriate signatures and integrity evidence,
and the existing independent [release gates](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ubuntu-release-evidence.md).
Until those are met, candidate artifacts are not public stable installers.

---

*This page is made from [`INSTALL.md`](https://github.com/bartytime4life/MEGALODON/blob/main/INSTALL.md). Change it there.*
