# Updating MEGALODON: which copy you have

## Choose by what opens

| What opens | Use this route |
| --- | --- |
| Windows window with Demo and Live | [Check the selected copy](windows-field-guide.md#check-both-shortcuts). Save work. Use **Setup → Update now** (in the classic window, **Live → Protection → Update Now**). Read the separate app and rules results. |
| Windows source evaluation or Mac sample | Keep the old folder. Use the [source setup guide](source-evaluation-setup.md) in the reviewed new checkout, then compare sample launches. |
| Ubuntu HUD | [Update the app](#linux-application-only). The menu action and the full manager command reach the same prompt. |
| Only a **Reviewed commit SHA** prompt | Enter cancels. Older managers need a reviewed full commit for the first manual transition. Never paste a release label or short ID. |

**Linux terminal tip** · Running `install` alone invokes the system file utility. If you saw `missing file operand`, return to the [complete manager command](#linux-application-only). Skip pipx unless its inventory identifies the intended copy.

**Windows Start menu users** · [Identify the desktop and its update path](windows-field-guide.md#packaged-desktop-updater). Eligible Git installations check the application and ET Open independently. Older builds and manual installations need separate desktop setup. The Linux commands farther down use a different manager.

| Target | Review before proceeding | Verify afterwards |
| --- | --- | --- |
| [Linux desktop](#linux-application-only) | Offered commit and checks. Older managers can ask for an exact SHA. | [Match the running HUD to the installed release](workstation-validation.md). |
| [Mac Finder app](#macos-core-evaluation) | **App only** leaves Homebrew alone. **Check all** can refresh Homebrew itself. | Open the new sample before changing the Dock shortcut. Keep the previous folder. |
| [Windows desktop candidate](windows-field-guide.md) | Record both Start menu targets, launch modes and source revision. | Reopen from Start. Verify the app and rule result independently. |
| [Windows evaluation](#windows-core-evaluation) | Identify the source folder and its environment. | Run the sample from the intended copy. |

**Rollback scope** · An older application folder cannot reverse package manager changes. Record companion versions separately. [Compare package numbers and source revisions](current-state.md#which-build-am-i-reading).

**Comparing a new guide with an older HUD?** The [source checks](current-state.md#december-16-status-and-evidence) cover `6ea337f4`. The quick install commands select `0a23b800` (0.2.0, December 22). They do not change a copy you already have. Record the active release before and after maintenance, then [check the installed desktop](workstation-validation.md).

**Choose the target first** · [Linux desktop](#linux-application-only) · [Windows core](#windows-core-evaluation) · [Mac core](#macos-core-evaluation) · [Companion software](software-downloads.md#choose-a-setup-route)

On a Mac, choose [Update MEGALODON in the Finder app](#macos-core-evaluation). For first setup, start with the [guided launcher](source-evaluation-setup.md) from a fresh reviewed checkout. If Terminal reported `/include`, stop and check your working directory. Leave existing environments intact. Avoid pasting lines with trailing comments into interactive zsh.

The app you open, a checkout you develop in, and a scheduled job can each run a different revision. Identify the copy you intend to change first.

## Choose the installation you are updating

| What you use | Where to start |
| --- | --- |
| Linux desktop application | [Identify the installed copy](#first-identify-your-linux-installation-no-changes), then [update the desktop](#linux-application-only) |
| Windows or macOS core evaluation | Prepare a fresh checkout and environment using the [Windows](#windows-core-evaluation) or [macOS](#macos-core-evaluation) instructions |
| Installed Ubuntu desktop | [Update MEGALODON](#linux-application-only) updates the app only. [Open Ubuntu assistant](#ubuntu-update-center) also offers package and tool maintenance. |
| Browser HUD | **Setup → Overview → Desktop updates → Software maintenance → Update MEGALODON guide** opens the guide for the OS running the HUD |
| Multiple working copies or scheduled jobs | Check the source and interpreter for each one before using the broader updater described below |

### Linux desktop maintenance at a glance

```mermaid
flowchart TD
    HUD["HUD · Setup → Overview → Desktop updates"] --> Guide["Read the platform guide"]
    App["Update MEGALODON in Setup"] --> Pin
    Menu["Linux application menu"] --> Choice{"Choose an action"}
    Choice -->|Update| Pin["Check GitHub or paste a reviewed SHA"]
    Pin --> ConfirmUpdate{"Confirm update?"}
    ConfirmUpdate -->|Yes| Update["Stage, verify and install"]
    Choice -->|Uninstall| ConfirmRemove{"Confirm removal?"}
    ConfirmRemove -->|Yes| Remove["Remove the managed desktop app"]
    ConfirmUpdate -->|No| Cancel["Cancel"]
    ConfirmRemove -->|No| Cancel
```

The terminal commands under [Linux application only](#linux-application-only) and [standard removal](../UNINSTALL.md#linux-desktop--standard-removal) open the same prompts as the desktop menu. Standard removal retains settings and saved evidence. If the manager predates those actions, start with the identification steps below.

### First identify your Linux installation (no changes)

**Using the Linux desktop app?** Run these two checks as the user who
installed it. Copy each full line, including the path to the manager.

```bash
"$HOME/.local/bin/megalodon-manage" status
"$HOME/.local/bin/megalodon-manage" --help
```

If status says `ready` for the intended installation and help lists
`maintenance`, go straight to [the update prompt](#linux-application-only).
If status says `needs_repair`, [check the affected components](local-pc-setup.md#check-repair-upgrade-or-remove-the-installation) before updating. For `not_installed`, check for other copies below.
If a ready manager lacks `maintenance`, follow the [older manager instructions](#older-manager-one-time-reviewed-source-bootstrap).

**Saw `install: missing file operand`?** Typing `install` alone runs the
Linux file utility. That error means no MEGALODON update started. The words
in the manager’s help are subcommands that go after `megalodon-manage`.

**Manager missing or unsure which copy you use?** Check for other installations.
The desktop installer does not require `pipx`. If you saw `pipx: command not found`,
skip that check. Avoid installing another copy while identifying the first one.

```bash
type -a megalodon
find "$HOME" -maxdepth 5 -type f -path '*/bin/megalodon' 2>/dev/null
if command -v pipx >/dev/null 2>&1; then
   pipx list
fi
```

A missing CLI or empty search is not proof that the desktop app is absent:
the search is depth-limited and does not follow directory symlinks. A manager
status identifies the private desktop release; a virtual environment path
identifies a candidate interpreter, not necessarily the running app. If multiple
copies are found, identify the intended one before changing anything.

The installed manager's help establishes which commands that particular build
supports. A `maintenance` invalid-choice error means its manager predates that
command, not that the application is missing. Every development build before
December 17 reports `0.1.0`; later source reports `0.2.0`. Recent status output includes
the recorded selected release ID (also `selected_release` in `status --json`);
it is not a Git commit attestation or proof that a running HUD has reloaded.

- **Private desktop release:** use the Linux application-only instructions below.
- **Source checkout or virtual environment:** use a reviewed newer source checkout
  and its own environment; do not substitute a global pip or pipx installation.
- **Pipx:** only use pipx if its inventory confirms that it manages the intended
  MEGALODON package; verify the recorded source before updating it.
- **Scheduled checks:** inspect their separate installation identity below;
  updating a desktop or CLI copy does not update them.

If identity remains unclear, stop and retain the diagnostic output for support.
Do not remove existing copies, settings, evidence or models to resolve uncertainty.

### Ubuntu update center

Save active work. Open **Setup → Overview → Update center**. A managed Ubuntu desktop with GNOME Terminal, a graphical session and an authorized local tool session offers two paths.

| Choose | Terminal prompt | Scope |
| --- | --- | --- |
| **Update MEGALODON** | **1** checks GitHub. Review the offer before pressing **Y**. | [Installed desktop only](#linux-application-only). Settings and evidence are retained. |
| **Optional Ubuntu packages and tool checks → Open Ubuntu assistant** | **A** selects the app only. **Y** includes Ubuntu packages. | Optional system changes and local AI checks. Review each prompt. |

A window request does not prove that a terminal opened or that the app updated. If no window appears, check for an existing terminal before retrying. With an older HUD, **Update MEGALODON** may show the **A/Y** menu. Choose **A** for the app alone, or use the [direct app command](#linux-application-only).

To open the broader Ubuntu assistant from any directory as the desktop owner, run

```bash
"$HOME/.local/bin/megalodon-manage" maintenance ubuntu
```

If the installed manager lacks `ubuntu`, use [Linux application only](#linux-application-only) first.
Never start the manager as root or put an Ubuntu password into a HUD field.

1. **Choose scope.** Press **A** for the application alone or **Y** to include system packages and checks. Enter alone cancels. Both routes check GitHub first. Review the exact revision and test links and press **Y** to approve an offered build. Failed or pending CI stops the sequence. When there is no newer offer, the full route can still update packages and run checks.
2. **Review Ubuntu packages.** In full mode, sudo may ask for your password in the terminal. APT refreshes indexes, simulates a no-removal upgrade and stops on an unrecognized plan or recognized container or Open WebUI package changes. Check APT’s actual list before proceeding. Cancel if it differs or includes Docker or Open WebUI. APT can restart services. Choose **A** whenever uninterrupted service matters. The assistant checks package consistency and expires cached sudo access before building the app.
3. **Verify the desktop.** The existing manager checks the selected installation under its maintenance lock, stages the approved revision and checks status after the update. A later failure cannot undo earlier Ubuntu upgrades. If interrupted, check the selected release before retrying.
4. **Check local AI and tools.** Full mode reports executable presence, disk space, GPU memory, the reboot marker and local Ollama version, installed models and loaded models. Only APT-managed software participates in the system upgrade. For an independently installed Ollama runtime, [review the publisher instructions](https://docs.ollama.com/linux) separately. The assistant does not pipe a downloaded installer into a shell, manage containers or reboot.

Model downloads are a separate **Y** choice, limited to already listed `qwen3:8b`, `qwen3.8:latest` and `qwen3-embedding:0.6b`.
Press **Enter** to preserve your model versions. Refreshing can replace weights and invalidate previous qualification results.
The custom `qwen-local-fast:16k` tag is excluded. A listed model does not prove in-app inference.

### Linux application only

**Save your work.** In the installed Ubuntu HUD, choose **Setup → Overview → Update center → Update MEGALODON**. The button opens a local terminal. The HUD can restart during installation.

**Missing or disabled button?** Right-click **MEGALODON → Update** in the Linux application menu, or run the following command from any folder as the user who installed the app. This also works for developers with several checkouts. Only the managed desktop changes. Your Git branches, scheduled jobs, system packages and models stay untouched.

```bash
"$HOME/.local/bin/megalodon-manage" maintenance update
```

1. Type **1** and press Enter to check GitHub. This reads public revision and test information. It does not install anything.
2. Review the commit and test links. Save active work. Type **Y** and press Enter to install the displayed revision. Pressing Enter alone cancels.
3. When the prompt finishes, check the selected release against the revision you approved. The package version may stay the same.

```bash
"$HOME/.local/bin/megalodon-manage" status
```

**“GitHub is still checking this revision”** means the check ended before installation. Open the test link shown in the terminal. Wait for the current [main CI run](https://github.com/bartytime4life/MEGALODON/actions/workflows/ci.yml?query=branch%3Amain) to pass, then reopen the button or command and choose **1** again. A cancelled or failed run cannot authorize the guided update. If main has moved, review the newly offered commit.

**Only seeing “Reviewed commit SHA”?** That version needs one manual update
before it can offer the guided option. Paste the full 40-character lowercase
SHA of an independently reviewed newer GitHub commit, then type
`UPDATE MEGALODON` to confirm. This manual route also works at the new first
prompt. The installed release ID and version number cannot substitute for a SHA.

**Why was no update offered?** The guided check needs a successful GitHub
push run for the current `main` revision, including both `test` and
`wheel-smoke` in the same attempt. If checks are pending, try later. It
does not fall back to older builds. It skips runs created at or before the
local installation time. This date comparison cannot establish Git ancestry,
especially for a custom build or an incorrect clock. Review the revision
before accepting it. A passing build does not establish owner approval.

The manager stages that exact revision in a temporary private directory and checks it before activation. The build may download dependencies and restart a running managed HUD. Settings, saved evidence and your development checkouts are retained. [Desktop maintenance details](local-pc-setup.md#check-repair-upgrade-or-remove-the-installation).

**Older manager without `maintenance`?** Use the [one-time reviewed-source bootstrap](#older-manager-one-time-reviewed-source-bootstrap) below. If you already have a clean, independently reviewed newer checkout, verify its commit and tree, close active work, then run this from its root as your ordinary user.

```bash
./scripts/install-local.sh install
```

**Check the result** from any directory, then reopen the existing application-menu entry.

```bash
"$HOME/.local/bin/megalodon-manage" status
```

The managed installer retains the previous selection if its upgrade checks fail. If you run from source, prepare a fresh environment in the newer checkout and retain the old one until the replacement is qualified. Scheduled jobs have a separate update path below.

### Older manager: one-time reviewed-source bootstrap

Use this route only when your installed manager's `--help` does not list
`maintenance`, or when the application-menu action is missing because the
installed release is old. Do not reset a dirty checkout, switch its development
branch, uninstall the desktop, or install a global Python package to make the
command appear.

First choose an independently reviewed commit on GitHub's main branch and its
exact tree identity (both 40-character lowercase Git object IDs). Keep those
identities from the review; a value computed only from an untrusted download is
not independent evidence. Close active HUD work. The following ordinary-user
terminal procedure stages one detached worktree using the existing checkout's
Git object store, without overwriting that checkout. Adjust `repo` only if your
existing MEGALODON checkout is somewhere else.

```bash
(
  set -e
  repo="$HOME/MEGALODON"
  read -r -p 'Reviewed commit SHA: ' release
  read -r -p 'Reviewed tree SHA: ' tree
  [[ "$release" =~ ^[a-f0-9]{40}$ && "$tree" =~ ^[a-f0-9]{40}$ ]]
  git -C "$repo" fetch --no-tags https://github.com/bartytime4life/MEGALODON.git main
  git -C "$repo" merge-base --is-ancestor "$release" FETCH_HEAD
  test "$(git -C "$repo" rev-parse "$release^{tree}")" = "$tree"
  stage=$(mktemp -d "$repo/reviewed-update.XXXXXXXX")
  git -C "$repo" worktree add --detach "$stage" "$release"
  cd "$stage"
  ./scripts/install-local.sh install
  "$HOME/.local/bin/megalodon-manage" status
  "$HOME/.local/bin/megalodon-manage" --help
)
```

Stop at any error, including ancestry or tree mismatch, and retain the stage
directory for review. The build may download Python dependencies and restart
the managed HUD; it does not require sudo. Keep your source and evidence until
the new installation is verified. After success, reopen the application menu
entry and use the installed manager's normal confirmed update prompt for future
desktop updates. Do not run the multi-copy updater below from a detached
bootstrap worktree.

### Windows core evaluation

Native desktop support remains unproved. Use a separately reviewed newer
checkout in a new local directory, the
[Windows ACL checks](platform-baseline.md#5-w1-windows-installation-and-evaluation),
and an ordinary PowerShell session. Do not overwrite the existing environment.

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

Keep the old environment and evidence until the new synthetic core passes the
[Windows evaluation contract](windows-core-acceptance.md). No driver, service,
firewall change or native updater is provided.

### macOS core evaluation

**In the Finder app** · Stop the sample and wait for any tool check to finish.
Choose **Update MEGALODON…** beside the app name.

1. Choose **Check all** for the app and installed Homebrew tools, or **App only** to leave Homebrew alone. The first option refreshes Homebrew metadata and can update Homebrew itself.
2. Review the current and offered Git revisions, open the commit link if needed, and check the package list. **Install update** approves that plan. **Cancel** leaves the application and listed formulas alone. An unanswered review expires after five minutes.
3. Watch progress in the window. A changed revision or package list stops the affected operation. The app requires the same successful GitHub main test and wheel checks as the desktop updater. It builds a fresh environment under `~/MEGALODON-Evaluations`, checks the CLI, builds the app, verifies its local signature and runs the launcher self-test.
4. Choose **Open new app** or **Show in Finder**. Keep the old folder as a fallback. Check your sample before changing the Dock shortcut.

The Mac tool list covers installed, outdated, unpinned Homebrew formulas for ClamAV,
AIDE, YARA, Lynis, Zeek, Suricata, Wireshark (TShark), SQLite and Git.
Missing or unsupported tools are skipped. A current app can still have tool upgrades.
Dependencies can change. A tool failure may leave a complete new app and partially
updated packages. Check the result in Homebrew before retrying. The updater does
not handle casks, models, system software, services or private signatures.

**Earlier app or archive** · The button needs a [local Finder app](source-evaluation-setup.md#set-up-the-local-mac-app)
built from a Git checkout that includes the updater. For the first upgrade,
quit the old app and run `Setup-MEGALODON-Mac.command` in a fresh reviewed Git checkout.
Keep each app with its original environment. Update the Dock shortcut after
testing the replacement. Review the new source before using
[Prepare ClamAV and AIDE](macos-install-readiness.md#prepare-clamav-and-aide)
in that checkout. Preserve the previous baseline for comparison.
For Terminal setup alone, follow the steps below.

For an update, use a separately reviewed newer checkout in a fresh private folder. Keep your existing checkout intact.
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

Keep the old environment and evidence until the new synthetic core passes the
[macOS evaluation contract](macos-core-acceptance.md). The Finder app is locally signed and has no notarized release or background updater. Intel and Apple Silicon require separate evidence.

## The copies

| Copy | What runs it | Where |
| --- | --- | --- |
| Your checkout | You, typing `python3 -m megalodon …` in it; the desktop app is installed from it | Usually `~/MEGALODON` |
| The desktop app (the HUD) | Its launcher, its menu entry, and `megalodon-hud.service` if you start it at login | Its own private releases, built from your checkout by `./Start-MEGALODON.sh` or `./scripts/install-local.sh install` |
| Root's copy | Root's scheduled checks (`megalodon schedule install --system`) | A copy only root can change, usually `/opt/megalodon` ([scheduling](scheduling.md#roots-units-run-only-code-root-alone-can-change)) |
| Your scheduled checks | `megalodon schedule install` run as you | The copy you ran it from |

To see which you have:

```bash
~/.local/bin/megalodon-manage status
```

```bash
grep -h '^ExecStart=' /etc/systemd/system/megalodon-*.service ~/.config/systemd/user/megalodon-*.service 2>/dev/null | sort -u
```

The first shows the desktop app's release. The second shows the command each set of scheduled checks runs: the
folder after `PYTHONPATH=` is the copy it runs.

## Update them all at once

Use this broader workflow only if you intend to update eligible checkouts and separately scheduled jobs as well. Its preview queries GitHub. Run it from the intended checkout as your ordinary user.

```bash
./scripts/update-megalodon.sh --check
```

Read the preview and the scope below. To proceed with the eligible copies it identifies, run this separately.

```bash
./scripts/update-megalodon.sh
```

`--check` says which copies are behind GitHub's `main` and changes nothing. Without it, the script:

1. **Updates your checkout** (the one it is in; `MEGALODON_DIR` names another), by fast-forward only, from GitHub
   itself rather than the copy's `origin`: a root copy cloned from your checkout would otherwise take its code
   from a folder your account can change.
2. **Reinstalls the desktop app** from it when it changed (`--desktop` reinstalls it anyway). The installer stops
   and restarts the HUD, and keeps the previous release if the new one fails its checks.
3. **Updates each copy that scheduled checks run,** found from their units, with `sudo` where the copy is root's.
   Before it pulls, the copy's own tamper check must find nothing. Recording the update afterwards would also record
   whatever changed MEGALODON's code, units or settings before it, so a finding stops the update of that copy and
   names the command that shows it.
4. **Restarts those checks.** It writes their units again with `megalodon schedule install --only` for the jobs that
   are installed, which restarts the watches that run all the time. Timed checks run the new code on their next run.
5. **Records the update** with `persistence accept` and `tamper accept`, so the next checks do not report the update
   itself. Persistence is recorded only when its check found nothing just before. Otherwise the script names the
   commands, for you to run once you have reviewed the findings.

It leaves a checkout alone, and says so, when it is not on `main`, has uncommitted changes, belongs to another
account, or cannot be fast-forwarded. It refuses to run as root, since it uses `sudo` only where a copy is root's.
Checks run from an installed package (no `PYTHONPATH` in their units) are named, not updated: update the package with
pip, then run `schedule install` again with the same `--only` jobs.

After an update, an eBPF check may report MEGALODON's own watches' tracers as new if the update changed them. Once
the watches have started, record them, and then record that: the tamper check keeps every other check's baseline, so
it reports an `ebpf accept` it has not recorded as a changed baseline, and the next update stops at it.

```bash
sudo env PYTHONPATH=/opt/megalodon /usr/bin/python3 -s -P -m megalodon ebpf accept
```

```bash
sudo env PYTHONPATH=/opt/megalodon /usr/bin/python3 -s -P -m megalodon tamper accept
```

The same holds for any other check's `accept` or `baseline` run by hand: `tamper accept` afterwards, once
`tamper check` shows nothing else changed.

## By hand

The same steps, for root's copy at `/opt/megalodon`:

```bash
sudo env PYTHONPATH=/opt/megalodon /usr/bin/python3 -s -P -m megalodon tamper check
```

```bash
sudo git -C /opt/megalodon pull --ff-only https://github.com/bartytime4life/MEGALODON.git main
```

```bash
sudo env PYTHONPATH=/opt/megalodon /usr/bin/python3 -s -P -m megalodon schedule install --system --yes --only JOB --only JOB
```

```bash
sudo env PYTHONPATH=/opt/megalodon /usr/bin/python3 -s -P -m megalodon persistence accept
```

```bash
sudo env PYTHONPATH=/opt/megalodon /usr/bin/python3 -s -P -m megalodon tamper accept
```

Name each installed job with `--only`: the jobs are the names in `/etc/systemd/system/megalodon-NAME.service`.
`schedule install` with no `--only` also selects jobs that need setting up first (enforcement, heartbeat, the fleet
pushes, the command log), and refuses until they are.

Root's commands name the copy with `PYTHONPATH` and run Python with `-s -P`, as root's units do, so that nothing in
the folder they are typed in, or in a user's site-packages, is loaded as root. A shell variable that holds the
command (`M='sudo env …'`) is set only in the terminal it was typed in: in another one it is empty, and `$M schedule`
runs a program named `schedule`.

## What it does not do

- It does not update a checkout that is not on `main`, or another branch, or install packages for your checkout's own
  `.venv`. The desktop app builds its own environment.
- It does not take baselines that are missing or set up jobs that are not installed: see
  [scheduling](scheduling.md).
- It has been run against stand-in copies, units and commands in its tests (`tests/test_update_megalodon_script.py`),
  not against every way a PC can be set up. Read what it prints.
