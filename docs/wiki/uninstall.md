# Uninstall MEGALODON

[Project home](https://github.com/bartytime4life/MEGALODON/blob/main/README.md) · [Install](install.md) · [Update](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md) · [Help center](help-center.md)

On Linux this takes about a minute. It removes the app and keeps your settings and saved evidence, so you can come back later.

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/8d68708cc3c75361c6c82cc68c97eb8526c16acd/assets/docs/client/install-footprint-narrow.svg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/8d68708cc3c75361c6c82cc68c97eb8526c16acd/assets/docs/client/install-footprint.svg" alt="What install adds, what update swaps, what uninstall removes and what uninstall keeps on a Linux desktop." width="1200">
</picture>

## Pick what to remove

| I want to remove… | Go to |
| --- | --- |
| The Linux desktop app | [Standard removal](#linux-desktop--standard-removal) |
| Everything MEGALODON left on Linux | Standard removal, then [the rest](#remove-the-rest-on-linux) |
| The Windows window, or its protection | [Windows desktop and protection](#windows-desktop-and-protection) |
| A Windows sample copy | [Windows core](#windows-core-evaluation) |
| A Mac copy | [Mac](#macos-core-evaluation) |
| Wireshark, Zeek, Ollama or another app | [Remove an app](app-suite.md#remove-an-app) |

Before you start, close the HUD and [back up](https://github.com/bartytime4life/MEGALODON/blob/main/docs/sqlite-recovery-contract.md) any records you need.

<details>
<summary><strong>Not sure what you have, or only want to stop something?</strong></summary>

**Trying to update or reclaim space?** [Check which copy you have](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md). An older Windows environment can still be the rollback target. [Compare both shortcuts](https://github.com/bartytime4life/MEGALODON/blob/main/docs/windows-field-guide.md#check-both-shortcuts) and preserve all uncertain folders. Desktop removal, stopping background protection and deleting saved evidence are separate decisions.

| What you want to stop | First action |
| --- | --- |
| Windows desktop or protection | [Review the three tasks and separate driver settings](https://github.com/bartytime4life/MEGALODON/blob/main/docs/windows-field-guide.md#recovery-and-removal). Closing the desktop leaves background monitoring active. |
| A Mac shortcut sample | Use Control-C in its Terminal. Closing the browser leaves the session running. [Mac session guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md#macos-details) |
| An older app after an update | Verify the replacement opens and matches the intended revision before retiring the fallback. [Update guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md) |
| A failed Linux desktop check | [Read the check result](https://github.com/bartytime4life/MEGALODON/blob/main/docs/workstation-validation.md). A trust refusal alone does not establish that reinstalling will help. |

**Before removal**, identify the active copy and decide which records to retain. If the problem is a missing desktop launcher or an unexpected revision, [check the installation](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md) first. Removing a checkout and removing the managed desktop are separate operations.

**Removing one companion?** Identify its installation method first. In the Linux
HUD, open **Setup → Apps**, expand its card and read **Publisher, terminal and
maintenance options**. A copied command has not run. [Identify the package
route](https://github.com/bartytime4life/MEGALODON/blob/main/docs/software-downloads.md#choose-a-setup-route) before changing a shared tool.

To begin from the HUD, open **Setup → Overview → Desktop updates → Software maintenance →
Uninstall MEGALODON**. This opens the guide for the server's platform; it
does not stop the HUD, execute removal, or delete anything. From the repository,
choose **Uninstall MEGALODON** under **Get MEGALODON** in the README.

</details>

Removal execution belongs outside the HUD. Select the installation you actually have.
Close the HUD/foreground evaluation before uninstalling. Back up any evidence,
configuration and records you intend to retain, and verify the backup before
removing software. Do not delete another account's installation or shared tools.

## Linux desktop — standard removal

Check which copy the manager sees. Run this as the user who installed the app, from any directory.

```bash
"$HOME/.local/bin/megalodon-manage" status
"$HOME/.local/bin/megalodon-manage" --help
```

**Check for `maintenance` in the help output.** The plain `uninstall`
subcommand removes the app directly. For a chance to review and cancel,
use the full `maintenance uninstall` command below. If `maintenance` is
missing, read the older manager instructions first.

**Open the removal prompt.** Close active work and verify your backup. Right-click **MEGALODON → Uninstall** in the application menu, or run the equivalent command.

```bash
"$HOME/.local/bin/megalodon-manage" maintenance uninstall
```

The prompt identifies the installation. Type `UNINSTALL MEGALODON` to confirm, or press Enter to cancel. Standard removal removes the managed releases, desktop launchers and managed HUD service. It retains settings and saved evidence. Source checkouts, separate schedules, companion tools and models have their own lifecycles.

**Older manager without `maintenance`?** If its help does not list that command, you do not need to upgrade just to remove the application. Once you have checked status, closed work and verified your backup, the following command performs standard removal directly, without the newer typed confirmation prompt.

```bash
"$HOME/.local/bin/megalodon-manage" uninstall
```

If the manager is missing, the reviewed checkout also supplies `./scripts/install-local.sh uninstall`. A refusal about modified files or service identity needs investigation before retrying. [Desktop maintenance details](https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-pc-setup.md#check-repair-upgrade-or-remove-the-installation).

### What goes and what stays

| Removed | Kept |
| --- | --- |
| Every installed release in `~/.local/share/megalodon/releases` | Your settings in `~/.config/megalodon` |
| The `megalodon`, `megalodon-hud` and `megalodon-manage` commands in `~/.local/bin` | Your records in `~/.local/share/megalodon/data` |
| The menu entry and icon | A small lock file, `~/.local/share/megalodon/.install.lock` |
| The managed HUD service, if you had turned it on | Schedules, a root-owned copy, other apps and downloaded source folders |

**Checked on December 23, 2026** in a Linux container from source [`59b5952`](https://github.com/bartytime4life/MEGALODON/commit/59b5952). Pressing Enter changed nothing. Typing the phrase removed the app and kept settings and data, and installing again brought the same data back. That run had no HUD service or schedule. [Full result](for-evaluators.md#install-and-removal-run)

Changed your mind? [Install again](install.md#linux-reference-desktop). The app finds the settings and records that stayed.

## Remove the rest on Linux

Do only the steps that apply to you, in this order. Steps 1 and 2 come **before** standard removal, because they use the app.

1. **Stop scheduled checks.** Run the line that matches how you turned them on.

   ```bash
   megalodon schedule remove --yes
   ```

   ```bash
   sudo megalodon schedule remove --yes
   ```

2. **Undo active responses.** If you ever turned on [enforcement](https://github.com/bartytime4life/MEGALODON/blob/main/docs/enforcement.md), run `sudo megalodon enforce list`, then `sudo megalodon enforce undo ID` for each action you want reversed.
3. **Remove the desktop app** with [standard removal](#linux-desktop--standard-removal).
4. **Remove the root-owned copy**, if you made one. Check that these two paths are the ones you created, then delete them: `/opt/megalodon` and `/usr/local/bin/megalodon`. Root's own settings are in `/root/.config/megalodon`.
5. **Remove settings and records.** This ends your history. In **Files**, press **Ctrl+H** to show hidden folders, then move these to the Trash: `~/.config/megalodon`, `~/.local/share/megalodon` and `~/.local/state/megalodon`. You can restore them until you empty the Trash.
6. **Remove the Wireshark profile**, if you made one: `~/.config/wireshark/profiles/MEGALODON`.
7. **Remove the source folder.** The README install makes a folder named `MEGALODON.` plus random letters in your home folder. Keep it until you have finished the check below.
8. **Remove companion apps** you no longer need. [Commands for each app](app-suite.md#remove-an-app)

Moving files to the Trash or deleting them is not a secure erase. Backups you made elsewhere stay where they are.

## Complete Linux removal — inventory and review

From a reviewed checkout:

```bash
python3.12 -m megalodon.uninstall_audit --json
python3.12 -m megalodon.uninstall_plan --include-saved-data
```

These commands are **read-only**, not a purge or an authorization. They name
known locations and held entries; they cannot certify the whole computer is
clean. Preserve the checkout until the inventory can be repeated after removal.
The [full removal design](https://github.com/bartytime4life/MEGALODON/blob/main/docs/full-uninstall-design.md) describes the separate
scope and ownership gates for saved data, schedules, companion packages and
historical host settings. There is no automatic full purge.

A separately installed scheduled job, Python environment, source checkout,
Wireshark/Zeek/Suricata installation, Ollama model, or firewall setting is not
part of the ordinary desktop uninstall. Review each independently; never
remove shared Python, Git, capture tools, models, or security protections just
because MEGALODON uses them. A previous permission configuration is not known
unless a before-state receipt exists.

## Windows desktop and protection

There is no one-click uninstaller for the Windows window yet, so removal is by hand. These steps come from reading the [setup scripts](https://github.com/bartytime4life/MEGALODON/blob/main/windows/Install-MEGALODON.ps1). **Nobody has recorded a full Windows removal yet.** If something does not match, stop and keep it.

**1. Stop protection first, if you turned it on.** Closing the window does not stop it. Open PowerShell **as administrator** in the MEGALODON source folder:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\windows\Stop-Protection.ps1
```

This turns off the three MEGALODON tasks and removes MEGALODON's own temporary firewall rules. It leaves the disabled tasks and files in place.

**2. Close MEGALODON**, including any **Inspect packets** window.

**3. Remove what setup added.** Check each item before you delete it.

| Item | Where |
| --- | --- |
| Start menu entries **MEGALODON** and **MEGALODON - Inspect packets** | Right-click the entry → **Open file location** |
| The desktop icon **MEGALODON** | Right-click the icon → **Delete** |
| The app, its private Python and saved copies | `%LOCALAPPDATA%\MEGALODON`. This also holds local history, so copy anything you need first |
| Protection files, if you turned it on | `%ProgramFiles%\MEGALODON Boot Monitor` |
| Disabled tasks: **MEGALODON Boot Monitor**, **MEGALODON Firewall Expiry**, **MEGALODON Daily Rule Updates** | **Task Scheduler** → Task Scheduler Library |

**4. Decide on the shared parts.** Other programs may use these, so MEGALODON leaves them alone.

- **Suricata** and **Npcap**: **Settings → Apps → Installed apps**. Wireshark needs Npcap to capture.
- **Network protection** in Microsoft Defender: protection setup turned this on, and it stays on. It blocks known bad sites, so most people should keep it. [How Microsoft manages it](https://learn.microsoft.com/en-us/defender-endpoint/enable-network-protection)

[Read both shortcuts first](https://github.com/bartytime4life/MEGALODON/blob/main/docs/windows-field-guide.md#check-both-shortcuts) if you have installed more than once.

## Windows core evaluation

Close the evaluation, enter the exact reviewed checkout, verify the interpreter
is its own private environment, and review the installed package:

```powershell
& .\.venv\Scripts\python.exe -m pip show megalodon-defense
```

If that is the installation you intend to remove:

```powershell
& .\.venv\Scripts\python.exe -m pip uninstall megalodon-defense
```

Answer pip's confirmation after reviewing the listed package. This removes
only that environment's package, not saved evidence, the checkout, or Python.
A future native installer must also provide an ordinary Installed Apps removal.

## macOS core evaluation

If you built the [local Finder app](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md#set-up-the-local-mac-app),
choose **Quit MEGALODON** first. Remove its Dock shortcut and move only that
checkout's `MEGALODON.app` to the Trash to remove the launcher. This leaves
the Python environment and independently installed apps in place.
If you used [private verification](https://github.com/bartytime4life/MEGALODON/blob/main/docs/macos-install-readiness.md#prepare-clamav-and-aide),
pip will also leave `.macos-support/` in that checkout. Keep it for any
pending baseline review. When retiring that copy, use Finder's **Go to Folder**
to locate the exact directory and move it to the Trash only if you no longer
need its baseline and signatures. Other installations are independent.

Close the evaluation, enter its exact reviewed checkout, and verify the
private interpreter and installed package:

```bash
.venv/bin/python -m pip show megalodon-defense
```

If that is the intended installation:

```bash
.venv/bin/python -m pip uninstall megalodon-defense
```

Answer pip's confirmation after review. This removes the package from this
environment only. No supported native macOS app bundle is currently released.

## After removal

- Check the desktop menu / Installed Apps for the selected installation, where
  applicable. Linux: repeat the bounded uninstall audit.
- Check for separately configured MEGALODON scheduled jobs, without assuming
  an empty desktop menu means all jobs have been removed.
- Preserve retained files by default. If you choose complete removal, confirm
  the exact owned paths, backups, and contents before manually deleting them.
  Do not recursively delete a parent folder, unrecognized file, symlink or
  shared environment.
- Leave independently installed tools and models alone unless you separately
  chose and reviewed their removal. Uninstall is not a secure erase.

---

*This page is made from [`UNINSTALL.md`](https://github.com/bartytime4life/MEGALODON/blob/main/UNINSTALL.md). Change it there.*
