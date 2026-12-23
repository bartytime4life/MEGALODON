# Uninstall MEGALODON

**Trying to update or reclaim space?** [Check which copy you have](docs/updating.md). An older Windows environment can still be the rollback target. [Compare both shortcuts](docs/windows-field-guide.md#check-both-shortcuts) and preserve all uncertain folders. Desktop removal, stopping background protection and deleting saved evidence are separate decisions.

| What you want to stop | First action |
| --- | --- |
| Windows desktop or protection | [Review the three tasks and separate driver settings](docs/windows-field-guide.md#recovery-and-removal). Closing the desktop leaves background monitoring active. |
| A Mac shortcut sample | Use Control-C in its Terminal. Closing the browser leaves the session running. [Mac session guide](docs/source-evaluation-setup.md#macos-details) |
| An older app after an update | Verify the replacement opens and matches the intended revision before retiring the fallback. [Update guide](docs/updating.md) |
| A failed Linux desktop check | [Read the check result](docs/workstation-validation.md). A trust refusal alone does not establish that reinstalling will help. |

**Before removal**, identify the active copy and decide which records to retain. If the problem is a missing desktop launcher or an unexpected revision, [check the installation](docs/updating.md) first. Removing a checkout and removing the managed desktop are separate operations.

**Removing one companion?** Identify its installation method first. In the Linux
HUD, open **Setup → Apps**, expand its card and read **Publisher, terminal and
maintenance options**. A copied command has not run. [Identify the package
route](docs/software-downloads.md#choose-a-setup-route) before changing a shared tool.

[Installation](INSTALL.md) · [Update](docs/updating.md) · [Full removal design](docs/full-uninstall-design.md)

To begin from the HUD, open **Setup → Overview → Desktop updates → Software maintenance →
Uninstall MEGALODON**. This opens the guide for the server's platform; it
does not stop the HUD, execute removal, or delete anything. From the repository,
choose **Uninstall MEGALODON** under **Get MEGALODON** in the README.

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

If the manager is missing, the reviewed checkout also supplies `./scripts/install-local.sh uninstall`. A refusal about modified files or service identity needs investigation before retrying. [Desktop maintenance details](docs/local-pc-setup.md#check-repair-upgrade-or-remove-the-installation).

## Complete Linux removal — inventory and review

From a reviewed checkout:

```bash
python3.12 -m megalodon.uninstall_audit --json
python3.12 -m megalodon.uninstall_plan --include-saved-data
```

These commands are **read-only**, not a purge or an authorization. They name
known locations and held entries; they cannot certify the whole computer is
clean. Preserve the checkout until the inventory can be repeated after removal.
The [full removal design](docs/full-uninstall-design.md) describes the separate
scope and ownership gates for saved data, schedules, companion packages and
historical host settings. There is no automatic full purge.

A separately installed scheduled job, Python environment, source checkout,
Wireshark/Zeek/Suricata installation, Ollama model, or firewall setting is not
part of the ordinary desktop uninstall. Review each independently; never
remove shared Python, Git, capture tools, models, or security protections just
because MEGALODON uses them. A previous permission configuration is not known
unless a before-state receipt exists.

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

If you built the [local Finder app](docs/source-evaluation-setup.md#set-up-the-local-mac-app),
choose **Quit MEGALODON** first. Remove its Dock shortcut and move only that
checkout's `MEGALODON.app` to the Trash to remove the launcher. This leaves
the Python environment and independently installed apps in place.
If you used [private verification](docs/macos-install-readiness.md#prepare-clamav-and-aide),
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
