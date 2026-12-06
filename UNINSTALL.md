# Uninstall MEGALODON

[Installation](INSTALL.md) · [Update](docs/updating.md) · [Full removal design](docs/full-uninstall-design.md)

To begin from the HUD, open **Setup → Overview → Software maintenance →
Uninstall MEGALODON**. This opens the guide for the server's platform; it
does not stop the HUD, execute removal, or delete anything. From the repository,
choose **Uninstall MEGALODON** under **Get MEGALODON** in the README.

Removal execution belongs outside the HUD. Select the installation you actually have.
Close the HUD/foreground evaluation before uninstalling. Back up any evidence,
configuration and records you intend to retain, and verify the backup before
removing software. Do not delete another account's installation or shared tools.

## Linux desktop — standard removal

This is for the installed private desktop app, not every MEGALODON copy on
the computer. Close active work and verify your backups before removal.

From a terminal as the same ordinary user who installed the application:

```bash
"$HOME/.local/bin/megalodon-manage" status
```

After reviewing the exact installation and closing work, run:

```bash
"$HOME/.local/bin/megalodon-manage" uninstall
```

This manifest-checked manager removes managed private releases, desktop
launchers and the managed HUD service, while retaining settings and saved data.
If the manager is missing, use `./scripts/install-local.sh uninstall` from a
reviewed checkout. If removal refuses changed files or service identity, stop
and investigate; do not force-delete them. The checkout itself is separate.

For installed revisions with native maintenance actions, right-click the
MEGALODON application icon and choose **Uninstall**. This starts the same
managed removal workflow in an interactive terminal only after explicit
confirmation. If the launcher does not expose actions, the equivalent is
`"$HOME/.local/bin/megalodon-manage" maintenance uninstall`. See the
[desktop maintenance guide](docs/local-pc-setup.md#check-repair-upgrade-or-remove-the-installation).
If the installed manager does not support `maintenance`, use the standard
commands above instead; do not install another package manager to remove it.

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
