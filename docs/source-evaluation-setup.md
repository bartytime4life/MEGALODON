# Guided source setup: Windows and macOS core evaluation

**Evaluation only. No native desktop acceptance or approved release.**
If you have an independently reviewed checkout or source archive extracted
into a new private, local directory, source setup is available from that folder:

- **Windows 11 x64:** install standard CPython 3.13 first. Complete the
  [Windows owner/ACL checks](platform-baseline.md#5-w1-windows-installation-and-evaluation).
  Double-click `Start-MEGALODON-Evaluation.cmd` (or run it from Command
  Prompt as your ordinary non-elevated account).
- **macOS:** install standard CPython 3.12 first. Review the
  [macOS core acceptance](macos-core-acceptance.md). Open
  `Start-MEGALODON-Evaluation.command` from Finder; if the source archive
  did not preserve executable mode, from the reviewed directory run
  `bash ./Start-MEGALODON-Evaluation.command`. Do not bypass Gatekeeper.

For a read-only prerequisite check, run this from the same checkout:

```powershell
py -3.13 -I -B tools/source_evaluation_setup.py --check
```

```bash
./Start-MEGALODON-Evaluation.command --check
```

On macOS the Finder launcher looks for the Python.org 3.12 framework and
standard Apple Silicon/Intel Homebrew locations before consulting the
Terminal PATH. An explicitly selected `MEGALODON_PYTHON` must be an absolute
reviewed compatible interpreter; an invalid override stops instead of falling
back. Nothing installs Homebrew, Rosetta, developer tools or Python on your
behalf.

Choose the command for your own operating system. It checks interpreter and
architecture, ordinary-user mode, source markers and an absent target
environment; it cannot independently prove a source review, every ancestor
or full Windows ACL privacy.

Setup requires an interactive exact confirmation. It creates a new
checkout-local `.venv`, installs the core package from the reviewed source,
checks dependencies and runs only CLI help. Pip may fetch build dependencies
from PyPI; user and environment pip destination overrides are cleared.
It does not start the HUD or install drivers, capture tools, models,
services or optional extras. Stop on a failure. A preexisting environment
is refused; a failed partial environment is not deleted automatically.

### Open the Mac core evaluation after setup

After the private environment is installed, double-click
`Open-MEGALODON-Evaluation.command` in the same reviewed checkout. Its
confirmation creates only a fresh synthetic sample in its own temporary
directory, validates the 13-event completion receipt, and starts the
read-only local dashboard with sign-in and no automatic companions. Open the
printed loopback address in your browser; the password stays in your terminal.
Stop with Ctrl+C. The disposable synthetic directory is removed when the
session ends; existing data and settings are untouched. If port 8797 is in use,
this launcher stops rather than changing an existing session.

This is not the Linux `hud` command or a native desktop installation. Native
browser/installed-PC acceptance remains separate.

For an upgrade, use a new reviewed checkout and a new environment; retain the
previous environment and records until the replacement is qualified.
For removal, close the evaluation and ask its own environment's pip to
uninstall `megalodon-defense`. Review confirmation. Remove the private
environment/checkout only after checking contents and saving anything needed.

Windows:

```powershell
& .\.venv\Scripts\python.exe -m pip show megalodon-defense
& .\.venv\Scripts\python.exe -m pip uninstall megalodon-defense
```

macOS:

```bash
.venv/bin/python -m pip show megalodon-defense
.venv/bin/python -m pip uninstall megalodon-defense
```

No background updater or full-data purge is provided. These launchers have
source-level validation; native installed-PC qualification remains a separate
gate. Linux users should continue to use the real `Start-MEGALODON.sh`
desktop installer instead.
