# Guided source setup: Windows and macOS core evaluation

**Evaluation only. No native desktop acceptance or approved release.**
If you have an independently reviewed checkout or source archive extracted
into a new private, local directory, source setup is available from that folder:

- **Windows 11 x64:** install standard CPython 3.13 first. Complete the
  [Windows owner/ACL checks](platform-baseline.md#5-w1-windows-installation-and-evaluation).
  Double-click `Start-MEGALODON-Evaluation.cmd` (or run it from Command
  Prompt as your ordinary non-elevated account).
- **macOS:** install standard CPython 3.12 first (see
  [Choosing Python 3.12 on a Mac](#choosing-python-312-on-a-mac)). Review the
  [macOS core acceptance](macos-core-acceptance.md). Open
  `Start-MEGALODON-Evaluation.command` from Finder; if the source archive
  did not preserve executable mode, or Finder says Apple could not verify
  the file, from the reviewed directory run
  `bash ./Start-MEGALODON-Evaluation.command` in Terminal instead. Do not
  use **Open Anyway** or otherwise bypass Gatekeeper.

For a read-only prerequisite check, run this from the same checkout:

```powershell
py -3.13 -I -B tools/source_evaluation_setup.py --check
```

```bash
python3.12 -I -B tools/source_evaluation_setup.py --check
```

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

## macOS details

### Choosing Python 3.12 on a Mac

The Mac lane is qualified with CPython 3.12 only. Python 3.12 now receives
security fixes as source-only releases: the last python.org macOS installer
for 3.12 is **3.12.10** and later 3.12 security releases have no installer.
[Homebrew](https://docs.brew.sh/Installation) `python@3.12` follows those
security releases. Choose deliberately and record which you used; installing
a newer Python minor version does not satisfy the qualified profile.

On Apple Silicon, use a native arm64 Python. Setup refuses a Python running
under Rosetta translation (for example an Intel-only build or a Homebrew
installed under `/usr/local` from a Rosetta Terminal) because it would
report `x86_64` without being an Intel Mac.

### What the Mac launcher looks for

`Start-MEGALODON-Evaluation.command` uses `python3.12` from your `PATH`
first. A Terminal window opened from Finder may not include Homebrew's
directory, so it then tries these fixed locations, in order, and stops with
a message if none exists:

- `/Library/Frameworks/Python.framework/Versions/3.12/bin/python3.12` (python.org)
- `/opt/homebrew/opt/python@3.12/bin/python3.12` (Homebrew, Apple Silicon)
- `/usr/local/opt/python@3.12/bin/python3.12` (Homebrew, Intel)

It never installs Python, uses `sudo`, or changes Gatekeeper or quarantine
attributes. Arguments pass through, so
`bash ./Start-MEGALODON-Evaluation.command --check` runs only the read-only
prerequisite check.

### Where the checkout may live

On macOS, setup refuses a checkout on a mounted disk image or external
volume (`/Volumes/…`), in iCloud Drive (`~/Library/Mobile Documents`) or in a
File Provider sync folder such as Dropbox, OneDrive, Google Drive or Box
(`~/Library/CloudStorage`). A checkout in `~/Desktop` or `~/Documents` is
allowed with a printed note, because iCloud **Desktop & Documents** may sync
those folders; if it is on, use a folder such as `~/megalodon-evaluation`.

### Downloaded ZIP archives and Gatekeeper

Files extracted from a downloaded ZIP carry Apple's quarantine attribute, so
Finder may refuse to open `Start-MEGALODON-Evaluation.command` with "Apple
could not verify…". That is expected for an unsigned script. Run it from
Terminal with `bash` as shown above, after reviewing the checkout; a Git
checkout is not quarantined. Do not remove the quarantine attribute, choose
**Open Anyway** or change Gatekeeper settings for this evaluation.

## Updates and removal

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
