# Guided source setup: Windows and macOS core evaluation

**Optional tools by platform** · A checkout containing [#1485](https://github.com/bartytime4life/MEGALODON/pull/1485) can offer [Mac setup scripts](macos-install-readiness.md) or [Windows publisher links](windows-core-acceptance.md). The README command snapshot predates these additions. Record platform, architecture, source revision and observed result separately for each evaluation.

**Before the first run** · Keep the old folder until the new core passes its
checks. Use the folder containing `pyproject.toml` and the launcher. An extracted
validation kit with only a wheel and build files is a different artifact.
[Mac readiness](macos-install-readiness.md) · [Windows checks](windows-core-acceptance.md) · [What the installer kit proves](native-installer-kits.md)

**Evaluation only. No native desktop acceptance or approved release.**
If you have an independently reviewed checkout or source archive extracted
into a new private, local directory, source setup is available from that folder:

- **Windows 11 x64:** install standard CPython 3.13 first. Complete the
  [Windows owner/ACL checks](platform-baseline.md#5-w1-windows-installation-and-evaluation).
  Double-click `Start-MEGALODON-Evaluation.cmd` (or run it from Command
  Prompt as your ordinary non-elevated account).
- **macOS:** install standard CPython 3.15, 3.14, 3.13, 3.12 or 3.11 first (see
  [Choosing Python on a Mac](#choosing-python-on-a-mac)). Review the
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
./Start-MEGALODON-Evaluation.command --check
```

On macOS the Finder launcher looks for the Python.org 3.15, then 3.14, then
3.13, then 3.12, then 3.11 framework and standard Apple Silicon/Intel Homebrew locations before
consulting the Terminal PATH (`python3.15`, `python3.14`, `python3.13`, `python3.12`, then `python3.11`). An explicitly selected `MEGALODON_PYTHON` must be an absolute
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

## macOS details

### Open the Mac core evaluation after setup

After guided setup finishes, double-click `Open-MEGALODON-Evaluation.command`
in the same reviewed checkout. Type `OPEN SYNTHETIC EVALUATION` to confirm.
The launcher creates a fresh synthetic sample in its own temporary folder
inside the checkout, checks the 13-event completion receipt, and starts the
read-only dashboard on `127.0.0.1:8797` with sign-in and no automatic
companion tools. Open that address in your browser. The password stays in
the terminal. Stop with Ctrl+C. The temporary folder is removed when the
session ends, and your existing data and settings are left alone.

This launcher is separate from the Linux `hud` command and from a native
desktop installation. Native browser and installed-Mac acceptance remain
separate gates.

### Finder script with a MEGALODON shield

For a reviewed private installation in `~/MEGALODON-Mac`, the optional
`MEGALODON.command` opens a button dialog in Terminal. This is a script,
not a notarized application. Keep the original checkout and environment
in place. Extract the reviewed ZIP in Finder to retain the custom icon.
Stop if macOS blocks the file. Do not change security settings.

- **Start Sample** creates a temporary synthetic evaluation and asks the
  signed-in dashboard to open the browser after it binds. Use the name
  `megalodon` and the temporary password in Terminal. Keep that window
  open and press Control-C there to stop.
- **Open Running** opens the fixed URL `http://127.0.0.1:8797/` only.
  Choose it only when your own MEGALODON Terminal already reports that
  exact address. The shortcut cannot identify an existing listener.
- **Cancel** leaves the dashboard alone.

The script uses the installed checkout's evaluation helper and its existing
environment and receipt checks. It never installs software or changes login
items. Removing the shortcut leaves the original installation intact.

Maintainers can package this script from a reviewed source root on macOS
with Swift developer tools. Git does not store Finder icon resource forks.
Use a fresh output folder and keep the AppleDouble metadata in the ZIP.

```bash
(
  set -eu
  out="$(mktemp -d)"
  cp -p packaging/macos/MEGALODON.command "$out/MEGALODON.command"
  xcrun swift packaging/macos/shortcut-icon.swift packaging/macos/megalodon-icon.png "$out/MEGALODON.command"
  cd "$out"
  ditto -c -k --sequesterRsrc MEGALODON.command MEGALODON-Icon.zip
  printf '%s\n' "$out/MEGALODON-Icon.zip"
)
```

### Choosing Python on a Mac

The Mac lane is qualified with CPython **3.15**, **3.14**, **3.13**, **3.12** and **3.11**, each
on macOS 15 and macOS 26, Apple Silicon and Intel, as separate hosted CI rows.
Other minor versions are refused. Other macOS releases are not refused, but are
not qualified.

- **3.15** or **3.14** (recommended): python.org still publishes macOS
  installers for their bug-fix releases, and Homebrew offers `python@3.15`
  and `python@3.14`. The launcher tries 3.15 first. 3.15 is the newest
  qualification; so far only hosted CI rows back it.
- **3.13**, **3.12** and **3.11:** now receive security fixes as source-only
  releases. The last python.org macOS installers are **3.13.17**, **3.12.10**
  and **3.11.9**; later security releases of those have no installer.
  [Homebrew](https://docs.brew.sh/Installation) `python@3.13`, `python@3.12`
  and `python@3.11` follow those security releases. 3.11 is the oldest
  qualified version and reaches end of life in October 2027; so far only
  hosted CI rows back it on macOS.

Choose deliberately and record which you used.

On Apple Silicon, use a native arm64 Python. Setup refuses a Python running
under Rosetta translation (for example an Intel-only build or a Homebrew
installed under `/usr/local` from a Rosetta Terminal) because it would
report `x86_64` without being an Intel Mac.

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
