# Guided source setup: Windows and macOS core evaluation

**Match the launcher to the OS.** From a reviewed folder containing `pyproject.toml`, Windows uses `Start-MEGALODON-Evaluation.cmd`. Mac uses `Start-MEGALODON-Evaluation.command`. In PowerShell, `sh` is unnecessary. If Start already contains the desktop monitor, [identify that installation](windows-field-guide.md#check-both-shortcuts) separately. A prerequisite check ends before the sample starts.

**Optional tools by platform** · A checkout containing [#1485](https://github.com/bartytime4life/MEGALODON/pull/1485) can offer [Mac setup scripts](macos-install-readiness.md) or [Windows publisher links](windows-core-acceptance.md). The README pin `0a23b800` includes these additions. If Python looks under `System32`, [open the actual source folder](windows-field-guide.md#start-from-the-right-folder) before running the check. Record platform, architecture, source revision and observed result separately for each evaluation.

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
  [macOS core acceptance](macos-core-acceptance.md). Choose the
  [local Finder app](#set-up-the-local-mac-app) for repeat launches.
  For Terminal setup alone, open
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

The core installer requires an interactive exact confirmation. It creates a new
checkout-local `.venv`, installs the core package from the reviewed source,
checks dependencies and runs only CLI help. Pip may fetch build dependencies
from PyPI; user and environment pip destination overrides are cleared.
It does not start the HUD or install drivers, capture tools, models,
services or optional extras. Stop on a failure. A preexisting environment
is refused; a failed partial environment is not deleted automatically.

## macOS details

### Which Mac icon should I open?

| Goal | Use | Expected behavior |
| --- | --- | --- |
| First setup | `Setup-MEGALODON-Mac.command` | Builds the local Finder app in a reviewed checkout. |
| Repeat evaluation | The Finder app from that checkout | Start the sample and keep the app open. |
| Open in a browser | `MEGALODON.command` beside `Open-MEGALODON-Evaluation.command` after setup | Skips folder selection. Mode selection and sign-in still apply. |
| Update the app | [Update MEGALODON…](updating.md#macos-core-evaluation) in a supported Finder build | Review the plan and test the new copy before changing the Dock. |

**Missing the shortcut?** In a prepared checkout without the top-level shortcut, open `packaging/macos/MEGALODON.command` if present. Keep it in place. A detached copy in Downloads can prompt for a folder. The top-level shortcut requires setup in its own checkout and stops if the environment is missing. Keep Gatekeeper enabled.

### Set up the local Mac app

Use a reviewed private checkout containing `Setup-MEGALODON-Mac.command`.
The older README download pinned to `753ec1ab` predates this launcher.
The Finder app requires macOS 15 or later, one [native Python](#choosing-python-on-a-mac)
and Apple Command Line Tools or Xcode with Swift.

1. Double-click `Setup-MEGALODON-Mac.command` in Finder. If the checkout
   has no `.venv`, review the core installer prompt and type
   `INSTALL CORE EVALUATION` to proceed. If no developer tools are
   selected, setup offers the Terminal evaluation instead.
2. Setup builds, signs locally, checks and opens `MEGALODON.app`. Keep it
   beside this checkout's `.venv`. For quick access, drag the app to the
   Dock. Next time open the app directly. Setup will not replace it.
3. Choose **Open synthetic evaluation**. The app prepares 13 sample events
   and opens the browser once its own dashboard is listening. Check the
   address against the app, then choose **Show password** in the app.
   Enter only the temporary password in the browser. Keep it private.
4. Minimize the app to keep the dashboard running. **Open dashboard**
   returns to it. Closing the browser tab leaves it running. Choose **Stop sample**
   to end this sample or **Quit MEGALODON** to close the app as well.

After setup, stop the sample and choose [**Update MEGALODON…**](updating.md#macos-core-evaluation) to review the app and installed Mac tools. This requires the original Git checkout.

The launcher uses a local ad hoc signature. It has no notarization, login
item or background service. Stop if macOS blocks it. The sample starts
no capture or model. [Background version checks](macos-install-readiness.md#check-supporting-apps-in-the-finder-app)
are optional and off by default. To download signatures and establish
a private baseline separately, see [Prepare ClamAV and AIDE](macos-install-readiness.md#prepare-clamav-and-aide).

### Open the Mac core evaluation after setup

After guided setup finishes, double-click `Open-MEGALODON-Evaluation.command`
in the same reviewed checkout. Type `OPEN SYNTHETIC EVALUATION` to confirm.
The launcher creates a fresh synthetic sample in its own temporary folder
inside the checkout, checks the 13-event completion receipt, and starts the
read-only dashboard with sign-in and no automatic companion tools. Open
only the address printed after the dashboard starts. The password appears
in Terminal. Stop with Ctrl+C. Normal shutdown removes the temporary
folder and leaves existing data and settings alone.

Both the local app and this Terminal launcher try `127.0.0.1` on ports
8797 through 8806 in order. They leave existing listeners alone. To request
one specific port, run `./Open-MEGALODON-Evaluation.command --port 8798`
from the checkout. If the requested port is busy, the launch stops.

### Read the Mac sample dashboard

With either the local app or `Open-MEGALODON-Evaluation.command`,
you see a page for this synthetic run after sign-in. Compare the summary
with the ingestion receipt. Expect **13 stored sample events** and
normally **0 detections**.
Live monitoring is off. These numbers describe only the sample.

If the receipt is stale or disagrees with the summary, the page shows
**Sample totals unavailable**. It leaves the counts unknown instead of displaying zeros.
Confirm the browser address matches this launch, then stop and reopen
the sample if needed.

Use [Prepare your Mac](macos-install-readiness.md#mac-software-and-os-readiness-in-the-evaluation-dashboard)
to check optional software. This page skips the Linux HUD and its live
operations and history views. Running `megalodon dashboard` directly still
opens the standard dashboard.

### Finder script with a MEGALODON shield

Double-click `MEGALODON.command` to open the Mac dashboard directly in
your browser. Keep the shortcut beside `Open-MEGALODON-Evaluation.command`
in your reviewed, private installation to skip the folder picker. From
elsewhere, choose the folder where you completed Mac setup. Check the path
shown before continuing. An older installation without the Mac sample
view needs a fresh [Mac setup](#set-up-the-local-mac-app). Stop if macOS
blocks the script. Leave your security settings in place.

- **Start with Support** prepares the 13-event sample, runs the
  [Mac version checks](macos-install-readiness.md#check-supporting-apps-in-the-finder-app)
  in the background and tries to start a separate local Ollama server.
  These checks report tool availability. They do not start live sensors.
- **Dashboard Only** opens the same sample without starting helpers.
- **Cancel** exits before running the installation.

Sign in with the temporary password in Terminal. The shortcut tries ports
8797 through 8806 and opens only its own bound dashboard. Keep Terminal open.
**Control-C** ends the sample and stops only the Ollama child started here.
Closing the browser alone leaves the session running.

The optional server uses the CLI in `/Applications/Ollama.app` or the
native Homebrew formula. If port 11434 is busy, the shortcut leaves it
alone without probing the listener. If startup cannot be verified, the
dashboard can still open. The child uses a temporary home, requests
[local-only mode](https://docs.ollama.com/faq#how-do-i-disable-ollamas-cloud-features)
and binds to `127.0.0.1:11434`. Local clients can access and modify the
existing `~/.ollama/models` directory when present and unlinked. The
shortcut itself requests no model download or inference. It grants no
MEGALODON model authority, installs nothing and creates no login item.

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
