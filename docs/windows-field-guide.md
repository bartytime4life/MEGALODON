# Windows 11 field guide

If setup keeps adding copies or tasks are invisible, run the [Windows workstation visit](../windows/InstalledDesktopCheck.md#multi-component-workstation-visit) with consent. Review backup links, installation receipts and scheduler visibility before considering repairs. Leave scheduled tasks alone.

**Unknown installed build** means the launcher could not establish a revision. A missing, empty, malformed or oversized build receipt cannot confirm a repeated setup. Preserve the installation and compare the running F1 build with the selected shortcut. If an update has locked the receipt, let it finish before retrying. Never edit a receipt to make a version match.

**Missing script or duplicate download?** Use [the desktop check instructions](../windows/InstalledDesktopCheck.md) to verify the selected copy before interpreting its activity. For [diagnostics](workstation-validation.md#measure-one-process-over-time), compare the displayed tools folder to that checkout. Extract all files together. If policy blocks a script, stop and retain the policy and all copies.

In **Findings**, search for **2001219**. Open **Sensor records** in a desktop SSH group to inspect each retained match. If timing is uncertain, follow the [clock and recovery checks](ssh-incident-review.md) before comparing intervals.

[Core evaluation](source-evaluation-setup.md) · [Monitor installer](../windows/WINDOWS-MONITOR.md) · [Update guide](updating.md) · [Open work](field-review-2026-12-22.md)

## What the window looks like

![The Windows HUD in Demo mode. A sample PC sits at the center of lines to made-up addresses, beside a briefing that says this is sample data.](../assets/docs/client/windows-hud.jpg)

The window has the same eight rooms as the Linux HUD: **HUD**, **Findings**, **Sensors**, **Setup**, **Reports**, **Evidence**, **INTEL** and **Help**. A ninth, **Guardian**, [advises you](guardian-advice.md) on what was found and sets decoy files as traps. **Demo** shows made-up data. **Live** reads this PC. **INTEL** has the same world incident map, security news and website list as Linux, once you press **Turn on security feeds**. Start with `--classic` to use the older window.

<details>
<summary><strong>See Findings and Help</strong></summary>

![Findings in Demo mode. A made-up DNS tunneling finding is open, with a plain-words explanation and a first step.](../assets/docs/client/windows-findings.jpg)

![Help in Demo mode. Six tasks, then a table of what the Linux version has that Windows does not.](../assets/docs/client/windows-help.jpg)

</details>

These pictures show Demo mode from source [`59b5952`](https://github.com/bartytime4life/MEGALODON/commit/59b5952), drawn in a Linux browser with test stand-ins for Windows. They show the design. They are not a Windows test result.

## Choose what you want to run

**In this source version** select **Help** or press **F1** in the Windows monitor. Demo explains the fictional sample. Live explains collection gaps, counters and updates. For earlier installations use this page.

**Already installed?** Open [the shortcut check](#check-both-shortcuts) first. The [packaged updater](#packaged-desktop-updater) is in source `daaa9858`. The README install version `1893b45e` includes it. The [earlier diagram](../assets/docs/2026-12-22/windows-updates.svg) and copies from `0a23b800` show older behavior. Older builds can still have a rules-only button.

![Two results. Review the app revision and reopen from Start. Separately check rule validation and feed dates.](../assets/docs/2026-12-23/updates.svg)

| Goal | Starting point | What changes |
| --- | --- | --- |
| Check prerequisites | Standard CPython 3.13, ordinary Command Prompt, reviewed source folder | The check below reads prerequisites. A passing check leaves native desktop acceptance open. |
| Try the desktop with synthetic data | Ordinary 64-bit Windows PowerShell in the repository root | Desktop-only setup installs a private Python 3.14.11 environment and Start menu entry. Open **Demo**. |
| Use optional protection | Review [requirements and consent](../windows/WINDOWS-MONITOR.md#one-installation-command) before choosing this route | Optional Suricata 8.0.9, Npcap 1.90, boot monitoring, daily ET Open checks, scoped containment and Defender configuration have separate effects. |
| Review an existing installation | Start menu → MEGALODON → Live → Sensors | Check the feed, validation result and alert history separately. Opening Live reads host information. Use Demo for synthetic practice. |

## Repeat app-only setup

If you choose GitHub from an extracted ZIP and a build receipt exists, setup checks main first. On a match choose N to avoid downloading the checkout or Y for an intentional rebuild. If the downloaded source no longer matches the checked revision, leave the existing copy in place and review main before retrying. Matching text cannot certify the installed files. The updater and protection setup retain their own checks.

## Check both shortcuts

Use ordinary **Windows PowerShell** in any folder. This reads the current user's Start shortcuts and local receipt. It launches nothing. Compare the two rows locally. Paths can contain your username.

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $menu = [Environment]::GetFolderPath('Programs')
    $shell = New-Object -ComObject WScript.Shell
    $root = Join-Path $env:LOCALAPPDATA 'MEGALODON'
    foreach ($name in 'MEGALODON', 'MEGALODON - Inspect packets') {
        $path = Join-Path $menu "$name.lnk"
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) {
            Write-Host "$name shortcut missing"
            continue
        }
        $link = $shell.CreateShortcut($path)
        $target = $link.TargetPath
        if ($target -notmatch ('^' + [regex]::Escape($root) + '\\(windows-core\.[0-9a-f]{32})\\\.venv\\Scripts\\pythonw\.exe$')) {
            Write-Warning "$name has an unexpected target. Review it before launch."
            continue
        }
        $folder = $Matches[1]
        $pkg = Join-Path $root "$folder\.venv\Lib\site-packages\megalodon_windows"
        $receipt = Join-Path $pkg 'desktop-revision.txt'
        $revision = 'Unknown or manual'
        if (Test-Path -LiteralPath $receipt -PathType Leaf) {
            $value = (Get-Content -LiteralPath $receipt -Raw).Trim()
            if ($value -cmatch '^[0-9a-f]{40}$') { $revision = $value }
        }
        [pscustomobject]@{
            Shortcut = $name
            Copy = $folder
            Arguments = $link.Arguments
            TargetPresent = Test-Path -LiteralPath $target -PathType Leaf
            UpdaterPresent = Test-Path -LiteralPath (Join-Path $pkg 'Update-Desktop.ps1') -PathType Leaf
            Revision = $revision
        }
    }
}
```

- **Demo only** may have a single launcher with `-I -B -m megalodon_windows`. The inspection shortcut is optional.
- **Protected desktop** expects one copy, both targets present, the main arguments ending in `--live` and the second in `--inspect`. If the folders differ, stop before running setup. See [recovery](#recovery-and-removal).
- **Manual or unknown** leaves the revision unverified. An updater file alone cannot make an archive installation eligible. Check the running revision in the app separately.
- **Multiple folders** can include rollback targets, manual copies and interrupted staging. Keep any referenced by processes, saved shortcuts or tasks. An unresolved shortcut leaves classification open. Never select a folder for removal by age alone.

## Start from the right folder

In File Explorer, open the folder containing **pyproject.toml**, **tools**, **windows** and **Start-MEGALODON-Evaluation.cmd**. Type `cmd` in the address bar and press Enter. Run these lines in that Command Prompt after the [source and permission checks](platform-baseline.md#5-w1-windows-installation-and-evaluation).

```bat
cd
dir pyproject.toml tools\source_evaluation_setup.py
py -3.13 -I -B "tools\source_evaluation_setup.py" --check
```

If the folder is elsewhere, use `cd /d "D:\Reviewed source\MEGALODON"` with your actual path. The quotes keep spaces together. The drive switch matters if the checkout is on another drive.

| What you see | What to do |
| --- | --- |
| `sh` is not recognized | Use the reviewed Windows checkout and `Start-MEGALODON-Evaluation.cmd` for the core sample. A Mac `.command` launcher belongs in Finder. |
| PowerShell says the argument to `-File` does not exist | Verify the exact filename and working folder with `Get-Item -LiteralPath .\windows\Install-MEGALODON.ps1`. Extract the archive first. |
| Script is unsigned or blocked by policy | Stop. Review the file and its source. Check `Get-ExecutionPolicy -List` with the workstation owner. Respect enforced signing requirements. |
| A wrapper reports an existing protection installation | Check the two shortcuts above. A shortcut alone cannot prove the background tasks are running. Preserve it. |
| Python looks for `System32\tools` | Check the first two commands above. A parent folder containing several checkouts is also too high. Leave System32 untouched. |
| `'C:\Program' is not recognized` before you type | Start plain Command Prompt from Explorer. Inspect the old shortcut's target and arguments for a missing startup script or an unquoted file name. The core check needs no Visual Studio prompt. |
| `'~' is not recognized` | The Linux manager and shell scripts in the update guide belong to Linux. Use the Windows routes on this page. |
| Prerequisites found, native desktop support unestablished | The check succeeded. Pick the core launcher for a sample or the separate monitor route below. |
| `py` cannot find 3.13 | Check the interpreter with `py -3.13 -V`. The monitor's private 3.14 runtime serves a different installation. |

## Desktop-only setup

From a reviewed source folder, double-click **Setup-MEGALODON-Windows.cmd**, type **2** and press Enter. A ZIP installation asks whether to fetch current `main` from GitHub. Answer **N** to use the reviewed folder. A Git checkout uses the local copy directly. Later, **Start-MEGALODON-Windows.cmd** or the [desktop icon](../windows/WINDOWS-MONITOR.md#starting-megalodon-and-its-support-apps) opens the app.

If Windows refuses a script, stop. Leave download protections and script policy intact. Ask the workstation owner for an approved copy. The command below is an alternative entry point for an approved installation, subject to the same signing requirements.

For a first desktop evaluation, review the installer and open ordinary Windows PowerShell in the same source folder. The command downloads dependencies and creates a per-user installation.

```powershell
powershell.exe -NoProfile -File .\windows\Install-MEGALODON.ps1
```

Start **MEGALODON** from Start. Confirm Demo opens, close it and reopen it. Record any differing behavior before adding optional components. On an existing protected machine, desktop-only setup keeps Live and moves both shortcuts to the new copy. Setup files from before this change could switch the main shortcut to Demo. Record both targets before changing anything.

## Read three independent results

1. **Application.** Check the Start menu shortcut's Target and arguments. A Git pull updates the folder you pulled into. The installed monitor runs a private copy. Compare the shortcut before and after setup, then reopen from Start. The package version alone cannot identify a commit.
2. **Rules.** At [d1ccd0d](https://github.com/bartytime4life/MEGALODON/tree/d1ccd0d65f235342df1ac86b6b17872edcd2e5ed/windows), **Live → Protection → Update Now** requests an ET Open check through the installed privileged refresher. **Already current** means validation succeeded with unchanged contents. The publisher time can be older than today's check. A failed refresh leaves the previous snapshot in place. Check its age separately. The boot monitor picks up validated changes. Restart any separate inspection session to load new rules.
3. **Observations.** Select a grouped alert and press Enter. The time belongs to the newest retained match. Ten bars divide the displayed span. If all 20 retained alerts are present, older matches may have fallen out. A current listener, an alert, an applied firewall rule and a confirmed block answer different questions.

## Packaged desktop updater

Open **Setup** and read the first eight characters of the running version under Updates (in the classic window, **Live → Protection**). **Manual** means the app needs a reviewed setup to change versions. For automatic checks the installer needs a clean local `main` checkout with the official GitHub HTTPS origin and Git for Windows at `%ProgramFiles%\Git\cmd\git.exe`. Archive and modified installations can still check ET Open with protection installed.

1. Choose **Update now**. The desktop contacts the public GitHub repository. The installed rule refresher requests its usual Windows consent separately. Declining either request leaves the other job running.
2. Review the exact running and offered commits before approving the app. The offer follows `main`, which can contain unreleased work. A Git commit check establishes revision and ancestry only. This path has no signed release artifact or independent build attestation. Decline if you cannot review the change.
3. The updater fetches a fresh copy under your local app folder, refuses a changed offer or unrelated history, then builds in a new environment using the private Python runtime and PyPI build dependencies. It checks dependencies and Demo before changing shortcuts. It leaves your source checkout, drivers, boot tasks and protected scripts alone.
4. Wait for both results. Reopen from Start and compare the displayed revision with the offer. A successful app update does not restart the running window. Scheduled checks remain rules-only.

The updater saves the previous links under `%LOCALAPPDATA%\MEGALODON\desktop-backup.<id>`. A failed shortcut switch attempts to restore the original files. After a crash or a recovery warning, compare both shortcut targets and arguments with the saved copies before reopening. Keep the prior environment. A power interruption between writes still needs a recovery drill.

### When the update stops

| Result | Next check |
| --- | --- |
| App already current | Compare the running revision and intended offer. Check rules separately. |
| App needs Git for Windows | Verify the documented Git path. Keep the current copy. |
| App history differs | Stop and review the offered revision and source ancestry. |
| App setup failed | Use the ordinary account. Preserve the previous copy and first error category. |
| App shortcut recovery needed | Compare saved targets and modes before reopening. Preserve the backup folder. |
| Feed validated, alerts still appear | [Compare counters and scope](operator-guide.md#why-can-there-be-alerts-and-zero-blocks). A validation result describes the ruleset. |

## Local combined updater

An earlier local prototype used an external script and two existing shortcuts. The packaged candidate above ships its own update worker. The following examples apply to both versions.

| App result | Rule result | Next action |
| --- | --- | --- |
| Already current | Validated | Record the app revision and rule check time separately. |
| Updated | Canceled or failed | Reopen from Start to use the staged app. Review the rule message and retry the rule check when ready. |
| Failed | Validated | Keep the working app. Check Git access, the checkout branch and local changes. Preserve edits before retrying. |
| Updated | Validated | Reopen the app and verify both shortcuts. Check a separate inspection session independently. |

**Evidence from one existing installation.** The base was `d1ccd0d` with a local UI addition. Ten default monitor tests passed and four opt-in tests were skipped. Three separate tests exercised the button, app failure and rule cancellation with simulated results. A live GitHub check returned “App already current” with the rule job stubbed out. There was no simultaneous live two-job upgrade, fresh-install qualification or independent acceptance. The local scripts are absent from a stock download.

## Recovery and removal

- **Before upgrading**, record the source revision, runtime, launch mode and both shortcut destinations privately. Keep the working environment and history. Redact account names, full paths, addresses and event data from public reports.
- **After an interruption**, compare targets before launching either shortcut. Check Demo on the prior known working copy. The [incomplete staging test](../windows/WINDOWS-MONITOR.md#validation-and-limitations) exercises a synthetic relaunch only. Treat shortcut recovery, protected tasks and driver removal separately.
- **To remove it**, follow [Windows desktop and protection](../UNINSTALL.md#windows-desktop-and-protection).
- **Before removal**, read [Stopping background protection](../windows/WINDOWS-MONITOR.md#stopping-background-protection). Closing the window leaves background tasks running. The stop script disables three product tasks and removes temporary product rules. Defender policy and Npcap remain independently managed.

## Path to a supported update

Track [#1701](https://github.com/bartytime4life/MEGALODON/issues/1701) for packaging, separate status messages, ordinary-user staging, concurrent clicks, failed downloads, restart, rollback and removal. Verify the new version on a clean machine and an upgrade, including keyboard access and scaled displays. Keep [#1254](https://github.com/bartytime4life/MEGALODON/issues/1254) for native core receipts covering ACLs, SQLite, process cleanup and browser behavior. Neither result substitutes for the other.
