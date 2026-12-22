# Windows 11 field guide

[Core evaluation](source-evaluation-setup.md) · [Monitor installer](../windows/WINDOWS-MONITOR.md) · [Update guide](updating.md) · [Open work](field-review-2026-12-22.md)

## Choose what you want to run

![Four Windows paths. Core checks source, the desktop uses a private environment, Update Now checks rules, and a local prototype also checks the app.](../assets/docs/2026-12-22/windows-updates.svg)

| Goal | Starting point | What changes |
| --- | --- | --- |
| Check prerequisites | Standard CPython 3.13, ordinary Command Prompt, reviewed source folder | The check below reads prerequisites. A passing check leaves native desktop acceptance open. |
| Try the desktop with synthetic data | Ordinary 64-bit Windows PowerShell in the repository root | Desktop-only setup installs a private Python 3.14.11 environment and Start menu entry. Open **Demo**. |
| Use optional protection | Review [requirements and consent](../windows/WINDOWS-MONITOR.md#one-installation-command) before choosing this route | Optional Suricata 8.0.9, Npcap 1.90, boot monitoring, daily ET Open checks, scoped containment and Defender configuration have separate effects. |
| Review an existing installation | Start menu → MEGALODON → Live → Protection | Check the feed, validation result and alert history separately. Opening Live reads host information. Use Demo for synthetic practice. |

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
| Python looks for `System32\tools` | Check the first two commands above. A parent folder containing several checkouts is also too high. Leave System32 untouched. |
| `'C:\Program' is not recognized` before you type | Start plain Command Prompt from Explorer. Inspect the old shortcut's target and arguments for a missing startup script or an unquoted file name. The core check needs no Visual Studio prompt. |
| `'~' is not recognized` | The Linux manager and shell scripts in the update guide belong to Linux. Use the Windows routes on this page. |
| Prerequisites found, native desktop support unestablished | The check succeeded. Pick the core launcher for a sample or the separate monitor route below. |
| `py` cannot find 3.13 | Check the interpreter with `py -3.13 -V`. The monitor's private 3.14 runtime serves a different installation. |

## Desktop-only setup

For a first desktop evaluation, review the installer and open ordinary Windows PowerShell in the same source folder. The command downloads dependencies and creates a per-user installation.

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\windows\Install-MEGALODON.ps1
```

Start **MEGALODON** from Start. Confirm Demo opens, close it and reopen it. Record any differing behavior before adding optional components. On an existing protected machine, desktop-only setup can change the main shortcut to Demo while leaving the inspection shortcut on an older environment. Record both targets before changing anything.

## Read three independent results

1. **Application.** Check the Start menu shortcut's Target and arguments. A Git pull updates the folder you pulled into. The installed monitor runs a private copy. Compare the shortcut before and after setup, then reopen from Start. The package version alone cannot identify a commit.
2. **Rules.** At [d1ccd0d](https://github.com/bartytime4life/MEGALODON/tree/d1ccd0d65f235342df1ac86b6b17872edcd2e5ed/windows), **Live → Protection → Update Now** requests an ET Open check through the installed privileged refresher. **Already current** means validation succeeded with unchanged contents. The publisher time can be older than today's check. A failed refresh leaves the previous snapshot in place. Check its age separately. The boot monitor picks up validated changes. Restart any separate inspection session to load new rules.
3. **Observations.** Select a grouped alert and press Enter. The time belongs to the newest retained match. Ten bars divide the displayed span. If all 20 retained alerts are present, older matches may have fallen out. A current listener, an alert, an applied firewall rule and a confirmed block answer different questions.

## Local combined updater

One Windows installation has a separate prototype. Its Protection hint explicitly mentions the app and ET Open. The two jobs can finish in either order. The app job checks GitHub as the ordinary user. Windows consent applies to the rule job. The scheduled check still refreshes rules only. The prototype depends on files outside this repository and its two existing Start menu shortcuts.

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
- **Before removal**, read [Stopping background protection](../windows/WINDOWS-MONITOR.md#stopping-background-protection). Closing the window leaves background tasks running. The stop script disables three product tasks and removes temporary product rules. Defender policy and Npcap remain independently managed.

## Path to a supported update

Track [#1701](https://github.com/bartytime4life/MEGALODON/issues/1701) for packaging, separate status messages, ordinary-user staging, concurrent clicks, failed downloads, restart, rollback and removal. Verify the new version on a clean machine and an upgrade, including keyboard access and scaled displays. Keep [#1254](https://github.com/bartytime4life/MEGALODON/issues/1254) for native core receipts covering ACLs, SQLite, process cleanup and browser behavior. Neither result substitutes for the other.
