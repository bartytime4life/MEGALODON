# MEGALODON operator handbook

**Reading 18 alerts and zero temporary rules added.** Several alerts can describe one event. Review the time window, sensor gaps, policy eligibility and response receipt. Separate a recommendation, suppression or plan from an attempt. Check failures, confirmed application and expiry independently. Without outcome evidence the effect remains unknown. Alerts alone establish neither compromise nor safety. See the [Windows workstation visit](../windows/InstalledDesktopCheck.md#multi-component-workstation-visit).

**If MEGALODON feels slow**, open [local diagnostics](workstation-validation.md#measure-one-process-over-time). The default tests the report pipeline. To attribute cost, verify the installation and choose a process explicitly. Compare equivalent sessions and check sensor freshness alongside each result.

[Install](../INSTALL.md) · [Update](updating.md) · [Troubleshoot](#when-something-looks-wrong) · [Practice offline](#offline-practice) · [Learn in 15 steps](wiki/learning-path.md)

Choose the row that describes what is already on your screen. You can complete the first investigation with sample data and no AI. Stay in Demo or the core sample if you have no authority to inspect a live host.

**Multiple processes in Live PC** can be legitimate workers. Compare the active installation, launch source and role before treating them as duplicates. Check current CPU, RAM and disk coverage together. For a slow report, try diagnostic 13 on invented data. For a device snapshot, 14 requires permission. Use the built-in Findings explanation first. A running Ollama process alone cannot demonstrate a useful explanation.

## Review a suggested update

In Patch Center, match the local product, build and platform to the saved supplier advisory. Record when both were observed. A missing version, stale inventory or unclear affected range leaves applicability unknown. Record a recommendation separately from approval. Confirm an update with a fresh local version reading and a matching supplier fix range. Track rule versions independently. Never infer installation from a link, download or completed request.

## Find your starting point

| What you see | Next action | Evidence of progress |
| --- | --- | --- |
| Ubuntu desktop, first visit | [Install the private desktop](../INSTALL.md#linux-reference-desktop). Open Setup → Overview. | The HUD identifies its interpreter and the selected store. |
| Ubuntu already opens | [Identify the selected release](updating.md#linux-application-only). Save work before maintenance. | A new launch selects the intended release. Verify scheduled jobs separately. |
| Windows 11, no installation | Choose the [core sample](source-evaluation-setup.md) for a source check or [desktop Demo](windows-field-guide.md#desktop-only-setup) for a native window. | Core reports the prerequisite result. Demo displays fictional events and findings. |
| Windows Start already lists **Inspect packets** | [Read both shortcuts](windows-field-guide.md#check-both-shortcuts) before starting another setup. | Live and Inspect select one environment with different arguments. |
| Mac with a reviewed source folder | [Prepare the Finder app](source-evaluation-setup.md#set-up-the-local-mac-app). Keep the previous folder during evaluation. | Open the sample from the intended checkout twice. |
| A saved ARTEX report | [Compare the six sample rows](artex-findings-triage.md#review-evidence-side-by-side). | Explain the priority, the source claim and what still needs local confirmation. |
| Terminal only | In the prepared environment, run `python -m megalodon --help` and compare with the [platform guide](platform-baseline.md). | Help describes that interpreter's package. A different shell may select another copy. |

A checkout, package version, desktop receipt and running process answer different questions. See [build identity](current-state.md#which-build-am-i-reading). Setup instructions pinned to an older revision may open a different interface.

## First investigation

1. **Pick a source.** In Windows Demo, select **Findings** and compare with **Events**. For the Linux HUD use the [saved finding walkthrough](wiki/investigation-journeys.md). Record the mode and time window.
2. **Follow one observation.** Identify the signal, its source and what was retained. A repeated signature can span multiple events. A quiet interval may reflect limited collection.
3. **Separate the action.** Find a rule receipt if one exists. A request, an applied rule and a confirmed traffic outcome require separate evidence.
4. **Write a bounded conclusion.** Include one observation, one missing fact and one next check. If a record is missing, preserve the gap. Keep raw evidence private.

![Worked example. Twenty of 564 alerts remain in the recent window. There were zero recorded temporary rule additions.](../assets/docs/2026-12-23/evidence.svg)

### Why can there be alerts and zero blocks?

For TCP 22, [walk through a repeated alert](ssh-incident-review.md#follow-the-evidence). Keep boot receipts separate from desktop alerts. Check the time basis and source process before drawing a conclusion.

Consider a worked example with 564 alerts, 20 retained entries for SID 2001219 and zero rule additions. The last 20 entries describe potential SSH scanning. **544 earlier alerts are outside the window.** The fraction 20 ÷ 564 measures retention coverage, not detection accuracy. The count gives no attacker count, connection outcome or authentication result.

In the [Windows monitor source](../windows/Boot-Monitor.ps1), the alert count advances before eligibility is evaluated. The [rule importer](../windows/Refresh-BootRules.ps1) selects a narrow set of single-address outbound destination indicators. An SSH scan observation alone does not meet those conditions. The exact historical decision for each event is unavailable from the summary.

| Display or status field | What it measures | Common mistake |
| --- | --- | --- |
| `packets` and `dropped` | Decoded packets and capture drops reported by the sensor | Treating capture drops as firewall enforcement |
| `alerts` and `recent_alerts` | Counter and bounded recent records, at most 20 across all signatures | Assuming the last group describes the entire run |
| `blocks` and `active` | Temporary rule additions and rules currently active | Inferring how many packets Windows blocked |
| `feedChecked` and `feedPublished` | When the snapshot was checked and when the feed was published | Treating a successful check as evidence of fresh publisher data |
| `generation` | The selected snapshot identity | Comparing counters across reloads without checking for resets |

The retained time records when the monitor processed the observation. For historical investigations preserve both the original event time, if available, and collection time with UTC offsets. See the [evidence exercise](wiki/field-exercises.md).

## What you can use today

| Task | Available surface | Boundary |
| --- | --- | --- |
| Review a finding | [Linux HUD](gui-quick-start.md), [Windows Demo](windows-field-guide.md) | Sample events exercise a scenario. Native coverage depends on platform and collection. |
| Check another tool | [Companion cards](software-downloads.md#match-a-task-to-a-card) | A package, service, current receipt and useful output are separate checks. |
| Investigate intelligence | [Saved CVE records](cve-records.md), [integration guide](wiki/integrations-and-qwen.md) | Match the exact local product and version. Local MISP export grants no transmission authority. |
| Explain a conclusion | [Local AI boundaries](local-ai-integrations.md) | Runtime diagnostics and synthetic responses cannot authorize live analysis. General AI stays UNBOUND. |
| Plan a response | [Guardian requests](guardian.md) | Preserve the exact request and owner decision. A suggestion grants no authority. |
| Decide what to close first | [Exposure rank](exposure-rank.md) | It orders what `doors` and `vulns` already found. Check `partial` before trusting an empty list. |
| Review add-ons and mail | [Extensions check](extensions-check.md), [mail check](mail-check.md) | Extensions are compared with a baseline you reviewed. The mail check reads one saved message and never calls it safe. |
| Watch your own web site | [Trap trail](trap-trail.md) | A followed trail shows that a page was read and used. It cannot say by whom, and it only alerts. |
| Recover a file | [File restore](file-restore.md) | It needs current backup evidence and the exact plan's approval, and writes only to a new folder. No real backup has been restored yet. |
| Hand findings to another tool | [SIEM export](siem-export.md) | It writes a local file. Loading or sending the file is your own step. |
| Check installation health | [Workstation validation](workstation-validation.md) | Each OS, revision and environment needs separate evidence. |

The exposure rank, both reviews, the trap trail, file restore and SIEM export came after December 22. The [setup commands](../README.md#get-megalodon) include them since December 31. If you installed earlier, [update](updating.md) first. [What changed](../CHANGELOG.md).

**Proposed improvements** include a longer incident timeline, per-alert decision reasons, managed cleanup previews and an AI investigation workbench. No new background collection, automatic cleanup, model binding or firewall action comes with this handbook. Stage 0 remains offline. Release HOLD remains in effect.

## When something looks wrong

| Symptom | First check | Stop condition |
| --- | --- | --- |
| PowerShell cannot find a file | Check its actual name and folder with `Get-Item -LiteralPath` followed by the quoted path. | A download page or ZIP is a different artifact from a script. |
| Windows reports an unsigned script | Verify its origin and expected digest independently, inspect the code and follow local policy. | Stop on mismatch or enforced signing requirements. Leave machine policy intact. |
| Update finished but the window looks unchanged | Compare the desktop and rule results. Reopen from Start and check the revision. | Split shortcut targets or a recovery warning require review before relaunch. |
| Ubuntu says `install: missing file operand` | The shell ran its file utility. Use the [full manager command](updating.md#linux-application-only). | If the manager lacks that command, use its own help and identify the older build. |
| No current traffic | Check mode, source, time range and timestamp. Compare two readings. | A stale heartbeat, changed generation or unreadable snapshot leaves continuity unresolved. |
| Receipt is missing | Check destination, write access, selected source and whether a later check cleared the result. Reopen the exact file. | A tester writing a report cannot verify the application's Save action. |
| AI seems disconnected | [Check the runtime and saved selection](local-model-selection.md). Check the active hold separately. | Keep manual evidence review available. Never paste private logs into an external model. |

## Offline practice

Open [operator-lab.html](operator-lab.html) in a browser from your reviewed local checkout. GitHub's file view shows the source. The page uses a fixed example and manual answers. It reads no machine data, stores no answers and sends no requests. Print a copy before closing. A completed worksheet is a training record only.

## Ask for help

Record the platform and shell, selected build, mode, last successful step, expected result, observed result and first error category. Include a synthetic reproduction if possible. Remove usernames, paths, identifiers, screenshots of live sessions, raw logs, addresses and credentials before sharing. Use [the security policy](../SECURITY.md) for sensitive matters.

## Check a saved Windows measurement

Choose **15** in [local diagnostics](workstation-validation.md#review-an-existing-windows-visit). Check for synthetic data and missing CPU intervals before using the ranking. Compare the recorded build and hardware with the machine you intended to measure. Preserve rollback folders and check access before interpreting a blocked task.
