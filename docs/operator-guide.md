# MEGALODON operator handbook

**Reading 18 alerts and zero temporary rules added.** Several alerts can describe one event. Review the time window, sensor gaps, policy eligibility and response receipt. Separate a recommendation, suppression or plan from an attempt. Check failures, confirmed application and expiry independently. Without outcome evidence the effect remains unknown. Alerts alone establish neither compromise nor safety. See the [Windows workstation visit](../windows/InstalledDesktopCheck.md#multi-component-workstation-visit).

**If MEGALODON feels slow**, open [local diagnostics](workstation-validation.md#measure-one-process-over-time). The default tests the report pipeline. To attribute cost, verify the installation and choose a process explicitly. Compare equivalent sessions and check sensor freshness alongside each result.

[Install](../INSTALL.md) · [Update](updating.md) · [Troubleshoot](#when-something-looks-wrong) · [Practice offline](#offline-practice) · [Learn in 15 steps](wiki/learning-path.md)

Choose the row that describes what is already on your screen. You can complete the first investigation with sample data and no AI. Stay in Demo or the core sample if you have no authority to inspect a live host.

**Multiple processes in Live PC** can be legitimate workers. Compare the active installation, launch source and role before treating them as duplicates. Check current CPU, RAM and disk coverage together. For a slow report, try diagnostic 13 on invented data. For a device snapshot, 14 requires permission. Use the built-in Findings explanation first. A running Ollama process alone cannot demonstrate a useful explanation.

## Check my defenses

In an already open HUD, go to **Setup → Overview → System Health Center**.
Choose **Check my defenses**. For a first visit without sensors, use the
[practice incident and setup cards](setup-console.md#run-a-practice-incident).
The two results stay separate. Practice proves a fictional path only.

1. **Read the urgent finding first.** Guardian gives the reason, a possible
   alternative and one check from fixed rules. Match its reference to
   **Trace findings and incident IDs**. The reference is the full packet
   segment ID and detection row number. Count linked incident IDs, not alerts.
   [Stored findings](#first-investigation) keeps its filters. Its selected
   segment can move forward while an older finding remains in this check.
2. **Read the times.** The managed Linux HUD can show a committed detection
   before the shadow reader sees it. A packet notification counts fresh findings
   in a batch. It cannot identify a detection. **Awaiting review** can last
   more than an hour. Age includes any import delay. The writer checks its
   age threshold on a later write. Closing the browser cannot force a seal.
3. **Check the handoff.** After normal rotation and the next authorized
   response pass, repeat the check. **Reviewed** needs the full sealed segment
   in the completed cursor and a retained incident link for that detection.
   An unfinished ledger write, partial cursor or ambiguous segment cannot
   confirm the link. **Unconfirmed** can mean an older incident link aged out
   or the segment was created outside the reader's 24-hour window. Preserve
   those records for [timeline review](response-engine.md). Never force a
   rotation, open another writer or clear response state to speed up the display.
4. **Read gaps before drawing conclusions.** Check the newest two packet
   segments, up to 50 rows each. A quiet window covers only these rows.
   Drop counts belong to the entire capture session and can repeat across
   segments. Never add them together. The packet interval is the observed
   window, not an exact time for each loss. A recent pass can follow a gap.
   The last three missed intervals from the past day remain visible. Source
   coverage spans can include intervals when a check was not due.
5. **Check cost and action separately.** Live PC shows the last displayed
   process measurements. Check their age and disk coverage. The check duration
   excludes browser rendering. Follow any write failures in Storage. The
   dashboard requests no response. Distinguish suppressed, planned, attempted,
   failed and applied outcomes in their original receipts.

A check is a snapshot of the current account. A missing or unreadable review,
a different account running scheduled work or an unavailable collector leaves
coverage unknown. Retry after checking the existing service and storage status.
The dashboard's normal refresh and existing desktop notifications continue on
their own schedules. This check adds no poller. Closing it discards the result.
For rollback, stop using the two new controls and return to the previous
reviewed build through the [update guide](updating.md). Preserve evidence,
settings and pending ledger writes. No service installation is needed.

For AI readiness, see the [fictional Guardian comparison](guardian-advice.md).
Keep the [general shadow contract](local-ai-shadow-contract.md) separate.
A saved preference, READY reply, staged file and accepted runtime each answer
a different question. Tracking isolation evidence
[#750](https://github.com/bartytime4life/MEGALODON/issues/750),
an owner-machine staging receipt
[#732](https://github.com/bartytime4life/MEGALODON/issues/732),
cross-platform guide checks
[#1729](https://github.com/bartytime4life/MEGALODON/issues/1729)
and a timed, blinded human comparison
[#1419](https://github.com/bartytime4life/MEGALODON/issues/1419)
remains open. Keep the worked practice case out of the scored set.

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
| See who can become root | [Root access](root-access.md), [login keys](login-keys.md), [the map](ways-in.md) | Run them as root. Read `gaps` first: if it is not empty, the list is not complete. No open way seen is not proof of safety. |
| Notice password theft | [Credential watch](credential-watch.md#read-then-sent) | Both the credential and the egress watch must run. It alerts and blocks nothing. What was sent is not known. |
| Start with what is new | [Since you last looked](security-report.md#since-you-last-looked) | Only `megalodon report --looked` moves the mark. A check that did not run is "not checked". |
| Review add-ons and mail | [Extensions check](extensions-check.md), [mail check](mail-check.md) | Extensions are compared with a baseline you reviewed. The mail check reads one saved message and never calls it safe. |
| Watch your own web site | [Trap trail](trap-trail.md) | A followed trail shows that a page was read and used. It cannot say by whom, and it only alerts. |
| Recover a file | [File restore](file-restore.md) | It needs current backup evidence and the exact plan's approval, and writes only to a new folder. No real backup has been restored yet. |
| Hand findings to another tool | [SIEM export](siem-export.md) | It writes a local file. Loading or sending the file is your own step. |
| Check installation health | [Workstation validation](workstation-validation.md) | Each OS, revision and environment needs separate evidence. |

The exposure rank, both reviews, the trap trail, file restore and SIEM export came after December 22. The [setup commands](../README.md#get-megalodon) include them since December 31. If you installed earlier, [update](updating.md) first. [What changed](../CHANGELOG.md). The checkup, the root access checks, the map, the password theft alert and the report's list of what is new need a copy from January 2 or later.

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
