# Operator Guide

[Operator handbook](https://github.com/bartytime4life/MEGALODON/blob/main/docs/operator-guide.md) · [Practice cases](field-exercises.md) · [Compare platforms](learning-path.md)

**First check** · Name the window, source and time range. Match one finding to a retained observation before opening a report. An unavailable source belongs in the report as a gap.

## Start with the machine in front of you

| Platform | What to inspect | What to record |
| --- | --- | --- |
| Linux reference desktop | Setup → Overview → System Health Center → Check now | The result, affected tool and suggested next step. Check sensor activity separately. |
| macOS evaluation | Complete the software check before saving a local receipt. | Keep the receipt with the revision checked. A later check clears the previous result. |
| [Windows monitor](windows.md) | In Protection, compare the check and publication times. Press Enter on a repeated alert. | Record the retained count, time range and whether the window is full. Verify application updates separately. |
| Windows evaluation | Compare Setup → Apps with Installed apps. | Record which answers you supplied manually. Installation status remains unknown even for answered items. |

[Read the receipt limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/gui-quick-start.md) · [Compare builds](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#which-build-am-i-reading)

## Troubleshoot a missing result

**If the screen looks wrong**, first [identify the running copy](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md). For a missing finding, [check the recording](investigation-journeys.md). For an empty dashboard, [verify the audit read](https://github.com/bartytime4life/MEGALODON/blob/main/docs/workstation-validation.md). For a Mac sample, [check the launch mode](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md#which-mac-icon-should-i-open) before interpreting any counts.

**Reading a quiet interval** · [Traffic](https://github.com/bartytime4life/MEGALODON/blob/main/docs/horizon.md) covers twelve five-second intervals. A gap indicates missing data and the latest interval can be partial. Check the connection table and collection status before interpreting an empty map.

**Before adding optional software** · Use the [package inventory guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/open-source-review.md#what-the-inventory-covers) to distinguish what came with the wheel from tools installed separately. Check the specific computer before reporting a version as present.

**Which button do I need?** Use **Check presence** for a new observation and **Configure** to open settings. **Copy** prepares text. A confirmed **Install**, **Download** or **Start** can change the computer. [Button guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/hud-workflow.md#read-the-controls).

For saved metadata, use **Live network → Inspect packets**. In **Findings**,
choose **Inspect linked packet** and **Show conversation** when a compatible
record is available. Open a saved capture in Wireshark desktop to read packet
bytes. [HUD guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/hud-workflow.md) · [Findings scope](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md).

> [Findings walkthrough](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md#intrusion-detection) · [December 16 evidence and limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-16-status-and-evidence) · [December 6 coverage ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cybersecurity-coverage.md)

> Historical November 11 operator navigation basis: `main@418fa54474f3f77d0758e94aab5735a516d8c43b` (November 11, 2026, America/Chicago). [Current state and limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md) distinguishes code, host operation and acceptance. Historical evidence retains its own source pins.

The HUD combines evidence views with separately authorized local workflows. Read source, time, scope and action state before interpreting any display.

## Manage the app

To update only the managed Ubuntu app, select **Setup → Overview → Update center → Update MEGALODON**. Type **1** in the terminal, review the revision, then press **Y** to approve. If GitHub is still checking, reopen the prompt after the checks pass. Choose **Open Ubuntu assistant** only if you want the broader package options.

In **Setup → Overview → Desktop updates → Software maintenance**, choose a platform guide. On a managed Linux installation, right-click **MEGALODON** in the application menu to start **Update** or **Uninstall** in a terminal. For an older manager, first identify your copy. [Update instructions](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md) · [Removal and retained data](https://github.com/bartytime4life/MEGALODON/blob/main/UNINSTALL.md).

## Find the right workspace

| Workspace | Task | Interpretation limit |
| --- | --- | --- |
| HUD | Start at **Defense overview**, follow **Your next step**, inspect connections, atlas, resources and history; separately start configured background tools | Sensor context is separate from saved Findings; captured observations are not whole-network visibility or physical routes |
| Findings | Review source-labelled packet-detector results, admitted sensor alerts and pattern candidates; ask the rules-based Evidence assistant what was recorded and what remains unknown; request separate advice | Severity and model text are not attribution or action authority |
| Sensors | See background workflow status and bounded source summaries | Installed, running, supported and admitted data are distinct |
| Setup | Configure capture scope, storage, discovery, installed local models, apps and local sign-in | Saving settings and starting a workflow are different actions |
| Reports | Make, schedule, save and print local visual reports; use Advanced exports | Missing intervals remain missing; sensor and packet units remain separate |
| Evidence | Inspect audit, offline, reference and separately admitted sensor/model receipts | Sources need not share one snapshot or acquisition clock |
| Help | Read status vocabulary and safe next steps | Help text does not establish operational acceptance |

## Start with one useful task

**Your next step** uses the current validated local snapshot. Refresh when status
is unavailable or stale; **Resume view** resumes display polling. To collect new
packet observations, review capture settings and make that separate choice.
Saved evidence remains readable when capture is stopped. Current sensor
connection summaries can also be inspected without running packet capture.

**Review sensor observations** opens the connection lens for returned alert
context. **Review findings** opens the separate saved Findings queue. An empty
sensor window or no returned labels establishes neither safety nor complete
coverage. **Open reports** reads saved reports without creating one.

Expand **Supporting apps · optional tools and status details** only when you
need the duplicate app inventory. Start and its feedback stay outside that
disclosure. Use Tab to reach links and native disclosures, Enter to activate,
and the arrow keys within workspace tabs. The connection shortcut restores its
HUD workspace when returning through browser history after visiting Setup.

## Find a setting

Setup has six categories: **Overview**, **Traffic**, **Local AI**, **Apps**,
**Storage** and **Advanced**. **Overview → This computer → Check now** checks the
environment; **Observation details** holds the source and tool observations.
**Apps → Installed apps** keeps tool configuration together. Local sign-in,
installed tool directories and **Change data for the next launch** are in
**Advanced**. Manual IANA context lookup is in **Evidence → Reference Library**.

## Monitoring and geographic context

Choose the actual interface and use the explicit monitoring control. Saved background opt-in can resume finite capture sessions on later launches; errors stop retries. Stop monitoring revokes resumption. Status and ingestion receipts disclose failures and limits.

IP locations are approximate. The separately enabled location workflow downloads a bounded public database and queries this PC’s public internet address; those providers see the connection’s public address. Peer lookups use the local database. Unmapped peers stay in the roster. See [live connection atlas](https://github.com/bartytime4life/MEGALODON/blob/main/docs/live-connection-globe.md).

## Reports and history

History views are bounded pages; selected ranges and exclusions matter. Reports aggregate retained source segments rather than only the latest dashboard page. For sharing, select a saved report and review the UTC dates, counts and coverage before using **Save report summary · JSON**. Keep the full HTML, printouts, CSV and full JSON private. They can include addresses or AI model details. Daily/weekly scheduling runs with the local service, including one catch-up interval after downtime. Downloaded copies are outside managed retention. See [recording and reports](https://github.com/bartytime4life/MEGALODON/blob/main/docs/efficient-recording-reports.md).

## Local AI and actions

AI is optional; recorded facts and coverage remain inspectable without a model.
Choose an installed model through **Setup → Local AI**. Availability, loaded
allocation, a verified response and a failed latest attempt are distinct.
**Local learning paused** means no new observations are being learned; saved
reviews and a separately running explanation can remain available. Its controls
are under **Knowledge and automatic review**. An explanation or closed proposal
does not execute. Fixed inventory/scan workflows use configured scopes.
Containment has an expiring preview, a separate operator action, OS authorization
and a five-minute kernel timeout; affected unrelated connections can also be interrupted.

See [visual operations and defense](https://github.com/bartytime4life/MEGALODON/blob/main/docs/visual-operations-defense.md), [model selection](https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-model-selection.md), and [security boundaries](security-boundaries.md) before operating those controls.

Companion console navigation keeps the other application’s permissions and network behavior. Viewing a UI does not admit its telemetry. Never store credentials in a console URL.

The complete [dashboard operations runbook](../dashboard-operations.md) remains the detailed authority for endpoint behavior, storage admission and troubleshooting. The separate [PC Snapshot Console](https://github.com/bartytime4life/MEGALODON/blob/main/site/README.md) imports an address-free summary in tab memory and cannot operate this PC.

## Scan a folder for malware

```bash
megalodon malware check ~/Downloads
```

This runs ClamAV and your own YARA rules, then names each file that matched. It changes no file. Exit 0 means both scanners finished and nothing matched. Exit 1 means at least one match. Exit 2 means nothing matched but something was not looked at, so read `gaps`. No match does not show that a file is harmless. [Malware check](https://github.com/bartytime4life/MEGALODON/blob/main/docs/malware-check.md) · [Using the `megalodon` command](https://github.com/bartytime4life/MEGALODON/blob/main/INSTALL.md#run-megalodon-commands-in-a-terminal)

## Answer a guardian request

| You want to… | Run |
| --- | --- |
| Try it with synthetic findings | `megalodon guardian rehearse` |
| See what is waiting | `megalodon guardian status` |
| Read the real target and get the approval command | `megalodon guardian show REQUEST` |
| Refuse it for a day | `megalodon guardian deny REQUEST` |
| Undo an action | `megalodon enforce list`, then `megalodon enforce undo ID` |
| Stop all requests | `megalodon guardian disable` |

An assistant agreeing with a finding does not make the finding right. Read the target before you approve. [Set up guardian requests](https://github.com/bartytime4life/MEGALODON/blob/main/docs/guardian.md#what-you-do)

## Trace evidence before choosing a response

Open a qualified finding to inspect its linked stored event and ingestion run.
Read event time, detection time and projection time separately; a completed run
does not establish a live sensor. The inspector is bounded to linked records
in the returned page.

**Setup → Apps → Host security and threat context** offers explicit Lynis/AIDE and
reference-refresh workflows. Audit suggestions, changed files, baseline state
and cached indicator matches remain separate from qualified network findings.
See [the current host-security guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/host-security.md).

## Review host findings

[Host report and guided review](https://github.com/bartytime4life/MEGALODON/blob/main/docs/security-report.md) covers
`megalodon report` and `megalodon review`. The report displays saved findings,
check failures and coverage gaps where available. It can render successfully with a
verdict requiring action. Guided review requests confirmation before a supported
command. Check the account and the last observation time before acting.

## Recovery evidence and current technical detail

Setup now includes read-only recovery readiness and separately pinned external
backup/isolated-test receipts. The validator opens no backup and runs no test;
host restoration remains unavailable and `restore_eligible` is false. AIDE,
dated reference context and AI commentary cannot change that boundary.
[Receipt contract](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/host-backup-evidence.md) and
[technical deep dive](technical-deep-dive.md#recovery-evidence-without-a-restore-engine).

[Visual assets and provenance](visual-assets.md).
