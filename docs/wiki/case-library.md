# Twenty cases for an operator review

[Practice six decisions](decision-lab.md) · [Performance lab](https://github.com/bartytime4life/MEGALODON/blob/main/docs/performance-lab.md) · [View the screens](visual-tour.md) · [Evidence index](evidence-index.md)

Use this page with a saved report or a fictional worksheet. No live capture, installation, enforcement or model connection is required. Each case separates the observation from the conclusion a second reviewer could defend. The scenarios are teaching examples unless a study or measurement is explicitly named. They describe the [December 27 review snapshot](https://github.com/bartytime4life/MEGALODON/tree/a4fa661f33ae201f599558220e61e7e81708e8c5). The guide links follow main, so check the revision before comparing an older installation.

| Start with | Cases | Question |
| --- | --- | --- |
| [Alert evidence](#alert-evidence) | 1–5 | What did the sensors see? |
| [Resource costs](#resource-costs) | 6–10 | What work bought useful evidence? |
| [Installation identity](#installation-identity) | 11–15 | Which build and component ran? |
| [Claims and uncertainty](#claims-and-uncertainty) | 16–20 | How much can we conclude? |

## Alert evidence

### 1. Hundreds of warnings, zero blocks

A fictional dashboard lists 557 warnings and zero recorded blocks. A rule match can produce a finding even when no response is requested. Trace one item from its rule through the decision to its recorded action. A plan, suppression or failed attempt cannot be counted as an applied block. If the action link is absent, leave that item unresolved. The screen alone cannot establish 557 separate incidents or a broken firewall.

[Read the action states](https://github.com/bartytime4life/MEGALODON/blob/main/docs/engineering-atlas.md#read-the-audit-trail) · [Incident timeline](https://github.com/bartytime4life/MEGALODON/blob/main/docs/incident-timeline.md)

### 2. Several SSH alerts within minutes

In the [sanitized SSH study](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ssh-incident-review.md), the installed rule counted five matching events in 120 seconds. Retransmissions could contribute. Source samples showed clients awaiting a handshake. The observation supports repeated attempts to establish a connection. It cannot establish authentication, a password attempt or a successful login.

### 3. A client keeps retrying

In the same study a saved connection timed out every 60 seconds, while some warnings were roughly 160 seconds apart. A threshold, missing records or clock differences can change the apparent interval. Check the application history and the period covered by both clocks. The diagnostic omitted the destination, so attributing every alert to that application remains unjustified.

[Compare the original observations](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ssh-incident-review.md#a-sanitized-investigation) · [PR #1756](https://github.com/bartytime4life/MEGALODON/pull/1756)

### 4. Two sensors report the same count

Two columns show ten warnings each. The same sender could be visible twice or each sensor could have seen ten different events. Check source identity, period, rule revision, retained endpoints and whether the timestamp describes observation or processing. If any identifier needed for matching is missing, report the two totals separately.

[Study the shared-feed counterexample](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ssh-incident-review.md#can-the-desktop-safely-reuse-boot-observations)

### 5. A report contains a long blank area

A day has 48 half-hour bins. If 36 contain at least one channel and 20 contain multiple channels, 16 contain exactly one and 12 are empty. The counts cannot distinguish 12 isolated gaps from a continuous six-hour gap. Inspect the ordered bins, then check retention, filters and collector windows before reporting an outage.

[Compare channel histories](https://github.com/bartytime4life/MEGALODON/blob/main/docs/efficient-recording-reports.md#compare-sensor-histories)

## Resource costs

### 6. Can the desktop reuse boot data?

The [feed comparison](https://github.com/bartytime4life/MEGALODON/blob/main/docs/performance-lab.md#resource-accountability) timed 250 synthetic alerts. In the second observation, binary transfer preparation and validation used 15.643 ms median CPU versus 11.008 ms for two parses. Even the faster 9.481 ms same-process control omitted transport. Keep independent collection until a comparison also preserves timing, attribution and gaps when one producer fails.

### 7. High PC CPU with the dashboard open

Whole-PC load rises while a report is visible. That correlation cannot identify the consumer. Compare CPU seconds for the browser, desktop and inspection workers over equal windows on the same clock. Mark a restarted process as a new interval. If a worker counter is unavailable, report the gap rather than assigning all remaining load to it.

[Windows counters](https://github.com/bartytime4life/MEGALODON/blob/main/windows/megalodon_windows/resources.py) · [Resource measurement change](https://github.com/bartytime4life/MEGALODON/pull/1754)

### 8. Too many background processes

A launcher, a browser worker and an optional sensor may appear together. Record each process's purpose, start time, lifetime and source contribution. Distinguish a short-lived dependency check from continuously growing worker counts. A process list alone cannot establish duplication. Preserve the existing protections during comparison.

[Background roles and limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/background-tools.md) · [Component matrix](https://github.com/bartytime4life/MEGALODON/blob/main/docs/resource-accountability.tsv)

### 9. Memory rises after repeated navigation

Compare browser heap after equal groups of view changes with the same fixture and selection. A one-time cache fill and growth after every revisit have different implications. Count retained rows, timers and active requests alongside heap. [PR #1751](https://github.com/bartytime4life/MEGALODON/pull/1751) changed the network panel. It does not establish a stable long-running memory limit on an owner's PC.

### 10. Findings keeps refreshing in the background

The [Findings scheduler](https://github.com/bartytime4life/MEGALODON/blob/main/megalodon/dashboard_findings.py) waits three seconds after a visible read before the next ordinary poll. Separate an earlier request finishing from a new hidden request starting. On return, verify the first visible result and whether a second timer appears. A quiet hidden view followed by stale visible results fails the comparison.

[Polling change](https://github.com/bartytime4life/MEGALODON/pull/1676) · [Comparison plan](https://github.com/bartytime4life/MEGALODON/blob/main/docs/performance-lab.md#engineering-priorities-for-a-separate-change)

## Installation identity

### 11. The database keeps growing

Compare equal intervals, event volume, detailed rows, compacted rows and exported copies. In the [October audit](https://github.com/bartytime4life/MEGALODON/blob/main/docs/benchmarks/repository-audit-compaction.json), 50,000 records were represented in 540,672 bytes after compaction. Reduced detail changes what later queries can establish. Keep the original evidence intact while reviewing [retention and compaction](https://github.com/bartytime4life/MEGALODON/blob/main/docs/compact-history.md).

### 12. Two shortcuts show different features

Compare the running process revision with the targets and local revision receipts for both shortcuts. A renamed shortcut can still point to an older copy. Record which launch opened each window. Keep both copies until the active data location and rollback path are known.

[Windows shortcut check](https://github.com/bartytime4life/MEGALODON/blob/main/docs/windows-field-guide.md#check-both-shortcuts) · [Identify an installation](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md)

### 13. Windows setup passed but protection is unknown

A prerequisite check, a working Demo screen and an installed monitor answer different questions. Identify the mode before comparing the rule date with the active process. The [Windows guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/windows-field-guide.md) separates app updates from rule updates. A validated rule set cannot prove the adapter supplied events during the interval.

### 14. A Mac shortcut asks for a folder

The [Mac launcher guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md#which-mac-icon-should-i-open) distinguishes the setup command, Finder app and browser shortcut. A detached command can lose its checkout context. Check the shortcut's location against the prepared checkout before assuming setup failed. Keep Gatekeeper enabled. Record a native result separately from a source inspection.

### 15. Ubuntu shows a guide instead of an install control

The [Zeek setup guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/zeek-hud.md) identifies a build difference. A copy installed before December 31 can offer instructions only, while later source includes a build option. Check the running revision and whether an existing tool is already detected. A recognized executable leaves sampler configuration and coverage open.

## Claims and uncertainty

### 16. A local model is listed but provides no analysis

The saved selection, runtime availability and completed reply test are separate observations. Match the saved model to the latest result. A fixed reply establishes one exchange only. Even a successful test leaves general AI UNBOUND.

[Readiness walkthrough](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ollama-response-test.md) · [Binding contract](https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-model-binding.md)

### 17. Save local receipt appears to do nothing

Check Downloads for a new, completed file and compare it with **Preview or copy JSON** before reloading. If needed, use **Select receipt JSON** and copy the full preview to a new private file. Record manual recovery separately. [Check the saved file](https://github.com/bartytime4life/MEGALODON/blob/main/docs/gui-quick-start.md).

A fresh Mac check clears the old receipt even if the new check fails. Windows can save a partial manual review after one answer. Neither receipt identifies a unique run or proves a sensor ran.

### 18. A patch is listed, but was it applied?

A supplier advisory, an installed package version and an update history entry describe different events. Compare product, edition, architecture and version using a dated inventory. Mark a missing provider unavailable. The [Windows kit](https://github.com/bartytime4life/MEGALODON/blob/main/docs/windows-maintenance-kit.md) performs no installation. A suggested replacement needs a separate post-update observation.

### 19. A later stage has no findings

An incident begins at 09:00. The first retained check for a later stage ran at 09:10. The initial ten minutes remain unknown for that check. Record the check's first covered interval and the specific visibility gap. A current policy cannot retroactively establish what ran.

[Understand stage coverage](https://github.com/bartytime4life/MEGALODON/blob/main/docs/attack-stages.md) · [Practice the review](decision-lab.md)

### 20. The report looks quieter after an update

Before calling the change an improvement, compare the running builds, rule revisions, eligible hours, filters, sensor health and retention. If the later report covers half as much time, start with the overlapping interval. Even matching windows require comparable rules. Report which measurements changed, which remained comparable and what would resolve any gap.

[Compare installed copies](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md) · [Check reporting limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/efficient-recording-reports.md#report-evidence-and-limits)

## Hand off the conclusion

Write five lines for a second reviewer. Give the build and interval, unit counted, source and coverage, observed outcome, and the smallest missing check that could change the conclusion. Omit private device identities. [Return to the lessons](learning-path.md) or [review the evidence index](evidence-index.md).
