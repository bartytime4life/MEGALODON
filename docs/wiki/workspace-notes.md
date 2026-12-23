# Workspace notes and earlier editions

This was the Wiki's front page until December 23, 2026. It keeps the dated notes, diagrams and source links from earlier editions. New here? Start at the [Wiki home](https://github.com/bartytime4life/MEGALODON/wiki).

![MEGALODON operator field guide](https://raw.githubusercontent.com/bartytime4life/MEGALODON/9ea3bbf34cceff98ed9bbe69b8c40df341e7689f/assets/docs/2026-12-23/guide.svg)

| Start | Investigate | Practice |
| --- | --- | --- |
| [Choose the right launcher](quick-start.md) | [Read alerts and rule counts](field-exercises.md) | [Follow the 15 lessons](learning-path.md) |
| [Update Windows](windows.md) | [Trace a finding](investigation-journeys.md) | [Record a workstation visit](field-exercises.md#record-a-workstation-visit) |
| [Choose supporting apps](https://github.com/bartytime4life/MEGALODON/blob/main/docs/software-downloads.md) | [Evaluate an explanation](integrations-and-qwen.md) | [Check the limits](roadmap-and-limits.md) |

[Operator handbook](https://github.com/bartytime4life/MEGALODON/blob/main/docs/operator-guide.md) · [Troubleshooting](https://github.com/bartytime4life/MEGALODON/blob/main/docs/operator-guide.md#when-something-looks-wrong) · [Visual provenance](visual-assets.md)

**Windows** · [Start in the right folder](windows.md#first-run) · [What Update Now checks](windows.md#what-changed-after-update-now) · [Six open milestones](roadmap-and-limits.md#december-22-open-work)

**Malware Elimination Gateway And Layered Operations Defense Online Network**

MEGALODON brings network telemetry, intrusion detection and threat intelligence together on your computer. Start with a recorded event. Follow the evidence to a decision you can explain, with or without a local model.

**December 22** · [11 changes today](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-12-22-part-2.md) · [61 changes from December 17 to 21](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-12-22.md) · [What each one still needs](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-22-source) · [Research and integrations](integrations-and-qwen.md) · [What still needs proof](roadmap-and-limits.md)

| Your question | First check | Before drawing a conclusion |
| --- | --- | --- |
| Why did traffic change? | [Inspect the recording](investigation-journeys.md) | Compare the same hours and check for missing observations. |
| Does this advisory apply here? | [Trace the CVE](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cve-records.md) | Verify the local product, release and package version. |
| Can I rely on this explanation? | [Identify the source](integrations-and-qwen.md) | Check each claim against the original record. |

**New** · An outside assistant may now [ask for a response](security-boundaries.md#who-decides-a-guardian-request), and only you can approve it. You can also [scan a folder with ClamAV and your own YARA rules](operator-guide.md#scan-a-folder-for-malware).

![The HUD with synthetic records. A globe shows six connections beside a local briefing that warns the network view may be incomplete.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/de1a047756c2bfd99eb2c5ba7d7e88e1cb287fe3/assets/docs/workspace-hud-desktop.png)

Captured December 22 from source [`82c7c357`](https://github.com/bartytime4life/MEGALODON/commit/82c7c3579faecbb430df25a0cf163880384da08a). Every record is synthetic and the map locations are invented. A second run at `0a23b800`, the source the setup commands install, matched apart from times and synthetic counts. [How these were made](https://github.com/bartytime4life/MEGALODON/blob/main/assets/docs/README.md#december-22-workspace-captures) · [More views](visual-tour.md#the-workspace-today)

**FIELD GUIDE  /  01 Start  ·  02 Investigate  ·  03 Verify**

| [Start here](quick-start.md) | [Work a case](investigation-journeys.md) | [Check a claim](evidence-index.md) |
| :--- | :--- | :--- |
| Choose the desktop or a synthetic sample. | Start with a finding, connection or host change. | Match the result to the build and machine. |
| [Operator controls](operator-guide.md) | [Visual tour](visual-tour.md) | [Engineering case studies](engineering-case-studies.md) |

### What happens when a rule matches?

```mermaid
flowchart TD
    A["Bounded metadata"] --> B{"Valid record?"}
    B -->|No| C["Refuse input"]
    B -->|Yes| D["Evaluate fixed rules"]
    D --> E["SQLite event and any linked findings"]
    E --> F["Review evidence on localhost"]
    F --> G{"Enough context?"}
    G -->|No| H["Record the gap"]
    G -->|Yes| I["Document the finding"]
    classDef evidence fill:#123047,color:#effaff,stroke:#45d5c8
    classDef decision fill:#422f17,color:#fff4cb,stroke:#e8ae49
    class D,E,F evidence
    class B,G decision
```

A match is a reason to investigate. No branch here applies a firewall rule. [Review the authority boundaries](security-boundaries.md) or [trace the storage path](technical-deep-dive.md).

### One benchmark, two outcomes

| **98.1% fewer bytes written by the OS** | **4.21 → 27.06 ms history p95** |
| :--- | :--- |
| Both stores retained 10,000 synthetic packet records. | The slow end of history reads got slower. |

[October 1 experiment and raw counts](engineering-case-studies.md#1-recording-efficiency-with-a-visible-tradeoff) · [What changed after the setup pin](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#which-build-am-i-reading) · [Troubleshoot an installed copy](https://github.com/bartytime4life/MEGALODON/blob/main/docs/workstation-validation.md)

### Explore the investigation workspace

**[Review a finding](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md#intrusion-detection)** · The four stations use the current Findings page. The drawing contains no selected event.

![The four stations use the current Findings page. The drawing contains no selected event.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/2026-12-16/stations.svg)

**[December 17 source and Mac evaluation](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-17-source-and-mac-evaluation)** · [34 changes from the December 15 pin to 56a24439](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-12-17.md) · [seven more through 4f368b5e](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-12-17-evening.md) · [Local Finder app](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md#set-up-the-local-mac-app)

**December 16 field guide** · [Read the live overview](https://github.com/bartytime4life/MEGALODON/blob/main/docs/horizon.md) · [Check a model choice](https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-ai-integrations.md) · [December 15 milestone snapshot](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-12-15.md#milestones-and-open-work)

[What ships with MEGALODON?](https://github.com/bartytime4life/MEGALODON/blob/main/docs/open-source-review.md) · [Compare the two wheel fixtures](https://github.com/bartytime4life/MEGALODON/blob/main/docs/open-source-review.md#a-comparison-you-can-reproduce) · [Review proposed milestones](https://github.com/bartytime4life/MEGALODON/blob/main/docs/open-source-review.md#milestone-plan)

The setup commands in the README install `0a23b800` (**0.2.0**) from December 22. An older copy can lack controls these pages mention, so check your version first.

![MEGALODON local defense field guide. Follow a finding back to its source.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/field-guide-cover.png)

**Build your workspace** · [Choose a platform](quick-start.md) → [Compare 12 Linux app cards](https://github.com/bartytime4life/MEGALODON/blob/main/docs/software-downloads.md#choose-a-setup-route) → [Read the controls](https://github.com/bartytime4life/MEGALODON/blob/main/docs/hud-workflow.md#read-the-controls) → [Follow a finding](investigation-journeys.md)

**Get started** · [Install on Linux](https://github.com/bartytime4life/MEGALODON/blob/main/INSTALL.md#linux-reference-desktop) · [Update your copy](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md) · [Uninstall](https://github.com/bartytime4life/MEGALODON/blob/main/UNINSTALL.md) · [Evaluate on Windows or macOS](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md)

**Explore** · [Evidence assistant for a selected finding](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md#ask-for-another-perspective) · [Prepare and check your Mac](https://github.com/bartytime4life/MEGALODON/blob/main/docs/macos-install-readiness.md) · [Local AI help pilot](https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-ai-first-value.md) · [From the first commit to today](visual-tour.md#from-the-first-commit-to-today)

## December 22 visual edition

The [visual inventory](visual-assets.md) covers 34 images. Part 2 of the December 22 edition adds the guardian diagram and extends the project timeline through December 22. The five workspace captures come from earlier the same day. The other diagrams keep their December 21 drawing. Eight historical captures and walkthrough files retain their original bytes. The coverage assessment still dates from December 17. The October 1 benchmark retains its original scope.

### From GitHub to the desktop

**GitHub setup commands** · [Linux desktop](https://github.com/bartytime4life/MEGALODON/blob/1960575b1f9c63058963f4c1d04b04b551baf8a7/README.md#linux-bash) · [Mac evaluation](https://github.com/bartytime4life/MEGALODON/blob/1960575b1f9c63058963f4c1d04b04b551baf8a7/README.md#macos-terminal) · [Windows evaluation](https://github.com/bartytime4life/MEGALODON/blob/1960575b1f9c63058963f4c1d04b04b551baf8a7/README.md#windows-powershell)

Each link opens a fixed revision of the guide. Review the source pin and prerequisites before running a command.

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/maintenance-lifecycle-mobile.png">
  <source media="(prefers-reduced-motion: reduce)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/maintenance-lifecycle.png">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/maintenance-lifecycle.gif" alt="Choose a shell, verify the revision, install or update the Linux desktop, and back up before removal." width="1200">
</picture>

[Still image](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/maintenance-lifecycle.png) and [narrow still](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/maintenance-lifecycle-mobile.png). One 4.8-second play, then a still. This is a source diagram, not a product capture or an executed update.

To explore a recording, open **Live network → Inspect packets**. Read **Evidence quality**, follow a matching finding, and use **Return to saved packet** to pick up where you left off. [Investigation walkthrough](investigation-journeys.md).

> [Findings walkthrough](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md#intrusion-detection) · [December 16 evidence and limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-16-status-and-evidence) · [December 6 coverage ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cybersecurity-coverage.md)

## A workspace you can inspect

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/2262e1878853fbdce4cf05cd46f4873cc5ab3d3f/assets/docs/investigation-timeline-390.png">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/2262e1878853fbdce4cf05cd46f4873cc5ab3d3f/assets/docs/investigation-timeline-1440.png" alt="Findings timeline with a recorded finding, its linked packet and the latest returned packet. The recording reports drops and one skipped metadata row." width="573">
</picture>

This timeline comes from a synthetic saved investigation at `819deb8e`. The recording reports drops alongside the two returned packets. [Current visual tour](visual-tour.md#the-recorded-investigation-timeline) · [Browser evidence](https://github.com/bartytime4life/MEGALODON/actions/runs/47727897368/job/146330286364).

**Choose a question:** [trace a finding](investigation-journeys.md#1-what-does-this-finding-actually-show),
[understand a connection](investigation-journeys.md#2-where-does-the-connection-picture-come-from),
or [review host changes](investigation-journeys.md#3-did-a-host-change-make-recovery-necessary-or-possible).
The [current source reading](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md)
separates this pass from the historical evidence below.

## Local defense. Inspectable evidence. Human decisions.

MEGALODON brings bounded network metadata, private SQLite evidence, visual Linux
investigation and separately scoped host workflows into one workspace. It is
useful for investigating connections, understanding recorded findings, reviewing
host changes and preparing evidence-led reports. Model selection and the fixed Setup response test are available. General Local AI analysis is paused pending an accepted model binding.

The current HUD opens on **Defense overview**, four cards for protecting this
PC, monitoring the network, reviewing findings and Local AI. Under **Live
network**, **Your next step** offers three read-only routes: **Review
findings**, **Explore connections** and **Open reports**. Sensor alert
context opens in the connection lens, separate from saved Findings. Setup's six
categories keep capture, optional local AI, apps, storage and advanced launch
controls discoverable. The app inventory is a closed optional disclosure;
starting tools remains a separate explicit action. [Current operator navigation](operator-guide.md).

**Linux reference · Python 3.11+ · Apache-2.0 · No core subscription or cloud account**

| Start here | Go deeper |
| --- | --- |
| [Quick start](quick-start.md) — open the local app | [Technical deep dive](technical-deep-dive.md) — contracts, bounds, identity and authority |
| [Visual tour](visual-tour.md) — synthetic screenshots and animated explainers | [Engineering case studies](engineering-case-studies.md) — decisions and measurable tradeoffs |
| [Practical applications](practical-applications.md) — useful real-world tasks | [Evidence index](evidence-index.md) — exact revisions and interpretation limits |
| [Operator guide](operator-guide.md) — sources, findings and reports | [Security boundaries](security-boundaries.md) — what each interface can do |

## Follow the evidence

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/b24c1d38e1d30b108a021a9ef1d78ef5afdd120c/assets/docs/finding-walkthrough.png">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/b24c1d38e1d30b108a021a9ef1d78ef5afdd120c/assets/docs/finding-walkthrough.gif" alt="Moving emphasis over a historical synthetic Findings capture identifies finding, linked event, ingestion receipt and distinct clocks." width="1200">
</picture>

[Still image](https://raw.githubusercontent.com/bartytime4life/MEGALODON/b24c1d38e1d30b108a021a9ef1d78ef5afdd120c/assets/docs/finding-walkthrough.png). Brief motion repeats twice and stops; all labels remain visible.

**Annotated still, not a live session.** The original rendered synthetic capture
is from PR #654 / `424d957` /
[run 39180659477](https://github.com/bartytime4life/MEGALODON/actions/runs/39180659477).
[Provenance and interpretation](visual-tour.md#actual-interface-synthetic-evidence).

## Understand the system

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/evidence-flow.png">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/evidence-flow.gif" alt="Explanatory flow from bounded metadata through fixed heuristics and private SQLite evidence to the local inspector and reports." width="1200">
</picture>

[Still image](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/evidence-flow.png). Brief motion repeats twice and stops; all labels remain visible.

The three core heuristics identify SYN bursts, distinct-port patterns and long
DNS/UDP query-length metadata. They produce evidence for review, not malware
verdicts. Source qualification, ingestion completion and observation time stay
visible. [Architecture and exact thresholds](technical-deep-dive.md).

## Explore the current capabilities

| Area | Available in source | Keep this distinction |
| --- | --- | --- |
| Network investigation | Guided HUD, connection context, atlas, own-account program/socket context, finding inspector and managed history | Sensor context is separate from admitted Findings; geography and observations are bounded |
| Host review | Lynis/AIDE, hardening, persistence and passive gateway review | Differences and suggestions need operator interpretation |
| Local AI | Installed-model selection, offline artifact comparison and the fixed Setup response test | Canonical Qwen acceptance remains UNBOUND; the HUD says general AI analysis is paused |
| Recovery evidence | Read-only readiness plus pinned backup/isolated-test receipts | No host restore, backup probing or malware causality |
| Explicit defense | Separate protected Linux workflows and temporary containment | No automatic or permanent blocking; legacy CLI apply still refuses |
| Guardian requests | An outside assistant can ask for one listed action on a numbered target | Off by default. Only your approval of that exact request authorizes it. No agent or model is accepted |
| Malware check | ClamAV and your YARA rules on folders you name | Runs on demand. No match does not show that a file is harmless |
| Reference Library | Manual IANA protocol, port and service lookup under Evidence | Context does not classify traffic or change stored records |
| PC Snapshot Console | Address-free snapshot viewer in tab memory | No live PC connection |

## Keep ambition and evidence together

The project explores how local visual investigation, deterministic records,
AI assistance and operator decisions can work together. Its value is the
inspectable connection between those parts. The [builder profile](builder-profile.md)
and [case studies](engineering-case-studies.md) connect design choices to public
artifacts without claiming customer deployment, independent certification or
production detection accuracy.

The historical October 1 benchmark recorded **98.1% fewer OS-written bytes** for
10,000 retained synthetic packet records; query p95 increased from 4.21 ms to
27.06 ms. [Both result and cost](engineering-case-studies.md#1-recording-efficiency-with-a-visible-tradeoff)
remain visible.

**Historical November 11 navigation basis:** [`main@418fa54474f3f77d0758e94aab5735a516d8c43b`](https://github.com/bartytime4life/MEGALODON/commit/418fa54474f3f77d0758e94aab5735a516d8c43b), November 11, 2026
(America/Chicago). [Current state](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md) records
the source map and remaining host/platform gates. Historical captures and
benchmarks keep their own revisions. This Wiki is generated from `docs/wiki/`
after review and merge.

[Local AI](integrations-and-qwen.md) · [Roadmap and limits](roadmap-and-limits.md) ·
[Completeness estimate](https://github.com/bartytime4life/MEGALODON/blob/main/docs/completeness-vision.md) ·
[Development](development-and-validation.md) · [Every document](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-map.md)

[Visual assets and provenance](visual-assets.md).
