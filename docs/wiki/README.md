# MEGALODON Documentation Wiki

MEGALODON helps you review local network evidence. Start with the question in front of you.

| I want to… | Start here | Check next |
| --- | --- | --- |
| Set up a workstation | [Choose a platform](quick-start.md) | [Find the right workspace](operator-guide.md#find-the-right-workspace) |
| Understand a finding | [Follow an investigation](investigation-journeys.md) | [Check what actions require approval](security-boundaries.md) |
| Explain a busy screen | [Compare visible and stored rows](recording-and-import.md#live-versus-stored) | [Review reports and history](operator-guide.md#reports-and-history) |
| Compare performance | [Explore historical benchmarks](benchmark-history.md) | [Check test runs by revision](validation-history.md#test-runs) |
| Evaluate local AI | [Compare response time and correctness](analysis-and-local-ai.md#local-ai) | [Review integration limits](integrations-and-qwen.md) |

## From a finding to its evidence

**[Review a finding](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md#intrusion-detection)** · The four stations use the current Findings page. The drawing contains no selected event.

![The four stations use the current Findings page. The drawing contains no selected event.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/46304992f90b6b11211261dc19258ba4b8608048/assets/docs/2026-12-16/stations.svg)

## Setup and dated editions

**[December 17 source and Mac evaluation](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-17-source-and-mac-evaluation)** · [34 changes since the setup pin](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-12-17.md) · [Local Finder app](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md#set-up-the-local-mac-app)

**December 16 field guide** · [Read the live overview](https://github.com/bartytime4life/MEGALODON/blob/main/docs/horizon.md) · [Check a model choice](https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-ai-integrations.md) · [December 15 milestone snapshot](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-12-15.md#milestones-and-open-work)

[What ships with MEGALODON?](https://github.com/bartytime4life/MEGALODON/blob/main/docs/open-source-review.md) · [Compare the two wheel fixtures](https://github.com/bartytime4life/MEGALODON/blob/main/docs/open-source-review.md#a-comparison-you-can-reproduce) · [Review proposed milestones](https://github.com/bartytime4life/MEGALODON/blob/main/docs/open-source-review.md#milestone-plan)

The setup command links select `753ec1ab` from December 15. Check your source revision before looking for controls added later.

![MEGALODON · Local defense. Linux desktop and guided macOS and Windows core evaluation.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/field-guide-cover.png)

**Build your workspace** · [Choose a platform](quick-start.md) → [Compare 12 Linux app cards](https://github.com/bartytime4life/MEGALODON/blob/main/docs/software-downloads.md#choose-a-setup-route) → [Read the controls](https://github.com/bartytime4life/MEGALODON/blob/main/docs/hud-workflow.md#read-the-controls) → [Follow a finding](investigation-journeys.md)

**Get started** · [Install on Linux](https://github.com/bartytime4life/MEGALODON/blob/main/INSTALL.md#linux-reference-desktop) · [Update your copy](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md) · [Uninstall](https://github.com/bartytime4life/MEGALODON/blob/main/UNINSTALL.md) · [Evaluate on Windows or macOS](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md)

**Explore** · [Evidence assistant for a selected finding](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md#ask-for-another-perspective) · [Prepare and check your Mac](https://github.com/bartytime4life/MEGALODON/blob/main/docs/macos-install-readiness.md) · [Local AI help pilot](https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-ai-first-value.md) · [From the first commit to today](visual-tour.md#from-the-first-commit-to-today)

## December 15 visual edition

The [visual inventory](visual-assets.md) covers 27 images. This edition updates 19 at source `753ec1ab` and preserves eight historical captures and walkthroughs. The coverage ledger was reassessed at the same commit with unchanged counts. The October 1 benchmark retains its original scope.

### From GitHub to the desktop

**GitHub setup commands** · [Linux desktop](https://github.com/bartytime4life/MEGALODON/blob/6ea337f4f4d2863d61a165a760adf15a78f0bca6/README.md#linux-bash) · [Mac evaluation](https://github.com/bartytime4life/MEGALODON/blob/6ea337f4f4d2863d61a165a760adf15a78f0bca6/README.md#macos-terminal) · [Windows evaluation](https://github.com/bartytime4life/MEGALODON/blob/6ea337f4f4d2863d61a165a760adf15a78f0bca6/README.md#windows-powershell)

Each link opens a fixed revision of the guide. Review the source pin and prerequisites before running a command.

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/maintenance-lifecycle-mobile.png">
  <source media="(prefers-reduced-motion: reduce)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/maintenance-lifecycle.png">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/maintenance-lifecycle.gif" alt="Choose a shell, verify the revision, install or update the Linux desktop, and back up before removal." width="1200">
</picture>

[Still image](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/maintenance-lifecycle.png) and [narrow still](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/maintenance-lifecycle-mobile.png). One 4.8-second play, then a still. This is a source diagram, not a product capture or an executed update.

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
  <source media="(prefers-reduced-motion: reduce)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/evidence-flow.png">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/evidence-flow.gif" alt="Explanatory flow from bounded metadata through fixed heuristics and private SQLite evidence to the local inspector and reports." width="1200">
</picture>

[Still image](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/evidence-flow.png). Brief motion repeats twice and stops; all labels remain visible.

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
