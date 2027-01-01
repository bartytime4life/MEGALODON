# MEGALODON field guide

**Operator checks** · [Supported systems](supported-systems.md) · [Explain alert counts](wiki/field-exercises.md#explain-the-visible-alert-count) · [Check resource coverage](workstation-validation.md#read-counter-coverage) · [Compare report costs](performance-lab.md#long-process-reports)

**Atlas edition** · [All eight tabs](wiki/screen-index.md) · [20 cases](wiki/case-library.md) · [Advanced exercises](wiki/advanced-practice.md) · [Research](research-library.md) · [Review and maintenance](review-maintenance.md)

**December 27 field guide** · [Engineering atlas](engineering-atlas.md) · [Performance lab](performance-lab.md) · [Decision lab](wiki/decision-lab.md) · [Screen guide](wiki/visual-tour.md#read-one-session-five-ways) · [Review record](fieldbook-review.md)

**Follow the project** · [First code to incident review](wiki/project-history.md) · [Which build am I reading?](current-state.md#december-27-source-review) · [Full documentation catalog](documentation-map.md) · [Source inventory](history/2026-12-27/README.md)

**Most people need one of these** · [Help center](help-center.md) · [How it works](how-it-works.md) · [App suite](app-suite.md) · [Install](../INSTALL.md) · [Uninstall](../UNINSTALL.md) · [All commands](command-reference.md) · [Evaluation brief](client-brief.md) · [Reference manual](reference-manual.md)

**First visit** · [Operator handbook](operator-guide.md) · [Feature boundaries](operator-guide.md#what-you-can-use-today) · [15 lessons](wiki/learning-path.md) · [Offline practice](operator-guide.md#offline-practice)

**Returning to an installed copy?** [Compare Windows shortcuts](windows-field-guide.md#check-both-shortcuts), [update the Linux desktop](updating.md#linux-application-only) or [identify the Mac launcher](source-evaluation-setup.md#which-mac-icon-should-i-open).

**From a connection to a decision** · [Review the December 22 source](current-state.md#december-22-source) · [Check research status](current-state.md#research-and-integration-boundaries)

Start with the question you need to answer. [Did traffic change?](layered-activity-review.md) Compare similar hours. [Does a notice apply?](cve-records.md) Check the exact product and version. [Can I trust the summary?](security-report.md) Inspect collection gaps and result times.

| **Set up** | **Investigate** | **Maintain** |
| --- | --- | --- |
| [Choose a platform](../INSTALL.md) | [Follow a saved packet](wiki/visual-tour.md#follow-a-saved-packet) | [Identify the active copy](updating.md) |
| [Check requirements](megalodon-tester.md#before-installation) · [Supported systems](supported-systems.md) | [Read the evidence path](wiki/technical-deep-dive.md#the-evidence-path) | [Interpret a blocked check](workstation-validation.md) |
| [Try a sample](source-evaluation-setup.md) | [Review the benchmark](wiki/engineering-case-studies.md) | [Plan removal](../UNINSTALL.md) |

**Version guide** · [Compare the December snapshots and the 0.2.0 source](current-state.md#which-build-am-i-reading).

**[December 17 field guide](current-state.md#december-17-source-and-mac-evaluation)** · [Inspect a finding](findings-review.md#intrusion-detection) · [Check the installed desktop](workstation-validation.md) · [Trace a guide answer](current-state.md#where-the-answer-came-from) · [Compare process modes](current-state.md#check-the-process-mode)

![MEGALODON local defense field guide. Follow a finding back to its source.](../assets/docs/field-guide-cover.png)

**GitHub setup commands** · [Linux desktop](../README.md#linux-bash) · [Mac evaluation](../README.md#macos-terminal) · [Windows evaluation](../README.md#windows-powershell)

Start from any folder with Git and Python. Each command block checks its pinned revision before launch. Review the source pin and [prerequisites](../INSTALL.md#before-you-start) before running them.

The linked setup blocks select `8db225b0` from December 31, version **0.2.0**. The [release notes](release-notes-v0.2.0.md#evidence-behind-the-december-31-setup-pin) list the checks behind it.

MEGALODON brings bounded network metadata, local evidence, visual investigation,
and separately scoped Linux workflows into one workspace. Start with the task
you have. Every guide keeps source, uncertainty, and authority visible.

| I want to… | Start here | Then inspect |
| --- | --- | --- |
| Choose one companion app | [Compare the 12 Linux app cards](software-downloads.md#choose-a-setup-route) | [What each button does](hud-workflow.md#read-the-controls) |
| See what changed, and whether my copy has it | [Changelog](../CHANGELOG.md) | [December 31 evidence](current-state.md#december-31-source) · [Which build is this?](current-state.md#which-build-am-i-reading) · [Coverage ledger](cybersecurity-coverage.md) |
| Install, update or remove the desktop app | [Install](../INSTALL.md#linux-reference-desktop) · [Update](updating.md#linux-application-only) · [Uninstall](../UNINSTALL.md#linux-desktop--standard-removal) | [Identify which copy is running](updating.md#first-identify-your-linux-installation-no-changes) |
| Launch a sample from the Mac Dock | [Build the local Finder app](source-evaluation-setup.md#set-up-the-local-mac-app) | [Check supporting apps](macos-install-readiness.md#check-supporting-apps-in-the-finder-app) · [Prepare one install command](macos-install-readiness.md#set-up-several-optional-apps-together) |
| Monitor a Windows 11 PC | [Windows monitoring candidate](../windows/WINDOWS-MONITOR.md) | [What has not been tested yet](current-state.md#december-21-source) |
| Try the core on Windows or macOS | [Guided source evaluation](source-evaluation-setup.md) · [Mac software and OS readiness](macos-install-readiness.md) | [What the unsigned packaging checks cover](native-installer-kits.md) |
| Type `megalodon` commands in a terminal | [Use the command](../INSTALL.md#run-megalodon-commands-in-a-terminal) | [Prepare a root-owned copy for sudo](../INSTALL.md#commands-that-start-with-sudo) |
| Scan a folder for malware | [Malware check](malware-check.md) | [What happens to a match](response-engine.md) |
| Get advice on a finding, or set traps | [Guardian advice](guardian-advice.md) | [Decoy files on Linux](host-tripwires.md) |
| Let an assistant ask for a response | [Guardian requests](guardian.md) | [Connect an agent in a lab](guardian-connection.md) |
| Check what ships in the wheel | [Open-source inventory](open-source-review.md) | [Offline release comparison](open-source-review.md#offline-release-comparison) |
| Trace a source change | [11 commits on December 22](documentation-refresh-2026-12-22-part-2.md), [61 through December 21](documentation-refresh-2026-12-22.md), [34 commits after the December 15 pin](documentation-refresh-2026-12-17.md) and [seven more through `4f368b5e`](documentation-refresh-2026-12-17-evening.md) | [December 15 change log](documentation-refresh-2026-12-15.md) · [December 14 baseline](documentation-refresh-2026-12-14.md) |
| Check Linux storage recovery options | [Rehearse an archive restore](archive-rehearsal.md) | [Preview a missing packet summary](rollup-preview.md) |
| Review outstanding decisions | [December 15 milestone snapshot](documentation-refresh-2026-12-15.md#milestones-and-open-work) | [Live milestones](https://github.com/bartytime4life/MEGALODON/milestones) |
| Interpret the HUD | [Connection overview and Traffic](horizon.md) | [Assess a finding](findings-review.md) |
| Choose an AI runtime | [Supported Setup choices](local-ai-integrations.md) | [Model selection](local-model-selection.md) |
| See how the project grew from the first commit | [Project evolution chart](documentation-refresh-2026-12-08.md#the-project-so-far) | [Weekly counts and marker dates](project-evolution.tsv) |
| Evaluate the core on a Mac | [Mac readiness and limits](macos-install-readiness.md) | [Mac acceptance tracks](macos-core-acceptance.md) |
| Choose the next evidence task | [Defense overview and guided HUD](hud-workflow.md) | [Findings](findings-review.md), connection context or [Reports](efficient-recording-reports.md) |
| Manage background startup | [Installed service and login startup](local-pc-setup.md#optional-start-the-installed-hud-at-login) | [Collector scope and saved preferences](background-tools.md) |
| Open MEGALODON on Linux | [Visual quick start](gui-quick-start.md) | [Install, update, troubleshoot](local-pc-setup.md) |
| Prepare Suricata offline configuration | [Installing Suricata and configuration script](installing-suricata.md) | [Pinned alert-only producer boundary](../contracts/suricata-eve/v1/producer/README.md) |
| Review a saved ARTEX report | [Compare priority and proof](artex-findings-triage.md#review-evidence-side-by-side) | [Check for local evidence](artex-findings-triage.md#where-to-look-for-local-evidence) |
| Prepare ARTEX defenses on Google Wifi | [Home-network defense and visibility](artex-home-network-defense.md) | [Local response limits](visual-operations-defense.md#temporary-containment) |
| Prepare the optional M06 VM lab | [Lab gates, mock experiments and acceptance plan](lab-gateway-response.md) | [Versioned VM review packet](lab-vm-review-plan.md) · [Synthetic contract](../contracts/lab-response/v1/README.md) |
| Choose a router or switch capture path | [Router compatibility guide](router-compatibility.md), [switch compatibility](switch-compatibility.md) | Setup → Traffic → Router, switch and capture placement guide |
| Explore security mathematics | [Interactive science in Help](security-science-lab.md) | [Exact CLI workload projection](alert-workload-lab.md), [research and timing mathematics](science-and-math.md) |
| Protect incoming access on this PC | [Finite host protection](host-protection.md) | [Defense and audit boundaries](visual-operations-defense.md) |
| Understand the interface | [Visual tour](wiki/visual-tour.md) | [Three investigation journeys](wiki/investigation-journeys.md) |
| Review a saved packet or linked conversation | [HUD packet inspector](hud-workflow.md) | [Findings and recorded conversation](findings-review.md) |
| Trace a finding to its evidence | [Findings and inspector](control-room-contract.md#qualified-finding-evidence-inspector) | [Control room contract](control-room-contract.md) |
| Assess host recovery preparation | [Recovery readiness and external receipts](host-backup-evidence.md) | [Restore named files to a new folder](file-restore.md) · [Host-security limits](host-security.md#recovery-readiness-in-setup) |
| Explore useful applications | [Practical walkthroughs](wiki/practical-applications.md) | [Technical deep dive](wiki/technical-deep-dive.md) |
| Audit configuration or file changes | [Host security](host-security.md) | [Background tools](background-tools.md) |
| Understand local AI | [Integrations and local AI](wiki/integrations-and-qwen.md) | [Model selection](local-model-selection.md) |
| See important current observations without prompting a model | [Proactive assistant](proactive-assistant.md) | Rules-based briefing; model roles proposed, UNBOUND/HOLD |
| Evaluate documentation-help usefulness (proposal only) | [First-value evaluation](local-ai-first-value.md#independent-documentation-help-evaluation-proposed-contract-v1) | [UNBOUND release fence](qwen-runtime-unbound.md) |
| Compare local models by task | [M4 Qwen results](qwen-m4-research.md) · [100 cases and endurance](research/m4-pilot/README.md) · [Linux help replay](qwen-linux-help.md) | [Proposed roles and fallback behavior](local-ai-task-roles.md) |
| Use another local AI runtime; plan wider support | [More runtimes, models and uses](local-ai-integrations.md) | [UNBOUND release fence](qwen-runtime-unbound.md) |
| Prepare Local AI acceptance evidence offline | [Acceptance workbench](local-model-acceptance-workbench.md) | [UNBOUND release fence](qwen-runtime-unbound.md), [evidence consistency](local-model-readiness.md) |
| Check why monitoring services are missing, restarting or out of date | [Read-only service-health diagnostic](scheduling.md#read-only-workstation-diagnostic) | [Current evidence and limits](current-state.md#december-8-status-and-evidence) |
| Read the host security report and review a finding | [Host report and guided review](security-report.md) | [Watches and collection gaps](scheduling.md) |
| Read telemetry history or recover a database | [Recording and reports](efficient-recording-reports.md) | [SQLite recovery contract](sqlite-recovery-contract.md) |
| Evaluate the engineering | [Case studies](wiki/engineering-case-studies.md) | [Evidence index](wiki/evidence-index.md) |
| Contribute a bounded change | [Contribution guide](../CONTRIBUTING.md) | [Development and validation](wiki/development-and-validation.md) |

For synthetic review workload and provenance measurements, use the
[offline layered evaluation](layered-evaluation.md). Operational detection accuracy
remains unmeasured.
For the mathematical changes, primary sources and next experiments, read
[science and mathematics](science-and-math.md). For a proposed synthetic review comparison,
see the [agent harness playbook](agent-harness-playbook.md).

## Read the architecture

```mermaid
flowchart TD
    Inputs["Bounded metadata inputs"] --> Admission["Validation and source qualification"]
    Admission --> Ledger["Private SQLite evidence"]
    Ledger --> Views["HUD, findings, history and reports"]
    Views --> Inspector["Finding, event and ingestion receipt"]
    Inspector --> Assistant["Evidence assistant · three fixed questions"]
    Assistant --> Answer["Selected facts, references and gaps"]
    Operator["Explicit operator decision"] --> Workflow["Separate fixed Linux workflow"]
    Workflow --> Receipt["Outcome and readback"]
```

The [Evidence assistant](findings-review.md#ask-for-another-perspective) reads the current returned finding. It answers with fixed rules and clears its readout when the selection changes or expires. General model-generated reviews remain [UNBOUND](qwen-runtime-unbound.md). The fixed Setup response test has its own scope.
The metadata reader is read-only. Current Linux HUD controls include separately
protected configuration and host workflows. Advice does not authorize them.
An imported alert, cached reference match, or model explanation is not proof of
compromise. See [security boundaries](wiki/security-boundaries.md).

## Know which document governs

[Current state and acceptance](current-state.md#december-17-source-and-mac-evaluation)
records what changed, what works and what does not, and maps each subsystem to
its implementation, hosted checks and missing operational evidence. The
[completeness estimate](completeness-vision.md) is a judgment built on it. [The documentation catalog](documentation-map.md) indexes every
tracked Markdown path, including contracts, proposals, templates and historical
records. The [November 11 refresh](documentation-refresh-2026-11-11.md) and
[October reconciliation](documentation-refresh-2026-10-22.md) keep their own
source pins and evidence.

For intended behavior, read [SPECIFICATION.md](../SPECIFICATION.md) and
[SECURITY_REVIEW.md](../SECURITY_REVIEW.md), including their scope notes. For what
exists, inspect code and tests at the same commit. Historical acceptance counts,
issue states, research versions, and deployment receipts keep their original
dates. A fresh repository checkout does not prove an installed PC is current.

The [GitHub Wiki](https://github.com/bartytime4life/MEGALODON/wiki) is generated
from `docs/wiki/`. The separate [PC Snapshot Console](../site/README.md) imports
an address-free summary in browser tab memory; it is not a live host connection.

[Animated technical tour](wiki/visual-tour.md#animated-technical-explainers) includes still alternatives and public-source provenance.

## December 15 visual provenance

[Visual assets, graphs and Wiki publication](wiki/visual-assets.md) records the December 15 diagrams, historical captures, exact digests and reproduction checks.

[December 8 visual refresh and performed checks](documentation-visual-refresh-2026-12-08.md).
