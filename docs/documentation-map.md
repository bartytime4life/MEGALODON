# Complete documentation catalog

**Current catalog** · The tables below list **378 distinct Markdown paths**, 319 of them under `docs/`, including the [ABYSS offline comparison pilot](abyss.md). Earlier inventories describe their dated revisions.

[Find your build](current-state.md#which-build-am-i-reading) · [Browse by task](README.md) · [Browse the Wiki](wiki/README.md) · [Check a historical result](wiki/evidence-index.md)

**December 17 inventory** · [`56a24439`](https://github.com/bartytime4life/MEGALODON/tree/56a244392e1e7a5230f5bb8d871adf6e7f2d933f) had 290 Markdown files. Including the December 17 change log, that edition listed 291 paths. Of those, 242 are in `docs/`, 31 in `contracts/`, 11 at the repository root and 7 elsewhere. [Check the source and Mac evaluation](current-state.md#december-17-source-and-mac-evaluation).

**December 16 inventory** · At [6ea337f4](https://github.com/bartytime4life/MEGALODON/tree/6ea337f4f4d2863d61a165a760adf15a78f0bca6), Git tracked 283 Markdown files, including 234 under `docs/` and 31 under `contracts/`. [Start with the source checks](current-state.md#december-16-status-and-evidence).

**December 14 inventory snapshot** · [The reviewed tree](https://github.com/bartytime4life/MEGALODON/tree/4ef97ed025b8ca622ed323de5dcad7e8ce615499) had 267 Markdown files. Adding the open-source guide brought that snapshot to 268 files, with 222 under `docs/` including the Wiki, 30 in `contracts/`, 9 at the repository root and 7 elsewhere.

To count the current tracked Markdown files from a checkout root, use `git ls-files -- "*.md" | wc -l`. Each repository path should appear once below. Later additions can change the count without changing the dated snapshot.

## Find your next page

| If you are… | Start | Continue |
| --- | --- | --- |
| New here | [Help center](help-center.md) | [How it works](how-it-works.md) |
| Back after a break | [Changelog](../CHANGELOG.md) | [Current evidence](current-state.md) |
| Deciding for a team | [Evaluation brief](client-brief.md) | [App suite](app-suite.md) |
| Opening the app | [Choose a platform](../README.md#get-megalodon) | [First HUD session](gui-quick-start.md) |
| Choosing software | [Compare setup routes](software-downloads.md#choose-a-setup-route) | [What each control does](hud-workflow.md#read-the-controls) |
| Troubleshooting a tool | [Status lights](tool-heartbeat.md) | [Check locations and receipts](tool-readiness.md) |
| Investigating an event | [Findings](findings-review.md) | [Recording and reports](efficient-recording-reports.md) |
| Evaluating Local AI | [Saved selection](local-model-acceptance-workbench.md) | [Runtime limits](qwen-runtime-unbound.md) |
| Reviewing evidence | [Dated results](current-state.md) | [Versioned contracts](#versioned-contract-documentation) |

[Task guides](#task-guides-and-technical-references) · [Planning and acceptance](#planning-and-acceptance-material) · [Historical records](#preserved-historical-records) · [Wiki](#wiki-source) · [Visual assets](#visual-assets)

## Atlas edition

[Review ledger](review-coverage.tsv) · [Resource matrix](resource-accountability.tsv) · [Historical checkpoints](history/atlas/checkpoints.tsv)

| Guide | Repository path |
| --- | --- |
| [Four additional screens](wiki/screen-index.md) | `docs/wiki/screen-index.md` |
| [Twenty cases](wiki/case-library.md) | `docs/wiki/case-library.md` |
| [Advanced practice](wiki/advanced-practice.md) | `docs/wiki/advanced-practice.md` |
| [Research library](research-library.md) | `docs/research-library.md` |
| [Review and maintenance](review-maintenance.md) | `docs/review-maintenance.md` |

## Field guide edition

[Page checks](fieldbook-pages.tsv) · [Feature register](feature-evidence.tsv)

| Guide | Repository path |
| --- | --- |
| [Engineering atlas](engineering-atlas.md) | `docs/engineering-atlas.md` |
| [Performance lab](performance-lab.md) | `docs/performance-lab.md` |
| [Decision lab](wiki/decision-lab.md) | `docs/wiki/decision-lab.md` |
| [Field guide review](fieldbook-review.md) | `docs/fieldbook-review.md` |

## December 27 history and field guides

| Guide | Repository path |
| --- | --- |
| [Project history](wiki/project-history.md) | `docs/wiki/project-history.md` |
| [History and inventory method](history/2026-12-27/README.md) | `docs/history/2026-12-27/README.md` |
| [Repeated SSH alerts on one workstation](ssh-incident-review.md) | `docs/ssh-incident-review.md` |
| [Install Zeek and prepare the HUD sampler](zeek-hud.md) | `docs/zeek-hud.md` |

## December 23 client guides

| Document | Repository path |
| --- | --- |
| [How MEGALODON works](how-it-works.md) | `docs/how-it-works.md` |
| [The app suite](app-suite.md) | `docs/app-suite.md` |
| [Help center](help-center.md) | `docs/help-center.md` |
| [Evaluation brief](client-brief.md) | `docs/client-brief.md` |
| [Command reference](command-reference.md) | `docs/command-reference.md` |
| [Reference manual](reference-manual.md) | `docs/reference-manual.md` |

The matching Wiki pages are made from these guides by [`tools/render_client_wiki.py`](../tools/render_client_wiki.py).

## December 21 and 22 additions

| Document | Repository path |
| --- | --- |
| [December 22 change log, part 2](documentation-refresh-2026-12-22-part-2.md) | `docs/documentation-refresh-2026-12-22-part-2.md` |
| [December 22 change log](documentation-refresh-2026-12-22.md) | `docs/documentation-refresh-2026-12-22.md` |
| [Windows monitoring candidate](../windows/WINDOWS-MONITOR.md) | `windows/WINDOWS-MONITOR.md` |
| [Check the selected Windows desktop](../windows/InstalledDesktopCheck.md) | `windows/InstalledDesktopCheck.md` |
| [Schemas for exported files](../tests/fixtures/export-standards/README.md) | `tests/fixtures/export-standards/README.md` |
| [NACRE-02 exercise fixture](../tests/fixtures/nacre-02/README.md) | `tests/fixtures/nacre-02/README.md` |

## December 17 additions and reconciled guides

| Document | Repository path |
| --- | --- |
| [December 17 change log](documentation-refresh-2026-12-17.md) | `docs/documentation-refresh-2026-12-17.md` |
| [December 17 evening change log](documentation-refresh-2026-12-17-evening.md) | `docs/documentation-refresh-2026-12-17-evening.md` |
| [Rehearse an archive restore on Linux](archive-rehearsal.md) | `docs/archive-rehearsal.md` |
| [Preview a missing packet summary on Linux](rollup-preview.md) | `docs/rollup-preview.md` |
| [Parser fuzzing: hostile files must not end a check](parser-fuzzing.md) | `docs/parser-fuzzing.md` |
| [Release provenance: signed proof of where a release came from](release-provenance.md) | `docs/release-provenance.md` |
| [MEGALODON 0.2.0 release notes](release-notes-v0.2.0.md) | `docs/release-notes-v0.2.0.md` |

## December 16 additions

| Document | Repository path |
| --- | --- |
| [Workstation assessment](workstation-assessment.md) | `docs/workstation-assessment.md` |
| [Operator handbook](operator-guide.md) | `docs/operator-guide.md` |
| [Windows maintenance kit](windows-maintenance-kit.md) | `docs/windows-maintenance-kit.md` |
| [Windows 11 field guide](windows-field-guide.md) | `docs/windows-field-guide.md` |
| [Plan for Windows logs](windows-log-plan.md) | `docs/windows-log-plan.md` |
| [December 22 field review](field-review-2026-12-22.md) | `docs/field-review-2026-12-22.md` |
| [Validate the installed desktop](workstation-validation.md) | `docs/workstation-validation.md` |
| [Your site as a passive attack tool sees it](web-exposure.md) | `docs/web-exposure.md` |
| [Local AI shadow-mode contract](local-ai-shadow-contract.md) | `docs/local-ai-shadow-contract.md` |

## December 15 additions

At [`753ec1ab`](https://github.com/bartytime4life/MEGALODON/tree/753ec1ab267e236783987399d96d53c2272b3d91) the tree had 278 Markdown files. The December 15 change log brought that snapshot to 279.

| Document | Repository path |
| --- | --- |
| [December 15 change log and milestone review](documentation-refresh-2026-12-15.md) | `docs/documentation-refresh-2026-12-15.md` |
| [ARTEX findings triage](artex-findings-triage.md) | `docs/artex-findings-triage.md` |
| [MEGALODON tester for Linux](megalodon-tester.md) | `docs/megalodon-tester.md` |
| [ABYSS offline comparison pilot](abyss.md) | `docs/abyss.md` |
| [Lab scenarios: labelled synthetic sweeps](lab-scenarios.md) | `docs/lab-scenarios.md` |
| [Building the isolated lab](lab-setup.md) | `docs/lab-setup.md` |
| [Public dataset cases](public-dataset-cases.md) | `docs/public-dataset-cases.md` |
| [Accuracy receipt from your own traffic](owner-traffic-receipt.md) | `docs/owner-traffic-receipt.md` |
| [Lab scenario contract](../contracts/lab-scenarios/v1/README.md) | `contracts/lab-scenarios/v1/README.md` |

## December 14 additions

| Document | Repository path |
| --- | --- |
| [What ships with MEGALODON?](open-source-review.md) | `docs/open-source-review.md` |
| [December 14 change log and milestone review](documentation-refresh-2026-12-14.md) | `docs/documentation-refresh-2026-12-14.md` |
| [Horizon workspace and connection overview](horizon.md) | `docs/horizon.md` |
| [Local AI runtimes, models and uses](local-ai-integrations.md) | `docs/local-ai-integrations.md` |
| [Model choices by task](local-ai-task-roles.md) | `docs/local-ai-task-roles.md` |
| [Proposed assistant behavior](proactive-assistant.md) | `docs/proactive-assistant.md` |
| [M4 research notes](qwen-m4-research.md) | `docs/qwen-m4-research.md` |
| [Qwen Linux help](qwen-linux-help.md) | `docs/qwen-linux-help.md` |
| [M4 pilot evidence](research/m4-pilot/README.md) | `docs/research/m4-pilot/README.md` |
| [Release reproducibility contract](../contracts/release-reproducibility/v1/README.md) | `contracts/release-reproducibility/v1/README.md` |
| [Release VEX contract](../contracts/release-vex/v1/README.md) | `contracts/release-vex/v1/README.md` |

## Install, maintain and evaluate

| Document | Repository path |
| --- | --- |
| [Install MEGALODON](../INSTALL.md) | `INSTALL.md` |
| [Update the intended copy](updating.md) | `docs/updating.md` |
| [Uninstall and retain saved evidence](../UNINSTALL.md) | `UNINSTALL.md` |
| [Guided Windows and macOS core evaluation](source-evaluation-setup.md) | `docs/source-evaluation-setup.md` |
| [Unsigned native-format evaluation kits](native-installer-kits.md) | `docs/native-installer-kits.md` |
| [December 8 change log, project evolution and verification](documentation-refresh-2026-12-08.md) | `docs/documentation-refresh-2026-12-08.md` |
| [December 6 change log and verification](documentation-refresh-2026-12-06.md) | `docs/documentation-refresh-2026-12-06.md` |

## Current additions

| Document | Repository path |
| --- | --- |
| [December 4 documentation and evidence refresh](documentation-refresh-2026-12-04.md) | `docs/documentation-refresh-2026-12-04.md` |
| [MEGALODON cybersecurity coverage](cybersecurity-coverage.md) | `docs/cybersecurity-coverage.md` |
| [Public-suffix boundaries](public-suffix-boundaries.md) | `docs/public-suffix-boundaries.md` |
| [Review-only Sigma rules](sigma-rules.md) | `docs/sigma-rules.md` |
| [Offline Local AI acceptance workbench](local-model-acceptance-workbench.md) | `docs/local-model-acceptance-workbench.md` |
| [Local AI: first useful assignment](local-ai-first-value.md) | `docs/local-ai-first-value.md` |
| [Local model pre-run execution specification v1](../contracts/local-model-execution-spec/v1/README.md) | `contracts/local-model-execution-spec/v1/README.md` |
| [Estimated completeness and vision — December 2, 2026](completeness-vision.md) | `docs/completeness-vision.md` |
| [M06 lab gateway and bounded response](lab-gateway-response.md) | `docs/lab-gateway-response.md` |
| [M06 isolated VM review packet](lab-vm-review-plan.md) | `docs/lab-vm-review-plan.md` |
| [M06 finite response experiment](../contracts/lab-response/v1/README.md) | `contracts/lab-response/v1/README.md` |
| [M06 finite offline traffic corpus](../contracts/lab-traffic/v1/README.md) | `contracts/lab-traffic/v1/README.md` |
| [M06 component withdrawal paper exercise](../contracts/lab-component-review/v1/README.md) | `contracts/lab-component-review/v1/README.md` |
| [Suspension recovery evidence and acceptance](enforcement-recovery-acceptance.md) | `docs/enforcement-recovery-acceptance.md` |
| [Agent harness for reviewing local monitoring evidence](agent-harness-playbook.md) | `docs/agent-harness-playbook.md` |
| [Security science in Help](security-science-lab.md) | `docs/security-science-lab.md` |
| [Repository and application review](repo-app-review-2026-11-17.md) | `docs/repo-app-review-2026-11-17.md` |
| [Protect the PC running MEGALODON](host-protection.md) | `docs/host-protection.md` |

## November 11 reconciliation

These entries complete the current inventory. Their presence in this catalog
does not change the acceptance state or dates of their contents.

| Document | Repository path |
| --- | --- |
| [Science and mathematics behind the next improvements](science-and-math.md) | `docs/science-and-math.md` |
| [Documentation refresh — November 11, 2026](documentation-refresh-2026-11-11.md) | `docs/documentation-refresh-2026-11-11.md` |
| [Exact Zeek producer qualification](../contracts/zeek-conn-log/v1/qualification/README.md) | `contracts/zeek-conn-log/v1/qualification/README.md` |
| [Independent file-inspection review — November 4, 2026](file-inspection-independent-review-2026-11-04.md) | `docs/file-inspection-independent-review-2026-11-04.md` |
| [Layered activity review](layered-activity-review.md) | `docs/layered-activity-review.md` |
| [Offline layered evaluation](layered-evaluation.md) | `docs/layered-evaluation.md` |
| [Detector accuracy receipts](detector-accuracy-receipts.md) | `docs/detector-accuracy-receipts.md` |
| [CISA open-source guidance and tools](cisa-open-source-alignment.md) | `docs/cisa-open-source-alignment.md` |
| [Explicit Ollama response diagnostic](ollama-response-test.md) | `docs/ollama-response-test.md` |
| [Pattern evidence provenance](pattern-evidence-provenance.md) | `docs/pattern-evidence-provenance.md` |
| [Qwen offline corpus](qwen-offline-corpus.md) | `docs/qwen-offline-corpus.md` |
| [UNBOUND operational generation fence](qwen-runtime-unbound.md) | `docs/qwen-runtime-unbound.md` |
| [Stage 0 package projection parity](stage0-package-parity.md) | `docs/stage0-package-parity.md` |
| [Startup and saved model preferences](startup-and-model-preferences.md) | `docs/startup-and-model-preferences.md` |
| [Suricata netmask example](../examples/suricata-netmask/README.md) | `examples/suricata-netmask/README.md` |

## Historical October 27 catalog basis

**174 Markdown documents accounted for.** Basis: source
`main@7c912322b12fe40fbe92de79b32fdc678054a3da` (October 27, 2026,
America/Chicago), plus this documentation candidate. The inventory includes
root documents, `docs/`, contract guides, Wiki source, Site scope, templates,
fixture notes and visual provenance; generated caches are excluded.

The October 22 count and checks remain in their dated records. This catalog
is an inventory, not a manual audit or operational acceptance of every claim.
Use [current state](current-state.md) for the latest reading and
[validation scope](documentation-refresh-2026-10-27.md) for that pass.

[Field guide](README.md) · [Visual Wiki](wiki/README.md) ·
[Three investigation journeys](wiki/investigation-journeys.md)

## October 30 addition

[Offline layered-review evaluation](layered-evaluation.md) adds the bundled
synthetic corpus, measured limits and an authorized operational acceptance plan.
The dated catalog count below is retained as its original inventory checkpoint.

## November 9 additions

These entries extend the dated inventory without changing its original count
or source basis.

| Document | Repository path |
| --- | --- |
| [Inspect a downloaded program](file-inspection.md) | `docs/file-inspection.md` |
| [Practical project improvements — November 9, 2026](project-improvements-20261109.md) | `docs/project-improvements-20261109.md` |

## Newly reconciled entries

| Document | Repository path |
| --- | --- |
| [Explicit model staging and existing-file verification](model-library.md) | `docs/model-library.md` |
| [Pinned Ollama transfer contract investigation](ollama-transfer-contract.md) | `docs/ollama-transfer-contract.md` |
| [Suricata engine-regression research packet](../contracts/suricata-eve/v1/qualification/README.md) | `contracts/suricata-eve/v1/qualification/README.md` |
| [Suricata synthetic fixture-and-oracle packet](../contracts/suricata-eve/v1/qualification/experiment/README.md) | `contracts/suricata-eve/v1/qualification/experiment/README.md` |
| [Offline Suricata laboratory candidate](../contracts/suricata-eve/v1/qualification/experiment/harness/README.md) | `contracts/suricata-eve/v1/qualification/experiment/harness/README.md` |
| [Connection lens acceptance — October 24, 2026](../design-qa.md) | `design-qa.md` |
| [Local map context for an observed address](address-location-map.md) | `docs/address-location-map.md` |
| [Documentation refresh — October 27, 2026](documentation-refresh-2026-10-27.md) | `docs/documentation-refresh-2026-10-27.md` |
| [Three investigation journeys](wiki/investigation-journeys.md) | `docs/wiki/investigation-journeys.md` |

## Start and governing contracts

| Document | Repository path |
| --- | --- |
| [Shared testing guide for Codex and Claude Code](../AGENTS.md) | `AGENTS.md` |
| [Changelog](../CHANGELOG.md) | `CHANGELOG.md` |
| [Claude Code project instructions](../CLAUDE.md) | `CLAUDE.md` |
| [Contributing to MEGALODON](../CONTRIBUTING.md) | `CONTRIBUTING.md` |
| [MEGALODON](../README.md) | `README.md` |
| [Security policy](../SECURITY.md) | `SECURITY.md` |
| [MEGALODON architecture security review](../SECURITY_REVIEW.md) | `SECURITY_REVIEW.md` |
| [MEGALODON MVP specification and proposed platform extension](../SPECIFICATION.md) | `SPECIFICATION.md` |
| [MEGALODON field guide](README.md) | `docs/README.md` |
| [Current state and evidence boundaries](current-state.md) | `docs/current-state.md` |
| [Complete documentation catalog](documentation-map.md) | `docs/documentation-map.md` |

## Task guides and technical references

| Document | Repository path |
| --- | --- |
| [ARTEX defense on a Google Wifi home network](artex-home-network-defense.md) | `docs/artex-home-network-defense.md` |
| [Router compatibility and capture placement](router-compatibility.md) | `docs/router-compatibility.md` |
| [Switch compatibility and mirror placement](switch-compatibility.md) | `docs/switch-compatibility.md` |
| [Installing Suricata: offline configuration](installing-suricata.md) | `docs/installing-suricata.md` |
| [Qwen completion and result integrity](advisory-result-integrity.md) | `docs/advisory-result-integrity.md` |
| [Alert lifecycle and delivery outbox contract](alert-lifecycle-contract.md) | `docs/alert-lifecycle-contract.md` |
| [Alert lifecycle wiring survey](alert-lifecycle-wiring-survey.md) | `docs/alert-lifecycle-wiring-survey.md` |
| [Alert Workload Lab](alert-workload-lab.md) | `docs/alert-workload-lab.md` |
| [Qwen anomaly explanation contract](anomaly-advisory-contract.md) | `docs/anomaly-advisory-contract.md` |
| [Main integration of the anomaly and Qwen pipeline](anomaly-main-integration.md) | `docs/anomaly-main-integration.md` |
| [AI-assisted anomaly pipeline](anomaly-pipeline.md) | `docs/anomaly-pipeline.md` |
| [Run an offline anomaly review](anomaly-triage.md) | `docs/anomaly-triage.md` |
| [MEGALODON Automation Contract](automation-contract.md) | `docs/automation-contract.md` |
| [Background tools inside MEGALODON](background-tools.md) | `docs/background-tools.md` |
| [Baseline byte and time consistency](baseline-realizability.md) | `docs/baseline-realizability.md` |
| [Source build-input inventory](build-input-inventory.md) | `docs/build-input-inventory.md` |
| [Capture failure reporting](capture-failure-policy.md) | `docs/capture-failure-policy.md` |
| [Completed ClamAV scan summary v1](clamav-summary-v1.md) | `docs/clamav-summary-v1.md` |
| [Compact packet history](compact-history.md) | `docs/compact-history.md` |
| [Local companion collection and report watching](companion-automation.md) | `docs/companion-automation.md` |
| [Install and check optional companion tools](companion-setup.md) | `docs/companion-setup.md` |
| [Check core configuration before startup](config-preflight.md) | `docs/config-preflight.md` |
| [Local control room contract](control-room-contract.md) | `docs/control-room-contract.md` |
| [Dashboard HTTP and presentation contract](dashboard-http-contract.md) | `docs/dashboard-http-contract.md` |
| [Local command center: operator and acceptance runbook](dashboard-operations.md) | `docs/dashboard-operations.md` |
| [Setup controls and model readiness](setup-console.md) | `docs/setup-console.md` |
| [Visual Findings review](findings-review.md) | `docs/findings-review.md` |
| [Bounded dashboard SQLite reads](dashboard-query-budget.md) | `docs/dashboard-query-budget.md` |
| [CI dependency and action policy](dependency-policy.md) | `docs/dependency-policy.md` |
| [Efficient recording and automatic visual reports](efficient-recording-reports.md) | `docs/efficient-recording-reports.md` |
| [Exact-head evidence and the retired owner lifecycle gate](exact-head-owner-lifecycle.md) | `docs/exact-head-owner-lifecycle.md` |
| [Threat context and SIEM/SOAR exchange contract](external-exchange-contract.md) | `docs/external-exchange-contract.md` |
| [Workspace audit and desktop and phone evidence](gui-revamp-audit.md) | `docs/gui-revamp-audit.md` |
| [Start with the visual workspace](gui-quick-start.md) | `docs/gui-quick-start.md` |
| [Read-only host-backup evidence admission](host-backup-evidence.md) | `docs/host-backup-evidence.md` |
| [Restore files from a verified backup](file-restore.md) | `docs/file-restore.md` |
| [Local host security and dated threat context](host-security.md) | `docs/host-security.md` |
| [Visual HUD and companion setup](hud-workflow.md) | `docs/hud-workflow.md` |
| [Ingestion integrity and reconciliation](ingestion-integrity.md) | `docs/ingestion-integrity.md` |
| [Ubuntu installed-wheel recovery evidence](installed-recovery-evidence.md) | `docs/installed-recovery-evidence.md` |
| [Native Linux installer lifecycle qualification](installer-lifecycle-evidence.md) | `docs/installer-lifecycle-evidence.md` |
| [MEGALODON integration hub contract](integration-hub.md) | `docs/integration-hub.md` |
| [Unambiguous JSONL evidence admission](jsonl-admission.md) | `docs/jsonl-admission.md` |
| [Live connection atlas](live-connection-globe.md) | `docs/live-connection-globe.md` |
| [Live PC graphs and free local tools](live-pc-telemetry.md) | `docs/live-pc-telemetry.md` |
| [Local Qwen advisory contract](local-model-advisory-contract.md) | `docs/local-model-advisory-contract.md` |
| [Operator-owned local model binding](local-model-binding.md) | `docs/local-model-binding.md` |
| [Local Ollama/Qwen readiness integration](local-model-readiness.md) | `docs/local-model-readiness.md` |
| [Choose a local AI model](local-model-selection.md) | `docs/local-model-selection.md` |
| [Install or run MEGALODON on a local Linux PC](local-pc-setup.md) | `docs/local-pc-setup.md` |
| [Local posture receipt](local-posture.md) | `docs/local-posture.md` |
| [Managed evidence: measured capacity](managed-evidence-capacity.md) | `docs/managed-evidence-capacity.md` |
| [Expanded local HUD and managed evidence](managed-evidence.md) | `docs/managed-evidence.md` |
| [Completed Nmap inventory profile v1](nmap-inventory-v1.md) | `docs/nmap-inventory-v1.md` |
| [Offline metadata analysis v1](offline-analysis.md) | `docs/offline-analysis.md` |
| [Candidate support in offline dashboard summaries](offline-candidate-consistency.md) | `docs/offline-candidate-consistency.md` |
| [Deterministic Ollama/Qwen generate-request contract](ollama-generate-request-contract.md) | `docs/ollama-generate-request-contract.md` |
| [Offline Ollama identity intake](ollama-identity-intake.md) | `docs/ollama-identity-intake.md` |
| [Operator workflow index](operator-workflows.md) | `docs/operator-workflows.md` |
| [Supported systems](supported-systems.md) | `docs/supported-systems.md` |
| [Windows and Linux platform baseline](platform-baseline.md) | `docs/platform-baseline.md` |
| [Qwen adversarial evaluation receipt](qwen-adversarial-evaluation.md) | `docs/qwen-adversarial-evaluation.md` |
| [Qwen/Ollama profile lab and upgrade strategy](qwen-profile-lab.md) | `docs/qwen-profile-lab.md` |
| [Operator hardening recipe for the Qwen/Ollama provider](qwen-provider-hardening.md) | `docs/qwen-provider-hardening.md` |
| [Red, blue, and purple security practice](red-blue-security-guide.md) | `docs/red-blue-security-guide.md` |
| [Offline reference data and synthetic corpus](reference-data.md) | `docs/reference-data.md` |
| [Reference Library: recovery, provenance, and exact-query contract](reference-library-recovery.md) | `docs/reference-library-recovery.md` |
| [Repository currentness v1](repository-currentness.md) | `docs/repository-currentness.md` |
| [Repository hygiene guard](repository-hygiene.md) | `docs/repository-hygiene.md` |
| [Local security knowledge and patterns](security-knowledge.md) | `docs/security-knowledge.md` |
| [Imported security scan receipt](security-scan-receipt.md) | `docs/security-scan-receipt.md` |
| [Software downloads](software-downloads.md) | `docs/software-downloads.md` |
| [SQLite backup and restore-to-new-destination contract](sqlite-recovery-contract.md) | `docs/sqlite-recovery-contract.md` |
| [Audit-write failure and retention boundaries](storage-failure-policy.md) | `docs/storage-failure-policy.md` |
| [Storage layout and data boundaries](storage-layout.md) | `docs/storage-layout.md` |
| [Configure support apps from the local HUD](support-configuration.md) | `docs/support-configuration.md` |
| [Suricata evidence projection v1](suricata-evidence-projection.md) | `docs/suricata-evidence-projection.md` |
| [Offline threat-context reader v1](threat-context-reader.md) | `docs/threat-context-reader.md` |
| [Threat-signal detection layer and IOC watchlist](threat-detection.md) | `docs/threat-detection.md` |
| [Host tripwires: canary files and login review](host-tripwires.md) | `docs/host-tripwires.md` |
| [Off-machine alerts: webhooks and syslog](off-machine-alerts.md) | `docs/off-machine-alerts.md` |
| [Ransomware watch: live file-encryption alarm](ransomware-watch.md) | `docs/ransomware-watch.md` |
| [Persistence watch: services, jobs, keys and startup files](persistence-watch.md) | `docs/persistence-watch.md` |
| [Extensions check: browser and editor add-ons, baselined and watched](extensions-check.md) | `docs/extensions-check.md` |
| [Listener watch: new listening ports and bind shells](listener-watch.md) | `docs/listener-watch.md` |
| [Program integrity: trojaned programs and libraries](binary-integrity.md) | `docs/binary-integrity.md` |
| [Process ancestry watch: web shells and exploited services](process-ancestry.md) | `docs/process-ancestry.md` |
| [Exec graph: what each program starts, learned (Good-Turing)](exec-graph.md) | `docs/exec-graph.md` |
| [Rootkit cross-checks: hidden processes, modules, ports and files](rootkit-check.md) | `docs/rootkit-check.md` |
| [Device watch: new keyboards, network adapters and storage](device-watch.md) | `docs/device-watch.md` |
| [Web-root watch: dropped scripts and web shells](webroot-watch.md) | `docs/webroot-watch.md` |
| [Egress watch: programs connecting out](egress-watch.md) | `docs/egress-watch.md` |
| [eBPF watch: kernel programs modern rootkits use](ebpf-watch.md) | `docs/ebpf-watch.md` |
| [Container watch: escapes and ways out to the host](container-watch.md) | `docs/container-watch.md` |
| [Hardening drift: weaker protections and quiet ways to root](hardening-drift.md) | `docs/hardening-drift.md` |
| [Package sources and signing keys: who may sign what gets installed](package-sources.md) | `docs/package-sources.md` |
| [Trusted certificates: roots added, bundles redirected, checks turned off](trust-store.md) | `docs/trust-store.md` |
| [Exposed secrets: keys, tokens and passwords others can read](exposed-secrets.md) | `docs/exposed-secrets.md` |
| [Security report and account coverage](security-report.md) | `docs/security-report.md` |
| [One lookup: every local record of an address, program, package or CVE](lookup.md) | `docs/lookup.md` |
| [Attack stages: did they get in?](attack-stages.md) | `docs/attack-stages.md` |
| [Incident timeline: each incident's findings, decisions and actions in order](incident-timeline.md) | `docs/incident-timeline.md` |
| [Command log: every started program, in a log that cannot be quietly rewritten](command-log.md) | `docs/command-log.md` |
| [Evidence off the machine: the command log and evidence bundles copied to the fleet collector](evidence-shipping.md) | `docs/evidence-shipping.md` |
| [Process memory: fileless code, found and saved](memory-capture.md) | `docs/memory-capture.md` |
| [Fleet view: every machine's heartbeats and alerts in one place](fleet.md) | `docs/fleet.md` |
| [Stage 0 evidence, December 28](stage0-evidence-20261228.md) | `docs/stage0-evidence-20261228.md` |
| [Stage 0 evidence, December 29](stage0-evidence-20261229.md) | `docs/stage0-evidence-20261229.md` |
| [Design: a brake for floods](plans/limit-service.md) | `docs/plans/limit-service.md` |
| [Enforcement: carrying out allowed decisions, with undo](enforcement.md) | `docs/enforcement.md` |
| [Guardian advice](guardian-advice.md) | `docs/guardian-advice.md` |
| [Guardian red team](redteam.md) | `docs/redteam.md` |
| [Guardian requests: an assistant asks, you approve, enforcement acts](guardian.md) | `docs/guardian.md` |
| [Connecting an agent on another machine to guardian requests](guardian-connection.md) | `docs/guardian-connection.md` |
| [Malware check: ClamAV and YARA matches, confirmed and named](malware-check.md) | `docs/malware-check.md` |
| [Known-vulnerable software: fixes waiting, exposed services first](known-vulnerable-software.md) | `docs/known-vulnerable-software.md` |
| [EPSS: how likely a CVE is to be exploited](epss.md) | `docs/epss.md` |
| [CVE records: CISA's exploitation decision points beside KEV and EPSS](cve-records.md) | `docs/cve-records.md` |
| [Export findings to your own MISP](misp-export.md) | `docs/misp-export.md` |
| [Export findings to your own SIEM](siem-export.md) | `docs/siem-export.md` |
| [Package inventory: what is installed, as CycloneDX](package-inventory.md) | `docs/package-inventory.md` |
| [MISP's Dec 2026 security fixes, checked against the HUD](misp-security-fixes-review.md) | `docs/misp-security-fixes-review.md` |
| [Text an attacker writes into the evidence: parsers reviewed](attacker-written-fields-review.md) | `docs/attacker-written-fields-review.md` |
| [One checkup, one page to send](checkup.md) | `docs/checkup.md` |
| [Who can become root](root-access.md) | `docs/root-access.md` |
| [Is a firewall in front of it](firewall-view.md) | `docs/firewall-view.md` |
| [Firewall cases and what really connected](../tests/fixtures/firewall_view/README.md) | `tests/fixtures/firewall_view/README.md` |
| [Made-up check results for the checkup](../tests/fixtures/checkup/README.md) | `tests/fixtures/checkup/README.md` |
| [Made-up computers for the root access check](../tests/fixtures/root_access/README.md) | `tests/fixtures/root_access/README.md` |
| [From your network to root](ways-in.md) | `docs/ways-in.md` |
| [Made-up results for the map from your network to root](../tests/fixtures/ways_in/README.md) | `tests/fixtures/ways_in/README.md` |
| [Keys that open this computer](login-keys.md) | `docs/login-keys.md` |
| [Made-up computers for the key check](../tests/fixtures/login_keys/README.md) | `tests/fixtures/login_keys/README.md` |
| [Open doors: services that let anyone in with no password](open-doors.md) | `docs/open-doors.md` |
| [Exposure rank: which internet-facing service to close first](exposure-rank.md) | `docs/exposure-rank.md` |
| [Web session label: spot a signed-in session used from two places](web-session-label.md) | `docs/web-session-label.md` |
| [AI assistants another device can steer](ai-assistants.md) | `docs/ai-assistants.md` |
| [Rhythm check: beacons the interval rule misses, and rhythms that went silent](rhythm-check.md) | `docs/rhythm-check.md` |
| [APK review: Android app files checked offline](apk-review.md) | `docs/apk-review.md` |
| [Firmware key check: private keys inside images and packages](firmware-keys.md) | `docs/firmware-keys.md` |
| [Trap trail for a web site](trap-trail.md) | `docs/trap-trail.md` |
| [Mail check: one saved message read offline for phishing marks](mail-check.md) | `docs/mail-check.md` |
| [Boot integrity: kernels, initramfs, bootloader and boot-time protections](boot-integrity.md) | `docs/boot-integrity.md` |
| [Measured boot: the event log replayed against the PCRs](measured-boot.md) | `docs/measured-boot.md` |
| [Pressure check: more than this machine can take](pressure-check.md) | `docs/pressure-check.md` |
| [Clock quality: synchronized, stepped or unknown](clock-quality.md) | `docs/clock-quality.md` |
| [Crypto inventory: what the host relies on, and its IR 8547 era](crypto-inventory.md) | `docs/crypto-inventory.md` |
| [Login watch: successful logins that do not fit](login-watch.md) | `docs/login-watch.md` |
| [Credential access watch: who reads keys, passwords and tokens](credential-watch.md) | `docs/credential-watch.md` |
| [Tamper detection: a sensor switched off or changed](tamper-detection.md) | `docs/tamper-detection.md` |
| [Scheduling the host watches](scheduling.md) | `docs/scheduling.md` |
| [Evidence collection: sealed, hashed snapshots](evidence-collection.md) | `docs/evidence-collection.md` |
| [Response engine: shadow-mode automated response](response-engine.md) | `docs/response-engine.md` |
| [Automated attack campaigns: machine-speed attackers across sensors](automated-campaigns.md) | `docs/automated-campaigns.md` |
| [Self-test drill: prove the detections fire](self-test-drill.md) | `docs/self-test-drill.md` |
| [Log integrity: wiped, truncated or rewritten logs](log-integrity.md) | `docs/log-integrity.md` |
| [Review security news](news-tracking.md) | `docs/news-tracking.md` |
| [Threat-feed refresh into the IOC watchlist](threat-feeds.md) | `docs/threat-feeds.md` |
| [Tool heartbeat and one-click install](tool-heartbeat.md) | `docs/tool-heartbeat.md` |
| [Local tool readiness receipt](tool-readiness.md) | `docs/tool-readiness.md` |
| [Ubuntu candidate evidence coverage index](ubuntu-candidate-coverage.md) | `docs/ubuntu-candidate-coverage.md` |
| [Ubuntu 24.04 release-evidence boundary](ubuntu-release-evidence.md) | `docs/ubuntu-release-evidence.md` |
| [Visual operations and local defense](visual-operations-defense.md) | `docs/visual-operations-defense.md` |
| [Zeek Community ID grouping hint](zeek-community-id-correlation.md) | `docs/zeek-community-id-correlation.md` |
| [Hosted snapshot viewer and local application](../site/README.md) | `site/README.md` |

## Planning and acceptance material

| Document | Repository path |
| --- | --- |
| [Adapter identity and accepted/rejected count receipts: design note](adapter-count-receipts-design.md) | `docs/adapter-count-receipts-design.md` |
| [ADR-0006: Evidence status badges — a fixed five-level claim taxonomy](adr/0006-evidence-status-badges.md) | `docs/adr/0006-evidence-status-badges.md` |
| [Architecture decision record index](adr/README.md) | `docs/adr/README.md` |
| [ADR-NNNN: Short decision title](adr/TEMPLATE.md) | `docs/adr/TEMPLATE.md` |
| [Local AI control plane (draft, opt-in)](ai-control-plane.md) | `docs/ai-control-plane.md` |
| [Local command center: connection advancement plan](connection-advancement-plan.md) | `docs/connection-advancement-plan.md` |
| [Linux dashboard browser acceptance](dashboard-browser-acceptance.md) | `docs/dashboard-browser-acceptance.md` |
| [Fixed-detector synthetic acceptance receipt](detector-acceptance.md) | `docs/detector-acceptance.md` |
| [Evidence and claim alignment review](evidence-alignment-review.md) | `docs/evidence-alignment-review.md` |
| [Full uninstall: inventory and removal gates](full-uninstall-design.md) | `docs/full-uninstall-design.md` |
| [HUD connectivity and realism review — 2026-09-19](hud-connectivity-review.md) | `docs/hud-connectivity-review.md` |
| [Local-model containment acceptance plan (future gate)](local-model-containment-acceptance-plan.md) | `docs/local-model-containment-acceptance-plan.md` |
| [Local PC readiness review — 2026-09-19](local-pc-readiness-review.md) | `docs/local-pc-readiness-review.md` |
| [macOS core acceptance](macos-core-acceptance.md) | `docs/macos-core-acceptance.md` |
| [Mac software, OS readiness and installation limitations](macos-install-readiness.md) | `docs/macos-install-readiness.md` |
| [Incident-informed model containment review](model-containment-review.md) | `docs/model-containment-review.md` |
| [Networking context for local AI reviews](network-review-context.md) | `docs/network-review-context.md` |
| [Project gap review and action](project-gap-review.md) | `docs/project-gap-review.md` |
| [Prompt: grow MEGALODON into the defense its name describes](prompts/cyber-defense-expansion.md) | `docs/prompts/cyber-defense-expansion.md` |
| [Issue #446: Qwen Airlock owner-decision packet](qwen-446-owner-decision-packet.md) | `docs/qwen-446-owner-decision-packet.md` |
| [Qwen provider candidate binding and bounded qualification](qwen-provider-binding-plan.md) | `docs/qwen-provider-binding-plan.md` |
| [Resource-informed MEGALODON advancement](resource-informed-advancement.md) | `docs/resource-informed-advancement.md` |
| [Review-gate canary](review-gate-canary.md) | `docs/review-gate-canary.md` |
| [Local knowledge and patterns: acceptance record](security-knowledge-acceptance.md) | `docs/security-knowledge-acceptance.md` |
| [System opportunity map](system-opportunity-map.md) | `docs/system-opportunity-map.md` |
| [Native Windows core acceptance v1](windows-core-acceptance.md) | `docs/windows-core-acceptance.md` |

## Preserved historical records

| Document | Repository path |
| --- | --- |
| [Operator-host AI observation — 2026-09-21](ai-host-observation-2026-09-21.md) | `docs/ai-host-observation-2026-09-21.md` |
| [Repository and document alignment — 2026-09-17](document-alignment-2026-09-17.md) | `docs/document-alignment-2026-09-17.md` |
| [Document and file alignment — 2026-09-20](document-alignment-2026-09-20.md) | `docs/document-alignment-2026-09-20.md` |
| [Repository, Console, and telemetry alignment — 2026-09-21](document-alignment-2026-09-21.md) | `docs/document-alignment-2026-09-21.md` |
| [Document review and selected engineering work](document-review-2026-09-15.md) | `docs/document-review-2026-09-15.md` |
| [Documentation reconciliation — October 22, 2026](documentation-refresh-2026-10-22.md) | `docs/documentation-refresh-2026-10-22.md` |
| [License decision — 2026-09-20](license-decision-2026-09-20.md) | `docs/license-decision-2026-09-20.md` |
| [Issue #446 zero-effect reconciliation — 2026-10-07](qwen-446-zero-effect-reconciliation-2026-10-07.md) | `docs/qwen-446-zero-effect-reconciliation-2026-10-07.md` |
| [Repository audit and correction — October 1, 2026](repository-audit.md) | `docs/repository-audit.md` |
| [Repository correction review and PR delivery — 2026-09-11](repository-review-2026-09-11.md) | `docs/repository-review-2026-09-11.md` |
| [Research-backed integration direction — 2026-09-19](research-backed-integrations-2026-09-19.md) | `docs/research-backed-integrations-2026-09-19.md` |
| [Defense Console source alignment](site-source-alignment.md) | `docs/site-source-alignment.md` |
| [Unified roadmap: repository reconciliation](unified-roadmap-currentness.md) | `docs/unified-roadmap-currentness.md` |
| [Zeek conn.log producer selection packet — 2026-10-04](zeek-producer-selection-packet-2026-10-04.md) | `docs/zeek-producer-selection-packet-2026-10-04.md` |

## Versioned contract documentation

| Document | Repository path |
| --- | --- |
| [Alert lifecycle contract v1](../contracts/alert-lifecycle/v1/README.md) | `contracts/alert-lifecycle/v1/README.md` |
| [Automation contract v1](../contracts/automation/v1/README.md) | `contracts/automation/v1/README.md` |
| [MEGALODON build-input inventory v1](../contracts/build-inputs/v1/README.md) | `contracts/build-inputs/v1/README.md` |
| [External exchange contract v1](../contracts/external-exchange/v1/README.md) | `contracts/external-exchange/v1/README.md` |
| [Local model advisory contract v1](../contracts/local-model-advisory/v1/README.md) | `contracts/local-model-advisory/v1/README.md` |
| [Local-model adversarial evaluation receipt v1](../contracts/local-model-evaluation/v1/README.md) | `contracts/local-model-evaluation/v1/README.md` |
| [Local Ollama/Qwen profile candidate contract v1](../contracts/local-model-profile/v1/README.md) | `contracts/local-model-profile/v1/README.md` |
| [Local Ollama/Qwen readiness packet v1](../contracts/local-model-readiness/v1/README.md) | `contracts/local-model-readiness/v1/README.md` |
| [Deterministic Ollama generate-request contract v1](../contracts/ollama-generate-request/v1/README.md) | `contracts/ollama-generate-request/v1/README.md` |
| [Ollama model identity observation contract v1](../contracts/ollama-model-identity/v1/README.md) | `contracts/ollama-model-identity/v1/README.md` |
| [Ubuntu 24.04 evidence contract v1](../contracts/release-evidence/v1/README.md) | `contracts/release-evidence/v1/README.md` |
| [Repository currentness capture and manifest v1](../contracts/repository-currentness/v1/README.md) | `contracts/repository-currentness/v1/README.md` |
| [Security scan receipt v1](../contracts/security-scan-receipt/v1/README.md) | `contracts/security-scan-receipt/v1/README.md` |
| [SQLite recovery contract v1](../contracts/sqlite-recovery/v1/README.md) | `contracts/sqlite-recovery/v1/README.md` |
| [Suricata EVE alert contract v1](../contracts/suricata-eve/v1/README.md) | `contracts/suricata-eve/v1/README.md` |
| [Transactional Suricata durable-consumer contract v1](../contracts/suricata-eve/v1/consumer/README.md) | `contracts/suricata-eve/v1/consumer/README.md` |
| [Suricata 8.0.7 raw-EVE producer profile](../contracts/suricata-eve/v1/producer/README.md) | `contracts/suricata-eve/v1/producer/README.md` |
| [Bounded Suricata EVE reader contract v1](../contracts/suricata-eve/v1/reader/README.md) | `contracts/suricata-eve/v1/reader/README.md` |
| [Read-only Suricata consumer reconciliation contract v1](../contracts/suricata-eve/v1/reconciliation/README.md) | `contracts/suricata-eve/v1/reconciliation/README.md` |
| [Ubuntu candidate coverage contract v1](../contracts/ubuntu-candidate-coverage/v1/README.md) | `contracts/ubuntu-candidate-coverage/v1/README.md` |
| [Zeek 8.0.10 conn.log candidate producer profile — qualification pending](../contracts/zeek-conn-log/v1/producer/README.md) | `contracts/zeek-conn-log/v1/producer/README.md` |
| [Zeek 8.0.12 conn.log profile from one container build — not qualified](../contracts/zeek-conn-log/v1/producer-8.0.12/README.md) | `contracts/zeek-conn-log/v1/producer-8.0.12/README.md` |

## Wiki source

| Document | Repository path |
| --- | --- |
| [MEGALODON Documentation Wiki](wiki/README.md) | `docs/wiki/README.md` |
| [Evaluation brief (Wiki)](wiki/for-evaluators.md) | `docs/wiki/for-evaluators.md` |
| [How MEGALODON works (Wiki)](wiki/how-it-works.md) | `docs/wiki/how-it-works.md` |
| [The app suite (Wiki)](wiki/app-suite.md) | `docs/wiki/app-suite.md` |
| [Install MEGALODON (Wiki)](wiki/install.md) | `docs/wiki/install.md` |
| [Uninstall MEGALODON (Wiki)](wiki/uninstall.md) | `docs/wiki/uninstall.md` |
| [Help center (Wiki)](wiki/help-center.md) | `docs/wiki/help-center.md` |
| [Command reference (Wiki)](wiki/commands.md) | `docs/wiki/commands.md` |
| [Workspace notes and earlier editions (Wiki)](wiki/workspace-notes.md) | `docs/wiki/workspace-notes.md` |
| [Windows setup and updates](wiki/windows.md) | `docs/wiki/windows.md` |
| [Learning path](wiki/learning-path.md) | `docs/wiki/learning-path.md` |
| [Field exercises](wiki/field-exercises.md) | `docs/wiki/field-exercises.md` |
| [Builder Profile](wiki/builder-profile.md) | `docs/wiki/builder-profile.md` |
| [Development and Validation](wiki/development-and-validation.md) | `docs/wiki/development-and-validation.md` |
| [Engineering Case Studies](wiki/engineering-case-studies.md) | `docs/wiki/engineering-case-studies.md` |
| [Evidence Index](wiki/evidence-index.md) | `docs/wiki/evidence-index.md` |
| [Integrations and Local AI](wiki/integrations-and-qwen.md) | `docs/wiki/integrations-and-qwen.md` |
| [Operator Guide](wiki/operator-guide.md) | `docs/wiki/operator-guide.md` |
| [Practical Applications](wiki/practical-applications.md) | `docs/wiki/practical-applications.md` |
| [Technical Deep Dive](wiki/technical-deep-dive.md) | `docs/wiki/technical-deep-dive.md` |
| [Quick Start](wiki/quick-start.md) | `docs/wiki/quick-start.md` |
| [Roadmap and Current Limits](wiki/roadmap-and-limits.md) | `docs/wiki/roadmap-and-limits.md` |
| [Security Boundaries](wiki/security-boundaries.md) | `docs/wiki/security-boundaries.md` |
| [Visual Tour](wiki/visual-tour.md) | `docs/wiki/visual-tour.md` |
| [Visual assets and provenance](wiki/visual-assets.md) | `docs/wiki/visual-assets.md` |

## Community, templates and fixture notes

| Document | Repository path |
| --- | --- |
| [bug_report.md](../.github/ISSUE_TEMPLATE/bug_report.md) | `.github/ISSUE_TEMPLATE/bug_report.md` |
| [feature_or_evidence_gap.md](../.github/ISSUE_TEMPLATE/feature_or_evidence_gap.md) | `.github/ISSUE_TEMPLATE/feature_or_evidence_gap.md` |
| [PULL_REQUEST_TEMPLATE.md](../.github/PULL_REQUEST_TEMPLATE.md) | `.github/PULL_REQUEST_TEMPLATE.md` |
| [Contributor Code of Conduct](../CODE_OF_CONDUCT.md) | `CODE_OF_CONDUCT.md` |
| [Synthetic TSV atomic-failure fixture](../tests/fixtures/zeek_tsv_atomic/README.md) | `tests/fixtures/zeek_tsv_atomic/README.md` |

## Visual assets

| Document | Repository path |
| --- | --- |
| [Documentation visual sources](../assets/docs/README.md) | `assets/docs/README.md` |

## Current reconciliation

| Document | Repository path |
| --- | --- |
| [Documentation polish and source reconciliation](documentation-polish-2026-10-22.md) | `docs/documentation-polish-2026-10-22.md` |

## Maintaining the catalog

When adding or renaming Markdown, update this inventory and verify every local
file/anchor target. Preserve historical evidence. Do not refresh dated counts
or issue states by replacing their dates; add a new scoped reconciliation.
Wiki publication is generated by `.github/scripts/sync-wiki.sh` after the normal
merge gate. A draft documentation PR does not update the live Wiki.

## December 15 visual provenance

[Visual assets, graphs and Wiki publication](wiki/visual-assets.md) records the December 15 diagrams, historical captures, exact digests and reproduction checks.

| Document | Repository path |
| --- | --- |
| [December 8 visual refresh and performed checks](documentation-visual-refresh-2026-12-08.md) | `docs/documentation-visual-refresh-2026-12-08.md` |

The [project evolution chart](documentation-refresh-2026-12-08.md#the-project-so-far) is drawn from [`docs/project-evolution.tsv`](project-evolution.tsv).
