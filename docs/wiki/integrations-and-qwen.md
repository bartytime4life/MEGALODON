# Integrations and Local AI

![Research notes](https://raw.githubusercontent.com/bartytime4life/MEGALODON/6e9a01ae52dbecbafe8f545ac7b6c8ca68a01520/assets/docs/fieldbook/research.svg)

[Choose a companion by task](https://github.com/bartytime4life/MEGALODON/blob/main/docs/software-downloads.md#pick-the-smallest-useful-setup) · [Diagnose a missing result](https://github.com/bartytime4life/MEGALODON/blob/main/docs/companion-setup.md#readiness-ladder) · [Practice an abstention](field-exercises.md)

A tool can be installed without producing a recent record. A model can answer a runtime check while operational analysis remains paused. Verify the selected environment, timestamp and authority separately.

**[Windows integrations](windows.md)** · Live endpoint snapshots use Windows networking information. Optional protection adds Npcap and Suricata, ET Open updates and separate Defender and firewall observations. A validated feed tells you when the rules were checked. It cannot tell you whether an adapter observed a particular event.

## What crosses the local boundary?

[ARTEX findings](https://github.com/bartytime4life/MEGALODON/blob/main/docs/artex-findings-triage.md) enter review as a saved file. [Practice separating urgency from proof](field-exercises.md#compare-two-urgent-findings). [MISP export](https://github.com/bartytime4life/MEGALODON/blob/main/docs/misp-export.md) creates a local event file. A passing sharing check still leaves the disclosure decision with the operator. [CVE details](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cve-records.md) can use saved records. A separate fetch action is refused in Stage 0. **libsignal remains research only.**

[Compare all four projects](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#research-and-integration-boundaries)

## Can an AI agent take action?

An agent can only ask. [Guardian requests](https://github.com/bartytime4life/MEGALODON/blob/main/docs/guardian.md) accept one listed action on a numbered target, and nothing happens until you approve that exact request. The [connection guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/guardian-connection.md) covers an agent on another machine. It was tried with a standard test client on one machine only.

**NVIDIA NOCA** was the reason for this design. It has not been installed, connected or tested with MEGALODON. [See the four steps](security-boundaries.md#who-decides-a-guardian-request).

## How to check an AI explanation

Ask which record supports each sentence. If a packet covers ten minutes, it can describe those ten minutes. It cannot establish that the computer is safe. [The advisory change](https://github.com/bartytime4life/MEGALODON/pull/1644) addresses unsupported assurances. General AI remains **UNBOUND**.

**[Trace a manual search](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#where-the-answer-came-from)** · The local index returned two guides without contacting a model.

![The local index returned two guides without contacting a model.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/2026-12-16/manual.svg)

**Which result did you see?** A saved selection records your choice. A READY reply shows that the fixed diagnostic completed. Neither activates general analysis. [Setup supports three runtime adapters](https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-ai-integrations.md) and [six pinned catalog entries](https://github.com/bartytime4life/MEGALODON/blob/main/docs/model-library.md#pinned-catalog). Explain, Long read and Search preferences are saved for future use.

**What remains unknown?** [The component review](https://github.com/bartytime4life/MEGALODON/blob/main/docs/open-source-review.md#component-review) separates file identity from upstream support, training-data transparency and the runtime actually used. A model catalog entry alone answers none of the runtime acceptance questions.

**Three separate decisions** · Install Ollama, choose the model you want, then check its status. The violet **Download Qwen model** action targets the example tag. General analysis remains on hold. [Setup routes](https://github.com/bartytime4life/MEGALODON/blob/main/docs/software-downloads.md#choose-a-setup-route) · [Model limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/qwen-runtime-unbound.md).

The Linux TShark adapter accepts the 4.6.4 version banner at current source.
The earlier temporary-file probe and home-directory AppArmor limit remain
separate. The HUD session browses saved metadata. Wireshark desktop reads the
saved capture. [Offline analysis](https://github.com/bartytime4life/MEGALODON/blob/main/docs/offline-analysis.md#tshark-464-on-ubuntu-26041).

> [Findings walkthrough](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md#intrusion-detection) · [December 16 evidence and limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-16-status-and-evidence) · [December 6 coverage ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cybersecurity-coverage.md)

> Historical November 11 source orientation: `main@418fa54474f3f77d0758e94aab5735a516d8c43b` (November 11, 2026, America/Chicago). Older immutable links below retain their historical source snapshots. Source presence, runtime observations and native producer/model acceptance remain separate; see the [November 11 reading](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#november-11-source-orientation).

## Check a saved model choice

The [offline workbench](https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-model-acceptance-workbench.md) compares an explicitly saved Setup selection with an artifact receipt. The [Setup response test](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ollama-response-test.md) separately checks for a fixed response using the saved deadline. Findings displays the [general AI hold](https://github.com/bartytime4life/MEGALODON/blob/main/docs/qwen-runtime-unbound.md). Matching files or a successful response test does not activate general analysis.

## Distinguish planning, presence and data

The active static catalog has twelve entries: Python/SQLite, TShark/Wireshark, Zeek, Suricata, Scapy, nftables, ClamAV, osquery, local Qwen/Ollama, Nmap, Lynis and AIDE. A catalog entry describes a capability; executable/process observations describe presence; admitted evidence requires the selected workflow’s own contract.

The static `capabilities` and `hub-plan` commands execute nothing. The local HUD separately implements fixed support configuration, service-start controls, finite capture, bounded inventory/scan collectors, and completed-report watching. These are real host workflows with explicit scope and authorization, not capabilities granted by a catalog listing.

See [Background tools](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/background-tools.md), [Support configuration](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/support-configuration.md), and [the integration hub contract](../integration-hub.md).

## Sensor evidence remains source-specific

Saved-capture TShark analysis, closed Zeek JSON/TSV import, the strict Suricata alert publication chain and the HUD’s separate background observations have different schemas and acceptance boundaries. An offline importer does not start its producer. A background sensor summary does not become a core fixed-rule finding or establish offline producer qualification.

[#445](https://github.com/bartytime4life/MEGALODON/issues/445) tracks exact Zeek offline producer acceptance. [The IP inspector](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/visual-operations-defense.md) can read bounded recent EVE context without making it part of the strict admitted-detection chain. Packet, flow and alert counts are different units.

The current HUD guide makes this distinction visible: **Review sensor
observations** opens connection context; **Review findings** separately opens
the admitted Findings workspace. Sensor connection-summary mode can contain
usable metadata while packet capture is stopped, so its guidance does not
require packet capture. Refresh and navigation read observations or open views;
they do not start a producer. [Guidance source and tests](technical-deep-dive.md#current-arithmetic-and-view-identity).

## Installed local models in the HUD

Explicit Setup discovery can read the bounded installed-model catalog and save
a freshly matched tag/digest and compute preferences. The separate fixed READY
response diagnostic can load/test that saved model after deliberate operator
action; it takes no caller prompt, sends no telemetry and grants no operational
readiness. Operational generation remains blocked by this release's UNBOUND
fence for every model family. No model-generated executable path, shell command,
destination or scan scope is accepted. While that fence holds, the HUD's Local
AI panel shows **General AI analysis is paused** with a link to model setup,
and **Ask** stays unavailable.

Two things work while that fence holds. In Findings, the rules-based
**Evidence assistant** answers three fixed questions about the selected record:
what was recorded, which references and packet detail were returned, and what
remains unknown. It runs no model. [How it reads a finding](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md#ask-for-another-perspective).
The [offline help pilot](https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-ai-first-value.md)
scores supplied answers to eight synthetic product-help cases and compares
handoff records. It prepares a first assignment and connects to no model.

AI is optional for reading facts, coverage and reports. **Setup → Local AI →
Knowledge and automatic review** holds learning, explanation and reference-update
preferences. Disabled learning says **Local learning paused**; saved progress
and reviews remain readable. Reference results belong to the current submitted
query and revision, and saved device reviews belong to the current selection
revision. A late success or failure cannot replace a newer view. Failed support
status reads clear current capture/model summary claims rather than retaining a
previous pass as current evidence. [Intelligence regression tests](https://github.com/bartytime4life/MEGALODON/blob/418fa54474f3f77d0758e94aab5735a516d8c43b/tests/test_dashboard_intelligence_ui.py)
and [support-status tests](https://github.com/bartytime4life/MEGALODON/blob/418fa54474f3f77d0758e94aab5735a516d8c43b/tests/test_dashboard_support_config_ui.py) cover these presentation contracts.

The provider uses literal loopback. Local model code does not sandbox the separately operated Ollama service, prove its provenance, or grant response authority. Read [model selection](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/local-model-selection.md) and [the original Qwen advisory contract](../local-model-advisory-contract.md).

## Canonical Qwen Airlock is still held

[The canonical record](https://github.com/bartytime4life/MEGALODON/blob/e2bafb3f52d5d7f827557d83b43c81017f645a4b/config/model-bindings/qwen.unbound.json) remains **UNBOUND / NOT_RECORDED**.
The [release fence](https://github.com/bartytime4life/MEGALODON/blob/main/docs/qwen-runtime-unbound.md) has no BOUND path or
operator override. Operational generation remains held across model families.
Explicit catalog/selection and the fixed response diagnostic have separate,
limited scope. [#446](https://github.com/bartytime4life/MEGALODON/issues/446) was closed on November 2 Central time.
Provider provenance, loaded-byte attestation, signed evaluation and accepted
model execution remain distinct evidence requirements.

The [offline acceptance workbench](https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-model-acceptance-workbench.md)
collects an explicit-file preparation plan with missing evidence and fixed
HOLDs. It reads supplied records without contacting Ollama or inspecting the
host. Observations beside an UNBOUND record stay separate; cross-record
consistency for a hypothetical BOUND candidate is not active runtime admission.
Its immutable execution specification describes a proposed evaluation before
results exist, and grants no permission to execute it. Model diagnostics,
native evaluation, independent review and owner activation remain separate
steps requiring their applicable authorization and evidence.

[Runtime-gate tests](https://github.com/bartytime4life/MEGALODON/blob/e2bafb3f52d5d7f827557d83b43c81017f645a4b/tests/test_qwen_runtime_gate.py) and
[diagnostic tests](https://github.com/bartytime4life/MEGALODON/blob/e2bafb3f52d5d7f827557d83b43c81017f645a4b/tests/test_ollama_model_test.py) distinguish these
entry points. The [October reconciliation](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/qwen-446-zero-effect-reconciliation-2026-10-07.md) and its original sentinel results remain historical; they do not lift the current release fence.

## Local host security and dated reference context

Lynis runs a bounded unprivileged audit; AIDE creates an explicit initial
baseline and compares a fixed readable critical-file scope. A baseline records
what exists, not that the PC is clean. Package installation can enable native
service behavior, including the distribution Lynis timer.

Explicit refresh downloads fixed Spamhaus DROP/IPsum resources. A dated match
is context, not a detection or an automatic block. These results remain separate
from admitted network alerts. Read [host security](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/host-security.md)
for limits, package side effects, private reports and interpretation.

## Recovery evidence and current technical detail

Setup now includes read-only recovery readiness and separately pinned external
backup/isolated-test receipts. The validator opens no backup and runs no test;
host restoration remains unavailable and `restore_eligible` is false. AIDE,
dated reference context and AI commentary cannot change that boundary.
[Receipt contract](https://github.com/bartytime4life/MEGALODON/blob/2cb706039724d9ea0bda09cbd3c17698b15ba55c/docs/host-backup-evidence.md) and
[technical deep dive](technical-deep-dive.md#recovery-evidence-without-a-restore-engine).

[PR #663](https://github.com/bartytime4life/MEGALODON/pull/663) admits listener posture before model inventory reads.
This closes that metadata-request ordering gap; it does not sandbox Ollama or
complete #446. [AI authority diagram](technical-deep-dive.md#ai-admission-before-explanation).

[Visual assets and provenance](visual-assets.md).
