# Roadmap and Current Limits

**Repeated SSH alerts** — [Compare retained desktop and boot evidence](engineering-case-studies.md#when-a-client-keeps-retrying-ssh). Shared inspection remains a proposal until equivalent coverage and failure recovery are demonstrated. A workstation alone cannot establish household coverage.

**Operator guide priorities** · [Review current features and proposed changes](https://github.com/bartytime4life/MEGALODON/blob/main/docs/operator-guide.md#what-you-can-use-today). The [training cases](field-exercises.md) identify gaps in retention, per-event explanations and rollback verification. Course completion cannot close those gates. The issue counts below are dated snapshots.

## December 22 open work

![Thirteen issues across M02 to M07. Four concern the isolated lab and two concern platform portability.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/c991adcec27ae1529e0cdd1d34fa73a87832aa7c/assets/docs/2026-12-22/open-work.svg)

[All 13 next steps](https://github.com/bartytime4life/MEGALODON/blob/main/docs/field-review-2026-12-22.md#six-milestones) · [Issue data](https://github.com/bartytime4life/MEGALODON/blob/main/docs/field-review-2026-12-22.tsv) · [Live milestones](https://github.com/bartytime4life/MEGALODON/milestones)

The [Windows updater candidate](https://github.com/bartytime4life/MEGALODON/issues/1701) still needs clean-machine results, a real upgrade and recovery after interruption. The [core receipts](https://github.com/bartytime4life/MEGALODON/issues/1254) need matching revisions across Apple Silicon, Intel and Windows. A successful rule refresh cannot settle either decision.

## What would change the decision?

**Stage 0 · UNBOUND · HOLD** · [December 22 review](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-22-source)

- **Detection quality** requires measured misses and false alarms on held-out examples. Keep synthetic results separate from native observations.
- **AI assistance** needs cited answers, correct abstentions and a comparison with unaided review. A successful diagnostic answers only whether the diagnostic worked.
- **Platform readiness** needs one reproducible Linux candidate and separate Mac and Windows evidence. A software checklist cannot establish sensor coverage.
- **Guardian requests** need a real agent on a second computer in the lab, then a real incident with an owner present. So far there is a scripted rehearsal and a standard test client on one machine. NVIDIA NOCA has not been connected or tested with MEGALODON.
- **Private handoff** remains a research question. Keep files local until a separate review establishes what may leave, who may receive it and how the operator consents.

## Historical checkpoints

**December 15 decisions** · [14 issues across six open milestones](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-12-15.md#milestones-and-open-work), unchanged since December 14. The Linux release candidate still needs a complete packet for one revision. The AI and lab decisions remain separate. Follow [#1253](https://github.com/bartytime4life/MEGALODON/issues/1253) for the packet and [#1254](https://github.com/bartytime4life/MEGALODON/issues/1254) for native desktop evaluation.

**Offline review** · [Compare two local release inventories](https://github.com/bartytime4life/MEGALODON/blob/main/docs/open-source-review.md#offline-release-comparison) and open the JSON under **Reports → Release inventory**. A missing declaration count stays unknown. Installed software requires separate evidence.

**December 12 setup evidence** · [Linux recipe counts and one Mac arm64 build](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-12-setup-evidence) · [Platform acceptance limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/platform-baseline.md)

The [December 6 coverage ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cybersecurity-coverage.md)
counts 36 named product outcomes and records the evidence needed for each.
The December 2 weighted estimate below keeps its historical basis.

> [Findings walkthrough](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md#intrusion-detection) · [December 16 evidence and limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-16-status-and-evidence) · [December 6 coverage ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cybersecurity-coverage.md)

## Implemented source, separate acceptance

Historical November 11 documentation basis: [`main@418fa54474f3f77d0758e94aab5735a516d8c43b`](https://github.com/bartytime4life/MEGALODON/commit/418fa54474f3f77d0758e94aab5735a516d8c43b),
November 11, 2026 (America/Chicago). Earlier recorded workflow and platform
results below keep their original revisions.

The inspected source includes the local Linux HUD, bounded metadata detection,
managed history and local reports, optional companion workflows and local-model
selection, Lynis/AIDE host checks, dated threat-reference context, and a
qualified finding → event → ingestion-run inspector. Core evidence reads,
legacy plan-only firewall interfaces and separately protected HUD actions have
different contracts. Implementation does not authorize operation.

The November 11 source also included exact/indexed hourly comparisons, integer CPU
tick aggregation, final-only report percentage rounding, selection-bound report
pages and revision-bound search/device reviews. The guided HUD recommends
existing read-only views from the current source mode, distinguishes sensor
context from admitted Findings, and labels paused/unavailable status explicitly.
These are merged source improvements, not newly qualified sensors, models or
installed-host behavior. [Technical contracts](technical-deep-dive.md#current-arithmetic-and-view-identity).

[Current state](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md)
maps these claims to source. [Case studies](engineering-case-studies.md) retain
their historical October 11 source pin and October 1 benchmark.

## The next evidence gates

| Tracked acceptance record | Gate to satisfy |
| --- | --- |
| [#445](https://github.com/bartytime4life/MEGALODON/issues/445) · Open | Qualify the selected Zeek 8.0.10 producer with authenticated provenance and matching native output. |
| [#446](https://github.com/bartytime4life/MEGALODON/issues/446) · Closed | Canonical record stays UNBOUND. Real-provider acceptance, loaded bytes, signed evaluation and independent review still require their own evidence. |
| [#732](https://github.com/bartytime4life/MEGALODON/issues/732) · Open | Finish the model staging/library follow-up. Explicit model preparation and operational inference remain separate. |
| [#750](https://github.com/bartytime4life/MEGALODON/issues/750) · Open | Complete the Stage 0 OS boundary and independent/owner acceptance. Named entry fences and synthetic package parity are partial evidence. |

The [Stage 0 entry-fence contract](https://github.com/bartytime4life/MEGALODON/blob/418fa54474f3f77d0758e94aab5735a516d8c43b/docs/offline-analysis.md#stage-0-application-entry-fence--issue-750)
states its implemented scope and remaining gates. Trusted process-local checks
are not OS filesystem/network containment or universal helper coverage.

The [UNBOUND release fence](https://github.com/bartytime4life/MEGALODON/blob/418fa54474f3f77d0758e94aab5735a516d8c43b/docs/qwen-runtime-unbound.md)
blocks operational generation across model families. Catalog/selection and the
fixed response diagnostic are explicit preparation exceptions; changing a model
or preference does not activate operational inference.

Issue #345 closed after #656; #662 later qualified macOS writer fixtures without
changing production ancestry checks. Native macOS/operator acceptance remains
separate. The older #660 profile was Playwright 1.64.0. Merged #779 qualified the maintained Linux 1.65.2 profile. The historical October 22 CI, Linux browser and CodeQL successes apply
to `2cb706039724d9ea0bda09cbd3c17698b15ba55c`; they are not runs of the November
source. The [November validation record](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-11-11.md)
separates later candidate checks, merge identity and fresh documentation checks.
Neither establishes installed-PC or cross-platform acceptance.

Merged #664/#665 add read-only recovery readiness and external backup/test receipt
admission. They add no host restoration. Merged #663 admits listener posture
before model inventory, without completing canonical Qwen acceptance.

## December 1 lab and Stage 0 gates

The Linux x86-64 [Stage 0 status command](https://github.com/bartytime4life/MEGALODON/blob/main/docs/offline-analysis.md#kernel-confinement-of-the-stage-0-command)
applies a kernel filter after startup. Native work still needs the evidence in
[#750](https://github.com/bartytime4life/MEGALODON/issues/750). The [M06 plan](https://github.com/bartytime4life/MEGALODON/issues/974)
has synthetic mock and traffic evidence plus staged image bytes. Producer
qualification, isolation, predecessor dispositions and the owner decision
remain prerequisites for a native passive or alert-only run.

## December 2 status

The [status page](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-2-status-and-evidence) lists
what merged after December 1 and separates what works from what does not.

- **Works, with evidence.** The suite passes in hosted CI and on the owner's PC.
  The fixtures-only drill passes there. Its scheduled watches and checks are
  installed and running, with no restart in the sampled window.
- **Failed at the pinned baseline.** Offline TShark analysis failed against
  TShark 4.6.4 on Ubuntu 26.04.1. The
  [details](https://github.com/bartytime4life/MEGALODON/blob/main/docs/offline-analysis.md#tshark-464-on-ubuntu-26041)
  distinguish PR #1024's version-line correction from the remaining AppArmor
  read limit; they do not establish an installed upgrade or native acceptance.
- **Held by design.** Local AI analysis is off in this release; the HUD now
  says so. Stage 0 acceptance is on hold.
- **Not shown.** Sensor coverage on the owner's PC, the response engine's
  network input there, native Zeek, a native lab run, other platforms and a
  release.

The [completeness estimate](https://github.com/bartytime4life/MEGALODON/blob/main/docs/completeness-vision.md) reads this as roughly
two thirds built and under one third proven. It is a judgment, not a
measurement.

| Tracked acceptance record | Gate to satisfy |
| --- | --- |
| [#973](https://github.com/bartytime4life/MEGALODON/issues/973) · Open | Verify the finite operator-intent and mock response lifecycle. Synthetic. |
| [#974](https://github.com/bartytime4life/MEGALODON/issues/974) · Open | Record predecessor dispositions and an exact isolated-VM lab plan. |
| [#975](https://github.com/bartytime4life/MEGALODON/issues/975) · Open | Accept passive sensing and alert-only operation in the isolated VM lab. |
| [#976](https://github.com/bartytime4life/MEGALODON/issues/976) · Open | Qualify operator-authorized bounded prevention and rollback in the VM lab. |

## A useful forward path

1. Verify the reviewed local installation and its evidence/recovery workflows.
2. Complete one named producer or model acceptance gate at an exact revision.
3. Retain results, failures, provenance and independent review before widening scope.

This sequence is **PROPOSED**, not approval to operate tools or alter the host.
Free local capabilities do not remove package, signature, data-sharing or
platform-acceptance obligations.

## Limits that remain visible

- No comprehensive malware elimination, attribution, whole-network visibility,
  representative production accuracy, or independent security certification.
- No model-generated execution, automatic retaliation, general SOAR executor,
  or permission derived from an alert, cached match or model answer.
- No native Windows/macOS parity or long-running capacity across installations
  established by synthetic fixtures. Hosted rows exercise the Python core on
  macOS 15 and 26; [owned-Mac receipts](https://github.com/bartytime4life/MEGALODON/blob/main/docs/macos-core-acceptance.md#owned-mac-receipts)
  are still required.
- The separate **PC Snapshot Console** is an address-free browser import viewer,
  not a live hosted defense service or a connection to the operator PC.

Green CI, human approval, merge, release, installation and Wiki/Site publication
are separate facts. [Owner lifecycle limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/exact-head-owner-lifecycle.md)
also remain explicit. Read [security boundaries](security-boundaries.md) and
[the evidence index](evidence-index.md) before expanding a claim.

[Visual assets and provenance](visual-assets.md).
