# Engineering atlas

The [Windows workstation visit](../windows/InstalledDesktopCheck.md#multi-component-workstation-visit) joins shortcut receipts, task visibility, monitor windows and sampled component cost. Its independent output format keeps missing attribution visible. See the [benchmark](performance-lab.md#windows-process-panel).

**December 28 addendum.** See [operational qualification](unified-roadmap-currentness.md#operational-qualification) and the [stale refresh comparison](performance-lab.md#stale-refresh-comparison) for the later review. The source map below retains its original date.

[Field guide](README.md) · [103 source and test pairs](feature-evidence.tsv) · [Reference manual](reference-manual.md) · [Project history](wiki/project-history.md)

**Question for a reviewer.** A run processed 200 observations, raised two findings and recorded two actions. How many connections did it block? Those totals cannot answer the question. Start at the decision that created each action, then check the recorded outcome.

The paths below describe [source at a4fa661f](https://github.com/bartytime4life/MEGALODON/tree/a4fa661f33ae201f599558220e61e7e81708e8c5), December 27, 2026. The [setup revision](release-notes-v0.2.0.md) is newer, from December 31. Identify the [running copy](updating.md) first. Stage 0 stays offline, general AI remains UNBOUND and release remains on HOLD.

## From observation to outcome

Read this as a map of evidence. The dashboard reads stored records. The diagram grants no permission to apply a plan.

```mermaid
flowchart TD
    A["Bounded metadata"] --> B["Fixed detection rules"]
    A --> C["SQLite audit trail"]
    B --> D["Matching finding"]
    D --> C
    E["Recorded decision"] --> C
    F["Action result if present"] --> C
    C --> G["Read-only local view"]
    G --> H["Check time and sensor coverage"]
    G --> I["Match the outcome to the decision"]
```

| Recorded state | What the reviewer can say |
| --- | --- |
| `not_attempted` | No attempt was recorded for this decision. |
| `suppressed` | The recorded reason explains why the action was withheld. |
| `planned` | A proposed action exists. Application is unconfirmed. |
| `applied` | The record reports execution. Verify target, time and expiry before describing current state. |
| `failed` | The recorded attempt failed. Inspect its reason. |
| Missing or stale | The current outcome is unknown. Preserve the last observed time. |

Use the [source relationships](#read-the-audit-trail) to check identity and scope. A similar timestamp alone cannot join two events.

## Ten routes through the engineering manual

Choose a question. Start with the operating contract, then compare the record or implementation in the final column. These routes link to the maintained guides so a change to a command or schema only needs one authoritative edit.

| Volume | Question | Start here | Inspect next |
| --- | --- | --- | --- |
| I · Foundations | What can the application do on its own? | [Specification](../SPECIFICATION.md) | [Security review](../SECURITY_REVIEW.md) · [Configuration preflight](config-preflight.md) |
| II · Telemetry | What arrived, from which source and when? | [Managed evidence](managed-evidence.md) | [Clock quality](clock-quality.md) · [Sensor overlap](ssh-incident-review.md) |
| III · Detection | How much of a rule's behavior was measured? | [Rule catalog](threat-detection.md) | [Labelled cases](detector-accuracy-receipts.md) · [Expected workload](alert-workload-lab.md) |
| IV · Storage | Can the original observation still be recovered? | [Audit relationships](#read-the-audit-trail) | [Compaction](compact-history.md) · [Restore contract](sqlite-recovery-contract.md) |
| V · Platforms | Which copy starts at sign-in? | [Installed version](updating.md) | [Linux startup](startup-and-model-preferences.md) · [Windows](windows-field-guide.md) · [Mac](macos-install-readiness.md) |
| VI · Interface | Why do the counters disagree? | [Five views](wiki/visual-tour.md#read-one-session-five-ways) | [Reporting path](#from-flow-updates-to-one-saved-report) · [HTTP contract](dashboard-http-contract.md) |
| VII · Local AI | What does a recorded model response establish? | [Model identity](ollama-identity-intake.md) | [Reply check](ollama-response-test.md) · [Role binding](local-model-binding.md) |
| VIII · Maintenance | Does a notice apply to this build? | [Supplier records](cve-records.md) | [Ubuntu comparison](known-vulnerable-software.md) · [Windows inventory](windows-maintenance-kit.md) |
| IX · Performance | What was saved and what got slower? | [Performance lab](performance-lab.md) | [Query budget](dashboard-query-budget.md) · [Storage capacity](managed-evidence-capacity.md) |
| X · Delivery | Which revision did the check cover? | [Contributor guide](../CONTRIBUTING.md) | [Installation evidence](installer-lifecycle-evidence.md) · [Release provenance](release-provenance.md) |

## Follow one observation

Read these modules in order for the synchronous CLI ingestion path. Managed recording has a different commit boundary.

1. [Module startup](../megalodon/__main__.py) checks Python 3.11 or newer before loading the CLI. In [`_run`](../megalodon/cli.py), the explicit source is checked before configuration, then the resolved source is checked again. A source-specific option that would be ignored stops the run before the store opens.
2. [Settings](../megalodon/config.py) select the database and policies. [Capture](../megalodon/capture.py) supplies events. [`PacketEvent`](../megalodon/models.py) and [validation](../megalodon/validation.py) define the metadata boundary. Keep examples synthetic and exclude packet contents and payload-derived hashes.
3. The CLI starts an ingestion run. [`MegalodonService.process`](../megalodon/service.py) serializes evaluation on the service instance. The [base detector](../megalodon/detector.py) and [threat detector](../megalodon/threat_detector.py) prepare changes. Each result gets an action record, including when nothing should be attempted.
4. [`Store.record_event_bundle`](../megalodon/storage.py) checks that results and actions pair up and that each finding matches the event time and endpoints. In the synchronous path, a successful write precedes detector commits. A failed preparation or write unwinds provisional detector state and propagates the failure.
5. If configured, alert submission follows that commit. Check [delivery evidence](off-machine-alerts.md) separately. The CLI handles the run receipt and termination reason. A configured event limit can stop reading before the source is exhausted.

```mermaid
flowchart TD
  E[Validated event] --> P[Prepare both detectors]
  P --> A[Pair findings with action records]
  A --> W{Bundle saved?}
  W -->|Yes| C[Commit detector state]
  W -->|No| R[Roll back staged changes]
  P -->|Preparation failed| R
  C --> Q[Submit configured alerts if findings exist]
  R --> F[Propagate failure to caller]
```

**Why the order matters.** If an unsuccessful write advanced a cooldown, retrying that observation could hide the only record of the finding. [Service acceptance tests](../tests/test_service_acceptance.py) exercise failure, retry, reentry and interleaved calls. The [capacity stop test](../tests/test_service.py) checks state after refusal. These checks concern one service and its persistence contract. They cannot prove that a sensor delivered every observation.

## Read the audit trail

This is a relationship map of the linked tables in [storage.py](../megalodon/storage.py). Arrows point from the column holding the reference to its parent key.

```mermaid
flowchart TD
  RE[ingestion_run_events] -->|run_id| R[ingestion_runs]
  RE -->|event_id| E[events]
  D[detections] -->|event_id| E
  DA[detection_actions] -->|detection_id| D
  DA -->|action_id| A[actions]
```

An event can have no findings or several. The run link makes each linked event unique. The action link has a uniqueness constraint on each side. Use those links when present. Equal timestamps, equal counts and adjacent row IDs do not reconstruct missing links in older records. See [storage layout](storage-layout.md), [failure policy](storage-failure-policy.md) and [recovery contract](sqlite-recovery-contract.md).

| Recorded status | What it supports | What to check next |
| --- | --- | --- |
| `not_attempted` | The decision stopped before planning | Check policy and whether the rule names a response target. |
| `suppressed` | A suppression reason was recorded | Read that reason before interpreting severity. |
| `planned` | A proposed operation exists | Find separate execution evidence before counting a block. |
| `failed` | A refusal or failure occurred | Identify the failing stage. Even planning can fail. |
| `applied` | A separate execution path recorded application | Confirm scope, time and expiry. A past application cannot prove a current block. |

In the detection service, `_action_for_detection` can call [`plan_block`](../megalodon/firewall.py). It supplies no live application confirmation. [Shadow decisions](response-engine.md), [Guardian requests](guardian.md) and execution receipts have distinct meanings. An assistant cannot grant approval.

## Compare recording modes

[BufferedRecording](../megalodon/buffered_recording.py) evaluates against provisional detector copies. A finding flushes earlier pending observations with it. Otherwise a batch can reach 256 records or 1 MiB of serialized event metadata. The two-second threshold is evaluated when `flush_due` runs. It is not a guarantee of wall-clock latency.

| Point in a batch | What survives a sudden exit? |
| --- | --- |
| Prepared in memory | Only previously committed data is assured by this path. |
| Batch write failed | The recorder counts unconfirmed events, discards staged state and raises the error. |
| Batch write succeeded | The recorder promotes staged detectors and can submit findings to configured alerts. |

[Batch tests](../tests/test_buffered_recording.py) cover early flush, failure and sudden exit. [Recording comparisons](efficient-recording-reports.md) explain the tradeoff. For older data, [compaction](compact-history.md) can change available detail. Compare equal intervals and retention modes before interpreting a drop in counts.

## From flow updates to one saved report

Suppose a sensor sends two cumulative updates for the same flow. The first shows 100 bytes sent and the second shows 140. How many bytes should the report show?

```mermaid
flowchart TD
  P[Primary flow source] --> I[Checkpointed import]
  A[Optional sensor alerts] --> I
  I --> F[Retained flow summaries]
  I --> S[Retained sensor findings]
  F --> G{Valid producer labels?}
  G -->|Yes| C[Group cumulative counters]
  G -->|No| M[Record a coverage gap]
  S --> N[Count sensor findings]
  C --> R[Saved report]
  M --> R
  N --> R
```

**140 bytes sent** if the source, interface, sensor name, source record ID, first-seen time and byte basis all match. The [report service](../megalodon/reporting.py) keeps the greatest available value in each direction for that key. Adding 100 and 140 would count part of the flow twice. A different producer or byte basis creates a separate group. Combining groups does not establish a unique network total.

1. **Check freshness separately.** [FlowIngestor](../megalodon/flow_ingestion.py) keeps primary status and optional Suricata alert intake status separately. A recent flow update cannot fill an alert gap. The [intake tests](../tests/test_flow_ingestion.py) exercise this distinction.
2. **Read the time window.** [RetainedEvidenceReader](../megalodon/retained_history.py) supplies records across segments. The [aggregation tests](../tests/test_reporting.py) cover repeated counters and malformed producer labels. Invalid labels leave a gap even if other flows are usable.
3. **Read the chart's units.** The [resource view](../megalodon/report_lenses.py) uses the saved aggregates. A tick under a bar means a measurement exists, even when it is zero. An empty interval carries no such evidence. [Rendering tests](../tests/test_report_lenses.py) exercise both cases.

## Trace a screen back to evidence

| Screen or question | Source route | Boundary |
| --- | --- | --- |
| Why does a count lack detail? | [Dashboard](../megalodon/dashboard.py) → [DashboardStore](../megalodon/storage.py) → [query budget](dashboard-query-budget.md) | The read-only store projects selected fields. Review the [HTTP contract](dashboard-http-contract.md) for route-specific checks. |
| Did both tools see it? | [Companion summaries](../megalodon/support_sensors.py) · [Suricata projection](../megalodon/suricata_projection.py) · [Windows inspection](../windows/megalodon_windows/inspection.py) | Flows, observations and alerts have different units. Check [sensor overlap](ssh-incident-review.md) before attributing retries. |
| What happened after a finding? | [Timeline](../megalodon/timeline.py) · [stage assignment](../megalodon/attack_stage.py) · [check intervals](../megalodon/response_passes.py) | Look for a recorded pass covering the interval. A check that first ran later leaves earlier coverage unknown. |
| Does an advisory apply here? | [CVE summary](../megalodon/cve_records.py) · [Ubuntu notices](../megalodon/ubuntu_notices.py) · [Windows snapshot](../megalodon/maintenance_snapshot.py) | Compare the exact installed product and version with supplier evidence. A [maintenance report](windows-maintenance-kit.md) performs no update. |
| Did a model answer? | [Readiness](../megalodon/local_model_readiness.py) · [bindings](../megalodon/model_bindings.py) · [advisory contract](local-model-advisory-contract.md) | Separate packet consistency, a fixed diagnostic reply and an evaluated answer. None supplies operator authority. |

## Review a change offline

In a disposable checkout with the [test environment](../CONTRIBUTING.md) prepared, use this focused set from the repository root. It requires no live packet capture, firewall application or model service.

```bash
git rev-parse HEAD
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -ra \
  tests/test_service.py tests/test_service_acceptance.py \
  tests/test_buffered_recording.py tests/test_storage.py \
  tests/test_attack_stage.py tests/test_response_passes.py
```

For a new feature, pair a positive test with the case where evidence is missing. Record the exact revision, environment, skipped tests and any required native receipt. Check the [Linux setup](local-pc-setup.md), [Windows acceptance](windows-core-acceptance.md) and [Mac readiness](macos-install-readiness.md) guides separately.

## Read the feature register

[Download the tab-separated register](feature-evidence.tsv). Each row names a question area, source, test file, example test, companion guide and limitation. Paths start at the repository root. The gate names the review context. Core means shared logic, optional means configuration or a separate producer matters, desktop requires a particular installation, and AI requires independent acceptance. Platform names indicate where to seek native evidence.

**December 27 offline check.** The register had 87 entries then. On Linux with Python 3.12.16, selecting the 87 named test functions at the reviewed source yielded 142 passing cases after parameter expansion, plus seven passing subtests. The original 46 pairs are joined by 41 more, including clock quality, separate import status, report grouping, model freshness, backup evidence and desktop readiness. The list is selective. A test against a temporary directory or a simulated service cannot establish what ran on an installed machine.

The first and latest dates and SHAs come from the ends of `git log --format='%cs %H %s' a4fa661f -- <path>` at the named source path, without following renames. The PR column uses only an explicit final PR number in the last change subject. A dash leaves the association open. These dates describe the file, which may predate the feature. An example test is a starting point for inspection. The register does not certify execution, release, installation or owner acceptance. For retired paths and earlier changes use the [historical inventory](history/2026-12-27/README.md).
