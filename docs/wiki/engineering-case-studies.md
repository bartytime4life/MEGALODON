# Engineering Case Studies

[Compare the recorded workloads and the remaining tests](https://github.com/bartytime4life/MEGALODON/blob/main/docs/performance-lab.md)

![Performance lab](https://raw.githubusercontent.com/bartytime4life/MEGALODON/6e9a01ae52dbecbafe8f545ac7b6c8ca68a01520/assets/docs/fieldbook/metrics.svg)

## When a client keeps retrying SSH

An application was seen launching an SSH client. A separate record showed remote connection timeouts. The target of that saved connection was missing from the diagnostic. The [case study and replay](https://github.com/bartytime4life/MEGALODON/blob/main/docs/ssh-incident-review.md) show how to review the evidence without assigning every historical alert to that application.

### Read the tradeoff in 30 seconds

```mermaid
xychart-beta
    title "October 1 synthetic packet workload · OS writes in decimal MB"
    x-axis ["Before", "Balanced"]
    y-axis "MB written" 0 --> 410
    bar [400.126, 7.479]
```

**Same retention, different cost.** The OS wrote about 392.65 MB less for 10,000 retained records. History-query p95 rose by **22.85 ms**. If an operator depends on fast history searches, repeat both measurements on the intended storage before choosing a mode. [See the exact byte counts](#1-recording-efficiency-with-a-visible-tradeoff).

**A new review exercise** · [Three rules flagged the same authorized example](https://github.com/bartytime4life/MEGALODON/blob/main/docs/reference-data.md). Count one scenario per rule. Review the shared source before treating three flags as independent evidence.

**One changed image** · [Compare two synthetic release packets](https://github.com/bartytime4life/MEGALODON/blob/main/docs/open-source-review.md#a-comparison-you-can-reproduce). Five component records match. The image changes the inventory and its digest, so old applicability statements stay attached to their original subject.

**Follow a concrete example** · [Mac evaluation kit](https://github.com/bartytime4life/MEGALODON/blob/main/docs/native-installer-kits.md) → [What one build proved](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-12-setup-evidence) → [What remains to qualify](https://github.com/bartytime4life/MEGALODON/blob/main/docs/macos-core-acceptance.md)

> [Findings walkthrough](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md#intrusion-detection) · [December 16 evidence and limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-16-status-and-evidence) · [December 6 coverage ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cybersecurity-coverage.md)

> **Historical case studies:** The first four studies retain their October 11 source revision and recorded measurement scope. The November update below describes later source repairs separately. [Current documentation](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#november-11-source-orientation) and [the visual tour](visual-tour.md) provide the current orientation without rewriting historical results.

Four examples show how MEGALODON connects product choices to implementation and evidence. Source links below are pinned to `4da7fae0d8df2d8cd6b3ff93964055f7e14972bb`. Linked tests describe regression protection; their existence alone is not a claim that every check passed or that a host was accepted.

## 1. Recording efficiency with a visible tradeoff

**Problem:** Frequent durable packet-metadata writes can create substantial disk activity, while the project must retain qualified evidence and preserve detector consistency.

**Choice:** Balanced recording batches ordinary events until two seconds, 256 events, or 1 MiB. Findings flush linked evidence immediately. Detector windows become committed only after the evidence transaction succeeds. Reports read bounded retained segments rather than the dashboard’s newest slice.

**Recorded result:** The October 1, 2026 synthetic comparison used fresh private stores and 10,000 records per workload, with concurrent history reads.

| Packet workload | Before | Balanced |
| --- | ---: | ---: |
| OS-written bytes | 400,125,952 | 7,479,296 |
| Retained records | 10,000 | 10,000 |
| History-query p95 | 4.21 ms | 27.06 ms |
| Recorded run duration | 18.64 s | 0.91 s |

This is **98.1% fewer OS-written bytes** in the saved packet case. The separate summary case records a 43.6% reduction. The measurement is historical and synthetic; it does not establish long-running throughput, production accuracy, flash-cell writes, or SSD lifespan. A sudden process/power failure can lose the unsaved batch. Query latency increased in the packet case.

**Inspect:** [Raw measurements](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/docs/benchmarks/efficient-recording-comparison.json) · [Reproduction tool](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/tools/benchmark_recording.py) · [Storage implementation](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/megalodon/evidence_storage.py) · [Batching and storage tests](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/tests/test_recording_storage.py) · [Full interpretation](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/docs/efficient-recording-reports.md)

## 2. A network atlas that keeps uncertainty visible

**Problem:** Attractive network graphics can imply physical routing, device ownership, or comprehensive visibility that the underlying data cannot prove.

**Choice:** Animate only recent observed directions. Keep approximate IP locations labeled. Suppress stale or hidden-view motion, preserve unmapped endpoints in the roster, and separate the globe from local network relationships. Limit the retained live cache to 512 tuples and the returned projection to 128 rows.

**Implementation:** A local Linux capture path qualifies metadata before it enters the live view. Sessions are finite and receipted; errors stop automatic retries. Location updates are a separate opt-in. The graphic is an evidence projection with camera controls, not a geolocation verdict or route tracer.

**Tradeoff:** Cache eviction, capture gaps, unknown locations and the hidden hemisphere limit what can be seen. A text roster and source-status disclosure carry what the visualization cannot.

**Inspect:** [Live connection cache](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/megalodon/live_connections.py) · [Canvas presentation](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/megalodon/dashboard_globe.py) · [Cache, freshness and limit tests](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/tests/test_live_connections.py) · [Geography and motion contract](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/docs/live-connection-globe.md)

## 3. Security at the point of use

**Problem:** Local applications still face concurrent requests, untrusted filenames, ambiguous file identity and failure after a host action.

**Choices and merged examples:**

| Boundary | Concrete repair | Evidence |
| --- | --- | --- |
| Concurrent sign-in | Atomic password-check admission across sign-in routes | [#524](https://github.com/bartytime4life/MEGALODON/pull/524) |
| Local socket ownership | Refuse Linux HUD connections from other local accounts; handle IPv4-mapped loopback | [#525](https://github.com/bartytime4life/MEGALODON/pull/525), [#526](https://github.com/bartytime4life/MEGALODON/pull/526) |
| Untrusted scan output | Keep scanned filenames from hiding ClamAV matches | [#538](https://github.com/bartytime4life/MEGALODON/pull/538) |
| Parser admission | Refuse HTTP/0.9 simple requests before headers | [#534](https://github.com/bartytime4life/MEGALODON/pull/534) |
| Containment recovery | Preserve release paths, audit outcomes and protected service endpoints | [#535](https://github.com/bartytime4life/MEGALODON/pull/535), [#536](https://github.com/bartytime4life/MEGALODON/pull/536) |

Temporary HUD containment requires an observed public endpoint, preview, separate operator action and OS approval. Rules live in the fixed managed table with a five-minute kernel timeout. Model output never grants that approval. The legacy firewall CLI apply flags continue to refuse.

**Tradeoff:** Refusal and visible ambiguous outcomes can interrupt a workflow. They preserve the evidence needed to decide what happened. Merged repairs are not a whole-project security certification.

**Inspect:** [HTTP boundary](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/megalodon/dashboard.py) · [Action lifecycle](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/megalodon/defense.py) · [Fixed privileged helper](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/megalodon/defense_guard.py) · [Refusal and recovery tests](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/tests/test_defense.py) · [Security boundaries](security-boundaries.md)

## 4. AI advice without transferring authority

**Problem:** A useful explanation must not turn malformed model text, fabricated evidence or a mutable model alias into a command or trusted finding.

**Choice:** HUD model selection uses installed local completion models and exact digest checks. Evidence prompts and output are bounded. IP analysis accepts a closed explanation/proposal shape. Provider failures stay visible; deterministic evidence survives independently. Advice can suggest a fixed workflow, but an operator chooses its execution.

**Regression example:** [#520](https://github.com/bartytime4life/MEGALODON/pull/520) keeps disabled model telemetry idle. [Sentinel tests](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/tests/test_qwen_zero_effect.py) distinguish disabled denial, read-only status, explicitly audited broker behavior, and the limits of the canonical binding gate.

**Acceptance boundary:** `config/model-bindings/qwen.unbound.json` remains **UNBOUND** with no recorded owner model decision. [#446](https://github.com/bartytime4life/MEGALODON/issues/446) was open at this case-study pin and is now closed. The canonical status remains UNBOUND. HUD runtime model selection and working provider code do not establish canonical Airlock acceptance, native containment, or representative model quality. [#530–#532](https://github.com/bartytime4life/MEGALODON/pull/530) add privacy-minimized evaluation and outcome-consistency contracts; they do not supply an executed production corpus.

**Inspect:** [Model selection](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/docs/local-model-selection.md) · [Advisory adapter](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/megalodon/qwen_advisory.py) · [Canonical binding](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/config/model-bindings/qwen.unbound.json) · [Evaluation contract](https://github.com/bartytime4life/MEGALODON/blob/4da7fae0d8df2d8cd6b3ff93964055f7e14972bb/docs/qwen-adversarial-evaluation.md)

## November update: arithmetic and guidance that preserve evidence meaning

At source [`418fa54474f3f77d0758e94aab5735a516d8c43b`](https://github.com/bartytime4life/MEGALODON/commit/418fa54474f3f77d0758e94aab5735a516d8c43b), later changes address errors that can make an otherwise useful interface misleading:

- [#771](https://github.com/bartytime4life/MEGALODON/pull/771) separates exact share-threshold admission from rounded display and indexes historical groups once per hourly call. The saved largest synthetic case ran about 4.8 times faster, with increased temporary allocation and a small-history overhead; it is not a production-capacity result.
- [#772](https://github.com/bartytime4life/MEGALODON/pull/772) sums integer CPU ticks before interval validation and rounding. [#773](https://github.com/bartytime4life/MEGALODON/pull/773) retains unrounded weighted report means through compaction. Missing measurements remain unavailable.
- [#769](https://github.com/bartytime4life/MEGALODON/pull/769) and [#774](https://github.com/bartytime4life/MEGALODON/pull/774) bind asynchronous results to the current view revision. Late report, search or device responses cannot substitute earlier evidence after the user changes context.
- [#774](https://github.com/bartytime4life/MEGALODON/pull/774) adds a mode-aware next step, keeps optional tools behind a disclosure, distinguishes sensor context from admitted Findings, and preserves keyboard focus during polling. Its navigation opens existing views; it does not authorize capture or AI.

**Inspect:** [Current technical contracts and regression links](technical-deep-dive.md#current-arithmetic-and-view-identity) · [Benchmark bytes](https://github.com/bartytime4life/MEGALODON/blob/418fa54474f3f77d0758e94aab5735a516d8c43b/docs/benchmarks/pattern-comparison-20261111.json) · [Validation scope](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-11-11.md). Candidate checks, merged source, installed behavior and native/model acceptance remain separate proof lanes.

[Builder profile](builder-profile.md) · [Visual tour](visual-tour.md) · [Evidence index](evidence-index.md)

[Visual assets and provenance](visual-assets.md).
