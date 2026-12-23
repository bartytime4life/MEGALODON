# What a workstation run can establish

[Run the installed checks](workstation-validation.md) · [Compare source-only results](current-state.md#december-16-status-and-evidence)

| Priority in the December 16 matrix | P0 | P1 | P2 | P3 | P4 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Proposed checks | 4 | 12 | 7 | 4 | 2 |

Begin with **WS-001 through WS-004**. They cover installation permissions, package bytes, the selected release and the synthetic self-check. All 29 owner results in this snapshot are `UNKNOWN`.

Repository baseline [4a6a038](https://github.com/bartytime4life/MEGALODON/commit/4a6a038b1308356edc96422aa53ff63d598f1a98). The [matrix](workstation-matrix.csv) maps 29 selected workflows to implementation files, related tests and proposed observations. It records **UNKNOWN** for each owner's result until a separate run supplies evidence. A test path identifies relevant coverage only. This is a prioritized sample, not a complete control inventory or a score.

## Start with the installation

1. Use the [Linux tester](megalodon-tester.md) as an ordinary desktop user. Preflight checks seven destinations without writing to them. If the managed interpreter is absent, keep installed checks blocked. Running from a checkout could conceal a missing wheel.
2. Compare the installed package against an independently reviewed package digest when available. A local RECORD match alone cannot establish provenance. A mismatch should stop the run. Record the test tool revision separately from the installed build.
3. With the managed HUD already open, check its identity and the bounded history read. An empty readable history can be valid. Verify control behavior separately against a disposable seeded instance using [browser acceptance](dashboard-browser-acceptance.md). Record browser version, viewport, zoom and actual outcome for each journey. The older browser receipt covers a different run.
4. Separate model discovery, saved choice, [explicit READY exchange](ollama-response-test.md) and operational use. If a selected model fails the exchange, preserve the specific blocked or failed stage. Even a successful reply leaves operational inference **UNBOUND / HOLD**. The [acceptance workbench](local-model-acceptance-workbench.md) evaluates supplied evidence only.
5. Compare [tool presence](tool-readiness.md) against an independent inventory. Record missing software separately from a failed integration. A publisher link, a running process and successful fixture processing are three different observations.

## Choose evidence by question

| Question | Useful comparison | Limit |
| --- | --- | --- |
| Does the installed store survive interruption? | Reconcile committed synthetic rows before and after a test child exits during an unfinished transaction. Verify retention on a disposable store. | This exercises SQLite recovery. No installed user service is killed. |
| Does memory grow throughout a workday? | Keep identical workload, interpreter, hardware and sampling interval. Compare repeated active and idle periods after warm-up. | Runner RSS, threads and descriptors describe the runner. Sampling the desktop service separately is still required. A peak alone cannot establish a leak. |
| How many bytes reach disk? | Record database, WAL and log size separately. Compare process accounting with an independently measured idle device baseline on the chosen volume. | The [recording benchmark](../tools/benchmark_recording.py) reads Linux process counters and uses source imports. Neither file growth nor process counters establish physical device writes. |
| Does the UI remain usable? | Repeat refresh, keyboard navigation, report download and idle return with the same seeded rows. Compare p50 and p95 only for matching operations and report failed attempts. | The [optional HUD load test](../AGENTS.md) includes client overhead, stubbed snapshots and a synthetic model reply. |
| Can the user update and recover? | Rehearse [native lifecycle](installer-lifecycle-evidence.md) and [wheel recovery](installed-recovery-evidence.md) on disposable installations. Compare counts and settings after each transition. | A CI receipt covers its own wheel and OS. Never rehearse removal on a working installation. |

## Open gates

Measure cold and warm launch times on the actual desktop. Collect native GPU and VRAM observations where supported. Preserve unknown values on unavailable hardware. Select a roomy secondary volume explicitly for long runs and record incomplete runs separately. Keep private history, model content and identifying screenshots out of shared reports.

The [macOS](macos-core-acceptance.md) and [Windows](windows-core-acceptance.md) contracts require their own native evidence. Neither Linux tests nor platform simulations close those gates. See [current state](current-state.md) for release limits and the [coverage ledger](cybersecurity-coverage.md) for the broader project scope.
