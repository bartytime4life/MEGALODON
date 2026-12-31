# Performance lab

## Live PC polling without a collector

The standalone `dashboard` command does not start a PC sampler. The local
`hud` command does. Check the [operator guide](live-pc-telemetry.md) before
comparing their resource costs.

An offline Node 22 replay compared `1f86aeea` with the launch-mode check
in three alternating pairs. Advance the synthetic clock from 0 to 900 seconds
inclusive with the view visible and each response settled immediately.
With a missing collector the old client made 451 refused requests and kept
one timer. The new client made zero requests and had zero timers. With the
sampler present both versions completed 451 fixture reads, including the
initial one. The client test uses a fixed synthetic observation and clock.
This measures scheduled work, with no workstation CPU or memory claim.

Run `python -m pytest tests/test_dashboard_commands.py tests/test_dashboard_host_telemetry_ui.py`.
The Linux browser acceptance job also counts Live PC requests across the
signed-in dashboard journey. The server still checks access independently.
Transient read failures in the HUD do not switch off polling.

## Windows Evidence history refresh

Synthetic Chromium replay on Linux against `a04bfb7b2842be4124f9a1500e880cf51d2d83b5`. In an offline Windows dashboard fixture, open Evidence → History with 2,881 rows spaced 30 seconds apart. Focus Show more. Deliver the same local event 11 times. Measure synchronous message handling with performance.now and discard the first timing. This includes JSON parsing and dashboard updates but excludes paint, capture and native Windows operation.

| Viewport width | Median before | Median after |
| --- | ---: | ---: |
| 1,120 px | 808.45 ms | 7.85 ms |
| 390 px | 621.65 ms | 7.90 ms |

The old refresh projected the history twice and formatted each timestamp separately. The revised view projects once with one local date formatter per refresh. Visible text matched in both widths. Replacements of the count and Show more control fell from 11 to zero over 11 identical updates, preserving keyboard focus. Recheck the offline browser test in `windows/tests/test_window.py` for changed rows, filtering, export and unavailable storage. Results depend on the browser and locale.

### Evidence row updates and measured zeros

Offline Linux Chromium replay against `63982709d6465de372af19fd10e5a98c76091902` at 1,120 px. With the same 2,881 readings, increment only the newest established TCP count before each of 1,200 accelerated updates. Keep 300 rows visible and Show more focused. Collect garbage and sample DOM counters and JavaScript heap every 100 updates. The median of the twelve batch medians for synchronous message handling fell from 13.10 to 8.80 ms. This workload changes data, unlike the identical refreshes above.

Two table handlers replaced two handlers per row. Total page listeners fell from 773 to 175, with 4,293 DOM nodes at each sample. Final sampled heap was 3,397,836 versus 3,362,164 bytes. The small heap difference does not establish memory savings. Row reuse requires the same position, timestamp, formatted time and all three counts. A shifted history may rebuild all rows. No native CPU, paint or overnight claim follows from this replay.

The offline History check in `windows/tests/test_window.py` exercises cell clicks, Enter after sorting and filtering, row reuse, changed readings and CSV output. Detail views retain a measured zero and use a dash for missing counts.

## Windows desktop address labels and setup

Base b49ca9f6480745ee8254bb8c276595f0196fe736. The Windows endpoint table now reuses up to 64 local address scope labels during one refresh. Each endpoint still gets a separate row. No label survives the call. See the [row tests](../windows/tests/test_window.py) for new owners, distinct ports and overflow.

Offline Linux Python 3.12.16 replay, median process CPU milliseconds per endpoint table. Alternate the order for 21 measured pairs after one warmup pair, ten calls per trial. Compare serialized output before timing. Each snapshot has 1,200 rows.

| Synthetic input | Base | Candidate |
| --- | ---: | ---: |
| 400 IPv4 Time wait rows, 800 listeners and UDP bindings rotating through four wildcard and loopback addresses | 3.221 | 1.186 |
| 1,200 unique IPv6 bindings | 10.969 | 10.079 |
| 1,200 IPv4 Time wait rows with one repeated peer | 1.066 | 1.084 |

The mixed case removed 796 repeated classifications. The connection-only control was slightly slower here. This excludes capture, browser rendering and native desktop CPU. The separate app-only ZIP setup fixture requests one main ref lookup and zero clones on a declined repeat. The previous launcher cloned before checking. A changed build or deliberate repair adds one lookup ahead of the normal clone.

## Windows visit overhead

Linux x86-64, PowerShell 7.4.19, synthetic fixtures against 656f895d2585aae19a8ba7b76e8379aa9aaae9f9. One warmup pair followed by seven pairs alternating order. The table gives elapsed milliseconds from Stopwatch. Exclude process discovery, report generation and real sensor activity.

| Isolated operation | Before, seven trials | After, seven trials | Median |
| --- | --- | --- | --- |
| 60 calls to Measure-Frame | 1065, 725, 523, 495, 457, 340, 297 | 55, 33, 32, 28, 28, 35, 30 | 495 → 32 ms |
| Get-CopyBytes on a warm disposable tree | 67, 70, 90, 98, 71, 60, 38 | 61, 55, 50, 47, 51, 54, 52 | 70 → 52 ms |

Use two snapshots of 48 stable process keys, 41 Dashboard workers and one each for Boot, Desktop, Suricata, Ollama, Expiry, osquery and Rule update. Use five seconds and 32 logical processors. Compare serialized component rows before timing. The checker indexes each snapshot once instead of filtering both per component. For file enumeration use 50 directories each holding 100 four-byte files. Both versions returned 20,000 bytes and charged 5,050 entries to the budget. The revised walk reuses directory entry metadata. Trial times varied, especially during warmup. These measurements cannot establish Windows CPU savings, total visit duration or protection quality.

### Windows visit summary

Linux x86-64 with PowerShell 7.4.19, synthetic rows against `6ed19740649c69d211e0468b526d256a1164c648`. Measure only `Get-UsageSummary` with process TotalProcessorTime and Stopwatch. Alternate call order after one warmup pair. The revised function groups rows by component and sorts only the CPU values within each group.

| Measure | Original trials (ms) | Revised trials (ms) | Median (ms) |
| --- | --- | --- | --- |
| Process CPU | 2480, 1620, 1760, 1570, 1950 | 130, 120, 120, 100, 100 | 1760 → 120 |
| Elapsed | 1727, 1490, 1658, 1576, 1883 | 113, 113, 105, 87, 87 | 1658 → 105 |

Use slots 1 through 5760 with the nine Windows visit component labels per slot. Set processes to 1 + slot modulo 3, CPU to (slot modulo 97) × 0.0001 and RSS to 1 MiB + slot × 4096 bytes. Except for Desktop, omit CPU at multiples of 61 and RSS at multiples of 111. All ten original summary fields matched across nine components in every pair. The 51,840 rows simulate an overnight visit. This excludes sensor work, collection, output files and the eight-hour wait. Windows resource savings remain unmeasured.

## Windows process panel

Offline Chromium replay against fba33442182f926b185f98f8f10309ca07a032b9. At both 390 and 1120 CSS pixels, send an initial live-shaped synthetic snapshot, then alternate desktop CPU between 3.1% and 3.2% for 60 events with the process disclosure closed. Count child and text mutations inside the process container. Each width went from 60 records to zero. Enter exposed the latest reading. Simulated stream loss previously retained 3.2% and now shows unavailable. Reconnection restored readings. This measures one hidden panel only. Sensor sampling and total idle CPU were outside the comparison.

The same Linux session repeated the 250-alert feed benchmark. Median process CPU was 5.423 ms for two parses, 7.738 ms for the binary path and 4.815 ms for local projection. Keep independent readers. Five single-revision runs of the existing 17,281-row paired comparison yielded median process CPU 183.00 ms and a separate traced peak of 845,610 bytes. Timing across sessions cannot establish a regression or native savings.

[Field guide](README.md) · [Engineering case studies](wiki/engineering-case-studies.md) · [Source history](wiki/project-history.md)

## Performance and resource efficiency

[Run a local comparison](workstation-validation.md#measure-one-process-over-time) · [Read the HUD](live-pc-telemetry.md) · [Resource matrix](resource-accountability.tsv)

### Comparing two long sessions

December 28, synthetic Linux Python 3.12.16 replay against [4c2b99d5](https://github.com/bartytime4life/MEGALODON/commit/4c2b99d530d96dfc2d604c271e9367b5f982df5d). The first session's chart series remained allocated while the second was replayed, although only the second is charted. Keep its validated summary and memory statistics, release its arrays before replaying the second session, compile the decimal pattern once and calculate each summary and interval rate once.

Compare two 1,440-minute inputs from the resource-session test helper, visible then minimized, with 17,281 samples each. Time only `compare_saved` using process CPU. Alternate revision order for seven pairs and measure peak allocations separately with tracemalloc. Median CPU fell from 156.68 to 127.30 ms and peak traced Python memory from 1,127,138 to 845,546 bytes. The output manifests matched byte for byte. CPU timing varied across trials. This says nothing about idle usage or a native 24-hour run.

### Stale refresh comparison

December 28 · Synthetic Chromium 133.0.6943.0 on Linux. Base [04122507](https://github.com/bartytime4life/MEGALODON/commit/04122507f73fc4f1cac4b8a141c0431e096bc851). The old refresh rebuilt current values before clearing them. The candidate checks freshness first and reuses empty rows while keeping history selectable.

| Snapshot | Median ms before → after | p95 ms before → after | DOM mutations before → after |
| --- | ---: | ---: | ---: |
| 15 s old, stable | 2.0 → 0.4 | 5.2 → 1.0 | 3,807 → 0 |
| 15 s old, one rate changing | 2.2 → 0.3 | 5.1 → 0.8 | 3,807 → 0 |
| Fresh, stable | 0.5 → 0.4 | 1.2 → 1.3 | 0 → 0 |
| Fresh, one rate changing | 0.8 → 0.7 | 2.9 → 2.1 | 80 → 80 |

From the source root with Playwright Chromium installed, use `PYTHONPATH=. python3 tools/benchmark_resource_view.py --stale` and repeat without the flag. Use the same harness with each revision's panel. Five alternating paired trials per case, median of trial statistics, 81 simulated refreshes per trial including six timing warmups. Mutation counts cover all 81. Final DOM hashes matched per case and every trial made 81 fixture requests. Fresh stable p95 increased by 0.1 ms. These timings include forced layout and exclude the full HUD and real collection. No native CPU saving is established.

The same base's `python3 -B windows/tests/test_sensor_feed.py --bench` on Linux used 250 synthetic alerts. Dual parsing, binary transfer and same-process projection respectively took 3.471, 5.104 and 3.019 ms median process CPU with 332,856, 369,982 and 335,226 peak traced bytes. Keep independent monitors. Projection assumes a shared process and does not test independent failure recovery.

### December 28 · Live PC and the local clock

A full reading formatted four chart endpoints and the observation time separately. The candidate uses one local clock formatter per validated reading. The next poll picks up time-zone changes. Pausing after a stale reading and changing adapters previously restored an old 1.2 MiB/s fixture value. That sequence now keeps the dash and permits history review without a request.

| Clock | App counters | Median refresh, ms | 95th percentile, ms |
| --- | --- | ---: | ---: |
| Fixed | Stable | 0.75 → 0.45 | 2.95 → 2.20 |
| Fixed | One changing rate | 1.15 → 0.85 | 4.20 → 4.55 |
| Advancing | Stable | 1.40 → 1.35 | 4.40 → 3.70 |
| Advancing | One changing rate | 2.30 → 1.50 | 5.65 → 3.75 |

**Synthetic replay.** Compare [the base](https://github.com/bartytime4life/MEGALODON/tree/72272f52e0f50104ce16a184f0b1173d3144be29) with the candidate whose dashboard_host_telemetry.py SHA-256 is `26ee724649bf3a58a114884710111b4223b93870bd3eb864f090c88d8f463b0e`. In a reviewed source checkout with pytest and Playwright, use `PYTHONPATH=. python tools/benchmark_resource_view.py` and repeat with `--advance`. Six paired trials alternated which side ran first, using the same Chromium 133.0.6943.0 process on Debian x86-64 with Python 3.12.16. Each cell compares medians of six trial statistics. Per scenario, both sides made 81 simulated requests including six warmups, drew 0 fixed or 162 advancing charts and produced identical final markup. The fixed-clock changing-rate tail got slower in this sample. Repeat under matched host load before claiming a general speedup.

**Memory and startup.** A separate isolated panel replay measured 9.8 → 8.4 ms from script injection to first live layout (median of seven warm starts). Across ten batches of 81 advancing refreshes per side, the post-GC JS heap grew from 996,344 to 1,131,212 bytes on the base and 999,244 to 1,130,996 on the candidate. Both held 412 DOM nodes after each batch. This short replay cannot establish all-day memory stability or full HUD launch latency.

**Storage baseline.** The synthetic runner in [workstation_soak.py](../tools/workstation_soak.py) used 0.0025 CPU seconds during a five-second idle sample. Six cycles over 125 seconds used 0.3189 CPU seconds, including waits and excluding child CPU. Sampled RSS rose from 16,830,464 to a peak of 17,031,168 bytes. One runner thread was observed. The database grew from 98,304 to 114,688 bytes, retaining 100 of 600 rows after scheduled purges. One interrupted transaction recovered. Linux process I/O counters changed by 0 read bytes and 4,096 written bytes across the active interval. Temporary storage and logging affect these counters, so physical disk throughput remains unknown.

**Loopback load.** On [92b0cbb](https://github.com/bartytime4life/MEGALODON/commit/92b0cbb359e8fa6dd831397b0f7fac41e7c556ae), the [HUD load comparison](../AGENTS.md#optional-linux-hud-load-comparison) completed 25 cycles with 300 reads each. All 25 delayed model replies were synthetic. Cancellation won each time and binding stayed UNBOUND. Median cycle p50 was 5.00 ms, median cycle p95 9.22 ms and the slowest request 207.24 ms. Combined client and server RSS went from 60,100 to 63,132 KiB with a process peak of 63,132 KiB. Every end-of-cycle sample had two threads and eight descriptors. Python 3.12.16 on Linux used default allocator settings and no virtual memory limit. Five expensive snapshots were stubbed. This measures request handling and cancellation, leaving inference cost unknown.

**Sensor sharing.** Repeating the 250-alert fixture on that revision took 4.505 ms median process CPU for two parses, 6.310 ms with binary transfer and 3.608 ms for a same-process projection. The last option assumes a shared process. Retain independent collection until a cross-process design demonstrates equivalent evidence and outage isolation at lower cost.

### Stabilization checklist

- **P0 · Fixture verified.** Pause after a stale read, switch adapters and resume. Check that counters remain absent until a fresh reading. Check each alert against the same monitor and interval using [the field exercises](wiki/field-exercises.md#explain-the-visible-alert-count).
- **P1 · Native evidence pending.** Use [the Windows desktop check](../windows/InstalledDesktopCheck.md) for #1728. Compare both shortcuts, selected and running revisions, generation and counters. Preserve old copies. Rehearse [Linux rollback](installer-lifecycle-evidence.md) separately. Confirm the Finder sample on a Mac. Review duplicate processes and scheduled copies before changing startup.
- **P1 · Measurement pending.** Follow [the workstation comparison](workstation-validation.md#measure-one-process-over-time) for idle, active, minimized and overnight sessions. Compare polling with [the inventory](resource-accountability.tsv). Keep the two monitors independent until shared data preserves coverage during failure and lowers end-to-end cost.
- **P2 · Handbook and Help.** For #1729, verify the published Wiki, Windows F1 in both modes and display scaling. In the [worksheet](operator-lab.html), changing routes clears five visit answers while retaining the practice choice. Keep manual answers separate from receipts.
- **P3 · Local model acceptance.** [An explicit diagnostic](ollama-response-test.md) tests one saved selection. Model availability, cold and warm costs, citation quality and actual owner-device replies remain unknown. Keep general AI UNBOUND, Stage 0 offline and release HOLD.

### When the clock advances

A refresh used to rewrite labels, meter attributes and lists even when their displayed values stayed the same. Live PC now updates changed fields while continuing to validate each reading. The [synthetic comparison](benchmarks/advancing-panel.json) pins the candidate module by digest and compares it with [the previous panel](https://github.com/bartytime4life/MEGALODON/tree/8b1d78a9a4a4cc1903687d327ea10c0a1fe2c5fa).

| App activity with advancing time | Median refresh before → after | DOM mutations before → after |
| --- | --- | --- |
| Stable app counters | 2.1 → 1.4 ms | 1,968 → 429 |
| One changing read rate | 2.3 → 1.7 ms | 2,288 → 508 |

On Linux with Chromium 158.0.8127.0, each scenario advanced the clock by two seconds per poll, updated both charts, varied socket and peer counts and toggled notes. Each side retained 81 polls, 162 chart draws and identical final markup per scenario. Mutation totals include six warmups. Times include forced layout and exclude the warmups. The table gives the median of five run medians per side. It measures a standalone browser panel. Installed CPU, overall memory and sensor coverage require separate measurements.

From the checkout root with the test dependencies and Playwright Chromium already installed, run `PYTHONPATH=. python -B tools/benchmark_resource_view.py --advance`. For a paired replay use this same harness in two trusted disposable checkouts with the matching panel modules. Alternate which checkout goes first. Compare request counts, draws and final markup hashes before comparing timings. Remove the flag to repeat the frozen-clock scenario. Earlier receipts reflect their original harness.

### Long process reports

The earlier writer held every CSV row in memory until the report was finished. The revised writer flushes each row and keeps the last reading, numeric CPU and memory series, and coverage counters. Retaining the two series preserves exact percentiles and visible peaks.

| Simulated day · 17,281 observations | Earlier | Revised |
| --- | ---: | ---: |
| Median peak traced Python allocation | 8,792,517 bytes | 983,145 bytes |
| Median writer CPU without tracing | 0.289 s | 0.201 s |

[Three alternating pairs](benchmarks/session-writer.json) ran on shared Linux, CPython 3.12.16, with a RAM-backed temporary folder. All six original numeric columns matched across all runs. CPU times varied and the first pair was slower on the revised writer. Extra counters and tracing have their own cost. This experiment measures report creation with a simulated clock. It cannot establish a reduction in the desktop's resident memory, CPU use or energy consumption.

From a trusted checkout run `python -B tools/benchmark_session_memory.py`. Use the same script in both trees. The script runs separate traced memory and untraced CPU trials. Compare the emitted numeric digests and sample counts before comparing medians. Revert the writer and reader together if the session drops a row, loses a peak or accepts interrupted data as complete.

### Repeated chart work

**Which workload improved?** When the same retained history arrives again, Live PC used to reconstruct the network and CPU charts on each poll. The revised panel checks the time axis, both plotted series and the accessible description, including the selected network interface. It retains the chart only when those inputs match. A missing chart or a correction at the same timestamp forces a new rendering. Freshness, errors, counters and sampling continue independently.

| Linux Chromium 158 replay | Earlier median / p95 | Revised median / p95 | New charts per 81 reads |
| --- | ---: | ---: | ---: |
| Unchanged observations | 2.6 / 8.2 ms | 1.9 / 4.4 ms | 162 → 0 |
| One app read rate changes | 3.3 / 8.8 ms | 2.9 / 4.8 ms | 162 → 0 |

The [six original chart trials](benchmarks/resource-charts.json) retain the counts, callback times and final table digests. The [earlier app-row comparison](benchmarks/resource-view.json) covers a separate revision. Recompute the chart table with `python -m pytest -q tests/test_resource_chart_receipt.py`.

These synthetic measurements compare [the base revision](https://github.com/bartytime4life/MEGALODON/tree/f7b85ae889d6c0725bc27a8a610f01c4a62eb778) to [the measured panel](https://github.com/bartytime4life/MEGALODON/tree/43eaf48b4c06d5fc48a1710d46329ab2152efa4e). Run `PYTHONPATH=. python tools/benchmark_resource_view.py` from each source checkout with the revised benchmark and Playwright Chromium already available. Compare `draws`, `requests`, row counts and final table text. Three baseline trials preceded three revised trials. Each trial made 81 requests per case. The same final app tables were observed. Timings include forced layout after six warm-ups, pooled over 225 callbacks per revision and case. Workload and machine noise affect timings. New history can require both charts to change on every read.

**Operational acceptance.** Record three matched pairs with a fixed build and workload per side. Compare median CPU, p95, RSS growth, storage deltas and sensor coverage. Investigate regressions in any pair. A gap, stale data presented as current, different detection results or failed recovery blocks acceptance regardless of speed. If chart reuse causes a mismatch, revert the panel change with its test. No database migration or collector change is involved. Removing the optional report tools has no effect on the running HUD.

**Where does the work go?** Saving fewer bytes can make a history query slower. Sharing data between two monitors can cost more CPU than reading it twice. This lab separates those effects so you can decide which change is worth testing on your own machine.

Source reviewed on December 27, 2026 at [69ce93a8](https://github.com/bartytime4life/MEGALODON/commit/69ce93a878e112974e4909e5ad736518ce90bc6d). All experiments below use finite synthetic input unless explicitly described as model trials. No owner-PC idle baseline is established here.

## Storage · the cost of keeping evidence

![October 1 synthetic recording. With 10,000 records retained per run, OS writes fell 98.1% for packet metadata and 43.6% for connection summaries.](../assets/docs/fieldbook/recording.svg)

**Observed, October 1.** The [paired recording runs](benchmarks/efficient-recording-comparison.json) used fresh stores with a concurrent history reader. The chart scales each pair against its own prior run. Comparing the two teal bar lengths directly would obscure how many more bytes the packet workload originally wrote.

| Input and mode | OS bytes written | Elapsed | History reads | Query p95 |
| --- | ---: | ---: | ---: | ---: |
| Packet metadata, before | 400,125,952 | 18.64 s | 823 | 4.21 ms |
| Packet metadata, Balanced | 7,479,296 | 0.91 s | 23 | 27.06 ms |
| Summaries, before | 8,306,688 | 0.71 s | 20 | 27.45 ms |
| Summaries, Balanced | 4,681,728 | 0.25 s | 9 | 22.10 ms |

The 95th percentile describes a slow read near the upper end of each sample. With just nine summary reads, one slow query has substantial influence. Every run retained all 10,000 records and reported zero query errors. In [Balanced recording](efficient-recording-reports.md#what-balanced-recording-changes), a sudden loss of power can still lose an unflushed batch. OS byte counts cannot predict drive life.

Two other [October audit](https://github.com/bartytime4life/MEGALODON/pull/476) records answer different questions.

- [Recording](benchmarks/repository-audit-recording.json) retained 10,000 packet records at 26,092 records/s with 13 queries. The evidence storage implementation hash differs from the paired run. Keep it separate.
- [Compaction](benchmarks/repository-audit-compaction.json) represented 50,000 records in 540,672 bytes from 10,051,584 bytes of detail. The run used 2,035,168 peak extra bytes. Budget working space and expect reduced detail. Its 0.41 seconds exclude ingestion.

## Ingestion · can the importer catch up?

**Observed, October 1.** Each linked Linux x86_64 / Python 3.12.3 run below persisted 100,000 summaries. The timer excludes one priming record. The earlier and later sets are separate observations with background activity. A difference between columns cannot establish a code improvement.

| Synthetic source | Earlier records/s | Later audit records/s |
| --- | ---: | ---: |
| Suricata backlog | [4,962](benchmarks/expanded-hud-suricata-burst.json) | [7,071](benchmarks/repository-audit-suricata.json) |
| Zeek backlog | [4,997](benchmarks/expanded-hud-zeek-burst.json) | [7,012](benchmarks/repository-audit-zeek.json) |
| Suricata paced at 3,000/s | [2,824](benchmarks/expanded-hud-suricata-sustained.json) | [2,957](benchmarks/repository-audit-sustained.json) |

Burst runs drained existing files. The paced run included source generation, worker sleeps and the final drain. For continuous use, check backlog growth, drops and how long the last records take to appear. [Read the audit](repository-audit.md) before sizing a deployment.

## Analysis · when more memory buys time

**Observed, November 11.** The [pattern comparison](benchmarks/pattern-comparison-20261111.json) ran seven repeats for each of four synthetic histories on Linux x86_64 with Python 3.12.3. At one group the median rose from 0.197 to 0.213 ms. At 128 groups with 168 hours each it fell from 149.83 to 31.46 ms. Peak extra traced allocation rose from 425,804 to 613,780 bytes in the large case. The four output comparisons matched. This timing applies to [hourly analysis](https://github.com/bartytime4life/MEGALODON/pull/771) alone.

The separate [rolling review](benchmarks/rolling-review-20261111.json) covered 25 cases, including five excluded as indeterminate. Keep detection quality and runtime measurements separate. A fast result can still miss a case.

**Observed, December 13.** On a 32 GB M4 MacBook Air, the [six-question low-reasoning comparison](qwen-m4-research.md) took about 84 seconds per model. Qwen4 generated more tokens per second but returned four exact objects to Qwen3.8 MLX's six. Read the [larger pilot](research/m4-pilot/README.md) separately. General AI remains UNBOUND.

## Linux companion status recovery

A stalled status read left the last result marked ready indefinitely. In five
paired trials, the old view still showed the previous count at the 28-second
checkpoint in all five. The [updated view](dashboard-operations.md#when-companion-status-refreshes)
warned after 12 seconds, kept the saved count and showed a fresh count by
the checkpoint in all five. One pair used wall time and four accelerated
the panel timers and observation intervals by 20×. Closing and reopening
during a separate stalled read restored fresh status before the original
reply arrived. The old view waited for that reply.

**Repeat the check.** Run `python -m pytest -ra tests/test_dashboard_companion_ui.py`
with Node available. The simulated clock covers both a stalled response and
a stalled body, cancellation, late replies and one retry. With no browser
cancellation support, the panel reports status unavailable and skips the read.

**Browser comparison.** Linux, Chrome 159.0.8154.112, Python 3.14.4, base
`c4abb44ac3c46749a8edda1627177c190e685036`. Each trial opened the isolated
companion panels four times to warm up and 300 times to measure. Each cycle
read the synthetic companion status, summary and 50 recent rows over loopback.
A separate writer added one detection per cycle to a disposable SQLite WAL
database seeded with 5,000. The dashboard handler used a fixture reader for
the two queries. This excludes production store admission, collectors and
the rest of the HUD.

| Measure | Base | With timeout |
| --- | ---: | ---: |
| Timed cycles completed | 1,500/1,500 | 1,500/1,500 |
| Successful reads during those cycles | 4,500/4,500 | 4,500/4,500 |
| Companion polls over five hidden intervals of 16 panel seconds | 0 | 0 |
| Cycle p50 / p95, ms | 2.1 / 2.7 | 2.1 / 2.7 |
| Chrome CPU seconds / RSS growth, MiB | 1.30 / 37.89 | 1.28 / 39.76 |
| Server CPU seconds / RSS growth, MiB | 0.47 / 0.82 | 0.47 / 0.82 |
| Writer CPU seconds / disk writes, MiB | 0.03 / 5.51 | 0.03 / 5.51 |

Timings and resource deltas are medians of five 300-cycle bursts, excluding
the injected stall. Linux process counters recorded zero disk bytes read or
written by Chrome and the server during these bursts. Shared pages may be
counted more than once in the Chrome process sum.

In a separate 2,400-cycle run per side, Chrome RSS rose 60.29 and 60.05 MiB
respectively. After forced garbage collection every 300 cycles, both views
held 16 listeners and 174–175 DOM nodes. JS heap readings stabilized by
cycle 1,500 even as RSS rose. These short trials establish recovery only.
They cannot establish memory savings, long-term stability or a leak.

## Linux HUD socket readings and gaps

Offline Linux Python 3.12.16 against `0e86aa59c931a369e44c6e149f353d1d458f2109`. Median process CPU milliseconds for one `_sockets` call over nine alternating pairs after comparing outputs. Use a temporary net directory with four header lines, one per table. Append established TCP rows with remote port 443 to tcp only. Cycle evenly through the indicated number of distinct non-loopback IPv4 peers.

| Rows | Peers | Before | After |
| ---: | ---: | ---: | ---: |
| 100 | 10 | 0.605 | 0.323 |
| 4,000 | 10 | 15.981 | 3.170 |
| 4,000 | 4,000 | 16.615 | 16.198 |
| 10,000 | 10 | 39.138 | 7.764 |

Only the first 256 distinct decoded labels can be reused during a single reading. Every socket is still counted. The distinct-peer control shows little change. No native CPU claim follows. A separate replay matched all 150 mixed TCP and UDP projections including 30 malformed cases. An empty file now withholds totals. A header alone still represents a readable table with zero rows. The sample interval, application findings, monitoring services and evidence storage are unchanged.

## Dashboard · which work did we remove?

| Change | User benefit to test | Evidence still needed |
| --- | --- | --- |
| [Pause hidden Findings polling](https://github.com/bartytime4life/MEGALODON/pull/1676) and [reuse chart elements](https://github.com/bartytime4life/MEGALODON/pull/1750) | Fewer unnecessary refreshes | Count requests and redraws while hidden, then check the first visible result for freshness. |
| [Bound network panel memory](https://github.com/bartytime4life/MEGALODON/pull/1751) and [avoid rebuilding Setup](https://github.com/bartytime4life/MEGALODON/pull/1752) | Less navigation churn | Repeat tab changes. Record heap after each cycle, startup time and keyboard focus. |
| [Separate monitor resources](https://github.com/bartytime4life/MEGALODON/pull/1754) | Tell desktop and inspection costs apart | Match process identity and sample windows before comparing with whole-PC CPU. |

**Observed, December 26.** In the [Windows endpoint study](ssh-incident-review.md#offline-reproduction), 15 timed renders of 4,000 IPv6 endpoints gave median times of 33.406 → 3.610 ms with 32 distinct peers and 40.885 → 30.120 ms with 4,000. Repeated addresses benefited most. The separate grouped-alert JSON loop grew from 0.163 to 0.264 ms. Fewer visible rows need not mean less processing.

### Measure the whole dashboard during browser acceptance

The Linux browser acceptance job prints nine `HUD_COST` records during its
populated SQLite test. Run the existing `python tests/browser_native_profile.py`
in the browser test environment with its pinned dependencies, X display
and window manager. Look for two successful scheduled summary responses
before navigation. Compare the **hidden** and **hidden-idle** request counts,
then check **restored**. The last sample follows context closure immediately.
It cannot establish how much memory a longer idle period would reclaim.

- Each group reports process count, cumulative CPU seconds and Linux RSS,
  PSS and private clean plus dirty pages in KiB. RSS can count shared pages
  several times. A missing reading is null, including a group total if any
  member lacks that counter. Compare CPU deltas only for stable process sets.
- The page reports used JavaScript heap bytes, document, DOM node and listener
  counts. No collection is forced. Node counts include objects that may be
  collected later. A detached-node diagnosis requires separate evidence.
- `requests` counts starts on three routes, including deliberate failures.
  `probe_ms` is the wall time spent taking the sample. The existing browser
  harness intercepts requests to enforce local access. Each observation can
  affect timing. There is no process sampler in the shipping application.

This is a short mixed journey with deliberate failures and viewport changes.
It cannot establish a leak rate or normal workstation cost. Use the same
browser and repeated matched long runs before comparing revisions.

## December 27 · replay on the reviewed source

**Verified in an isolated Linux x86_64 environment, Python 3.12.16.** Three fresh processes per workload used temporary RAM-backed storage. Each retained 10,000 of 10,000 records with zero query errors. Values in each cell follow run order. Temporary memory storage rules out comparing physical drive performance with October.

| Workload | Elapsed seconds | History reads | Query p95 ms | Process peak RSS KiB |
| --- | --- | --- | --- | --- |
| Packet metadata | 2.379 / 2.221 / 2.250 | 40 / 41 / 41 | 91.25 / 42.65 / 51.07 | 27,260 / 27,256 / 27,264 |
| Summaries | 0.281 / 0.299 / 0.249 | 6 / 10 / 8 | 12.67 / 10.56 / 10.53 | 26,232 / 26,232 / 26,068 |

**Should two monitors share one feed?** The [bounded experiment](../windows/tests/test_sensor_feed.py) verified matching outputs on 250 synthetic SSH alerts and passed four fixture tests. Across 30 rotating trials per mode, encoding and validating the 7,298-byte batch cost more CPU than a second JSON parse in this environment.

| Mode | Median process CPU per batch | Peak traced Python bytes in a separate run |
| --- | ---: | ---: |
| Parse twice | 5.477 ms | 332,856 |
| Binary batch | 6.774 ms | 369,982 |
| Same-process projection | 4.630 ms | 335,226 |

The same-process control has no transport cost. The experiment excludes actual sensors, interprocess communication and drops. The [coverage study](ssh-incident-review.md#can-the-desktop-safely-reuse-boot-observations) shows how two different sender histories can yield identical boot summaries. Keep the sensors independent.

### Repeat the offline checks

From the checkout root on Linux, use an unprivileged account and a writable RAM-backed temporary directory with enough space. Verify the mount first. Stop on an error or missing records. The [recording harness](../tools/benchmark_recording.py) uses Linux process counters. The Windows fixture runs locally without starting a monitor.

```bash
(
  set -eu
  git rev-parse HEAD
  python -V
  test "$(findmnt -n -o FSTYPE -T /dev/shm | head -n 1)" = tmpfs
  export TMPDIR=/dev/shm
  for kind in packets summaries; do
    for trial in 1 2 3; do
      python -B tools/benchmark_recording.py --kind "$kind" --records 10000
    done
  done
  python -B windows/tests/test_sensor_feed.py
  python -B windows/tests/test_sensor_feed.py --bench
)
```

## Next workstation comparison · proposed

Record the build, hardware, power profile, runtime, storage and sensor health first. Compare the same protected workload on each revision. Use three fresh launches, ten minutes idle, ten minutes with the same demonstration open and a longer repeated-navigation session. Separate the desktop, inspection process, browser and optional model server.

Record startup and installation duration separately. Measure CPU time per minute, memory trend, disk byte deltas, request frequency, background process count, query p95 and first usable dashboard paint. Check retained evidence, alert parity, missed events, cancellation and recovery alongside speed. Reject a saving that loses evidence or leaves stale findings. Stop if coverage becomes uncertain. Keep the previous reviewed build available and follow the [update guide](updating.md).

No full-machine savings, 24-hour stability or protection improvement are established by these runs. The [HUD load procedure](../AGENTS.md#optional-linux-hud-load-comparison) is a separate loopback test. It includes client and server costs and cannot establish browser heap behavior.

## Resource accountability

[Component matrix](resource-accountability.tsv) · [Twenty review cases](wiki/case-library.md) · [Recording and coverage](efficient-recording-reports.md)

The matrix lists 22 measurement targets, including the sensor feed fixture. It uses repository paths for code and paths relative to this guide for saved measurements. Probe columns describe what to collect. No reading means **unknown**. The [earlier inventory](https://github.com/bartytime4life/MEGALODON/blob/4aa251f8b7ea17d6f8e1165a8231e1e249b11730/docs/resource-accountability.tsv) covered 14 targets. The current table includes Live PC, its sampler, companion status, the history reader and process reports. Timer settings alone cannot establish sustained request rates.

| When a screen is quiet | What should happen | What to measure |
| --- | --- | --- |
| [Findings](../megalodon/dashboard_findings.py) loses visibility | The pending timer is cleared. A read from an earlier visit cannot restart it. | Distinguish an already running request from a new one. On return, check the first result and count active timers. |
| [Network panel](../megalodon/dashboard_network.py) is idle | The usual delay is five seconds after a read. A state change can bring the next read forward. | Split ordinary refreshes from changes in selection. Check the retained selection after switching views. |
| [Heartbeat](../megalodon/dashboard_heartbeat.py) is visible | Ordinary delay is one minute. During installation it is two seconds. Failure retries vary. The [server cache](../megalodon/tool_heartbeat.py) lasts five seconds. | Count client requests and actual probes separately. Do not start an installation merely to measure this. |

**Second offline observation, December 27.** At the revision above, the four feed fixture tests passed under Linux x86-64 with Python 3.12.16. The same 250 synthetic alerts produced a 7,298-byte batch. Median process CPU was **11.008 ms** parsing twice, **15.643 ms** with the binary batch and **9.481 ms** for the same-process control. Peak traced bytes were 332,856, 369,982 and 335,226 respectively. The binary path cost more in both observations. The absolute times differ markedly between sessions. With no controlled host comparison, the difference cannot be assigned to a revision. Neither run priced interprocess transport or validated live sensor interchangeability.

### Host checks on return to Findings

A synthetic one-minute replay alternated one second visible with half a
second hidden during repeated request failures. On the December 31 base
(`ba5c62a9`), each of 40 returns caused a new read after the initial one.
The corrected panel made three reads, at 0, 30 and 60 seconds. The result
held for both tab and workspace changes in three paired virtual-clock runs.
Neither version started a read while hidden. In a separate pending case,
leaving across the three-second deadline and returning at four seconds
previously left **Reading** on screen. One catch-up read now shows the
saved result, including any coverage gaps.

Run `python -m pytest -q tests/test_dashboard_host_checks.py` with Node
available. The timer regression uses a simulated document. The Chrome
check in `tests/browser_acceptance.py` advances browser time while Findings
is hidden. These counts measure client requests only. The 120-second
server cache, collector schedules and read permissions are unchanged.
They establish no reduction in whole-browser memory or host CPU use.

### Native comparison queue

These are candidate machines from prior planning. Confirm actual hardware, OS build, power mode and application revision before assigning a result. None of these rows is a completed native benchmark.

| Target to confirm | First comparison | What is still missing |
| --- | --- | --- |
| Windows, Ryzen 9 9950X and RTX 5080 | Compare the same protected idle interval with the window visible and minimized. | Boot, desktop, inspection and browser CPU seconds and working sets on one clock, plus disk deltas and missed intervals. |
| Linux development workstation | Repeat the same retained report, cold and warm, with identical storage and recording mode. | Physical disk counters, query p95, backlog and the first usable paint. RAM-backed trials cannot supply disk evidence. |
| Older Linux workstation, RTX 2080 Ti | Replay the same bounded input and track the final drain. | CPU saturation, peak memory, drops and storage headroom. Confirm whether any process used the GPU. |
| Apple Silicon Mac | Separate Finder launch, readiness check and browser opening. | Native process architecture, memory pressure, time to first useful result and clean shutdown. The earlier model pilot measures a different workload. |

For a comparable CPU reading, divide the change in process CPU seconds by elapsed wall seconds. A ratio of 1 uses one logical processor on average. For whole-machine capacity, divide again by the number of available logical processors. A process restart invalidates the interval. Report shared memory separately where possible. Adding process working sets can count shared pages twice.

### Engineering priorities for a separate change

1. **Establish attribution.** Repeat three equal windows per condition. Keep the raw trial values, coverage, source revision and missing counters. Compare the same sensor inputs and power profile. A gap in collection invalidates a savings claim.
2. **Look for avoidable UI work.** Compare 30 identical view changes and a ten-minute hidden interval. Investigate any newly scheduled hidden Findings polls. Reject a candidate that loses keyboard focus, starts duplicate timers or displays stale results as current.
3. **Price storage together with read latency.** Repeat the paired workload on approved storage with equal reader pressure. Compare write bytes, p95 and retained records. Reject any candidate with unexpected loss, query errors or a missing coverage warning.
4. **Defer shared inspection.** First demonstrate equivalent timestamps, fields, sender identity, independent outage handling and gap reporting. Then compare transport, parsing and failure recovery together. Retain the independent paths until both evidence and resource gates pass.

Keep the previous reviewed build available. If a comparison fails, discard the candidate results as a basis for promotion and retain the failure measurements. Changing monitoring, installation or enforcement requires a separate decision.

### Session replay regression check (December 27, 2026)

Synthetic Linux, CPython 3.12.16, one run per revision of
`python tools/benchmark_session_memory.py` against the focused source files.
Baseline: `d5e1fb3c2d`. Candidate: the replay and destination checks in this change.

| Writer only | Baseline | Candidate |
| --- | ---: | ---: |
| Simulated observations | 17,281 | 17,281 |
| Untraced process CPU (seconds) | 0.16114 | 0.14867 |
| Peak traced Python bytes | 983,053 | 983,164 |

All four traced/untraced runs agreed on the six numeric columns:
`24e19794372a8ae14f982e5c6e73bfc9fbc3dea923057d85d8529c15270c2d37`.
This is a consistency check, not a speedup claim. The simulated clock does not
measure desktop polling, RSS, physical disk traffic or sensor coverage.

For native acceptance use the [workstation procedure](workstation-validation.md)
on Windows, Linux and macOS. Compare idle, visible, minimized, background and
AI-disabled sessions separately, keeping the same process role and duration.
Record missing counters as unknown. Test delayed replay and interrupted recovery
using synthetic fixtures first. If replay fails, retain the original files,
stop using comparisons and revert the session change as a unit before retesting.

## Offline Windows visit review

The single-process verifier on b49ca9f6 rejected the multi-component synthetic example. The [Windows visit reader](workstation-validation.md#review-an-existing-windows-visit) independently checked all six Desktop intervals from the PowerShell example and its ZIP. The original single-process checks remain separate.

Synthetic stress test on Linux, Python 3.12.16. Generate 5,760 five-second intervals with nine components each, 0.5% CPU, 1 MiB working set and fixed counters. Read a DEFLATE ZIP locally. Alternate the first draft and the revised numeric reader, discarding one warmup pair. For 51,840 CSV rows, median process CPU across nine measured pairs was 561.65 ms in the draft and 253.30 ms after parsing once and handling short decimal integers directly. A separate tracemalloc run peaked at 9,607,370 bytes for each. These are implementation comparisons within the candidate. No overnight workstation measurement or native resource savings are established.

Follow-up against `aea995a7` using the same nine-pair protocol and a 256-entry numeric cache scoped to one report. With fixed counters the median CPU time fell from 291.49 to 186.69 ms. With private bytes set to 200000 + slot, reads to 7 × slot and writes to 11 × slot, it fell from 296.37 to 215.35 ms. Traced peaks were unchanged within each pair of implementations (9,607,370 and 10,050,530 bytes respectively). These synthetic replays include independent read, write and resident coverage in the revised reader. Compare within each run because machine load varies.

## Windows live sample and count history

Offline Linux Python 3.12.16, synthetic in-memory source, compared with `632ad7c1ae0b6a6655612daea4d01d84c1a8d430`. Measure process CPU per `Live.sample()` including listener review and counts. Alternate order over nine pairs, warm each model once before each batch, report the median in milliseconds. Excludes Windows collection, storage, serialization, the browser and sensor processes.

| Snapshot | Calls per batch | Before | After |
| --- | ---: | ---: | ---: |
| 100 rows, loopback | 100 | 0.143 | 0.050 |
| 4,000 rows, loopback | 8 | 3.855 | 0.586 |
| 4,000 rows, repeated IPv4 peers | 8 | 3.907 | 0.681 |
| 4,000 rows, distinct IPv6 peers | 8 | 6.669 | 6.089 |
| 16,000 rows, loopback | 2 | 15.031 | 2.189 |

To replay, rotate through Established, Bound, Time wait, Established and Listening. Use one fixture owner, no adapters or gaps, local loopback ports 8000–8004. For established rows use loopback, 198.51.100.1–20 by row index modulo 20, or a unique address from 2001:db8::/32. The first 256 distinct peer classifications can be reused within a reading. Further peers are still reviewed. An offline comparison across 150 changing snapshots matched counts, review items, baseline, active findings and seen programs. The endpoint and gap tests in `windows/tests/test_monitor.py` cover both sides of the display limit. Do not infer workstation CPU savings from these timings.

A separate local SQLite replay read 2,881 saved rows with a timestamp every 30 seconds, one increasing count, one zero and one missing value. Median CPU across 31 reads rose from 1.272 to 1.819 ms. The check keeps malformed cell values out of the published state. A malformed history disables optional saving with an error while live readings continue. Existing saved rows are not automatically repaired. See `test_invalid_saved_counts_do_not_stop_publication` in `windows/tests/test_window.py`.
