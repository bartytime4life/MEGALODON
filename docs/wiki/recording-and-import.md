# Recording and import

[Benchmark guide](benchmark-history.md) · [Analysis and local AI](analysis-and-local-ai.md) · [Test history](validation-history.md)

**October 1, 2026 · Synthetic local data.** The measurements cover four different operations. Recording writes new evidence. Import accepts file summaries. The live view displays a bounded selection. Compaction summarizes older detail. Each operation has its own clock.

## Recording

![Before and after recording comparison with OS writes and query p95 on separate scales.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/76c4d5308c44c6158253c09a2470f8a667f926fc/assets/wiki/2026-12-17/writes.svg)

The test used fresh stores, the same policy and concurrent history reads. Every row below retained 10,000 of 10,000 records and reported no query errors.

| Input and setting | OS write bytes | Records/s | Query p95 | Queries |
| --- | ---: | ---: | ---: | ---: |
| UDP packet metadata, before | 400,125,952 | 537 | 4.21 ms | 823 |
| UDP packet metadata, Balanced | 7,479,296 | 10,974 | 27.06 ms | 23 |
| Connection summaries, before | 8,306,688 | 14,093 | 27.45 ms | 20 |
| Connection summaries, Balanced | 4,681,728 | 39,952 | 22.10 ms | 9 |

**What changed for the operator?** The packet run finished in 0.91 seconds instead of 18.64 seconds, leaving far fewer opportunities to sample history reads. Its 95th-percentile query took 22.86 ms longer. For summaries, query p95 fell by 5.35 ms. Check interactive latency on the workload you actually use.

The reduction is 100 × (1 − after ÷ before). This gives **98.1%** for packets and **43.6%** for summaries. The chart uses decimal MB. Operating-system counters do not measure flash wear.

**A separate audit run** retained 10,000 packet records at 26,092 records/s with 7,450,624 OS write bytes. Its 13 queries returned a p95 of 9.59 ms. Keep that result separate from the paired comparison above.

[Paired data](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/benchmarks/efficient-recording-comparison.json) · [Independent recording run](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/benchmarks/repository-audit-recording.json) · [Procedure and tracing limits](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/efficient-recording-reports.md#measured-write-comparison)

## File import

![Six 100,000-row cases with HUD and audit rates and concurrent query p95 for each source and arrival pattern.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/76c4d5308c44c6158253c09a2470f8a667f926fc/assets/wiki/2026-12-17/flows.svg)

The expanded HUD and repository audit records describe **two sets of runs on the same date**. Both used Linux x86-64 and Python 3.12.3. The files do not isolate a single cause for the differences. Treat these as separate observations.

The importer read synthetic local files. Each input included one priming record outside the timed interval. Thus 10,000 input rows means 9,999 timed rows. p95 refers to concurrent queries. Drain measures time from the end of arrivals to an empty queue.

| Run and source | Input rows | Rows/s | p95 (ms) | Queries | Drain (s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| [HUD · Suricata burst](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/benchmarks/expanded-hud-suricata-burst.json) | 10,000 | 5,159.57 | 28.630 | 41 | 1.938 |
| HUD · Suricata burst | 100,000 | 4,961.85 | 29.148 | 414 | 20.154 |
| [Audit · Suricata burst](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/benchmarks/repository-audit-suricata.json) | 10,000 | 7,057.37 | 12.342 | 41 | 1.417 |
| Audit · Suricata burst | 100,000 | 7,071.30 | 11.519 | 413 | 14.142 |
| [HUD · Zeek burst](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/benchmarks/expanded-hud-zeek-burst.json) | 10,000 | 5,140.12 | 32.603 | 39 | 1.945 |
| HUD · Zeek burst | 100,000 | 4,997.16 | 29.869 | 394 | 20.011 |
| [Audit · Zeek burst](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/benchmarks/repository-audit-zeek.json) | 10,000 | 7,084.27 | 13.064 | 39 | 1.411 |
| Audit · Zeek burst | 100,000 | 7,011.73 | 13.227 | 394 | 14.262 |
| [HUD · Suricata paced](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/benchmarks/expanded-hud-suricata-sustained.json) | 100,000 | 2,824.29 | 51.960 | 1,021 | 2.073 |
| [Audit · Suricata paced](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/benchmarks/repository-audit-sustained.json) | 100,000 | 2,956.64 | 45.026 | 1,180 | 0.489 |

All ten cases ended with zero queued records. That result says nothing about the largest queue during import. At a target of 3,000 arrivals/s, the HUD run reached a sampled peak of **5,903** rows and the audit run reached **3,360**. Sampling every 20 ms can miss a brief peak. Neither test establishes sustained network capacity.

## Live versus stored

Follow the [paced audit case](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/benchmarks/repository-audit-sustained.json) through two views of the same input.

```mermaid
flowchart LR
 A["100,000 accepted"] --> B["100,000 persisted"]
 A --> C["Live tracking"]
 C --> D["512 tracked at once"]
 D --> E["128 returned"]
```

The live tracker evicted 99,488 identities as it filled. The storage counter recorded **zero** evictions. If a connection leaves the live display, check the history window, source coverage and retention receipts before concluding that the stored record disappeared.

## Compaction

The [compaction receipt](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/benchmarks/repository-audit-compaction.json) covers synthetic UDP metadata from 16 peers. It verified **50,000 represented records** in 54 batches, with zero source backlog at the end.

| Storage measure | Bytes | Interpretation |
| --- | ---: | --- |
| Source detail | 10,051,584 | Starting detail files |
| Compact output | 540,672 | Summary representation |
| Peak extra space | 2,035,168 | Additional room used during processing |
| Final size difference | 9,510,912 | Source detail minus compact output |

The compact output occupied **5.38%** of the source bytes. Representation preserves the counted records at summary granularity. It cannot recreate every original detail. The measured 0.410 seconds excluded ingestion. More varied peers and findings may change the result.

[October audit](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/repository-audit.md) · [Reports and history](operator-guide.md#reports-and-history) · [Next experiments](validation-history.md#repeat-a-measurement)
