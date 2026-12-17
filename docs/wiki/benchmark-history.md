# Historical benchmarks

[Recording and import](recording-and-import.md) · [Analysis and local AI](analysis-and-local-ai.md) · [Test history](validation-history.md)

**How much work did MEGALODON do, what did it keep, and what did it cost?** Start with one of the measurements below. These are archived experiments from 2026. The December 17 Wiki update added charts and checked the arithmetic. It did not repeat the experiments.

![Packet metadata recording used 400.13 MB before and 7.48 MB after. Query p95 rose from 4.21 to 27.06 ms.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/76c4d5308c44c6158253c09a2470f8a667f926fc/assets/wiki/2026-12-17/writes.svg)

## Choose a question

| If you are deciding… | What the evidence says | Where to look |
| --- | --- | --- |
| Whether to use Balanced recording | The packet run wrote 98.1% fewer bytes. The summary run saved 43.6%. | [Compare both workloads](recording-and-import.md#recording) |
| How to interpret a busy dashboard | One 100,000-row run returned 128 live rows and persisted all 100,000. | [Follow one row count](recording-and-import.md#live-versus-stored) |
| Whether a short burst predicts sustained capacity | The paced runs had different final drain times at the same target rate. | [Read ten ingestion cases](recording-and-import.md#file-import) |
| How to budget disk space | Compaction reduced final size but needed temporary working room. | [See the storage arithmetic](recording-and-import.md#compaction) |
| When an index helps | The one-group case slowed down. The 128-group case ran 4.76× as fast. | [Compare time with memory](analysis-and-local-ai.md#indexing) |
| How to interpret review counts | Three pairs of identical inputs carried conflicting labels. | [Inspect the denominator](analysis-and-local-ai.md#review-limits) |
| Whether a faster model answers better | Two runs both scored 4/6 while their median reply times differed by almost five seconds. | [Compare all 30 responses](analysis-and-local-ai.md#local-ai) |
| Whether a green test job means CI passed | A December test job passed 14,083 tests while the workflow failed. | [Inspect the five runs](validation-history.md#test-runs) |

## How to read the charts

**A rate needs a clock.** File-import throughput counts rows processed during the measured interval. A paced test includes time spent waiting for arrivals and draining the remaining queue. A preloaded burst does not wait for a producer.

**A percentile needs a sample size.** Query p95 is the response time at the 95th percentile of the sampled queries. In a nine-query run, a single slow query can dominate that number. The tables keep the sample counts visible.

**A score needs a denominator.** Read the number of cases, excluded cases and selection method before comparing percentages. A synthetic review can establish a reproducible behavior without establishing real-world detection accuracy.

## Evidence trail

| Date | What was recorded |
| --- | --- |
| September 15 | [The original Wiki and publication workflow](validation-history.md#wiki-history) established the documentation trail. |
| October 1 | [Recording, import and compaction](recording-and-import.md) measured finite local workloads. |
| November 11 | [History indexing and rolling reviews](analysis-and-local-ai.md) tested cost, output agreement and label ambiguity. |
| December | [Matched prompts on the M4](analysis-and-local-ai.md#local-ai) paired exact answers with elapsed time. |
| October–December | [CI snapshots](validation-history.md) preserve job outcomes, skips and runtime separately. |

For setup and operating decisions, use the [Operator Guide](operator-guide.md) and [Security Boundaries](security-boundaries.md). For the pictures and their source basis, see [Visual assets](visual-assets.md#benchmark-figures).
