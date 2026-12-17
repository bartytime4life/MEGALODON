# Analysis and local AI

[Benchmark guide](benchmark-history.md) · [Recording and import](recording-and-import.md) · [Test history](validation-history.md)

Three experiments answer three different questions. How much time does comparison take? Can the available evidence distinguish two labels? Does a model return the exact answer? The same score cannot answer all three.

## Indexing

![Speed relative to the reference implementation at 1, 8, 32 and 128 groups. The one-group case is below parity.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/76c4d5308c44c6158253c09a2470f8a667f926fc/assets/wiki/2026-12-17/indexing.svg)

The [November 11 comparison](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/benchmarks/pattern-comparison-20261111.json) used 168 hours per group, seven repeats, Linux x86-64 and Python 3.12.3. The timer covered only the hourly analysis function. Memory measurements were separate.

| Groups | History rows | Reference median | Indexed median | Relative speed |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 168 | 0.197 ms | 0.213 ms | 0.92× |
| 8 | 1,344 | 1.635 ms | 1.515 ms | 1.08× |
| 32 | 5,376 | 10.403 ms | 6.154 ms | 1.69× |
| 128 | 21,504 | 149.829 ms | 31.456 ms | 4.76× |

**Where did the time go?** At 128 groups the reference read 2,752,512 history keys. The index read 21,504. Cutting reads by a factor of 128 shortened median elapsed time by a factor of 4.76. Other work still took time.

| Groups | Reference peak extra bytes | Indexed peak extra bytes |
| ---: | ---: | ---: |
| 1 | 10,747 | 12,459 |
| 8 | 34,262 | 46,062 |
| 32 | 108,798 | 155,782 |
| 128 | 425,804 | 613,780 |

The largest case used **187,976 additional traced bytes** with the index. The one-group case read 168 history keys either way and paid the setup cost. Both implementations returned identical outputs on all four fixtures. The cases were away from decision thresholds. Boundary behavior needs its own tests.

## Review limits

The [rolling review experiment](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/benchmarks/rolling-review-20261111.json) evaluated the same 25 synthetic case-hours before storage admission and cooldown. A review asks a person to inspect evidence.

```mermaid
flowchart TD
 A["25 case-hours"] --> B["5 indeterminate · excluded"]
 A --> C["20 determinate"]
 C --> D["10 ordinary"]
 C --> E["10 useful to investigate"]
```

| Count | Baseline | Candidate overlay |
| --- | ---: | ---: |
| Candidates | 38 | 39 |
| Layered reviews | 12 | 13 |
| References checked | 796 | 841 |
| Evidence errors | 0 | 0 |
| Unstable permutations | 0 | 0 |

**Why one extra review cannot establish better accuracy.** Three pairs had identical ordered inputs but conflicting labels. A deterministic binary rule using only those inputs must disagree with at least one label per pair. At most 17 of 20 determinate labels could agree. That is a mathematical ceiling for this fixture. It is neither a measured detector score nor a population estimate.

[Label definitions and input identity](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/layered-evaluation.md) · [What a detector receipt measures](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/detector-accuracy-receipts.md)

## Local AI

![Five model and prompt combinations. All six cells in the Qwen3.8 MLX Low row matched. The Qwen4 Direct row had no exact matches.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/76c4d5308c44c6158253c09a2470f8a667f926fc/assets/wiki/2026-12-17/replies.svg)

The [matched M4 comparison](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/qwen-m4-research.md#matched-prompts-on-the-m4) reused six fictional prompts across five configurations. These are 30 answers to **six distinct cases**. The ten earlier development checks and the separate schema-guided experiment use different protocols.

| Model | Mode | Exact cases | Median reply | Total for six |
| --- | --- | --- | ---: | ---: |
| Qwen4 | Direct | None | 3.56 s | 30.34 s |
| Qwen3.8 MLX | Guided | 1, 2, 5, 6 | 3.13 s | 26.28 s |
| Qwen4 | Guided | 1, 5 | 1.38 s | 24.92 s |
| Qwen3.8 MLX | Low | All six | 11.40 s | 84.14 s |
| Qwen4 | Low | 1, 2, 5, 6 | 8.04 s | 84.00 s |

**Two ways to miss.** The direct run wrapped every answer in Markdown fences. Removing those fences would recover two cases, but the evaluator required the exact response format. In a different run, the model returned the correct total while omitting the contributing identifiers. A check of the total alone would miss that failure.

**Why the totals matter.** One Qwen4 Low response reached its output limit after 39.65 seconds without a final answer. The median hides that wait. Guided used a 128-token limit with thinking disabled. Low changed both the reasoning setting and the limit to 1,536 tokens. Those changes cannot be separated by this experiment.

The [response records](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/docs/research/qwen-m4-comparison.json) support the case matrix. Timings include failed requests and may include loading. They do not qualify another machine, bind a model to MEGALODON or authorize an action.

[Local AI operating limits](integrations-and-qwen.md) · [Security boundaries](security-boundaries.md) · [How to record a new run](validation-history.md#repeat-a-measurement)
