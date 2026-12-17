# Test and Wiki history

[Benchmark guide](benchmark-history.md) · [Recording and import](recording-and-import.md) · [Analysis and local AI](analysis-and-local-ai.md)

## Wiki history

On September 15, 2026, [PR #189](https://github.com/bartytime4life/MEGALODON/pull/189) brought seven source pages into the repository. [PR #190](https://github.com/bartytime4life/MEGALODON/pull/190) added the publication workflow later that day. The two changes have distinct merge records. When a dated note describes the workflow as pending, check which side of that second merge it describes.

Today, [the workflow](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/.github/workflows/publish-wiki.yml) validates proposed pages on a pull request. Publication runs on a qualifying push to main or through a manual dispatch. The [projection script](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/.github/scripts/sync-wiki.sh) turns the Wiki README into Home, converts local links and generates navigation.

## Test runs

![Five selected passing test jobs from October to December. The December 15 workflow failed even though its test job passed.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/76c4d5308c44c6158253c09a2470f8a667f926fc/assets/wiki/2026-12-17/tests.svg)

These are individual **test jobs** from 2026. Dates use the workflow start time in UTC. Select the job for its log or the workflow for the overall result. Subtests have their own counter.

| UTC | Revision and event | Test job | Passed | Skipped | Subtests passed | Suite time | Workflow |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| Oct 17 | [4932e659](https://github.com/bartytime4life/MEGALODON/commit/4932e659fb04d50e94ba21a5cea66ab5c22511c8) · PR | [117458283144](https://github.com/bartytime4life/MEGALODON/actions/runs/39054051783/job/117458283144) | 5,771 | 4 | 234 | 180.47 s | [Passed](https://github.com/bartytime4life/MEGALODON/actions/runs/39054051783) |
| Oct 19 | [a380fe0d](https://github.com/bartytime4life/MEGALODON/commit/a380fe0d60f798106bf05c29729ca7cce91cca67) · push | [117834261029](https://github.com/bartytime4life/MEGALODON/actions/runs/39181247380/job/117834261029) | 6,037 | 4 | 234 | 181.75 s | [Passed](https://github.com/bartytime4life/MEGALODON/actions/runs/39181247380) |
| Nov 11 | [6eede271](https://github.com/bartytime4life/MEGALODON/commit/6eede271109d02261e9aa5fd9f5111e82607e8ab) · PR | [130790255849](https://github.com/bartytime4life/MEGALODON/actions/runs/43100496628/job/130790255849) | 7,822 | 27 | 743 | 256.56 s | [Passed](https://github.com/bartytime4life/MEGALODON/actions/runs/43100496628) |
| Dec 15 | [f2776d2e](https://github.com/bartytime4life/MEGALODON/commit/f2776d2e28e6426b632be33f2e2f767bca6b4db2) · PR | [152250262984](https://github.com/bartytime4life/MEGALODON/actions/runs/49458749819/job/152250262984) | 14,083 | 131 | 1,771 | 559.35 s | [Failed](https://github.com/bartytime4life/MEGALODON/actions/runs/49458749819) |
| Dec 17 | [fb7d3a47](https://github.com/bartytime4life/MEGALODON/commit/fb7d3a471696ea8ec7e47b912b15834c9b9de8fd) · PR | [154419244821](https://github.com/bartytime4life/MEGALODON/actions/runs/50086039937/job/154419244821) | 15,426 | 132 | 1,772 | 773.34 s | [Passed](https://github.com/bartytime4life/MEGALODON/actions/runs/50086039937) |

**Read across a row before comparing dates.** On December 15 the test job passed, while [wheel-smoke](https://github.com/bartytime4life/MEGALODON/actions/runs/49458749819/job/152250262476) failed. On December 17 the larger pass count came from a different revision with different skips. Suite time excludes the rest of the workflow. These five samples cannot measure code coverage, application speed or product safety. GitHub may expire logs independently of the commit.

## Repeat a measurement

1. **Choose one question.** For storage, pick either write volume or final size. For responsiveness, choose a specific query and percentile. For model evaluation, freeze the cases and scoring rules before running.
2. **Identify both versions.** Retain source revision, file hashes for overlays, interpreter, operating system, hardware class and the input generator. Remove private paths and identifiers from any public copy.
3. **Keep the denominator.** Record input count, timed count, warmup, repeats, duration, exclusions, failures and any outstanding queue. Preserve both sides of a comparison.
4. **Record the cost beside the benefit.** Pair write reduction with query latency, faster comparison with memory, and exact answers with timeouts.
5. **Keep new receipts separate.** Attach a new dated record and link the earlier one. A passing rerun does not erase a historical failure.

[Development and validation](development-and-validation.md) · [Evidence index](evidence-index.md) · [Source testing guide](https://github.com/bartytime4life/MEGALODON/blob/13f43b53d9ba8dba23d9839786b7ba4a9231f21f/AGENTS.md)
