# Qwen3.8 on the M4 Air · 100 cases and a 30-minute repeat

**December 13, 2026 · Standalone local experiment · Stage 0 · UNBOUND / HOLD**

Qwen3.8 MLX returned **97 exact answers in 100 first attempts**. All 100
responses parsed and had the requested keys. One answer got the arithmetic
wrong and two missed the exact value format. A JSON parser alone would
have passed all three. Keep time calculations and validation of IDs and
status codes in application code.

This is a desktop workload with fictional questions. It did not exercise
the [rules-based HUD](../../proactive-assistant.md), read personal events,
or test free-form explanations. Compare the [earlier M4 experiments](../../qwen-m4-research.md)
separately. This deck uses different questions and a different prompt.

## Measured results

| Phase | Exact | Median response | 95th percentile | Median tokens/s |
| --- | ---: | ---: | ---: | ---: |
| First attempts | 97/100 | 8.86 s | 15.801 s | 17.27 |
| Endurance | 172/178 | 9.63 s | 16.155 s | 15.95 |

The first pass took 16 minutes 8 seconds including the initial load. The
repeat window covered one full pass and another 78 cases. The final request
started at 1,797.592 seconds and finished at 1,812.947 seconds. All 278 calls
stopped normally. **All 178 repeated answers matched their original text**,
including each of the three errors twice. Repeating the same request did
not repair a single error. Count only 100 distinct examples.

The first 20 requests had a median generation rate of 21.15 tokens/s.
The last 20 of the first pass reached 15.46. The three successive ten-minute
windows of the repeat run measured 15.50, 15.84 and 16.74 tokens/s by
request start time. Work varied across windows. We collected no temperature,
swap or power trace and cannot attribute changes to thermal throttling.

The largest Ollama model size reported after a request was 27.59 GB.
The lowest macOS `memory_pressure -Q` free percentage sampled was 13%.
These are separate indicators. Neither measures the peak memory used by
the whole system during inference.

## What failed

| Case | Returned | Expected | Application check |
| --- | --- | --- | --- |
| 27 · Midnight | 42 minutes | 43 minutes | Calculate 31 minutes to midnight plus 12 after it using the timestamps. |
| 37 · Edition | `v43 approved` | `v43` | Validate the identifier against the approved list. The model selected the right version and added a label. |
| 58 · Cause | `unknown` | `UNKNOWN` | Check the allowed values before displaying a status. The model correctly withheld a cause. |

Case 58 asks for a lowercase cause and gives an uppercase fallback.
The scorer preserves the original requirement. A future test should state
the exception more clearly. Case 37 should separately ask for the bare ID.
Do not rewrite either answer after seeing the results.

## Method

- One 32 GB M4 MacBook Air on AC power at launch, Ollama 0.40.19,
  `barta-m4-mlx:latest`, Qwen3.8 NVFP4 DFlash2, MLX runner.
  Local profile digest
  `7a0875101c95f38d82eac4593bd4a36f0def97a8ae1a21cc66c41b530b0ac221`.
  The digest identifies the local profile. It does not qualify a release.
- [Generator](build_cases.py) seed 20261213. The [frozen questions](cases.json)
  contain ten variants of each of ten templates in shuffled order. The
  questions were new to this experiment. They share task types with previous
  development checks and are not independent samples of production traffic.
- Each local Ollama chat request used a new conversation, low thinking,
  temperature 0, 8,192 context, 1,536 output tokens, no streaming, no schema
  enforcement and a 90-second keep-alive. The user message was exactly
  `question`. The system message was the following text with one trailing
  space and the expected key names in file order joined by comma and space,
  followed by a period. No expected values were included.

> Use only the fictional facts supplied. Return one raw JSON object without Markdown or explanation. Use exactly these keys:

- [First pass](first.jsonl) began at 20:00:36 UTC with no model loaded.
  [Endurance](endurance.jsonl) began at 20:16:44 UTC without unloading.
  Submit one request at a time in deck order, cycling from case 100 to 1.
  Start no more requests at 1,800 seconds and allow the last one to finish.
  No automatic retries. Only final answers and measurements are retained.
- Exact means a normal stop and equal parsed JSON after sorting object keys.
  Array order, case, scalar types and extra fields matter. Fences, duplicate
  keys and nonfinite constants fail. Both phases use the same scoring rule.

## Replay without inference

From the repository root run `python3 docs/research/m4-pilot/replay.py`.
The [scorer](replay.py) checks the case digest and order. Each line records
elapsed start and wall seconds, model output, finish reason, prompt and
generation token counts, evaluation and load nanoseconds, the macOS free
percentage and Ollama's reported model size in bytes. Generation rate is
output tokens divided by evaluation seconds for each response. The 95th
percentile uses nearest rank. Replay needs only the Python standard library.

For the next comparison, reserve fresh templates and vary the wording of
unknowns and identifier requests. Separately review actual product-help
answers against dated manual excerpts. This test does not establish
readiness for automatic notifications or a model selection change.
