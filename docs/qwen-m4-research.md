# Local Qwen on a 32 GB M4 MacBook Air

**December 13, 2026 · Stage 0 · PREPARATION_ONLY / UNBOUND / HOLD**

**Follow-up on 100 new questions.** Qwen3.8 MLX low returned 97 exact
answers. All three errors recurred during the [30-minute endurance test](research/m4-pilot/README.md).
The larger experiment tested only this profile.

**Earlier six-case comparison.** Qwen3.8 MLX used low reasoning.
It returned all six expected objects. Qwen4 returned four. The six requests
took about 84 seconds on each model despite Qwen4's faster generation.
Keep counts, identifiers and status decisions in code.
See [the matched comparison](#matched-prompts-on-the-m4) and
[proposed task roles](local-ai-task-roles.md).

These standalone tests used Ollama 0.40.19 for Qwen3.8 and earlier models
and MLX-LM for Qwen4 on one M4 Air with a
10-core GPU and 32 GB shared memory. No request went through MEGALODON.
The [release fence](qwen-runtime-unbound.md) still applies. The December 17,
2026 public edit omits local profile identifiers. The scores establish no
artifact identity, containment, approval or readiness for unattended use.

## Ten development checks

Each mark represents one response in order. Y means the scorer accepted it.
The two groups test different things. Read these as session observations.
Only the separate six-case study below includes complete answer records.

| Candidate | Checks 1–5 | Checks 6–10 | Passed |
| --- | --- | --- | --- |
| Qwen3.5 4B MLX | YNNNY | NNNYN | 3/10 |
| Qwen3 8B quick | YYYNY | NNNNN | 4/10 |
| Qwen3.8 27B stock Q4_K_M | YNYYY | NNYYY | 7/10 |
| Qwen3.8 research Q4_K_M | YYYYY | YNYYY | 9/10 |
| Qwen3.8 MLX NVFP4 DFlash2 | YYYYY | YNYYY | 9/10 |

1. Count four records and preserve failed ID order.
2. Trace a Python list comprehension and return a typed array.
3. Distinguish queued tests from a failed test run.
4. Calculate 86 minutes across midnight.
5. Emit integers 1 through 60 in order, ignoring spaces around commas.
6. Find two failures and one missing receipt among 250 fictional records.
7. Trace `[x//2 for x in range(11,0,-2) if x%3]`. Both tuned 27B profiles
   returned `[5,3,1]` instead of `[5,3,2,0]`.
8. Distinguish the reviewed revision from the current one.
9. Calculate a second overnight interval of 73 minutes.
10. Sort by numeric priority and break ties by name.

The tests used 8,192 tokens of context, temperature zero, direct answers
and parsed JSON equality except for check 5. Fences failed. Python equality
alone does not distinguish every JSON scalar type. The first five allowed
320 output tokens, the last five 160. The initial stock 200-token run cut
off check 5. The table uses its completed rerun. Quick suppressed thinking
in its template. The research and MLX profiles added the following guidance.

> Give clear, concise answers. Ground factual claims in available evidence and flag uncertainty. Check calculations and data types carefully. When JSON is requested, output raw valid JSON with exactly the requested keys and native value types, without Markdown.

**Three fresh questions, research profile only.** Direct mode passed 1/3.
Low reasoning passed 2/3. Both identified the deployed build. Low repaired
the latest state per job and computed the right array but used the key
`result` instead of `values`. The output cap also changed from 120 to 640.
Do not combine these scores with the development set or attribute the
difference solely to reasoning.

## Six separate fictional cases with replayable answers

The [saved observations](research/qwen-m4-2026-12-13.json) preserve the
prompts, expected objects, answers, timings and source archive SHA-256 from
M4-Qwen-Tests.zip. They include nine complete runs, one attempt per case.
A selective two-case retry is excluded. Cases cover missing deployment
status, retry state, approved rows, Python slicing, unsupported causation
and final versus provisional records.

| Profile | Direct | Schema and guidance | Schema, guidance and low reasoning |
| --- | --- | --- | --- |
| 4B | 2/6 | 2/6 | Untested |
| Quick | 2/6 | 3/6 | Untested |
| Research | 4/6 | 5/6 | Untested |
| MLX | 4/6 | 5/6 | 6/6 |

The direct run labels are small, quick, baseline and mlx38 in table order.
The second column uses structured runs. For publication, the Quick and
Research structured runs use `quick-structured.jsonl` and
`research-structured.jsonl` in place of local filenames. Only those two
keys changed. The source hash still refers to the original archive.
The `low.jsonl` run is MLX only. All used 8,192 context and temperature zero.
Structured runs used required keys and types derived from the answers, no extra fields,
and explicit reminders about IDs, retries and Python slices. Low also raised
the output cap from 128 to 1,536. Both structured 27B runs missed slicing.
The 6/6 result used known cases and multiple simultaneous changes. It does
not predict performance on unseen questions.

## Matched prompts on the M4

The [additional 30 answers](research/qwen-m4-comparison.json) cover five
runs on the same six fictional cases. The guided and low runs used identical
messages across models, with field names and types in the system prompt.
Neither enforced a JSON schema or supplied the earlier task-specific hints.
Guided disabled thinking and allowed 128 output tokens. Low enabled low
reasoning and allowed 1,536 tokens. Both used greedy generation. Changing
both settings together prevents attributing gains to reasoning alone.

| Model | Mode | Exact | Median tokens/s | Median response (s) | Six responses (s) |
| --- | --- | ---: | ---: | ---: | ---: |
| Qwen4 | Direct | 0/6 | 40.37 | 3.56 | 30.34 |
| Qwen3.8 MLX | Guided | 4/6 | 28.88 | 3.13 | 26.28 |
| Qwen4 | Guided | 2/6 | 41.27 | 1.38 | 24.92 |
| Qwen3.8 MLX | Low | 6/6 | 21.33 | 11.40 | 84.14 |
| Qwen4 | Low | 4/6 | 39.95 | 8.04 | 84.00 |

Direct used only the user prompt with thinking off and a 128-token cap.
All six Qwen4 direct answers included Markdown fences. Removing fences
alone would recover cases 3 and 6. The strict score remains zero.

**Where Qwen4 low missed.** On case 3 it computed 22 but returned an empty
ID list instead of A and C. On case 4 it spent 39.65 seconds reaching the
1,536-token limit without a final answer. Both count as misses. Qwen3.8
MLX finished all six within budget. A correct total cannot establish which
records contributed. Validate membership independently and treat an empty
response as unavailable.

Times sum the recorded requests, including failures. Qwen4 loaded separately
in 6.08 seconds for the low run. Ollama request times can include loading.
Tokenizers, quantization and runtimes differ. These single runs on familiar
questions measure neither sustained throughput nor end-to-end HUD latency.

Replay all 84 saved comparisons from the repository root without inference.

~~~sh
python -m pytest -q tests/test_m4_research_records.py
~~~

## Hardware limits and open questions

Ollama reported full GPU placement, roughly 15–16 GB for research and
19–22 GB for MLX during these runs. Placement is distinct from utilization.
Swap activity rose while MLX and 4B overlapped. The six-case structured
runs had median wall times around 26.5 s for research and 3.4 s for MLX.
MLX low took about 10.8 s. Downloads, cold starts and concurrent requests
confound these measurements. Repeat with one resident model, separate cold
and warm trials and record memory pressure before setting a latency target.

The [official Qwen4 packages](https://ollama.com/library/qwen4/tags)
observed started at 36 GB. A separate [community 3-bit build](https://huggingface.co/mlx-community/Qwen4-35B-A3B-3bit/tree/1eb06ea4deb54f888e9b32d5680a4516db8401f4)
was about 25.24 GB. Ollama rejected the import and the initial session
lacked Metal access. In Mac Terminal, MLX-VLM expected a five-dimensional
vision projection where the checkpoint supplied a matrix. The same files
loaded with MLX 0.32.5 and [MLX-LM PR 2141 at the tested revision](https://github.com/ml-explore/mlx-lm/tree/9e1accb772d078c8702a5173b0ba4dfc3d50d030).
All three Qwen4 runs used that standalone runtime.

Peak MLX allocation reached 25.63 GB on low. MLX warned that model size
approached its recommended limit. Test one resident model at a time.
Long context, embeddings, vision and real product-help accuracy remain open.
