# Local Qwen on a 32 GB M4 MacBook Air

**December 13, 2026 · Stage 0 · PREPARATION_ONLY / UNBOUND / HOLD**

The next experiment should compare the two Qwen3.8 profiles on approved
product help. Both passed nine of ten development checks. On fresh questions
the research profile still misplaced a job status and dropped an item from a
list. Keep counts, time arithmetic and status decisions in ordinary code.
See [how to divide tasks](local-ai-task-roles.md).

These were standalone Ollama 0.40.19 experiments on one M4 Air with a
10-core GPU and 32 GB shared memory. No request went through MEGALODON.
The [release fence](qwen-runtime-unbound.md) still applies. Short IDs below
identify local observations only. Neither installed names nor scores establish
artifact identity, containment, approval or readiness for unattended use.

## Ten development checks

Each mark represents one response in order. Y means the scorer accepted it.
The two groups test different things. Read these as session observations.
Only the separate six-case study below includes complete answer records.

| Candidate | Local ID prefix | Checks 1–5 | Checks 6–10 | Passed |
| --- | --- | --- | --- | --- |
| Qwen3.5 4B MLX | 7f3251fa6878 | YNNNY | NNNYN | 3/10 |
| Qwen3 8B quick | 83b18a8374dd | YYYNY | NNNNN | 4/10 |
| Qwen3.8 27B stock Q4_K_M | aaee06c39dcf | YNYYY | NNYYY | 7/10 |
| Qwen3.8 research Q4_K_M | 3b6f2940e40c | YYYYY | YNYYY | 9/10 |
| Qwen3.8 MLX NVFP4 DFlash2 | 7a0875101c95 | YYYYY | YNYYY | 9/10 |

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

The files named small, quick, baseline and mlx38 are the direct runs in
table order. Structured filenames identify the second column. low.jsonl
is MLX only. All used 8,192 context and temperature zero. Structured runs
used required keys and types derived from the answers, no extra fields,
and explicit reminders about IDs, retries and Python slices. Low also raised
the output cap from 128 to 1,536. Both structured 27B runs missed slicing.
The 6/6 result used known cases and multiple simultaneous changes. It does
not predict performance on unseen questions.

Replay the 54 saved comparisons from the repository root without inference.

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
was about 25.24 GB. The comparison archive records file verification,
an unsupported architecture error on Ollama import and no Metal device
available to the standalone MLX session. **No Qwen4 inference score.**
This does not establish hardware incompatibility. Long context, embeddings,
vision, sustained throughput and real product-help accuracy remain untested.
