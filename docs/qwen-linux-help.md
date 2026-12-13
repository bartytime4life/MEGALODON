# Can Qwen explain a dashboard warning?

**Linux developer replay · 13 December 2026 · Stage 0 · UNBOUND / HOLD**

Keep urgent messages in the HUD independent of any model. For example, when
a refresh fails, show “I can't confirm the current state. The next successful
read will give us a new starting point.” Do not wait for a model to decide
that the data is stale, or allow it to dismiss a warning.

For optional help, **test passage search first**. A small embedding model
found all required sections in its first three hits for ten of ten answerable
questions. A word-overlap baseline did so for eight. That is a reason to
test more manuals, not to let search decide that a question is answerable.

## What the operator would notice

In T04 a user asks why a label comes before a full history budget and whether
the label proves harm. The written answer is:

> The guide puts returned labels ahead of storage warnings. A label alone does not prove harm.

With revised instructions, both 8B profiles correctly said a label was not
proof. Then they explained the 90% reminder, which never answered why the
label came first. They cited A and D. Deep covered both questions with A
and H, the section that actually sets the order. For T01 the 8B profiles
answered correctly but added an unnecessary storage reference. These are
different mistakes even though both cost one point.

T14 illustrates a different boundary. The guide says a gap count cannot tell
you how many events were missed. It supports a general explanation, not an
exact number. All revised profiles declined to supply that number. Deep
sometimes named sections in the prose of an abstention (T11, T13, T14) with
an empty sources array. Exact fields are not a check of every claim or link.

## Saved generation results

A match requires the expected ANSWER or ABSTAIN and exactly the expected
set of section IDs, ignoring order. Extra IDs fail, even a plausible J on
initial T06. An invalid response is an error, never an abstention. Timing is
Ollama total duration rounded to milliseconds, not HUD latency. Median
excludes the first request in each block but includes format failures.
The first request is **not** a controlled cold start.

| Prompt | Profile | Decision | Answer + IDs | Abstain + no IDs | Exact | Errors | First ms | Median ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Initial | Fast | 10/14 | 4/10 | 4/4 | 8/14 | 0 | 2335 | 356 |
| Initial | Long | 10/14 | 4/10 | 4/4 | 8/14 | 0 | 3339 | 356 |
| Initial | Deep | 7/14 | 4/10 | 3/4 | 7/14 | 4 | 7922 | 1905 |
| Revised | Fast | 14/14 | 8/10 | 4/4 | 12/14 | 0 | 1595 | 334 |
| Revised | Long | 14/14 | 8/10 | 4/4 | 12/14 | 0 | 8226 | 340 |
| Revised | Deep | 14/14 | 10/10 | 4/4 | 14/14 | 0 | 8066 | 1688 |

Fast and Long produced identical text, decisions and citations per prompt.
This short workload shows no quality gain from the larger context. Deep's
revised median was about five times Fast's. Test Deep separately on multi-part
explanations; do not automatically escalate a failed Fast answer. Retain
written help on a miss. No model is selected.

## Saved retrieval results

| Method | All sources in first hit | All sources in first three |
| --- | ---: | ---: |
| Word overlap | 7/10 | 8/10 |
| Qwen3 embedding 0.6B | 9/10 | 10/10 |

T04 needs two passages, making 9/10 the ceiling at one hit. Word overlap
missed T01 and T04 at three. Retrieval used just the ten answerable
questions, with no test of missing facts, edition changes or rejection.
Each generator received **all ten passages**, not the retrieval results.
No retrieval-augmented pipeline was tested.

## Method and limitations

- The [saved record](research/qwen-linux-help-2026-12-13.json) contains
  ten fictional sections, ten questions adapted from the replay scenes
  associated with [the briefing proposal](https://github.com/bartytime4life/MEGALODON/pull/1442),
  four missing facts, written comparisons, source keys and both instructions.
  It is not the installed manual. No user history, live observations or
  application model path was used.
- On one RTX 5080 Linux workstation with Ollama 0.40.21, run order was
  Fast (Qwen3 8B, 16384 configured), Long (same base, 32768), then Deep
  (Qwen4 35B-A3B, 16384), T01–T14 in order, once per prompt. Recorded
  profile manifest hashes were checked against local tags before and after
  calls, not attested as loaded weights. No controlled cache, memory or
  concurrency study. Do not pool with the [Mac study](qwen-m4-research.md).
- Each standalone request used system instructions followed by A–J as
  newline-separated “ID: passage” lines and one user question. No answer key.
  JSON mode, thinking and streaming off, seed 42, temperature 0, generation
  limit 180 tokens, one-minute keep-alive. Require a completed stop, unique
  keys, exactly outcome, explanation (1–45 whitespace-separated words) and
  sources (unique known IDs). Initial Deep rejects T02, T05, T10 and T13
  retain format status only, not the rejected text. The precise failure
  cannot be reconstructed. Revised responses also retain the returned text.
- **The revision followed inspection of the first run.** It distinguishes a
  supported “no” from a missing observation and requests all parts without
  extra citations. These are 84 calls on 14 reused questions, not 84
  independent examples. The change is exploratory, not proof of generalization.
- Retrieval used one batch of ten passage texts followed by ten questions,
  no truncation, 1024-component vectors, cosine scores rounded to seven
  decimals. Word overlap is Jaccard similarity of lowercase sets of
  ASCII alphanumeric tokens. Rank descending, ties by ascending ID.
  Stored scores support reranking, not independent vector regeneration.

Recheck the tables without a model from the repository root:

```bash
python -B -m pytest -q tests/test_linux_help_replay.py
```

Next, use the [independent help protocol](local-ai-first-value.md#independent-documentation-help-evaluation-proposed-contract-v1)
on new blinded questions with human review of support, clarity and completeness
against written help. Include conflicting editions and absent answers before
considering a combined retrieval and generation trial. This study supplies no
signed qualification, [role approval](local-ai-task-roles.md), background
worker, [runtime binding](qwen-runtime-unbound.md) or release decision.
