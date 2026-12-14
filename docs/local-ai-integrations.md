# More local AI: runtimes, models and uses

**Proposal for owner review · PREPARATION_ONLY / UNBOUND / HOLD.** Nothing on
this page is implemented. It adds no provider call, setting, route or model. It
describes how wider local AI support could be built and in what order, so the
owner can decide what to change. The [release fence](qwen-runtime-unbound.md)
stays as it is until a separate, reviewed change says otherwise.

## Where things stand

| Area | Today |
| --- | --- |
| Runtime | Ollama only, at the literal address `http://127.0.0.1:11434`. `megalodon/config.py` refuses any other provider or endpoint. |
| Model families | Setup can save any valid installed Ollama model name. The advisory code accepts only model IDs of the form `local:qwen-…`. |
| Download catalog | One entry: Qwen2.5-0.5B-Instruct Q4_K_M, pinned by SHA-256, from Hugging Face. |
| What a model may do | The [fixed READY check](ollama-response-test.md), pressed by the operator. Every other model call returns `OWNER_MODEL_BINDING_NOT_RECORDED`. |
| What is written but held | Fixed questions, finding and address explanations, the anomaly advisory and keep-ready. |
| Proposed, not built | [Model roles](proactive-assistant.md#model-roles--proposed-not-accepted) and [task roles](local-ai-task-roles.md). |

So there are three separate limits: one runtime, one model family in the
advisory path, and a fence that stops real answers. This page takes them in
that order, because the first two can be widened without touching the third.

## What this proposal keeps

These rules come from the existing design and do not change at any stage:

- Model text never becomes authority. A model cannot run a tool, change a
  setting, approve evidence, rank or hide a finding, or block an address.
- Local only. Literal loopback addresses, no cloud inference, no proxy, no
  redirect, no name lookup.
- The model receives approved, bounded material: a fixed question plus a
  reviewed passage or aggregate counts. It never receives raw logs, paths,
  credentials or private host data.
- No silent substitution. If the chosen model or runtime is missing, busy or
  changed, the operator sees the written, rules-based answer. Nothing retries
  on a bigger model or another runtime.
- One generation at a time, with the existing size limits and deadlines.

## Stage 1: more runtimes, behind the fence

Add a closed set of runtime adapters. The operator picks one in Setup. Code
never chooses a runtime from a prompt, a model name or what happens to be
listening.

| Adapter | Serves | Proposed address | Model identity available |
| --- | --- | --- | --- |
| `ollama` (exists) | Ollama's own API | `127.0.0.1:11434` | Manifest digest, checked against files by the [artifact verifier](qwen-runtime-unbound.md#verify-an-installed-models-files-before-binding) |
| `llama-cpp` | llama.cpp's `llama-server` | One literal loopback port, set in Setup | SHA-256 of the GGUF file it was started with, compared with the [model library](model-library.md) |
| `openai-local` | Local servers that speak the OpenAI chat API, such as LM Studio, vLLM or MLX-LM | One literal loopback port, set in Setup | Only the model name the server reports. No byte identity. |

Port numbers are left to Setup because each project's default can change and
two of them collide. The port is a number from a fixed range, never a URL.

What each adapter may do at this stage is exactly what Ollama may do today:

1. **List models** on explicit operator request: one bounded, bodyless GET.
2. **Run the fixed READY check** on explicit operator request: the same
   fixed prompt, no caller text, no telemetry, and no effect on the binding.

Everything else keeps returning the fixed binding failure. The identity
column matters later: an adapter with no byte identity can pass the READY
check but could never be bound for real answers under the current rules.
That limit should be shown in Setup in plain words.

Changes this stage needs:

- `megalodon/config.py`: accept `provider` from the closed set and a
  loopback port in place of the single fixed endpoint.
- `megalodon/ai_provider.py`: split the Ollama-specific requests behind a
  small adapter interface; add the two new adapters with the same bounds.
- `megalodon/provider_containment.py`: check the listener on the chosen port.
- Setup → Local AI: a runtime choice, and a note on what identity each offers.
- Tests: each adapter refuses non-loopback, redirects, oversized replies and
  slow replies; the runtime-gate and zero-effect suites pass unchanged.

## Stage 2: more models, behind the fence

**More Qwen.** Add catalog entries for larger Qwen chat models and one Qwen
embedding model. Each entry carries a file SHA-256, size, licence and source
URL, as the single existing entry does. Which exact files to add is an owner
decision, made from measured results on the target machine rather than from
model names. The [M4 results](qwen-m4-research.md) are the starting evidence.

**Other families.** Replace the `local:qwen-…` pattern in
`megalodon/advisory.py` with `local:<family>-…`, where `<family>` comes from a
short closed list in code. Candidates to consider are Llama, Gemma, Mistral,
Phi and DeepSeek. A family joins the list only together with a pinned catalog
entry and its own evaluation. An unknown family is refused, as today.

**Per-role choice.** Let Setup save one model per role in place of the single
saved model:

| Role | Used for | Fallback when held or missing |
| --- | --- | --- |
| Explain | Short plain-language help on one approved passage | The written glossary entry and its source link |
| Long read | Help across a larger approved document set | Table of contents and scoped excerpts |
| Search | Embeddings for finding approved reference passages | Existing word search |

Roles follow the [task-role proposal](local-ai-task-roles.md). Application
code maps a help request to a role. A role with no saved model stays off.

Changes this stage needs: catalog entries in `megalodon/model_library.py`,
the family list, a per-role selection file, and Setup controls. Up to four of
the six files pinned by `tools/check_model_library_install.py` change here,
so their recorded hashes are re-recorded in the same change.

## Stage 3: more uses, written but held

Each use is built so that it works with no model, and a model can only add a
labelled explanation beside facts that code produced.

| Use | What the model would receive | What it adds |
| --- | --- | --- |
| Explain a finding's ATT&CK technique | The technique's entry from the [offline reference](security-knowledge.md) and a fixed question | Two or three plain sentences under the rule's own summary |
| Explain a setting or status label | One approved manual passage | A plain-language reading, with the passage linked |
| Find the right manual page | The query and a pre-built index of approved pages | Up to three suggested passages above the normal search results |
| Summarise a report section | Aggregate counts already shown on the page | A short paragraph, marked as generated |

Each use needs its own offline evaluation against a written answer key
before it can be proposed for binding, as the
[first-value pilot](local-ai-first-value.md) does for product help.

## Stage 4: the fence

Stages 1 to 3 leave `megalodon/local_model_runtime.py` untouched. Real
answers need the fence replaced, and the existing documents already say what
that takes: provenance for the model bytes, loaded-byte verification, the
signed seven-category adversarial corpus, independent review and owner
acceptance.

If the owner decides to go ahead, this is the shape proposed:

- **A binding per role, not one global switch.** A binding names one role,
  one adapter, one artifact digest, one prompt and schema version, and the
  evidence records it was accepted on.
- **Recorded by the owner, in the repository.** A binding is a reviewed file
  under `config/model-bindings/`, with its digest pinned in code as the
  unbound record is today. Setup, environment variables and local edits
  cannot create one.
- **Checked on every call.** The adapter, the reported model and the artifact
  digest must match the binding, or the call is refused with a fixed reason.
- **Narrow first.** The first binding should be one role (Explain), one
  adapter with byte identity (`ollama` or `llama-cpp`) and one model.

This stage rewrites a hash-pinned module and the documented rule that there
is "deliberately no BOUND path". It should be its own reviewed change, with
its own security review, and is not part of stages 1 to 3.

## Decisions for the owner

1. Which runtimes are wanted first: `llama-cpp`, `openai-local`, or both?
2. Should adapters with no byte identity be offered at all, given they can
   never be bound under the current rules?
3. Which model families join the closed list, and on which machines will
   they be measured?
4. Is per-role selection wanted now, or after a first model is bound?
5. Is stage 4 in scope for this release line, or do stages 1 to 3 ship
   behind the fence first?

## What this page does not claim

No runtime other than Ollama has been tested with this software. No model has
passed a product-help evaluation. The adapter names, role names and binding
shape are proposals and may change in review. Today's result for every model
call other than the READY check is still no invocation.
