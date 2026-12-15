# More local AI: runtimes, models and uses

**Staged plan · PREPARATION_ONLY / UNBOUND / HOLD.** Stages 1 and 2 below are built.
Stages 3 and 4 are proposals and are not implemented. The
[release fence](qwen-runtime-unbound.md) is unchanged: no runtime or model on
this page can give a real answer until a separate, reviewed change says so.

## Where things stand

| Area | Today |
| --- | --- |
| Runtime | Ollama at the literal address `http://127.0.0.1:11434`, or `llama-cpp` / `openai-local` at `http://127.0.0.1:PORT` (stage 1). `megalodon/config.py` refuses anything else. |
| Model families | Setup can save any valid installed model name. The advisory code accepts model IDs of the form `local:qwen-…` or `local:phi-…` (stage 2); the owner binding record still accepts only `local:qwen-…`. |
| Download catalog | Six entries, each pinned by commit, size and SHA-256, from Hugging Face: five Qwen files and Phi-3 Mini (stage 2). |
| Model per role | Setup saves one installed model each for Explain, Long read and Search (stage 2). Nothing uses a role yet. |
| What a model may do | The [fixed READY check](ollama-response-test.md), pressed by the operator. Every other model call returns `OWNER_MODEL_BINDING_NOT_RECORDED`. |
| What is written but held | Fixed questions, finding and address explanations, the anomaly advisory and keep-ready. |
| Proposed, not built | Any use of a role: see [model roles](proactive-assistant.md#model-roles--proposed-not-accepted) and [task roles](local-ai-task-roles.md). |

So there are three separate limits: a closed set of runtimes, a closed
list of model families in the advisory path, and a fence that stops real
answers. This page takes them in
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

## Stage 1: more runtimes, behind the fence (built)

The settings file accepts a closed set of three runtimes. Code never chooses
a runtime from a prompt, a model name or what happens to be listening.

| `provider` | Serves | `endpoint` | Model identity available |
| --- | --- | --- | --- |
| `ollama` (default) | Ollama's own API | `http://127.0.0.1:11434`, fixed | Manifest digest, checked against files by the [artifact verifier](qwen-runtime-unbound.md#verify-an-installed-models-files-before-binding) |
| `llama-cpp` | llama.cpp's `llama-server` | `http://127.0.0.1:PORT` | A fingerprint of what the server reports. No byte identity yet. |
| `openai-local` | Local servers that speak the OpenAI chat API, such as LM Studio, vLLM or MLX-LM | `http://127.0.0.1:PORT` | A fingerprint of what the server reports. No byte identity. |

To use one, set it in the `[ai]` table of the settings file and restart:

```toml
[ai]
provider = "llama-cpp"
endpoint = "http://127.0.0.1:8080"
```

`PORT` is one number from 1024 to 65535, and not 11434, which stays Ollama's.
The address must be exactly `http://127.0.0.1:PORT`: a host name, another
address, `https`, a path or a trailing slash is refused when settings load.

In **Setup → Local AI** the two new runtimes can do what Ollama can do while
the fence holds, and nothing more:

1. **Refresh installed models** sends one bodyless `GET /v1/models`.
2. **Save model** re-reads that list and saves the chosen name with its
   fingerprint. No model is loaded and no prompt is sent.
3. **Test response** runs the [fixed READY check](ollama-response-test.md):
   one `POST /v1/chat/completions` carrying the fixed prompt, with the list
   re-read before and after. It accepts no caller text and sends no telemetry.
   The prompt and the 300-second limit are compiled in. The reply must name
   the selected model in its `model` field, exactly as saved. A server that
   answers under another name, or leaves the field out, fails the test with
   `INVALID_RESPONSE`.

The request code refuses every other path, method or body before a connection
is opened. The listener must be bound to loopback only, as for Ollama. The
same single-request lock, size limits and deadlines apply. Every other model
call still returns `OWNER_MODEL_BINDING_NOT_RECORDED`.

Limits to know about:

- **The fingerprint is not a file digest.** It is a SHA-256 over the runtime
  name, the model name and the size facts the server reports. It lets a saved
  choice notice a swapped model. It cannot show which bytes are loaded, so
  neither new runtime could be bound for real answers under the current rules.
- **The model name must fit the existing model-name grammar.** A
  `llama-server` started without `--alias` reports a file path as its model
  name, and that entry is left out of the list.
- **No API key is sent.** A server that requires one will fail the check.
- **The CPU or automatic compute choice does not apply.** These servers decide
  that when they start.
- **The runtime is chosen in the settings file, not in Setup.** A Setup
  control would need a new saved-profile format and is left for later.
- **Not tested against a real server.** The tests use a stand-in HTTP server
  on a loopback port. The request and reply shapes follow those projects'
  published OpenAI-style API and should be confirmed on a host.

Code: `megalodon/local_runtime_adapter.py` (allowed requests, connection,
fingerprint), `megalodon/ai_provider.py` (one request function for all
runtimes), `megalodon/config.py` (`runtime_port`). Tests:
`tests/test_local_runtime_adapter.py`.

## Stage 2: more models, behind the fence (built)

Nothing in this stage loads a model or sends a prompt. The fence in
`megalodon/local_model_runtime.py` is unchanged.

**More Qwen.** The [download catalog](model-library.md#pinned-catalog) grew
from one entry to six: Qwen2.5 0.5B and 1.5B, Qwen3 0.6B, 1.7B and 4B, and
Phi-3 Mini. Each entry carries a publisher repository, commit, file name,
size, SHA-256 and licence, read from the Hub on 2026-12-14. Which of them to
use is still an owner decision, made from measured results on the target
machine rather than from model names. The
[M4 results](qwen-m4-research.md) are the starting evidence. None of the new
files was downloaded or run for this change.

Not added: a Qwen embedding model. The official
`Qwen/Qwen3-Embedding-0.6B-GGUF` repository has no `LICENSE` file at its
current commit, so the Setup page's licence link would lead nowhere. An
embedding model already installed in the local runtime can be saved for the
Search role below.

**Other families.** `megalodon/model_families.py` holds one closed list,
`qwen` and `phi`. The advisory code and the HUD's receipt check accept
`local:<family>-…` only for a listed family; `local:llama-…` and every other
unlisted family are refused, as before. A family is listed only together
with a pinned catalog entry, and a test fails if either is missing.

Two things the list does not do:

- It does not open the fence. Every model call other than the READY check
  still returns no invocation.
- It does not widen the owner binding record or the generation request,
  which still accept only `local:qwen-…`. Phi has had no evaluation here.
  Accepting it for binding is a Stage 4 decision.

**Per-role choice.** Setup → Local AI → **Advanced: a model for each kind of
help** saves one installed model per role:

| Role | Used for | Fallback when held or missing |
| --- | --- | --- |
| Explain | Short plain-language help on one approved passage | The written glossary entry and its source link |
| Long read | Help across a larger approved document set | Table of contents and scoped excerpts |
| Search | Embeddings for finding approved reference passages | Existing word search |

Example: choose **Explain**, pick `qwen3:4b` from the installed list and
press **Save for this role**. Setup answers "Saved qwen3:4b for Explain. No
model was loaded and no prompt was sent. Roles stay off until local AI is
accepted for this build."

How it works:

- Choices are kept in the owner-private file
  `~/.config/megalodon/model-roles.json` (mode 0600, schema
  `megalodon-model-roles-v1`). Each role stores a model name and the version
  identity the runtime reported when it was saved.
- Saving re-reads the runtime's installed list first. A model that is
  missing, or whose version changed, is not saved.
- Choosing **Off** removes the role's model. A role with no saved model
  stays off.
- The model saved under **Model settings** is separate and unchanged.
- `model_roles.resolve()` is the one place later code asks for a role's
  model. While the fence holds it returns no model and the fence's own
  reason for every role.

Limits of this stage:

- No part of the product uses a role yet. Stage 3 holds those uses.
- Any installed model can be saved for any role. Setup does not check that
  a Search model is an embedding model.
- Roles follow the [task-role proposal](local-ai-task-roles.md); no model
  has passed a product-help evaluation for any role.
- The Setup page change was tested with the scripted page tests, not in a
  real browser session against a running HUD.

Files changed: `megalodon/model_library.py` (catalog),
`megalodon/model_families.py`, `megalodon/model_roles.py`,
`megalodon/dashboard_model_roles.py`, and the Setup actions
`model_role_set` and `model_role_clear`. Four of the six files pinned by
`tools/check_model_library_install.py` changed, so their recorded hashes
were re-recorded in the same change.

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

1. Stage 1 built both `llama-cpp` and `openai-local`. Should a runtime with
   no byte identity stay on offer, given it can never be bound under the
   current rules?
2. How should `llama-cpp` get byte identity: by hashing the file the operator
   names in Setup and comparing it with the [model library](model-library.md)?
3. Stage 2 listed `qwen` and `phi`. Should Phi stay listed before it has
   been measured, and which other families should join, on which machines?
4. Stage 2 built per-role selection. Which roles should a first bound model
   serve?
5. Is stage 4 in scope for this release line, or do stages 1 to 3 ship
   behind the fence first?

## What this page does not claim

No runtime other than Ollama has been run against this software on a real
host. None of the catalog files added in stage 2 was downloaded or run. No
model has passed a product-help evaluation. The role names and binding shape
may change in review. Today's result for every model
call other than the READY check is still no invocation.
