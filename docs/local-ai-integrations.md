# More local AI: runtimes, models and uses

## Test an answer on paper first

Use the fictional note “17 alerts, authentication records unavailable.” Ask two questions. The total is **17**. The number of successful logins is **unknown**. Zero would be an invented observation. Check both answers against the note even if the output is valid JSON.

For a proposed analyst, score a supported answer, justified abstention, denied unauthorized operation and technical error separately. Preserve failed evaluations and source references. A successful [runtime check](local-model-selection.md) leaves general analysis UNBOUND. Do not send workstation evidence to a model for this exercise. [Practice with an alert window](wiki/field-exercises.md).

[Try a manual search](current-state.md#where-the-answer-came-from) before troubleshooting a runtime. The built-in index can return guide pages while the model is held.

![A local guide query returned two pages without a provider request.](../assets/docs/2026-12-16/manual.svg)

**Staged plan · PREPARATION_ONLY / UNBOUND / HOLD.** Stages 1 to 3 below are built.
Stage 4's binding checks are built, with no binding recorded and the fence
left in place. The
[release fence](qwen-runtime-unbound.md) is unchanged: no runtime or model on
this page can give a real answer until a separate, reviewed change says so.

## Where things stand

| Area | Today |
| --- | --- |
| Runtime | Ollama at the literal address `http://127.0.0.1:11434`, or `llama-cpp` / `openai-local` at `http://127.0.0.1:PORT` (stage 1). `megalodon/config.py` refuses anything else. |
| Model families | Setup can save any valid installed model name. The advisory code accepts model IDs of the form `local:qwen-…` or `local:phi-…` (stage 2); the owner binding record still accepts only `local:qwen-…`. |
| Download catalog | Six entries, each pinned by commit, size and SHA-256, from Hugging Face: five Qwen files and Phi-3 Mini (stage 2). |
| Model per role | Setup saves one installed model each for Explain, Long read and Search (stage 2). Four uses name a role and answer from code alone (stage 3). The HUD can inspect their activity receipts. |
| What a model may do | The [fixed READY check](ollama-response-test.md), pressed by the operator. Every other model call returns `OWNER_MODEL_BINDING_NOT_RECORDED`. |
| What is written but held | Fixed questions, finding and address explanations, the anomaly advisory, keep-ready, and the model's note in the four stage 3 uses. |
| Built for stage 4, unused | A [binding record per role](#stage-4-the-fence), the check made on every call, and the role call on Ollama. No binding is recorded, so each refuses. |
| Proposed, not built | Replacing the fence, recording a binding, connecting a role to a runtime call, and interactive role queries in the HUD. See [model roles](proactive-assistant.md#model-roles--proposed-not-accepted) and [task roles](local-ai-task-roles.md). |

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
3. **Test selected model** runs the [fixed READY check](ollama-response-test.md):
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

- Stage 2 itself uses no role. Stage 3 holds the uses.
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

**Built, behind the fence.** Each use works with no model, and a model can
only add a labelled note beside facts that code produced.

| Use | Role | What the model would receive | What it adds |
| --- | --- | --- | --- |
| Explain a finding's ATT&CK technique | Explain | The technique's entry from the [offline reference](security-knowledge.md) and a fixed question | Two or three plain sentences under the rule's own summary |
| Explain a setting or status label | Explain | One passage from the status glossary | A plain-language reading, with the passage linked |
| Find the right manual page | Search | The query and a fixed index of 14 approved pages | Up to three suggested pages above the word-overlap results |
| Summarise a report section | Long read | Aggregate counts already shown on the page | A short paragraph, marked as generated |

What each use answers with no model:

- **Technique.** The rule's own summary, then each technique's ID, title and
  the first two sentences of its entry. The entry comes from the packaged
  reference, which is used only if it matches its recorded SHA-256. A
  technique that is not in the reference gets "not in the offline
  reference", and no packet is built.
- **Label.** The glossary's own meaning for that label. A label that several
  groups share, such as "Not checked", needs its group named:
  `Executable presence/Not checked`.
- **Manual page.** Up to five pages ranked by word overlap with the page's
  title and one-line description. No match gets "No approved manual page
  matches these words."
- **Report section.** One sentence built from the counts. `traffic` takes the
  six totals of a visual report; `findings` takes the five severity counts
  of the [host security report](security-report.md).

Try one from a terminal. It reads no settings and asks no model:

```bash
megalodon ai use --use technique --subject PORT_SCAN
```

```bash
megalodon ai use --use manual --subject "where are model files staged"
```

The result keeps `written` (from code) separate from `generated` (always
`null` in this release). For a matching manual page, expect a written answer
and a model decision of `DENY` with reason `OWNER_MODEL_BINDING_NOT_RECORDED`.
A search with no approved match returns `ABSTAIN` and `NO_APPROVED_MATERIAL`
before the model checks.

#### Reading an AI activity receipt

Each of the four uses returns `activity_receipt` (`megalodon-role-activity-v1`)
inside `megalodon-role-use-v2`. The decision covers the optional model
contribution. `ANSWER` means a note or approved suggestions passed the role
checks. `ABSTAIN` means no material or an explicit abstention. `DENY` covers
invalid input, refusal or rejected output. `ERROR` means a required step
failed. Input errors handled by the use command still exit with code 2.

| Field | What it establishes |
| --- | --- |
| `role_authorized` | The role check passed, refused, or has no recorded verdict. Provider checks are separate. |
| `generation_attempted` | The generation callback was invoked. A fixture can reach this step entirely offline. |
| `request_sent` | The local generation request write returned successfully. Delivery remains unconfirmed at this step. |
| `communication_confirmed` | Response headers arrived, including an error status. |
| `response_received` | The bounded response body was read completely. It may still fail parsing. |
| `reply_validation` | The role check returned `accepted`, `rejected`, `abstained` or `not_run`. It cannot establish factual accuracy. |
| `action_state`, `action_verified`, `grants_authority` | Always `not_attempted`, `false`, `false`. These uses cannot perform or verify a host action. |

For transport fields, `false` means the step was not reached or completed,
`true` means it was observed, and `null` means unknown. An interrupted write
leaves the send unknown. A timeout waiting for headers after a completed
write leaves the send true and contact unknown. Only the generation POST
counts here. Catalog reads, metadata checks, Setup diagnostics and the
separate advisory ledger are outside this receipt.

**Migration from v1.** The outer `provider_request_performed` now mirrors
`request_sent`. Preserve `null` instead of coercing it to false. Historical
v1 values reflected callback entry and cannot establish a send. The prompt
version is unchanged. A binding naming the old answer schema cannot authorize
v2. No binding has been added.

The nested receipt excludes subject text, prompts, replies, model names,
digests and exception details. It is returned in memory or printed with
the CLI result. There is no new archive or background collector. The full
answer can include source material, so use only the nested receipt when
reviewing activity metadata.

##### Inspect a receipt in the HUD

Open **Investigate → AI Command Center → AI security**. **Release check**
shows the receipt from a fixed manual search for `model files` when the HUD
assets were built. It uses no saved settings or model. Selecting it again
restores that snapshot. The timeout and rejected reply examples are simulated.

To save just the receipt from a reviewed checkout, run the following from
the repository root. This command refuses to overwrite an existing file.

```bash
python3 -m megalodon ai use --use manual --subject "model files" |
  python3 -c 'import json, sys
receipt = json.load(sys.stdin)["activity_receipt"]
with open("ai-receipt.json", "x", encoding="utf-8") as output:
    json.dump(receipt, output)'
```

Choose **Open receipt** and select `ai-receipt.json`. The viewer accepts one
UTF-8 receipt up to 2 KiB. It rejects full answers, extra or duplicate fields
and inconsistent decisions. Select a step for its meaning. **Unknown** means
the observation is missing. Imported records have unverified origin, even
when the receipt says `ANSWER`. The viewer never uploads or saves the file,
runs a model or changes the host. **Clear** removes the displayed record and
discards pending reads. The original file stays on disk.

#### How the model's part is held and bounded

- Each use asks `model_roles.resolve()` for its role. While the fence holds,
  that returns the fence's reason and nothing further happens.
- `megalodon/role_uses.py` cannot reach a runtime. A caller must pass the
  function that would. Only `megalodon/role_runtime.py` (stage 4) passes
  one, and nothing calls that module. With the fence patched out in a test
  and no such function, the result is `ROLE_RUNTIME_NOT_CONNECTED`.
- A packet is at most 4,096 bytes: a fixed preamble, a fixed question and the
  material as one line of JSON, so words in the material cannot start a new
  line of the prompt.
- A reply would be kept apart from the written answer, limited to 600
  characters in one paragraph, and labelled "Generated by a local model. It
  is not evidence and not an instruction." A report reply that states a
  number not in the counts is dropped. Any reply that names an ATT&CK
  technique or mitigation, a CVE or a rule identifier its packet did not
  give is dropped, and so is one that speaks in MEGALODON's own voice: the
  product's name, the label above, or the packet's own frame (`USE=`,
  `QUESTION=`, `MATERIAL=`, `ABSTAIN`) unless its material holds those words.
  ARTEX found that text imitating the platform's voice was taken as the
  platform's own words (BaaRai/ARTEX #1612, 2026-12-16). A reply that claims
  an absence of harm is dropped too: "no malware", "no sign of compromise",
  "the host is safe", "nothing to worry about", "ruled out", "definitely a
  false positive". A packet is one narrow look, and nothing in it can show a
  whole machine is clean. ARTEX audits the same kind of universal negation
  before its agent stores a fact (BaaRai/ARTEX #1728, 2026-12-20). A phrase
  the material itself holds may be repeated. The same check refuses a Qwen
  advisory summary, or an anomaly advisory summary or benign alternative,
  with `PROVIDER_RESPONSE_INVALID`; an anomaly's missing-evidence list may
  still say "no evidence of X was supplied". The patterns are in
  `megalodon/negation_claims.py`. They judge wording only, never whether a
  claim is true. A search reply is
  reduced to page
  names from the index; anything else is dropped. These paths are tested
  with a stand-in function only.

The offline evaluation is `tools/role_use_evaluation.py`. Its written answer
key has 20 cases: 15 to answer and 5 where the right result is to abstain.

```bash
python3 tools/role_use_evaluation.py questions
```

```bash
python3 tools/role_use_evaluation.py baseline
```

```bash
python3 tools/role_use_evaluation.py score answers.json
```

`questions` prints each case's prompt without the key. `baseline` prints the
answers the code gives with no model; they meet the key for all four uses,
and a test keeps that true. `score` checks answers supplied from outside. The
tool runs no model, cannot tell where answers came from, and reports
`model_acceptance` and `operational_ai_authorized` as false.

Limits of this stage:

- Use `megalodon ai use` for your own queries. The HUD shows the fixed check,
  examples and locally opened receipts. It does not collect activity history.
- No model has answered any case. The reply checks have run only against a
  stand-in function in tests.
- The same author wrote the answer key, the page index and its one-line
  descriptions. The key checks that required facts are stated; it does not
  judge wording, and passing it is not acceptance.
- The reference covers the techniques that packet rules cite. Several
  host-check techniques, such as T1200, are not in it and get the abstain
  answer.
- Word overlap is a weak search. A query that shares no word with a page's
  title or description finds nothing.
- The manual pages are named, not opened: the documentation is not part of
  the installed package.

Code: `megalodon/role_uses.py`, the `use` operation of `megalodon ai` in
`megalodon/cli.py`, and `tools/role_use_evaluation.py`. No file pinned by
`tools/check_model_library_install.py` changed.

## Stage 4: the fence

**Binding checks built. Fence not replaced. No binding recorded.**
`megalodon/local_model_runtime.py` is unchanged and still returns
`OWNER_MODEL_BINDING_NOT_RECORDED` for every call. Real answers still need
what the existing documents say: provenance for the model bytes, loaded-byte
verification, the signed seven-category adversarial corpus, independent
review and owner acceptance.

What this stage built, so that a later change has only the decision left:

- **A binding per role, not one global switch.**
  `megalodon/model_bindings.py` defines the record: one role, one adapter,
  the model name and its digest, the prompt version, the answer schema, and
  the SHA-256 of five evidence records in a fixed order (provenance, loaded
  bytes, adversarial corpus, independent review, owner acceptance).
- **Recorded by the owner, in the repository.** The recorded state is
  `config/model-bindings/roles.unbound.json`: all three roles `UNBOUND`. Its
  digest is pinned in code. A bound role would be a reviewed file
  `config/model-bindings/<role>.bound.json` and the same record in the
  `BOUND` tuple in code; a test requires the two to match. `BOUND` is empty.
  The module reads no file at run time, so Setup, environment variables and
  local edits cannot create a binding.
- **Checked on every call.** `model_bindings.admit()` first asks the fence.
  With the fence patched out in a test, it then requires the adapter, the
  model name, the digest, the prompt version and the answer schema of this
  call to equal the role's record, and returns a fixed reason otherwise:
  `ROLE_BINDING_NOT_RECORDED`, `ROLE_BINDING_INVALID`,
  `BINDING_ADAPTER_MISMATCH`, `BINDING_MODEL_MISMATCH`,
  `BINDING_DIGEST_MISMATCH` or `BINDING_VERSION_MISMATCH`.
- **Narrow first.** Only `ollama` can be named in a record, because only its
  saved digest identifies the model's bytes. A record that names `llama-cpp`
  or `openai-local` is refused as invalid.
- **The role call.** `megalodon/role_runtime.py` joins a stage 3 use to the
  existing Ollama path, with the role's saved model in place of the single
  saved model. That path rechecks the fence, the listener and the model's
  digest, and allows one generation at a time. Nothing in the product calls
  `role_runtime` yet; a test keeps that true.

Check a candidate record offline. This reads one file and grants nothing:

```bash
python3 tools/role_binding.py validate config/model-bindings/roles.unbound.json
```

What is still held, in order:

1. `megalodon/role_uses.py` asks the fence and stops.
2. `megalodon/model_bindings.py` asks the fence again, then finds no record.
3. `megalodon/ai_provider.py` asks the fence a third time before any request.

Limits of this stage:

- Nothing here has run against a model. The role call has been tested only
  with the provider function replaced by a stand-in.
- The record's evidence entries are digests only. Nothing checks that a
  digest belongs to a real evidence file, or that the evidence is good.
  That judgement is the owner's.
- `llama-cpp` has no byte identity yet, so it cannot be bound (decision 2
  below).
- `megalodon ai use` still reads no settings and makes no role call.

What remains for a later, separately reviewed change: replace the fence in
the hash-pinned module, record the first binding in both places, call
`role_runtime.ask` from one entry point, and run the bound model on the
stage 3 answer key. That change rewrites the documented rule that there is
"deliberately no BOUND path" and needs its own security review.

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
5. Stage 4's checks are built behind the fence. Is replacing the fence in
   scope for this release line?

## What this page does not claim

No runtime other than Ollama has been run against this software on a real
host. None of the catalog files added in stage 2 was downloaded or run. No
model has passed a product-help evaluation, and none has been given a stage 3
case. The role names and binding shape
may change in review. Today's result for every model
call other than the READY check is still no invocation.
