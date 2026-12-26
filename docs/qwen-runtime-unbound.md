# Qwen runtime UNBOUND fence — issue #446

**December 16 role check** · [Validate the three role records](current-state.md#where-the-answer-came-from). A valid file can describe three unbound roles. Inspect `statuses` and `grants_authority` alongside the validation result.

At [`main@e2bafb3`](https://github.com/bartytime4life/MEGALODON/commit/e2bafb3f52d5d7f827557d83b43c81017f645a4b), the canonical record is still
`UNBOUND` and the owner decision is `NOT_RECORDED`.
[Issue #446](https://github.com/bartytime4life/MEGALODON/issues/446) was closed on November 2, 2026 Central time.
The [November 26 acceptance map](current-state.md#november-26-source-and-acceptance-map)
links the scoped zero-effect and parity results and records the outstanding
model acceptance evidence. The record is unchanged at
[`main@3c218ec1`](https://github.com/bartytime4life/MEGALODON/commit/3c218ec1d2f9f33e4a47a5d6d5a130f0efc73368), December 2; see the
[December 2 status](current-state.md#december-2-status-and-evidence).

This release has no accepted owner model binding. `megalodon/local_model_runtime.py`
therefore returns `OWNER_MODEL_BINDING_NOT_RECORDED` without reading files,
consulting a provider, acquiring a process lock or starting a worker. The release
fence is tied by a regression test to the canonical sorted compact JSON digest
of `config/model-bindings/qwen.unbound.json`. It is **not** a dynamic binding
loader, authentication mechanism or evidence that a model is accepted.

There is deliberately no BOUND path, environment override or operator toggle.
`enabled = true`, another model/tag/digest, a caller-supplied pinned registry,
or editing a binding JSON file cannot lift this release's hold. Future runtime
admission requires a reviewed implementation and the outstanding acceptance
evidence. The setting alone must not resume model operation after an upgrade.

The [guardian interface](guardian.md) accepts requests from an outside
assistant. It calls no model, starts none and does not change this fence.

The [offline acceptance workbench](local-model-acceptance-workbench.md) prepares
the next evidence review from explicitly supplied files. Its plan stays
`PREPARATION_ONLY / UNBOUND / HOLD`; a validated observation or a hypothetical
BOUND candidate cannot change the active release fence. It adds no provider
request, model diagnostic, runtime admission path or activation switch.

## Entry points

| Entry | Behavior while UNBOUND |
| --- | --- |
| AI provider admission, generation and preparation | Raise the fixed binding failure before posture, queue ownership, cancellation, observations or I/O. Exact disabled settings retain `DISABLED` precedence. |
| Provider inventory and status | Return binding failure; status is `unbound`, inference false and provider/listener availability unknown. False inventory presence/digest fields with an error do not establish absence. |
| Runtime catalog, loaded allocation and internal fixed HTTP request | Refuse before provider access. |
| Explicit Setup model refresh and selection | One bounded `GET /api/tags` to an admitted literal-loopback listener; save a freshly matched tag/digest and compute preferences. No `/api/show`, `/api/ps`, generation, model load or binding change. Passive snapshots never initiate this read. |
| Explicit Setup response test | The separate [fixed READY diagnostic](ollama-response-test.md) can load/test the saved local model by deliberate operator action. It accepts no caller prompt, sends no telemetry, and cannot change the binding or operational readiness cache. |
| Explicit Setup list and response test on a `llama-cpp` or `openai-local` runtime | The same two exceptions, on that runtime's own literal loopback port: one bodyless `GET /v1/models`, and the fixed READY prompt as one `POST /v1/chat/completions`. Any other path, method or body refuses before a connection. See [more runtimes](local-ai-integrations.md#stage-1-more-runtimes-behind-the-fence-built). |
| [Guardian advice](guardian-advice.md) with a model the owner chose | A separate, owner-enabled exception outside this provider. One `GET /api/tags` and one `POST /api/chat` to `127.0.0.1:11434` with rule names, severities, counts and ages, and fixed analyst lessons from `megalodon/analyst.py`. The answer is held to listed steps and traps, may raise the fixed rules' urgency by one level, and reaches no action, evidence or binding. Without a chosen model nothing is called. |
| Original and anomaly Airlock invocation | Pure preflight denials retain precedence; admitted and explicitly enabled calls return `DENY / POLICY_DENIED` with the fixed binding failure before locks or transport. The supplied model identity is unaccepted preflight data. |
| AI fixed questions | Refuse before broker dispatch or receipts. CLI does so after config loading but before receipt-store/reader construction. Authorized HUD requests return 503 before body reads or audit-store creation. Existing HTTP authentication still precedes the binding denial. |
| Model telemetry | Return `needs_setup / unbound` without a refresh thread. Explicitly refreshed choices are cached separately and cannot imply runtime readiness. Queued runtime refresh also rechecks the hold. |
| Role uses, role bindings and the role call | `megalodon ai use` and `megalodon/role_uses.py` return the written answer and the binding failure before a role is resolved. `megalodon/model_bindings.py` returns it before reading its (empty) list of bound roles. `megalodon/role_runtime.py` has no caller. See [stage 3](local-ai-integrations.md#stage-3-more-uses-written-but-held) and [stage 4](local-ai-integrations.md#stage-4-the-fence). |
| Keep-ready lifecycle | No worker start, provider inspection, retry, cancellation or change callback. Snapshot reports the hold, with no retry countdown. |

What an operator sees: while the hold stands, the HUD's "Ask local AI about this IP" status line,
`megalodon ai ask`/`tool` errors and the `megalodon ai doctor` report (`release_hold` and
`operator_action`) say in words that local AI is off in this release, name
`OWNER_MODEL_BINDING_NOT_RECORDED`, and point here. They do not send the operator to Setup, which cannot lift
the hold. The wording lives in `megalodon/ai_provider.py` (`RELEASE_HOLD_MESSAGE`); the fence module itself is
unchanged and stays hash-pinned.

These are model-entry boundaries, not a universal application no-effect claim.
Imports and input/config preparation are outside the guarded invocation. CLI
`ai doctor` still intentionally reads host diagnostics, runs its two fixed
read-only commands and writes its audit receipt. Explicit broker tools still
retain their own authority and audit contracts. Other defensive collection or
analysis workers are not stopped by this change; their model calls are refused.
Model-choice and readiness preferences are explicit private application writes.
No firewall, service or existing external model process is changed.

## What the HUD shows while UNBOUND

Since [#1017](https://github.com/bartytime4life/MEGALODON/pull/1017), merged December 2, the HUD says so in place. The
**Local AI control** panel in **Investigate** opens with the badge **Analysis
paused**, and the **Local AI** card on **Defense overview** reads **General
analysis paused**. The panel shows
**General AI analysis is paused**, names the release hold, and distinguishes
the fixed READY diagnostic from model acceptance. It links to model Setup,
the [acceptance workbench](local-model-acceptance-workbench.md) and the
[proposed first useful assignment](local-ai-first-value.md). Its check and
question steps are hidden, and the panel does not fetch the operator token.
The pilot's offline scorer evaluates supplied synthetic help answers only;
it cannot invoke a model or change the binding.

Where the steps are shown, **Ask** needs a model check whose status reports a
ready model with inference verified and no error. Editing the operator token,
an authorization refusal, or a binding failure clears that check, and the model
must be verified again. A finished request moves focus to **Ask** only while
the panel is open and in the workspace in use.

This changes what the page shows and when its controls are enabled. The fence
above, and the server's authorization checks, decide every request as before.

## Choose other installed Ollama models

In **Setup → Local AI**, press **Refresh installed models**, choose an installed
local artifact, select CPU or Ollama automatic compute, and press **Save model**.
This works for other valid local model names as well as Qwen. No model is pulled,
loaded or given a prompt. The list is a metadata observation, not publisher or
completion-capability verification. Changing models cannot lift UNBOUND.

The discovery exception accepts only the exact bodyless tag-list GET, with a
three-second deadline and the existing bounded response, concurrency and literal
loopback transport. Unknown/wildcard listener posture refuses before the request.
Cloud-backed and non-GGUF catalog entries are omitted. Selection re-reads the
list and rejects missing/changed tags before persistence. A failed refresh clears
the old choices. Passive status reads neither contact Ollama nor start a worker.
The protected support route retains its session, origin, host, token and closed
action/body checks. Runtime catalogs, preparation, generation and AI questions
continue to refuse. This exception revises explicit discovery only; historical
#704 zero-effect evidence retains its original source and scope.

## Verify an installed model's files before binding

`tools/local_model_artifact.py` is an explicit offline evidence collector. It
advances the acceptance work historically tracked in #446 by measuring a local model's manifest,
referenced components and provider executable. Run it from the reviewed
checkout, using the actual model store configured for Ollama:

```bash
python3 -B tools/local_model_artifact.py \
  --store /var/snap/ollama/common/models \
  --model qwen2.5:7b-instruct-fp16
```

Qwen is not required. The verifier accepts the same bounded local model-name
grammar as Setup, with an explicit tag, up to three name segments and no
`:latest` (including case variants). It maps names to these local manifest
locations; a registry name is a directory component, never a URL to contact:

| Requested name | Path relative to the supplied model store |
| --- | --- |
| `llama3.2:3b` | `manifests/registry.ollama.ai/library/llama3.2/3b` |
| `acme/model:Q4_K_M` | `manifests/registry.ollama.ai/acme/model/Q4_K_M` |
| `hf.co/acme/model:Q4_K_M` | `manifests/hf.co/acme/model/Q4_K_M` |

Missing namespaces never fall back to `library` or another registry. URLs,
registry ports, traversal, links and additional path segments are refused.
The original `tools/qwen_local_artifact.py` command remains a compatibility
entry point to the same implementation. Existing Qwen observations retain
their historical scope; generic file verification does not accept other models
for execution. Unsupported component closures still refuse.

The directory above is an example of a configured store, not a fallback or a
discovered installation. Supply your actual absolute `OLLAMA_MODELS` path.
The provider defaults to `/usr/local/bin/ollama`; `--provider` selects the
executable file to hash, never execute. Python 3.11 or newer is required.

To verify the exact model already selected in Setup without retyping the tag
or digest, supply the saved profile explicitly instead of `--model`:

```bash
python3 -B tools/local_model_artifact.py \
  --store /var/snap/ollama/common/models \
  --selection-file "$HOME/.config/megalodon/qwen-profile.json"
```

Replace the example store with your actual configured directory. The verifier
reads only the named, bounded regular profile file (modern v1/v2 format,
at most 1 KiB, no links), then uses its model tag and saved digest as the
manifest comparison pin. A missing, invalid, linked or legacy profile refuses
as `SELECTION_FILE_INVALID`; a changed manifest refuses as
`MANIFEST_PIN_MISMATCH` before any component reads. Do not combine
`--selection-file` with `--model` or override its pin using
`--manifest-sha256`. This is a comparison with a saved preference, not an
independently authenticated publisher pin, a fresh Ollama catalog read, or
proof that the profile remains selected after the observation. It neither
changes the profile nor accepts or loads the model.

The command reads files and prints a bounded JSON observation. It does not
contact Ollama, load a model, update signatures, modify the selected model or
enable Local AI. It refuses `:latest`, links, pipes, unsupported components,
missing files, inconsistent sizes, digest mismatches and observed replacement.
Both profiles read at most 32 components in 1-MiB chunks. The default
`--verification-profile standard` limits total reads to 32 GiB and uses a
cooperative 120-second deadline. An explicit `--verification-profile large-local`
allows at most 96 GiB and 300 seconds for larger installed artifacts. Arbitrary
budgets and profiles are refused; selecting a model in Setup never changes these
limits. The observation records the profile and its exact limits. Over-budget
closures refuse with `TOTAL_BYTES_LIMIT` before any blob reads. Neither deadline
can interrupt an individual kernel-blocked filesystem operation.

For an already-local large model, from the reviewed checkout:

```bash
python3 -B tools/local_model_artifact.py \
  --store /var/snap/ollama/common/models \
  --model nemotron-3-super:120b-a12b-q4_K_M \
  --verification-profile large-local
```

Supply the actual store/tag for this computer. This is a potentially substantial
disk read, not model loading, runtime acceptance or a hardware recommendation.

`ARTIFACT_BYTES_VERIFIED` means the file bytes matched their local manifest.
It does not mean Qwen is running, accepted or safe. The output keeps
`binding_status: UNBOUND`, reports all runtime authority as false, omits
paths and file contents, and names the remaining gates. Optional
`--manifest-sha256` and `--provider-sha256` compare independently retained
pins. A stale pin produces `MANIFEST_PIN_MISMATCH` or `PROVIDER_PIN_MISMATCH`
before weight reads; it is never replaced with the newly observed value.
Ollama layer `from` labels are bounded input metadata, never a URL to fetch,
a path to open, or publisher authentication.

Retain actual observations privately. Before binding, independently review
the selected tag, measured bytes and source/license evidence. Signing and
executing the adversarial corpus, native containment, loaded-byte attestation,
exact-head independent security review and separate owner acceptance remain
required. A reviewed runtime admission implementation is also still needed;
this collector deliberately does not modify the release fence.

## Evidence and remaining gates

`tests/test_qwen_runtime_gate.py` uses prepared fixtures and forbids file opens,
sockets/DNS, subprocesses, database access, provider transport, process locks,
thread starts and firewall actions during the scoped calls. It also checks
queue/cancellation/observation preservation, fixed-question refusal, stale
telemetry and keep-ready behavior. `tests/test_qwen_zero_effect.py` retains the
separate disabled/preflight evidence. Both run in the exact-head Qwen workflow.
`tests/test_model_choices.py` separately exercises the explicit discovery
exception, changed/missing choices, private preference persistence and restart,
without a synthetic runtime binding or model execution. The browser regression
clicks refresh, chooses another family, saves compute preferences, and confirms
that all execution buttons remain held.

Existing synthetic provider suites explicitly opt into the test-only
`synthetic_runtime_binding` fixture to exercise dormant lower layers. That
monkeypatch is not a production activation interface or acceptance evidence.
The runtime gate suite never requests it. This preserves transport, deadline,
framing and policy regression coverage without pretending a binding exists.

Runtime acceptance remains **HOLD**. Historical issue #446 is closed, while the
canonical binding and release fence remain UNBOUND. Closing the issue does not
record model acceptance or add an activation path. Outstanding evidence includes
model provenance/authentication, actual loaded-byte verification, the signed
seven-category adversarial corpus, independent review and owner acceptance
as separate gates. Model choice does not satisfy any of them.
