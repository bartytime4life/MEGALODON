# Choose a local AI model

> **Operational AI is UNBOUND / HOLD.** Setup can list installed models,
> save choices and run the operator-requested [fixed READY test](ollama-response-test.md).
> That test may load a model. General questions and automatic generation remain held.
> See [runtime restrictions](qwen-runtime-unbound.md).

[Runtime choices](local-ai-integrations.md) include Ollama, `llama-cpp` and
`openai-local` on literal loopback. Setup stores separate choices for Explain,
Long read and Search. No task uses those roles yet.

## Keep names off a shared screen

**Setup → Local AI** starts with numbered choices. The numbers refer to
positions in the current list and may change after a refresh. Select **Show
model names** to check the exact model before saving. Use **Hide model names**
before sharing your screen. Leaving Local AI, hiding the browser tab, reloading
the page or losing the settings connection hides the labels again.

The button changes the displayed names, local version details and role labels.
It keeps unsaved selections and never starts a refresh, download or test.
The saved preference and the exact version checks still use the real values.

This is a display preference. Local API responses, browser inspection, saved
reports and explicitly expanded evidence may contain identifying details.
Review those separately before sharing. Public download titles and publisher
verification pins remain visible.

## Saving an Ollama preference

Open **Setup → Local AI**, press **Refresh installed models**, reveal the names, choose an installed
model and CPU or Ollama automatic compute, then press **Save model**. MEGALODON
re-reads the local list and saves the exact reported tag/digest, compute mode and
response-limit preference. Other local model families are supported. A missing
or changed artifact is rejected before saving. No model is loaded or given a
prompt, and the UI keeps runtime acceptance visibly separate. Refresh errors
clear earlier choices; passive polling never discovers models while UNBOUND.

Before acceptance, the separate [offline file verifier](qwen-runtime-unbound.md#verify-an-installed-models-files-before-binding)
can measure an explicitly selected Qwen, Llama, Nemotron or other supported
local Ollama artifact. It accepts an explicit tag and optional namespace/registry,
reads only the supplied local store, and never loads or accepts the model. Its
default 32-GiB budget can refuse large choices even though Setup can save them;
an explicit `large-local` profile has a fixed 96-GiB / 300-second budget.

## Local AI screen guidance

The existing Local AI screen shows the next useful step from its validated
status and unsaved selections: refresh, choose, save, or explicitly test.
It highlights an available existing button without clicking it or contacting
Ollama. Status-read failure clears the visible connection and response-test
result; retry is required before treating a prior result as current.
Unsaved model, compute or response-limit edits replace an earlier test result
with a save-and-retest instruction, including during polling. Completed test
results name the tested model only when names are visible. The UNBOUND
status response leaves the drift and installed digest fields empty, so the
**Use installed version** shortcut stays hidden. Refresh the list and
explicitly save your intended selection.

**Advanced: model files and downloads** keeps offline verification, publisher
review, staging and cancellation available outside the ordinary selection/test
path. Running file work opens that disclosure so its status stays visible.
Automatic loading preferences remain under an advanced disclosure. Selection,
fixed response testing, and live-analysis acceptance remain separate.

## Execution behavior awaiting acceptance

The following response, loaded-memory and automatic-advice flows describe dormant
lower layers. They remain unavailable until reviewed runtime admission and the
separate model acceptance evidence exist. Saving a choice does not activate them.

The same selection serves endpoint analysis in the HUD, automatic collector
advice, and the separately authorized AI broker. Selecting a model grants no
shell access, firewall permission, or automatic response authority. Existing
fixed defense workflows still require their own operator actions and OS
authorization. Models can advise about observed evidence; they cannot establish
that an address is hostile or execute their generated commands.

## Availability and compute

- The current chooser lists installed local GGUF candidates. Completion capability
  is not verified by discovery or saving. Before an accepted execution, embedding
  models, cloud-backed models, invalid identifiers and changed digests are
  rejected before an evidence prompt is sent. Some installed artifacts may appear
  in the list but fail the completion-capability check before execution.
- The adapter verifies the loopback listener, exact tag digest, and `/api/show`
  local completion capabilities before each response. A loopback Ollama service
  alone does not establish that a model runs locally. Metadata replies have a
  separate 256-KiB bound because model descriptions include tensor names and
  licenses. Generated-response and protocol-framing limits remain unchanged.
- CPU is the default for short background advice. Automatic compute lets Ollama
  choose GPU use and can compete with models in other applications. Large models
  have a five-minute default response budget, adjustable from 1 to 1,800 seconds. Metadata checks retain their separate three-second budget. **Cancel AI request** interrupts MEGALODON’s current inference without stopping Ollama or capture. Context remains
  capped at 4,096 tokens and output at 256 tokens; endpoint proposals use 128.
- Responses use the model's chat template, request no thinking output, and set
  `keep_alive: 0`. Other applications can keep or reload the same model.
- The UI distinguishes installed availability, loaded allocation, a completed
  response, and the latest failed attempt. Loaded allocation includes CPU/GPU
  memory reported by Ollama; it is not MEGALODON process RSS or GPU utilization.
  Metadata refreshes are shared and cached for 30 seconds, without model inference;
  a busy provider lock is retried after two seconds.
  Actions labels a model as having a recent AI response only for five minutes
  after an accepted response while the current artifact remains available.
  After that, it shows the model as available and asks for a new verification.
  Setup displays the last accepted response and last attempt separately.
  Last-response observations are held in memory and reset on service restart;
  existing evidence and response receipts follow managed retention.

## When Ollama's models change

MEGALODON pins the exact digest of the selected model. Saving a preference
checks the installed copy again. A missing or changed choice is rejected.
MEGALODON never follows a changed tag automatically.

The following automatic drift checks require a separately accepted runtime.
They are inactive in the current UNBOUND build.

- **Changed copy.** Reveal names to compare the pinned and installed digest
  prefixes. When a changed copy is present in the list, Setup shows
  **Use installed version**. One press re-selects the same model name at the
  digest Ollama now reports, through the normal `model_select` action, and
  verifies one response. The AI panel shows **Model changed** and links here.
- **Removed model.** Setup and the AI panel say the model is no longer
  installed; choose another installed model.

In that runtime, `GET /api/support-config` reports `model.drift` (`digest_changed`,
`missing` or `null`) and `model.installed_digest`, read from the cached tag
inventory without inference.

A selection is persisted even if its subsequent response verification fails;
Setup says so and offers verification again or another model. Existing installed
models are never removed or downloaded by selection. A fresh installation can
use **Configure Ollama access** for local-only listening, then choose its installed
model. This service configuration requires system authorization.

## Persistence and interfaces

The owner-private `~/.config/megalodon/qwen-profile.json` filename remains for
upgrade compatibility. New records use `megalodon-local-model-v2` with `model`,
`model_digest`, `timeout_seconds`, and `compute_mode` (`cpu` or `auto`). Existing two-field pinned
Qwen profiles and v1 profiles continue to load. Older explicitly configured timeout values remain until changed in Setup. A profile must be atomically saved before the
running selection changes. The HUD's saved selection overrides base `[ai]`
settings; standalone callers can use `compute_mode` in their AI settings.

`GET /api/support-config` adds a bounded `model` observation and up to 64 installed
model choices. Its existing header and same-origin protections apply. Closed
POST actions include `model_refresh`, `model_cancel`, and `model_select`; selection requires
`model`, `model_digest` and `compute_mode` in addition to `action`, with optional integer `timeout_seconds` (1–1,800) for older-client compatibility. The legacy
`qwen_check` action now verifies the selected model. No action accepts a provider
URL, path, prompt, shell command or arbitrary compute options. The legacy broker
continues to require its separate launch authorization token.

Two further closed actions save a model per help role. `model_role_set`
takes `role` (`explain`, `long_read` or `search`), `model` and
`model_digest`; `model_role_clear` takes `role`. They write the
owner-private `~/.config/megalodon/model-roles.json` and nothing else. The
`model` observation gains `roles`, which lists the three roles, each saved
model and whether roles are held. See
[more models behind the fence](local-ai-integrations.md#stage-2-more-models-behind-the-fence-built).

Original fingerprint-pinned Qwen run-count and anomaly contracts remain separate;
this selector does not silently broaden their model admission rules.

Setup also offers an explicit [download-and-stage model library](model-library.md)
with a small pinned catalog, private files and a separate SQLite job journal.
Its protected maintenance actions are `model_library_check`,
`model_stage_download` (one closed `catalog_id`) and `model_stage_cancel`.
`model_library_reuse` verifies the saved exact identity in one of four fixed
local stores and records a bounded private reference without copying weights.
It reuses the offline artifact verifier; a file check is not runtime acceptance.
Staging does not import a model into Ollama or change the runtime binding.

An explicit [fixed local response test](ollama-response-test.md) is available
after saving a selection. It can load the model for a bounded READY check,
without sending network observations or granting operational AI acceptance.

## Longer jobs and collector priority

HUD endpoint analysis, Setup verification and collector advice run in background
workers. The legacy AI status and ask interfaces remain synchronous; their
requests can take the configured model budget. Each collector can
queue one latest completed aggregate for advice; newer queued aggregates replace
older pending advice, without replacing recorded collector results. A slow model
does not delay inventory collection or report watching. Setup shows the current
request start time and its response limit. The protected cancellation action
remains available while a synchronous compatibility request owns the mutation
lock; other configuration actions still require that lock.
Shutdown cancels this process’s active provider connection. It does not kill the
Ollama daemon or change other applications’ model settings.

## Restoring a choice after restart

The [startup and model preferences panel](startup-and-model-preferences.md) keeps
the saved choice visible even before an installed-list refresh or while Ollama
is offline. Name, digest, compute and timeout restore from the private profile.
Remembering a choice is independent of loading it or runtime admission.
