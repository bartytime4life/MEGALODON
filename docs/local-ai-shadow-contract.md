# Local AI shadow-mode contract

**Status: proposed contract, December 16, 2026. Nothing here is built and no
model runs.** General Local AI stays **UNBOUND / HOLD** until
[#750](https://github.com/bartytime4life/MEGALODON/issues/750) and
[#732](https://github.com/bartytime4life/MEGALODON/issues/732) close. This page
says how a model would earn trust *after* that. It turns "the hold lifts" into
a measured step instead of a single switch.

It follows the design of ARTEX's optional world-model sidecar (BaaRai/ARTEX
#1529, December 16). That sidecar is off by default and runs in shadow mode
first. Its hints are refused as evidence and it fails open. Only the design is
taken, no code.

## Three modes, in order

| Mode | What the model does | What it may change |
| --- | --- | --- |
| `off` (default) | Nothing. No process, no request | Nothing |
| `shadow` | Answers the same fixed questions an analyst answers. The answer is stored next to the analyst's decision and scored afterwards | Nothing. The analyst never sees its answer before deciding |
| `active` | Its answer is shown as a hint beside the evidence | Nothing a finding, response or report depends on |

The mode is read per run from the owner's settings. An unknown value stops the
model path at startup; it does not fall back to a different mode.

## Rules every mode keeps

1. **A hint is never evidence.** A finding, a response decision, a report
   conclusion or an accuracy receipt cannot cite model text.
   [`artex-check-answer`](artex-findings-triage.md) already works this way: it
   refuses an action the playbook does not list and keeps the model's reasons
   apart as `why_model_text`.
2. **It names nothing new.** The model receives fixed, closed context. It
   cannot widen a scope, add an address to block, or approve a rule.
3. **It fails open.** A model that is slow, absent or wrong never delays or
   blocks capture, detection, the HUD or a response. A per-call deadline and a
   circuit breaker end the attempt; the core carries on without it. Long reads
   bound the wait for the first response byte and the idle time between
   stream chunks separately, so a slow but active answer is not cut off.
4. **Model files load as data.** GGUF or safetensors only, verified against a
   pinned digest before loading. No pickle, `torch.load` or other format that
   runs code when read.
5. **Measurements, not content.** Shadow records keep the question id, the
   evidence ids, the model's structured answer, the analyst's decision and
   timing. They never keep packet payloads, secrets or the text of a target's
   pages.

## How `shadow` earns `active`

Activation is one owner decision per model and role, recorded with its
evidence. It needs all of these:

* A shadow record of at least the agreed number of distinct cases on this
  machine (proposed: 100, across at least 5 rule families). Repeats of one
  case count once.
* Agreement with the analyst's decision, with the disagreements listed and
  reviewed, not only a rate.
* Zero citations to evidence ids that are not in the case. One is a stop.
* The containment evidence that #750 requires, for the same model file digest.

Changing the model file, its quantisation or the prompt version starts the
shadow record again. Rolling back is one setting: `active` to `shadow` or `off`.

## What this does not decide

It does not choose a model, lift the hold, or replace the
[containment acceptance plan](local-model-containment-acceptance-plan.md). The
thresholds above are proposals for the owner to set.

See also [UNBOUND fence](qwen-runtime-unbound.md) and
[detector threshold contract](lab-scenarios.md#adopting-a-threshold).
