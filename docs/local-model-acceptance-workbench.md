# Local model acceptance workbench

Status: **offline preparation only; operational Local AI remains UNBOUND / HOLD**.
The workbench reads explicitly supplied evidence files and prints a review plan.
It cannot accept a model, change the canonical binding, inspect a workstation,
contact Ollama or authorize execution. The active release fence remains
[`local_model_runtime.py`](../megalodon/local_model_runtime.py).

[PR #1022](https://github.com/bartytime4life/MEGALODON/pull/1022) explains the
hold to operators. This workbench prepares the evidence needed to advance that
work; it does not turn the notice into an activation control. Settings, a
successful fixed READY diagnostic, a signed Git commit or a green test run
cannot establish model acceptance. See the [UNBOUND contract](qwen-runtime-unbound.md).

## Start with the canonical held record

From a reviewed checkout using an already-prepared development environment
(Python 3.11 or newer and the existing `jsonschema` dependency used by the
binding validator; see [development setup](../CONTRIBUTING.md#development-environment)):

```bash
python -B tools/local_model_acceptance.py plan \
  --binding config/model-bindings/qwen.unbound.json
```

The command requires `plan` and an explicit `--binding`. There is no default
search of home directories, model stores, receipts, installed packages or
provider endpoints. It reads named evidence files and the trusted binding
schema from the reviewed checkout, does not follow evidence
references to other files or URLs, and prints JSON to stdout. `-B` prevents
Python bytecode-cache writes. Saving stdout with shell redirection is a separate
explicit file write; the tool does not choose a destination or persist a report.

Each input is at most 128 KiB; the existing v1 parsers can impose tighter
limits. The POSIX reader opens pinned directory/file descriptors without
following links, requires a regular file, and rechecks identity for observed
replacement. Unsupported platforms refuse. Bounded JSON parsing rejects
duplicate keys, malformed text, non-finite numbers and excessive nesting or
collections. These checks do not provide an atomic multi-file snapshot, future
immutability or a hard deadline for a blocked native filesystem call.

The output schema is `megalodon-local-model-acceptance-workbench-v1`:

- `state` is `PREPARATION_ONLY`, active `binding_status` is `UNBOUND`, and
  `release_status` is `HOLD`.
- `inputs` records fixed input kinds, file digests, validation state and whether
  records were cross-bound. It also retains existing per-input validator
  failure codes and declared evidence classes, even beside UNBOUND. These
  checks have no acceptance authority. It does not echo paths, prompts or
  raw evidence contents.
- `preparation` contains the proposed candidate identity hashes, evidence gaps and
  gate report. Every gate retains `acceptance_state: HOLD`.
- Signature authentication is not implemented. Valid digest syntax or a
  supplied verification claim is not cryptographic verification.
- All authority fields remain false, including model execution, host changes,
  acceptance, release and deployment.

Exit **0** means a preparation report was constructed, including a report with
every gate held. Exit **2** means the invocation or supplied evidence was
refused. There is no `--require-accepted`, override or activation flag.
Well-formed records with contradictory compared identities can still produce
a report containing mismatch rows and `preparation_failures`; exit 0 does not
mean their identities agree.

## Add evidence without inventing a binding

Every optional argument names an already-existing local JSON file:

| Argument | Existing contract or observation | Interpretation |
| --- | --- | --- |
| `--artifact` | [Offline artifact observation](qwen-runtime-unbound.md#verify-an-installed-models-files-before-binding) | A supplied `ARTIFACT_BYTES_VERIFIED` observation from a previous file check; the workbench does not rehash weights or the provider. |
| `--selection-file` | Explicit saved Setup profile (modern v1/v2, at most 1 KiB) | Requires `--artifact`; compares only the saved tag and manifest digest to the supplied artifact observation. |
| `--execution-spec` | [Pre-run execution specification](../contracts/local-model-execution-spec/v1/README.md) | Frozen candidate identity, request shape and proposed resource limits; no results or execution permission. |
| `--identity` | [Ollama identity intake](ollama-identity-intake.md) | Structurally validated provider observation, not publisher authentication or loaded-byte proof. |
| `--profile` | [Candidate profile](qwen-profile-lab.md) | A supplied profile and its declared observations; not a new benchmark. |
| `--containment` | [Provider containment](qwen-provider-hardening.md) | A supplied observation packet; the workbench does not enforce or test native containment. |
| `--evaluation` | [Adversarial evaluation receipt](qwen-adversarial-evaluation.md) | A supplied result record; the workbench neither executes a corpus nor authenticates its signatures. |
| `--request` | [Deterministic generate-request contract](ollama-generate-request-contract.md) | Existing v1 request-contract input, validated by its existing builder; not an arbitrary Ollama request body. |

Pass only files actually available for the selected review. Omit missing inputs;
do not fill them with guessed digests, benchmark values or approval statements.

When an artifact receipt is being reviewed for the current saved model, pass
both `--artifact` and `--selection-file` (for example the explicitly selected
`$HOME/.config/megalodon/qwen-profile.json`). A different tag or digest returns
`SELECTION_ARTIFACT_MISMATCH`; a selection without an artifact returns
`SELECTION_ARTIFACT_REQUIRED`. Both refuse instead of treating a different
artifact as the saved model. A match is recorded in the input inventory as
`SAVED_SELECTION_ARTIFACT_MATCH_ONLY`, with the selection file's content hash.
This compares separately read, untrusted records, not an atomic snapshot,
publisher authentication, a provider catalog check, or model acceptance.
The active release remains UNBOUND and every acceptance gate remains HOLD.

Synthetic fixtures remain labelled synthetic. A placeholder with the right
shape cannot establish that a real observation occurred.
Retain failed or incomplete collector outputs as failure evidence; the
`--artifact` slot does not reinterpret them as a successful observation.

The existing [readiness assessor](local-model-readiness.md) cross-binds v1
identity, profile, containment, evaluation and request records only for a
structurally valid **BOUND candidate**. It intentionally refuses supplementary
evidence alongside an UNBOUND binding with `EVIDENCE_WITH_UNBOUND_BINDING`.
The workbench preserves that contract: it validates supplied records
individually, keeps them separate beside the canonical UNBOUND record, and
does not pass them to the assessor as a bound packet. A hypothetical BOUND
file, when explicitly supplied for review, can produce a consistency result;
the active release still reports UNBOUND and all acceptance gates stay held.

`CANDIDATE_PACKET_CONSISTENT` means the validated v1 records agree within that
assessor's scope. It does not authenticate their origin, complete runtime
admission or accept their candidate. Never edit the canonical record or invent
an owner decision merely to obtain a consistency result.

## Freeze a proposed experiment before collecting its results

The new [execution-specification contract](../contracts/local-model-execution-spec/v1/README.md)
describes the proposed `manual-endpoint-explanation-v1` experiment before a
model runs. Its immutable identity covers the source, provider and runner,
model/component closure, host, effective configuration, request construction,
output schema/template, corpus fixtures and effect boundary. The corpus
reference describes fixture bytes and case count, independently of any
result-bearing evaluation manifest.

The specification contains **limits, not measurements**. It has no observed
latency, peak memory, model output, pass decision or owner-approval field.
Changing a model, runner, request, corpus or limit produces a different
specification identity. A future authorized result must refer to the exact
reviewed specification; results cannot retroactively choose their own limits.

The initial request shape is deliberately separate from other existing paths:

| Path | Boundaries |
| --- | --- |
| Proposed manual endpoint explanation | At most 4,096 prompt bytes; 4,096 context tokens; 256 output tokens; batch 64; 60-second request limit; no thinking or streaming; `raw=false`, temperature 0 and `keep_alive=0`. These are recorded proposal values, not activated runtime controls. |
| Existing v1 readiness request | Preserves its existing 4,096-context / 512-output deterministic request contract, including seed 0 and `raw=true`; workbench preparation does not rewrite it. |
| Existing fixed READY diagnostic | Its own 512-context / 32-output request and 60-second idle lease; it can load and execute the selected model only through the separate explicit diagnostic. |

The proposed specification also bounds the total session, generation count,
concurrency, queueing, host memory and GPU headroom. Exact fields and maximums
are in the contract. A GPU headroom value is a proposed target, not a measured
allocation or an OS-enforced reservation. The workbench implements neither
the experiment nor these runtime limits.

For a reproducible **synthetic-only** plan, use the committed inert fixture:

```bash
python -B tools/local_model_acceptance.py plan \
  --binding config/model-bindings/qwen.unbound.json \
  --execution-spec contracts/local-model-execution-spec/v1/fixtures/synthetic-manual-endpoint.json
```

This checks a proposed data contract. It never loads the fixture's named model
or makes its placeholder identities real.

## Reuse the existing collectors with their original scope

| Existing tool or control | What it can establish | What remains separate |
| --- | --- | --- |
| `tools/check_model_library_install.py` | Six installed package source files compared with the checker's fixed historical baseline; no installed-code imports. | Complete installation identity, current source parity, provider/runner bytes, Stage 0 enforcement and model acceptance. [Exact baseline and files](model-library.md#check-an-installed-copy-without-starting-it). |
| `tools/local_model_artifact.py` | An explicit offline read of the supplied store/tag and provider file; closure sizes/digests and observed replacement checks. | Publisher provenance, license authentication, immutable runtime loading and actual loaded bytes. |
| Setup **Refresh installed models** | One bounded, admitted tag-list metadata read on explicit action. | A model load, response test, acceptance or operational readiness. |
| Setup **Test selected model** | A fixed READY response from the saved model under the diagnostic's narrow contract. | General model evaluation, signed corpus results, loaded-byte attestation and runtime acceptance. It is model execution and requires separate approval for the host run. |
| `megalodon ai doctor` | Host/provider diagnostic observations with fixed checks. | It writes an audit receipt and is not a zero-write offline planner. A green check is not proof of effective native containment or model acceptance. |
| Offline corpus and v1 readiness tools | Synthetic policy/parser regression or cross-record consistency at the stated revision. | Actual model behavior, evidence authenticity, representative evaluation and owner acceptance. |

The offline artifact verifier accepts the actual absolute store path, exact
tag and an explicit provider path when needed. Its standard budget is 32 GiB /
120 seconds; the explicit large-local profile allows 96 GiB / 300 seconds.
Both are cooperative read bounds and cannot interrupt a kernel-blocked file
operation. Optional independently retained manifest/provider pins are comparison
inputs, never values to replace automatically after a mismatch.

`ARTIFACT_BYTES_VERIFIED` describes bytes matched at that check. The workbench
only validates an imported observation; it does not repeat that measurement.
Keep real host observations and approvals private. Committed fixtures use
inert data and retain their synthetic classification.

## Evidence still required before operational admission

All of these requirements remain applicable even if every supplied record is
structurally valid. An absent, contradictory, stale or unverifiable requirement
cannot become a pass through an omitted field.

| Requirement | Evidence needed for a later acceptance review |
| --- | --- |
| Exact artifact and provenance | Owner-selected explicit tag, independently retained manifest/component/provider pins, authenticated source and license chain. A mutable local tag or a self-consistent manifest is insufficient. |
| Actual loaded identity | An accepted account of the exact runner/process and protected component closure used for the request, including replacement/race handling. Provider metadata alone does not attest GPU-resident bytes. |
| Native containment | Named-host evidence that the provider is unprivileged, restricted to approved local transport, denied external egress and unable to acquire host-control authority. A configuration string is not a containment test. |
| Signed representative evaluation | Reviewed fixture scope and exact corpus identity, authorized detached signing, independent verification and actual results bound to the candidate/specification. |
| Resource and request limits | Measured cold/warm behavior, actual backend and memory use, input/output/deadline enforcement, queue limits and explicit failure behavior on the selected host. |
| Cancellation and recovery | Request isolation, late-cancellation safety, discarded partial output and independently observed compute release. Client cancellation, stopped computation and model unload are separate results. |
| Runtime integration | A separately reviewed admission implementation enforcing identity and authorization at each operational entry point, with stale/revoked evidence failing closed. This workbench adds none. |
| Independent security review | Attributable review of the exact implementation, artifact/specification and acceptance evidence; earlier reviews do not automatically cover changed bytes. |
| Owner acceptance and activation | Explicit recorded decisions with the scope, candidate and host identified. Accepting evidence, changing source, installing, executing a test and activating operational use are separate approvals. |

The existing unsigned offline corpus has 28 component cases across
`injection`, `fabricated_evidence_ids`, `unicode_control_text`, `privacy`,
`exhaustion`, `cancellation` and `out_of_distribution`. Its successful parser
controls and expected refusals are not seven-category model execution evidence.
See [corpus scope and signing handoff](qwen-offline-corpus.md#signing-and-acceptance-handoff).

## Proposed RTX 5080 / Ollama native sequence

This section is a proposed later experiment, not instructions executed by the
workbench or evidence that the owner's machine has been inspected. Obtain the
applicable explicit approval before any host change, diagnostic model execution
or activation. Do not install, pull, repair, restart or reconfigure a provider
to make a preparation report appear ready.

1. Identify the actual workstation, MEGALODON installation, provider process,
   model store, selected tag and exact existing receipts. Reuse the offline
   source/artifact checks within their documented scope. Record missing access
   or evidence instead of guessing a default path or changing permissions.
2. Review one already-installed local model and its provenance. A modest
   quantized text model is a candidate for the first resource-bounded experiment;
   model choice alone is no recommendation or promise that it fits. Freeze
   the exact execution specification and obtain approval for its finite run.
3. Establish accepted loaded identity and native containment evidence on that
   host. An explicit local listener and disabled cloud feature complement
   OS-enforced no-egress evidence; neither alone supplies it. Never expose an
   endpoint or grant shell/firewall/service authority to model output.
4. After separate execution approval, run the agreed cold/warm, bounded-input,
   cancellation, malformed-output and representative corpus cases. Synthetic
   failure controls should precede native pressure experiments. Preserve the
   original receipts, incomplete runs and failed cases.
5. Validate and cross-bind the resulting candidate records, independently
   review their origin and scope, and obtain owner acceptance. Operational
   activation still requires a reviewed admission implementation and its own
   explicit decision. Until then the release fence stays UNBOUND.

[NVIDIA](https://developer.nvidia.com/cuda/gpus) and
[Ollama](https://docs.ollama.com/gpu) list the RTX 5080 at compute capability
12.0. That compatibility listing does not verify the installed driver/runner,
available VRAM, actual GPU offload or response behavior. Ollama's
[`/api/ps` contract](https://docs.ollama.com/api/ps) exposes provider-reported
loaded-model metadata; it does not document independent loaded-byte
attestation. The workbench does not call it or broaden the existing UNBOUND
transport exceptions.

## Synthetic validation and interpretation

The implementation tests use explicit temporary JSON files and inert in-memory
values. They should cover the canonical empty plan, valid synthetic inputs,
missing evidence, malformed and oversized inputs, unknown/duplicate fields,
contradictory identity, absent signature authentication and refusal before
prohibited effects. A fully populated synthetic plan must still be
`PREPARATION_ONLY / UNBOUND / HOLD` with every authority flag false.

Run affected tests only in the already-prepared development environment, with
the repository's controlled pytest policy; see
[CONTRIBUTING.md](../CONTRIBUTING.md#controlled-pytest-execution-in-ci).
Retain the exact commands, revision and failures in the change's validation
record. Synthetic success does not measure the owner's GPU, execute the signed
corpus, establish a native provider result or authorize release. Historical
source pins, corpus files and receipts retain their original identities.
