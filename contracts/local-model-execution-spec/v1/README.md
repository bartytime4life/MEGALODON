# Local-model execution specification v1

Status: **preparation-only contract and offline structural validation**. No model
execution, signature verification, runtime admission, or owner acceptance is
implemented by this contract. The active release remains `UNBOUND`.

The [workbench guide](../../../docs/local-model-acceptance-workbench.md) describes
the explicit-file planning command and its evidence limits. The
[schema](schema.json) and
[synthetic fixture](fixtures/synthetic-manual-endpoint.json) describe one proposed
manual endpoint-explanation scope. Every fixture identity and digest is an
example; the fixture describes no installed model, measured machine or approval.

## Why a separate specification

Existing profile v1 records include measured evaluation results. A future run
cannot know its own latency and memory results before its corpus is frozen and
signed. This new specification contains only pre-run identities, request shape,
effect-boundary references and proposed limits. A future corpus manifest can
reference its digest; a future execution receipt can reference both. No result
or result-dependent manifest hash belongs inside this specification.

This is a new preparation contract, not a replacement interpretation of the
legacy profile, binding, evaluation, or readiness contracts. In particular,
legacy advisory readiness cannot qualify the manual HUD workflow merely by
matching a model digest. The new contract does not implement those future
corpus/result records or a path to execute them.

## Exact fields

All objects are closed. Missing and unknown fields refuse. `purpose` is always
`PREPARATION_ONLY`; `evidence_class` is `synthetic_fixture` or `operator_prepared`,
neither an authenticated observation class. `workflow` is exactly
`manual-endpoint-explanation-v1`.

The Python validator additionally requires integer JSON values to decode as
native integers: `4096.0`, `1e0` and boolean values cannot fill integer fields.
JSON Schema treats an integer-valued decimal such as `4096.0` as an integer, so
schema-only validation is insufficient for this stricter representation rule.
Both schema and Python validation reject a trailing newline in identities;
schema patterns use an explicit end-of-input assertion rather than `$`.

| Section | Required pre-run subject |
| --- | --- |
| `source` | Repository commit and tree SHA-1 identifiers; distribution SHA-256. |
| `model` | Explicit local non-`latest` tag, manifest digest, sole weight digest, complete normalized component-closure digest and provenance-record digest. |
| `provider` | Ollama name, fixed `http://127.0.0.1:11434` endpoint, exact version, executable and runtime-closure digests. |
| `host` | Opaque profile ID, exact host-profile digest, declared backend and compute choice. |
| `request` | Builder, format-schema, template and effective-configuration digests, plus the exact bounded request options below. |
| `corpus` | Digest of independent fixture bytes and proposed total case count. It does not name a future manifest that would hash this specification. |
| `effect_boundary_sha256` | Exact separately reviewed classification-policy document; this digest does not approve its contents. |
| `limits` | Proposed finite session, generation-attempt, concurrency, queue, host-memory and GPU-headroom limits. |

The model grammar is shared with Setup and narrowed to explicit tags, at most
three name segments and no case variant of `latest`. Generic names are allowed
as preparation subjects. This does not widen the Qwen-specific legacy binding
contract or accept another model family for operation.

The request profile fixes a 4,096-byte prompt bound, 4,096-token context,
256-token output, 64-token batch and 60-second request deadline. `raw`, `stream`
and `think` are false; `keep_alive` and `temperature` are integer zero. There is
no seed field because the current HUD payload has no explicit seed. These are
the proposed manual profile's limits, not the fixed READY diagnostic or the
legacy anomaly request profile. A different workflow/profile needs explicit
versioning and review rather than extra fields.

Declared CPU uses `backend=cpu` and `compute_mode=cpu`, with zero GPU headroom.
Declared CUDA uses `backend=cuda` and `compute_mode=auto`, with at least 2,048 MiB
proposed headroom. The specification cannot verify which backend ran. Session
length is at most 1,200 seconds, generation attempts at most 64, generation
concurrency one, inference queue zero, and proposed process-group memory at most
32,768 MiB. GPU headroom is an observation/stop target, not a hard partition.
Structural validity does not establish safe or enforceable resource limits.

## Hash definitions and comparison limits

`validate_execution_spec()` checks closed fields and returns an immutable
snapshot with its SHA-256 over sorted, compact, ASCII JSON, with no trailing
newline. `.value` returns an owned JSON copy. The workbench separately records
the raw input-file digest; pretty-printed fixture bytes have a different digest
from their canonical specification. Neither digest is a signature.

The component-closure digest hashes a canonical list of `{role, sha256,
size_bytes}` rows, sorted by `(role, sha256, size_bytes)`. This represents the
whole content closure; manifest order is separately pinned by the manifest
digest. Local component labels are not content identities. For comparison with
legacy bindings, `configuration` maps to the artifact collector's `config`;
other supported role names remain unchanged, and `component_id` is omitted.
Legacy `other` and `adapter` roles are explicitly **not comparable** to this
collector's closed role set. They are never guessed into another role.

`validate_artifact_observation()` checks the existing collector observation's
shape, timestamp, roles, fixed profiles, byte accounting, pin-claim vocabulary,
false authority fields and required holds. It does not re-read model bytes or
authenticate the observation. The preparation plan compares available model,
manifest, weight, full component closure, provider and comparable host identity
fields. It reports the exact compared, mismatched and non-comparable fields.
Even a match is identity consistency only, never host authentication or workflow
qualification. Evidence not represented by a legacy record remains unverified.

## No activation or signature-verification interface

`prepare_acceptance()` receives a binding already checked by its existing
validator and the output of `assess_readiness()`. It checks their digest link
and preserves the legacy failure reasons. An artifact observation or execution
specification may accompany canonical UNBOUND as separate preparation material;
neither fills an empty binding or bypasses the legacy UNBOUND rule.

The plan always reports `PREPARATION_ONLY`, active `binding_status: UNBOUND`,
`release_status: HOLD`, false authority and held acceptance gates. A supplied
`BOUND` document is labeled separately and does not become the active binding.
`signature_verification_status()` reports `NOT_IMPLEMENTED` and false
cryptographic verification, origin authentication and trusted-signer state.
There is no callback, signer input or accepted verification boolean that can
promote these fields. Future authenticated intake and qualification require
their own reviewed implementation and explicit authorization.

All native/provenance/loaded-byte/containment/corpus/utility/reviewer/owner and
release gates remain held even if every supplied record is internally
consistent. No file is written, host inspected, model contacted, or release
fence changed by these pure preparation functions.
