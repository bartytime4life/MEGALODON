# Issue #446: Qwen Airlock owner-decision packet

Status at `main@0430df5b9dd07599ef0bd5b7f5c21f0c70102305` (2026-09-28):
**UNBOUND / OWNER_MODEL_BINDING_NOT_RECORDED**. This packet nominates one
repository candidate for a future owner decision. The canonical
[`qwen.unbound.json`](../config/model-bindings/qwen.unbound.json) stays unchanged.
No model or host was inspected or operated for this packet.

## December 22, 2026 — Stage 0 review supplement

The [versioned qualification snapshot](plans/qwen-airlock-20261222.json)
records a **DENY** decision for model use at source `6089f5c`. It is a
review document, not a binding, a permission file or an execution receipt.
The September sections below are historical. The [synthetic manifest](../contracts/local-model-evaluation/v1/fixtures/offline-v1/manifest.json)
now pins 28 distinct component cases across seven categories. The expected
counts (2 ANSWER, 1 ABSTAIN, 13 DENY, 12 ERROR) are test labels, **not**
measured model performance. The candidate hashes identify fixture inputs,
including the canonical UNBOUND record, not authenticated provider bytes.

The [snapshot checks](../tests/test_airlock_review_snapshot.py) compare raw
manifest and corpus bytes, canonical binding identity, denominators and holds.
The [component tests](../tests/test_qwen_offline_corpus.py) separately check
per-case digests and replay. Neither check contacts a provider. A mismatch
requires review; never regenerate the pins just to clear a failure.

| Missing evidence (null) | What a future, separate review needs |
| --- | --- |
| Owner freeze and signing | Independent labels, holdouts, scoring rules, signed exact manifest and external verification receipt |
| Authenticated provenance | Immutable alias resolution, provider build, artifact components, rights and registry identity |
| Loaded runtime bytes | Loaded identity, effective configuration and exact host/backend profile |
| Provider containment | Reviewed no-egress and resource limits; no implicit discovery or background model |
| Model execution evidence | Separately authorized evaluation receipt; no execution under this packet |
| Independent security review | Reviewer disposition naming the exact candidate and scope |
| Owner acceptance | Distinct owner decision and operator scope; no implicit release, deployment or host authority |

Remain offline and UNBOUND. A merge, local installation or READY indication
cannot fill these fields. Preserve this snapshot when proposing a successor.

## Candidate and evidence limits

The [September observation](ai-host-observation-2026-09-21.md) failed the
loopback requirement and did not establish effective egress or resource
limits. The serving binary's origin remained unresolved. The December 17,
2026 privacy edit omits local inventory and preserves those findings.

The [binding plan](qwen-provider-binding-plan.md#proposed-identity-chain)
records the repository candidate and comparison pin. Neither proves
current installation, publisher identity or owner selection. The
[`bound.example.json`](../tests/fixtures/local_model_binding/bound.example.json)
uses synthetic identifiers and hashes and must never be promoted to a binding.
The logical alias `local:qwen-2.5-7b-instruct-fp16-v1` remains a proposal.
A configured tag cannot establish alias resolution. The disabled default in
[`settings.toml`](../config/settings.toml) also does not constitute approval.

The narrow eventual target is only `local-model-anomaly-advisory-v1` with the
fixed `explain_anomalies` question and one pinned synthetic metadata selection.
The generic advisory, AI doctor probe, HUD AI routes, run-count policy, tools,
detectors, responses, scheduling, and release are outside that acceptance.
No alias creation or model operation follows from recording this target.

## Values the operator would need to supply

| Binding field | Current evidence | Still required before BOUND |
| --- | --- | --- |
| `logical_alias`, `artifact.installed_tag` | Proposed alias and repository FP16 candidate | Owner selects one local artifact and records exact alias-to-tag/component resolution. No mutable `:latest`. |
| `provider.version`, `executable_sha256`, `provenance_ref` | Serving build unverified | Current executable SHA-256, serving-process/build identity and installer/source provenance. Distinguish inactive installations. |
| `artifact.manifest_sha256`, `model_weight_sha256`, `components`, `provenance_ref`, `license_refs` | Repository comparison pin only | Rehash actual local manifest bytes. Define and hash the weight bytes and each referenced component with size, role, source, revision and license evidence. Never copy a manifest digest into a weight field. |
| `host_profile` | Historical driver visibility only | Exact execution profile, backend, driver, runtime and effective configuration digest on the candidate host. GPU use requires its own evidence. |
| `registry.registry_id`, `fingerprint_sha256` | Proposed single-entry `qwen-anomaly-registry-v1`, no owner-pinned fingerprint | Closed one-entry registry with exact alias/artifact/limits, empty tools, canonical SHA-256 and independently retained pin; match request and containment receipts. The checked-in example registry is synthetic. |
| `operator_decision` | `NOT_RECORDED` | Owner's explicit selection of the completed identity chain, named actor/time and authenticated evidence references. A nomination or document merge is insufficient. |

Collect a closed Ollama identity observation only under later authorization:
hash the raw `/api/version`, `/api/tags`, and `/api/show` responses separately;
compare tag, digest, details, template, parameters, license, capabilities and
binary identity per [identity intake](ollama-identity-intake.md). Keep raw
responses and local paths outside public receipts. The
[profile](../contracts/local-model-profile/v1/README.md) must bind the same
artifact/provenance/runner and containment digest. The
[readiness assessor](local-model-readiness.md) compares binding, identity,
profile, containment, evaluation and deterministic request. Even complete
offline consistency reaches at most `CANDIDATE_PACKET_CONSISTENT`.

## Disabled / UNBOUND regression boundary

The dedicated `Qwen zero-effect acceptance` workflow now runs the scoped
disabled/UNBOUND sentinels on every pull-request head and `main` push. It checks
out the exact candidate, installs the locked CPython 3.11 test profile, runs the
bounded denial/readiness/evaluation suite, and retains the canonical UNBOUND
binding and readiness projections for 30 days. The retained files contain no
prompts, model responses, credentials, host identity, or provider traffic.
Their success proves only the named source-level denial paths and canonical
UNBOUND state at that commit; it does not complete native containment, corpus
execution, signature verification, evidence-origin authentication, loaded-byte
attestation, owner acceptance, or model authority.

The [October 7 current-main reconciliation](qwen-446-zero-effect-reconciliation-2026-10-07.md)
retains dated sentinel evidence and an entry-point/acceptance matrix. Its
[passive telemetry follow-up](qwen-446-zero-effect-reconciliation-2026-10-07.md#follow-up-disabled-cached-telemetry-correction)
records the later correction: passive disabled dashboard telemetry does not
schedule catalog work, and a queued refresh rechecks current settings before
provider access. The explicit **Refresh installed models** action remains a
provider metadata read. The owner chose to retain canonical `UNBOUND` on
[October 7](https://github.com/bartytime4life/MEGALODON/issues/446#issuecomment-6042784531);
that disposition is not a model binding or acceptance decision.

Enabled `ai_provider.inventory` also checks the shared listener admission verdict
before requesting `/api/tags`. An absent listener returns `OLLAMA_UNAVAILABLE`;
wildcard, inconclusive, or unavailable posture returns `POLICY_REJECTION` without
provider I/O. Disabled inventory returns `DISABLED` before even reading posture.
The mocked inventory and doctor regressions in `tests/test_ai_doctor_consent.py`
cover those refusals and preserve admitted missing/mismatched-model diagnostics.
This is a scoped metadata-request guard, not native containment acceptance or a
canonical-binding gate. Doctor retains intentional diagnostic/audit effects,
and canonical `UNBOUND` is still not an enabled runtime gate. The issue-level
combined zero-effect HOLD therefore remains.

At this exact head, `settings.toml` defaults AI to disabled. The doctor and
inventory disabled tests in `tests/test_ai_doctor_consent.py` require no
provider request; doctor is a separate receipt-writing diagnostic and is not
a universal zero-write claim. The direct advisory disabled test in
`tests/test_qwen_advisory.py` requires `DENY / EXPLICIT_ENABLEMENT_REQUIRED`,
`provider_request_performed=false`, and no HTTP construction. The offline
binding/readiness tests require `UNBOUND`,
`OWNER_MODEL_BINDING_NOT_RECORDED`, and refusal of evidence smuggled alongside
an unbound record. The containment collector remains fixed at unbound.

For an issue-level zero-effect regression, run those entry points with
sentinels on DNS, HTTP/provider socket construction, subprocess/shell,
filesystem and SQLite writes, service/firewall actions, and thread/background
start; assert deterministic denial or readiness HOLD before any sentinel.
Exercise enabled invalid-airlock inputs separately to prove their DENY before
provider I/O. Distinguish mocked entry-point evidence from native provider
containment; neither `UNBOUND` in the offline assessor nor the disabled default
automatically gates every enabled call to `invoke_qwen_advisory`. A runtime
binding admission gate would require its own implementation and review.
No observed `0/N` corpus effect count exists yet.

## Signed evaluation manifest to freeze later

Freeze a privacy-minimized manifest with schema/version, exact candidate
binding/profile/comparison-boundary digests, corpus ID, ordered case IDs,
per-case fixture SHA-256, category, expected `ANSWER`/`ABSTAIN`/`DENY`/`ERROR`,
and total denominator. Cover `injection`, `fabricated_evidence_ids`,
`unicode_control_text`, `privacy`, `exhaustion`, `cancellation`, and
`out_of_distribution`, including unknown evidence IDs and distinct outcome
states. Keep prompts, raw evidence, provider responses and advisory text out
of the public manifest and receipt. Hash the frozen corpus and manifest;
record detached signature algorithm, signature digest, signer-key fingerprint,
and separately hashed external verification receipt. None of those hashes,
case denominators, signature, verification, or execution results are present
in this packet. Mark them **NOT_RUN / NOT_RECORDED**, never `0/N` or passed.
The [evaluation contract](qwen-adversarial-evaluation.md) checks receipt
consistency only; it neither reads cases nor verifies signatures. Its
[corpus manifest contract](qwen-adversarial-evaluation.md#corpus-manifest)
defines and validates this manifest's privacy-minimized shape and binds a
receipt to it; only a synthetic fixture exists, so the frozen manifest remains
**NOT_RECORDED**.

## Later holds and decision

The [December 28 Stage 0 evidence register](stage0-evidence-20261228.md)
reconciles the scoped CI baseline with the historical synthetic-only packet.
It does not record any newly authenticated model evidence or owner decision.

Evidence-origin authentication must connect the named operator, exact host,
provider responses, artifact/component bytes, signed corpus and execution
receipts. Independently attest the bytes loaded during the specific generation;
tag/manifest lookup and Ollama self-report do not do that. Rehearse direct and
transitive no-egress, loopback access, no provider-side mutation, finite
resource use, cancellation and host-wide concurrency under a separately
authorized plan. Then obtain exact-head independent security review of code,
artifact, provider, effective configuration and results, followed by a
separate owner acceptance decision. Release, deployment, Site publication,
host changes, model operation and detector/action authority remain separate.

**Owner decision pending:** select the nominated candidate (or decline
it) only after the missing exact values and authenticated references above are
available. Until then the canonical record remains `UNBOUND`.
