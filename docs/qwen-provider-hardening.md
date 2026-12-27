# Operator hardening recipe for the Qwen/Ollama provider

Status: **operator guidance only. No MEGALODON code, dependency, service,
install step, or default changes.** This document supports issue
[#261](https://github.com/bartytime4life/MEGALODON/issues/261) ("Post-RC
operator-host acceptance only; no new model, tool, persistence, or action
authority") and the open gates in
[`docs/model-containment-review.md`](model-containment-review.md). MEGALODON
does not install, start, stop, configure, or restart Ollama, before or after
following this recipe, and nothing here is applied, checked, or enforced
automatically. It is the operator's own action, on the operator's own host.

## What this closes, and what it does not

[`docs/model-containment-review.md`](model-containment-review.md) names the
open gap precisely: MEGALODON's client-side controls (one bounded request to
a compiled-in `127.0.0.1:11434`, no retry/fallback/redirect) say nothing
about "ownership and integrity of the process bound to that port... the
provider's own outbound access or reachable shared services." The systemd
profile below targets that gap on an operator's own host, and
[`megalodon/provider_containment.py`](../megalodon/provider_containment.py)
can observe part of the result read-only and after the fact. The rootless
Podman example supplies a narrower container boundary; it does not deny
outbound traffic and cannot by itself close the no-egress or identity-
separation gates.

It does **not**: attest the loaded model artifact's authenticity, sandbox GPU
driver interaction, cover Windows or macOS, or change what MEGALODON's own
client already does. Both examples below assume a Linux host, matching the
rest of this repository's platform baseline.

## Principle

Ollama is operator-installed and separately run software, not a MEGALODON
dependency (`docs/local-model-advisory-contract.md`). The goal is: even if
Ollama, a loaded model, or anything it talks to is fully compromised, it
should not be able to (a) become reachable from anything other than
loopback, (b) read or write anything outside its own model-storage
directory, (c) reach the network beyond loopback itself, or (d) run as, or
escalate to, a privileged or MEGALODON-owned identity. Recipe A targets all
four goals. Recipe B is intentionally partial: it supplies loopback-only
inbound publication and container/filesystem/resource restrictions, but it
does not establish no-egress or a UID distinct from the invoking operator.
Do not run both examples against the same instance.

## Recipe A: a hardened systemd unit

```ini
# /etc/systemd/system/ollama.service
[Unit]
Description=Ollama (Qwen provider), loopback-only, MEGALODON-independent
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/ollama serve
Environment=OLLAMA_HOST=127.0.0.1:11434
Environment=OLLAMA_MODELS=/var/lib/ollama
Restart=on-failure

# Identity: a dedicated, ephemeral, unprivileged UID/GID distinct from the
# operator's own account and from whatever account runs MEGALODON.
DynamicUser=yes
StateDirectory=ollama
# StateDirectory=ollama creates /var/lib/ollama, owned by the DynamicUser
# identity, as the only writable path; OLLAMA_MODELS points Ollama at it
# instead of the default $HOME/.ollama, which DynamicUser has none of.

# Network: kernel-enforced loopback-only, independent of the application's
# own bind-address setting. Even a misconfigured OLLAMA_HOST=0.0.0.0 cannot
# make this unit reachable from anywhere but 127.0.0.0/8 and ::1/128.
IPAddressDeny=any
IPAddressAllow=127.0.0.0/8 ::1/128
PrivateNetwork=no
# PrivateNetwork=yes would put this unit in its own loopback, unreachable
# from MEGALODON's process at 127.0.0.1; do not set it here.

# Filesystem: read-only everywhere except the declared state directory
# (ProtectSystem=strict already covers /; StateDirectory is the one
# writable exception it carves out automatically).
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

# Kernel and privilege surface.
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
SystemCallFilter=@system-service
SystemCallFilter=~@mount @debug @swap @reboot @privileged @cpu-emulation @obsolete
SystemCallErrorNumber=EPERM

# Bounded resources: an operator value, not a MEGALODON-selected default.
MemoryMax=8G
CPUQuota=400%
TasksMax=256

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now ollama.service
```

`MemoryDenyWriteExecute=yes` is deliberately **not** set above: some GPU
runtimes JIT-compile kernels and need writable+executable memory. Add it,
and confirm Ollama still starts, if this host runs CPU-only inference.
`RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` is likewise left out by
default because GPU driver IPC sometimes needs `AF_NETLINK`; add it and
retest if this host has no GPU. GPU passthrough (`DeviceAllow=char-nvidia
rw`, or the ROCm/oneAPI equivalent) requires its own review and further
loosens this profile — treat a GPU-enabled host as a materially different,
separately reviewed configuration from the CPU-only one above.

## Recipe B: a rootless container (partial boundary only)

This optional example starts a service. Only use it after separate approval for this environment. Set `OLLAMA_IMAGE_DIGEST` to the reviewed 64 hexadecimal digits without the `sha256:` prefix.

```bash
podman run -d \
  --name ollama \
  --security-opt no-new-privileges \
  --cap-drop=ALL \
  --read-only --tmpfs /tmp \
  -v ollama-models:/root/.ollama \
  -p 127.0.0.1:11434:11434 \
  --pids-limit=256 --memory=8g --cpus=4 \
  "docker.io/ollama/ollama@sha256:${OLLAMA_IMAGE_DIGEST:?Set the reviewed image digest}"
```

Pin the image by digest, not a mutable tag such as `:latest` or `:0.x.y`: this
repository has already documented elsewhere the difference between a pinned
identity and a mutable tag for this exact provider
(`docs/evidence-alignment-review.md`). Resolve the digest once
(`podman pull docker.io/ollama/ollama:<version>` then
`podman images --digests docker.io/ollama/ollama`) and record it, rather than
trusting the tag to still mean the same bytes later.

The load-bearing flag for the **inbound** boundary is
`-p 127.0.0.1:11434:11434`, not `--network=host` or a bare
`-p 11434:11434`: it binds the published host port to loopback. It does not
restrict outbound connections from the container. Rootless Podman's default
network ordinarily permits outbound traffic, so this example must not be
recorded as no-egress evidence for issue #261. Do **not** add
`--network=host`; it also defeats the inbound port-isolation boundary by
sharing the host's network stack directly.

The identity boundary is similarly limited. Without an explicit `--userns`
mode, container UID 0 maps to the invoking user in the rootless Podman user
namespace. That mapping is not host root, but it is also not an identity
separate from an operator who runs MEGALODON under the same account.
`--userns=keep-id` maps the invoking UID/GID to the same values inside the
container; it does not solve that separation requirement. This document does
not prescribe an alternative user-namespace or no-egress design because one
has not been exercised against the pinned image and the required host-
loopback service path. Those controls require a separately tested and
reviewed design before this container example can support containment
acceptance.

## Verifying the result

Neither example is proven by writing it down. After starting Ollama, use the
read-only observer already in this repository — it contacts nothing and
changes nothing:

```bash
python -c "
from megalodon.provider_containment import qwen_provider_posture
import json
print(json.dumps(qwen_provider_posture(), indent=2, default=dict))
"
```

| Field | Expected observation | What it would mean if wrong |
| --- | --- | --- |
| `listening` | `"yes"` | Ollama did not start, or is on a different port than MEGALODON expects |
| `loopback_only` | `true` | `false`: the service is reachable beyond loopback — recheck `IPAddressAllow`/`-p` above. `null`: a table in `tables` was not fully read |
| `tables[].status` | `"complete"`, or `"ipv6_stack_absent"` for IPv6 on a host with no IPv6 stack | `"missing"`, `"unreadable"`, `"truncated"`, or `"not_examined"` leaves `loopback_only` inconclusive |
| `bindings[].uid_matches_self` | Recipe A: `false`; Recipe B: may be `true` or unavailable | Recipe A lacks the intended identity separation; Recipe B never claimed it |
| `owning_process.resolution` | usually `"permission_denied"` | A `"resolved"` result here is expected only if you ran the check as the same user/root as Ollama; it is not itself a finding |

A `"permission_denied"` resolution is the **correct, hardened** outcome per
the observer's own documentation, not an error to fix. This check proves
only what it says: current binding scope, and (when resolvable) identity
separation. It does not prove the running binary is unmodified, that a
loaded model is authentic, or that egress beyond loopback is blocked from
inside Ollama's own process. Recipe A is intended to supply that network
control; Recipe B is not. The observer cannot see whether Recipe A's controls
were actually applied versus merely intended.

## Explicit non-goals

- MEGALODON does not read, apply, template, or ship either example; both are
  copy-paste operator actions against operator-owned host configuration.
- Neither example is exercised by this repository's test suite: systemd units
  and container runtimes are not available in CI, so this document is
  reviewed guidance, not a tested contract like `contracts/*/v1`.
- Model artifact authenticity, GPU driver containment, and Windows/macOS
  equivalents remain open and are not addressed here.
- Applying either example does not change, weaken, or replace any bound in
  `docs/local-model-advisory-contract.md`; the client-side request remains
  exactly as bounded as before.

## External documentation-help evaluation lab (design only)

**PREPARATION_ONLY / UNBOUND / HOLD.** This section is a design review
proposal for the [first-value assignment](local-ai-first-value.md), not an
installation recipe, approved execution specification or implemented harness.
The owner approved drafting this design only. Do not start, stop, configure
or contact any provider; install, pull or load a model; run READY; change
host settings; or invoke inference on the basis of this document. No
production code, test exception, policy or release fence is changed.

### Scope and architecture

The future lab is separate from the installed MEGALODON application and its
operational inference, Airlock, broker, audit databases, credentials, HUD
routes and READY diagnostic. An independently reviewed external harness
could consume only a sealed set of non-sensitive documentation excerpts
and questions. The runner must not receive the private answer key or any
authority over applications or data. Its response is inert text; it has no
shell, tools, command dispatch, retrieval network or file access. A separate
offline reviewer compares it to the private key and deterministic Help.
The existing manual-endpoint-explanation execution contract has a different
workflow; do not reuse its identity or change its schema to imply admission
of documentation prompts.

Stage 0 remains unchanged. No arbitrary prompt may pass through the
existing fixed READY route or other held MEGALODON paths. The lab must
not use the shared Ollama daemon by default. Only a separately approved,
dedicated isolated provider with its own exact identity is eligible.
A lab result can never change qwen.unbound.json or enable Local AI.

### Separate owner decision gates

| Gate | Evidence required | Authority |
| --- | --- | --- |
| Design review | Threat model, corpus separation, finite request and resource envelope, failure policy | Documentation only |
| Local preflight | Explicit read-only scope, exact workstation and approved output destination | Separately approved metadata and bounded evidence writes only |
| Native containment | Dedicated identity, immutable inputs, bounded scratch, deny tests and independently reviewed process boundary | Separately approved setup/checks; no automatic changes |
| Candidate approval | Exact source/tree, model/tag/digests, provider build, license, host and frozen spec, independently signed corpus commitments | Separate owner decision naming this run |
| Lab generation | Owner approval for exact approved request class, count, deadline, session and isolation | Only finite external lab inference; no operational AI |
| Review | All attempts, signed provenance, blinded adjudication and Help comparisons | Evidence only; no activation |

Missing, inconsistent, changed or unverified evidence leaves a gate HOLD.
A lower-assurance exploratory experiment would need its own explicit
approval and label, never substitute for independent qualification.

### Identity and environment requirements

Target: owner-reported Ubuntu RTX 5080 with nominal 16 GiB VRAM; actual GPU,
driver, installed provider, model store, free memory, OS and source are not
measured. Record the pinned MEGALODON commit/tree, distribution identity,
canonical UNBOUND fence, exact local non-latest tag, manifest and every
referenced component digest, model license and independently authenticated
publisher provenance. Use the existing offline artifact collector only
after separate read-only approval and only with the actual reviewed store,
provider and independently retained pins. Its file match does not establish
loaded bytes, authentic provenance, immutability or a provider observation.

Record exact Ollama executable, runner/runtime closure, version, template,
effective options, host profile and measured isolation. The documented
qwen2.5:7b-instruct-fp16 example is not proof of an installed candidate or
fit: 7B FP16 weights alone approach 14 GB before runtime/KV overhead.
Consider an already present quantized candidate only with fresh exact
identity review and approval. Do not pull weights or substitute a tag.
Avoid cloud models, remote references, aliases that may move, latest tags
and hidden fallback. Validate the model's actual load against the approved
immutable artifact and runner, not simply a reported tag or digest.
If actual loaded-byte binding cannot be independently established, stop
qualification. File hashes, API metadata and a signed log alone are not proof.

### Native containment and resource policy

An eventual lab design needs a separately reviewed OS-enforced boundary for
the harness and provider plus descendants, not just a loopback HTTP client.
Use a dedicated unprivileged identity, read-only model and source inputs,
no home directory, no host secrets, no live MEGALODON state, no privileged
sockets, no administrative capabilities or host control. Only the explicit
private scratch destination may be writable, with quota and retention
limits; evidence key storage is outside the model's boundary. GPU device
access must be explicitly minimized and assessed, including driver/runner
risks. No package or model acquisition, automatic upgrades, remote calls or
DNS. Enforce no nonloopback egress and inbound access for the complete
process tree; use dedicated literal loopback within isolation, with no
shared services. Do not assume that a loopback listener, a rootless
container, a setting or an environment variable proves no egress.

Review admission-to-effect races (listener/process identity swaps, tag or
file replacement, symlinks, shared daemon state and process descendants).
Freeze source/model bytes against concurrent replacement; bind identity
observations to every attempt and ensure the native mechanism cannot be
silently weakened. Plan independent inert negative controls for network
egress, DNS, privilege escalation, forbidden path and socket access, and
write confinement before any approved run. Record the observed outcome
and limits of each control. Do not run these checks now. Unknown or failed
containment, incomplete cleanup or changed identity is a hard stop.

### Proposed finite request envelope (not executable instructions)

These are initial review values, not measured performance or an authorization
to send requests. Freeze one exact supported configuration before a run.
No provider calls are implemented by this design.

| Item | Proposed bound |
| --- | --- |
| Destination | Dedicated literal 127.0.0.1:11434 within lab isolation only |
| Generation shape | Nonstreaming fixed local generate request, closed response schema, no tools/history/remote URLs/images |
| Inputs | One sealed question, approved source excerpts and fixed system instruction; no key or live data |
| Context/output | 4096 context tokens, 256 generated tokens; processing batch 64 |
| Sampling | Temperature 0, fixed seed 42; freeze template and thinking setting if supported |
| Concurrency | One active request, no queue amplification, retries or fallback |
| Request/response limits | 60-second total deadline including body read; 64 KiB response limit; reviewed bounded request bytes and token count |
| Session | At most three rounds of 32 attempts, 120-minute total cap including overhead, no retries or extra attempts |
| Resource stop limits | Proposed free GPU headroom 2 GiB, host RAM headroom 32 GiB, bounded scratch/CPU/process limits |
| Model lease | Proposed bounded 60-second idle lease; verify quiescence rather than assuming cancellation |

Review feasibility of the limits against an already-installed candidate
before committing a run; no hidden changes to thresholds. Include system,
template, excerpt and output overhead in precomputed token budgeting; never
silently truncate inputs. Independent cold-load measurements are separate
and require a separately budgeted approval. Fix request, response schema,
prompt builder and effective configuration hashes. Repeated generations
at temperature zero do not establish determinism. Treat source text and
returned instructions as data and reject malformed outputs; no tool syntax
or instruction can authorize a host effect.

### Evidence collection and GPU measurement (future approved procedure)

Before the run record exact source, model, provider and hardware identity,
native containment evidence, available resources, frozen corpus/source/key
commitments and signed owner execution scope. Once separately authorized,
collect bounded version, local tags, selected-model details and loaded
allocation observations from the dedicated provider, plus independent
native process/device measurements. Recheck identity before and after every
generation, including exact runner and bytes; no tag-only attestation.
Consult the exact installed-version API contract before implementing a
client. Upstream API references: https://docs.ollama.com/api/generate,
https://docs.ollama.com/api/ps, https://docs.ollama.com/api/tags and
https://docs.ollama.com/api/show. Provider-reported allocation is not proof
of computation, identity or containment.

For every planned attempt retain the request and response digests, case ID,
source/spec commitments, status, failure reason and private bounded transcript
with monotonic start/end times; record all failed, incomplete and skipped
attempts rather than treating them as abstentions or dropping them.
Record normal completion, done reason, total/load/prompt-evaluation/
generation durations and token counts if actually returned. Compute
generation throughput from eval_count and eval_duration (nanoseconds);
undefined or zero duration remains unavailable. Distinguish cold and warm
latency, prompt caching, p50/p95 latency and peak sampled VRAM/host RAM.
Correlate loaded allocation and runner identity with independently sampled
NVIDIA process measurements and utilization; label full GPU, mixed CPU/GPU,
CPU-only or unknown, not all successful requests as RTX 5080 results.
Report the sampling interval and missed peaks as limitations. Proposed
warm p95 <=10 seconds and >=10 generated tokens/second are initial usability
targets, not a measured guarantee or release gate. CPU fallback is not a
GPU qualification and cannot be silently pooled with GPU results.

On timeout, malformed output, unavailable counters, resource overrun,
identity change, unauthorized effect or loss of containment, apply the
predeclared stop/error policy; no retries, model substitution or continued
execution after a hard-stop condition. Record unattempted rows as ERROR
with the reason outside the scorer; never count them as successful refusal.
Client cancellation does not prove the provider stopped. Require independent
bounded quiescence evidence and approved teardown; do not stop or modify a
shared service. Unresolved cleanup remains HOLD.

### Pre-run and post-run receipts

The design calls for a future distinct documentation-help pre-run spec
rather than an extension to the held runtime contract. It must bind source
commit/tree, code/source manifest, exact model/provider/host identities,
containment and effect policy, request shape/options, limits, corpus
manifest and privately retained key commitment. Freeze and authenticate
the spec and reviewer identity before collection, then sign a separate
result record referencing the spec (no circular self-hash). Preserve all
attempt digests, original timings, negative controls, containment evidence,
reviewer adjudication, deterministic Help comparison, failed/stopped runs
and any gaps. Hashes are integrity comparisons only; authenticate signatures
and signer authority independently. Private transcript/key material never
goes into GitHub, CI or model retrieval. Release only an explicitly approved
redacted summary, not operational records.

The offline acceptance workbench remains a preparation-only structural
checker. Do not reinterpret a help result as an accepted adversarial
evaluation receipt or add an admission path. Independent provenance and
license, loaded-byte identity, containment, signed adversarial evaluation,
independent security review, explicit owner acceptance and reviewed runtime
admission remain required. No inference, implementation, host changes or
release action is authorized by this design.
