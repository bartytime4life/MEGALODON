# M06 isolated VM review packet

**Proposal `m06-vm-20261220-b` / PROPOSED_HOLD · December 20, 2026 CT.**
This is an incomplete paper proposal with no execution authority. The owner
selected a dedicated isolated VM environment for planning. No exact native
plan decision has been recorded.

The [versioned inventory and proposed limits](plans/m06-isolated-vm-20261220.json)
are the data source for this packet. No application module consumes that JSON.
It contains no launch commands, granted intent or authenticated decisions.
[Plan #974](https://github.com/bartytime4life/MEGALODON/issues/974) remains open.
The [M06 guide](lab-gateway-response.md) retains the complete gate sequence.

## Repeatable offline consistency check

From a development checkout or extracted source distribution, run:

```bash
python tools/check_lab_vm_review_plan.py
```

The development tool reads the selected review JSON only. `--plan FILE` selects
another paper-review file; names and URLs inside it are never opened. The
unchanged retained proposal has SHA-256
`beeb9bd9c819e44f78c7cab5577fe0b213421197608264f0a69886f3a8c1c834`.
The checker supports this version's incomplete review state: six component
records with unknown support, the recorded predecessor scope, unrecorded
decisions, false authority and eight missing-evidence groups. A completed plan
or a new review format needs a separately reviewed checker revision.

Checks cover closed fields and types, declared source/change bindings, the
two-link guest/interface graph, unique documentation-subnet addresses and local
unicast MACs, guest resource totals and phase time inside the proposed wall
budget. Input is limited to 64 KiB of UTF-8 JSON, 4,096 value nodes, depth 16,
64 entries per object/array and 1,024 characters per text value. Duplicate keys,
non-integer numbers and malformed or inconsistent metadata are refused.

A consistent result exits zero with `CONSISTENT_PAPER_REVIEW_HOLD`, the selected
JSON digest, `execution_ready=false` and `authority_granted=false`. A refusal
exits nonzero with a fixed code and schema location, without echoing notes or
file paths. A changed digest still needs review; this result cannot carry a
prior decision forward. The tool never verifies the named artifact bytes,
publisher provenance, live issue states, support or the truth of free-text
claims. Its regular-file read and in-process no-effect tests are not a hostile
filesystem sandbox. It has no application admission consumer, launcher,
resource enforcement, sensor, traffic or host-action path.

## Source and observation basis

The frozen proposed application source is the main snapshot
`0419317edf270f4ce96f491fa54128c9b088713e`, tree
`698683cc8bed95848602a99279e59029f3e2e4a5`. The local 0.2.0 wheel was built
from candidate `f418ce618a17bbb47ea8f2b032633a084ff8f4ce`, whose tree is
identical. Its 56 component-review tests passed in an isolated wheel install;
that does not qualify a guest installation or release. Source integration and
[PR #1655](https://github.com/bartytime4life/MEGALODON/pull/1655)'s checks do not
supply the independent/owner decisions required below.

Later repository changes do not silently replace that artifact. The review
branch may include newer source changes, while this experiment candidate stays
pinned. Choosing another application build requires a revised packet and review.

The November 30 proposal `m06-vm-20261130-a` remains unchanged, SHA-256
`302e95a25804f0a7bd430bdf399116176ec006734bbacbc274b63ceb68d4dee4`.
This revision preserves its historical status. No decision carries forward.

A December 20 CT read-only observation rehashed the local candidate files.
File identity was stable across each read. It did not execute QEMU, parse or
mount the image with a native tool, boot firmware, start a guest or query a
sensor. Installed-package database values are local observations, not
independent publisher provenance. The packet records the observation times,
full digests and missing evidence in JSON without owner directory names.

| Component | Available identity | Remaining review |
| --- | --- | --- |
| Application | 0.2.0 wheel, source/tree and full artifact digest | Exact release packet, guest configuration/dependencies and compatibility |
| Hypervisor | QEMU 10.2.1; installed package revision changed from `1:10.2.1+ds-1ubuntu3.3` to `1:10.2.1+ds-1ubuntu3.4`; binary digest also changed | Independent package provenance, machine/accelerator compatibility, exact configuration and loaded identity |
| Firmware | Proposed SeaBIOS 1.17.0 candidate; retained file digest still matches December 1 | Independent package provenance, boot compatibility and loaded identity |
| Guest image | Retained Ubuntu 24.04 amd64 image and 664-row publisher inventory still match their pinned bytes | Complete format handling, security/package freshness, rights review and later guest state |
| Sensor | Proposed Zeek 8.0.10 archive/profile metadata under [#445](https://github.com/bartytime4life/MEGALODON/issues/445) | `HOLD_LEGACY_SHA1`, archive-to-binary chain, guest binary/dependencies/configuration and qualification |
| Corpus | Fixed [lab-traffic/v1](../contracts/lab-traffic/v1/README.md) manifest and five project-generated files | Reviewed native traffic mechanism, accounting, labels, thresholds and observers |

Every component's current maintenance-support state is **unknown**. Fallbacks
defer use and return changed inputs for review. A matching firmware or image
digest does not establish maintained software, current security, or a loaded
runtime. The image's publisher-signature observation is retained from December
1; it was not freshly reverified. Its `current/` URL is mutable. Any later
different bytes require a new proposal; no download or silent refresh is
selected here.

The QEMU and application changes already prevent reuse of the old proposal's
metadata. The [component withdrawal exercise](../contracts/lab-component-review/v1/README.md)
explains the discussion rule. It does not authenticate this real inventory or
turn support assertions into acceptance.

## Proposed topology

Three disposable guests have exactly four experiment interfaces across two
separate paired Unix-stream Layer 2 links:

```mermaid
flowchart LR
  S["Source<br/>192.0.2.10/24"] --- L["Left pair"]
  L --- G["Gateway / sensor<br/>192.0.2.1/24<br/>198.51.100.1/24"]
  G --- R["Right pair"]
  R --- D["Destination<br/>198.51.100.10/24"]
```

The JSON pins proposed MAC addresses and pairings. The gateway alone has two
experiment interfaces. Gateway-guest forwarding would need an exact later
decision and configuration; nothing is enabled by this proposal. Unix-stream
links transport virtual Ethernet frames; they are not a PCAP replay adapter.

The design excludes host TAP devices, bridges, NAT/user-network backends,
uplinks, port forwarding, DNS forwarding, shared folders, clipboard, guest
agents, inherited credentials and USB/PCI passthrough. Owner settings,
evidence, model stores and application sockets are outside the proposed lab.
Management is through local serial consoles. The exact descriptors and guest
bootstrap/network/routing configuration remain unselected.

No IPv6 default route is proposed. Link-local, multicast, neighbor/router
advertisements, DNS and guest-to-host paths still need explicit native
isolation evidence. A routing diagram or QEMU switch is not whole-program OS
containment. Exact process/filesystem/network confinement and loaded identities
must be reviewed before any start. Stage 0 progress under
[#750](https://github.com/bartytime4life/MEGALODON/issues/750) does not supply
these VM-specific receipts.

## Proposed resource and time limits

These are review choices. Their enforcement has not been implemented,
demonstrated or accepted.

| Guest | vCPUs | RAM | Virtual overlay capacity |
| --- | ---: | ---: | ---: |
| Source | 1 | 1,024 MiB | 8 GiB |
| Gateway | 2 | 2,048 MiB | 16 GiB |
| Destination | 1 | 1,024 MiB | 8 GiB |
| Total | 4 | 4,096 MiB | 32 GiB |

The proposed outer limits are four host CPU-core equivalents, 6,144 MiB charged
memory, 128 processes/threads, a 48 GiB physical workspace cap and at most
64 MiB of logs per guest. Virtual disk capacity, physical allocation, charged
memory and guest RAM are distinct quantities. Host capacity and feasible
enforcement remain unverified. No privileged resource-control setup is
authorized.

A future authorized run has a proposed **900-second total wall budget**.
Boot gets 300 seconds in total across guests; isolation review, passive,
alert-only and cleanup phases each get 120 seconds. The 780-second phase
sum leaves 120 seconds of slack inside the outer budget. A named independent
supervisor and stop path must enforce the outer deadline. No supervisor or
resource-control configuration is supplied here.

The packet ceiling remains 30,000 packets. This is a proposed ceiling, not a
generated workload or expected count. Model calls, guest prevention actions
and host network/firewall mutations have a limit of **zero**. Later phases
must stop on missing evidence, isolation failure or expired budget. A cleanup
failure remains a failed/held outcome even if earlier observations succeeded.

## Finite input and measurement boundary

The fixed corpus contains 23 uniquely constructed packets in two full
controls. Five views contain 39 complete records and one partial record; the
three derived views reuse the ordinary control and are not independent trials.
The truncated PCAP is for a future reviewed offline admission/refusal check.
Do not presume it can be transmitted as traffic.

These first-party, header-only fixtures have project-declared Apache-2.0 rights
and documentation addresses. They contain no owner capture or application
payload. They supply neither native replay nor a traffic generator. A complete
later plan must identify its finite native mechanism and exact input/output
digests, observer vantage points, admitted/refused/lost populations and actual
time windows.

Native labels and alert/availability thresholds are **unselected**. Known
omissions in a constructed view are not measured capture loss. No operational
efficacy, false-positive rate, production latency or representative attack
accuracy can be inferred. No capture, replay or analyzer is run to fill those
gaps under this paper-review scope.

## Predecessor decisions

The JSON retains issue states and their source-update times as observed
December 20 CT. An open or closed issue and a successful CI run are separate
from an accepted same-candidate receipt.

| Gate | Required or unresolved disposition |
| --- | --- |
| M02 telemetry | [#445](https://github.com/bartytime4life/MEGALODON/issues/445)'s exact producer is required. [#1418](https://github.com/bartytime4life/MEGALODON/issues/1418)'s representative-accuracy applicability needs a documented scope decision; fixture counts cannot waive it. |
| M03 Linux release | [#1253](https://github.com/bartytime4life/MEGALODON/issues/1253)'s candidate packet, installed recovery and independent/owner decisions remain open. A local wheel alone is insufficient. |
| M04 offline boundary / AI | [#750](https://github.com/bartytime4life/MEGALODON/issues/750)'s isolation and already-admitted-work dispositions remain required. No model operation is proposed; applicability of [#732](https://github.com/bartytime4life/MEGALODON/issues/732) and [#1419](https://github.com/bartytime4life/MEGALODON/issues/1419) needs an explicit owner predecessor decision. |
| M05 platforms | Only Linux x86-64 guests are proposed. [#1254](https://github.com/bartytime4life/MEGALODON/issues/1254)'s platform receipts or a documented scoped predecessor decision remain separate; this packet grants no exclusion. |
| M06 preparation | [#973](https://github.com/bartytime4life/MEGALODON/issues/973)'s independent review/separate synthetic disposition and [#974](https://github.com/bartytime4life/MEGALODON/issues/974)'s complete-plan decision remain unrecorded. |

No predecessor is silently waived. An owner may later record a scoped
predecessor decision with its evidence and limits; this proposal does not make
that decision. Models remain operationally UNBOUND, and the existing owner
application is not an experiment guest or a source of lab data.

## Recovery design for later review

| Stage | Evidence needed |
| --- | --- |
| Preflight | Refuse existing/non-private run roots, unknown artifacts/configurations, missing confinement, budgets or decisions. Pin the clean guest snapshot and every input first. |
| Storage | One fresh disposable overlay per guest over the read-only base. No owner-data mounts. Enforce physical allocation and log limits; a sparse disk alone is not enforcement. |
| Emergency stop | An independent finite supervisor must identify and stop only experiment-owned resources. No owner-service stop or host network/firewall change is included. |
| Teardown | Account for guests, processes, descriptors and storage. Remove only proven run-owned state after bounded evidence review; preserve foreign state. |
| Reconciliation | Verify clean guest baseline and unchanged owner listener/service/package/settings identities. Record partial or failed cleanup explicitly and retain HOLD. |

These are required design properties, not implemented recovery behavior.
Isolation, supervision or recovery failure stops later phases and requires a
separate owner recovery decision. A dependency returning or an old filename
reappearing cannot resume the experiment or restore a previous approval.

## What must be completed before an execution decision

The JSON's `missing_before_owner_execution_decision` list retains the eight
blocking groups: predecessor/synthetic decisions; qualified sensor and guest
bundle; hypervisor/firmware provenance and loaded-identity plan; image
handling/freshness/rights; exact guest networking and transport; finite native
traffic/measurement choices; enforced confinement/budgets/recovery; and the
complete proposal's commit/digest plus exact owner decision.

A later decision must identify the named person, decision time, exact
application artifacts/source/configuration, proposal commit and JSON digest,
applicable predecessor receipts, permitted operations and limits. A merge,
support label, hash or `operator` string cannot supply that decision. Changes
to a component, configuration, support statement, corpus, limit or scope return
the entire packet for review and a new exact decision.

[#975](https://github.com/bartytime4life/MEGALODON/issues/975) requires independent
native isolation, passivity and alert-only observations and owner acceptance.
[#976](https://github.com/bartytime4life/MEGALODON/issues/976)'s bounded prevention
is outside the proposed first scope: its action limit here is zero. It needs
accepted earlier receipts and another exact decision with native
withdrawal/expiry/ownership/restart/reconciliation evidence. The synthetic
mock cannot establish those properties.

Keep all four M06 issues and the milestone on their existing terms until their
own evidence and dispositions exist. This packet is ready for paper review;
it is incomplete for execution approval.
