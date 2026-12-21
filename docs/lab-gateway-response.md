# M06: lab gateway and bounded response

**Current disposition: HOLD.** The owner selected a **dedicated isolated VM
lab** on November 30, 2026. That selects the plan, without authorizing VM
creation, native sensor execution, forwarding, firewall changes or installation.

The [milestone](https://github.com/bartytime4life/MEGALODON/milestone/6)
requires predecessor acceptance and a new owner authorization. Its empty issue
list at the initial readback was a tracking gap. It was not evidence that the
milestone had no work remaining. The description expressly excludes
detector/model/HUD/automation-created intent, automatic enforcement, production
canaries and host mutation as implied milestone authority.

Acceptance now has explicit tracking: [synthetic lifecycle #973](https://github.com/bartytime4life/MEGALODON/issues/973),
[predecessors and owner lab plan #974](https://github.com/bartytime4life/MEGALODON/issues/974),
[passive and alert-only lab #975](https://github.com/bartytime4life/MEGALODON/issues/975),
and [bounded prevention #976](https://github.com/bartytime4life/MEGALODON/issues/976).

Repository basis for this work:
[`main@b15277d8`](https://github.com/bartytime4life/MEGALODON/commit/b15277d8e73784b1ab236b8ee163699c7800c0d6).
M01 was closed at readback; M02–M05 remained open. Their issue counts do not
establish their exit criteria. The [current-state map](current-state.md),
[#445](https://github.com/bartytime4life/MEGALODON/issues/445), and
[#750](https://github.com/bartytime4life/MEGALODON/issues/750) retain producer,
release-candidate, model and OS-isolation limits. M06 cannot waive them.

## Proposed discussion exercise

The [supplier withdrawal scenario](open-source-review.md#discussion-exercise)
can be reviewed on paper. Identify the exact software subject, stale decisions
and missing receipts. Keep the exercise outcome separate from every native
checkbox below. It requires no VM and authorizes no execution.

## Deliverable and gate map

| Gate | This change supplies | Evidence still required |
| --- | --- | --- |
| Predecessors | Fresh GitHub and coordination-log readback; explicit dependency map | Exact-candidate disposition of applicable M02–M05 exit criteria, including qualified producer and supported isolation evidence |
| Passive sensor | Existing source contracts and the VM topology below | Selected native sensor identity/configuration, topology visibility, provenance, loss/asymmetry and bounded replay receipts |
| Operator intent | Closed synthetic input, documentation targets, no generated intent path | Authenticated operator identity, separate per-action approval, exact target/duration binding, revocation and replay protection at actual admission |
| Mock lifecycle | In-memory expiry, withdrawal, crash-boundary replay, no reapply, ownership-conflict cases, with exact-tree source and packaged checks | Independent review, owner disposition and native durability evidence |
| Alert-only VM lab | A bounded plan and evidence requirements | New owner-approved plan; retained native sensor/observer evidence and false-alert/availability observations |
| Bounded prevention | Mock cleanup and ownership invariants | A separate exact-scope owner decision after alert-only acceptance, native timeout/rollback/reconciliation and blast-radius evidence |

The [scenario and receipt contract](../contracts/lab-response/v1/README.md) is
**▽ Synthetic**. The standalone runner uses no host backend, subprocess,
network, database, model, service or timer. No production module consumes its
intents or receipts. It grants no host, firewall, response-engine, model,
detector, installation, release or deployment authority. An `operator` string
in JSON is not authenticated human approval.

The existing response engine and explicitly invoked host actions have their
own [guards and lifecycle](response-engine.md). Their presence, configuration
or execution does not satisfy M06's operator-intent or lab-acceptance gates.
This change connects none of them to the mock.

## December 1 preparation and evidence

The mock lifecycle merged in [#977](https://github.com/bartytime4life/MEGALODON/pull/977)
and the fixed synthetic traffic corpus merged in [#995](https://github.com/bartytime4life/MEGALODON/pull/995).
Their recorded source and packaged tests cover controlled inputs and expected
outcomes. Derived traffic views reuse the same underlying cases.
The [plan checkpoint](https://github.com/bartytime4life/MEGALODON/issues/974) also records
matched Ubuntu image bytes and publisher package inventory. The firmware
candidate, guest sensor and dependency provenance, resource limits,
predecessor dispositions and approved native execution remain held.

[#445](https://github.com/bartytime4life/MEGALODON/issues/445) records a valid archive signature
against the observed Zeek release key. The SHA-1 policy disposition and
archive-to-binary provenance remain open. The scoped Linux x86-64 status
filter in [#997](https://github.com/bartytime4life/MEGALODON/pull/997) is progress on [#750](https://github.com/bartytime4life/MEGALODON/issues/750).
The proposed lab still requires separate isolation evidence and authorization.

## Proposed isolated VM topology

The versioned [VM review packet](lab-vm-review-plan.md) brings the proposed
component inventory, two-link topology, limits and missing decisions together.
It records changed local QEMU bytes and the retained image/corpus pins, with
support and provenance gaps explicit. It is an incomplete paper proposal;
no execution or predecessor acceptance follows from its presence.

Use three disposable guests: a traffic-source VM, a gateway/sensor VM, and a
traffic-destination VM. Put source↔gateway and gateway↔destination on separate
isolated virtual switches. Give the gateway exactly those two experiment
interfaces. Do not attach experiment interfaces to a physical bridge, a NAT
network, the host's LAN, VPN, owner service or production address space.

Use the hypervisor's local console for management. Disable shared host folders,
clipboard integration, inherited credentials and guest access to owner evidence,
settings or model stores. Snapshot the clean guests and retain their image,
configuration and package digests before a finite run. This is a proposed
configuration, not a claim that a VM sandbox is already deployed or immutable.

Libvirt's [network definition](https://libvirt.org/formatnetwork.html#connectivity)
supports an isolated network with no `forward` element, but the host can still
participate through its bridge. Therefore absence of forwarding alone is not
enough: the separately approved topology must also prove guest-to-host, IPv4,
IPv6, DNS and physical-uplink isolation. No host network commands are prescribed
or executed by this change.

## Finite acceptance sequence

The [component withdrawal paper exercise](../contracts/lab-component-review/v1/README.md)
compares two bounded, fictional dependency plans and prior mock-record bindings.
It makes same-name digest changes, withdrawn support and unknown evidence
visible for discussion. It follows no reference and grants no action or record
reuse authority. This prepares the written component review; it cannot satisfy
predecessor, native isolation, authenticated operator or owner acceptance gates.

The [finite offline traffic corpus](../contracts/lab-traffic/v1/README.md)
prepares a header-only TCP control, controlled SYN fanout and known omission/
truncation views with digest-bound packet ledgers. Its check/generation tools
never capture, replay or start a native sensor. It is a reviewable synthetic
input for the later sequence; native traffic generation, replay and acceptance
remain separately gated.

1. **Admit the plan.** Record the candidate commit/tree, applicable predecessor
   receipts, owner-selected hypervisor/images/sensor, exact interfaces and
   addresses, permitted operations, finite duration/resource budget, data rights,
   teardown and emergency recovery. Record the separate owner decision. A merge
   or successful check is not this decision.
2. **Prove passivity.** With response absent, replay a bounded privacy-reviewed
   corpus and negative controls. Retain producer/configuration hashes, source
   counts, admitted/refused/lost records and observation windows. Compare the
   sensor's view with independently known traffic, including asymmetry and loss.
3. **Run alert-only.** Exercise identical traffic with response still absent.
   Retain alert workload, known labels, missed events, ordinary traffic and
   resource/availability observations. Choose acceptance thresholds before the
   run; synthetic cases cannot estimate production accuracy.
4. **Review bounded prevention separately.** Only after steps 1–3 have accepted
   receipts, request a new exact-scope decision for one guest-only target and a
   short expiry. Prove explicit operator admission, idempotence, withdrawal,
   process restart, missing/foreign rule handling, backend timeout while the
   manager is stopped, clock changes and failed reconciliation. Retain native
   observations and independent review. The mock implements no native adapter.
5. **Restore and reconcile.** Prove experimental owned state is gone without
   deleting foreign state, traffic returns, guest snapshots are restored and
   the host's listener/service/configuration identities remain unchanged.
   Keep unresolved outcomes on HOLD. Obtain the exact-candidate owner disposition
   before considering the milestone complete.

## Evidence limits and research

The fixture corpus tests known state-machine invariants. It supplies neither a
sample of deployed attacks nor a denominator for effectiveness, latency,
false-positive rate or reliability. Report exact scenario outcomes and refused
inputs, without efficacy scores. A hash binds bytes; it does not authenticate
their collector. A simulated restart proves no durable filesystem boundary.

Targets use [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737)'s three
documentation-only IPv4 ranges. Native backend timing and rollback need their
own measurements; [nftables element timeouts](https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts)
describe a backend mechanism, not acceptance of a MEGALODON implementation.

SciSpace research identified two relevant design precedents:
[NetRevert](https://scispace.com/papers/netrevert-rollback-recovery-in-sdn-3yaxe2afzp)
studies consistent network-wide rollback, and
[FortNOX](https://scispace.com/papers/a-security-enforcement-kernel-for-openflow-networks-2si2es4v42)
studies authorization and conflicting rule reconciliation. They motivate
separating intent, ownership and recovery in the experiment. Neither evaluates
this code, this VM plan, or a MEGALODON deployment.
