# Stage 0 evidence consolidation — December 28, 2026 (CT)

**HOLD / DENY / UNBOUND.** This is a historical baseline and a review handoff
for a synthetic-only draft, not a runtime admission gate. See the
[register](plans/stage0-evidence-20261228.json), [#750](https://github.com/bartytime4life/MEGALODON/issues/750)
and the [December 22 Airlock snapshot](plans/qwen-airlock-20261222.json).
All eight acceptance items remain open.

## Inspected baseline

- [Commit 78b373e](https://github.com/bartytime4life/MEGALODON/commit/78b373e45109d903c99ea0851ea4bff1c6645158),
  tree `4257c9151671a50d34dd730a0b09c28618e811dc`.
- [Qwen zero-effect acceptance](https://github.com/bartytime4life/MEGALODON/actions/runs/52435422960)
  and [Stage 0 package projection parity](https://github.com/bartytime4life/MEGALODON/actions/runs/52435422855)
  succeeded. The Qwen job's source and installed projections each recorded
  1,118 passed, one skipped (core-file control unavailable), 1,300 passing subtests.
  The compared package had 591 files. Individual receipt parity remained NOT_RUN;
  the separate scoped fixture-parity comparison reported equivalence.
- The named Python attribute tripwire scope reported zero guarded calls in
  444 guard scopes and two positive control scopes per projection. The receipt
  recorded applied seccomp; it did not record a whole-process or native tripwire
  total (`tripwire_counts: null`). Imports, setup, unguarded phases, other
  tests, captured aliases and native code are outside that count.
- [Full CI](https://github.com/bartytime4life/MEGALODON/actions/runs/52435422911)
  was still pending at inspection. Do not transfer the baseline results to
  the draft head; fetch its own workflow runs.

## Qualification work

| Lane | Proposed synthetic regression | Limit of evidence |
| --- | --- | --- |
| TShark | Exact record cap, repeated smaller-cap refusal, restored success using stubbed analyzer output | Native binary identity and execution NOT_RUN |
| Zeek | Both completed JSON and TSV fixtures; exact cap, repeated refusal, restored receipt | #445 archive-to-binary and same-build evidence unresolved |
| Suricata | Empty completed EVE refuses twice; valid input restores prior equivalent result | Producer identity, native qualification NOT_RUN |
| Stage 0 CLI | Mail, mail check, authentication review and web review refuse before ordinary parsing | Not a whole-process or all-entry-point proof |
| Qwen | Historical snapshot and denominator consistency | No model invocation, provider contact, or observed outcomes |

The Live PC/resource session tool is a separate non-Stage-0 workflow; it is
not an admitted Stage 0 CLI path. Do not run it or infer it is contained by
the CLI latch. No private inputs, live captures, payload-derived digests,
native binaries, models or workstation operations are required for these
tests. Fixture creation in disposable test directories is not operational
persistence.

## Airlock evidence gaps

The December 22 packet is unchanged: 28 synthetic expected-only cases
(2 ANSWER, 1 ABSTAIN, 13 DENY, 12 ERROR). The recorded values are not observed
model results. Seven groups lack evidence: owner freeze/signing, authenticated
model provenance, loaded runtime bytes, model execution evidence, provider
containment, independent security review and owner acceptance. All remain
null. Keep #732 staging and #1419 offline comparison separate. Do not bind
the candidate as a consequence of this draft or successful CI.

The register maps every missing group to the required artifact and reviewer
role. Actual artifact references, exact runtime identity and reviewer identity
are all null; the model-execution group is NOT_RUN and the other groups are
NOT_RECORDED. This is a qualification handoff, not permission to collect
those observations. Native or provider-related work needs a separately
authorized plan.

## Dependency and performance review

- #1806/#1807 overlap Windows session/history work. #1809 covers interrupted
  sessions and Linux HUD resource handling. Do not duplicate or stack these
  changes without comparing current heads and reviewer decisions.
- #1810/#1813 overlap log interpretation/reporting; no engine or reporting
  changes in this draft. #1726 device-specific local receipt recovery remains
  a separate evidence gap, and #1725 representative labels/loss evidence is
  still unresolved.
- Author-reported prior #1809 synthetic repeated-peer workload (4,000 sockets,
  ten peers) median 15.981 to 3.170 ms; distinct-peer control 16.615 to 16.198 ms.
  Prior #1807 synthetic repeated-peer Windows workload 3.907 to 0.681 ms;
  distinct IPv6 6.669 to 6.089 ms and SQLite read 1.272 to 1.819 ms. These are
  historical draft-author measurements, not a current-head, native or
  independent measurement. No performance improvement is claimed by this draft.
- #974 isolated VM remains a proposed HOLD. Do not treat a passing synthetic
  suite as OS isolation, native qualification, or operator acceptance.

## Review sequence

1. Check exact draft source and package CI, including fixture regressions.
2. Reconcile colliding PRs and review Stage 0 entry-point scope independently.
3. Record unresolved producer, containment and receipt evidence separately.
4. Record an independent exact-head review and a distinct owner disposition.
   No merge, release, deployment, installation, operator acceptance, model
   execution, detector/response action or host authority follows from this packet.
