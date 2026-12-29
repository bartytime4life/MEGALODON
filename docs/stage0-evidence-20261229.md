# Stage 0 evidence follow-up — December 29, 2026 (CT)

**HOLD / DENY / UNBOUND.** Historical review handoff, not a runtime gate.
The [machine-readable follow-up](plans/stage0-evidence-20261229.json) preserves
the [December 28 register](plans/stage0-evidence-20261228.json) and the
[December 22 Airlock packet](plans/qwen-airlock-20261222.json) without edits.

## Integration readback

- [#1816](https://github.com/bartytime4life/MEGALODON/pull/1816) closed unmerged.
  Its exact-head CI failed lint (`RUF043`) and one trap-trail test in each
  source and wheel suite; the Qwen and scoped projection workflows passed.
- [#1825](https://github.com/bartytime4life/MEGALODON/pull/1825) consolidated
  the evidence and fixtures through #1823. Its merge commit
  [966d47c0](https://github.com/bartytime4life/MEGALODON/commit/966d47c0d90c9f8f4e0bbc479e1bfe166b067543)
  passed [full CI](https://github.com/bartytime4life/MEGALODON/actions/runs/52557557672):
  18,897 source tests and 18,874 wheel tests passed (148 and 167 skipped,
  respectively; 1,780 passing subtests each).
- Readback on the inspected main found seven of the nine #1816 file blobs
  unchanged, and two reconciled paths (`MANIFEST.in` and
  `tests/test_offline.py`). The historical register, Airlock packet link,
  CLI and analyzer regressions survive; the TShark regex is raw and anchored.
  The earlier overlap is resolved by consolidation, not by merging #1816.

## Exact inspected main

[Commit baf95009](https://github.com/bartytime4life/MEGALODON/commit/baf950090bf823682fc70e2e38694e702cc5c76a),
tree `1b84fc51fc6c7639fda7a4ffe33906fd7051cfc2`.

- [Qwen zero-effect](https://github.com/bartytime4life/MEGALODON/actions/runs/52596752151):
  both source and installed receipts report 1,122 passed, one skipped,
  no failures/errors, and 1,300 passing subtests. The skip was a missing
  positive-control core file on the runner; absence proves nothing.
- [Package projection parity](https://github.com/bartytime4life/MEGALODON/actions/runs/52596752141)
  passed; the separate Qwen scoped source/installed comparison covers 598
  package files. Individual receipt parity is still NOT_RUN.
- Each named Python guard projection has 444 guarded scopes and two positive
  control scopes, with zero guarded calls. Seccomp was applied in the
  workflow. Whole-process/native counts remain null; imports, setup,
  unguarded phases, other cases, captured aliases and native code are excluded.
- [Full CI](https://github.com/bartytime4life/MEGALODON/actions/runs/52596752179)
  and [CodeQL](https://github.com/bartytime4life/MEGALODON/actions/runs/52596752220)
  were queued at inspection. Earlier merge-commit results do not qualify this
  newer tree. The new draft will need its own exact-head results.

## Next completed-file control

TShark and Zeek already have exact-cap/refusal/recovery controls. Add the same
contract for Suricata's completed synthetic EVE metadata, covering a final
newline and a complete final JSON record without a newline. A test-local
cap of two permits exactly two records; a cap of one refuses twice with
`RECORD_LIMIT`; restoring the cap gives the same immutable batch and receipt.
Named guards forbid network, subprocess, database and background thread
creation during each read. This neither changes the production limits nor
authorizes an analyzer, live capture or durable publication.

## Remaining gates

All eight [#750](https://github.com/bartytime4life/MEGALODON/issues/750)
criteria remain open. The Airlock retains 28 synthetic expected-only cases,
not observed model outcomes; seven evidence groups remain null. Native Qwen,
TShark, Zeek and Suricata lanes remain NOT_RUN. Independent exact-head
security review and separate owner acceptance remain NOT_RECORDED.

#445 producer qualification, #974 isolated-VM planning, #732 model staging,
#1419 offline scoring, #1725 representative labels and #1726 device receipt
reproduction are separate unresolved work. The newer installed-runtime
enforcement changes are outside this fixture-only scope; neither their merge
nor a scoped Stage 0 pass grants host authority. No owner-host action,
provider contact, model lifecycle, background task, release, installation,
deployment, or operational promotion is authorized by these records.

Review exact draft CI first, then the scoped evidence and unresolved group
artifacts; obtain independent review and a separate owner decision.
