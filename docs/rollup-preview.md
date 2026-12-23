# Preview a missing packet summary on Linux

Use this only for a protected, nonlegacy packet segment marked complete whose summary is absent. The preview accepts one local catalog ID. It cannot select a custom path, apply a repair, change retention or publish a replacement. Keep the original protected.

From a reviewed checkout or extracted preview kit, in an ordinary desktop terminal, run the following. Enter the 32-character lowercase hexadecimal source ID when prompted.

```bash
read -r -p 'Protected source ID: ' segment
"${XDG_DATA_HOME:-$HOME/.local/share}/megalodon/current/venv/bin/python" -IB tools/preview_rollup.py "$segment"
```

The sibling megalodon_tester.py and installed package are required. Use a trusted private directory. The program writes an aggregate JSON receipt to standard output. It includes the local segment ID and package fingerprint. Keep it private.

- **PREVIEW_ONLY** means an in-memory candidate passed the installed compactor and summary verifier, source counts, timestamp range, integrity and final identity checks. No repair occurred. The memory database is discarded. Matching totals cannot establish the lost summary's original content or why it disappeared.
- **BLOCKED** means no successful preview. Check the stage and run from the normal installed desktop account if the directory check refused the environment. Preserve existing files and permissions. A competing summary, changing source, nonempty WAL, pending journal, incompatible schema or ineligible record requires review. Do not force a retry by changing the catalog.

The source is read through an anchored immutable SQLite connection. Before and after checks detect observed changes without locking the live catalog. These checks do not guarantee a consistent snapshot during concurrent modifications. Use only a sealed, inactive source. Limits include 100,000 events, a 64 MiB original, a 32 MiB SQLite destination, 256 steps and a 30-second replay deadline checked between steps and during source queries. This does not cap all Python allocations or guarantee wall time.

A future repair requires an independently verified backup, exclusive writer coordination, fresh identity checks and explicit operator approval. This preview grants none of those. See docs/workstation-validation.md in the repository for the separate synthetic recovery test.

## Stronger conversation check

Only a successful receipt with `conversations_verified: true` includes the second comparison. It rebuilds conversation groups from original rows in event ID order for each installed compaction batch. It compares the time bucket, interface, address and port fields, protocol, first and last times and event IDs, source reference, counts and bytes. A difference blocks the preview even when aggregate counts agree. This compares the candidate with the current source. It cannot authenticate the missing historical summary. Finding, action and run records retain their existing count checks.

The test in tests/test_rollup_rehearsal.py backs up a generated SQLite fixture, interrupts an uncommitted staging transaction and then restores the fixture from its backup. It does not interrupt the SQLite backup API itself or rehearse live catalog replacement. From the repository root with test dependencies installed, run `python -m pytest -q tests/test_preview_rollup.py tests/test_rollup_rehearsal.py`.

## Check retention before considering restoration

The preview reads the segment and policy from the same catalog snapshot and rechecks both after replay. A changed policy or source blocks the result. A successful receipt now includes a retention projection. Older receipts without it provide no retention assessment.

- If `age_eligible_if_closed` is true, keep the original protected. Returning the original to the closed state could put it in the next cleanup batch. Rebuilding just the summary can also leave that summary eligible for cleanup while the source stays protected.
- The age calculation uses the first recorded observation and the installed retention rule. Rebuilding the summary today would preserve the historical observation times. The projected UTC cutoff describes eligibility only. It does not establish when cleanup ran or why a summary disappeared.
- If the flag is false, storage pressure can still select unexpired closed segments. The preview does not measure available capacity, simulate a full production cleanup, acquire the writer lease or authorize a restore.

The regression in tests/test_rollup_retention.py exercises the actual candidate selector on disposable catalog entries immediately before, at and after the cutoff. It covers a protected original, a restored pair, a restored summary alone and capacity pressure. No operator catalog is opened by the test.

Before considering publication, establish whether the intended outcome is a separately preserved historical archive or a live repair that can re-enter retention. Keep the existing review hold until backup, restore verification, coordination and explicit approval are complete.
