# ABYSS — offline comparison pilot

Compare synthetic summaries and review the completeness of [held-out evidence](lab-scenarios.md#adopting-a-threshold) offline.

## Evidence ledger

Run: python3 -IB tools/abyss.py --ledger < docs/abyss-ledger-example.json
The synthetic example should give REVIEW and ABSTAIN (exit 2). Identifiers
are placeholders. For a real offline review supply a JSON array of 1–64
held_out.research_record objects (at most 65,536 bytes total). Do not pass
whole reports. A refused comparison or no proposal creates no record;
keep the refusal separately. Never invent an observation to fill a gap.

The tool emits a deterministic snapshot to stdout, not a persistent database.
Keep original receipts and previous snapshots locally under operator control.
Records name the caller-declared source, manifest and result digests and
aggregate coverage. Identical projections collapse; their IDs are not
unique experiment IDs, proof of identity, or signatures. No result approves
a value. REVIEW requires manual inspection of labels, effective profiles,
archive provenance, population and the original paired results. Re-encoded
or correlated data can pass digest screening. The ledger does not compute
accuracy or prove independence. Unknown capture loss is not treated as zero.
ABSTAIN means incomplete evidence. Invalid input exits 1 without echoing it.

## Original summary mode

Run from the project root: python3 -IB tools/abyss.py < docs/abyss-example.json
Tests: python3 -B -m unittest discover -s tests -p test_abyss.py

Each pair needs a matching positive scope number assigned locally to the same
source, duration, settings, version and population. Never reuse a scope across
incompatible observations. Scope is an operator assertion, not verified provenance.
Manually project reviewed aggregates only; raw logs, names, addresses, host paths,
manifest contents and CVE queries are not accepted. Omit unavailable pairs.
Never substitute zero for unknown. No collection, provider, persistence or action.

* replay: copy events, scanned_records and skipped_records from complete
  offline.events stderr summaries, not stdout. Any loss prevents a volume claim.
* trust: counts of findings and gaps plus local_roots from comparable trust check
  reports. Do not mix baseline/accept and check. Inspect original findings even
  when counts do not change or gaps prevent comparison.
* feed: sum warninglists.hits once, copy indicators, count missing expected
  lists from reviewed status. Keep label/drop and source selection fixed.
* domain: number flagged among evaluated synthetic cases, plus number refused.
  Compare the same labelled corpus; rate changes do not establish accuracy.

Example: trust and feed changes merit separate review. Replay loss makes that
comparison indeterminate. Domain proportions match. Do not infer causation.
A skeptic should check ordinary updates, input composition and sensor coverage
before proposing a controlled repeat. No result suppresses existing findings.

Exit 0 means processed (may include REVIEW), 2 means at least one ABSTAIN,
1 means invalid. Priority is manual queue order only. IDs fingerprint aggregate
pairs, not evidence authenticity or distinct windows. Equal totals can hide
changed membership. NO_SIGNAL is not an all-clear. This one-shot prototype
does not implement historical learning, autonomous agents or the HUD.
AI UNBOUND; release HOLD. Independent review and full integration CI pending.
