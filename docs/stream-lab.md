# Offline stream qualification

Run from the repository root with the project Python environment. This adds
a standalone evaluation command; it does not change the service, default
settings, existing accuracy receipts, adversary replay or #1900 rehearsal.

```sh
rev=$(git rev-parse HEAD)
python -m megalodon.stream_lab run --revision "$rev" --seeds 4 --mode isolated > control.json
python -m megalodon.stream_lab run --revision "$rev" --seeds 4 --workers 4 > stream.json
python -m megalodon.stream_lab --markdown compare control.json stream.json --fail-on-regression
python -m pytest -q tests/test_stream_lab.py
```

Use a clean tree and check the supplied revision yourself. The lab does
not invoke Git. Omit --markdown for JSON; --markdown also works before run.
Exit 1 indicates a paired pass became a failure with the flag enabled;
exit 2 indicates invalid input. Missing trials require separate review.
Compare trusted local reports only. Metadata digests check consistency,
not authorship. Compare only the same schema, scoring method, observation
horizon and common fixture contents. Extra IDs are newly covered, absent
ones missing; neither implies improvement. Changed outcomes among failures
are inconclusive. The gate checks correctness, not timing or alert volume.

## Interpretation

Labels are written separately from detector outputs. Run the same synthetic
metadata through the real ThreatDetector with fresh state per event (control)
or one instance per synthetic network per trial (stream). The control is
an ablation, not a historical production version. Parallel networks reuse
private address space. Same-network devices deliberately share history.
The optional LAN integrity setting is enabled only for LAN fixtures. The
60-second learning boundary is inclusive. DNS names are synthesized only
for explicit opt-in cases. No real names, packets, payload hashes or logs.
Packaged public suffix data loads before worker execution.

The virtual clock admits arrivals through --window (0–300000 ms, default
70000). Offline sorting uses recorded timestamp, network and reference;
equal duplicate references retain arrival order. Latency is the earliest
arrival watermark needed for the ordered prefix minus synthetic trigger
time, not elapsed runtime or online detection delay. Never assume online
reordering works from this experiment. Up to 32 seeds starting at zero,
8 workers, 12 trials per seed, at most 9 events each. No live telemetry.

One target rule per trial. A positive needs the expected trigger, network,
source and (for LAN) prior identity. A mismatch penalizes both precision
and recall; false positive rate uses only negative trials. Attribution and
correlation use emitted alerts on visible positives, not silent trials.
Duplicates repeat trigger/network/source among scorable alerts. Coverage
counts scorable trials over all trials, including the intentional malformed
control. Missing evidence, ambiguous skew, hidden names and invalid inputs
never earn credit. JSON includes counts, null for undefined ratios and
95% Wilson intervals for proportions. These are descriptive only: seeds
reuse scenarios and are not independent samples of field prevalence.

## Reference result and limits

Main 3a804a03d466b05e627f7e7ebe86a6339c3b01eb, Python 3.12.16, four seeds.
Expected change: preserve history for overlap, boundary and late arrivals.

| Mode | TP | TN | FP | FN | Scorable | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Isolated | 4 | 16 | 0 | 12 | 32/48 | 4/4 | 4/16 | 0.40 |
| Stream | 16 | 16 | 0 | 0 | 32/48 | 16/16 | 16/16 | 1.00 |

The two rules do not represent overall product accuracy. The eight
uncertain, four private and four invalid controls remain inconclusive.
No independent field validation. Stage 0 offline, AI UNBOUND, release HOLD;
no action, deployment or host authority.

Original Python implementation. Method reference:
[ARTEX compare_runs.py](https://github.com/BaaRai/ARTEX/blob/8e12dbd25342f506738628183a16cff74794015a/scripts/benchmark/compare_runs.py)
(AGPL-3.0): stable pairing, explicit unmatched cases, Wilson estimates
and optional regression failure. No upstream code or runtime imported.

