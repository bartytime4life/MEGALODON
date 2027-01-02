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
equal duplicate references use earliest arrival first. Latency is the earliest
per-network arrival watermark needed for the ordered prefix minus synthetic trigger
time, not elapsed runtime or online detection delay. Never assume online
reordering works from this experiment. Up to 32 seeds starting at zero,
8 workers, 13 trials per seed, at most 12 events each. Set --background
to 0 through 8 benign devices per trial (default 5). No live telemetry.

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

## Evidence contract

Schema synthetic-stream/2 rejects v1 receipts. Regenerate both reports
from the same v2 lab for paired scoring. Keep old reports with their
original reader. No service migration is needed. Removing the lab
restores the previous command set.

The dual case requires simultaneous alerts in A and B with distinct
prior servers. One missing trigger fails the whole trial even if the
other fires twice. Event recall counts distinct correctly linked targets
over all expected visible positive targets. Latency uses the first
matching alert per target in fully correct trials. At least one copy
of every required reference must arrive within the inclusive window.
Expected alerts describe the full positive fixture before truncation.
Unscored controls carry a reason in expected instead of a boolean.
Negative trials expect no alert for the named rule.

The comparator regenerates fixtures, checks observation digests and
possible event times and references, then recomputes outcomes and totals.
It accepts subsets with consistent summaries. It cannot verify revision
claims or establish that a detector produced a plausible observation.
Never mix synthetic receipts with recorded or field evidence.

## Reference result and limits

Windows, Python 3.14.11, main 3a804a03 plus PR #1901 d85aebec.
Before editing, four seeds on v1 produced 16 TP and 16 TN in stream
mode, 4 TP, 16 TN and 12 FN in isolated mode, and 16 excluded in each.
The original 48 trials retain these counts in v2 at the default horizon.
At 4100 ms, overlap:0 previously excluded a visible target because its
duplicate arrived late. It now scores TP. Reversing the full timeline
previously changed its latency from 250 to 800 ms. Both orders now give
250 ms. These are replay corrections, with no runtime rule change.

Four seeds on v2, 70000 ms, five background events per trial:

| Mode | TP | TN | FP | FN | Scorable | Precision | Recall | F1 | Event recall |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Isolated | 4 | 16 | 0 | 16 | 36/52 | 4/4 | 4/20 | 0.333 | 4/24 |
| Stream | 20 | 16 | 0 | 0 | 36/52 | 20/20 | 20/20 | 1.000 | 24/24 |

16 improved, 20 unchanged, 16 inconclusive, no regressions in the paired
control comparison. Stream attribution and correlation each measured
24/24, duplicate alerts 0/24, mean virtual latency 1722.67 ms (n=24).
The 95% Wilson interval for 20/20 recall spans roughly 0.839 to 1.

The two rules do not represent overall product accuracy. The eight
uncertain, four private and four invalid controls remain inconclusive.
No independent field validation. Stage 0 offline, AI UNBOUND, release HOLD;
no action, deployment or host authority.

Original Python implementation. Method reference:
[ARTEX compare_runs.py](https://github.com/BaaRai/ARTEX/blob/8e12dbd25342f506738628183a16cff74794015a/scripts/benchmark/compare_runs.py)
(AGPL-3.0): stable pairing, explicit unmatched cases, Wilson estimates
and optional regression failure. No upstream code or runtime imported.
