# Detector accuracy receipts

**Status: synthetic harness with one bundled corpus.** This adds the tool that
issue [#1418](https://github.com/bartytime4life/MEGALODON/issues/1418) asks for
and a first synthetic receipt. It does not supply the representative,
owner-authorized corpus that coverage row DE-06 still needs, so DE-06 stays
**Should have**.

```bash
megalodon-evaluate accuracy-receipt \
  --source-commit "$(git rev-parse HEAD)" --source-tree "$(git rev-parse 'HEAD^{tree}')" \
  --out ~/megalodon-receipts
```

This complements `python -m tools.detector_receipts` ([reference data](reference-data.md#synthetic-scenario-review-receipts--1418),
from [#1480](https://github.com/bartytime4life/MEGALODON/pull/1480)), which scores review intent over the 12 pinned
scenario-corpus fixtures and accepts no external corpus. This command adds what that one leaves out: a corpus you
label yourself, refused rows and declared capture loss beside the counts, and edge cases built to show misses.

A second, threshold-sweeping synthetic corpus compiled from a written scenario
file is described in [lab scenarios](lab-scenarios.md).

Without `--corpus` it replays the bundled synthetic corpus,
`megalodon/reference/labelled-v1`. With `--corpus DIR` it replays a corpus you
labelled yourself. Without `--out` it only prints. Nothing opens a socket,
starts capture, writes the database or takes a host action.

## What one receipt says

For each of the three fixed rules (`SYN_FLOOD`, `PORT_SCAN`, `DNS_TUNNELING`):

* **True positives, false positives, false negatives and true negatives**, counted over
  cases. A case is one file of event metadata replayed through a fresh detector. A rule
  fired on a case when it returned at least one unsuppressed finding there.
* **Precision, recall and false-positive rate**, each as numerator, denominator, value and
  a 95% Wilson score interval (`wilson95`). A zero denominator gives `undefined` and no
  interval, never 0 or 1. With a handful of cases per rule the intervals span tens of
  points, so two rules cannot be ranked on their point values.
* **False-positive rate on relevant traffic** (`false_positive_rate_examined`): the same false
  alarms over only the negative cases that hold at least one row the rule examines (TCP SYN
  without ACK for `SYN_FLOOD`, TCP to a port without ACK or RST for `PORT_SCAN`, a DNS query
  length for `DNS_TUNNELING`). `negatives_not_examined` counts the rest, which could never
  have fired. In the bundled corpus 12 of the 15 `DNS_TUNNELING` negatives hold no DNS, so the
  overall rate of 1/15 becomes 1/3 on relevant traffic.
* **Indeterminate and unlabelled cases**, counted beside the matrix and never inside it.
* **Degraded cases**: a case none of whose rows was replayed is counted as `degraded`
  beside the matrix for every rule, and listed in `cases_degraded`. A detector that saw
  nothing has neither missed nor stayed quiet. A case with some refused rows is still
  scored on the rows that were replayed.
* **Which cases were misclassified**, by ID, so a reader can open the case and judge.

Beside the counts, never folded into them:

* rows read, replayed, and refused by admission or by the detector, with the first refused
  line numbers. Rows are admitted by the same parser as `--source jsonl`;
* capture loss the corpus declares (`dropped_packets` and its basis), or `not_recorded`.

Every receipt names the corpus ID, its origin (`synthetic`, `owner_authorized_real` or
`public_labelled`, which also carries the dataset's `source` block),
the manifest's SHA-256, the written population and labelling rules, the detector
settings and the caller-declared source commit and tree. Its `scope` sentence limits
every figure to that population. `results_sha256` lets two runs be compared without
comparing timestamps.

`--out` writes `accuracy-<corpus>-<UTC time>-<random>.json`, mode 600, with exclusive
creation. A rerun always makes a new file; an existing receipt is never replaced.

## The bundled synthetic result

18 cases written to sit where fixed thresholds are known to be weak. The labels state the
behaviour each case contains, decided from its description before any rule ran.

| Rule | TP | FP | FN | TN | Outside the matrix | Misclassified cases |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| `SYN_FLOOD` | 1 | 1 | 2 | 13 | 1 indeterminate, fired | a connection pool to one port; a distributed flood; a slow flood |
| `PORT_SCAN` | 3 | 1 | 2 | 11 | 1 unlabelled, quiet | passive-mode file transfers; a slow scan; a distributed scan |
| `DNS_TUNNELING` | 1 | 1 | 1 | 14 | 1 indeterminate, fired | long legitimate names; a tunnel in short labels |

1,702 rows read, 1,699 replayed, 3 refused by admission in one case. Capture loss: not recorded.

Read this as a map of where each rule is blind, not as an accuracy figure. The case mix was
chosen to probe edges, so these ratios say nothing about any real network. They do show three
things worth acting on: per-source windows miss distributed and slow activity; a busy client
can look like a flood; and query length alone mislabels long legitimate names while missing
tunnels that use short ones.

## Labelling your own corpus

A corpus is a directory with `manifest.json` and one `.jsonl` file per case, each line one
event in the [JSONL admission](jsonl-admission.md) format. The manifest
(`megalodon-labelled-corpus-v1`) must state:

* `origin`: `synthetic`, `owner_authorized_real` or `public_labelled`. One corpus has one
  origin, so real, synthetic and third-party data never share a receipt;
* `source`, required for `public_labelled` and refused for the others: the dataset's `name`,
  HTTPS `url`, `license`, `citation`, `labels_basis` (where its labels come from), the
  `archive_sha256` of the bytes the cases were cut from, and optionally `retrieved_at`.
  [Public dataset cases](public-dataset-cases.md) builds one from a packet capture;
* `population` and `labelling_rules`: what the cases represent and how labels were decided;
* `labeller`, `detector_profile`, `detector_clock` and `capture_loss`;
* per case: `id`, `file`, `sha256`, `records` and `labels` (`positive`, `negative` or
  `indeterminate` per rule; a rule left out is unlabelled).

Freeze the directory before running: any changed byte is refused with
`CASE_DIGEST_MISMATCH`. Two cases with identical bytes are refused with
`DUPLICATE_CASE_CONTENT`, because one observation would be counted twice. Label before replaying, and keep private captures out of the
repository. `tools/build_labelled_corpus.py` shows a complete example and rebuilds the bundled
corpus deterministically (`--check` verifies it).

## What remains open for DE-06

* A representative, owner-authorized corpus with its population written down, labelled
  independently of the rules.
* Measured capture loss from the sensor that recorded it.
* A receipt from that corpus, retained beside this synthetic one.

## Shadow impact preview

![Four of six activities to preserve matched, five of eight other positive examples stayed quiet.](../assets/docs/2026-12-16/simulator.svg)

[Read the group counts and exclusions](current-state.md#what-the-simulator-counts) or [find the exercise in the HUD](findings-review.md#intrusion-detection).

From a source checkout, run the bundled synthetic replay without writing a receipt.

```bash
python -m megalodon.evaluation shadow-impact \
  --source-commit "$(git rev-parse HEAD)" --source-tree "$(git rev-parse 'HEAD^{tree}')"
```

What if any unsuppressed finding interrupted the entire case once? The preview
counts each case once across all rules. The source identifiers are caller
declarations. The command accepts no external corpus, target or action.

For this exercise we want six activities to continue. They are authorized
inventory, passive FTP, repeated database connections, routine web browsing,
routine DNS and legitimate long DNS names. A match here counts as a potential
disruption even when the detector correctly identifies the behaviour. The
inventory case shows why these counts differ from false alerts.

The pinned 18-case replay gives these results.

| Case group | Matched | Quiet |
| --- | ---: | ---: |
| Preserve operation | 4 | 2 |
| Other labelled positive behaviour | 3 | 5 |
| Uncertain labels | 2 | 1 |
| Incomplete replay | 1 | 0 |

The ten matches include three excluded matches. Cases with any refused rows
or no replay take precedence over uncertain labels. Both groups are excluded
from disruption and quiet positive counts. A quiet positive is a case with
no finding from any rule. Use the accuracy receipt for individual rule misses.
A changed fixture manifest requires reviewing the continuity assumptions.
These results cannot establish actual interruptions, prevented intrusions or
workstation accuracy. Stage 0 remains offline and release remains on HOLD.

In **Findings → Intrusion Detection → Protection simulator**, expand a group
to compare its matched and quiet case IDs. The HUD shows a fixed snapshot of
this bundled replay, even with no finding selected. Selecting a workstation
finding never feeds it into the simulator. The parity test checks the snapshot
against the replay result digest and every group before release review.
