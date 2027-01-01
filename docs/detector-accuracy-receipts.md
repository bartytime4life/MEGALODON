# Detector accuracy receipts

**Status: synthetic harness with two bundled corpora.** This adds the tool that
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

The three fixed core rules (`SYN_FLOOD`, `PORT_SCAN`, `DNS_TUNNELING`) are always scored. A corpus
may also label nine threat-detector rules: `SEQUENTIAL_SCAN`, `SLOW_SCAN`, `DATA_EXFILTRATION`,
`SLOW_EXFILTRATION`, `BEACONING`, `DNS_TUNNEL_CHURN`, `DNS_TUNNEL_VOLUME`, `LATERAL_NEW_EDGE` and
`DIRECT_IP_CONNECT`. Each one is scored only
when at least one case labels it, so a corpus written for the core rules gives the same receipt as
before. The scorer also accepts the scheduled rhythm check `BEACON_COMB`.

### Reading the coverage boundary

The current catalog has 29 threat rules. The receipt accepts labels for 17 of them: the nine
above, and eight that the [lab rehearsal](lab-scenarios.md) exercises. The three core rules and the
rhythm check are separate from the 29 threat rules.

The eight rehearsal rules are `HOST_SWEEP`, `BRUTE_FORCE`, `DISTRIBUTED_SYN_FLOOD`, `UDP_REFLECTION`,
`UDP_FLOOD`, `SHARED_PORT_SCAN`, `DISTRIBUTED_BRUTE_FORCE` and `ICMP_TUNNEL`. The two bundled corpora
do not label them. Compile the rehearsal scenario to score them. It holds no attack case for
`DISTRIBUTED_BRUTE_FORCE`, so that rule has only been checked for staying quiet.

The other 12 are outside the accepted label set. The parser refuses them with
`INVALID_LABELS`, even if a case writer supplies a negative label. Their counts
and accuracy remain unknown.

| Input to review before expanding coverage | Unscored catalog entries |
| --- | --- |
| Connection activity and service context | `SLOW_BRUTE_FORCE` |
| Name resolution and TLS metadata | `DGA_DOMAIN`, `DNS_BYPASS`, `LOOKALIKE_DOMAIN`, `OAST_CALLBACK`, `TLS_WITHOUT_SNI` |
| Configured indicators and decoys | `IOC_MATCH`, `DECOY_TOUCH` |
| Local network observations | `ARP_SPOOFING`, `NDP_SPOOFING`, `ROGUE_DHCP`, `ROGUE_IPV6_ROUTER` |

The [label refusal test](../tests/test_slow_accuracy_receipt.py) checks the
catalog difference on each run, and that this table names the same rules. Adding a scoring path still requires a reviewed
population and labels. A refusal supplies no evidence about detector quality.

### Interpreting the counts

For each scored rule:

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

## The bundled slow-attack result

`--bundled labelled-slow-v1` replays 26 cases written for the slow-attack, beacon, lateral
movement and direct-address rules (`tools/build_slow_corpus.py`). Threat rules run with shipped defaults except that
DNS name review (`dns_names`) is turned on and `LATERAL_NEW_EDGE` learns for one hour instead of
24, and the receipt records every threat setting it used under
`effective_threat_settings`. `BEACON_COMB` is the scheduled [rhythm check](rhythm-check.md), not a
per-event rule: it is fitted once over each case's contact starts, with default settings and no
expected-rhythm list, as the hourly job reads the store.

| Rule | TP | FP | FN | TN | Misclassified cases |
| --- | ---: | ---: | ---: | ---: | --- |
| `SEQUENTIAL_SCAN` | 3 | 0 | 1 | 2 | a scan whose target is never seen answering |
| `SLOW_SCAN` | 1 | 0 | 2 | 3 | 12 ports in 12 minutes; 20 dropped probes |
| `PORT_SCAN` | 0 | 0 | 3 | 3 | every paced scan |
| `DATA_EXFILTRATION` | 1 | 0 | 2 | 2 | 1 GiB in an hour; 1 GiB in three hours |
| `SLOW_EXFILTRATION` | 1 | 0 | 1 | 3 | 1 GiB in three hours, under the 128 KiB/s allowance |
| `BEACONING` | 1 | 0 | 3 | 1 | beacons with 25% and 60% jitter; a two-hour beacon |
| `BEACON_COMB` | 3 | 0 | 1 | 1 | a beacon with 60% sleep jitter |
| `DNS_TUNNEL_CHURN` | 1 | 0 | 1 | 2 | a slow tunnel |
| `DNS_TUNNEL_VOLUME` | 1 | 0 | 1 | 2 | a fast tunnel of 40 short names |
| `DNS_TUNNELING` | 1 | 0 | 1 | 2 | the same fast tunnel of short names |
| `LATERAL_NEW_EDGE` | 2 | 0 | 0 | 2 | none; these four cases only check the rule's basic contract |
| `DIRECT_IP_CONNECT` | 1 | 0 | 0 | 1 | none; two cases check the basic contract, without DNS over HTTPS look-alikes |

3,200 rows read and replayed. Capture loss: not recorded. `SYN_FLOOD` has no labels here.

Read this as a map too. The slow rules catch what the window rules miss (a scan paced at one port
a minute, 1 GiB uploaded over an hour, a tunnel at one name every 10 seconds), and each still has a
written limit: the walk cannot count probes to a host it never hears from, the upload allowance
hides anything slower, and `BEACONING` needs a fixed rhythm under an hour. The hourly rhythm check
covers the 25% jitter and two-hour beacons that `BEACONING` misses; a timer jittered by 60% or more
is missed by both ([measured trade-off](rhythm-check.md#heavier-jitter-measured-on-dec-17-2026-not-shipped)).
Until Dec 17 2026 one busy page load (35 short names in 20 s) raised `DNS_TUNNEL_CHURN`; churn now
counts only names with at least 8 new characters, so that case is a true negative.

## Does a rule beat a detector that uses no evidence?

Each receipt also carries `baselines`, worked out from the counts above and kept outside
`results` (and its digest). For each rule, on its positive and negative cases, it gives:

* what three evidence-free detectors would score: **always alert** (precision equal to the
  share of positives, recall 1), **never alert** (recall 0) and **alert at random as often as
  the rule did** (precision equal to the share of positives, recall equal to its
  false-positive rate);
* the rule's own precision, recall, false-positive rate and Youden's J (recall minus
  false-positive rate; every evidence-free detector has J = 0);
* a one-sided Fisher exact p-value (`fisher_one_sided_p`) for "firing and a positive label go
  together this strongly by chance", and `best_possible_p`, the smallest p-value the corpus
  allows even for a rule that separated every case;
* a verdict: better than chance (p < 0.05 and J > 0), cannot be shown on this corpus (even a
  perfect rule would not reach p < 0.05), the same as never or always alerting, or not shown.

On the bundled corpora, measured Dec 19 2026, no rule is shown to beat chance. In the
synthetic corpus the three core rules have J between 0.26 and 0.52, but p is 0.05 to 0.33
on 17 labelled cases. In the slow-attack corpus every labelled rule has 2 to 6 labelled cases,
too few for even a perfect rule to reach p < 0.05. These corpora map where rules are blind;
showing that a rule works needs a larger labelled corpus, such as an owner-authorized or
public labelled one.

## Labelling your own corpus

A corpus is a directory with `manifest.json` and one `.jsonl` (or bzip2 `.jsonl.bz2`) file per case, each line one
event in the [JSONL admission](jsonl-admission.md) format. The manifest
(`megalodon-labelled-corpus-v1`) must state:

* `origin`: `synthetic`, `owner_authorized_real` or `public_labelled`. One corpus has one
  origin, so real, synthetic and third-party data never share a receipt;
* `source`, required for `public_labelled` and refused for the others: the dataset's `name`,
  HTTPS `url`, `license`, `citation`, `labels_basis` (where its labels come from), the
  `archive_sha256` of the bytes the cases were cut from, and optionally `retrieved_at`.
  [Public dataset cases](public-dataset-cases.md) builds one from a packet capture or a Zeek conn.log.
  [Your own traffic](owner-traffic-receipt.md) covers `owner_authorized_real`;
* `population` and `labelling_rules`: what the cases represent and how labels were decided;
* `labeller`, `detector_profile`, `detector_clock` and `capture_loss`;
* optionally `threat_profile`: overrides of the threat detector's numeric and on/off settings
  (for example `{"dns_names": true}`), refused with `INVALID_THREAT_PROFILE` for any other field
  or type. Without it the threat rules run with shipped defaults, so the DNS-name rules can only miss;
* per case: `id`, `file`, `sha256`, `records` and `labels` (`positive`, `negative` or
  `indeterminate` per rule; a rule left out is unlabelled).

Freeze the directory before running: any changed byte is refused with
`CASE_DIGEST_MISMATCH`. A compressed case's `sha256` covers its uncompressed JSONL, and a damaged
stream, trailing data or an expansion past 8 MiB is refused with `CASE_UNREADABLE`. Two cases with identical bytes are refused with
`DUPLICATE_CASE_CONTENT`, because one observation would be counted twice. Label before replaying, and keep private captures out of the
repository. `tools/build_labelled_corpus.py` and `tools/build_slow_corpus.py` show complete
examples and rebuild the bundled corpora deterministically (`--check` verifies them).

A threshold proposal checked on a held-out corpus
([Adopting a threshold](lab-scenarios.md#adopting-a-threshold)) replays it with one setting
replaced. That receipt names the replacement under `settings_overrides`, and a receipt without one
is byte-for-byte what it was. An unknown, negative or non-integer replacement is refused with
`INVALID_SETTINGS_OVERRIDE`.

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
