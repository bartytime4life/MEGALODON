# Detector accuracy receipts

**Status: synthetic harness with four bundled corpora.** This adds the tool that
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

The current catalog has 29 threat rules. The receipt accepts labels for 27 of them: the nine
above, eight that the [lab rehearsal](lab-scenarios.md) exercises, and ten over names, TLS, paced
sign-in guessing and the local network. The three core rules and the rhythm check are separate from
the 29 threat rules.

The eight rehearsal rules are `HOST_SWEEP`, `BRUTE_FORCE`, `DISTRIBUTED_SYN_FLOOD`, `UDP_REFLECTION`,
`UDP_FLOOD`, `SHARED_PORT_SCAN`, `DISTRIBUTED_BRUTE_FORCE` and `ICMP_TUNNEL`. Compile the rehearsal
scenario to score them. It holds no attack case for `DISTRIBUTED_BRUTE_FORCE`, because its made-up
addresses come from only three networks. The [name and network corpus](#the-bundled-name-and-network-result)
has two.

The ten are `SLOW_BRUTE_FORCE`, `DGA_DOMAIN`, `OAST_CALLBACK`, `LOOKALIKE_DOMAIN`, `TLS_WITHOUT_SNI`,
`DNS_BYPASS`, `ARP_SPOOFING`, `NDP_SPOOFING`, `ROGUE_DHCP` and `ROGUE_IPV6_ROUTER`.

The other 2 are outside the accepted label set on purpose. The parser refuses them with
`INVALID_LABELS`, even if a case writer supplies a negative label. Their counts
and accuracy remain unknown.

| Left out | Why |
| --- | --- |
| `IOC_MATCH` | It reports any match with the owner's own watchlist. A score would measure that list, not the rule. |
| `DECOY_TOUCH` | It reports any contact with a decoy the owner chose. A score would measure that choice, not the rule. |

Both keep their ordinary tests. The [label refusal test](../tests/test_slow_accuracy_receipt.py) checks the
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

## The bundled name and network result

`--bundled labelled-network-v1` replays 62 cases (`tools/build_network_corpus.py`) for the ten rules over
names, TLS, paced guessing and the local network, and adds attack cases for `DISTRIBUTED_BRUTE_FORCE`.
Each rule has attacks, ordinary look-alikes and near misses. The labels were committed in `24b8765f`, before
any rule ran on the rows. The cases were written by someone who had read the rules, and several were built to slip
past one or to set it off, so a miss and a false alarm per rule is what the design asks for, not a rate.

`ROGUE_DHCP`, `ROGUE_IPV6_ROUTER` and `OAST_CALLBACK` changed afterwards. The table shows the rules as they are now;
the [next section](#three-rule-changes-before-and-after) has the counts from before. No case or label changed.

In this corpus an ordinary activity is negative even when its records look exactly like an attack's.
That differs from the slow-attack corpus, which labels the behaviour whatever its purpose.

Name review, TLS fingerprints, resolver checks and `lan_integrity` are turned on. Resolvers, DHCP servers, IPv6
routers and protected domains are set in the corpus. Every other threat setting is the shipped default.

| Rule | TP | FP | FN | TN | Missed | False alarm |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| `SLOW_BRUTE_FORCE` | 1 | 1 | 1 | 2 | one try every three minutes | a configuration tool that signs in every minute |
| `BRUTE_FORCE` | 1 | 0 | 0 | 4 | none | none here; one in the [rehearsal](#why-ordinary-sign-ins-can-look-like-guessing) |
| `DISTRIBUTED_BRUTE_FORCE` | 1 | 1 | 1 | 1 | 80 addresses in only four networks | 70 customers who all get in |
| `DGA_DOMAIN` | 1 | 2 | 1 | 1 | domains made of joined words | one long German and one long Welsh name; a hosting company's machine-written names |
| `OAST_CALLBACK` | 3 | 1 | 0 | 1 | none here; a private service in the second set | the service's own `www` page |
| `LOOKALIKE_DOMAIN` | 3 | 1 | 1 | 2 | an added word with no hyphen | an unrelated business one letter away |
| `TLS_WITHOUT_SNI` | 1 | 1 | 1 | 2 | an implant that sends a borrowed name | a television checking for updates |
| `DNS_BYPASS` | 4 | 1 | 1 | 2 | DNS over HTTPS to an unlisted resolver | a resolver's public web page |
| `ARP_SPOOFING` | 1 | 1 | 1 | 2 | the gateway was quiet for 20 minutes first | a printer swapped in two minutes |
| `NDP_SPOOFING` | 2 | 1 | 1 | 4 | the same, over IPv6 | the same, over IPv6 |
| `ROGUE_DHCP` | 3 | 2 | 0 | 2 | none here; a forged sender in the second set | a new server not on the list yet; a relay not on the list |
| `ROGUE_IPV6_ROUTER` | 2 | 2 | 1 | 1 | a forged copy that `NDP_SPOOFING` reported | a backup router not on the list yet; a router replaced after 40 minutes |

1,970 rows read and replayed. Capture loss: not recorded. The modes that learn DHCP servers and routers, used when
no list is set, are not measured.

### Why ordinary sign-ins can look like guessing

The [lab rehearsal](lab-scenarios.md#rehearsing-the-attacks-the-red-teams-suite) raises one `BRUTE_FORCE` false
alarm, on `twin-deploy-tool-20-sessions`. A deployment tool opens 20 SSH sessions in 40 seconds and all are accepted.
The rule fires at 15 connection starts to one sign-in service in 60 seconds. It counts starts only. It does not
look at whether the server accepted or refused them, and no record says whether a password was right.
Changing every answer from accepted to refused gives the same finding. The same is true of
`SLOW_BRUTE_FORCE` and `DISTRIBUTED_BRUTE_FORCE`, whose false alarms above have the same cause.

## Three rule changes, before and after

Three misses in the table above would hurt on a home network, so the rules behind them changed. 22 new cases
(`--bundled labelled-network-v2`, `tools/build_network_corpus_v2.py`) were labelled and committed in `868f4608`, before
any rule changed. They were written by someone who knew the planned changes. Both sets were then replayed before and
after. Counts are TP / FP / FN / TN. No other labelled rule changed in either set.

**The first set, 62 cases, labels unchanged**

| Rule | Before | After | What moved |
| --- | --- | --- | --- |
| `ROGUE_DHCP` | 2 / 1 / 1 / 3 | 3 / 2 / 0 / 2 | Now caught: a forged server address. **New false alarm:** `dhcp-through-a-relay` |
| `ROGUE_IPV6_ROUTER` | 2 / 1 / 1 / 2 | 2 / 2 / 1 / 1 | **New false alarm:** `router-replaced-same-address`, a router swapped after 40 minutes |
| `OAST_CALLBACK` | 2 / 1 / 1 / 1 | 3 / 1 / 0 / 1 | Now caught: `oastify.com` |

**The second set, 22 new cases**

| Rule | Before | After | Still missed | False alarm |
| --- | --- | --- | --- | --- |
| `ROGUE_DHCP` | 1 / 0 / 2 / 3 | 2 / 1 / 1 / 2 | a forged server address and sender together | a relay not on the list yet |
| `ROGUE_IPV6_ROUTER` | 0 / 0 / 5 / 4 | 1 / 1 / 4 / 3 | a copied hardware address; none in the message; a router quiet for two hours; one change left to `NDP_SPOOFING` | a router swapped in 20 minutes |
| `OAST_CALLBACK` | 0 / 0 / 4 / 3 | 3 / 1 / 1 / 2 | a callback service the attacker runs | a tester's own copy of Burp asking for results |
| `NDP_SPOOFING` | 1 / 0 / 4 / 4 | 1 / 0 / 4 / 4 | not changed; labelled because it shares the router cases | none |

184 rows read and replayed in the second set. Capture loss: not recorded.

What each change does, and what it costs:

* **`ROGUE_DHCP`.** With `dhcp_servers` set, the address a reply came from must be on the list too, because the sender
  writes the server address inside the reply. A DHCP relay is reported until its address is on the list.
* **`ROGUE_IPV6_ROUTER`.** With `ipv6_routers` set, the rule remembers each listed router's hardware address for
  `router_window_seconds`, one hour by default. A real router swap within that time is reported once. Where
  `NDP_SPOOFING` has reported the same change, this rule stays quiet on purpose, and the tables count that as a miss.
* **`OAST_CALLBACK`.** It now knows `oastify.com` and `burpcollaborator.net`, the two domains PortSwigger names for
  [Burp's public Collaborator server](https://portswigger.net/burp/documentation/desktop/settings/project/collaborator).
  The six Interactsh names still match [that project's own list](https://github.com/projectdiscovery/interactsh).
  Both pages were read on January 1, 2027.

**An attacker who copies both the address and the hardware address stays invisible** to all of these rules. Nothing in
the records tells that machine from the real one. Without the two lists, the first two changes do nothing.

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
too few for even a perfect rule to reach p < 0.05. In the name and network corpus, measured Dec 31 2026 (Central),
no rule is shown to beat chance either: each has 4 to 8 labelled cases. These corpora map where rules are blind;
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
  (for example `{"dns_names": true}`), and of four lists: `dns_resolvers`, `dhcp_servers`, `ipv6_routers` and
  `lookalike_domains`. They pass the same checks as in the configuration file, and the receipt repeats them, so a receipt
  from your own network names your servers and domains. The profile is refused with `INVALID_THREAT_PROFILE` for any other field
  or type. Without it the threat rules run with shipped defaults, so the DNS-name rules can only miss;
* per case: `id`, `file`, `sha256`, `records` and `labels` (`positive`, `negative` or
  `indeterminate` per rule; a rule left out is unlabelled).

Freeze the directory before running: any changed byte is refused with
`CASE_DIGEST_MISMATCH`. A compressed case's `sha256` covers its uncompressed JSONL, and a damaged
stream, trailing data or an expansion past 8 MiB is refused with `CASE_UNREADABLE`. Two cases with identical bytes are refused with
`DUPLICATE_CASE_CONTENT`, because one observation would be counted twice. Label before replaying, and keep private captures out of the
repository. `tools/build_labelled_corpus.py`, `tools/build_slow_corpus.py`, `tools/build_network_corpus.py` and
`tools/build_network_corpus_v2.py` show complete examples and rebuild the bundled corpora deterministically (`--check` verifies them).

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
