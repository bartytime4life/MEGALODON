# Security science in Help

Open **Help → Explore security science**. The worked examples run entirely in
the browser, even when telemetry and reference APIs are unavailable. They use
hypothetical counts; they never read traffic, save inputs, invoke a model,
change a detector, download references or apply a firewall policy.

## Look up a rule

Open **Help → Explore the Defense Matrix**. Search for a rule or technique ID
such as `T1046`. Expand a rule to see what it measures and which other
explanations to consider. Select **Missing reference** to find rules with
at least one mapped technique absent from the packaged starter.

Each expanded rule lists a **Synthetic test** by its pytest location in the
repository. For example, expand `PORT_SCAN` to find the case that checks
distinct destination ports. The HUD only shows where to find the test.
It cannot tell you whether that case passed on your installation.
Developers can [run the linked examples and compare synthetic ledgers](detector-acceptance.md#defense-matrix-synthetic-ledger)
from a reviewed source checkout.

The count uses distinct mapped IDs, so several rules can share one reference.
An unreadable starter or failed checksum makes availability unknown. This
view reads the bundled copy when the HUD loads. It does not query the
updated local index.

Recording status and sensor intake come from the last HUD observation.
Open the HUD and then return to Help to see the timestamped reading. Help
does not poll. Both values expire ten seconds after observation and clear
on a failed refresh, explicit pause or hidden browser tab. A summary view
can report an import while packet capture is stopped. Neither reading
establishes overall sensor health. Detection validation stays unassessed.

## Read synthetic accuracy

In **Help → Explore the Defense Matrix**, the three core rules share one
[synthetic benchmark](detector-accuracy-receipts.md#the-bundled-synthetic-result).
Each card scores 17 labelled cases. It shows false alarms, misses and the
remaining unlabelled or indeterminate case separately. Precision divides
true positives by alerts, recall divides them by positive cases, and the
false-positive rate divides false alarms by negative cases. A second
false-positive rate counts only negative cases holding traffic the rule
examines, because a DNS rule cannot misfire on a case with no DNS. A zero denominator
is undefined. Each rate shows its 95% interval; the intervals are wide and
overlap, so the rules cannot be ranked against each other. Percentages describe
these deliberately selected, author-labelled cases only.

The panel names the thresholds the corpus was measured at: the shipped defaults
of 100 SYN in 10 seconds, 20 ports in 5 seconds and a 50-character DNS query.
If you changed those settings, the snapshot does not describe your detector.

Expand **Snapshot source** for the manifest and result digests. The HUD
checks the bundled manifest before showing the saved snapshot. Tests replay
the corpus to verify the counts. No replay runs when you open Help.
The snapshot covers all three core rules regardless of the reference filter
and stays separate from the 18 archived examples and pasted ledger results.
Detection validation remains unassessed.

## Read the archived run

The Defense Matrix automatically shows a historical result when the bundled
ledger matches its pinned digest, tested commit and every linked rule and case.
Expand **Archived run** to inspect the commit and SHA-256. Each rule also
shows the short revision beside its historical outcome. If a case changes
or the receipt fails validation, the archived results become unavailable.

These results describe the named source revision only. The archive is unsigned.
It cannot establish which build is installed or whether a reviewer approved it.
The optional comparison below has separate labels and never replaces the archive.

## Compare a synthetic ledger

In **Help → Explore the Defense Matrix**, expand **Compare a synthetic test ledger**.
Enter the expected 40-character commit and 64-character SHA-256 in lowercase.
Paste the original one-line JSON from the [offline test run](detector-acceptance.md#defense-matrix-synthetic-ledger).
The browser restores a missing final newline. Reformatting the JSON changes
the comparison. The input limit is 64 KiB.

The browser checks the exact rule and test locations, outcomes, expected
revision and digest. A stale revision, malformed document, unavailable digest
check or mismatch hides all results. For matching inputs, rule cards show
the recorded synthetic outcomes. **Run unqualified** means that the run as
a whole did not qualify, even if an individual case passed.

The comparison uses the commit you provide. It cannot establish the installed
revision, authenticate the author or grant independent approval. The HUD
does not run tests, upload the ledger or save it. Close the comparison panel
to clear the inputs and rule badges.

## Try the comparison

1. Choose **Rare condition**. Of 100,000 hypothetical cases, 100 contain the
   condition. Ninety are detected and 999 ordinary cases also alert. Precision
   is `90 / 1089 = 10 / 121`, about **8.26%**, despite 90% recall and 98.99%
   overall accuracy.
2. Choose **More common condition**. Recall stays 90% and the false-positive
   rate stays 1%, but precision rises to **90.91%**. The changed base rate is
   enough to change the fraction of alerts corresponding to the condition.
3. Choose **Only one alert**. Its observed precision is 100%, but the hypothetical
   95% Wilson interval extends from about **20.65% to 100%**. One success does
   not establish reliable precision for future traffic.
4. Edit TP, FP, FN and TN to explore another hypothetical confusion matrix.
   Each count accepts canonical whole numbers from zero to one billion.
   An empty, negative, fractional or oversized entry hides prior results and
   identifies the invalid input. Zero denominators remain **Undefined**.

TP and FN describe condition-present cases. FP and TN describe condition-absent
cases. The case unit, selection period and independent label process must be
consistent across the four cells. Unknown labels cannot become true negatives.
These supplied examples are not measured MEGALODON accuracy or incident odds.

## Mathematics and assumptions

| Display | Calculation |
| --- | --- |
| Precision / positive predictive value | `TP / (TP + FP)` |
| Recall / sensitivity | `TP / (TP + FN)` |
| False-positive rate | `FP / (FP + TN)` |
| Accuracy | `(TP + TN) / (TP + FP + FN + TN)` |

The implementation admits at most four billion cases, so count additions stay
exact within JavaScript's safe integer range. Ratios and confidence intervals
use floating-point arithmetic; displayed percentages are rounded. Positive
values below 0.01% display `<0.01%`, and non-unit values above 99.99% display
`>99.99%`, rather than becoming a displayed exact zero or one.

The precision interval uses the two-sided 95% Wilson formula with
`z = 1.959963984540054`, `n = TP + FP` and `p = TP/n`:

```text
center = (p + z²/(2n)) / (1 + z²/n)
half-width = z × sqrt(p(1-p)/n + z²/(4n²)) / (1 + z²/n)
```

This assumes independent Bernoulli trials with a common success probability and
a suitable labelled sample. Correlated packets, overlapping windows, biased
labels and distribution changes can invalidate that interpretation. The interval
is not a posterior probability that a particular alert is malicious. The
hypothetical lab cannot calibrate the app or select production thresholds.

The existing [CLI Alert Workload Lab](alert-workload-lab.md) remains a separate
exact-fraction projection from supplied rates, including fractional expected
counts. The HUD companion uses integer confusion-matrix cells and an illustrative
sampling interval; it does not change the CLI's pure execution contract.

## Defensive lessons connected to the app

The expandable lessons cover service discovery, authentication attacks,
exploitation of exposed services and CIDR scope. Each distinguishes observations
from conclusions, links primary sources, and opens the existing Findings, host
checks or host-protection controls. Navigation does not approve an action.
A service exception is permission to connect, not a safety verdict or a patch.
Packet rate does not establish a failed login, successful access or AI use.

The summaries are original educational text, reviewed November 17, 2026:
[Axelsson's base-rate analysis](https://scispace.com/papers/the-base-rate-fallacy-and-the-difficulty-of-intrusion-4td454jjhu),
[NIST's Wilson interval formula](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm),
[NIST SP 800-94](https://csrc.nist.gov/pubs/sp/800/94/final),
[MITRE T1046](https://attack.mitre.org/techniques/T1046/),
[T1110](https://attack.mitre.org/techniques/T1110/),
[T1190](https://attack.mitre.org/techniques/T1190/) and
[RFC 4632](https://www.rfc-editor.org/rfc/rfc4632).
External sources are opened only when their links are selected.

## Verification

`tests/test_security_lab.py` compares 87 cases against exact Python fractions
and independently inverts the binomial score test by bisection. It covers
undefined denominators, large counts and misleading display boundaries.
`tests/browser_security_lab.py` exercises the assembled HUD, keyboard presets,
invalid/zero counts, narrow layouts, announcements and lesson navigation against
synthetic unavailable APIs. Its browser job retains screenshots. Neither these
checks nor the local browser audit establishes field detection performance or
screen-reader acceptance.
