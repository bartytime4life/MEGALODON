# Rhythm check: beacons the interval rule misses, and rhythms that went silent

Malware that calls home on a timer leaves a rhythm in the network record.
MEGALODON's live `BEACONING` rule catches the plainest rhythm: nine
connection starts in a row, each gap within 10% of their median, at most an
hour apart. Implants are routinely set up to break each of those limits. They
add 20–50% random jitter to every sleep, they miss callbacks when the
network is down, or they sleep for hours.

`megalodon rhythm check` looks back over the stored record and fits a
**Dirac comb** to each host's contacts. It reports what it finds and changes
nothing.

```bash
megalodon rhythm check                                     # the audit store, last 72 hours
megalodon rhythm check --hours 168 --expected ~/.config/megalodon/expected-rhythms.txt --html /tmp/rhythms.html
megalodon rhythm check --input conn.log                    # a Zeek conn.log (TSV or JSON)
megalodon rhythm check --input starts.jsonl --as-of 2026-12-17T09:00:00Z
```

Exit codes: 1 when there are findings, 0 when there are none, 2 on an error.

## Scheduled runs

`megalodon schedule` installs an hourly `rhythm check --alert` (at minute 53)
over the audit store's last 72 hours. Each run's result is kept for
`megalodon report`, under **Steady call-home rhythms**, and lists every
current finding. `--alert` sends only findings the previous kept run did not
have, keyed by rule, source, destination and port, so a beacon that persists
for days is sent once. A run whose alert could not be sent exits 2, and its
findings count as new again next time. A check of `--input` files or at
another `--as-of` time is not kept and alerts every finding.

The local HUD shows the same kept results on the **Findings** page, in the
**Host checks** panel (`GET /api/host-checks`), beside every other scheduled
check: status, last run, and the first three findings of each check with the
command that shows the rest. The panel is read-only and refreshes at most
every two minutes.

Without `--expected`, the check reads `~/.config/megalodon/expected-rhythms.txt`
when that file exists.

## The idea

Paul Dirac wrote a sharp event as an impulse, δ(t − t₀). A perfectly regular
train of impulses is a comb, Σ δ(t − kT). A beacon draws that comb, blurred.
Jitter widens each **tooth**, and a failed callback leaves a tooth empty.
Dirac described a missing state in an otherwise full sea as a **hole**. Here a
hole is a callback that a learned rhythm should have made and did not.

For each internal source, destination and port, the check proceeds as follows:

1. It collects **contact starts**: TCP SYN without ACK, flagless flow records
   and UDP packets. Starts less than 5 s apart are merged, so retransmits and
   parallel sockets count once.
2. It tries candidate periods taken from the gaps themselves. Each gap is
   assigned to the nearest whole number of periods: one, or two when one
   callback was missed.
3. A gap is **on the comb** when gap ÷ multiple falls inside the tooth. The
   tooth is as wide as `--max-jitter` (default 50%) makes it. A timer that
   sleeps S, shortened by up to j·S, gives gaps between S(1−j) and S.
4. A fit needs at least `--min-teeth` gaps on the comb (default 8), 80% of
   all gaps on it, and at least three in four of those to be single periods.
   That last rule stops half the true period from fitting.

| Rule | Severity | Meaning |
|---|---|---|
| `BEACON_COMB` | MEDIUM | A regular rhythm from an internal host to a public address that is not on the expected list. `interval_rule_sees` says whether `BEACONING` would also have fired. `why_interval_rule_misses` names what this fit tolerated: jitter, missed callbacks or a period over one hour. ATT&CK T1071. |
| `RHYTHM_SILENT` | MEDIUM (expected rhythm), LOW (other) | A fitted rhythm whose next `--silent-teeth` callbacks (default 3) are overdue. When an expected rhythm goes quiet (a log shipper, time sync, an update check, a monitoring agent), the network shows what disabled telemetry looks like. ATT&CK T1685. |

Missed callbacks inside the record are counted and drawn, but they are not
findings.

## Expected rhythms

Plenty of legitimate software keeps a rhythm: time sync, update checkers,
chat clients, browser tabs that poll. List the ones you know so they stop
being reported as beacons and are watched for silence instead:

```text
# ADDRESS[/PREFIX][:PORT] label
192.168.1.10:514        syslog to the NAS
162.159.200.123:123     time sync
10.0.0.0/8              anything inside the lab
[2001:db8::5]:8443      monitoring agent
```

A destination that is not public, such as a LAN address, is reported as an
internal rhythm, never as a beacon.

## The comb strip view

`--html FILE` writes a static page with no script and a Content Security
Policy of `default-src 'none'`. Each rhythm gets one strip:

* **spikes** are contacts;
* **shaded windows** are the comb's teeth, where the next contact was
  expected;
* **solid rings** are holes inside the record, the missed callbacks;
* **dashed rings** are overdue callbacks after the last contact. After 12,
  the strip shows how many more there are and when the check was read for.

A small histogram beside each strip shows how the gaps fill the tooth. A flat
block with a hard edge is what uniform sleep jitter draws. Human-driven
traffic does not look like that.

## Synthetic evaluation

`python tools/rhythm_evaluation.py --trials 500` replays seeded timers and
irregular traffic. Measured on Dec 17 2026 with the defaults:

| Beacon case | Comb fit | Interval rule |
|---|---|---|
| 60 s, no jitter, 12 starts | 100% | 100% |
| 60 s, 20% jitter, 20 starts | 100% | 82% |
| 60 s, 35% jitter, 20 starts | 100% | 6% |
| 60 s, 50% jitter, 24 starts | 97% | 1% |
| 60 s, 60% jitter, 24 starts | 71% | 0% |
| 60 s, 70% jitter, 24 starts | 24% | 0% |
| 60 s, 10% jitter, 15% dropped, 30 starts | 94% | 78% |
| 5 min, 30% jitter, 15% dropped, 30 starts | 94% | 7% |
| 2 h, 10% jitter, 12 starts | 100% | 0% |
| 6 h, 30% jitter, 12 starts | 100% | 0% |

Poisson and log-normal (σ = 1) gap series with 10 to 60 gaps fitted a comb
in at most 0.4% of trials. The worst case was 10–14 gaps, and it fell to 0%
from 17 gaps up. Moderately regular traffic is another matter: log-normal gaps
with σ = 0.5 (a spread of about half the median) fitted a comb in 4% (60 gaps)
to 24% (12 gaps) of trials. Software that polls on a loose schedule looks like
that, so expect such contacts in the findings and list them as expected
rhythms.

### Heavier jitter: measured on Dec 17 2026, not shipped

Timers jittered by more than 50% fall off the comb: 71% are fitted at 60%
jitter and 24% at 70%. Two changes were measured on the same synthetic
series and rejected, because each buys recall with false alarms:

* Widening the tooth (`max_jitter` 0.6 or 0.7) fits 95% and 80% of those
  timers, but raises false fits on σ = 0.5 log-normal gaps to 43–63% and
  67–96%, and on Poisson gaps with 10 gaps to 2% and 8%.
* A second test for a flat gap spread under a hard ceiling (Anderson–Darling
  against a uniform distribution on the observed range, at least 30 gaps)
  accepted only 35–65% of 60–90% jitter timers, while accepting up to 13% of
  bell-shaped series (normal and gamma gaps) and 3% of uniformly random
  browsing gaps.

Timing alone cannot separate a heavily jittered timer from loosely regular
traffic. The bundled labelled receipt keeps a 60% jitter beacon as a named
miss (`beacon-jitter-60pct`).

These numbers come from synthetic timing only. They do not measure accuracy
on real traffic. On a real network the false alarms come from software that
genuinely keeps a rhythm, and that is what the expected list is for. Labelled
real captures are still needed to know how noisy the check is in practice.

## Limits

* A regular rhythm is not malicious by itself.
* A gap in capture or retention looks like missed callbacks. For a file,
  `as_of` defaults to the newest record read, so the file is never judged
  against the wall clock.
* Destinations behind one shared address, such as a CDN, mix their rhythms.
* The check reads at most 2,000,000 contact starts and 50,000
  source/destination/port groups, and keeps up to 20,000 starts per group.
  Anything beyond that is listed under `gaps`.
* Contact starts only: payload sizes, TLS fingerprints and DNS names are not
  used.
