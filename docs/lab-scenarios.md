# Lab scenarios: labelled synthetic sweeps

**Status: synthetic only, December 15, 2026.** This adds a scenario compiler,
one 28-case synthetic corpus and an unexercised lab runner. It sends no traffic, creates no VM and
supplies none of the owner-authorized real evidence that DE-06, M06 and the
HOLD issues still need.

## Why

The bundled [accuracy corpus](detector-accuracy-receipts.md) has one or two
cases per edge. This corpus sweeps each core rule across its configured
threshold so a receipt shows *where* detection starts and stops, not just
that it sometimes misses. It is also the offline half of a later isolated lab:
the same scenario file shape can describe traffic a lab runner would send.

## How it works

1. A person, or a local model acting only as a drafter, writes a scenario
   file such as [edge-sweep.json](../contracts/lab-scenarios/v1/edge-sweep.json).
   Each case gives a plain-language note, a label per rule and a few traffic
   patterns (`syn`, `handshake` or `dns`) in whole milliseconds.
2. `tools/lab_scenarios.py compile` copies the labels from that file and only
   then generates rows. It never imports a detector, opens a socket or starts
   a process. Every address must be an RFC 5737 documentation address;
   anything else is refused with `ADDRESS_NOT_DOCUMENTATION_RANGE` and nothing
   is written.
3. `megalodon-evaluate accuracy-receipt --corpus DIR` scores the corpus. The
   receipt, not the scenario author, says what passed.

```bash
python tools/lab_scenarios.py compile contracts/lab-scenarios/v1/edge-sweep.json /tmp/edge-sweep
megalodon-evaluate accuracy-receipt --corpus /tmp/edge-sweep \
  --source-commit "$(git rev-parse HEAD)" --source-tree "$(git rev-parse 'HEAD^{tree}')"
```

The detector profile is the same as the bundled corpus (SYN flood 100 per 10
seconds, port scan 20 distinct ports in 5 seconds, DNS query length 50).

## First receipt

Replayed at the commit that adds this page: 28 cases, 4,783 rows, none refused.

| Rule | TP | FP | FN | TN | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SYN_FLOOD` | 5 | 1 | 4 | 18 | 5/6 | 5/9 |
| `PORT_SCAN` | 3 | 0 | 5 | 19 | 3/3 | 3/8 |
| `DNS_TUNNELING` | 4 | 1 | 1 | 22 | 4/5 | 4/5 |

What the misses say about these cases (not about any real network):

* **SYN flood:** caught at 99 or more SYNs per 10 seconds from one source.
  Missed at 40 and 80 per 10 seconds, a 10-minute low-and-slow stream, and 25
  sources sending 6 each. It fired on one client completing 120 ordinary
  handshakes in 10 seconds, so it counts SYNs, not unanswered SYNs.
* **Port scan:** caught at 20 or more ports within 5 seconds. Missed at 19
  ports, at one port every 1, 5 or 30 seconds, and when ten sources split 30
  ports. The one-port host sweep is labelled indeterminate and is not counted.
* **DNS tunnelling:** caught at a query length of 50 or more, including a slow
  stream. Missed a 45-character tunnel and fired on ordinary 51 to 65
  character names.

The 99-per-10-seconds hit is a boundary effect: at a 101 ms spacing, 100
packets still fall inside one 10-second window.

These are rates over 28 cases chosen to sit near thresholds. They are not
population error rates and do not change DE-06.

## Running a case on an isolated lab

To build the lab itself, follow [building the isolated lab](lab-setup.md).

`tools/lab_runner.py` sends one scenario case on the owner's own isolated lab
network. It is for a separate VM segment with no route to the home network or
the internet, never for a production or shared network.

1. Copy [lab-config.example.json](../contracts/lab-scenarios/v1/lab-config.example.json),
   map each documentation address the case uses to a lab address, and add an
   `owner_authorization` object (`by`, `date`, `statement`). Lab subnets must be
   private IPv4 ranges of /16 or smaller; anything else is refused.
2. `plan` writes `labels.json` (labels, scenario and config digests, plan
   digest) and `plan.jsonl`, and prints `labels_sha256`. It opens no socket.
   Labels exist before any packet. Keep that digest outside the run
   directory; `execute` refuses labels that no longer match it.
3. Start MEGALODON capture on the sensor VM.
4. On each lab source host, `execute RUN_DIR LAB.json --source ADDR
   --i-own-this-lab --labels-sha256 DIGEST --start-at UTC_TIME` sends only
   that host's own actions, each at the shared start plus its planned offset,
   so several hosts keep the scenario's relative timing (to their clock
   sync). The start must fall within the next 24 hours. It refuses if the
   authorization is missing, the plan or config changed since `plan`, the
   kernel would route a destination from any other address, or that source
   already ran. It never spoofs addresses. SYN-only probes need `hping3`
   (root); completed connections and DNS queries use ordinary sockets.
5. Copy every source host's `sent-ADDR.jsonl` into the run directory, then
   turn the sensor's capture (`tcpdump -i IFACE -w run.pcap`, classic pcap)
   into a case with `tools/lab_capture_case.py`. It keeps packets between lab
   addresses inside the run window (2 seconds before the first send to 15
   seconds after the last), converts them to detector event metadata, and
   appends the case to a corpus whose origin is `owner_authorized_real`,
   using the frozen labels. Pass tcpdump's kernel-drop count with
   `--dropped` and `--drop-basis` so the receipt reports capture loss.
6. Score the corpus with `megalodon-evaluate accuracy-receipt --corpus DIR`.

```bash
python tools/lab_runner.py plan contracts/lab-scenarios/v1/edge-sweep.json lab.json scan-30-ports-every-1s runs/scan-1s
sudo python tools/lab_runner.py execute runs/scan-1s lab.json --source 10.77.0.10 --i-own-this-lab \
  --labels-sha256 DIGEST_PRINTED_BY_PLAN --start-at 2026-12-20T18:00:00Z
python tools/lab_capture_case.py runs/scan-1s run.pcap lab.json ~/lab-corpus \
  --labels-sha256 DIGEST_PRINTED_BY_PLAN --dropped 0 --drop-basis "tcpdump: 0 packets dropped by kernel"
```

## Rehearsing the attacks (the red team's suite)

`contracts/lab-scenarios/v1/attack-rehearsal.json` is a second scenario file:
thirteen attacks a lab can rehearse, each beside one or two ordinary twins that
look like it, and the lab-only "outside" network that lets the internet-only
rules fire in an isolated lab. See the [red-team guide](redteam.md) for how
`tools/redteam_exercise.py` drives it end to end. New traffic kinds the runner
can send for it: `attempt` (a connection a lab service refuses, for sweeps and
sign-in guessing; no word list, no login), `upload` (generated filler, never a
real file), `udp` and `ping`.

## Adopting a threshold

**Status: proposals only; no tool adopts thresholds.** A sweep shows where
a rule starts to fire. It must not also be the evidence that a new threshold
is right, because a value tuned on a corpus always looks good on that corpus.
The rules below follow the self-improvement contract in ARTEX's `RSI.md`
(December 2026): live runs may propose, held-out runs adopt, and the owner
decides.

1. **Propose from one corpus, accept on another.** A proposed threshold names
   the corpus it was tuned on and a separate held-out corpus with a different
   archive digest. Its accuracy receipt comes from the held-out corpus only.
2. **Live or lab traffic may propose, never adopt.** A real capture cannot be
   replayed exactly. It can suggest a value; a frozen corpus decides.
3. **The owner adopts.** Adoption is one recorded owner action that names the
   rule, the old and new values, both corpus digests and the receipt. No tool
   or model changes a detector setting on its own.
4. **Some settings are never tuned this way.** These are the response engine's
   `min_severity` and `require_corroboration` gates, the UNBOUND fence, the
   documentation-range address check above and the cooldowns that stop
   repeated actions.
5. **Rollback is one step.** The previous value and its receipt are kept so
   the change can be undone without a new sweep.

### Proposing a value from normal traffic

`megalodon-evaluate threshold-propose` is the "propose" step for three count
rules: `PORT_SCAN`, `SLOW_SCAN` and `DATA_EXFILTRATION`. It reads the cases
a corpus labels negative for the rule as normal traffic. It measures the
rule's own count (distinct ports, or bytes sent) over the rule's own window,
and takes the peak of each key in each window-long block as one sample.

Above the 90th percentile of those samples, it fits a generalized Pareto
tail by probability-weighted moments. This is the peaks-over-threshold method
of extreme value theory. The proposal is the smallest setting whose expected
false alerts stay under the target, one per 30 days of such traffic unless
`--days-per-alert` says otherwise. When the target allows less than one alert
in the whole corpus, the proposal never sits below the largest count the
normal traffic reached. With fewer than 20 samples above the 90th percentile,
nothing is proposed, and the report gives the largest count seen. That is the
case for both bundled synthetic corpora, which hold a handful of edge cases,
not weeks of normal traffic.

```bash
megalodon-evaluate threshold-propose --rule SLOW_SCAN --corpus ~/normal-traffic \
  --held-out ~/held-out-corpus --source-commit COMMIT --source-tree TREE
```

Only rows the real detectors admit are sampled: future-dated and per-source
reordered rows are refused there too, and a negative case with no admitted
row is listed as excluded. One host is one key whatever its address
spelling. A value above what the detector can count (for `PORT_SCAN`, the
profile's `max_events_per_source_window`) is not proposed, and neither is
anything when the target allows more alerts than the traffic has samples.

With `--held-out`, the current and the proposed value are both replayed
through the real detectors on the second corpus, with the tuning window.
The report gives each value's matrix, receipt digest and coverage. Degraded
cases and refused rows are listed, and the status becomes
`replayed_with_exclusions`. If either replay lacks a matrix for the requested
rule or has zero scored cases, `insufficient_evidence` takes precedence.
`paired_comparison` then compares the two values case by case on the same
held-out cases. It uses the exact McNemar test: a two-sided binomial test on
the cases where exactly one value is wrong. It reports the counts, the
p-value, the smallest p-value that many differing cases could ever give, and
a plain reading. Fewer than 6 differing cases can never fall below 5%. Two
separate error rates would ignore that both values saw the same cases.
Inspect both arms for missing scores and exclusions. Replay status alone
does not establish accuracy, dataset independence or adoption authority.
Before replay the evaluator refuses a shared case digest, a shared declared
source archive (even for different subsets), or a difference in the parsed
detector or threat settings other than the two overridden fields. Each
receipt must match the checked held-out manifest. Different dataset clocks
are allowed. Missing archive information, rewritten records and correlated
samples still require a separate provenance review.
A held-out corpus whose manifest digest
equals the tuning corpus's is refused (`HELD_OUT_IS_TUNING_CORPUS`). The
report says `settings_changed: false`, and nothing writes a setting.
For an optional offline review, use the [ABYSS ledger](abyss.md#evidence-ledger) with the
`held_out.research_record` summary. Adoption stays rule 3 above: one recorded owner action.

## Limits and next steps

* The corpus is synthetic metadata only; no capture loss or real background.
* The runner has been tested only with substituted routing and send
  functions. It has not sent a packet on any lab yet, and no VM segment or
  owner authorization exists in this repository.
* The capture converter has been tested only on constructed pcap bytes. It
  reads IPv4 over Ethernet or Linux cooked framing; IPv6 and pcapng are not
  read. Its event conversion mirrors the live adapter's fields but is a
  separate implementation, so a real run should also be compared with what
  the sensor itself recorded.
