# Public dataset cases

Status, 21 Dec 2026: offline tooling only. No public dataset is bundled, mirrored or
downloaded by MEGALODON, and no receipt from public data has been recorded in this
repository yet. Packet captures and, since 21 Dec, Zeek conn.log files can be cut.

Public intrusion datasets publish packet captures with an attack schedule: which hosts did
what, between which times. `tools/public_pcap_case.py` cuts one such capture into a corpus
with origin `public_labelled`, which `megalodon-evaluate accuracy-receipt --corpus DIR`
scores like any other corpus. The receipt then names the dataset, its licence, its citation,
where its labels come from and the SHA-256 of the exact capture that was read.

## Steps

1. Download the dataset yourself, under its own terms, outside this repository. Check the
   licence first: several well-known sets name none and ask only for a citation, so keep
   their captures and corpora local and never commit them.
2. Convert pcapng to classic pcap if needed: `editcap -F pcap in.pcapng out.pcap`.
3. Write a label plan from the dataset's documentation, before replaying anything (below).
4. Run `python tools/public_pcap_case.py PLAN.json CAPTURE.pcap NEW_CORPUS_DIR`. The tool
   reads the capture once, streaming, and writes a new directory; it never adds to an
   existing corpus.
5. Score it: `megalodon-evaluate accuracy-receipt --corpus NEW_CORPUS_DIR --source-commit ... --source-tree ...`.

## Label plan (`megalodon-public-label-plan-v1`)

```json
{
  "schema": "megalodon-public-label-plan-v1",
  "corpus_id": "dataset-day-or-part",
  "source": {
    "name": "Dataset name and version",
    "url": "https://dataset page",
    "license": "Licence as the dataset states it, or 'none stated; citation requested'",
    "citation": "The citation the dataset asks for",
    "labels_basis": "Where the windows and labels below come from (page, table, section)",
    "retrieved_at": "2026-12-15T00:00:00Z"
  },
  "population": "What these windows represent",
  "labelling_rules": ["How each label was decided from the dataset's schedule"],
  "labeller": "Who wrote this plan",
  "limitations": ["Optional caveats"],
  "windows": [
    {"id": "attack-window", "start": "...-05:00", "end": "...-05:00", "hosts": ["192.0.2.10/32"],
     "labels": {"PORT_SCAN": "positive", "DNS_TUNNELING": "negative"}, "note": "Optional"}
  ]
}
```

* Every window time needs a zone offset. Dataset schedules are often local time; a plan
  without an offset is refused rather than guessed.
* `hosts` (optional) keeps only packets whose source or destination is in one of the
  networks. Use it to separate the labelled attacker from background traffic.
* Each window becomes one case and must fit the receipt's limits: 100,000 packets and 8 MiB.
  A larger window is refused with `WINDOW_TOO_LARGE:<id>`; split it or narrow its hosts.
  A window that matches no packet is refused with `WINDOW_EMPTY:<id>`, which usually means a
  wrong time zone or capture.
* `archive_sha256` is computed from the capture and cannot be declared in the plan.
* A key written twice anywhere in the plan, such as the same rule twice in one window's
  `labels`, is refused with `DUPLICATE_FIELD` instead of keeping the last value.
* `detector_profile` is optional and defaults to the lab scenario profile.
* A window may label the three core rules, BEACON_COMB and the threat rules the receipt
  scores (BEACONING, SLOW_SCAN, LATERAL_NEW_EDGE and the others listed in
  [accuracy receipts](detector-accuracy-receipts.md)), except the DNS-name rules
  (DNS_TUNNEL_CHURN, DNS_TUNNEL_VOLUME, DIRECT_IP_CONNECT, DGA_DOMAIN, OAST_CALLBACK,
  LOOKALIKE_DOMAIN), TLS_WITHOUT_SNI, DNS_BYPASS and the four local-network rules: a cut
  capture keeps DNS query lengths but no names, answers, TLS or local-network fields, so
  those are refused with `INVALID_LABELS`.
* `threat_profile` is optional: threat-rule numbers and switches, as in a corpus manifest,
  for example `{"lateral_learning_hours": 1}`. It is copied into the corpus.

## What the receipt can and cannot say

Labels are the dataset authors', applied by window and host, so they carry that dataset's
own labelling errors. CIC-IDS2017's original labels, for example, have documented errors.
Prefer corrected labels where they exist, and say so in `labels_basis`. The counts describe
only the windows cut, not the dataset or any other network.

## Zeek connection logs (`tools/public_zeek_case.py`)

Command-and-control datasets often publish Zeek logs beside captures that run to tens of
gigabytes. `python tools/public_zeek_case.py PLAN.json conn.log NEW_CORPUS_DIR` cuts a
conn.log with the same label plan. TSV (with its `#fields` line) and JSON-lines logs are
read, plain or gzip-compressed; the receipt records the SHA-256 of the file as stored.

* A Zeek record is one connection, not a packet. Each becomes one connection-start row at
  its `ts`: TCP without flags (the flow-record form the detectors treat as a contact start)
  or UDP, with no byte count. ICMP and other portless records are skipped and counted.
* So only connection-start rules can be labelled: BEACONING, BEACON_COMB and
  LATERAL_NEW_EDGE. Any other label is refused with `INVALID_LABELS`.
* Zeek writes a record when its connection ends, so a log is not in time order. Each case
  is sorted by `ts` before it is written.
* A line over 64 KiB is refused with `LOG_LINE_TOO_LONG`, a damaged gzip file with
  `LOG_UNREADABLE`; malformed records are counted in the corpus limitations.

### Declared stand-ins and per-flow labels

Two optional plan fields serve labs whose addresses or labels do not fit window and host:

* `address_map` (both tools): `{"original": "stand-in"}`, one address for another or a
  network for another of the same size (each host keeps its offset), at most 64 entries, no
  overlaps or chains. The beacon, lateral and upload rules judge each end as internal
  (RFC 1918 and similar) or public, and testbeds rarely number hosts that way: a C2 server
  on a private address, or a lab network on public space. Windows and hosts match the
  original addresses; every replacement is written into the corpus limitations.
* `flow_labels` (Zeek tool only, per window): keep only records whose `uid` the dataset's
  own label file, given with `--flow-labels LABELS_JSONL` (JSON lines with `uid` and
  `label`), labels with one of these. A flow labelled twice differently is refused with
  `FLOW_LABEL_CONFLICT`; the label file's SHA-256 goes into the limitations.

### TQH-C2 results (21 Dec 2026)

[TQH-C2](https://doi.org/10.5281/zenodo.21523144) (Jeon, D. and Park, D., v1.2.0, CC BY
4.0) runs a fleet of 15 to 40 victim agents beaconing to a C2 server in 36 cells: profiles
A (Sliver, TLS), B (Merlin, QUIC) and C (Mythic, HTTP) by sleeps of 30, 300, 1,800 and
3,600 s by jitter of 0, 30 and 70 percent, with benign browsing beside it.
`tools/tqh_c2_plans.py LABELS_DIR PLANS_DIR` writes one plan per cell from the extracted
`TQH-C2_labels_v110.zip` (SHA-256 `9a76cf80...ef58`): a `cell` window (every flow,
positive) and a `benign` window (flows the authors labelled `benign` or
`benign_external`, negative). The C2 server gets a public stand-in, and testbed C's
172.40.0.0/24 network, which is not private space, is shown as 10.40.0.0/24.

Scored at main 2d987ae8 with default settings, one case per window (36 positive, 36
negative). The data and corpora stay outside this repository.

| Rule | Cells fired (positive) | Benign windows fired | Misses |
|---|---|---|---|
| BEACON_COMB | 25 of 36 (23 on the C2 server itself) | 6 of 36 | all 12 B cells; C at 30 s with 70 % |
| BEACONING | 12 of 36 | 0 of 36 | every 3,600 s cell, every B cell, most jittered cells |

Per profile, BEACON_COMB found the C2 server in all 12 A cells, including 70 percent
jitter (13 to 40 of the victims each), and in 11 of 12 C cells. At 70 percent jitter in C
it found only 1 or 2 of the 30 to 40 victims. BEACONING fired in every 0 percent cell
below 3,600 s in A and C, in A at 300 and 1,800 s with 30 and 70 percent, and in C at 30
and 300 s with 30 percent. Its default
`beacon_jitter_percent` is 10 and `beacon_max_interval_seconds` is 3,600, so the 3,600 s
cells fall at or past its edge.

What it shows:

* **Long-lived sessions hide the rhythm.** Merlin over QUIC (B) holds one connection per
  victim for the whole cell, so the conn.log has about two starts per victim and neither
  rule has a rhythm to fit. The two B cells counted as positive fired on benign traffic,
  not on the C2 server. Catching that needs request timing inside a session, which a
  conn.log does not carry.
* **The comb's false fits are scheduled benign browsing.** The 6 benign windows that fired
  are 7 findings in all, each 9 to 11 visits from one victim to one public site (CDN,
  Wikimedia and Microsoft addresses) that the benign generator happens to repeat. Each
  window has hundreds of such pairs.
* **Internal means RFC 1918 and similar.** Testbed C's lab network is 172.40.0.0/24. That
  is public space, so without the stand-in no rule treats its hosts as internal. An owner
  whose LAN uses such space gets the same silence unless it is named in
  `threat_detection.internal_networks` ([threat detection](threat-detection.md#your-own-networks-outside-private-space)).

These are counts over 72 cases from one lab, not a rate for any other network.
