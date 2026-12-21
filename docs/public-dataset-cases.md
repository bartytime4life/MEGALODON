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
* A window may label any rule a corpus can label: the three core rules, the threat rules
  the receipt scores (BEACONING, SLOW_SCAN, LATERAL_NEW_EDGE and the others listed in
  [accuracy receipts](detector-accuracy-receipts.md)) and BEACON_COMB.
* `threat_profile` is optional: threat-rule numbers and switches, as in a corpus manifest,
  for example `{"dns_names": true}` for the DNS name rules. It is copied into the corpus.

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

### Example: TQH-C2

[TQH-C2](https://doi.org/10.5281/zenodo.21523144) (Jeon and Park, v1.2.0, CC BY 4.0) runs
four C2 profiles at sleeps of 30, 300, 1,800 and 3,600 seconds with 0, 30 and 70 percent
jitter, 48 cells with benign background traffic, and ships Zeek logs and per-flow labels.
Write one window per cell for the implant host (positive for BEACONING and BEACON_COMB)
and one per background host (negative), taking hosts and times from the dataset's README
and labels, never from what a rule found. Keep the download and the corpus outside this
repository.

On a synthetic grid of the same shape (6 hours a cell at 30, 300 and 1,800 seconds, one
browsing host per cell; a two-hour version is in `tests/test_public_zeek_case.py`) with default settings, BEACON_COMB found the 0 and 30
percent cells at 30, 300 and 1,800 seconds and BEACONING only the 0 percent ones (its
default `beacon_jitter_percent` is 10). Neither found a 70 percent cell, and neither fired
on a browsing host. That is a synthetic result; the real cells are the test.
