# Public dataset cases

Status, 15 Dec 2026: offline tooling only. No public dataset is bundled, mirrored or
downloaded by MEGALODON, and no receipt from public data has been recorded in this
repository yet.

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

## What the receipt can and cannot say

Labels are the dataset authors', applied by window and host, so they carry that dataset's
own labelling errors. CIC-IDS2017's original labels, for example, have documented errors.
Prefer corrected labels where they exist, and say so in `labels_basis`. The counts describe
only the windows cut, not the dataset or any other network.
