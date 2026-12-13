# Release reproducibility record v1

`tools/release_rebuild_record.py` records who claims that a release candidate
is reproducible, and every independent attempt to rebuild it. The record is
bound to the candidate's release-evidence `packet.json` by SHA-256. It reads
the artifact digests from that packet.

## Input (`megalodon-release-reproducibility-input-v1`)

```json
{
  "schema": "megalodon-release-reproducibility-input-v1",
  "claim": {
    "claimant": "Release maintainer",
    "claimed_at": "2026-12-12T19:30:00Z",
    "artifacts": ["wheel", "sdist"],
    "source_date_epoch": 1765497600,
    "toolchain": [{"name": "CPython", "version": "3.12.3"}],
    "constraint_files": [{"path": "constraints/build-linux-cp312.txt", "sha256": "sha256:<64 hex>"}]
  },
  "rebuilds": [{
    "builder": "Independent reviewer",
    "environment": "Ubuntu 24.04 container, CPython 3.12.3",
    "performed_at": "2026-12-12T20:00:00Z",
    "attempts": 2,
    "artifacts": {"wheel": "sha256:<64 hex>", "sdist": "sha256:<64 hex>"}
  }]
}
```

### Claim

- The claim must name every condition: the claimant and time, the covered
  packet artifacts, `SOURCE_DATE_EPOCH`, at least one toolchain entry, and at
  least one repository-relative constraint file with its digest.
- A claim missing any of these is refused with `CLAIM_INVALID`.

### Rebuilds

- Each rebuild is its own entry: the builder, environment, time and attempt
  count, and the digest it produced for **every** claimed artifact.
- A missing digest is refused with `REBUILD_INCOMPLETE`.
- A builder with the same name as the claimant is refused with
  `REBUILD_NOT_INDEPENDENT`.
- Attempts that produced different digests belong in separate entries.

## Record (`megalodon-release-reproducibility-v1`)

Each rebuild gains a per-artifact `comparison` (candidate digest, rebuilt
digest, `match` or `mismatch`) and a `result`. The record's `status` is:

| Status | When |
| --- | --- |
| `unverified` | No rebuild has been recorded. The claim is not failed, only unchecked. |
| `mismatch` | Any rebuild has any artifact whose digest differs. Other rebuilds that match never average this away. |
| `reproduced` | At least one rebuild, and every compared digest matches. |

`counts` gives the number of rebuilds, matching and mismatching.

`generate` refuses with `OUTPUT_TOO_LARGE`, and writes nothing, when the
record would be over the 1 MiB that `verify` reads. The record adds
candidate digests and a comparison per rebuild, so an input under that
limit can still be refused.
A write that fails part way, for example on a full disk, is refused with
`OUTPUT_INVALID` and removes the partial file.

`verify` checks the record against the packet in four steps:

1. It recomputes the record from its own claim and rebuilds against the
   packet.
2. It refuses a record whose status, counts, comparisons or candidate digests
   were edited (`RECORD_INVALID`).
3. It refuses a record that names a different packet (`PACKET_MISMATCH`).
4. It refuses non-canonical bytes (`NONCANONICAL_JSON`).

## Not covered

- **Self-reported fields.** Claimant, builder and environment are
  self-reported. Authentication is `not_performed`.
- **Constraint files are not read.** Their digests are recorded as claimed.
- **No builds or network.** The tool builds nothing, runs no host command and
  makes no network request. A `reproduced` status shows equal digests under
  the listed conditions. It is not a SLSA level or a release approval.
