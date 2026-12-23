# Accuracy receipt from your own traffic

Use existing, owner-authorized recordings to make a [detector accuracy
receipt](detector-accuracy-receipts.md) for
[#1418](https://github.com/bartytime4life/MEGALODON/issues/1418). Only use
`owner_authorized_real` for real observations with known provenance. Keep
synthetic fixtures in their own evidence category.

## What is recorded

`tools/owner_traffic_case.py` reduces input to event metadata without saving
packet bytes or hashes of those bytes. The recordings and the corpus contain
private addresses. Keep them on the owner's computer and outside the repository.

| Case | Expected observation | Label for `PORT_SCAN` |
| --- | --- | --- |
| `ordinary-use` | Ordinary activity | Negative |
| `fast-scan` | A documented burst of connection attempts | Positive |
| `slow-scan` | A documented sequence spread over time | Positive |

`SYN_FLOOD` and `DNS_TUNNELING` are negative in all three. The labels are fixed
in the tool before anything is recorded. The slow case can fall outside the
detector window. An ordinary name lookup can raise a false `DNS_TUNNELING`
alarm. Keep both outcomes in the receipt.

## Build a receipt offline

Use a private directory with three matching files per case. The recorder
writes `<case>.jsonl` and `<case>.count`. The corresponding `<case>.txt` must
contain the original tcpdump closing counts from the same recording. Equal
packet totals alone cannot establish that the files came from the same run.

From a clean checkout of the revision under test, set `RUN` to that directory.
Confirm that the recordings were authorized and that the case labels describe
what occurred before using the owner confirmation flag. Both output directories
must be new.

```bash
: "${RUN:?Set RUN to the private recording directory}"
python3 -B tools/owner_traffic_case.py build "$RUN" "$RUN/corpus" --owner-authorized &&
python3 -B -m megalodon.evaluation accuracy-receipt --corpus "$RUN/corpus" \
  --source-commit "$(git rev-parse HEAD)" --source-tree "$(git rev-parse 'HEAD^{tree}')" \
  --out "$RUN/receipt"
```

## When it refuses

| Code | Meaning |
| --- | --- |
| `CAPTURE_NOT_PCAP`, `NOTHING_RECORDED` | The input was invalid or empty. |
| `NO_TCPDUMP_COUNTS` | Capture loss is unknown. Preserve the original evidence. |
| `COUNTS_DISAGREE` | The recorder and tcpdump packet totals differ. Verify the source files. |
| `SCAN_NOT_SEEN` | The observations do not support the case label. |
| `ALREADY_RECORDED` | A recording already exists. Preserve it and use a new directory for a different run. |

## What it does not show

One computer, one session and three cases cannot establish a representative
error rate. Only IPv4 TCP packets without ACK or RST and DNS over UDP port 53
are recorded. IPv6, encrypted DNS and misses of `SYN_FLOOD` and `DNS_TUNNELING`
are outside the measured scope.
