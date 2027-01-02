# Offline metadata analysis v1

[Compare two status calls](current-state.md#check-the-process-mode) before interpreting a Stage 0 result. The reported filter state belongs to the invocation that produced it.

![Linux process mode and filter status with and without the explicit offline flag.](../assets/docs/2026-12-16/modes.svg)

For December 4 source and test evidence, see the [refresh](documentation-refresh-2026-12-04.md).
The [HUD packet inspector](hud-workflow.md) reads already-retained metadata.
The [TShark 4.6.4 note](#tshark-464-on-ubuntu-26041) keeps the changed parser,
the temporary-file probe and the AppArmor path restriction distinct.

For completed-hour co-occurrence in the installed HUD, see
[Layered activity review](layered-activity-review.md). That retained-evidence
path is separate from the isolated offline command described here.

Status: ● implemented optional Linux analysis path with synthetic regression
coverage. Closed [issue #25](https://github.com/bartytime4life/MEGALODON/issues/25)
records one pinned header-only installed-TShark probe. Other versions, arbitrary
captures, and operational containment remain separate acceptance work.

This optional command is an isolated analysis path, not an ingestion change to
`megalodon run`. It produces private local reports. It does **not** write to the
existing SQLite store, change fixed MVP rules, serve HTTP, capture live traffic,
replay packets onto a network, plan/apply a firewall action, or export to a SIEM.
The proposed automation contract is not implemented by this command.

Implementation is not deployment approval. The delivery history is already on
`main`; closed [issue #3](https://github.com/bartytime4life/MEGALODON/issues/3)
records the owner-directed review workflow, without a server-enforced
independent-human approval floor. Independent operational acceptance remains
separate. This document does not grant retrospective approval or authority to
analyze data.

## Isolated analyst operations

Analyze only captures/logs that the operator has authority to handle. Use a
separate Linux analyst VM with no network egress, no shared credentials, no
cloud-synchronized input/report directories, and no access to production
management interfaces. Run as a non-root, capability-free account. The command
rejects root and nonzero inherited/permitted/effective/ambient capabilities;
an inheritable capability that some desktop sessions hand every program
(`CAP_WAKE_ALARM`) is discarded first, so nothing it starts can inherit it, and
one that cannot be discarded is refused. It does not create a VM, network
namespace, seccomp policy, or resource cgroup.

Install and security-update the OS and Wireshark in a separate maintenance
phase, then disconnect the analysis environment before loading hostile input.
Verify the installed vendor package and record its exact version in the local
case record. Only `/usr/bin/tshark` is accepted; symlink executables, non-root
ownership, writable group/world permissions, set-ID bits, and file capabilities
are rejected. System-wide native plugins, dissectors, libraries, and preferences
remain trusted dependencies. A private HOME/config directory and `-n` reduce
accidental user-configuration/name-resolution behavior; they are **not an OS
sandbox or proof of zero egress from a compromised analyzer**.

Use encrypted local storage with a finite retention period, per-case quotas,
backups restricted to the same policy, and operator-reviewed deletion. Set
independent VM/cgroup memory, CPU, process, and disk limits. The Python parent
bounds input/output and record counts, but does not cap the native analyzer's
address space. Do not analyze on network filesystems or concurrently edited
captures. Descriptor-relative opens reject symlinks at every path component,
traversal, devices, FIFOs, directories, and multi-link files. Size and inode/time
checks detect ordinary input mutation; this is not an atomic filesystem snapshot
or protection against a malicious kernel/root owner.

Wireshark desktop is a separate, manual deep-inspection surface in the isolated
VM. Capture filters can reduce collection scope; display filters, columns,
coloring rules, Expert Info, and I/O graphs are analyst views, not MEGALODON
rules. Set capture/ring-buffer quotas in the collection tool before collection.
This command neither configures a collector nor imports packet-byte views,
comments, extracted objects, DNS names, TLS names, or HTTP content.

## Run commands

Working directory: the reviewed MEGALODON checkout on the analyst Linux host.
The examples assume `~/Projects/MEGALODON`, an already-created `.venv`, and an
operator-created local input directory. Replace paths and case identifiers with
non-sensitive local values. Do not run with sudo. The output directory must not
exist; its parent must already exist and must not contain symlink components.

```bash
cd "$HOME/Projects/MEGALODON"
. .venv/bin/activate
python -m megalodon.offline --help

python -m megalodon.offline \
  --source tshark \
  --input-root "$HOME/Analysis/case001/input" --input capture.pcap \
  --output "$HOME/Analysis/case001/run001" --case case001 \
  --max-records 10000 --timeout 30
```

For a separately produced Zeek JSON `conn.log`:

```bash
cd "$HOME/Projects/MEGALODON"
. .venv/bin/activate
python -m megalodon.offline \
  --source zeek-json \
  --input-root "$HOME/Analysis/case001/input" --input conn.log \
  --output "$HOME/Analysis/case001/zeek001" --case case001 \
  --zeek-version 8.2.2
```

A whole day works too, also as the zipped hourly files that Zeek leaves behind.
Name them all in one run ([how a whole day is read](#a-whole-day-of-zeek-logs)):

```bash
cd "$HOME/Analysis/case001/input"
"$HOME/Projects/MEGALODON/.venv/bin/python" -m megalodon.offline \
  --source zeek-json --input-root "$PWD" --input conn.*.log.gz \
  --output "$HOME/Analysis/case001/day001" --case case001 --zeek-version 8.2.2
```

`8.2.2` is an example, not a supported-version certification: supply the actual
producer's three-part version. It is recorded as **operator-declared,
unverified**. Use `--source zeek-tsv` for classic tab-separated `conn.log`.
Successful Zeek CLI summaries and manifests additionally include
`source_quality: {"status": "unverified", "producer_profile": "not_qualified", "completeness": "not_attested"}`.
The complete run status describes local parsing/report publication; it does
not certify the producer or the completeness of the supplied source. When flows
of other protocols were left out, `completeness` reads `other_protocols_left_out`
and the count stands beside it ([how that works](#flows-of-other-protocols)). In
particular, JSONL truncation exactly between records remains syntactically valid.
See the [digest-bound candidate fixture packet](../contracts/zeek-conn-log/v1/qualification/README.md)
and the remaining [#445](https://github.com/bartytime4life/MEGALODON/issues/445) gates.
The read-only dashboard reader accepts these exact quality declarations and
legacy manifests, rejects changed/extra quality claims, and retains its existing
bounded projection shape. TShark manifests do not accept the Zeek-only field.
One run selects one source; no joining, packet reconstruction, or cross-source
deduplication is performed. Never add packet and flow record counts together.

To compare against a previous local baseline, deliberately copy only that
reviewed `baseline.json` under the input root and add
`--reference-baseline baseline.json`. The previous output directory remains
read-only to the command. Baseline identity is schema/adapter/kind-qualified;
a packet baseline cannot be used for flows, and JSON/TSV adapter identities are
not interchangeable in v1. No ambient baseline is loaded or updated.

## Read-only baseline comparison

The separate comparison command reads two existing `offline-baseline-v1` files
and prints one `offline-baseline-comparison-v1` JSON receipt. It does not run
TShark, Zeek, Qwen, the service, or the dashboard. It does not create an output
directory, report file, database, hash, or action. Its input root and two relative
file names are explicit; duplicate options and abbreviated options are rejected.

From the reviewed checkout and a prepared non-root Linux analyst environment:

```bash
cd "$HOME/Projects/MEGALODON"
.venv/bin/python -m megalodon.offline.compare \
  --input-root "$HOME/Analysis/case001/input" \
  --reference before.json --current after.json
```

Deliberately place the selected existing baselines under that local root first.
The command reuses the descriptor-relative regular/single-link file reader,
8 MiB per-file ceiling, ASCII JSON, duplicate-key rejection, four-level nesting
bound, input-change checks, and non-root/capability-free Linux preflight. Files
are read sequentially, not as an atomic pair. An operator must select stable,
authorized inputs and keep the terminal/output private; ports and aggregate
counts can reveal operational patterns even without addresses.

All three baseline consumers share semantic validation. Integer fields must be
JSON integers, not strings, booleans, or fractions. Schema, adapter and record
kind must be supported. Counts in protocol, byte-band, and minute partitions
must sum to `record_count`. Every admitted TCP/UDP record in these adapters has
a destination port, so destination-port counts must sum to the corresponding
TCP/UDP count separately. Duplicate groups, missing port counts, and borrowing
records from another protocol are invalid. Existing valid v1 reports keep the
same shape; malformed files previously admitted by weaker checks are refused.
No input is silently repaired. This consistency check is not source attestation
and does not reconcile aggregates against their original records.

Comparison requires the same adapter and record kind, at least five reference
records (the existing candidate-analysis floor), and a nonempty current sample.
Five records are a mechanical minimum, not statistical adequacy. Each sample
is bounded to 10,000 packets or 100,000 flows. Empty completed reports remain valid for dashboard
display but cannot supply a current comparison denominator.

| Receipt field | Meaning |
| --- | --- |
| `reference_records`, `current_records` | Exact separate denominators of accepted records |
| `comparison_basis` | `accepted_record_share`; each row's count divided by its own sample's denominator |
| `protocols` | Every represented protocol, its two counts, and exact share direction |
| `changed_destination_ports` | Sorted protocol/port rows whose share differs; at most 256, and then the ones with the largest difference in share |
| `changed_destination_ports_count` | How many ports differ, also when the list is cut |
| `byte_bands` | All three fixed record-size bands (`small`, `medium`, `large`), always present, with the same two counts and share direction as a port row |
| `changed_relative_minutes` | Sorted relative-minute rows whose share differs, using each baseline's own earliest-record-relative bin numbering; at most 256 |
| `relative_minute_bin` | Only when more than 256 minutes differ: `60` or `1440`. The rows are then whole hours or days, each named by its first minute |
| `change` | `not_in_reference`, `not_in_current`, `share_increased`, `share_decreased`, or `share_unchanged` |
| `quality_label` | Always `uncalibrated` |
| `truncated` | True when the port list is cut; more than 256 changed days fails the whole comparison |
| `network_access_performed`, `persistence_status`, `action_status` | False, `not_attempted`, `not_attempted` |

`byte_bands` lists all three categories unconditionally, since it is a closed
enumeration rather than an open set like ports or minutes: a band with a zero
count on both sides reports `share_unchanged`, not `not_in_reference`. Because
mass leaving one band must land in another, a real byte-size shift typically
surfaces at least two rows together. `changed_relative_minutes` compares bin
numbers directly; it does not align two baselines to a shared wall-clock
window; the offline-anomaly dossier's window-qualified comparison in
[`docs/anomaly-pipeline.md`](anomaly-pipeline.md) is the tool for that.
The exported receipt's `limitations` carries both this independent-origin
caution and the distinction between record-size counts and byte volume or
bandwidth, so the context survives when JSON is reviewed outside this guide.

Shares are compared by integer cross multiplication, without rounding. For
example, 3 of 6 reference records and 2 of 4 current records have equal shares;
the port is omitted from the changed list. Doubling a sample without changing
its distribution does not create a distribution change. Original sample sizes
remain visible. An unchanged list says nothing about absolute volume, byte
volume, traffic per second, coverage, intent, or protection.

The receipt contains no addresses, host labels, capture times, raw paths, model
text, payload-derived identifiers, or selected-file hashes. It is limited to
64 KiB including its newline. Success exits 0; input/comparison errors exit 1
with a fixed non-echoing failure receipt on stdout; argument errors exit 2 with
a fixed receipt on stderr. There are no successful partial receipts.

`not_in_reference` means unobserved in the selected sample, not newly created
on the network. Collection windows, producer/capture loss, independent sample
quality, and provenance are absent from baseline v1. Relative minute bins do
not supply source-hours or simultaneous coverage. No p-value, Bayesian
posterior, confidence interval, maliciousness score, detection threshold,
calibration, or action authority is produced. A later source-qualified run
receipt would need to establish those missing measurement assumptions before
statistical inference or a dashboard comparison surface is considered.

The repository acceptance suite launches the installed comparison module as a
real subprocess on Linux with isolated Python flags, private synthetic files,
and the actual identity/capability preflight. It skips with a visible reason on
root or non-Linux test hosts. A non-root pass requires a bounded successful
receipt, empty stderr, byte-identical inputs, and no added input-root entries.
Separate adversarial unit tests deny network, analyzer, model, database,
firewall, subprocess, and write calls from the command. These tests are not
installed-TShark evidence and do not authorize operator telemetry.

## Fixed limits and file boundary

| Boundary | Default and hard ceiling |
| --- | --- |
| Packet capture | One file, 64 MiB, nonempty regular file, one hard link |
| Zeek logs | At most 100 files, 128 MiB together both as stored and unpacked; each one a nonempty regular file with one hard link |
| Packets scanned | 10,000; operator may lower it |
| Zeek flows scanned, with those left out | 100,000; operator may lower it |
| Analyzer stdout | 8 MiB total, retained only in bounded memory |
| Analyzer stderr | 32 KiB total, counted and discarded |
| Zeek input line | 16 KiB; ASCII JSON/TSV only |
| TShark field row | 1,024 bytes, or a smaller configured line limit |
| Replay subprocess timeout | 30 seconds; operator may lower it |
| Reading Zeek logs | 120 seconds; operator may lower it |
| Separate version probe | 5 seconds, 8 KiB stdout, 4 KiB stderr |
| Complete report set including manifest | 16 MiB for packets, 48 MiB for flows |
| Candidate findings | 256; overflow fails a packet run, and a Zeek run [keeps a selection](#when-there-are-too-many-findings) |
| Reference baseline | 8 MiB, JSON nesting at most four levels |

The replay and version probe have separate deadlines; 30 seconds is **not**
the entire command's end-to-end deadline. File reads, report writes, and bounded
post-processing are not protected against uninterruptible kernel I/O. A Zeek
read deadline is checked between bounded line reads. Process groups are killed
and the direct child reaped on completion or failure. Host process supervision
remains necessary for kernel-level hangs and power-loss recovery.

TShark reads an already-open file descriptor through `/proc/self/fd/N`, never an
input-selected command. Only uncompressed `.pcap`/`.pcapng` with recognized magic
are allowed. It scans at most the requested record ceiling **plus one**; that
extra frame detects overflow and causes failure rather than a successful prefix.
Both pipes are drained together, with no shell and no raw diagnostic echo.

## Versioned typed adapters

### `tshark-fields-v1`: packets

Fixed argv uses `-n -l -r /proc/self/fd/N -c LIMIT_PLUS_ONE -T fields`, no header,
tab separator, no quoting, and all field occurrences with comma aggregation.
The exact field allowlist is:

```text
frame.time_epoch ip.src ip.dst ipv6.src ipv6.dst ip.proto ipv6.nxt
 tcp.srcport tcp.dstport udp.srcport udp.dstport tcp.flags frame.len
```

When the installed TShark decodes a built-in synthetic capture identically
with and without it, the command also ends with `--only-protocols` and the
protocols those fields come from, so a saved capture from an unknown source
reaches a small fixed set of dissectors. The check costs three short TShark
runs (the protocol table, then the synthetic capture twice) and falls back to
unrestricted dissection on any difference; see
[`dissection.py`](../megalodon/offline/dissection.py).

Parsing requires exactly thirteen scalar fields. Addresses, ports, timestamps,
protocol numbers, eight supported TCP flag bits, and frame lengths are bounded
and typed before construction of `PacketEvent`. Multi-valued/tunneled addresses,
ambiguous transports, unexpected columns, unsupported flag bits, and malformed
rows fail closed. Non-IP frames and transport fragments without ports are
explicitly counted as skipped, not fabricated as valid events. IPv6 extension
chains and encapsulation are not comprehensively normalized by this profile.
Frame length is capped at 262,144 bytes. Timestamp range is Unix epoch through
2100 exclusive, truncated to microseconds; missing timestamps are not replaced
with the current time.

The profile deliberately omits DNS query length and TLS enrichment: it never
requests names or payload strings merely to derive their lengths. Raw PCAPs,
raw analyzer stderr, packet bytes, and capture/payload hashes are not copied,
persisted, or printed by MEGALODON. Raw capture custody remains a separate,
protected analyst responsibility.

### Saved captures as packet events

The reports above stay header-only. A separate command turns a saved capture
into the same validated packet events the HUD capture produces, one JSON
object per line on standard output, for the existing JSONL reader:

```bash
python -m megalodon.offline.events --input-root /absolute/captures --input sample.pcap \
    --dns-names --tls-fingerprints --lan-integrity > events.jsonl
megalodon run --source jsonl --input events.jsonl --max-events 10000
```

Each flag reads the same extra fields as the matching live
`[threat_detection]` opt-in, probed against the installed TShark first, and
none is read without its flag. The detectors that use them still follow the
settings file given to `megalodon run`. The command shares this adapter's
input checks, limits (10,000 records), isolated analyst environment and
dissector restriction; it prints nothing unless the whole capture parsed, and
writes a one-line JSON summary to standard error.

Unlike the reports, this output is not redacted: it holds real addresses and
any names you opted into. Keep it as privately as the capture. Rows keep the
capture's order, and the JSONL reader rejects a timestamp earlier than one it
has already accepted. No run of this command against real TShark is recorded
here yet; the tests use a stand-in analyzer.

### TShark 4.6.4 on Ubuntu 26.04.1

VERIFIED on the owner's PC on December 2, 2026, at
[`main@3c218ec1`](https://github.com/bartytime4life/MEGALODON/commit/3c218ec1d2f9f33e4a47a5d6d5a130f0efc73368):
this adapter did not run there. Two separate causes were seen at that pinned baseline.

- **The version line.** TShark 4.6.4 prints `TShark (Wireshark) 4.6.4.`, with a
  full stop after the version. The adapter accepts a version followed by a space
  or `(`, so `python -m megalodon.offline --source tshark` ends `failed` with
  `UNRECOGNIZED_ANALYZER_VERSION` before TShark is given the capture. The opt-in lane
  `MEGALODON_TEST_TSHARK=1` fails `test_system_tshark_headers_only` the same
  way. The suite's other TShark cases supply a fixed 4.6.0 line, so they pass.
- **AppArmor.** Ubuntu 26.04.1 confines `/usr/bin/tshark` with a profile from
  its `apparmor` package. It lets TShark read temporary folders such as `/tmp`,
  and refuses a capture elsewhere, including one handed over as
  `/proc/self/fd/N`: `tshark: You don't have permission to read the file`. A
  capture under the home folder, as in the example above, would be refused
  once the version line is accepted. The same capture under `/tmp` is read.

Neither was fixed at that source, and no issue was filed at the original readback.

[PR #1024](https://github.com/bartytime4life/MEGALODON/pull/1024) corrected
the version parser and merged as
[`bea4d1b`](https://github.com/bartytime4life/MEGALODON/commit/bea4d1b2e0a5e4a94aeebb0774ecc56cfbc9483a).
It also records a successful header-only run from a temporary folder with
TShark 4.6.4. Check the revision of the installed release before relying on
that correction.

With the corrected release on a host subject to the described AppArmor policy,
first run the header-only acceptance check from the reviewed checkout with a
private test directory under the permitted temporary tree. For authorized
captures, use a private, operator-approved input directory allowed by the
host policy and the same descriptor-based command above. Keep the capture
and reports within the isolated analyst environment. Verification of the
production input location and of analyzer containment is still required.

The Zeek sources parse their logs in Python and start no TShark. Changing the
AppArmor profile is a host security change for the operator to decide; this
guide does not recommend one.

### `zeek-conn-json-v1` / `zeek-conn-tsv-v1`: flows

The separate API-only [8.0.10 declared profile](../contracts/zeek-conn-log/v1/producer/README.md)
adds exact profile/version/archive/binary/configuration declarations and an
independently expected metadata-file digest/count. Its private completed-file
reader returns an in-memory batch and immutable provenance receipt; it does not
launch Zeek or add a CLI, dashboard or database route. Matching declarations
and bytes remain operator-unverified producer identity, not native qualification
or capture completeness. The generic commands retain their existing warnings.
A second [8.0.12 profile](../contracts/zeek-conn-log/v1/producer-8.0.12/README.md) holds logs one
container build really wrote from made-up traffic. It is not qualified either. It records that JSON
durations can lose one microsecond and that, in the pinned profile reader, one SCTP or ESP flow refuses the whole log.

These adapters import logs without invoking Zeek. Each record is a distinct
`FlowRecord`, never a `PacketEvent`. They require source/destination address and
port, timestamp, protocol, connection state, original/response packet counts,
and original/response IP-byte counts. `byte_count` is the sum of the two IP-byte
counts, not packet frame length. The manifest records this unit basis.

The known standard conn fields are explicitly allowlisted in `zeek.py`.
Unknown site extensions fail with a schema mismatch rather than silently
changing interpretation. All present fields are bounded and validated; UID,
service, history, tunnel identifiers, and other non-report fields are discarded.
JSON duplicate keys, nonfinite numbers, excessive nesting, invalid types,
unsupported protocol names, and oversized lines fail. Decimal time/duration parsing
avoids binary-float timestamp conversion. Durations must be below seven days;
packet counters are below 2^31 and per-direction IP bytes below 2^40.

For ICMP flows, `id.orig_p` and `id.resp_p` mean message type and code;
both must be octets (0–255), not transport ports. If `ip_proto` is supplied,
it must agree with the normalized address family: 1 for IPv4 ICMP and 58 for
IPv6 ICMP. TCP and UDP declarations remain 6 and 17 for either family.
Absent/unset `ip_proto` remains accepted, without inventing producer evidence.
The v1 flow/report protocol label remains `ICMP` for both families; these
values never enter the TCP/UDP destination-port baseline or port candidates.
The semantics follow the [Zeek 8.0.10 connection field reference](https://docs.zeek.org/en/v8.0.10/scripts/base/protocols/conn/main.zeek.html).
This is an importer consistency check, not installed-Zeek qualification or
adoption of that release. Contradictory input fails the whole analysis, retaining
only a failed manifest rather than publishing the preceding valid records.

#### Flows of other protocols

Zeek writes `unknown_transport` for a flow that is not TCP, UDP or ICMP: IGMP, which most home
networks send, SCTP, ESP and others. The ordinary import leaves such a flow out when every other
field in it is valid, and counts it. Before January 2027 one of them refused the whole log.

- The command's summary and `manifest.json` give `scanned_records` and
  `skipped_unsupported_records`, and `source_quality.completeness` reads `other_protocols_left_out`.
  The saved run in the HUD shows **Records left out** and says the coverage is not complete.
- `records.jsonl`, `records.csv`, `baseline.json` and the candidates describe the accepted flows
  only and do not repeat the count.
- A log with nothing but such flows fails with `ONLY_OTHER_PROTOCOLS` and the counts, so it cannot
  pass for a quiet network.
- A malformed field in such a flow, or any other protocol name, still refuses the whole file.
- Left-out flows count toward `--max-records`, which is at most 100,000.

Zeek's JSON durations are slightly inexact (0.02 seconds is written `0.019999980926513672`), so this
import rounds a duration to the nearest microsecond. A duration that reaches seven days by rounding
is refused. The pinned profile reader above keeps cutting off and keeps refusing other protocols.
Its refusal cases are [the same except for two](../contracts/zeek-conn-log/v1/qualification/fixtures/README.md).
This was tested on [made-up traffic that Zeek 8.0.12 logged](../tests/fixtures/zeek_home_traffic/README.md), not on
a real home network.

#### A whole day of Zeek logs

This import counts, compares and looks for the [few simple patterns listed below](#deterministic-baselines-and-candidates).
**It does not run MEGALODON's 32 detection rules.** No findings means that those few patterns were
not seen. It does not mean that the day was safe.

- **Up to 100,000 flows in a run**, with the ones left out counted. Above that nothing is imported. The
  run fails with `RECORD_LIMIT`, and its last line gives the limit and tells you to import a shorter
  time in each run, such as one hour or half a day.
- **Several files at once.** List up to 100 files after `--input`. They must be the same format, and
  their flows are put in time order. One bad file refuses them all.
- **Zipped files.** A `.gz` file is recognised by its content, not its name. The limits apply to the
  unpacked text, so a small file that unpacks to something huge is refused. A cut or damaged
  one is refused too (`INCOMPLETE_GZIP`, `INVALID_GZIP`), and so are several zipped files glued into one.
- **The same log twice is refused** (`DUPLICATE_INPUT_FLOWS`), also when one copy is zipped.
- **A missing hour is unknown, not quiet.** With several files, a stretch of more than ten minutes that no
  file covers is listed under `input_files.gaps`, and the saved run in the HUD says so. Zeek writes a
  flow when it ends, so a file covers the time from its first flow to its last, by end time. A gap can also be a
  time without traffic: the files can't tell which. Hours missing before the first file or after the last one
  are not noticed.

Measured on a cloud computer with made-up days of 100,000 flows, each run took 8 to 11 seconds and about 205 MB of memory,
and wrote 34 MB of reports. A log made to be as varied as possible took 19 seconds and 216 MB. That says nothing about a slower computer. Older saved reports still open.

##### Busy minutes become one finding

A computer that looks up names all day is one finding, not one for each minute. Busy minutes of the same computer
are joined when they are at most ten minutes apart. `relative_minute` and `last_relative_minute` say
when it began and ended, `busy_minutes` how many minutes reached twenty, and `records` counts the flows in
those minutes only.

##### When there are too many findings

A run keeps at most 256 findings. With more, each rule gets an equal share of the places, a rule that needs fewer
leaves the rest to the others, and within a rule the findings with the most records stay.
`candidates_left_out` in the summary and in `manifest.json` says how many each rule lost, and the HUD shows it
beside the saved run.

##### What a whole day hides

`REGULAR_INTERVAL` needs **every** pause between two contacts to be nearly the same. Over a whole day one
delayed contact is enough to miss it, so a day can find fewer regular contacts than an hour. For those,
`megalodon rhythm` [reads the same log in its own way](rhythm-check.md).

TSV requires the standard tab/comma separators, `(empty)` and `-` markers,
`#path conn`, matching `#fields`/`#types`, and a closing `#close` record. Schema
resets, duplicate headers, data after close, and incomplete logs fail. This is
not a generic Zeek log parser: files, HTTP, DNS, extracted artifacts, arbitrary
schemas, and mixed-source enrichment remain out of scope.

## Run manifests and redacted local reports

A successful run writes a new mode-0700 directory containing mode-0600 files:

- `records.jsonl` and `records.csv`: the same fixed typed metadata columns;
- `baseline.json` and `candidates.jsonl`: deterministic local analysis;
- `manifest.json`: the terminal receipt, written last as the completion marker.

`offline-run-v1` records a random run ID, non-sensitive case ID, source/adapter,
record kind, tool/version provenance, configured limits, analysis start/end UTC,
input byte size, accepted/scanned/skipped/rejected counts, candidate count,
reference-baseline use, byte-count basis, and `action_status: not_attempted`.
No input/output paths or input hashes enter the receipt. Analysis start/end times
are receipt times, not exact capture observation timestamps.

Reports replace IPs with deterministic rank labels such as `host-00001` (an
IPv4-mapped IPv6 address ranks by its dotted form, so every Python release gives
the same input the same labels), discard the mapping, and use microsecond offsets relative to the earliest observation.
No raw address, absolute observation timestamp, arbitrary metadata dictionary,
interface, name, credential, or free-text analyzer diagnostic is exported.
CSV cells come only from numeric fields, fixed enums, and generated labels;
untrusted spreadsheet formulas cannot be copied into report cells.

**Redaction is not anonymization or permission to share.** Rank labels expose
structure/order, may correlate across overlapping inputs, and protocol/port/time
patterns and byte counts can still identify activity. Case IDs and receipt
times can also be sensitive. All reports stay local until a separate approved
sharing policy and human review authorize a specific release.

Malformed input, analyzer nonzero exit, timeout, overflow, or input mutation
rejects the run; no accepted prefix or candidate evidence is published. When a
private output directory can be created and written, failure produces only a
failed manifest with a fixed diagnostic code, zero accepted records, and an
unknown (`null`) rejected count rather than an invented total. Preflight or
storage failures can prevent a manifest; the console explicitly reports
`manifest_written: false`. Never treat missing manifests, failed manifests, or
partially written directories after an external interruption as complete runs.
These filesystem writes are not a multi-file transactional snapshot.

## Deterministic baselines and candidates

`offline-baseline-v1` contains source-qualified record counts, protocol and
TCP/UDP destination-port distributions, byte-size bands (<512, <4096, otherwise
large), total bytes, and relative one-minute activity bins. It is deterministic
for the same normalized input, including input reordering. Report record order
and random run IDs/receipt timestamps are not claimed to be deterministic.

Candidates are review items with no severity escalation or policy authority:

| Candidate | Fixed condition | Important limitation |
| --- | --- | --- |
| `NEW_DESTINATION_PORT` | A destination protocol/port absent from an explicitly supplied compatible baseline with at least five records | Novel is not malicious; a small or poisoned baseline is unreliable |
| `REGULAR_INTERVAL` | At least five unique observations for one endpoint/protocol/port group; median interval 1 second to 1 hour, interval spread <=5% of median | Scheduled benign traffic is expected to match |
| `PORT_53_BURST` | At least twenty port-53 records from a source in one relative minute bin; a Zeek run [joins nearby busy minutes](#busy-minutes-become-one-finding) | Port 53 does not prove DNS; flows and packets have different meanings |
| `HOST_FANOUT` | Connection summaries from one source to at least sixteen distinct unicast destination addresses on one TCP or UDP port in a sliding sixty-second window | Inventory, discovery and distributed services can match; this does not establish scanning, lateral movement or successful access |

Host fanout uses connection start times, accepts out-of-order input, and emits
only the first qualifying window per source/protocol/port. The sixty-second
boundary is inclusive. Repeated destinations do not increase the distinct
count; IPv4-mapped destination spellings count as their IPv4 address.
Multicast, unspecified and loopback destinations are excluded. Packet records
and compacted packet rollups cannot supply this connection-only review.
Each offline candidate carries at most sixteen representative record numbers,
relative first/last times, protocol and port. Candidate output uses the existing
per-run host labels and does not copy raw destination addresses.

The retained-evidence review reuses this check within each existing
device/interface/sensor/measurement group. It deduplicates periodic flow
updates before checking connection starts and links the sixteen qualifying
evidence records, including late-hour records beyond the group's first page.
For retained flow reviews, declared identity is scoped to the sensor, interface,
bounded connection ID and normalized connection start. Every update of that
identity must agree on source/destination addresses, ports and transport.
Conflicting identities have **all** versions excluded from hourly pattern
analysis, rather than selecting one version or counting its different tuples
as separate connections. Invalid identities or tuples are also excluded.
A fixed coverage warning makes the hour ineligible for baseline learning.
Identity-integrity warnings take priority within the existing sixteen-message
coverage budget, so a full incoming warning list cannot hide the reason.
Independently supported review candidates and separately recorded detector
findings remain available with the coverage gap; stored source rows are not
edited. Growing counters, completion changes and service refinement remain
valid updates. Equivalent timestamp/address spellings normalize before identity
comparison; this does not authenticate the producer or detect identity reuse
with a different declared start time. The standalone offline file analyzer has
no retained connection-ID field and does not gain this check.
Previously stored reviews and baselines are not rewritten or retroactively
certified. New hourly coverage receipts retain the warning; this change is
not a historical reclassification or source-authentication mechanism.
The retained review shows absolute first/last connection times and considers
only starts within the analyzed hour. Polling an older flow cannot replay an
old sweep as current activity; windows spanning hourly partitions are not joined.
Existing read, grouping, dependency and candidate limits still apply; missing
connection identity or truncated group coverage prevents timing checks.
No finding clears a reported coverage gap. Results use the existing device
review workflow with `action_status: not_attempted`. This is a review heuristic,
separate from the three fixed packet detections, with no new collector, scan,
firewall action, model request or remote endpoint. Synthetic tests establish
boundary behavior only; operational accuracy and installed-sensor qualification
remain unproved.

For a finite, in-memory demonstration, run
`python tools/replay_security_patterns.py` from the checkout. Both the ordinary
configured-inventory and suspicious-sweep examples intentionally contain the
same metadata and produce `HOST_FANOUT`; their labels are fixture descriptions,
not outcomes inferred by MEGALODON. This starts no scan or sensor and writes no
audit database.

No machine learning, DNS-content heuristic, TLS fingerprint, attribution, fixed
MVP rule change, automatic block, or permanent response is added. Synthetic
positive/negative tests demonstrate specified behavior, not detection accuracy
on real traffic. Representative benign fixtures, false-positive measurement,
operator interpretation, and independent review remain required before any
operational reliance. Baseline provenance is local/operator-selected, not a
cryptographically authenticated chain of custody.

## Read-only dashboard summaries

The existing dashboard can optionally load one completed private offline report
snapshot at startup:

```bash
python -m megalodon dashboard \
  --offline-run "$HOME/Analysis/case001/run001"
```

The loader requires an absolute path with no symlink components, a private
owner-only directory, the exact completed report set, fixed file permissions,
bounded file sizes, and internally consistent `offline-run-v1` and
`offline-baseline-v1` schemas. Candidate rows are validated, then reduced to
rule counts. The snapshot is loaded once and served as
`dashboard-offline-summary-v1` from `GET /api/offline-summary`.

`records.jsonl` and `records.csv` receive fixed-name, regular-file, ownership,
permission, and size checks so a manifest-only or linked set cannot appear
complete. Their rows are not read, parsed, or served by the dashboard. The
manifest carries no report hashes, so this projection is not an integrity or
chain-of-custody proof for the record files.

The projection preserves packet/flow units and exposes only run/source identity,
counts, tool provenance, relative time coverage, capped protocol/port summaries,
candidate status counts, and fixed limitations. It excludes raw addresses,
capture paths, records, packet bytes, and candidate evidence details. Candidate
items remain review prompts, not malware verdicts or response authorization.

No file browser, upload, watcher, analyzer trigger, firewall endpoint, or egress
adapter exists. Web requests cannot select or reload report paths. Offline
summaries are refused on a non-loopback bind even if `--allow-remote` is supplied.
The SQLite telemetry path remains separate; selecting a report does not ingest
its records or join packet and flow counts. Startup validation detects ordinary
file changes but does not create an atomic filesystem snapshot against a
malicious same-owner writer or compromised kernel.

The same page provides local-only search, grouped/exact severity and exact-rule
filters for the bounded recent SQLite detection set, plus a maximum 12-bin
timeline over valid timestamps, manual refresh, clear controls, and pause/resume.
Invalid timestamps remain table rows when no time filter is active and are
explicitly excluded from the timeline. These controls do not operate on offline
record rows and cannot reload or replace the selected offline snapshot.
Configure `dashboard.refresh_seconds` (2–300) and `dashboard.event_limit`
(1–200), or use the matching command-line overrides for one launch. Polling
stops while the page is hidden, does not overlap an in-flight request, and
preserves the last rendered rows, filters, last-success time, and stored
high/critical baseline when a refresh fails. No filter state is persisted or
exported. The sequential count-change signal is not a unique-alert,
acknowledgement, resolution, incident, or capture-health mechanism.

The recent-detection response is also data-minimized before serialization. It
contains only detection time, rule ID, severity, source IP, and message—the five
fields rendered by the table. Destination IP, evidence JSON, recommendation,
and suppression reason remain available to local audit workflows in SQLite but
are not exposed through the dashboard API.

## SIEM/SOAR data-sharing and egress gate

Status: **NOT APPROVED; exporter NOT IMPLEMENTED**. There is no destination,
credential, HTTP client, outbox, automatic send, or `--enable-export` switch.
Local JSONL/CSV generation does not authorize external transmission. The
manifest states `egress: not_implemented_policy_required`.

Before a separate export adapter can be implemented or enabled, approve a
versioned policy identifying the accountable owner/approver, purpose, legal and
collection authority, exact allowed fields and redactions, sensitivity review,
retention/deletion rules, permitted recipients and destination allowlist, and
cross-boundary handling. Define TLS/authentication, secrets outside events and
prompts, payload and rate limits, timeout/retry/backoff classes, idempotency,
local outbox retention, auditable blocked/failed/delivered states, revocation,
and a disabled-by-default kill switch. Validate those controls with negative
cases before release. No event, prompt, model, document, or candidate may select
an endpoint, credential, tool, or response action. First-stage delivery must be
report-only; SOAR response automation needs its own explicit approval boundary.

## Validation and evidence limits

Repository-native checks remain:

```bash
cd "$HOME/Projects/MEGALODON"
. .venv/bin/activate
python -m compileall -q megalodon tests
python -m pytest
python -m megalodon.offline --help
```

Focused tests use synthetic metadata, empty/header-only fixtures, and controlled
Python child processes. The optional actual-analyzer test is skipped unless
explicitly enabled in a non-root Linux environment with the operator-reviewed
system TShark installed:

```bash
MEGALODON_TEST_TSHARK=1 python -m pytest -q tests/test_offline.py -k system_tshark_headers_only
```

Record the repository SHA, system package provenance, exact tool version, and
result when running that lane. It is a minimal header-only compatibility probe,
not proof of safe behavior on arbitrary captures. The ordinary CI job must not
install or implicitly trust an unpinned analyzer. No test uses a live firewall,
sudo, real network capture, external endpoint, or production traffic.
Track the pinned installed-tool receipt in
[issue #25](https://github.com/bartytime4life/MEGALODON/issues/25); a normal CI
skip is expected and must not be restated as either a pass or a failure of that
optional compatibility lane.

### Recorded prepared-host receipt

On 2026-09-13, the existing header-only lane passed on
`main@7ad539ccd33687725d18ee8a8cedcc84073c3609` in a Linux UID-1000
(non-root) environment using Python 3.12.3 and the reviewed system executable
`/usr/bin/tshark`: TShark/Wireshark 4.2.2, packaged as
`4.2.2-1.1build3`. The exact invocation and its metadata-only result are
recorded in [issue #25](https://github.com/bartytime4life/MEGALODON/issues/25).
The same prepared environment also completed exact-target compilation and the
full local pytest suite with its expected installed-tool skip.

This is a genuine-tool compatibility receipt for one synthetic header-only
fixture. It is not a live-capture result, arbitrary-capture containment proof,
native resource-bound proof, independent GitHub approval, release, deployment,
or operational authorization. The retained CI skip neither contradicts nor
extends this receipt.

## Official format and tool references

- [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html)
- [Wireshark security advisories](https://www.wireshark.org/security/)
- [Zeek conn.log reference](https://docs.zeek.org/en/current/reference/logs/conn.html)

These define external formats/tool behavior, not MEGALODON compatibility
certification, review approval, isolation enforcement, or deployment status.

## Baseline aggregate consistency

All baseline consumers enforce adapter-specific byte totals consistent with
small/medium/large band counts and a minute-zero origin for nonempty relative
time distributions. See [exact limits and evidence boundaries](baseline-realizability.md).
These checks reject impossible metadata without claiming source authenticity.

## Stage 0 application entry fence — issue #750

From a fresh reviewed source or installed-package process:

```bash
python -B -m megalodon --stage0-offline stage0-status
```

This initial slice latches a restrictive application mode. Only that in-memory
status command is exposed in the fenced CLI; all other commands refuse with
`STAGE0_OFFLINE_EFFECT_DENIED` and exit 2 before ordinary parsing, settings,
databases or command dispatch. Duplicate, misplaced and abbreviated selectors
cannot dispatch an installed workflow. No environment, browser request, model
choice, saved setting or status result can lift the latch. There is no runtime
reset API. Selecting the mode after a guarded installed workflow has already
been entered refuses and leaves admission unavailable; it does not stop or
certify existing activity. Always use a fresh process.

### Kernel confinement of the Stage 0 command

On Linux on x86-64, the `megalodon` command (and `python -m megalodon`) then
confines its own process before it prints the status. It installs a seccomp
filter on itself and on every thread it already has. The filter cannot be lifted:
it holds until the process exits. From then on the kernel refuses the process:

- **network:** any socket or socket pair, of any family, including local
  (Unix) ones, and connecting, binding, listening, accepting, the `send`
  calls, shutting one down or changing its options on one already open, and
  receiving descriptors through one (`recvmsg`, `recvmmsg`), so no writable
  file can be handed to the process after the filter;
- **programs, processes and threads:** running a program, forking, or
  starting a thread, so no descendant process can ever exist;
- **files:** opening a file to write, create or truncate it, and renaming,
  removing, linking, changing permissions, owners, times or extended
  attributes, truncating or allocating space. Device and file requests
  (`ioctl`) are refused except the read-only few Python itself uses (is it a
  terminal, its size, bytes waiting, blocking mode, close-on-exec), so a file
  opened to read cannot have its inode flags changed, and nothing can be typed
  into a terminal;
- **what an inherited descriptor shares:** `flock`, and any `fcntl` operation
  other than reading flags, setting close-on-exec, duplicating a descriptor or
  querying a lock, so a lock on a file opened to read cannot block another
  process. The open file's flags (`F_SETFL`, `FIONBIO`) cannot be changed:
  they are shared with the process the descriptor came from, where `O_ASYNC`
  would send it `SIGIO`, which ends a process by default, and `O_NONBLOCK`
  would break its writes. Another process's inotify watches, fanotify marks,
  epoll interest list, timer and signal mask, reached through an inherited
  descriptor, cannot be changed either;
- **other processes:** signals (including to itself), tracing, writing their
  memory, taking their descriptors, moving their pages (including
  shared pages, through `mbind`, so the memory-policy calls are refused) or
  pinning them in memory (`mlock`), their scheduling
  priority, policy and CPUs, their I/O priority, and the resource limits and
  process group of any process but this one;
- **IPC:** every System V shared-memory, semaphore and message-queue call and
  every POSIX message-queue call, so an object another process made cannot be
  changed, consumed or removed by its id;
- **the kernel and host-wide state:** mounts, namespaces, modules, BPF,
  performance counters, the clock, the host name, reboot, swap, keys, quotas,
  taking a physical page out of use (`MADV_HWPOISON`, `MADV_SOFT_OFFLINE`),
  and io_uring and Linux AIO, which could otherwise carry out reads, writes and
  connections the filter cannot see.

A crash cannot write a core file or start the host's crash handler either,
though the kernel does both itself, outside every call the filter judges. Before
the filter is installed the process is made not dumpable and its core-file limit
is set to 1. That is below the smallest core file the kernel writes, and the
value at which it refuses to pipe a crash to a handler such as apport, even
where `fs.suid_dumpable` is 2. Neither can be undone: `prctl(PR_SET_DUMPABLE)`
is refused, and resource limits can be read but not set. Where the account's
hard core-file limit is already 0, it stays 0: still no core file, but a piped
handler is no longer refused by that guard.

Every system call newer than the last one reviewed for this list
(`lsm_list_modules`, 461) is refused as not implemented, so a call a newer
kernel adds, such as `setxattrat` or `file_setattr`, cannot slip past a list of
refusals; a C library falls back to an older call. Reading files and writing to
the descriptors already open (the status on standard output) still work. A
system call made in another architecture's convention ends the process, and an
x32 call is refused.

The status says what holds: `os_confinement` is `applied` (with the list of
what it denies), and `scope` becomes
`application_entry_fences_and_kernel_syscall_filter`. The state is set from
the kernel's own report (`Seccomp: 2` and `NoNewPrivs: 1` in
`/proc/self/status`), not from the install call alone. Elsewhere (another
architecture or operating system) it is `unavailable` and nothing is installed;
where the kernel refuses the filter it is `failed`. In both cases `scope` stays
`application_entry_fences_not_os_containment`. Code that calls `cli.main`
inside another process is fenced but never confined (`not_applied`), so the
filter cannot reach a process that did not ask for Stage 0.

Overlapping confinement calls share the first completed installation result.
Status remains available and reports `not_applied` until the result is published.
Each call receives a separate copy of the result, including the reported list
of denied operation groups.

The filter starts after trusted imports and the application fence's checks.
Work done before it, such as interpreter start-up, imports and their bytecode
caches, is outside it. It does not make descriptors already open read-only: a
descriptor inherited for writing can still be written. It confines this one
process, and a plain write to an inherited socket is a write like any other.
Reading an inherited descriptor still consumes what it reads and moves the offset
it shares. Path-based reads retain the calling account's existing access.
The filter covers the listed operations in this process, including its
threads. Host-wide isolation, startup effects, and full Stage 0 acceptance
require separate evidence.

`tests/test_stage0_confinement.py` tries every effect in a child process twice:
unconfined, to show the probe sees it take effect, and confined, to show the
kernel refuses it. That includes a thread started before the filter, a file's
inode flags, `setxattrat`, and a shared-memory segment, a socket pair, a
second process, a child that has not run a program, and inotify, epoll and
timer descriptors, all made before the filter, as another process's would be. The
control is judged by the effects alone, so a runner that itself runs under a
seccomp filter does not fail it. The system call numbers are checked against the kernel's
own table where it is installed.

Selection and check-and-mark admission share one lock created at trusted module
import. If admission wins, late selection refuses; if selection wins, admission
refuses. Effectful work runs outside that lock. Status fields derive from one
state snapshot, so a concurrent transition cannot mix an old mode with a newer
denial result. Import-time setup remains outside invocation tripwires.
Ordinary CLI parsing/dispatch and support-action entry mark admission through
that same guard; a status query alone cannot authorize either workflow. Exact
`stage0-status` remains a read-only status path.

The same process guard refuses HUD serving and support-manager construction.
Direct support-app launcher and startup construction check before locks or
tokens are created. Desktop catalog/launch, startup/service commands and the
terminal startup helper check admission before retained state or host preflight.
They recheck after executable/installer lookup and before transport, service
fallback or a subsequent POST. A busy or cached startup cannot bypass denial.
Queued startup workers return before state access when denied; they recheck
between collection, configuration and service phases, and before completion
state or callbacks. Stage 0 denial is not converted into an ordinary startup
failure or finished job. Cached startup snapshots remain readable copies.
Synthetic controls preserve ordinary launch, cooldown, busy and completion
behavior and cover selected, unavailable and missing mode. Both receipt lanes
require these proofs. Already-admitted connection cleanup remains separate;
these fences do not undo earlier work or provide race-free cancellation.

Direct `SupportSensors.start()` checks admission before cached-worker checks,
interface validation, private-directory creation or thread construction. Queued
Zeek and Suricata summary workers check before their initial preflight and each
new cycle. The Zeek worker rechecks after bounded capture returns, before storage
reservation, temporary workspace creation or decoder launch. Denied worker
dispatch returns without converting the refusal into an ordinary sensor error.
Synthetic controls cover selected, unavailable and missing mode, a retained
manager, cached workers, preflight failure, and denial after capture or a cycle
wait. CI requires these proofs in both source and installed-package receipts.
In-memory construction, cached summary reads and pure summary parsers remain
available. Previously admitted capture/decoder cleanup and `stop()` remain
separate; these checks neither cancel earlier work nor qualify a native sensor.

Direct calls to the dashboard GET and POST handlers and the internal POST
dispatcher refuse before path, header, host, authentication or lock access.
The support-config handler and manager also guard their own entries before
action validation, body reads, locks or worker creation.
Model-library construction/execution/reuse, model
telemetry/keep-ready entries, explicit provider tag reads and transport, fixed
companion launch/collection, and the TShark process boundary have additional
guards. Normal fresh-process installed workflows are unchanged. No Stage 0 HUD
is served, so its online source/license buttons are not exposed in this lane.

Direct `local_qwen_models()` calls check admission before constructing each
HTTP connection, including the next retry after a wait. A denied retry preserves
the fixed Stage 0 refusal; it does not become an ordinary inventory error.
`CompanionAutomation.configure()` checks before argument validation, lock access,
the persistence callback or the settings swap, including on retained objects.
Ordinary configuration still persists before swapping settings, and a failed
persistence callback leaves the previous settings in place. Inert HTTP fixtures
and in-memory callback controls prove these entry checks without contacting a
model service or applying host settings. They do not cancel an already-admitted
request or establish live model or collector acceptance.

Retained companion cycles, watched-report reads, collection dispatch, result
publication and advisory generation also check admission before accessing worker
state. Collection, watch and advice loops stop on a Stage 0 refusal, including
after a wait. They recheck between completed reads, parsing, collector returns,
history writes and cached publication. A refusal does not become an ordinary
collector/model error, a completed aggregate or a consumed report signature.
Cached snapshots and cleanup of earlier admitted work remain separate. These
checks do not revoke an operation already in flight or make the interval between
admission and its next effect atomic. Six required synthetic proofs cover entry
denial and changes between phases without running a collector or model.

`BackgroundMonitor` checks admission before constructing synchronization objects,
starting a capture loop or scheduling a geography refresh. Queued workers check
again before accessing retained state or calling capture/geography callbacks.
The capture loop rechecks after policy reads, geography dispatch, capture status,
the warmup wait and capture startup, including its busy-retry path. A refusal
does not publish another session or an ordinary capture failure. A worker built
during a lost admission is neither started nor retained as a shutdown join target.
Cached snapshots and cleanup of previously admitted capture remain available.
The synthetic proofs use inert workers and callbacks; they do not operate a
capture interface, contact a geography provider or revoke an in-flight operation.

Live `Geography` construction, refresh, download and database-load entries also
check admission directly. Refresh rechecks after the monthly download, transport
and lookup phases; a refusal cannot fall back to public-address discovery or
publish a new anchor or ordinary refresh failure. Download checks between
response reads, temporary-file writes, database validation, replacement and
receipt publication. Database loading rechecks before replacing the retained
reader. Denied continuations close already-admitted readers and transports and
remove their own uncommitted temporary download. Cached snapshots, local lookups
and cleanup remain available. These phase checks cannot revoke an in-flight
write or undo an already-admitted replacement. Eight required synthetic proofs
use inert transport/file adapters; they do not contact an IP service, download a
database or establish real-provider acceptance.

Live connection address discovery checks admission before interface validation,
which inspects host routes and interfaces, and rechecks before and after its fixed
address command. `LiveConnections.begin()` also checks on entry and before
resetting the retained capture cache. A nested Stage 0 refusal propagates instead
of becoming an ordinary empty-address result. If admission is lost during
discovery, the previous interface, flow counters and timeline stay intact.

Six required synthetic proofs cover selected, unavailable and missing mode,
changes between discovery phases, nested refusal and ordinary lookup failures.
They use inert interface/command adapters and do not inspect a real interface or
start capture. Pure cache construction, observed-packet updates and snapshots
with an in-memory geography provider remain available. These checks do not
revoke an already-running command or make admission and cache publication atomic.

Model telemetry propagates nested Stage 0 refusals instead of recording them as
disabled settings or an unavailable provider. Refreshes recheck admission after
settings and provider callbacks, before publishing observations and before
starting a constructed worker. Explicit installed-model refreshes preserve the
previous cache on refusal; ordinary provider errors still clear the choices and
record their bounded error code.

Six required synthetic proofs use inert settings, provider and thread adapters.
They cover nested refusal, invalidated mode between callbacks, worker dispatch,
cache preservation and ordinary success/failure behavior. No provider request,
model load or inference is performed. These phase checks do not cancel an
already-admitted callback or make cache publication atomic with mode selection.

The model-readiness worker stops on a nested Stage 0 refusal. It does not publish
an ordinary failure, schedule backoff or wait to retry that refusal. Two finite
worker proofs use inert event and publication adapters; ordinary errors retain
their existing bounded retry behavior. This does not cancel an in-flight load.

The lifecycle also rechecks admission around binding, settings, clock, provider,
notification and thread callbacks, including callbacks that raise an ordinary
error. Lost admission prevents later callbacks, cache publication and retry
scheduling. The loop rechecks after waking before clearing its event. Shutdown
still signals, wakes and joins an already-admitted worker when its request is
refused; it preserves that refusal. Five additional required proofs use inert
callbacks/events and a denied late mode selection. Ordinary lease renewal,
provider retry and shutdown retain their existing tests. Read-only snapshots
remain available. These checks neither interrupt an admitted callback nor make
publication atomic with mode selection, and they grant no model acceptance.

The model library preserves nested Stage 0 refusals from file verification and
staging. A refusal skips the follow-up database readback and cannot become a
verification error or success receipt. Readback and view publication check
admission; reuse checks again after verification, and ordinary verifier errors
recheck before recording a failed result. Clock/token preflight runs inside the
operation lock's cleanup scope and rechecks admission before the next phase.
Store closure and operation-lock release still run after refusal. Four required
proofs use inert stores/verifiers; existing tests retain ordinary staging,
cancellation, verification failures and cleanup behavior. These checks do not
interrupt an admitted filesystem/network call or make publication atomic with
mode selection. No model or owner-host acceptance is granted.

Scheduling checks the same admission boundary on direct calls, including callers
that bypass the CLI. Its host-aware plan is an operational preflight; pure unit
text generation remains available without inspecting the host.

| Scheduling entry | Stage 0 behavior |
| --- | --- |
| `plan`, `install`, `remove` | Fixed refusal before argument/default-path or host preflight. |
| Service-control dispatch | Refusal before a subprocess or injected runner is called. |
| Admitted install | Recheck between baseline commands, directory creation, unit writes, permission changes, replacement, timer retirement and service-manager commands. |
| Admitted removal | Recheck before each deletion and between disable/reload commands. |
| `units(job, launcher, system)` | Explicit in-memory templates remain available. |

Seven required synthetic proofs cover initial refusal, failed preflight, late
denial and ordinary controls using inert file/service adapters. A late refusal
stops the next effect and prevents an ordinary success result. It does not undo
completed writes, remove a pending temporary unit, re-enable a retired timer or
cancel an in-flight command. These checks do not provide atomic installation,
rollback or operational service acceptance.

`SupportConfiguration.snapshot()` observes host state and can schedule background
reviews, so it checks admission before accessing the retained manager. Its queued
review worker checks admission again before reading state or calling the review
callback, and returns quietly on denial. Denial leaves cached reviews untouched;
it does not reclassify a cached success as a new observation. Ordinary snapshots
still produce their projection and schedule pending reviews. Admitted review
workers retain generation checks and mark ordinary observation failures as
unavailable. The separate `scanner_check_status()` only copies held state and
remains readable. Inert callbacks and thread objects cover these boundaries;
already-admitted work and cleanup remain separate from this entry check.

Storage uses the same admission guard at these boundaries:

| Entry | Refusal or stop point | Preserved behavior |
|---|---|---|
| Explicit `migrate_database()` | Before path preflight, writable open, backup or schema changes | Ordinary migration and legacy backup preservation |
| Writable `Store` constructor, writer/retention entries and close | Before arguments, paths, locks or SQL | Ordinary writes/close and existing summary reads |
| `ReceiptStore` constructor, append and close | Before preflight or receipt processing | Ordinary close and existing receipt-chain verification |
| Managed `EvidenceStorage` and segmented packet writers | Before construction or the guarded operation's arguments/state | Checkpoint reads and ordinary managed operation |
| Maintenance and compaction workers | Before the next cycle; maintenance rechecks after its wait | Normal stop signals and bounded work in admitted mode |

Selected, unavailable and missing mode state refuse public guarded entries with
`STAGE0_OFFLINE_EFFECT_DENIED`. Admission is recorded even if later preflight
fails, so a subsequent Stage 0 selection cannot certify that earlier entry.
`Store(create=False)` remains a writer. Its retention preview is fenced because
it starts a transaction, even though the preview does not delete evidence.
Direct `migrate_database()` calls check admission too. Even an already-current
database needs that check: the migration entry opens its source for writing
before it can determine that no schema change is needed.

Managed operations include entering a working reservation, appending records,
preparing/applying policy, writing a checkpoint, saving a case, starting workers,
compacting a batch and acquiring a packet writer. Segmented writers guard their
constructor and ingestion start, rotation, single/batch recording, finish and close.
`checkpoint(key)` still reads a copy; `checkpoint(key, value)` checks admission
before changing the catalog or calling its save path. Cached worker state and
queued calls cannot bypass denial. Worker dispatch returns quietly on a denied
cycle instead of continuing maintenance or treating denial as a retryable fault.

Closing writable storage is effectful too: SQLite may checkpoint or remove WAL
files, and managed shutdown seals segments and saves catalog state. `Store`,
`ReceiptStore`, `EvidenceStorage` and `SegmentedPacketWriter` therefore check
admission before close accesses locks, stop signals, connections or metadata.
This also applies to a retained or already-closed object. Ordinary close remains
idempotent; the read-only `DashboardStore.close()` keeps its cleanup behavior.
Denial preserves the held resources and bytes rather than claiming finalization.
It does not undo earlier admitted effects or certify process-exit cleanup as
zero-effect operation. Select Stage 0 in a fresh process before any admission.

The CI receipt requires migration, constructor, retained-writer, close and managed-worker proofs.
Close controls use disposable SQLite and managed-catalog fixtures. A refused
late selection leaves mode unavailable; subsequent close must refuse without
changing database/WAL/catalog bytes, lease state or stop signals. Normal close
still releases the connection and records the appropriate segment state. No
owner database, model or native analyzer is used by these controls.
The migration control uses a disposable real SQLite database: denied calls leave
its legacy bytes unchanged and create no backup; ordinary admission still migrates
the schema and preserves the original rows in both source and backup. It does not
substitute filesystem or SQLite behavior and does not touch owner data.
Real in-memory SQLite controls show normal writes before a refused late
selection, then no SQL attempts or row changes from denied writes. Catalog and
inert-thread controls preserve reads while proving no save or thread-start
callback is reached after denial. Filesystem preflight is substituted in the
memory fixtures; they do not prove native database admission. These checks do
not interrupt already-running work, cover arbitrary direct SQLite/private-method
access or certify close-time persistence on pre-existing handles. Inherited file
descriptors, aggregate tripwire counts and complete source/package fixture parity
still require separate evidence. No schema, retention policy or kernel-filter
change is introduced by these application fences.

Managed evidence notification dispatch checks admission before retained state,
after its freshness clock and before and after the observer callback. Nested
Stage 0 refusals propagate; ordinary clock or observer failures remain optional
hint failures only while admission still holds. A refusal after commit does not
undo the recorded evidence or count as a packet database write failure. Four
required synthetic proofs cover initial denial, nested refusal, invalidated
admission and ordinary freshness/error controls. Separate disposable SQLite
tests preserve committed packet and sensor findings when the observer refuses.
These checks do not interrupt an admitted callback or make notification and
mode selection atomic. They do not send desktop notifications.

The model-library HTTPS transport refuses before DNS and rechecks admission
after resolution, socket construction, timeout setup, TCP connection and TLS
wrapping. It publishes the TLS handle only after the final check; refusal closes
the handle acquired by that attempt. Request orchestration also rechecks after
TLS-context/connection construction and request dispatch, before reading a
response. Nested refusal propagates, including when an ordinary transport error
coincides with lost admission. Four required inert proofs cover retained-entry
denial, callback boundaries, owned-handle cleanup and ordinary transport outcomes.
These checks do not interrupt an admitted DNS, TCP or TLS call, make admission
atomic with I/O, or establish real download/cancellation or owner-PC acceptance.

Pure TShark-field, Zeek-flow and Suricata-alert normalizers remain usable in
memory. Completed-file readers are not promoted to native producer acceptance.
The separate `megalodon.offline` report-publishing CLI refuses after the latch:
it can create reports and launch TShark, so it is not a read-only entry point.
No new native analyzer or model execution is authorized.

Direct `tshark.replay()` calls also refuse at entry under Stage 0, before
privilege checks, executable metadata, input access or temporary-directory
creation. The lower process guard remains independent. Pure field parsing is
unchanged; native replay does not become a read-only completed-field reader.

The local installer CLI refuses before parsing, dispatch or password prompts.
Its install, repair, uninstall, password read/set/clear and installation-status
APIs, plus the five public install-lifecycle APIs, use the same admission guard
before preflight. Installer status and extras discovery inspect host files, so
they are denied too; use `megalodon --stage0-offline stage0-status` for the
in-memory boundary projection. Ordinary fresh-process installer behavior is
unchanged. These guards cover the named APIs, not arbitrary direct invocation of
private filesystem helpers.

The standalone HUD startup and reopen CLIs also refuse before argument parsing,
settings reads, service observation, socket polling or browser launch. Startup
mutators and metadata checks, their process helpers, the socket-wait helper and
the shared listener-ownership probe guard before preflight. Explicit-path unit
templates and the in-memory loaded-unit projection remain available. These are
named entry fences, not a claim that every standalone host workflow has been fenced.

Startup-policy construction, checks and mutations now refuse before lock creation,
argument inspection, executable discovery or service observation. The standalone
removal audit and plan APIs, their host-observation/process helpers and both CLIs
also refuse before host preflight; even a read-only inventory is a host observation.
Nested denial is propagated rather than reported as unknown, absent or an ordinary
simulation failure. Default unit-template path discovery refuses too; explicitly
supplied synthetic paths and pure package/simulation parsers remain available.

This is a **partial #750 implementation**, not a universal no-effect claim.
Trusted Python startup/imports, interpreter caches, ordinary developer/test
setup, and test-output files are outside the invocation tripwires. The latch is
trusted in-process code, not protection against arbitrary Python mutation,
module reload, a compromised interpreter or native bypass. Apart from the
kernel filter the `megalodon` Stage 0 command applies to itself (above), it is
not an OS network/filesystem sandbox and does not retrofit all standalone tools,
public APIs or helper scripts. The status projection has no acceptance authority and
does not assert a fixture test pass or measured zero counters.

`tests/test_stage0_boundary.py` exercises effect tripwires for these named
entries. The exact-head Qwen workflow includes the serialization and installer
regressions and retains their JUnit report with the in-memory status projection.
`stage0-ci-receipt.json` records the workflow-supplied commit/tree, SHA-256 hashes
of the binding/readiness/status/JUnit inputs, observed test-case totals and the
required passing regression cases listed in its `required_cases` field. The set
is defined in `tools/stage0_ci_receipt.py` and includes the kernel-confinement
and storage, direct model-inventory, retained configuration and support-review proofs. It
requires the status to report the filter applied (`os_confinement: seccomp_applied`). Invalid inputs, missing required cases or
reported failures cannot produce a success receipt. Each required case must have
its exact JUnit module/class identity and exactly one passing result; a matching
class name from another module, duplicate pass, or pass/skip pair refuses. This is a CI evidence
summary, not an independent attestation of its inputs. It does not infer zero
tripwire counts from green tests: whole-program counters remain `null`, the
single-lane `source_package_parity` field and native lanes remain `NOT_RUN`,
and every authority flag is false. The workflow's separate
[paired fixture receipt](stage0-package-parity.md#fixture-suite-comparison)
compares the selected source and installed suites without rewriting these
single-lane records.
Available partial artifacts are retained on workflow failure; a missing success
receipt is unavailable evidence, never a pass.

The workflow requires the v5 receipt's `reader_fixture_probe`, introduced in v2. The named
Stage 0 test runs one synthetic input through each in-memory TShark, Zeek and
Suricata normalizer. It hashes each exact test input as canonical JSON, including
the source context and ordinal passed to the Suricata normalizer. These are
digests of test metadata. The test records attempted calls at the existing
Python tripwires separately for each normalizer, and exercises the file-write
sentinel once using an invalid descriptor. The receipt requires three digests,
three integer zero counts and the one observed control attempt, all attached
to the unique passing testcase.

The `support_route_probe` records the HTTP 403 shape from the exact
`/api/support-config` POST dispatcher on an in-memory handler. The probe
requires zero calls to the host, authentication and action sentinels and zero
attempted calls at the Python tripwires. The response is captured by a test
double. Separate tests call the dashboard GET and POST entry methods and the
internal POST dispatcher without accessible request state, in both Stage 0
and unavailable mode. The action matrix exercises manager and worker denials.
The workflow logs the same bounded JSON it retains as the receipt. The
collector still supports the v1 through v4 invocation modes for historical reports.

The v4 `support_action_matrix_probe` adds measured evidence for both
`SupportConfiguration.start` and its queued `_work` entry. The test checks the
release-defined inventory against all 45 `ACTION_FIELDS` names and adds five
explicit adversarial inputs: null, uppercase, percent-encoded, unknown and
trailing-newline action values. Each entry is exercised in selected, unavailable
and missing-mode state, for 300 invocations. The manager has no paths, settings,
locks or worker state; every invocation must return the fixed denial before
using them. Each of the six entry/mode rows records 50 observed denials and zero
guarded calls, with a separate inert positive control proving the write sentinel
was reached once. Missing, skipped, duplicate, partial or nonzero probe evidence
cannot produce a v4 receipt. The matrix testcase is required in addition to the
other required cases, reader probe and support-route probe.

These are scoped Python-call observations. They do not establish complete entry
coverage, duplicated HTTP-field handling, restart behavior or global zero-effect
counts. `tripwire_counts` remains `null`; native lanes, authority flags and owner
acceptance are unchanged. The v5 `boundary_tripwire_probe` additionally retains
scoped aggregate counts from the named boundary cases listed in the receipt. The shared guard records
its installed attributes and attempted calls for each guarded scope; the
collector requires all 54 Linux attributes, positive scope counts and integer
zero attempts. Two deliberate write-sentinel controls remain separate. These
counts cover only the listed tests and guarded phases, including their admitted
behavior controls; they are not counts of denied application invocations.
Source and installed lanes compare the same v5 fields and raw testcase
properties before emitting the v3 paired fixture receipt. See the
[measurement flow and exclusions](stage0-package-parity.md#fixture-suite-comparison).

The reader-probe counts apply during the named normalizer calls. Fixture creation,
serialization and trusted imports precede the probe. Full reader suites,
completed-file I/O, native producers and complete Stage 0 tripwire counts
require separate evidence. The paired fixture receipt covers only the named
suite's source/installed equivalence; it does not expand those test inputs.

### Stage 0 evidence readback

**OBSERVED on December 1, 2026 (America/Chicago)** at
[`a9307feb9229449a330d7e3dea83878a9e017043`](https://github.com/bartytime4life/MEGALODON/commit/a9307feb9229449a330d7e3dea83878a9e017043),
tree `c5a34b6bf24a350257d3c4d99ac5e1260ce05b88`.
The older #750 checkpoint predates the Linux x86-64 process filter merged
in [#997](https://github.com/bartytime4life/MEGALODON/pull/997).

| Evidence | Exercised on this revision | Remaining scope |
| --- | --- | --- |
| [Qwen zero-effect run 46787602958](https://github.com/bartytime4life/MEGALODON/actions/runs/46787602958) · [artifact 15560068490](https://github.com/bartytime4life/MEGALODON/actions/runs/46787602958/artifacts/15560068490) | The successful hosted job exercised named application denials and Linux x86-64 syscall probes with controls. Its receipt step required canonical Qwen `UNBOUND` and a fresh CLI status with seccomp applied. | Aggregate measured tripwire counts, a complete entry inventory and fixture-digest coverage for all three readers remain open. This workflow's `source_package_parity` field remains `NOT_RUN`. |
| [Stage 0 package projection run 46787602544](https://github.com/bartytime4life/MEGALODON/actions/runs/46787602544) · [artifact 15558873465](https://github.com/bartytime4life/MEGALODON/actions/runs/46787602544/artifacts/15558873465) | The separate successful job compared package bytes and matched the fresh-process status and refused-help projections between source and an isolated wheel, with seccomp applied in both status processes. | The [parity contract](stage0-package-parity.md) covers those projections. Complete guarded-entry and fixture-suite parity remain open. |

GitHub reported both artifacts retained. The workflow result and upload records
establish what the jobs ran. Independent evidence review must also inspect the
retained receipt bytes. Native analyzer operation, owner-PC behavior, confinement
before trusted imports, inherited descriptor isolation, and platform support
beyond Linux x86-64 remain outside these runs.
[#750](https://github.com/bartytime4life/MEGALODON/issues/750) remains open for
the outstanding evidence, independent exact-candidate review and separate
owner disposition.
