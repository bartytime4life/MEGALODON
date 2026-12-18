# Offline reference data and synthetic corpus

Status: ● versioned, offline analysis assets. These resources add bounded context
and repeatable detector checks; they do not add telemetry collection, threat
intelligence fetching, response authority, or a claim of production accuracy.

## Safety and interpretation boundary

The IANA data answers a narrow question: what service name or protocol number
is registered for a value? A registration is an analyst context hint. It is not
evidence that the registered service was observed on a host, that traffic is
safe, that a party had malicious intent, or that a MEGALODON finding is a
security verdict. In particular, a port lookup must never be promoted to
service identification without independent observation.

The synthetic corpus answers a different narrow question: does the current
fixed detector produce the recorded rule counts for deterministic metadata
scenarios? Its expected findings are regression assertions, not ground-truth
malware labels. Evaluation results carry `synthetic-only` and `uncalibrated`
labels because the corpus cannot establish real-world accuracy, prevalence,
coverage, or false-positive and false-negative rates.

The separate [Alert Workload Lab](alert-workload-lab.md) explores explicit
hypothetical prevalence, sensitivity and false-positive assumptions without
loading either bundle. It is not a way to turn synthetic regression counts
into operational accuracy or calibrated probabilities.

Both asset families are local package resources. Loading, lookup, and
evaluation perform no runtime network access or update. The evaluator does not
construct a `Store`, persist rows, plan or apply an action, launch a subprocess,
or call a firewall adapter. Every response explicitly reports no network access
and `not_attempted` action and persistence status.

## Pinned IANA sources

The `iana-v1` bundle is derived from two exact IANA CSV snapshots. Retrieval
times below are UTC connector receipt facts, not filesystem modification times.
The raw bytes and normalized artifacts are SHA-256 pinned. That verifies the
bytes accepted by this repository, but it is not a cryptographic verification
of publisher authenticity.

| Registry | Canonical CSV | Registry date | Retrieved | Raw bytes | Raw SHA-256 | Data rows |
| --- | --- | --- | --- | ---: | --- | ---: |
| Service Name and Transport Protocol Port Number | `https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv` | 2026-09-07 | 2026-09-10T19:10:11.051Z | 1,157,044 | `9777be6d2451ab61ac3c64443b0cfb968bbdeddea3cc5e640eb81f3ec045b7a4` | 14,535 |
| Protocol Numbers | `https://www.iana.org/assignments/protocol-numbers/protocol-numbers-1.csv` | 2026-03-09 | 2026-09-10T19:13:32.727Z | 9,230 | `e704ee14e69347681b3a6271af02195a9741236074fc311449ebb032101bdf2c` | 152 |

The registry data is used under the IANA licensing terms, with bundle license
identifier `CC0-1.0`: <https://www.iana.org/help/licensing-terms>. This scope is
limited to the IANA service-name/port-number and protocol-number registry data.
Linked RFC text and third-party material are excluded.

### Privacy-minimized projection

The normalizer retains only fields needed for offline context:

- Service records retain service name, port or port range, transport,
  description, registration date, and modification date.
- Protocol records retain decimal number or range, keyword, protocol name, and
  the IANA IPv6-extension-header marker.
- Service assignee, contact, reference, service code, unauthorized-use report,
  and assignment notes are omitted. Protocol references are omitted.
- Rows without both a usable port value and one of `tcp`, `udp`, `sctp`, or
  `dccp` are excluded. The pinned input yields 12,577 normalized service
  records and 152 protocol records; 1,958 service-registry rows are excluded.
- Numeric ranges remain ranges. They are not expanded into fabricated
  per-number assignments, and duplicate registered keys are not collapsed.
- `source_row` retains only the one-based source CSV row ordinal as a stable
  provenance pointer and tie-breaker; it does not retain source contact data.
- `record_kind` distinguishes structural `named`, `reserved`, `unassigned`,
  and `unnamed` rows, plus the protocol registry's `experimental` entries. A
  missing keyword alone is not treated as proof that a protocol number is
  unassigned.

The raw CSV files are deliberately not shipped: the service registry source
contains assignee, contact, and free-form fields that this runtime does not
need. Instead, the manifest and maintainer tool pin each raw file's exact byte
length, SHA-256, ordered header, data-row count, retrieval facts, and retained
field allowlist. CI exercises representative ranges, duplicate keys, blank
keywords, experimental values, and raw-digest refusal without republishing the
excluded source fields. A maintainer can perform full byte-for-byte regeneration
only after separately acquiring the exact pinned raw snapshots.

### Integrity and resource limits

Normalized JSON Lines are deterministically split into shards no larger than
76 KiB (77,824 bytes). The manifest declares the complete shard set and pins
the byte length, row count, schema, and SHA-256 digest of each shard. Before a
lookup is answered, the loader verifies the pinned manifest, rejects missing or
unexpected resources, checks every declared shard, enforces aggregate and
per-line limits, and validates every record against its closed schema. A
failure anywhere invalidates the whole bundle; lookup never falls back to a
partially loaded dataset.

Each shard is stored in the package as a level-1 bzip2 copy named
`<shard>.jsonl.bz2`, the same way the synthetic corpus is stored. The manifest
still names the logical `.jsonl` path and pins the decoded bytes, so the
bundle identity did not change. The loader decodes each copy within the shard
limit and refuses a stream that is not level 1, is longer or shorter than the
pinned byte count, or has trailing data. A plain `.jsonl` file beside the
stored copies is an unexpected resource and fails the whole bundle.

This snapshot has 73 service-port shards and one protocol-number shard totaling
2,651,866 derived bytes, stored as 222,274 bytes of bzip2 data. Its manifest
SHA-256 is
`cb3254221886266c2fc6efe7f458c12cd35b97a1e5fc6cb284bf7b4c9972e6ff`.

The loader also rejects duplicate JSON object keys, unsupported numeric forms,
invalid framing or encoding, unknown fields, out-of-range numbers, unexpected
ordering, and totals that disagree with the manifest. These constraints bound
local work and make a changed resource fail closed.

## Read-only commands

Run the evaluator from the repository root. Output is one JSON object and is
safe to redirect to a file if a maintainer wants a local receipt.

```bash
python -m megalodon.evaluation reference verify
python -m megalodon.evaluation reference port tcp 443
python -m megalodon.evaluation reference protocol 6
python -m megalodon.evaluation corpus
python -m megalodon.evaluation corpus --scenario dns-protocol-gates-v1
python -m megalodon.evaluation detectors
python -m megalodon.evaluation corpus-report \
  --source-commit "$(git rev-parse HEAD)" \
  --source-tree "$(git rev-parse 'HEAD^{tree}')"
```

`reference verify` validates the entire IANA bundle. Port and protocol commands
also validate the entire bundle before returning bounded matches. `corpus`
validates every scenario resource before running either all scenarios or the
selected scenario. Resource failures and unknown scenario IDs produce a fixed
JSON error object without echoing data or local paths. Command-line syntax and
type errors exit 2 with a bounded JSON error containing `INVALID_ARGUMENTS` on
stderr before an operation begins.

## Rule identity and evidence reports

`detectors` emits the closed `detector-registry-v1` JSON description of the
existing `DNS_TUNNELING`, `PORT_SCAN`, and `SYN_FLOOD` rules, each initially
versioned `1.0.0`. It records required metadata, eligibility, source unit and
unknown vantage, inclusive thresholds/windows, per-rule/source cooldown,
bounded state and eviction, maintainer ownership, fixture IDs and change policy.
The registry describes current behavior; it does not dispatch rules, change
thresholds or assign versions retroactively to historical stored findings.
Registry version `1.0.1` corrects the fixture traceability for
`source-cap-pressure-v1`: its 4,096-source eviction and cooldown-reset exercise
belongs to `SYN_FLOOD`, whose expected count is two, rather than to
`DNS_TUNNELING`, whose expected count is zero. Detector behavior and the three
rule versions remain unchanged in that revision.

Registry `1.1.0` records `PORT_SCAN` rule `1.1.0`: ACK-bearing traffic and
resets no longer enter the distinct-port window. The synthetic scenario
generator is now `detector-independent-scenario-generator-v2`; positive port
fixtures use SYN probes, while routine ACK traffic remains a negative control.
Thresholds, expected scenario counts and historical receipts are unchanged.

`corpus-report` emits `detector-evidence-report-v1` and accepts optional
`--scenario`. Both exact, lowercase 40-character Git IDs are mandatory. The
shell example obtains them from Git; **the evaluator treats them as unverified
caller declarations**. Run from a clean, independently checked checkout and
retain the tested tree receipt. Supplying a Git ID does not attest the loaded
package, an installed version or the working tree. The evaluator never invokes
Git, reads arbitrary files or acquires data.

Each report includes the complete registry and its SHA-256 (canonical UTF-8 JSON,
sorted keys, compact separators, no trailing newline), effective settings,
replay clock and selected event-time span, pinned corpus/expectation manifest,
per-scenario results, selected/validated event and scenario counts, exclusions,
source quality, completeness and uncertainty. Every corpus resource is validated
even for a selected scenario. State starts fresh for each scenario.

Scenario aggregate expected counts and authored intent descriptions are **not
event-level ground-truth labels**. The binary labeled denominator and
TP/FP/FN/TN, precision, recall, false-positive rate and accuracy are JSON `null`,
with `EVENT_LABELS_AND_DENOMINATOR_UNAVAILABLE`. Known synthetic event counts
remain available separately. Synthetic replay completeness never establishes
operational source quality, loss, coverage, calibration or a clean verdict;
those fields explicitly remain unavailable or unknown. ATT&CK context is
unassessed and cannot serve as validation evidence.

An unexpected emitted rule now fails both `corpus` and `corpus-report` with
`REFERENCE_DATA:UNKNOWN_DETECTOR`, instead of being silently omitted from
apparently matching counts. Exit 0 means fixture counts matched, exit 1 means
a count mismatch, and exit 2 means invalid input or reference integrity failure.
All commands remain read-only; reports do not create live detections, persist
records, invoke models or authorize response actions.

## Local dashboard Reference Library

The loopback dashboard includes a manual **Reference Library** panel over the
same verified `iana-v1` bundle. It is a context lookup, not a detector join:
the browser cannot query hidden detection details, download the registry, or
turn a registration into service identification, a reputation score, or a
security verdict. The panel displays the bundle ID/version, manifest digest,
source registry, registry date, connector-receipt retrieval time, and the
always-visible interpretation warning.

The panel uses only bounded GET routes:

| Route | Closed query | Result states |
| --- | --- | --- |
| `/api/reference/status` | none | `ready`, `unavailable`, `integrity_failure` |
| `/api/reference/port` | `transport=tcp\|udp\|sctp\|dccp&port=0..65535` | `no_match`, `one_match`, `multiple_matches` |
| `/api/reference/protocol` | `number=0..255` | `no_match`, `one_match`, `multiple_matches` |

Queries reject unknown or repeated fields, uppercase or non-canonical
transports, booleans, floats, leading-zero numbers, out-of-range values, and
oversized query strings. Results contain at most eight records and the process
keeps at most 16 exact lookup results in memory; responses are capped at 64
KiB. A missing, unexpected, oversized, tampered, or schema-invalid resource
invalidates the whole bundle and returns one path-free `503` status rather than
partial rows. The panel preserves a prior result as explicitly **stale** only
when a later local request fails; stale content is never relabeled as current.

The route set is read-only and has no database, update, subprocess, firewall,
notifier, or external-network path. Browser acceptance and native Windows
rendering remain separately tracked under [#7](https://github.com/bartytime4life/MEGALODON/issues/7)
and [#27](https://github.com/bartytime4life/MEGALODON/issues/27).

## Synthetic scenario corpus

`corpus-v1` contains 6,492 `PacketEvent`-shaped metadata records in 12
deterministic scenarios. Timestamps are fixed UTC values beginning
2020-01-01T00:00:00Z; the evaluation clock is fixed separately. IPv4 addresses
come only from the RFC 5737 documentation blocks `192.0.2.0/24`,
`198.51.100.0/24`, and `203.0.113.0/24`. IPv6 addresses come only from the RFC
3849 documentation prefix `2001:db8::/32`.

The events contain typed routing and detector inputs such as addresses, ports,
protocol, TCP flags, byte count, and DNS-query length. They contain no captured
packet bytes, payload, DNS name, real operator telemetry, external alert, or
threat indicator; the free-form metadata object is empty. Scenario files use
the same deterministic, manifest-pinned shard discipline as the IANA bundle.
The 30 shards decode to 1,670,793 bytes. The manifest SHA-256 remains
`889a087d4caf324fce20bd606f98b465f324d126af020cc70716195cfacdddbd`.

The manifest describes the original JSONL bytes. To locate a shard in the
source tree or wheel, append `.bz2` to its manifest path. The 30 stored
files total 42,563 bytes. The loader reads one level-1 bzip2 stream per file
using Python's standard library. Each read is limited to 76 KiB. Decoding
stops at the declared size plus one byte to detect overflow. A short stream,
extra data, another stream or a digest mismatch prevents a result. No files
are extracted to disk.

The loader checks both representations. Each decoded shard must match the
original manifest length, SHA-256 and row count. `CORPUS_PACKED_SHA256` pins
the SHA-256 of the concatenated binary SHA-256 digests of the stored files
in manifest order. Regeneration must reproduce the stored bytes. The
maintenance tool can replace a complete legacy JSONL directory, and refuses
mixed or unexpected files. The runtime accepts only the packed layout.

| Scenario | Records | Exact expected findings (DNS / port / SYN) | Intended coverage |
| --- | ---: | ---: | --- |
| `routine-dual-stack-v1` | 480 | 0 / 0 / 0 | IPv4/IPv6 routine-shaped metadata below thresholds |
| `threshold-matrix-v1` | 363 | 2 / 2 / 2 | Below, exact, and above fixed thresholds |
| `cooldown-boundaries-v1` | 243 | 2 / 2 / 2 | Exact 30-second cooldown boundaries |
| `mixed-triage-v1` | 624 | 4 / 3 / 2 | Multiple findings mixed with routine-shaped events |
| `authorized-lookalikes-v1` | 121 | 1 / 1 / 1 | Benign alternative contexts that still meet thresholds |
| `ipv6-parity-v1` | 121 | 1 / 1 / 1 | IPv6 equivalents for all three rules |
| `syn-window-cutoff-v1` | 100 | 0 / 0 / 1 | Inclusive ten-second SYN window cutoff |
| `syn-window-outside-v1` | 100 | 0 / 0 / 0 | Just-outside-window negative control |
| `port-distinct-ipv6-v1` | 20 | 0 / 1 / 0 | Exact distinct-port boundary |
| `port-repeated-ipv6-v1` | 20 | 0 / 0 / 0 | Repeated-port distinctness negative control |
| `dns-protocol-gates-v1` | 4 | 2 / 0 / 0 | DNS length and eligible-protocol gates |
| `source-cap-pressure-v1` | 4,296 | 0 / 0 / 2 | 4,096-source cap, eviction, and cooldown reset |

Finding counts are ordered as `DNS_TUNNELING`, `PORT_SCAN`, and `SYN_FLOOD`.
The authorized-lookalike interpretation is information supplied by the
scenario author; it is not visible to the detector and does not prove that a
similar live event is authorized.

## Maintainer-only regeneration

Regeneration is an explicit repository maintenance operation, never a runtime
update path. Place the two exact pinned CSV files in one local directory using
their canonical filenames, then run:

```bash
python tools/build_reference_assets.py \
  --iana-source-root /path/to/pinned-iana-csvs \
  --output-root megalodon/reference
```

The builder performs no network access. It refuses a raw source whose byte
length, SHA-256 digest, or CSV header differs from the receipt embedded in the
tool, and emits canonical ASCII JSON with stable ordering and deterministic
shards. It builds both bundles in a private staging directory, checks existing
components of the output, staging, and destination paths for symlinks, rejects
unexpected existing entries, and publishes each closed bundle with directory
renames. If the staged-to-target rename raises an in-process exception, including
`KeyboardInterrupt`, the builder attempts to restore the previous target before
propagating the exception. The component checks occur before filesystem changes
and assume a trusted maintenance workspace is not concurrently swapping paths.

This is a bounded maintenance safeguard, not an atomic or crash-safe transaction.
Abrupt process or power loss between renames can leave the target absent and its
previous version at `.iana-v1.previous` or `.corpus-v1.previous`; an interrupted
cleanup can also leave that backup beside a successfully published target. The
IANA and corpus directories are published separately, not as one transaction.
A source refresh therefore requires deliberate review of the destination state,
the new upstream snapshot, field projection, licensing scope, limits, generated
manifests, tests, and interpretation warnings. Updating a digest solely to make a
changed file pass is not a valid refresh.

## Future dataset candidate: CISA KEV

CISA's Known Exploited Vulnerabilities catalog is a useful next candidate for
offline vulnerability context, but it is not included in this bundle and the
current CLI does not query it. The investigated reproducibility candidate is
the `cisagov/kev-data` repository at commit
`f6fafe2585c7cc2a7568d13d08024cf142b37d3a`, catalog version `2026.09.09`:
1,710,800 raw JSON bytes, 1,703 CVE entries, SHA-256
`399e43c1b3652c76df40493e25f36e4133fca04e34a4d920f86049b141b53c93`,
under CC0.

Any later KEV import must preserve these semantic limits:

- Inclusion means the vulnerability is known to have been exploited
  somewhere. It does not prove that the affected product exists locally, that
  the local instance is vulnerable or exposed, or that a local attack occurred.
- A CVE must never be inferred from a port or IANA service-name match.
- `knownRansomwareCampaignUse` value `Unknown` must remain unknown; it must not
  be normalized to `No`.
- The undocumented `forensicTriage` field must be omitted from a maintained
  projection unless CISA publishes a stable contract for it.

Before KEV can become active data, its exact source, license, privacy projection,
closed schema, deterministic shards, limits, and manifests require the same
fail-closed implementation and review as the IANA bundle.

## Synthetic scenario review receipts · #1418

From a reviewed source checkout, choose an existing private directory or
create one under the checkout for this run.

```bash
receipts=$(mktemp -d "$PWD/detector-receipts.XXXXXXXX") &&
python -m tools.detector_receipts "$receipts" &&
printf 'Receipts saved in %s\n' "$receipts"
```

Each invocation exclusively creates a new JSON file containing one receipt
per core rule. Reuse the directory for subsequent runs. Only consume a file
after successful exit and complete JSON parsing. The source-only tool accepts
no external corpus. It reuses the offline evaluator above and writes only
aggregate results and fixture identifiers. The existing read-only commands
and their unavailable event-level metrics are unchanged.

The population is the 12 pinned scenarios above. Each rule gets one decision
per scenario regardless of the number of emissions. At least one emission
means flagged. The frozen [task table](../tools/detector_receipts.py) assigns
review intent separately from detector counts. Its digest binds the manifest
digest, ordered rule IDs and task assignments using sorted compact JSON.

- Positive (+) assigns a review exercise to all rules for threshold matrix,
  mixed triage and IPv6 parity. The inclusive SYN, distinct port and DNS
  protocol exercises assign only their respective rule.
- Negative (-) assigns routine and explicitly authorized activity to no
  review for all rules. Expired SYN and repeated port controls are negative
  for their respective rule. An authorized lookalike can correctly satisfy
  a rule while creating an unnecessary review under this task definition.
- Indeterminate (?) covers cooldown timing where review frequency is ambiguous.
  Unlabelled (.) covers capacity stress and unrelated rules in single-rule
  exercises. Both groups are counted separately and excluded from scoring.

| Rule | TP | FP | FN | TN | Scored / total | Unlabelled | Indeterminate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| DNS_TUNNELING | 4 | 1 | 0 | 1 | 6 / 12 | 5 | 1 |
| PORT_SCAN | 4 | 1 | 0 | 2 | 7 / 12 | 4 | 1 |
| SYN_FLOOD | 4 | 1 | 0 | 2 | 7 / 12 | 4 | 1 |

TP and FN partition assigned positives. FP and TN partition assigned
negatives. All three rules flagged the same authorized scenario.
Each receipt references the same 6,492 imported synthetic records with
zero missing. Incomplete imports fail before scoring. Capture loss is
inapplicable because no capture occurred.

These labels were authored with knowledge of the fixtures. They measure
only this exercise. Independent adjudication, representative performance,
real capture loss and operational accuracy remain unmeasured. DE-06 stays open.
