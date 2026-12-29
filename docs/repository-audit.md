# Repository audit and correction — October 1, 2026

> **Historical audit:** This October 1 record preserves its original findings and receipts. The Site was later restored as a separate snapshot viewer; its historical empty-410 description below is not the current publication. See [current state](current-state.md) and [Site scope](../site/README.md). Do not overwrite this audit to imply a new full audit occurred.

## Scope and preservation

The supported application is the **local Linux HUD**. Double-click
`Start-MEGALODON.sh` (Run in Terminal when requested by the desktop) to install
once and open the HUD directly. Setup owns software preparation; the HUD keeps
operational startup. The former Site is retired with an empty HTTP 410 response,
no redirect and no duplicate dashboard. Its hosting registration remains because
the connector does not provide deletion/unpublication.

The starting working tree contained 800 files, including 38 new files. All were
preserved in commit `4b5f8f8` and an owner-private backup before reconciliation.
The fetched main tree matched the previous branch's squashed source exactly;
merge `7b6cead` reconciled ancestry while preserving unfinished work. The old
hosted assets remain recoverable in that preservation commit.

[The file ledger](audit/repository-files.json.bz2) accounts for every tracked/new
non-ignored file and retired baseline path. It records purpose, dependency
references, digest, disposition, static verification and related tests. Dated
records and intentionally invalid fixtures remain identified. The ledger itself
is listed by this document; its recursive self-digest is deliberately omitted.
Do not refresh that historical ledger. To create a new machine inventory, use a
new explicit snapshot path, for example
`python tools/repository_audit.py --write docs/audit/repository-files-YYYYMMDD.json`.
The command refuses existing files, paths outside `docs/audit`, and the preserved
October 1 ledger. A generated inventory is not evidence of a new full audit.

On December 29 the ledger was compressed to save space. Nothing in it changed.
To read it:
`python -c "import bz2; print(bz2.open('docs/audit/repository-files.json.bz2', 'rt').read())"`.
The unpacked file has SHA-256
`577c8eb8106b8c91c5709fe217af853958e917885aea567241c41fbecf268200`.
[The last commit with the plain file](https://github.com/bartytime4life/MEGALODON/blob/e25f95d4a194dfec7a2a0bf4b2381c790e51b34c/docs/audit/repository-files.json)
is `e25f95d4`.

Every file was read and classified using structured checks. This is not a claim
of an independent manual review of every line or a guarantee that no defects
remain. Source tracing concentrated on the user journeys and risk areas below.
Ignored virtual environments, runtime evidence and private build output are not
repository source and are excluded from the public ledger.

## Corrections delivered

| Area | Correction | Verification |
| --- | --- | --- |
| Installation | Fresh private build inputs exclude stale generated modules; package-content identity and supported extra preservation; stop/flush, activate, restart, health verification and rollback; verified unused release retirement | Installer tests, isolated real installation rehearsal, installed identity check |
| Upgrade identity | Readiness must match the expected package and the managed service's own loopback listening socket; an unrelated responder cannot bless an upgrade | Original-code HTTP reproduction and regression tests |
| Release use | A read-only directory descriptor identifies the imported release after the `current` alias changes; uncertain older processes prevent retirement | Process-descriptor fixture and retention tests |
| Setup and Sensors | Shared discovery includes known private locations such as Zeek; saved Qwen advice cannot override current readiness; stale manual-only instructions corrected | Python and browserless JavaScript workflow tests |
| Historical charts | Versioned retained-history reader spans segments and compact summaries, with qualified IDs, paging, interval limits and missing-source indications | Cross-segment HTTP, rendering and source qualification tests |
| Read cost | Chart requests open only visited segment files, require the local check header, and cap rows and output; reporting uses bounded background aggregation | Request-protection and history tests |
| Compaction | Original/summary deduplication, retained findings and receipts; unqualified/sample input cannot become qualified through compaction | Count, recovery, sample exclusion and actual reclamation tests |
| Reports | Shared source-qualified history, local cached visual reports, existing schedule and cancellation retained | Report aggregation, HTTP, schedule and rendering tests |
| Product scope | Duplicate hosted build/tests/scripts removed; canonical local compatibility tests retained; historical publications clearly separated | Reference search, syntax and package checks |
| Dependencies | Test dependency minimum excludes the known pytest advisory; development environment uses the existing hash-pinned pytest 9.1.1 | [Version-specific advisory check](audit/dependency-check.json), lock inventory and pip consistency check |
| Rendered acceptance | Findings skip link opens and focuses the correct workspace; narrow headers fit; report charts have sufficient column width; failed feeds and unavailable schedules have truthful states; printing offers a saved-HTML fallback | Installed browser checks, isolated CLI feed failure/recovery, focused regressions and [dated receipt](audit/browser-local-acceptance.json) |

Storage remains **14 days / 20 GiB**; reports remain **daily at 9 AM local time**.
No automatic cloud upload was added. Known publishers and licenses remain
recorded in the capability references and third-party notices. A public advisory
lookup is evidence about those exact versions on that date, not a vulnerability-
absence certification.

## Measured workload envelope

The repeatable fixtures use temporary owner-private stores and synthetic metadata.
They do not create external traffic or benchmark simultaneous operating-system
sockets. The live projection intentionally holds only 512 tracked / 128 returned
connections; its evictions are not persisted-evidence losses.

| Workload | Throughput | Concurrent query p95 | Result |
| --- | ---: | ---: | --- |
| 100,000 Suricata summaries, burst | 7,071 records/s | 11.5 ms | All retained, zero final backlog, about 30.3 MiB peak process RSS |
| 100,000 Zeek summaries, burst | 7,012 records/s | 13.2 ms | All retained, zero final backlog, about 31.2 MiB peak process RSS |
| 100,000 Suricata summaries, paced at 3,000/s | 2,957/s including final drain | 45.0 ms | All retained; final drain about 0.49 seconds |

Detailed results: [Suricata](benchmarks/repository-audit-suricata.json),
[Zeek](benchmarks/repository-audit-zeek.json),
[paced ingestion](benchmarks/repository-audit-sustained.json),
[balanced recording](benchmarks/repository-audit-recording.json), and
[compaction](benchmarks/repository-audit-compaction.json).

The compaction fixture preserves all 50,000 represented packet records and
measures temporary working space and verified file reclamation. Compression
varies with endpoint diversity and findings. Existing
[controlled before/after recording results](benchmarks/efficient-recording-comparison.json)
show reduced OS write counters and sync calls; they are a separate dated run.
Neither OS write counters nor these finite tests establish physical drive wear,
24/7 throughput, or a capacity guarantee for a different server.

## Acceptance record

The complete Python 3.12 regression run passed **4,329 tests and 203 subtests**,
with three conditional skips. The installed-TShark case passed when explicitly
enabled; the other two skips require an OS layout where `/tmp` is a symlink.
Both wheel and source archive built successfully. Tests include storage exhaustion, rollback,
rotation/readers, compaction restart, source overlap, IPv4/IPv6 topology,
missing sensor data, report cancellation, downtime and daylight-saving scheduling.

The static HUD inventory currently has 158 controls, no duplicate element IDs
and no broken internal anchors. Dynamic controls have browserless handler and
request tests. Actual privileged installs/removals are tested with fixed-command
stubs and isolated installer rehearsals; installed support tools are not removed
or reconfigured merely to exercise a button.

### External acceptance limits

The local HUD is now accessible through the supported Codex in-app browser.
Desktop, ultrawide, laptop and mobile views, selected keyboard/focus journeys,
real report creation, chart tables, cached downloads, and empty/failed/recovered
feed states were checked visually. The [browser receipt](audit/browser-local-acceptance.json)
lists actual viewport sizes and the boundaries of each check. This supersedes
the earlier browser-access limitation, without declaring every control accepted.

**Print pagination remains unverified:** the print action ran, but this browser
adapter exposed no print preview. The UI now explains how to print saved HTML
in a browser. Native reduced-motion preference and hidden-window suspension
were not exercised by this adapter; deterministic motion tests passed separately.
Live geographic arc accuracy remains unverified because IP-location updates are
disabled in the existing settings. Unmapped connections remain explicitly labeled.
No browser policy was bypassed and no location setting was changed.

The separate [native Linux browser CI run](audit/browser-ci-acceptance.json)
passed all 83 checks for candidate `6f4187c` through its recorded PR merge commit.
It exercised real minimized-window polling suspension and foreground recovery,
keyboard focus, feed failure/recovery, mobile layout, and 200%/400% viewport
reflow equivalence with the browser's reduced-motion setting. That synthetic
runner does not establish this PC's OS preference behavior or printed pagination.
The initial CI run caught a retired hosted-summary control in the test itself;
the corrected driver checks the local Reports controls and separately verifies
the retained address-free HTTP endpoint, preserving its count/privacy assertions.

Physical power interruption, actual full host disks, long-running server traffic
and every optional publisher installation are not performed on this working PC.
Their deterministic failure tests and finite replays establish only the tested
envelope. The hosted registration remains an external administrative limitation.

## Focused Codex Security review

Completed scan `76c7a1f7-eeb5-4c15-8f64-1a7c862c472d` covered the immutable
correction diff `7b6cead..7be7eeb`: 15 changed source review items plus necessary
supporting controls. It found one low-severity local upgrade identity issue.
A disposable HTTP responder reproduced false acceptance by the old verifier;
the complete cross-user port race was not attempted. Commit `17eadde` adds
managed process/socket ownership checks and focused positive/negative tests.
This is a focused diff review, not an exhaustive security certification of the
whole repository. The sealed report retains the original finding and revision.

The plugin's cumulative three-thread usage receipt reports 15,942,004 tokens,
including 15,292,160 cached input tokens; it includes shared conversation context
and is not a count of newly generated review text.

### Real installation rehearsal

The offline, owner-private rehearsal at source `a8984e4` passed real initial
installation, same-source replacement, missing-launcher repair, refusal of
modified artifacts, injected manifest failure, rollback, installed CLI/import
identity, settings/data preservation, and uninstall. Its disposable paths were
removed afterward. The [receipt](audit/installer-rehearsal.json) records exact
source and wheel hashes. The first rehearsal caught a stale generated module;
the installer now builds from fresh private source and verifies all package files
before activation. Two final explanatory strings were then corrected and their
focused tests passed; they do not change the verified installation procedure.

### Installed local acceptance

The earlier release `0.1.0-20261001T200909Z-f1febb77` passed the initial local check.
All 239 installed package files matched that checkout. The managed service owned
the verified local listener. Settings were byte-for-byte unchanged; the 14-day /
20-GiB policy, 9 AM America/Chicago schedule, oldest evidence and all three saved
reports were preserved. All three report HTML downloads were readable, including
the report already marked incomplete. Recording resumed and accepted additional
traffic with zero reported write failures or unconfirmed records at inspection.

Two live historical pages returned 128 records each without duplicate IDs. Their
coverage notice correctly identifies an older incomplete capture receipt; this
does not assert complete historical coverage. Setup now finds the private Zeek
installation. Live workflow checks show accepted TShark, Zeek, Suricata, Nmap and
osquery observations; ClamAV was collecting when checked. See the sanitized
[installed validation receipt](audit/runtime-validation.json). This dated receipt
preserves its then-unverified browser status; the later browser receipt records
the additional checks and remaining limits above.

The current installed release is `0.1.0-20261001T204152Z-5d0f0d28`, built from
application source `b8c71b8`. All 239 installed package files match the repository.
The update preserved settings byte-for-byte, the policy, schedule, oldest evidence
and all three existing reports. A fourth report was then created through the
Reports UI for a selected 15-minute interval and reached Ready. Monitoring is
running with zero reported write failures at final inspection. Viewing the
existing reports did not regenerate them; an actual downloaded HTML file matched
the cached server response byte-for-byte and contained no scripts or external
asset dependencies. Screenshots and telemetry stay in ignored, private local
acceptance output; only a sanitized receipt is committed.

The installed acceptance probe also exposed an intermittent Ollama GPU-memory
failure: readiness used the provider's default 512-token processing batch while
defense requests already used 64. The control adapter now uses 64 for readiness
and ordinary advice too. A real request with the same pinned model then returned
the exact readiness response. Loopback restrictions, timeouts, context/output
limits and defense authorization are preserved; the separate legacy advisory
wire contract is unchanged. The focused provider/companion/defense tests and the final complete regression
suite passed. The installed adapter also returned a verified readiness response.

### 2026-10-01: Installed model selection and incoming origin rings

The subsequent installed release `0.1.0-20261001T215514Z-19f4235f` uses application
source `1b0b389`. Its package SHA-256 is
`f3aa2e788aae3182816ab2989303af5fb29d6094551689fa9cf534276d2f6f3c`.
Installed application content matches the checkout, the local listener is verified,
and monitoring is running. The 14-day / 20-GiB policy, four reports, and daily
09:00 America/Chicago schedule remain intact. The existing pinned model was
preserved while its profile migrated through the real Setup selection control.

Setup now lists six installed Ollama model entries and shares the saved selection
with HUD endpoint analysis and automatic collector advice. All six passed local
GGUF completion metadata admission; only the preserved Qwen model received a real
readiness probe, returning the expected response in 4.11 seconds at
2026-10-01T21:56:10.418670Z. This is not inference acceptance for all six models.
Some longer background requests subsequently reached the existing 15-second
deadline. Setup correctly shows that latest failure alongside the earlier
accepted-response timestamp. CPU/GPU allocation, installed availability, and
successful inference remain distinct. See [model selection](local-model-selection.md).

The final full run, with installed TShark acceptance enabled, passed **4,355 tests,
204 subtests, with two platform-specific skips**, in 103.68 seconds. An earlier run
overlapped a real model request: 52 synthetic-provider tests contended for the
production process lock. Their provider fixtures now use private test lock
directories; production locking and dedicated process-lock tests are unchanged.
Focused model/telemetry tests passed separately. The file inventory and static
control/anchor checks were regenerated after these corrections.

Rendered checks covered normal desktop, 3440×1440, 1366×768, and 390×844 views.
The installed Setup journey exercised changing a draft model choice, restoring
the existing model, saving with the keyboard, and verifying the saved result.
This verifies selected journeys, not every control. Print pagination and this
PC's native reduced-motion preference remain separate unresolved checks.

With the user's authorization, approximate location updates are now enabled.
A real DB-IP database and internet-exit lookup succeeded after correcting the
maxminddb file-descriptor API usage. Incoming origin rings were visible on actual
mapped traffic; deterministic tests cover direction, freshness, grouping, depth,
pause, and reduced motion. This supersedes the earlier location-disabled check.
Markers indicate observed inbound traffic, not attacks or active ICMP probes.
IP geography remains approximate, and unmapped endpoints remain labeled.

Codex Security scan `028d1ba6-d6eb-493a-846e-0c45409c1299` covered all 39 changed
files in immutable diff `908ffe0..a31ec38` and returned no security findings or
deferred candidates. A supplemental review of `d73511b` and `1b0b389` found no
new issue; these commits are outside the sealed scan's revision. This is a
focused static review, not a security certification. Raw local telemetry and
screenshots remain in ignored acceptance output. The sanitized
[acceptance receipt](audit/local-model-acceptance.json) contains the bounded claims.
