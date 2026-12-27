# Efficient recording and automatic visual reports

## Choose what to share

| In Reports | What the JSON contains | Time detail |
| --- | --- | --- |
| [Save report summary · JSON](#everyday-use) | Packet and finding counts, coverage flags and note count for the selected saved report | UTC boundary dates, with no exact times |
| [Save totals · JSON](#weekly-intel-digest) | Seven days of review counts, learning and coverage state, a scope note and optional story totals | Exact UTC snapshot time and any story window boundaries |

Check both files before sharing. Even totals can reveal activity patterns.
Keep the full HTML, raw JSON and printouts private.

## Weekly INTEL digest

In **Reports**, expand **Weekly INTEL digest**. Read the seven UTC dates from
left to right. Today ends at the snapshot time. Stripes and a dash mean no
review was returned for that date. **Open Findings** goes to the Findings
workbench. A review count does not imply a matching finding.

The digest groups up to 64 saved reviews by the start of the earliest
supporting observation. Reviews that began before this window count as
**earlier**. **To consider** counts reviews without feedback and those marked
**Investigate**. Several reviews can refer to the same event. Gaps count
messages from the current reader, so zero messages cannot prove full coverage.
Learning can be paused even when there are saved reviews.

**Save totals · JSON** downloads `megalodon-intel-YYYY-MM-DD.json`. Each
empty day has a null count. On builds with **INTEL → Stories**, open the
latest view there to include a sample. It covers 168 hourly buckets including
the current partial hour. Reports makes no extra request for these counts.
Without Stories, during replay or after expiry, **No current story sample**
means the file contains `storySample: null`. That does not mean zero activity.
The review snapshot expires after five minutes or at UTC midnight, whichever
comes first. The optional story sample expires five minutes after its own
end time. A failed review read disables the weekly download. These limits
do not expire the selected saved report or delete previously downloaded files.
No address, record ID, model explanation or operator token enters this file.
The separate report schedule and time selector do not affect the digest.

## Check whether the file scanner works

In **Sensors**, find **Is my file scanner working?** Save the official 68-byte
EICAR file as `eicar.com` in your Downloads folder, then click **Check my file
scanner**. The on-screen instructions link to [AMTSO’s manual-download
check](https://www.amtso.org/feature-settings-check-download-of-malware/).
If your browser or another security tool intercepts the download, leave that
protection enabled. Sensors will explain that it could not test ClamAV.

MEGALODON checks the file’s expected fingerprint and uses the installed
`/usr/bin/clamscan` and its local signatures. It scans an ordinary file and a
private copy of the test file separately, then removes the temporary copies.
It leaves the file in Downloads as you supplied it. No internet connection is
needed during the check.

The result lists how many files ClamAV flagged in each scan and the engine
and signature versions when available. A successful check verifies recognition
of this one test file, by any name ClamAV gives it: `Win.Test.EICAR_HDB-1`
from its official databases, or its built-in `Eicar-Test-Signature`. A missed result requires two completed scans. Missing
signatures, errors, interference, or a flagged ordinary file give an
inconclusive result. The most recent check stays visible for this app session,
separate from alerts about your files.

### Accept the feature on the installed Linux PC

After review and approval of the source you intend to install, run these from
that checkout's root as your ordinary desktop user:

```bash
./Start-MEGALODON.sh --update
./Start-MEGALODON.sh --check
/usr/bin/clamscan --version
```

`--update` reinstalls the reviewed checkout; it does not fetch a newer GitHub
revision. For ordinary desktop maintenance, use the [update guide](updating.md#linux-application-only).

If installation refuses or its status is not ready, stop and resolve that
failure. A checkout update or passing CI does not establish an installed
upgrade. Reopen the HUD and reload the browser before testing Sensors.

Prepare only the official reference linked above; do not execute the downloaded
file. Click **Check my file scanner** once and wait for the completed result.
Record the source commit, installation status, displayed result time, engine and
signature versions, and both scan counts. Recognition requires ordinary file
**0 of 1 flagged** and test file **1 of 1 flagged**. A completed miss requires
both files scanned and **0 of 1 flagged** for each. Neither outcome measures
detection of other malware or download blocking.

A missing/intercepted reference, unavailable signatures, a scanner error, a
changed file or a flagged control must remain inconclusive. Exercise missing
signatures and scanner errors with isolated test fixtures, not by removing the
PC's signatures or changing another security product. A request error or an
unavailable result is not acceptance. Leave browser and endpoint protections
enabled if they prevent reference preparation; record that limit instead of
forcing a successful scan. The scanner check itself performs no download.


## Everyday use

Open **Reports** and choose a saved report. **Make report now** covers the
last 24 hours by default. Choose Today, Last 7 days or custom dates as needed.

**For sharing**, review the dates and counts under **Summary for sharing**.
Choose **Save report summary · JSON** to download `megalodon-report-summary.json`.
The browser uses the selected report already on screen. Changing the time
picker alone does not change that selection. No additional request is made.

The file contains a format label, the UTC dates of the two interval boundaries,
packet record and finding counts, a partial coverage flag, an aggregation
completion flag and the number of coverage notes. Dates can represent partial
days. A completed calculation does not establish continuous observation. The
file omits report and model identifiers, addresses, exact times, source labels,
note text and evidence references. Review the remaining dates and totals
before sending them to anyone. They can still reveal activity patterns.

If the report expires, a refresh fails or the selected document cannot load,
the summary stays disabled. Reopen Reports to refresh. The summary never falls
back to a full download.

**Keep full files private.** **Save report** downloads a self-contained HTML
file. **Print / save PDF** opens the browser's print dialog. **Advanced exports**
offers full JSON and findings CSV. HTML and full JSON can include model names,
model digests, addresses and evidence references. CSV can include addresses.

The saved report opens on a populated view when possible. Tap a view name,
or use Tab and the arrow keys. No model, extra download or new collection
is needed to change views.

- **Addresses** shows up to eight leading address labels. Select one to count
  retained finding details with the same source or destination string. A row
  counts once even if both ends match. This is not a device identification
  or a connection diagram. The separate retained map uses recorded topology.
- **Activity** groups the 48 packet intervals into eight equal windows.
  When both packet records and PC CPU readings exist, this view opens first.
  Select a window to align its six packet counts with average whole-PC CPU for
  the same intervals. Teal bars use the report's peak packet count; purple
  bars use 0–100%. Stripes mean no CPU reading, not zero. The header identifies
  the busiest individual interval, which may lie outside the busiest window.
  The change compares adjacent windows with records, not rates. Empty bars
  do not imply inactivity and coincident peaks do not establish cause.
- **PC load** compares whole-PC CPU with MEGALODON CPU and memory. Marks
  under the bars distinguish a measured zero from a missing interval.
- **What needs attention** uses the existing report labels (MEGALODON High
  or Critical and Suricata EVE 1). The ring shows their share of all returned
  findings, not a score. Open a sample of up to three records, check coverage
  limits or review saved outcomes. The report cannot determine authorization
  or intent and does not perform actions.

For a shorter private printout, check **Print visual summary only** before **Print / save PDF**.
This excludes the detailed sections from printing, not from the saved HTML.
The summary still contains local addresses and may include finding references.
Leave it unchecked for the complete report. Page count varies by evidence and
print settings.

Finding details and page controls follow the selected saved report. Switching
reports or expiry clears the previous details, including when a completed report
becomes selected automatically. A failed detail page keeps the last successful
page of that same report visible; **Next** retries the failed page. Reopen
**Finding details & evidence references** to retry the current page.

Automatic reports run in the local HUD service at **9 AM in this PC's time zone**, even with the browser closed. After downtime, the service catches up on the latest missed reporting interval once. Schedule settings allow daily or weekly reports and a different time. Reports identify missing or expired evidence; an empty interval does not prove inactivity.

**Setup → Apps → Installed apps** holds console addresses, downloads, availability checks, installation, configuration, verification, and removal guidance. Sensor views keep observed status and a Configure shortcut. **Start background tools** remains in the HUD; its supporting-app inventory is an optional closed disclosure. The HUD's next-step links open existing views and do not start collection or AI.

Reports and telemetry remain local. Downloaded copies belong to the user and are outside managed cleanup. The private hosted Site remains a separate reference and manual aggregate-summary viewer; it does not gain access to this PC.

## What Balanced recording changes

Ordinary packet metadata is evaluated immediately and saved in batches after two seconds, 256 events, or 1 MiB, whichever comes first. A finding flushes its event, prior buffered events, and linked action records immediately. A normal stop flushes the remaining batch. A sudden process or power failure can lose the unsaved batch; the HUD shows buffered and saved counts separately.

Detector state advances provisionally within a batch and becomes committed only after the evidence transaction succeeds. On a failed transaction, committed detector windows and cooldowns remain unchanged. Import checkpoints commit with their source records. Action and Qwen receipt chains retain their immediate durability rules.

SQLite uses WAL with `synchronous=FULL`. Active generic segments keep their writer connection open. Passive checkpoints run at an 8-MiB outstanding-WAL threshold or after 60 seconds of outstanding writes; reused WAL allocation does not trigger repeated checkpoints. Frame-generation hints follow the [SQLite WAL format](https://www.sqlite.org/fileformat2.html#walformat), while SQLite validates and checkpoints the actual records; segment closure reclaims the WAL. Reader pressure is visible and stops admission at the bounded pressure limit instead of permitting uncontrolled growth. Reconstructible catalog counters are coalesced for up to 30 seconds; structural changes and receipt boundaries are saved immediately. Startup recovery reconstructs committed counts and positions from segments.

**Disk activity** uses existing OS process counters. Daily figures project the currently observed rate and remain provisional. Inaccessible companion counters are unavailable. These counters do not measure flash-cell write amplification, remaining endurance, or a drive's lifespan.

## Measured write comparison

The [saved measurements](benchmarks/efficient-recording-comparison.json) compare the pre-change source snapshot with Balanced recording on this workstation. Each run uses a fresh private temporary store, 10,000 synthetic records, the same policy, and concurrent bounded history reads. No captured user traffic or network scans are used.

| Workload | Before: OS written bytes | Balanced: OS written bytes | Reduction | Retained records |
|---|---:|---:|---:|---:|
| UDP packet metadata | 400,125,952 | 7,479,296 | 98.1% | 10,000 / 10,000 |
| Connection-summary metadata | 8,306,688 | 4,681,728 | 43.6% | 10,000 / 10,000 |

Packet history-query p95 increased from 4.21 ms to 27.06 ms while batching; the measured run shortened from 18.64 seconds to 0.91 seconds. Summary-query p95 was 27.45 ms before and 22.10 ms after. Neither workload produced a query error or lost a retained record.

System-call tracing reported packet `fdatasync` calls falling from 10,266 to 54 and summary calls from 211 to 55. Tracing includes initialization and final closure; the OS write-byte interval covers ingestion and final closure. Tracing adds overhead. These finite synthetic cases demonstrate a reduction in this workload, not a guaranteed saving for every sensor, alert rate, filesystem, or disk.

Reproduce current measurements with `tools/benchmark_recording.py`, using `--records 10000` and `--kind packets` or `--kind summaries`. For a before/after comparison, `--baseline-dir` accepts an explicitly preserved pre-change source directory containing `storage.py` and `evidence_storage.py`; the report records their SHA-256 hashes. Run comparisons sequentially. Trace `fsync`, `fdatasync`, `pwrite64`, and `write` separately when system-call counts are needed. Keep owner and private-path checks enabled.

## Compare sensor histories

In **Reports**, select a saved report and find **Sensor coverage gaps** in the executive briefing. Read down a column to compare the same interval across Suricata flows, Suricata alerts, Zeek connections and Zeek samples. Each bar counts channels with at least one retained row, from zero to four. Expand it for all 48 values. Expand an individual channel for row counts.

| Measure | How to read it |
| --- | --- |
| At least one | Intervals with any of the four channels present. |
| Two or more | The subset with multiple channels present. Two Suricata channels may come from one installation. |
| No rows | Intervals with no rows in these four channels. This count plus **At least one** equals 48. |
| Longest gap | First longest consecutive stretch with no rows in any channel. The second timestamp is the boundary after the last empty interval. |

**Worked example.** A day has 48 half-hour intervals. If 36 have rows and 20 of those have multiple channels, 16 have exactly one channel and 12 have none. Only the sequence can tell you whether those 12 intervals formed one six-hour stretch. Never infer an outage or confirm an intrusion from overlap alone. Check retention, filtering and collection times before drawing conclusions.

### Read the rest of the briefing

| Panel | Measurement | Limit |
| --- | --- | --- |
| Application resource trends | Per-interval mean CPU and resident memory from eligible readings | Each row scales to its own peak. Compare labels before comparing heights. |
| Storage history | Retained rows and adjusted growth, including reclaimed bytes | Rows can summarize multiple events. A growth interval needs two readings with no gap over two minutes. |
| AI tool history | Timed, retained Qwen outcomes on a shared scale | Initial attempts and defense receipts are separate. A recorded state cannot establish that an action took effect. |

An incomplete report describes only returned rows. Earlier reports without interval history omit this briefing. These comparisons use the saved report alone. The shareable summary JSON does not include the channel timeline.

## Report evidence and limits

Reports read retained source segments at fixed row watermarks in bounded pages. They do not use the dashboard's newest 500-record slice. Packet observations and each sensor's flow summaries remain separate. Cumulative flow counters can describe connection lifetimes beginning before the selected interval; their labels disclose this. Interface-speed readings include local-network traffic.

Live PC telemetry sums integer process CPU ticks for each app and for the
recognized suite before calculating percentages. It rounds each displayed
percentage once, to three decimal places. A tick sum above the measured
machine interval stays unavailable, even if its percentage would round to
100; missing process measurements also stay unavailable. App percentages can
therefore differ slightly from the suite total when their displayed values
are added. This is concurrent resource use, not attribution of traffic or
proof of sensor health.

Report resource bins keep weighted means at floating-point precision during
bounded compaction, with separate known-sample counts for each metric. CPU
and memory percentages round to three decimal places only when the final
report is built. Missing measurements do not become zero samples. This
avoids repeatedly rounding an intermediate mean and feeding that rounded
value into the next calculation; it does not add measurement precision to
the retained observations.

The report's network map uses the latest retained observation in the interval. Per-device observation rows saved in the same pass are combined into one map of at most 100 devices and 256 KiB; reaching either bound is disclosed and marks the report incomplete. Every row records its pass's device count; a pass with fewer retained devices than recorded (an interrupted batch write or retention), or without a usable count, is disclosed and marks the report incomplete. Older single-row topology snapshots remain readable; the newer observation is shown.

Report jobs yield between pages and can be cancelled. Work, output, finding-detail, response-detail, grouping, and source-count limits are disclosed as partial coverage when reached. The response total still counts responses past the 5,000 retained details, which cannot be de-duplicated; dropping any detail marks the report incomplete. Values past the 4,096-key endpoint, protocol, source, or severity grouping limit are combined in 'Other / grouping limit', which also marks the report incomplete. Generated report records, schedule state, and reserved working space are included in the managed budget. Reports expire according to their source observations; making a new report does not extend source retention. Existing 7–30-day policies and capacity settings are preserved.

HTML escapes source text and carries no executable report scripts or remote assets. Full report downloads use server-generated identifiers. The separate summary has a fixed filename. Local report mutations use the existing Host, Origin, request-type, and per-launch token checks. CSV cells are protected against spreadsheet formula interpretation.

Automated checks cover batching and failed-write rollback, persistent-WAL recovery, concurrent-reader pressure, multi-segment report totals, source separation, scheduling and daylight-saving transitions, cancellation, expiry, and export/request safety. Later regression protection includes [report selection/retry](../tests/test_dashboard_reports_ui.py), [integer CPU tick aggregation](../tests/test_host_telemetry.py), and [weighted compaction without intermediate rounding](../tests/test_reporting.py), introduced by [#769](https://github.com/bartytime4life/MEGALODON/pull/769), [#772](https://github.com/bartytime4life/MEGALODON/pull/772) and [#773](https://github.com/bartytime4life/MEGALODON/pull/773).

Browser automation was administratively unavailable for the October 1 delivery
record below. Later candidate tests and rendered synthetic HUD checks are
identified separately in the [November refresh record](documentation-refresh-2026-11-11.md);
they do not rerun that historical delivery or establish printed pagination or
the state of an installed application.


## Delivery checks — October 1, 2026 UTC

- Combined regression gate: **384 passed, 2 skipped**. The two skips require a platform where `/tmp` is a compatibility symlink. A further two Storage UI checks passed after clarifying cumulative checkpoint-pressure wording.
- Independent source/DOM evaluation: passed after chart-label, report-selection, mobile and print-CSS corrections. No browser rendering or print-dialog automation was performed.
- Codex Security scan `a39c39e5-581e-475b-8ccd-2da482819cc6` sealed with zero confirmed security findings. It reviewed this turn's immutable 36-file diff, with a hash-qualified addendum for the checkpoint, failure-counter, schedule-durability and status-copy corrections. The plugin's canonical coverage remains **partial** because it retained an obsolete temporary `final-coverage` entry; the sealed artifacts were not rewritten. Focused review is not a whole-product security certification.
- The local installer preserved the settings fingerprint and previous release. Fourteen installed modules were verified byte-for-byte against reviewed source before restarting `megalodon-hud.service`. The active service reports Balanced recording, visible pending/saved counters, and the existing Home policy of 14 days / 20 GiB.
- Scheduling was observed enabled at 09:00 America/Chicago, with the latest missed scheduled interval generated once after startup. Local reports and evidence are not uploaded.
- Matching Setup organization was privately published to the existing MEGALODON Defense Console from Site source commit `e88c10d911f547df8aa5671a36bfc343aad24bea`. Owner-only deployment succeeded; this is separate from local telemetry and local report execution.
- Installed-service report verification processed **6,141,245 retained records** with complete aggregation across the available selected interval. HTML, JSON, and CSV downloads succeeded; repeated HTML retrieval was byte-identical and did not start another job. The report explicitly marks the earlier part of the requested 24 hours as unavailable because retained observations began later. The saved HTML contains embedded print styling and no executable scripts.

## Reading packet history with fewer SQLite statements

A page of 100 packet events reads one extra event when available to determine
whether another page exists. Previously each event, including that extra row,
triggered separate finding and ingestion lookups. [The history reader](../megalodon/evidence_storage.py)
now checks indexed links inside the page query and loads the referenced run
receipts together. It still reads up to 33 findings per matching event to
report truncation after 32, and up to eight linked actions per returned
finding. Receipts stay local to one segment and one request.

**December 27, 2026 · synthetic comparison with [533b8a29](https://github.com/bartytime4life/MEGALODON/commit/533b8a29dadea833624b48ac0406e5a0b4664cf8).**
Each pair shows the earlier and revised reader for the same 100-row page.
The statement count excludes SQLite's internal index probes.

| Rows with a finding in the 101-row read | SELECT statements | Median CPU ms | p95 CPU ms |
| --- | ---: | ---: | ---: |
| 0 | 203 → 2 | 2.756 → 1.624 | 5.414 → 3.699 |
| 10 | 213 → 22 | 6.592 → 4.006 | 12.441 → 7.942 |
| 101 | 304 → 204 | 7.968 → 7.215 | 12.372 → 11.785 |

The comparison used Linux, Python 3.12.16 and SQLite 3.55.0 with a disposable
RAM-backed database. Each fixture enrolled one completed run with 102
synthetic events, assigning one finding and one `not_attempted` action to
none, every tenth event starting at index zero, or every event. The newest
page skips index zero. Five warm-up pairs preceded 100 alternating pairs,
timed with process CPU time. Statement tracing ran separately. Full returned
pages matched in both directions for limits 1, 50 and 100, including cursors,
gaps and links. These measurements cover one history read, not idle CPU,
collection throughput or disk traffic.

For the deterministic check, run from the repository root with a private
temporary directory on a filesystem with at least 2 GiB free plus working room.

```bash
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -q \
  tests/test_evidence_storage.py::test_packet_history_bounds_reads_per_page
```

This check also covers a second run and an event without a run. If history
loses a link or returns a different page, revert the reader and its regression
test together. No schema or saved evidence migration is needed.
