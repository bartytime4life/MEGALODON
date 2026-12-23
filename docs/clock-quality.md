# Clock quality: synchronized, stepped or unknown

Every finding, log line and evidence bundle is stamped with the wall clock.
`megalodon clock check` says how far those stamps can be trusted. It addresses
[#1421](https://github.com/bartytime4life/MEGALODON/issues/1421).

```bash
megalodon clock check            # exit 1 when it finds a step or lost synchronization
megalodon timeline show INCIDENT # events recorded in an uncertain interval are labelled
megalodon report                 # findings recorded in an uncertain interval are labelled
```

## What it reads

* **Synchronization state.** The kernel's own state, through `adjtimex` with
  no changes (the reading `timedatectl` shows as "System clock synchronized").
* **Which daemon keeps the clock, and its source.** chrony through
  `chronyc -n -c tracking` (a read-only query: source, stratum, offset, leap
  status); systemd-timesyncd through its `/run/systemd/timesync/synchronized`
  flag and the `NTP=` and `FallbackNTP=` servers in `timesyncd.conf` and its
  drop-ins, merged as systemd does (drop-ins sorted by name across `/etc`,
  `/run`, `/usr/local/lib` and `/usr/lib`, an empty value resets); ntpd is
  named only.
* **Steps.** The wall clock is compared with `CLOCK_BOOTTIME`, which counts
  time since boot, including suspend, and cannot be set. Between two checks of
  the same boot, a difference larger than 1 second plus 500 parts per million
  of the elapsed time (the most the kernel slews) is a step. Its size and
  direction are reported.

| Rule | Severity | Meaning |
|---|---|---|
| `CLOCK_STEPPED_BACK` | HIGH | The clock moved backwards. Times around it overlap earlier ones. |
| `CLOCK_STEPPED_FORWARD` | MEDIUM | The clock jumped forward, as a first synchronization or a hand-set clock does. |
| `CLOCK_SYNC_LOST` | MEDIUM | Synchronized at the previous check, not now. |

No ATT&CK technique is claimed for these rules. A step is most often benign.

## Labels in the timeline

Each check appends the interval since the previous one to
`~/.local/state/megalodon/clock-quality.jsonl` (mode 600, rotated to `.1` past
4 MiB), labelled `synchronized`, `unsynchronized`, `stepped` or `unknown`.
`megalodon timeline show` adds `clock_quality` to every event and marks
uncertain ones in text and HTML, for example `[clock stepped]`. A time no
interval covers is `unknown`. A time kept in whole seconds stands for that
whole second and takes the worst label in it. Recorded times are never changed.
Without a log, the timeline says the clock quality was not recorded.

The scheduler runs the check every 15 minutes. `megalodon report` shows its
latest result under "Whether the clock can be trusted".

## Labels in the report

`megalodon report` and `megalodon review` mark each finding recorded in an
uncertain interval with its recorded time and the same label, for example
`recorded 2026-11-26T07:15:00Z  [clock stepped]`. The label belongs to the
time the finding was recorded, so it stays after the clock is synchronized
again.

* A finding from a check is labelled by when that run was kept, one a watch
  saw by when it saw it, and one still open from an earlier run by when it was
  last seen. Repeats listed once show the time with the worst label.
* An incident carries the worst label among its events' times.
* The HTML page also labels each check's last run, so a clean result from an
  uncertain interval is visible.
* In JSON, findings, checks and incidents have `clock_quality`, findings have
  `recorded_at`, and the report's own `clock_quality` counts the kept findings
  by label. Without a log it says the quality was not recorded, and nothing
  is labelled.

The dashboard's Host checks panel shows the same labels on its findings and on
each check's last run, with a count above the list. The count covers every kept
finding, including those the panel leaves to `megalodon report`.

A label never hides a finding or changes its severity or the verdict.

## Limits

* **An unreadable source is a gap, never a pass.** No daemon, a chronyc that
  refuses this account, or a missing kernel reading leaves the state `unknown`.
* **Steps across a restart are not measured.** The boot clock starts again at
  zero, so the interval from boot to the first check after it is `unknown`.
* **Between checks, the step's moment is not known.** The whole interval that
  holds it is labelled `stepped`.
* **timesyncd's current server is not in any file.** Only its configured
  servers are shown.
* **What was recorded since the last clock check is `unknown`** until the next
  one covers it, up to 15 minutes later on the schedule.
* Evidence covered: the fixture tests in `tests/test_clock_quality.py`
  (synchronized, unsynchronized, stepped back, stepped forward, unknown,
  restart, slewing bound, chronyc parsing, timeline labels) and
  `tests/test_report_clock_quality.py` (report labels for stepped,
  unsynchronized and unknown periods). No real clock was
  stepped and no native acceptance is claimed.
