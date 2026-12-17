# Clock quality: synchronized, stepped or unknown

Every finding, log line and evidence bundle is stamped with the wall clock.
`megalodon clock check` says how far those stamps can be trusted. It addresses
[#1421](https://github.com/bartytime4life/MEGALODON/issues/1421).

```bash
megalodon clock check            # exit 1 when it finds a step or lost synchronization
megalodon timeline show INCIDENT # events recorded in an uncertain interval are labelled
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
interval covers is `unknown`. Recorded times are never changed. Without a log,
the timeline says the clock quality was not recorded.

The scheduler runs the check every 15 minutes. `megalodon report` shows its
latest result under "Whether the clock can be trusted".

## Limits

* **An unreadable source is a gap, never a pass.** No daemon, a chronyc that
  refuses this account, or a missing kernel reading leaves the state `unknown`.
* **Steps across a restart are not measured.** The boot clock starts again at
  zero, so the interval from boot to the first check after it is `unknown`.
* **Between checks, the step's moment is not known.** The whole interval that
  holds it is labelled `stepped`.
* **timesyncd's current server is not in any file.** Only its configured
  servers are shown.
* Evidence covered: the 10 fixture tests in `tests/test_clock_quality.py`
  (synchronized, unsynchronized, stepped back, stepped forward, unknown,
  restart, slewing bound, chronyc parsing, timeline labels). No real clock was
  stepped and no native acceptance is claimed.
