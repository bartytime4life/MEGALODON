# Tamper detection

An intruder's first move is often to switch the defenses off (ATT&CK
T1562.001):
- stop the timers;
- edit a baseline so a backdoor looks normal;
- add an allow-list entry;
- point the alerts somewhere else;
- replace MEGALODON's own code.

Each of these turns every other watch silent. Tamper detection has two
halves: a local check, and a signed heartbeat whose silence another machine
notices.

## The local check

```bash
megalodon tamper baseline
```

```bash
megalodon tamper check
```

```bash
megalodon tamper accept
```

`baseline` records the following in `~/.config/megalodon/tamper.json`
(mode 600):
- the SHA-256 of every MEGALODON program file;
- the scheduled units from [`megalodon schedule`](scheduling.md), and every
  other file systemd reads for them (see below);
- the files that decide what MEGALODON reports: the settings, the URL and
  token files its alert destinations point to (only their digests), the
  response policy, the process ancestry allow list, the heartbeat
  configuration, every watch's baseline, and the YARA rules.

The program files include what runs in place of a source file:
- a compiled extension module (`name.cpython-313-x86_64-linux-gnu.so`,
  `name.abi3.so` or `name.so`), which Python imports instead of the
  `name.py` beside it;
- a `.pyc` outside `__pycache__`, which Python imports where there is no
  source;
- the dashboard's `.mjs` modules and the address map's packed `.mjs.gz`
  and `.css.gz` files, which it serves to the browser unpacked.

Python's own `__pycache__` folders are not recorded.

The dashboard's own settings files change in normal use and are not
recorded.

systemd does not run a unit from its file alone. It applies every `.conf`
file in the unit's drop-in folders, in any folder of its search path:
- the unit's own, such as `megalodon-egress.service.d`;
- its name's prefix's, `megalodon-.service.d`;
- its type's, `service.d` or `timer.d`.

A copy of the unit in a folder that comes earlier in the search path, such
as `/etc/systemd/system.control`, runs in place of the recorded file. A
drop-in that empties `ExecStart=` and names another program replaces the
watch's command while its unit file stays as it was. Each of these files is
recorded too, by its full path. A drop-in or an earlier copy that appears,
changes or is removed is `SCHEDULE_CHANGED`, and the units' file list and
count include them. The search path is systemd 255's, for root's units or
for the account's own.

`check` prints each finding's rule, severity and summary, and the file or
unit it is about (`code:`, `config:` or `unit:`), never its details or what
a file holds. It also prints what it could not look at (`gaps`, such as
systemd not answering), the available baseline/check timestamps and the
unit count. It exits 0 on a successful check without findings, 1 on findings
and 2 on an error. Read `gaps` even when it exits 0. With `--alert`, findings
use the configured off-machine routes and bypass the normal minimum severity.
[PR #918](https://github.com/bartytime4life/MEGALODON/pull/918) restored these
operator fields after the limited #916 terminal summary. [Host report and
guided review](security-report.md) uses the saved results for the current account.
`accept` records the current state after an upgrade, or after you accepted a
watch's baseline yourself.

`WATCH_OVERDUE` counts time as systemd records a timer's last run, on the
clock that stops while the machine is asleep. A laptop that was suspended for
hours is not reported overdue when it wakes, while a timer that has not run in
the time the machine was awake is. Before, the time asleep counted as well,
so after a long enough suspend every check reported every timer overdue until
the next reboot.

| Rule | Severity | When |
| --- | --- | --- |
| `SENSOR_CODE_CHANGED` | CRITICAL | A MEGALODON program file changed |
| `SENSOR_CODE_ADDED`, `SENSOR_CODE_REMOVED` | HIGH | A program file appeared or was removed |
| `SCHEDULE_REMOVED`, `SCHEDULE_CHANGED` | HIGH | A scheduled unit was removed or edited, or a drop-in changes it |
| `WATCH_DISABLED`, `WATCH_STOPPED` | HIGH | systemd reports a scheduled unit as not enabled or not running |
| `WATCH_OVERDUE` | HIGH | A timer has not run for more than three of its intervals |
| `ALERTS_CONFIG_CHANGED` | HIGH | The settings changed, or a URL or token file an alert destination points to changed or was removed |
| `ALLOW_LIST_CHANGED` | HIGH | The process ancestry or credential reader allow list changed |
| `DETECTION_RULES_CHANGED` | HIGH | A YARA rule file changed |
| `HEARTBEAT_CONFIG_CHANGED` | HIGH | The heartbeat destination or key changed |
| `ENFORCEMENT_CHANGED` | HIGH | The [enforcement](enforcement.md) policy changed: which response actions are carried out |
| `CONFIG_REMOVED` | HIGH | A recorded baseline or configuration file was removed |
| `BASELINE_CHANGED` | MEDIUM | A watch's baseline changed, as `accept` does after review |
| `POLICY_CHANGED` | MEDIUM | The response policy changed |
| `CONFIG_ADDED` | LOW | A new baseline or configuration file |

## The heartbeat

A local check cannot report that the machine was switched off, cut off, or
taken over entirely. A heartbeat can, because the silence is noticed
elsewhere.

```bash
megalodon heartbeat init --url https://monitor.example/ping/9f3c...
```

```bash
megalodon heartbeat send
```

* **`init`** records the destination and a new random signing key in
  `~/.config/megalodon/heartbeat.json` (mode 600). It prints the key once:
  store it on the machine that checks the heartbeats. The URL must be
  `https`, or `http` to a private or loopback address. Give `--url` up to 8
  times to send each heartbeat to more than one place, for example a fleet
  collector and a dead-man's-switch service. `heartbeat add-url URL` and
  `heartbeat remove-url URL` change the list later and keep the key. The
  first destination cannot be removed: `init --replace` starts over.
* **`send`** posts one JSON heartbeat:
  - the sensor name and an increasing sequence number;
  - the time;
  - a SHA-256 digest of everything the local check records;
  - the local check's current findings;
  - an HMAC-SHA256 signature over all of it.

  It exits 2 if the heartbeat could not be delivered, so the scheduled unit
  shows a failure (the scheduler counts exit 1 as a run that found
  something). With more than one destination, the same signed heartbeat
  goes to each. One that cannot be reached, or does not answer in HTTP, is listed under `destinations`
  with its error and does not stop the rest, but `send` still exits 2. `--print` prints the heartbeat
  instead.

`megalodon schedule install` sends one every 5 minutes and runs the tamper
check every 15, once both are set up.

### Watching for silence

Use either of these:

* **A dead-man's-switch service**, such as Healthchecks.io, Uptime Kuma's
  push monitor or Cronitor. These alert you when pings stop. Give
  `heartbeat init` the service's ping URL. This is the simplest way to
  catch silence.
* **`megalodon heartbeat monitor` on another machine.** Point it at the
  received heartbeats, one JSON body per line, for example the log of a
  webhook collector:

  ```bash
  megalodon heartbeat monitor --input received.jsonl --key-file heartbeat.key --max-gap 900
  ```

  It exits 1 on findings, and `--alert` sends them through that machine's
  own alerts. Run it from that machine's scheduler. A line that is not a
  heartbeat, including JSON nested deeper than Python reads, is counted in
  `refused_lines`; the lines after it are still read.
* **`megalodon fleet serve` on a collector.** It receives heartbeats and
  alerts from every enrolled machine and applies these rules to each. See the
  [fleet view](fleet.md).

| Rule | Severity | When |
| --- | --- | --- |
| `HEARTBEAT_SILENT` | CRITICAL | No valid heartbeat within `--max-gap` seconds (default 900) |
| `HEARTBEAT_FORGED` | CRITICAL | A heartbeat's signature does not match the key: it was edited or made without it |
| `HEARTBEAT_REPLAYED` | HIGH | A heartbeat repeated, or went back in the sequence |
| `HEARTBEAT_REPORTS_TAMPER` | HIGH | The machine's own tamper check reported findings (once per new set), including a removed tamper baseline |
| `TAMPER_BASELINE_LOST` | HIGH | Heartbeats that carried a tamper baseline stopped carrying one, even if the sender's own records were wiped too |
| `SENSOR_STATE_CHANGED` | MEDIUM | The state digest changed between heartbeats |
| `HEARTBEAT_GAP` | MEDIUM | Sequence numbers are missing: lost deliveries, or a restarted sender |
| `COMMAND_LOG_ROLLED_BACK` | CRITICAL | The [command log](command-log.md)'s last line went back between heartbeats: its end was cut off, or it was replaced |
| `COMMAND_LOG_LOST` | HIGH | Heartbeats that carried the command log's last line stopped carrying one |
| `COMMAND_LOG_RESTARTED` | MEDIUM | The command log was started over with a new key |

A heartbeat's time is the one its sender wrote in it. One dated more than 5
minutes ahead of the monitor's clock does not count as a sign of life, so
`HEARTBEAT_SILENT` still comes on time and names it. Otherwise one heartbeat
dated a year ahead, signed with the key an intruder on the machine can read,
would keep the machine from being reported silent once it stopped. A sender
whose clock runs more than 5 minutes fast is reported silent the same way.

The [response engine](response-engine.md) reads the local check and plans to
collect evidence and notify you of HIGH and CRITICAL findings.

## Limits

* **A root intruder can change the local baseline.** They can also read the
  signing key and forge heartbeats from then on. What they cannot take back:
  - the heartbeats already sent;
  - the moment the state digest changed;
  - silence, if they stop MEGALODON instead of imitating it.

  Watch the off-machine record, not only the local report.
* **Upgrades change the code.** After upgrading MEGALODON, run
  `megalodon tamper accept`. Likewise, after `accept` in another watch,
  `BASELINE_CHANGED` is expected. The scheduled `logwatch check --advance`
  does not set it off: what it records as it goes is kept in
  `log-integrity-progress.json`, which is not watched, and the reviewed
  baseline changes only at `logwatch accept`. A rewritten progress file
  cannot hide a log cut back in place: the log check still holds every log
  that is the file you reviewed to the watched baseline
  ([log integrity](log-integrity.md)).
* **The heartbeat proves the sender holds the key and is running.** It does
  not prove the machine is uncompromised.
