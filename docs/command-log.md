# Command log

Shell history is the first thing an intruder deletes. It never covered
commands run by scripts, cron jobs, services or a web shell anyway.
`megalodon commands` records every program the kernel starts, in a log the
intruder cannot quietly rewrite. Deleting history to hide activity is ATT&CK
T1070.003.

```bash
sudo megalodon commands init --key-file /media/usb/megalodon-commands.key
```

```bash
sudo megalodon commands record
```

```bash
megalodon commands verify --key-file /media/usb/megalodon-commands.key --expect-sequence 48211
```

```bash
sudo megalodon commands show --since 2026-11-19T12:00 --uid 1000
```

* **`init`** starts a log and writes its first key once, to `--key-file`, or
  prints it. If the key file cannot be written whole (on a full USB stick,
  for instance) or the new state cannot be saved, the key file is removed
  again and nothing is set up: with `--replace`, the old log and its key
  carry on. **Move the key off this machine and keep no
  copy here.** Whoever
  holds the key can check every line; on the machine, it would let an intruder
  sign lines of their own.
* **`record`** writes one line for every program started, until it is
  stopped. The [scheduler](scheduling.md) runs it as an always-running root
  service once `init` has been run.
* **`verify`** checks every line against the key. Run it where the key is: off
  the machine, on a copy of the log. It exits 1 on findings.
* **`show`** lists what was recorded, filtered by time (`--since`, a date or
  time in UTC unless it names a zone, such as `2026-11-19T14:00+02:00`; a word
  such as `yesterday` is refused), account (`--uid`
  matches the account a program ran as or the one it logged in as) and text.
  `show` reads; it does not check. Use `verify` for that.
* **`status`** prints the last line written and the key's fingerprint.

Never pass the key on a command line: the log would record it.

### Programs gone at once: `record --trace-execs`

```bash
sudo megalodon commands record --trace-execs
```

The kernel's process events give only a process ID. The recorder then reads
the program from `/proc`, and a program that has exited by then is recorded
without its arguments or folder. On this machine, 300 small programs started at
once were all recorded that way, or not at all.
`--trace-execs` loads the [exec trace](credential-watch.md#naming-readers-gone-at-once-watch---trace-execs)
instead: two small eBPF programs that record each program as the kernel starts
it. With it, all 300 were recorded with their arguments.

* **What each line holds then.** The program, its arguments, working folder,
  account, parent and start time come from the kernel's own record of the
  exec, and so do the account that logged in and the login session. `/proc`
  adds only the terminal, while it shows the same process running the same
  program. A command line longer than the 512 bytes the trace reads is
  completed from `/proc` only when `/proc` shows the same start of it;
  otherwise it ends with `[cut]`. A line for a program that was gone, or
  running something else, by the time it was read has `"exited": true`.
* **Lost records.** If programs start faster than the recorder reads, the
  kernel has no room for some records. The programs count each one, and the
  recorder writes a `lost` line with how many, which `verify` reports as
  `COMMAND_LOG_EVENTS_LOST`.
* **What it changes.** As with the other watches, the programs only read, and
  are removed when recording stops. It needs root, a kernel with BTF and BPF
  ring buffers (Linux 5.8 or later), on x86-64 or arm64. Where they cannot be
  loaded, the recorder says why and records from the process events instead.
  The [scheduler](scheduling.md) runs `commands record` with it.

## What each line holds

Each line records:
- **when** the program started;
- **who:**
  - the account it ran as;
  - the account that logged in, which stays the same through `sudo` and `su`;
  - the login session;
- **where:** the terminal and the working folder;
- **what:** the program and its arguments, its process ID and its parent's.

The recorder also writes a line when it starts, when it stops, and when the
kernel dropped process events on a busy machine.

**Secrets are blanked before they are written.** A value given with
`--password` or `--token`, `mysql -p...`, `sshpass -p`, `curl -u user:pass`,
a PostgreSQL connection string's `password=...`, or any token shape the
[exposed secrets scan](exposed-secrets.md) recognizes is replaced by its
length, where the program reads it: in `curl -ume:pass` the password inside
the same argument, not the URL after it, in `wget -e http_password=pass` the
password the command sets, and in `sshpass -pPASS ssh -p 41235 host`
sshpass's password, not ssh's port. A login keeps its user name
(`me:[hidden]`), and a client certificate its file name
(`curl -Eclient.pem:[hidden]`). `--keep-secrets` turns this off. Do so only if the
log is kept as carefully as the secrets themselves.

The log is `~/.local/state/megalodon/commands.jsonl` (mode 600; for the
root service, root's home). Past 64 MiB it moves aside under a name of its own,
`commands.jsonl.000000048211` after its first line. No rotated file is ever
written over, and `verify` reads them all in order.

To keep less on the machine, move the oldest rotated files off it, for
example next to the key. Then verify the rest with `--from-sequence`, the first
line of the oldest file you kept. That boundary comes from you, off the
machine. It is not written in the log, where an intruder holding the current
key could write one too.

Only one recorder runs at a time. A second `commands record` for the same log
is refused, because two would sign different lines with the same key.

## Why it cannot be quietly rewritten

* **Forward-secure signatures.** Each line is signed (HMAC-SHA-256) with its
  own key. The next key is a one-way hash of the last, and the last is then
  thrown away, so the machine only ever holds the key for the next line. An
  intruder who gets root at 14:00 holds the 14:00 key. From it they can make
  every later key but no earlier one, so lines written before 14:00 cannot be
  changed or added to.
* **Each line names the one before.** A line's signature covers the previous
  line's signature. Removed, reordered or spliced lines are reported even
  though the lines around them are genuine.
* **The end is carried off the machine.** The
  [heartbeat](tamper-detection.md) carries the last line's sequence and
  signature. The heartbeat monitor and the [fleet view](fleet.md) report the
  log:
  - going back between heartbeats (cut off, or replaced);
  - disappearing;
  - starting over with a new key.

  Pass the last sequence they saw to `verify --expect-sequence`, and a log
  that ends earlier is reported as cut. Run on the machine, `verify` also
  compares the log with the recorder's own state: the recorder saves each line
  before its state, so a log that ends before the state's last line was cut,
  even with no expected end given. An intruder can rewrite that state too;
  only the end carried off the machine cannot be.
* **The lines themselves can leave too.** `megalodon evidence push` copies
  each line to the fleet collector within minutes, and the collector keeps the
  first copy of each. Deleting or rewriting the log on the machine then loses
  nothing that already left. See [evidence off the machine](evidence-shipping.md).
* **Crashes are handled.** Lines reach the disk before the key that comes
  after them is saved. After a crash the recorder carries on from the last
  line it wrote, and never signs two lines with one key.
* **A full disk does not read as tampering.** A disk that fills during a
  write takes only part of it. The lines written whole are kept, the cut-off
  end is taken back, and the rest are written once there is room. No torn
  line is left for `verify` to report as forged. A line torn by a crash or a
  power cut is still reported as `COMMAND_LOG_FORGED`, but the next line is
  written on a line of its own, so it is not lost with it.

## What is reported

| Rule | Severity | When |
| --- | --- | --- |
| `COMMAND_LOG_FORGED` | CRITICAL | A line does not match its signature, does not follow the line before it, or is not a signed record at all, such as text that is not JSON, JSON nested deeper than Python reads, or a line numbered 0 or below (lines start at 1): it was changed, inserted, reordered, spliced or overwritten |
| `COMMAND_LOG_GAP` | HIGH | Lines are missing from the middle: they were removed |
| `COMMAND_LOG_TRUNCATED` | HIGH | The log ends before `--expect-sequence`, or before the last line the recorder's state on this machine says it wrote: its end was cut off |
| `COMMAND_LOG_STOPPED_UNCLEANLY` | MEDIUM | The recorder started again without having stopped: it crashed or was killed, and programs in between are not recorded |
| `COMMAND_LOG_EVENTS_LOST` | MEDIUM | The kernel dropped process events on a busy machine, or with `--trace-execs` had no room for some records: some programs were not recorded |

These are reported by the heartbeat monitor and the fleet view:

| Rule | Severity | When |
| --- | --- | --- |
| `COMMAND_LOG_ROLLED_BACK` | CRITICAL | The last line went back between heartbeats |
| `COMMAND_LOG_LOST` | HIGH | Heartbeats stopped carrying the command log |
| `COMMAND_LOG_RESTARTED` | MEDIUM | The log was started over with a new key (`init --replace`, or an intruder hiding what came before) |

## How fast is an attack?

People who handled one automated attack counted 82 commands in ten minutes, and
more than 270 in under an hour. So on January 2, 2027 ordinary work was
measured with this recorder, in a container, to see whether one limit tells the
two apart:

| Work | Account | Programs recorded | In ten minutes |
| --- | --- | --- | --- |
| The published attack | the web server's | | 82 |
| One pass of Munin's 28 monitoring plugins | `nobody` | 75, of 15 kinds | 150, at a pass every five minutes |
| A web page that runs two programs for each upload | `www-data` | 161 for 40 uploads | 82 is reached at 21 uploads |
| Compiling 60 small C files | a build account | 176 | 176 if built once |
| Packing and checking three folders | `backup` | 22 | 22 |
| Installing six packages again | `root` | 413 | 413, and one by a service account |
| A health check every ten seconds | `www-data` | 1 each | 60 |

**No limit separates them, so there is no rule.** One low enough to catch the
attack would also report monitoring and a mildly busy web site. Counting
different programs does no better: monitoring ran 15 kinds, and 20 made-up
attack commands ran 14.

Instead, `megalodon timeline show` gives the count beside an incident. For each
account that runs services and nobody signs in with, it names the ten minutes
with the most programs within an hour of the incident, and the lines of the log
to read. root and people are left out. It is a count, not a finding: no
severity, no alert, and no command is shown. A program that ends before its
account can be read is counted apart. Of an incident longer than a week, only the
first week is looked at, and it says so. If the clock was set back, times before
and after that are not counted together. The ten-minute figures are worked out from
runs of a few seconds on one machine, so yours will differ.

## Limits

* **After a compromise, anything goes.** An intruder with root can stop the
  recorder, and can forge lines from the moment they got in. What the log
  guarantees is the past: everything up to then, and evidence that it stopped
  or was cut.
* **Root is needed.** Without it, the recorder polls `/proc` four times a
  second. It misses programs that exit sooner, and other accounts' arguments
  and folders.
* **Very short programs** may be recorded without their arguments or folder,
  unless the recorder runs with `--trace-execs`. They are gone before the
  recorder reads them; the line still records that they ran.
* **The key's safety is yours.** A key left on the machine makes the log
  rewritable by whoever finds it. A lost key makes it impossible to verify.
