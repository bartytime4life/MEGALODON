# Scheduling the host watches

Each host watch only helps if it runs regularly. `megalodon schedule` sets
them all up as systemd timers, each with `--alert`, plus the response
engine's shadow pass and, as root, the live
[process ancestry watch](process-ancestry.md) and
[container escape watch](container-watch.md#escapes-as-they-start-containers-watch).

**`sudo: megalodon: command not found`?** The desktop install does not add this
command. [Prepare a root-owned copy](../INSTALL.md#commands-that-start-with-sudo) first.

```bash
sudo megalodon schedule plan
```

```bash
sudo megalodon schedule install --yes
```

```bash
sudo megalodon schedule remove --yes
```

* **`plan`** shows every job: its command, how often it runs, the unit files
  it would write, any baseline it still needs, and an equivalent crontab
  line. It writes nothing. Its `alerts` says why the jobs given `--alert`
  could not read their alert settings, if they could not.
* **`install --yes`** writes the units and enables them. It refuses while a
  baseline is missing. Take baselines yourself on a system you trust, or
  pass `--take-baselines` to have it take them first. It also refuses, before
  it writes or takes anything, while the jobs given `--alert` could not use
  the alert settings in the home of the user it runs as
  (`~/.config/megalodon/settings.toml`, `/root/…` with `sudo`): the file is
  missing, does not parse, or names a destination whose secret file cannot be
  read, or a [desktop destination](off-machine-alerts.md#desktop-pop-ups) that
  cannot be used (no `notify-send`, or root's settings naming no desktop
  user). A watch reads them as it starts and stops if it cannot, so systemd
  would restart it every ten seconds; a timed check reads them on its first
  finding, and fails on it. Write them as [off-machine alerts](off-machine-alerts.md)
  says, or, for no alerts, an empty file:
  `install -D -m 600 /dev/null ~/.config/megalodon/settings.toml`. A unit file with the
  same name that MEGALODON did not write is left alone, and the install
  stops. It starts the timers and restarts the watches that run all the
  time, so that a watch already running from an earlier install runs as its
  new unit says.
* **`remove --yes`** disables and deletes MEGALODON's units, and only those:
  each unit it writes carries a marker line.

Five jobs are optional: `assets` ([your asset register](fleet.md#check-it-every-hour)), `recovery`
([recovery objectives](host-backup-evidence.md#recovery-objectives)), `extensions`
([browser and editor extensions](extensions-check.md)), `malware`
([the daily malware check](malware-check.md#run-it-every-day)) and `guardian-notify`
([a notice when an assistant asks](guardian.md#hear-about-a-request)). Each starts from a file you write, or
for the last one from `megalodon guardian enable`. Until it
exists, `plan` lists the job under `skipped`, and `install` leaves it out unless you name it with `--only`.

As root, units go to `/etc/systemd/system` and run as root, which sees every
process, socket and file. Otherwise they are user units in
`~/.config/systemd/user`, and the jobs that need root are left out. Choose with `--system` or `--user`, and limit the jobs with `--only`
(repeatable).

System units keep the system tree read-only (`ProtectSystem=full`). User units do not: a user's service manager can
only do that in a user namespace of its own, where root is not mapped, so every file root owns would be seen as
`nobody`'s. Each check that asks who owns a program, a setting or a log would then report the whole system. With
`--take-baselines`, `install` takes the persistence and tamper baselines last, once MEGALODON's own units are written
and enabled, so that these checks do not report them as new, and starts the units only after that, so that no timer
runs one of these checks before its baseline exists.

As root, the always-running watches load MEGALODON's own eBPF tracers as they start, after the `ebpf` check's
baseline, which would then report them on every check. Where that baseline exists, or the `ebpf` job is installed with
them, `install` says to run `ebpf accept` once the watches have started, and then `tamper accept` where the tamper check is set up, since it keeps the ebpf baseline too. Each tracer is recorded by its instructions,
so one accept holds across restarts until an update changes them.

User units run `megalodon` where it is installed and on `PATH`. Otherwise, and always for root's units, they run the
Python that ran `schedule`, as `python3 -m megalodon` (root's with `-s -P`, below). From a source checkout that is not
installed, they name the checkout too (`/usr/bin/env PYTHONPATH=/path/to/MEGALODON /usr/bin/python3 -m megalodon …`):
a timer starts in another folder, where the checkout could not be imported otherwise. They name it as well where
`schedule` found it through a `PYTHONPATH` it was given (`sudo /usr/bin/env PYTHONPATH=… /usr/bin/python3 -m megalodon
schedule …`), since neither systemd nor cron passes that variable on to a timer. Run `schedule` with the Python you
want the timers to use, 3.11 or newer (`/usr/bin/python3 -m megalodon schedule plan` from the checkout), and keep the
checkout where it is. The setup steps and the next command that `plan` prints use the same program.

### Root's units run only code root alone can change

A system unit runs its command as root, so whoever can change that code can run anything as root, and can also
silence the watches. A checkout in a home folder is changeable by its user, and by anything that runs as that user.
A file added next to the package, such as `sitecustomize.py`, would run as root at the next timer. So, for system
units, `plan` lists under `untrusted` everything the units would run that an account other than root could change, and
`install` refuses before it takes a baseline or writes a unit. Nothing is run to find this out. Root's units run the
Python that ran `schedule`, as `python3 -s -P -m megalodon`, even where a `megalodon` script is on `PATH`: what that
Python loads can be read here, but what a script's interpreter loads could only be learned by running it. `-s` leaves
out root's own site-packages and `-P` the folder the unit starts in, so what is read is all it loads. A `megalodon`
installed only in root's own site-packages is named with `PYTHONPATH` instead. These are checked:

- `env` and the Python, every folder above each, and every folder a link on the way leads through. Any other
  program, another Python, or other options, is not trusted;
- everything that Python loads code from: the standard library, site-packages, folders their `.pth` files add, and
  a virtual environment's `pyvenv.cfg`. A `schedule` started without `site` (`-S`), or with `PYTHONHOME` or
  `PYTHONPLATLIBDIR` set, would hide some of it, so it is not trusted;
- the `PYTHONPATH` folder, which is ahead of the standard library, and everything below it;
- for an installed package, every file and folder of the `megalodon` package.

A file or folder passes when it belongs to root and only root, or root's group, can write to it, and no POSIX ACL lets
another account or group write to it. A link must be root's too, since in a sticky folder its owner could replace it;
it is followed hop by hop, and every folder it leads through is judged, as is the folder it ends in, also after a `.`
or `..`; a linked folder is checked inside as well. A link that leads nowhere is judged by the folders that could add
what it names. A sticky folder above, like `/tmp`, is allowed when root owns it, since others cannot replace root's
entries there; its owner could. One that cannot be read does not pass. User units run as their user, so they are not
checked.

To run root's units from a copy only root can change:

```bash
sudo git clone https://github.com/bartytime4life/MEGALODON.git /opt/megalodon
```

```bash
cd /opt/megalodon && sudo /usr/bin/python3 -m megalodon schedule install --system --yes
```

This rewrites MEGALODON's existing system units to run from `/opt/megalodon`, and restarts its always-running watches.
Root's settings and baselines stay where they are. To update the copy later, run
`./scripts/update-megalodon.sh` from your own checkout, as yourself. It checks the copy with its tamper check, pulls it
as root, writes the installed jobs' units again (`install --only` each one) to restart the watches, and records the
update in the tamper and persistence checks. [Updating](updating.md) gives the same steps by hand.

Units written before this check keep running as written until `install` is run again. `tools/service_health.py`
reports any that point to a checkout owned by another account.

## The jobs

| Job | Runs | Command |
| --- | --- | --- |
| respond | every 5 minutes | `respond run` (shadow mode; nothing is carried out) |
| enforce | scheduled every minute (root) | `enforce run`; new actions need an enabled policy; existing timed pauses are still recovered with a missing or valid disabled policy ([enforcement](enforcement.md)) |
| heartbeat | every 5 minutes | `heartbeat send`, after `megalodon heartbeat init --url ...` ([tamper detection](tamper-detection.md)) |
| timeline-push | every 5 minutes | `timeline push`, to the [fleet collector](fleet.md#incidents-across-machines); sends nothing to a plain heartbeat monitor |
| evidence-push | every 5 minutes | `evidence push`: command log lines and evidence bundles to the fleet collector ([evidence off the machine](evidence-shipping.md)); sends nothing to a plain heartbeat monitor |
| logins | every 5 minutes | `logins check --alert` ([login watch](login-watch.md)) |
| devices | always running | `devices watch --alert --respond`: checks as each device is plugged in, and cuts off what the enforcement policy allows ([device watch](device-watch.md#cut-it-off-at-once)). An earlier install's `megalodon-devices.timer` is removed |
| listeners | always running | `listeners watch --alert`: each listener change once while it lasts, and as root the ports that open and close between checks ([listener watch](listener-watch.md)). An earlier install's `megalodon-listeners.timer` is removed. Without systemd, the crontab line runs `listeners check --alert` every 10 minutes instead |
| persistence | every 15 minutes | `persistence check --alert` |
| tamper | every 15 minutes | `tamper check --alert`; its baseline is taken after the others and the units |
| logwatch | every 15 minutes | `logwatch check --alert --advance` |
| webroot | always running | `webroot watch --alert`: each file judged as it is written, and a script dropped and soon deleted reported ([web-root watch](webroot-watch.md)). An earlier install's `megalodon-webroot.timer` is removed. Without systemd, the crontab line runs `webroot check --alert` every 15 minutes instead |
| ebpf | every 15 minutes (root) | `ebpf check --alert` ([eBPF watch](ebpf-watch.md)) |
| hardening | hourly | `hardening check --alert` ([hardening drift](hardening-drift.md)) |
| packages | hourly | `packages check --alert` ([package sources](package-sources.md)) |
| secrets | daily at 04:23 | `secrets check --alert` ([exposed secrets](exposed-secrets.md)) |
| containers | every 15 minutes (root) | `containers check --alert` ([container watch](container-watch.md)) |
| access | hourly (root) | `access check --alert` ([who can become root](root-access.md)) |
| keys | hourly (root) | `keys check --alert` ([keys that open this computer](login-keys.md)) |
| boot | hourly | `boot check --alert` ([boot integrity](boot-integrity.md)) |
| report | daily at 07:47 | `report --format html --output ~/.local/state/megalodon/report.html`: the [security report](security-report.md), one page of every check's latest result, the incidents and how the protection is set up, with your choices for each finding. It runs no check itself |
| rootkit | hourly | `rootkit check --skip-ports --alert` |
| vulns | daily at 06:41 | `vulns check --alert` ([known-vulnerable software](known-vulnerable-software.md)) |
| doors | hourly | `doors check --alert` ([open doors](open-doors.md)) |
| assistants | hourly | `assistants check --alert`; a remote mode in a terminal you can see is kept for the report and not sent ([AI assistants](ai-assistants.md)) |
| guardian-notify | every minute, once you turn guardian requests on | `guardian notify`: tells your alert destinations that an assistant's request waits for your answer. It answers nothing itself ([hear about a request](guardian.md#hear-about-a-request)) |
| malware | daily at 05:07, once you save its folders | `malware check --alert`: ClamAV and your YARA rules over the folders you chose. It alerts only and acts on nothing ([malware check](malware-check.md#run-it-every-day)) |
| extensions | hourly, once you record a baseline | `extensions check --alert`: browser and editor extensions added or given new permissions since the baseline you reviewed. It alerts only and changes nothing ([extensions check](extensions-check.md)) |
| binaries | daily at 03:17 | `binaries check --alert` |
| ancestry | always running (root) | `ancestry watch --alert --respond --trace-execs`: each service starting a shell or tool is decided at once, and the process paused if the enforcement policy allows; a command gone before it is read is judged from the exec trace ([process ancestry](process-ancestry.md)) |
| commands | always running (root) | `commands record --trace-execs`, after `megalodon commands init --key-file ...`; a program gone at once keeps its arguments ([command log](command-log.md)) |
| credentials | always running | `credentials watch --alert --respond --trace-execs` ([credential access watch](credential-watch.md); as root it names every reader, also one gone at once; each finding is decided at once) |
| container-escapes | always running (root, eBPF) | `containers watch --alert --respond`: each program started on the host from a container, as it starts, decided at once ([container watch](container-watch.md#escapes-as-they-start-containers-watch)). Left out where eBPF cannot run; the 15-minute `containers check` covers those machines, and without systemd too |
| egress | always running | `egress watch --alert --respond --trace-connects`, after `megalodon egress learn --minutes 60` ([egress watch](egress-watch.md); each finding is decided at once; a connection too short for a scan is named by its program) |
| ransomware | always running | `ransomware watch --respond`, after `megalodon ransomware init --dir FOLDER ...`; each finding is decided and enforced as it is raised ([ransomware watch](ransomware-watch.md#answer-it-at-once)) |

**The exec and connect traces.** `--trace-execs` loads the
[exec trace](credential-watch.md#naming-readers-gone-at-once-watch---trace-execs)
(eBPF), so a program gone before a watch reads it is still seen;
`--trace-connects` loads the egress watch's
[connect trace](egress-watch.md#naming-the-program-watch---trace-connects),
so a connection too short for a scan is named by its program. Where it
cannot be loaded (no root, no kernel type information, before Linux 5.8, not
a 64-bit Python on x86-64 or arm64), each of those watches says why on
standard error and goes on as without it. The container escape watch has no
such fallback:
`schedule plan` lists it as skipped where the kernel lacks what it needs.
If it cannot be loaded anyway, it exits 2 and is restarted every 10
seconds, as the other watches are, and the tamper check reports it
stopped. Each
system service has a mount namespace of its own (`ProtectSystem=full`), whose
copies of the host's mounts have other IDs. So the traces name each
program from init's mount table too. No other table is read: a program in
a mount namespace of its own (a container's, or one it made, which can put
any folder at `/usr/bin`) keeps a partial path, `…/`, as before. Each job
that loads one is allowed 64 MiB of locked memory, which kernels before
5.11 count BPF maps against. Each loads its own copy: as root, four exec
traces with an 8 MiB ring buffer each, and the connect trace with 1 MiB.

Timers add a random delay of up to a minute, so that machines set up the same
way do not all run at once, and they catch up after the machine was off.
Systemd's timer accuracy, an already-running job, and lock contention can
delay execution further. The calendar interval is not a recovery deadline.
Checks run at low CPU and I/O priority, cannot gain privileges, and see
`/usr`, `/boot` and `/etc` read-only. A check that exits 1 has found
something. That is reported through `--alert`, and systemd does not count it
as a failure. Exit 2 is an error, and systemd counts it as one: a check that
could not run, findings whose alert could not be sent (a `settings.toml`
that does not parse, or [no destination accepting it](off-machine-alerts.md#how-delivery-works),
for example), a heartbeat that was not delivered, or an
unexpected exception, whose traceback goes to the journal. **Enforcement is different:** exit 1 means an action or a resume
failed, so the generated `megalodon-enforce` service leaves it unsuccessful.
Its JSON output names the failure, and a failed resume remains eligible for
the next recovery attempt. New enforcement can be disabled while timed-pause
recovery continues; stopping its timer stops those attempts too.

These are generated-unit settings. Changing source does not update an
installed service or prove that it uses the expected account, journal, or
installed package revision. Service updates and native acceptance remain
separate operator actions.

## Read-only workstation diagnostic

From a MEGALODON checkout on Ubuntu with Python 3.11 or newer, run this in
your regular desktop session:

```bash
/usr/bin/python3 -I -B tools/service_health.py
```

The diagnostic inspects user and system unit files, local manager properties,
and a bounded current-boot journal. It reports launcher and revision evidence,
restart counters sampled 12 seconds apart, timer-to-service execution
correlation, baseline metadata, legacy unit shapes, and service account
configuration readiness. Use `--sample-seconds 0` for one snapshot or
`--scope user` for just the user manager. A successful audit exit means
the diagnostic completed. Use the reported evidence to judge service health.

Journal evidence comes from separate recent-record and lifecycle queries. Each
unit reports partial or unavailable journal evidence when either query fails,
even if the other query returns classified events. Successful classifications
remain visible. A zero restart sample is a count of the classified records
obtained, not proof that no restart occurred in a missing query window.

The tool runs without elevation and uses settings and secret-file metadata
without sending alerts. It reports fixed journal classifications and omits raw
messages, destination identifiers, and secret contents. An unavailable manager
or inaccessible service account leaves evidence gaps. Activation links only
establish configuration on disk. Successful watcher startup does not establish
sensor coverage. For shadow response, the diagnostic separately reports whether
the latest complete sampled report lists coverage gaps. It reconstructs split
journal messages only within a single service invocation and output stream.
When no complete report is visible, shadow coverage remains unverified.

For Stage 0, review response and recovery commands, egress-capable jobs,
privileged capture, and configuration overrides before approving changes.
The tool reports these conditions within the inspected systemd units. Native
isolation and outstanding recovery require separate operator evidence. The
diagnostic leaves service definitions, settings, and lifecycle state untouched.

The audit includes alert settings for `ransomware watch`, which can dispatch
alerts without an `--alert` flag. Read its per-unit **Stage 0 review** alongside
the list of dedicated external transport jobs. The report distinguishes a
missing optional default file in the audit account from a required file that
is missing, unreadable settings, and configured external transport. Cross-account
access and actual delivery remain separate evidence.

## Notes

* **Alerts need destinations.** Configure `[[alerts.destination]]` first, as
  described in [off-machine alerts](off-machine-alerts.md). Run
  `megalodon alerts test` to check them.
* **The response engine's audit store.** Under a timer, `respond run` starts
  in `/`. Give `audit_db` an absolute path in the response policy, or turn
  it off. Where the installed HUD records the network, there is no such
  database: set `audit_db = "managed"`
  ([the HUD's evidence](response-engine.md#network-findings-from-the-installed-hud)).
* **The rootkit port test** briefly binds every free port, so scheduled runs
  leave it out. Run `megalodon rootkit check` yourself when nothing is
  starting.
* **After installing more units,** run `megalodon persistence accept` and
  `megalodon tamper accept` so those checks record them. `install` says so
  when it applies, with the program the units run.
* **Without systemd,** `install` refuses. Add the crontab lines that `plan`
  prints instead. A live watch cannot run from cron, so its line runs the
  matching one-shot check instead: `devices`, `ancestry`, `credentials` and
  `egress` every 5 minutes, `listeners` every 10 and `webroot` every 15.
  These see what is there when they run, not what came and went between
  runs. `ransomware` and the command log (`commands`) have no check, so
  they have no line.
