# Enforcement

The [response engine](response-engine.md) decides what to do about each
finding and records it in shadow mode. It never acts. `megalodon enforce` is
the separate step that carries those decisions out: only the ones you
allowed, only while they are fresh, and each with a recorded way back.

```bash
sudo megalodon enforce init
```

```bash
sudo megalodon enforce run --dry-run
```

```bash
sudo megalodon enforce list
```

```bash
sudo megalodon enforce undo ID
```

## Turning it on

Watch the shadow decisions first: run `megalodon respond report --hours 168`
for a week or more, and adjust the response policy until what it would do is
what you want done. Then:

1. **`enforce init`** writes `~/.config/megalodon/enforce.toml` (mode 600),
   **off**. It pins the SHA-256 of the response policy you reviewed.
2. **Edit it.** Set `enabled = true`, then list the `actions` and `playbooks`
   to carry out. Start narrow, for example:

   ```toml
   [enforce]
   enabled = true
   actions = ["collect_evidence", "suspend_process", "notify"]
   playbooks = ["dropped-tool-phoning-home", "code-loaded-into-memory"]
   ```

3. **`enforce run --dry-run`** shows what would be carried out now, and
   changes nothing.
4. **The scheduler's `enforce` job** schedules `enforce run` every minute as
   root. A missing policy or a valid policy that is off prevents new actions,
   but due suspension recovery still runs. The timer must continue running
   for that recovery to happen.

A ledger line that is not a decision with the parts a run reads, of the types
the response engine writes them in (one changed by hand or by someone else, or
torn by a crash), is never carried out: the run counts it in `skipped_lines`
and goes on with the lines after it.

`enforce.toml` is one of the files the [tamper check](tamper-detection.md)
watches: a change to it is reported as `ENFORCEMENT_CHANGED` (HIGH).

## When a decision is carried out

A decision is carried out only when every check passes:
* **Enabled:** the enforcement policy is on.
* **Listed:** both the action and the decision's playbook are in the
  enforcement policy.
* **Pinned:** the response policy's SHA-256 is still the one pinned. Once you
  edit the response policy, nothing more is carried out until you review it
  and run `enforce init --replace` to pin it again.
* **Planned:** the response engine recorded the action as `would_apply`.
* **Recent:** the decision is no more than `max_age_minutes` old (10 by
  default) and not in the future. For consequential actions, the triggering
  observation must have an explicit timezone, must not be in the future, and
  must be no older than the tighter of this limit and the response policy's
  `max_observation_age_minutes` (also 10 by default). A fresh decision timestamp
  never renews an old observation.
* **Supported:** when the pinned playbook requires corroboration, a complete
  v2 decision must carry fresh network and built-in host observations naming
  this exact target. Each saved witness is checked again for source family,
  target identity, completeness and time. A legacy incident boolean, imported
  source, duplicate witness, another address's evidence, missing proof or expired
  support is refused. Old ledgers remain readable; they are not migrated into
  action authority.
* **Still allowed:** the response engine's guards pass again now. These cover
  the never-touch lists, your gateway and DNS servers, this machine's own
  addresses, system programs and folders, and `quarantine_roots`.
* **Within the rate limit:** at most `max_actions_per_hour` actions an hour
  (5 by default). Evidence and notices do not count.
* **Approved, for a guardian request:** a decision of the `guardian-request`
  playbook also needs your approval of that exact
  [request](guardian.md), still in force.
* **Allowed in this process:** the process is not in Stage 0.

Each action is carried out once, and recorded in
`~/.local/state/megalodon/enforced.jsonl` (mode 600). The record holds what
was done, to what, for which finding and incident, and what undoing it takes.
What undoes it is written before the machine is changed. If that cannot be
written, as with a full disk or a damaged journal, nothing is changed and the
run says why.
The [incident timeline](incident-timeline.md) shows each one in its incident. A refused
decision is reported with its reason. A failed one is recorded, and makes
`run` exit 1. It is not tried again. The record is what keeps it to once: a
run that carried out an action but could not then save where it stopped (a
full disk) reads the same decisions next time and skips each one it
already recorded.

One run or undo happens at a time. A run started while another is going, by
hand or by the scheduler, waits for it, so no decision is carried out twice.
A `--dry-run` and a run or undo refused in Stage 0 create no effectful lock or
journal records. A run that is off also creates nothing when no suspension is
due. When recovery is due, it takes the same lock and records its outcome even
though new enforcement is disabled.
Runs come from the scheduled `megalodon-enforce` service every minute, and
from the [ransomware watch](ransomware-watch.md#answer-it-at-once) and the
[device watch](device-watch.md#cut-it-off-at-once) as soon as they raise a
finding. A watch's run is a whole run: it also carries out any other decision
recorded since the last one.
The scheduled `megalodon-enforce`, `megalodon-ransomware` and `megalodon-devices` services keep
`ProtectSystem=full` but can write to `/etc`. `usermod` needs this to lock an account, because it writes
lock and temporary files beside `/etc/shadow`.

## What each action does

| Action | What happens | Undo |
| --- | --- | --- |
| `suspend_process` | SIGSTOP to the one process named by PID and start time. It is sent through a pidfd after checking that the start time and program still match, so a reused PID is never signalled. Program-wide targets are never signalled, and neither is MEGALODON's own process, so a live watch that decides on its own findings keeps watching. The process is paused, not killed: its memory and files stay for [capture](memory-capture.md). With the playbook's `suspend_minutes`, the pause ends by itself: see below. | SIGCONT |
| `block_address` | A time-limited element in MEGALODON's own nftables table (`inet megalodon`), dropping this machine's own traffic to and from the address. For a finding from a container or another network namespace (`ADDRESS@net:[ID]`), the same table and element are made inside that namespace, entered with `nsenter --net` through one of its own processes, checked to be there just before. Only that namespace loses the address. It expires by itself after the playbook's `block_minutes`. | The element is deleted, in that namespace for a namespace's block; a namespace that is gone took its block with it |
| `limit_service` | New TCP connections to one port you listed are limited per source network, in MEGALODON's second nftables table (`inet megalodon_limits`). Open connections are never touched. It expires by itself after the playbook's `limit_minutes`. See [a brake for floods](#a-brake-for-floods). | The port is taken out of the table, and the table is removed with its last port |
| `quarantine_file` | The file is copied into the quarantine folder with no permissions, checked to be the same file, and removed. It is removed only once the whole copy is written: a copy cut short, as by a full disk, is deleted and the file left in place. Its SHA-256, owner, mode and extended attributes (its ACL, file capabilities and security labels, up to 64 KiB in all; any past that are named in the record) are recorded. The path is opened one folder at a time without following symlinks, so a folder swapped for a symlink after the decision cannot lead outside the folders the guards checked. | Restored with its owner, mode (setuid and setgid bits included) and extended attributes, and without an access ACL taken from its folder's default ACL when it had none of its own, if the copy still matches its hash, nothing new is at that path, and no folder on the way is now a symlink. A file that cannot be written back whole is taken away again and the quarantined copy kept, so the undo can be run again |
| `lock_account` | `usermod --lock --expiredate 1`. A locked password alone still lets SSH keys in; an expired account does not. Accounts with UID 0 are never locked. | Its previous expiry put back; the password is unlocked only if it was not already locked before |
| `block_device` | `0` is written to the USB device's `authorized` file in `/sys`, after checking that the same plug-in (port, device number the kernel gave it, vendor, product and serial) is still there. Its drivers let go. The only keyboard attached is never cut off. | `1` is written back if the same plug-in is still there; unplugged since, there is nothing to let back |
| `collect_evidence` | An [evidence bundle](evidence-collection.md), plus the [memory](memory-capture.md) of up to four processes the finding names | Nothing to undo |
| `notify` | A summary of what was enforced, to the alert destinations | Nothing to undo |

| `disable_persistence` | For an entry the [persistence](persistence-watch.md) baseline did not have (`PERSISTENCE_ADDED`): the file is moved into the quarantine folder like a quarantined file. A symlink, such as a systemd enablement link, is removed and where it led is recorded; what it leads to is never touched. For a unit in the system manager's folders (`/etc/systemd/system.control`, `/etc/systemd/system`, `/etc/systemd/system.attached`, `/usr/local/lib/systemd/system`), systemd is told to reload, and a timer, socket or path unit is also stopped, so it fires no more. That holds whether the new entry was the unit's own file or the link that enabled it. A service is left running, so its memory can be captured: pause it with `suspend_process`. Units in the user folders (`/etc/systemd/user`, `~/.config/systemd/user` and the others the persistence watch lists) belong to each user's own manager: they are moved aside but not stopped, and stop running at that user's next login. A file of a manager's own settings or environment (`system.conf.d`, `user.conf.d`, `environment.d` and the others the persistence watch lists) is moved aside too; the running manager keeps what it read until it is restarted or the machine reboots. If reloading or stopping fails, the entry is put back as it was and the action is recorded as failed. If systemd fails during an undo, after the entry is back, run the undo again: an entry already put back, with the same content or link target, is taken as done, and the systemd steps are finished. | The file or link is put back if nothing is at that path now, systemd reloads, and a timer, socket or path unit that was running is started again |

`disable_persistence` never moves an entry that existed before and was
changed, such as an edited `/etc/sudoers`, `sshd_config` or `.bashrc`. Moving
it would also remove what was there before, so it is refused with the reason
recorded, whatever the playbook says. It acts only on locations the
persistence watch covers, never on accounts, kernel modules or setuid
programs, and never on MEGALODON's own units. A key file at a path that
`sshd_config` names counts only while sshd reads keys from it: see
[the key files sshd_config names](persistence-watch.md#the-key-files-sshd_config-names).
The default `new-persistence-entry` playbook decides it for new entries; list
`disable_persistence` and that playbook in `enforce.toml` to have it carried
out. After an undo, run `megalodon persistence accept` if the entry is wanted,
or it is reported, and decided, again.

`enforce list` shows applied actions and unresolved suspension intents that
have not been undone. An address block whose `block_minutes` are up has
ended by itself, so it is no longer listed, and `enforce undo` of it says so
instead of failing on an element nftables has already dropped.

For process suspensions, `enforce undo ID` releases that individual hold. If
another active hold names the same exact process, the result names those IDs
with `still paused by`, and sends no SIGCONT. Release the remaining holds to
resume the process. This changes the earlier behavior where undoing one ID
resumed it immediately even when another hold remained.

An address blocked twice stays blocked until both blocks end. A block of an
address another decision has already blocked keeps the address blocked until
the later of the two ends, and keeps its own end in its record. Adding the
element again would otherwise give it the new block's time, which ends a
longer block early on current kernels. `enforce undo ID` of one of them keeps
the address blocked until the last of the others ends, and says
`still blocked by` with their IDs.

An account locked twice, or a USB device blocked twice, stays so until both
are undone. A lock of an account another decision has locked already records
what the account was like before that first lock, not the lock it finds.
`enforce undo ID` of one of them changes nothing while another still holds,
and says `still locked by` or `still blocked by` with their IDs. Undoing the
last puts back the password lock and expiry from before the first lock. Before
this, undoing the first lock unlocked the account while the second still held,
and undoing the second then locked and expired it again for good.

## A brake for floods

Blocking 800 addresses one at a time does not stop a flood, and a shared
address belongs to real people. `limit_service` slows a flood down instead: it
limits how fast each network (IPv4 /24, IPv6 /64) may open **new** connections
to a port of this machine. It is off until you do all three of these:

1. **List the port** in the response policy, and choose the rate if you like.
   Then pin the policy again with `enforce init --replace`:

   ```toml
   [response]
   limit_ports = [443]
   limit_new_per_minute = 120
   ```

2. **List the action** `limit_service` in `enforce.toml`.
3. **List the playbook** `flood-brake` in `enforce.toml`, with
   `enabled = true`. An older response policy does not have this playbook:
   `respond missing` shows it. Put it above `spread-web-attack` and
   `spread-network-attack`, because the first playbook that lists a rule decides.

`flood-brake` acts on `DISTRIBUTED_SYN_FLOOD`, `WEB_REQUEST_FLOOD` and
`WEB_UNFINISHED_REQUESTS`. A network finding limits the attacked port, if it is
one of this machine's own. A web log does not say which port was asked, so its
findings mean ports 80 and 443, and only those you listed.

**Never limited:** connections already open, this machine itself, private and
link-local networks, your `internal_networks` and `never_touch_addresses`, the
gateway and DNS servers, and the address of everyone signed in from elsewhere
when the limit starts. If MEGALODON cannot tell who is signed in, or cannot
read your own networks, it refuses the limit.

**It ends by itself.** The kernel takes the port out after `limit_minutes` (15
by default, and never more than `max_block_minutes`), even if MEGALODON has
crashed or been removed. `enforce undo ID` ends it sooner. The table, its rules
and the port are loaded in one step, all or nothing. A `pending` record is
written first, so a crash halfway still leaves an ID to undo, and the same
decision is not carried out twice. When nftables refuses the limit, the record
says `limit_in_force = false` and there is nothing to undo.

**What it cannot do:**

* **It cannot help when your internet line itself is full.** The packets have
  already used the line when they reach this machine. Call your provider, who
  can stop them earlier.
* A flood from thousands of networks that each open few connections stays under
  the rate. So does one with forged addresses spread that widely.
* Many requests over one open connection are not new connections.
* UDP floods are not covered.
* Many real visitors can share one network, such as a mobile provider's or a
  large office's. During a limit they share its rate too, so do not set it low.
* At most 65,535 networks of each kind are counted at once. One more is let
  past, not dropped.

## Timed pauses and scheduled recovery

A playbook's `suspend_minutes` in the response policy (0, the default, means
until undone) sets how long a pause lasts. The record then carries `until`.
Every `enforce run` first resumes the pauses whose time is up, before it
carries out new decisions:

* **Even when new enforcement is off**, or its policy has been removed. This
  permits recovery of existing timed pauses; it does not authorize new ones.
  Removing or stopping the scheduler also stops these recovery attempts.
* **With the same checks as an undo.** SIGCONT goes through a pidfd, and only
  if the start time and program still match. A process that has exited, or
  whose PID now names another process, is not signalled, and its pause is
  recorded as over.
* **Notice submission is attempted.** Each pause that ends with its process running again
  submits a `PAUSE_ENDED` notice (HIGH) to the [alert destinations](off-machine-alerts.md),
  whatever their minimum severity. It names the process, the pause and the
  incident. A pause whose process has exited, or that another pause still
  holds, sends none. A notice that cannot be sent, because alerts are off or
  the settings cannot be read, never keeps the pause from ending: the run's
  output says why, with `notified = false`. `notified = true` means submission
  to the alert dispatcher returned; it proves neither queue acceptance nor
  delivery. A full or closed queue can discard the notice.
  Notification outcome fields are command output, not durable delivery receipts.
* **A process paused twice stays paused until both end.** When another
  decision paused the same process, for longer or until undone, the pause
  that ended is recorded as over, with `still paused by ID`, and the process
  is resumed only when the last pause ends.
  If several holds for the same exact process are due together, one expiry
  pass attempts SIGCONT once and records an outcome for each hold. A failed
  attempt keeps all those holds eligible for retry. A successful resume
  submits one notice for the process, with one representative result carrying
  the notification outcome. This is not an exactly-once guarantee across
  interrupted runs or failed journal writes.

### Records written by a clock since set back

A record holds the time it was written by this machine's clock. A record
written more than a day after the current time was written by a clock since
set back, for example on a machine that started with its clock years ahead
and was set right later. Its times are not the current clock's:

* a timed pause it records is resumed at the next run, since how long it has
  lasted cannot be known, instead of waiting for an end years ahead;
* an address block it records has ended by itself, as nftables counts the
  block's time from when it was added. It is no longer listed, and undoing
  another block of the same address does not renew it;
* its action does not count toward `max_actions_per_hour`.

A record written less than a day ahead keeps all three.
* **A resume that fails**, for example for lack of permission, is reported as
  failed and makes `run` exit 1. The process stays listed by `enforce list`,
  and the next run tries again.
* **Recorded like an undo**, with `reason = "expired"`. The
  [incident timeline](incident-timeline.md) labels this `expiry recorded`.
  Its timestamp is when recovery was processed, not proof of an on-time resume.
  `--dry-run` lists what it would resume, and resumes nothing, also when
  the enforcement policy has been removed.

Expiration is eligible on the next successful recovery pass. Timer delay,
lock contention, scheduler interruption, or a failed resume can make recovery
late; there is no established maximum recovery delay. The generated service
counts exit 1 from a failed action or resume as a service failure, while the
JSON result still identifies the failed record and the next timer can retry
due recovery. Existing installed units need a separately authorized update;
updating the source alone does not change their settings.

The service and any manual enforcement command must use the same account and
the same resolved policy, journal, and state paths. These defaults are under
`~/`; a root timer does not automatically recover another account's journal.
Verify those paths, file ownership, installed revision, and generated unit in
an isolated service acceptance test before workstation activation.

Resuming is a trade-off. It frees a process paused by a wrong decision, but it
also frees a real intruder's process. The default playbooks set no
`suspend_minutes`: set it on the playbooks where a wrong pause costs more than
a resumed attacker, and capture the process's memory before the time is up.

## Recovery records and interruptions

Before attempting SIGSTOP, enforcement writes and syncs a `pending` suspension
record containing the exact target and any expiry. It appends the outcome
immediately after the attempt. Both records identify one hold. If the command
is interrupted between them, the pending record remains available for undo or
timed recovery; journal history also prevents replaying that same decision
after a lost cursor. A pending record means the stop may or may not have
happened. It does not prove the process is currently stopped, and an indefinite
intent still requires explicit undo.

If the executor rejects SIGSTOP before invoking it, the failed outcome records
`stop_attempted = false`. A matching outcome cancels only that pending intent;
it cannot cancel a confirmed applied hold. The command still reports failure.
Errors during or after the signal call, legacy failures without this proof,
and outcomes with no complete readable record leave the intent available for
recovery. A complete matching line can affect the active view even if a later
sync fails; reading it does not establish durability.
The signal boundary also refuses to suspend the enforcing process itself.

Every other action that changes the machine is announced the same way, with
its whole undo record, right before the change. If a run is interrupted there,
or a command such as `nft` or `usermod` does not answer within 30 seconds, the
action may or may not have happened. It stays in `enforce list` as `pending`,
and `enforce undo ID` puts things back either way. A step that certainly
changed nothing is recorded as failed with `changed = false`, and is not
listed. One hung command never costs the records of the other actions in the
same run.

When an expiry outcome cannot be appended, the command reports `status =
"failed"`, `journal_error`, and the original `recovery_status`. Other readable
due records are still attempted, and no new enforcement action is admitted in
that run. A successful SIGCONT can therefore be reported alongside an audit
failure, and still triggers notice submission. Command output does not prove
the result was durably recorded: a complete line may be readable even if its
sync failed.

The journal retains its 64 MiB read limit. The last 1 MiB is kept for outcomes
and undos: no new action is announced in it. New appends refuse to cross the
limit or follow an incomplete trailing record; enforcement does not silently
truncate or repair it. Complete records before a torn tail remain readable,
but an unreadable or oversized journal can prevent recovery entirely. Resolve
storage and journal errors through a separately reviewed repair. These checks
do not establish power-loss durability or exactly-once signaling across
interruptions, and do not replace scheduled-service acceptance.

See [suspension recovery evidence and acceptance](enforcement-recovery-acceptance.md)
for the synthetic CLI checks, their limits, and the proposed disposable-VM
acceptance scope that requires separate approval before execution.

## Limits

* **Root is needed** for every action except notices and evidence about your
  own processes.
* **A paused process stays paused** until you undo it or stop it yourself,
  unless its playbook sets `suspend_minutes`.
* **Homes are resolved now.** A persistence location under `~/` is in the
  home of the account that ran the persistence check, and enforcement resolves
  it in its own home. The [scheduler](scheduling.md) runs both as the same
  account. A location in another account's home (`~alice/...`, found when the
  check runs as root) is resolved through `/etc/passwd` when it is carried
  out. If the account is gone, or its home is no longer a folder, the action
  fails and nothing is moved. The path is opened one folder at a time without
  following links, so a home that is itself a symlink, or an account that
  replaced `.ssh` with a link, makes it fail rather than reach elsewhere.
* **A disabled service keeps running** until it is paused or stopped. Its unit
  file is gone, so it does not start again at the next boot.
* **Quarantine keeps one copy.** The quarantine folder is on the local disk,
  so keep it off the machine if the file matters.
* **Decisions are only as good as the findings.** Every rule here can be
  wrong. That is why enforcement starts off, acts only on what you list, and
  keeps a way back for each action.
