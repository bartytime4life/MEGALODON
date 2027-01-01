# Response engine (shadow mode)

`megalodon respond` decides how MEGALODON would respond to what it finds and
records each decision. It **carries nothing out**. Run it for a few weeks,
compare its decisions with what you would have done, and adjust the policy.
Automatic action is a later, separate step, and the evidence for it is the
ledger this produces.

```bash
megalodon respond init
```

```bash
megalodon respond run
```

```bash
megalodon respond report
```

* **`init`** writes the default policy to
  `~/.config/megalodon/response-policy.toml` (mode 600). Read and edit it:
  it is the only thing that decides what the engine plans.
* **`run`** collects findings once, decides, and appends the decisions to the
  ledger, `~/.local/state/megalodon/response-shadow.jsonl` (mode 600). Every
  new finding, decided on or not, goes with its incident to
  `observations.jsonl` beside it, and so does each merge of two incidents. The
  [incident timeline](incident-timeline.md) reads both.
  Each run also notes in the engine's state file that it ran and what it could
  not read. The [report](security-report.md) and the timeline use this to tell
  a quiet week from a week the engine was stopped.
* **`watch --interval 300`** repeats `run` until stopped.
* **`missing`** lists the default playbooks your policy has none of, by name. A policy keeps the playbooks it was
  written with, so those added to the defaults later, such as `sudo-misuse`, reach it only by hand. It reads the
  policy and never changes it. Review what it lists, then append those you want:

  ```bash
  megalodon respond missing
  ```

  ```bash
  megalodon respond missing --toml >> ~/.config/megalodon/response-policy.toml
  ```

  `--toml` prints them as the default policy writes them, comments included. A policy holds at most 64 playbooks;
  `missing` says how many more fit. `--toml` first checks that the policy, with what it prints appended, would still
  load (the playbook and size limits, and every other rule). If it would not, it prints nothing and says why, so the
  policy is never made unloadable. Then choose from the list and add those by hand.
* **`ingest`** decides on findings read as JSON lines from standard input,
  for example from the credential access watch:

  ```bash
  megalodon credentials watch | megalodon respond ingest
  ```

  A process a finding lists with `"writing": false` is kept as evidence and
  is never a target. The ransomware watch lists readers, such as a viewer
  or a backup, that way. A `severity` that is not one of the severity
  names, such as a list or an object, is read as MEDIUM. MEGALODON's own
  live watches do not need this pipe.
  With `--respond` (process ancestry, egress, credential access, devices,
  ransomware and container escapes), each decides its findings itself and
  then runs enforcement, as the [scheduler](scheduling.md) runs them. `ingest` is for findings from
  other tools, or a watch you run by hand.

  A line that is not a JSON object, including JSON nested deeper than
  Python reads, is refused and counted in `refused_lines`; the lines after
  it are still decided.

* **`report --hours 168`** summarizes the last week: decisions per
  playbook, actions that would apply or were refused, the guards that
  refused them, and the most frequent targets. A ledger line that is not a
  decision with the parts the report counts, of their types, is counted in
  `skipped_lines` instead.

`mode = "enforce"` is refused: this engine only records decisions. The
separate [enforcement](enforcement.md) step carries out the ones its own
policy allows, each with a way to undo it.

When enforcement carries out a decision, it pauses the process and blocks
the address first, then does the rest in the playbook's order: collecting
evidence takes a while, and a process encrypting files or holding a shell
would otherwise go on meanwhile.

## Network findings from the installed HUD

The installed HUD keeps no single database. It records into
[managed evidence](managed-evidence.md): segments under `~/.local/share/megalodon/evidence`, a new SQLite file each
hour or sooner, listed in a catalog and owned by the HUD. A path in `audit_db` names a file the HUD never writes,
and the pass reports `no audit store` every time.

`audit_db = "managed"` reads the HUD's findings from those segments. `megalodon respond init` writes it where a HUD
has recorded for this account and no `data/megalodon.db` is in the folder it is run from.

**Only sealed segments are read.** The HUD seals a segment when it starts the next one, and never writes it again.
The engine reads a sealed segment as an immutable file: it takes no lock on it, makes no file beside it, and
writes nothing, so nothing the HUD does can wait on the engine or be refused because of it. The segment the HUD is
writing is not read: a reader of it would hold a place in its write-ahead log, and the HUD's checkpoint is refused
while one is held, which would fail its rotation.

So **a finding reaches the engine when its segment is sealed**, not when it is made: up to an hour later. On the
machine this was first tried on, the HUD sealed a segment about every eight minutes, fifteen at the longest.
A [campaign](automated-campaigns.md) is still found: it is counted by the findings' own times, so a network finding
that arrives late joins the web and login findings made around it. The campaign is raised when it arrives, and so
is any decision on the finding itself.

What else is not read, each said in the pass's `gaps`:

* a segment the HUD was stopped in the middle of (`needs_review`), until the HUD has dealt with it;
* a segment that is not the file the catalog registered, is not a private file of this account, or whose
  write-ahead log is not empty;
* segments made more than a day ago. A first pass looks back a day, as it does for the logs, and an engine that
  was off for longer does not go back further.

Suppressed detections are left out, as from the single database. Compacted history (`packet_rollups`) is not read:
its findings were read from the segment it was made from.

## How a decision is made

1. **Collect.** Findings come from:
   * the network audit store (`audit_db`), reading only detections not seen
     before: the database `megalodon run` writes, or with `audit_db = "managed"`
     [the evidence the installed HUD keeps](#network-findings-from-the-installed-hud).
     If the database was replaced by a new or restored one, its findings carry
     lower numbers than those already read, so they are not read; every pass
     says so under `gaps`;
   * the process-and-network review: reverse-shell shapes, and programs
     running from memory, from a deleted file or from a temporary folder.
     A flag you reviewed and allowed for one program is left out and listed
     under `allowed` (see below);
   * the [process ancestry](process-ancestry.md) check: services running
     shells or attack tools. Its live `watch` can be piped into `ingest`;
   * the [rootkit cross-checks](rootkit-check.md), without the port test
     unless `rootkit_ports = true`;
   * the [listener](listener-watch.md), [persistence](persistence-watch.md),
     [program integrity](binary-integrity.md), [log](log-integrity.md),
     [device](device-watch.md), [web-root](webroot-watch.md),
     [tamper](tamper-detection.md), [egress](egress-watch.md),
     [credential](credential-watch.md), [login](login-watch.md),
     [boot](boot-integrity.md), [eBPF](ebpf-watch.md), [container](container-watch.md),
     [hardening drift](hardening-drift.md), [package sources](package-sources.md) and
     [exposed secrets](exposed-secrets.md) checks, and
     canaries;
   * the mail server's log (`mail_log`, which `respond init` sets to `/var/log/mail.log` or `/var/log/maillog` when
     one is there): refused Dovecot and Postfix sign-ins, read by the same login review. A policy written before it
     needs `mail_log` added under `[response.sources]`;
   * the auth log (`auth_log`, which `respond init` sets to `/var/log/auth.log` or
     `/var/log/secure` when the system keeps one, or else to `"journal"` when journald runs: the systemd
     journal's auth and authpriv messages, read with `journalctl`, from a day before the last finding read and
     never more than two days back): [login review](host-tripwires.md#login-review-auth-review)'s failed
     login bursts, password spraying, logins that succeeded after many failures, sudo
     misuse and new or privileged accounts. Each pass reads the log and decides only
     findings newer than the last it read, every one of them, not only the 500
     `auth-review` shows; up to 5000 a pass, the rest the next. A repeat of a finding within auth-review's hour of
     cooldown after it was decided is held back across passes too, as it is within one read, however the read
     starts (the journal's moves with each pass; a rotated log's starts anew). A first pass looks
     back a day. Reading the
     log usually needs membership in the `adm` group (the journal: `adm` or `systemd-journal`; a journal that
     holds no files, or shows only the engine's own user's messages, is a gap). `journalctl` is run only to read; the
     engine never runs a program to act. The usernames an attacker tried
     never link incidents (every attacker tries `root`); the address does, and so does
     a real local account;
   * the web server's access log (`web_log`, which `respond init` sets to the log of the server running here,
     nginx's or Apache's, or else to the first of those the system keeps; see
     [which log is watched](host-tripwires.md#which-log-is-watched)), read for requests for the page an [agent lure](host-tripwires.md#agent-lures-catching-an-ai-agent-at-work)
     names (that needs `canary_manifest` with a lure) and, with `web_scan = true`, for
     [path scans, attacks and guessed passwords](host-tripwires.md#web-log-review-web-review). `web_known` names your lists of
     [addresses that are welcome](host-tripwires.md#who-is-looking-and-who-is-only-a-visitor), and `web_tripwires` your
     [trap addresses](host-tripwires.md#trap-addresses-you-choose), watched with `web_scan` off too, as are the
     [trap trails](trap-trail.md) whose manifests `web_trails` lists. `web_session_label = true`
     reads an [opaque session label](web-session-label.md) from the end of each line to spot a session used from two
     far-apart networks at once. A policy without `web_scan` reads it for a lure's
     page alone. Read like the auth log: whole, each pass, deciding only what is new, and holding back the same
     address asking again within an hour.

   Each check needs its baseline. A source that can't be read is listed
   under `gaps`.

   Some programs have the shape of a reverse shell by design: an AI coding
   agent runs commands by piping them into a shell while it holds a
   connection to its servers. After you review one, allow that one flag for
   that one program:

   ```bash
   megalodon respond allow /path/to/program --flag PIPED_TO_SHELL
   ```

   It is recorded in `~/.config/megalodon/process-allow.json` (owner-only;
   `process_allow_file` in `[response.sources]`, `""` to allow none) with the
   SHA-256 of the program file. The engine leaves that flag out only when the
   file the process is running, as the review hashes it through
   `/proc/<pid>/exe`, has that hash, so an update or a replaced program is
   flagged again until you allow it again. A process started from another file
   at that path stays flagged even after the allowed file is put back, and so
   does one whose running file the review could not hash. The review hashes
   other programs up to 256 MiB, and an allowed one up to 512 MiB, what one
   review reads: an allowed program is hashed first in each review, and its hash is kept in the
   engine's state by the file's identity (device, inode, size and both
   times), so a large one is read once rather than on every pass. Only the
   hashes of allowed files running in the latest pass are kept. A changed
   file has a new identity and is hashed again, and the old one is let go. `allow` refuses a program
   larger than that. Anything that runs as the program
   is left out with it, so allow only programs you trust. An allow list that
   is not an owner-only regular file (a FIFO is refused at once, not waited
   on), or that does not read as one, allows nothing and is listed under
   `gaps`.

   The slow checks run as often as their own timers do, not on every pass:
   program integrity and exposed secrets once a day, hardening drift, package
   sources and the rootkit cross-checks once an hour. Each reads a great many
   files, and on an ordinary desktop they made a five-minute pass take most of
   a minute of CPU. Between runs a pass leaves them out and lists them under
   `deferred`, and their findings are decided when they run. A check that
   could not run is tried again on the next pass. Set the minutes in
   `[response.source_minutes]` (0 to 10080; 0 runs a check on every pass). A
   policy without that table uses these defaults.
2. **Correlate.** Findings that share an address, program, file, port,
   persistence location or account within `correlation_minutes` form one
   incident. Incident membership and its source labels are investigation
   context; they do not authorize an action. A finding can also record the
   `service` it saw attacked, so that the [timeline](incident-timeline.md#when-the-attacked-service-has-a-fix-waiting)
   can say whether a fix waits for it. That is not one of the things findings
   are joined on, and a known weakness is never a source. One address trying many different kinds of attack within
   minutes is also raised as an [automated campaign](automated-campaigns.md)
   (`AUTOMATED_CAMPAIGN`), a finding of its own that joins the incident; it is
   made from the others, so it never corroborates them.
   This machine's known own addresses, gateways and DNS servers remain in
   the recorded evidence but cannot join incidents. Two destinations using
   the same PC or DNS server therefore need their own connecting evidence;
   a host finding naming only destination A does not corroborate destination B.
   Previously recorded decisions and incident membership are preserved.
   Whenever known protected addresses are excluded, a retained incident is
   reused only if it records that the same exclusions were in force. Its
   bounded entity list may no longer contain an address that caused an older
   join, so absence alone cannot establish compatibility. Otherwise, new
   observations start separate incidents rather than inheriting possibly
   unrelated old source labels. This does not reconstruct or split history.
   An incident is joined through at most 256 things. Over that, the finding
   just seen keeps its own, then this machine's programs, files and accounts,
   then addresses, because whoever attacks chooses how many addresses there
   are. At most 2,000 incidents are kept: closed ones are forgotten first, then
   open ones only one source saw, the longest quiet first. A pass that reaches
   either limit with an open incident says so among its gaps.
   `never_touch_addresses` restricts actions, including address ranges; it
   does not identify shared infrastructure or change correlation.
3. **Match.** The first playbook whose `rules` include the finding's rule,
   at or above `min_severity`, applies. A playbook can also require
   particular `sources` or `categories`, or `require_corroboration`.
   `block_minutes` sets how long its blocks last, `limit_minutes` (15 by
   default) how long its limits last, and `suspend_minutes` (0 to
   10080, 0 by default) how long its pauses last; 0 means until undone.
4. **Plan and guard.** The most severe new findings are planned first, as
   they share the hourly limit. Each of the playbook's actions is planned against the
   finding's concrete targets, then checked by the guards. A plan is
   recorded as `would_apply`, or as `refused` with the guard's reason.
   Consequential actions also require a recent, explicitly timezone-aware
   observation time. JSON findings piped into `ingest` must supply it in
   `detected_at`; missing times stay unknown and never become receipt times.
   A playbook with `require_corroboration` needs the
   [target-specific support](#fresh-target-specific-support) described below.
5. **Record.** Each decision is one ledger line with the finding, the
   incident, the playbook, each planned action and the policy's SHA-256.
   `carried_out` is always `false`. A pass saves its state, with the lines
   it is about to write, before it writes them, and saves it again once they
   are written. If a full disk stops it part way, it fails with its findings
   decided, and the next pass writes whichever of those lines are still
   missing. A whole line is never taken back, since enforcement may already
   have read it, and no finding is decided twice. A decision written after a
   line torn by a crash starts on a line of its own, so enforcement still
   reads it.

The same finding is decided at most once a day.

The engine keeps the times it decided a finding, counted an action and last
saw an incident by the machine's clock. One more than a day after the current
time was kept by a clock since set back (a machine that started with its clock
years ahead, then set right): that finding is decided again, that action no
longer counts toward the rate limits, and that incident is no longer open for
new findings to join. A clock set back by less than a day keeps them.

## Fresh target-specific support

`max_observation_age_minutes` in `[response]` limits the age of a finding
that can authorize an address block, process suspension, quarantine, account
lock, device block or persistence change. Its default is 10 minutes; the range
is 1 to 1440. Policies without the setting use the default. Missing, malformed,
timezone-naive and future times refuse those actions. Evidence collection and
notification can still be planned for an old finding. Reading a backlog or
repeating an old finding does not renew its event time.

For `require_corroboration`, each action also needs a fresh observation from
the built-in network adapter and one from a built-in host adapter, both naming
that exact target directly. A peer, common program, transitive incident merge,
source-label count or another target's support is insufficient. Two host
checks are one collection family. Imported findings, campaigns, unknown
sources and incomplete collections cannot supply this support. A reported
source gap invalidates that source's retained support. Namespace-qualified
addresses and process instances remain separate identities.

The state retains at most 2048 target identities, each with one latest witness
per family. Expired support is removed and a policy-digest change starts a new
support index. Earlier incident history remains readable but never becomes
proof merely because it lists several sources. Hitting the cap can lose
support and cause refusal; it cannot create support.

New decisions use `megalodon-response-decision-v2`. Each corroboration-required
action records its target and supporting observation keys, sources, event times,
receipt times and completeness. Receipt time means acceptance by this response
pass, not the time an activity occurred. The decision's incident `corroborated`
flag says that at least one concrete action target had qualified support; it is
never the authorization check for another target. Built-in collection families
describe separate code paths, not authenticated producers or statistical
independence.

[Enforcement](enforcement.md#when-a-decision-is-carried-out) validates this proof
again and applies the tighter of its decision-age limit and the response
observation-age limit. Old v1 decisions remain readable, but cannot satisfy a
corroboration-required action. This does not enable enforcement or change an
owner policy. In particular, a network finding read from a sealed managed
segment may be too old for containment while remaining useful evidence; the
segment reader's latency is unchanged.

Passes take turns. Collecting runs on its own, so a long collection never holds
up a live watch. Correlating, deciding and recording run one pass at a time:
each pass reads the incidents, seen findings and rate counts the last pass
wrote. The timer's pass and a ransomware finding can be decided at the same
moment without either losing the other's state.

## Actions

| Action | Target | What it would do |
| --- | --- | --- |
| `collect_evidence` | — | Save a hashed, read-only snapshot of the programs, sockets and files involved, before anything else: what [`megalodon evidence collect`](evidence-collection.md) does |
| `notify` | — | Send a summary to the [off-machine alerts](off-machine-alerts.md) |
| `block_address` | address | Drop traffic to and from the address for `block_minutes`. For a finding from a container (`ADDRESS@net:[ID]`), only inside that container's network namespace |
| `limit_service` | a port in `limit_ports` | Slow down new connections from each network to this port for `limit_minutes`: [a brake for floods](enforcement.md#a-brake-for-floods). No port is listed by default, so it is refused |
| `suspend_process` | process, or program | Pause (SIGSTOP) the process, keeping it for investigation; with `suspend_minutes`, only for that long |
| `quarantine_file` | file | Move the file aside with no permissions, recording its hash |
| `disable_persistence` | persistence entry | Disable a service, job or startup entry without deleting it. Refused for locations the [persistence watch](persistence-watch.md) does not cover, and for MEGALODON's own units |
| `lock_account` | account | Lock the account's password and logins |
| `block_device` | device | Cut off one plug-in of one USB device (`PORT#NUMBER@identity`): its drivers let go, so it cannot type, store or carry traffic |

Every action is designed to be reversible.

## Guards

Guards apply whatever the playbooks say:

* **Ports.** Only a port in `limit_ports` is ever limited. A limit is also refused
  when your own networks cannot be read, or when it cannot be told who is signed
  in from elsewhere.
* **Addresses.** Only public addresses are blocked. On a NAT64 network,
  `64:ff9b::a.b.c.d` is judged as the IPv4 address it reaches, and the retired
  IPv6 forms that carry an IPv4 address are never public. Attackers on the local
  network need switch-level controls. Your own networks numbered outside
  private space, listed as `[threat_detection] internal_networks` in
  `~/.config/megalodon/settings.toml`, count as local too ([your own
  networks](threat-detection.md#your-own-networks-outside-private-space)).
  Both the engine and `megalodon enforce` read that list on every pass; when
  the file is there but cannot be read or validated, every block is refused
  until it can. This machine's gateways, DNS servers
  and own addresses, and anything in `never_touch_addresses`, are refused.
  The DNS servers are every `nameserver` in `/etc/resolv.conf` that glibc
  reads, as it reads them: a line it skips, such as a host name, does not hide
  the lines after it. Where a local stub answers, `/etc/resolv.conf` names
  only the stub (`127.0.0.53` for systemd-resolved), so the servers it
  forwards to are read from its own list too:
  `/run/systemd/resolve/resolv.conf` for systemd-resolved, and
  `/run/NetworkManager/no-stub-resolv.conf` for NetworkManager.
  A finding from another network namespace, such as a container's
  connection, names its remote address as a `peer`, which links incidents,
  and as `ADDRESS@net:[ID]`, which is what `block_address` blocks. This
  machine's own blocks do not stop routed traffic, so the block is made
  inside that namespace, under the same guards.
* **Programs.** init, systemd, sshd and dbus, and anything in
  `never_touch_programs`, are never suspended. That includes the
  `sshd-session` and `sshd-auth` programs a connection runs from
  OpenSSH 9.8, and `/usr/bin/sshd` where `/usr/sbin` is merged into it
  (Arch, and Fedora from 42). A plan names the processes
  behind the finding (`pid@start:program`; the start time keeps a reused
  process ID from matching). Without one, a whole program is planned only
  when nothing else shares it: a shell, an interpreter or anything in a
  system folder is refused, because pausing `/usr/bin/bash` would pause
  every login.
* **Files.** Files in system folders (`/usr`, `/etc`, `/var/lib`,
  `/var/log`...) are never quarantined; reinstall the package instead.
  Only files under `quarantine_roots` are.
* **Accounts.** `root`, the account running MEGALODON and
  `never_touch_accounts` are never locked.
* **Rates.** At most `max_actions_per_hour` actions an hour, the same action
  on the same target at most `max_actions_per_target_per_day` times a day,
  and no block longer than `max_block_minutes`. Evidence collection and
  notification are not counted.

## Default playbooks

| Playbook | Findings | Would do |
| --- | --- | --- |
| reverse-shell | `STDIO_SHELL_ON_NETWORK`, `SHELL_HOLDS_SOCKET`, `PIPED_TO_SHELL` | Collect evidence, suspend the program, block the remote address for 15 minutes, notify |
| ransomware | `RANSOMWARE_ENCRYPTION`, `RANSOMWARE_MASS_WRITE` | Collect evidence, suspend the processes seen writing in the watched folders, notify |
| bind-shell-or-dropped-listener | HIGH `NEW_LISTENER`, `LISTENER_PROGRAM_CHANGED` | Collect evidence, suspend the program, notify |
| web-shell-or-exploited-service | HIGH `SERVICE_SPAWNED_SHELL`, `SERVICE_SPAWNED_TOOL` | Collect evidence, suspend the started process, notify |
| rootkit | `HIDDEN_PROCESS`, `HIDDEN_MODULE`, `HIDDEN_PORT`, `HIDDEN_DIRECTORY`, `HIDDEN_FILE`, `PRELOAD_LIBRARY` | Collect evidence, notify: a machine that hides things from itself cannot be trusted to clean itself |
| web-shell-file | HIGH `SCRIPT_IN_UPLOAD_FOLDER`, `CODE_IN_NON_SCRIPT_FILE`, `WEB_SHELL_PATTERN` | Collect evidence, quarantine the file, notify |
| ebpf-rootkit | `EBPF_HIDDEN_PROGRAM`, `EBPF_LOADED_BY_DROPPED_TOOL` | Collect evidence, suspend the holding process, notify |
| ebpf-change | HIGH `EBPF_NEW_PROGRAM`, `EBPF_PROGRAM_CHANGED`, `EBPF_UNPRIVILEGED_ENABLED` | Collect evidence, notify |
| container-escape | `CONTAINER_ESCAPE`, `ESCAPE_HOOK_SET`, `RUNTIME_API_EXPOSED`, `RUNTIME_SOCKET_WORLD_WRITABLE` | Collect evidence, suspend the escaped process, notify |
| watchlisted-name | `OUTBOUND_TO_WATCHLISTED_NAME` | Collect evidence, suspend the process, block the address 60 minutes, notify |
| code-loaded-into-memory | `MEMORY_ELF_IN_ANONYMOUS` (with `memory_sweep = true`) | Collect evidence, suspend the process, notify |
| code-run-from-memory | HIGH `MEMORY_EXECUTABLE_MEMFD`, `MEMORY_EXECUTABLE_TEMPORARY` | Collect evidence, notify |
| hardening-drift | HIGH `FILE_CAPABILITY_BACKDOOR`, `FILE_CAPABILITY_ADDED`, `PROGRAM_WRITABLE`, `PATH_FOLDER_WRITABLE`, `PATH_HAS_RELATIVE_ENTRY`, `HARDENING_WEAKENED` | Collect evidence, notify |
| secret-exposed | HIGH `SECRET_FILE_IN_WEB_ROOT`, `VERSION_CONTROL_IN_WEB_ROOT`, `SECRET_IN_WEB_ROOT`, `PRIVATE_KEY_EXPOSED`, `CREDENTIAL_FILE_EXPOSED`, `SECRET_IN_COMMAND_LINE`, `SECRET_IN_EXPOSED_FILE` | Notify: restrict or move the secret, then replace it |
| package-trust-changed | HIGH `PACKAGE_SIGNATURES_OFF`, `PACKAGE_CONFIG_WRITABLE`, `SIGNING_KEY_ADDED`, `PACKAGE_SOURCE_REDIRECTED`, `PACKAGE_SOURCE_CHANGED`, `PACKAGE_CONFIG_REDIRECTED`, `PACKAGE_MANAGER_HOOK_ADDED`, `PACKAGE_MANAGER_HOOK_SUSPICIOUS`, `PACKAGE_SIGNATURE_CHECK_WEAKENED` | Collect evidence, notify |
| container-exposure | HIGH `CONTAINER_PRIVILEGED`, `CONTAINER_RUNTIME_SOCKET`, `CONTAINER_HOST_PATH_MOUNTED`, `CONTAINER_DANGEROUS_CAPABILITY`, `CONTAINER_HOST_PID`, `ESCAPE_HOOK_CHANGED`, `RUNTIME_GROUP_MEMBER_ADDED` | Collect evidence, notify |
| boot-tampering | HIGH and CRITICAL [boot integrity](boot-integrity.md) findings | Collect evidence, notify |
| service-account-login | `LOGIN_SERVICE_ACCOUNT` | Collect evidence, lock the account, block the source for 60 minutes, notify |
| unusual-login | HIGH `LOGIN_NEW_KEY`, `LOGIN_NEW_SOURCE`, `LOGIN_ROOT_REMOTE`, `LOGIN_NEW_ACCOUNT`, `SUDO_FIRST_USE` | Collect evidence, notify |
| credential-theft | `CREDENTIAL_SWEEP`, `CREDENTIAL_READ_BY_DROPPED_TOOL` | Collect evidence, suspend the process, notify |
| credential-read | HIGH `CREDENTIAL_READ` | Collect evidence, notify |
| credentials-then-upload | HIGH or CRITICAL `CREDENTIAL_THEN_UPLOAD` | Collect evidence, notify. Never pauses or blocks. A policy written before this rule needs the playbook added (`respond missing --toml`) |
| dropped-tool-phoning-home | `OUTBOUND_FROM_TEMPORARY` | Collect evidence, suspend the process, block the address for 60 minutes, notify |
| new-outbound-program | HIGH `NEW_OUTBOUND_PROGRAM` | Collect evidence, notify |
| sensor-tampering | HIGH and CRITICAL [tamper](tamper-detection.md) findings this machine's tamper check raises (those of the heartbeat monitor are raised off the machine) | Collect evidence, notify |
| new-hardware | HIGH `NEW_USB_KEYBOARD`, `NEW_NETWORK_ADAPTER`, `NEW_THUNDERBOLT_DEVICE`, `DEVICE_GAINED_FUNCTIONS` | Cut off the USB device, notify: only you know whether you plugged it in, and `enforce undo` lets it back |
| program-from-memory | `EXECUTABLE_IN_MEMORY` | Collect evidence, notify |
| automated-campaign | [`AUTOMATED_CAMPAIGN`](automated-campaigns.md): one address, many different kinds of attack within minutes | Collect evidence, block the address for 60 minutes, notify |
| lure-followed | `LURE_FOLLOWED`: a login was tried as the account an [agent lure](host-tripwires.md#agent-lures-catching-an-ai-agent-at-work) names, or its page was asked for. `LURE_USED`: the same of a [plain lure](host-tripwires.md#plain-lures-for-agents-that-take-what-they-read-as-data) | Collect evidence, block the address for 60 minutes, notify. Needs `canary_manifest`, and `auth_log` or `web_log`. A policy written before plain lures needs `LURE_USED` added to this playbook's `rules` |
| guessed-login | `AUTH_SUCCESS_AFTER_FAILURES`: a login succeeded from an address that had just failed many times | Collect evidence, block the address for 60 minutes, notify. The account is a real person's, so it is not locked: change its password |
| spread-login-guessing | `AUTH_DISTRIBUTED_GUESSING`, `AUTH_SLOW_GUESSING`, `MAIL_LOGIN_GUESSING`: passwords guessed from many networks, slowly, or at the mail server; `AUTH_SUCCESS_DURING_GUESSING`: a login from somewhere new while that went on | Notify only. The address can be a phone with an old password, or you on a journey |
| login-screen-guessing | `LOCAL_LOGIN_FAILURES`: wrong passwords typed again and again for one account at this machine's own login screen or console | Notify only. There is no address to block, and it may be you |
| sudo-misuse | `SUDO_FAILURES`: wrong sudo passwords again and again by one user; HIGH `SUDO_DENIED`: sudo tried by an account not in sudoers | Notify only. There is no address to block, the account is a real person's, and it may be you |
| privilege-granted | HIGH `PRIVILEGE_GRANT`: an account added to `sudo`, `wheel`, `admin`, `root`, `adm`, `docker`, `lxd`, `libvirt`, `disk` or `shadow` | Notify only: it may be you or an installer |
| attacker-at-the-door | HIGH `BRUTE_FORCE`, `DECOY_TOUCH`, `SYN_FLOOD`, `AUTH_FAILURE_BURST`, `PASSWORD_SPRAY` | Block the source for 30 minutes, notify. `PORT_SCAN`, `SLOW_SCAN` and `HOST_SWEEP` are listed too, but are always MEDIUM, so they are alerted, not acted on. So is `WEB_PATH_SCAN`: recorded in its incident and counted toward campaigns, not acted on |
| web-attack-tries | HIGH [`WEB_ATTACK_SENT`](host-tripwires.md#attacks-in-the-address): one address sent the web server three kinds of attack within ten minutes | Notify only: the log shows what was tried, not whether it worked, and many people can share an address |
| flood-brake | `DISTRIBUTED_SYN_FLOOD`, `WEB_REQUEST_FLOOD`, `WEB_UNFINISHED_REQUESTS`: a flood from many addresses | [Slow down new connections](enforcement.md#a-brake-for-floods) to a port in `limit_ports` for 15 minutes, notify, from MEDIUM. With no port listed, it only notifies |
| spread-web-attack | `WEB_REQUEST_FLOOD`, `WEB_UNFINISHED_REQUESTS`, `WEB_SHARED_SCAN`, `WEB_SHARED_LOGIN_GUESSING`, `WEB_BULK_DOWNLOAD`, `WEB_UPLOAD_SCRIPT_ANSWERED`: a [flood or work shared between many addresses](host-tripwires.md#floods-and-work-shared-between-many-addresses), a large copy of the site, or a script answering from an upload folder | Notify only, from MEDIUM. Many visitors at once, or your own new device, can look the same |
| spread-network-attack | `DISTRIBUTED_SYN_FLOOD`, `UDP_REFLECTION`, `UDP_FLOOD`, `SHARED_PORT_SCAN`, `DISTRIBUTED_BRUTE_FORCE`, `ICMP_TUNNEL`: [floods and work shared between many addresses](threat-detection.md#floods-and-work-shared-between-many-addresses) on the network, or data in pings | Notify only, from MEDIUM. The senders can be forged, and the address in the finding is the one attacked |
| break-in-under-way | CRITICAL [`BREAKOUT`](attack-stages.md#breakout-from-trying-to-running-code-within-an-hour): one incident went from trying to get in to running code, or further, within an hour | Notify only: the finding names nothing an action could be aimed at |
| web-login-guessing | HIGH [`WEB_LOGIN_GUESSING`](host-tripwires.md#guessed-passwords): one address was refused many sign-ins on the web site, and then one was let through | Notify only: it may have worked, or be a colleague behind the same address |
| web-tripwire | MEDIUM or higher [`WEB_TRIPWIRE`](host-tripwires.md#trap-addresses-you-choose): somebody asked for a trap address you named | Notify only: a scanner can guess one, and an old bookmark can lead there |
| trap-trail-followed | HIGH [`TRAP_TRAIL_FOLLOWED`](trap-trail.md): somebody used what the error page of a trap trail gives away | Notify only: it can be a curious person, and the finding hands no address to any action |
| command-and-control-or-exfiltration | HIGH `DATA_EXFILTRATION`, `IOC_MATCH`, `DNS_TUNNELING`, `DNS_TUNNEL_CHURN`, `OAST_CALLBACK` | Only when corroborated: collect evidence, block for 60 minutes, notify. `BEACONING` and `DGA_DOMAIN` are listed too, but are always MEDIUM, so they are alerted, not acted on |
| new-backdoor-account | CRITICAL account changes in the persistence watch | Collect evidence, lock the account, notify |
| new-persistence-entry | `PERSISTENCE_ADDED`: a service, timer, cron or at job, startup file, SSH key file, preload, sudoers, PAM, init or module file the baseline did not have | Collect evidence, disable the entry, notify |
| trojaned-program-or-wiped-log | HIGH and CRITICAL program integrity (including an unpackaged program in a system folder, or a writable one), log and journal integrity, and canary findings | Collect evidence, notify |
| infected-file | `CLAMAV_SIGNATURE`: [malware check](malware-check.md) with `--respond` confirmed that ClamAV recognizes the file | Quarantine the file, notify |
| yara-rule-match | `YARA_RULE_MATCH`: one of your own YARA rules matched | Notify only: a rule can describe harmless files too |

Findings no playbook matches, such as `DNS_BYPASS`, are not decided. Nor is `ACCOUNT_CREATED`, a new local account in the
auth log: installing a package creates system accounts.

## Where an AI assistant fits

The engine does not use the local model. Its inputs are shaped by
attackers: domain names, file names, log lines and server names. A model
reading them can be steered.

An outside assistant can ask for a response through
[guardian requests](guardian.md). It sees fixed fields and numbered targets,
never those values, and each request waits for your approval. Its playbook,
`guardian-request`, is not in the default policy, and no finding ever matches
it.

## Limits

* **The engine itself carries nothing out.** A `would_apply` plan is what
  the [enforcement](enforcement.md) step does, if its own policy lists that
  action and playbook; with enforcement off, as it is until you turn it on,
  nothing is done.
* **Correlation is by shared values.** Two findings about the same attack
  with nothing in common stay separate incidents.
* **Process targets name processes where the source knows them.** The
  process review and the process ancestry watch name the processes; the
  listener watch names only programs, so its plans are limited by the
  shared-program guard.
* **The policy file is protected by its permissions only.** It must be owned
  by you and writable only by you, and every decision records its SHA-256.
  Cryptographic signing comes with enforcement.
* **Sources are read when `run` runs.** A reverse shell that opens and closes
  between passes is missed by the pass. The live watches, run with
  `--respond` as the scheduler runs them, decide each finding as it arrives:
  process ancestry, egress, credential access, devices and ransomware, and
  `containers watch --respond` where you run it. So are findings piped into
  `ingest`. A live watch and the pass decide the
  same finding once.
