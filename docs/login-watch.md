# Login watch

The [auth review](host-tripwires.md) counts failed logins: someone guessing.
The breach itself is usually a login that *succeeds* (ATT&CK T1078):
- from a network the account never used;
- with an SSH key that was never seen before;
- at an hour the account never logs in;
- as a service account that should never log in at all;
- or followed by `sudo` from someone who never used it.

Stolen passwords and keys look like this. No file or process watch sees
them, because nothing unusual runs. `megalodon logins` learns how each
account normally logs in and reports logins that do not fit.

```bash
sudo megalodon logins learn
```

```bash
sudo megalodon logins check
```

* **`learn`** builds the baseline from past logs, in
  `~/.config/megalodon/logins.json` (mode 600). For each account it records:
  - the networks it logs in from (/24 for IPv4, /48 for IPv6);
  - how it logs in (key or password);
  - its SSH key fingerprints;
  - the hours of the day it logs in.

  It also records who uses `sudo` and `su`, and as whom. Run it over logs
  from a period you trust; logs are usually kept for a few weeks. Run it
  again over a log to accept logins in it that you have reviewed.
* **`check`** reports logins, `sudo` and `su` that do not fit the baseline,
  most severe first. It exits 1 on findings and 2 on an error. Each run
  judges only events after the previous run (`--all` judges every one).
  Logs often stamp whole seconds, so the place where a run stopped records
  a short digest of each line it read in its last second: a line written
  later in that second is still judged, whichever log it is in, even one
  rotated in that second. The same line written twice is judged twice.
  Past 4096 lines in that second, none is recorded and the whole second is
  taken as read.
  With `--alert`, findings also go to the
  [off-machine alerts](off-machine-alerts.md).

Logs are read from `/var/log/auth.log` (Debian, Ubuntu), `/var/log/secure`
(RHEL family), or `/var/log/wtmp` when there is no text log. Without root,
reading them usually needs membership in the `adm` group. On systems that
keep logs only in the journal, pipe it in:

```bash
journalctl -o short-iso -t sshd -t sudo -t su --since -30d | megalodon logins learn --log -
```

Look at `events`, `accounts` and `gaps` in what `learn` prints. A log it could not read is named under `gaps`: a
baseline learned from it knows no one, and `check` would call every login new.

`wtmp` records logins without the method or key, so key and method rules
need a text log.

A log line or `wtmp` record dated more than a day after the check is left
out: written while the clock was set ahead, it would move the check past
every real login until that date. A response pass whose state holds such a
time from an earlier release drops it and reads the log as a first pass does.

sshd, in its log and in `wtmp`, writes a client on a link-local IPv6
address with the interface it came in on (`fe80::1%eth0`). The address is
read and reported without the interface, as connections and blocks name it.

## What is reported

| Rule | Severity | When |
| --- | --- | --- |
| `LOGIN_SERVICE_ACCOUNT` | CRITICAL | A system account (UID below the system's `UID_MIN`, normally 1000, other than root) or an account with no login shell logged in |
| `LOGIN_NEW_KEY` | HIGH | An account logged in with an SSH key fingerprint it never used: a key someone added, or a stolen one |
| `LOGIN_NEW_SOURCE` | HIGH (MEDIUM inside the LAN, or for an account that often roams) | An account logged in from a network it never logged in from |
| `LOGIN_ROOT_REMOTE` | HIGH | root logged in over the network, which it never did before |
| `LOGIN_NEW_ACCOUNT` | HIGH | An account that never logged in did |
| `SUDO_FIRST_USE` | HIGH | An account that never used `sudo` ran a command as another user |
| `LOGIN_NEW_METHOD` | MEDIUM | An account logged in a way it never has, such as by password when it always used a key |
| `LOGIN_UNUSUAL_HOUR` | MEDIUM | An account with at least 20 recorded logins logged in at an hour it never logs in, away from the edge of the hours it does (see below) |
| `SUDO_NEW_TARGET` | MEDIUM | An account used `sudo` as a user it never did before |
| `SU_NEW` | MEDIUM | An account switched to another user with `su` for the first time |

The baseline keeps a count of logins for each clock hour. A login in an
hour with no count is reported only when it is also clear of the hours
around it. Hours sit on a clock face, so 23:50 is next to 00:10, and each
counted hour is weighed against the login's own minute with a von Mises
kernel, the circle's bell curve. One login an hour away counts a quarter,
and two hours away it counts under 1/200. When the weight around the
minute is less than one login, the login is reported. So an account that
logs in from 09:00 is not reported at 08:57 or 08:40, as the old hour-bin
rule did, but it still is at 07:30 or 03:05. An hour with any login in the
baseline is never reported, so the rule reports a subset of what the
hour-bin rule reported. The finding names the nearest hour the account
does log in.

`LOGIN_NEW_SOURCE` also asks how often the account reaches a new network.
The baseline counts remote logins per network, which it has done since
December 20, 2026. An account's chance that its next remote login comes from
a network it never used is about `N1 / n`. This is the Good–Turing estimate:
networks seen in exactly one login, over all counted remote logins. Once an
account has 30 counted remote logins and that chance is at least 5%, it
roams, like a laptop or a phone on mobile data. Its new network is then
MEDIUM, and the detail says so. An account that stays on a few networks keeps
HIGH. The evidence carries `remote_logins` and `new_network_chance`. A
baseline learned before counts were kept gives no estimate until it is learned
again.

`UID_MIN` is read from `/etc/login.defs` as useradd reads it. The last
`UID_MIN` line wins, and its value may be decimal, hex (`0x7D0`) or octal
(`03720`), and may be quoted. A value useradd refuses, such as `2000 # note`,
leaves 1000, as it does for useradd.

Failed `sudo` attempts are not uses of `sudo`; the auth review reports
those. A refusal is told by the reason sudo writes before its first field
(`TTY=`, or `PWD=` when there is no terminal, as from cron or
`ssh host sudo ...`), not by words in the folder or the command, which the
user chose. Any reason counts, whatever it says: a wrong password,
`user NOT in sudoers`, `a password is required` (from `sudo -n`),
`user NOT authorized on host` and the rest. Where sudo writes `HOST=` first
(`Defaults log_host`), a use of sudo still starts with it.

The folder and the command can also hold text that reads as sudo's own
`USER=` and `COMMAND=` fields. Each `USER=` field with the first `COMMAND=`
field after it is a way to read the line. A line that can be read as more than
one user is weighed as each of them: `SUDO_NEW_TARGET` names any that is new,
and the finding lists them all. A line read with more than one command lists
each of them (`commands`), each kept from its own start.

An account has no login shell when its shell is `nologin` or `false`,
wherever the system keeps it: `/usr/sbin/nologin` on Debian, `/sbin/nologin`
on Fedora and Alpine, `/usr/bin/nologin` on Arch (where `nobody`, UID 65534,
has it), or a store path on NixOS. sshd still lets such an account in: the
shell refuses a session, but `ssh -N` asks for none and can forward ports.

## Response

The [response engine](response-engine.md) reads the check on every pass,
keeping its own position in the log. That position is kept in the engine's
state and saved only with the pass, as its other log positions are. A pass
that fails leaves the next one to decide the logins it read, and a pass run
with another `--state` does not move the scheduled pass on. On the first pass
after an upgrade, the engine starts where the cursor file of earlier versions,
`~/.local/state/megalodon/respond-logins-cursor.json`, left off, so no login
is decided twice.

* **service-account-login** covers `LOGIN_SERVICE_ACCOUNT`. It plans to
  collect evidence, lock that account, block the source address for 60
  minutes and notify you.
* **unusual-login** covers the HIGH rules above. It plans to collect evidence
  and notify you: it may be you, travelling.

The response guards never lock root or the account running MEGALODON.

## Limits

* **The baseline is only as good as the logs it learned from.** An intruder
  already present while it learned looks normal. Learn from a period you
  trust, and review what it recorded.
* **Keys are seen only where sshd logs them.** OpenSSH logs the key
  fingerprint on each public-key login at its default log level.
* **Networks, not places.** A new address in a network an account already
  uses is not new; a mobile or home connection that changes networks often
  will be reported until it is learned.
* **One machine's logs.** Logins to other machines are not seen here.
