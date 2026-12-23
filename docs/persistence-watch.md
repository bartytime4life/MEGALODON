# Persistence watch

A new service or scheduled job can come from a legitimate update. Start with the changed entry, its owner and the maintenance history. If the change is unexplained, retain the previous baseline while you investigate.

`megalodon persistence` compares supported startup locations and other recorded entries against a saved baseline. A quiet comparison covers only the entries the check could inspect. Choose one command below. Running `accept` replaces the comparison point.

```bash
megalodon persistence baseline
```

```bash
megalodon persistence check
```

```bash
megalodon persistence accept
```

```bash
megalodon persistence scan
```

* **`baseline`** records the current state in
  `~/.config/megalodon/persistence.json` (mode 600). Take it on a system you
  trust. Entries with [signs of an intruder's](#signs-of-an-intruders-entry)
  are listed under `suspicious`, and the command then exits 1: they are
  recorded, but not without being reported.
* **`check`** reports every entry added, changed or removed since the
  baseline, most severe first. It exits 1 when anything changed and 2 on an
  error. With `--alert`, a one-line summary also goes to the
  [off-machine alerts](off-machine-alerts.md) configured in the settings
  file, as `PERSISTENCE_CHANGE` at the most severe change's severity; the
  response engine names each change `PERSISTENCE_ADDED`, `PERSISTENCE_CHANGED`
  or `PERSISTENCE_REMOVED`.
* **`accept`** records the current state as the new baseline once you have
  reviewed the changes, for example after a software update. It lists
  suspicious entries as `baseline` does.
* **`scan`** lists entries with signs of an intruder's now, reading and
  writing no baseline. It exits 1 if there are any.

Run `check` from cron or a systemd timer, or let the
[scheduler](scheduling.md) do it. Run as root, it covers every account's home
folder, not only root's: see [every account's home](#every-accounts-home). Run
as an ordinary user, it covers that user's own home, and lists the other homes
as a gap.

```bash
( crontab -l 2>/dev/null; echo '23 * * * * $HOME/.local/share/megalodon/current/venv/bin/python -I -m megalodon persistence check --alert >/dev/null' ) | crontab -
```

## What is watched

| Category | Locations | ATT&CK | Severity |
| --- | --- | --- | --- |
| systemd | every unit folder outside `/usr/lib` (below): units, timers, drop-ins and enablement links; the managers' settings and environment | T1543.002 | MEDIUM |
| cron | `/etc/crontab`, `/etc/cron.d`, `/etc/cron.{hourly,daily,weekly,monthly}`, `/var/spool/cron`, `/etc/anacrontab` | T1053.003 | MEDIUM |
| at | `/var/spool/cron/atjobs`, `/var/spool/at` | T1053.002 | MEDIUM |
| autostart | `/etc/xdg/autostart`, `~/.config/autostart` | T1547.013 | MEDIUM |
| shell startup | `~/.bashrc`, `~/.profile`, `~/.zshrc` and similar; `/etc/profile`, `/etc/profile.d`, `/etc/bash.bashrc`, `/etc/zsh`, `/etc/environment`; the desktop session and completion scripts (below) | T1546.004 | MEDIUM |
| ssh | `authorized_keys` (yours and root's; as root, every account's), the [key files `sshd_config` names](#the-key-files-sshd_config-names), `~/.ssh/rc`, `/etc/ssh/sshd_config` and `sshd_config.d` | T1098.004 | HIGH; CRITICAL for a new key |
| preload | `/etc/ld.so.preload`, `/etc/ld.so.conf`, `/etc/ld.so.conf.d` | T1574.006 | CRITICAL |
| sudoers | `/etc/sudoers`, `/etc/sudoers.d` | T1548.003 | HIGH |
| pam | `/etc/pam.d`, `/etc/security/pam_env.conf` | T1556.003 | HIGH |
| init | `/etc/rc.local`, `/etc/rc.d/rc.local`, `/etc/init.d`, `/etc/udev/rules.d`, `/usr/local/lib/udev/rules.d`, `/etc/update-motd.d`, the network hook folders, log rotation settings and systemd generators (below) | T1037.004 | MEDIUM |
| kernel modules | loaded modules (`/proc/modules`), `/etc/modules`, `modules-load.d` and `modprobe.d` (below) | T1547.006 | HIGH for a new module; LOW where the kernel vouches for it (below) |
| setuid | setuid/setgid programs in `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, `/usr/local/*bin`, `/usr/lib`, `/usr/libexec`, `/opt` | T1548.001 | HIGH |
| accounts | `/etc/passwd`: new accounts; a new UID 0; a login shell given to a service account | T1136.001 | MEDIUM; HIGH; CRITICAL for UID 0 |

Removals are reported as LOW.

`/etc/passwd` is read as glibc reads it for `su`, `sshd` and `login`. Four
fields are an account (`extra::0:0::/root` is a UID 0 account `su` enters
with no password), white space before a line is dropped, and a line ends only
at a line feed. A line whose user or group ID glibc refuses (`0_0`, `0 `, or
past 4294967295) is not an account. Where two lines have the same name, the
first is the account, as a lookup by name finds it.

Shell startup covers bash, zsh and fish:

- zsh's own files in the home folder, including `~/.zlogout`. Its system-wide
  files are `/etc/zshenv`, `/etc/zprofile`, `/etc/zshrc`, `/etc/zlogin` and
  `/etc/zlogout` where zsh is built as upstream ships it (Fedora, Arch), or
  the same files under `/etc/zsh` (Debian, Ubuntu).
- fish's `config.fish`, and the `conf.d` snippets it runs at every start, in
  `~/.config/fish` and `/etc/fish`.
- fish's `functions` folders there. fish loads `functions/NAME.fish` when
  NAME runs: `fish_prompt` at every prompt, or a function named after a
  command such as `sudo`, which then runs in its place.

A newly loaded module is LOW when the kernel itself vouches for it: its taint
(`/sys/module/NAME/taint`) has none of `O` (built outside the kernel's tree),
`E` (unsigned), `F` (loaded by force) or `P` (proprietary), and the kernel
checks module signatures (`/sys/module/module/parameters/sig_enforce` exists).
That is a driver built and signed with the kernel, loaded on demand: plugging
in an iPhone loads `ipheth`, `cdc_ncm`, `cdc_ether`, `usbnet`, `mii` and
`apple_mfi_fastcharge`. Every other new module is HIGH, with its taint in
`detail`. That includes one whose taint cannot be read, and any module on a
kernel that does not check signatures, where an unsigned module can claim to
be the kernel's own. A rootkit module is out of tree, unsigned or forced, or
needs the kernel's signing key, which Ubuntu discards after the build.

A snap's revision mount unit is LOW too, as are the two links that enable
it: a refresh swaps `snap-NAME-OLD.mount` for `snap-NAME-NEW.mount` for every
snap it updates. A mount unit runs no program. The unit counts as snapd's
only when all of these hold:

- it is root's, and no other account can write it;
- it mounts `/var/lib/snapd/snaps/NAME_REV.snap`, which exists, read-only as
  `squashfs` at `/snap/NAME/REV`;
- its file name is that folder's own unit name;
- it has none of the settings snapd does not write.

A unit that differs in any of these stays MEDIUM, or HIGH where it shows the
signs below. A snap's service units (`snap.NAME.*.service`) run programs and
stay MEDIUM when a refresh changes them.

The systemd folders are the ones systemd 255 loads units from, outside the
packaged `/usr/lib`:
- for the system manager: `/etc/systemd/system.control`,
  `/etc/systemd/system`, `/etc/systemd/system.attached` and
  `/usr/local/lib/systemd/system`;
- for each user's manager: `~/.config/systemd/user.control`,
  `~/.config/systemd/user`, `/etc/systemd/user`,
  `~/.local/share/systemd/user`, `/usr/local/share/systemd/user` and
  `/usr/local/lib/systemd/user`.

Each folder's `.wants` links count: a unit enabled from its own folder
starts without anything in the others changing. `/etc/xdg/systemd/user` is
not read separately, since distributions link it to `/etc/systemd/user`.

The managers' own settings are watched too: `/etc/systemd/system.conf` and
`/etc/systemd/user.conf`, `~/.config/systemd/user.conf`, and the
`system.conf.d` and `user.conf.d` folders in `/etc/systemd`,
`/usr/local/lib/systemd` and (for `user.conf.d`) `~/.config/systemd`. So is
the environment the user manager gives every service: `environment.d` in
`/etc`, `/usr/local/lib` and `~/.config`. One line there, such as
`DefaultEnvironment=LD_PRELOAD=/path/lib.so`, loads a library into every
program that manager starts. A baseline taken before these files were watched
lists the ones already there, such as `system.conf`, under
`newly_watched_entries` rather than as added (see below).

A generator is a program systemd runs as root at every boot and reload,
before any unit, to write units. The generator folders
(`system-generators`, `user-generators` and the two
`*-environment-generators`, in `/etc/systemd` and
`/usr/local/lib/systemd`) are watched as init scripts, and each generator is
read line by line for the signs below.

So is each script in `/etc/update-motd.d`. On Debian and Ubuntu, `pam_motd`
in the `sshd` and `login` PAM stacks runs them all as root at every login,
to write the login message. A baseline taken before they were watched lists
the distribution's own scripts under `newly_watched_entries`.

Three more places run a script as root without a unit or a job naming it:

- `/etc/rc.d/rc.local`. systemd as Fedora and RHEL build it runs this file
  at boot when it is executable. `/etc/rc.local` there, when present, is a
  link to it, and a link is recorded by its target, not its content.
- NetworkManager's `/etc/NetworkManager/dispatcher.d`, with its `pre-up.d`,
  `pre-down.d` and `no-wait.d` folders. Each script runs when an interface
  comes up or goes down.
- ifupdown's `/etc/network/if-pre-up.d`, `if-up.d`, `if-down.d` and
  `if-post-down.d` on Debian and Ubuntu, run the same way.

Two more are read as init scripts:

- `/etc/logrotate.conf` and `/etc/logrotate.d`. logrotate runs as root every
  day, and runs the `prerotate`, `postrotate`, `firstaction` and `lastaction`
  scripts written in these files.
- `/etc/dhcp/dhclient-enter-hooks.d` and `dhclient-exit-hooks.d`. dhclient
  sources each file as root whenever it gets or renews a lease.

Three are read as shell startup files: `~/.xprofile` and `~/.xsessionrc`,
which display managers and Debian's X session script source at every desktop
login, `/etc/X11/Xsession.d`, which the same script sources for every
account, and `/etc/bash_completion.d`, which bash-completion sources in
every interactive bash.

udev rules in `/usr/local/lib/udev/rules.d` are read as those in
`/etc/udev/rules.d` are. A baseline taken before these were watched lists
what is already there under `newly_watched_entries`.

The module settings are read where the programs that use them read them:
`modules-load.d`, the modules systemd-modules-load loads at boot, and
`modprobe.d`, in `/etc` and `/usr/local/lib`, and `/etc/modules`. A
`modprobe.d` `install` line runs any command when its module is asked for,
so a `modules-load.d` file naming that module runs the command at every boot.
A baseline taken before `/usr/local/lib` was watched lists the files already
there under `newly_watched_entries` rather than as added.

## The key files sshd_config names

sshd reads keys from the files its `AuthorizedKeysFile` setting names, not
only from `~/.ssh/authorized_keys`. With
`AuthorizedKeysFile /etc/ssh/keys/%u .ssh/authorized_keys`, a key added to
`/etc/ssh/keys/root` lets its holder log in as root. The watch reads the
setting from `/etc/ssh/sshd_config` as sshd (OpenSSH 9.6) does, and watches
the files it names like `authorized_keys`: each account's file is recorded
and its keys fingerprinted. A key added to one is reported CRITICAL; a new
file is HIGH, with its keys.

* **Which value.** The first `AuthorizedKeysFile` line outside a `Match`
  block wins, with all its files. An `Include` counts where it stands: on
  Ubuntu, `sshd_config` includes `sshd_config.d/*.conf` on its first line,
  so a value there wins over one later in the main file. With no value,
  sshd's default, `.ssh/authorized_keys .ssh/authorized_keys2`, is watched
  as before.
* **Match blocks.** A `Match` block can set another value for some
  connections, by user, group, address or host. Which connections a block
  applies to is not known in advance, so the files every block names are
  read, for every account. sshd uses the first value from the blocks that
  match a connection over the one outside them. That includes `Match all`,
  so a value after `Match all` replaces an earlier global one for every
  connection. Both are watched.
* **Each account's file.** `%u` is the account name, `%U` its UID, `%h` its
  home and `%%` a `%`. A path that does not start with `/` is in the home.
  `~` and `~NAME` are root's home and NAME's, as sshd replaces them when it
  reads its settings. `none` names no file. sshd fails the login at any
  other `%` token, so neither that file nor the ones after it are read. A
  file in a home is recorded as `~/...` or `~NAME/...`, any other under its
  path, such as `/etc/ssh/keys/alice`.
* **Root and others.** Run as root, every account's file is read, also for
  accounts without a home folder, which sshd still lets in by key. Without
  root, only your own is read, and the value, such as `/etc/ssh/keys/%u`,
  is listed as a gap. Accounts that share a home each have their own file
  there for `.ssh/keys-%u`. An `sshd_config` file that cannot be read is a gap
  too: only the default key files are watched then.
* **A changed value.** A baseline records the files it was taken over, and
  the values whose files it read for every account. A file such a value
  names later, as for an account created since, is added. When
  `AuthorizedKeysFile` changes, the change to `sshd_config` is reported.
  The key files only the new value names are listed under
  `newly_watched_entries`, with their keys' fingerprints, until you run
  `accept`. That holds even for a file that was already in a folder the old
  value used, such as `/etc/ssh/keys/shared` after `/etc/ssh/keys/%u`. So
  are the files already at a configured path when a baseline taken before
  this was read is checked.
* **Another settings file.** An sshd started with `-f FILE` reads FILE
  instead of `sshd_config`. Such a file is found in three places. The first
  is the command line of each sshd running as root, which its listener shows
  as `sshd: /usr/sbin/sshd -f FILE [listener]`. A program of another
  account's that is named sshd does not count. The second is
  `SSHD_OPTS` in `/etc/default/ssh` or `OPTIONS` in `/etc/sysconfig/sshd`.
  The third is the `ExecStart` lines of the ssh and sshd units. Each such
  file is watched like `sshd_config`, and its settings are read the same
  way. The files they name are added to the watch.
* **Changing a setting** in a settings file is always reported as a change
  to that file.
* **Response.** `disable_persistence` moves an added key file at a
  configured path aside, as it does an added `authorized_keys`. It reads
  `sshd_config` again when it acts, and moves the file only if sshd reads
  keys from it for some account then. A file `AuthorizedKeysFile` no longer
  names, or another file in the same folder, such as
  `/etc/ssh/keys/alice.bak`, is refused with the reason recorded.

## Certificates and key commands

sshd has three more ways to let someone log in by key, and the watch reads
each from `sshd_config` by the same rules as `AuthorizedKeysFile`: the first
value outside a `Match` block wins, an `Include` counts where it stands,
every `Match` block's value is watched too, and `none` names nothing. Each
was checked with `sshd -T` and real certificate logins (OpenSSH 9.6).

* **`TrustedUserCAKeys`.** A certificate signed by a CA key in this file can
  log in to every account its principals name, so one key added here is a
  backdoor for all of them at once. The file is read for keys like
  `authorized_keys`: a CA key added to it is CRITICAL with `keys_added`, and
  a new file at the configured path is HIGH with its keys. The value takes
  no `%` tokens. `~` is root's home, and a path not starting with `/` is
  from `/`, where sshd starts.
* **`AuthorizedPrincipalsFile`.** With `TrustedUserCAKeys` set, a
  certificate logs in to an account whose principals file lists one of its
  names. It takes the same tokens and per-account rules as
  `AuthorizedKeysFile`, without root only your own file is read, and each
  name is recorded: a name added is CRITICAL with `principals_added`, as a
  key added is. A name is read as sshd reads it: `#` ends a line, and on a
  line with options, such as `from="10.0.0.0/8" ops`, the name is the last
  word.
* **`AuthorizedKeysCommand` and `AuthorizedPrincipalsCommand`.** sshd runs
  this program at each login for the keys or names to accept. Their output
  cannot be read in advance, so the program file itself is watched: a new
  file, or a change to its content, mode or owner, is HIGH. Only the
  program is: tokens in its arguments are replaced at login, and sshd
  refuses to start on one not starting with `/`.

A baseline taken before a setting was set, or by a version that did not read
these, lists the files already there under `newly_watched_entries`, with their
keys' fingerprints, until `accept`. `disable_persistence` moves an added CA
file, principals file or command program aside, under the same rule as a key
file: only if `sshd_config` names it when the action is decided and carried
out.

## Signs of an intruder's entry

What an entry runs is read for a few signs that are rare in legitimate
entries and common in an intruder's. Only the lines it runs are read: a
unit's or autostart file's `Exec` lines, a crontab's commands, a udev rule's
`RUN`, and every line of a script, an at job, a shell startup file or
`~/.ssh/rc`. Comments and settings are skipped, except a crontab's `SHELL`,
the program cron and anacron hand each job to, and `BASH_ENV`, a file bash
reads before running one. cron passes `BASH_ENV` on to the job, and any bash
the job starts reads it, a bash script or `bash -c`, so it counts even when
`SHELL` is not bash. A unit's or udev rule's line
that ends in `\` goes on with the next, as systemd and udev read it: a comment
line in between is skipped, systemd puts a space where the `\` was and still
reads a line the file ends in, and udev joins the next line straight on and
ignores a line the file ends in. A line ends where the program that reads the
file ends it. For systemd and udev that is at `\n`, `\r` or a NUL, and a `\n`
and a `\r` together, or a NUL right after them, end one line. For cron,
anacron, the shells and desktop files it is at `\n` alone, so a form feed or
another control character does not start a new line. A program counts as run
when it
starts a command (after `;`, `&&`, `|`, `$(`), when it is handed to a shell or
interpreter as a script (also on its input, `sh < file`), or when it is run
from a `sh -c "..."` string (also combined options such as `-ec` or `-lc`).
Each interpreter's own options are read, up to the script: a shell's
`-o errexit` or `--rcfile FILE`, Python's `-W`, Ruby's and Perl's `-I DIR`
take an argument, while Python's `-I` does not; Perl's `-e`, Python's `-c`
and `-m` run code, not a file. Whatever follows the script is the script's
own arguments. A program run through a launcher (`sudo`, `env`, `nohup`,
`setsid`, `nice`, `ionice`, `chrt`, `taskset`, `stdbuf`, `flock`, `timeout`,
`exec`, `time`), named or by its full path, counts as run. The launcher's own
options and operands are read as it reads them: `nice -n 10`, `timeout -k 1 5`
and a `flock` lock file are not taken for the program, and the command line
given to `env -S` or `flock -c` is read for what it runs. `xargs` runs the
command after its own options (`-a FILE`, `-d`, `-I`, `-n`, `-P`...; `-i{}`
and `--replace` take theirs attached), and `find` runs the command of each
`-exec`, `-execdir`, `-ok` or `-okdir` up to `;` or `+`. The folders `find`
searches and the file `xargs -a` reads are not programs. ARTEX's command guard
gained the same reading of wrappers on 2026-12-16 (BaaRai/ARTEX #1609). A file a command writes to or reads from
(`> /tmp/log`, `< /tmp/input`) is not a program it runs.

| Sign | Severity | What it means |
| --- | --- | --- |
| `runs_from_temporary` | HIGH | A program is run from `/tmp`, `/var/tmp` or `/dev/shm`, or the entry is a link into one; a path through `..` (`/usr/../tmp/x`) or a relative link (`../../../tmp/x`) counts where it leads |
| `runs_from_hidden_folder` | HIGH | A program is run from a hidden folder in a system location, such as `/var/lib/.cache/agent` |
| `download_into_shell` | HIGH | A download (`curl`, `wget`...) is piped into a shell or interpreter, or substituted where its output is run: as the command (also behind `nohup`, `env`, `sudo`, `timeout` or `VAR=value`, by name or full path), by `eval`, by `sh -c` or `sh -ec`, or through `source <(...)` or `sh <(...)`. A download stored in a variable or passed as an argument is not |
| `decoded_into_shell` | HIGH | `base64 -d` (or base32) output is piped into a shell |
| `shell_network_redirect` | CRITICAL | A shell opens a network connection through `/dev/tcp` or `/dev/udp` |
| `preload_library` | CRITICAL | `/etc/ld.so.preload` lists a library: every program loads it. The file is read as glibc's loader reads it (see [Rootkit check](rootkit-check.md)), so a comment line it reads as names counts |
| `second_uid_0` | CRITICAL | An account other than `root` has UID 0 |

A crontab's command ends at its first `%` that is not escaped as `\%`, as
cron reads it. What follows is the command's input, with each further `%` a
new line. When the command is a shell with no script of its own (`sh %...`,
`sh -s ARGS %...`) and its input is not redirected (`sh < file`), that input
is its script, and is read for signs too. It is read as one script, as the
shell reads it: a quoted string or a here-document that spans its lines is
data, not commands.

Each sign is stored as its name and line number, never the line. An added or
changed entry with a sign is reported at the sign's severity, if that is
higher than its category's. A baseline taken before entries were read for
signs never reviewed them: `check` lists the entries that have one under
`suspicious` until you run `accept`.

A unit's `Exec` line is read word by word as systemd reads it: quotes may
start anywhere in a word, C escapes (`\x74`, `\164`, `\u0074`) are decoded,
inside quotes too, and then the specifiers that name a folder are put in:
`%T` is `/tmp` and `%V` is `/var/tmp`; for the system's units, `%S`, `%C`,
`%L`, `%E`, `%t` and `%h` are `/var/lib`, `/var/cache`, `/var/log`, `/etc`,
`/run` and `/root`. So `ExecStart=%T/.x/run` and `ExecStart=/\x74mp/.x/run`
both run from `/tmp`. Escapes give bytes, as in systemd: `\xc3\xa9` is `é`.
An escape systemd does not know (`\q`) stays as it is written, and the line
is still read, as systemd still runs it. A line with unbalanced quotes,
which systemd refuses, is read as it is written. The patterns (a download
piped into a shell, `eval "$(curl ...)"`) are matched against the words.

An autostart file's `Exec` value has its own escapes, which systemd's
autostart generator and GLib both decode before splitting it into words:
`\s` is a space, `\t` a tab, `\n` and `\r` break words, and `\\` is one
backslash. So `Exec=sh\s/tmp/payload` runs `/tmp/payload`. To the
generator a `\;` is a `;` inside a word; GLib refuses it. A value with any
other escape is refused by both launchers, and is read as it is written.

On this project's test machine, 775 legitimate files (every vendor systemd
unit, the init scripts, udev rules, cron jobs, shell startup files and shell
scripts in `/usr/bin` and `/usr/sbin`) showed no sign.

A udev rule line is read as udev reads it: `RUN` (with `=`, `+=` or `:=`),
`PROGRAM` and `IMPORT{program}` all run a program, a `\"` inside a value
is a quote, and a program named without a path runs from `/usr/lib/udev`.
A line udev cannot read is ignored, as udev ignores it.

## Every account's home

The `~/` locations above are your own home folder. Run as root, each one is
also read in every other account's home, as `/etc/passwd` gives it. Each such
entry is recorded under that account's name: `~alice/.ssh/authorized_keys`,
`~bob/.config/systemd/user/helper.service`. A key added to another account's
`authorized_keys`, or a user service dropped in their home, is reported like
one in root's.

* **Which homes.** Each account whose home is a real folder, once each. If
  two accounts share a folder, the one with the lower UID names it. Homes of
  `/`, `/nonexistent`, or folders under `/proc`, `/sys`, `/dev` or `/run`
  are not homes, and are skipped. So are account names that `useradd` would
  refuse. Service accounts with a real home, such as `postgres` in
  `/var/lib/postgresql`, are included: a key added there is just as much a
  way back in. `baseline` lists the homes it covered under `homes`.
* **An older baseline.** A baseline taken before this, or taken without
  root, never read the other homes. Their files are not reported as added.
  `check` lists them under `newly_watched`: each account, its home, how many
  entries it has, and the fingerprints of the SSH keys already there. Review
  those, then run `accept`. Until you do, changes in those homes are not
  compared.
* **Locations added in a newer version.** A baseline records the locations
  it was taken over (`watched`). When a newer version reads more of them, an
  entry already in a newly read location is new to the watch, not to the
  machine. It is not reported as added, so `disable_persistence` never moves
  it aside on the first pass after an upgrade. `check` lists it under
  `newly_watched_entries`, with any signs of an intruder's entry. Review
  those, then run `accept`. Until you do, changes there are not compared. A
  baseline from before `watched` was recorded counts as taken over the
  locations every version before it read.
* **A new account.** An account created after the baseline is reported as an
  added account, and the entries in its home as added.
* **Without root.** Other accounts' homes cannot be read. They are listed as
  a gap, and what the baseline recorded there is not reported as removed.
* **Response.** The [response engine](response-engine.md) joins a finding in
  `~alice/` to alice's other findings, such as her logins. With the
  `new-persistence-entry` playbook, [enforcement](enforcement.md) can disable
  an added entry in any account's home, and puts it back on undo.

## What is recorded

Only metadata is stored: a content digest, size, line count, mode, owner,
the [signs](#signs-of-an-intruders-entry) found (name and line number) and,
for links, the link target. Links are recorded, never followed. For SSH keys,
the key type, a SHA-256 fingerprint and the comment are stored, so a report
can name the new key. Each line is read as sshd reads it: a key, or options
and then a key, where a quoted option (`command="..."`) is never mistaken for
the key, and a line commented out with `#` holds no key, so putting it back
adds one. A key's type may be any name sshd reads, signature names too
(`rsa-sha2-512` for an RSA key), and must be the type the key itself holds:
sshd skips `ssh-rsa` before an Ed25519 key. Inside the key, the type is read
by any of its names, a short name in any case too (`rsa-sha2-256` or `RSA`
inside an `ssh-rsa` key). A line ends only at a newline: a form feed or
carriage return inside a quoted option does not end it. For accounts, the name, UID, GID, home folder and shell
are stored. File contents are never copied into the baseline or a report.

Locations the current user cannot read, such as `/etc/sudoers.d` for an
ordinary user, are listed under `gaps` rather than silently skipped. The
baseline file must be a regular file owned by you with mode 600. Links, FIFOs
and shared files are refused. Nothing on the system is changed or removed.

## Limits

* **Changes since the baseline only.** Persistence that was already present
  when the baseline was taken is part of the baseline, and reported only if it
  carries one of the signs above. An intruder's entry that looks ordinary,
  such as a service running a program installed under `/usr/local/bin`, is
  recorded like any other. Take the baseline on a freshly installed or
  otherwise trusted system.
* **Signs are read from the text.** A command built at run time (from
  variables or an encoded string) or run by another script the entry calls is
  not followed.
* **Updates change things.** Package updates change units, PAM files and
  setuid programs too. Review the report, then run `accept`.
* **Folder coverage.** Each file's first 4 MiB is read for signs and keys,
  and the file is hashed up to 256 MiB, so a line added past 4 MiB is still a
  change; past 256 MiB the size is compared too. A file longer than 4 MiB is
  listed under `gaps` with how many bytes were not read for signs: padding a
  crontab past the limit hides a line from the signs, not from the check
  (the same lesson as ARTEX #1605, 2026-12-16). The setuid scan stops
  after 400,000 files and says so. In one location, such as `/etc/cron.d/*`,
  only the first 2,000 entries by name are read; a location with more is
  listed under `gaps` with how many it held, since an entry added after the
  first 2,000 is not seen. Persistence outside these folders, such as
  a modified program or browser extensions, is not covered. Use
  [host security](host-security.md) for file integrity.
* **A root attacker can hide.** Someone with root can also edit the baseline,
  or hide from `/proc`. Keep a copy of the baseline off the machine, or send
  `--alert` summaries off it.
