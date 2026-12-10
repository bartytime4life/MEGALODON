# Hardening drift

The [hardening review](../megalodon/hardening_review.py) reads the machine's
protections once. Attackers who get in lower them so they can stay. They:
- turn process tracing back on;
- allow root over SSH;
- leave a way back to root that no account, service or setuid program shows.

These are ATT&CK T1562, T1548 and T1574. `megalodon hardening` records the
protections and reports what gets weaker.

```bash
sudo megalodon hardening baseline
```

```bash
sudo megalodon hardening check
```

```bash
sudo megalodon hardening accept
```

* **`baseline`** records three things in `~/.config/megalodon/hardening.json`
  (mode 600):
  - every hardening review check;
  - every file with a file capability;
  - the folders and programs on root's command search path that other
    accounts can write to.

  A file capability that is already a back door is reported at once. What is
  already exposed is listed under `exposures`, so you can fix it before
  accepting it as normal.
* **`check`** reports what got weaker, most severe first. It exits 1 on
  findings and 2 on an error.
* **`accept`** records the current state after review.

With `--alert`, findings also go to the
[off-machine alerts](off-machine-alerts.md). The [scheduler](scheduling.md)
runs the check hourly, and the [response engine](response-engine.md) reads it
on every pass.

## What is checked

* **The hardening review checks:**
  - kernel parameters such as `ptrace_scope`, `kptr_restrict`, ASLR, protected
    links and `suid_dumpable`;
  - the SSH daemon's root login, password and empty-password settings;
  - automatic updates, IP forwarding and listeners exposed beyond this machine.

  A check that goes from pass to review or fail, or from review to fail, is
  reported.
* **File capabilities.** A file capability lets anyone who runs a program use a
  privilege. `cap_setuid` on a copy of Python, Perl or a shell gives root to
  whoever runs it, and setuid searches do not see it.

  Every local file system is searched for files that carry the
  `security.capability` attribute. The root file system is always searched,
  including an overlay root as in containers. The search skips kernel views,
  container image layers, and network and FUSE mounts. Skipped network and
  FUSE mounts are listed as a gap; the kernel's own views (`/proc`, `/sys`,
  cgroups and the like) hold no such files and are not. Mounts are read
  from `/proc/self/mountinfo` as the kernel writes it: each line ends at a
  line feed, and a mount point keeps any other character it holds, such as
  a carriage return or a Unicode line separator. It stops after two million files or
  two minutes and reports a gap if it did. The folders programs run from
  (`/usr`, `/bin`, `/sbin`, the library folders, `/opt` and `/etc`) are
  searched first, then the temporary folders, `/var` and root's home, so a
  cut falls on bulk data in other homes.

  Each value is read as the kernel reads it. A value of a size its revision
  does not have, or of an unknown revision, grants nothing and is left out.
  So is a revision 3 value whose root ID is not 0. That is a user namespace's
  own, such as a rootless container's image layer in a home: the kernel gives
  it to no program run outside that namespace.
* **Root's command search path:**
  - **The search path.** It is read wherever something that runs as root
    gets one, and each finding says where:
    - **Logins and sudo:** the system default, `/etc/environment`,
      `ENV_SUPATH` in `/etc/login.defs`, and sudo's `secure_path` in
      `/etc/sudoers` and `/etc/sudoers.d`, wherever a `Defaults` line sets
      it: after other options, on a continued line, or bound to some users,
      hosts or commands (`Defaults:%admin`). As sudo does, a file in
      `/etc/sudoers.d` whose name has a dot or ends in `~` (a `.bak` or an
      editor's copy) is passed over. Every other file sudoers includes is
      read too: `@include FILE`, `@includedir FOLDER`, and `#include` or
      `#includedir` at the start of a line. A relative path is from the
      including file's folder, and `%h` is this machine's short host name.
      An indented `#include` is a comment to sudo, and to this check.
    - **Root's own shell files:** `~/.profile`, `~/.bash_profile`,
      `~/.bash_login`, `~/.bashrc`, `~/.zshenv`, `~/.zprofile` and `~/.zshrc`.
      PATH is read as bash reads these files: `PATH=` or `PATH+=` in any
      command of a line, also after `&&` or `then`
      (`[ -d ~/bin ] && PATH=~/bin:$PATH`), and the assignments `export`,
      `declare`, `typeset` and `readonly` make. `PATH=/x program` sets PATH
      for that program only, and is not root's. A setting is read whether or
      not its condition holds. Lines are joined, quoted and commented as bash
      joins them: a backslash at the end of a comment does not continue it,
      and `$'...'` is decoded. Only a newline ends a line and only a space or
      tab ends a word: a carriage return stays in its word, as in bash.
      `$HOME` and `~` are `/root`, and `$PATH` is the
      path already read. A part built from any other variable or a command
      (`$(...)` or backticks) is not known, and is left out; the known parts
      around it are still read.
    - **cron:** `PATH=` in `/etc/crontab`, `/etc/cron.d` and root's own
      crontab, read as cron reads a setting line. The name and the value may
      each be in quotes, with blanks around the `=`. A line that cron does not
      take for a setting, such as `PATH=` with nothing after it, is not read.
      `/etc/anacrontab`'s `PATH=` is read as anacron reads it: the value as
      written, with no quotes taken off.
    - **`/etc/login.defs`** is read as util-linux's `su` reads it:
      `ENV_SUPATH`, or `ENV_ROOTPATH` when that is not set, in any case and
      with or without quotes, the last line of a name winning.
      Only a newline ends a line, and only a space, tab, carriage return,
      form feed or vertical tab counts as a space: any other character,
      a carriage return included, stays in the value.
    - **Services:**
      - systemd's `DefaultEnvironment`, which every service gets, read as
        systemd's manager reads it: `/etc/systemd/system.conf`, then the
        `.conf` drop-ins in `system.conf.d` under `/etc`, `/run`,
        `/usr/local/lib` and `/usr/lib`, in name order. A drop-in whose name
        starts with a dot is not read. A drop-in in `/etc` hides one of the
        same name further on. Lines are put together as in a unit file, and
        only a setting in `[Manager]` counts. An empty `DefaultEnvironment=`
        empties the list, and a later `PATH` replaces an earlier one. A section
        header stops the reading there, and no later file is read, if it has
        no `]` or its name holds a control character (a tab too), a quote, a
        backslash, DEL or a byte that is not UTF-8.
      - The `PATH` each service that runs as root sets itself in
        `Environment=`, or in a file its `EnvironmentFile=` names. As in
        systemd, a `PATH` from such a file wins over `Environment=`, wherever
        the two lines are. Unit files are read where systemd reads them, `/etc`
        first, and their drop-ins in order: the unit's own, its template's for
        an instance (`worker@.service.d` for `worker@blue.service`), those for a
        prefix of its name before any `@` (`web-.service.d` for `web-api.service`)
        and `service.d`, which every service reads. A masked unit (linked to
        `/dev/null`, or empty) is skipped. A service with `User=` another account, or `DynamicUser=`,
        does not run as root and is skipped.
      - `Environment=` and `DefaultEnvironment=` are read as systemd reads
        them: quotes may start anywhere in a word, and C escapes are decoded,
        inside quotes too. `PATH=/usr/bin\x3a/opt/x` is two folders. An
        escape systemd does not know, or unbalanced quotes, end the line: the
        assignments before it still count, as in systemd. So does systemd's
        rule that leaves out an assignment whose value is not valid UTF-8
        (`\x80`, `\uD800`).
      - In a unit file, `%h` is `/root`. A part with any other specifier, or
        with one in an environment file, is left out.
    - **`/etc/environment`** is read as pam_env reads it: `export ` and
      either kind of quote are allowed, a space before the `=` is not, and
      `#` starts a comment even inside quotes. A line ending in `\` goes on
      to the next one. A blank line, or one that starts with `#`, is passed
      over and does not end a line that goes on. A comment ends a line even
      after a `\`. Only a newline ends a line: a carriage return stays in
      the value, as pam_env keeps it, and a `\` before one does not go on.
  - **Folders.** Each folder on the path, and every folder above it, is checked
    for whether an account other than root can write to it. That includes an
    access ACL entry (`setfacl -m u:bob:rwx`), read as Linux checks it: only
    while the group bits, the ACL's mask, allow writing, and then the owning
    group's own entry, not the group bits, says whether that group can write.
    A folder that is a symlink is checked both ways: up from its own path, and
    up from where it leads. Whatever lands
    there, root runs.
  - **Sticky folders above the path.** A folder above a path folder, such as
    `/var/tmp`, is not reported in one case. It must have the sticky bit and
    be owned by root, and the folder below it on the way down must exist, be
    owned by root and be a real folder, not a link. Then no other account can
    rename or remove that folder to swap in its own. Otherwise the sticky
    folder is reported. A folder that does not exist yet can be created
    there, one another account owns can be moved, and a link may lead
    through links another account owns and can repoint. A sticky folder that is itself on the path is
    always reported: anyone can still add a program to it.
  - **Programs.** So is each program in those folders.
  - **Relative entries.** An empty or relative entry (`.`) makes root run
    programs from whatever folder it is in.

## What is reported

| Rule | Severity | When |
| --- | --- | --- |
| `FILE_CAPABILITY_BACKDOOR` | CRITICAL | A shell, script interpreter, or program in a temporary or home folder holds a capability that leads to root: `cap_setuid`, `cap_setgid`, `cap_dac_override`, `cap_dac_read_search`, `cap_chown`, `cap_fowner`, `cap_sys_admin`, `cap_sys_ptrace`, `cap_sys_module`, `cap_sys_rawio`, `cap_setfcap` or `cap_bpf`. Reported at baseline time too. |
| `PATH_FOLDER_WRITABLE` | CRITICAL when everyone can write, HIGH otherwise | A folder on root's search path, or one above it, became writable by another account, or by more of them: by everyone, or by an account other than the one that could before |
| `PROGRAM_WRITABLE` | CRITICAL when everyone can write, HIGH otherwise | A program on root's search path became changeable by another account, or by more of them, as for folders |
| `PATH_HAS_RELATIVE_ENTRY` | HIGH | Root's search path gained an empty or relative entry |
| `FILE_CAPABILITY_ADDED` | HIGH | Another program gained a capability that leads to root |
| `HARDENING_WEAKENED` | HIGH for kernel and SSH protections, MEDIUM for updates and network settings | A hardening review check got worse |
| `HARDENING_EVIDENCE_GAP` | MEDIUM | A previously usable automatic-update observation became unknown, or the automatic-update assessment method changed; investigate evidence rather than claiming confirmed weakening |
| `FILE_CAPABILITY_CHANGED` | MEDIUM | A program gained another capability, such as `cap_net_raw`, or a permitted one was switched on (`+p` to `+ep`) |

The **hardening-drift** response playbook covers the HIGH and CRITICAL rules.
It collects evidence and notifies you. Settings and permissions are the
administrator's to put back.

## Limits

* **Live values only.** Settings changed at runtime and changed back between
  checks are not seen.
* **cron as Debian's reads it.** A `PATH=` line in a crontab is read as
  Debian's cron 3.0pl1 reads a setting line. The name and the value may each
  be in quotes, with blanks around the `=`. A line that cron does not take for
  a setting, such as `PATH=` with nothing after it, is not read. cron then
  skips that whole file, but the file's other `PATH` lines are still read.
  Only a newline ends a line, in a crontab and in anacron's table: a carriage
  return or form feed stays in the value, as cron and anacron keep it.
  Other crons, such as cronie, were not checked.
* **Root's search paths only.** Other accounts' paths, and those of
  services that run as another account, are not read: a folder an account
  can write to on its own path gives it nothing it does not have. A path set
  at run time, by a script that a service or job starts, is not seen
  either.
  `DynamicUser=` is read as systemd reads it: `y` and `t` are yes too, a
  later `DynamicUser=no`, as in a drop-in, runs the service as root again,
  and a value systemd cannot read is ignored. With `User=root`, or in a unit
  named `root.service`, it still runs as root: systemd uses an account of
  that name that is already there.
* **One search per run.** The capability search runs every check, at the
  scheduler's low CPU and I/O priority. A machine with many millions of files
  is searched only in part, and the report says so.
* **Root is needed** to read every folder. Without it, folders it cannot open
  are skipped.

Automatic-update assessment method changes require baseline compatibility review. Legacy baselines are preserved; they are not silently accepted or rewritten. An unknown observation is reported separately from a confirmed weakening and carries no new response authority.
