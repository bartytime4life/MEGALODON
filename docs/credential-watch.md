# Credential access watch

Info-stealers are the most common malware on desktops and developer
machines. They read:
- SSH keys;
- browser password and cookie stores;
- cloud and developer tokens;
- keyrings and cryptocurrency wallets;
- logins of AI tools, such as Claude Code and Codex;
- password managers;
- saved logins of Discord, Telegram, Slack, Signal, FileZilla and Thunderbird.

Then they ship it all out within seconds (ATT&CK T1552, T1555, T1539).
[Canaries](host-tripwires.md) catch reads of decoys. `megalodon credentials`
watches the real files and reports which program opened them.

```bash
sudo megalodon credentials watch
```

```bash
megalodon credentials check
```

* **`watch`** reports each unexpected open as a JSON line, as it happens.
  With `--respond`, it decides each finding itself, at once, and runs
  [enforcement](enforcement.md) before it reads the next event, so the
  process it names can be paused while it still runs. What was decided and
  done is written to standard error as one `megalodon: response {...}`
  line. The scheduled `megalodon-credentials` job runs it this way, with the
  exec trace below:

  ```bash
  sudo megalodon credentials watch --respond --trace-execs
  ```

  The five-minute response pass still reads `check`. The same process is
  decided only once, whichever sees it first. Enforcement acts only when its
  policy is on and lists the action and the playbook.

  As root it uses the kernel's file-access notifications (fanotify), which
  name the process behind every open. It also follows the kernel's process
  events, so a reader that exits at once can still be named. Without root
  it uses inotify, which sees the open but not the process. A program is
  named only if it still holds the file open when the open is handled.
* **`check`** reports programs holding credential files open right now, and
  exits 1 on findings. The response engine runs it on every pass.
* **`allow PROGRAM [--category ssh|browser|cloud|ai|passwords|keyring|wallet|ftp|discord|telegram|slack|signal|mail|system|any]`**
  records, after review, a program that may read credentials, such as a
  backup tool. Name it by its full path, as `check` reports it
  (`/usr/bin/ssh`, or `"/usr/bin/node /opt/app/sync.js"` for a script): a
  bare name such as `firefox` would never match, so it is refused. The allow list is
  `~/.config/megalodon/credential-allow.json` (mode 600), and the
  [tamper check](tamper-detection.md) watches it. Some apps unpack a helper
  script to a new temporary folder each run, such as
  `/usr/lib/chatgpt/resources/cua_node/bin/node /tmp/.tmp9JfGw3/trusted-worker.js`.
  For those, a `*` may stand for that one folder name:
  `allow '/usr/lib/chatgpt/resources/cua_node/bin/node /tmp/*/trusted-worker.js'`.
  The program and the file name must still match, and a `*` anywhere else,
  such as in the program, the script's file name (`/tmp/app/*.js`) or a folder
  further down, is refused, and one written into the file by hand is ignored. The [security report](security-report.md)
  suggests this form when it fits.

As root, every user's home is watched (UID 0 and 1000 and up). Otherwise,
only your own is. A credential that is a symbolic link, such as a key linked
from a secrets folder, is reported under its own name. Credential folders and
files created after the watch started, such as a first `aws configure` or a
new browser profile, are picked up within 30 seconds, and so are ones
deleted and made again (`rm -rf ~/.aws`, then `aws configure`). With `--alert`, findings also go to the
[off-machine alerts](off-machine-alerts.md). The contents of the files are
never read.

### Naming readers gone at once: `watch --trace-execs`

```bash
sudo megalodon credentials watch --trace-execs
```

File-access notifications give the process ID of every open, but the watch
reads the program from `/proc` only when it handles the open. A reader that
starts, opens a key and exits within microseconds is gone by then, and so
is a burst of quick readers that outruns the watch. With `--trace-execs`,
the watch loads two small eBPF programs that remember every program as the
kernel starts it, so these are named too. On this machine, 300 copies of a
small reader started at once from a hidden temporary folder were all
`unattributed` without it, and all named with it.

* **How.** One program is attached to the kernel's `sched_process_exec`
  tracepoint, and runs in each new program as its exec completes. It records
  the process and parent IDs, the user and group, the command name, the
  start time and the start of the command line (512 bytes), and the paths
  of the executable and the working folder, up to nine names each, with the
  mount each is on. It also records the account that logged in and the login
  session, used by [`commands record --trace-execs`](command-log.md#programs-gone-at-once-record---trace-execs),
  and the mount namespace, the executable's inode and the control groups, which
  [`containers watch`](container-watch.md#escapes-as-they-start-containers-watch)
  uses. The other, on `sched_process_fork`, records each new
  process and its parent, so a worker that forks without exec is named as
  its parent's program. New threads are skipped in the kernel.
* **Which record.** A process still running when its open is handled is
  read from `/proc`, as before. Once it is gone, the kernel's record of its
  exec is used as it is. By the time the trace is read, the process may run
  another program: a parent that forked a reader can run an expected reader
  such as `curl` straight after. So `/proc` adds only whether the same file
  was deleted since. A reused process ID is told apart by its start time,
  and a parent from before the watch is read from `/proc` once, unless it
  runs another program later in the same batch of records. A finding named
  this way has
  `evidence.traced` (the parent's process ID, the user ID and the command
  name, or `forked` and the parent for a forked worker). The statistics the
  watch prints when it stops count these as `named_after_exit`.
* **Paths.** A path is rebuilt from its names and its mount, as
  [`egress watch --trace-connects`](egress-watch.md) does. A path seen only
  in part (`…/.x/agent`: more than nine names, a name of 63 bytes or more
  that may have been cut short, or on a mount of another mount namespace,
  such as a container's) is completed from `/proc` while the process still
  runs the same file, by its inode. Codex from npm has thirteen names. If the
  process is gone, the path is reported as it is, as a program that is not an
  expected reader. A program run from memory is
  named `/memfd:NAME`, as `/proc` names it. A script run by a relative name
  (`python3 steal.py`) is found through the traced working folder.
* **What it changes.** Like `--trace-connects`, this changes the running
  kernel: the programs only read, nothing on disk is changed, and they are
  removed when the watch stops, however it stops. It needs root and
  file-access notifications, a kernel built with BTF and BPF ring buffers
  (Linux 5.8 or later), on x86-64 or arm64. Where it cannot be loaded, the
  watch says why on standard error and goes on without it. The programs are
  generated by MEGALODON at start, with field offsets from the running
  kernel's own type information, and declare the license "Dual BSD/GPL".
* **Cost.** The kernel runs one program on every exec and one on every fork
  on the machine. Each exec writes a record of about 3.3 KiB and each fork
  one of 24 bytes into an 8 MiB ring buffer, which the watch empties as they
  arrive and reads each new program's `/proc` entry once. If programs start
  faster than that, the kernel drops records, and those readers are named as
  they were without the trace. The programs count the records dropped, and
  the statistics printed when the watch stops show them as `trace_dropped`.

## What is watched, and who may read it

| Kind | Files | Expected readers |
| --- | --- | --- |
| ssh | `~/.ssh/id_*` and other private keys (not `.pub`) | `ssh`, `ssh-add`, `ssh-agent`, `ssh-keygen`, `sshd`, key agents. Not `scp` or `sftp` (below) |
| browser | Firefox `logins.json`, `logins.db`, `key4.db`, `cookies.sqlite`, in `~/.mozilla` and, for profiles made by Firefox 147 or later, `~/.config/mozilla`; Chrome, Chromium, Brave, Edge, Vivaldi and Opera `Login Data`, `Cookies`, `Web Data`, `Local State`; the storage of ten wallet extensions in those Chromium browsers (below); the same stores of the Firefox and Chromium snaps under `~/snap` and of Flatpak browsers under `~/.var/app` | the browsers themselves |
| cloud | `~/.aws`, gcloud and Azure tokens, `~/.kube/config`, `~/.docker/config.json`, `~/.git-credentials`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`, `gh`, Terraform and Vault tokens, rclone's settings, Cargo's and Podman's logins | each file its own tools (below) |
| ai | the logins of Claude Code, Codex, Gemini CLI and GitHub Copilot CLI | each file its own tool (below) |
| passwords | KeePass databases (`.kdbx`) in your home folder, `Documents` and `Desktop`; the `pass` store; Bitwarden's data, for its app and its command line | KeePassXC and KeePass 2; `pass`, `gpg` and `git`; Bitwarden |
| keyring | GNOME keyrings, GnuPG private keys, KWallet | the keyring daemons, `gpg`, `pass`, KeePassXC |
| wallet | Bitcoin, Electrum, Ethereum keystores, Exodus, Atomic, Solana's `id.json` | the wallets themselves |
| ftp | FileZilla's `sitemanager.xml` (saved sites) and `recentservers.xml` | `filezilla` |
| discord | The `Local Storage` of Discord, Discord Canary and Discord PTB, which holds the sign-in token | Discord |
| telegram | Telegram Desktop's `tdata` keys and account folders, for every signed-in account | `telegram-desktop`, `Telegram` |
| slack | Slack's cookies and `Local Storage` | Slack |
| signal | Signal's `config.json`, which holds or protects the key of the messages, and the message store | Signal |
| mail | Thunderbird `logins.json`, `logins.db`, `key4.db` | `thunderbird` |
| system | `/etc/shadow`, `/etc/gshadow`, their backups, `/etc/security/opasswd`, SSH host keys; WireGuard tunnels; saved Wi-Fi passwords | `sshd`, `login`, `passwd`, `su`, `sudo`, PAM helpers, account tools, `cron`, display managers, `dpkg`; `wg-quick` for tunnels; NetworkManager and Netplan for Wi-Fi |

**Each tool only with its own logins.** `curl`, `aws` and `scp` send any file
anywhere they are told to. So a cloud or developer login has its own readers:

| File | Expected readers |
| --- | --- |
| `~/.aws` | `aws`, `terraform` |
| `~/.config/gcloud` | `gcloud`, `gsutil`, `bq`; `terraform` for the application login |
| `~/.azure` | `az` |
| `~/.kube/config` | `kubectl`, `helm`, `k9s`, `kubelogin`, `terraform`; `aws`, `gcloud` and `az`, which write it |
| `~/.docker/config.json` | `docker`, `podman`, `helm`, `terraform`; `gcloud`, which writes it |
| `~/.git-credentials` | `git` |
| `~/.netrc` | `curl`, `wget`, `ftp`, `lftp`, Git's download helper, `pip`, `twine`, `terraform` |
| `~/.npmrc` | `npm`, `npx`, `yarn`, `pnpm` |
| `~/.pypirc` | `twine` |
| `~/.config/gh/hosts.yml` | `gh` |
| `~/.terraform.d/credentials.tfrc.json` | `terraform` |
| `~/.vault-token` | `vault` |
| `~/.config/rclone/rclone.conf` | `rclone` |
| `~/.cargo/credentials.toml` | `cargo` |
| `~/.config/containers/auth.json` and its copy in `/run/user` | `podman`, `buildah`, `skopeo` |
| `~/.claude/.credentials.json` | Claude Code |
| `~/.codex/auth.json` | Codex |
| `~/.gemini/oauth_creds.json`, `gemini-credentials.json`, `mcp-oauth-tokens.json` | Gemini CLI |
| `~/.copilot/config.json` | GitHub Copilot CLI |

`scp` and `sftp` are not expected readers of an SSH key. They start `ssh` to
sign in, and open a key themselves only when it is the file being copied. This
was seen by running both under `strace` with OpenSSH 9.6. If you copy a key to
another computer on purpose, that is reported.

Before January 2, 2027 every tool in this table was trusted with every file in
it. On 45 made-up opens, labelled before the change:

| | Before | Now |
| --- | --- | --- |
| Thefts with a trusted tool that are reported | 0 of 14 | 12 of 14 |
| Ordinary opens that are reported | 2 of 31 | 0 of 31 |

The two thefts still missed are a tool sending its own login. The two false
alarms were Git and `ftp` reading `~/.netrc`. Of the 31 ordinary opens, 20 were
seen when the real tool ran in an Ubuntu 24.04 container. The others follow
what the tools' makers describe.

The logins of AI tools, password managers and the other apps were added the same
day, with 67 more made-up opens. All behave as labelled: 49 are silent and 18
are reported. Two of the silent ones are thefts it is known to miss: a tool
sending its own login, and malware in the place of an AI tool. In a container,
nine real programs opened their own files with the watch and its exec trace
running as root: Claude Code, Codex, Copilot CLI, rclone, Podman, Skopeo,
KeePassXC's and Bitwarden's command lines and `wg-quick`. At first Codex and
`wg-quick` were each reported once, which was fixed, and then none was. A
made-up thief was reported for all 13 files it opened.

The account tools include `newgrp` (and `sg`, a link to it), which opens
`/etc/gshadow` and `/etc/shadow` to check a group's password, and
`systemd-sysusers`, which rewrites both when a package adds a system user.

The ClamAV virus scanners (`clamscan`, `clamdscan`, `clamd`, `clamonacc`)
are expected readers of every kind: they open every file to scan it, and keep
or send nothing of it. Without this, a scan of the home folders was reported
as a CRITICAL sweep.

**Wallet extensions.** MetaMask, Phantom, Rabby, Keplr, Trust Wallet, Coinbase
Wallet, OKX Wallet, TronLink, Binance Wallet and Ronin Wallet, by the ID in
their Chrome Web Store pages (and MetaMask's in Edge Add-ons). Their storage is
part of the browser's profile, so it counts as a `browser` store: the browser
may open it, and a backup of one profile is not a sweep. The finding still
names the extension.

**Flatpak apps.** The same apps installed as Flatpaks are watched too, under
`~/.var/app`. An app's program is always `/app/...` inside its sandbox, and
anyone can make a sandbox, so that path alone is never trusted. An app may read
its own folder only when the running program is the very file Flatpak installed
in `/var/lib/flatpak`, where only root can write. Findings name the program by
that file, with the version written as `active`, so a program you allow stays
allowed after an update.

**Discord in your home folder.** Since 2026 Discord installs itself in
`~/.config/discord/app-VERSION`. That `Discord` program may read the token in
its own folder, and nothing else.

**AI tools in your home folder.** Claude Code, Codex, Gemini CLI and Copilot CLI
are often installed there, and they open their login and call their service all
day. Each may read its own login, and no other file, from the exact places its
installer uses:

| Tool | Places in the home folder |
| --- | --- |
| Claude Code | `~/.local/share/claude/versions`, npm, and its VS Code extension |
| Codex | `~/.codex/packages/standalone/releases`, npm |
| Gemini CLI, Copilot CLI, Bitwarden's command line | npm |
| Cargo | `~/.rustup/toolchains` |
| Solana | `~/.local/share/solana/install/releases` |

"npm" means the tool's own package under `~/.nvm/versions/node`,
`~/.npm-global` or `~/.local`. **The cost:** anything running as you can write
to those places. A hostile program that replaces the tool there is not seen when
it reads that one login. The rest of the home folder is trusted with nothing.

These tools also update themselves while they are open. That deletes the running
program, which is otherwise a sign of a dropped tool. An AI tool is judged by
the place it was started from, for its own login only.

**Saved Wi-Fi passwords.** Ubuntu 23.10 and later keep them in
`/etc/netplan/90-NM-….yaml`, with a copy in `/run/NetworkManager`, and not in
`/etc/NetworkManager`. All three are watched.

An expected reader counts only when the program (and its script, for an
interpreter) is installed where packages put programs: `/usr`, `/bin`,
`/sbin`, `/lib`, `/opt` or `/snap`. A program called `ssh` (or `clamscan`) in
a home folder or `/tmp` is not `ssh`. Nor is a path through `..`:
`/home/u/link/../../../usr/bin/aws` is not `/usr/bin/aws` when the link leads
elsewhere, and a script named so that it ends in a temporary folder is a
dropped tool.

## What is reported

| Rule | Severity | When |
| --- | --- | --- |
| `CREDENTIAL_SWEEP` | CRITICAL | One process opened credentials of two or more kinds within 2 minutes, as an info-stealer does |
| `CREDENTIAL_READ_BY_DROPPED_TOOL` | CRITICAL | A program run from a temporary folder, a deleted file or memory, or a script in a temporary folder, opened a credential file |
| `CREDENTIAL_READ` | HIGH | Any other program that is not an expected reader opened a credential file |

The same program and file are reported once an hour. A wallet, Discord or
Telegram store that is a folder of files counts as one file. Each finding
names the program, its process ID with start time, its command line and the
file.

## Read, then sent

<picture>
  <source media="(max-width: 600px)" srcset="../assets/docs/features/password-theft-narrow.svg">
  <img src="../assets/docs/features/password-theft.svg" alt="Four steps. A program reads a password file. The same program connects out within ten minutes. One alert names the program, the file and the address. You decide, because nothing is blocked." width="1200">
</picture>

A password stealer reads the files and uploads them within seconds.
`CREDENTIAL_THEN_UPLOAD` is raised when one process does both: it opens a
credential file it is not expected to read, and has a connection to a public
address at that time or within 10 minutes after. It is also raised, as HIGH,
when one program reads and another that works with it connects
([below](#one-program-reads-another-sends)).

* **Two watches, one finding.** This watch sees the read and the
  [egress watch](egress-watch.md) sees the connection, so both must run. The
  scheduled `megalodon-credentials` and `megalodon-egress` jobs are enough.
  The egress watch raises the finding. It does so for programs in its learned
  or allowed list too, which it is otherwise silent about.
* **How they share it.** Each watch keeps one small file of its own in
  `~/.local/state/megalodon/credential-reads` (folder mode 700, files mode
  600). It holds process IDs, start times, program names and file paths, never
  a file's contents. Reads older than 10 minutes are dropped.
* **The same process** means the same process ID and start time, so a later
  process that was given the same ID is not blamed.
* **When one is not running**, nothing can be joined, and that is said: the
  egress watch writes a line on standard error when the credential watch stops
  or starts, this watch writes one at its start, and `egress check` lists it
  under `coverage_scope`. A missing watch is never reported as nothing found.

| Severity | When |
| --- | --- |
| CRITICAL | The address was looked up as a listed upload service, or the program runs from a temporary folder, a deleted file or memory |
| HIGH | Any other public address, and every pair of programs |

The listed services are Discord (`discord.com` and its older `discordapp.com`),
gofile.io and catbox.moe, all
[reported in one stealer](https://threatmon.io/amcastealer-chrome-app-bound-encryption-bypass/),
and `api.telegram.org`, the name
[every Telegram bot](https://core.telegram.org/bots/api) is reached by.
Ordinary people use them too. The name alone raises nothing.

If it is your own backup or sync tool, `credentials allow PROGRAM` silences it.
`egress allow` does not.

**What it misses, or sees only in part:**

* **Two programs that share less than a pipe or a parent and child.** A copy
  through a file (`cat key > /tmp/x; curl -T /tmp/x ...`), `curl -d "$(cat key)"`
  and a program of its own in between are not joined. The read alone is still
  reported.
* **Very short connections.** One that opens and closes between two scans is
  joined only with `egress watch --trace-connects`, and only if the process
  could still be read as it connected.
* **Hostile code inside the browser**, such as a malicious extension, or a
  debugger attached to it. The browser is an expected reader.
* **Which Discord webhook, and what was sent.** Only the name `discord.com`
  can be seen. A connection is not proof that the file was in it.
* **Names asked for over encrypted DNS, or before the watch started**, unless
  the TLS server name shows them. The finding is then HIGH, not CRITICAL.
  Names need root.
* **A copy to your own network**, and data hidden in name lookups, which
  [other rules](threat-detection.md) cover.

For one process, it was tested on 25 made-up cases, labelled before the rule was
written. All 25 behave as labelled, including three thefts it is known to miss.
That says nothing about how often it is right on a real computer.

### One program reads, another sends

`cat ~/.ssh/id_ed25519 | curl -T - ...` splits the theft in two. Two programs are
joined only when one of these ties them, both known by process ID and start time
and within the same 10 minutes:

* **A pipeline.** What the reader writes leads, through its pipes, to the program
  that connects. In `tar | gzip | curl`, gzip in the middle is followed.
* **Parent and child.** The reader started the program that connects, or was
  started by it. The `sh -c` that Python, Node and others use to run a command is
  looked through.

They are never joined for sharing a terminal, a login, an account or only the
program that started them. A file read in a terminal says nothing about what is
typed there next. When a reader ends before its pipe can be seen, it is joined
only with a program that the same shell started within a tenth of a second and
that reads from a pipe of its own. Two short pipelines in one script can then be
taken for one.

The finding says which program read, which one sent and what ties them. **A
connection does not prove what was in it.** A pair is always HIGH. Evidence is
saved and you are told. Nothing is paused or blocked.

**Measured with real programs.** Both watches ran as root in a container, as the
scheduled jobs run them, with made-up logins and servers on made-up public
addresses:

| What ran | Runs | Joined |
| --- | --- | --- |
| 14 ordinary jobs, listed below | 68 | 0 |
| Three backups of the home folder to another computer: `rsync`, `tar` into `ssh`, Borg | 28 | 28 |
| `cat` into `curl`, `tar` into `gzip` into `curl`, `base64` into `curl` in a script | 36 | 36 |
| Python or Node reads, then runs `curl` | 58 | 57 |
| Node runs `cat` and sends it itself | 12 | 12 |
| `curl -d "$(cat key)"`, which the shell passes on | 12 | 0, a known miss |
| `cat` into a file, then `curl` sends the file | 12 | 0, a known miss |

The ordinary jobs: an npm install with an install script, a pip install with a saved login,
`git push` over http and over SSH, two deploy scripts that send, two that first
look into a login file with `awk` or `jq`, four backups to a local disk followed
by a ping, `ssh-copy-id` with `scp`, and a key read in a terminal before a
`git push`. The one theft that was missed did not happen again in 34 more runs, and
its cause is not known.

The backups in the second row copy the whole home folder, with its keys, to
another computer. That is ordinary, and it is exactly what the rule describes. If
it is your backup, `credentials allow` its reading program (`tar`, `rsync` or
`borg`), and both the read and the pair are silent. On 33 made-up cases, 27 of
them labelled before the code, all behave as labelled. Three of those are thefts
it is known to miss. None of this says how often it is right on a real computer.

## Response

* **credentials-then-upload** covers `CREDENTIAL_THEN_UPLOAD`. It plans to
  collect evidence and notify you. It never pauses a program or blocks an
  address. A response policy written before this rule does not have this
  playbook: the alert still reaches you, but no evidence is saved for it until
  you add it. `megalodon respond missing --toml` prints what to append.
* **credential-theft** covers `CREDENTIAL_SWEEP` and
  `CREDENTIAL_READ_BY_DROPPED_TOOL`. It plans to collect evidence, suspend
  that process and notify you.
* **credential-read** covers `CREDENTIAL_READ`. It plans to collect evidence
  and notify you, because backups and migrations also read credentials.

## Limits

* **Root sees everything.** Without root, only your own home is watched,
  and a reader that closes the file before it is noticed goes unnamed. The
  watch counts these as `unattributed` in the statistics it prints when it
  stops.
* **Very short readers.** Even as root, a program that opens a file and
  exits within microseconds can finish before it is identified, and is
  counted as `unattributed`, unless the watch runs with `--trace-execs`.
  With it, a reader is unnamed only if its records were dropped, or it
  started before the watch did.
* **A tool sending its own login.** `curl` may read `~/.netrc` to sign in, and
  `curl -T ~/.netrc` opens the same file, so it is not reported. Nor is
  `aws s3 cp ~/.aws/credentials`. Terraform may read the most files, because
  its settings can point at each of them.
* **Less common pairs are reported.** `gcloud storage` or `gsutil` reading AWS
  keys for an S3 bucket is one. Allow the program after review.
* **A known program loading hostile code**, such as a browser extension or a
  malicious package run by `npm`, reads as that program and is not
  reported.
* **Copies made earlier.** Credentials copied elsewhere before the watch
  started, or read through a backup, are not covered.
* **MEGALODON's own evidence collection and your backup tools** appear as
  readers. Allow them after review.
* **Apps run from your home folder**, such as the Telegram download from
  telegram.org or an app installed with `flatpak install --user`, are reported
  when they open their own files, because you (and so any malware you run) can
  replace them. Allow them after review. Discord's own folder is the one
  exception, and a hostile program put there under Discord's name is not seen.
* **Wallet extensions in Firefox** are not watched: Firefox stores them under
  a random ID that differs on each computer. Neither are other wallets, or the
  ten above when installed from another store under another ID.
* **Not watched on purpose.** `.env` files: programs open those all day, so a
  theft would be one line among hundreds. The Hugging Face token
  (`~/.cache/huggingface/token`): a two-line Python script that downloaded a
  model opened it, as every program using that library does, so nothing tells a
  thief apart. The Anthropic profiles in `~/.config/anthropic`, for the same
  reason. KeePass databases in other folders, a synced folder included, because
  the disk is not searched and the sync program reads them all day. Wi-Fi
  passwords kept by `iwd` or `wpa_supplicant`.
* **Logins kept in the desktop keyring.** Codex, Copilot and Gemini can keep
  theirs there. Then the `keyring` kind covers the file, and asking the running
  keyring for a password opens no file.
* **Folders moved by a setting**, such as `CLAUDE_CONFIG_DIR`, `CODEX_HOME` or
  `PASSWORD_STORE_DIR`, are not followed.
* **Other ways to install an AI tool**, such as Homebrew, `fnm`, or the Codex
  extension of VS Code, are reported when the tool opens its login. Allow the
  program after review. For an extension, do that again after each update,
  because its path holds the version.
* **`pass cp`** is reported, because it runs `cp`.
* **Buildah without root** is reported when it reads its login, under the name
  `/`. It starts itself again from a copy that has no path, so it cannot be told
  from a program that hides where it is. Do not allow `/`.
* **Where the paths come from.** Seen on a real run: Firefox 162's new
  folder and `logins.db`, FileZilla 3.66's folder, Chromium's extension storage
  and a Flatpak sandbox (a made-up app, Flatpak 1.14.6). Taken from
  published descriptions and not yet seen on a real install: the Discord,
  Telegram and Thunderbird folders, and their snap and Flatpak copies.
  For the files added on January 2, 2027, seen when the real tool ran in an
  Ubuntu 24.04 container: Claude Code 2.1.358, Codex 0.180.0, Copilot CLI
  1.0.129, rclone, Podman, Buildah as root, Skopeo, `pass`, KeePassXC's command line,
  Bitwarden's command line, `wg-quick`, NetworkManager 1.46 and Netplan. Gemini
  CLI 0.74.1 names its files in its own code, but did not start there. From the
  makers' documents: Vault, Cargo, Solana, the Bitwarden app, and where Claude
  Code and Codex install themselves. **Not confirmed by either:** Slack's folder
  on Linux, and the snap and Flatpak copies of Slack and Signal. Signal's folder
  comes from users' descriptions, and the VS Code extension's from a bug
  report.
