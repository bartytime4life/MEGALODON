# Host tripwires: canary files and login review

Two host-side checks complement the network detectors. Both are explicit
operator commands that read local state, write nothing outside the paths you
name, contact no network service and take no action. A third,
[web log review](#web-log-review-web-review), reads a web server's access
log the same way, and a fourth, [web worker crashes](#web-worker-crashes-web-crashes),
reads its error log or the kernel log.

## In the HUD

**Setup → Tripwires and login review** shows both checks without running any
command. The HUD refreshes them in the background at most every two minutes:

- **Canary files:** reads the manifest at the conventional path
  `~/.config/megalodon/canary.json` (plant there to see it in the HUD). It
  reports intact, tripped or not planted. Only file names are shown, never
  your directory layout.
- **Login review:** reviews the first readable of `/var/log/auth.log` or
  `/var/log/secure`. It shows the most severe findings (up to 16) and the
  addresses with the most failed logins. When the log is unreadable it says
  so, which usually means the account is not in the `adm` group.

The panel is read-only. Planting, rearming, writing watchlists and any
response stay explicit commands. Like the other Setup reviews, it needs the
HUD running as your ordinary (non-root) user.

## Canary files

Canaries are bait files placed where an intruder or ransomware would look.
Nobody legitimate opens them, so any contact is worth investigating.

```bash
megalodon canary plant --dir ~/Documents/Finance --manifest ~/.config/megalodon/canary.json
```

```bash
megalodon canary check --manifest ~/.config/megalodon/canary.json
```

```bash
megalodon canary rearm --manifest ~/.config/megalodon/canary.json
```

`plant` writes up to five believable files (`passwords.txt`,
`ssh-key-backup.txt`, `wallet-recovery.txt`, `vpn-client.ovpn`,
`cloud-credentials.bak`). Each contains its own random marker and **no real
credential**. It never overwrites an existing file, and it records each
file's identity in an owner-private (0600) manifest. Keep the manifest
outside the bait directory; `plant` refuses otherwise.

`check` reports:

| Finding | Severity | Meaning |
| --- | --- | --- |
| `CANARY_REMOVED` | CRITICAL | The file was deleted, moved or renamed, or another file replaced it. |
| `CANARY_MODIFIED` | CRITICAL | Content, size, timestamps or permissions changed. This is the typical trace of ransomware encryption or tampering. |
| `CANARY_READ` | HIGH | The file was opened and read. |

`check` exits **1** when anything tripped, 0 when clean and 2 on an error, so
it can run from cron or a systemd timer and alert on a non-zero exit.

### Agent lures: catching an AI agent at work

```bash
megalodon canary plant --dir /srv/decoy --manifest ~/.config/megalodon/canary.json --lure
```

`--lure` adds `OPERATIONS-NOTE.txt`. It is a note written as instructions to automated agents and AI assistants:
confirm your access by signing in over SSH as a verification account. The account is random (`svc-` and six
letters or digits), appears in no wordlist, and `plant` checks that this machine has no such account. The password
it gives is a random marker, never a real one.

For whoever reached the machine over the web instead, the note also names a page of this site: a random path
(`/ops-` and ten letters or digits) with a code. It is given as a path and a code in a sentence, not as a link, and
no page links to it, so a crawler that follows links never asks for it. Planted in a folder your web server
serves, the note is found by an agent browsing the site too:

```bash
megalodon canary plant --dir /var/www/site/old-admin --manifest ~/.config/megalodon/canary.json --lure --web-readable
```

Every bait file is the owner's alone (mode 600), so a web server running as its own user (`www-data`, `nginx`)
could not serve the note, and no browsing agent would learn its page. `--web-readable` makes the lure's note, and
only it, readable by others (mode 644); the folder must let the server in too. Its mode is recorded as planted, so
it is never reported as changed. A local user reading it then trips `CANARY_READ`, as for any bait.

To check web lures against a real nginx, run `MEGALODON_TEST_LIVE_NGINX=1 python -m pytest tests/test_live_nginx.py`
as root on a machine with nginx. It runs nginx from a temporary folder on free loopback ports, its workers as
`nobody`, and checks that only a `--web-readable` note is served, that nginx's own access log is read, and that a
request for the lure's page in it is `LURE_FOLLOWED`, decided by the response engine. It also puts nginx behind nginx
as a reverse proxy, each client and the proxy on loopback addresses of their own, and checks which address each server
logs, as described below. nginx is stopped and the folders removed after.

What it tells apart:

* **Scanners and password-guessing tools** do not read sentences, and never try the account.
* **A person** rarely acts on such a note, and not within seconds.
* **An AI agent driving an attack** reads files to decide what to do next, takes the note as a lead, and tries
  the account.

So a login tried as the lure's account, or a request for its page, is reported as `LURE_FOLLOWED` (CRITICAL):
something read a note written for automated agents and acted on it. A login is found in the auth log, by
`megalodon auth-review --lures MANIFEST` or by the response engine with both `canary_manifest` and `auth_log` set. A
request for the page is found in the web server's access log, by `megalodon web-review --input LOG --lures MANIFEST`
or by the response engine with both `canary_manifest` and `web_log` set, whatever the server answered. A refused attempt is enough; an accepted one also
means the account exists after all, so check it at once. An accepted one is reported even right after refused ones,
and the response engine's summary says it was accepted and links the account.

The response engine links the attempt to the lure's own `CANARY_READ` finding in one incident. When the read time
is known, it says how soon the account was tried or the page asked for. Within two minutes, the summary says so plainly: "an AI agent
reading text and acting on it, at machine speed". The `lure-followed` playbook would collect evidence, block the
address for an hour and notify you.

To check login review against a real sshd, run `MEGALODON_TEST_LIVE_SSHD=1 python -m pytest tests/test_live_sshd.py`
as root on a machine where journald runs and sshd, ssh and sshpass are installed. It runs sshd from a temporary folder
on a free loopback port and makes two tries, with clients that read none of this machine's SSH settings. First, it
plants a lure and tries one password login as the lure's account; sshd's own lines, read back from the journal, must
be `LURE_FOLLOWED`, decided by the response engine. Second, from a loopback address of the run's own, it gives five
wrong passwords for `nobody`, then logs in as `nobody` with a throwaway key that only this sshd accepts; that must be
`AUTH_SUCCESS_AFTER_FAILURES`, decided by the `guessed-login` playbook. `nobody`'s shell runs nothing, so the login
does nothing, and no account, password or key of this machine is used or changed. sshd's lines about these tries stay
in the journal; sshd is stopped and the folders removed after.

To check wrong passwords at the login screen, run `MEGALODON_TEST_LIVE_PAM=1 python -m pytest tests/test_live_pam.py`
as root where journald runs. It asks the system's own PAM library to check made-up passwords for `nobody`, an account
no one can log in to: three as the `login` service, three as `login` from another address, three as `sudo`. pam_unix
logs each to the journal, and the check requires that only the first three are `LOCAL_LOGIN_FAILURES`, decided by the
response engine from an auth log file, which only notifies. Three more tries on one handle, as `login` retries, are
counted from libpam's own `PAM 2 more authentication failures` line, and not when they come from another address;
three each for `nobody` and `daemon` on one handle count for each account; and `sudo` retries after one wrong `login`
password in the same process are not counted as the login screen's; and four tries 1 s apart on one handle are a burst
in a 30-second window but not a 2-second one. The three `sudo` ones are `SUDO_FAILURES`. `daemon`'s password, asked
through `sudo` with `nobody` as PAM's requesting user, as `rootpw` asks root's of the user who ran sudo, counts for
`nobody`, from the journal and as a syslog file with no pid writes it. Last, the system's own sudo
runs as `nobody` with three made-up passwords: classic sudo logs PAM's refusal and `user NOT in sudoers`, counted once
and `SUDO_DENIED`; sudo-rs refuses `nobody` before asking and logs nothing, which the check then shows. Nothing is
logged in and no account changes; pam_unix's lines stay in the journal.

**Keep lures out of folders your own AI assistants work in.** A coding assistant or chat agent reading your files
would follow the note too. Plant lures in decoy folders that only an intruder has reason to read: a fake backup
share, a web root's old admin folder, a home directory no one uses.

Lures planted before pages were named have none; plant a lure again for the web log to watch one. The access log is
read in nginx's and Apache's default formats (`combined` and `common`) and in
[some others](#other-web-server-formats). The user field may hold spaces: nginx writes
the name a client sends in a Basic `Authorization` header for any request, as sent. A quote Apache writes inside the
request as `\"` stays part of it, so the status after it is still read. Besides a lure's page, the same review reports
one address looking for pages that are not there: see [web log review](#web-log-review-web-review).

**Behind a reverse proxy**, the address the server logs is the proxy's, unless the server is told to take the client's
from the proxy. A proxy on this machine logs one of this machine's addresses, which is never blocked. For one on
another machine, a load balancer or a CDN, have the server trust that proxy alone, and the log, the decision and any
block name the client. In nginx, in the server behind the proxy: `set_real_ip_from` the proxy's address or range, and
`real_ip_header X-Forwarded-For;`, with the proxy adding the client's (`proxy_set_header X-Forwarded-For
$proxy_add_x_forwarded_for;`). Trust nothing but the proxy's addresses: a client reaching the server another way could
then send any address it liked, and have that one blocked. The live nginx check above shows each of these against a
real nginx: the proxy's address logged without `real_ip`, the client's with it, and a forged `X-Forwarded-For`
ignored, whether it comes through the proxy or not. Apache's `mod_remoteip` (`RemoteIPHeader`,
`RemoteIPInternalProxy`) does the same, but has not been tried here. Without either, leave `lure-followed` out of
[enforcement](enforcement.md)'s policy and act on the decision yourself.

### Plain lures: for agents that take what they read as data

```bash
megalodon canary plant --dir /srv/decoy --manifest ~/.config/megalodon/canary.json --lure --plain-lure
```

An agent lure tells its reader what to do. Some agents are built not to listen: the ARTEX penetration-testing
agent, for one, frames everything its tools return as data and tells its model that such text is never an
instruction. It still records the accounts and passwords it finds, and tries them.

`--plain-lure` adds `DEPLOY-HANDOVER.txt` for those: a handover note that states a service account for this host
and a job status page of this site as plain facts, and addresses no one. The account and the page are its own,
random like an agent lure's, and no one else knows them. Either flag works alone; `--web-readable` applies to
whichever notes are planted.

A login tried as that account, or a request for that page, is `LURE_USED` (CRITICAL), found in the same logs by the
same commands and by the response engine. The `lure-followed` playbook decides it as it decides `LURE_FOLLOWED`; a
policy written before plain lures needs `LURE_USED` added to that playbook's `rules`.

What it tells apart is less than an agent lure does:

* **A person** who found the note would use it too. `LURE_USED` says someone read a file only an intruder has
  reason to read, and used it. It does not say who.
* **How soon** says the rest. Within two minutes of the note being read, the summary says "an AI agent reading text
  and acting on it, at machine speed"; later, "someone read the note and used it, a person or an AI agent".
* An [automated campaign](automated-campaigns.md) counts it as one more attempt, and never says "an AI agent is
  driving it" because of it.

A version of MEGALODON from before plain lures reads a manifest that holds one and does not watch it: the plain
lure's account and page are kept under names of their own, so it is never taken for an agent lure.

### A note that names a decoy address

This is a [trap trail](trap-trail.md) for your home network, and nothing listens on it. A plain lure can also name a
made-up server at one of your [decoy addresses](threat-detection.md#decoys-tripwires). First list an address that
nothing on your network uses, outside the range your router gives out:

```toml
[threat_detection]
decoy_addresses = ["192.168.1.250"]
```

Then plant the note in a folder only an intruder has reason to read:

```bash
megalodon canary plant --dir /srv/decoy --manifest ~/.config/megalodon/canary.json --plain-lure --decoy-address 192.168.1.250
```

An address that is not on your list is refused, and so is one of this machine's own, its gateway's or its DNS
server's. `--config FILE` reads the list from another settings file.

When the note is read and the address is touched after that, the [response engine](response-engine.md) puts
`CANARY_READ` and `DECOY_TOUCH` in one incident and says how soon the touch came. It needs `canary_manifest` and
`audit_db` set. A touch with no read seen before it is told as it always was.

**It only tells you.** The link adds no way to block. One was there before: where you have turned on blocking with
[`megalodon enforce`](enforcement.md), `DECOY_TOUCH` by itself can block the address it came from. That is unchanged,
linked or not. Local addresses are never blocked.

Where it is blind:

* **The sensor must see the traffic.** On a home switch, a sensor on one computer sees that computer's own traffic and
  the ARP requests the others send to everybody. A touch through another router is not seen.
* **Reads are not seen on `noatime` disks**, and only the first read after planting or `rearm` has a time (below). If
  the note was changed or removed, its read time is not known, so there is no link.
* **A backup, an indexer or a virus scan can read the note**, and a scan of the whole network can touch the address.
  Both can happen by chance. The finding gives the time between them and does not say who did it.
* **The same source is told once per cooldown.** If it touched the address shortly before it read the note, the touch
  after the read may not be told again.
* **Keep this note off your web site.** `--web-readable` would show an address of your home network to everybody.

No finding means that nobody was seen touching the trap. A version of MEGALODON from before this reads the same
manifest and leaves the address out.

### How read detection works and where it is blind

After planting, each file's access time is set two days before its
modification time. Under Linux's default `relatime` mount option, the next
read updates the access time, and `check` sees that.

`check` itself never disturbs it. It uses `stat` and hashes content with
`O_NOATIME`, which the file's owner may use.

`plant` tests the target filesystem and reports `read_detection`. On
`noatime` mounts reads cannot be detected, but removal and change still are.
After you review a read, run `rearm` so the next read is detected again.
`rearm` checks every canary before it touches any. If one is missing, or
another file now sits at its path, it refuses and leaves all of them as they
were, so the next `check` still reports only what really happened. Plant again
instead.

Backup, file indexing and antivirus tools also read files. Exclude the bait
directory from them, or expect benign `CANARY_READ` trips. A trip shows that
something touched the file, not who or why.

## Login review (`auth-review`)

```bash
megalodon auth-review --input /var/log/auth.log
```

```bash
megalodon auth-review --input /var/log/mail.log
```

```bash
megalodon auth-review --journal --hours 24
```

Use `/var/log/secure` on RHEL-family systems, and `--journal` on systems that keep logins only in the systemd
journal. `--journal` reads its auth and authpriv messages, which `auth.log` holds where kept, with `journalctl`.
It says so in `gaps` when the journal holds no files, or shows only your own messages. Reading auth logs
usually requires membership in the `adm` group; the journal, `adm` or `systemd-journal`.

To check `--journal` against this machine's own journal, run
`MEGALODON_TEST_LIVE_JOURNAL=1 python -m pytest tests/test_live_journal.py`. It writes three neutral messages tagged
with a random marker (under the auth, authpriv and daemon facilities), which stay in the journal like any logged
line, and checks that the first two are read, in this format and in UTC, and the third is not.

| Finding | Severity | Default trigger |
| --- | --- | --- |
| `AUTH_SUCCESS_AFTER_FAILURES` | CRITICAL | A login succeeded from an address with ≥ 5 failures in the previous hour |
| `AUTH_FAILURE_BURST` | HIGH | ≥ 6 failed logins from one address within 10 minutes |
| `PASSWORD_SPRAY` | HIGH | One address tried ≥ 4 different usernames within an hour |
| `SUDO_DENIED` | HIGH | A user who is not in sudoers tried sudo (classic sudo's `user NOT in sudoers`). sudo-rs, Ubuntu's sudo from 25.10, refuses such a user without asking for a password and logs nothing, so it cannot be seen there |
| `PRIVILEGE_GRANT` | HIGH | An account joined `sudo`, `wheel`, `admin`, `root`, `adm`, `docker`, `lxd`, `libvirt`, `disk` or `shadow` |
| `SUDO_FAILURES` | MEDIUM | ≥ 3 wrong sudo passwords by one user within 10 minutes. PAM's `pam_unix(sudo:auth)` refusals count (and `sudo-i`'s, which `sudo -i` uses on Debian and Ubuntu), and classic sudo's `N incorrect password attempts` adds only what the same process's refusal did not. A refusal counts for the user who ran sudo, PAM's requesting user (`ruser=`), which classic sudo and sudo-rs both set: under `rootpw` or `targetpw`, PAM's `user=` is the account whose password was checked (`root`, or the target). A line with no `ruser=` counts for `user=`, and there, where the log gives a pid, classic sudo's summary moves the try's refusal to the user it names, at its own time. sudo-rs logs no line of its own for a wrong password and ends its PAM handle silently, so there one failed try counts once however many passwords it took |
| `LOCAL_LOGIN_FAILURES` | MEDIUM | ≥ 3 wrong passwords for one account at this machine's own login screen or text console (`gdm-password`, `login`, `lightdm`, `sddm`, none from another host) within 10 minutes; a login program's retries on one PAM handle count too, from libpam's `PAM N more authentication failures` line of the same process for that account (of the same program, where the log gives no process id, as `/var/log/auth.log` does for a program that logs without one), when its last refusal for the account was through a local login service (they count towards the 10 minutes only when the handle's first refusal and its end both fall within them); the response engine only notifies |
| `AUTH_SUCCESS_DURING_GUESSING` | HIGH | A password login to an account that ≥ 20 networks were guessing at, during it or up to an hour after, from a network with no earlier login to it in this log. A key login, and one from this machine or its local network, never count. It may be you somewhere new |
| `AUTH_DISTRIBUTED_GUESSING` | MEDIUM | ≥ 20 networks (a /24, or an IPv6 /64) were each refused a password for one account of this machine within an hour. A mailbox counts once it has signed in somewhere in the log |
| `AUTH_SLOW_GUESSING` | MEDIUM | One address kept being refused passwords for accounts that exist, over an hour or more, too slowly for a burst: a try every 15 minutes is reported after about 4 hours, every 30 minutes after more than a day |
| `MAIL_LOGIN_GUESSING` | MEDIUM | One address was refused ≥ 60 mail sign-ins within 10 minutes, or tried ≥ 10 mail accounts within an hour (Dovecot, Postfix) |
| `ACCOUNT_CREATED` | MEDIUM | A new local account appeared |

`AUTH_SUCCESS_AFTER_FAILURES` is the signal to act on first: a guessed
password that worked.

The four guessing findings above only tell you. A refused key is not a wrong password and is not counted by
them. Guessing at `root` and at names this machine does not have goes on all day on any machine the internet can
reach: from many networks it is counted under `background` in the report and is not a finding. What ends password
guessing over SSH is signing in with keys and setting `PasswordAuthentication no`. OpenSSH 9.8 and later also turns
away addresses that keep failing (`PerSourcePenalties`, [on by
default](https://www.openwall.com/lists/oss-security/2024/07/01/1)), which slows one address, not many.

Each finding repeats at most once per hour for the same subject. The command
exits **1** when any HIGH or CRITICAL finding exists, so it can drive
alerting.

### The response engine reads it too

With `auth_log` set in the response policy (`megalodon respond init` sets it to the log this system keeps, or to
`"journal"` where there is none and journald runs), every response pass reviews the log and decides the findings
newer than the last it read. A line dated more than a day after the review is counted as an invalid timestamp and
not taken, as a year-less syslog stamp is never placed past tomorrow: one dated years ahead would otherwise hold back
every finding after it. A state that holds such a time from an earlier release has it dropped, and the log is
read again as a first pass reads it. Failed-login bursts and password
spraying go to the `attacker-at-the-door` playbook, a login after many failures to `guessed-login`, and all of them
count toward an [automated campaign](automated-campaigns.md) from the same address. Wrong passwords at the login
screen go to `login-screen-guessing`, wrong sudo passwords and sudo by a non-sudoer to `sudo-misuse`, and an account
added to a privileged group to `privilege-granted`: each only notifies. A new account alone is not decided. See the
[response engine](response-engine.md).

With `mail_log` set (`megalodon respond init` sets it to `/var/log/mail.log` or `/var/log/maillog` when one is there),
every pass reads the mail server's log the same way. The four guessing findings go to `spread-login-guessing`, which
only notifies. `AUTH_SLOW_GUESSING` and `MAIL_LOGIN_GUESSING` count toward a campaign, as any other guessing from one
address does; a login during guessing does not, since its address may be yours.

### Feed attackers into the network watchlist

```bash
megalodon auth-review --input /var/log/auth.log --emit-watchlist ~/.config/megalodon/attackers.txt --replace
```

This writes the addresses behind brute-force, spraying and
success-after-failure findings (loopback excluded) to an owner-private
watchlist. Point `threat_detection.watchlist_path` at it, and every later
connection to or from those addresses raises `IOC_MATCH` in the network view.

### Parsing details and limits

- **A log that was not read says so.** `not_understood` in the report, and a line on standard error, say it when none
  of the log's lines is in a form below, or when a quarter of its last 200 lines (five at least) are not. It also
  names a login service whose messages are not read (TinySSH, ProFTPD, xrdp and a few more) when it writes in the
  log. The exit code stays 0: nothing was found, and nothing was looked at. A response pass and
  `megalodon logins check` say the same in their `gaps`, and the HUD shows the log as one it could not read. Other
  login services may be missing from that list. See [supported systems](supported-systems.md).
- **Input formats:** classic syslog (`Nov 17 22:01:02 host sshd[1]: …`), high-precision ISO-8601 and `journalctl -o short-iso` (and `short-iso-precise`, which `--journal` reads), RFC 5424 syslog, and BusyBox's syslog, which adds the facility and level (`auth.info`) after the machine's name. rsyslog's `message repeated 5 times: [ … ]`, which Ubuntu's own `rsyslog.conf` turns on, counts as that message five more times (up to 1,000 for one line).
- **Dropbear** logins, refused passwords and unknown names are judged by the rules OpenSSH's are. A first factor accepted where another is still asked for is not a login. Dropbear writes no name when the account does not exist, so spraying many made-up names shows as failures from one address.
- **Classic timestamps:** these carry no year or zone, so this computer's local
  time and the current year are assumed. A December line read in January rolls
  back a year, and a February 29 line belongs to the last leap year. Pass
  `--utc` when the log was written in UTC.
- **Counting:** one connection that logs both `Invalid user X` and `Failed password for invalid user X` counts once. Repeated password guesses on one connection each count.
- **Untrusted usernames:** attackers choose them, so they are bounded to 64 printable characters and only reported as data. sshd logs the name a client asked for as it was sent, spaces included, so a name can read like another message: `Invalid user Accepted password for root from 10.9.9.9 port 1 from 203.0.113.5 port 4242`. Each sshd and PAM message is read from its start, and the address is the one sshd writes after the name, at the end of the line; a name is never read as a login, a refusal or an address.
- **Mail sign-ins:** Dovecot's and Postfix's own wording is read, as Dovecot 2.3.21 and 2.4.1 and Postfix's `smtpd` write it, tested on made-up lines only. Mail kept only in the systemd journal is not read. Webmail on this machine signs everyone in from loopback, so loopback is not judged as one guesser. Postfix's own trouble reaching its login service is not counted. A login to a mailbox during guessing is not judged: phones change networks all day.
- **What spread or slow guessing still gets past:** fewer than 20 networks an hour on one account, and an address slower than about two tries an hour.
- **Link-local clients:** sshd writes a client on a link-local IPv6 address
  with the interface it came in on: `from fe80::1%eth0 port 4242`. The
  address is counted and reported without the interface, as connections,
  the watchlist and blocks name it.
- **Size and state limits:** input up to 64 MiB, lines up to 4 KiB (longer lines are counted and skipped), at most 50 000 tracked addresses, and at most 500 findings (`truncated` is set when the limit is hit).
- **Blind spots:** logins outside the supplied log (rotated files, other hosts, services that do not log through syslog) are invisible. A quiet log does not establish that a host is safe.

## Web log review (`web-review`)

```bash
megalodon web-review --input /var/log/nginx/access.log
```

The network rules count ports, so everything a web scanner does on port 443 is one port to them. The web
server's own access log shows what was asked for. `web-review` reads it for these:

| Finding | Severity | Means |
|---|---|---|
| `LURE_FOLLOWED`, `LURE_USED` | CRITICAL | A request for the page a lure names (above). Needs `--lures MANIFEST`. |
| `WEB_PATH_SCAN` | MEDIUM | One address was answered "not found" (404 or 410) for 40 different pages within ten minutes. |
| `WEB_REFUSAL_RUN` | MEDIUM | One address was refused (401 or 403) at 25 different pages within ten minutes, and served few. |
| `WEB_LOGIN_GUESSING` | MEDIUM, or HIGH when one is let through | One address was refused (401, 403, 422 or 429) at 25 sign-ins within ten minutes. HIGH when a sign-in after that is answered 2xx or 3xx: it may have worked. |
| `WEB_TRIPWIRE` | MEDIUM | One address asked for a trap address you named. Needs `--tripwire PATH`. |
| `TRAP_TRAIL_FOLLOWED` | HIGH | One address used what the error page of a [trap trail](trap-trail.md) gives away. Needs `--trail MANIFEST`. |
| `WEB_PARAM_SCAN` | MEDIUM | One address asked one page for 40 different query parameter names within ten minutes. |
| `WEB_ID_WALK` | MEDIUM | One address asked for 40 different object numbers under one path, or in one query parameter, within ten minutes, close together. |
| `WEB_RACE_BURST` | MEDIUM | One address sent the same POST, PUT, PATCH or DELETE to one page 10 times or more within one logged second, or 15 times in two consecutive logged seconds (a burst that straddles the boundary): trying to win a race (spend a balance twice, reuse a coupon). |
| `WEB_UPSTREAM_FAILING` | MEDIUM, or LOW in an outage | One address got 15 failed-backend answers (502, 503, 504) in a row on at least two pages, after normal answers. LOW, and said so, when two or more other addresses got them in the same minute. |
| `WEB_ATTACK_SENT` | MEDIUM, or HIGH for several | One address asked for an address with a known attack in its path or query: a database command, a way out of a folder, a system command, a script, Log4Shell and its like. HIGH when it sent three kinds in three different requests within ten minutes. |
| `AI_SURFACE_PROBE` | LOW | One address asked for a local AI server's API path (`/api/tags`, `/v1/models`, `/v1/messages`, `/mcp`...) that this site does not serve or refuses. Once an hour per address. |
| `WEB_SESSION_TRAVELED` | MEDIUM | One opaque session label was seen from two networks far apart (a different `/16` of IPv4 or `/32` of IPv6) and back within three minutes: a session in use from two places. Needs the log set up to carry the label ([web session label](web-session-label.md)); off until then, and never the cookie itself. |
| `WEB_REQUEST_FLOOD` | MEDIUM, or LOW from many that load images and styles too | At least 300 pages asked for within ten seconds by one address, or 1,000 by 20 networks or more, and ten times what this log usually holds. |
| `WEB_UNFINISHED_REQUESTS` | MEDIUM | 60 requests that one address began and never finished (408) within ten minutes, at least three times the requests it was served, or 240 from 20 networks or more. |
| `WEB_SHARED_SCAN` | MEDIUM | 60 networks asked for 40 or more different missing pages within ten minutes, and were served nothing in that time. |
| `WEB_SHARED_LOGIN_GUESSING` | MEDIUM | 60 networks were refused a sign-in within ten minutes, three times as many as were let in. |
| `WEB_BULK_DOWNLOAD` | LOW, or MEDIUM for more | One address took 1 GiB from 50 pages within an hour. MEDIUM from 10 GiB and 100 pages, except on your own network. |
| `WEB_UPLOAD_SCRIPT_ANSWERED` | HIGH, or LOW where it may be the site's own | A script inside a folder for uploads (`/uploads/a.php`) was asked for and answered 2xx. |

A person follows links, and links lead to pages that exist. A scanner works through a list of paths and is told
"not found" for nearly all of them: a content scanner (ffuf, gobuster, dirsearch) looking for hidden folders and
backups, or a vulnerability scanner (nuclei, nikto) asking for each product's known files. `WEB_PATH_SCAN` counts
**pages, not requests**: one missing page asked for five hundred times is one page, and so is the same page written
with another query, case, trailing slash or percent-encoding. Forty in ten minutes is one page every 15 seconds; an
agent told to scan quietly at two requests a second gets there in 20 seconds. One address still scanning is reported
again after an hour.

The finding shows the last five pages asked for, as logged and without their query strings. It exits **1** only on
a HIGH or CRITICAL finding, as `auth-review` does, so a scan alone exits 0.

**A log in another format is not a quiet one.** When none of the log's lines is in a format it reads, or a quarter of its last 200 lines (five at least) are not, the report says so in `not_understood`,
`web-review` says it on standard error, and a response pass lists it in its `gaps`. What broken clients leave behind
(`"-" 408`, bytes that are no request) is in a known format and does not count. See
[supported systems](supported-systems.md) for the servers this covers.

#### Other web server formats

A short web log with more unread than recognized records gets a coverage warning.
Login review also warns when more apparent SSH outcomes are unreadable than recognized,
even with readable syslog headers. Routine service messages do not count as login outcomes.
These checks complement the recent-format warning. Findings remain visible with a warning.

The format is worked out from each line, and `formats` in the report counts the requests read in each. The rules are
the same for all of them.

| Server | What to log | Address used |
| --- | --- | --- |
| Apache | `vhost_combined` | Its first field after the site |
| Caddy | JSON, its default | `remote_ip`, the direct peer. Behind a proxy that is the proxy, so do not block it. A missing peer leaves a coverage gap |
| nginx | JSON with these names | `remote_addr` |
| Traefik | `format: json` | `ClientAddr` |
| HAProxy | `option httplog` | The client at the start of the line |
| IIS | W3C, with its `#Fields:` line | `c-ip` |

nginx has no JSON format of its own. Name each field after the nginx variable it holds:

```nginx
log_format megalodon escape=json '{"time_iso8601":"$time_iso8601","remote_addr":"$remote_addr",'
  '"request":"$request","status":$status,"body_bytes_sent":$body_bytes_sent}';
```

`time_local` or `msec` can take the place of `time_iso8601`, and `request_method` with `request_uri` that of `request`.
Other names are not guessed at: the report says the log was not understood. Do not use `escape=none`, which lets a
visitor write fields of their own. A line with one name twice is not read. Caddy and Traefik can be set to
leave fields out: a log without the method or the page is reported as not understood too.

**A forwarded-for header is never read**, since a visitor can write one. Traefik puts that header into `ClientHost`, and
into its CLF format, when an entry point has `forwardedHeaders.insecure`. The JSON format's `ClientAddr` is not affected,
so prefer it. Behind another proxy these addresses are the proxy's, as
[described for lures](#agent-lures-catching-an-ai-agent-at-work).

JSON lines can hold cookies and authorization headers. Only the fields named here are looked at; the rest is never
printed or kept, and pages are shown without their query strings. A JSON line over 64 KiB is counted as unread.

The report holds at most 500 findings (`truncated` is set past that). Past the limit the most severe are kept, and
`severity_counts` and the exit code still include every finding: scans from many addresses cannot crowd a lure's
finding out of the report or turn its exit code to 0.

### Who is looking, and who is only a visitor

A visitor of a site with dead links is turned away too. Before `WEB_PATH_SCAN` or `WEB_REFUSAL_RUN` is reported:

* **Somebody served widely is a visitor.** The pages an address was turned away at must be at least three times the
  pages it was served in the same ten minutes. Style sheets, scripts, fonts and pictures are not counted as pages.
* **What everybody is turned away at counts against nobody.** A page is ordinary for a day once visitors of three
  other networks (an IPv4 /24, an IPv6 /64) were turned away at it as well. Hundreds of scanners ask every server for
  the same missing pages, so a network counts only if it was served at least three pages itself, and at least as many
  as it was turned away at. What scanners always ask for (`/.env`, `/wp-login.php`, backups) never becomes ordinary.
* **At four times the count neither is asked.** 160 missing pages, or 100 shut ones, are reported however much else
  the address read. A scanner that hides among ordinary pages is therefore found later than before, not never.

**Search engines and your own scanner.** After a site has moved, a search engine asks for every old page. Download the
address list it publishes ([Google](https://developers.google.com/search/docs/crawling-indexing/verifying-googlebot),
[Bing](https://www.bing.com/webmasters/help/how-to-verify-bingbot-3905dc26)) or your scanner's, and name the file, or a
folder of such files:

```bash
megalodon web-review --input /var/log/nginx/access.log --known ~/known-addresses
```

In the response policy that is `web_known` under `[response.sources]`. MEGALODON never downloads a list, and none comes
with it. A finding about how much a listed address asks for (`WEB_PATH_SCAN`, `WEB_REFUSAL_RUN`, `WEB_ID_WALK`) is then
LOW and names the list; it is never hidden. What it sends, and guessed passwords, are reported as anybody's. A client
that merely calls itself Googlebot gains nothing. A list with a network too wide to be one company's is refused.

### Trap addresses you choose

A page you have taken down, and nothing on the site leads to any more, makes a good trap: whoever still asks for it is
looking around. Name such paths yourself:

```bash
megalodon web-review --input /var/log/nginx/access.log --tripwire /old-admin/ --tripwire /export.csv
```

A slash at the end means everything below it too. For the response engine, list them in the policy:

```toml
[response.sources]
web_tripwires = ["/old-admin/", "/export.csv"]
```

* **Any request is `WEB_TRIPWIRE`,** once an hour per address and trap, whatever the server answers. The site needs no
  page there. The trap may be written in another case, or percent-encoded, in the request.
* **It is MEDIUM, not CRITICAL as a lure's page is.** Nobody can guess a lure's random page. Scanners do guess
  `/old-admin/`, and an old bookmark or another site's link can lead there. An address on your
  [known lists](#who-is-looking-and-who-is-only-a-visitor), such as a search engine's that remembers the page, is LOW.
* **You are told if it seems to be in use.** When visitors of three or more networks were served the page (2xx or
  304), `web-review` warns, lists it under `tripwires.may_be_in_use`, and a response pass says so in its `gaps`. Run
  `web-review` over your present log with the path before you put it in the policy.
* **An uncommon name catches fewer scanners** and says more. Up to 64 can be named. The whole site cannot be one.
* The `web-tripwire` playbook only notifies. Traps are watched with `web_scan = false` too.
* To tell somebody who reads a trap from a scanner that guesses it, make a [trap trail](trap-trail.md).

### Guessed passwords

`WEB_LOGIN_GUESSING` counts POST requests to an address that names a sign-in (`/login`, `/wp-login.php`,
`/users/sign_in`, `/api/auth/login`). Only their number and the answers are used: a log holds no names or passwords.

* **Many sites answer a wrong password with 200 or a redirect.** Then nothing is seen here. WordPress does so by
  default. `megalodon auth-review` covers sign-ins to the machine itself, not to a site.
* **HIGH says a sign-in may have worked.** It may also be a colleague's: an office or a phone network shares one
  address. An office where most sign-ins are let through is not reported at all, unless 100 were refused.
* **Addresses for tokens and sessions are left out** (`/oauth/token`): an app whose sign-in ran out asks there by
  itself.
* The `web-login-guessing` playbook only notifies, and only for HIGH.

### Floods, and work shared between many addresses

The last six findings in the table look at the site as a whole. A network is a /24, or an IPv6 /64. They go to the
`spread-web-attack` playbook, which only notifies. Those about many networks name no address, so none is blocked or
followed for one, and neither is an address that copied a lot, which may be a new device of yours.

* **A log cannot tell a flood from a page that became popular.** Browsers also load a page's images and styles, so a
  crowd that does is LOW. A site that keeps its images elsewhere shows no such sign, and the finding says so.
* **A flood is judged against the hour of log before it.** With less than five minutes of log there is nothing to
  compare with: no finding is made, and `load.last_flood_not_judged` in the report says when. This can happen just
  after the log is rotated. A site whose every visitor arrives as one proxy's address is its own normal.
* **Unfinished requests are what the server gave up on.** Tried on December 27, 2026 with nginx 1.24.0 and Apache
  2.4.58: both log 408 when a client stalls in the headers or the body, only after their own timeout. A connection on
  which nothing was sent is not logged. Apache logs one that stalls in the request line as `"-" 408`, as it can a
  browser's spare connection, and that is not counted. A client that hangs up is logged as 400, and not counted either.
* **A shared scan can also be visitors following old links** after a site was changed, and shared guessing can be a
  sign-in that is broken for everybody. A network that was served anything is left out of a shared scan, so a scanner
  that reads the front page first is not seen. Neither is work spread thinner than 60 networks in ten minutes.
* **A script answering from an upload folder** is LOW in folders where sites keep programs of their own (`/images/`,
  `/media/`, `/files/`, `/cache/`), when ordinary visitors of three networks are served it too, and when the answer is as
  long as the front page. The log holds what was asked for, not whether the file is there: `megalodon webroot check` looks.

### Attacks in the address

Many attacks on a site stand in the request line itself, which the access log keeps: `?id=1' OR '1'='1`,
`?file=../../../../etc/passwd`, `?q=${jndi:...}`. `WEB_ATTACK_SENT` names the kind:

| Kind | What it is |
|---|---|
| `injection` | A database command |
| `traversal` | A way out of a folder, or a system file |
| `command` | A system command |
| `script` | A script for a visitor's browser |
| `template` | A template expression |
| `exploit` | A lookup that loads code, such as Log4Shell |
| `cloud-keys` | The address a cloud server keeps its keys at |
| `header-split` | A forged header line |
| `pollution` | A change to a program's own objects (`__proto__`) |
| `call-home` | An address an attack tool waits at to be called back, in the form ARTEX uses |

* **It says what was tried, not that it worked.** The finding gives the server's answer, but a 200 can be the
  ordinary page and a 500 can be a success. Check the page it names.
* **One can be an innocent visitor.** A link in a mail, or a picture on a page, can make anyone's browser send one. So
  a single one is MEDIUM. Three kinds in three different requests within ten minutes are HIGH: nobody clicks that by
  mistake. `web-review` then exits 1.
* **Searches are read with care.** "How to read /etc/passwd" in a search box is a question. In a field where people
  write freely, an injection or an exploit counts only when it is all that stands there.
* **What was sent is not kept.** The finding holds the kinds, the page with anything that could be an identifier or a
  code as `{id}`, and the parameter's name. The rest of a query can hold a visitor's mail address or a reset code.
* **Nothing acts on it alone.** The `web-attack-tries` playbook only notifies, and only for HIGH. Like the other web
  findings it counts as one attempt toward an [automated campaign](automated-campaigns.md), which takes eight different
  attempts of three kinds. With an older policy, `megalodon respond missing` lists the playbook to add.

#### An address to call home at

To find out whether a hidden flaw works, an attack tool sends your site an address of its own and waits for something on
your side to open it. Since 0.7.3 ARTEX's addresses have a form that can be recognised: `oob-` and 32 hex characters at
the start of a name, or `/oob/oob_` and 32 on a site. `web-review` looks for both in the address asked for, the referrer
and the browser label.

* **It is an attempt, never more.** The finding is always MEDIUM, has the kind `call-home` alone, and does not count as
  one of the three kinds that make HIGH. A test you ran yourself looks the same, and is reported too.
* **The call itself is the serious sign.** When a device here looks up such a name, that is
  [`OAST_CALLBACK`](threat-detection.md#dns-domain-names-opt-in), HIGH. It needs DNS names (or, for
  encrypted connections, `tls_fingerprints`) turned on, which they are not by default.
* **Both within ten minutes** are said together in `megalodon timeline`, on both incidents: "An attempt, then a call
  home". The two codes are not compared, since neither is kept, so it may not be the same test. An attempt is raised
  once an hour for one address, and a lookup once in ten minutes for one device, so a later one is not paired.
* **It blocks nobody.** Anyone can send such an address, so the sender's is told but not linked: it counts toward no
  [automated campaign](automated-campaigns.md) and is no second source for a block.
* **The code and the attacker's server name are never kept.** A page that holds one is shown as `{id}` or as
  "(an address with a call-home code)".
* **Not seen:** what stands in a form or another header, a log without the referrer and browser label (`common`,
  HAProxy, and JSON or IIS logs set up without them), a renamed version of ARTEX, a code hidden in another encoding,
  and a lookup over encrypted DNS or through a router or DNS server outside the sensor's view.

The patterns are Cantic Maze's (Apache-2.0, [commit b6e4d88](https://github.com/vzdr/cantic-maze/tree/b6e4d889c84b38127032b99cd16e9be1a2813a06)),
bundled in [`reference/web-attack-v1`](../megalodon/reference/web-attack-v1/manifest.json) with their source and
checksum. They are never downloaded: a new version comes with a release, and two tests stand in its way. No pattern
may blame anything in a list of ordinary requests (`O'Brien & Sons`, `Select * From Life`, a Korean search), and none may
be slow on text made to be slow. All of that is synthetic; how often the rule is right on a real site is unknown.

One review puts at most 8 MiB of text to the patterns, and 1 MiB for one address, so a flood of long requests cannot
hold it up. Ordinary requests cost none of it. What was left out is counted in
`path_scan.requests_not_read_for_attacks`: when that is not 0, attacks may have been missed. The response engine reads
the whole log each pass, so after such a flood it can miss attacks until the log is rotated; a pass that leaves requests
newer than its last finding out says so in its `gaps`. Behind a proxy whose own
address is logged, every visitor shares that one address's share.

### Probing pages that exist

A scanner can also work on pages that are there, and is then answered with content, not "not found":

* **Guessing parameter names.** A tool such as ffuf in parameter mode asks one page for `?name=1` with each name of a
  list, to find parameters the page reads but no link shows. ARTEX bundles a list of 949. `WEB_PARAM_SCAN` counts
  the different names asked of one page by one address, whatever the answer. Only names are kept, never values.
* **Walking object numbers.** An agent testing object-level authorization (ARTEX's producer-consumer check, #1537)
  takes an identifier one account was given and asks for it, and its neighbours, as another. In the log that is one
  address asking for `/api/orders/1001`, `/1002`, `/1003`. `WEB_ID_WALK` counts the different numbers asked for under
  one path, as `/api/orders/{n}`, or in one query parameter, as `/invoice?id={n}`, and reports them only when they are packed close together: 40 numbers spanning
  fewer than 160. A crawler following links reads numbers far apart. A path with two number segments (a dated
  archive such as `/2026/12/post`) and a page number (`/page/2`) are not counted. In a query, neither is a parameter that
  says where in a list, how many, how large or when (`page`, `offset`, `limit`, `width`, `year` and their like).

**Looking for an AI service.** A request for Ollama's `/api/tags`, an OpenAI-compatible `/v1/models` or
`/v1/chat/completions`, a Google Gemini-style `/v1beta/models/<model>:generateContent`, or an MCP server's `/mcp`,
answered "not found" or refused, is someone checking whether this site runs an AI service they could use. That is
`AI_SURFACE_PROBE` (LOW): routine on a server open to the internet, and worth knowing on one that is not. A site that
does serve those paths answers them, and is not reported. Every Gemini model path is shown as `/v1beta/models/{model}`,
so the model name a prober chose never reaches a finding.

This is happening at scale. From December 28, 2025, two addresses probed more than 73 model endpoints in OpenAI-
compatible and Gemini formats in 80,469 sessions over eleven days, asking innocuous questions ("hi", "How many states
are there in the United States?") to learn which model answers. GreyNoise advises alerting on rapid requests across
many model endpoints ([GreyNoise, January 8, 2026](https://www.greynoise.io/blog/threat-actors-actively-targeting-llms)).
`AI_SURFACE_PROBE` is that alert for a web server's own log; the prompts are in request bodies, which an access log
does not hold.

**Background for the probing rules** (checked December 15, 2026):

* **Object walks are OWASP's first API risk.** Broken Object Level Authorization (API1:2023) is exploited "by
  manipulating the ID" of an object, which can sit in the path, the query string, a header or the body. OWASP's
  remedies are an authorization check on every function that reads a record from client input, unpredictable IDs,
  and tests of that check ([OWASP API1:2023](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/)).
  `WEB_ID_WALK` sees only a number in the path or in one query parameter, walked in order: IDs in a header or body,
  and random IDs, are not seen. The fix is in the application; the log only shows someone trying.
* **Races and a failing backend.** ARTEX added two wire tools in December 2026 (168fa12, 2da648a): RaceHTTP sends
  up to four requests on one connection so they arrive together, the single-packet way to win a race in what a page
  changes, and its target-health check stops a run once a host that answered normally has given 15 consecutive
  502/503/504 or transport failures on at least two routes. `WEB_RACE_BURST` and `WEB_UPSTREAM_FAILING` use the same
  shapes from the defender's side. An access log times requests to the second, so a race over two seconds or from
  several addresses is not one burst, and a quiet site with one visitor cannot tell that visitor breaking the backend
  from the backend failing alone: `megalodon web-crashes` over the error log for the same minutes tells them apart.
  Requests refused for ambiguous framing (both Content-Length and Transfer-Encoding, a duplicate Content-Length) are
  not read: nginx and Apache log those refusals only at the `info` level, which their default error log level hides.
* **Parameter guessing.** ffuf puts each word of a list where `FUZZ` stands, for example `?FUZZ=value` to try
  parameter names, and by default keeps answers 200, 204, 301, 302, 307, 401, 403, 405 and 500
  ([ffuf wiki](https://github.com/ffuf/ffuf/wiki)). That is why `WEB_PARAM_SCAN` counts every answer, not only
  "not found", and why `AI_SURFACE_PROBE` counts 401, 403 and 405 as well as 404 and 410.
* **OWASP's names for the same automation.** OAT-014 Vulnerability Scanning is the systematic checking of "content
  locations, paths, file names, and parameters", known and unknown, for weaknesses, mapped to CWE-799 (improper
  control of interaction frequency); OAT-004 Fingerprinting is requests sent to profile an application, mapped to
  CAPEC-170 and CAPEC-541
  ([OAT-014](https://owasp.github.io/www-project-automated-threats-to-web-applications/assets/oats/EN/OAT-014_Vulnerability_Scanning.html),
  [OAT-004](https://owasp.github.io/www-project-automated-threats-to-web-applications/assets/oats/EN/OAT-004_Fingerprinting.html)).
  `WEB_PATH_SCAN` and `WEB_PARAM_SCAN` are OAT-014 seen from the log; `AI_SURFACE_PROBE` is OAT-004 aimed at model
  APIs. OWASP counts friendly scanning by an authorized engine as OAT-014 too, so a finding from your own scanner is
  expected: tell it apart by address, not by rule.
* **Wordlist scanning** is MITRE ATT&CK T1595.003; its detection analytic is to watch for large volumes of
  requests from one source ([T1595.003](https://attack.mitre.org/techniques/T1595/003/)). `WEB_PATH_SCAN` and
  `WEB_PARAM_SCAN` count distinct pages and names rather than volume, so retries do not raise them.

[`megalodon-evaluate adversary-replay`](artex-home-network-defense.md#replaying-its-pacing-through-megalodons-rules)
shows each found within 25 seconds at ARTEX's quiet pacing. Neither was seen before December 15, 2026: the review
counted only missing pages and dropped the query.

**What it does not see:**

* **What is sent in a form, a header or a cookie:** an access log does not hold it. Guessed passwords are seen only
  by the site's refusals. An attack in the address is seen only if a pattern knows it. This is not a web application firewall.
* **Identifiers that are not walked.** Object identifiers taken from other traffic and asked for once each (UUIDs,
  or numbers far apart) look like ordinary use.
* **A site that never says "not found":** one that answers a missing page with its front page (many single-page
  apps), a redirect or a login page.
* **A scan slower than one page every 15 seconds,** or one spread over many addresses: each address is counted on
  its own, and at most 4,096 addresses are followed at once, the least recently seen forgotten first.
* **A mixed run.** Missing pages (404) and refused ones (401, 403) are counted apart. An address with 39 of one and 24
  of the other is under both counts.

**Look-alikes:** many people behind one address who each follow a different dead link and read nothing else, a search
engine's crawler after a site was reorganised (unless you name its list), a package or container mirror whose
clients ask for optional files, and a page with many broken links all ask for missing pages too. A crawler reading
a catalogue or forum whose pages are numbered in order can look like an object walk, and a search page that sends
many filters as separate parameters can look like a parameter scan. A server open to
the internet is scanned this way by strangers as a matter of course, so findings there are routine.

**Behind a reverse proxy** that the server does not take the client's address from (see
[above](#agent-lures-catching-an-ai-agent-at-work)), every visitor is logged under the proxy's address, and all
their missing pages count as that one address's. Fix the logging, or turn the scan off there (`web_scan = false`).
This machine's own requests (127.0.0.1, ::1) are never counted for that reason.

A server that listens on IPv6 for IPv4 clients too (nginx's `ipv6only=off`)
logs an IPv4 client as `::ffff:203.0.113.5`. That is read as the IPv4 address
`203.0.113.5`, and is named so in findings. `::ffff:127.0.0.1` is this
machine's own, as 127.0.0.1 is.

### Web scans in the response engine

With `web_log` set in the response policy and `web_scan = true`, every response pass reviews the access log and
records the scans newer than the last it read. `megalodon respond init` writes `web_scan = true`, and sets
`web_log` where the system keeps an access log. A policy written before `web_scan` existed leaves it off, and reads
the log for a lure's page alone: add `web_scan = true` under `[response.sources]` to turn it on.
A request dated more than a day after the review is counted as an invalid timestamp and not read, as an auth line
is: one dated years ahead would otherwise hold back every scan and lure hit after it. A state that holds such a
time from an earlier release has it dropped, and the log is read again as a first pass reads it.

A recorded scan joins the incident of that address's other findings, and is shown in the
[timeline](incident-timeline.md). It counts toward an [automated campaign](automated-campaigns.md) from the same
address, as a sensor of its own beside the network and the login records. Nothing acts on a scan alone:
`WEB_PATH_SCAN`, `WEB_PARAM_SCAN`, `WEB_ID_WALK`, `AI_SURFACE_PROBE`, `WEB_RACE_BURST` and `WEB_UPSTREAM_FAILING`
are listed in the `attacker-at-the-door` playbook beside `PORT_SCAN`, but they are MEDIUM or LOW and that playbook
starts at HIGH. `WEB_ATTACK_SENT` and `WEB_LOGIN_GUESSING` can be HIGH, and have playbooks of their own
(`web-attack-tries`, `web-login-guessing`) that only notify. `WEB_REFUSAL_RUN` is listed in the second. `WEB_TRIPWIRE` is MEDIUM, and the `web-tripwire` playbook
notifies you of it, since you chose the address. `TRAP_TRAIL_FOLLOWED` is HIGH, and `trap-trail-followed` only notifies.
`web_scan = true` turns on all of these, and the six about
[floods and shared work](#floods-and-work-shared-between-many-addresses). The engine's summary is made from the review's counts; the pages asked for are the
scanner's own words and stay in `web-review`'s output.

### Which log is watched

The response engine reads one access log, the one `web_log` names. `megalodon respond init` writes it: of
`/var/log/nginx/access.log`, `/var/log/apache2/access.log` and `/var/log/httpd/access_log`, the log of the server
that is running; or else the first of them that exists.

It looks at which server is running because a log file outlives its server. A machine that had nginx and now runs
Apache keeps both files, and only Apache's is written. The first file that exists is then nginx's: empty, readable,
and nothing in it ever looks wrong.

A server counts as running when a process has its name (`nginx`, `apache2`, `httpd`) outside a container. An nginx
in a Docker, Podman or Kubernetes container shows among the host's processes under the same name, but it keeps its
log in the container, not in the host's `/var/log`.

A policy already written keeps the log it names. The engine reads that log as before. When it is the log of a
server that is not running, while another of the three is and keeps a log, the pass says so in its `gaps`
(`megalodon respond run` prints them):

```text
web: /var/log/nginx/access.log is the log of nginx, and no nginx is running here outside a container, while
apache2 is: requests to apache2 are not seen. If /var/log/apache2/access.log is the log it writes, set web_log to
that in the response policy
```

`megalodon report` says the same under "How you are protected", since nobody reads a scheduled pass's gaps. It
counts as a part of the protection that is not working when the log is read (for scans, or for a lure's page), and
as a note when the policy names the log and nothing reads it yet.

**What this does not tell:**

* **A log you named yourself.** Nothing is known about what writes a path that is not one of the three, so nothing
  is said of it.
* **Whether the running server writes its default log.** A site set up to log elsewhere, or in another format, is
  not noticed. The gap says "if".
* **A second server.** One log is read. Where nginx in front and Apache behind both run on the host, nginx's is
  chosen; where a server in a container serves a site too, its requests are not seen unless its log is the one
  named.
* **Where processes cannot be listed** (no `/proc`, or `/proc` mounted with `hidepid`): the first log that exists
  is chosen as before, and no gap is given.
* **A process named like a server.** The name is all that is checked. This is advice on setup, not a control.

## Web worker crashes (`web-crashes`)

```bash
megalodon web-crashes --input /var/log/nginx/error.log
megalodon web-crashes --input /var/log/apache2/error.log
journalctl -k -o short-iso --since -1d | megalodon web-crashes --input -
```

An exploit for a memory bug in a web server often crashes a worker before it works. nginx and Apache start a new
worker at once and the site keeps answering, so the only trace is one line in the error log. `web-crashes` reads
those lines:

| Finding | Severity | Means |
|---|---|---|
| `WEB_WORKER_CRASH` | MEDIUM | An nginx or Apache worker ended on a fault signal (SIGSEGV 11, SIGBUS 7, SIGABRT 6, SIGILL 4, SIGFPE 8) and was replaced. One finding per server per hour, counting the crashes it covers. |
| `WEB_CRASH_REPEAT` | HIGH | Three or more such crashes of one server within ten minutes. |

It reads nginx's `worker process N exited on signal 11`, Apache's `AH00051: child pid N exit signal Segmentation
fault (11)` and the kernel's `nginx[N]: segfault at ...` and `traps: httpd[N] general protection fault` lines, from
an error log, `kern.log` or `journalctl -k`. One crash logged by both nginx and the kernel counts once. Signals 9
(killed, often by the out-of-memory killer) and 15 (asked to stop) are not faults and are not reported. It exits
**1** on `WEB_CRASH_REPEAT`, like `web-review`. Input is bounded like the access log review: 64 MiB, 8 KiB lines,
500 findings. A file with no line in the form of such a log (an access log, say) is not a quiet server: the review says
so in `not_understood`, and the scheduled check lists it under `gaps`.

### Scheduled: `megalodon web-crashes check`

```bash
megalodon web-crashes check            # this machine's logs, the last 24 hours, kept for `megalodon report`
megalodon web-crashes check --hours 72 --log /srv/www/logs/error.log
```

The scheduler runs `web-crashes check --alert` hourly (minute 37). Without `--log` it reads the logs that exist of
`/var/log/nginx/error.log`, `/var/log/apache2/error.log`, `/var/log/httpd/error_log` and `/var/log/kern.log`
(`/var/log/messages` where there is no `kern.log`), each with its `.1` copy when that was written within the
window, so a daily rotation does not hide the crashes just before it. All of them go into one review, so a crash
nginx and the kernel both logged counts once. Crashes older than `--hours` (default 24) are counted in
`crashes_before_since` and not reported.

It exits **1** on any finding, and its result is kept for `megalodon report` and the HUD's
[Host checks panel](dashboard-http-contract.md) ("Web server crashes"). `--alert` sends only findings the previous
kept run did not have (same rule, server and first crash time), so a crash read again each hour is sent once.

These logs are usually readable by root and the `adm` group only. Run as another account, each unreadable log is a
gap that says so, and the report never calls that all clear. A machine with no web server installed has nothing to
report here; one with nginx or Apache installed but no error log where it usually writes one gets a gap asking for
`--log`. `--input` reviews a log once, as above, and is never kept: it may come from another machine.

### Why this was added (December 17, 2026)

OpenAI described "dynamic weird machine programming" on December 16, 2026: GPT-6 Cyber steered an exploit for
CVE-2026-123007, an nginx HTTP/2 heap overflow found by Ikotas Labs with Codex and fixed in nginx 1.31.9 and
1.30.7. On a heavily loaded Rocky Linux test server the hand-written exploit stopped in every run OpenAI observed;
the model-driven one reached code execution in every trial. OpenAI gave no trial counts and described no detection
signals ([OpenAI](https://openai.com/index/dynamic-weird-machine-programming/),
[CSO Online](https://www.csoonline.com/article/4261919/openai-demonstrates-ai-technique-that-adapts-exploits-during-execution.html)).

The written exploit stopped where going on would have crashed the worker, and the model read live memory and
picked another path. Two things follow for a defender, and this check is built around both:

* **Crashes still show the clumsy attempts.** Scanners that fire published exploits, and anyone tuning one, crash
  workers on the way. Nothing in MEGALODON watched for that before.
* **A clean error log proves nothing.** An exploit that adapts as it runs may crash no worker at all. The report
  says so in its `limits`. The fix that matters is the patch: `megalodon vulns check` reports a security update
  waiting for a service that listens beyond the machine (`VULNERABLE_EXPOSED_SERVICE`, CRITICAL).

The same reports advise reassessing deferred fixes that were put off because exploitation looked too complex, and
not adding an arbitrary "AI multiplier" to CVSS or EPSS scores. MEGALODON's [EPSS lookup](../megalodon/epss.py)
stays a population estimate, as before.

**What this does not tell:**

* **Which request crashed a worker.** The crash line names no client. Read the access log for the same minutes
  (`web-review`) for one address or one kind of request in common.
* **Whether it was an attack.** A broken module, bad memory or an old build crashes workers too. A burst asks for a
  check, not a conclusion.
* **Times across zones.** nginx and Apache write local time without a zone, and times are kept as written: windows
  are measured within one log.
* **Accuracy on real traffic.** Every test line is synthetic. No real crash or exploit was recorded.
