# Incident timeline

Every scheduled check feeds the [response engine](response-engine.md). The
engine ties findings that share an address, process, file, port, persistence
location or account into **incidents**. `megalodon timeline` tells each
incident as one story, in the order things happened:

- **findings**, from every check, with the addresses, programs, files and
  accounts each one named;
- **decisions**: the playbook that matched, each action it would take, and why
  a guard refused one;
- **actions** that [enforcement](enforcement.md) carried out, refused or failed,
  the evidence bundles it collected, and undos.

```bash
megalodon timeline list
```

```bash
megalodon timeline show 3f9c2a
```

```bash
megalodon timeline show --entity address:203.0.113.7
```

```bash
megalodon timeline show 3f9c2a --format html --output incident.html
```

* **`list`** shows incidents with activity in the last `--hours` (168 by
  default), worst first. Each line gives when the incident started and ended,
  its worst severity, which checks saw it, and how many actions were carried
  out. Only the response engine gathers findings into incidents: when it has
  never run here (`megalodon respond init`), `list` says so rather than "No
  incidents", which would read as all clear. When it has run, `list` also says
  what "no incidents" leaves out: that the engine stopped, and when; the times
  in between that it did not run; and what its last pass could not read. It
  adds nothing when the engine ran throughout and read everything. A pass
  counts as missed after three in a row. Findings a live watch hands over are
  not a pass. Passes are on record from the first one this version makes.
* **`show ID`** tells one incident, from first finding to last action. The
  start of an ID is enough. An incident that the engine later merged into
  another opens the one it became part of.
* **`show --entity KIND:VALUE`** follows one address, process, file, port,
  account or domain name (`name:`, for watchlisted and generated-looking
  names) across every incident that involved it. A peer address counts as
  the address it is. KIND is one of `account`, `address`, `device`, `file`,
  `name`, `namespace_address`, `persistence`, `port`, `process` and
  `process_id`; any other is refused with that list rather than finding
  nothing. Give an incident ID or `--entity`, not both.
* **`--format`** is `text` (the default), `json`, or, for `show`, `html`. The
  HTML page is static: it has no scripts and loads nothing from elsewhere.
  In a file or program name that is not UTF-8, text and HTML show each byte
  UTF-8 cannot read as `\xNN`, as in `shell\xff.php`; JSON keeps it as the
  escape `\udcff`.
* **`--output FILE`** writes the result mode 600. A timeline names addresses,
  programs, files and accounts, so keep exports where only you can read them.

## How far it got

Each incident says the furthest stage of an attack its findings are a sign of,
the finding that shows it, and whether what would show the later stages was
running: see [attack stages](attack-stages.md).

## Did it come back

Findings more than `correlation_minutes` apart (30 by default) are separate incidents. Somebody who is thrown out and
returns two hours later would look like a stranger. So each incident also says what links it to one up to 30 days
earlier:

| What it says | When |
| --- | --- |
| **Back after it was taken away** | A file was moved aside, or a startup entry disabled, by [enforcement](enforcement.md), and it is reported again |
| **Back after it was gone** | A check no longer found a web file, startup entry or changed program, and a later check did. So what you removed by hand counts too, if a check ran in between |
| **This may be the same attacker coming back** | Another finding names the same file, or the same startup entry, account change or key file, or a program outside the system's own folders |
| **Reported before** | The same finding again, with no removal recorded. It may have been there all along: a check says what stays true once a day |
| **Same address, account, system program, domain name or file that was only read** | Both findings are HIGH or CRITICAL. This is a weak link, because others use these too |
| **No proven link** | The incident began within an hour after an address was blocked, with the same kind of finding, a sign of somebody already inside. Nothing else connects them |

The response engine decides on a finding once a day. One that went away and came back within that day is added to the
timeline, but it is not decided again, so it sends no second alert. Run `megalodon timeline list` after you remove
something.

LOW and INFO findings, ports and process IDs link nothing. Nor do this machine's own addresses, its gateways and its
DNS servers. At most three earlier incidents are named.

When one check finds three or more new startup entries, accounts or keys, each of their incidents lists them together.
Look at all of them before you remove one. The check knows when it saw them, not when they were made.

**A link is not proof, and no link is not the all-clear.** An attacker can change everything a link is made of. Links
reach back only as far as the recorded files do. Like the stage, they are worked out when an incident is shown. They
join no incidents, decide nothing, are not sent to a fleet collector, and were tested with made-up records only.

## Names published from real break-ins

People who handled ARTEX break-ins described files, accounts and keys named
`i` or `zz` and a number, which rises as the attack goes on, and two web
clients that name themselves. This looks for those names on this computer:

```bash
sudo megalodon timeline names
```

It reads the names of files changed in the last 30 days, accounts, startup
entries, comments of SSH keys, the [command log](command-log.md), the usual web
logs, and what incidents recorded, so a file already removed is still told. It
changes nothing. `--days`, `--path`, `--web-log` and `--command-log` look
elsewhere.

| Looked for | Shown |
| --- | --- |
| `zz` and 3 to 6 digits, such as `zz4470` | Always |
| `artx` or `artex`, with or without a number | Always, except in MEGALODON's own folders |
| `norma/0.4` and `artex-enrich/1.0` in a web log | Always |
| `i` and 3 to 5 digits, such as `i6084` | Only when a recorded incident reports something, MEDIUM or worse, about the same file, account or address |
| `i386`, `i686`, `i915` and other names of ordinary parts | Never |

The list is in the order of the number, with the time beside it. When the two
orders disagree it says so: a file's time can be changed, and a name can be used
twice. For the command log it gives the line to read, never the command.

**A name is a clue, not proof.** Real security tests use the same names, and an
attacker can pick others. So this is not a finding: it has no severity, blocks
nothing, and is not read by the response engine or given to a model. When nothing
matches it says none of these names were found, which does not say nobody broke
in. Names starting with `zz` and no number are not looked for, because people name
settings files like that.

## When the attacked service has a fix waiting

An attack on a service with a known, unfixed flaw matters more than the same
attack on one that is up to date. When a finding names the service that was
attacked, the incident says what the last kept
[`megalodon vulns check`](known-vulnerable-software.md) found about it:

* **A fix is waiting:** the program, where it listens, the packages and, when
  [Ubuntu's notices](known-vulnerable-software.md#name-the-exact-cves) are kept,
  the CVEs, with known exploitation first. A service that still runs code an
  update replaced asks for a restart instead.
* **No fix was waiting,** with the time of the check. A flaw with no published
  fix would not show.
* **Cannot tell,** and why: the check never ran, is three days old or more,
  could not read everything (run it with `sudo`), had old package lists, did not
  see the service listening beyond this machine, or the program was not
  installed by the package manager. On dnf systems services are not matched to
  packages, so this is always the answer there.

Of incidents with the same severity, `list` and [`megalodon report`](security-report.md)
put those with an exploited flaw first, then those with a fix waiting, then the
rest, most recent first. "Cannot tell" and "no fix was waiting" are listed alike.

The attacked service is known for failed and unusual SSH logins, for requests in
nginx's or Apache's usual access log, for password guessing the network detector
saw against one of this machine's own ports, and for a service that started a shell. A
listening service that a finding names as a process is shown as "in this
incident". A shell or interpreter such as Python is matched only by process ID.
Other incidents, and those recorded by an earlier version, say nothing about it.

**This is context for you, and decides nothing.** It is worked out when the
incident is shown. It is not a finding or a source, so it never counts as the
second source an action needs. It changes no severity, playbook, target or
approval, is not sent to a fleet collector, and is not given to an assistant.

## Where it comes from

The timeline reads only what was already recorded. Each file below is mode 600
and refused if it is readable by others.

| File | Written by | Holds |
| --- | --- | --- |
| `~/.local/state/megalodon/observations.jsonl` | `megalodon respond run` | Every new finding with its incident, and every time two incidents were merged |
| `~/.local/state/megalodon/response-shadow.jsonl` | `megalodon respond run` | Each decision a playbook made, with its incident |
| `~/.local/state/megalodon/enforced.jsonl` | `megalodon enforce` | Each action carried out, refused, failed or undone, with its incident |

The rotated copies (`.1`) are read too, and every file is read to its end,
however large. Older ledgers and journals, written before findings and actions
carried their incident, are still read. Their actions are matched to their
decisions by time, rule, playbook, action and target. An action that matches
decisions in two incidents is left unassigned rather than guessed; it still
shows with `--entity`.

Each line is placed at the time the engine read it. A finding that says it
happened a minute or more before that (one the engine read late, or an old
detection store read for the first time) adds `(happened TIME)`, and its
incident starts then, not when it was read.

## Limits

* **Only what the engine saw.** A check that is not a response engine source,
  or a source that is off, adds nothing. The [scheduler](scheduling.md) runs the
  engine every five minutes.
* **New findings, once a day.** A finding that stays true is recorded when it is
  first seen and again a day later, not on every pass.
* **Incidents are the engine's.** Findings join an incident when they share
  something within `correlation_minutes` (30 by default). Findings further apart
  are separate incidents, [linked](#did-it-come-back) when they share something; `--entity` shows them together.
* **One machine's view.** `megalodon timeline push` sends this machine's
  timeline to the [fleet collector](fleet.md#incidents-across-machines), which
  joins incidents across machines.
