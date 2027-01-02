# Attack stages: did they get in?

An [incident](incident-timeline.md) joins what the checks found. The first
question is how far it went. MEGALODON puts every finding it can raise at one
stage of an attack, or at none, and tells an incident by its furthest one:

| Stage | What a finding here is a sign of | For example |
| --- | --- | --- |
| Looking | Somebody looks around | `PORT_SCAN`, `WEB_PATH_SCAN`, `DECOY_TOUCH` |
| Trying | Somebody tries to get in | `BRUTE_FORCE`, `AUTH_FAILURE_BURST`, `WEB_ATTACK_SENT` |
| Got in | A sign-in worked that does not fit | `AUTH_SUCCESS_AFTER_FAILURES`, `LOGIN_NEW_SOURCE` |
| Running code | Something runs here that should not | `SERVICE_SPAWNED_SHELL`, `EXECUTABLE_IN_MEMORY` |
| Staying | Something was set up to stay or to let them back in | `PERSISTENCE_ADDED`, `WEB_SHELL_PATTERN` |
| Taking | Data or passwords are being read or sent | `CREDENTIAL_SWEEP`, `DATA_EXFILTRATION` |
| Covering tracks | Logs, sensors or programs are being hidden or changed | `LOG_DELETED`, `HIDDEN_PROCESS` |

<picture>
  <source media="(max-width: 600px)" srcset="../assets/docs/features/attack-stages-narrow.svg">
  <img src="../assets/docs/features/attack-stages.svg" alt="Seven attack stages on a made-up computer, from looking around to covering tracks. Each lists what is watched, what is not watched and what is not known." width="1200">
</picture>

*A made-up computer. Stages and names read from the code at [`3cf3ba68`](https://github.com/bartytime4life/MEGALODON/commit/3cf3ba68a061ec0074ac45e69cd19c3634d6d1bc).*

Floods, weak spots and findings that only say how something was done fit no
stage. The whole table is `PLACED` in `megalodon/attack_stage.py`, and a test
fails when a new rule is missing from it.

`megalodon timeline show`, `megalodon timeline list`, `megalodon report` and the
HUD's **Findings, Host checks** say it in plain words:

```text
Trying to get in from 2026-12-27 02:10 UTC. Furthest sign, at 02:14: running
code here. A command prompt is connected to another machine, as remote control
is. An installer, an update or your own script can look the same. No sign of
settling in to stay; the checks that look for it were running. No sign of taking
data, but this could be missed: network recording (not known: no traffic is on
record for that time) and decoy files (off: no log or file is named for it).
```

**Read the end.** For every later stage with no finding, it says whether what
would show that stage was running, off or not known, from the incident's first
finding to an hour after its last. The engine keeps a record of when it read each
source, so a check you turned on afterwards, or one that could read again only
later, is not counted as running then. "Off" is what the policy says today. "Not
known" is said when no unbroken record covers that time, or when no traffic is
on record, which a quiet network and a stopped recording both cause. Passes from
before this record existed count as not known.

A web attack names the visitor's address, and a shell the web server started
names a program, so the engine does not join the two. When both name the same
service within an hour, the web attack's incident points to the other one. It
says that only the service and the time link them, and joins nothing.

## `BREAKOUT`: from trying to running code within an hour

The response engine raises `BREAKOUT` (CRITICAL) once for an incident when a
finding of trying is followed, within an hour, by a HIGH or CRITICAL finding of
running code or a later stage. The `break-in-under-way` playbook only tells you.

The finding names no address, program, file or account. So no playbook can
block, stop or move anything with it, even one that lists those actions. It is
not a sensor of its own either: it never counts as the second source an action
needs.

A policy written by an earlier version does not have the playbook.
`megalodon respond missing` lists it, and `megalodon respond missing --toml`
prints it to append.

## `megalodon defense status`: what is watching here

```bash
megalodon defense status          # one page: each stage, what is on, what is off
megalodon defense status --json
```

For each stage it lists what watches for it on this machine: on, off or not
known. For what is off it gives what turning it on would record and the exact
setting or command. A check you just turned on is not known until a pass has read
it. Some rules are off until you choose them, because they
record more about you or need a baseline: looked-up names (`dns_names`),
encrypted-connection fingerprints (`tls_fingerprints`), forged answers on your
own network (`lan_integrity`), devices that go round your name server
(`dns_bypass`), decoy ports and addresses, trap addresses and decoy files.

It changes nothing. It reads the settings file, the response policy and the
response engine's record of its passes. Network recording counts as on when
traffic was recorded within the last hour. Give `--config FILE` when your
recording uses another settings file. [Tool readiness](tool-readiness.md) answers
a different question: which companion programs are installed. The HUD's Defense
Matrix lists each network rule with its stage, and does not look at this
machine's settings.

## Limits

- A stage says what a finding is a sign of. It is not proof that an attack
  worked, and each has ordinary explanations.
- **You can look like a break-in.** Several wrong passwords, a sign-in, and
  something HIGH within the hour from the same address or account raises
  `BREAKOUT`. Check whether it was you.
- An address to call home at, sent to your web server, and a lookup of such a name
  from here within ten minutes are said on both incidents, as "an attempt, then a
  call home". The two are not joined, and the codes are not compared.
- A later step of MEDIUM severity is shown as the furthest stage and raises no
  `BREAKOUT`: updates and new software cause many of those.
- An attack slower than an hour between its steps raises none, and neither does
  one whose steps share no address, program, file or account.
- Only findings the response engine received count. An attack no rule sees has no
  stage, and an incident that stops at "trying" does not prove that they failed.
- A fleet's joined incidents show no stage: what was watching each machine is
  not sent to the collector.
- Measured with synthetic findings only. How it reads on a real machine is not
  known yet.
