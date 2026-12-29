# Guardian requests

`megalodon guardian` lets an outside assistant, such as an AI agent
investigating an incident, **ask** for a response. You approve each request.
MEGALODON's own [enforcement](enforcement.md) step then carries out exactly
that request, with a recorded way back.

**A model may request a response. It cannot authorize one.** Nothing here
runs a model, installs an agent or opens a connection, and the feature is off
until you turn it on. Local AI in this release stays `UNBOUND`.

Want to know what a finding means and what to do first? That is
[guardian advice](guardian-advice.md). It cannot ask for or carry out an action.

## Try it first

```bash
megalodon guardian rehearse
```

If your terminal says `megalodon: command not found`, [see the terminal command notes](../INSTALL.md#run-megalodon-commands-in-a-terminal).

A scripted stand-in asks for things in a throwaway folder: a valid request, a
made-up target, a path instead of a target number, an action that is not on
the list, a command in an extra field, an old case, a repeat and a wrong
approval code. It then approves one request, checks that a throwaway file is
moved aside, and puts it back. It uses no model and none of your files. It
shows that the rules hold on this machine. It says nothing about how well a
model would judge a real incident.

## What an assistant can do

| Command | What it gives |
| --- | --- |
| `guardian incidents` | Incidents of the last day: an ID, how many findings, the worst severity, the rule names and the time last seen |
| `guardian case INCIDENT` | One incident's findings and its targets as numbers (`t1`, `t2`), each with one possible action, and whether that action is open now |
| `guardian request` | Asks for one action on one numbered target. Reads one JSON object of at most 2,048 bytes from standard input |
| `guardian outcome REQUEST` | `waiting`, `expired`, `denied`, `withdrawn`, `approved`, `applied`, `failed`, `not_carried_out`, `ended` or `outcome_unknown` |

A case never holds an address, a path, a program name, a log line or a
finding's own text. Attackers can write into those, and a model that reads
them can be steered. What each number stands for stays on your machine and is
shown only to you.

An agent on another machine makes the same four calls through
`megalodon guardian intake`. See [connecting an agent](guardian-connection.md).

A request has exactly these fields:

```json
{
  "schema": "megalodon-guardian-request-v1",
  "case": "case-0123456789abcdef",
  "action": "quarantine_file",
  "target": "t1",
  "reason": "MALWARE_SUSPECTED"
}
```

* **`action`** is `suspend_process`, `block_address` or `quarantine_file`.
  Each can be undone. A process is a target only when the finding names it by
  PID and start time.
* **`reason`** is one of `ACTIVE_INTRUSION`, `MALWARE_SUSPECTED`,
  `RANSOMWARE_SUSPECTED`, `DATA_LEAVING`, `CREDENTIAL_THEFT` or `OWNER_ASKED`.
  There is no free text, so an assistant cannot use a request to persuade you.

Anything else is refused with a fixed code, such as `UNKNOWN_TARGET`,
`CASE_EXPIRED` or `ALREADY_REQUESTED`. At most 16 requests wait at once and at
most 60 attempts are read in an hour. A request you deny is refused for a day.

## What you do

1. **Add the playbook.** Read it, append it, then pin the policy again:

   ```bash
   megalodon guardian playbook
   ```

   ```bash
   megalodon guardian playbook >> ~/.config/megalodon/response-policy.toml
   ```

   ```bash
   megalodon enforce init --replace
   ```

   `enforce init --replace` writes a policy that is off. Set it up again as
   [enforcement](enforcement.md#turning-it-on) describes, with
   `"guardian-request"` in `playbooks` and the actions you want in `actions`.
2. **Turn requests on**, at a terminal:

   ```bash
   megalodon guardian enable
   ```

3. **Read a request**, [on screen](#approve-on-screen) or in a terminal.
   `guardian status` lists those waiting. `show` prints
   the exact action, target and duration, the finding behind it, and the
   command that approves it:

   ```bash
   megalodon guardian show REQUEST
   ```

4. **Approve or deny it.** The code is tied to that request, action, target,
   duration and policy. If any of them changes, the code no longer works.

   ```bash
   megalodon guardian approve REQUEST --code CODE
   ```

   ```bash
   megalodon guardian deny REQUEST
   ```

5. **Undo it** like any other action: `megalodon enforce list`, then
   `megalodon enforce undo ID`.

To stop at once, run `megalodon guardian disable`. It works with a missing or
broken policy, and it withdraws approved requests that were not yet carried
out. What was already carried out stays until you undo it.

## Approve on screen

While the [HUD](hud-workflow.md) is open, a notice in every room says when a
request is waiting. It opens **Assistant requests** in Findings, which shows
the same facts as `guardian show`: the exact target, how long, the finding
behind it and the time left.

<picture>
  <source media="(max-width: 600px)" srcset="../assets/docs/features/hud-guardian-approval-narrow.jpg">
  <img src="../assets/docs/features/hud-guardian-approval.jpg" alt="A made-up request in the HUD to block one address for 60 minutes. It shows the finding behind it, the time left, and the buttons Approve and Deny." width="1200">
</picture>

*Made-up data. The real page at [`3cf3ba68`](https://github.com/bartytime4life/MEGALODON/commit/3cf3ba68a061ec0074ac45e69cd19c3634d6d1bc), with a yellow strip added to the picture. No assistant asked for this.*

* **Approve** takes two clicks. The second button repeats the action, and
  sends the code that came with the request on your screen. The same checks
  run as in a terminal. If the request changed, nothing is approved.
* **Deny** takes one. **Turn requests off** is `guardian disable`. Turning
  them on stays in the terminal.
* A line in yellow says when approving would not be carried out: enforcement
  is off, not scheduled, or does not list the action.
* Characters that do not print, such as ones that make `exe.jpg` out of
  `gpj.exe`, are shown as codes.

The screen needs the local HUD, not run as root. Where root runs the
scheduled checks, it shows the command to use instead, unless you
[let it answer for root](#answer-roots-requests-on-screen). If you set a HUD
password, it applies here too. The audit file records where each answer was
given (`via`: `hud` or `terminal`).

Run these commands as the account that runs the response engine. When the
[scheduler](scheduling.md) runs enforcement as root, that is root.

## Answer root's requests on screen

Scheduled enforcement always runs as root, so its requests are kept in root's
account. The HUD must not run as root. To answer those requests in the HUD
anyway, let your account do so, in a terminal:

```bash
sudo megalodon guardian screen on
```

It asks you to choose an **approval passphrase**. From then on, the HUD shows
root's requests, and each approval asks for that passphrase. Use one you use
nowhere else. Where `megalodon` is not on root's path, the screen shows the
full command.

This opens a way from your account to root that was not there before:

| A program running as your account can now | Without the passphrase |
| --- | --- |
| Read root's waiting and recent requests, with their targets | Yes |
| Deny a request, or turn requests off | Yes |
| Approve a waiting request | No |
| Turn requests on, ask for an action, choose a target, undo an action or run a command as root | Never |

* **How it is built.** systemd listens on a local socket that only root and
  your account can open. Each question starts a root process that reads one
  line, answers it and ends. It checks which account is asking.
* **Wrong passphrases** are recorded in the audit file. After five in 15
  minutes the screen cannot approve, even with the right one, until the first
  is 15 minutes old. A terminal still can.
* **What the passphrase cannot stop.** A program that has taken over your
  account could change what the HUD shows, or read the passphrase as you type
  it. The same is true of your `sudo` password.
* **Never name an account the assistant uses.** Accounts of services are
  refused.
* **Change it** by running the command again. **Close it** with
  `sudo megalodon guardian screen off`, which also forgets the passphrase.
  `schedule remove` closes it too.

## Hear about a request

A request waits about ten minutes, so it is worth an alert. Set up at least
one [alert destination](off-machine-alerts.md): a desktop pop-up, a phone push
or your own webhook. Then, as the account that runs the response engine:

```bash
megalodon schedule install --yes --only guardian-notify
```

Every minute, this job looks for waiting requests and sends one notice, such
as "2 requests waiting for your answer, until 14:05 UTC". You cannot approve
from the notice. Open the HUD or run `megalodon guardian status`.

* **It never says what a request targets.** An attacker may have written that,
  so read it beside its evidence. This holds with `detail = "full"` too.
* **Each destination is told once per request.** One that did not accept the
  notice is tried again every minute until the request expires. Then the job
  shows as failed in `systemctl` and its journal.
* **The minimum severity does not apply.** A request always counts.
* The assistant is not told whether you were alerted.

`megalodon guardian notify` does the same once, by hand.

## What is checked, and when

| When | Checks |
| --- | --- |
| **Asking** | Guardian on; exact fields; case no older than `max_observation_age_minutes` (10 by default); target from that case; evidence fresh; response-engine guards; not a repeat |
| **Approving** | Everything again, on the evidence as it is then; your code; the same response policy |
| **Carrying out** | Every [enforcement check](enforcement.md#when-a-decision-is-carried-out), and the guardian's own record that this exact request was approved and not withdrawn |

* **Asking or approving does not make evidence newer.** It ages from when the
  target was last seen. If the response engine sees the same finding again,
  it counts from then. After that, the assistant has to ask from a new case.
* **Findings cannot trigger this playbook.** The response engine skips
  `guardian-request` for every finding, including one that another tool pipes
  in under the rule name `GUARDIAN_REQUEST`.
* **The guards are the same as for any other decision.** They protect your
  own networks and addresses, system programs, the never-touch lists and the
  hourly and daily limits.

State is in `~/.local/state/megalodon/guardian.json` and every request,
refusal, approval and denial in `guardian-audit.jsonl` beside it (both mode
600). Approved requests also appear in the response ledger, the enforcement
journal and the [incident timeline](incident-timeline.md).

## Limits

* **No agent is included or accepted.** NVIDIA NOCA was the reason for this
  design. It has not been installed, connected or tested with MEGALODON.
* **It is not a sandbox.** The terminal check and the screen's two clicks stop
  accidents, and other websites cannot answer for you. A program already
  running as your account could imitate a terminal, use the HUD or edit your
  files. Run an agent on another machine and let it reach only
  the four assistant calls, as [connecting an agent](guardian-connection.md)
  describes.
* **Identifiers are hidden, patterns are not.** A case still tells the
  assistant which rules fired, how severe they are and when.
* **You have to be there.** With the default limits a request and its evidence
  last about 10 minutes. For threats that cannot wait, allow the ordinary
  playbooks in enforcement.
* **A wrong finding is still wrong** after an assistant agrees with it.
  Read the target before you approve.
* Tests and the rehearsal use synthetic findings. They are not evidence of
  detection accuracy or of any model's judgment.
