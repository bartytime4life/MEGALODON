# Host security report and guided review

`megalodon report` puts the available saved findings, incidents and
protection status for the current account on one page. Start with the
verdict, the reported coverage and the timestamp of each check.

- **[since you last looked](#since-you-last-looked)**: what is new, what changed and what was not seen again;
- **[from your network to root](ways-in.md)**: the ways in, worst first, and on the web page a picture of them;
- **a verdict**: act now, review, parts not running (or not looked at), or all clear;
- **what to do next**, most important first, each step with its command: findings, then setup that is missing,
  checks that could not run or never ran, and last the checks that ran but could not look everywhere (with
  `sudo` when only root can see the rest). A search cut at its own limit of files, folders or seconds is cut
  again on the next run, so it is listed under its check with no step. Up to 12
  are listed, and the report says how many more there are; each check below says what it needs;
- **every check**, grouped as break-ins and backdoors, tampering and
  integrity, and weak spots, with what it watches and what it last found;
- **each finding**: what it means, how serious it is, and your choices;
- **incidents**: findings the [response engine](response-engine.md) joined
  into one story, and what [enforcement](enforcement.md) did about them;
- **how you are protected**: the schedule, the baselines, alerts, the
  response and enforcement policies, and the heartbeat.

```bash
megalodon report
```

```bash
megalodon report --format html --output ~/report.html
```

```bash
megalodon report --format json
```

* **Text** (the default) is for the terminal.
* **`--format html`** is one self-contained page, light or dark with the
  system, that works on a phone. It loads nothing from anywhere.
* **`--format json`** is for programs.
* **`--output`** writes the report to a file, mode 600, and prints the
  verdict. It names programs, files and addresses on this machine.
* **`--all`** lists every kept finding of each check; otherwise the first 25
  are listed, with how many more there are.

The [scheduler](scheduling.md) writes the HTML page to
`~/.local/state/megalodon/report.html` every morning (the `report` job).

## Since you last looked

The first part of the report says what is different from the last time you looked:

- new findings, sign-ins that did not fit, and programs that started listening;
- new ways to become root, and new keys that can sign in;
- ports for which this computer's firewall now answers differently;
- things you have seen before that are different now;
- things that were not seen again.

You decide when you have looked. Read the report, then run:

```bash
sudo megalodon report --looked
```

Leave out `sudo` if your own account runs the checks. It prints the report once more, and the next one says what is new from then on. Nothing else moves the mark. A scheduled report does not, and neither does a report you only print. If the report could not be written, the mark stays where it was.

- **"Not seen again" does not mean fixed.** It is said only after a run that read everything. Sign-ins and connections are single events, so they are never listed there.
- **A check that ran while the report was being shown** is not lost: what its last run found is new next time, and the report says that not every run of it was followed.
- **A watch that runs all the time** counts only while it runs. One that is stopped, or whose log cannot be read in full, is named, and nothing it saw is then called not seen again.
- **"Not checked since"** names the checks with no run since you looked. They may have missed something new.
- **"Only partly checked"** names the checks whose last run failed or could not read everything.
- **Something that came and went** is still listed, because each run is followed once there is a mark. A run that could not be followed is pointed out.

The mark and what was followed are in `looked*.json` beside the saved results, readable by that account only. Each account has its own. Up to 300 new things are kept for each check, and the rest are counted.

This was tested on 24 made-up series of runs, whose right answers were [written down first](../tests/fixtures/since_looked/README.md). A review then found five mistakes, now fixed, each with a test that failed first. It has not been used on a real computer over several days.

## Where it comes from

The report reads saved results and local setup status. It runs no watch checks or suggested commands. Use `--output` to write an owner-private copy.

* **Each check's latest result.** Every `megalodon CHECK check` keeps what it
  found, when, and its exit code in `~/.local/state/megalodon/results/`
  (mode 600, in a mode-700 folder). The scheduled jobs so keep the report
  current. Only a check of the machine's own baseline is kept: one given
  `--manifest` checks another baseline, not this machine's state.
* **The live watches.** Credentials, process ancestry, listeners, egress, the
  web root and devices run all the time once scheduled. The report says
  whether their service is running. The listener and web-root watches
  append what they see, as they see it, to a log of their own
  (`listeners-seen.jsonl`, `webroot-seen.jsonl`, mode 600), listed under the
  check with when, beside what the last `check` found: a listener or web
  script the watch saw may be gone, and a check cannot see it again. A check,
  failed or not, only replaces its own result; `accept` or a new baseline
  clears both. The watch projection retains up to 500 entries with full detail. The default
  report shows up to 25 per check. A saturated log can retain severity counts
  without full detail, and reports an "at least" count at its upper bound. Findings an earlier version
  kept in the check's result are moved into the log, with when, before a
  check replaces that result: once, under a lock (`flock`, so on Linux), and
  listed in the order they were seen. That lock coordinates cooperating local processes. The log is only ever opened as a
  private regular file you own, never through a link or as a pipe; one that is not
  is that check's error. A finding a full disk or a crash cut short is left
  unreadable and skipped, and the next one starts a line of its own, so it is
  still listed; the cut-short one is not, and the watch says on stderr that
  it was not kept. The other watches pass what
  they find to the response engine, and it reaches the incidents.
* **Incidents** of the last week (`--hours` to change), from the response
  engine's ledger and the enforcement journal, as `megalodon timeline` tells
  them. An incident that is an [automated campaign](automated-campaigns.md), a
  followed [agent lure](host-tripwires.md#agent-lures-catching-an-ai-agent-at-work),
  or both ("An AI-driven attack") is listed with those first and says what it
  means in plain words. So is one where a
  [plain lure](host-tripwires.md#plain-lures-for-agents-that-take-what-they-read-as-data)
  was used, which a person would use too. When the attacked service
  [has a security fix waiting](incident-timeline.md#when-the-attacked-service-has-a-fix-waiting),
  the incident says so and is listed before others of its severity. The HUD's
  Host checks panel shows the first five incidents the same way.
* **The setup**: which scheduled jobs are installed, which still need a
  baseline, the alert settings, the response and enforcement policies, and
  the heartbeat. Each is read by the module that uses it, so a policy that
  module would refuse is reported as not working, and enforcement pinned to a
  response policy that has changed since is reported as carrying nothing out.
  A response policy whose engine has not run, stopped running or could not read
  one of its sources is reported as such, with how long ago it last ran.
  Alert settings are reported with what the destinations did: one that refused
  the latest alert is named, with how many in a row, since when, and when it
  last took one. One that has taken none yet is not called working. See
  [is anything arriving](off-machine-alerts.md#is-anything-arriving).
  A response policy that reads the access log of a web server that is not
  running, while another is, is reported too: see
  [which log is watched](host-tripwires.md#which-log-is-watched).
  Without systemd the schedule is crontab lines you add yourself; the report
  cannot see them, and says so. A job set up by hand rather than from a
  baseline is named with its own command: the heartbeat and the pushes to the
  fleet collector wait for `heartbeat init` and the address of your monitor,
  the command log for `commands init` and a key kept off the machine.
  `schedule install --take-baselines` sets up neither. Each job that waits
  is named in that line, and only there: its check, which could not run for
  want of the same baseline, or has not run at all, is not a second next step,
  and its own "run it" is that baseline (`megalodon logins learn`), not a
  check that would only ask for it.
* **Commands you can type as they are**: in root's report, each `megalodon`
  command is given as root's scheduled jobs run it, with `sudo` when you ran
  the report with `sudo`. For a copy of MEGALODON kept in a folder, that is
  `sudo /usr/bin/env PYTHONPATH=/opt/megalodon /usr/bin/python3 -s -P -m
  megalodon ...`. A bare `megalodon` typed at your own prompt would run as you,
  on your own results. `megalodon review` run as root runs a choice with
  root's copy, without a second `sudo`.
* **A finding seen again and again is listed once**: one with the same
  severity, rule and place is shown once, with how many times it was found
  ("tcp:5193 (7 times)"), so the findings after it are not pushed off the
  list. The counts still count each one, and the check's own output lists
  each.
* **Whatever form a finding takes**: suspicious entries a persistence baseline
  recorded without review are findings too, and a check that exited with
  findings this report cannot list is shown as such, never as nothing found.
  A result file that cannot be opened is that one check's error.
* **Never all clear on missing information**: incidents that cannot be read,
  a watch that stopped, a check that failed after finding something, or a
  check that could not look everywhere (an unmounted partition, processes it
  could not read) keep the verdict from "all clear", and each is among the
  next steps. Any finding at all, LOW and INFO included, is "review".
* **Unknown result freshness is a gap.** A saved result whose timestamp is
  missing, unreadable or later than the report time cannot support "all clear".
  JSON, text and HTML retain its original time and findings, say that freshness
  is unknown and suggest running the check again. A future time is compared
  with this report's local clock; the report does not establish which clock
  was correct or change either time. Old watch observations still describe
  when something was seen, rather than proving that its watch stopped.
* **Findings from an unreliable clock are marked.** A finding recorded while
  the clock was unsynchronized, around a step, or in a period no clock check
  covered shows its recorded time and a label such as `[clock stepped]`. It
  still counts in full. See [clock quality](clock-quality.md#labels-in-the-report).

Each check is shown as:

| Status | Means |
| --- | --- |
| clear | No finding was recorded in the last check. Read its gaps and time before interpreting coverage. |
| to review | Its last run found something; the findings follow, worst first |
| watching | A live watch is installed and running |
| not run | It has never run; run it, or schedule it |
| broken | Its last run failed (the report gives the reason it printed, or the error it stopped on), its watch is installed but stopped, or its saved result cannot be trusted |

A report verdict of **all clear** describes the available configured scope. Unobserved systems, sources and time windows are outside it. The CLI returns 0 when it renders successfully even when the verdict calls for action.

A check whose last run is more than three of its scheduled intervals old is
marked out of date: its timer may have stopped. One with findings is still one
next step, what it found with how old that is, since its command runs it again.

What a check found still counts when something else went wrong: a run that
found something and then failed (an alert it could not send), or a live
watch that has stopped, shows its findings and says what went wrong, and
that problem is among the next steps.

### A finding is fixed only after a complete re-read

A finding the last run had is counted as gone only when the next run read
everything it looks at: it finished (exit 0 or 1), named no gap and kept its
whole result. After an incomplete run (a folder it could not read, a cut
result, a run that could not finish) the earlier finding stays open. The
report lists it with "Still open: not seen again since TIME, but the runs since
did not read everything", it still counts toward the totals and the verdict,
and the check's line says how many earlier findings are still open. Each one
keeps the time it was last seen across further incomplete runs.

When a complete run no longer sees earlier findings, the check's line says
how many are "gone after a complete re-read". `accept`, a new `baseline` or
`learn` for that check also ends what was kept open, since those findings are
what you just accepted. At most 200 earlier findings are listed per check; the
rest are still counted by severity.

**Why the disappearance count can be smaller than expected.** Suppose two
earlier medium findings have counts but no saved identities. On a complete
re-read, one distinct medium finding has no match among the named records.
It could be one of those two, so only one disappearance is certain. A finding
already matched by identity cannot account for another one. This is the
[minimum-count rule from #1633](https://github.com/bartytime4life/MEGALODON/pull/1633).
Disappearance alone cannot identify what changed or prove a repair.

For software updates, the report goes further: under "Updates
waiting" each fix ends as fixed, still present or cannot tell, with the
versions seen before and after. See
[proof of fix](known-vulnerable-software.md#proof-of-fix). While a fix cannot be
told, the report counts it among what the check could not see, so it is never
"all clear".

A check that names no gaps at all is treated as having
read everything, so this rule is only as good as each check's own gap
reporting. A check that found nothing but named a gap says "Nothing found in
what it could read".

An audit on Dec 19 2026 looked at each kept check for a gaps list in its
result. Every check but one returns one (for unreadable files, processes or
partitions, and cut reads); how complete each list is was not re-verified
check by check. `logins check` returned none; it now names two: a
wtmp larger than the 200,000 records it reads, when the oldest record read is
newer than the last check, and a rotated `auth.log.1` (or `.1.gz`, `.0`)
changed after the last check, whose newer logins were rotated out unread. The
sensor-tamper check names no gaps of its own on purpose: a file it cannot read
records no digest, which shows as a change, so it is a finding rather than a
silent skip.

## Your choices for each finding

Every finding lists what you can do, each as the exact command. Nothing is
carried out by the report.

* **Look closer**: the check's full report, and everything recorded about
  the same file, address or persistence entry, in order
  (`megalodon timeline show --entity ...`).
* **Keep evidence** before anything changes, for serious break-in and
  tampering findings (`sudo megalodon evidence collect`).
* **It is expected**: for most checks, `accept` records the current state as
  the new baseline (all of that check's current changes, not only this one).
  The process ancestry, egress and credential watches allow the one program
  instead, and the login watch learns the logins seen since.
* **Fix it**, where there is one fix: install waiting updates, restart a
  service still running replaced code, refresh the package lists.
* **Contain it**: see what the response engine would do
  (`megalodon enforce run --dry-run`). Containment is carried out only for the
  actions and playbooks you list in `~/.config/megalodon/enforce.toml`.
* **Undo** what enforcement did: `megalodon enforce list`, then
  `megalodon enforce undo ID`.

## Going through it: `megalodon review`

```bash
megalodon review
```

`review` goes through the same findings and incidents one at a time, worst
first. For each, it shows what happened and what it means, then your
choices as a numbered list. Pick one and it shows the exact command, then
asks before running it: only `y` or `yes` runs it. The command runs as the
arguments shown, without a shell, and as this installation's `megalodon`.
A choice with a placeholder or alternatives (`sudo systemctl restart
SERVICE`, apt or dnf) is printed for you to adapt and run, never run for
you. `s` or a blank answer skips a finding; `q` stops. Any other answer
that is not a choice's number also skips: a number counts only when written
in decimal digits, so a superscript or circled digit (`²`, `①`) skips.

Each choice you make, and the exit code of what ran, is appended to
`~/.local/state/megalodon/review.jsonl` (mode 600): a record of how each
finding was handled. `review` needs a terminal; without one it refuses, and
`megalodon report` prints the same choices.

## Safety

Everything a finding names (a path, a program, an address, a log line) can
be chosen by an attacker. In the report:

* control and text-direction characters are replaced, and long values cut;
* a byte of a file name that is not UTF-8 is shown as `\xNN`, such as
  `shell\xff.php`;
* every value in a command is shell-quoted, so a file name cannot run a
  second command when you copy the line. A name that is not UTF-8 is written
  as `$'shell\xff.php'`: bash, zsh and ksh read it back as the file's own
  name (dash does not), and `megalodon review` runs it with that name;
* the HTML page escapes everything, runs no script, and forbids loading
  anything (a Content-Security-Policy of `default-src 'none'`).

Read a command before you run it all the same.

## Limits

* **As fresh as the last run.** A check that has not run since a change
  cannot report it. The scheduled jobs keep it current.
* **One account's view.** Results are kept in the home of the account that
  ran the check. Run the report as the account the schedule runs as (root
  for the full schedule). When root runs this machine's checks and your
  account has none of its own, your report says so and gives one step: the
  command for root's report, with the launcher root's jobs run
  (`sudo /usr/bin/env PYTHONPATH=/opt/megalodon ... -m megalodon report`).
  It does not list your account's older results, which `--format json` still
  has, or ask you to set up a second schedule; `megalodon review` points you
  to root's review.
  The JSON report includes an additive `account_scope` object (schema
  `megalodon-account-scope-v1`). Its `reported_account` identifies the
  account represented by the report, and `user_view` and `root_view` say
  whether that account's rows are included in the JSON. Included does not
  establish current or complete coverage. `system_unit_markers` reports a
  count only when marked system unit files are observed; a missing count
  means unknown, not that no system schedule exists. Unit markers do not
  establish whether jobs are running, which account they execute as, or
  whether their checks succeeded. `system_protection` remains
  `unverified`. This metadata does not change the legacy verdict or
  recommendations, consult another account's private results, or enable
  any action.
* **Most live watches report through incidents.** The credential, ancestry,
  egress, device and container watches' findings are in the incidents,
  decided by the response engine, not listed per check.
* **The dashboard does not show it yet.** Open the HTML page instead.
* **Choices are commands, not judgments.** "It was you" accepts what the
  check sees now; only you know whether a change was yours.
