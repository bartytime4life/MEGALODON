# Exec graph: what each program starts, learned

`megalodon exec-graph` learns this host's own process tree: which programs each
program starts. It reports a new parent and child pair only where the parent's
children had settled into a closed set. [Process ancestry](process-ancestry.md)
judges a fixed list, such as a web server starting a shell. The exec graph has
no list. It learns that, on this machine, `cron` only ever starts `run-parts`,
or `postgres` only its own workers, and then notices when one of them starts
something else.

```bash
megalodon exec-graph check                # read the running processes, report, then learn them
megalodon exec-graph check --from-log     # read every start the command log wrote since the last run
megalodon exec-graph show                 # each parent: starts counted, children, missing mass
```

`check` exits 1 when there is a finding, 0 when there is none and 2 when it
cannot run. The model is `~/.config/megalodon/exec-graph.json`, a mode-600
file. Use `--model` to name another and `--no-record` to report without
learning.

## How surprising is a new child? Good–Turing missing mass

A login shell starts new programs every day. A database or cron daemon starts
the same few for months. So the same event, a parent starting a program it has
never started, means different things for different parents. For each parent,
the Good–Turing estimate of the chance that its next child is one never seen
before is

> missing mass = N₁ / n

Here n is the number of child starts counted for that parent, and N₁ is the
number of its children seen exactly once. This comes from I. J. Good, "The
population frequencies of species and the estimation of population
parameters", *Biometrika* 40 (1953), after Turing's wartime work. With no
singleton yet, the estimate is taken as 1 / n, never zero.

| Parent's history | New child is |
|---|---|
| fewer than 30 counted starts | learned, not reported (too little history) |
| missing mass above 0.05 | learned and counted as `expected_novelty` (new children are normal here) |
| missing mass from 0.01 to 0.05 | `EXEC_EDGE_NEW` LOW |
| missing mass at most 0.01 (100 or more starts with no singleton, for example) | `EXEC_EDGE_NEW` MEDIUM |

Each new pair is reported once and then learned. A finding gives the parent
and child program paths, the number of instances and the accounts they ran
as. It also gives the parent's counted starts, children, singletons and missing
mass, so the grade can be checked by hand.

## Where the starts come from

* **Running processes (default).** One snapshot of `/proc`. A process is
  counted once, by process id and start time, however many runs see it. A
  snapshot sees only processes alive when it runs, so short-lived children
  are counted only when a run catches them. Without root, another account's
  program is named by its 15-character kernel name (`comm:...`) and the
  result says so.
* **The command log (`--from-log`).** Every start that
  [`megalodon commands record`](command-log.md) wrote since the last run,
  short-lived ones included. A child's parent program is the latest earlier
  log line for its parent's process id. A process id seen earlier but started
  after the child is a reused id and is not used. A start whose parent began
  before the log is counted as a gap. The model remembers the log's key and
  the signature at the line where it stopped. If the log was started over
  (`commands init --replace`), it is read again from its first line, with a
  gap. The log is not verified here: use `megalodon commands verify` for that.
* **One source per model.** A start counted from `/proc` would be counted
  again from the log, so a model refuses the other source. Use `--model` to
  keep a second model.

## Boundaries

* **Command lines are not read into the model or shown.** Only program paths
  are kept.
* **A learned graph learns what it is shown.** A host already compromised
  when learning starts teaches the model its intruder's programs as normal.
  Other parents' grades do not depend on that.
* **Bounds.** At most 4,096 parent programs and 1,024 children each are
  learned (more is a gap), and the model file is capped at 16 MiB.
* No HUD panel and no scheduled job yet: run it from cron or a timer, or by
  hand.

Evidence covered: `tests/test_exec_graph.py` uses synthetic `/proc` folders
and command log lines. It covers a settled cron parent and a busy shell
parent, too little history, a long-running process counted once, a reused
process id, a restarted log, mixing sources, an unreadable path, a command line
that must never be stored, and unsafe or malformed models.
