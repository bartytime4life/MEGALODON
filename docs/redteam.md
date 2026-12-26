# Guardian red team (in progress)

A purple-team harness: it runs attack *simulations* against an **isolated lab
you declare**, so MEGALODON is measured on what it actually detects. It is for
testing your own defenses. The [plan and rules of engagement](guardian-advice.md)
set the boundary; this page covers the part that is built so far.

**Nothing here attacks on its own.** The catalog tools open no socket. Running a
simulation against a lab host is the gated job of
[`tools/lab_runner.py`](lab-setup.md), which touches only a private lab subnet
the owner declared and authorized. No attack script runs against a target that
is not on that declared list.

## The technique catalog (SQLite)

```bash
python tools/redteam.py build
```

It writes `redteam-catalog.sqlite3` by joining MEGALODON's own detection rules
([`rule_catalog`](../megalodon/rule_catalog.py)) to the MITRE ATT&CK techniques
they cover (the pinned offline [ATT&CK table](../megalodon/attack_table.py)).
Each row is a rule, the ATT&CK technique(s) it maps to, the benign simulation
that would exercise it, and whether that simulation is built yet.

```bash
python tools/redteam.py coverage
```

## Declaring the lab

Before any simulation runs, declare the lab hosts from a lab config that records
your authorization (template: [`docs/examples/redteam-lab.json`](examples/redteam-lab.json)):

```bash
python tools/redteam.py targets --config my-lab.json
```

The config is checked by the same gate as `tools/lab_runner.py`: the subnets must
be private and non-documentation, every address must sit inside them, and the
`owner_authorization` block must be filled. Without it, nothing is declared and
nothing runs.

Three simulations are built today, because `tools/lab_runner.py` already
produces them against a declared lab: `SYN_FLOOD`, `PORT_SCAN` and
`DNS_TUNNELING`. The rest are in the catalog as `planned`, so coverage is honest
about the gap.

## Running an exercise (the suite)

`tools/redteam_exercise.py` drives one detection exercise end to end, but stops
at the wire. Its `plan` step freezes the labels and send plan for a small default
suite — one positive case for each built simulation — records the exercise in the
catalog, and prints the exact `tools/lab_runner.py execute` command each lab host
must run:

```bash
python tools/redteam_exercise.py plan --catalog redteam-catalog.sqlite3 --lab my-lab.json
# or the wrappers: scripts/redteam-plan.sh  (Linux) · scripts\redteam-plan.cmd  (Windows)
```

`plan` opens no socket and never sends a packet. **Start MEGALODON capture on
your lab sensor before the live send** — it only records traffic sent after it
starts, so capturing afterward would score real detections as misses. Then the
live send stays **your own per-host step**: you pick one shared UTC start, run
the printed `execute` command on each lab host, typing `--i-own-this-lab`
yourself. That deliberate friction keeps the owner in the loop. Pass `--case ID`
(repeatable) to choose other cases, or `--run-root DIR` to place the run
directories; a `--case` subset is scored only on the rules those cases run.

The default suite uses three cases from the shipped scenario
[`contracts/lab-scenarios/v1/edge-sweep.json`](../contracts/lab-scenarios/v1/README.md):
`syn-rate-120-per-10s` (SYN_FLOOD), `scan-30-ports-every-1s` (PORT_SCAN) and
`dns-tunnel-length-64` (DNS_TUNNELING). The example lab config maps exactly the
addresses those cases use, so it runs once you swap in your own lab machines.

## Scoring an exercise

With capture already running through the exercise, give the driver the rule IDs
MEGALODON actually raised (from its own findings). It records one result row per
simulation the exercise ran and reports what was caught and what slipped:

```bash
python tools/redteam_exercise.py score --catalog redteam-catalog.sqlite3 \
  --exercise EXERCISE_ID --observed findings.json
# or: scripts/redteam-score.sh / scripts\redteam-score.cmd
python tools/redteam_exercise.py history --catalog redteam-catalog.sqlite3
```

(`python tools/redteam.py score --observed findings.json` still gives the same
one-off reading without recording it.) Scoring covers only rules with a built
simulation. A rule that did not fire may be a real detection gap or a simulation
too weak to trip it. This measures detection coverage in your lab, not real-world
accuracy.

## What is not built yet

- Simulations for the `planned` techniques (host sweep, brute force, data
  exfiltration, beaconing). The exercise driver runs only the three built ones;
  the rest stay honest `planned` rows until each simulation is added to
  `tools/lab_runner.py`.
- Choosing techniques with a local model. That reuses the advisory guardian's
  closed-case pattern: the model sees technique names and results, never your
  real data.

General AI analysis stays [UNBOUND](qwen-runtime-unbound.md); nothing here lifts
that.
