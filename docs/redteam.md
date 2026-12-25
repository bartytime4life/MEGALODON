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
about the gap. The attack scripts for the planned ones are written once you
declare the lab machines.

## Scoring an exercise

After a run, give the tool the rule IDs MEGALODON actually raised (from its own
findings) and it reports what was caught and what slipped:

```bash
python tools/redteam.py score --catalog redteam-catalog.sqlite3 --observed findings.json
```

It scores only rules with a built simulation. A rule that did not fire may be a
real detection gap or a simulation too weak to trip it. This measures detection
coverage in your lab, not real-world accuracy.

## What is not built yet

- The attack scripts and batch files for the `planned` techniques. They wait for
  your lab declaration and sign-off.
- Choosing techniques with a local model. That reuses the advisory guardian's
  closed-case pattern: the model sees technique names and results, never your
  real data.

General AI analysis stays [UNBOUND](qwen-runtime-unbound.md); nothing here lifts
that.
