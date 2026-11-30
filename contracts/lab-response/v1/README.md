# M06 finite response experiment

**▽ Synthetic.** This contract describes an in-memory experiment. It is not
an action request, an operator authorization record, or an accepted gateway.

[`schema.json`](schema.json) closes the scenario shape. The
[`receipt schema`](receipt-schema.json) fixes every result to `synthetic_only`,
`HOLD`, and false authority flags. [`cases.json`](cases.json) lists expected
results for the nine retained scenarios. The implementation is
[`megalodon.lab_response`](../../../megalodon/lab_response.py); no production
module imports it or accepts its outputs.

All intent origins must be `operator`, and all actions must be
`mock_block_address`. The origin string is a self-asserted fixture field:
it does not authenticate a person, prevent an automated caller from fabricating
JSON, or establish authorization. Real intent admission needs a separately
reviewed identity and approval boundary. No such boundary is delivered here.

Targets are single canonical IPv4 addresses from RFC 5737's documentation
networks. CIDRs, hostnames, other IPv4 addresses and IPv6 are refused. There is
no backend selection, command, socket, callback, database or owner-config input.

## Bounds and semantic checks

- Input: at most 65,536 UTF-8 bytes, 16 distinct intent IDs, 16 initial foreign
  targets, and 64 ordered steps. Duplicate JSON keys and non-finite values refuse.
- Time: integer simulated seconds from 0 through 86,400. An intent lasts 1–900
  seconds. Steps cannot move time backward. Lifetime ordering, unique intent IDs
  and referenced-ID membership are semantic checks beyond JSON Schema. The
  runner also refuses float-encoded clocks such as `60.0`, which JSON Schema
  considers mathematically integral.
- Reasons: 1–160 printable ASCII characters. IDs: 1–48 lowercase ASCII letters,
  digits or hyphens, beginning with a letter. Refusals contain fixed codes only.
- The complete scenario validates before mock state exists. A refusal contains
  no partial journal or backend-call list. Direct Python callers must provide
  the same finite JSON-shaped input; the byte limit belongs to `run`/stdin.

## Operations

`submit` records a pending mock journal entry before adding a mock rule. A repeat
does not extend its lifetime. `withdraw` removes only a matching owned rule.
`reconcile` observes existing rules and retires missing or expired state;
it never reinstalls a missing rule. Terminal intent IDs cannot be resubmitted.

`crash` stops the simulated manager. `restart` rebuilds its state from the
retained in-memory journal and observes the mock rule dictionary. The `submit`
faults `before_apply` and `after_apply` stop it on either side of mock rule
creation. These are instruction-boundary experiments, not disk, power-loss,
hypervisor, database or native firewall durability tests.

`remove_rule` and `replace_rule` are explicit fixture faults representing an
external change to the dictionary, including while the manager is stopped.
Replacement assigns foreign ownership. Reconciliation/withdrawal must preserve
that rule and retain `needs_review`; the fault itself is not an enforcement call.

At each simulated time step, backend expiry is observed independently of whether
the manager runs. No real clock, sleeper, timer or service is used. `mock_timeout`
records the observation time, which may be later than the exact expiry; it is
not a measured native expiry latency.

## Reproduce

Run from a disposable development environment, with the test dependencies:

```bash
PYTHONDONTWRITEBYTECODE=1 python -m megalodon.lab_response \
  < contracts/lab-response/v1/fixtures/restart-after-apply.json
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest tests/test_lab_response.py
```

The first command reads stdin and writes stdout only. It does not load the owner
configuration or create a source evidence dataset. Exit 0 means the finite
experiment was processed, including scenarios ending in `needs_review` or active
rules. It never means M06, an operator or a host was accepted. A refused scenario
exits 2. See the [milestone gate and VM plan](../../../docs/lab-gateway-response.md).
