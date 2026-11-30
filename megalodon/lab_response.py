"""Finite, in-memory M06 response experiments. No host or response-engine adapter.

An ``origin: operator`` field is a scenario assertion, never authentication.
The mock uses documentation IPv4 addresses and a simulated clock. Its journal
survives a *simulated* restart only; it makes no filesystem durability claim.
Every result retains HOLD and grants no authority, even when every mock case
passes. Production admission, intent creation and enforcement remain separate.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sys

SCENARIO_SCHEMA = "megalodon-lab-response-scenario-v1"
RECEIPT_SCHEMA = "megalodon-lab-response-receipt-v1"
MAX_INPUT_BYTES = 65536
MAX_INTENTS = 16
MAX_STEPS = 64
MAX_TTL_SECONDS = 900
MAX_CLOCK_SECONDS = 86400
_ID = re.compile(r"[a-z][a-z0-9-]{0,47}")
_DOCUMENTATION = tuple(ipaddress.ip_network(net) for net in
                       ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
REMAINING_GATES = (
    "predecessor_acceptance",
    "passive_sensor_lab_proof",
    "new_owner_lab_authorization",
    "alert_only_lab_acceptance",
    "bounded_prevention_lab_acceptance",
    "exact_candidate_independent_and_owner_disposition",
)
AUTHORITY = ("host", "firewall", "response_engine", "model", "detector",
             "installation", "release", "deployment")


class ScenarioError(ValueError):
    """Fixed, path-free refusal; no caller-supplied data in diagnostics."""


def _require(condition, code="LAB_INVALID_SCENARIO"):
    if not condition:
        raise ScenarioError(code)


def _shape(value, keys):
    _require(type(value) is dict and set(value) == set(keys))


def _integer(value, maximum):
    _require(type(value) is int and 0 <= value <= maximum)
    return value


def _target(value):
    _require(type(value) is str and len(value) <= 15, "LAB_DOCUMENTATION_TARGET_REQUIRED")
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        raise ScenarioError("LAB_DOCUMENTATION_TARGET_REQUIRED") from None
    _require(str(address) == value and any(address in net for net in _DOCUMENTATION),
             "LAB_DOCUMENTATION_TARGET_REQUIRED")


def _digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def validate(scenario):
    """Validate the entire finite scenario before constructing mock state."""
    _shape(scenario, ("schema", "intents", "steps", "initial_foreign_targets"))
    _require(scenario["schema"] == SCENARIO_SCHEMA)
    intents, steps, foreign = (scenario[k] for k in ("intents", "steps", "initial_foreign_targets"))
    _require(type(intents) is list and len(intents) <= MAX_INTENTS)
    _require(type(steps) is list and 1 <= len(steps) <= MAX_STEPS)
    _require(type(foreign) is list and len(foreign) <= MAX_INTENTS)
    ids = set()
    for intent in intents:
        _shape(intent, ("intent_id", "origin", "action", "target", "created_at", "expires_at", "reason"))
        name = intent["intent_id"]
        _require(type(name) is str and _ID.fullmatch(name) is not None and name not in ids)
        ids.add(name)
        _require(intent["origin"] == "operator", "LAB_OPERATOR_SCENARIO_REQUIRED")
        _require(intent["action"] == "mock_block_address", "LAB_MOCK_ACTION_REQUIRED")
        _target(intent["target"])
        created = _integer(intent["created_at"], MAX_CLOCK_SECONDS)
        expires = _integer(intent["expires_at"], MAX_CLOCK_SECONDS)
        _require(1 <= expires - created <= MAX_TTL_SECONDS, "LAB_EXPIRY_INVALID")
        reason = intent["reason"]
        _require(type(reason) is str and 1 <= len(reason) <= 160 and
                 all(32 <= ord(c) <= 126 for c in reason))
    for address in foreign:
        _target(address)
    _require(len(set(foreign)) == len(foreign))
    last = 0
    for step in steps:
        _require(type(step) is dict and type(step.get("operation")) is str)
        operation = step["operation"]
        keys = {"operation", "at"}
        if operation in {"submit", "withdraw", "remove_rule", "replace_rule"}:
            keys.add("intent_id")
            _require(type(step.get("intent_id")) is str and step["intent_id"] in ids)
        else:
            _require(operation in {"reconcile", "crash", "restart"})
        if operation == "submit" and "fault" in step:
            keys.add("fault")
            _require(step["fault"] in ("before_apply", "after_apply"))
        _shape(step, keys)
        at = _integer(step["at"], MAX_CLOCK_SECONDS)
        _require(at >= last, "LAB_CLOCK_ROLLBACK")
        last = at


def simulate(scenario):
    """Return a deterministic mock receipt. This function performs no I/O.

    Neither this API nor its receipt is accepted by any production consumer.
    Fault steps alter only the synthetic rule dictionary. A restart rebuilds
    local state from the mock journal and observes rules without reapplying.
    """
    validate(scenario)
    # Copy admitted primitives: caller mutation cannot change the experiment.
    scenario = json.loads(json.dumps(scenario))
    intents = {row["intent_id"]: row for row in scenario["intents"]}
    fingerprints = {name: _digest(row) for name, row in intents.items()}
    states = {name: "not_submitted" for name in intents}
    rules = {target: dict(owner="foreign", intent_id=None, intent_sha256=None, expires_at=None)
             for target in scenario["initial_foreign_targets"]}
    journal, events, calls = [], [], []
    running = True

    def event(at, name, code):
        events.append(dict(sequence=len(events) + 1, at=at, intent_id=name, code=code))

    def transition(at, name, state, code):
        journal.append(dict(sequence=len(journal) + 1, at=at, intent_id=name,
                            intent_sha256=fingerprints[name], state=state))
        states[name] = state
        event(at, name, code)

    def matches(name):
        rule = rules.get(intents[name]["target"])
        return rule is not None and rule["owner"] == "mock" and rule["intent_id"] == name and \
            rule["intent_sha256"] == fingerprints[name] and rule["expires_at"] == intents[name]["expires_at"]

    def remove(at, name, operation):
        # Every caller still needs exact ownership; never delete another rule.
        if matches(name):
            del rules[intents[name]["target"]]
            calls.append(dict(at=at, operation=operation, intent_id=name, target=intents[name]["target"]))

    def reconcile(at):
        for name, state in list(states.items()):
            if state not in {"pending", "active"}:
                continue
            intent = intents[name]
            if matches(name):
                if at >= intent["expires_at"]:
                    remove(at, name, "mock_remove")
                    transition(at, name, "expired", "expired")
                elif state == "pending":
                    transition(at, name, "active", "recovered_existing_rule")
            elif intent["target"] in rules:
                transition(at, name, "needs_review", "ownership_conflict")
            elif at >= intent["expires_at"]:
                transition(at, name, "expired", "expired_without_rule")
            else:
                transition(at, name, "not_applied" if state == "pending" else "missing",
                           "missing_rule_not_reapplied")

    for step in scenario["steps"]:
        at, operation = step["at"], step["operation"]
        name = step.get("intent_id")
        # Model backend timeout independently of whether the mock process runs.
        for target, rule in list(rules.items()):
            if rule["owner"] == "mock" and at >= rule["expires_at"]:
                del rules[target]
                calls.append(dict(at=at, operation="mock_timeout", intent_id=rule["intent_id"], target=target))
        if operation == "restart":
            states = {name: "not_submitted" for name in intents}
            for row in journal:
                states[row["intent_id"]] = row["state"]
            running = True
            event(at, None, "mock_restart")
            reconcile(at)
        elif operation == "crash":
            running = False
            event(at, None, "mock_process_stopped")
        elif operation in {"remove_rule", "replace_rule"}:
            # Explicit fixture fault, never a generated operator intent.
            target = intents[name]["target"]
            if operation == "remove_rule":
                rules.pop(target, None)
            else:
                rules[target] = dict(owner="foreign", intent_id=None, intent_sha256=None, expires_at=None)
            event(at, name, "fixture_" + operation)
        elif not running:
            event(at, name, "mock_process_stopped")
        else:
            reconcile(at)
            if operation == "reconcile":
                event(at, None, "reconciled")
                continue
            intent = intents[name]
            if operation == "submit":
                if states[name] != "not_submitted":
                    event(at, name, "already_active" if states[name] == "active" else "replay_refused")
                elif at < intent["created_at"]:
                    event(at, name, "not_yet_valid")
                elif at >= intent["expires_at"]:
                    transition(at, name, "expired", "expired_before_submit")
                elif intent["target"] in rules:
                    transition(at, name, "refused", "target_in_use")
                else:
                    transition(at, name, "pending", "intent_recorded")
                    fault = step.get("fault")
                    if fault != "before_apply":
                        rules[intent["target"]] = dict(owner="mock", intent_id=name,
                            intent_sha256=fingerprints[name], expires_at=intent["expires_at"])
                        calls.append(dict(at=at, operation="mock_add", intent_id=name, target=intent["target"]))
                    if fault:
                        running = False
                        event(at, name, "mock_crash_" + fault)
                    else:
                        transition(at, name, "active", "mock_applied")
            elif operation == "withdraw":
                if states[name] in {"pending", "active"}:
                    remove(at, name, "mock_remove")
                    transition(at, name, "withdrawn", "operator_withdrawn")
                else:
                    event(at, name, "withdrawal_not_applicable")

    return dict(schema=RECEIPT_SCHEMA, evidence="synthetic_only", milestone_status="HOLD",
                authority={key: False for key in AUTHORITY}, scenario_sha256=_digest(scenario),
                remaining_gates=list(REMAINING_GATES), process_running=running,
                intent_states=states, rules=[dict(target=target, **rule) for target, rule in sorted(rules.items())],
                journal=journal, events=events, mock_backend_calls=calls)


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result)
        result[key] = value
    return result


def _constant(_):
    raise ScenarioError("LAB_INVALID_SCENARIO")


def run(raw):
    """Decode bounded JSON, returning a fixed refusal instead of partial output."""
    try:
        _require(type(raw) is bytes and len(raw) <= MAX_INPUT_BYTES, "LAB_INPUT_LIMIT")
        return simulate(json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant))
    except (ScenarioError, ValueError, RecursionError, OverflowError) as error:
        code = str(error) if isinstance(error, ScenarioError) else "LAB_INVALID_SCENARIO"
        return dict(schema=RECEIPT_SCHEMA, evidence="synthetic_only", milestone_status="HOLD",
                    authority={key: False for key in AUTHORITY}, refusal=code)


def main():
    """Read one bounded scenario from stdin and write one receipt to stdout."""
    result = run(sys.stdin.buffer.read(MAX_INPUT_BYTES + 1))
    sys.stdout.write(json.dumps(result, sort_keys=True, indent=2, allow_nan=False) + "\n")
    return 2 if "refusal" in result else 0


if __name__ == "__main__":
    raise SystemExit(main())
