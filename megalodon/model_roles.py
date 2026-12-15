"""Saved model choice per help role. A preference only; never an invocation.

Three roles follow docs/local-ai-task-roles.md. Application code, not prompt
text or a model name, maps a help request to a role. A role with no saved
model is off, and every role is off while the release fence holds.
"""
from __future__ import annotations

import json
import re

ROLES = (("explain", "Explain"), ("long_read", "Long read"), ("search", "Search"))
SCHEMA = "megalodon-model-roles-v1"
FILENAME = "model-roles.json"
MAX_BYTES = 1024
_NAMES = frozenset(name for name, _label in ROLES)
_DIGEST = re.compile(r"[a-f0-9]{64}")


def valid_role(value) -> bool:
    return type(value) is str and value in _NAMES


def label(role):
    return dict(ROLES)[role]


def _checked(roles):
    from .config import valid_model_name
    if type(roles) is not dict or not set(roles) <= _NAMES:
        raise ValueError("Unrecognized model role")
    clean = {}
    for name, _label in ROLES:
        if name not in roles:
            continue
        choice = roles[name]
        if (type(choice) is not dict or set(choice) != {"model", "model_digest"}
                or not valid_model_name(choice["model"]) or type(choice["model_digest"]) is not str
                or _DIGEST.fullmatch(choice["model_digest"]) is None):
            raise ValueError("Unrecognized model role choice")
        clean[name] = dict(model=choice["model"], model_digest=choice["model_digest"])
    return clean


def encode(roles) -> bytes:
    raw = json.dumps(dict(schema=SCHEMA, roles=_checked(roles)), sort_keys=True).encode()
    if len(raw) > MAX_BYTES:
        raise ValueError("Model role choices are too large")
    return raw


def decode(raw) -> dict:
    from .ai_provider import _strict_pairs
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_BYTES:
        raise ValueError("Invalid model role file")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_pairs)
    except (UnicodeDecodeError, RecursionError) as exc:
        raise ValueError("Invalid model role file") from exc
    if type(value) is not dict or set(value) != {"schema", "roles"} or value["schema"] != SCHEMA:
        raise ValueError("Unrecognized model role file")
    return _checked(value["roles"])


def resolve(roles, role):
    """Return (choice, None) for a usable role, else (None, reason).

    While the release fence holds, the reason is the fence's own code for
    every role, saved or not.
    """
    if not valid_role(role):
        raise ValueError("Unrecognized model role")
    from .local_model_runtime import binding_failure
    failure = binding_failure()
    if failure is not None:
        return None, failure
    choice = _checked(roles).get(role)
    if choice is None:
        return None, "ROLE_NOT_SAVED"
    return choice, None


def snapshot(roles, state):
    from .local_model_runtime import binding_failure
    roles = _checked(roles)
    return dict(state=state, held=binding_failure() is not None, roles=[
        dict(role=name, label=text, model=roles.get(name, {}).get("model"),
             model_digest=roles.get(name, {}).get("model_digest"))
        for name, text in ROLES])
