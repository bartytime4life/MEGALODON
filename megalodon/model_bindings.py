"""Per-role model bindings: the record, the records accepted in code, and the check made on every call.

No binding is recorded in this release, and the release fence is checked
first, so `admit` never returns None here. This module performs no I/O. A
settings entry, an environment variable, a local file or a caller cannot add
a binding: only an entry in `BOUND` below can, in a reviewed change that also
replaces the fence.
"""
from __future__ import annotations

import json
import re
from hashlib import sha256

from . import model_roles
from .config import valid_model_name

SCHEMA = "megalodon-role-binding-v1"
SET_SCHEMA = "megalodon-role-bindings-v1"
# Adapters whose saved digest identifies the model's bytes. The other runtimes report no such digest.
BOUNDABLE_ADAPTERS = ("ollama",)
# What a BOUND record must cite, in this order: one SHA-256 per evidence record.
EVIDENCE_KINDS = ("provenance", "loaded_bytes", "adversarial_corpus", "independent_review", "owner_acceptance")
# Canonical, sorted compact ASCII JSON of config/model-bindings/roles.unbound.json.
UNBOUND_SHA256 = "d79ce6c84a7a7bcb4e0fa4d8fdc5a1bc99cf04ca4eada67bc488296cfa431827"
# The accepted BOUND records, each equal to its reviewed file config/model-bindings/<role>.bound.json.
BOUND: tuple = ()

_KEYS = frozenset({"schema", "role", "status", "adapter", "model", "model_digest", "prompt_version",
                   "use_schema", "evidence"})
_DIGEST = re.compile(r"[a-f0-9]{64}\Z")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")


class BindingError(ValueError):
    """A fixed code; never echoes the record."""


def digest(value) -> str:
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()


def _version(value) -> bool:
    return type(value) is str and _VERSION.match(value) is not None


def validate(record) -> dict:
    """Return one role's record if it is a well-formed UNBOUND or BOUND record."""
    if (type(record) is not dict or set(record) != _KEYS or record["schema"] != SCHEMA
            or not model_roles.valid_role(record["role"]) or type(record["evidence"]) is not list):
        raise BindingError("ROLE_BINDING_INVALID")
    facts = [record[key] for key in ("adapter", "model", "model_digest", "prompt_version", "use_schema")]
    if record["status"] == "UNBOUND":
        if any(fact is not None for fact in facts) or record["evidence"]:
            raise BindingError("ROLE_BINDING_INVALID")
        return record
    evidence = record["evidence"]
    if (record["status"] != "BOUND" or type(record["adapter"]) is not str
            or record["adapter"] not in BOUNDABLE_ADAPTERS or not valid_model_name(record["model"])
            or type(record["model_digest"]) is not str or not _DIGEST.match(record["model_digest"])
            or not _version(record["prompt_version"]) or not _version(record["use_schema"])
            or len(evidence) != len(EVIDENCE_KINDS)):
        raise BindingError("ROLE_BINDING_INVALID")
    for row, kind in zip(evidence, EVIDENCE_KINDS, strict=True):
        if (type(row) is not dict or set(row) != {"kind", "sha256"} or row["kind"] != kind
                or type(row["sha256"]) is not str or not _DIGEST.match(row["sha256"])):
            raise BindingError("ROLE_BINDING_INVALID")
    return record


def validate_set(value) -> list:
    """Return the records of a file that names every role once, in the roles' own order."""
    if (type(value) is not dict or set(value) != {"schema", "roles"} or value["schema"] != SET_SCHEMA
            or type(value["roles"]) is not list or len(value["roles"]) != len(model_roles.ROLES)):
        raise BindingError("ROLE_BINDING_INVALID")
    rows = [validate(row) for row in value["roles"]]
    if [row["role"] for row in rows] != [name for name, _ in model_roles.ROLES]:
        raise BindingError("ROLE_BINDING_INVALID")
    return rows


def admit(role, *, adapter, model, model_digest, prompt_version, use_schema) -> str | None:
    """Return None only if this exact call matches the role's accepted binding; otherwise a fixed reason."""
    if not model_roles.valid_role(role):
        raise ValueError("Unrecognized model role")
    from . import local_model_runtime
    failure = local_model_runtime.binding_failure()
    if failure is not None:
        return failure
    try:
        records = [validate(record) for record in BOUND]
    except BindingError:
        return "ROLE_BINDING_INVALID"
    if any(record["status"] != "BOUND" for record in records) or len({r["role"] for r in records}) != len(records):
        return "ROLE_BINDING_INVALID"
    mine = [record for record in records if record["role"] == role]
    if not mine:
        return "ROLE_BINDING_NOT_RECORDED"
    record = mine[0]
    if adapter != record["adapter"]:
        return "BINDING_ADAPTER_MISMATCH"
    if model != record["model"]:
        return "BINDING_MODEL_MISMATCH"
    if model_digest != record["model_digest"]:
        return "BINDING_DIGEST_MISMATCH"
    if prompt_version != record["prompt_version"] or use_schema != record["use_schema"]:
        return "BINDING_VERSION_MISMATCH"
    return None
