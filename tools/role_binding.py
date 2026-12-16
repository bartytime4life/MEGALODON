#!/usr/bin/env python3
"""Check a per-role model binding file offline and print its digest.

This tool reads one file. It runs no model, records nothing and grants
nothing: a binding takes effect only as an entry in megalodon/model_bindings.py.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.dont_write_bytecode = True

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from megalodon import model_bindings  # noqa: E402
from megalodon.model_evidence_io import (  # noqa: E402
    EvidenceInputError,
    parse_evidence_json,
    read_evidence_bytes,
)

SCHEMA = "megalodon-role-binding-check-v1"


def check(value) -> dict:
    """Describe one record, or one set that names every role."""
    if type(value) is dict and "roles" in value:
        rows, kind = model_bindings.validate_set(value), "set"
        recorded = model_bindings.digest(value) == model_bindings.UNBOUND_SHA256
    else:
        rows, kind = [model_bindings.validate(value)], "record"
        recorded = any(model_bindings.digest(value) == model_bindings.digest(row) for row in model_bindings.BOUND)
    return dict(schema=SCHEMA, state="VALID", kind=kind, roles=[row["role"] for row in rows],
                statuses=[row["status"] for row in rows], sha256=model_bindings.digest(value),
                recorded_in_code=recorded, grants_authority=False)


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ValueError("ROLE_BINDING_ARGUMENTS_INVALID")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("validate", allow_abbrev=False).add_argument("file", type=Path)
    try:
        args = parser.parse_args(argv)
        result = check(parse_evidence_json(read_evidence_bytes(args.file, maximum=16384)))
    except (EvidenceInputError, ValueError) as error:
        code = str(error)
        if not isinstance(error, EvidenceInputError) and code != "ROLE_BINDING_ARGUMENTS_INVALID":
            code = "ROLE_BINDING_INVALID"
        print(json.dumps(dict(schema=SCHEMA, state="REFUSED", error_code=code, grants_authority=False)))
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
