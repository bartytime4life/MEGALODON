#!/usr/bin/env python3
"""Prepare an explicit local-model evidence set without admitting or running it.

Only named evidence files and the trusted binding schema are read. Existing
v1 validators retain their meanings; a
BOUND input is an asserted candidate document, never the release's binding.
The command emits a report to stdout and has no provider or activation path.
"""

from __future__ import annotations

import sys

# Also protect direct script use without -B. Importing this module does not
# change the importing process's interpreter settings.
if __name__ == "__main__":
    sys.dont_write_bytecode = True

import argparse
from hashlib import sha256
from pathlib import Path
from typing import Sequence

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from megalodon.local_model_readiness import (
    LocalModelReadinessError,
    assess_readiness,
)
from megalodon.model_acceptance import (
    ModelAcceptanceError,
    canonical_json,
    prepare_acceptance,
    validate_artifact_observation,
    validate_execution_spec,
)
from megalodon.model_evidence_io import (
    EvidenceInputError,
    parse_evidence_json,
    parse_saved_model_selection,
    read_evidence_bytes,
)
from megalodon.model_evaluation import (
    ModelEvaluationError,
    parse_receipt_bytes,
    validate_evaluation_receipt,
)
from megalodon.model_profile import (
    ModelProfileError,
    parse_profile_bytes,
    validate_profile,
)
from megalodon.ollama_generate_contract import (
    GenerateContractError,
    build_generate_request,
    parse_input_bytes,
)
from megalodon.ollama_identity import (
    OllamaIdentityError,
    parse_observation_bytes,
    validate_observation,
)
from tools.local_model_binding import BindingError, validate as validate_binding
from tools.local_model_containment import (
    ContainmentError,
    load as load_containment,
    validate as validate_containment,
)


SCHEMA = "megalodon-local-model-acceptance-workbench-v1"
INPUT_KINDS = (
    "binding", "artifact", "selection_file", "execution_spec", "identity", "profile",
    "containment", "evaluation", "request",
)
V1_SUPPLEMENTS = ("identity", "profile", "containment", "evaluation", "request")
AUTHORITY = {
    "contacts_provider": False,
    "starts_provider": False,
    "starts_model": False,
    "changes_host_configuration": False,
    "changes_binding": False,
    "attests_loaded_bytes": False,
    "accepts_model": False,
    "grants_detector_authority": False,
    "grants_action_authority": False,
    "authorizes_release": False,
    "authorizes_deployment": False,
}


class WorkbenchInputError(ValueError):
    """A fixed refusal code, never a supplied path or evidence value."""

    def __init__(self, code: str, kind: str | None = None):
        super().__init__(code)
        self.code = code
        self.kind = kind


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # argparse normally repeats the untrusted argument or filename.
        raise WorkbenchInputError("ARGUMENTS_INVALID")


class _Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            raise WorkbenchInputError("DUPLICATE_ARGUMENT", self.dest)
        setattr(namespace, self.dest, values)


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser(
        "plan", allow_abbrev=False,
        help="validate named evidence and report remaining acceptance holds",
    )
    for kind in INPUT_KINDS:
        plan.add_argument(
            "--" + kind.replace("_", "-"), type=Path, action=_Once,
            required=(kind == "binding"),
            help=("explicit saved Setup profile (at most 1 KiB; requires --artifact)"
                  if kind == "selection_file" else
                  "explicit input file (at most 128 KiB; v1 parser limits also apply)"),
        )
    return parser


def _validate(kind: str, raw: bytes):
    """Reuse each existing validator, with no evidence-origin upgrade."""
    try:
        if kind == "binding":
            return validate_binding(parse_evidence_json(raw))
        if kind == "artifact":
            return validate_artifact_observation(parse_evidence_json(raw))
        if kind == "selection_file":
            return parse_saved_model_selection(raw)
        if kind == "execution_spec":
            return validate_execution_spec(parse_evidence_json(raw))
        if kind == "identity":
            return validate_observation(parse_observation_bytes(raw))
        if kind == "profile":
            return validate_profile(parse_profile_bytes(raw))
        if kind == "containment":
            return validate_containment(load_containment(raw))
        if kind == "evaluation":
            return validate_evaluation_receipt(parse_receipt_bytes(raw))
        if kind == "request":
            return build_generate_request(parse_input_bytes(raw))
    except (
        BindingError, EvidenceInputError, ModelAcceptanceError,
        OllamaIdentityError, ModelProfileError, ContainmentError,
        ModelEvaluationError, GenerateContractError,
    ):
        # Some old validators describe failed input fields. Never copy their
        # free-form exception into this privacy-minimized report.
        raise WorkbenchInputError(kind.upper() + "_INVALID", kind) from None
    raise WorkbenchInputError("INPUT_KIND_INVALID")


def _validator_result(kind: str, value) -> dict | None:
    """Keep supplied-record diagnostics visible even when cross-binding is held."""
    result = None
    if kind == "profile":
        result = {
            "declared_evidence_class": value.evidence_class,
            "hard_gate_passed": value.hard_gate_passed,
            "gate_failures": list(value.gate_failures),
        }
    elif kind == "evaluation":
        result = {
            "declared_evidence_class": value["value"]["evidence_class"],
            "hard_gate_passed": value["hard_gate_passed"],
            "gate_failures": list(value["gate_failures"]),
        }
    elif kind == "identity":
        result = {"declared_evidence_class": value["value"]["evidence_class"]}
    elif kind == "containment":
        result = {"declared_status": value["status"], "declared_basis": value["basis"]}
    elif kind == "request":
        result = {
            "request_scope": value.mode,
            "request_sha256": value.request_sha256,
            "format_schema_sha256": value.format_schema_sha256,
        }
    if result is not None:
        result["acceptance_authority"] = False
    return result


def _plan(args: argparse.Namespace) -> dict:
    values = {}
    inputs = []
    for kind in INPUT_KINDS:
        path = getattr(args, kind)
        if path is None:
            continue
        try:
            raw = (read_evidence_bytes(path, maximum=1024) if kind == "selection_file"
                   else read_evidence_bytes(path))
        except EvidenceInputError as exc:
            raise WorkbenchInputError(exc.code, kind) from None
        values[kind] = _validate(kind, raw)
        inputs.append({
            "kind": kind,
            "content_sha256": sha256(raw).hexdigest(),
            "validation": "STRUCTURALLY_VALIDATED",
            "origin_authenticated": False,
        })
        validator_result = _validator_result(kind, values[kind])
        if validator_result is not None:
            inputs[-1]["validator_result"] = validator_result

    if "selection_file" in values:
        if "artifact" not in values:
            raise WorkbenchInputError("SELECTION_ARTIFACT_REQUIRED", "selection_file")
        artifact = values["artifact"].value
        if values["selection_file"] != (artifact["model"], artifact["manifest_sha256"]):
            raise WorkbenchInputError("SELECTION_ARTIFACT_MISMATCH", "selection_file")

    binding = values["binding"]
    candidate_bound = binding["status"] == "BOUND"
    # The v1 assessor deliberately refuses supplemental evidence with an
    # UNBOUND binding. Retain that rule. Supplemental records are still
    # validated above and explicitly inventoried as separate observations.
    supplements = (
        {name: values.get(name) for name in V1_SUPPLEMENTS}
        if candidate_bound else {}
    )
    readiness = assess_readiness(binding, **supplements)
    for row in inputs:
        if row["kind"] in V1_SUPPLEMENTS:
            row["cross_binding"] = (
                "ASSESSED_BY_V1_READINESS" if candidate_bound
                else "NOT_ASSESSED_WITH_UNBOUND"
            )
        elif row["kind"] in {"artifact", "execution_spec"}:
            row["cross_binding"] = "PREPARATION_COMPARISONS_ONLY"
        elif row["kind"] == "selection_file":
            row["cross_binding"] = "SAVED_SELECTION_ARTIFACT_MATCH_ONLY"
        else:
            row["cross_binding"] = "CANDIDATE_DOCUMENT_ONLY"

    preparation = prepare_acceptance(
        binding=binding,
        readiness=readiness,
        artifact=values.get("artifact"),
        execution_spec=values.get("execution_spec"),
    )
    result = {
        "schema": SCHEMA,
        "state": "PREPARATION_ONLY",
        "binding_status": "UNBOUND",
        "release_status": "HOLD",
        "inputs": inputs,
        "preparation": preparation,
        "authority": dict(AUTHORITY),
        "limitations": [
            "A successful command means a preparation report was constructed, not acceptance.",
            "Input validation and cross-record consistency do not authenticate evidence origin.",
            "Supplemental v1 evidence with UNBOUND is inventoried separately, never cross-bound.",
            "The v1 advisory request and a proposed manual explanation specification have separate scopes.",
            "No model, provider, installed release, GPU or native containment was exercised.",
        ],
    }
    result["report_sha256"] = sha256(canonical_json(result).encode("ascii")).hexdigest()
    return result


def main(argv: Sequence[str] | None = None) -> int:
    try:
        result = _plan(_parser().parse_args(argv))
    except WorkbenchInputError as exc:
        code, kind = exc.code, exc.kind
    except (ModelAcceptanceError, LocalModelReadinessError) as exc:
        code, kind = exc.code, None
    else:
        print(canonical_json(result))
        return 0
    print(canonical_json({
        "schema": "megalodon-local-model-acceptance-workbench-error-v1",
        "state": "REFUSED",
        "binding_status": "UNBOUND",
        "release_status": "HOLD",
        "error_code": code,
        "input_kind": kind,
        "authority": dict(AUTHORITY),
    }))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
