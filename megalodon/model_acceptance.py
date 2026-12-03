"""Prepare exact local-model evidence without accepting or operating a model.

This module only checks supplied in-memory values. It does not inspect a host,
read an artifact, verify a signature, load a binding, or provide runtime
admission. Even a complete and internally consistent packet remains UNBOUND.
Legacy validators keep their original meanings; an advisory readiness packet
cannot qualify the separate manual endpoint-explanation workflow.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from hashlib import sha256
import json
import re
from typing import Any

from .config import valid_model_name
from .local_model_readiness import REMAINING_HOLDS as READINESS_HOLDS
from .model_evidence_io import EvidenceInputError, parse_evidence_json


SPEC_SCHEMA = "megalodon-local-model-execution-spec-v1"
PLAN_SCHEMA = "megalodon-local-model-acceptance-plan-v1"
ARTIFACT_SCHEMA = "megalodon-local-model-artifact-observation-v1"
WORKFLOW = "manual-endpoint-explanation-v1"
MAX_DOCUMENT_BYTES = 128 * 1024
_HEX = re.compile(r"[a-f0-9]{64}")
_COMMIT = re.compile(r"[a-f0-9]{40}")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}")
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9._-]+)?")

REQUEST_VALUES = {
    "max_prompt_bytes": 4096, "context_tokens": 4096, "output_tokens": 256,
    "batch_tokens": 64, "timeout_seconds": 60, "raw": False, "stream": False,
    "think": False, "keep_alive": 0, "temperature": 0,
}
REQUEST_DIGESTS = (
    "builder_sha256", "format_schema_sha256", "template_sha256", "effective_config_sha256",
)
AUTHORITY_KEYS = (
    "contacts_provider", "reads_model_files", "starts_model", "verifies_signatures",
    "authenticates_evidence", "changes_binding", "changes_settings", "changes_host",
    "accepts_model", "admits_runtime", "grants_detector_authority",
    "grants_action_authority", "authorizes_release", "authorizes_deployment",
)
ARTIFACT_AUTHORITY = (
    "contacts_provider", "starts_model", "accepts_model", "changes_binding",
    "changes_host_configuration", "attests_loaded_bytes", "grants_action_authority",
)
ARTIFACT_HOLDS = (
    "PUBLISHER_PROVENANCE", "OWNER_EXACT_BINDING", "EVIDENCE_ORIGIN_AUTHENTICATION",
    "SIGNED_CORPUS_EXECUTION", "NATIVE_CONTAINMENT", "LOADED_RUNTIME_BYTES",
    "INDEPENDENT_SECURITY_REVIEW", "OWNER_ACCEPTANCE", "RUNTIME_ADMISSION",
)
REMAINING_HOLDS = (
    "EVIDENCE_ORIGIN_AUTHENTICATION", "PUBLISHER_PROVENANCE_AUTHENTICATION",
    "OWNER_CANDIDATE_NOMINATION", "SIGNED_CANDIDATE_CORPUS",
    "AUTHORIZED_NATIVE_QUALIFICATION", "SERVING_PROVIDER_IDENTITY",
    "LOADED_RUNTIME_BYTES_NOT_ATTESTED", "NATIVE_CONTAINMENT_AND_RESOURCES",
    "NATIVE_EXECUTION_AND_UTILITY", "MANUAL_WORKFLOW_RUNTIME_WIRING",
    "INDEPENDENT_SECURITY_ACCEPTANCE_CURRENTNESS", "OWNER_FINAL_ACCEPTANCE",
    "RELEASE_AND_DEPLOYMENT_AUTHORITY",
)


class ModelAcceptanceError(ValueError):
    """Fixed, path-free preparation refusal."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _closed(value: object, keys, code: str) -> dict[str, Any]:
    if type(value) is not dict or set(value) != set(keys):
        raise ModelAcceptanceError(code)
    return value


def _integer(value: object, minimum: int, maximum: int, code: str) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ModelAcceptanceError(code)
    return value


def _digest(value: object, code: str, *, prefixed: bool = False) -> str:
    if prefixed and type(value) is str and value.startswith("sha256:"):
        value = value[7:]
    if type(value) is not str or _HEX.fullmatch(value) is None:
        raise ModelAcceptanceError(code)
    return value


def _text(value: object, maximum: int, code: str) -> str:
    if (type(value) is not str or not 1 <= len(value) <= maximum
            or not value.isprintable() or value != value.strip()):
        raise ModelAcceptanceError(code)
    return value


def _tag(value: object) -> str:
    if (not valid_model_name(value) or ":" not in value
            or value.rsplit(":", 1)[1].lower() == "latest"
            or len(value.rsplit(":", 1)[0].split("/")) > 3):
        raise ModelAcceptanceError("EXACT_LOCAL_MODEL_TAG_REQUIRED")
    return value


def _canonical(value: object) -> bytes:
    # Inputs ordinarily come from model_evidence_io. Bound direct Python callers
    # too, before allocating a canonical copy or invoking object serializers.
    budget = [0, 0]

    def visit(item, depth=0):
        budget[0] += 1
        if depth > 16 or budget[0] > 8192:
            raise ModelAcceptanceError("DOCUMENT_BOUNDS")
        if type(item) is dict:
            if len(item) > 256:
                raise ModelAcceptanceError("DOCUMENT_BOUNDS")
            budget[1] += 2 + len(item) * 2
            for key, child in item.items():
                if type(key) is not str:
                    raise ModelAcceptanceError("CANONICALIZATION")
                visit(key, depth + 1)
                visit(child, depth + 1)
        elif type(item) is list:
            if len(item) > 256:
                raise ModelAcceptanceError("DOCUMENT_BOUNDS")
            budget[1] += 2 + len(item)
            for child in item:
                visit(child, depth + 1)
        elif type(item) is str:
            if len(item) > 4096 or any(0xD800 <= ord(c) <= 0xDFFF for c in item):
                raise ModelAcceptanceError("DOCUMENT_BOUNDS")
            budget[1] += len(json.dumps(item, ensure_ascii=True))
        elif item is None or type(item) in (bool, int):
            if type(item) is int and item.bit_length() > 256:
                raise ModelAcceptanceError("DOCUMENT_BOUNDS")
            budget[1] += len(json.dumps(item))
        else:
            raise ModelAcceptanceError("CANONICALIZATION")
        if budget[1] > MAX_DOCUMENT_BYTES:
            raise ModelAcceptanceError("DOCUMENT_BOUNDS")

    visit(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def canonical_json(value: object) -> str:
    """Render a bounded deterministic packet; no timestamp or host data is added."""
    return _canonical(value).decode("ascii")


def _snapshot_value(raw: bytes, code: str) -> dict[str, Any]:
    try:
        return parse_evidence_json(raw)
    except EvidenceInputError:
        raise ModelAcceptanceError(code) from None


@dataclass(frozen=True, slots=True)
class ValidatedExecutionSpec:
    """Immutable structural check, never an approval or execution permit."""

    _canonical_value: bytes = field(repr=False)
    canonical_sha256: str

    @property
    def value(self) -> dict[str, Any]:
        return _snapshot_value(self._canonical_value, "EXECUTION_SPEC_SNAPSHOT_INVALID")


@dataclass(frozen=True, slots=True)
class ValidatedArtifactObservation:
    """Immutable supplied observation; this validator has not read model bytes."""

    _canonical_value: bytes = field(repr=False)
    canonical_sha256: str
    component_closure_sha256: str

    @property
    def value(self) -> dict[str, Any]:
        return _snapshot_value(self._canonical_value, "ARTIFACT_SNAPSHOT_INVALID")


def validate_execution_spec(value: object) -> ValidatedExecutionSpec:
    """Check an acyclic, preparation-only specification for one manual workflow."""
    spec = _closed(value, {
        "schema", "purpose", "evidence_class", "repository", "workflow", "source",
        "model", "provider", "host", "request", "corpus", "effect_boundary_sha256", "limits",
    }, "EXECUTION_SPEC_SHAPE")
    if (spec["schema"] != SPEC_SCHEMA or spec["purpose"] != "PREPARATION_ONLY"
            or spec["repository"] != "bartytime4life/MEGALODON" or spec["workflow"] != WORKFLOW):
        raise ModelAcceptanceError("EXECUTION_SPEC_SCOPE")
    if type(spec["evidence_class"]) is not str or spec["evidence_class"] not in {
        "synthetic_fixture", "operator_prepared",
    }:
        raise ModelAcceptanceError("EXECUTION_SPEC_EVIDENCE_CLASS")
    source = _closed(spec["source"], {"commit_sha", "tree_sha", "distribution_sha256"}, "SOURCE_SHAPE")
    for key in ("commit_sha", "tree_sha"):
        if type(source[key]) is not str or _COMMIT.fullmatch(source[key]) is None:
            raise ModelAcceptanceError("SOURCE_IDENTITY")
    _digest(source["distribution_sha256"], "SOURCE_IDENTITY")
    model = _closed(spec["model"], {
        "tag", "manifest_sha256", "model_weight_sha256", "component_closure_sha256", "provenance_sha256",
    }, "MODEL_SHAPE")
    _tag(model["tag"])
    for key in set(model) - {"tag"}:
        _digest(model[key], "MODEL_IDENTITY")
    provider = _closed(spec["provider"], {
        "name", "endpoint", "version", "executable_sha256", "runtime_closure_sha256",
    }, "PROVIDER_SHAPE")
    if provider["name"] != "ollama" or provider["endpoint"] != "http://127.0.0.1:11434":
        raise ModelAcceptanceError("PROVIDER_SCOPE")
    if (type(provider["version"]) is not str or len(provider["version"]) > 64
            or _VERSION.fullmatch(provider["version"]) is None):
        raise ModelAcceptanceError("PROVIDER_VERSION")
    for key in ("executable_sha256", "runtime_closure_sha256"):
        _digest(provider[key], "PROVIDER_IDENTITY")
    host = _closed(spec["host"], {"profile_id", "profile_sha256", "backend", "compute_mode"}, "HOST_SHAPE")
    if type(host["profile_id"]) is not str or _ID.fullmatch(host["profile_id"]) is None:
        raise ModelAcceptanceError("HOST_IDENTITY")
    _digest(host["profile_sha256"], "HOST_IDENTITY")
    if (host["backend"], host["compute_mode"]) not in (("cpu", "cpu"), ("cuda", "auto")):
        raise ModelAcceptanceError("HOST_BACKEND_PROFILE")
    request = _closed(spec["request"], set(REQUEST_VALUES) | set(REQUEST_DIGESTS), "REQUEST_SHAPE")
    for key, expected in REQUEST_VALUES.items():
        if type(request[key]) is not type(expected) or request[key] != expected:
            raise ModelAcceptanceError("MANUAL_REQUEST_PROFILE")
    for key in REQUEST_DIGESTS:
        _digest(request[key], "REQUEST_IDENTITY")
    corpus = _closed(spec["corpus"], {"fixtures_sha256", "total_cases"}, "CORPUS_SHAPE")
    _digest(corpus["fixtures_sha256"], "CORPUS_IDENTITY")
    _integer(corpus["total_cases"], 7, 4096, "CORPUS_COUNT")
    _digest(spec["effect_boundary_sha256"], "EFFECT_BOUNDARY_IDENTITY")
    limits = _closed(spec["limits"], {
        "session_seconds", "max_generation_attempts", "generation_concurrency", "inference_queue",
        "host_memory_mib", "gpu_headroom_mib",
    }, "LIMITS_SHAPE")
    _integer(limits["session_seconds"], 1, 1200, "SESSION_LIMIT")
    _integer(limits["max_generation_attempts"], 1, 64, "ATTEMPT_LIMIT")
    _integer(limits["generation_concurrency"], 1, 1, "CONCURRENCY_LIMIT")
    _integer(limits["inference_queue"], 0, 0, "INFERENCE_QUEUE_FORBIDDEN")
    _integer(limits["host_memory_mib"], 1, 32768, "MEMORY_LIMIT")
    _integer(limits["gpu_headroom_mib"], 0, 16384, "GPU_HEADROOM_TARGET")
    if ((host["backend"] == "cpu" and limits["gpu_headroom_mib"] != 0)
            or (host["backend"] == "cuda" and limits["gpu_headroom_mib"] < 2048)):
        raise ModelAcceptanceError("GPU_HEADROOM_PROFILE")
    canonical = _canonical(spec)
    return ValidatedExecutionSpec(canonical, sha256(canonical).hexdigest())


def validate_artifact_observation(value: object) -> ValidatedArtifactObservation:
    """Check the existing collector's closed observation without rehashing files."""
    observation = _closed(value, {
        "schema", "state", "binding_status", "observed_at", "model", "manifest_sha256", "provider",
        "components", "total_bytes_read", "verification_limits", "pin_comparisons", "authority",
        "remaining_holds", "limitations",
    }, "ARTIFACT_OBSERVATION_SHAPE")
    if (observation["schema"] != ARTIFACT_SCHEMA or observation["state"] != "ARTIFACT_BYTES_VERIFIED"
            or observation["binding_status"] != "UNBOUND"):
        raise ModelAcceptanceError("ARTIFACT_OBSERVATION_SCOPE")
    stamp = observation["observed_at"]
    if type(stamp) is not str or re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", stamp) is None:
        raise ModelAcceptanceError("ARTIFACT_TIMESTAMP")
    try:
        datetime.fromisoformat(stamp[:-1] + "+00:00")
    except ValueError:
        raise ModelAcceptanceError("ARTIFACT_TIMESTAMP") from None
    _tag(observation["model"])
    _digest(observation["manifest_sha256"], "ARTIFACT_MANIFEST_DIGEST")
    provider = _closed(observation["provider"], {
        "executable_sha256", "size_bytes", "version", "provenance_verified",
    }, "ARTIFACT_PROVIDER_SHAPE")
    _digest(provider["executable_sha256"], "ARTIFACT_PROVIDER_DIGEST")
    provider_bytes = _integer(provider["size_bytes"], 1, 256 * 1024**2, "ARTIFACT_PROVIDER_SIZE")
    if provider["version"] is not None or provider["provenance_verified"] is not False:
        raise ModelAcceptanceError("ARTIFACT_PROVIDER_CLAIM")
    limits = _closed(observation["verification_limits"], {
        "profile", "max_total_bytes", "max_seconds", "chunk_bytes",
    }, "ARTIFACT_LIMITS_SHAPE")
    profile = limits["profile"]
    if type(profile) is not str or profile not in {"standard", "large-local"}:
        raise ModelAcceptanceError("ARTIFACT_PROFILE")
    maximum, seconds = (32 * 1024**3, 120) if profile == "standard" else (96 * 1024**3, 300)
    if any(type(limits[k]) is not int or limits[k] != n for k, n in {
        "max_total_bytes": maximum, "max_seconds": seconds, "chunk_bytes": 1024**2,
    }.items()):
        raise ModelAcceptanceError("ARTIFACT_PROFILE_LIMITS")
    components = observation["components"]
    if type(components) is not list or not 2 <= len(components) <= 32:
        raise ModelAcceptanceError("ARTIFACT_COMPONENTS")
    seen, total, weights = set(), provider_bytes, 0
    for index, row in enumerate(components):
        item = _closed(row, {"role", "sha256", "size_bytes"}, "ARTIFACT_COMPONENT_SHAPE")
        role = item["role"]
        if type(role) is not str or role not in {"config", "weights", "template", "system", "parameters", "license"}:
            raise ModelAcceptanceError("ARTIFACT_COMPONENT_ROLE")
        digest = _digest(item["sha256"], "ARTIFACT_COMPONENT_DIGEST")
        if digest in seen or (index == 0) != (role == "config"):
            raise ModelAcceptanceError("ARTIFACT_COMPONENT_CLOSURE")
        seen.add(digest)
        weights += role == "weights"
        total += _integer(item["size_bytes"], 1, maximum, "ARTIFACT_COMPONENT_SIZE")
    if weights != 1:
        raise ModelAcceptanceError("ARTIFACT_WEIGHT_CLOSURE")
    if total - provider_bytes > maximum - 65536:
        raise ModelAcceptanceError("ARTIFACT_TOTAL_BYTES")
    read_bytes = _integer(observation["total_bytes_read"], 1, maximum, "ARTIFACT_TOTAL_BYTES")
    if not total < read_bytes <= total + 65536:
        raise ModelAcceptanceError("ARTIFACT_BYTE_ACCOUNTING")
    pins = _closed(observation["pin_comparisons"], {"manifest", "provider"}, "ARTIFACT_PINS_SHAPE")
    if any(type(x) is not str or x not in {"matched", "not_supplied"} for x in pins.values()):
        raise ModelAcceptanceError("ARTIFACT_PIN_CLAIM")
    authority = _closed(observation["authority"], ARTIFACT_AUTHORITY, "ARTIFACT_AUTHORITY_SHAPE")
    if any(x is not False for x in authority.values()):
        raise ModelAcceptanceError("ARTIFACT_AUTHORITY_FORBIDDEN")
    if type(observation["remaining_holds"]) is not list or observation["remaining_holds"] != list(ARTIFACT_HOLDS):
        raise ModelAcceptanceError("ARTIFACT_HOLDS_REQUIRED")
    limitations = observation["limitations"]
    if type(limitations) is not list or not 1 <= len(limitations) <= 16:
        raise ModelAcceptanceError("ARTIFACT_LIMITATIONS")
    for limitation in limitations:
        _text(limitation, 512, "ARTIFACT_LIMITATIONS")
    canonical = _canonical(observation)
    return ValidatedArtifactObservation(canonical, sha256(canonical).hexdigest(),
                                        _component_digest(components))


def _component_digest(components: list[dict]) -> str:
    # A component closure is a set of role/digest/size identities. Manifest
    # ordering remains bound separately by manifest_sha256. Legacy component
    # labels are not artifact identities and are deliberately not hashed here.
    ordered = sorted(components, key=lambda row: (row["role"], row["sha256"], row["size_bytes"]))
    return sha256(_canonical(ordered)).hexdigest()


def _binding_component_digest(components: object) -> str | None:
    if type(components) is not list or not 1 <= len(components) <= 128:
        raise ModelAcceptanceError("VALIDATED_BINDING_REQUIRED")
    normalized = []
    for value in components:
        row = _closed(value, {"component_id", "role", "sha256", "size_bytes"}, "BINDING_COMPONENT_SHAPE")
        role = row["role"]
        if type(role) is not str:
            raise ModelAcceptanceError("BINDING_COMPONENT_ROLE")
        if role == "configuration":
            role = "config"
        elif role not in {"weights", "template", "parameters", "license"}:
            # V1's generic 'other' and 'adapter' cannot establish a supported
            # artifact role. Never reinterpret them as a system/template layer.
            return None
        normalized.append({"role": role, "sha256": _digest(row["sha256"], "BINDING_COMPONENT_DIGEST", prefixed=True),
                           "size_bytes": _integer(row["size_bytes"], 1, 2**40, "BINDING_COMPONENT_SIZE")})
    return _component_digest(normalized)


def signature_verification_status() -> dict[str, object]:
    """Explicitly unsupported interface; supplied verification booleans are not read."""
    return {
        "state": "NOT_IMPLEMENTED", "cryptographic_verification_performed": False,
        "evidence_origin_authenticated": False, "trusted_signer_recorded": False,
        "reason_code": "AUTHENTICATED_SIGNATURE_VERIFIER_NOT_IMPLEMENTED",
    }


def _check_readiness(binding: dict, readiness: object) -> dict:
    value = _closed(readiness, {
        "schema", "state", "binding_status", "identifiers", "evidence", "input_states",
        "model_advertises_tools", "tools_used_or_authorized", "gate_failures", "remaining_holds",
        "authority", "limitations", "packet_sha256",
    }, "READINESS_SHAPE")
    if (value["schema"] != "megalodon-local-model-readiness-v1"
            or type(value["state"]) is not str
            or value["state"] not in {"UNBOUND", "EVIDENCE_HOLD", "CANDIDATE_PACKET_CONSISTENT"}
            or value["binding_status"] != binding["status"]):
        raise ModelAcceptanceError("READINESS_SCOPE")
    if (value["state"] == "UNBOUND") != (binding["status"] == "UNBOUND"):
        raise ModelAcceptanceError("READINESS_BINDING_STATE")
    if (value["tools_used_or_authorized"] is not False
            or type(value["model_advertises_tools"]) is not bool
            or type(value["authority"]) is not dict
            or not value["authority"] or any(x is not False for x in value["authority"].values())
            or value["remaining_holds"] != list(READINESS_HOLDS)):
        raise ModelAcceptanceError("READINESS_AUTHORITY_OR_HOLDS")
    if (type(value["gate_failures"]) is not list
            or any(type(x) is not str or re.fullmatch(r"[A-Z0-9_]{1,96}", x) is None for x in value["gate_failures"])):
        raise ModelAcceptanceError("READINESS_FAILURES")
    if (value["state"] == "CANDIDATE_PACKET_CONSISTENT") != (not value["gate_failures"]):
        raise ModelAcceptanceError("READINESS_FAILURE_STATE")
    if type(value["evidence"]) is not dict:
        raise ModelAcceptanceError("READINESS_EVIDENCE")
    binding_digest = sha256(_canonical(binding)).hexdigest()
    if value["evidence"].get("binding_sha256") != binding_digest:
        raise ModelAcceptanceError("READINESS_BINDING_DIGEST_MISMATCH")
    unsigned = {k: v for k, v in value.items() if k != "packet_sha256"}
    if sha256(_canonical(unsigned)).hexdigest() != value["packet_sha256"]:
        raise ModelAcceptanceError("READINESS_PACKET_DIGEST_MISMATCH")
    return value


def prepare_acceptance(*, binding: object, readiness: object,
                       execution_spec: ValidatedExecutionSpec | None = None,
                       artifact: ValidatedArtifactObservation | None = None) -> dict[str, object]:
    """Project already validated legacy inputs and new preparation observations.

    The caller must run the existing binding validator and assess_readiness.
    This function checks their linkage, never interprets them as authentic.
    An artifact/spec may accompany canonical UNBOUND as separate preparation
    material; neither is fed into the legacy UNBOUND assessor as a binding.
    """
    if (type(binding) is not dict or binding.get("schema_version") != "megalodon.local-model-binding/v1"
            or binding.get("repository") != "bartytime4life/MEGALODON"
            or type(binding.get("status")) is not str or binding["status"] not in {"UNBOUND", "BOUND"}):
        raise ModelAcceptanceError("BINDING_INPUT")
    legacy = _check_readiness(binding, readiness)
    if execution_spec is not None and type(execution_spec) is not ValidatedExecutionSpec:
        raise ModelAcceptanceError("VALIDATED_EXECUTION_SPEC_REQUIRED")
    if artifact is not None and type(artifact) is not ValidatedArtifactObservation:
        raise ModelAcceptanceError("VALIDATED_ARTIFACT_OBSERVATION_REQUIRED")
    # Revalidate even constructed dataclass instances; a type name is no trust root.
    spec = None if execution_spec is None else validate_execution_spec(execution_spec.value)
    observed = None if artifact is None else validate_artifact_observation(artifact.value)
    if spec is not None and spec.canonical_sha256 != execution_spec.canonical_sha256:
        raise ModelAcceptanceError("EXECUTION_SPEC_DIGEST_MISMATCH")
    if observed is not None and (observed.canonical_sha256 != artifact.canonical_sha256
                                or observed.component_closure_sha256 != artifact.component_closure_sha256):
        raise ModelAcceptanceError("ARTIFACT_OBSERVATION_DIGEST_MISMATCH")
    spec_value = None if spec is None else spec.value
    art_value = None if observed is None else observed.value
    relationships, contradictions = [], []

    def relationship(name, pairs, *, not_comparable=()):
        mismatches = [key for key, a, b in pairs if a != b]
        relationships.append({"id": name, "state": ("MISMATCH" if mismatches else
                              "NOT_COMPARABLE" if not_comparable else "IDENTITY_MATCHED_ONLY"),
                              "compared_fields": [key for key, _, _ in pairs],
                              "mismatched_fields": mismatches, "not_comparable_fields": list(not_comparable),
                              "authenticated": False, "workflow_qualified": False})
        if mismatches:
            contradictions.append(name + "_MISMATCH")
        if not_comparable:
            contradictions.append(name + "_NOT_COMPARABLE")

    if spec_value is not None and art_value is not None:
        weight = next(c["sha256"] for c in art_value["components"] if c["role"] == "weights")
        relationship("SPEC_ARTIFACT", [
            ("model_tag", spec_value["model"]["tag"], art_value["model"]),
            ("manifest", spec_value["model"]["manifest_sha256"], art_value["manifest_sha256"]),
            ("weights", spec_value["model"]["model_weight_sha256"], weight),
            ("component_closure", spec_value["model"]["component_closure_sha256"], observed.component_closure_sha256),
            ("provider_executable", spec_value["provider"]["executable_sha256"], art_value["provider"]["executable_sha256"]),
        ])
    if binding["status"] == "BOUND":
        try:
            subject = binding["artifact"]
            provider = binding["provider"]
            bound_manifest = _digest(subject["manifest_sha256"], "BINDING_DIGEST", prefixed=True)
            bound_weight = _digest(subject["model_weight_sha256"], "BINDING_DIGEST", prefixed=True)
            bound_provider = _digest(provider["executable_sha256"], "BINDING_DIGEST", prefixed=True)
            bound_closure = _binding_component_digest(subject["components"])
            incomparable = ("component_closure",) if bound_closure is None else ()
            if spec_value is not None:
                pairs = [
                    ("model_tag", spec_value["model"]["tag"], subject["installed_tag"]),
                    ("manifest", spec_value["model"]["manifest_sha256"], bound_manifest),
                    ("weights", spec_value["model"]["model_weight_sha256"], bound_weight),
                    ("provider_executable", spec_value["provider"]["executable_sha256"], bound_provider),
                    ("provider_version", spec_value["provider"]["version"], provider["version"]),
                    ("host_profile_id", spec_value["host"]["profile_id"], binding["host_profile"]["profile_id"]),
                    ("host_backend", spec_value["host"]["backend"], binding["host_profile"]["backend"]),
                    ("effective_config", spec_value["request"]["effective_config_sha256"],
                     _digest(binding["host_profile"]["effective_config_sha256"], "BINDING_HOST_DIGEST", prefixed=True)),
                ]
                if bound_closure is not None:
                    pairs.append(("component_closure", spec_value["model"]["component_closure_sha256"], bound_closure))
                relationship("SPEC_BINDING", pairs, not_comparable=incomparable)
            if art_value is not None:
                weight = next(c["sha256"] for c in art_value["components"] if c["role"] == "weights")
                pairs = [
                    ("model_tag", art_value["model"], subject["installed_tag"]),
                    ("manifest", art_value["manifest_sha256"], bound_manifest),
                    ("weights", weight, bound_weight),
                    ("provider_executable", art_value["provider"]["executable_sha256"], bound_provider),
                ]
                if bound_closure is not None:
                    pairs.append(("component_closure", observed.component_closure_sha256, bound_closure))
                relationship("ARTIFACT_BINDING", pairs, not_comparable=incomparable)
        except (KeyError, TypeError):
            raise ModelAcceptanceError("VALIDATED_BINDING_REQUIRED") from None
    gates = [
        {"id": "EXECUTION_SPECIFICATION", "evidence_state": "MISSING" if spec is None else "STRUCTURALLY_CHECKED",
         "acceptance_state": "HOLD", "satisfied": False},
        {"id": "ARTIFACT_OBSERVATION", "evidence_state": "MISSING" if observed is None else "STRUCTURALLY_CHECKED",
         "acceptance_state": "HOLD", "satisfied": False},
        {"id": "LEGACY_EVIDENCE_CONSISTENCY", "evidence_state": legacy["state"],
         "acceptance_state": "HOLD", "satisfied": False},
    ]
    gates.extend({"id": code, "evidence_state": "NOT_VERIFIED", "acceptance_state": "HOLD", "satisfied": False}
                 for code in REMAINING_HOLDS)
    failures = list(legacy["gate_failures"])
    if spec is None:
        failures.append("EXECUTION_SPECIFICATION_MISSING")
    if observed is None:
        failures.append("ARTIFACT_OBSERVATION_MISSING")
    failures.extend(contradictions)
    result = {
        "schema": PLAN_SCHEMA, "state": "PREPARATION_ONLY", "release_status": "HOLD",
        "binding_status": "UNBOUND", "runtime_failure": "OWNER_MODEL_BINDING_NOT_RECORDED",
        "proposed_workflow": WORKFLOW,
        "supplied_binding": {"status": binding["status"], "sha256": sha256(_canonical(binding)).hexdigest(),
                             "authenticated": False, "changes_active_binding": False},
        "execution_spec": None if spec is None else {
            "sha256": spec.canonical_sha256, "evidence_class": spec_value["evidence_class"],
            "validation": "STRUCTURALLY_CHECKED", "execution_authorized": False,
        },
        "artifact_observation": None if observed is None else {
            "sha256": observed.canonical_sha256, "component_closure_sha256": observed.component_closure_sha256,
            "validation": "STRUCTURALLY_CHECKED", "reported_state": art_value["state"],
            "reported_pin_comparisons": art_value["pin_comparisons"], "bytes_reverified": False,
            "authenticated": False,
        },
        "legacy_readiness": {
            "state": legacy["state"], "packet_sha256": legacy["packet_sha256"],
            "gate_failures": list(legacy["gate_failures"]),
            "manual_workflow_qualified": False,
        },
        "identity_relationships": relationships,
        "signature_verification": signature_verification_status(),
        "gates": gates, "preparation_failures": list(dict.fromkeys(failures)),
        "remaining_holds": list(REMAINING_HOLDS),
        "authority": dict.fromkeys(AUTHORITY_KEYS, False),
        "limitations": [
            "Supplied records were checked for structure and named consistency, not authenticated or measured here.",
            "Artifact observation claims do not attest the serving process or loaded model bytes.",
            "Legacy advisory readiness does not qualify the manual endpoint-explanation workflow.",
            "The execution specification contains no measured results and grants no permission to execute.",
            "The release fence and Stage 0 boundary are unchanged; every operational gate remains held.",
        ],
    }
    result["packet_sha256"] = sha256(_canonical(result)).hexdigest()
    return result
