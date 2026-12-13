#!/usr/bin/env python3
"""Generate or verify one CycloneDX VEX document bound to a release-evidence SBOM.

The input is a reviewed statement file (author, status, rationale and revision
for each statement). The output is a CycloneDX 1.7 VEX document that names the
SBOM by serial number and SHA-256, so it cannot be read against another SBOM.
"No matching advisory found" is recorded as an annotation about a component,
never as a not_affected statement. The tool reads two local files and writes
one; it performs no network request and runs no host command.
"""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import uuid


INPUT_SCHEMA = "megalodon-release-vex-input-v1"
MAX_INPUT_BYTES = 1_048_576
MAX_STATEMENTS = 512
MAX_TEXT = 4096
GENERATOR = {"type": "application", "name": "MEGALODON release VEX generator", "version": "1"}
# The manual's four statuses and the CycloneDX analysis state each one is written as.
STATES = {
    "not_affected": "not_affected",
    "affected": "exploitable",
    "fixed": "resolved",
    "under_investigation": "in_triage",
}
# CycloneDX's closed list; a not_affected statement needs one, no other status takes one.
JUSTIFICATIONS = frozenset({
    "code_not_present", "code_not_reachable", "requires_configuration", "requires_dependency",
    "requires_environment", "protected_by_compiler", "protected_at_runtime", "protected_at_perimeter",
    "protected_by_mitigating_control",
})
RESPONSES = frozenset({"can_not_fix", "will_not_fix", "update", "rollback", "workaround_available"})
VULNERABILITY = re.compile(
    r"^(?:CVE-[0-9]{4}-[0-9]{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|PYSEC-[0-9]{4}-[0-9]+|OSV-[0-9]{4}-[0-9]+)$"
)
TIMESTAMP = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
HTTPS_URL = re.compile(r"^https://[!-~]{1,2040}$")
SERIAL = re.compile(r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
STATEMENT_KEYS = {"vulnerability", "source", "affects", "status", "detail", "author", "first_issued",
                  "last_updated", "revision"}
OPTIONAL_STATEMENT_KEYS = {"justification", "response"}
SEARCH_KEYS = {"component", "sources", "searched_at", "author"}
LIMITATIONS = (
    "Statements are the named authors' assessments; the generator checks their shape and SBOM binding, "
    "not whether they are correct.",
    "A component with no statement and no advisory-search record has not been assessed.",
    "No matching advisory records the sources searched and when; it is not a not_affected statement.",
)


class VexError(ValueError):
    """Closed failure that never includes an untrusted value."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(f"RELEASE_VEX:{code}")


def _fail(code: str) -> None:
    raise VexError(code) from None


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"


def _read_regular(path: Path, code: str) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        _fail(code)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_INPUT_BYTES:
            _fail(code)
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_INPUT_BYTES:
                _fail(code)
            chunks.append(chunk)
    except OSError:
        _fail(code)
    finally:
        os.close(fd)
    return b"".join(chunks)


def _load(raw: bytes, code: str) -> dict:
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, ValueError, RecursionError):
        _fail(code)
    if type(value) is not dict:
        _fail(code)
    return value


def _text(value, code: str = "STATEMENT_INVALID") -> str:
    if type(value) is not str or not value.strip() or len(value) > MAX_TEXT or not value.isprintable():
        _fail(code)
    return value


def _timestamp(value, code: str = "STATEMENT_INVALID") -> str:
    if type(value) is not str or TIMESTAMP.fullmatch(value) is None:
        _fail(code)
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        _fail(code)
    return value


def _revision(value, code: str = "STATEMENT_INVALID") -> int:
    if type(value) is not int or not 1 <= value <= 1_000_000:
        _fail(code)
    return value


def _sbom_refs(sbom: dict) -> tuple[str, int, set[str]]:
    """The SBOM's serial number, version and every bom-ref it defines."""
    if sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.7":
        _fail("SBOM_INVALID")
    serial, version = sbom.get("serialNumber"), sbom.get("version")
    if type(serial) is not str or SERIAL.fullmatch(serial) is None or type(version) is not int or version < 1:
        _fail("SBOM_INVALID")
    refs: set[str] = set()

    def collect(component) -> None:
        if type(component) is not dict or type(component.get("bom-ref")) is not str:
            _fail("SBOM_INVALID")
        refs.add(component["bom-ref"])
        children = component.get("components", [])
        if type(children) is not list:
            _fail("SBOM_INVALID")
        for child in children:
            collect(child)

    metadata = sbom.get("metadata")
    if type(metadata) is not dict:
        _fail("SBOM_INVALID")
    collect(metadata.get("component"))
    components = sbom.get("components", [])
    if type(components) is not list:
        _fail("SBOM_INVALID")
    for component in components:
        collect(component)
    return serial, version, refs


def _link(serial: str, version: int, ref: str) -> str:
    return f"urn:cdx:{serial.removeprefix('urn:uuid:')}/{version}#{ref}"


def _statement(row: dict, serial: str, version: int, refs: set[str]) -> dict:
    if type(row) is not dict or not STATEMENT_KEYS <= set(row) <= STATEMENT_KEYS | OPTIONAL_STATEMENT_KEYS:
        _fail("STATEMENT_INVALID")
    vulnerability = row["vulnerability"]
    if type(vulnerability) is not str or VULNERABILITY.fullmatch(vulnerability) is None:
        _fail("STATEMENT_INVALID")
    status = row["status"]
    if type(status) is not str or status not in STATES:
        _fail("STATUS_INVALID")
    justification = row.get("justification")
    if status == "not_affected":
        if type(justification) is not str or justification not in JUSTIFICATIONS:
            _fail("JUSTIFICATION_REQUIRED")
    elif "justification" in row:
        _fail("JUSTIFICATION_INVALID")
    response = row.get("response")
    if "response" in row and (type(response) is not list or not response
                              or any(type(item) is not str or item not in RESPONSES for item in response)
                              or len(set(response)) != len(response)):
        _fail("STATEMENT_INVALID")
    if status == "affected" and not response:
        _fail("RESPONSE_REQUIRED")
    affects = row["affects"]
    if type(affects) is not list or not affects or len(set(map(str, affects))) != len(affects):
        _fail("STATEMENT_INVALID")
    if any(type(ref) is not str or ref not in refs for ref in affects):
        _fail("COMPONENT_UNKNOWN")
    source = row["source"]
    if (type(source) is not dict or set(source) != {"name", "url"} or type(source["url"]) is not str
            or HTTPS_URL.fullmatch(source["url"]) is None):
        _fail("STATEMENT_INVALID")
    first, last = _timestamp(row["first_issued"]), _timestamp(row["last_updated"])
    if last < first:
        _fail("STATEMENT_INVALID")
    analysis = {"state": STATES[status], "detail": _text(row["detail"]), "firstIssued": first, "lastUpdated": last}
    if justification is not None:
        analysis["justification"] = justification
    if response:
        analysis["response"] = sorted(response)
    return {
        "bom-ref": "vex:" + vulnerability,
        "id": vulnerability,
        "source": {"name": _text(source["name"]), "url": _text(source["url"])},
        "analysis": analysis,
        "affects": [{"ref": _link(serial, version, ref)} for ref in sorted(affects)],
        "properties": [
            {"name": "megalodon:vex:author", "value": _text(row["author"])},
            {"name": "megalodon:vex:revision", "value": str(_revision(row["revision"]))},
            {"name": "megalodon:vex:status", "value": status},
        ],
    }


def _search(row: dict, serial: str, version: int, refs: set[str]) -> dict:
    """A search that found no matching advisory, recorded as exactly that."""
    if type(row) is not dict or set(row) != SEARCH_KEYS:
        _fail("SEARCH_INVALID")
    if type(row["component"]) is not str or row["component"] not in refs:
        _fail("COMPONENT_UNKNOWN")
    sources = row["sources"]
    if type(sources) is not list or not sources or len(set(map(str, sources))) != len(sources):
        _fail("SEARCH_INVALID")
    names = [_text(name, "SEARCH_INVALID") for name in sources]
    if any("," in name or " as of " in name for name in names):
        _fail("SEARCH_INVALID")
    searched_at = _timestamp(row["searched_at"], "SEARCH_INVALID")
    return {
        "subjects": [_link(serial, version, row["component"])],
        "annotator": {"individual": {"name": _text(row["author"], "SEARCH_INVALID")}},
        "timestamp": searched_at,
        "text": "No matching advisory found in " + ", ".join(sorted(names)) + " as of " + searched_at + ".",
    }


def build(sbom_raw: bytes, statements_raw: bytes, generated_at: str) -> dict:
    sbom = _load(sbom_raw, "SBOM_INVALID")
    serial, sbom_version, refs = _sbom_refs(sbom)
    data = _load(statements_raw, "INPUT_INVALID")
    if set(data) != {"schema", "revision", "statements", "advisory_searches"} or data["schema"] != INPUT_SCHEMA:
        _fail("INPUT_INVALID")
    revision = _revision(data["revision"], "INPUT_INVALID")
    generated_at = _timestamp(generated_at, "INPUT_INVALID")
    rows, searches = data["statements"], data["advisory_searches"]
    if type(rows) is not list or type(searches) is not list or len(rows) + len(searches) > MAX_STATEMENTS:
        _fail("INPUT_INVALID")
    vulnerabilities = [_statement(row, serial, sbom_version, refs) for row in rows]
    ids = [row["id"] for row in vulnerabilities]
    if len(ids) != len(set(ids)):
        _fail("STATEMENT_DUPLICATE")
    if any(row["analysis"]["lastUpdated"] > generated_at for row in vulnerabilities):
        _fail("STATEMENT_INVALID")
    annotations = [_search(row, serial, sbom_version, refs) for row in searches]
    if any(row["timestamp"] > generated_at for row in annotations):
        _fail("SEARCH_INVALID")
    digest = hashlib.sha256(sbom_raw).hexdigest()
    document = {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, f"megalodon-vex|{digest}|{revision}")),
        "version": revision,
        "metadata": {
            "timestamp": generated_at,
            "tools": {"components": [GENERATOR]},
            "properties": [{"name": "megalodon:vex:limitation", "value": text} for text in LIMITATIONS],
        },
        "externalReferences": [{
            "type": "bom",
            "url": f"urn:cdx:{serial.removeprefix('urn:uuid:')}/{sbom_version}",
            "hashes": [{"alg": "SHA-256", "content": digest}],
            "comment": "The SBOM these statements are about.",
        }],
        "vulnerabilities": sorted(vulnerabilities, key=lambda row: row["id"]),
    }
    if annotations:
        document["annotations"] = sorted(annotations, key=lambda row: (row["subjects"][0], row["timestamp"]))
    return document


def verify(vex_raw: bytes, sbom_raw: bytes) -> dict:
    """Check that a VEX document is canonical, well formed and about exactly this SBOM."""
    document = _load(vex_raw, "VEX_INVALID")
    if canonical(document) != vex_raw:
        _fail("NONCANONICAL_JSON")
    references = document.get("externalReferences")
    if type(references) is not list or len(references) != 1 or type(references[0]) is not dict:
        _fail("VEX_INVALID")
    hashes = references[0].get("hashes")
    if (type(hashes) is not list or len(hashes) != 1 or type(hashes[0]) is not dict
            or hashes[0].get("content") != hashlib.sha256(sbom_raw).hexdigest()):
        _fail("SBOM_MISMATCH")
    sbom = _load(sbom_raw, "SBOM_INVALID")
    serial, sbom_version, _refs = _sbom_refs(sbom)
    if references[0].get("url") != f"urn:cdx:{serial.removeprefix('urn:uuid:')}/{sbom_version}":
        _fail("SBOM_MISMATCH")
    # Rebuild from the statements the document carries; any other shape or value is refused.
    rows, annotations = document.get("vulnerabilities", []), document.get("annotations", [])
    if type(rows) is not list or type(annotations) is not list:
        _fail("VEX_INVALID")
    statements = []
    for row in rows:
        try:
            properties = {item["name"]: item["value"] for item in row["properties"]}
            status = properties["megalodon:vex:status"]
            prefix = _link(serial, sbom_version, "")
            statement = {
                "vulnerability": row["id"],
                "source": row["source"],
                "affects": [item["ref"].removeprefix(prefix) for item in row["affects"]],
                "status": status,
                "detail": row["analysis"]["detail"],
                "author": properties["megalodon:vex:author"],
                "first_issued": row["analysis"]["firstIssued"],
                "last_updated": row["analysis"]["lastUpdated"],
                "revision": int(properties["megalodon:vex:revision"]),
            }
            if "justification" in row["analysis"]:
                statement["justification"] = row["analysis"]["justification"]
            if "response" in row["analysis"]:
                statement["response"] = row["analysis"]["response"]
        except (KeyError, TypeError, AttributeError, ValueError):
            _fail("VEX_INVALID")
        statements.append(statement)
    searches = []
    for row in annotations:
        try:
            text = row["text"]
            sources = text.removeprefix("No matching advisory found in ").rsplit(" as of ", 1)[0].split(", ")
            searches.append({
                "component": row["subjects"][0].removeprefix(_link(serial, sbom_version, "")),
                "sources": sources,
                "searched_at": row["timestamp"],
                "author": row["annotator"]["individual"]["name"],
            })
        except (KeyError, TypeError, AttributeError, IndexError):
            _fail("VEX_INVALID")
    try:
        revision, generated_at = document["version"], document["metadata"]["timestamp"]
    except (KeyError, TypeError):
        _fail("VEX_INVALID")
    rebuilt = build(sbom_raw, canonical({
        "schema": INPUT_SCHEMA, "revision": revision, "statements": statements, "advisory_searches": searches,
    }), generated_at)
    if rebuilt != document:
        _fail("VEX_INVALID")
    counts = {status: 0 for status in STATES}
    for statement in statements:
        counts[statement["status"]] += 1
    return {
        "schema_version": "megalodon-release-vex-verification-v1",
        "status": "binding_verified",
        "authentication": "not_performed",
        "sbom_sha256": "sha256:" + hashlib.sha256(sbom_raw).hexdigest(),
        "vex_sha256": "sha256:" + hashlib.sha256(vex_raw).hexdigest(),
        "revision": revision,
        "statements": counts,
        "no_matching_advisory_records": len(searches),
    }


def _write_new(path: Path, raw: bytes) -> None:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError:
        _fail("OUTPUT_EXISTS" if path.exists() or path.is_symlink() else "OUTPUT_INVALID")
    created = os.fstat(fd)
    try:
        try:
            view = memoryview(raw)
            while view:
                view = view[os.write(fd, view):]
        finally:
            os.close(fd)
    except OSError:
        # A full disk or failed write leaves no partial file behind, and only removes the file this call made.
        try:
            current = os.lstat(path)
            if (current.st_dev, current.st_ino) == (created.st_dev, created.st_ino):
                os.unlink(path)
        except OSError:
            pass
        _fail("OUTPUT_INVALID")


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = top.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("generate", help="write a new VEX document for one SBOM")
    generate.add_argument("--sbom", required=True, type=Path)
    generate.add_argument("--statements", required=True, type=Path)
    generate.add_argument("--generated-at", required=True)
    generate.add_argument("--output", required=True, type=Path)
    check = commands.add_parser("verify", help="check a VEX document against the SBOM it names")
    check.add_argument("vex", type=Path)
    check.add_argument("--sbom", required=True, type=Path)
    return top


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        sbom_raw = _read_regular(args.sbom, "SBOM_INVALID")
        if args.command == "generate":
            raw = canonical(build(sbom_raw, _read_regular(args.statements, "INPUT_INVALID"), args.generated_at))
            if len(raw) > MAX_INPUT_BYTES:
                # Statements grow when written out; never write a document that verify would not read.
                _fail("OUTPUT_TOO_LARGE")
            receipt = verify(raw, sbom_raw)
            _write_new(args.output, raw)
            receipt["operation"] = "generated"
        else:
            receipt = verify(_read_regular(args.vex, "VEX_INVALID"), sbom_raw)
            receipt["operation"] = "verified"
    except VexError as exc:
        print(json.dumps({"status": "refused", "reason": exc.code}, sort_keys=True), file=sys.stderr)
        return 2
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
