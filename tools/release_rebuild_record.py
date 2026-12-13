#!/usr/bin/env python3
"""Record a reproducibility claim and each independent rebuild for one release candidate.

The record binds to a release-evidence packet's packet.json by digest. It
names who claims the candidate is reproducible and under which conditions,
then lists every independent rebuild separately with the digest of each
artifact it produced. One mismatch makes the whole record a mismatch; no
rebuild leaves the claim unverified. The tool compares digests it is given;
it builds nothing, runs no host command and performs no network request.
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


INPUT_SCHEMA = "megalodon-release-reproducibility-input-v1"
RECORD_SCHEMA = "megalodon-release-reproducibility-v1"
MAX_INPUT_BYTES = 1_048_576
MAX_REBUILDS = 64
MAX_TEXT = 1024
PACKET_SCHEMA = re.compile(r"^megalodon-release-evidence-packet-v[1-9][0-9]*$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
TIMESTAMP = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
# A repository-relative path: no leading slash, no "..", no empty or hidden-dot segments.
RELATIVE_PATH = re.compile(r"^(?:[A-Za-z0-9_][A-Za-z0-9_.+-]*/)*[A-Za-z0-9_][A-Za-z0-9_.+-]*$")
CLAIM_KEYS = {"claimant", "claimed_at", "artifacts", "source_date_epoch", "toolchain", "constraint_files"}
REBUILD_KEYS = {"builder", "environment", "performed_at", "attempts", "artifacts"}
LIMITATIONS = [
    "Claimant, builder and environment are self-reported; the record binds digests, not identities.",
    "A match shows equal artifact digests for the listed conditions, not that every build environment reproduces them.",
    "Constraint-file digests are recorded as claimed; this tool does not read the files they name.",
]


class RecordError(ValueError):
    """Closed failure that never includes an untrusted value."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(f"RELEASE_REBUILD_RECORD:{code}")


def _fail(code: str) -> None:
    raise RecordError(code) from None


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"


def _sha256(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _read_regular(path: Path, code: str) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        _fail(code)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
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


def _text(value, code: str) -> str:
    if type(value) is not str or not value.strip() or len(value) > MAX_TEXT or not value.isprintable():
        _fail(code)
    return value


def _timestamp(value, code: str) -> str:
    if type(value) is not str or TIMESTAMP.fullmatch(value) is None:
        _fail(code)
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        _fail(code)
    return value


def _digest(value, code: str) -> str:
    if type(value) is not str or DIGEST.fullmatch(value) is None:
        _fail(code)
    return value


def _candidate(packet_raw: bytes) -> dict:
    """The packet's source and artifact digests, read without trusting anything else in it."""
    packet = _load(packet_raw, "PACKET_INVALID")
    try:
        schema, source, rows = packet["schema_version"], packet["source"], packet["artifacts"]
        if type(schema) is not str or PACKET_SCHEMA.fullmatch(schema) is None:
            _fail("PACKET_INVALID")
        if set(source) != {"commit", "tree"} or any(
                type(source[key]) is not str or HEX40.fullmatch(source[key]) is None for key in source):
            _fail("PACKET_INVALID")
        artifacts = {}
        for row in rows:
            if row["id"] in artifacts:
                _fail("PACKET_INVALID")
            artifacts[row["id"]] = {"id": _text(row["id"], "PACKET_INVALID"), "name": _text(row["name"], "PACKET_INVALID"),
                                    "sha256": _digest(row["sha256"], "PACKET_INVALID")}
    except (KeyError, TypeError, AttributeError):
        _fail("PACKET_INVALID")
    return {"packet_sha256": _sha256(packet_raw), "source": dict(source), "artifacts": artifacts}


def _claim(value, artifacts: dict, generated_at: str) -> dict:
    if type(value) is not dict or set(value) != CLAIM_KEYS:
        _fail("CLAIM_INVALID")
    claimed = value["artifacts"]
    if (type(claimed) is not list or not claimed or len(set(map(str, claimed))) != len(claimed)
            or any(type(item) is not str or item not in artifacts for item in claimed)):
        _fail("CLAIM_INVALID")
    epoch = value["source_date_epoch"]
    if type(epoch) is not int or not 0 <= epoch <= 253_402_300_799:
        _fail("CLAIM_INVALID")
    toolchain = value["toolchain"]
    if type(toolchain) is not list or not toolchain:
        _fail("CLAIM_INVALID")
    for row in toolchain:
        if type(row) is not dict or set(row) != {"name", "version"}:
            _fail("CLAIM_INVALID")
        _text(row["name"], "CLAIM_INVALID")
        _text(row["version"], "CLAIM_INVALID")
    files = value["constraint_files"]
    if type(files) is not list or not files:
        _fail("CLAIM_INVALID")
    for row in files:
        if (type(row) is not dict or set(row) != {"path", "sha256"} or type(row["path"]) is not str
                or RELATIVE_PATH.fullmatch(row["path"]) is None or ".." in row["path"].split("/")):
            _fail("CLAIM_INVALID")
        _digest(row["sha256"], "CLAIM_INVALID")
    _text(value["claimant"], "CLAIM_INVALID")
    if _timestamp(value["claimed_at"], "CLAIM_INVALID") > generated_at:
        _fail("CLAIM_INVALID")
    return value


def _rebuild(value, claim: dict, artifacts: dict, generated_at: str) -> dict:
    if type(value) is not dict or set(value) != REBUILD_KEYS:
        _fail("REBUILD_INVALID")
    builder = _text(value["builder"], "REBUILD_INVALID")
    _text(value["environment"], "REBUILD_INVALID")
    if _timestamp(value["performed_at"], "REBUILD_INVALID") > generated_at:
        _fail("REBUILD_INVALID")
    attempts = value["attempts"]
    if type(attempts) is not int or not 1 <= attempts <= 10_000:
        _fail("REBUILD_INVALID")
    rebuilt = value["artifacts"]
    if type(rebuilt) is not dict:
        _fail("REBUILD_INVALID")
    if set(rebuilt) - set(claim["artifacts"]):
        _fail("REBUILD_INVALID")
    if set(claim["artifacts"]) - set(rebuilt):
        _fail("REBUILD_INCOMPLETE")
    if builder.strip().casefold() == claim["claimant"].strip().casefold():
        _fail("REBUILD_NOT_INDEPENDENT")
    comparison = []
    for artifact_id in claim["artifacts"]:
        digest = _digest(rebuilt[artifact_id], "REBUILD_INVALID")
        expected = artifacts[artifact_id]["sha256"]
        comparison.append({"id": artifact_id, "candidate_sha256": expected, "rebuilt_sha256": digest,
                           "result": "match" if digest == expected else "mismatch"})
    entry = dict(value)
    entry["comparison"] = comparison
    entry["result"] = "match" if all(row["result"] == "match" for row in comparison) else "mismatch"
    return entry


def build(packet_raw: bytes, input_raw: bytes, generated_at: str) -> dict:
    generated_at = _timestamp(generated_at, "INPUT_INVALID")
    candidate = _candidate(packet_raw)
    data = _load(input_raw, "INPUT_INVALID")
    if set(data) != {"schema", "claim", "rebuilds"} or data["schema"] != INPUT_SCHEMA:
        _fail("INPUT_INVALID")
    claim = _claim(data["claim"], candidate["artifacts"], generated_at)
    rows = data["rebuilds"]
    if type(rows) is not list or len(rows) > MAX_REBUILDS:
        _fail("INPUT_INVALID")
    rebuilds = [_rebuild(row, claim, candidate["artifacts"], generated_at) for row in rows]
    matching = sum(entry["result"] == "match" for entry in rebuilds)
    mismatching = len(rebuilds) - matching
    # Any mismatch decides the record; matches elsewhere never average it away.
    status = "unverified" if not rebuilds else "mismatch" if mismatching else "reproduced"
    return {
        "schema": RECORD_SCHEMA,
        "candidate": {
            "packet_sha256": candidate["packet_sha256"],
            "source": candidate["source"],
            "artifacts": [candidate["artifacts"][artifact_id] for artifact_id in claim["artifacts"]],
        },
        "claim": claim,
        "rebuilds": rebuilds,
        "status": status,
        "counts": {"rebuilds": len(rebuilds), "matching": matching, "mismatching": mismatching},
        "authentication": "not_performed",
        "limitations": LIMITATIONS,
        "generated_at": generated_at,
    }


def verify(record_raw: bytes, packet_raw: bytes) -> dict:
    """Recompute a record from its own claim and rebuilds against the packet it names."""
    value = _load(record_raw, "RECORD_INVALID")
    if canonical(value) != record_raw:
        _fail("NONCANONICAL_JSON")
    try:
        named = value["candidate"]["packet_sha256"]
    except (KeyError, TypeError):
        _fail("RECORD_INVALID")
    # Compare the packet first: a claim read against another packet fails for the wrong reason.
    if named != _sha256(packet_raw):
        _fail("PACKET_MISMATCH")
    try:
        rebuilds = [{key: row[key] for key in REBUILD_KEYS} for row in value["rebuilds"]]
        rebuilt = build(packet_raw, canonical({"schema": INPUT_SCHEMA, "claim": value["claim"], "rebuilds": rebuilds}),
                        value["generated_at"])
    except (KeyError, TypeError, AttributeError):
        _fail("RECORD_INVALID")
    if rebuilt != value:
        _fail("RECORD_INVALID")
    return {
        "schema_version": "megalodon-release-reproducibility-verification-v1",
        "status": value["status"],
        "authentication": "not_performed",
        "packet_sha256": named,
        "record_sha256": _sha256(record_raw),
        "counts": value["counts"],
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
    generate = commands.add_parser("generate", help="write a new record for one packet")
    generate.add_argument("--packet", required=True, type=Path, help="the candidate's packet.json")
    generate.add_argument("--input", required=True, type=Path, help="the claim and rebuild entries")
    generate.add_argument("--generated-at", required=True)
    generate.add_argument("--output", required=True, type=Path)
    check = commands.add_parser("verify", help="recompute a record against the packet it names")
    check.add_argument("record", type=Path)
    check.add_argument("--packet", required=True, type=Path)
    return top


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        packet_raw = _read_regular(args.packet, "PACKET_INVALID")
        if args.command == "generate":
            raw = canonical(build(packet_raw, _read_regular(args.input, "INPUT_INVALID"), args.generated_at))
            if len(raw) > MAX_INPUT_BYTES:
                # The record grows past its input; never write one that verify would not read.
                _fail("OUTPUT_TOO_LARGE")
            receipt = verify(raw, packet_raw)
            _write_new(args.output, raw)
            receipt["operation"] = "generated"
        else:
            receipt = verify(_read_regular(args.record, "RECORD_INVALID"), packet_raw)
            receipt["operation"] = "verified"
    except RecordError as exc:
        print(json.dumps({"status": "refused", "reason": exc.code}, sort_keys=True), file=sys.stderr)
        return 2
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
