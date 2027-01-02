#!/usr/bin/env python3
"""Generate or verify one non-publishing MEGALODON release-evidence packet."""

from __future__ import annotations

import argparse
import base64
import bz2
import ctypes
from datetime import datetime
import errno
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import uuid
import zipfile
import zlib


MAX_ARTIFACT_BYTES = 67_108_864
MAX_PACKET_FILE_BYTES = 262_144
PACKAGE_NAME = "megalodon-defense"
DISTRIBUTION_NAME = "megalodon_defense"
DISTRIBUTION_LICENSE = "Apache-2.0 AND MPL-2.0 AND CC0-1.0"
LEGACY_LICENSE = "Apache-2.0"
REPOSITORY = "bartytime4life/MEGALODON"
REPOSITORY_URL = "https://github.com/bartytime4life/MEGALODON"
BUILDER_URI = REPOSITORY_URL + "/.github/workflows/ci.yml"
PACKET_FILES = (
    "candidate-evidence.json",
    "megalodon.cdx.json",
    "provenance.intoto.json",
    "packet.json",
)
ORIGIN_PACKET_FILES = (*PACKET_FILES, "subjects.json")
LEGACY_SCHEMA = "megalodon-release-evidence-packet-v1"
ORIGIN_SCHEMA = "megalodon-release-evidence-packet-v2"
# v3 is v2 plus the third-party library and data files bundled in the wheel listed in the SBOM.
BUNDLED_SCHEMA = "megalodon-release-evidence-packet-v3"
# v4 is v3 plus who made each listed part, who made the SBOM, and when in the build it was made.
PRODUCER_SCHEMA = "megalodon-release-evidence-packet-v4"
BUNDLED_SCHEMAS = (BUNDLED_SCHEMA, PRODUCER_SCHEMA)
ORIGIN_SCHEMAS = (ORIGIN_SCHEMA, *BUNDLED_SCHEMAS)
# The project, never a person: a software list travels further than the repository does.
PROJECT = {"name": "MEGALODON project", "url": [REPOSITORY_URL]}
# Who published each bundled part upstream. MEGALODON made the selection in security-v1; its sources carry their own
# attribution.
BUNDLED_PRODUCERS = {
    "bundled:maplibre-gl": {"name": "MapLibre"},
    "bundled:natural-earth": {"name": "Natural Earth"},
    "bundled:psl-v1": {"name": "Public Suffix List maintainers", "url": ["https://publicsuffix.org/"]},
    "bundled:iana-v1": {"name": "Internet Assigned Numbers Authority (IANA)"},
    "bundled:security-v1": PROJECT,
    "bundled:nasa-black-marble": {"name": "NASA Earth Observatory"},
    "bundled:attack-v1": {"name": "The MITRE Corporation"},
    "bundled:web-attack-v1": {"name": "Cantic Ltd"},
}
BLACK_MARBLE_PATH = "megalodon/assets/black-marble-2016.jpg"
BLACK_MARBLE_SIZE = 779_638
BLACK_MARBLE_SHA256 = "d87de751a264e4f8ff69c68de5dab9606daee87a6f15ae743c93200743bd7ec1"
WHEEL_DATA_ROOTS = ("megalodon/assets/", "megalodon/reference/")
# MEGALODON-authored files under those roots. Every other packaged file there must
# belong to a bundled component, so new third-party data cannot ship unlisted.
FIRST_PARTY_DATA = frozenset({
    "megalodon/assets/megalodon.svg",
    "megalodon/assets/file-inspection-runtime.json",
    "megalodon/assets/yara-runtime.json",
    "megalodon/assets/address-map/manifest.json",
    "megalodon/assets/address-map/geometry.mjs",
    "megalodon/assets/address-map/incident-viewer.css",
    "megalodon/assets/address-map/incident-viewer.mjs",
    "megalodon/assets/address-map/viewer.css",
    "megalodon/assets/address-map/viewer.mjs",
})
FIRST_PARTY_DATA_FOLDERS = (
    "megalodon/reference/corpus-v1/", "megalodon/reference/layered-v1/", "megalodon/reference/labelled-v1/",
    "megalodon/reference/labelled-network-v1/", "megalodon/reference/labelled-network-v2/",
    "megalodon/reference/labelled-slow-v1/",
    "megalodon/reference/artex-v1/",
)
SPDX_LICENSES = frozenset({"Apache-2.0", "BSD-3-Clause", "CC-BY-SA-4.0", "CC0-1.0", "MPL-2.0"})
BUNDLED_LIMITATION = (
    "The SBOM covers the core package, its declared empty runtime dependency set, the two built subjects, "
    "and the third-party library and data files bundled in the wheel with the versions, licenses, and hashes "
    "their manifests record; optional, build, test, OS, and browser components are excluded."
)
ORIGIN_LIMITATION = "The retained producer declaration is self-asserted CI context; its digest binds bytes, not builder identity or execution."
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
MEMBER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
PURL_VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_-]*$")
NATURAL_EARTH_SOURCE = re.compile(
    r"^https://raw\.githubusercontent\.com/nvkelso/natural-earth-vector/([0-9a-f]{40})/geojson/[A-Za-z0-9_.-]+$"
)
VERSION = re.compile(r"^[0-9]+(?:\.[0-9]+){2}$")
# ASCII digits only: \d and strptime both accept other Unicode digits, which
# would then compare as text after every ASCII date.
TIMESTAMP = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")

EFFECTS = {
    "network_used": False,
    "artifact_built": False,
    "package_installed": False,
    "tag_created": False,
    "release_published": False,
    "package_uploaded": False,
    "deployment_performed": False,
}
PRIVACY = {
    "included": [
        "source_commit",
        "source_tree",
        "package_name_and_version",
        "artifact_basenames_sizes_and_sha256",
        "document_sha256",
        "generation_timestamp",
    ],
    "excluded": [
        "absolute_paths",
        "usernames",
        "hostnames",
        "environment_variables",
        "command_lines",
        "logs",
        "telemetry",
        "credentials",
    ],
}


def _load_identity_tool():
    path = Path(__file__).with_name("ubuntu_release_evidence.py")
    spec = importlib.util.spec_from_file_location("_megalodon_ubuntu_release_evidence", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("identity verifier unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


identity = _load_identity_tool()


def _load_subject_tool():
    path = Path(__file__).with_name("release_subjects.py")
    spec = importlib.util.spec_from_file_location("_megalodon_release_subjects", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("subject verifier unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


subjects = _load_subject_tool()


class PacketError(ValueError):
    """Closed packet failure that never includes an untrusted value."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(f"RELEASE_EVIDENCE_PACKET:{code}")


def _fail(code: str) -> None:
    raise PacketError(code) from None


def _exact_keys(value, expected, code="PACKET_INVALID") -> None:
    if type(value) is not dict or set(value) != set(expected):
        _fail(code)


def _canonical(value: dict) -> bytes:
    return identity.canonical(value) + b"\n"


def _sha256(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _timestamp(value: str) -> str:
    if type(value) is not str or TIMESTAMP.fullmatch(value) is None:
        _fail("INPUT_INVALID")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        _fail("INPUT_INVALID")
    return value


def _version(value: str) -> str:
    if type(value) is not str or VERSION.fullmatch(value) is None:
        _fail("INPUT_INVALID")
    return value


def _read_regular(path: Path, maximum: int, code: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        _fail(code)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_size > maximum:
            _fail(code)
        chunks = []
        remaining = maximum + 1
        while remaining:
            chunk = os.read(descriptor, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if len(raw) > maximum:
        _fail(code)
    identity_fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    if any(getattr(before, field) != getattr(after, field) for field in identity_fields):
        _fail(code)
    return raw


def _load_json(raw: bytes, code="PACKET_INVALID") -> dict:
    try:
        return identity.load(raw)
    except identity.EvidenceError:
        _fail(code)


def _artifact(path: Path, artifact_id: str, expected_name: str, *, raw: bytes | None = None) -> dict:
    if path.name != expected_name:
        _fail("ARTIFACT_INVALID")
    if raw is None:
        raw = _read_regular(path, MAX_ARTIFACT_BYTES, "ARTIFACT_INVALID")
    if not raw:
        _fail("ARTIFACT_INVALID")
    return {
        "id": artifact_id,
        "name": expected_name,
        "sha256": _sha256(raw),
        "size_bytes": len(raw),
        "published": False,
    }


def _artifact_names(version: str) -> dict[str, str]:
    return {
        "wheel": f"{DISTRIBUTION_NAME}-{version}-py3-none-any.whl",
        "sdist": f"{DISTRIBUTION_NAME}-{version}.tar.gz",
    }


def _candidate(path: Path, expected_commit: str, expected_tree: str):
    raw = _read_regular(path, identity.MAX_INPUT_BYTES, "CANDIDATE_INVALID")
    wrapper = _load_json(raw, "CANDIDATE_INVALID")
    try:
        manifest = identity.verify_packet(wrapper, expected_commit, expected_tree)
    except identity.EvidenceError as exc:
        if exc.code == "SOURCE_MISMATCH":
            _fail("SOURCE_MISMATCH")
        _fail("CANDIDATE_INVALID")
    if manifest["basis"] != "github_actions" or manifest["status"] != "candidate_evidence":
        _fail("CANDIDATE_INCOMPLETE")
    canonical = _canonical(wrapper)
    if raw != canonical:
        _fail("NONCANONICAL_JSON")
    return wrapper, manifest, canonical


def _match_candidate_artifacts(manifest: dict, artifacts: list[dict]) -> None:
    expected = {row["id"]: row for row in manifest["artifacts"]}
    if set(expected) != {"wheel", "sdist"}:
        _fail("CANDIDATE_INCOMPLETE")
    for artifact in artifacts:
        row = expected[artifact["id"]]
        if (
            row["status"] != "built_ephemeral"
            or row["published"] is not False
            or row["sha256"] != artifact["sha256"]
            or row["size_bytes"] != artifact["size_bytes"]
        ):
            _fail("ARTIFACT_MISMATCH")


def _first_party_data(name: str) -> bool:
    """A packaged file under the data roots that MEGALODON wrote: its Python code or a listed file."""
    return name in FIRST_PARTY_DATA or name.startswith(FIRST_PARTY_DATA_FOLDERS) or name.endswith(".py")


def _wheel_data(raw: bytes) -> dict[str, bytes]:
    """The wheel's files under the data roots, read with the artifact size bound."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw))
        infos = archive.infolist()
    except (zipfile.BadZipFile, OSError, EOFError):
        _fail("BUNDLED_INVALID")
    names = [info.filename for info in infos]
    if len(names) != len(set(names)):
        _fail("BUNDLED_INVALID")
    members = {}
    total = 0
    for info in infos:
        if not info.filename.startswith(WHEEL_DATA_ROOTS) or info.is_dir():
            continue
        if info.file_size > MAX_ARTIFACT_BYTES - total:
            _fail("BUNDLED_INVALID")
        try:
            data = archive.read(info)
        except (zipfile.BadZipFile, OSError, EOFError, NotImplementedError, RuntimeError, zlib.error):
            _fail("BUNDLED_INVALID")
        total += len(data)
        members[info.filename] = data
    return members


def _text(value) -> str:
    if type(value) is not str or not value or len(value) > 1024 or not value.isprintable():
        _fail("BUNDLED_INVALID")
    return value


def _hex64(value) -> str:
    if type(value) is not str or HEX64.fullmatch(value) is None:
        _fail("BUNDLED_INVALID")
    return value


def _member_name(value) -> str:
    if type(value) is not str or MEMBER_NAME.fullmatch(value) is None:
        _fail("BUNDLED_INVALID")
    return value


def _member_json(members: dict[str, bytes], path: str) -> dict:
    if path not in members:
        _fail("BUNDLED_INVALID")
    try:
        value = json.loads(members[path])
    except (UnicodeDecodeError, ValueError, RecursionError):
        _fail("BUNDLED_INVALID")
    if type(value) is not dict:
        _fail("BUNDLED_INVALID")
    return value


def _licenses(value) -> list[dict]:
    text = _text(value)
    return [{"license": {"id": text}}] if text in SPDX_LICENSES else [{"license": {"name": text}}]


def _bundled_file(members: dict[str, bytes], path: str, claimed: set[str], recorded=None,
                  recorded_bytes=None) -> dict:
    """One packaged file as an SBOM file component; its bytes must match what its manifest records."""
    if path not in members:
        _fail("BUNDLED_INVALID")
    raw = members[path]
    digest = hashlib.sha256(raw).hexdigest()
    if recorded is not None and _hex64(recorded) != digest:
        _fail("BUNDLED_MISMATCH")
    if recorded_bytes is not None and (type(recorded_bytes) is not int or recorded_bytes != len(raw)):
        _fail("BUNDLED_MISMATCH")
    claimed.add(path)
    return {
        "type": "file",
        "bom-ref": "bundled-file:" + path,
        "name": path,
        "hashes": [{"alg": "SHA-256", "content": digest}],
    }


def _decoded_matches(members: dict[str, bytes], path: str, recorded, recorded_bytes) -> None:
    """A gzip-stored file must decode to the bytes its manifest records for the original."""
    _hex64(recorded)
    if type(recorded_bytes) is not int or not 0 <= recorded_bytes <= MAX_ARTIFACT_BYTES:
        _fail("BUNDLED_INVALID")
    decoder = zlib.decompressobj(wbits=31)
    try:
        decoded = decoder.decompress(members[path], recorded_bytes + 1)
    except zlib.error:
        _fail("BUNDLED_MISMATCH")
    if (not decoder.eof or decoder.unused_data or len(decoded) != recorded_bytes
            or hashlib.sha256(decoded).hexdigest() != recorded):
        _fail("BUNDLED_MISMATCH")


def _bzip2_matches(members: dict[str, bytes], path: str, recorded, recorded_bytes) -> None:
    """A bzip2-stored file must decode to the bytes its manifest records for the original."""
    _hex64(recorded)
    if type(recorded_bytes) is not int or not 0 <= recorded_bytes <= MAX_ARTIFACT_BYTES:
        _fail("BUNDLED_INVALID")
    decoder = bz2.BZ2Decompressor()
    try:
        decoded = decoder.decompress(members[path], recorded_bytes + 1)
    except (OSError, ValueError):
        _fail("BUNDLED_MISMATCH")
    if (not decoder.eof or decoder.unused_data or len(decoded) != recorded_bytes
            or hashlib.sha256(decoded).hexdigest() != recorded):
        _fail("BUNDLED_MISMATCH")


def _bzip2_file(members: dict[str, bytes], path: str, claimed: set[str], recorded, recorded_bytes) -> dict:
    """One ``<path>.bz2`` member whose decoded bytes match the manifest row for ``path``."""
    stored = path + ".bz2"
    component = _bundled_file(members, stored, claimed)
    _bzip2_matches(members, stored, recorded, recorded_bytes)
    component["properties"] = [
        {"name": "megalodon:bundled:encoding", "value": "bzip2"},
        {"name": "megalodon:bundled:decoded-sha256", "value": recorded},
    ]
    return component


def _bundled_properties(folder: str, *notices: str) -> list[dict]:
    return [
        {"name": "megalodon:bundled:folder", "value": folder},
        *({"name": "megalodon:bundled:notice", "value": notice} for notice in notices),
    ]


def _stored_file(members, folder: str, row: dict, claimed: set[str]) -> dict:
    if "storage" not in row:
        _fail("BUNDLED_INVALID")
    path = folder + _member_name(row["storage"])
    component = _bundled_file(members, path, claimed, row["compressed_sha256"], row["compressed_bytes"])
    _decoded_matches(members, path, row["sha256"], row["bytes"])
    component["properties"] = [
        {"name": "megalodon:bundled:encoding", "value": "gzip"},
        {"name": "megalodon:bundled:decoded-sha256", "value": row["sha256"]},
    ]
    return component


def _maplibre(members: dict[str, bytes], claimed: set[str]) -> dict:
    folder = "megalodon/assets/address-map/"
    manifest = _member_json(members, folder + "manifest.json")
    version = _text(manifest["version"])
    integrity = _text(manifest["package_integrity"])
    if PURL_VERSION.fullmatch(version) is None or not integrity.startswith("sha512-"):
        _fail("BUNDLED_INVALID")
    digest = base64.b64decode(integrity.removeprefix("sha512-"), validate=True)
    if len(digest) != 64:
        _fail("BUNDLED_INVALID")
    files = []
    for name, row in sorted(manifest["files"].items()):
        if "storage" in row:
            files.append(_stored_file(members, folder, row, claimed))
        else:
            files.append(_bundled_file(members, folder + _member_name(name), claimed, row["sha256"], row["bytes"]))
    return {
        "type": "library",
        "bom-ref": "bundled:maplibre-gl",
        "name": "maplibre-gl",
        "version": version,
        "description": _text(manifest["library"]),
        "licenses": _licenses(manifest["license"]),
        "purl": "pkg:npm/maplibre-gl@" + version,
        "hashes": [{"alg": "SHA-512", "content": digest.hex()}],
        "externalReferences": [{"type": "distribution", "url": _text(manifest["package_url"])}],
        "properties": _bundled_properties(folder, folder + "LICENSE.txt"),
        "components": files,
    }


def _natural_earth(members: dict[str, bytes], claimed: set[str]) -> dict:
    folder = "megalodon/assets/address-map/"
    manifest = _member_json(members, folder + "manifest.json")
    files, revisions, licenses = [], set(), set()
    for row in (manifest["land"], *(row for _name, row in sorted(manifest["boundaries"].items()))):
        source = _text(row["source"])
        match = NATURAL_EARTH_SOURCE.fullmatch(source)
        if match is None:
            _fail("BUNDLED_INVALID")
        revisions.add(match.group(1))
        licenses.add(_text(row["license"]))
        component = _stored_file(members, folder, row, claimed)
        component["externalReferences"] = [{"type": "distribution", "url": source}]
        for key in ("version", "derivation"):
            if key in row:
                component["properties"].append({"name": "megalodon:bundled:" + key, "value": _text(row[key])})
        files.append(component)
    if len(revisions) != 1 or len(licenses) != 1:
        _fail("BUNDLED_INVALID")
    revision = revisions.pop()
    return {
        "type": "data",
        "bom-ref": "bundled:natural-earth",
        "name": "Natural Earth 1:110m vector data",
        "version": revision,
        "licenses": _licenses(licenses.pop()),
        "externalReferences": [{
            "type": "vcs", "url": "https://github.com/nvkelso/natural-earth-vector/tree/" + revision,
        }],
        "properties": _bundled_properties(folder, folder + "manifest.json"),
        "components": files,
    }


def _black_marble(members: dict[str, bytes], claimed: set[str]) -> dict:
    image = _bundled_file(members, BLACK_MARBLE_PATH, claimed, BLACK_MARBLE_SHA256, BLACK_MARBLE_SIZE)
    return {
        "type": "data",
        "bom-ref": "bundled:nasa-black-marble",
        "name": "NASA Earth Observatory Black Marble (global color, 0.1 degree)",
        "version": "2016",
        "licenses": _licenses("NASA Images and Media Usage Guidelines"),
        "externalReferences": [
            {"type": "distribution", "url": "https://assets.science.nasa.gov/content/dam/science/esd/"
             "eo/images/imagerecords/144000/144898/BlackMarble_2016_01deg.jpg"},
            {"type": "license", "url": "https://www.nasa.gov/nasa-brand-center/images-and-media/"},
        ],
        "properties": _bundled_properties("megalodon/assets/"),
        "components": [image],
    }


def _public_suffix_list(members: dict[str, bytes], claimed: set[str]) -> dict:
    folder = "megalodon/reference/psl-v1/"
    metadata = _member_json(members, folder + "metadata.json")
    commit = _text(metadata["commit"])
    if HEX40.fullmatch(commit) is None:
        _fail("BUNDLED_INVALID")
    data = _bundled_file(members, folder + "public_suffix_list.dat", claimed, metadata["sha256"], metadata["bytes"])
    files = [data, *(_bundled_file(members, folder + name, claimed)
                     for name in ("LICENSE-MPL-2.0.txt", "NOTICE.txt", "metadata.json"))]
    return {
        "type": "data",
        "bom-ref": "bundled:psl-v1",
        "name": "Public Suffix List",
        "version": _text(metadata["version"]),
        "licenses": _licenses(metadata["license"]),
        "hashes": data["hashes"],
        "externalReferences": [{"type": "distribution", "url": _text(metadata["source"])}],
        "properties": [
            *_bundled_properties(folder, folder + "LICENSE-MPL-2.0.txt", folder + "NOTICE.txt"),
            {"name": "megalodon:bundled:upstream-commit", "value": commit},
        ],
        "components": files,
    }


def _iana(members: dict[str, bytes], claimed: set[str]) -> dict:
    folder = "megalodon/reference/iana-v1/"
    manifest = _member_json(members, folder + "manifest.json")
    rows = sorted(manifest["artifacts"], key=lambda row: _member_name(row["path"]))
    if manifest["artifact_count"] != len(rows) or len({row["path"] for row in rows}) != len(rows):
        _fail("BUNDLED_INVALID")
    files = [_bundled_file(members, folder + "manifest.json", claimed)]
    files.extend(_bzip2_file(members, folder + _member_name(row["path"]), claimed, row["sha256"], row["bytes"])
                 for row in rows)
    return {
        "type": "data",
        "bom-ref": "bundled:iana-v1",
        "name": "IANA service-name, port-number and protocol-number registries",
        "version": _text(manifest["bundle_id"]),
        "licenses": _licenses(manifest["license"]["id"]),
        "externalReferences": [{"type": "distribution", "url": _text(source["canonical_url"])}
                               for source in manifest["sources"]],
        "properties": _bundled_properties(folder, folder + "manifest.json"),
        "components": files,
    }


def _security_starter(members: dict[str, bytes], claimed: set[str]) -> dict:
    folder = "megalodon/reference/security-v1/"
    if folder + "starter.sha256" not in members:
        _fail("BUNDLED_INVALID")
    try:
        recorded = members[folder + "starter.sha256"].decode("ascii").split()
    except UnicodeDecodeError:
        _fail("BUNDLED_INVALID")
    if len(recorded) != 1:
        _fail("BUNDLED_INVALID")
    starter = _bundled_file(members, folder + "starter.json", claimed, recorded[0])
    files = [starter, _bundled_file(members, folder + "starter.sha256", claimed)]
    manifest = _member_json(members, folder + "starter.json")
    sources = [{
        "type": "data",
        "bom-ref": "bundled:security-v1:" + _member_name(key),
        "name": _text(source["name"]),
        "version": _text(source["edition"]),
        "licenses": _licenses(source["license"]),
        "externalReferences": [{"type": "distribution", "url": _text(source["url"])}],
        "properties": [
            {"name": "megalodon:bundled:attribution", "value": _text(source["attribution"])},
            {"name": "megalodon:bundled:coverage", "value": _text(source["coverage"])},
            {"name": "megalodon:bundled:upstream-sha256", "value": _hex64(source["sha256"])},
        ],
    } for key, source in sorted(manifest["sources"].items())]
    return {
        "type": "data",
        "bom-ref": "bundled:security-v1",
        "name": "MEGALODON security reference starter",
        "version": _text(manifest["schema"]),
        "description": "Offline excerpts of the listed sources; each source keeps its own license.",
        "properties": _bundled_properties(folder, folder + "starter.json"),
        "components": [*files, *sources],
    }


BUNDLED_COMPONENTS = (_maplibre, _natural_earth, _public_suffix_list, _iana, _security_starter)
ATTACK_FOLDER = "megalodon/reference/attack-v1/"


def _attack_table(members: dict[str, bytes], claimed: set[str]) -> dict:
    """The full ATT&CK technique table: names, tactics and status from one pinned Enterprise release."""
    folder = ATTACK_FOLDER
    manifest = _member_json(members, folder + "manifest.json")
    if manifest.get("schema") != "megalodon-attack-table-v1" or manifest.get("file") != "techniques.json":
        _fail("BUNDLED_INVALID")
    files = [_bundled_file(members, folder + "manifest.json", claimed),
             _bzip2_file(members, folder + "techniques.json", claimed, _hex64(manifest["sha256"]),
                         manifest["bytes"])]
    return {
        "type": "data",
        "bom-ref": "bundled:attack-v1",
        "name": _text(manifest["name"]),
        "version": _text(manifest["version"]),
        "licenses": _licenses(manifest["license"]),
        "externalReferences": [{"type": "distribution", "url": _text(manifest["url"])}],
        "properties": [
            *_bundled_properties(folder, folder + "manifest.json"),
            {"name": "megalodon:bundled:attribution", "value": _text(manifest["attribution"])},
            {"name": "megalodon:bundled:coverage", "value": _text(manifest["coverage"])},
            {"name": "megalodon:bundled:upstream-sha256", "value": _hex64(manifest["upstream_sha256"])},
        ],
        "components": files,
    }


WEB_ATTACK_FOLDER = "megalodon/reference/web-attack-v1/"


def _web_attack_patterns(members: dict[str, bytes], claimed: set[str]) -> dict:
    """The request patterns taken from Cantic Maze, with the license they came under."""
    folder = WEB_ATTACK_FOLDER
    manifest = _member_json(members, folder + "manifest.json")
    if (manifest.get("schema") != "megalodon-web-attack-patterns-v1" or manifest.get("file") != "patterns.json"
            or manifest.get("license_file") != "LICENSE.txt"):
        _fail("BUNDLED_INVALID")
    files = [_bundled_file(members, folder + "manifest.json", claimed),
             _bundled_file(members, folder + "patterns.json", claimed, manifest["sha256"], manifest["bytes"]),
             _bundled_file(members, folder + "LICENSE.txt", claimed, manifest["license_sha256"])]
    return {
        "type": "data",
        "bom-ref": "bundled:web-attack-v1",
        "name": _text(manifest["name"]),
        "version": _text(manifest["version"]),
        "licenses": _licenses(manifest["license"]),
        "externalReferences": [{"type": "distribution", "url": _text(manifest["url"])}],
        "properties": [
            *_bundled_properties(folder, folder + "LICENSE.txt"),
            {"name": "megalodon:bundled:attribution", "value": _text(manifest["attribution"])},
            {"name": "megalodon:bundled:coverage", "value": _text(manifest["coverage"])},
            {"name": "megalodon:bundled:upstream-sha256", "value": _hex64(manifest["upstream_sha256"])},
        ],
        "components": files,
    }


def _bundled_components(wheel_raw: bytes) -> list[dict]:
    """SBOM components for the third-party files bundled in the wheel, read from the wheel itself."""
    members = _wheel_data(wheel_raw)
    claimed: set[str] = set()
    components = []
    for build in BUNDLED_COMPONENTS:
        try:
            components.append(build(members, claimed))
        except PacketError:
            raise
        except (KeyError, TypeError, AttributeError, ValueError):
            _fail("BUNDLED_INVALID")
    # Earlier v3 packets did not contain the raster; keep their SBOM byte-stable.
    if BLACK_MARBLE_PATH in members:
        components.append(_black_marble(members, claimed))
    # Wheels before the full ATT&CK table, or the web attack patterns, did not carry them; keep their SBOM byte-stable.
    for folder, build in ((ATTACK_FOLDER, _attack_table), (WEB_ATTACK_FOLDER, _web_attack_patterns)):
        if folder + "manifest.json" in members:
            try:
                components.append(build(members, claimed))
            except PacketError:
                raise
            except (KeyError, TypeError, AttributeError, ValueError):
                _fail("BUNDLED_INVALID")
    if any(name not in claimed and not _first_party_data(name) for name in members):
        _fail("BUNDLED_UNCLASSIFIED")
    return components


def _cyclonedx(
    *, version: str, generated_at: str, manifest: dict, artifacts: list[dict],
    license_expression: str = DISTRIBUTION_LICENSE, bundled: list[dict] | None = None,
) -> dict:
    root_ref = f"pkg:pypi/{PACKAGE_NAME}@{version}"
    seed = "|".join([
        manifest["source"]["observed_commit"],
        manifest["source"]["observed_tree"],
        version,
        *(artifact["sha256"] for artifact in artifacts),
        generated_at,
    ])
    serial = "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, seed))
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": generated_at,
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "MEGALODON release-evidence packet generator",
                    "version": "1" if bundled is None else "2",
                }],
            },
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": PACKAGE_NAME,
                "version": version,
                "purl": root_ref,
                "licenses": ([{"license": {"id": LEGACY_LICENSE}}] if license_expression == LEGACY_LICENSE
                             else [{"expression": license_expression}]),
                "externalReferences": [{
                    "type": "vcs",
                    "url": REPOSITORY_URL + "/tree/" + manifest["source"]["observed_commit"],
                }],
                "properties": [
                    {"name": "megalodon:source:commit", "value": manifest["source"]["observed_commit"]},
                    {"name": "megalodon:source:tree", "value": manifest["source"]["observed_tree"]},
                    {"name": "megalodon:dependency-scope", "value": "declared-runtime-dependencies-only"},
                ],
            },
        },
        "components": [
            {
                "type": "file",
                "bom-ref": "artifact:" + artifact["id"] + ":" + artifact["sha256"],
                "name": artifact["name"],
                "version": version,
                "hashes": [{"alg": "SHA-256", "content": artifact["sha256"].removeprefix("sha256:")}],
                "properties": [
                    {"name": "megalodon:artifact:kind", "value": artifact["id"]},
                    {"name": "megalodon:artifact:published", "value": "false"},
                ],
            }
            for artifact in artifacts
        ] + (bundled or []),
        "dependencies": [{"ref": root_ref, "dependsOn": []}],
        "properties": [
            {"name": "megalodon:evidence:status", "value": "generated-unreviewed"},
            {"name": "megalodon:evidence:publication", "value": "not-published"},
        ],
    }


def _with_producers(sbom: dict) -> dict:
    """The v4 fields. The generator reads finished packages, so the SBOM belongs after the build, not inside it."""
    metadata = sbom["metadata"]
    metadata["manufacturer"] = PROJECT
    metadata["lifecycles"] = [{"phase": "post-build"}]
    metadata["tools"]["components"][0]["version"] = "3"
    metadata["component"]["manufacturer"] = PROJECT
    for component in sbom["components"]:
        if component["bom-ref"].startswith("artifact:"):
            component["manufacturer"] = PROJECT
        elif component["bom-ref"] in BUNDLED_PRODUCERS:
            component["manufacturer"] = BUNDLED_PRODUCERS[component["bom-ref"]]
        else:
            _fail("BUNDLED_UNCLASSIFIED")
    sbom["properties"].append({"name": "megalodon:evidence:signature", "value": "unsigned"})
    return sbom


def _legacy_provenance(
    *, version: str, manifest: dict, artifacts: list[dict], candidate_sha256: str,
) -> dict:
    commit = manifest["source"]["observed_commit"]
    tree = manifest["source"]["observed_tree"]
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": artifact["name"], "digest": {"sha256": artifact["sha256"].removeprefix("sha256:")}}
            for artifact in artifacts
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": REPOSITORY_URL + "/blob/" + commit + "/docs/ubuntu-release-evidence.md#release-evidence-packet",
                "externalParameters": {
                    "repository": REPOSITORY_URL,
                    "sourceCommit": commit,
                    "sourceTree": tree,
                    "workflow": ".github/workflows/ci.yml",
                    "job": "wheel-smoke",
                    "package": PACKAGE_NAME,
                    "version": version,
                    "candidateEvidenceSha256": candidate_sha256.removeprefix("sha256:"),
                },
                "internalParameters": {},
                "resolvedDependencies": [
                    {
                        "name": "MEGALODON source commit",
                        "uri": f"git+{REPOSITORY_URL}.git@{commit}",
                        "digest": {"sha1": commit},
                    },
                    {
                        "name": "MEGALODON source tree",
                        "uri": f"git+{REPOSITORY_URL}.git@{commit}#tree",
                        "digest": {"sha1": tree},
                    },
                    {
                        "name": "candidate-evidence.json",
                        "digest": {"sha256": candidate_sha256.removeprefix("sha256:")},
                    },
                ],
            },
            "runDetails": {"builder": {"id": BUILDER_URI + "@" + commit}},
        },
    }


def _producer_manifest(raw: bytes, commit: str, tree: str, version: str,
                       artifacts: list[dict], expected_digest: str) -> dict:
    if (type(expected_digest) is not str
            or subjects.DIGEST.fullmatch(expected_digest) is None
            or _sha256(raw) != expected_digest):
        _fail("PRODUCER_DIGEST_MISMATCH")
    try:
        value = subjects.parse_manifest(raw, commit, tree)
    except subjects.SubjectError:
        _fail("PRODUCER_INVALID")
    if value["schema"] != subjects.CI_SCHEMA:
        _fail("PRODUCER_REQUIRED")
    if (value["package_version"] != version
            or value["artifacts"] != [
                {key: row[key] for key in ("id", "name", "sha256", "size_bytes")}
                for row in artifacts
            ]):
        _fail("PRODUCER_SUBJECT_MISMATCH")
    return value


def _provenance(*, version: str, manifest: dict, artifacts: list[dict],
                candidate_sha256: str, producer: dict, subjects_sha256: str) -> dict:
    value = _legacy_provenance(version=version, manifest=manifest,
                               artifacts=artifacts, candidate_sha256=candidate_sha256)
    definition = value["predicate"]["buildDefinition"]
    definition["externalParameters"].update({
        "workflow": producer["workflow"], "job": producer["job"],
        "producerDeclarationSha256": subjects_sha256.removeprefix("sha256:"),
        "producerAuthentication": "not_performed",
    })
    definition["resolvedDependencies"].extend([
        {"name": "subjects.json", "digest": {"sha256": subjects_sha256.removeprefix("sha256:")}},
        {"name": "producer workflow commit", "uri": f"git+{REPOSITORY_URL}.git@{producer['workflow_commit']}",
         "digest": {"sha1": producer["workflow_commit"]}},
    ])
    value["predicate"]["runDetails"] = {
        "builder": {"id": REPOSITORY_URL + "/" + producer["workflow"] + "@" + producer["workflow_commit"]},
        "metadata": {"invocationId": REPOSITORY_URL + "/actions/runs/" + producer["run_id"] + "/attempts/" + producer["run_attempt"]},
    }
    return value


def _packet_manifest(
    *, version: str, generated_at: str, manifest: dict, artifacts: list[dict],
    candidate_bytes: bytes, candidate_manifest_sha256: str, sbom_bytes: bytes,
    provenance_bytes: bytes, subjects_bytes: bytes | None = None,
    license_expression: str = DISTRIBUTION_LICENSE, bundled_schema: str | None = None,
) -> dict:
    packet = {
        "schema_version": LEGACY_SCHEMA,
        "status": "generated_unreviewed",
        "repository": REPOSITORY,
        "source": {
            "commit": manifest["source"]["observed_commit"],
            "tree": manifest["source"]["observed_tree"],
        },
        "package": {
            "name": PACKAGE_NAME,
            "version": version,
            "license_expression": license_expression,
            "runtime_dependencies": [],
        },
        "candidate_evidence": {
            "name": "candidate-evidence.json",
            "sha256": _sha256(candidate_bytes),
            "manifest_sha256": candidate_manifest_sha256,
        },
        "artifacts": artifacts,
        "documents": [
            {
                "id": "cyclonedx_sbom",
                "name": "megalodon.cdx.json",
                "media_type": "application/vnd.cyclonedx+json; version=1.7",
                "sha256": _sha256(sbom_bytes),
            },
            {
                "id": "slsa_provenance",
                "name": "provenance.intoto.json",
                "media_type": "application/vnd.in-toto+json",
                "sha256": _sha256(provenance_bytes),
            },
        ],
        "privacy": PRIVACY,
        "effects": EFFECTS,
        "limitations": [
            "Digest and shape binding is not a signature, identity authentication, or SLSA build-level claim.",
            "The SBOM covers the core package, its declared empty runtime dependency set, and the two built subjects; optional, build, test, OS, and browser components are excluded.",
            f"The {license_expression} expression is the packet contract; independent artifact notice and license review remains required.",
            "No artifact was built, installed, tagged, published, uploaded, or deployed by this generator.",
        ],
        "generated_at": generated_at,
    }
    if subjects_bytes is not None:
        packet["schema_version"] = bundled_schema or ORIGIN_SCHEMA
        if bundled_schema:
            packet["limitations"][1] = BUNDLED_LIMITATION
        packet["producer_declaration"] = {"name": "subjects.json", "sha256": _sha256(subjects_bytes),
                                           "authentication": "not_performed"}
        packet["privacy"] = {
            "included": [*PRIVACY["included"], "declared_github_actions_producer"],
            "excluded": ["unselected_environment_variables" if item == "environment_variables" else item
                         for item in PRIVACY["excluded"]] + ["environment_dumps"],
        }
        packet["limitations"].append(ORIGIN_LIMITATION)
    return packet


def _validate_packet_header(packet: dict) -> tuple[str, str]:
    if type(packet) is not dict or packet.get("schema_version") not in (LEGACY_SCHEMA, *ORIGIN_SCHEMAS):
        _fail("PACKET_INVALID")
    expected_keys = {
        "schema_version", "status", "repository", "source", "package",
        "candidate_evidence", "artifacts", "documents", "privacy", "effects",
        "limitations", "generated_at",
    }
    if packet["schema_version"] in ORIGIN_SCHEMAS:
        expected_keys.add("producer_declaration")
        _exact_keys(packet.get("producer_declaration"), {"name", "sha256", "authentication"})
    _exact_keys(packet, expected_keys)
    if (
        packet["status"] != "generated_unreviewed"
        or packet["repository"] != REPOSITORY
    ):
        _fail("PACKET_INVALID")
    _exact_keys(packet["source"], {"commit", "tree"})
    if any(type(packet["source"][key]) is not str or HEX40.fullmatch(packet["source"][key]) is None for key in ("commit", "tree")):
        _fail("PACKET_INVALID")
    _exact_keys(packet["package"], {"name", "version", "license_expression", "runtime_dependencies"})
    if (
        packet["package"]["name"] != PACKAGE_NAME
        or packet["package"]["license_expression"] not in (LEGACY_LICENSE, DISTRIBUTION_LICENSE)
        or packet["package"]["runtime_dependencies"] != []
    ):
        _fail("PACKET_INVALID")
    version = _version(packet["package"]["version"])
    generated_at = _timestamp(packet["generated_at"])
    return version, generated_at


def _directory_files(directory: Path) -> dict[str, Path]:
    if directory.is_symlink() or not directory.is_dir():
        _fail("FILE_SET")
    try:
        entries = {entry.name: entry for entry in os.scandir(directory)}
    except OSError:
        _fail("FILE_SET")
    if set(entries) not in (set(PACKET_FILES), set(ORIGIN_PACKET_FILES)):
        _fail("FILE_SET")
    result = {}
    for name in entries:
        entry = entries[name]
        if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
            _fail("FILE_SET")
        result[name] = Path(entry.path)
    return result


def _receipt(packet_bytes: bytes, packet: dict, operation: str) -> dict:
    return {
        "schema_version": "megalodon-release-evidence-verification-v1",
        "status": "binding_verified",
        "operation": operation,
        "authentication": "not_performed",
        "source": packet["source"],
        "artifacts": [
            {key: artifact[key] for key in ("id", "name", "sha256", "size_bytes")}
            for artifact in packet["artifacts"]
        ],
        "packet_manifest_sha256": _sha256(packet_bytes),
        "privacy": packet["privacy"],
        "effects": EFFECTS,
        "origin_binding": ("declared_origin_bound" if packet["schema_version"] in ORIGIN_SCHEMAS
                           else "legacy_origin_unbound"),
    }


def verify_packet_directory(
    directory: Path, wheel: Path, sdist: Path, expected_commit: str, expected_tree: str,
    *, operation: str = "verified", expected_subjects_sha256: str | None = None,
) -> dict:
    receipt, _, _ = _verify_with_sbom(
        directory, wheel, sdist, expected_commit, expected_tree,
        operation=operation, expected_subjects_sha256=expected_subjects_sha256,
    )
    return receipt


def _verify_with_sbom(
    directory: Path, wheel: Path, sdist: Path, expected_commit: str, expected_tree: str,
    *, operation: str, expected_subjects_sha256: str | None, require_bundled: bool = False,
) -> tuple[dict, dict, str]:
    files = _directory_files(directory)
    raws = {
        name: _read_regular(path, MAX_PACKET_FILE_BYTES, "PACKET_INVALID")
        for name, path in files.items()
    }
    values = {name: _load_json(raw) for name, raw in raws.items()}
    for name, value in values.items():
        if raws[name] != _canonical(value):
            _fail("NONCANONICAL_JSON")

    candidate_wrapper = values["candidate-evidence.json"]
    try:
        candidate_manifest = identity.verify_packet(
            candidate_wrapper, expected_commit, expected_tree,
        )
    except identity.EvidenceError as exc:
        if exc.code == "SOURCE_MISMATCH":
            _fail("SOURCE_MISMATCH")
        _fail("CANDIDATE_INVALID")
    if candidate_manifest["basis"] != "github_actions" or candidate_manifest["status"] != "candidate_evidence":
        _fail("CANDIDATE_INCOMPLETE")

    packet = values["packet.json"]
    version, generated_at = _validate_packet_header(packet)
    origin_bound = packet["schema_version"] in ORIGIN_SCHEMAS
    bundled = packet["schema_version"] in BUNDLED_SCHEMAS
    if require_bundled and not bundled:
        _fail("INCOMPARABLE_SCOPE")
    if set(files) != set(ORIGIN_PACKET_FILES if origin_bound else PACKET_FILES):
        _fail("FILE_SET")
    if not origin_bound and expected_subjects_sha256 is not None:
        _fail("PRODUCER_REQUIRED")
    if packet["source"] != {"commit": expected_commit, "tree": expected_tree}:
        _fail("SOURCE_MISMATCH")
    if generated_at < candidate_manifest["generated_at"]:
        _fail("PACKET_INVALID")
    names = _artifact_names(version)
    # Hash and inventory the same bytes even if a local path changes during verification.
    wheel_raw = _read_regular(wheel, MAX_ARTIFACT_BYTES, "ARTIFACT_INVALID")
    artifacts = [
        _artifact(wheel, "wheel", names["wheel"], raw=wheel_raw),
        _artifact(sdist, "sdist", names["sdist"]),
    ]
    _match_candidate_artifacts(candidate_manifest, artifacts)

    candidate_bytes = raws["candidate-evidence.json"]
    sbom = _cyclonedx(
        version=version, generated_at=generated_at,
        manifest=candidate_manifest, artifacts=artifacts,
        license_expression=packet["package"]["license_expression"],
        bundled=_bundled_components(wheel_raw) if bundled else None,
    )
    if packet["schema_version"] == PRODUCER_SCHEMA:
        sbom = _with_producers(sbom)
    if values["megalodon.cdx.json"] != sbom:
        _fail("SBOM_MISMATCH")
    if origin_bound:
        producer_manifest = _producer_manifest(
            raws["subjects.json"], expected_commit, expected_tree, version, artifacts,
            expected_subjects_sha256,
        )
        provenance = _provenance(
            version=version, manifest=candidate_manifest, artifacts=artifacts,
            candidate_sha256=_sha256(candidate_bytes), producer=producer_manifest["producer"],
            subjects_sha256=_sha256(raws["subjects.json"]),
        )
    else:
        provenance = _legacy_provenance(
            version=version, manifest=candidate_manifest, artifacts=artifacts,
            candidate_sha256=_sha256(candidate_bytes),
        )
    if values["provenance.intoto.json"] != provenance:
        _fail("PROVENANCE_MISMATCH")
    expected_packet = _packet_manifest(
        version=version,
        generated_at=generated_at,
        manifest=candidate_manifest,
        artifacts=artifacts,
        candidate_bytes=candidate_bytes,
        candidate_manifest_sha256=candidate_wrapper["manifest_sha256"],
        sbom_bytes=raws["megalodon.cdx.json"],
        provenance_bytes=raws["provenance.intoto.json"],
        subjects_bytes=raws.get("subjects.json"),
        license_expression=packet["package"]["license_expression"],
        bundled_schema=packet["schema_version"] if bundled else None,
    )
    if packet != expected_packet:
        _fail("BINDING_MISMATCH")
    return _receipt(raws["packet.json"], packet, operation), sbom, _sha256(raws["megalodon.cdx.json"])


def _inventory(sbom: dict) -> dict:
    """Index the verified v3 or v4 projection. Artifact subjects are outside the bundled scope."""
    rows = {"groups": {}, "files": {}, "sources": {}}
    seen = set()

    def reference(component: dict, prefix: str) -> str:
        ref = component.get("bom-ref")
        if not isinstance(ref, str) or not ref.startswith(prefix) or not ref[len(prefix):].strip() or ref in seen:
            _fail("AMBIGUOUS_REFERENCE")
        seen.add(ref)
        return ref

    for group in sbom["components"]:
        if group["type"] == "file":
            reference(group, "artifact:")
            continue
        parent = reference(group, "bundled:")
        members = []
        for child in group["components"]:
            file = child["type"] == "file"
            ref = reference(child, "bundled-file:" if file else "bundled:")
            rows["files" if file else "sources"][ref] = {**child, "parent": parent}
            members.append(ref)
        rows["groups"][parent] = {**group, "components": sorted(members)}
    if not rows["groups"]:
        _fail("INCOMPARABLE_SCOPE")
    return rows


def _delta(before: dict, after: dict) -> dict:
    common = before.keys() & after.keys()
    changed = {}
    for ref in sorted(common):
        left, right = before[ref], after[ref]
        if left != right:
            changed[ref] = sorted(key for key in left.keys() | right.keys()
                                  if key not in left or key not in right or left[key] != right[key])
    return {
        "added": sorted(after.keys() - before.keys()),
        "removed": sorted(before.keys() - after.keys()),
        "changed": changed,
        "unchanged_count": len(common) - len(changed),
    }


def _compare(args: argparse.Namespace) -> dict:
    def read(side: str) -> tuple[dict, dict]:
        def value(key: str) -> str:
            return getattr(args, f"{side}_{key}")

        receipt, sbom, digest = _verify_with_sbom(
            Path(value("packet")), Path(value("wheel")), Path(value("sdist")),
            value("expected_commit"), value("expected_tree"), operation="verified",
            expected_subjects_sha256=value("expected_subjects_sha256"), require_bundled=True,
        )
        rows = _inventory(sbom)
        return {
            "source": receipt["source"],
            "packet_manifest_sha256": receipt["packet_manifest_sha256"],
            "sbom_sha256": digest,
            "generated_at": sbom["metadata"]["timestamp"],
            "runtime_entries": len(sbom["dependencies"][0]["dependsOn"]),
            "counts": {key: len(items) for key, items in rows.items()},
        }, rows

    before, left = read("before")
    after, right = read("after")
    return {
        "schema_version": "megalodon-bundled-comparison-v1",
        "scope": "bundled-wheel-components-only",
        "authentication": "not_performed",
        "before": before,
        "after": after,
        "sbom_changed": before["sbom_sha256"] != after["sbom_sha256"],
        "vex": "not_evaluated",
        "changes": {key: _delta(left[key], right[key]) for key in left},
    }


def _write_exclusive(path: Path, raw: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        view = memoryview(raw)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                _fail("OUTPUT_INVALID")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _rename_noreplace(source: Path, target: Path) -> None:
    """Atomically publish a completed directory without replacing any target."""
    try:
        renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    except (AttributeError, OSError):
        _fail("OUTPUT_INVALID")
    renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    renameat2.restype = ctypes.c_int
    result = renameat2(
        -100, os.fsencode(source), -100, os.fsencode(target), 1,
    )
    if result != 0:
        error = ctypes.get_errno()
        if error in {errno.EEXIST, errno.ENOTEMPTY}:
            _fail("OUTPUT_EXISTS")
        _fail("OUTPUT_INVALID")


def generate_packet(
    candidate: Path, wheel: Path, sdist: Path, output: Path, version: str,
    generated_at: str, expected_commit: str, expected_tree: str,
    *, subjects_directory: Path | None = None, expected_subjects_sha256: str | None = None,
) -> dict:
    if subjects_directory is None or expected_subjects_sha256 is None:
        _fail("PRODUCER_REQUIRED")
    version = _version(version)
    generated_at = _timestamp(generated_at)
    if type(expected_commit) is not str or HEX40.fullmatch(expected_commit) is None:
        _fail("INPUT_INVALID")
    if type(expected_tree) is not str or HEX40.fullmatch(expected_tree) is None:
        _fail("INPUT_INVALID")
    candidate_wrapper, manifest, candidate_bytes = _candidate(
        candidate, expected_commit, expected_tree,
    )
    if generated_at < manifest["generated_at"]:
        _fail("INPUT_INVALID")
    names = _artifact_names(version)
    artifacts = [
        _artifact(wheel, "wheel", names["wheel"]),
        _artifact(sdist, "sdist", names["sdist"]),
    ]
    _match_candidate_artifacts(manifest, artifacts)
    try:
        retained = subjects.verify(subjects_directory, expected_commit, expected_tree)
    except subjects.SubjectError:
        _fail("PRODUCER_INVALID")
    subjects_bytes = _read_regular(subjects_directory / "subjects.json", subjects.MAX_MANIFEST_BYTES, "PRODUCER_INVALID")
    producer_manifest = _producer_manifest(subjects_bytes, expected_commit, expected_tree,
                                           version, artifacts, expected_subjects_sha256)
    if retained != producer_manifest:
        _fail("PRODUCER_INVALID")
    bundled = _bundled_components(_read_regular(wheel, MAX_ARTIFACT_BYTES, "ARTIFACT_INVALID"))
    sbom_bytes = _canonical(_with_producers(_cyclonedx(
        version=version, generated_at=generated_at, manifest=manifest, artifacts=artifacts, bundled=bundled,
    )))
    provenance_bytes = _canonical(_provenance(
        version=version, manifest=manifest, artifacts=artifacts,
        candidate_sha256=_sha256(candidate_bytes),
        producer=producer_manifest["producer"], subjects_sha256=_sha256(subjects_bytes),
    ))
    packet_bytes = _canonical(_packet_manifest(
        version=version,
        generated_at=generated_at,
        manifest=manifest,
        artifacts=artifacts,
        candidate_bytes=candidate_bytes,
        candidate_manifest_sha256=candidate_wrapper["manifest_sha256"],
        sbom_bytes=sbom_bytes,
        provenance_bytes=provenance_bytes,
        subjects_bytes=subjects_bytes,
        bundled_schema=PRODUCER_SCHEMA,
    ))
    payload = {
        "candidate-evidence.json": candidate_bytes,
        "megalodon.cdx.json": sbom_bytes,
        "provenance.intoto.json": provenance_bytes,
        "packet.json": packet_bytes,
        "subjects.json": subjects_bytes,
    }

    parent = output.parent.resolve(strict=True)
    target = parent / output.name
    if output.name in {"", ".", ".."}:
        _fail("OUTPUT_INVALID")
    if target.exists() or target.is_symlink():
        _fail("OUTPUT_EXISTS")
    staging = Path(tempfile.mkdtemp(prefix=".megalodon-release-evidence-", dir=parent))
    os.chmod(staging, 0o700)
    try:
        for name in ORIGIN_PACKET_FILES:
            _write_exclusive(staging / name, payload[name])
        receipt = verify_packet_directory(
            staging, wheel, sdist, expected_commit, expected_tree, operation="generated",
            expected_subjects_sha256=expected_subjects_sha256,
        )
        _rename_noreplace(staging, target)
        return receipt
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(allow_abbrev=False)
    commands = result.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("generate", allow_abbrev=False)
    generate.add_argument("--candidate", required=True)
    generate.add_argument("--wheel", required=True)
    generate.add_argument("--sdist", required=True)
    generate.add_argument("--output", required=True)
    generate.add_argument("--package-version", required=True)
    generate.add_argument("--generated-at", required=True)
    generate.add_argument("--expected-commit", required=True)
    generate.add_argument("--expected-tree", required=True)
    generate.add_argument("--subjects-directory", required=True)
    generate.add_argument("--expected-subjects-sha256", required=True)
    verify = commands.add_parser("verify", allow_abbrev=False)
    verify.add_argument("packet")
    verify.add_argument("--wheel", required=True)
    verify.add_argument("--sdist", required=True)
    verify.add_argument("--expected-commit", required=True)
    verify.add_argument("--expected-tree", required=True)
    verify.add_argument("--expected-subjects-sha256")
    compare = commands.add_parser("compare", allow_abbrev=False, help="Compare two pinned local v3 or v4 inventories")
    for side in ("before", "after"):
        for key in ("packet", "wheel", "sdist", "expected-commit", "expected-tree", "expected-subjects-sha256"):
            compare.add_argument(f"--{side}-{key}", required=True)
    return result


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "generate":
            receipt = generate_packet(
                Path(args.candidate), Path(args.wheel), Path(args.sdist), Path(args.output),
                args.package_version, args.generated_at, args.expected_commit, args.expected_tree,
                subjects_directory=Path(args.subjects_directory),
                expected_subjects_sha256=args.expected_subjects_sha256,
            )
        elif args.command == "compare":
            receipt = _compare(args)
        else:
            receipt = verify_packet_directory(
                Path(args.packet), Path(args.wheel), Path(args.sdist),
                args.expected_commit, args.expected_tree,
                expected_subjects_sha256=args.expected_subjects_sha256,
            )
        print(_canonical(receipt).decode("utf-8"), end="")
        return 0
    except PacketError as exc:
        code = exc.code
    except identity.EvidenceError:
        code = "CANDIDATE_INVALID"
    except OSError:
        code = "IO_ERROR"
    print(json.dumps({
        "schema_version": "megalodon-release-evidence-verification-v1",
        "status": "blocked",
        "reason": code,
    }, sort_keys=True, separators=(",", ":")), file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
