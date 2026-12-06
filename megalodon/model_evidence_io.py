"""Bounded offline input for local-model evidence, without granting trust.

The reader observes one explicit regular file through pinned POSIX directories.
It detects observed replacement, not an atomic snapshot or future immutability.
Native filesystem calls have no hard wall-clock bound. Neither reading stable
bytes nor parsing JSON authenticates evidence or permits model execution.
"""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import re
import stat


MAX_INPUT_BYTES = 128 * 1024
CHUNK_BYTES = 64 * 1024
MAX_PATH_BYTES = 4096
MAX_PATH_PARTS = 64
MAX_DEPTH = 16
MAX_COLLECTION_ITEMS = 256
MAX_STRING_BYTES = 4096
MAX_VALUES = 8192
MAX_NUMBER_CHARACTERS = 128
_ERROR_CODES = frozenset({
    "EVIDENCE_INVALID", "EVIDENCE_LIMIT", "EVIDENCE_PLATFORM",
    "EVIDENCE_PATH", "EVIDENCE_READ", "EVIDENCE_FILE_TYPE",
    "EVIDENCE_SIZE", "EVIDENCE_CHANGED", "EVIDENCE_JSON_INVALID",
    "EVIDENCE_JSON_SIZE", "EVIDENCE_JSON_LIMIT", "EVIDENCE_JSON_DUPLICATE_KEY",
    "EVIDENCE_JSON_NON_FINITE", "EVIDENCE_JSON_OBJECT_REQUIRED",
})


class EvidenceInputError(ValueError):
    """Closed diagnostic code, never file paths, content or OS error text."""

    def __init__(self, code: str):
        self.code = code if type(code) is str and code in _ERROR_CODES else "EVIDENCE_INVALID"
        super().__init__(self.code)


def _file_identity(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _directory_identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _path_parts(path: str | Path) -> tuple[str, ...]:
    if not isinstance(path, (str, Path)):
        raise EvidenceInputError("EVIDENCE_PATH")
    raw = os.fspath(path)
    if not raw or raw.startswith("//") or "\x00" in raw:
        raise EvidenceInputError("EVIDENCE_PATH")
    selected = Path(raw)
    if ".." in selected.parts or not selected.name:
        raise EvidenceInputError("EVIDENCE_PATH")
    if not selected.is_absolute():
        # Anchor to the observed current directory without resolving input links.
        selected = Path(os.getcwd()) / selected
    if (len(str(selected).encode("utf-8")) > MAX_PATH_BYTES
            or len(selected.parts) > MAX_PATH_PARTS):
        raise EvidenceInputError("EVIDENCE_PATH")
    return selected.parts


def read_evidence_bytes(path: str | Path, *, maximum: int = MAX_INPUT_BYTES) -> bytes:
    """Read at most a fixed byte budget plus a growth sentinel, without writes.

    Relative paths are anchored to the observed cwd. Every ancestor and the
    final file are opened without following links. Unsupported platforms refuse
    rather than silently weakening those checks. A caller may narrow, not raise,
    the 128-KiB ceiling. A blocked filesystem operation can delay this reader.
    """
    if type(maximum) is not int or not 1 <= maximum <= MAX_INPUT_BYTES:
        raise EvidenceInputError("EVIDENCE_LIMIT")
    if os.name != "posix" or not all(hasattr(os, name) for name in (
            "O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK")):
        raise EvidenceInputError("EVIDENCE_PLATFORM")

    descriptors = []
    try:
        parts = _path_parts(path)
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        parent = os.open(parts[0], flags | os.O_DIRECTORY)
        descriptors.append(parent)
        ancestry = []
        for name in parts[1:-1]:
            child = os.open(name, flags | os.O_DIRECTORY, dir_fd=parent)
            descriptors.append(child)
            ancestry.append((parent, name, child, _directory_identity(os.fstat(child))))
            parent = child

        # Refuse a known device/FIFO/socket/link before opening it: even a
        # read-only open can have effects on a special file. This is an
        # observation, not an atomic open-regular-only kernel primitive; keep
        # the no-follow open, post-open identity and final rechecks as well.
        expected = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISREG(expected.st_mode):
            raise EvidenceInputError("EVIDENCE_FILE_TYPE")
        if not 1 <= expected.st_size <= maximum:
            raise EvidenceInputError("EVIDENCE_SIZE")
        descriptor = os.open(parts[-1], flags | os.O_NONBLOCK | getattr(os, "O_NOCTTY", 0),
                             dir_fd=parent)
        descriptors.append(descriptor)
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise EvidenceInputError("EVIDENCE_FILE_TYPE")
        if _file_identity(before) != _file_identity(expected):
            raise EvidenceInputError("EVIDENCE_CHANGED")

        data = bytearray()
        while True:
            # One excess byte detects growth without buffering the enlarged file.
            chunk = os.read(descriptor, min(CHUNK_BYTES, before.st_size + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > before.st_size:
                raise EvidenceInputError("EVIDENCE_CHANGED")

        try:
            for ancestor, name, child, identity in ancestry:
                current = os.stat(name, dir_fd=ancestor, follow_symlinks=False)
                if (not stat.S_ISDIR(current.st_mode)
                        or _directory_identity(current) != identity
                        or _directory_identity(os.fstat(child)) != identity):
                    raise EvidenceInputError("EVIDENCE_CHANGED")
            if (len(data) != before.st_size
                    or _file_identity(os.fstat(descriptor)) != _file_identity(before)
                    or _file_identity(os.stat(parts[-1], dir_fd=parent, follow_symlinks=False))
                    != _file_identity(before)):
                raise EvidenceInputError("EVIDENCE_CHANGED")
        except OSError:
            raise EvidenceInputError("EVIDENCE_CHANGED") from None
        return bytes(data)
    except EvidenceInputError:
        raise
    except NotImplementedError:
        raise EvidenceInputError("EVIDENCE_PLATFORM") from None
    except (OSError, ValueError, TypeError):
        raise EvidenceInputError("EVIDENCE_READ") from None
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def _pairs(pairs: list[tuple[str, object]]) -> dict:
    if len(pairs) > MAX_COLLECTION_ITEMS:
        raise EvidenceInputError("EVIDENCE_JSON_LIMIT")
    result = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceInputError("EVIDENCE_JSON_DUPLICATE_KEY")
        result[key] = value
    return result


def _reject_constant(_value: str):
    raise EvidenceInputError("EVIDENCE_JSON_NON_FINITE")


def _integer(value: str) -> int:
    if len(value) > MAX_NUMBER_CHARACTERS:
        raise EvidenceInputError("EVIDENCE_JSON_LIMIT")
    return int(value)


def _float(value: str) -> float:
    if len(value) > MAX_NUMBER_CHARACTERS:
        raise EvidenceInputError("EVIDENCE_JSON_LIMIT")
    result = float(value)
    if not math.isfinite(result):
        raise EvidenceInputError("EVIDENCE_JSON_NON_FINITE")
    return result


def _check_nesting(text: str) -> None:
    """Bound structural nesting before invoking the JSON decoder."""
    depth = 0
    quoted = escaped = False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise EvidenceInputError("EVIDENCE_JSON_LIMIT")
        elif char in "]}":
            depth -= 1


def _check_values(value: dict) -> None:
    pending = [value]
    visited = 0
    while pending:
        item = pending.pop()
        visited += 1
        if visited > MAX_VALUES:
            raise EvidenceInputError("EVIDENCE_JSON_LIMIT")
        if type(item) is str:
            if len(item.encode("utf-8")) > MAX_STRING_BYTES:
                raise EvidenceInputError("EVIDENCE_JSON_LIMIT")
        elif type(item) in (dict, list):
            if len(item) > MAX_COLLECTION_ITEMS:
                raise EvidenceInputError("EVIDENCE_JSON_LIMIT")
            if type(item) is dict:
                pending.extend(item.keys())
                pending.extend(item.values())
            else:
                pending.extend(item)


def parse_evidence_json(raw: bytes) -> dict:
    """Decode a bounded object; schema, provenance and authority remain separate.

    Reject duplicate keys, BOM-marked/non-UTF-8 input, nonfinite or pathological
    numbers, unpaired surrogates, and excessive depth/containers/strings/values.
    Finite JSON numbers retain their type; downstream schemas decide eligibility.
    """
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_INPUT_BYTES:
        raise EvidenceInputError("EVIDENCE_JSON_SIZE")
    try:
        if raw.startswith(b"\xef\xbb\xbf"):
            raise EvidenceInputError("EVIDENCE_JSON_INVALID")
        text = raw.decode("utf-8", errors="strict")
        _check_nesting(text)
        value = json.loads(text, object_pairs_hook=_pairs, parse_constant=_reject_constant,
                           parse_int=_integer, parse_float=_float)
        if type(value) is not dict:
            raise EvidenceInputError("EVIDENCE_JSON_OBJECT_REQUIRED")
        _check_values(value)
    except EvidenceInputError:
        raise
    except RecursionError:
        raise EvidenceInputError("EVIDENCE_JSON_LIMIT") from None
    except (ValueError, UnicodeError, OverflowError):
        raise EvidenceInputError("EVIDENCE_JSON_INVALID") from None
    return value


def parse_saved_model_selection(raw: bytes) -> tuple[str, str]:
    """Extract a modern Setup tag/digest as untrusted comparison evidence."""
    if type(raw) is not bytes or not 1 <= len(raw) <= 1024:
        raise EvidenceInputError("EVIDENCE_SIZE")
    value = parse_evidence_json(raw)
    fields = {"schema", "model", "model_digest", "compute_mode"}
    v1 = set(value) == fields and value["schema"] == "megalodon-local-model-v1"
    v2 = (set(value) == fields | {"timeout_seconds"}
          and value["schema"] == "megalodon-local-model-v2"
          and type(value["timeout_seconds"]) is int and 1 <= value["timeout_seconds"] <= 1800)
    if (not (v1 or v2) or type(value["model"]) is not str
            or value["compute_mode"] not in ("cpu", "auto")
            or type(value["model_digest"]) is not str
            or re.fullmatch(r"[a-f0-9]{64}", value["model_digest"]) is None):
        raise EvidenceInputError("EVIDENCE_INVALID")
    # Consumers compare against an independently structurally validated artifact
    # or validate the exact local tag before touching the model store.
    return value["model"], value["model_digest"]
