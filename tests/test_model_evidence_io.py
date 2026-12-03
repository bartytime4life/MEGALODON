"""Synthetic file/parser controls; no model, provider or owner-host inspection."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import sqlite3
import stat
import subprocess
import threading
from types import SimpleNamespace

import pytest

from megalodon import model_evidence_io as evidence


POSIX_READER = pytest.mark.skipif(
    os.name != "posix" or not hasattr(os, "O_NOFOLLOW"),
    reason="Descriptor-admitted evidence reading requires POSIX no-follow support",
)


def _forbidden(*_args, **_kwargs):
    pytest.fail("unexpected effect or unbounded read")


@POSIX_READER
def test_bounded_regular_file_and_relative_path(tmp_path, monkeypatch):
    path = tmp_path / "evidence.json"
    raw = b"x" * evidence.MAX_INPUT_BYTES
    path.write_bytes(raw)
    original = os.read
    requested = []

    def read(descriptor, size):
        requested.append(size)
        assert 1 <= size <= evidence.CHUNK_BYTES
        return original(descriptor, size)

    monkeypatch.setattr(evidence.os, "read", read)
    monkeypatch.chdir(tmp_path)
    assert evidence.read_evidence_bytes("evidence.json") == raw
    assert sum(requested) <= evidence.MAX_INPUT_BYTES + 1


@POSIX_READER
@pytest.mark.parametrize("size,maximum", [(0, 16), (17, 16), (131073, 131072)])
def test_size_refuses_before_content_read(tmp_path, monkeypatch, size, maximum):
    path = tmp_path / "evidence.json"
    path.write_bytes(b"x" * size)
    monkeypatch.setattr(evidence.os, "read", _forbidden)
    with pytest.raises(evidence.EvidenceInputError, match=r"^EVIDENCE_SIZE$"):
        evidence.read_evidence_bytes(path, maximum=maximum)


@pytest.mark.parametrize("maximum", [None, True, 0, -1, 131073, float("inf"), "128"])
def test_invalid_budget_refuses_before_file_access(monkeypatch, maximum):
    monkeypatch.setattr(evidence.os, "open", _forbidden)
    with pytest.raises(evidence.EvidenceInputError, match=r"^EVIDENCE_LIMIT$"):
        evidence.read_evidence_bytes("unused", maximum=maximum)


@POSIX_READER
@pytest.mark.parametrize("path", ["", "/", "//remote/file", "a/../b", "nul\x00file", 42])
def test_invalid_path_refuses_before_open(monkeypatch, path):
    monkeypatch.setattr(evidence.os, "open", _forbidden)
    with pytest.raises(evidence.EvidenceInputError, match=r"^EVIDENCE_PATH$"):
        evidence.read_evidence_bytes(path)


@POSIX_READER
@pytest.mark.parametrize("kind", ["symlink", "parent_symlink", "fifo", "directory", "missing"])
def test_nonregular_or_linked_input_cannot_be_read(tmp_path, monkeypatch, kind):
    original = tmp_path / "original"
    original.mkdir()
    source = original / "record.json"
    source.write_text('{"safe":true}', encoding="utf-8")
    selected = tmp_path / "selected"
    if kind == "symlink":
        selected.symlink_to(source)
    elif kind == "parent_symlink":
        selected.symlink_to(original, target_is_directory=True)
        selected = selected / source.name
    elif kind == "fifo":
        os.mkfifo(selected)
    elif kind == "directory":
        selected.mkdir()
    monkeypatch.setattr(evidence.os, "read", _forbidden)
    with pytest.raises(evidence.EvidenceInputError) as failed:
        evidence.read_evidence_bytes(selected)
    assert failed.value.code in {"EVIDENCE_READ", "EVIDENCE_FILE_TYPE"}
    assert str(tmp_path) not in str(failed.value)


@POSIX_READER
@pytest.mark.parametrize("mode", [stat.S_IFCHR, stat.S_IFBLK, stat.S_IFIFO, stat.S_IFSOCK])
def test_known_special_file_refuses_before_target_open(tmp_path, monkeypatch, mode):
    # Synthetic stat results exercise device refusal without creating or
    # opening any actual device, socket or owner-host resource.
    path = tmp_path / "record.json"
    path.write_bytes(b"{}")
    original_stat, original_open = os.stat, os.open

    def special_file(name, *args, **kwargs):
        if name == path.name and "dir_fd" in kwargs:
            assert kwargs["follow_symlinks"] is False
            return SimpleNamespace(st_mode=mode | 0o600)
        return original_stat(name, *args, **kwargs)

    def directories_only(name, *args, **kwargs):
        assert name != path.name
        return original_open(name, *args, **kwargs)

    with monkeypatch.context() as guard:
        guard.setattr(evidence.os, "stat", special_file)
        guard.setattr(evidence.os, "open", directories_only)
        with pytest.raises(evidence.EvidenceInputError, match=r"^EVIDENCE_FILE_TYPE$"):
            evidence.read_evidence_bytes(path)


@POSIX_READER
def test_replacement_between_stat_and_open_refuses_before_read(tmp_path, monkeypatch):
    path = tmp_path / "record.json"
    path.write_bytes(b"{}")
    replacement = tmp_path / "replacement.json"
    replacement.write_bytes(b"{}")
    original_open = os.open

    def swap_before_open(name, *args, **kwargs):
        if name == path.name:
            replacement.replace(path)
        return original_open(name, *args, **kwargs)

    monkeypatch.setattr(evidence.os, "open", swap_before_open)
    monkeypatch.setattr(evidence.os, "read", _forbidden)
    with pytest.raises(evidence.EvidenceInputError, match=r"^EVIDENCE_CHANGED$"):
        evidence.read_evidence_bytes(path)


@POSIX_READER
@pytest.mark.parametrize("kind", ["replace", "grow", "shrink", "mutate", "symlink", "parent"])
def test_observed_file_or_parent_change_discards_read(tmp_path, monkeypatch, kind):
    directory = tmp_path / "evidence"
    directory.mkdir()
    path = directory / "record.json"
    path.write_bytes(b'{"data":1}')
    before = path.stat()
    read = os.read
    changed = False

    def mutate(descriptor, size):
        nonlocal changed
        chunk = read(descriptor, size)
        if not changed:
            changed = True
            if kind == "replace":
                replacement = directory / "new.json"
                replacement.write_bytes(b'{"data":2}')
                replacement.replace(path)
            elif kind == "grow":
                with path.open("ab") as handle:
                    handle.write(b" ")
            elif kind == "shrink":
                path.write_bytes(b"{}")
            elif kind == "mutate":
                path.write_bytes(b'{"data":2}')
                os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
            elif kind == "symlink":
                target = directory / "target.json"
                target.write_bytes(b'{"data":1}')
                path.unlink()
                path.symlink_to(target)
            else:
                directory.rename(tmp_path / "old")
                directory.mkdir()
                path.write_bytes(b'{"data":1}')
        return chunk

    monkeypatch.setattr(evidence.os, "read", mutate)
    with pytest.raises(evidence.EvidenceInputError, match=r"^EVIDENCE_CHANGED$"):
        evidence.read_evidence_bytes(path)


@POSIX_READER
def test_failed_reads_close_every_descriptor_and_hide_os_detail(tmp_path, monkeypatch):
    path = tmp_path / "private-evidence-name.json"
    path.write_bytes(b"{}")
    opened = []
    original = os.open

    def open_read_only(*args, **kwargs):
        descriptor = original(*args, **kwargs)
        opened.append(descriptor)
        return descriptor

    def fail_read(*_args):
        raise OSError("PRIVATE_DETAIL_FROM_FILE")

    monkeypatch.setattr(evidence.os, "open", open_read_only)
    monkeypatch.setattr(evidence.os, "read", fail_read)
    with pytest.raises(evidence.EvidenceInputError, match=r"^EVIDENCE_READ$") as failed:
        evidence.read_evidence_bytes(path)
    assert failed.value.__suppress_context__ is True
    assert "PRIVATE_DETAIL" not in str(failed.value)
    for descriptor in opened:
        with pytest.raises(OSError):
            os.fstat(descriptor)


@POSIX_READER
def test_reader_and_parser_have_only_the_declared_file_reads(tmp_path, monkeypatch):
    path = tmp_path / "record.json"
    raw = b'{"state":"UNBOUND","verified":false}'
    path.write_bytes(raw)
    original = os.open

    def read_only_open(path, flags, *args, **kwargs):
        assert flags & os.O_ACCMODE == os.O_RDONLY
        assert not flags & (os.O_CREAT | os.O_APPEND | os.O_TRUNC)
        return original(path, flags, *args, **kwargs)

    with monkeypatch.context() as guard:
        guard.setattr(evidence.os, "open", read_only_open)
        for name in ("write", "mkdir", "unlink", "rename", "link", "symlink", "chmod", "system"):
            guard.setattr(evidence.os, name, _forbidden)
        guard.setattr(Path, "read_bytes", _forbidden)
        guard.setattr(socket, "socket", _forbidden)
        guard.setattr(socket, "create_connection", _forbidden)
        guard.setattr(socket, "getaddrinfo", _forbidden)
        guard.setattr(subprocess, "Popen", _forbidden)
        guard.setattr(subprocess, "run", _forbidden)
        guard.setattr(sqlite3, "connect", _forbidden)
        guard.setattr(threading.Thread, "start", _forbidden)
        result = evidence.parse_evidence_json(evidence.read_evidence_bytes(path))
    assert result == {"state": "UNBOUND", "verified": False}
    assert path.read_bytes() == raw


def test_reader_refuses_when_no_follow_is_not_available(monkeypatch):
    with monkeypatch.context() as patch:
        patch.delattr(evidence.os, "O_NOFOLLOW", raising=False)
        patch.setattr(evidence.os, "open", _forbidden)
        with pytest.raises(evidence.EvidenceInputError, match=r"^EVIDENCE_PLATFORM$"):
            evidence.read_evidence_bytes("unused")


def test_json_preserves_ordinary_types_unicode_and_quoted_delimiters():
    value = {"text": '雪 [ { \\"', "items": [None, True, False, 7, -2, 1.25]}
    assert evidence.parse_evidence_json(json.dumps(value, ensure_ascii=False).encode()) == value


@pytest.mark.parametrize("raw,code", [
    (b"", "EVIDENCE_JSON_SIZE"),
    ("{}", "EVIDENCE_JSON_SIZE"),
    (b" " * (131072 + 1), "EVIDENCE_JSON_SIZE"),
    (b"\xef\xbb\xbf{}", "EVIDENCE_JSON_INVALID"),
    (b"\xff\xfe{\x00}\x00", "EVIDENCE_JSON_INVALID"),
    (b'{"x":"\xff"}', "EVIDENCE_JSON_INVALID"),
    (b'{"x":"\\ud800"}', "EVIDENCE_JSON_INVALID"),
    (b'{"x":NaN}', "EVIDENCE_JSON_NON_FINITE"),
    (b'{"x":Infinity}', "EVIDENCE_JSON_NON_FINITE"),
    (b'{"x":-Infinity}', "EVIDENCE_JSON_NON_FINITE"),
    (b'{"x":1e400}', "EVIDENCE_JSON_NON_FINITE"),
    (b'{"x":-1e400}', "EVIDENCE_JSON_NON_FINITE"),
    (b'{"x":1,"x":2}', "EVIDENCE_JSON_DUPLICATE_KEY"),
    (b'{"x":{"same":0,"same":1}}', "EVIDENCE_JSON_DUPLICATE_KEY"),
    (b'{"x":1,}', "EVIDENCE_JSON_INVALID"),
    (b"[]", "EVIDENCE_JSON_OBJECT_REQUIRED"),
    (b"null", "EVIDENCE_JSON_OBJECT_REQUIRED"),
    (b"1", "EVIDENCE_JSON_OBJECT_REQUIRED"),
    (b'{"x":' + b"9" * 129 + b"}", "EVIDENCE_JSON_LIMIT"),
])
def test_malformed_or_ambiguous_json_is_refused_with_fixed_code(raw, code):
    with pytest.raises(evidence.EvidenceInputError) as failed:
        evidence.parse_evidence_json(raw)
    assert failed.value.code == code
    assert str(failed.value) == code


def test_deep_input_refuses_before_json_decoder(monkeypatch):
    monkeypatch.setattr(evidence.json, "loads", _forbidden)
    with pytest.raises(evidence.EvidenceInputError, match=r"^EVIDENCE_JSON_LIMIT$"):
        evidence.parse_evidence_json(b'{"x":' + b"[" * 16 + b"0" + b"]" * 16 + b"}")


def test_string_delimiters_do_not_count_as_nesting():
    text = "[" * 100 + "\\\"" + "]" * 100
    assert evidence.parse_evidence_json(json.dumps({"x": text}).encode()) == {"x": text}


@pytest.mark.parametrize("kind", ["string", "unicode_string", "key", "array", "object", "total_values"])
def test_collection_string_and_total_value_limits(kind):
    within = {
        "string": {"x": "x" * 4096},
        "unicode_string": {"x": "é" * 2048},
        "key": {"x" * 4096: None},
        "array": {"x": [0] * 256},
        "object": {str(n): None for n in range(256)},
        "total_values": {"x": [[0] * 30 for _ in range(256)]},
    }[kind]
    excess = {
        "string": {"x": "x" * 4097},
        "unicode_string": {"x": "é" * 2049},
        "key": {"x" * 4097: None},
        "array": {"x": [0] * 257},
        "object": {str(n): None for n in range(257)},
        "total_values": {"x": [[0] * 32 for _ in range(256)]},
    }[kind]
    assert evidence.parse_evidence_json(json.dumps(within, ensure_ascii=False).encode()) == within
    with pytest.raises(evidence.EvidenceInputError, match=r"^EVIDENCE_JSON_LIMIT$"):
        evidence.parse_evidence_json(json.dumps(excess, ensure_ascii=False).encode())


def test_error_constructor_cannot_echo_an_unrecognized_detail():
    assert str(evidence.EvidenceInputError("/private/not-an-error-code")) == "EVIDENCE_INVALID"
