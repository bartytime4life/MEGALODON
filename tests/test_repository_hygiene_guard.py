"""Tests for the repository hygiene guard."""

import io
import subprocess
import sys

import pytest

from tools import check_repository_hygiene as guard
from tools.check_repository_hygiene import (
    MAX_BINARY_FILE_BYTES,
    ROOT,
    scan_paths,
    tracked_paths,
)


def test_current_tracked_tree_is_within_hygiene_bounds():
    assert scan_paths(ROOT, tracked_paths(ROOT)) == []


@pytest.mark.parametrize(("host", "path"), [
    ("claude.ai", "code/project/mock?thread=hidden"),
    ("CLAUDE.AI", "code/session_example"),
    ("claude.ai", "chat/example"),
    ("claude.ai", "share/example"),
    ("chatgpt.com", "c/example"),
    ("www.chatgpt.com", "share/example"),
    ("chatgpt.com", "g/g-p-example/project"),
    ("chatgpt.com", "g/g-tool/c/example"),
    ("chatgpt.com", "codex/tasks/task_example"),
    ("chat.openai.com", "share/example"),
    ("gemini.google.com", "app/example"),
])
def test_private_links_in_tracked_and_draft_text(tmp_path, monkeypatch, capsys, host, path):
    data = f"Ordinary title\n\n<!-- https://{host}/{path} -->".encode()
    (tmp_path / "notes.md").write_bytes(data)
    assert scan_paths(tmp_path, ["notes.md"]) == [
        "suspected ai-workspace-link marker: notes.md"
    ]
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
    assert guard.main(["--stdin"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "draft check failed: remove private links or secret markers\n"


@pytest.mark.parametrize(("args", "data", "status"), [
    (["--stdin"], b"Guide https://claude.ai/code and https://chatgpt.com/pricing", 0),
    (["--stdin"], b"Guide https://examplechatgpt.com/c/example", 0),
    (["--stdin"], b"Private " + b"ghp_" + b"x" * 32, 1),
    (["--stdin"], b"", 2),
    (["--stdin"], b" \r\n", 2),
    (["--stdin"], b"Private\x00text", 2),
    (["--stdin"], b"Private\xfftext", 2),
    (["--stdin", "Private"], b"Private", 2),
    (["--unknown-Private"], b"Private", 2),
])
def test_draft_cli_is_private_and_independent_of_checkout(tmp_path, args, data, status):
    result = subprocess.run(
        [sys.executable, "-I", str(ROOT / "tools/check_repository_hygiene.py"), *args],
        cwd=tmp_path, input=data, capture_output=True, timeout=10, check=False,
    )
    assert result.returncode == status
    assert b"Private" not in result.stderr + result.stdout
    assert list(tmp_path.iterdir()) == []


def test_draft_read_is_bounded_and_errors_are_withheld(monkeypatch, capsys):
    monkeypatch.setattr(guard, "MAX_TRACKED_FILE_BYTES", 8)
    for size, status in ((8, 0), (10, 2)):
        stream = io.BytesIO(b"x" * size)
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(stream))
        assert guard.main(["--stdin"]) == status
        assert stream.tell() == min(size, 9)

    class BrokenInput:
        @property
        def buffer(self):
            raise OSError("private input")

    monkeypatch.setattr(sys, "stdin", BrokenInput())
    assert guard.main(["--stdin"]) == 2
    captured = capsys.readouterr()
    assert "private input" not in captured.out + captured.err


def test_high_confidence_secret_markers_and_sensitive_names_are_reported(tmp_path):
    private_key_marker = "-----BEGIN " + "PRIVATE KEY-----"
    aws_marker = "AKIA" + "1234567890ABCDEF"
    (tmp_path / "notes.txt").write_text(
        private_key_marker + "\n" + aws_marker + "\n",
        encoding="utf-8",
    )
    (tmp_path / "operator.pem").write_text("not a real key", encoding="utf-8")

    findings = scan_paths(tmp_path, ("notes.txt", "operator.pem"))

    assert "suspected private-key marker: notes.txt" in findings
    assert "suspected aws-access-key marker: notes.txt" in findings
    assert "sensitive tracked filename: operator.pem" in findings


def test_large_binary_is_reported_without_emitting_contents(tmp_path):
    path = tmp_path / "fixture.bin"
    path.write_bytes(b"\0" * (MAX_BINARY_FILE_BYTES + 1))

    findings = scan_paths(
        tmp_path,
        ("fixture.bin",),
        max_file_bytes=MAX_BINARY_FILE_BYTES,
    )

    assert any(finding.startswith("large tracked file: fixture.bin") for finding in findings)
    assert any(finding.startswith("large tracked binary: fixture.bin") for finding in findings)
    assert all("0" * 20 not in finding for finding in findings)


def test_example_environment_files_remain_allowed(tmp_path):
    path = tmp_path / ".env.example"
    path.write_text("MEGALODON_MODE=sample\n", encoding="utf-8")

    assert scan_paths(tmp_path, (".env.example",)) == []

    
def test_symlink_is_not_followed(tmp_path):
    target = tmp_path / "outside.txt"
    target.write_text("-----BEGIN " + "PRIVATE KEY-----", encoding="ascii")
    alias = tmp_path / "alias.txt"
    try:
        alias.symlink_to(target)
    except OSError:
        pytest.skip("symlinks are unavailable on this runner")

    assert scan_paths(tmp_path, ("alias.txt",)) == [
        "tracked path is not a regular file: alias.txt"
    ]
