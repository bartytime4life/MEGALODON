import json
import platform
from pathlib import Path

import pytest

from tools import macos_owned_receipt as receipt
from tools import source_evaluation_setup as setup


def found(minor, machine="arm64", translated=False, implementation="CPython"):
    return {"implementation": implementation, "platform": "darwin", "version": f"{minor[0]}.{minor[1]}.1",
            "minor": list(minor), "machine": machine, "translated": translated}


def test_qualified_versions_match_guided_setup():
    assert receipt.QUALIFIED == setup.DARWIN_PYTHON_VERSIONS


@pytest.mark.parametrize(("arm", "machine", "translation", "expected"), [
    (1, "arm64", 0, "arm64"),
    (1, "x86_64", 1, "arm64"),
    (0, "x86_64", 0, "x86_64"),
    ("absent", "x86_64", "absent", "x86_64"),
    ("absent", "x86_64", 1, "unknown"),
    (0, "x86_64", "denied", "unknown"),
    ("denied", "arm64", 0, "unknown"),
    ("denied", "x86_64", 0, "unknown"),
    ("absent", "arm64", 0, "unknown"),
    (2, "x86_64", 0, "unknown"),
    ("short", "x86_64", 0, "unknown"),
])
def test_hardware_requires_a_conclusive_mac_probe(monkeypatch, arm, machine, translation, expected):
    class LibSystem:
        def sysctlbyname(self, name, value, size, new, new_size):
            result = {b"hw.optional.arm64": arm, b"sysctl.proc_translated": translation}[name]
            if result in ("absent", "denied"):
                setup.ctypes.set_errno(setup.errno.ENOENT if result == "absent" else setup.errno.EPERM)
                return -1
            if result == "short":
                size._obj.value = 1
            else:
                value._obj.value = result
            return 0

    monkeypatch.setattr(receipt, "_command_output", lambda command: "not_recorded")
    monkeypatch.setattr(setup.ctypes, "CDLL", lambda *args, **kw: LibSystem())
    monkeypatch.setattr(platform, "machine", lambda: machine)
    assert receipt.hardware_architecture() == expected


@pytest.mark.parametrize("machine", ["arm64", "x86_64", "unknown"])
def test_unverified_hardware_never_runs_a_receipt_row(monkeypatch, machine):
    monkeypatch.setattr(receipt, "_git", lambda *args: "a" * 40)
    monkeypatch.setattr(receipt, "_command_output", lambda command: "not_recorded")
    monkeypatch.setattr(receipt, "hardware_architecture", lambda: "unknown")
    selected = {(3, 12): ("/usr/local/bin/python3.12", found((3, 12), machine=machine))}
    document = receipt.build_receipt(selected, "/Users/test", Path("/unused"),
                                     lambda *args: pytest.fail("must refuse before running"))
    assert document["hardware"]["architecture"] == "unknown"
    assert document["rows"][0]["status"] == "refused"
    assert "hardware architecture unknown" in document["rows"][0]["reason"]


def test_default_candidates_search_newest_first_then_path(monkeypatch):
    monkeypatch.setattr(receipt.shutil, "which", lambda name: f"/elsewhere/{name}" if name == "python3.13" else None)
    candidates = receipt.default_candidates()
    assert candidates[0] == "/Library/Frameworks/Python.framework/Versions/3.15/bin/python3.15"
    assert candidates.index("/opt/homebrew/opt/python@3.11/bin/python3.11") > candidates.index(
        "/opt/homebrew/opt/python@3.12/bin/python3.12")
    assert candidates[-1] == "/elsewhere/python3.13"


@pytest.mark.parametrize(("path", "kind"), [
    ("/Library/Frameworks/Python.framework/Versions/3.14/bin/python3.14", "python.org"),
    ("/opt/homebrew/opt/python@3.12/bin/python3.12", "homebrew"),
    ("/usr/local/opt/python@3.11/bin/python3.11", "homebrew"),
    ("/Users/someone/.pyenv/versions/3.13.1/bin/python3.13", "other"),
])
def test_source_kind(path, kind):
    assert receipt.source_kind(path) == kind


def test_redact_hides_only_the_home_directory():
    assert receipt.redact("/Users/ann/.pyenv/bin/python3.12", "/Users/ann") == "~/.pyenv/bin/python3.12"
    assert receipt.redact("/Users/anna/bin/python3", "/Users/ann") == "/Users/anna/bin/python3"
    assert receipt.redact("/opt/homebrew/bin/python3.13", "/Users/ann/") == "/opt/homebrew/bin/python3.13"


def test_select_keeps_first_cpython_per_qualified_minor_and_skips_duplicates(tmp_path):
    real = tmp_path / "python3.13"
    real.touch()
    alias = tmp_path / "alias"
    alias.symlink_to(real)
    answers = {
        str(real): found((3, 13)), str(alias): found((3, 13)),
        "/a/python3.14": found((3, 14), implementation="PyPy"), "/b/python3.14": found((3, 14)),
        "/c/python3.10": found((3, 10)), "/d/python3.16": found((3, 16)), "/e/missing": None,
    }
    calls = []

    def fake_probe(path):
        calls.append(path)
        return answers[path]

    chosen = receipt.select(list(answers), fake_probe)
    assert sorted(chosen) == [(3, 13), (3, 14)]
    assert chosen[(3, 14)][0] == "/b/python3.14"
    assert str(alias) not in calls


def test_probe_refuses_relative_or_missing_paths(tmp_path):
    assert receipt.probe("python3") is None
    assert receipt.probe(str(tmp_path / "absent")) is None


def test_build_receipt_refuses_translated_or_foreign_architecture_rows(monkeypatch):
    monkeypatch.setattr(receipt, "hardware_architecture", lambda: "arm64")
    monkeypatch.setattr(receipt, "_git", lambda *args: "f" * 40)
    monkeypatch.setattr(receipt, "_command_output", lambda command: "not_recorded")
    ran = []

    def fake_run(executable, workspace, source):
        ran.append(executable)
        assert workspace.is_dir()
        return [{"case": "sample-13", "status": "passed"}]

    selected = {
        (3, 11): ("/Users/ann/.pyenv/shims/python3.11", found((3, 11))),
        (3, 12): ("/usr/local/bin/python3.12", found((3, 12), machine="x86_64", translated=True)),
        (3, 13): ("/opt/homebrew/bin/python3.13", found((3, 13), translated=None)),
    }
    document = receipt.build_receipt(selected, "/Users/ann", Path("/tmp/source"), fake_run)
    rows = {row["minor"]: row for row in document["rows"]}
    assert ran == ["/Users/ann/.pyenv/shims/python3.11"]
    assert rows["3.11"]["status"] == "passed" and rows["3.11"]["executable"] == "~/.pyenv/shims/python3.11"
    assert rows["3.12"]["status"] == "refused" and rows["3.13"]["status"] == "refused"
    assert document["missing"] == ["3.14", "3.15"]
    assert document["schema"] == "megalodon.macos-owned-m1-receipt/v1"
    assert "/Users/ann" not in json.dumps(document)


def test_build_receipt_marks_any_failed_step(monkeypatch):
    monkeypatch.setattr(receipt, "hardware_architecture", lambda: "x86_64")
    monkeypatch.setattr(receipt, "_git", lambda *args: "e" * 40)
    monkeypatch.setattr(receipt, "_command_output", lambda command: "not_recorded")
    document = receipt.build_receipt(
        {(3, 14): ("/usr/local/bin/python3.14", found((3, 14), machine="x86_64"))}, "/Users/ann",
        Path("/tmp/source"), lambda executable, workspace, source: [{"case": "install-core", "status": "failed"}])
    assert document["rows"][0]["status"] == "failed"


def test_main_refuses_off_macos(monkeypatch, capsys):
    monkeypatch.setattr(receipt.sys, "platform", "linux")
    assert receipt.main([]) == 2
    assert "run on macOS" in capsys.readouterr().err


@pytest.mark.parametrize("kind", ["file", "dangling-link"])
def test_main_refuses_an_existing_output_before_running_anything(tmp_path, monkeypatch, capsys, kind):
    # A receipt run installs and runs every interpreter; an output it cannot create must stop it first.
    output = tmp_path / "receipt.json"
    if kind == "file":
        output.write_text("earlier receipt\n")
    else:
        output.symlink_to(tmp_path / "missing")
    monkeypatch.setattr(receipt.sys, "platform", "darwin")
    monkeypatch.setattr(receipt.os, "geteuid", lambda: 501)
    monkeypatch.setattr(receipt, "_git", lambda *args: "")
    monkeypatch.setattr(receipt, "select", lambda *args, **kw: pytest.fail("must refuse before searching"))
    monkeypatch.setattr(receipt, "export_commit", lambda *args: pytest.fail("must refuse before exporting"))
    assert receipt.main(["--python", "/usr/bin/python3", "--output", str(output)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "already exists" in captured.err
    assert output.is_symlink() if kind == "dangling-link" else output.read_text() == "earlier receipt\n"


def test_main_reports_an_output_it_cannot_create_without_a_traceback(tmp_path, monkeypatch, capsys):
    output = tmp_path / "receipt.json"
    monkeypatch.setattr(receipt.sys, "platform", "darwin")
    monkeypatch.setattr(receipt.os, "geteuid", lambda: 501)
    monkeypatch.setattr(receipt, "_git", lambda *args: "")
    monkeypatch.setattr(receipt, "select", lambda *args, **kw: {(3, 12): ("/usr/bin/python3", found((3, 12)))})

    def build(*args, **kw):
        output.write_text("written while the receipt ran\n")  # appears after the first check
        return {"rows": [{"status": "passed"}]}

    monkeypatch.setattr(receipt, "build_receipt", build)
    monkeypatch.setattr(receipt, "export_commit", lambda directory: directory)
    assert receipt.main(["--python", "/usr/bin/python3", "--output", str(output)]) == 2
    captured = capsys.readouterr()
    assert json.loads(captured.out) == {"rows": [{"status": "passed"}]}
    assert "already exists" in captured.err
    assert output.read_text() == "written while the receipt ran\n"


def test_run_row_stops_at_the_first_failed_step(tmp_path, monkeypatch):
    commands = []

    class Done:
        def __init__(self, code):
            self.returncode, self.stdout, self.stderr = code, "", "megalodon: STORAGE_PATH:DATABASE_CHANGED\n"

    def fake_step(command, cwd, timeout):
        commands.append(command)
        return Done(1 if "pip" in command and "install" in command else 0)

    monkeypatch.setattr(receipt, "_step", fake_step)
    results = receipt.run_row("/usr/bin/python3.12", tmp_path, tmp_path / "source")
    assert [row["status"] for row in results] == ["passed", "failed"]
    assert len(commands) == 2


def test_receipt_tool_installs_nothing_outside_its_temporary_environment():
    text = Path(receipt.__file__).read_text(encoding="utf-8")
    for forbidden in ("sudo", "brew install", "--user", "xattr", "spctl", "curl"):
        assert forbidden not in text


def test_export_commit_copies_only_the_committed_tree(tmp_path, monkeypatch):
    # A private repository: the suite also runs from packaged copies with no .git.
    import subprocess
    repository = tmp_path / "checkout"
    (repository / "examples").mkdir(parents=True)
    (repository / "pyproject.toml").write_text("[project]\n", encoding="utf-8")
    (repository / "examples" / "events.jsonl").write_text("{}\n", encoding="utf-8")
    git = ["git", "-C", str(repository), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
           "-c", "commit.gpgsign=false"]
    for command in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "fixture"]):
        subprocess.run(git + command, check=True, capture_output=True)
    (repository / "uncommitted.txt").write_text("not exported", encoding="utf-8")
    monkeypatch.setattr(receipt, "CHECKOUT", repository)
    destination = tmp_path / "export"
    destination.mkdir()
    source = receipt.export_commit(destination)
    assert (source / "pyproject.toml").is_file() and (source / "examples" / "events.jsonl").is_file()
    assert not (source / ".git").exists() and not (source / "uncommitted.txt").exists()


def test_export_commit_refuses_outside_a_repository(tmp_path, monkeypatch):
    monkeypatch.setattr(receipt, "CHECKOUT", tmp_path / "not-a-checkout")
    (tmp_path / "not-a-checkout").mkdir()
    with pytest.raises(ValueError):
        receipt.export_commit(tmp_path)


def test_steps_ignore_pip_and_python_settings(monkeypatch, tmp_path):
    for name, value in (("PIP_TARGET", "/elsewhere"), ("PIP_PREFIX", "/elsewhere"), ("PYTHONPATH", "/elsewhere"),
                        ("PIP_CONFIG_FILE", "/elsewhere/pip.conf")):
        monkeypatch.setenv(name, value)
    seen = {}

    def fake_run(command, **kwargs):
        seen.update(kwargs["env"])
        raise receipt.subprocess.TimeoutExpired(command, 1)

    monkeypatch.setattr(receipt.subprocess, "run", fake_run)
    assert receipt._step(["python"], tmp_path, 1) is None
    assert "PIP_TARGET" not in seen and "PIP_PREFIX" not in seen and "PYTHONPATH" not in seen
    assert seen["PIP_CONFIG_FILE"] == receipt.os.devnull and seen["PYTHONNOUSERSITE"] == "1"


def test_runs_as_an_isolated_script():
    import subprocess
    import sys
    completed = subprocess.run([sys.executable, "-I", "-B", receipt.__file__, "--help"],
                               capture_output=True, text=True, timeout=60, check=False)
    assert completed.returncode == 0 and "--python" in completed.stdout
