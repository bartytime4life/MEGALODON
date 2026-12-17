"""Mac Homebrew update fixtures. No Homebrew, network, services or shell."""
import io
import os
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from megalodon import execution_boundary
from tools import macos_update_brew as brew


@pytest.fixture
def fake(monkeypatch):
    state = {
        brew._INSTALLED: {"clamav", "aide", "zeek", "docker", "ollama", "nftables", "other/tap/git"},
        brew._PINNED: {"zeek"},
        brew._OUTDATED: {"git", "clamav", "zeek", "suricata", "docker", "ollama", "nftables"},
    }
    state["calls"] = []

    def run(args):
        state["calls"].append(args)
        if args[0] == "upgrade" and not state.get("fail"):
            state[brew._OUTDATED].difference_update(args[2:])
        return state.get(args, set())

    monkeypatch.setattr(brew, "_run", run)
    return state


def test_only_installed_native_outdated_unpinned_formulae(fake):
    assert brew.FORMULAE == ("clamav", "aide", "yara", "lynis", "zeek", "suricata", "wireshark", "sqlite", "git")
    plan = brew.discover()
    assert plan == ("clamav",)
    assert fake["calls"][0] == ("update",)
    brew.upgrade(plan)
    assert [c for c in fake["calls"] if c[0] == "upgrade"] == [("upgrade", "--formula", "clamav")]
    assert fake["calls"][-2:] == [brew._INSTALLED, brew._OUTDATED]


@pytest.mark.parametrize("bad", [(), ["clamav"], ("clamav", "docker"), ("--all",), ("clamav", "clamav")])
def test_no_blank_broad_or_forged_approval(fake, bad):
    with pytest.raises(ValueError):
        brew.upgrade(bad)
    assert not any(c[0] == "upgrade" for c in fake["calls"])


def test_plan_must_still_match_and_complete(fake):
    plan = brew.discover()
    fake[brew._OUTDATED].add("aide")
    with pytest.raises(ValueError, match="changed"):
        brew.upgrade(plan)
    assert not any(c[0] == "upgrade" for c in fake["calls"])
    fake["fail"] = True
    with pytest.raises(ValueError, match="unverified"):
        brew.upgrade(brew.discover())


def test_stage_zero_before_any_checks(fake, monkeypatch):
    monkeypatch.setattr(execution_boundary, "_stage0_selected", True)
    for call in (brew.discover, lambda: brew.upgrade(("clamav",))):
        with pytest.raises(execution_boundary.Stage0Denied):
            call()
    assert not fake["calls"]


@pytest.mark.skipif(os.name != "posix", reason="Mac private directories")
def test_only_fixed_homebrew_with_minimal_environment(tmp_path, monkeypatch):
    prefix = tmp_path / "brew"
    tool = prefix / "bin/brew"
    tool.parent.mkdir(parents=True)
    tool.write_bytes(b"mock")
    tool.chmod(0o755)
    monkeypatch.setattr(brew, "_profile", lambda: (prefix, 0))
    monkeypatch.setenv("HOMEBREW_BREW_GIT_REMOTE", "invalid")
    process = MagicMock()
    process.__enter__.return_value = process
    process.wait.return_value = 0
    start = Mock(return_value=process)
    monkeypatch.setattr(brew.subprocess, "Popen", start)
    brew._run(("update",))
    args, options = start.call_args
    assert args == ([str(tool), "update"],)
    assert "HOMEBREW_BREW_GIT_REMOTE" not in options["env"]
    assert options["env"]["HOMEBREW_NO_INSTALL_CLEANUP"] == "1"
    assert options["stdin"] == brew.subprocess.DEVNULL and not options.get("shell")
    for bad in (("upgrade", "--formula"), ("upgrade", "--formula", "docker"), ("services", "start")):
        with pytest.raises(ValueError):
            brew._run(bad)
    tool.unlink()
    tool.symlink_to("/usr/bin/false")
    with pytest.raises(ValueError, match="link"):
        brew._run(("update",))
    start.assert_called_once()


@pytest.mark.skipif(os.name != "posix", reason="Mac selector")
@pytest.mark.parametrize("output", [b"clamav\nother/tap/git\nhomebrew/core/aide\n", b"git --option\n"])
def test_inventory_is_data_not_arguments(output):
    reader, writer = os.pipe()
    with io.open(reader, "rb") as stream:
        with io.open(writer, "wb") as sink:
            sink.write(output)
        process = SimpleNamespace(stdout=stream, wait=lambda timeout: 0)
        if b"--" in output:
            with pytest.raises(ValueError):
                brew._names(process)
        else:
            assert brew._names(process) == {"clamav", "other/tap/git", "aide"}
