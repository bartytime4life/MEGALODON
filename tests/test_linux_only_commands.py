"""Linux-only host watches refuse cleanly elsewhere instead of crashing or saving empty baselines."""
import pytest

from megalodon import cli

# One representative invocation per family; each must parse.
INVOCATIONS = {
    "access": ["access", "check"],
    "ancestry": ["ancestry", "watch"],
    "assistants": ["assistants", "check"],
    "checkup": ["checkup"],
    "commands": ["commands", "record"],
    "credentials": ["credentials", "watch"],
    "ebpf": ["ebpf", "baseline"],
    "egress": ["egress", "learn"],
    "enforce": ["enforce", "run"],
    "exec-graph": ["exec-graph", "check"],
    "guardian": ["guardian", "status"],
    "hardening": ["hardening", "baseline"],
    "keys": ["keys", "check"],
    "listeners": ["listeners", "baseline"],
    "schedule": ["schedule", "plan"],
}


def test_every_linux_only_family_has_a_case():
    assert set(INVOCATIONS) == cli.LINUX_ONLY_COMMANDS


@pytest.mark.parametrize("platform", ["darwin", "win32"])
@pytest.mark.parametrize("argv", INVOCATIONS.values(), ids=list(INVOCATIONS))
def test_linux_only_commands_refuse_before_running(monkeypatch, capsys, platform, argv):
    args = cli.build_parser().parse_args(argv)
    monkeypatch.setattr(cli.sys, "platform", platform)
    assert cli._dispatch(args) == 2
    err = capsys.readouterr().err.splitlines()
    assert err[0] == "megalodon: PLATFORM:LINUX_REQUIRED"
    assert platform in err[1] and argv[0] in err[1]


def test_portable_commands_are_not_gated(monkeypatch):
    monkeypatch.setattr(cli.sys, "platform", "darwin")
    args = cli.build_parser().parse_args(["capabilities"])
    monkeypatch.setattr(cli, "_capabilities", lambda a: 0)
    assert cli._dispatch(args) == 0
    for portable in ("run", "dashboard", "capabilities", "readiness", "report"):
        assert portable not in cli.LINUX_ONLY_COMMANDS
