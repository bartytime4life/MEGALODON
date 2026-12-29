"""No drill operations run. Substitute every component and the shell lookup."""
from pathlib import Path

import pytest

from megalodon import drill


@pytest.mark.parametrize("shell,status", [("busybox", "skipped"), ("dash", "failed")])
def test_shell_capability(monkeypatch, shell, status):
    monkeypatch.setattr(drill.sys, "platform", "linux")
    original = Path.resolve

    def resolve(path, *args, **kwargs):
        if path == Path("/bin/sh"):
            return Path("/bin") / shell
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", resolve)
    for name in ("_network", "_canary", "_ransomware", "_persistence", "_binaries", "_listeners"):
        monkeypatch.setattr(drill, name, lambda work: ([], "fixture"))
    calls = []

    def ancestry(work):
        calls.append(True)
        raise RuntimeError("fixture failure")

    monkeypatch.setattr(drill, "_ancestry", ancestry)
    row = next(item for item in drill.run()["checks"] if item["name"] == "ancestry")
    assert row["status"] == status
    assert bool(calls) == (shell == "dash")
    assert ("BusyBox" if shell == "busybox" else "fixture failure") in row["detail"]
