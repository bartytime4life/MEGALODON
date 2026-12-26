"""Mac scripts must not enter Linux-only operational setup or maintenance."""
from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock

import pytest

from megalodon import dashboard_commands

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = {
    "configure-support-apps.sh", "defense.sh", "hud-autostart.sh", "install-local.sh",
    "manage-companion.sh", "redteam-plan.sh", "redteam-score.sh", "start-hud-data.sh",
    "start-local.sh", "start-support-apps.sh", "update-megalodon.sh",
}


def test_all_linux_shell_entry_points_have_early_mac_handoff():
    assert {path.name for path in (ROOT / "scripts").glob("*.sh")} == SCRIPTS
    for name in SCRIPTS:
        text = (ROOT / "scripts" / name).read_text()
        before, after = text.split('if [[ "$(/usr/bin/uname -s)" != Linux ]]; then', 1)
        # Only comments, the interpreter line and shell flags precede refusal.
        assert all(not line.strip() or line.startswith("#") or line.startswith("set -")
                   for line in before.splitlines())
        assert "Linux-only" in after.split("fi", 1)[0]
        assert "docs/source-evaluation-setup.md" in after.split("fi", 1)[0]


def test_mac_relaunch_does_not_offer_full_hud_or_inherited_linux_launcher(monkeypatch):
    monkeypatch.setattr(dashboard_commands.sys, "platform", "darwin")
    monkeypatch.setattr(dashboard_commands, "_source_checkout", Mock(side_effect=AssertionError("unexpected source lookup")))
    monkeypatch.setenv("MEGALODON_INSTALL_MODE", "desktop")
    monkeypatch.setenv("MEGALODON_LAUNCHER_PATH", "/private/linux-launcher")
    assert dashboard_commands.local_hud_launch() == {"mode": "source", "command": ""}


@pytest.mark.skipif(sys.platform != "darwin", reason="requires real macOS shell")
@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_native_mac_linux_scripts_refuse_with_help_only(script):
    result = subprocess.run(["/bin/bash", str(ROOT / "scripts" / script), "--help"],
                            capture_output=True, timeout=5, check=False)
    assert result.returncode == 2 and b"Linux-only" in result.stderr


def test_direct_mac_full_hud_refuses_before_loading_configuration(monkeypatch, capsys):
    from types import SimpleNamespace
    from megalodon import cli

    monkeypatch.setattr(cli.sys, "platform", "darwin")
    load = Mock(side_effect=AssertionError("full HUD must not load settings"))
    monkeypatch.setattr(cli, "_load", load)
    assert cli._dashboard(SimpleNamespace(command="hud")) == 2
    assert "full HUD is not accepted on macOS" in capsys.readouterr().err
    load.assert_not_called()
