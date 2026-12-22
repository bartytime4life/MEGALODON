"""Blocking leaves the owner's own networks alone, also those numbered outside private space.

threat_detection.internal_networks names networks the owner runs on addresses Python calls global, such as a lab
on 172.40.0.0/24. Every block path that refuses private addresses refuses these too: the firewall plan under
public_only, the HUD defense target, the AI broker's plan tool, and the response engine and enforcement guards.
"""
from __future__ import annotations

from dataclasses import replace
import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from megalodon import response_engine as re_
from megalodon.ai_broker import Broker, ReceiptStore
from megalodon.config import AISettings, Settings, load_settings
from megalodon.defense import Defense
from megalodon.firewall import FirewallError, NftablesFirewall
from megalodon.threat_detector import ThreatDetectionSettings

NOW = datetime(2026, 11, 18, 22, 0, tzinfo=timezone.utc)
LAB = "172.40.0.50"         # global by Python's reckoning, the owner's own lab here
OUTSIDE = "203.0.114.9"     # stays blockable


def test_the_firewall_plan_refuses_an_owned_network_under_public_only():
    owned = NftablesFirewall(internal_networks=("172.40.0.0/24",))
    with pytest.raises(FirewallError, match="internal_networks"):
        owned.validate_target(LAB)
    assert owned.validate_target(OUTSIDE) == OUTSIDE
    # Unnamed, the lab address is planned like any outside one: the setting is what protects it.
    assert NftablesFirewall().validate_target(LAB) == LAB
    # public_only off already lets private addresses be planned; the owned network follows it.
    assert NftablesFirewall(public_only=False, internal_networks=("172.40.0.0/24",)).validate_target(LAB) == LAB


def test_the_firewall_refuses_an_invalid_network_list():
    with pytest.raises(ValueError, match="internal_networks"):
        NftablesFirewall(internal_networks=("0.0.0.0/0",))


def test_the_firewall_command_reads_the_setting(tmp_path, capsys):
    from megalodon.cli import main

    config = tmp_path / "settings.toml"
    config.write_text('[threat_detection]\ninternal_networks = ["172.40.0.0/24"]\n', encoding="utf-8")
    with pytest.raises(SystemExit) as stopped:
        main(["firewall-plan", LAB, "--config", str(config)])
    assert stopped.value.code == 2
    assert "internal_networks" in capsys.readouterr().err


class _Reader:
    def stats(self):
        return {}


def test_the_ai_broker_plan_refuses_an_owned_network(tmp_path: Path):
    def plan(broker, target):
        return broker.dispatch({"tool": "megalodon.firewall.block.plan",
                                "arguments": {"target": target, "duration_seconds": 900},
                                "reason": "Operator asked for a plan"})["state"]

    with ReceiptStore(tmp_path / "ai.db") as receipts:
        blocking = load_settings().blocking
        owned = Broker(_Reader(), receipts, AISettings(enabled=True), blocking, internal_networks=("172.40.0.0/24",))
        assert plan(owned, LAB) == "failed"
        assert plan(owned, OUTSIDE) == "awaiting_confirmation"
        assert plan(Broker(_Reader(), receipts, AISettings(enabled=True), blocking), LAB) == "awaiting_confirmation"


def _defense(tmp_path, networks):
    settings = replace(Settings(), threat=ThreatDetectionSettings(internal_networks=networks))
    row = dict(ip=LAB, local=False, ports=[])
    config = SimpleNamespace(settings=settings, home=tmp_path, companions=None)
    operations = SimpleNamespace(endpoint=lambda value: dict(row, ip=value))
    return Defense(operations, config, run=lambda *a: pytest.fail("no host action expected"))


def test_the_hud_defense_target_refuses_an_owned_network(tmp_path):
    with pytest.raises(ValueError, match="protected"):
        _defense(tmp_path, ("172.40.0.0/24",))._target(LAB)
    assert _defense(tmp_path, ("172.40.0.0/24",))._target(OUTSIDE)["ip"] == OUTSIDE
    assert _defense(tmp_path, ())._target(LAB)["ip"] == LAB


@pytest.fixture
def policy(tmp_path):
    path = tmp_path / "policy.toml"
    re_.write_default_policy(path)
    return re_.load_policy(path)


def test_the_response_guards_refuse_an_owned_network(policy):
    owned = re_.Guards(policy, {}, NOW, protected=set(), internal=("172.40.0.0/24",))
    assert "internal_networks" in owned.check("block_address", LAB)
    assert owned.check("block_address", OUTSIDE) is None
    assert re_.Guards(policy, {}, NOW, protected=set()).check("block_address", LAB) is None


def test_unreadable_owner_networks_refuse_every_block(policy):
    unknown = re_.Guards(policy, {}, NOW, protected=set(), internal=None)
    assert "could not be read" in unknown.check("block_address", OUTSIDE)
    # Other actions do not depend on the owner's networks.
    assert unknown.check("suspend_process", "4242@987654:/tmp/agent") is None


def test_owner_networks_are_read_from_the_settings_file(tmp_path):
    path = tmp_path / "settings.toml"
    assert re_.owner_networks(path) == ()
    path.write_text('[threat_detection]\ninternal_networks = ["172.40.0.0/24"]\n', encoding="utf-8")
    assert [str(n) for n in re_.owner_networks(path)] == ["172.40.0.0/24"]
    path.write_text('[threat_detection]\ninternal_networks = ["172.40.0.1/24"]\n', encoding="utf-8")
    assert re_.owner_networks(path) is None
    path.write_text("not toml [", encoding="utf-8")
    assert re_.owner_networks(path) is None


def test_a_shadow_pass_refuses_to_plan_a_block_on_an_owned_network(tmp_path):
    policy_path = tmp_path / "policy.toml"
    re_.write_default_policy(policy_path)
    paths = dict(policy_path=policy_path, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
                 protected=set())
    review = {"reviewed_at": "2026-11-18T22:00:00Z", "programs": [
        {"program": "agent", "executable": "/tmp/.cache/agent", "flags": ["STDIO_SHELL_ON_NETWORK"],
         "remotes": [f"{LAB}:4444", f"{OUTSIDE}:4444"], "flag_processes": {}}]}
    re_.run(signals=re_.process_signals(review), now=NOW, internal=("172.40.0.0/24",), **paths)
    found = {(a["action"], a["target"]): a for line in paths["ledger"].read_text().splitlines()
             for a in json.loads(line)["actions"]}
    assert found[("block_address", LAB)]["status"] == "refused"
    assert "internal_networks" in found[("block_address", LAB)]["guard"]
    assert found[("block_address", OUTSIDE)]["status"] == "would_apply"
