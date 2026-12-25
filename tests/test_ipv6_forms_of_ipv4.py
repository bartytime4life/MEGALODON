"""An IPv6 address that stands for an IPv4 host is judged as that host, by every block and every export.

Python's `is_global` is true for 64:ff9b::10.0.0.5 (NAT64), ::10.0.0.5 and ::ffff:0:10.0.0.5, so a check that asks
only that lets a private address through in another spelling.
"""
from __future__ import annotations

from datetime import datetime, timezone
from ipaddress import ip_address
from types import SimpleNamespace

import pytest

from megalodon import misp_export, misp_share_guard, misp_sightings
from megalodon import response_engine as re_
from megalodon.ai_broker import BrokerError, _arguments
from megalodon.defense_guard import ROOT_PROGRAM
from megalodon.firewall import FirewallError, NftablesFirewall
from megalodon.validation import is_public_address, reached_ipv4

NOW = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)
RETIRED = ["::10.0.0.5", "::8.8.8.8", "::ffff:0:10.0.0.5", "fec0::1", "2002:a00:5::1", "2002:808:808::1"]
PRIVATE = [*RETIRED, "64:ff9b::10.0.0.5", "64:ff9b::169.254.169.254", "64:ff9b::127.0.0.1", "64:ff9b:1::8.8.8.8",
           "::ffff:10.0.0.5", "::1", "::", "ff02::1", "ff0e::1", "fe80::1", "fd00::1", "2001:db8::1"]
PUBLIC = ["8.8.8.8", "2606:4700::1111", "64:ff9b::8.8.8.8", "::ffff:8.8.8.8"]


def test_public_is_judged_on_the_host_reached():
    assert [a for a in PRIVATE if is_public_address(ip_address(a))] == []
    assert [a for a in PUBLIC if not is_public_address(ip_address(a))] == []
    assert str(reached_ipv4(ip_address("64:ff9b::808:404"))) == "8.8.4.4"
    assert reached_ipv4(ip_address("2606:4700::1111")) is None and reached_ipv4(ip_address("8.8.8.8")) is None


@pytest.mark.parametrize("address", PRIVATE)
def test_no_block_path_takes_a_non_public_host_in_an_ipv6_spelling(address):
    text = str(ip_address(address))
    policy = SimpleNamespace(never_touch_addresses=[], max_actions_per_hour=20, max_actions_per_target_per_day=3)
    guards = re_.Guards(policy, {}, NOW, protected=set())
    assert "not a public address" in guards.check("block_address", text)
    with pytest.raises(FirewallError):
        NftablesFirewall().validate_target(text)
    with pytest.raises(BrokerError):
        _arguments("megalodon.firewall.block.plan", {"target": text, "duration_seconds": 60})
    with pytest.raises(ValueError):
        _root_helper()["act"]("apply", text)


def _root_helper():
    """The privileged helper's functions, without its last lines, which read its arguments and act."""
    source = ROOT_PROGRAM[:ROOT_PROGRAM.index("\ndef act(")] + "\n" + ROOT_PROGRAM[
        ROOT_PROGRAM.index("\ndef act("):].split("\n    if action not in", 1)[0] + "\n    return 'admitted'\n"
    names = {}
    exec(source, names)     # noqa: S102 - this repository's own reviewed source
    return names


def test_the_root_helper_still_takes_ordinary_public_addresses():
    act = _root_helper()["act"]
    assert act("apply", "8.8.8.8") == act("apply", "2606:4700::1111") == "admitted"


def test_what_protects_an_ipv4_host_protects_its_nat64_form():
    policy = SimpleNamespace(never_touch_addresses=["8.8.4.4"], max_actions_per_hour=20,
                             max_actions_per_target_per_day=3)
    guards = re_.Guards(policy, {}, NOW, protected={"1.1.1.1"}, internal=["172.40.0.0/24"])
    assert "gateway, DNS server" in guards.check("block_address", str(ip_address("64:ff9b::1.1.1.1")))
    assert "never_touch_addresses" in guards.check("block_address", str(ip_address("64:ff9b::8.8.4.4")))
    assert "internal_networks" in guards.check("block_address", str(ip_address("64:ff9b::172.40.0.9")))
    # On a NAT64 network this is how an outside host is reached, so it can still be blocked.
    assert guards.check("block_address", str(ip_address("64:ff9b::9.9.9.9"))) is None


@pytest.mark.parametrize("address", PRIVATE)
def test_nothing_shared_names_a_private_host_in_an_ipv6_spelling(address):
    assert misp_export._public(address) is None
    assert misp_sightings._public_indicator(address) is None
    event = {"Event": {"uuid": "00000000-0000-4000-8000-000000000001", "Tag": [{"name": "tlp:green"}], "Attribute": [
        {"uuid": "00000000-0000-4000-8000-000000000002", "type": "ip-dst", "value": address}]}}
    assert misp_share_guard.check(event)["share"] is False
    event["Event"]["Attribute"][0]["value"] = "8.8.8.8"
    assert misp_share_guard.check(event)["share"] is True


def test_an_export_names_the_ipv4_host_a_nat64_address_reaches():
    row = dict(rule_id="BEACONING", severity="HIGH", detected_at=NOW, src_ip="64:ff9b::10.0.0.5",
               dst_ip="64:ff9b::8.8.8.8", evidence={}, source_kind="live")
    document, summary = misp_export.build_event([row], now=NOW)
    assert [a["value"] for a in document["Event"]["Attribute"]] == ["8.8.8.8"]
    assert summary["internal_left_out"] == 1
