"""Action evidence cannot be borrowed through an incident or renewed by reading a backlog."""
from datetime import datetime, timedelta, timezone
from dataclasses import replace
import copy
import json

import pytest

from megalodon import campaign
from megalodon import response_engine as response
from megalodon import enforcement
from megalodon import response_support as support

NOW = datetime(2026, 12, 3, 18, tzinfo=timezone.utc)
A, B = "203.0.114.77", "203.0.114.78"


def signal(key, source, target=A, *, at=NOW, **entities):
    return response.Signal(key, source, "BEACONING", "MEDIUM",
                           at.isoformat() if isinstance(at, datetime) else at, "synthetic",
                           response._entities(address=[target], **entities))


def policy():
    return response.Policy("test-policy", (
        response.Playbook("test", frozenset({"BEACONING"}), "MEDIUM", ("block_address",),
                          require_corroboration=True),
    ), campaign=replace(campaign.Settings(), enabled=False))


def decide(signals, *, state=None, now=NOW, rules=None):
    state = {} if state is None else state
    rules = rules or policy()
    return response.decide(rules, state, signals, now,
                           guards=response.Guards(rules, state, now, protected=set()))


def block(decisions, key):
    return next(d for d in decisions if d["signal"]["key"] == key)["actions"][0]


def test_a_shared_program_does_not_lend_support_to_another_address():
    plans = decide([signal("host-a", "process_review", process=["/opt/client"]),
                    signal("network-b", "network", B, process=["/opt/client"])])
    assert block(plans, "network-b")["status"] == "refused"
    assert block(plans, "host-a")["status"] == "refused"


@pytest.mark.parametrize("at", [NOW - timedelta(hours=2), NOW + timedelta(seconds=1),
                                NOW.replace(tzinfo=None), "", "not-a-time"])
def test_event_time_cannot_be_replaced_by_decision_time(at):
    plans = decide([signal("host", "process_review", at=at), signal("network", "network", at=at)])
    assert all(d["actions"][0]["status"] == "refused" for d in plans)


@pytest.mark.parametrize("source", ["ingest", "campaign", "unknown"])
def test_imported_derived_and_unknown_sources_cannot_supply_corroboration(source):
    plans = decide([signal("other", source), signal("network", "network")])
    assert block(plans, "network")["status"] == "refused"


def test_two_host_checks_are_not_a_network_and_host_collection():
    plans = decide([signal("review", "process_review"), signal("login", "logins")])
    assert all(d["actions"][0]["status"] == "refused" for d in plans)


def test_incomplete_process_review_is_visible_but_cannot_corroborate():
    [host] = response.process_signals(dict(reviewed_at=NOW.isoformat(), gaps=["socket table unreadable"],
        programs=[dict(executable="/opt/client", program="client", flags=["STDIO_SHELL_ON_NETWORK"],
                       remotes=[f"{A}:443"])]))
    plans = decide([host, signal("network", "network")])
    assert block(plans, "network")["status"] == "refused"


def test_a_fresh_network_observation_does_not_refresh_old_host_support():
    state = {}
    decide([signal("host", "process_review")], state=state)
    plans = decide([signal("network", "network", at=NOW + timedelta(minutes=31))],
                   state=state, now=NOW + timedelta(minutes=31))
    assert block(plans, "network")["status"] == "refused"


def test_legacy_incident_source_counts_are_not_action_support():
    state = {"incidents": [dict(id="legacy", opened_at=NOW.isoformat(), last_seen=NOW.isoformat(),
             entities=[f"address:{A}"], sources=["network", "process_review"], signals=["old"])]}
    plans = decide([signal("network", "network")], state=state)
    assert block(plans, "network")["status"] == "refused"


def test_fresh_direct_support_survives_another_pass_and_state_serialization():
    state = {}
    decide([signal("host", "process_review")], state=state)
    state = json.loads(json.dumps(state))
    plans = decide([signal("network", "network", at=NOW + timedelta(minutes=1))],
                   state=state, now=NOW + timedelta(minutes=1))
    assert block(plans, "network")["status"] == "would_apply"


def test_ipv4_mapped_addresses_have_one_direct_target_identity():
    plans = decide([signal("host", "process_review", "::ffff:203.0.114.77"),
                    signal("network", "network")])
    assert block(plans, "network")["status"] == "would_apply"


def test_support_uses_event_time_and_the_configured_exact_age_boundary():
    rules = replace(policy(), max_observation_age_minutes=2)
    at = NOW - timedelta(minutes=2)
    plans = decide([signal("host", "process_review", at=at), signal("network", "network", at=at)], rules=rules)
    proof = block(plans, "network")["support"]
    assert support.refusal(proof, "block_address", A, NOW, timedelta(minutes=2)) is None
    assert support.refusal(proof, "block_address", A, NOW + timedelta(microseconds=1),
                           timedelta(minutes=2)) is not None


def test_a_source_gap_invalidates_its_retained_support_without_hiding_incidents():
    state, rules = {}, policy()
    decide([signal("host", "process_review")], state=state)
    plans = response.decide(rules, state, [signal("network", "network")], NOW,
        guards=response.Guards(rules, state, NOW, protected=set()), incomplete_sources={"process_review"})
    assert block(plans, "network")["status"] == "refused"
    assert state["incidents"], "investigation context is preserved"


def test_a_policy_change_does_not_promote_support_from_its_predecessor():
    state = {}
    decide([signal("host", "process_review")], state=state)
    plans = decide([signal("network", "network")], state=state, rules=replace(policy(), digest="new-policy"))
    assert block(plans, "network")["status"] == "refused"


def test_support_is_bounded_and_does_not_cross_namespace_or_process_instance(monkeypatch):
    monkeypatch.setattr(support, "MAX_TARGETS", 8)
    state = {}
    decide([signal(f"net-{n}", "network", f"203.0.114.{n}") for n in range(1, 30)], state=state)
    assert len(state["target_support"]) == 8
    for kind, first, second in [("namespace_address", f"{A}@net:[123]", f"{A}@net:[124]"),
                                 ("process_id", "100@123:/opt/client", "100@124:/opt/client")]:
        records = [signal("network", "network", **{kind: [first]}),
                   signal("host", "process_review", **{kind: [second]})]
        index = support.remember({}, records, NOW, timedelta(minutes=10), "policy")
        action = "block_address" if kind == "namespace_address" else "suspend_process"
        assert support.refusal(support.proof(index, action, first), action, first, NOW,
                               timedelta(minutes=10)) is not None


@pytest.mark.parametrize("change", ["missing", "legacy", "different_target", "duplicate_key", "host_twice",
                                    "old_support", "future_support", "naive_support", "incomplete_support",
                                    "unknown_source", "wrong_entity", "malformed"])
def test_enforcement_revalidates_proof_even_when_the_decision_is_new(tmp_path, change):
    response_policy = tmp_path / "response.toml"
    response.write_default_policy(response_policy)
    rules = response.load_policy(response_policy)
    playbook = next(p for p in rules.playbooks if p.require_corroboration)
    rules = replace(rules, playbooks=(replace(playbook, rules=frozenset({"BEACONING"}),
                                              min_severity="MEDIUM", actions=("block_address",)),))
    state = {}
    [decision, _] = decide([signal("network", "network"), signal("host", "process_review")], rules=rules)
    plan = decision["actions"][0]
    assert plan["status"] == "would_apply"
    proof = plan["support"]
    if change == "missing":
        del plan["support"]
    elif change == "legacy":
        decision["schema"] = "megalodon-response-decision-v1"
    elif change == "different_target":
        plan["target"] = B
    elif change == "duplicate_key":
        proof["observations"][1]["key"] = proof["observations"][0]["key"]
    elif change == "host_twice":
        proof["observations"][0]["source"] = "egress"
    elif change in ("old_support", "future_support", "naive_support"):
        at = (NOW - timedelta(minutes=11) if change == "old_support" else
              NOW + timedelta(seconds=1) if change == "future_support" else NOW.replace(tzinfo=None))
        proof["observations"][1]["observed_at"] = at.isoformat()
    elif change == "incomplete_support":
        proof["observations"][1]["complete"] = False
    elif change == "unknown_source":
        proof["observations"][1]["source"] = "third-party"
    elif change == "wrong_entity":
        proof["observations"][1]["entity"] = "peer"
    elif change == "malformed":
        proof["observations"][1] = None
    assert enforcement._support_refusal(decision, plan, rules, NOW, timedelta(minutes=10)) is not None
    assert state == {}, "checking a decision neither collects nor acts"


def test_valid_enforcement_support_is_rechecked_as_it_expires():
    rules = policy()
    decision = decide([signal("network", "network"), signal("host", "process_review")])[0]
    plan = decision["actions"][0]
    assert enforcement._support_refusal(decision, plan, rules, NOW, timedelta(minutes=10)) is None
    assert enforcement._support_refusal(decision, plan, rules, NOW + timedelta(minutes=11),
                                        timedelta(minutes=10)) is not None
    changed = copy.deepcopy(plan)
    changed["support"]["observations"][1]["target"] = B
    assert enforcement._support_refusal(decision, changed, rules, NOW, timedelta(minutes=10)) is not None


def test_stale_findings_still_allow_evidence_and_notices():
    rules = replace(policy(), playbooks=(response.Playbook("test", frozenset({"BEACONING"}), "MEDIUM",
                                                          ("collect_evidence", "notify", "block_address")),))
    [decision] = decide([signal("old", "network", at=NOW - timedelta(days=1))], rules=rules)
    assert [a["status"] for a in decision["actions"]] == ["would_apply", "would_apply", "refused"]


@pytest.mark.parametrize("case", ["fresh", "legacy", "missing", "old_support", "old_trigger", "wrong_target"])
def test_executor_is_called_only_for_current_target_specific_support(tmp_path, case):
    response_policy, policy_path = tmp_path / "response.toml", tmp_path / "enforce.toml"
    ledger, state_path = tmp_path / "ledger.jsonl", tmp_path / "state.json"
    response.write_default_policy(response_policy)
    enforcement.init(policy_path, response_policy=response_policy)
    text = policy_path.read_text().replace('enabled = false', 'enabled = true')
    text = text.replace('actions = []', 'actions = ["block_address"]')
    text = text.replace('playbooks = []', 'playbooks = ["command-and-control-or-exfiltration"]')
    policy_path.write_text(text)
    network = replace(signal("network", "network"), rule_id="IOC_MATCH", severity="HIGH")
    host = replace(signal("host", "process_review"), rule_id="STDIO_SHELL_ON_NETWORK", severity="HIGH")
    response.run(policy_path=response_policy, ledger=ledger, state_path=state_path, now=NOW,
                 signals=[network, host], protected=set())
    decisions = [json.loads(line) for line in ledger.read_text().splitlines()]
    decision = next(d for d in decisions if d["signal"]["key"] == "network")
    plan = next(p for p in decision["actions"] if p["action"] == "block_address")
    assert plan["status"] == "would_apply"
    if case == "legacy":
        decision["schema"] = "megalodon-response-decision-v1"
    elif case == "missing":
        del plan["support"]
    elif case == "old_support":
        plan["support"]["observations"][1]["observed_at"] = (NOW - timedelta(minutes=11)).isoformat()
    elif case == "old_trigger":
        decision["signal"]["observed_at"] = (NOW - timedelta(minutes=11)).isoformat()
    elif case == "wrong_target":
        plan["target"] = B
    ledger.write_text(''.join(json.dumps(d) + '\n' for d in decisions))
    calls = []

    class Recorder:
        def block_address(self, target, decision):
            calls.append(target)
            return {"synthetic": True}

    result = enforcement.run(policy_path=policy_path, response_policy=response_policy, ledger=ledger,
        journal=tmp_path / "journal.jsonl", state_path=tmp_path / "enforced-state.json", now=NOW,
        protected=set(), executor=Recorder())
    assert calls == ([A] if case == "fresh" else [])
    assert bool(result["applied"]) is (case == "fresh")


@pytest.mark.parametrize('gap', ['', 'process_review: unreadable table', 'process_allow: unsafe file'])
def test_collection_gaps_remain_visible_and_decisions_use_the_end_of_collection(tmp_path, monkeypatch, gap):
    response_policy = tmp_path / 'policy.toml'
    response.write_default_policy(response_policy)
    moments = iter((NOW, NOW + timedelta(seconds=5)))
    monkeypatch.setattr(response, '_now', lambda: next(moments))
    signals = [replace(signal('network', 'network', at=NOW + timedelta(seconds=3)),
                       rule_id='IOC_MATCH', severity='HIGH'),
               replace(signal('host', 'process_review', at=NOW + timedelta(seconds=3)),
                       rule_id='IOC_MATCH', severity='HIGH')]
    monkeypatch.setattr(response, 'collect', lambda *args, **kw: (signals, [gap] if gap else []))
    ledger = tmp_path / 'ledger.jsonl'
    response.run(policy_path=response_policy, ledger=ledger, state_path=tmp_path / 'state.json', protected=set())
    decisions = [json.loads(line) for line in ledger.read_text().splitlines()]
    host = next(d for d in decisions if d['signal']['key'] == 'host')
    assert host['signal']['collection_complete'] is (not gap)
    plan = next(p for p in decisions[0]['actions'] if p['action'] == 'block_address')
    assert plan['status'] == ('refused' if gap else 'would_apply')


@pytest.mark.parametrize('value', [-1, 0, 1441, True, 1.5, 'ten'])
def test_observation_age_policy_rejects_invalid_values(tmp_path, value):
    path = tmp_path / 'policy.toml'
    response.write_default_policy(path)
    path.write_text(path.read_text().replace('max_observation_age_minutes = 10',
                                            'max_observation_age_minutes = ' + json.dumps(value)))
    with pytest.raises(response.ResponseError, match='max_observation_age_minutes'):
        response.load_policy(path)


def test_an_older_policy_uses_the_explicit_freshness_default(tmp_path):
    path = tmp_path / 'policy.toml'
    response.write_default_policy(path)
    path.write_text(path.read_text().replace('max_observation_age_minutes = 10\n', ''))
    assert response.load_policy(path).max_observation_age_minutes == 10


def test_ingestion_never_substitutes_receipt_time_for_an_undated_finding():
    [finding], refused = response.ingest_signals([json.dumps(dict(rule_id='BEACONING', severity='MEDIUM',
                                                               src_ip=A))], NOW)
    assert refused == 0 and finding.observed_at == ''
    rules = replace(policy(), playbooks=(replace(policy().playbooks[0], require_corroboration=False),))
    assert block(decide([finding], rules=rules), finding.key)['status'] == 'refused'


@pytest.mark.parametrize('at', ['', 'invalid', NOW.replace(tzinfo=None), NOW + timedelta(seconds=1)])
def test_unknown_or_future_times_cannot_gain_freshness_through_a_campaign(at):
    rules = replace(policy(), campaign=campaign.Settings(min_attempts=2, min_kinds=2, broad_kinds=2),
        playbooks=(response.Playbook('campaign', frozenset({campaign.RULE_ID}), 'HIGH', ('block_address',)),))
    findings = [signal('one', 'ingest', at=at),
                replace(signal('two', 'ingest', at=at), rule_id='BRUTE_FORCE')]
    assert decide(findings, rules=rules) == []


def test_unqualified_legacy_campaign_accumulation_starts_fresh_without_changing_history():
    state = dict(campaigns={A: dict(attempts=[[NOW.isoformat(), 'PORT_SCAN', 'network', 'old'],
                                            [NOW.isoformat(), 'BRUTE_FORCE', 'network', 'older']],
                                   raised_at=None, raised_severity=None, raised_lured=False)},
                 incidents=[{'id': 'kept-history'}])
    settings = campaign.Settings(min_attempts=2, min_kinds=2, broad_kinds=2)
    assert campaign.observe(state, [signal('new', 'network')], NOW, settings, response._campaign_signal) == []
    assert state['incidents'] == [{'id': 'kept-history'}]
    assert state['campaign_time_basis'] == campaign.EVENT_TIME_SCHEMA
    later = NOW + timedelta(seconds=1)
    finding = replace(signal('next', 'network', at=later), rule_id='BRUTE_FORCE')
    assert len(campaign.observe(state, [finding], later, settings, response._campaign_signal)) == 1
