"""Every rule names the check that would show its usual innocent explanation is the right one."""
import json

from megalodon import rule_catalog
from megalodon.dashboard_defense_matrix import RULED_OUT_BY as matrix_text
from megalodon.threat_detector import registry_document


def test_every_rule_has_one_concrete_rule_out_check():
    rules = {r.rule_id for r in rule_catalog.RULES}
    assert set(rule_catalog.RULED_OUT_BY) == rules
    for rule, text in rule_catalog.RULED_OUT_BY.items():
        assert 40 <= len(text) <= 240 and text.endswith('.') and text.isprintable(), rule
        # A check, not a verdict: no wording that claims an attack or clears the host.
        assert not any(w in text.lower() for w in ('malicious', 'attack', 'safe', 'proves', 'compromise')), rule


def test_the_check_reaches_the_browser_catalog_the_registry_and_the_matrix():
    constants = json.loads(rule_catalog.browser_constants())
    assert constants['ruled_out_by'] == rule_catalog.RULED_OUT_BY
    registry = {r['rule_id']: r['ruled_out_by'] for r in registry_document()['rules']}
    assert registry == {k: v for k, v in rule_catalog.RULED_OUT_BY.items() if k in rule_catalog.THREAT_RULE_IDS}
    assert matrix_text is rule_catalog.RULED_OUT_BY
