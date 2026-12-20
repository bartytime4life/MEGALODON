"""Beta posteriors of the operator's own finding reviews, per rule. All records are synthetic."""
from __future__ import annotations

import random

import pytest

from megalodon import rule_trust


def record(rule, state):
    return dict(facts=dict(rule=rule), finding=dict(review_state=state))


@pytest.mark.parametrize("a,b", [(1, 1), (3, 9), (10, 2), (1, 40)])
def test_beta_quantiles_match_sampling(a, b):
    rng = random.Random(7)
    draws = sorted(rng.betavariate(a, b) for _ in range(100_000))
    for p in (0.05, 0.5, 0.95):
        assert rule_trust.beta_quantile(p, a, b) == pytest.approx(draws[int(p * 100_000)], abs=0.006)


def test_the_uniform_prior_gives_laplace_and_an_equal_tailed_interval():
    assert rule_trust.beta_cdf(0.3, 1, 1) == pytest.approx(0.3)
    found = rule_trust.posterior(dict(incorrect=3, expected=5, investigate=2))
    assert found['reviewed'] == 10 and found['incorrect_share'] == pytest.approx(4 / 12, abs=1e-4)
    low, high = found['credible_interval']
    assert rule_trust.beta_cdf(low, 4, 8) == pytest.approx(0.05, abs=2e-4)
    assert rule_trust.beta_cdf(high, 4, 8) == pytest.approx(0.95, abs=2e-4)
    none = rule_trust.posterior(dict(investigate=20))
    assert none['incorrect_share'] < 0.05 and none['credible_interval'][0] < 0.01 < none['credible_interval'][1] < 0.14


def test_only_reviewed_findings_count_and_rules_are_kept_apart():
    records = ([record('PORT_SCAN', 'incorrect')] * 4 + [record('PORT_SCAN', 'expected')] * 2
               + [record('PORT_SCAN', 'unreviewed')] * 50 + [record('BEACONING', 'investigate')]
               + [record('NEW_DESTINATION_PORT', 'unreviewed')] + [record(None, 'incorrect')]
               + [dict(facts={}, finding={})])
    summary = rule_trust.summarize(records)
    assert list(summary) == ['PORT_SCAN', 'BEACONING']
    assert summary['PORT_SCAN']['reviewed'] == 6 and summary['PORT_SCAN']['incorrect'] == 4
    assert summary['BEACONING']['incorrect'] == 0 and summary['BEACONING']['investigate'] == 1


def test_at_most_64_rules_most_reviewed_first():
    records = [record(f'RULE_{n:03}', 'expected') for n in range(80) for _ in range(1 + n % 3)]
    summary = rule_trust.summarize(records)
    assert len(summary) == rule_trust.MAX_RULES
    assert {f'RULE_{n:03}' for n in range(80) if n % 3} <= set(summary), "every rule reviewed twice or more is kept"
