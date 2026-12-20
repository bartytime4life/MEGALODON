"""How often the operator's own reviews found a rule's findings wrong: a Beta posterior per rule.

Each reviewed finding is one of `expected` (real but benign), `investigate` (worth a look) or `incorrect` (the
finding is wrong). With a uniform Beta(1, 1) prior, `k` incorrect among `n` reviewed gives the posterior
Beta(1 + k, 1 + n - k) for the rule's share of incorrect findings: its mean is (k + 1) / (n + 2) (Laplace's rule of
succession) and the 90% equal-tailed credible interval comes from the regularized incomplete beta function. Only
the findings in the current scope count, so this describes this operator's reviews on this host, not the rule's
accuracy anywhere else, and an unreviewed finding says nothing.
"""
from __future__ import annotations

import math

STATES = ('expected', 'investigate', 'incorrect')
CREDIBLE = 0.90
MAX_RULES = 64


def _continued_fraction(a, b, x):
    """Lentz's method for the incomplete beta continued fraction (Numerical Recipes, betacf)."""
    tiny = 1e-300
    c, d = 1.0, 1.0 - (a + b) * x / (a + 1)
    d = 1 / (d if abs(d) > tiny else tiny)
    value = d
    for m in range(1, 300):
        for numerator in (m * (b - m) * x / ((a + 2 * m - 1) * (a + 2 * m)),
                          -(a + m) * (a + b + m) * x / ((a + 2 * m) * (a + 2 * m + 1))):
            d = 1 + numerator * d
            d = 1 / (d if abs(d) > tiny else tiny)
            c = 1 + numerator / c
            c = c if abs(c) > tiny else tiny
            value *= c * d
        if abs(c * d - 1) < 1e-14:
            break
    return value


def beta_cdf(x, a, b):
    """The regularized incomplete beta function I_x(a, b) for a, b > 0."""
    if x <= 0:
        return 0.0
    if x >= 1:
        return 1.0
    front = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log1p(-x))
    if x < (a + 1) / (a + b + 2):
        return front * _continued_fraction(a, b, x) / a
    return 1 - front * _continued_fraction(b, a, 1 - x) / b


def beta_quantile(p, a, b):
    """The x with I_x(a, b) = p, by bisection (the CDF is monotone), to 1e-10."""
    low, high = 0.0, 1.0
    for _ in range(60):
        middle = (low + high) / 2
        if beta_cdf(middle, a, b) < p:
            low = middle
        else:
            high = middle
    return (low + high) / 2


def posterior(counts):
    """dict(reviewed, expected, investigate, incorrect, incorrect_share, credible_interval) for one rule."""
    incorrect = counts.get('incorrect', 0)
    reviewed = sum(counts.get(state, 0) for state in STATES)
    a, b = 1 + incorrect, 1 + reviewed - incorrect
    tail = (1 - CREDIBLE) / 2
    return dict(reviewed=reviewed, **{state: counts.get(state, 0) for state in STATES},
                incorrect_share=round(a / (a + b), 4),
                credible_interval=[round(beta_quantile(tail, a, b), 4), round(beta_quantile(1 - tail, a, b), 4)])


def summarize(records):
    """{rule: posterior} over finding records (each with ['facts']['rule'] and ['finding']['review_state']), for the
    rules with at least one review, at most MAX_RULES of them (most reviewed first)."""
    counts = {}
    for record in records:
        rule = record.get('facts', {}).get('rule')
        state = record.get('finding', {}).get('review_state')
        if type(rule) is str and rule and state in STATES:
            tally = counts.setdefault(rule, {})
            tally[state] = tally.get(state, 0) + 1
    kept = sorted(counts, key=lambda rule: (-sum(counts[rule].values()), rule))[:MAX_RULES]
    return {rule: posterior(counts[rule]) for rule in kept}
