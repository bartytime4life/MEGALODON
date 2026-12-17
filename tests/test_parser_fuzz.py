"""Coverage-guided parser fuzzing (tools/parser_fuzz.py): the engine finds planted crashes and planted work blowups
(negative controls), every target's synthetic seeds and saved findings stay inside its contract, and a short seeded
campaign per target finds nothing. All inputs are synthetic and parsed in memory or in a private temporary file."""
from __future__ import annotations

from pathlib import Path
import struct
import sys

import pytest

TOOLS = Path(__file__).resolve().parents[1] / 'tools'
sys.path.insert(0, str(TOOLS))

import parser_fuzz as pf  # noqa: E402
from fuzz_targets import TARGETS  # noqa: E402

FINDINGS = Path(__file__).parent / 'fixtures' / 'parser-fuzz'
HERE = (str(Path(__file__).resolve()),)


# ------------------------------------------------------------------ negative controls: a planted bug is found

def _planted(data):
    """A tiny length-prefixed parser with two planted defects: a count it trusts, and an index it does not check."""
    if len(data) < 4 or data[:2] != b'PF':
        raise ValueError('no magic')
    count = struct.unpack_from('<H', data, 2)[0]
    total = 0
    for _ in range(count):          # planted: count is never checked against the input
        total += 1
        total += 1
        total += 1
    if count == 0x0102:
        return data[10**6]          # planted: an IndexError outside the ValueError contract
    return total


PLANTED = pf.Target('planted', _planted, (ValueError,), lambda: [b'PF\x02\x00rest'])


@pytest.mark.parametrize('monitoring', [True, False], ids=['sys.monitoring', 'settrace'])
def test_the_engine_finds_a_planted_crash_and_a_planted_work_blowup(monitoring):
    if monitoring and not hasattr(sys, 'monitoring'):
        pytest.skip('sys.monitoring needs Python 3.12')
    campaign = pf.Campaign(PLANTED, seed=3, budget=20_000, prefixes=HERE, monitoring=monitoring).run(1500)
    kinds = {(f.kind, f.error.split(':')[0]) for f in campaign.findings}
    assert ('crash', 'IndexError') in kinds
    assert ('work', 'more than 20,000 lines executed') in kinds
    crash = next(f for f in campaign.findings if f.kind == 'crash')
    assert crash.data[:4] == b'PF\x02\x01' and len(crash.data) == 4          # minimised to the bytes that matter
    assert len(campaign.seen) > 3


def test_coverage_counts_edges_only_in_the_watched_folders():
    outcome = pf.execute(PLANTED, b'PF\x03\x00', prefixes=HERE)
    assert outcome.kind is None and outcome.lines > 9 and outcome.edges
    assert pf.execute(PLANTED, b'PF\x03\x00', prefixes=('/nowhere/',)).lines == 0


def test_hit_counts_fall_into_afl_buckets():
    assert [pf.bucket(n) for n in (1, 2, 3, 5, 9, 20, 100, 1000)] == [1, 2, 3, 4, 5, 6, 7, 8]


def test_mutation_is_seeded_bounded_and_survives_an_empty_input():
    import random
    first = [pf.mutate(b'', random.Random(7), []) for _ in range(50)]
    second = [pf.mutate(b'', random.Random(7), []) for _ in range(50)]
    assert first == second and all(0 < len(d) <= pf.MAX_INPUT for d in first)


# ------------------------------------------------------------------ MEGALODON's parsers

@pytest.mark.parametrize('name', sorted(TARGETS))
def test_every_seed_parses_inside_its_contract(name):
    target = TARGETS[name]
    seeds = target.seeds()
    assert seeds
    for seed in seeds:
        pf.execute(target, seed)                    # the first run may load a cache (the public suffix list)
        outcome = pf.execute(target, seed)
        assert outcome.kind is None, outcome.error
        assert outcome.lines < 50_000


@pytest.mark.parametrize('path', sorted(FINDINGS.glob('*.bin')), ids=lambda p: p.stem)
def test_each_saved_finding_now_stays_inside_its_contract(path):
    """Each file was a crash or a work blowup the fuzzer (or review) found; its name starts with its target."""
    name = next(n for n in sorted(TARGETS, key=len, reverse=True) if path.stem.startswith(n + '-'))
    outcome = pf.execute(TARGETS[name], path.read_bytes())
    assert outcome.kind is None, outcome.error


@pytest.mark.parametrize('name', sorted(TARGETS))
def test_a_short_seeded_campaign_finds_nothing(name):
    campaign = pf.Campaign(TARGETS[name], seed=1).run(150, minimise_findings=False)
    assert campaign.findings == [], [f.error for f in campaign.findings]
    assert campaign.runs == 150


def test_the_command_line_lists_targets_and_replays_a_finding(capsys):
    assert pf.main(['--list']) == 0
    listed = capsys.readouterr().out
    assert all(name in listed for name in TARGETS)
    finding = FINDINGS / 'apk-manifest-zero-width-attributes.bin'
    assert pf.main(['--target', 'apk-manifest', '--replay', str(finding)]) == 0
    assert '"outcome": "ok"' in capsys.readouterr().out
