"""Exact share boundaries and source-qualified history selection."""
from copy import deepcopy
from fractions import Fraction
import math
from random import Random

import pytest

from megalodon.evidence_storage import utc
from megalodon.security_patterns import (PEER_SKETCH, analyze_hour, changepoint_run_lengths, holt_winters_forecast,
                                        inventory_hour, peer_sketch,
                                        volume_shift)

START = 1_792_080_000
SEGMENT = 'a' * 32


def compact_rows(tcp=50, total=100, *, device='192.0.2.1', service=False):
    rows = []
    for index, (protocol, count) in enumerate((('TCP', tcp), ('UDP', total - tcp))):
        if not count:
            continue
        rows.append(dict(id=f'{SEGMENT}:{index+1}', observed_at=utc(START),
            category='packet_rollups', source='packet-conversation-summary',
            data=dict(kind='conversation_v1', src_ip=device, dst_ip='198.51.100.1',
                src_port=40000, dst_port=443, protocol='TCP' if service else protocol,
                app_proto=protocol.lower() if service else 'transport', interface='fixture0', packet_count=count,
                first_at=utc(START), last_at=utc(START+3500))))
    return rows


def history(tcp=50, total=100, *, device='192.0.2.1', service=False):
    base, _, gaps = analyze_hour(compact_rows(tcp, total, device=device, service=service), START, START+3600, [])
    assert not gaps and len(base) == 1 and base[0]['eligible']
    return [dict(deepcopy(base[0]), start=START-hour*3600, end=START-(hour-1)*3600)
            for hour in range(1, 25)]


def shifts(current, previous):
    _, checks, gaps = analyze_hour(current, START, START+3600, previous)
    assert not gaps
    return [check for check in checks if check['rule'] in {'PROTOCOL_SHIFT', 'SERVICE_SHIFT'}]


@pytest.mark.parametrize('service', [False, True])
@pytest.mark.parametrize('tcp,total,prior_tcp,prior_total,expected', [
    (4996, 10000, 30, 100, False),  # +19.96 points must not round into admission.
    (5004, 10000, 70, 100, False),  # -19.96 points has the same exact boundary.
    (50, 100, 30, 100, True),
    (50, 100, 70, 100, True),
    (5001, 10000, 30, 100, True),
    (6005, 10000, 40, 100, True),  # Exact display ties round half to even.
    (6015, 10000, 40, 100, True),
    (3995, 10000, 60, 100, True),
    (3*2**50-1, 5*2**50, 40, 100, False),
    (3*2**50, 5*2**50, 40, 100, True),
])
def test_shift_admission_uses_the_unrounded_fraction(service, tcp, total, prior_tcp, prior_total, expected):
    exact = 100 * (Fraction(tcp, total) - Fraction(prior_tcp, prior_total))
    assert (abs(exact) >= 20) is expected
    result = shifts(compact_rows(tcp, total, service=service), history(prior_tcp, prior_total, service=service))
    assert bool(result) is expected
    for finding in result:
        assert finding['facts']['share_change_points'] in (float(round(exact, 1)), float(round(-exact, 1)))
        assert finding['facts']['eligible_hours'] == 24
        assert finding['action_status'] == 'not_attempted'


def test_fraction_oracle_for_seeded_large_count_comparisons():
    random = Random(20261111)
    for _ in range(60):
        total = random.randrange(100, 2**53)
        tcp = random.randrange(5, total-5)
        prior_total = random.randrange(100, 2**53)
        prior_tcp = random.randrange(5, prior_total-5)
        exact = 100 * (Fraction(tcp, total) - Fraction(prior_tcp, prior_total))
        result = shifts(compact_rows(tcp, total), history(prior_tcp, prior_total))
        assert bool(result) == (abs(exact) >= 20)
        assert {check['facts']['share_change_points'] for check in result} == (
            {float(round(exact, 1)), float(round(-exact, 1))} if abs(exact) >= 20 else set())


def test_comparison_history_is_partitioned_once_per_hour():
    class Counted(dict):
        key_reads = 0

        def get(self, key, default=None):
            if key == 'key':
                type(self).key_reads += 1
            return super().get(key, default)

    current, previous = [], []
    for index in range(8):
        device = f'192.0.2.{index+1}'
        current.extend(compact_rows(device=device))
        previous.extend(Counted(row) for row in history(device=device))
    base, checks, gaps = analyze_hour(current, START, START+3600, previous)
    assert len(base) == 8 and not checks and not gaps
    assert Counted.key_reads <= len(previous), 'history selection must not rescan every baseline for every group'


def test_history_keeps_eligibility_window_exact_copies_and_source_dependencies():
    previous = history()
    previous.extend([deepcopy(previous[0]),
        dict(deepcopy(previous[0]), start=START),
        dict(deepcopy(previous[0]), start=START-7*86400-1)])
    result = shifts(compact_rows(75), previous)
    assert len(result) == 2
    assert {finding['facts']['eligible_hours'] for finding in result} == {24}
    assert {finding['source_start'] for finding in result} == {utc(START-24*3600)}
    assert all(finding['source_segments'] == [SEGMENT] for finding in result)
    for position, value in enumerate(('192.0.2.2', 'other0', 'other sensor', 'flow')):
        incompatible = deepcopy(previous)
        for baseline in incompatible:
            baseline['key'][position] = value
        assert not shifts(compact_rows(75), incompatible)


@pytest.mark.parametrize('field,value', [
    ('protocols', {'TCP': 90, 'UDP': 10}),
    ('eligible', False),
    ('source_segments', ['b'*32]),
])
def test_conflicting_history_is_excluded_independent_of_arrival_order(field, value):
    previous = history()
    conflict = dict(deepcopy(previous[0]), **{field:value})
    for ordered in (previous+[conflict], [conflict]+previous, list(reversed(previous+[conflict]))):
        _, checks, gaps = analyze_hour(compact_rows(75), START, START+3600, ordered)
        assert not checks, '23 unambiguous eligible hours cannot train a comparison'
        assert gaps == ['Conflicting comparison-hour copies were excluded from learning.']
    # A 25th unambiguous hour restores the minimum, with no dependency on the
    # contradictory copies and no replay-order choice of the traffic mix.
    extra = dict(deepcopy(previous[-1]), start=START-25*3600, end=START-24*3600)
    outcomes=[]
    for ordered in (previous+[conflict,extra], [extra,conflict]+previous):
        _, checks, gaps = analyze_hour(compact_rows(75), START, START+3600, ordered)
        outcomes.append(checks)
        assert len(checks)==2
        assert all(c['facts']['eligible_hours']==24 for c in checks)
        assert all(c['source_segments']==[SEGMENT] and c['action_status']=='not_attempted' for c in checks)
        assert all(gaps[0] in c['missing_information'] for c in checks)
    assert outcomes[0]==outcomes[1]


def test_inventory_uses_the_latest_prior_within_its_own_two_hour_window():
    row = dict(id=f'{SEGMENT}:1', observed_at=utc(START), category='network', source='fixture-inventory',
        data=dict(node=dict(ip='192.0.2.1', interface='fixture0', services=[dict(name='tls')])))
    base, _ = inventory_hour([row], START, START+3600, [])
    older = dict(deepcopy(base[0]), start=START-7200)
    older['devices']['192.0.2.1']['services'] = []
    latest = dict(deepcopy(base[0]), start=START-3600)
    _, changes = inventory_hour([row], START, START+3600, [older, latest])
    assert not changes
    _, changes = inventory_hour([row], START, START+3600, [older])
    assert changes[0]['facts']['previous_services'] == []
    _, changes = inventory_hour([row], START, START+3600, [dict(older, start=START-7201)])
    assert not changes


def test_traffic_window_includes_seven_days_but_excludes_the_current_hour():
    previous = history()
    previous[0]['start'] = START-7*86400
    result = shifts(compact_rows(75), previous)
    assert len(result) == 2 and all(check['source_start'] == utc(START-7*86400) for check in result)
    previous[0]['start'] = START
    assert not shifts(compact_rows(75), previous), '23 completed hours cannot train a comparison'


def test_tuple_and_malformed_keys_do_not_become_compatible_by_indexing():
    for key in [tuple(history()[0]['key']), ['192.0.2.1'], [{'address': '192.0.2.1'}]*4]:
        previous = history()
        for baseline in previous:
            baseline['key'] = key
        assert not shifts(compact_rows(75), previous)


def test_inventory_preserves_an_explicit_null_interface_key():
    row = dict(id=f'{SEGMENT}:1', observed_at=utc(START), category='network', source='fixture-inventory',
        data=dict(node=dict(ip='192.0.2.1', interface=None, services=[])))
    base, _ = inventory_hour([row], START, START+3600, [])
    previous = dict(deepcopy(base[0]), start=START-3600)
    row['data']['node']['services'] = [dict(name='tls')]
    _, changes = inventory_hour([row], START, START+3600, [previous])
    assert len(changes) == 1
    assert changes[0]['facts']['change'] == 'Observed service labels changed'


def test_inventory_changes_stop_at_32_in_all_and_every_interface_still_gets_its_baseline():
    def row(address, iface):
        return dict(id=f'{SEGMENT}:1', observed_at=utc(START), category='network', source='fixture-inventory',
                    data=dict(node=dict(ip=address, interface=iface, services=[])))
    base, _ = inventory_hour([row('192.168.9.1', f'eth{n}') for n in range(3)], START-3600, START, [])
    rows = [row(f'192.168.{n}.{i+2}', f'eth{n}') for n in range(3) for i in range(40)]
    baselines, changes = inventory_hour(rows, START, START+3600, base)
    assert len(changes) == 32 and len(baselines) == 3


@pytest.mark.parametrize('tcp,total,prior_tcp,prior_total,expected', [
    (9, 20, 25, 100, False),     # 20 points, but 9 of 20 is within chance of a 25 % share
    (14, 20, 25, 100, True),     # 45 points from 20 records passes the score test
    (16, 40, 20, 100, False),    # 20 points from 40 records: (16-8)^2 = 64 <= 10.83*40*0.2*0.8 = 69.3
    (17, 40, 20, 100, True),     # 22.5 points: 81 > 69.3
    (45, 100, 25, 100, True),    # from about 68 records up, every 20-point change passes
])
def test_small_hours_need_a_significant_share_change(tcp, total, prior_tcp, prior_total, expected):
    result = shifts(compact_rows(tcp, total), history(prior_tcp, prior_total))
    assert bool(result) is expected
    # The exact score-test oracle, in rationals.
    p, n = Fraction(prior_tcp, prior_total), total
    score = (Fraction(tcp) - n * p) ** 2 > Fraction(1083, 100) * n * p * (1 - p)
    points = 100 * abs(Fraction(tcp, total) - p) >= 20
    assert expected is (score and points)


def volume(current, learned):
    """Spike candidates for `current` records against 24 learned hours with the given counts."""
    previous = []
    for hour, count in enumerate(learned, start=1):
        base, _, _ = analyze_hour(compact_rows(count // 2, count), START, START + 3600, [])
        previous.append(dict(deepcopy(base[0]), start=START - hour * 3600, end=START - (hour - 1) * 3600))
    _, checks, gaps = analyze_hour(compact_rows(current // 2, current), START, START + 3600, previous)
    assert not gaps
    return [check for check in checks if check['rule'] == 'VOLUME_SPIKE']


def test_an_hour_busier_than_every_learned_hour_and_three_times_typical_is_a_spike():
    learned = [100 + 10 * (hour % 6) for hour in range(24)]       # 100 to 150, median 120
    spike, = volume(400, learned)
    assert spike['facts'] == dict(observations=400, typical_hour=120, busiest_learned_hour=150,
                                  times_typical=3.3, eligible_hours=24)
    assert spike['workflow'] == 'device_changes' and spike['action_status'] == 'not_attempted'
    assert volume(359, learned) == []                               # under three times the median
    assert volume(450, learned[:-1] + [500]) == []                  # one learned hour was busier still
    assert volume(360, learned) != []                               # exactly three times is admitted


def test_a_spike_needs_24_learned_hours():
    base, _, _ = analyze_hour(compact_rows(50, 100), START, START + 3600, [])
    few = [dict(deepcopy(base[0]), start=START - hour * 3600, end=START - (hour - 1) * 3600) for hour in range(1, 24)]
    _, checks, _ = analyze_hour(compact_rows(500, 1000), START, START + 3600, few)
    assert 'VOLUME_SPIKE' not in {check['rule'] for check in checks}


def test_benjamini_hochberg_cutoff():
    from megalodon.security_patterns import fdr_cutoff
    assert fdr_cutoff([0.01, 0.04, 0.03, 0.5], 0.05) == 0.01       # limits .0125, .025, .0375, .05
    assert fdr_cutoff([0.001, 0.008, 0.031, 0.039, 0.9], 0.05) == 0.039   # step-up: 0.031 > 0.03 is still kept
    assert fdr_cutoff([0.2, 0.3], 0.05) == -1.0
    assert fdr_cutoff([0.0005], 0.05) == 0.0005                     # one test: q itself


def many_devices(shifted):
    """120 devices whose share holds steady, plus `shifted`: {device: (tcp, total, prior_tcp, prior_total)}."""
    current, previous = [], []
    steady = [f'192.0.2.{n}' for n in range(1, 121 - len(shifted))]
    for device in steady:
        current += compact_rows(50, 100, device=device)
        previous += history(50, 100, device=device)
    for device, (tcp, total, prior_tcp, prior_total) in shifted.items():
        current += compact_rows(tcp, total, device=device)
        previous += history(prior_tcp, prior_total, device=device)
    _, checks, gaps = analyze_hour(current, START, START + 3600, previous)
    return [c['device'] for c in checks if c['rule'] == 'PROTOCOL_SHIFT'], gaps


def test_a_borderline_shift_among_hundreds_of_share_tests_is_held_to_the_false_discovery_rate():
    # 17 of 40 against a 20 % share passes its own score test (p ~ 0.0004), alone.
    assert shifts(compact_rows(17, 40), history(20, 100))
    # Among 120 devices (360 share tests) it does not: BH needs p <= 2 * 0.05 / 360 for its two labels.
    kept, gaps = many_devices({'198.18.0.1': (17, 40, 20, 100)})
    assert kept == [] and any('false discovery rate' in gap for gap in gaps)
    # A strong shift (p ~ 4e-6) stays. It also lifts the borderline one, BH being step-up: with two real changes
    # among 360 tests, the borderline p ~ 0.0004 is under 3 * 0.05 / 360.
    kept, gaps = many_devices({'198.18.0.2': (45, 100, 25, 100)})
    assert kept == ['198.18.0.2', '198.18.0.2'] and gaps == []
    kept, _gaps = many_devices({'198.18.0.1': (17, 40, 20, 100), '198.18.0.2': (45, 100, 25, 100)})
    assert sorted(set(kept)) == ['198.18.0.1', '198.18.0.2']


def new_ports(extra_hours):
    """A device that learned port 443 for 24 hours; `extra_hours` of them also had a port no other hour had."""
    learned = history(100, 100)
    for n in range(extra_hours):
        learned[n]['ports'] = dict(learned[n]['ports'], **{f'TCP:{9000+n}': 3})
    current = compact_rows(100, 100)
    current[0]['data'] = dict(current[0]['data'], dst_port=8443)
    _, checks, gaps = analyze_hour(current, START, START+3600, learned)
    return [c for c in checks if c['rule'] == 'NEW_DESTINATION_PORT'], gaps


def test_a_new_port_is_reported_where_learned_hours_rarely_bring_one():
    found, gaps = new_ports(0)
    assert [(c['facts']['port'], c['facts']['ports_in_one_hour'], c['facts']['new_ports_per_hour'])
            for c in found] == [(8443, 0, 0.0)]
    assert not gaps
    # One hour in 24 with its own port: Q1 / T = 1/24, about 4%, still below the 5% turnover.
    found, gaps = new_ports(1)
    assert [(c['facts']['ports_in_one_hour'], c['facts']['new_ports_per_hour']) for c in found] == [(1, 0.0417)]
    assert not gaps


def test_a_new_port_in_a_device_with_ordinary_port_turnover_is_left_out_with_a_gap():
    # Two hours in 24 each brought a port no other hour had: Q1 / T = 1/12, so a new port is ordinary here.
    found, gaps = new_ports(2)
    assert found == []
    assert any(gap.startswith('1 new destination ports were left out') for gap in gaps)


def daily_week(level=lambda hour: 300, hours=168):
    """A learned week whose hourly record count follows `level(hour of day)` with small seeded noise."""
    template = history(50, 100)[0]
    random = Random(20261220)
    learned = []
    for n in range(1, hours + 1):
        begin = START - n * 3600
        sample = dict(deepcopy(template), start=begin, end=begin + 3600)
        sample['count'] = max(1, round(level((begin // 3600) % 24) + random.gauss(0, 10)))
        learned.append(sample)
    return learned


def drops(current_total, learned):
    _, checks, _ = analyze_hour(compact_rows(current_total // 2, current_total), START, START + 3600, learned)
    return [c for c in checks if c['rule'] == 'VOLUME_DROP']


def peak_at_this_hour(hour):
    return 200 + 150 * math.cos(2 * math.pi * (hour - (START // 3600) % 24) / 24)


def test_holt_winters_forecasts_the_hour_of_day():
    learned = {p['start']: p['count'] for p in daily_week(peak_at_this_hour)}
    expected, scale, residuals = holt_winters_forecast(learned, START)
    assert abs(expected - 350) < 25 and 5 < scale < 25 and residuals == 144
    flat = {START - 3600 * n: 100 for n in range(1, 169)}
    assert holt_winters_forecast(flat, START) == (pytest.approx(100), 1.0, 144)
    assert holt_winters_forecast({START - 3600 * n: 100 for n in range(1, 40)}, START) is None, "under two days"


def test_a_quiet_hour_at_the_busy_time_of_day_is_a_drop():
    learned = daily_week(peak_at_this_hour)
    found = drops(40, learned)
    assert len(found) == 1
    facts = found[0]['facts']
    assert facts['observations'] == 40 and abs(facts['seasonal_forecast'] - 350) < 25
    assert facts['eligible_hours'] == 168 and facts['forecast_residuals'] == 144
    # The same count at the quiet time of day is ordinary.
    assert drops(40, daily_week(lambda hour: 200 - 150 * math.cos(
        2 * math.pi * (hour - (START // 3600) % 24) / 24))) == []
    assert drops(250, learned) == [], "a dip within the residual scale and above a third of the forecast"


def test_a_drop_needs_three_learned_days_and_a_forecast_worth_comparing():
    assert drops(40, daily_week(peak_at_this_hour, hours=71)) == []
    assert drops(5, daily_week(lambda hour: 20)) == [], "forecast below 30 records"


def shifted_week(ratio, recent, hours=168):
    """daily_week(peak_at_this_hour), with the `recent` newest learned hours at `ratio` times their level."""
    learned = daily_week(peak_at_this_hour, hours)
    for sample in learned:
        if START - sample['start'] <= recent * 3600:
            sample['count'] = round(sample['count'] * ratio)
    return learned


def level_shifts(current_total, learned):
    _, checks, _ = analyze_hour(compact_rows(current_total // 2, current_total), START, START + 3600, learned)
    return [c for c in checks if c['rule'] == 'VOLUME_SHIFT']


def test_changepoint_run_lengths_find_a_step():
    weights = changepoint_run_lengths([0.0, 0.05, -0.05] * 30 + [1.0, 1.05, 0.95, 1.0, 1.02, 0.98, 1.0, 1.01])
    assert max(range(len(weights)), key=weights.__getitem__) == 8 and sum(weights) == pytest.approx(1)
    steady = changepoint_run_lengths([0.0, 0.05, -0.05] * 30)
    assert max(range(len(steady)), key=steady.__getitem__) == 90


def test_a_lasting_rise_is_reported_once_the_first_hour_it_qualifies():
    # Five learned hours and this one at 2.5 times the daily cycle: a six-hour run.
    [found] = level_shifts(875, shifted_week(2.5, 5))
    facts = found['facts']
    assert facts['direction'] == 'up' and 2.2 <= facts['level_ratio'] <= 2.8 and facts['run_hours'] == 6
    assert facts['run_started'] == utc(START - 5 * 3600) and facts['learned_hours_compared'] == 168
    assert facts['eligible_hours'] == 168
    assert level_shifts(875, shifted_week(2.5, 6)) == [], "the hour before already qualified"
    assert level_shifts(875, shifted_week(2.5, 3)) == [], "a run of four hours is too short"


def test_a_lasting_fall_is_a_downward_shift():
    [found] = level_shifts(140, shifted_week(0.4, 6))
    assert found['facts']['direction'] == 'down' and found['facts']['level_ratio'] < 0.5
    assert found['facts']['run_hours'] == 7


def test_an_ordinary_week_or_a_short_history_has_no_shift():
    assert level_shifts(350, daily_week(peak_at_this_hour)) == []
    assert level_shifts(875, shifted_week(2.5, 5, hours=71)) == [], "under three learned days"
    assert level_shifts(380, shifted_week(1.1, 5)) == [], "a 10% rise is below the 1.75x level change"


def test_volume_shift_needs_this_hour_of_the_day_twice():
    learned = {START - 3600 * n: 100 for n in range(1, 169) if n % 24}
    assert volume_shift(learned, START, 250) is None


def peer_rows(peers):
    return [dict(id=f'{SEGMENT}:{index+1}', observed_at=utc(START), category='packet_rollups',
                 source='packet-conversation-summary',
                 data=dict(kind='conversation_v1', src_ip='192.0.2.1', dst_ip=peer, src_port=40000, dst_port=443,
                           protocol='TCP', app_proto='transport', interface='fixture0', packet_count=1,
                           first_at=utc(START), last_at=utc(START+3500)))
            for index, peer in enumerate(sorted(peers))]


def peer_week(pool=300, per_hour=40, fresh_per_hour=1, hours=168, seed=20261220):
    """A learned week: each hour reaches `per_hour` of a stable pool of peers and a few never-seen ones."""
    template = history(50, 100)[0]
    random = Random(seed)
    base = [f'198.18.{n // 250}.{n % 250 + 1}' for n in range(pool)]
    learned, fresh = [], 0
    for n in range(1, hours + 1):
        peers = set(random.sample(base, per_hour))
        for _ in range(fresh_per_hour):
            fresh += 1
            peers.add(f'198.19.{fresh // 250}.{fresh % 250 + 1}')
        begin = START - n * 3600
        learned.append(dict(deepcopy(template), start=begin, end=begin + 3600, peer_sketch=peer_sketch(peers)))
    return learned, base


def drifts(peers, learned):
    _, checks, _ = analyze_hour(peer_rows(peers), START, START + 3600, learned)
    return [c for c in checks if c['rule'] == 'DESTINATION_DRIFT']


def test_each_learned_hour_keeps_a_bottom_k_peer_sketch():
    base, _, _ = analyze_hour(peer_rows({f'198.18.0.{n}' for n in range(1, 41)}), START, START + 3600, [])
    sketch = base[0]['peer_sketch']
    assert len(sketch) == 40 and sketch == sorted(set(sketch)) and all(0 <= v < 2**32 for v in sketch)
    many = peer_sketch({f'198.18.{n // 250}.{n % 250}' for n in range(1000)})
    assert len(many) == PEER_SKETCH and many == sorted(many)


def test_an_hour_of_mostly_new_peers_is_destination_drift():
    learned, base = peer_week()
    new = {f'203.0.113.{n}' for n in range(1, 37)} | set(base[:4])
    [found] = drifts(new, learned)
    facts = found['facts']
    assert facts['peers_this_hour'] == 40 and facts['new_peer_share'] >= 0.8 and facts['sampled_peers'] >= 8
    assert facts['learned_new_share'] < 0.1 and facts['binomial_tail'] < 1e-4 and facts['eligible_hours'] == 168
    assert 300 <= facts['learned_peers_estimate'] <= 700, "about 300 pooled and 168 fresh peers"


def test_ordinary_hours_and_short_histories_have_no_drift():
    learned, base = peer_week()
    assert drifts(set(base[:39]) | {'203.0.113.1'}, learned) == []
    assert drifts({f'203.0.113.{n}' for n in range(1, 41)}, peer_week(hours=71)[0]) == [], "under three days"
    assert drifts({f'203.0.113.{n}' for n in range(1, 16)}, learned) == [], "under 20 peers"
    # A device that always brings many new peers (content networks, peer-to-peer) is held to its own churn.
    churning, base = peer_week(fresh_per_hour=30, per_hour=10)
    assert drifts({f'203.0.113.{n}' for n in range(1, 31)} | set(base[:10]), churning) == []


def test_damaged_or_missing_sketches_are_not_compared():
    learned, _ = peer_week()
    for sample in learned:
        sample['peer_sketch'] = [3, 2, 1]
    assert drifts({f'203.0.113.{n}' for n in range(1, 41)}, learned) == []
    for sample in learned:
        sample.pop('peer_sketch')
    assert drifts({f'203.0.113.{n}' for n in range(1, 41)}, learned) == []


def test_a_shift_at_the_end_of_warm_up_is_reported_at_its_first_eligible_hour():
    # Codex review: 72 learned hours, the newest six already shifted. The hour before had 71 and could not report.
    learned = shifted_week(2.5, 6, hours=72)
    [found] = level_shifts(875, learned)
    assert found['facts']['run_hours'] == 7


def test_the_binomial_tail_stays_finite_for_thousands_of_sampled_peers():
    from megalodon.security_patterns import binomial_tail
    assert binomial_tail(10, 0, 0.3) == 1.0 and binomial_tail(10, 11, 0.3) == 0.0
    assert binomial_tail(10, 3, 0.3) == pytest.approx(1 - sum(math.comb(10, i) * 0.3**i * 0.7**(10 - i) for i in range(3)))
    assert 0.0 <= binomial_tail(4000, 3800, 0.02) < 1e-300
    # Codex review: 200 learned peers in every hour, then those peers plus 3,800 new ones.
    template = history(50, 100)[0]
    shared = {f'198.18.{n // 250}.{n % 250 + 1}' for n in range(200)}
    learned = [dict(deepcopy(template), start=START - n * 3600, end=START - (n - 1) * 3600,
                    peer_sketch=peer_sketch(shared)) for n in range(1, 169)]
    current = shared | {f'10.{n // 62500}.{n // 250 % 250}.{n % 250 + 1}' for n in range(3800)}
    found = drifts(current, learned)
    assert len(found) == 1 and found[0]['facts']['binomial_tail'] == 0.0
