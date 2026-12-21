"""The saved HTML stays inert; touch navigation is native to the document."""
from copy import deepcopy
from html.parser import HTMLParser

import pytest

from megalodon.reporting import render_html, REPORT_CSS


class Inventory(HTMLParser):
    def __init__(self, document):
        super().__init__()
        self.tags = []
        self.feed(document)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


@pytest.fixture
def sample():
    stamp = '2026-12-12T00:00:00Z'
    finding = dict(observed_at=stamp, title='Sample', severity='HIGH', source='MEGALODON detector',
                   src_ip='192.0.2.1', dst_ip='192.0.2.1', evidence_reference='local-1')
    return dict(id='sample', start=stamp, end='2026-12-13T00:00:00Z', created_at=stamp,
                summary=dict(packet_records=48, packet_bytes=1968, finding_count=1, resource_samples=0),
                endpoints={'192.0.2.1': 48, '192.0.2.2': 48}, timeline=[1]*48,
                coverage=dict(gaps=['Continuity unknown'], aggregation_complete=True, processed_records=48,
                              oldest_at=stamp, newest_at=stamp),
                finding_severities={'MEGALODON / HIGH': 1}, findings=[finding], flow_sources=[],
                resources=[], source_counts={}, packet_protocols={'TCP': 48}, responses=[])


def test_native_view_controls_have_unique_labels_and_no_action_or_script(sample):
    before = deepcopy(sample)
    document = render_html(sample)
    assert sample == before
    tags = Inventory(document).tags
    ids = [a['id'] for _, a in tags if 'id' in a]
    assert len(set(ids)) == len(ids)
    controls = [a for t, a in tags if t == 'input']
    assert sorted(a['id'] for a in controls) == sorted(a['for'] for t, a in tags if t == 'label')
    assert {a['id'] for a in controls if a['type'] == 'checkbox'} == {'brief-print'}
    assert '#brief-print:checked~section' in REPORT_CSS
    assert 'checked' not in next(a for a in controls if a['id'] == 'brief-print')
    assert all(a['type'] == 'radio' for a in controls if a['id'] != 'brief-print')
    assert sorted(a['name'] for a in controls if 'checked' in a) == ['lens', 'place', 'window']
    assert not any(t in ('script', 'form', 'iframe', 'button', 'a') for t, a in tags)
    assert REPORT_CSS in document and 'choice:focus-visible' in REPORT_CSS
    assert '1 saved finding mentions this address' in document
    assert '0 saved findings mention this address' in document
    assert '1 high-priority finding needs review.' in document
    assert document.count('6 packet records</strong>') == 8


def test_truncated_detail_and_untrusted_labels_are_not_controls(sample):
    rogue = '"><img src=x onerror=bad()>'
    sample['endpoints'] = {rogue: 100, 'Other / grouping limit': 200, 'Unknown': 100}
    sample['findings'][0].update(title=rogue, evidence_reference=rogue, severity='low')
    sample['coverage'].update(aggregation_complete=False, finding_details_truncated=True, gaps=[rogue])
    document = render_html(sample)
    assert 'Some finding details are missing' in document and 'No corresponding details' in document
    assert 'Incomplete' in document
    assert '<img' not in document and '&lt;img' in document
    assert document.count('name="place"') == 1
    assert not any(k.startswith('on') for _, attrs in Inventory(document).tags for k in attrs)


def test_empty_report_does_not_claim_safety_or_fabricate_a_graph(sample):
    sample.update(endpoints={}, findings=[], finding_severities={}, timeline=[0]*48, packet_protocols={})
    sample['summary'].update(packet_records=0, packet_bytes=0, finding_count=0)
    sample['coverage'].update(oldest_at=None, newest_at=None, processed_records=0, matched_records=0)
    document = render_html(sample)
    assert 'No matching evidence' in document and 'no activity' in document
    assert 'name="place"' not in document and 'name="window"' not in document
    assert '0 of 48 intervals, Unavailable' in document


def test_saved_counts_are_bounded_and_peak_is_selected(sample):
    sample['endpoints'] = {f'192.0.2.{n}': n for n in range(1, 21)}
    sample['timeline'] = [0]*47+[48]
    document = render_html(sample)
    assert document.count('name="place"') == 8
    assert 'id="window-7" checked' in document and 'id="window-0" checked' not in document
    assert '<bdi>192.0.2.20</bdi>' in document and '<bdi>192.0.2.1</bdi>' not in document


def test_zero_and_missing_resource_measurements_are_distinct(sample):
    sample['resources'] = [dict(bin=14, interfaces={}, system_cpu_percent=0, suite_cpu_percent=None,
                                suite_memory_percent=3.25)]
    sample['summary']['resource_samples'] = 1
    document = render_html(sample)
    assert 'Whole PC · CPU, 1 of 48 intervals, Peak 0.0%' in document
    assert 'MEGALODON · CPU, 0 of 48 intervals, Unavailable' in document
    assert 'MEGALODON · RAM, 1 of 48 intervals' in document


def test_priority_sample_respects_source_specific_labels(sample):
    sample['finding_severities'] = {'other / 1': 1, 'suricata-eve / 1': 1}
    sample['summary']['finding_count'] = 2
    sample['findings'] = [dict(sample['findings'][0], source=source, severity='1', title=source)
                          for source in ['other', 'suricata-eve']]
    document = render_html(sample)
    assert '1 high-priority finding needs review.' in document
    assert '<article><strong>suricata-eve</strong>' in document
    assert '<article><strong>other</strong>' not in document


def test_first_populated_view_is_ready_without_a_click(sample):
    sample['endpoints'] = {}
    assert 'id="lens-1" checked' in render_html(sample)
    sample['timeline'] = [0]*48
    sample['resources'] = [dict(bin=0, interfaces={}, system_cpu_percent=37,
                                suite_cpu_percent=5, suite_memory_percent=2)]
    assert 'id="lens-2" checked' in render_html(sample)
    sample['coverage']['aggregation_complete'] = False
    sample['finding_severities'] = {'Other / grouping limit': 1}
    assert 'Check coverage.' in render_html(sample)


def test_comparison_uses_same_interval_and_an_independent_cpu_scale(sample):
    sample['timeline'] = [0]*48
    sample['timeline'][22] = 48
    sample['resources'] = [
        dict(bin=20, system_cpu_percent=0, suite_cpu_percent=0, suite_memory_percent=None, interfaces={}),
        dict(bin=21, system_cpu_percent=97, suite_cpu_percent=5, suite_memory_percent=8, interfaces={}),
    ]
    sample['summary']['resource_samples'] = 2
    document = render_html(sample)
    assert 'id="lens-1" checked' in document and 'id="window-3" checked' in document
    assert '48 packet records · No PC CPU reading in that interval.' in document
    assert 'CPU readings: 2 of 48 intervals.' in document
    assert document.count('class="paired"') == 8
    assert '0 packet records · 0.0% average PC CPU' in document
    assert '0 packet records · 97.0% average PC CPU' in document
    assert '48 packet records · No CPU reading' in document
    assert 'No packet records in this window.' in document
    sample['resources'][0]['bin'] = 22
    assert '48 packet records · 0.0% average PC CPU in that interval.' in render_html(sample)


def test_short_intervals_and_tied_peaks_remain_identifiable(sample):
    sample['end'] = '2026-12-12T00:02:00Z'
    document = render_html(sample)
    assert 'First tied peak' in document
    assert '00:00 UTC · 1/48' in document
    assert '00:00 UTC · 2/48' in document
    assert '00:01 UTC · 48/48' in document
    assert '00:02 UTC · end' in document


def test_long_windows_show_dates_and_only_compare_measured_windows(sample):
    sample['end'] = '2026-12-20T00:00:00Z'
    sample['timeline'] = [0]*6 + [1]*6 + [7]*6 + [0]*30
    document = render_html(sample)
    assert '<b>Dec 13<br>00:00</b>' in document
    assert '<small>Dec 14<br>04:00</small>' in document
    assert '36 more than in the previous window.' in document
    assert 'No previous window with records to compare.' in document
    assert '<p>6 more than in the previous window.' not in document


def test_category_widths_and_labels_use_the_whole_returned_breakdown():
    from megalodon.reporting import _categories

    values = {'TCP': 88, **{f'group-{i}': 1 for i in range(12)}}
    chart = _categories(values, 'Packet protocols', 'packet records')
    assert '100 packet records' in chart
    assert 'width="88.00000000%"' in chart and '>88.0%<' in chart
    assert chart.count('<dt ') == 12
    assert 'Showing 12 of 13 categories' in chart
    assert 'remaining categories account for 1 of the total' in chart
    assert 'group-11' not in chart
    assert 'chart-scroll' not in chart


def test_category_chart_distinguishes_zero_rare_and_missing_counts():
    from megalodon.reporting import _categories

    chart = _categories({'a': 9999, 'b': 1, 'c': 0}, 'Connections')
    assert '&gt;99.9%' in chart and '&lt;0.1%' in chart
    assert 'width="0.00000000%"' in chart and '>0.0%<' in chart
    assert 'Percentage shares are unavailable' in _categories({'a': 0}, 'Connections')
    assert 'Missing collection coverage' in _categories({}, 'Connections')
    assert '1 connection</strong>' in _categories({'TCP': 1}, 'Protocols', 'connections')


def test_saved_outcome_shares_exclude_missing_details_and_preserve_labels(sample):
    stamp = sample['start']
    label = 'Synthetic source name longer than 28 characters <img>'
    sample.update(source_counts={label: 21, 'other': 7}, responses=[
        dict(observed_at=stamp, state=state, source='sample', detail='observation')
        for state in ['planned', 'planned', 'not_attempted', '<script>']
    ])
    sample['coverage']['response_details_truncated'] = True
    sample['summary']['response_count'] = 10
    before = deepcopy(sample)
    document = render_html(sample)
    assert before == sample
    assert 'Shares cover only the saved rows below' in document
    chart = document.split('<figure class="mix outcomes"', 1)[1].split('</figure>', 1)[0]
    assert '4 saved outcomes and notes' in chart and '>50.0%<' in chart
    assert 'not_attempted' in chart and '&lt;script&gt;' in chart
    assert '<script' not in document and '<img' not in document
    sources = document.split('aria-label="Evidence by source"', 1)[1].split('</figure>', 1)[0]
    assert '28 source rows' in sources and '>75.0%<' in sources
    assert 'Synthetic source name longer than 28 characters &lt;img&gt;' in sources
    assert '<summary>Outcome history</summary>' in document
    assert '<summary>Exact times, sources and methodology</summary>' in document


def test_saved_report_aligns_four_channels_without_touching_the_summary(sample):
    from megalodon.report_history import ReportHistory

    history = ReportHistory()
    for i in range(36):
        history.observe(i, 'flows', 'zeek-conn', {})
        if i < 20:
            history.observe(i, 'flows', 'suricata-eve', {})
    history.observe(47, 'flows', 'other', {})
    sample['report_history'] = dict(history.finish([], 0, 86400, None), daily=True)
    before = deepcopy(sample)
    document = render_html(sample)
    assert sample == before
    assert 'At least one</dt><dd>36<small>' in document
    assert 'Two or more</dt><dd>20<small>' in document
    assert 'No rows</dt><dd>12<small>' in document
    assert 'The second half starts at Dec 12, 12:00 UTC' in document
    assert '36/48 · longest gap 12 · First 24/24 · Second 12/24' in document
    assert '20/48 · longest gap 28 · First 20/24 · Second 0/24' in document
    assert 'This gap reaches the end of the report' in document
    assert 'Longest gap · 12 intervals · Dec 12, 18:00 UTC → Dec 13, 00:00 UTC' in document
    assert not any(tag in {'script', 'iframe', 'form'} for tag, _ in Inventory(document).tags)


def test_incomplete_report_withholds_comparison_and_end_gap_advice(sample):
    from megalodon.report_history import ReportHistory

    history = ReportHistory()
    history.observe(0, 'flows', 'zeek-conn', {})
    sample['report_history'] = dict(history.finish([], 0, 86400, None), daily=True)
    sample['coverage']['aggregation_complete'] = False
    document = render_html(sample)
    assert 'Incomplete totals prevent a comparison' in document
    assert 'First 1/24' not in document
    assert 'Check collection and retention for that period' not in document
    assert '1/48 · longest gap 47' in document


def test_half_counts_use_presence_and_escape_boundaries():
    from megalodon.report_history import ReportHistory, _sensors

    history = ReportHistory()
    for i in (23, 23, 24, 25, 46):
        history.observe(i, 'flows', 'suricata-eve', {})
    html = _sensors({'channels': history.channels}, lambda i: f'<T{i}>')
    assert 'First 1/24 · Second 3/24' in html
    assert 'second half starts at &lt;T24&gt;' in html
    assert 'No channel returned rows from &lt;T47&gt;' in html
    assert '<T' not in html
    history.observe(47, 'flows', 'zeek-conn', {})
    assert 'Check collection and retention for that period' not in _sensors({'channels': history.channels}, str)
