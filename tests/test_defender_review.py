"""Offline synthetic, including the real owner, rotation, response state and loopback GET boundary."""
from datetime import timedelta
import json
import sqlite3
from types import SimpleNamespace

import pytest

from megalodon import defender_review as review, response_passes
from megalodon.dashboard_assets import INDEX_HTML, DASHBOARD_JS
from megalodon.dashboard_defenders import DEFENDERS_JS
from megalodon.evidence_storage import ManagedDashboardReader
import test_dashboard_boundaries as boundaries
import test_managed_detections as managed_cases
from test_dashboard_boundaries import request
from test_managed_detections import NOW, at, managed, only_web, re_, record

# Fixtures from the existing suites keep the synthetic HUD and HTTP lifecycle identical.
http_dashboard = boundaries.http_dashboard
hud = managed_cases.hud


@pytest.mark.parametrize('route', ['/api/defenders', '/api/defenders/practice'])
def test_explicit_local_read_only(http_dashboard, route, monkeypatch):
    server, reader = http_dashboard
    check = {'X-Megalodon-Check': '1'}
    assert request(server, route)[0] == 403
    assert request(server, route, headers={'X-Megalodon-Check': '0'})[0] == 403
    assert request(server, route, headers={**check, 'Host': 'example.invalid'})[0] == 400
    assert request(server, route + '?action=start', headers=check)[0] == 400
    assert request(server, route, 'POST', check)[0] >= 400
    status, headers, body = request(server, route, headers=check)
    assert status == 200 and 'no-store' in headers['Cache-Control']
    result = json.loads(body)
    assert result['status'] == ('passed' if route.endswith('practice') else 'unavailable')
    assert reader.calls == []
    monkeypatch.setattr(server.RequestHandlerClass, 'http_read_password', 'disposable')
    assert request(server, route, headers=check)[0] == 401


def test_setup_has_one_keyboard_control_for_each_check_no_new_poller():
    for name in ('df-check', 'df-run'):
        assert INDEX_HTML.count(f'<button type="button" id="{name}"') == 1
    assert DEFENDERS_JS in DASHBOARD_JS
    assert not any(call in DEFENDERS_JS for call in ('setInterval', 'setTimeout', 'innerHTML', 'localStorage'))


def test_commit_before_seal_and_ledger_reconciliation(hud, monkeypatch, tmp_path):
    monkeypatch.setattr(managed, 'HOME', str(hud.home))
    desk = SimpleNamespace(response_state=tmp_path/'state.json')
    policy, ledger = tmp_path/'policy.toml', tmp_path/'observations-test.jsonl'
    policy.write_text(only_web(re_.DEFAULT_POLICY_TEXT, audit_db='managed', web_scan=False))
    reader = ManagedDashboardReader(hud)

    def run_pass():
        return re_.run(policy_path=policy, ledger=ledger, state_path=desk.response_state,
                       root=str(tmp_path), now=at(hud), protected=set(), internal=[])

    def check():
        names = {p.name for p in hud.root.iterdir()}
        value = review.snapshot(reader, desk, now=at(hud))
        assert {p.name for p in hud.root.iterdir()} == names
        assert 'keep-private' not in json.dumps(value) and str(tmp_path) not in json.dumps(value)
        assert value['status'] == 'observed'
        return value['window']

    writer = hud.packet_writer()
    run = writer.start_ingestion_run('jsonl')
    try:
        record(hud, writer, run, 'keep-private')
        first = check()
        row, = first['findings']
        assert row['status'] == 'awaiting' and first['advice']['reference'] == row['reference']
        assert first['incidents'] == 0 and row['age_seconds'] == 0
        assert run_pass()['signals'] == 0
        hud.test_clock[0] += 3600
        assert run_pass()['signals'] == 0
        assert check()['findings'] == [dict(row, age_seconds=3600)]
        writer.rotate()
        assert check()['findings'][0]['status'] == 'awaiting'
        assert run_pass()['signals'] == 1
        linked = check()
        reviewed, = linked['findings']
        assert reviewed['reference'] == row['reference'] and reviewed['incident']
        assert reviewed['status'] == 'reviewed' and linked['incidents'] == 1
        assert run_pass()['signals'] == 0 and check() == linked
        record(hud, writer, run, 'keep-private')
        latest = check()
        assert latest['incidents'] == 1 and len(latest['findings']) == 2
        assert len({item['reference'] for item in latest['findings']}) == 2
        assert {item['status'] for item in latest['findings']} == {'reviewed', 'awaiting'}
        state = json.loads(desk.response_state.read_text())
        state['unwritten'] = [{'kind': 'observations', 'lines': [{}]}]
        desk.response_state.write_text(json.dumps(state))
        assert not check()['incidents']
        desk.response_state.write_text('broken')
        assert check()['advice'] and not check()['incidents']
    finally:
        writer.close()


def test_no_identifying_columns():
    with sqlite3.connect(':memory:') as db:
        db.execute('CREATE TABLE detections(id, detected_at, rule_id, severity, suppressed_reason, message)')
        assert review.ReviewStore._select(db) == []
        with pytest.raises(sqlite3.DatabaseError):
            db.execute('SELECT message FROM detections')


def test_gaps_and_clock_conflict_survive_recovery():
    state = {}
    response_passes.note(state, NOW, [], read=['network'])
    late = NOW + timedelta(minutes=20)
    assert review._coverage(state, late)['running'] is False
    response_passes.note(state, late, ['network: private detail'], deferred=['other'])
    state_at = review._coverage(state, late)
    assert state_at['running'] and state_at['gap_count'] == 1 and state_at['unread'] == state_at['deferred'] == 1
    assert state_at['sources'][0]['since'] == response_passes._stamp(late)
    assert 'private' not in json.dumps(state_at)
    assert review._coverage(state, NOW)['clock_conflict']


def test_suppression_partial_cursor_drop_and_unknown_clock():
    segment = 'a'*32
    entry = dict(id=segment, state='closed', created_at=NOW.isoformat(), first_at=NOW.isoformat(), last_at=NOW.isoformat(),
                 kind='core', category='packets', legacy=False,
                 hud_capture=dict(session='b'*32, run_id=1, interface='private', dropped=4, skipped=1,
                                  interface_received=20))
    rows = [(1, NOW.isoformat(), 'PORT_SCAN', 'HIGH', 1),
            (2, (NOW+timedelta(hours=1)).isoformat(), 'private', 'LOW', 0)]
    window = dict(windows=[(entry, rows, True)], older_segments=0, pending=100, write_failures=1)
    state = dict(managed_cursor=dict(rows={segment: 2}), incidents=[
        dict(id='1'*12, signals=['network:'+segment[:12]+':2'])])
    result = review._project(window, state, NOW)
    assert result['segments'][0]['dropped'] == 4
    assert result['pending'] == 100 and result['failures'] == 1
    assert result['incidents'] == 0 and 'private' not in json.dumps(result)
    first, second = result['findings']
    assert first['status'] == 'suppressed' and second['status'] == 'awaiting' and second['age_seconds'] is None
    assert result['advice']['reference'] == second['reference']
    state['managed_cursor'] = dict(done=[segment])
    assert review._project(window, state, NOW)['incidents'] == 1
    window['windows'] = [(entry, rows, False)]
    collision = review._project(window, state, NOW)
    assert collision['incidents'] == 0 and collision['segments'][0]['gap'] == 'identity_conflict'
    window['windows'] = [(entry, rows, True)]
    old = review._project(window, {}, NOW+timedelta(hours=25))
    assert old['segments'][0]['gap'] == 'outside_window'
    assert old['findings'][1]['status'] == 'unconfirmed'


def test_no_queue_and_no_managed_reads_in_stage_zero(hud, monkeypatch):
    reader = ManagedDashboardReader(hud)
    with review._GATE:
        assert review.snapshot(reader, object())['status'] == 'busy'
    monkeypatch.setattr(review, 'effects_denied', lambda: True)
    assert review.snapshot(reader, object())['status'] == 'unavailable'


def test_more_than_fifty_rows_and_a_clock_conflict_are_said(hud, monkeypatch, tmp_path):
    entry = dict(id='a'*32, state='closed', created_at=NOW.isoformat(), first_at=NOW.isoformat(), last_at=NOW.isoformat(),
                 kind='core', category='packets', legacy=False)
    rows = [(number, NOW.isoformat(), 'PORT_SCAN', 'HIGH', 0) for number in range(51, 0, -1)]
    window = dict(windows=[(entry, rows, True)], older_segments=0, pending=0, write_failures=0)
    full = review._project(window, {}, NOW)
    assert full['segments'][0]['limited'] and len(full['findings']) == 50
    window['windows'] = [(entry, rows[1:], True)]
    assert not review._project(window, {}, NOW)['segments'][0]['limited']

    # A pass from the future: what it linked is not shown as reviewed.
    state = dict(managed_cursor=dict(done=['a'*32]), incidents=[dict(id='1'*12, signals=['network:'+'a'*12+':1'])])
    reader = ManagedDashboardReader(hud)
    monkeypatch.setattr(reader, 'review_window', lambda: window)
    monkeypatch.setattr(review, '_state', lambda path: (state, 'available'))
    desk = SimpleNamespace(response_state=tmp_path/'state.json')
    response_passes.note(state, NOW, [], read=['network'])
    assert review.snapshot(reader, desk, now=NOW)['window']['incidents'] == 1
    early = review.snapshot(reader, desk, now=NOW - timedelta(minutes=20))
    assert early['coverage']['clock_conflict'] and early['window']['incidents'] == 0
