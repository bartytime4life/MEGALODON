"""AI role decisions are synthetic annotations, never new sensor evidence."""
from copy import deepcopy
import json
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys

import pytest

from megalodon import ai_provider, role_uses
from megalodon.workspace_decisions import MAX_NOTES, review
from megalodon.workspace_timeline import reconstruct

BIND = dict(case_id=3, instance=1, observed_at=100, owner='unique', scope='all', state='listening')
SHARE = dict(case_id=3, instance=1, observed_at=100, kind='file_share', basis='declared_root',
             category='ai_workspace', root_id=2)
CLOSE = dict(case_id=3, instance=1, ref=1, event='listener_closed', at=110)
LATE = dict(case_id=3, instance=1, ref=2, event='root_changed', root_id=2, at=111)
EVENTS = [CLOSE, LATE]
SCRIPT = Path(__file__).resolve().parents[1] / 'tools' / 'replay_workspace_exposure.py'


def note(**changes):
    receipt = role_uses.answer('label', 'green', {})['activity_receipt']
    return dict(case_id=3, instance=1, ref=0, event='sharing_observed', activity_receipt=dict(receipt, **changes))


def run(notes, listener=BIND):
    return review(listener, SHARE, EVENTS, notes, as_of=120)


@pytest.mark.parametrize('use,subject', [
    ('label', 'green'), ('technique', 'PORT_SCAN'), ('manual', 'model files'),
    ('report', dict(section='findings', counts=dict(CRITICAL=0, HIGH=0, MEDIUM=1, LOW=0, INFO=0))),
    ('manual', 'zzzz qqqq'), ('label', 'private-marker'),
])
def test_real_held_or_empty_role_metadata_only(use, subject):
    answer = role_uses.answer(use, subject, {})
    link = note()
    link['activity_receipt'] = answer['activity_receipt']
    result = run([link])
    receipt = result['review']['annotations'][0]['activity_receipt']
    assert receipt == answer['activity_receipt']
    assert receipt['decision'] in ('DENY', 'ABSTAIN') and receipt['request_sent'] is False
    assert 'private-marker' not in json.dumps(result) and 'written' not in json.dumps(result)
    with pytest.raises(ValueError):
        run([dict(link, activity_receipt=answer)])


@pytest.mark.parametrize('sent,headers,body', [
    (False, False, False), (None, None, None), (True, None, None),
    (True, True, False), (True, True, True),
])
def test_transport_evidence_is_not_inferred_from_error(sent, headers, body):
    link = note(decision='ERROR', reason='GENERATION_FAILED', generation_attempted=True,
                role_authorized=True, request_sent=sent, communication_confirmed=headers, response_received=body)
    receipt = run([link])['review']['annotations'][0]['activity_receipt']
    assert receipt['request_sent'] is sent
    assert receipt['communication_confirmed'] is headers
    assert receipt['response_received'] is body


@pytest.mark.parametrize('decision,reason,validation', [
    ('ANSWER', None, 'accepted'), ('ABSTAIN', 'MODEL_ABSTAINED', 'abstained'),
    ('DENY', 'REPLY_REJECTED', 'rejected'),
])
def test_callback_alone_does_not_establish_contact_or_change_the_record(decision, reason, validation):
    link = note(decision=decision, reason=reason, reply_validation=validation, generation_attempted=True,
                role_authorized=None, request_sent=None, communication_confirmed=None, response_received=None)
    result = run([link])
    annotation = result.pop('review')
    assert annotation['annotations'][0]['activity_receipt']['request_sent'] is None
    assert annotation['grants_authority'] is False
    assert result.pop('schema') == 'megalodon-synthetic-workspace-decisions-v1'
    original = reconstruct(BIND, SHARE, EVENTS, as_of=120)
    original.pop('schema')
    assert result == original
    assert result['snapshot']['ai_involvement'] == 'unknown'
    assert result['action_status'] == 'not_attempted'


@pytest.mark.parametrize('fields,reason', [
    ({'case_id': 2}, 'other_case'), ({'instance': 2}, 'other_instance'),
    ({'ref': 2, 'event': 'root_changed'}, 'event_not_retained'),
    ({'ref': 77}, 'event_not_retained'), ({'ref': 1}, 'event_mismatch'),
])
def test_invalid_links_never_export_receipts(fields, reason):
    link = dict(note(), **fields)
    output = run([link])['review']
    assert output['annotations'] == []
    assert output['excluded'] == [dict(ref=link['ref'], reason=reason)]
    assert 'activity_receipt' not in json.dumps(output)


def test_unresolved_share_has_no_links_even_with_a_matching_instance():
    service = dict(SHARE, basis='cwd_only')
    del service['root_id']
    result = review(BIND, service, EVENTS, [note()], as_of=120)
    assert result['snapshot']['matched_instance'] == 1 and not result['timeline']
    assert result['review']['annotations'] == []
    assert result['review']['excluded'] == [dict(ref=0, reason='unresolved_share')]


@pytest.mark.parametrize('invalid', [
    {'schema': 'older'}, {'role': 'search'}, {'use': 'private-marker'}, {'prompt': 'private-marker'},
    {'reason': 'private-marker'}, {'reason': []}, {'generation_attempted': 0}, {'action_verified': 0},
    {'grants_authority': True}, {'request_sent': 0}, {'response_received': True}, {'communication_confirmed': None},
    {'role_authorized': 0}, {'role_authorized': None}, {'decision': 'ANSWER'}, {'action_state': 'applied'},
    {'reply_validation': 'accepted'}, {'generation_attempted': True},
])
def test_reject_malformed_receipt_even_if_target_would_be_excluded(invalid):
    with pytest.raises(ValueError) as error:
        run([note(), dict(note(**invalid), case_id=4)])
    assert str(error.value) == 'Invalid synthetic workspace decision.'


@pytest.mark.parametrize('trace', [(False, True, True), (True, None, True), (None, True, False), (True, False, False)])
def test_contradictory_transport_refused(trace):
    with pytest.raises(ValueError):
        run([note(decision='ERROR', reason='GENERATION_FAILED', generation_attempted=True,
                  role_authorized=True, request_sent=trace[0], communication_confirmed=trace[1],
                  response_received=trace[2])])


def test_repeats_limits_conflicts_and_order():
    first = note()
    last = dict(first, ref=1, event='listener_closed')
    assert run([first, last]) == run([last, first])
    assert run([first] * MAX_NOTES)['review']['duplicate_count'] == MAX_NOTES - 1
    assert run([])['review']['annotations'] == []
    for invalid in ([first] * (MAX_NOTES + 1), None, [dict(first, ref=False)], [dict(first, actor='marker')],
                    [first, dict(first, event='child_started')], [dict(first, activity_receipt={})]):
        with pytest.raises(ValueError):
            run(invalid)


def test_review_is_pure_and_does_not_retain_caller_objects(monkeypatch):
    def deny(*args, **kwargs):
        pytest.fail('unexpected effect')

    links = [note()]
    original = deepcopy(links)
    with monkeypatch.context() as patch:
        for mod, name in [(socket, 'socket'), (sqlite3, 'connect'), (subprocess, 'Popen'),
                          (ai_provider, 'generate'), (role_uses, 'answer'), (Path, 'open')]:
            patch.setattr(mod, name, deny)
        patch.setattr('builtins.open', deny)
        result = run(links)
    assert links == original
    links[0]['activity_receipt']['action_verified'] = True
    assert result['review']['annotations'][0]['activity_receipt']['action_verified'] is False


def test_decision_replay_is_deterministic_and_separate(tmp_path):
    def replay(*args):
        return subprocess.run([sys.executable, '-IB', str(SCRIPT), *args], cwd=tmp_path,
                              capture_output=True, timeout=15, check=True).stdout

    raw = replay('--decisions', '--json')
    assert replay('--decisions', '--json') == raw and b'green' not in raw
    cases = json.loads(raw)
    assert [len(c['review']['annotations']) for c in cases] == [3, 0, 0, 0, 2]
    assert [len(c['review']['excluded']) for c in cases] == [1, 2, 1, 1, 0]
    assert b'unknown / unknown / unknown' in replay('--decisions')
    for case, original in zip(cases, json.loads(replay('--timeline', '--json')), strict=True):
        case.pop('review')
        case.pop('schema')
        original.pop('schema')
        assert case == original
    assert not list(tmp_path.iterdir())


def test_hud_training_example_tracks_offline_replay():
    from megalodon.dashboard_intrusion import INTRUSION_HTML

    case = json.loads(subprocess.check_output(
        [sys.executable, '-IB', str(SCRIPT), '--decisions', '--json']
    ))[0]
    panel = INTRUSION_HTML.split('<details id="ids-workspace">')[1].split('<div id="ids-display"')[0]
    assert 'Synthetic replay · ' + case['scenario'] in panel
    assert not any(tag in panel for tag in ('<script', '<form', '<button', 'href=', 'src='))
    snapshot = case['snapshot']
    assert (snapshot['scope'], snapshot['served_root']) == ('all', 'ai_workspace')
    assert all(snapshot[k] == 'unknown' for k in ('network_reach', 'disclosure', 'ai_involvement'))
    assert case['duplicate_count'] == 1
    assert case['excluded'] == [{'ref': 4, 'reason': 'at_or_after_close'}]
    assert not case['independent_corroboration']
    labels = {
        'child_started': 'Child process started',
        'sharing_observed': 'AI workspace shared on all interfaces · ' + snapshot['decision'],
        'root_changed': 'Workspace root changed',
        'listener_closed': 'Listener closed · ' + case['status'],
    }
    times = {}
    rows = []
    for event in case['timeline']:
        offset = event['at'] - case['timeline'][1]['at']
        stamp = (f'{offset:+d}' if offset else '0').replace('-', '−') + ' s'
        times[event['ref']] = stamp
        rows.append(f"<li><b>{stamp}</b> {labels[event['event']]}</li>")
    assert [line.strip() for line in panel.splitlines() if '<li>' in line] == rows
    notes = case['review']['annotations']
    assert len(notes) == 3
    for note_row in notes:
        receipt = note_row['activity_receipt']
        assert f"<b>{times[note_row['ref']]} · {receipt['decision']}</b>" in panel
        assert receipt['request_sent'] is (receipt['decision'] == 'ERROR')
        if receipt['request_sent']:
            assert receipt['response_received'] is None
