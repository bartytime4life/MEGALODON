"""The map from your network to root: made-up results in tests/fixtures/ways_in, and how it fails."""
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import shutil
import subprocess
from threading import Thread

import pytest

from megalodon import ways_in
from megalodon.dashboard import DashboardHandler
from megalodon.dashboard_assets import DASHBOARD_CSS, DASHBOARD_JS, INDEX_HTML
from megalodon.dashboard_refresh import REVIEW_HELPERS_JS
from megalodon.dashboard_ways_in import WAYS_IN_HTML, WAYS_IN_JS
from megalodon.host_checks_view import HostChecks

SAVED = json.loads((Path(__file__).parent / 'fixtures/ways_in/cases.json').read_text())
CASES, NOW = SAVED['cases'], datetime.strptime(SAVED['now'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)


def records(case):
    hours = {**SAVED['age_hours'], **case.get('age', {})}
    return {name: None if result is None else dict(
        at=(NOW - timedelta(hours=hours[name])).strftime('%Y-%m-%dT%H:%M:%SZ'), result=result)
        for name, result in case['results'].items()}


def built(case, **more):
    return ways_in.build(records=records(case), now=NOW, **more)


@pytest.mark.parametrize('case', CASES, ids=[c['name'] for c in CASES])
def test_made_up_results(case):
    found = built(case)
    assert [[w['level'], w['port']['title'].removeprefix('Port '), w['program']['title'], *(w[k] and w[k]['title']
            for k in ('account', 'root'))] for w in found['ways']] == case['rows']
    assert sum(w['level'] == 'first' for w in found['ways']) == case['first']
    assert found['gaps'] is case.get('gaps', False)
    assert ('not known' in found['headline'] or 'cannot be drawn' in found['headline']) is found['gaps']
    assert case.get('says', '') in json.dumps(found)
    # Every box is in the picture once, no two overlap, and each line ends at a box on both sides.
    taken = {}
    for box in found['boxes']:
        for slot in range(box['slot'], box['slot'] + box['span']):
            assert (box['column'], slot) not in taken and slot < found['slots']
            taken[box['column'], slot] = box
    for line in found['lines']:
        assert (line['column'], line['a']) in taken and (line['column'] + 1, line['b']) in taken
    assert ways_in.html(found).count('<td') == 6 * len(found['ways'])


def test_a_gap_is_never_drawn_as_a_step_that_was_read():
    for case in CASES:
        for way in built(case)['ways']:
            steps = [way[k] for k in ('firewall', 'port', 'program', 'account', 'root') if way[k]]
            if any(step['gap'] for step in steps):
                assert way['level'] != 'plain' and (way['level'] != 'stopped' or not way['firewall']['gap'])
            assert all(step['gap'] for step in steps if step['title'] == 'Not known')


def unseen_behind_a_wall():
    """The firewall refuses your network, and which program is behind it cannot be seen."""
    return dict(results=dict(access=dict(ways=[], findings=[], gaps=[]), keys=dict(keys=[], gaps=[]), doors=dict(
        listening=[dict(port=9000, program=None, accounts=[])], firewall=dict(
            ports={'tcp:9000': dict(answer='blocked', text='')}, published=[]), findings=[], allowed=[], closed=[], gaps=[])))


def test_a_wall_stops_what_is_behind_it_whatever_that_is():
    way, = built(unseen_behind_a_wall())['ways']
    assert way['level'] == 'stopped' and way['program']['gap'] and not way['firewall']['gap']


def test_keys_from_a_program_are_not_no_keys():
    case = json.loads(json.dumps(next(c for c in CASES if c['name'] == 'no key opens anything')))
    assert 'No key signs in here' in json.dumps(built(case))
    case['results']['keys']['key_programs'] = ['/usr/bin/fleet-keys']
    found = built(case)
    assert 'No key signs in here' not in json.dumps(found) and '0 keys' not in json.dumps(found) and found['gaps']
    assert any(way['account'] and way['account']['gap'] and '/usr/bin/fleet-keys' in way['account']['text'] for way in found['ways'])


def test_the_key_check_names_the_program_keys_come_from(tmp_path):
    from megalodon import login_keys
    for name, text in (('etc/passwd', 'root:x:0:0::/root:/bin/bash\n'),
                       ('etc/ssh/sshd_config', 'AuthorizedKeysCommand /usr/bin/fleet-keys %u\nMatch User bob\n  AuthorizedKeysCommand none\n')):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    assert login_keys.check(str(tmp_path), now=NOW, intended_file=tmp_path / 'none.json')['key_programs'] == ['/usr/bin/fleet-keys']


def test_marking_an_empty_password_as_intended_does_not_change_the_map(tmp_path):
    from megalodon import root_access
    for name, text in (('etc/passwd', 'root:x:0:0::/root:/bin/bash\nsam:x:1000:1000::/home/sam:/bin/bash\n'),
                       ('etc/shadow', 'root:!:1::::::\nsam::1::::::\n'), ('etc/group', 'sam:x:1000:\n')):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    marks = tmp_path / 'marks.json'

    def drawn():
        access = root_access.check(str(tmp_path), intended_file=marks)
        access['ways'] = [dict(id='sudo:sam:ALL', account='sam', by='sudo', allows='ALL', judgement='full', password='own')]
        doors = dict(listening=[dict(port=8888, program='/usr/bin/python3', accounts=['sam'])], firewall=dict(
            ports={'tcp:8888': dict(answer='allowed', text='')}, published=[]), findings=[dict(rule_id='OPEN_CODE_RUNNER', port=8888)],
            allowed=[], closed=[], gaps=[])
        way, = built(dict(results=dict(access=access, keys=dict(keys=[], gaps=[]), doors=doors)))['ways']
        return [f['rule_id'] for f in access['findings']], way['level'], way['root']
    before = drawn()
    assert before[:2] == (['EMPTY_PASSWORD'], 'first')
    root_access.intend('empty-password:sam', str(tmp_path), path=marks)
    after = drawn()
    assert after[0] == [] and after[1:] == before[1:]


@pytest.mark.parametrize('limit', ['questions', 'one door', 'time'])
def test_a_door_that_was_not_asked_is_not_known(tmp_path, monkeypatch, limit):
    from megalodon import open_doors
    def listens(port, program, args=()):
        return dict(port=port, scope='network', addresses=[ipaddress.ip_address('127.0.0.1')],
                    processes=[dict(pid=port, uid=1000, program=program, name=program.rsplit('/', 1)[-1], args=list(args))])
    found = [listens(6379, '/usr/bin/redis-server'), listens(6380, '/usr/bin/redis-server')]
    last = 6380
    if limit == 'one door':         # one that may be two services, and only one question is left
        found, last = [listens(8888, '/usr/bin/redis-server', ['redis-server', '--inspect=1'])], 8888
    if limit == 'time':
        times = iter([0, 0, open_doors.CHECK_BUDGET + 1])
        monkeypatch.setattr(open_doors.time, 'monotonic', lambda: next(times))
    else:
        monkeypatch.setattr(open_doors, 'MAX_PROBES', 1)
    questions = {service: lambda *a: 'no_answer' for service in open_doors.QUESTIONS}
    doors = open_doors.check(str(tmp_path), allowed_file=tmp_path / 'none.json', questions=questions, found=found, view={})
    assert doors['not_asked'] == [last] and doors['gaps']
    made = built(dict(results=dict(doors=doors, access=dict(ways=[], findings=[], gaps=[]), keys=dict(keys=[], gaps=[]))))
    way = next(way for way in made['ways'] if way['port']['title'] == f'Port {last}')
    assert way['program']['gap'] and way['program']['text'] == 'Whether it asks for a password is not known'


def test_many_ways_keep_the_worst_and_say_how_many_are_left_out():
    case = dict(results=dict(access=dict(ways=[], findings=[], gaps=[]), keys=dict(keys=[], gaps=[]), doors=dict(
        listening=[dict(port=port, program='/usr/bin/x', accounts=['root' if port == 3000 else f'user{port}'])
                   for port in range(2000, 3001)],
        firewall=dict(ports={f'tcp:{port}': dict(answer='allowed', text='') for port in range(2000, 3001)}, published=[]),
        findings=[dict(rule_id='OPEN_CODE_RUNNER', port=3000)], allowed=[], closed=[], gaps=[])))
    found = built(case)
    assert found['ways'][0]['port']['title'] == 'Port 3000' and found['ways'][0]['level'] == 'first'
    assert found['more'] == 1001 - ways_in.MAX_PORTS and found['slots'] <= ways_in.MAX_SLOTS


def test_hostile_and_broken_results_are_gaps_or_text():
    odd = '<img src=x onerror=alert(1)>\n\x1b[31m' + 'y' * 500
    case = json.loads(json.dumps(CASES[7]))
    case['results']['keys']['keys'][0]['name'] = odd
    found = built(case)
    assert '<img' not in ways_in.html(found) and all(len(box['text']) <= ways_in.MAX_TEXT and '\n' not in box['text']
                                                    for box in found['boxes'])
    for result in ({}, dict(listening=7, firewall=[], findings={}, allowed='x', closed=None, gaps=None),
                   dict(listening=[dict(port=True), dict(port=22, program=5, accounts=None)], firewall=dict(ports=3, published=4))):
        for name in ('doors', 'access', 'keys'):
            made = ways_in.build(records=dict(records(CASES[7]), **{name: dict(at=SAVED['now'], result=result)}), now=NOW)
            assert made['state'] == 'ready' and ways_in.html(made)
    for record in (dict(error='x'), dict(at=SAVED['now'], result=None), dict(at='soon', result={}),
                   dict(at='2027-01-02T12:00:00Z', result={})):
        assert ways_in.build(records=dict(records(CASES[7]), access=record), now=NOW)['gaps']


def test_the_hud_says_where_roots_results_are(monkeypatch, tmp_path):
    from megalodon import results, security_report
    monkeypatch.setattr(results, '_folder', lambda folder=None: tmp_path)
    monkeypatch.setattr(ways_in.os, 'geteuid', lambda: 1000)
    monkeypatch.setattr(security_report, '_root_schedule', lambda system: dict(command='sudo megalodon report'))
    found = ways_in.for_hud()
    assert found['state'] == 'elsewhere' and not found['ways']
    assert found['command'] == 'sudo megalodon report --format html --output report.html'
    monkeypatch.setattr(security_report, '_root_schedule', lambda system: None)
    assert ways_in.for_hud()['state'] == 'ready'


@pytest.mark.skipif(shutil.which('node') is None, reason='needs node')
def test_the_hud_draws_every_case_and_refuses_forged_ones():
    elsewhere = dict(ways_in.build(records={}, now=NOW), state='elsewhere', command='sudo megalodon report --format html --output report.html')
    done = subprocess.run(['node', str(Path(__file__).with_name('ways_in_browser.cjs'))], text=True, capture_output=True, timeout=60,
                          input=json.dumps(dict(code=REVIEW_HELPERS_JS + WAYS_IN_JS, models=[*map(built, CASES), built(unseen_behind_a_wall())],
                                                elsewhere=elsewhere, pending=dict(schema=ways_in.SCHEMA, state='pending'))))
    assert done.returncode == 0, done.stderr


def test_the_panel_is_in_the_findings_room_and_changes_nothing():
    assert INDEX_HTML.count('id="fw-ways-in"') == 1 and WAYS_IN_JS in DASHBOARD_JS and '#fw-ways-in' in DASHBOARD_CSS
    assert "method:'GET'" in WAYS_IN_JS and 'POST' not in WAYS_IN_JS and 'innerHTML' not in WAYS_IN_JS
    assert '<button' not in WAYS_IN_HTML and '<img' not in WAYS_IN_HTML


def test_http_needs_the_check_header_and_the_local_hud():
    def ask(view, path='/api/ways-in', **headers):
        handler = type('Handler', (DashboardHandler,), {'ways_in': view, 'log_message': lambda *a: None})
        server = ThreadingHTTPServer(('127.0.0.1', 0), handler)
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            link = HTTPConnection('127.0.0.1', server.server_port, timeout=10)
            link.request('GET', path, headers=headers)
            reply = link.getresponse()
            return reply.status, json.loads(reply.read())
        finally:
            server.shutdown()
            server.server_close()
    view = HostChecks(lambda: built(CASES[0]), schema=ways_in.SCHEMA)
    check = {'X-Megalodon-Check': '1'}
    assert ask(view, **check)[1]['schema'] == ways_in.SCHEMA
    assert ask(view)[0] == ask(None, **check)[0] == 403 and ask(view, '/api/ways-in?x=1', **check)[0] == 400


def test_the_doors_check_names_who_listens_for_the_map():
    from megalodon import open_doors
    at = [ipaddress.ip_address('0.0.0.0')]
    found = [dict(port=443, scope='network', addresses=at, processes=[dict(program='/usr/sbin/nginx', uid=0), dict(program='/usr/sbin/nginx', uid=0)]),
             dict(port=80, scope='network', addresses=at, processes=[]), dict(port=9, scope='loopback', addresses=at, processes=[])]
    assert open_doors._listening(found) == [dict(port=80, program=None, accounts=[]),
                                            dict(port=443, program='/usr/sbin/nginx', accounts=['root'])]
