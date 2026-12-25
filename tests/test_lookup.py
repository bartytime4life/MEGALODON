"""One lookup across the kept evidence. Every record here is synthetic and addresses are documentation ranges."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path

import pytest

from megalodon import cli, command_log, cve_records, egress_watch, enforcement, epss, lookup as lk
from megalodon import response_engine as engine
from megalodon import results, ubuntu_notices as un
from test_attack_weakness import HOST, NGINX, ssh_attack, vulns, waiting
from test_cve_records import record as cve_record
from test_ubuntu_notices import NOTICES, affected, archive, kept, notice, ubuntu  # noqa: F401 - a fixture

NOW = datetime(2026, 12, 25, 12, tzinfo=timezone.utc)
AT = '2026-12-25T11:00:00Z'
SOURCE = '203.0.113.7'
CVE = 'CVE-2026-1002'


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    (tmp_path / 'home').mkdir(mode=0o700)
    monkeypatch.setattr(engine, 'own_addresses', lambda root='/': {HOST})
    monkeypatch.setattr('megalodon.security_report._root_schedule', lambda rooted: None)
    return tmp_path / 'home'


def find(value, **where):
    where.setdefault('now', NOW)
    result = lk.lookup(value, **where)
    assert [p['key'] for p in result['places']] == list(lk.ASKED[result['kind']]), 'every place asked is listed'
    return result, {p['key']: p for p in result['places']}


# ------------------------------------------------------------------ what can be looked up

@pytest.mark.parametrize('text, kind, value', [
    (' 203.0.113.7 ', 'address', '203.0.113.7'), ('2001:DB8::0:1', 'address', '2001:db8::1'),
    ('[2001:db8::1]', 'address', '2001:db8::1'), ('::ffff:203.0.113.7', 'address', '203.0.113.7'),
    ('cve-2024-3094', 'cve', 'CVE-2024-3094'), ('/usr/bin/../sbin/sshd', 'program', '/usr/sbin/sshd'),
    ('//tmp/a b', 'program', '/tmp/a b'), ('libssl3t64:amd64', 'name', 'libssl3t64'), ('g++', 'name', 'g++'),
    ('evil.example', 'name', 'evil.example')])
def test_a_value_is_read_as_one_of_four_kinds(text, kind, value):
    assert lk.parse(text) == (kind, value)


@pytest.mark.parametrize('text, said', [
    (None, 'type an address'), ('  ', 'type an address'), ('10.0.0.0/8', 'not a network'), ('/', 'full path'),
    ('203.0.113.7:443', 'without its port: 203.0.113.7'), ('[2001:db8::1]:443', 'without its port: 2001:db8::1'),
    ('203.0.113', 'not a complete address'), ('fe80::1%eth0', 'leave out the interface'), ('CVE-24-1', 'written like'),
    ('bin/curl', 'full path'), ('a b', 'type an address'), ('a\x00b', 'printable'), ('a\u2028b', 'printable'),
    ('--help', 'type an address'), ('x' * 513, 'at most 512'), ("';DROP TABLE events", 'type an address')])
def test_anything_else_is_refused_with_what_to_type(text, said):
    with pytest.raises(lk.LookupRefused, match=said):
        lk.parse(text)


@pytest.mark.parametrize('value, there, not_there', [
    ('203.0.113.7', ['203.0.113.7:443', 'from 203.0.113.7.', 'src=203.0.113.7,'],
     ['203.0.113.70', '1203.0.113.7', '203.0.113.7.5']),
    ('2001:db8::1', ['[2001:db8::1]:443', 'to 2001:db8::1.'], ['2001:db8::10', '2001:db8::1:2']),
    ('CVE-2024-3094', ['cve-2024-3094.', 'USN: CVE-2024-3094, x'], ['CVE-2024-30940', 'XCVE-2024-3094'])])
def test_a_longer_value_is_not_the_one_looked_up(home, value, there, not_there):
    look = lk.Look(value, now=NOW)
    assert all(look.mentions(dict(detail=[t])) for t in there) and not any(look.mentions(t) for t in not_there)


def test_a_name_is_never_a_word_in_a_sentence(home):
    look = lk.Look('at', root=home, now=NOW)
    assert look.mentions('/usr/bin/at') and look.mentions('at') and look.mentions('/usr/bin/at (pid 3)')
    assert not look.mentions('look at this') and not look.mentions('/usr/bin/at-spi') and not look.mentions('/at/x')
    assert not lk.Look('high', root=home, now=NOW).mentions(dict(severity='high', rule_id='high'))


# ------------------------------------------------------------------ nothing kept, nothing said

@pytest.mark.parametrize('value', [SOURCE, '/usr/bin/x', 'x', CVE])
def test_with_nothing_kept_no_place_says_it_looked_and_nothing_is_called_safe(home, value):
    result, places = find(value, root=home, db_path=home / 'megalodon.db')
    before = sorted(home.rglob('*'))
    assert {p['state'] for p in places.values()} <= {'not_kept', 'incomplete', 'nothing'}
    assert all(p['state'] == 'not_kept' for k, p in places.items() if k not in ('installed',))
    assert all(p['note'] for p in places.values()) and 'That does not mean it is safe' in result['headline']
    assert result['action_authority'] == 'none' and sorted(home.rglob('*')) == before, 'a lookup writes nothing'


# ------------------------------------------------------------------ one story, from every end

@pytest.fixture
def story(home, ubuntu, monkeypatch):  # noqa: F811
    """nginx, listening with a libssl3 that waits for a fix, is attacked from SOURCE."""
    kept(home)
    result = vulns([waiting(300, NGINX, ['libssl3t64'], '0.0.0.0:443')], cves=dict(
        state='compared', unmatched=[], pro_only=[], behind=[dict(
            source='openssl', packages=['libssl3t64'], installed='3.0.13-0ubuntu3.1', fixed='3.0.13-0ubuntu3.2',
            cves=[dict(cve=CVE, kev=None, exploitation=None)], cves_total=1)]))
    results.keep('vulns', result, 1, now=AT)
    engine.write_default_policy()
    engine.run(signals=[ssh_attack(1, SOURCE, 443)], now=NOW - timedelta(minutes=5), protected={HOST}, internal=())
    return ubuntu


def test_the_cve_leads_to_the_package_the_program_and_the_attack(story):
    _, places = find(CVE, root=story)
    [fix] = [r for r in places['updates']['rows'] if r['title'] == 'openssl has a fix waiting']
    assert dict(kind='name', value='libssl3t64') in fix['links'] and '3.0.13-0ubuntu3.2' in fix['text']
    [incident] = places['incidents']['rows']
    assert 'BRUTE_FORCE' in incident['title'] and incident['severity'] == 'HIGH'
    assert f'{NGINX}, which runs code with this flaw' in incident['text']
    assert {SOURCE, NGINX} <= {link['value'] for link in incident['links']}
    [told] = places['notices']['rows']
    assert told['title'].startswith('USN-9001-1: openssl fixed in') and 'older than the fix' in told['text']
    assert places['record']['state'] == places['epss']['state'] == 'not_kept'

    # Each value it leads to finds the same attack.
    for value in ('libssl3t64', NGINX, 'nginx', SOURCE):
        [row] = find(value, root=story)[1]['incidents']['rows']
        assert row['command'] == incident['command'], value
    _, package = find('openssl', root=story)
    assert [r['title'] for r in package['installed']['rows']] == ['libssl3t64 3.0.13-0ubuntu3.1 (amd64)']
    assert package['updates']['total'] >= 1 and package['notices']['total'] == 1

    # Another CVE and another address have no part in it.
    _, other = find('CVE-2026-9999', root=story)
    assert other['updates']['rows'] == other['incidents']['rows'] == other['notices']['rows'] == []
    assert find('203.0.113.70', root=story)[1]['incidents']['rows'] == []


def run(*argv):
    with pytest.raises(SystemExit) as ended:
        cli.main(list(argv))
    return ended.value.code


def test_the_text_and_json_say_the_same(story, capsys, monkeypatch):
    monkeypatch.chdir(story)
    assert run('lookup', SOURCE) == 0
    shown = capsys.readouterr().out
    assert shown.startswith(f'{SOURCE} (address)') and 'BRUTE_FORCE' in shown and 'megalodon timeline show' in shown
    assert lk.NOT_SEARCHED in shown and 'Recorded traffic: Nothing is kept here.' in shown
    assert run('lookup', SOURCE, '--format', 'json') == 0
    assert json.loads(capsys.readouterr().out)['schema'] == lk.SCHEMA
    assert run('lookup', '10.0.0.0/8') == 2 and 'not a network' in capsys.readouterr().err


# ------------------------------------------------------------------ what could not be read is said

def test_one_damaged_record_is_that_places_answer_only(story, home):
    (home / '.local/share/megalodon/ubuntu-notices' / un.FILE).write_bytes(b'not gzip')
    (home / '.local/share/megalodon/knowledge').mkdir(parents=True)
    (home / '.local/share/megalodon/knowledge/manifest.json').write_text('{')
    result, places = find(CVE, root=story)
    assert places['notices']['state'] == places['kev']['state'] == 'unreadable'
    assert places['updates']['state'] == places['incidents']['state'] == 'found'
    assert '2 places could not be read' in result['headline']


def test_a_check_with_a_gap_or_no_result_is_no_clean_answer(home):
    finding = dict(rule_id='X', severity='HIGH', path='/opt/tool', detail='placeholder')
    results.keep('persistence', dict(findings=[finding], gaps=['one folder']), 1, now=AT)
    _, places = find('/opt/other', root=home)
    assert places['checks']['state'] == 'incomplete' and 'could not look at everything' in places['checks']['note']
    assert 'never ran here' in places['checks']['note']
    _, places = find('/opt/tool', root=home)
    [row] = places['checks']['rows']
    assert row['at'] == AT and row['severity'] == 'HIGH' and 'X' in row['title']


def test_a_cve_is_unknown_when_the_last_check_did_not_compare(home, ubuntu):  # noqa: F811
    results.keep('vulns', vulns(), 0, now=AT)
    _, places = find(CVE, root=ubuntu)
    assert places['updates']['state'] == 'incomplete' and 'CVEs are unknown' in places['updates']['note']


def test_notices_of_another_release_do_not_describe_this_machine(home, ubuntu):  # noqa: F811
    kept(home)
    (ubuntu / 'etc/os-release').write_text('ID=ubuntu\nVERSION_ID="26.04"\n')
    _, places = find(CVE, root=ubuntu)
    [row] = places['notices']['rows']
    assert 'Not compared with this machine' in row['text'] and 'do not describe it' in places['notices']['note']
    assert find('CVE-2026-9999', root=ubuntu)[1]['notices']['state'] == 'incomplete'


def test_a_fixed_or_absent_package_is_told_apart(home, ubuntu):  # noqa: F811
    kept(home, [*NOTICES, notice(9009, affected('zlib', '1.3', [('CVE-2026-7001', 'low')]))])
    for cve, said in (('CVE-2026-3001', 'which has the fix'), ('CVE-2026-4001', 'Not installed here'),
                      ('CVE-2026-7001', 'Not installed here'), ('CVE-2026-2001', 'older than the fix')):
        [row] = find(cve, root=ubuntu)[1]['notices']['rows']
        assert said in row['text'], cve


# ------------------------------------------------------------------ the other places

def test_the_cve_record_and_its_likelihood(home):
    share = home / '.local/share/megalodon'
    summary = cve_records.summarize('CVE-2024-3400', cve_record())
    cve_records._write(cve_records._path(cve_records._folder(share / 'cve', create=True), 'CVE-2024-3400'),
                       json.dumps(dict(summary, schema=cve_records.SCHEMA)).encode())
    epss.keep(b'#model_version:v2026.06.15,score_date:2026-12-24T12:55:00Z\ncve,epss,percentile\n'
              b'CVE-2024-3400,0.94300,0.99990\n', origin=dict(kind='file', name='x'), now=NOW)
    _, places = find('CVE-2024-3400', root=home)
    assert places['epss']['rows'][0]['title'].startswith('94.3% chance') and 'nothing about this machine' in \
        places['epss']['rows'][0]['text']
    told = json.dumps(places['record']['rows'])
    assert 'CISA says exploitation is active' in told and 'does not say it is installed here' in told
    _, other = find('CVE-2024-3401', root=home)
    assert (other['epss']['state'], other['record']['state']) == ('nothing', 'not_kept')
    (share / 'cve/records/CVE-2024-3400.json').write_text('{')
    assert find('CVE-2024-3400', root=home)[1]['record']['state'] == 'unreadable', 'a damaged record is not a missing one'


def test_lists_and_what_is_normal(home):
    config = home / '.config/megalodon'
    config.mkdir(parents=True, mode=0o700)
    (config / 'feeds.watchlist').write_text('203.0.113.0/24 # placeholder\nevil.example # placeholder\n')
    egress_watch._write(egress_watch.DEFAULT_MANIFEST, dict(egress_watch._empty(), programs={'/usr/bin/curl': dict(
        networks=['203.0.113.0/24'], ports=['tcp/443'], first_seen=AT, last_seen=AT)}))
    _, places = find(SOURCE, root=home)
    assert 'not proof' in places['lists']['rows'][0]['text']
    assert places['usual']['rows'][0]['links'] == [dict(kind='program', value='/usr/bin/curl')]
    assert 'megalodon listeners baseline' in places['usual']['note'], 'what was not learned is said'
    assert find('evil.example', root=home)[1]['lists']['state'] == 'found'
    assert find('curl', root=home)[1]['usual']['state'] == 'found'
    assert find('198.51.100.9', root=home)[1]['lists']['state'] == 'nothing'


def test_program_starts_are_counted_and_command_lines_stay_in_the_log(home):
    folder = home / '.local/state/megalodon'
    folder.mkdir(parents=True, mode=0o700)
    log = folder / 'commands.jsonl'
    lines = [dict(kind='exec', at=AT, program='/usr/bin/curl', uid=1000, command='curl PRIVATE_ARGUMENT')] * 3
    log.write_text('\n'.join(map(json.dumps, lines)) + '\nnot json\n')
    log.chmod(0o600)
    assert Path(command_log.DEFAULT_LOG).expanduser() == log
    result, places = find('curl', root=home)
    [row] = places['starts']['rows']
    assert row['title'] == '/usr/bin/curl was started 3 times' and 'PRIVATE_ARGUMENT' not in json.dumps(result)
    log.chmod(0o644)
    assert find('curl', root=home)[1]['starts']['state'] == 'unreadable'


def test_a_block_in_force_is_shown_with_how_to_undo_it(home, monkeypatch):
    journal = home / '.local/state/megalodon/enforced.jsonl'
    journal.parent.mkdir(parents=True)
    journal.write_text('')
    monkeypatch.setattr(enforcement, 'active', lambda now=None: [
        dict(id='abc123', action='block_address', target=SOURCE, at=AT, rule_id='BRUTE_FORCE'),
        dict(id='def456', action='block_address', target='203.0.113.70', at=AT)])
    [row] = find(SOURCE, root=home)[1]['responses']['rows']
    assert row['command'] == 'megalodon enforce undo abc123'


def test_the_page_is_bounded_and_what_is_left_out_is_counted(home):
    many = [dict(rule_id=f'R{n}', severity='LOW', path='/opt/tool', address=f'198.51.100.{n}', detail='x' * 5000)
            for n in range(40)]
    results.keep('persistence', dict(findings=many, gaps=[]), 1, now=AT)
    result, places = find('/opt/tool', root=home)
    assert places['checks']['total'] == 40 and len(places['checks']['rows']) == lk.MAX_ROWS
    assert '28 more are not shown' in lk.render(result) and len(json.dumps(result)) < 60_000


def test_control_characters_in_a_record_do_not_reach_the_terminal(home):
    results.keep('persistence', dict(findings=[dict(rule_id='X', severity='LOW', path='/opt/tool',
                                                    detail='a\x1b[2Jb\nc\u202e')], gaps=[]), 1, now=AT)
    shown = lk.render(find('/opt/tool', root=home)[0])
    assert '\x1b' not in shown and '\u202e' not in shown


def test_records_only_root_can_read_are_pointed_to(home, monkeypatch):
    monkeypatch.setattr('megalodon.security_report._root_schedule',
                        lambda rooted: dict(command='sudo /opt/megalodon report'))
    result, _ = find('/tmp/a b;id', root=home)
    assert result['elsewhere']['command'] == "sudo /opt/megalodon lookup '/tmp/a b;id'"
    assert result['elsewhere']['command'] in lk.render(result)


def test_no_connection_is_opened(story, monkeypatch):
    import socket
    monkeypatch.setattr(socket, 'socket', lambda *a, **k: pytest.fail('a lookup opened a socket'))
    monkeypatch.setattr(os, 'posix_spawn', lambda *a, **k: pytest.fail('a lookup ran a program'))
    for value in (SOURCE, 'openssl', CVE):
        find(value, root=story)


def test_every_kind_asks_known_places():
    assert set(lk.ASKED) == set(lk.KINDS) and {k for keys in lk.ASKED.values() for k in keys} == set(lk.PLACES)
    assert archive and lk.STATES == ('found', *lk.STATE_TEXT)
