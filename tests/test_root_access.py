"""`megalodon access`: the made-up computers in tests/fixtures/root_access, and how it fails."""
import json
import os
from pathlib import Path
import stat

import pytest

from megalodon import root_access as access

CASES = json.loads((Path(__file__).parent / 'fixtures/root_access/cases.json').read_text())
needs_sudo = pytest.mark.skipif(access._reader() is None, reason="sudo's own cvtsudoers is not installed")


def computer(tmp_path, case):
    """Write one made-up computer. A later line for the same account replaces the base one."""
    root = tmp_path / 'root'
    (root / 'etc').mkdir(parents=True)
    (root / 'etc/hostname').write_text('made-up\n')
    for name in ('passwd', 'group', 'shadow'):
        lines = {line.split(':')[0]: line for line in (*CASES['base'][name], *case.get(name, ()))}
        (root / 'etc' / name).write_text('\n'.join(lines.values()) + '\n')
    if 'sudoers' in case:
        (root / 'etc/sudoers').write_text(case['sudoers'])
    for name, mode in case.get('files', {}).items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('#!/bin/sh\n')
        path.chmod(int(mode, 8))
    for name, mode in case.get('folders', {}).items():
        (root / name).chmod(int(mode, 8))
    return root


@needs_sudo
@pytest.mark.parametrize('case', CASES['cases'], ids=[c['name'] for c in CASES['cases']])
def test_made_up_computer(tmp_path, case):
    result = access.check(computer(tmp_path, case), intended_file=tmp_path / 'none.json')
    assert sorted([w['id'], w['judgement']] for w in result['ways']) == sorted(case['ways'])
    assert sorted(f['subject'] for f in result['findings']) == sorted(case['alarms'])
    for ident, password in case.get('password', {}).items():
        assert next(w for w in result['ways'] if w['id'] == ident)['password'] == password
    for ident, names in case.get('except', {}).items():
        assert next(w for w in result['ways'] if w['id'] == ident)['except'] == names
    assert result['gaps'] == []


def rules(*specs, **more):
    """What cvtsudoers would answer, for the parts it cannot be made to give everywhere."""
    return dict(User_Specs=[dict(User_List=[dict(username=user)], Host_List=[dict(hostname='ALL')],
                                 Cmnd_Specs=[dict(runasusers=[dict(username='root')], Commands=commands)])
                            for user, commands in specs], **more)


def checked(tmp_path, answer, case=None, **extra):
    """One check of a made-up computer, with `answer` (or what it raises) as sudo's own reading."""
    def convert(path):
        if isinstance(answer, Exception):
            raise answer
        return answer
    root = computer(tmp_path, dict(case or {}, sudoers='# made up\n'))
    return access.check(root, intended_file=tmp_path / 'intended.json', convert=convert, **extra)


@pytest.mark.parametrize('said', ['not installed', 'refused the rules'])
def test_rules_that_cannot_be_read_are_unknown_not_clean(tmp_path, said):
    result = checked(tmp_path, access.AccessError(said))
    assert result['gaps'] == [f'what sudo allows is not known: {said}']


def test_a_rule_whose_commands_are_not_defined_is_a_gap(tmp_path):
    for answer in (rules(('bob', [])), rules(('bob', [dict(cmndalias='MISSING')]))):
        folder = tmp_path / str(len(list(tmp_path.iterdir())))
        folder.mkdir()
        assert checked(folder, answer)['gaps'] == ['a sudo rule names commands no line defines, and is not judged']


def test_accounts_hosts_and_directories_it_cannot_look_up_are_gaps(tmp_path):
    answer = rules(('ghost', [dict(command='/usr/bin/vim')]), ('bob', [dict(command='/usr/bin/vim')]))
    answer['User_Specs'][1]['Host_List'] = [dict(netgroup='desktops')]
    answer['User_Specs'][0]['User_List'].append(dict(netgroup='admins'))
    root = computer(tmp_path, dict(sudoers='# made up\n'))
    (root / 'etc/nsswitch.conf').write_text('passwd: files ldap\n')
    (root / 'etc/sudoers-rs').write_text('')
    gaps = ' '.join(access.check(root, intended_file=tmp_path / 'none', convert=lambda path: answer)['gaps'])
    for said in ('ghost', 'network or a netgroup', 'names a netgroup', '(ldap)', 'sudoers-rs'):
        assert said in gaps


@pytest.mark.skipif(os.geteuid() == 0, reason='root reads every file')
def test_files_this_account_cannot_read_are_gaps(tmp_path):
    root = computer(tmp_path, dict(sudoers='bob ALL=(root) ALL\n'))
    for name in ('sudoers', 'shadow'):
        (root / 'etc' / name).chmod(0)
    gaps = access.check(root, intended_file=tmp_path / 'none')['gaps']
    assert len(gaps) == 2 and all('run as root' in gap for gap in gaps)


def reader(tmp_path, script):
    path = tmp_path / 'reader'
    path.write_text('#!/bin/sh\n' + script)
    path.chmod(0o755)
    return str(path)


@pytest.mark.parametrize(('script', 'said'), [
    ('echo "syntax error near line 3" >&2; exit 1', 'refused the rules: syntax error near line 3'),
    ('echo "{ CWD {"', 'cannot be read'), ('echo "[]"', 'cannot be read'), ('sleep 9', 'did not finish')])
def test_a_reader_that_fails_gives_no_rules(tmp_path, monkeypatch, script, said):
    monkeypatch.setattr(access, 'READER_SECONDS', 0.3)
    with pytest.raises(access.AccessError, match=said):
        access._convert('/dev/null', reader(tmp_path, script))


def test_a_missing_reader_is_said(monkeypatch):
    monkeypatch.setattr(access, 'READERS', ('/nowhere/cvtsudoers',))
    with pytest.raises(access.AccessError, match='not installed'):
        access._convert('/dev/null')


@needs_sudo
@pytest.mark.parametrize('sudoers', ['bob ALL=(root) CWD=/tmp /usr/bin/vim\namy ALL=(root) ALL\n', 'bob ALL=(root\n',
                                     'bob ALL=(root) MISSING\n'])
def test_rules_the_real_reader_stumbles_on_are_never_clean(tmp_path, sudoers):
    result = access.check(computer(tmp_path, dict(sudoers=sudoers)), intended_file=tmp_path / 'none')
    assert result['gaps'] or 'sudo:bob:/usr/bin/vim' in [f['subject'] for f in result['findings']]


def test_every_judgement_is_explained():
    assert {'shell', 'changeable', 'edits_root', 'full', 'full_with_exceptions', 'command'} <= set(access.JUDGEMENTS)
    guide = (Path(__file__).parents[1] / 'docs/root-access.md').read_text()
    for program in access.SHELLS:
        assert f'`{program}`' in guide, program


def test_an_intended_way_is_quiet_until_it_changes(tmp_path):
    vim, kept = rules(('bob', [dict(command='/usr/bin/vim /etc/motd')])), tmp_path / 'intended.json'
    root, ident = computer(tmp_path, dict(sudoers='# made up\n')), 'sudo:bob:/usr/bin/vim /etc/motd'

    def run(answer):
        return access.check(root, intended_file=kept, convert=lambda path: answer)
    first = run(vim)
    assert [f['rule_id'] for f in first['findings']] == ['ROOT_BY_NARROW_RULE']
    assert 'sudoedit /etc/motd' in first['findings'][0]['detail']
    access.intend(ident, root, path=kept, convert=lambda path: vim)
    assert stat.S_IMODE(kept.stat().st_mode) == 0o600
    quiet = run(vim)
    assert not quiet['findings'] and quiet['to_review'] == 0 and quiet['ways'][0]['intended']
    vim['User_Specs'][0]['Cmnd_Specs'][0]['Options'] = [dict(authenticate=False)]      # now without a password
    assert [f['subject'] for f in run(vim)['findings']] == [ident]
    with pytest.raises(access.AccessError, match='not a way to root here'):
        access.intend('sudo:bob:ALL', root, path=kept, convert=lambda path: vim)


def test_a_full_way_that_changed_is_medium(tmp_path):
    full, kept = rules(('bob', [dict(command='ALL')])), tmp_path / 'intended.json'
    root = computer(tmp_path, dict(sudoers='# made up\n'))
    access.intend('sudo:bob:ALL', root, path=kept, convert=lambda path: full)
    full['User_Specs'][0]['Cmnd_Specs'][0]['Options'] = [dict(authenticate=False)]
    found = access.check(root, intended_file=kept, convert=lambda path: full)['findings']
    assert [(f['rule_id'], f['severity']) for f in found] == [('INTENDED_ACCESS_CHANGED', 'MEDIUM')]


@pytest.mark.parametrize('spoil', ['open', 'link', 'junk'])
def test_an_intended_list_that_cannot_be_trusted_hides_nothing(tmp_path, spoil):
    kept = tmp_path / 'intended.json'
    answer = rules(('bob', [dict(command='/usr/bin/vim')]))
    root = computer(tmp_path, dict(sudoers='# made up\n'))
    access.intend('sudo:bob:/usr/bin/vim', root, path=kept, convert=lambda path: answer)
    if spoil == 'open':
        kept.chmod(0o666)
    elif spoil == 'link':
        kept.rename(tmp_path / 'real')
        kept.symlink_to(tmp_path / 'real')
    else:
        kept.write_text('{"schema": 1}')
    result = access.check(root, intended_file=kept, convert=lambda path: answer)
    assert len(result['findings']) == 1 and str(kept) in result['gaps'][0]


def test_no_password_field_is_kept(tmp_path):
    case = dict(shadow=['bob:$made$up$secret:1:0:99999:7:::', 'amy::1:0:99999:7:::'])
    text = json.dumps(checked(tmp_path, rules(), case))
    assert 'made$up' not in text and 'empty-password:amy' in text


@pytest.mark.parametrize('pattern,path,fits', [
    ('^/usr/bin/true$', '/usr/bin/vim', False), ('^/usr/bin/vim$', '/usr/bin/vim', True),
    ('^(?i)/USR/bin/vim$', '/usr/bin/vim', True), ('^/USR/bin/vim$', '/usr/bin/vim', False),
    ('^/usr/bin/[[:alpha:]]+$', '/usr/bin/vim', None), ('^/usr/bin/(vim$', '/usr/bin/vim', None)])
def test_a_regular_expression_is_matched_or_said_to_be_unknown(pattern, path, fits):
    assert access._fits_regex(pattern, path) is fits


def test_a_regular_expression_it_cannot_follow_is_a_gap(tmp_path):
    result = checked(tmp_path, rules(('bob', [dict(command='^/usr/bin/[[:alpha:]]+$')])))
    assert [w['judgement'] for w in result['ways']] == ['command'] and not result['findings']
    assert any('cannot follow' in gap for gap in result['gaps'])


def test_a_container_socket_everyone_can_write_is_a_way_for_everyone(tmp_path, monkeypatch):
    import socket
    root = computer(tmp_path, {})
    (root / 'run').mkdir(exist_ok=True)
    monkeypatch.chdir(root / 'run')         # the path may be too long for a socket's name
    with socket.socket(socket.AF_UNIX) as server:
        server.bind('docker.sock')
        os.chmod('docker.sock', 0o606)
        ways = access.ways(root)[0]
        os.chmod('docker.sock', 0o600)
        assert access.ways(root)[0] == []
    assert [(w['id'], w['judgement'], w['can_sign_in']) for w in ways] == [('socket:ALL:/run/docker.sock', 'full', True)]


@needs_sudo
def test_leaving_another_account_out_ends_what_was_accepted(tmp_path):
    kept = tmp_path / 'intended.json'
    root = computer(tmp_path, dict(sudoers='ALL, !bob ALL=(root) /usr/bin/vim\n'))
    access.intend('sudo:ALL:/usr/bin/vim', root, path=kept)
    assert access.check(root, intended_file=kept)['findings'] == []
    (root / 'etc/sudoers').write_text('ALL ALL=(root) /usr/bin/vim\n')
    found = access.check(root, intended_file=kept)['findings']
    assert [f['subject'] for f in found] == ['sudo:ALL:/usr/bin/vim'] and 'Every account may' in found[0]['detail']


def test_the_place_follows_included_files(tmp_path):
    root = computer(tmp_path, dict(sudoers='Defaults env_reset\n@includedir /etc/sudoers.d\nroot ALL=(ALL) ALL\n'))
    (root / 'etc/sudoers.d').mkdir()
    (root / 'etc/sudoers.d/bob').write_text('# a note\nbob ALL=(root) \\\n  /usr/bin/vim\n')
    (root / 'etc/sudoers.d/skip.me').write_text('amy ALL=(root) ALL\n')
    assert access._rule_lines(root, '/etc/sudoers') == [('/etc/sudoers.d/bob', 2), ('/etc/sudoers', 3)]


@pytest.mark.skipif(os.geteuid() != 0, reason='needs root to make files of two accounts')
def test_a_script_its_owner_can_change_and_one_in_a_sticky_folder(tmp_path):
    root = computer(tmp_path, dict(files={'opt/mine.sh': '0755', 'tmp/theirs.sh': '0755'}))
    bob = access.accounts(root)['bob']
    os.chown(root / 'opt/mine.sh', bob['uid'], bob['gid'])
    (root / 'tmp').chmod(0o1777)
    assert access._can_change(root, '/opt/mine.sh', bob, {bob['gid']}) == '/opt/mine.sh'
    assert access._can_change(root, '/tmp/theirs.sh', bob, {bob['gid']}) is None
    assert access._can_change(root, '/tmp/not-there.sh', bob, {bob['gid']}) == '/tmp'


def test_the_report_lists_every_way_and_offers_the_right_choices(tmp_path):
    from datetime import datetime, timezone

    from megalodon import security_report
    result = checked(tmp_path, rules(('bob', [dict(command='/usr/bin/vim')]), ('amy', [dict(command='ALL')])))
    now = datetime.now(timezone.utc)
    record = dict(check='access', at=now.isoformat(), ran=True, exit_code=1, findings=1, result=result)
    view = security_report._check_view('access', record, now)
    assert view['ways']['text'].startswith('2 ways to root, 2 not marked') and len(view['ways']['items']) == 2
    # A short list keeps the ones nobody has marked as intended.
    many = [dict(result['ways'][0], account=f'known{n}', intended=True) for n in range(20)] + [dict(result['ways'][0], account='new')]
    listed = security_report._check_view('access', dict(record, result=dict(result, ways=many)), now)['ways']
    assert listed['items'][0].startswith('new, by sudo') and listed['more'] == 21 - len(listed['items'])
    commands = [c['command'] for c in view['findings'][0]['choices']]
    assert "megalodon access allow sudo:bob:/usr/bin/vim" in commands
    assert not any('enforce' in c or 'block' in c for c in commands)


def test_access_check_redacts_stdout_without_mutating_local_findings(monkeypatch, capsys):
    from argparse import Namespace
    from megalodon import cli

    finding = {"account": "fixture-user", "detail": "fixture-detail", "severity": "HIGH"}
    report = {"findings": [dict(finding)]}
    saved = []
    monkeypatch.setattr(access, "check", lambda: report)
    monkeypatch.setattr(cli, "_keep", lambda args, value: saved.append(value))
    assert cli._access(Namespace(access_command="check", alert=False)) == 1
    shown = json.loads(capsys.readouterr().out)
    assert shown["findings"] == [{"account": "[REDACTED]", "detail": "[REDACTED]", "severity": "HIGH"}]
    assert saved == [{"findings": [finding]}]
