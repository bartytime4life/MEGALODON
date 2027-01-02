"""`megalodon keys`: the made-up computers in tests/fixtures/login_keys, and how it fails."""
import base64
from datetime import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path
import re

import pytest

from megalodon import login_keys, root_access

SAVED = json.loads((Path(__file__).parent / 'fixtures/login_keys/cases.json').read_text())
BASE, CASES = SAVED['base'], SAVED['cases']
NOW = datetime.fromisoformat(BASE['now'])


def text(*parts):
    return b''.join(len(part).to_bytes(4, 'big') + part for part in parts)


def public(name, kind=b'ssh-ed25519'):
    return text(kind, hashlib.sha256(name.encode()).digest(), *([b'ssh:'] if kind != b'ssh-ed25519' else []))


def fingerprint(name):
    return login_keys._fingerprint(public(name))


def private(form, lock, name):
    """A key file of the right shape that opens nothing."""
    filler, dashes = hashlib.sha512(name.encode()).digest() * 3, '-' * 5
    def block(label, data, head=''):
        body = '\n'.join(re.findall('.{1,64}', base64.b64encode(data).decode()))
        return f'{dashes}BEGIN {label}{dashes}\n{head}{body}\n{dashes}END {label}{dashes}\n'
    if form == 'putty':
        return f'PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: {"none" if lock == "bare" else "aes256-cbc"}\nComment: x\n'
    if form == 'pem':
        locked = 'Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n' if lock == 'passphrase' else ''
        return block('RSA ' + 'PRIVATE KEY', filler, locked)
    kind = b'sk-ssh-ed25519@openssh.com' if form == 'openssh-sk' else b'ssh-ed25519'
    cipher = (b'aes256-ctr', b'bcrypt', b'made up') if lock == 'passphrase' else (b'none', b'none', b'')
    data = b'openssh-key-v1\0' + text(*cipher) + (1).to_bytes(4, 'big') + text(public(name, kind), filler)
    return block('OPENSSH ' + 'PRIVATE KEY', data[:60] if lock == 'torn' else data)


def computer(tmp_path, case):
    root = tmp_path / 'root'
    accounts = {**BASE['accounts'], **case.get('accounts', {})}
    files = {**BASE['files'], **case.get('files', {}),
             'etc/passwd': [f'{name}:x:{uid}:{uid}::{home}:{shell}' for name, (uid, home, shell) in accounts.items()]}
    for name, lines in files.items():
        if lines is None:
            continue
        said = lines if isinstance(lines, str) else ''.join(line + '\n' for line in lines)
        log = name.startswith('var/log')
        said = re.sub(r'(?<=\{)\{(\w+)\}(?=\})|\{(\w+)\}', lambda m: '\0' + (m[1] or m[2]) + '\0', said)
        said = said.replace('{\0', '\0').replace('\0}', '\0')
        said = re.sub('\0(\\w+)\0', lambda m: fingerprint(m[1]) if log else base64.b64encode(public(m[1])).decode(), said)
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(gzip.compress(said.encode()) if name.endswith('.gz') and type(lines) is list else said.encode())
    for name, made in case.get('private', {}).items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(private(*made))
    return str(root)


def checked(tmp_path, case, **more):
    return login_keys.check(computer(tmp_path, case), now=NOW, intended_file=tmp_path / 'none.json', **more)


NAMES = ('laptop', 'old', 'old2', 'phone', 'shared', 'nightly', 'office', 'token')
KNOWN = {fingerprint(name): name for name in NAMES}


def words(key):
    return login_keys.use(key).replace('last use not known', 'not known').replace('last used', 'used') \
        .replace('not seen used since', 'not seen since')


@pytest.mark.parametrize('case', CASES, ids=[c['name'] for c in CASES])
def test_made_up_computer(tmp_path, case):
    result = checked(tmp_path, case)
    short = {f'{kind}:{fingerprint(name)}': f'{kind}:{name}' for name in NAMES for kind in ('root', 'several')}
    assert sorted([k['account'], KNOWN[k['fingerprint']], words(k)] for k in result['keys']) == sorted(case['keys'])
    assert sorted(f'{k["account"]}:{KNOWN[k["fingerprint"]]}' for k in result['keys'] if not k['opens']) == \
        sorted(case.get('closed', []))
    raised = {short.get(f['subject'], f['subject']): f['severity'] for f in result['findings']}
    assert sorted(raised) == sorted(case['alarms'])
    for subject, severity in case.get('severity', {}).items():
        assert raised[subject] == severity
    for name, limits in case.get('limits', {}).items():
        assert next(k for k in result['keys'] if KNOWN[k['fingerprint']] == name)['limits'] == limits
    gaps = ' | '.join([*result['gaps'], *result['coverage_scope']])
    for part in case.get('gaps', ()):
        assert part in gaps
    assert 'unused' not in json.dumps([result['keys'], result['findings'], gaps])


def test_short_logs_do_not_keep_a_removed_key_open(tmp_path):
    from megalodon import results
    case = dict(files={'root/.ssh/authorized_keys': ['ssh-ed25519 {laptop}'],
                       'home/bob/.ssh/authorized_keys': ['ssh-ed25519 {phone}'],
                       'var/log/auth.log': None})
    root = computer(tmp_path, case)

    def run():
        result = login_keys.check(root, now=NOW, intended_file=tmp_path / 'none.json')
        results.keep('keys', result, int(bool(result['findings'])), folder=tmp_path / 'results')
        return results.latest(folder=tmp_path / 'results')['keys']
    assert [f['rule_id'] for f in run()['result']['findings']] == ['KEY_OPENS_ROOT']
    Path(root, 'root/.ssh/authorized_keys').write_text('')
    after = run()
    assert after['findings'] == 0 and after['result']['coverage_scope'] and not after.get('carried')
    assert after['cleared']


def test_nothing_of_a_private_key_is_in_the_result(tmp_path):
    case = next(c for c in CASES if c['name'] == 'private keys')
    said = json.dumps(checked(tmp_path, case))
    for path in case['private']:
        for line in (tmp_path / 'root' / path).read_text().splitlines():
            assert len(line) < 40 or line not in said


def test_a_forced_command_with_a_token_is_not_shown(tmp_path):
    token = 'ghp_' + hashlib.sha256(b'made up').hexdigest()[:36]
    case = dict(files={'home/bob/.ssh/authorized_keys': [f'command="/bin/push {token}" ssh-ed25519 {{laptop}}']})
    said = json.dumps(checked(tmp_path, case))
    assert token not in said and '/bin/push (the rest holds a secret' in said


def test_marking_one_as_intended_lasts_until_it_changes(tmp_path, monkeypatch):
    lines = {'root/.ssh/authorized_keys': ['command="/bin/true" ssh-ed25519 {nightly}']}
    root, marks = computer(tmp_path, dict(files=lines)), tmp_path / 'marks.json'
    ident = f'root:{fingerprint("nightly")}'
    assert login_keys.allow(ident, root, path=marks)['intended'] == [ident]
    assert marks.stat().st_mode & 0o777 == 0o600
    assert not login_keys.check(root, now=NOW, intended_file=marks)['findings']
    path = Path(root, 'root/.ssh/authorized_keys')
    path.write_text(path.read_text().replace('/bin/true', '/bin/sh'))
    again, = login_keys.check(root, now=NOW, intended_file=marks)['findings']
    assert 'changed since' in again['detail'] and 'mark' not in again
    with pytest.raises(login_keys.KeysError):
        login_keys.allow('root:SHA256:none', root, path=marks)
    marks.chmod(0o666)
    assert any('another account' in gap for gap in login_keys.check(root, now=NOW, intended_file=marks)['gaps'])
    with pytest.raises(root_access.AccessError):
        login_keys.allow(ident, root, path=marks)


@pytest.mark.parametrize('before, after', [
    ('command="/usr/bin/backup ' + 'a' * 200 + ' --read"', 'command="/usr/bin/backup ' + 'a' * 200 + ' --write"'),
    ('from="' + '10.0.0.1,' * 50 + '10.0.0.2"', 'from="' + '10.0.0.1,' * 50 + '10.0.0.3"'),
    ('command="get https://bob:{filler}@made-up.test/x --read"', 'command="get https://bob:{filler}@made-up.test/x --write"'),
    ('command="/bin/true",restrict', 'command="/bin/true",restrict,port-forwarding'),
])
def test_a_change_the_list_does_not_show_still_ends_a_mark(tmp_path, before, after):
    filler = hashlib.sha256(b'made up').hexdigest()[:20]
    lines = {'root/.ssh/authorized_keys': [before.replace('{filler}', filler) + ' ssh-ed25519 {nightly}']}
    root, marks = computer(tmp_path, dict(files=lines)), tmp_path / 'marks.json'
    login_keys.allow(f'root:{fingerprint("nightly")}', root, path=marks)
    first = login_keys.check(root, now=NOW, intended_file=marks)
    assert not first['findings'] and filler not in json.dumps(first)
    path = Path(root, 'root/.ssh/authorized_keys')
    path.write_text(path.read_text().replace(before.replace('{filler}', filler), after.replace('{filler}', filler)))
    again, = login_keys.check(root, now=NOW, intended_file=marks)['findings']
    assert 'changed since' in again['detail']


@pytest.mark.parametrize('command', [
    'get https://bob:{}@made-up.test/x', 'PGPASSWORD={} pg_dump db', 'restic --password {} backup', 'mysqldump -p{} db',
    "sh -c 'cd /tmp; mysqldump -p{} db'", 'backup --token={}', 'curl -u bob:{} https://made-up.test'])
def test_a_mark_and_the_list_hold_nothing_made_from_a_secret(tmp_path, command):
    """A new password in the command leaves the mark as it is, so the mark cannot be used to guess the password."""
    marks = set()
    for name in (b'one', b'two'):
        filler = hashlib.sha256(name).hexdigest()[:20]
        line = f'command="{command.format(filler)}" ssh-ed25519 {{nightly}}'
        root = computer(tmp_path / name.decode(), dict(files={'root/.ssh/authorized_keys': [line]}))
        said = json.dumps(login_keys.check(root, now=NOW, intended_file=tmp_path / 'none.json'))
        assert filler not in said and 'is not shown' in said
        login_keys.allow(f'root:{fingerprint("nightly")}', root, path=tmp_path / f'{name.decode()}.json')
        marks.add((tmp_path / f'{name.decode()}.json').read_text())
    assert len(marks) == 1


@pytest.mark.skipif(os.geteuid() == 0, reason='root reads every file')
def test_what_this_account_cannot_read_is_a_gap(tmp_path):
    root = computer(tmp_path, CASES[0])
    for name in ('home/bob/.ssh/authorized_keys', 'var/log/auth.log'):
        Path(root, name).chmod(0)
    result = login_keys.check(root, now=NOW, intended_file=tmp_path / 'none.json')
    assert not result['keys'] and any('run as root' in gap for gap in result['gaps'])


def test_no_password_file_is_an_error_not_a_clean_result(tmp_path):
    with pytest.raises(login_keys.KeysError, match='/etc/passwd'):
        login_keys.check(str(tmp_path), now=NOW)


@pytest.mark.parametrize(('options', 'read'), [
    ('from="a,b",no-pty', {'from': ['a,b'], 'no-pty': [None]}), ('command="say \\"hi\\""', {'command': ['say "hi"']}),
    ('FROM="a"', {'from': ['a']}), ('from', None), ('no-pty="x"', None), ('no-pty,', {'no-pty': [None]}), ('no-pty;restrict', None),
    ('command="open', None), ('command="a",command="b"', None), ('from="a",from="b"', None), ('principals="a"', None),
    ('cert-authority,principals="a"', {'cert-authority': [None], 'principals': ['a']})])
def test_options_are_split_as_sshd_splits_them(options, read):
    # The comma at the end, repeated options and unknown ones were tried on a real OpenSSH 10.2 server.
    assert login_keys._options(options) == read


@pytest.mark.parametrize('value', ['', 'Z', '2027', '20271301', '2027010125', '20270101Zz', 'tomorrow'])
def test_an_expiry_sshd_cannot_read_is_none(value):
    assert login_keys._expiry(value) is None


def test_a_shared_key_whose_options_change_is_raised_again(tmp_path):
    lines = {f'home/{name}/.ssh/authorized_keys': ['command="/bin/true" ssh-ed25519 {shared}'] for name in ('bob', 'amy')}
    root, marks = computer(tmp_path, dict(files=lines)), tmp_path / 'marks.json'
    login_keys.allow(f'several:{fingerprint("shared")}', root, path=marks)
    assert not login_keys.check(root, now=NOW, intended_file=marks)['findings']
    path = Path(root, 'home/amy/.ssh/authorized_keys')
    path.write_text(path.read_text().replace('/bin/true', '/bin/sh'))
    again, = login_keys.check(root, now=NOW, intended_file=marks)['findings']
    assert 'changed since' in again['detail']


@pytest.mark.parametrize(('lines', 'known'), [
    (['Match User bob', '    AuthenticationMethods publickey,password'], False),
    (['Match User bob', '    LogLevel QUIET'], False),
    (['Match User bob', '    SyslogFacility LOCAL3'], False),
    (['Match User bob', '    Include /etc/ssh/more/*.conf'], False),
    (['Match User bob', '    Include /elsewhere/more.conf'], False),
    (['Match User bob', '    AuthenticationMethods publickey', '    PasswordAuthentication no'], True),
    (['Match User bob', '    # AuthenticationMethods publickey,password'], True)])
def test_a_condition_that_can_hide_a_sign_in_leaves_the_last_use_not_known(tmp_path, lines, known):
    case = dict(files={'home/bob/.ssh/authorized_keys': ['ssh-ed25519 {laptop}'], 'etc/ssh/sshd_config': lines,
                       'etc/ssh/more/a.conf': ['AuthenticationMethods publickey,password']})
    result = checked(tmp_path, case)
    key, = result['keys']
    assert bool(key['not_seen_since']) is known
    assert known or any('when a key was last used is not known' in each for each in result['coverage_scope'])


def test_a_public_key_file_beside_a_private_key_counts_only_where_it_is_its_other_half(tmp_path):
    """Without a fingerprint of its own, as in the older form, the key's file must hold the public key beside it."""
    case = dict(files={'root/.ssh/authorized_keys': ['ssh-ed25519 {laptop}'],
                       'home/bob/.ssh/old.pem.pub': ['ssh-ed25519 {laptop}']},
                private={'home/bob/.ssh/old.pem': ['pem', 'bare', 'bob']})
    def raised():
        return next(f for f in checked(tmp_path, case)['findings'] if f['rule_id'] == 'PRIVATE_KEY_NO_PASSPHRASE')
    stale = raised()
    assert stale['severity'] == 'MEDIUM' and 'which accounts it opens is not known' in stale['detail']
    path = tmp_path / 'pair.pem'
    dashes, half = '-' * 5, hashlib.sha256(b'laptop').digest()
    body = base64.b64encode(b'\x30' * 40 + half + b'\x01' * 40).decode()
    path.write_text(f'{dashes}BEGIN EC PRIVATE KEY{dashes}\n{body}\n{dashes}END EC PRIVATE KEY{dashes}\n')
    found = login_keys._private_key(path.read_text(), f'ssh-ed25519 {base64.b64encode(public("laptop")).decode()} x')
    assert found['fingerprint'] == fingerprint('laptop')


def test_a_putty_key_is_known_by_the_public_half_in_its_own_file():
    half = base64.b64encode(public('laptop')).decode()
    said = f'PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: x\nPublic-Lines: 2\n{half[:64]}\n{half[64:]}\n' \
        'Private-Lines: 1\nAAAA\n'
    assert login_keys._private_key(said)['fingerprint'] == fingerprint('laptop')


@pytest.mark.parametrize('spelled', ['~/fleet_ca.pub', '/root/fleet_ca.pub', 'root/fleet_ca.pub'])
def test_a_signing_key_file_named_from_roots_home_is_read(tmp_path, spelled):
    case = dict(files={'etc/ssh/sshd_config': [f'TrustedUserCAKeys {spelled}'],
                       'root/fleet_ca.pub': ['ssh-ed25519 {office}']})
    key, = checked(tmp_path, case)['keys']
    assert key['account'] == 'any' and key['file'] == '/root/fleet_ca.pub'
