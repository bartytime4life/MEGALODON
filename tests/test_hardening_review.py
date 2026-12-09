"""Read-only hardening checks over a synthetic /proc and /etc tree."""
import hashlib
import json
import os
import subprocess

import pytest

from megalodon import hardening_review, provider_containment
from megalodon.hardening_review import SCHEMA, STATES, listeners, main, review

NOW = '2026-10-18T05:00:00Z'
GOOD = {'kernel/randomize_va_space': '2', 'kernel/kptr_restrict': '1', 'kernel/dmesg_restrict': '1',
        'kernel/yama/ptrace_scope': '1', 'fs/protected_symlinks': '1', 'fs/protected_hardlinks': '1',
        'fs/suid_dumpable': '0', 'net/ipv4/tcp_syncookies': '1', 'net/ipv4/conf/all/rp_filter': '1',
        'net/ipv4/conf/all/accept_redirects': '0', 'net/ipv6/conf/all/accept_redirects': '0',
        'net/ipv4/conf/all/accept_source_route': '0', 'net/ipv4/ip_forward': '0'}
TCP_HEADER = '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n'


def row(local, state):
    return f'   0: {local} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000     0        0 1 1\n'


@pytest.fixture(autouse=True)
def no_execution(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError('hardening review must never run a program')
    for name in ('run', 'Popen', 'call', 'check_call', 'check_output'):
        monkeypatch.setattr(subprocess, name, refuse)
    monkeypatch.setattr(os, 'system', refuse)


@pytest.fixture(autouse=True)
def little_endian_tables(monkeypatch):
    # row() fixtures write little-endian address words; listeners() decodes through provider_containment.
    monkeypatch.setattr(provider_containment, '_BYTE_ORDER', 'little')


@pytest.fixture
def root(tmp_path):
    for rel, value in GOOD.items():
        path = tmp_path/'proc/sys'/rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value+'\n')
    (tmp_path/'proc/net').mkdir(parents=True)
    (tmp_path/'proc/net/tcp').write_text(TCP_HEADER + row('0100007F:0277', '0A'))
    (tmp_path/'etc/apt/apt.conf.d').mkdir(parents=True)
    (tmp_path/'etc/apt/apt.conf.d/20auto-upgrades').write_text('APT::Periodic::Unattended-Upgrade "1";\n')
    return tmp_path


def by_id(result):
    return {check['id']: check for check in result['checks']}


def test_hardened_tree_passes_and_reports_shape(root):
    result = review(root, now=lambda: NOW)
    assert result['schema'] == SCHEMA and result['action_authority'] == 'none'
    checks = by_id(result)
    assert all(checks[c[0]]['state'] == 'pass' for c in hardening_review.SYSCTL)
    assert checks['ip_forward']['state'] == 'pass' and checks['auto_updates']['state'] == 'review'
    assert checks['exposed_listeners']['state'] == 'pass'
    assert {checks[c[0]]['state'] for c in hardening_review.SSH} == {'not_applicable'}
    assert all(c['action_status'] == 'not_attempted' and c['state'] in STATES for c in result['checks'])
    assert sum(result['summary'].values()) == len(result['checks'])


def test_weak_missing_and_unreadable_parameters(root):
    (root/'proc/sys/kernel/kptr_restrict').write_text('0\n')
    (root/'proc/sys/kernel/yama/ptrace_scope').unlink()
    (root/'proc/sys/fs/suid_dumpable').unlink()
    (root/'proc/sys/fs/suid_dumpable').mkdir()
    (root/'proc/sys/net/ipv4/ip_forward').write_text('1\n')
    checks = by_id(review(root))
    assert checks['kptr_restrict']['state'] == 'fail' and checks['kptr_restrict']['observed'] == '0'
    assert checks['ptrace_scope']['state'] == 'unknown' and checks['ptrace_scope']['observed'] == 'not present'
    assert checks['suid_dumpable']['state'] == 'unknown' and checks['suid_dumpable']['observed'] == 'unreadable'
    assert checks['ip_forward']['state'] == 'review' and 'Container runtimes' in checks['ip_forward']['note']


def test_ssh_defaults_includes_first_value_and_match(root):
    ssh = root/'etc/ssh'
    (ssh/'sshd_config.d').mkdir(parents=True)
    (ssh/'sshd_config.d/10-local.conf').write_text('PasswordAuthentication no\n')
    (ssh/'sshd_config').write_text('Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n'
                                   'Include /etc/../tmp/evil.conf\nMatch User backup\n  PermitRootLogin yes\n')
    checks = by_id(review(root))
    assert checks['ssh_password_auth']['state'] == 'pass' and checks['ssh_password_auth']['observed'] == 'no'
    root_login = checks['ssh_root_login']
    # sshd would read the refused outside include, so the default is not assumed.
    assert root_login['state'] == 'unknown'
    assert 'Match blocks' in root_login['note'] and 'outside /etc/ssh' in root_login['note']
    (ssh/'sshd_config').write_text('Include /etc/ssh/sshd_config.d/*.conf\nMatch User backup\n  PermitRootLogin yes\n')
    root_login = by_id(review(root))['ssh_root_login']
    assert root_login['state'] == 'pass' and 'OpenSSH default' in root_login['observed']



def test_ssh_values_are_split_into_words_as_sshd_splits_them(root):
    """sshd drops the quotes around a value and ends it at a word starting with `#`: these all say no (sshd -T on
    OpenSSH 9.6 prints `passwordauthentication no`, `permitrootlogin no` and `permitemptypasswords no`)."""
    ssh = root/'etc/ssh'
    (ssh/'conf d').mkdir(parents=True)
    (ssh/'conf d/10-keys.conf').write_text('PasswordAuthentication "no"\n')
    (ssh/'sshd_config').write_text('Include "/etc/ssh/conf d/*.conf"\nPermitRootLogin \'no\'\n'
                                   'PermitEmptyPasswords no # never\n')
    checks = by_id(review(root))
    assert {k: (checks[k]['state'], checks[k]['observed']) for k in
            ('ssh_password_auth', 'ssh_root_login', 'ssh_empty_passwords')} == {
        'ssh_password_auth': ('pass', 'no'), 'ssh_root_login': ('pass', 'no'), 'ssh_empty_passwords': ('pass', 'no')}
    assert 'note' not in checks['ssh_password_auth'], 'the quoted include was read'


def test_an_escaped_glob_character_in_an_include_is_literal(root):
    """sshd keeps a backslash it does not know as an escape and glob(3) reads `\\?` as a plain `?`: Include
    policy\\?.conf reads only the file policy?.conf (sshd -T on OpenSSH 9.6: passwordauthentication yes), not
    policy1.conf, which sorts first."""
    ssh = root/'etc/ssh'
    ssh.mkdir(parents=True)
    (ssh/'policy?.conf').write_text('PasswordAuthentication yes\n')
    (ssh/'policy1.conf').write_text('PasswordAuthentication no\n')
    (ssh/'sshd_config').write_text('Include policy\\?.conf\n')
    assert by_id(review(root))['ssh_password_auth']['observed'] == 'yes'
    (ssh/'sshd_config').write_text('Include policy?.conf\n')
    assert by_id(review(root))['ssh_password_auth']['observed'] == 'no'

def test_an_escaped_glob_character_in_an_include_is_literal(root):
    """sshd keeps a backslash it does not know as an escape and glob(3) reads `\\?` as a plain `?`: Include
    policy\\?.conf reads only the file policy?.conf (sshd -T on OpenSSH 9.6: passwordauthentication yes), not
    policy1.conf, which sorts first. (The same test as in #1212, whose word splitting this reader includes.)"""
    ssh = root/'etc/ssh'
    ssh.mkdir(parents=True)
    (ssh/'policy?.conf').write_text('PasswordAuthentication yes\n')
    (ssh/'policy1.conf').write_text('PasswordAuthentication no\n')
    (ssh/'sshd_config').write_text('Include policy\\?.conf\n')
    assert by_id(review(root))['ssh_password_auth']['observed'] == 'yes'
    (ssh/'sshd_config').write_text('Include policy?.conf\n')
    assert by_id(review(root))['ssh_password_auth']['observed'] == 'no'


def test_a_match_block_in_an_included_file_ends_with_that_file(root):
    """sshd keeps an included file's Match block to that file and reads on in the file that included it. A drop-in
    with a Match block stopped the whole read, so `PermitRootLogin yes` after the Include was never seen and the
    OpenSSH default passed."""
    ssh = root/'etc/ssh'
    (ssh/'sshd_config.d').mkdir(parents=True)
    (ssh/'sshd_config.d/50-sftp.conf').write_text('Match Group sftp\n  ForceCommand internal-sftp\n')
    (ssh/'sshd_config').write_text('Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n'
                                   'PasswordAuthentication no\n')
    checks = by_id(review(root))
    assert (checks['ssh_root_login']['state'], checks['ssh_root_login']['observed']) == ('fail', 'yes')
    assert checks['ssh_password_auth']['state'] == 'pass' and 'Match blocks' in checks['ssh_root_login']['note']
    # Within the included file, what follows its Match is still the block.
    (ssh/'sshd_config.d/50-sftp.conf').write_text('Match Group sftp\n  PermitRootLogin no\n')
    (ssh/'sshd_config').write_text('Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n')
    assert by_id(review(root))['ssh_root_login']['state'] == 'fail'

@pytest.mark.parametrize('value, state', [('no', 'pass'), ('prohibit-password', 'pass'),
                                          ('without-password', 'pass'), ('Forced-Commands-Only', 'pass'),
                                          ('yes', 'fail')])
def test_root_login_with_a_key_and_a_forced_command_only_is_refused_without_a_password(root, value, state):
    """sshd lets root in under forced-commands-only only by public key, and only with a forced command; every other
    login of root is refused. It is stricter than prohibit-password, not a failure."""
    ssh = root/'etc/ssh'
    ssh.mkdir(parents=True, exist_ok=True)
    (ssh/'sshd_config').write_text(f'PermitRootLogin {value}\n')
    assert by_id(review(root))['ssh_root_login']['state'] == state


def test_every_expected_value_fits_the_dashboard(root):
    """The dashboard refuses a review whose expected text is longer than 64 characters, and then shows none of it."""
    ssh = root/'etc/ssh'
    for config in (None, 'PermitRootLogin yes\n'):
        if config is not None:
            ssh.mkdir(parents=True, exist_ok=True)
            (ssh/'sshd_config').write_text(config)
        assert all(len(check['expected']) <= 64 for check in review(root)['checks'])


def test_ssh_failures_and_symlinked_include(root, tmp_path_factory):
    ssh = root/'etc/ssh'
    (ssh/'sshd_config.d').mkdir(parents=True)
    outside = tmp_path_factory.mktemp('outside')/'x.conf'
    outside.write_text('PasswordAuthentication no\n')
    (ssh/'sshd_config.d/link.conf').symlink_to(outside)
    (ssh/'sshd_config').write_text('Include sshd_config.d/*.conf\nPermitRootLogin yes\nPermitEmptyPasswords yes\n')
    checks = by_id(review(root))
    # The refused include comes first, so it could set an earlier, winning value.
    assert checks['ssh_root_login']['state'] == 'unknown'
    assert checks['ssh_root_login']['observed'] == 'yes (an earlier unread section may set it first)'
    # The refused include might set it, so the OpenSSH default is not assumed.
    assert checks['ssh_password_auth']['state'] == 'unknown'
    assert 'could not be read' in checks['ssh_password_auth']['note']


def test_apt_last_setting_wins_and_non_apt_hosts(root):
    (root/'etc/apt/apt.conf.d/99-off').write_text('// local\nAPT::Periodic::Unattended-Upgrade "0";\n')
    assert by_id(review(root))['auto_updates']['state'] == 'fail'
    (root/'etc/apt/apt.conf.d/99-off').unlink()
    (root/'etc/apt/apt.conf.d/20auto-upgrades').unlink()
    assert by_id(review(root))['auto_updates']['observed'] == 'not configured'
    for path in (root/'etc/apt/apt.conf.d').iterdir():
        path.unlink()
    (root/'etc/apt/apt.conf.d').rmdir()
    assert by_id(review(root))['auto_updates']['state'] == 'unknown'


def test_apt_conf_is_read_after_apt_conf_d(root):
    """APT reads /etc/apt/apt.conf after apt.conf.d, so its setting wins (`apt-config dump` with APT 2.7 gives
    Unattended-Upgrade "0" for this tree)."""
    (root/'etc/apt/apt.conf').write_text('APT::Periodic::Unattended-Upgrade "0";\n')
    check = by_id(review(root))['auto_updates']
    assert (check['state'], check['observed']) == ('fail', 'disabled')
    (root/'etc/apt/apt.conf').write_text('APT::Periodic::Enable "0";\n')
    assert by_id(review(root))['auto_updates']['observed'] == 'disabled by APT::Periodic::Enable "0"'
    (root/'etc/apt/apt.conf').write_text('// nothing set here\n')
    assert by_id(review(root))['auto_updates']['state'] == 'review'


def test_listeners_exclude_loopback_and_non_listening_sockets(root):
    (root/'proc/net/tcp').write_text(TCP_HEADER + row('00000000:0016', '0A') + row('0100007F:0277', '0A')
                                     + row('0F02000A:9C40', '01'))
    (root/'proc/net/tcp6').write_text(TCP_HEADER + row('0'*32 + ':0050', '0A') + row('0'*24 + '01000000:0BB8', '0A')
                                      + row('0000000000000000FFFF00000100007F:1F90', '0A'))
    found, complete = listeners(root)
    assert complete and found == [dict(family='ipv4', address='0.0.0.0', port=22), dict(family='ipv6', address='::', port=80)]
    check = by_id(review(root))['exposed_listeners']
    assert check['state'] == 'review' and check['observed'] == '0.0.0.0:22, :::80'
    assert 'firewall may still block' in check['note']


def test_listener_bound_and_unreadable_table(root, monkeypatch):
    monkeypatch.setattr(hardening_review, 'MAX_LISTENERS', 2)
    (root/'proc/net/tcp').write_text(TCP_HEADER + ''.join(row(f'00000000:{port:04X}', '0A') for port in range(1, 6)))
    found, complete = listeners(root)
    assert len(found) == 2 and complete is False
    (root/'proc/net/tcp').unlink()
    (root/'proc/net/tcp').mkdir()
    check = by_id(review(root))['exposed_listeners']
    assert check['state'] == 'unknown' and check['observed'] == 'socket table not fully read'
    assert check['listeners_complete'] is False and 'not fully read' in check['note']


def test_review_never_writes(root):
    def digest():
        return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}
    before = digest()
    review(root)
    assert digest() == before


def test_cli_prints_json(capsys, monkeypatch, root):
    monkeypatch.setattr(hardening_review, 'review', lambda: review(root, now=lambda: NOW))
    assert main([]) == 0
    assert json.loads(capsys.readouterr().out)['reviewed_at'] == NOW


def test_large_socket_table_is_read_and_truncation_disclosed(root, monkeypatch):
    sockets = ''.join(row(f'0F02000A:{port:04X}', '01') for port in range(1, 2000))
    (root/'proc/net/tcp').write_text(TCP_HEADER + sockets + row('00000000:0016', '0A'))
    assert (root/'proc/net/tcp').stat().st_size > hardening_review.MAX_READ
    found, complete = listeners(root)
    assert found == [dict(family='ipv4', address='0.0.0.0', port=22)] and complete is True
    monkeypatch.setattr(hardening_review, 'MAX_TABLE_READ', 4096)
    found, complete = listeners(root)
    assert found == [] and complete is False
    check = by_id(review(root))['exposed_listeners']
    assert check['state'] == 'unknown' and check['listeners_complete'] is False


@pytest.mark.parametrize('config, observed', [
    # sshd drops a double quote anywhere in the keyword and ends the keyword at the closing one.
    ('"PermitRootLogin" yes\nPermitRootLogin no\n', 'yes'),
    ('Permit"RootLogin" yes\n', 'yes'),
    ('"PermitRootLogin"yes\n', 'yes'),
    # Values may be quoted, with either quote, and a backslash before a quote stands for it.
    ('PermitRootLogin "no"\n', 'no'),
    ("PermitRootLogin 'n'o\n", 'no'),
    ('PermitRootLogin \\"yes\n', '"yes'),
    # A NUL ends a line's text and its newline both, so the next line joins it.
    ('PermitRootLogin \0\nyes\n', 'yes'),
    ('#x\0\nPermitRootLogin yes\n', 'prohibit-password (OpenSSH default; not set)'),
    # Only a newline ends a line: a vertical tab or form feed does not.
    ('#\vPermitRootLogin yes\n#\fPermitRootLogin yes\n', 'prohibit-password (OpenSSH default; not set)'),
    # A keyword whose quote is never closed is skipped, and so is a line holding only "=".
    ('"PermitRootLogin yes\nPermitRootLogin no\n', 'no'),
    ('=\nPermitRootLogin yes\n', 'yes'),
])
def test_sshd_config_lines_are_read_as_sshd_reads_them(root, config, observed):
    """Each case is what `sshd -T` (OpenSSH 9.6) reports for the same file. A quoted keyword set root login to yes
    while the review passed the OpenSSH default, a quoted "no" failed, and a lone "=" line crashed the review."""
    (root/'etc/ssh').mkdir(parents=True)
    (root/'etc/ssh/sshd_config').write_text(config)
    check = by_id(review(root))['ssh_root_login']
    assert check['observed'] == observed
    assert check['state'] == ('fail' if observed.startswith(('yes', '"')) else 'pass')


def test_a_quoted_include_pattern_is_followed(root):
    ssh = root/'etc/ssh'
    (ssh/'sshd_config.d').mkdir(parents=True)
    (ssh/'sshd_config.d/10-x.conf').write_text('PermitRootLogin yes\n')
    (ssh/'sshd_config').write_text('Include "/etc/ssh/sshd_config.d/*.conf"  # drop-ins\nPermitRootLogin no\n')
    assert by_id(review(root))['ssh_root_login']['observed'] == 'yes'


@pytest.mark.parametrize('line', ['PermitRootLogin "no', 'PermitRootLogin', 'PermitRootLogin = '])
def test_a_line_sshd_refuses_leaves_the_setting_unknown(root, line):
    """sshd stops with an error on these lines, so the server running is not configured by this text."""
    (root/'etc/ssh').mkdir(parents=True)
    (root/'etc/ssh/sshd_config').write_text(line + '\nPasswordAuthentication no\n')
    checks = by_id(review(root))
    assert checks['ssh_root_login']['state'] == 'unknown' and 'sshd refuses' in checks['ssh_root_login']['note']
    assert checks['ssh_password_auth']['state'] == 'unknown'


@pytest.mark.parametrize('line', ['PermitRootLogin ""', "PermitRootLogin ''", 'PermitRootLogin "" no',
                                  'PermitRootLogin no ""', 'Include ""', 'Include /etc/ssh/x.conf ""', 'Match ""'])
def test_an_empty_argument_sshd_refuses_is_not_the_default(root, line):
    """sshd 9.6 stops on these lines ("missing argument", "extra arguments", "empty argument", "Bad Match
    condition"), so an empty value is neither the setting nor the OpenSSH default."""
    (root/'etc/ssh').mkdir(parents=True)
    (root/'etc/ssh/sshd_config').write_text(line + '\nPasswordAuthentication no\n')
    checks = by_id(review(root))
    assert checks['ssh_root_login']['state'] == 'unknown' and 'sshd refuses' in checks['ssh_root_login']['note']
    assert checks['ssh_password_auth']['state'] == 'unknown'


@pytest.mark.parametrize('keyword', ['PermitEmptyPasswords', 'PasswordAuthentication'])
def test_an_empty_value_of_each_checked_keyword_is_refused(root, keyword):
    (root/'etc/ssh').mkdir(parents=True)
    (root/'etc/ssh/sshd_config').write_text(f"{keyword} ''\n")
    check = by_id(review(root))[{'PermitEmptyPasswords': 'ssh_empty_passwords',
                                 'PasswordAuthentication': 'ssh_password_auth'}[keyword]]
    assert check['state'] == 'unknown' and 'sshd refuses' in check['note']


def test_an_empty_argument_of_a_keyword_that_takes_one_is_not_a_gap(root):
    # sshd 9.6 accepts `Subsystem name command ""`; the review neither reads it nor counts it as skipped text.
    (root/'etc/ssh').mkdir(parents=True)
    (root/'etc/ssh/sshd_config').write_text('Subsystem foo /bin/x ""\nPasswordAuthentication no\n')
    checks = by_id(review(root))
    assert checks['ssh_password_auth']['state'] == 'pass' and checks['ssh_root_login']['state'] == 'pass'


def test_a_hash_inside_a_value_does_not_start_a_comment(root):
    # sshd ends the line at a "#" only where a word starts; "no#x" is not a value it takes.
    (root/'etc/ssh').mkdir(parents=True)
    (root/'etc/ssh/sshd_config').write_text('PermitRootLogin no#x\nPasswordAuthentication no #x\n')
    checks = by_id(review(root))
    assert (checks['ssh_root_login']['state'], checks['ssh_root_login']['observed']) == ('fail', 'no#x')
    assert (checks['ssh_password_auth']['state'], checks['ssh_password_auth']['observed']) == ('pass', 'no')


def test_ssh_tab_separators_and_oversized_config(root, monkeypatch):
    ssh = root/'etc/ssh'
    ssh.mkdir(parents=True)
    (ssh/'sshd_config').write_text('PasswordAuthentication\tno\nPermitRootLogin=no\n')
    checks = by_id(review(root))
    assert checks['ssh_password_auth']['observed'] == 'no' and checks['ssh_root_login']['observed'] == 'no'
    monkeypatch.setattr(hardening_review, 'MAX_READ', 16)
    note = by_id(review(root))['ssh_root_login']['note']
    assert 'only its start was read' in note


@pytest.mark.parametrize('hidden', ['# managed by the config tool\f', '# reviewed\r', '# reviewed\0', ' \t# x\0 y'])
def test_a_setting_sshd_reads_as_part_of_a_comment_does_not_win(root, hidden):
    """sshd 9.6 ends a configuration line only at a newline, and keeps a line only up to a NUL, newline included.
    `# note<form feed>PermitRootLogin no` is one comment to sshd, and so is `# note<NUL>` with the next line: the
    review took the `no` they hid as the first value, and passed root login while sshd let root in with a
    password."""
    ssh = root/'etc/ssh'
    ssh.mkdir(parents=True)
    joined = '\n' if '\0' in hidden else ''
    (ssh/'sshd_config').write_text(f'{hidden}{joined}PermitRootLogin no\n{hidden}{joined}PasswordAuthentication no\n'
                                   'PermitRootLogin yes\nPasswordAuthentication yes\n')
    checks = by_id(review(root))
    assert (checks['ssh_root_login']['state'], checks['ssh_root_login']['observed']) == ('fail', 'yes')
    assert (checks['ssh_password_auth']['state'], checks['ssh_password_auth']['observed']) == ('fail', 'yes')


def test_a_carriage_return_ending_a_line_or_a_form_feed_in_a_value_is_still_read(root):
    ssh = root/'etc/ssh'
    ssh.mkdir(parents=True)
    (ssh/'sshd_config').write_text('\r PermitRootLogin no\r\nPasswordAuthentication no\f\n')
    checks = by_id(review(root))
    assert checks['ssh_root_login']['observed'] == 'no' and checks['ssh_password_auth']['observed'] == 'no'


def test_apt_file_bound_is_disclosed(root, monkeypatch):
    monkeypatch.setattr(hardening_review, 'MAX_APT_FILES', 2)
    for index in range(4):
        (root/'etc/apt/apt.conf.d'/f'{index:02d}-x').write_text('')
    check = by_id(review(root))['auto_updates']
    assert check['note'] == 'Only the first 2 of 5 APT configuration files were read.'


def test_missing_socket_tables_are_never_a_pass(root):
    (root/'proc/net/tcp').unlink()
    check = by_id(review(root))['exposed_listeners']
    assert check['state'] == 'unknown' and check['listeners_complete'] is False
    (root/'proc/net/tcp').write_text(TCP_HEADER)
    assert by_id(review(root))['exposed_listeners']['state'] == 'pass'  # IPv6 absent: no if_inet6
    (root/'proc/net/if_inet6').write_text('')
    check = by_id(review(root))['exposed_listeners']
    assert check['state'] == 'unknown' and check['listeners_complete'] is False


@pytest.mark.parametrize('make, observed', [(lambda p: p.unlink(), 'not present'),
                                            (lambda p: (p.unlink(), p.mkdir()), 'unreadable')])
def test_ip_forward_row_is_always_reported(root, make, observed):
    make(root/'proc/sys/net/ipv4/ip_forward')
    check = by_id(review(root))['ip_forward']
    assert check['state'] == 'unknown' and check['observed'] == observed


def test_truncated_ssh_config_does_not_assume_defaults(root, monkeypatch):
    ssh = root/'etc/ssh'
    ssh.mkdir(parents=True)
    (ssh/'sshd_config').write_text('PermitRootLogin no\n' + '# padding\n' * 40 + 'PermitEmptyPasswords yes\n')
    monkeypatch.setattr(hardening_review, 'MAX_READ', 64)
    checks = by_id(review(root))
    assert checks['ssh_root_login']['state'] == 'pass'  # established before the cut-off
    assert checks['ssh_empty_passwords']['state'] == 'unknown'
    assert checks['ssh_empty_passwords']['observed'] == 'not set in the configuration that was read'


@pytest.mark.parametrize('value,state', [
    # apt.systemd.daily runs unattended-upgrade every n days, or n s/m/h/d, or always; "0" turns it off.
    ('"7"', 'review'), ('"1d"', 'review'), ('"12h"', 'review'), ('"always"', 'review'), ('"10"', 'review'), ('2', 'review'),
    ('"1"', 'review'), ('"0"', 'fail'), ('""', 'fail'),
    # apt.systemd.daily stops with "Illegal number" on these: its units and `always` are lowercase, and `true` is no
    # interval.
    ('"ALWAYS"', 'fail'), ('"1H"', 'fail'), ('"7D"', 'fail'), ('"true"', 'fail'),
    # dash reads the number: a leading 0 is octal, so `08` stops the script once its stamp exists; `010` is 8 days.
    ('"08"', 'fail'), ('"018"', 'fail'), ('"010"', 'review'), ('"0x1f"', 'review'), ('"9223372036854775808"', 'fail'),
    # An interval of 0 seconds or less, other than the word `0`, runs every day.
    ('"00"', 'review'), ('"0d"', 'review'), ('"-1"', 'review'), ('"+1"', 'review'),
    # Seconds are compared as written, in base 10; the value is passed unquoted, so its first word counts.
    ('"08s"', 'review'), ('"5ss"', 'fail'), ('"1 x"', 'review'), ('"x 1"', 'fail'), ('"\u0661"', 'fail'),
])
def test_an_unattended_upgrade_interval_other_than_daily_is_enabled(root, value, state):
    (root/'etc/apt/apt.conf.d/20auto-upgrades').write_text(f'APT::Periodic::Unattended-Upgrade {value};\n')
    check = by_id(review(root))['auto_updates']
    assert (check['state'], check['observed']) == (state, 'configured; execution unverified' if state == 'review' else 'disabled')


def test_an_unattended_upgrade_value_is_read_up_to_its_semicolon(root):
    (root/'etc/apt/apt.conf.d/20auto-upgrades').write_text(
        'APT::Periodic::Unattended-Upgrade "0"; APT::Periodic::Update-Package-Lists "1";\n')
    assert by_id(review(root))['auto_updates']['state'] == 'fail'
    (root/'etc/apt/apt.conf.d/20auto-upgrades').write_text(
        'APT::Periodic::Unattended-Upgrade "7"; APT::Periodic::Update-Package-Lists "0";\n')
    assert by_id(review(root))['auto_updates']['state'] == 'review'


def test_periodic_jobs_switched_off_do_not_run_unattended_upgrades(root):
    # apt.systemd.daily exits before every job while APT::Periodic::Enable is 0, as Docker's images set it.
    (root/'etc/apt/apt.conf.d/20auto-upgrades').write_text('APT::Periodic::Unattended-Upgrade "1";\n')
    (root/'etc/apt/apt.conf.d/docker-disable-periodic-update').write_text('APT::Periodic::Enable "0";\n')
    check = by_id(review(root))['auto_updates']
    assert (check['state'], check['observed']) == ('fail', 'disabled by APT::Periodic::Enable "0"')
    (root/'etc/apt/apt.conf.d/docker-disable-periodic-update').write_text('APT::Periodic::Enable "1";\n')
    assert by_id(review(root))['auto_updates']['state'] == 'review'


@pytest.mark.parametrize('value, off', [
    ('"-0"', True), ('"+0"', True), ('"00"', True), ('" 0 "', True),
    ('"0x0"', False), ('"0 0"', False), ('"+-0"', False), ('"\u00b2"', False), ('"\u0660"', False), ('""', False),
])
def test_periodic_jobs_are_switched_off_by_any_zero_dash_reads(root, value, off):
    # apt.systemd.daily asks `[ $AutoAptEnable -eq 0 ]`: dash's test takes a sign and leading zeros, in base 10.
    # A value dash's test refuses is not 0, but is not a supported value either: the check stays unknown.
    (root/'etc/apt/apt.conf.d/20auto-upgrades').write_text('APT::Periodic::Unattended-Upgrade "1";\n')
    (root/'etc/apt/apt.conf.d/50periodic').write_text(f'APT::Periodic::Enable {value};\n')
    check = by_id(review(root))['auto_updates']
    if off:
        assert (check['state'], check['observed']) == (
            'fail', f'disabled by APT::Periodic::Enable "{value.strip(chr(34)).strip()}"')
    else:
        assert check['state'] != 'fail' and check['state'] != 'pass'


@pytest.mark.parametrize('name, value, state', [
    ('Unattended-Upgrade', f'{"0" * 5000}7', 'review'), ('Unattended-Upgrade', f'0x{"0" * 5000}1f', 'review'),
    ('Unattended-Upgrade', f'{"0" * 5000}7s', 'review'), ('Unattended-Upgrade', '9' * 4301, 'fail'),
    ('Unattended-Upgrade', f'{"9" * 4301}s', 'fail'), ('Enable', '0' * 5000, 'fail'), ('Enable', '9' * 4301, 'unknown'),
], ids=['zeros-octal', 'zeros-hex', 'zeros-seconds', 'long', 'long-seconds', 'enable-zeros', 'enable-long'])
def test_numbers_of_any_length_are_read_as_dash_reads_them(root, name, value, state):
    # dash reads past any number of leading zeros, and stops with "Illegal number" at a number of any length past
    # 64 bits, longer than Python's int() reads by default.
    (root/'etc/apt/apt.conf.d/20auto-upgrades').write_text(
        f'APT::Periodic::Unattended-Upgrade "{value if name == "Unattended-Upgrade" else 1}";\n')
    if name == 'Enable':
        (root/'etc/apt/apt.conf.d/50periodic').write_text(f'APT::Periodic::Enable "{value}";\n')
    assert by_id(review(root))['auto_updates']['state'] == state


def test_every_apt_statement_is_read_wherever_it_is_written(root):
    # APT reads each statement to its `;`, several on a line or one across lines, and a `#` or `//` outside quotes
    # starts a comment anywhere on a line.
    upgrades = root/'etc/apt/apt.conf.d/20auto-upgrades'
    upgrades.write_text('APT::Periodic::Unattended-Upgrade "7"; APT::Periodic::Enable "0";\n')
    assert by_id(review(root))['auto_updates']['state'] == 'fail'
    upgrades.write_text('APT::Periodic::Unattended-Upgrade "1"; # APT::Periodic::Enable "0";\n'
                        'Acquire::http::Proxy "http://proxy:3128"; APT::Periodic::Enable\n  "1";\n')
    assert by_id(review(root))['auto_updates']['state'] == 'review'


def test_files_apt_does_not_read_are_not_read(root):
    # A renamed copy is ignored by APT: it reads names with no extension or `.conf`.
    (root/'etc/apt/apt.conf.d/20auto-upgrades').write_text('APT::Periodic::Unattended-Upgrade "1";\n')
    for name in ('99-disable-periodic.bak', '99-off.dpkg-old', '99-off.conf~', '.99-hidden'):
        (root/'etc/apt/apt.conf.d'/name).write_text(
            'APT::Periodic::Enable "0";\nAPT::Periodic::Unattended-Upgrade "0";\n')
    assert by_id(review(root))['auto_updates']['state'] == 'review'
    (root/'etc/apt/apt.conf.d/99-local.conf').write_text('APT::Periodic::Enable "0";\n')
    assert by_id(review(root))['auto_updates']['state'] == 'fail'


def test_apt_comments_are_ignored(root):
    (root/'etc/apt/apt.conf.d/20auto-upgrades').write_text(
        '/*\nAPT::Periodic::Unattended-Upgrade "1";\n*/\n# APT::Periodic::Unattended-Upgrade "1";\n')
    check = by_id(review(root))['auto_updates']
    assert check['state'] == 'fail' and check['observed'] == 'not configured'


def test_apt_pass_needs_every_file_read(root, monkeypatch):
    (root/'etc/apt/apt.conf.d/99-dir').mkdir()
    check = by_id(review(root))['auto_updates']
    assert check['state'] == 'unknown' and '1 APT configuration files could not be fully read.' in check['note']
    (root/'etc/apt/apt.conf.d/99-dir').rmdir()
    monkeypatch.setattr(hardening_review, 'MAX_APT_FILES', 1)
    (root/'etc/apt/apt.conf.d/99-later').write_text('APT::Periodic::Unattended-Upgrade "0";\n')
    assert by_id(review(root))['auto_updates']['state'] == 'unknown'


def test_values_after_an_unread_include_are_not_certain(root, tmp_path_factory):
    ssh = root/'etc/ssh'
    (ssh/'sshd_config.d').mkdir(parents=True)
    outside = tmp_path_factory.mktemp('outside')/'x.conf'
    outside.write_text('PermitRootLogin yes\n')
    (ssh/'sshd_config.d/00-link.conf').symlink_to(outside)
    (ssh/'sshd_config').write_text('PermitEmptyPasswords no\nInclude sshd_config.d/*.conf\nPermitRootLogin no\n')
    checks = by_id(review(root))
    assert checks['ssh_empty_passwords']['state'] == 'pass'  # read before the gap
    assert checks['ssh_root_login']['state'] == 'unknown'


def test_include_glob_overflow_marks_the_read_incomplete(root, monkeypatch):
    monkeypatch.setattr(hardening_review, 'MAX_SSH_INCLUDES', 2)
    ssh = root/'etc/ssh'
    (ssh/'sshd_config.d').mkdir(parents=True)
    for name in ('a', 'b'):
        (ssh/'sshd_config.d'/f'{name}.conf').write_text('# nothing\n')
    (ssh/'sshd_config.d/z.conf').write_text('PermitRootLogin yes\n')
    (ssh/'sshd_config').write_text('Include sshd_config.d/*.conf\n')
    check = by_id(review(root))['ssh_root_login']
    assert check['state'] == 'unknown' and 'matched more than 2 files' in check['note']


def test_partial_final_line_of_a_truncated_ssh_file_is_not_parsed(root, monkeypatch):
    ssh = root/'etc/ssh'
    (ssh/'sshd_config.d').mkdir(parents=True)
    (ssh/'sshd_config.d/10-safe').write_text('PasswordAuthentication no\n')
    head = 'PermitRootLogin no\nInclude /etc/ssh/sshd_config.d/10-safe'
    (ssh/'sshd_config').write_text(head + '-extra\n')
    monkeypatch.setattr(hardening_review, 'MAX_READ', len(head))
    checks = by_id(review(root))
    assert checks['ssh_root_login']['state'] == 'pass'  # a complete line before the cut
    # The cut-off Include is not mistaken for the existing 10-safe file.
    assert checks['ssh_password_auth']['state'] == 'unknown'


@pytest.mark.parametrize('contents,state', [
    ('APT { Periodic { Unattended-Upgrade "7"; Enable "1"; }; };', 'review'),
    ('APT::Periodic { Unattended-Upgrade "7"; Enable "0"; };', 'fail'),
    ('apt::periodic::enable "0";', 'fail'),
    ('#clear APT::Periodic;', 'unknown'),
    ('#include "/not-read";', 'unknown'),
    ('APT { Periodic { Enable "0";', 'unknown'),
    ('Dir::Etc::Parts "/not-read";', 'unknown'),
])
def test_apt_scope_and_unsupported_evidence(root, contents, state):
    (root/'etc/apt/apt.conf').write_text(contents)
    assert by_id(review(root))['auto_updates']['state'] == state


def test_apt_incomplete_even_when_known_setting_is_disabled(root):
    (root/'etc/apt/apt.conf.d/20auto-upgrades').write_text('APT::Periodic::Unattended-Upgrade "0";')
    (root/'etc/apt/apt.conf.d/99-unread').mkdir()
    assert by_id(review(root))['auto_updates']['state'] == 'unknown'

def test_a_line_a_nul_joins_to_text_past_the_cut_is_not_parsed(root, monkeypatch):
    # sshd joins `Include .../10-safe<NUL>` with the next line, `-extra`, past the 64 KiB the review reads: the kept
    # newline does not end that directive, so the review must not follow 10-safe.
    ssh = root/'etc/ssh'
    (ssh/'sshd_config.d').mkdir(parents=True)
    (ssh/'sshd_config.d/10-safe').write_text('PermitRootLogin no\n')
    (ssh/'sshd_config.d/10-safe-extra').write_text('PermitRootLogin yes\n')
    head = 'Include /etc/ssh/sshd_config.d/10-safe\0\n'
    (ssh/'sshd_config').write_text(head + '-extra\n')
    monkeypatch.setattr(hardening_review, 'MAX_READ', len(head))
    check = by_id(review(root))['ssh_root_login']
    assert check['state'] == 'unknown' and 'only its start was read' in check['note']
