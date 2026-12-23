"""Root's side of the approval screen, for a computer whose checks run as root.

The HUD never runs as root, so it cannot read or answer requests kept in root's account. `megalodon guardian screen on`
lets one account do that through a local socket. systemd starts a short-lived root process for each question; it reads
one line, answers it and ends. There are four questions:

* ``read``: the board, as `megalodon.guardian_view` shapes it.
* ``approve``: one exact request, with its code and the owner's approval passphrase.
* ``deny`` one request, and ``disable``: turn requests off. Neither needs the passphrase: they only stop things.

The passphrase is what makes an approval the owner's. The account's own programs can open the socket too, so the
socket alone never approves. Only root can read the check for the passphrase, and wrong tries are limited here.
Nothing here can turn requests on, ask for an action, choose a target or carry one out.
"""
from __future__ import annotations

from datetime import timedelta
import json
import os
from pathlib import Path
import socket

from . import execution_boundary
from . import guardian
from . import response_engine as engine
from . import response_support as support
from .guardian_link import CALL_SCHEMA, SOCKET, peer
from .hud_password import PasswordVerifier
from .schedule import SCREEN_MARKER as MARKER

UNIT = 'megalodon-guardian-screen'
ACCESS_SCHEMA = 'megalodon-guardian-screen-access-v1'
ACCESS_NAME = 'guardian-screen.json'
MAX_WRONG = 5
WRONG_MINUTES = 15
FIRST_USER = 1000            # below it are the accounts of services, such as one made for the assistant's connection


class ScreenError(guardian.GuardianError):
    pass


# ------------------------------------------------------------------ who may answer, and with which passphrase

class Access:
    """One account and the check for its approval passphrase, in a file only root can read."""

    def __init__(self, desk, path=None):
        self.desk = desk
        self.path = Path(path) if path else desk.state.with_name(ACCESS_NAME)

    def read(self):
        """{uid, verifier, wrong}, or None when no account was given access."""
        if not os.path.lexists(self.path):
            return None
        try:
            item = json.loads(engine._private_file(self.path, 'approval screen access'))
            if type(item) is not dict or set(item) != {'schema', 'uid', 'check', 'wrong'} \
                    or item['schema'] != ACCESS_SCHEMA or type(item['uid']) is not int or item['uid'] < 0 \
                    or type(item['wrong']) is not list or not all(support.moment(at) for at in item['wrong']):
                raise ValueError('unsupported format')
            return dict(uid=item['uid'], verifier=PasswordVerifier.from_record(item['check']), wrong=item['wrong'])
        except (ValueError, RecursionError) as exc:
            raise ScreenError(f'{self.path} cannot be used ({exc}); run `megalodon guardian screen on` again') from None

    def _write(self, access):
        engine._atomic_write(self.path, json.dumps(dict(
            schema=ACCESS_SCHEMA, uid=access['uid'], check=access['verifier'].record(), wrong=access['wrong'])).encode())

    def give(self, uid, passphrase):
        with guardian._Lock(self.path):
            self._write(dict(uid=uid, verifier=PasswordVerifier.from_password(passphrase), wrong=[]))

    def withdraw(self):
        with guardian._Lock(self.path):
            self.path.unlink(missing_ok=True)

    def check(self, uid, passphrase):
        """None for the right passphrase, else why not. A try is written down before it is judged, so stopping the
        process, or asking many times at once, wins no extra ones."""
        now = self.desk.clock()
        with guardian._Lock(self.path):
            access = self.read()
            if access is None or access['uid'] != uid:
                return 'This account may no longer answer here.'
            since = now - timedelta(minutes=WRONG_MINUTES)
            wrong = [at for at in access['wrong'] if since < support.moment(at)]
            if len(wrong) >= MAX_WRONG:
                return (f'Too many wrong passphrases. The screen can approve again {WRONG_MINUTES} minutes after the '
                        'first of them. A terminal still can.')
            self._write(dict(access, wrong=[*wrong, engine._iso(now)]))
            if access['verifier'].verify(passphrase.encode('ascii', 'replace')):
                self._write(dict(access, wrong=[]))
                return None
            self.desk._log('wrong_passphrase', now, via='hud')
            left = MAX_WRONG - len(wrong) - 1
            return f'That is not the approval passphrase, so nothing was approved. Tries left: {left}.'


# ------------------------------------------------------------------ one question, one answer

def _root_jobs():
    from . import security_report
    return {name for name, _ in security_report._marked_units(True)}, None


def _command():
    from . import security_report
    return security_report.clean(f'sudo {security_report._unit_program(security_report._marked_units(True))} guardian', 400)


def answer(connection, *, desk=None, access=None, screen=None, seconds=5):
    """Answer the one question on `connection`, from the one account that was given access."""
    from .guardian_view import GuardianScreen
    desk = desk or guardian.Guardian()
    access = access or Access(desk)
    given, uid = access.read(), peer(connection)
    if given is None or given['uid'] != uid:
        raise ScreenError(f'account {uid} was not given the approval screen')
    screen = screen or GuardianScreen(desk, jobs=_root_jobs, root=None, command=_command())
    try:
        item = json.loads(guardian._read_call(connection.fileno(), seconds).decode(), object_pairs_hook=guardian._pairs)
    except guardian.Refused as exc:
        raise ScreenError(f'the question was refused: {exc.code}') from None
    if type(item) is not dict or item.pop('schema', None) != CALL_SCHEMA:
        raise ScreenError('not a question of the approval screen')
    if item == {'action': 'read'}:
        reply = screen.snapshot()
    else:
        screen.validate(item)
        reason = None
        if item['action'] == 'approve':
            supplied = item.pop('passphrase', None)
            reason = access.check(uid, supplied) if supplied else 'Approving here needs your approval passphrase.'
        reply = dict(screen.snapshot(), accepted=False, said=reason) if reason else screen.action(item)
    del reply['token']                   # the HUD's own pages get the HUD's own
    data = json.dumps(dict(reply, passphrase=True)).encode()
    connection.settimeout(seconds)
    connection.sendall(data)


def serve(fd=0):
    """`megalodon guardian screen answer`, as systemd starts it: the connection is standard input."""
    try:
        connection = socket.socket(fileno=os.dup(fd))
    except OSError:
        raise ScreenError('systemd starts this for each question; it is not typed') from None
    with connection:
        if connection.family != socket.AF_UNIX:
            raise ScreenError('only a local socket is answered')
        answer(connection)


# ------------------------------------------------------------------ turning it on and off

def units(launcher, uid):
    """{file name: contents}: the socket, for one account only, and the process that answers each question."""
    from . import schedule
    job = schedule.Job('guardian-screen', '', ('guardian', 'screen', 'answer'), None)
    return {
        f'{UNIT}.socket': '\n'.join([
            MARKER, '[Unit]', 'Description=MEGALODON approval screen for requests kept by root', '', '[Socket]',
            f'ListenStream={SOCKET}', f'SocketUser={uid}', 'SocketGroup=root', 'SocketMode=0600', 'Accept=yes',
            'MaxConnections=4', 'RemoveOnStop=yes', '', '[Install]', 'WantedBy=sockets.target', '']),
        f'{UNIT}@.service': '\n'.join([
            MARKER, '[Unit]', 'Description=MEGALODON answer to the approval screen', 'CollectMode=inactive-or-failed', '',
            '[Service]', f'ExecStart={schedule._unit_exec(job, launcher)}', 'StandardInput=socket',
            'StandardOutput=journal', 'StandardError=journal', 'NoNewPrivileges=yes', 'ProtectSystem=full',
            'RuntimeMaxSec=20', 'MemoryMax=512M', 'TasksMax=16',
            # The page asks every few seconds: without this, each start and stop would be a line in the journal.
            'LogLevelMax=notice', '']),
    }


def _account(name):
    import pwd
    try:
        account = pwd.getpwnam(name or '')
    except KeyError:
        raise ScreenError('name the account whose HUD may answer: megalodon guardian screen on --user NAME') from None
    if account.pw_uid < FIRST_USER:
        raise ScreenError(f'{account.pw_name} is a system account. Give this to the account you sign in with, never to '
                          'one the assistant uses')
    return account


def _systemctl(runner, *args):
    from . import schedule
    return schedule._run_admitted(runner or schedule._systemctl, True, *args)


def _refuse_foreign(folder, names):
    for name in names:
        path = folder / name
        if os.path.lexists(path) and (path.is_symlink() or MARKER not in path.read_text(encoding='utf-8', errors='replace')):
            raise ScreenError(f'{path} exists and is not MEGALODON\'s; it was left alone')


def on(user, passphrase, *, access=None, launcher=None, folder=None, runner=None):
    """Give one account the screen. Run again to change the account or the passphrase."""
    from . import schedule
    execution_boundary.require_effects_allowed()
    account = _account(user)
    access = access or Access(guardian.Guardian())
    launcher = launcher or schedule._launcher(True)
    foreign = schedule.untrusted(launcher)
    if foreign:
        raise ScreenError(schedule._untrusted_note(foreign))
    if folder is None and not schedule.has_systemd():
        raise ScreenError('systemd is not running, so nothing could answer the screen. Answer in a terminal instead')
    folder = Path(folder) if folder else schedule.unit_dir(True)
    wanted = units(launcher, account.pw_uid)
    _refuse_foreign(folder, wanted)
    # Access is written last: until then, whatever the socket starts refuses everyone.
    access.withdraw()
    for name, text in wanted.items():
        execution_boundary.require_effects_allowed()
        temporary = folder / f'.{name}.tmp'
        temporary.write_text(text, encoding='utf-8')
        os.chmod(temporary, 0o644)
        os.replace(temporary, folder / name)
    results = [_systemctl(runner, 'daemon-reload'), _systemctl(runner, 'enable', f'{UNIT}.socket'),
               _systemctl(runner, 'restart', f'{UNIT}.socket')]
    errors = [(r.stderr or '').strip()[:300] for r in results if r.returncode]
    if errors:
        raise ScreenError('systemd did not start the socket, so the screen stays closed: ' + '; '.join(errors))
    access.give(account.pw_uid, passphrase)
    access.desk._log('screen_on', access.desk.clock(), uid=account.pw_uid)
    return dict(action='screen_on', user=account.pw_name, units=[str(folder / name) for name in wanted],
                note=f'Programs run by {account.pw_name} can now read root\'s waiting requests, deny them and turn '
                     'requests off. Approving one also needs the passphrase, each time. If persistence or tamper '
                     'baselines are kept, run `persistence accept` and then `tamper accept` as root.')


def off(*, access=None, folder=None, runner=None):
    """Close the screen and forget the passphrase. Requests themselves stay as they are."""
    from . import schedule
    execution_boundary.require_effects_allowed()
    access = access or Access(guardian.Guardian())
    access.withdraw()                                    # first: from here nothing is answered, whatever follows
    folder = Path(folder) if folder else schedule.unit_dir(True)
    names = [name for name in (f'{UNIT}.socket', f'{UNIT}@.service') if os.path.lexists(folder / name)]
    _refuse_foreign(folder, names)
    results = [_systemctl(runner, 'disable', '--now', f'{UNIT}.socket')] if f'{UNIT}.socket' in names else []
    for name in names:
        execution_boundary.require_effects_allowed()
        (folder / name).unlink()
    if names:
        results.append(_systemctl(runner, 'daemon-reload'))
    access.desk._log('screen_off', access.desk.clock())
    return dict(action='screen_off', removed=[str(folder / name) for name in names],
                errors=[(r.stderr or '').strip()[:300] for r in results if r.returncode],
                note='The HUD can no longer read or answer root\'s requests. Answer them in a terminal.')
