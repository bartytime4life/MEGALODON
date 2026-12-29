"""Enforcement: carry out the response engine's decisions, only those you allowed, and keep a way back.

The response engine decides in shadow mode: it records what it would do and
does nothing. `megalodon enforce` is the separate step that acts. It carries
out a decision only when all of these hold:

* the enforcement policy (`enforce.toml`, owner-only) is enabled and lists the
  action and the playbook;
* the decision was made under the response policy whose SHA-256 the
  enforcement policy pins, so an edited response policy acts only once you
  pin it again;
* the decision is recent (10 minutes by default) and was `would_apply`;
* the response engine's guards still pass now, and the enforcement rate limit
  allows it.

Each action is carried out once, written to an owner-only journal with what
it takes to undo it before the machine is changed, and can be undone with `megalodon enforce undo ID`:

* suspend_process: SIGSTOP to the one process named by PID and start time,
  checked through a pidfd, so a reused PID is never signalled. Undo: SIGCONT.
  With the playbook's suspend_minutes, the next run after that time resumes
  it by itself, with the same checks, even while enforcement is off.
* block_address: a time-limited element in MEGALODON's own nftables table,
  which expires by itself. Undo: the element is deleted.
* limit_service: a time-limited port in MEGALODON's second nftables table; new
  connections to it are limited per source network, and open ones are never
  touched. It expires by itself. Undo: the port is taken out.
* quarantine_file: the file is moved into the quarantine folder with no
  permissions, after its hash, owner, mode and extended attributes (its ACL,
  file capabilities and security labels) are recorded. Undo: restored, and
  without an ACL its folder's default ACL would give it if it had none.
* lock_account: the password is locked and the account expired, which stops
  key logins too. Undo: unlocked, with the previous expiry put back.
* disable_persistence: a service, job or startup entry the persistence
  baseline did not have is moved into the quarantine folder (a symlink, such
  as a systemd enablement link, is removed and its target recorded). A
  systemd timer, socket or path unit is also stopped. Entries that existed
  before are never moved: undoing an edit is not something one move can do.
  Undo: put back, and started again if it was running.
* collect_evidence: an evidence bundle, and the memory of the processes the
  finding names. notify: a summary to the alert destinations.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
from os import getpid
from pathlib import Path
import pwd
import re
import secrets
import shutil
import signal
import stat
import subprocess
import tomllib

from . import response_engine as engine

SCHEMA = 'megalodon-enforcement-v1'
DEFAULT_POLICY = '~/.config/megalodon/enforce.toml'
DEFAULT_JOURNAL = '~/.local/state/megalodon/enforced.jsonl'
DEFAULT_STATE = '~/.local/state/megalodon/enforce-state.json'
DEFAULT_QUARANTINE = '~/.local/share/megalodon/quarantine'
SUPPORTED = ('collect_evidence', 'notify', 'suspend_process', 'block_address', 'quarantine_file', 'lock_account',
             'disable_persistence', 'block_device', 'limit_service')
# Units that fire something on their own: disabling them also stops them, or they fire until the next boot.
ACTIVATING_UNITS = ('.timer', '.socket', '.path')
# The system manager's unit folders. /etc/systemd/user holds units for every user's own manager.
SYSTEM_UNIT_FOLDERS = ('/etc/systemd/system/', '/etc/systemd/system.control/', '/etc/systemd/system.attached/',
                       '/usr/local/lib/systemd/system/')
MAX_COPY = 512 * 1024 * 1024
# The extended attributes a quarantined file's record keeps, in all: its ACL, file capabilities and security labels
# take a few hundred bytes.
MAX_XATTR_BYTES = 64 * 1024
ACCESS_ACL = 'system.posix_acl_access'
MAX_APPLIED_KEYS = 50_000
MAX_JOURNAL_BYTES = 64 * 1024 * 1024
# Kept free when an action is announced, so that its outcome and later undos still fit in a nearly full journal.
JOURNAL_RESERVE = 1024 * 1024
# Room for MAX_APPLIED_KEYS keys of 64 characters.
MAX_STATE_BYTES = 8 * 1024 * 1024

POLICY_TEXT = '''# MEGALODON enforcement. Off until you turn it on.
# Each response action listed here is carried out when the response engine decides it (`would_apply`),
# under the response policy pinned below, for the playbooks listed below. Review `megalodon respond report`
# first; every action can be undone with `megalodon enforce undo ID`.
[enforce]
enabled = false
# The SHA-256 of the response policy you reviewed. Edit that policy and decisions stop being carried out
# until you pin it again with `megalodon enforce init --replace`.
response_policy_sha256 = "{digest}"
# Any of: {supported}
actions = []
# Playbook names from the response policy, such as "dropped-tool-phoning-home".
playbooks = []
max_age_minutes = 10
max_actions_per_hour = 5
quarantine_folder = "{quarantine}"
'''


class EnforcementError(ValueError):
    pass


class DeviceGone(EnforcementError):
    """The USB device decided on is unplugged, or another device is in its port."""


class ProcessIdentityGone(EnforcementError):
    """The recorded process has positively exited or been replaced."""


class ProcessIdentityUnavailable(EnforcementError):
    """Identity could not be verified; an existing pause still needs recovery."""


class LimitNotInForce(EnforcementError):
    """nftables refused the limit: it is loaded whole or not at all, so nothing is limited."""


class OutcomeUnknown(EnforcementError):
    """The step may or may not have changed the machine, such as a command that did not answer in time."""


class SuspensionNotAttempted(EnforcementError):
    """Initial suspension was rejected before invoking the SIGSTOP operation."""


NOT_ADDED = ('only an entry the persistence baseline did not have is disabled: one that existed before and was '
             'changed has to be put back by hand, from a backup or configuration management')


def _now():
    return datetime.now(timezone.utc)


def _iso(moment):
    return moment.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _parse(text):
    return datetime.strptime(text, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)


def _written_ahead(record, now):
    """Whether a record was written more than a day after `now`: by a clock since set back (a machine that started
    with its clock years ahead, then set right). Its times are not this clock's."""
    try:
        return _parse(record['at']) > now + timedelta(days=1)
    except (KeyError, TypeError, ValueError):
        return False


# ------------------------------------------------------------------ the enforcement policy

def init(path=DEFAULT_POLICY, *, response_policy=engine.DEFAULT_POLICY, replace=False):
    """Write an enforcement policy that is off, pinned to the current response policy."""
    target = Path(path).expanduser()
    digest = engine.load_policy(response_policy).digest
    if target.exists():
        if not replace:
            raise EnforcementError(f'{target} exists; pass --replace to pin the current response policy')
        text = engine._private_file(target, 'enforcement policy').decode('utf-8')
        text = re.sub(r'(?m)^response_policy_sha256 = "[0-9a-f]*"$', f'response_policy_sha256 = "{digest}"', text)
    else:
        text = POLICY_TEXT.format(digest=digest, supported=', '.join(SUPPORTED), quarantine=DEFAULT_QUARANTINE)
    engine._atomic_write(target, text.encode('utf-8'))
    return dict(action='init', policy=str(target), response_policy_sha256=digest,
                note='Enforcement stays off until you set enabled = true and list actions and playbooks.')


def load_policy(path=DEFAULT_POLICY):
    target = Path(path).expanduser()
    data = engine._private_file(target, 'enforcement policy')
    try:
        document = tomllib.loads(data.decode('utf-8'))
    # ValueError: a decoding error, and a whole number past 4300 digits, which Python will not turn into an int.
    except (ValueError, RecursionError) as exc:
        raise EnforcementError(f'{target} is not valid TOML: {exc}') from None
    table = document.get('enforce')
    if set(document) - {'enforce'} or not isinstance(table, dict):
        raise EnforcementError('the enforcement policy must contain only an [enforce] table')
    known = {'enabled', 'response_policy_sha256', 'actions', 'playbooks', 'max_age_minutes', 'max_actions_per_hour',
             'quarantine_folder'}
    if set(table) - known:
        raise EnforcementError('enforce has unsupported settings: ' + ', '.join(sorted(set(table) - known)))
    actions, playbooks = table.get('actions', []), table.get('playbooks', [])
    if not isinstance(actions, list) or any(a not in SUPPORTED for a in actions):
        raise EnforcementError(f'actions may list only: {", ".join(SUPPORTED)}')
    if not isinstance(playbooks, list) or any(not isinstance(p, str) for p in playbooks):
        raise EnforcementError('playbooks must be a list of playbook names')
    digest = table.get('response_policy_sha256', '')
    if not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise EnforcementError('response_policy_sha256 must be the SHA-256 that `megalodon enforce init` pinned')
    enabled = table.get('enabled', False)
    if not isinstance(enabled, bool):
        raise EnforcementError('enabled must be true or false')
    folder = table.get('quarantine_folder', DEFAULT_QUARANTINE)
    if not isinstance(folder, str) or not folder:
        raise EnforcementError('quarantine_folder must be a folder')
    try:
        quarantine = Path(folder).expanduser()
    except RuntimeError as exc:
        raise EnforcementError(f'quarantine_folder cannot be expanded: {exc}') from None
    return dict(enabled=enabled, digest=digest, actions=frozenset(actions), playbooks=frozenset(playbooks),
                max_age=timedelta(minutes=engine._integer(table, 'max_age_minutes', 10, 1, 1440)),
                max_per_hour=engine._integer(table, 'max_actions_per_hour', 5, 1, 100),
                quarantine=quarantine, sha256=hashlib.sha256(data).hexdigest())


# ------------------------------------------------------------------ carrying out

def _start(pid, root='/'):
    try:
        text = Path(root, 'proc', str(pid), 'stat').read_text('utf-8', 'replace')
        value = text[text.rindex(')') + 2:].split()[19]
        if not value.isascii() or not value.isdigit():
            raise ValueError('invalid start time')
        return int(value)
    except (OSError, ValueError, IndexError) as exc:
        # An unreadable or incomplete /proc entry is not proof of exit or PID reuse.
        raise ProcessIdentityUnavailable(f'cannot verify process {pid} start time: {exc}') from None


def _xattrs(fd):
    """The extended attributes of an open file, as ({name: base64 value}, [names left out]). A copy written back has
    none of its own, so without them a file would come back without its ACL (the mode's group bits are then the
    owning group's, which the ACL may have kept out), file capabilities or security labels. Past MAX_XATTR_BYTES in
    all, an attribute is left out and named."""
    try:
        names = sorted(os.listxattr(fd))
    except OSError as exc:
        if exc.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
            return {}, []           # a file system without extended attributes
        raise
    kept, left_out, size = {}, [], 0
    for name in names:
        try:
            value = os.getxattr(fd, name)
        except OSError as exc:
            if exc.errno == errno.ENODATA:
                continue            # removed since it was listed
            raise
        shown = name.encode('utf-8', 'surrogateescape').decode('ascii', 'backslashreplace')
        if shown != name or size + len(value) > MAX_XATTR_BYTES:
            left_out.append(shown)
            continue
        size += len(value)
        kept[name] = base64.b64encode(value).decode('ascii')
    return kept, left_out


def _write_all(fd, data):
    """Write all of `data`. A write to a disk that fills part way writes less than asked and raises nothing; only
    the next write raises, so a copy written once per chunk would end short with no error."""
    remaining = memoryview(data)
    while remaining:
        written = os.write(fd, remaining)
        if written <= 0:
            raise OSError(errno.EIO, 'a write made no progress')
        remaining = remaining[written:]


# MEGALODON's own table for limits, apart from the one for blocks. It is always loaded whole, in one transaction. Only a
# port in `ports` is limited, and the kernel takes each out when its time is up. Only the first packet of a TCP
# connection is looked at: every other packet of every connection is let past. At prerouting, before a container's
# published port is rewritten to the container's own. A source network the full set has no room for is let past.
LIMITS_TABLE = 'megalodon_limits'
LIMITS_TEXT = """add table inet megalodon_limits
delete table inet megalodon_limits
table inet megalodon_limits {{
    set ports {{
        type inet_service
        flags timeout
        elements = {{ {ports} }}
    }}
    set sources_v4 {{
        type ipv4_addr . inet_service
        size 65535
        flags dynamic,timeout
        timeout 2m
    }}
    set sources_v6 {{
        type ipv6_addr . inet_service
        size 65535
        flags dynamic,timeout
        timeout 2m
    }}
    chain new_connections {{
        type filter hook prerouting priority -150; policy accept;
        iifname "lo" accept
        tcp flags & (fin | syn | rst | ack) != syn accept
        tcp dport != @ports accept
        fib daddr type != local accept
        ip saddr {{ {exempt_v4} }} accept
        ip6 saddr {{ {exempt_v6} }} accept
        update @sources_v4 {{ ip saddr & 255.255.255.0 . tcp dport limit rate over {rate}/minute burst {rate} packets }} counter drop
        update @sources_v6 {{ ip6 saddr & ffff:ffff:ffff:ffff:: . tcp dport limit rate over {rate}/minute burst {rate} packets }} counter drop
    }}
}}
"""
# Never limited, whatever the policy says: this machine itself, and private, shared and link-local networks.
LIMIT_EXEMPT = ('127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10',
                '::1/128', 'fc00::/7', 'fe80::/10')
_LIMITED = re.compile(r'\b([0-9]{1,5}) timeout [0-9a-z]+ expires ([0-9a-z]+)')


class Executor:
    """What each action does to the machine, and how it is undone. Tests replace `run` (commands) only."""

    def __init__(self, *, root='/', run=None, quarantine=None, home=None, files_root=None, settings=None, sysfs=None):
        self.root, self.quarantine = root, Path(quarantine or DEFAULT_QUARANTINE).expanduser()
        self.sysfs = sysfs or os.path.join(root, 'sys')
        self.settings = settings            # alert settings; by default ~/.config/megalodon/settings.toml
        # Where persistence entries are looked for: the same root, unless a test points it at a machine folder
        # while processes are still read from the real /proc.
        self.files_root = files_root or root
        # `~/` in a persistence location is the home of the account that ran the persistence check: the
        # scheduler runs that check and this step as the same account.
        self.home = str(home or Path.home())
        self.run = run or (lambda argv, data=None: subprocess.run(argv, input=data, capture_output=True, text=True,
                                                                  timeout=30, check=False))

    @staticmethod
    def intend(undo):
        """Called with what it takes to undo an action, right before the machine is changed. A run sets this to write
        it to the journal; if that fails, it raises and nothing is changed."""

    def _run(self, argv, data=None):
        try:
            return self.run(argv, data)
        except subprocess.SubprocessError as exc:
            raise OutcomeUnknown(f'{argv[0]} did not answer: {exc}'[:300]) from None

    def _command(self, argv, data=None):
        result = self._run(argv, data)
        if result.returncode != 0:
            raise EnforcementError(f'{argv[0]} failed: {(result.stderr or result.stdout or "").strip()[:300]}')

    # --- processes
    def _signal(self, target, number):
        attempted = False
        try:
            match = engine.PROCESS_ID.fullmatch(target or '')
            if not match:
                raise EnforcementError('only one exact process (PID and start time) is ever signalled')
            pid, start, program = int(match.group(1)), int(match.group(2)), match.group(3)
            if number == signal.SIGSTOP and pid == getpid():
                raise EnforcementError('the enforcing process cannot suspend itself while holding recovery locks')
            try:
                handle = os.pidfd_open(pid)
            except ProcessLookupError:
                raise ProcessIdentityGone(f'process {pid} has exited') from None
            try:
                # The pidfd holds this process; its start time, read now, proves it is the one decided on.
                if _start(pid, self.root) != start:
                    raise ProcessIdentityGone(f'process {pid} is no longer the one decided on (start time differs)')
                try:
                    running = os.readlink(Path(self.root, 'proc', str(pid), 'exe')).removesuffix(' (deleted)')
                except OSError as exc:
                    raise ProcessIdentityUnavailable(f'cannot verify process {pid} executable: {exc}') from None
                if running != program:
                    raise ProcessIdentityUnavailable(f'process {pid} runs {running}, not {program}')
                # From this point an error cannot prove that no signal was sent. A failed syscall or close
                # therefore leaves a new suspension intent recoverable, rather than cancelling it.
                attempted = True
                signal.pidfd_send_signal(handle, number)
            finally:
                os.close(handle)
        except (EnforcementError, OSError, OverflowError) as exc:
            if number == signal.SIGSTOP and not attempted:
                raise SuspensionNotAttempted(str(exc)) from None
            raise
        return dict(pid=pid, start=start, program=program)

    def suspend_process(self, target, decision):
        return self._signal(target, signal.SIGSTOP)

    def undo_suspend_process(self, record):
        self._signal(record['target'], signal.SIGCONT)

    # --- addresses
    def _inside(self, namespace):
        """The command prefix that runs nft in network namespace `namespace` (net:[ID]), or None if it is gone.

        One of the namespace's own processes is the way in, checked to be in that namespace just before."""
        from . import net_namespaces
        spaces, _ = net_namespaces.namespaces(self.root)
        for space in spaces:
            if space['id'] != namespace:
                continue
            if space['own']:
                return []                     # this machine's own namespace: no way in needed
            entry = Path(self.root, 'proc', str(space['pid']), 'ns/net')
            try:
                if os.readlink(entry) == namespace:
                    return ['nsenter', f'--net={entry}']
            except OSError:
                pass
        return None

    def _replace(self, prefix, name, address, seconds):
        """Put `address` in set `name` for `seconds` from now, whether or not it is there: one nft transaction, so
        it is never out of the set in between. Adding an element that is there already keeps its time on some
        kernels and takes the new one on others, so neither is relied on."""
        element = f'{ipaddress.ip_address(address)}'
        self._command([*prefix, 'nft', '-f', '-'],
                      f'add element inet megalodon {name} {{ {element} timeout {seconds}s }}\n'
                      f'delete element inet megalodon {name} {{ {element} }}\n'
                      f'add element inet megalodon {name} {{ {element} timeout {seconds}s }}\n')

    def block_address(self, target, decision):
        from .firewall import NFTABLES_TABLE, NftablesFirewall
        minutes = next((a.get('minutes') for a in decision['actions'] if a.get('target') == target), 60) or 60
        inside = engine.NAMESPACE_ADDRESS.fullmatch(target or '')
        address, namespace = (inside.group(1), inside.group(2)) if inside else (target, None)
        plan = NftablesFirewall(timeout_seconds=int(minutes) * 60).plan_block(address, decision['playbook'])
        prefix = []
        if namespace:
            # A container's traffic is routed, not sent from here: it is blocked in the container's own namespace,
            # with the same time-limited table, so neither this machine nor the rest of the network is touched.
            prefix = self._inside(namespace)
            if prefix is None:
                raise EnforcementError(f'network namespace {namespace} is gone: no process is left in it')
        # MEGALODON's own table, created once: loading it again would add its rules again.
        listed = self._run([*prefix, 'nft', 'list', 'table', 'inet', 'megalodon'])
        seconds, left = int(minutes) * 60, 0
        if listed.returncode != 0:
            self._command([*prefix, 'nft', '-f', '-'], NFTABLES_TABLE)
        else:
            left = _expires(listed.stdout, plan.target)
        inside_of = dict(address=address, namespace=namespace) if namespace else {}
        # A little late, for the time nft may take: past it the kernel has dropped the address.
        self.intend(dict(set=plan.command[5], until=_iso(_now() + timedelta(seconds=seconds + 90)), **inside_of))
        if left:
            # Blocked already, by another decision: the address stays blocked until the later of the two ends, and
            # this block's own end is still its own.
            self._replace(prefix, plan.command[5], plan.target, max(seconds, left))
        else:
            self._command([*prefix, *plan.command])
        # The element's timeout runs from when it was added, after the table and namespace steps above, which can
        # take a while: the end is read from the clock now, a second up for the rounding, never before the kernel's.
        return dict(set=plan.command[5], until=_iso(_now() + timedelta(seconds=seconds + 1)), **inside_of)

    def _block_prefix(self, undo):
        """The nft prefix for a block's namespace, or None when the namespace is gone, and its block with it."""
        return self._inside(undo['namespace']) if undo.get('namespace') else []

    def undo_block_address(self, record):
        undo = record['undo']
        prefix = self._block_prefix(undo)
        if prefix is None:
            return                            # the namespace is gone, and its block with it
        try:
            self._command([*prefix, 'nft', 'delete', 'element', 'inet', 'megalodon', undo['set'],
                           '{', undo.get('address', record['target']), '}'])
        except EnforcementError:
            if _block_ended(record, _now()):
                return                        # its time ran out first: the kernel already dropped it
            # A block whose outcome was never recorded may not have been made: then there is nothing to take out.
            if record.get('status') != 'pending' or self._blocked(prefix, undo.get('address', record['target'])):
                raise

    def _blocked(self, prefix, address):
        listed = self._run([*prefix, 'nft', 'list', 'table', 'inet', 'megalodon'])
        if listed.returncode != 0:
            return 'No such file or directory' not in (listed.stderr or listed.stdout or '')
        return bool(_expires(listed.stdout, address))

    def hold_block_address(self, record, until):
        """Undo one block of an address another block still holds: the address stays blocked until `until`, when
        the last of the others ends, and no longer for this one."""
        undo = record['undo']
        prefix = self._block_prefix(undo)
        if prefix is None:
            return
        seconds = max(1, int((until - _now()).total_seconds()) + 1)
        self._replace(prefix, undo['set'], undo.get('address', record['target']), seconds)

    # --- ports
    def _nft(self, argv, data=None):
        try:
            return self.run(['nft', *argv], data)
        except subprocess.SubprocessError as exc:
            raise EnforcementError(f'nft did not answer: {exc}') from None

    def _limits(self):
        """{port: whole seconds left} of the limits in force, or None when MEGALODON's table of limits is not there."""
        listed = self._nft(['list', 'set', 'inet', LIMITS_TABLE, 'ports'])
        if listed.returncode != 0:
            why = (listed.stderr or listed.stdout or '').strip()
            if 'No such file or directory' in why:
                return None
            raise EnforcementError(f'the limits in force could not be read: {why[:300]}')
        return {int(port): _seconds(left) for port, left in _LIMITED.findall(listed.stdout or '')}

    def limit_service(self, target, decision, *, rules, guards):
        minutes = next((a.get('minutes') for a in decision['actions'] if a.get('action') == 'limit_service'
                        and a.get('target') == target), 15) or 15
        port, seconds = int(target), int(minutes) * 60
        signed_in = engine.signed_in_addresses(guards.root)
        if signed_in is None:
            raise LimitNotInForce('who is signed in from elsewhere cannot be told, so your own session could be limited')
        try:
            limits = self._limits() or {}
        except EnforcementError as exc:
            raise LimitNotInForce(str(exc)) from None
        # Limited already, by another decision: until the later of the two ends.
        limits[port] = max(seconds, limits.get(port, 0))
        networks = [ipaddress.ip_network(n) for n in (*LIMIT_EXEMPT, *guards.protected, *signed_in)]
        networks += [*guards.networks, *(guards.internal or ())]
        exempt = {version: ', '.join(map(str, ipaddress.collapse_addresses(n for n in networks if n.version == version)))
                  for version in (4, 6)}
        loaded = self._nft(['-f', '-'], LIMITS_TEXT.format(
            ports=', '.join(f'{p} timeout {left}s' for p, left in sorted(limits.items())),
            exempt_v4=exempt[4], exempt_v6=exempt[6], rate=rules.limit_new_per_minute))
        if loaded.returncode != 0:
            raise LimitNotInForce(f'nft failed: {(loaded.stderr or loaded.stdout or "").strip()[:300]}')
        return dict(port=port, new_per_minute=rules.limit_new_per_minute, until=_iso(_now() + timedelta(seconds=seconds + 1)))

    def undo_limit_service(self, record):
        port = int(record['target'])
        limits = self._limits()
        if not limits or port not in limits:
            return                            # its time ran out, or a restart took it away, or it never began
        # The last one takes the table with it.
        argv = (['delete', 'table', 'inet', LIMITS_TABLE] if len(limits) == 1 else
                ['delete', 'element', 'inet', LIMITS_TABLE, 'ports', '{', str(port), '}'])
        done = self._nft(argv)
        if done.returncode != 0 and port in (self._limits() or {}):
            raise EnforcementError(f'nft failed: {(done.stderr or done.stdout or "").strip()[:300]}')

    def hold_limit_service(self, record, until):
        """Undo one limit of a port another limit still holds: until the last of the others ends."""
        port = int(record['target'])
        if port not in (self._limits() or {}):
            return
        seconds = max(1, int((until - _now()).total_seconds()) + 1)
        done = self._nft(['-f', '-'], f'add element inet {LIMITS_TABLE} ports {{ {port} }}\n'
                                      f'delete element inet {LIMITS_TABLE} ports {{ {port} }}\n'
                                      f'add element inet {LIMITS_TABLE} ports {{ {port} timeout {seconds}s }}\n')
        if done.returncode != 0:
            raise EnforcementError(f'nft failed: {(done.stderr or done.stdout or "").strip()[:300]}')

    # --- files
    @staticmethod
    def _folder(path):
        """The folder holding `path`, opened one name at a time from / without following a symlink, and the name.

        The guards check the path as written; a folder on the way swapped for a symlink (uploads/x -> /etc) would
        otherwise lead somewhere they never checked. Everything after this works relative to the folder opened.
        """
        if not path.startswith('/') or path.startswith('//') or os.path.normpath(path) != path or path == '/':
            raise EnforcementError(f'{path} is not a plain absolute path')
        names = path.split('/')[1:]
        fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            for name in names[:-1]:
                inner = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                os.close(fd)
                fd = inner
        except OSError as exc:
            os.close(fd)
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise EnforcementError(f'a folder on the way to {path} is a symlink or not a folder') from None
            raise
        return fd, names[-1]

    def quarantine_file(self, target, decision):
        return self._move_aside(target)

    def _move_aside(self, target, *, links=False, **more):
        """Move a file into the quarantine folder, or with `links`, remove a symlink and record where it led.

        `more` is what the caller's undo needs besides, for the record written before anything is removed."""
        parent, name = self._folder(target)
        try:
            if links:
                try:
                    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    raise EnforcementError(f'{target} is no longer there') from None
                if stat.S_ISLNK(info.st_mode):
                    undo = dict(kind='link', link_target=os.readlink(name, dir_fd=parent), uid=info.st_uid,
                                gid=info.st_gid)
                    self.intend(dict(undo, **more))
                    os.unlink(name, dir_fd=parent)
                    return undo
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_COPY:
                    raise EnforcementError('only a regular file up to 512 MiB is quarantined')
                try:
                    attributes, left_out = _xattrs(fd)
                except OSError as exc:
                    raise EnforcementError(f'the extended attributes of {target} could not be read, so it was left '
                                           f'in place: {exc.strerror or exc}') from None
                folder = self.quarantine / secrets.token_hex(8)
                folder.mkdir(mode=0o700, parents=True)
                kept = folder / 'file'
                digest = hashlib.sha256()
                try:
                    out = os.open(kept, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                    try:
                        for chunk in iter(lambda: os.read(fd, 1 << 20), b''):
                            _write_all(out, chunk)
                            digest.update(chunk)
                        os.fsync(out)
                    finally:
                        os.close(out)
                except OSError as exc:
                    # The file stays where it is: it is removed only once its whole copy is kept.
                    shutil.rmtree(folder, ignore_errors=True)
                    raise EnforcementError(f'{target} could not be copied to the quarantine, so it was left in '
                                           f'place: {exc.strerror or exc}') from None
            finally:
                os.close(fd)
            undo = dict(kind='file', kept=str(kept), sha256=digest.hexdigest(), mode=stat.S_IMODE(info.st_mode),
                        uid=info.st_uid, gid=info.st_gid, xattrs=attributes,
                        **({'xattrs_left_out': left_out} if left_out else {}))
            try:
                os.chmod(kept, 0)
                self.intend(dict(undo, **more))
                now = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if (now.st_dev, now.st_ino) != (info.st_dev, info.st_ino):
                    raise EnforcementError(f'{target} was replaced while it was being quarantined')
                os.unlink(name, dir_fd=parent)
            except (EnforcementError, OSError):
                # The file is still where it was, so its copy is not needed.
                shutil.rmtree(folder, ignore_errors=True)
                raise
        finally:
            os.close(parent)
        return undo

    def undo_quarantine_file(self, record):
        # A move whose outcome was never recorded may have stopped before the file was removed.
        self._put_back(record['target'], record['undo'], resume=record.get('status') == 'pending')

    @staticmethod
    def _restored(parent, name, info, undo):
        """Whether what is at the path is exactly what this undo puts there: put back by an earlier undo."""
        if undo.get('kind') == 'link':
            return stat.S_ISLNK(info.st_mode) and os.readlink(name, dir_fd=parent) == undo.get('link_target')
        if not stat.S_ISREG(info.st_mode) or not undo.get('sha256'):
            return False
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        try:
            digest = hashlib.sha256()
            for chunk in iter(lambda: os.read(fd, 1 << 20), b''):
                digest.update(chunk)
        finally:
            os.close(fd)
        return digest.hexdigest() == undo['sha256']

    def _put_back(self, target, undo, *, resume=False):
        """Put a moved entry back. With `resume`, an entry already put back by an undo that stopped before its
        last step counts as put back, so that undo can be run again to finish."""
        parent, name = self._folder(target)
        try:
            try:
                info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if resume and self._restored(parent, name, info, undo):
                    if undo.get('kept'):
                        # The original is there, and once this undo is recorded nothing names the copy any more.
                        shutil.rmtree(Path(undo['kept']).parent, ignore_errors=True)
                    return
                kept = f'; the quarantined copy is left at {undo["kept"]}' if undo.get('kept') else ''
                raise EnforcementError(f'{target} exists again{kept}')
            except FileNotFoundError:
                pass
            if undo.get('kind') == 'link':
                os.symlink(undo['link_target'], name, dir_fd=parent)
                if os.geteuid() == 0:
                    os.chown(name, undo['uid'], undo['gid'], dir_fd=parent, follow_symlinks=False)
                return
            os.chmod(undo['kept'], 0o600)
            with open(undo['kept'], 'rb') as source:
                data = source.read()
            if hashlib.sha256(data).hexdigest() != undo['sha256']:
                os.chmod(undo['kept'], 0)
                raise EnforcementError('the quarantined copy no longer matches its recorded SHA-256')
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                         dir_fd=parent)
            try:
                _write_all(fd, data)
                os.fsync(fd)
                # Owner first: the kernel clears a setuid or setgid bit at every chown, root's own included, so
                # the mode set before it would come back without them.
                if os.geteuid() == 0:
                    os.fchown(fd, undo['uid'], undo['gid'])
                # Then its extended attributes: a chown takes file capabilities away too. An ACL's mask is the
                # mode's group bits, which the chmod after it sets to what they were.
                for attribute, value in (undo.get('xattrs') or {}).items():
                    raw = base64.b64decode(value)
                    try:
                        if os.getxattr(fd, attribute) == raw:
                            continue        # as a new file there already has it, such as its SELinux label
                    except OSError:
                        pass
                    os.setxattr(fd, attribute, raw)
                # A new file takes an access ACL from its folder's default ACL. The file had none of its own (a
                # record written since attributes are kept always holds `xattrs`), so one it got that way would
                # let in whom the folder's default names now, which the file did not.
                if ('xattrs' in undo and ACCESS_ACL not in undo['xattrs']
                        and ACCESS_ACL not in undo.get('xattrs_left_out', ())):
                    try:
                        os.removexattr(fd, ACCESS_ACL)
                    except OSError as exc:
                        if exc.errno not in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
                            raise
                os.fchmod(fd, undo['mode'])
            except OSError as exc:
                # A part of the file is not the file: it is taken away again, and the quarantined copy kept.
                os.unlink(name, dir_fd=parent)
                os.chmod(undo['kept'], 0)
                raise EnforcementError(f'{target} could not be written back ({exc.strerror or exc}); the '
                                       f'quarantined copy is left at {undo["kept"]}') from None
            finally:
                os.close(fd)
        finally:
            os.close(parent)
        shutil.rmtree(Path(undo['kept']).parent)

    # --- persistence
    def _entry(self, target):
        """(category, location, the path on this machine) for a persistence target the watch covers."""
        from . import persistence_watch
        category, _, location = (target or '').partition(':')
        if why := persistence_watch.why_not_disabled(category, location, root=self.files_root, home=self.home):
            raise EnforcementError(why)
        if location.startswith('~/'):
            return category, location, os.path.join(self.home, location[2:])
        if name := persistence_watch._owner(location):
            # Another account's home, as /etc/passwd gives it now: an account removed or moved since the check
            # is not guessed at.
            account = (persistence_watch._accounts(self.files_root) or {}).get(name)
            folder = account and persistence_watch.home_folder(account['home'], self.files_root)
            if not folder:
                raise EnforcementError(f'account {name} has no home folder to find {location} in')
            return category, location, os.path.join(folder, location.partition('/')[2])
        return category, location, (location if self.files_root == '/' else
                                    os.path.join(self.files_root, location[1:]))

    def disable_persistence(self, target, decision):
        if (decision.get('signal') or {}).get('rule_id') != 'PERSISTENCE_ADDED':
            raise EnforcementError(NOT_ADDED)
        category, location, path = self._entry(target)
        # Only units in the system manager's folders are the system manager's: /etc/systemd/user and the
        # ~/.config ones belong to each user's manager, which `systemctl` without --user never reaches.
        system_unit = category == 'systemd' and location.startswith(SYSTEM_UNIT_FOLDERS)
        entry = dict(path=path, category=category, system_unit=system_unit)
        moved = self._move_aside(path, links=True, unit=None, **entry)
        unit = None
        try:
            if system_unit:
                # systemd forgets the unit only when told. A timer, socket or path unit is also stopped, whether
                # its own file or the link that enabled it was the new entry: either way it would go on firing
                # until the next boot. A service is left running: pause it with suspend_process, or stop it once
                # its memory is captured.
                self._command(['systemctl', 'daemon-reload'])
                name = os.path.basename(path)
                if name.endswith(ACTIVATING_UNITS):
                    active = self.run(['systemctl', 'is-active', '--quiet', name]).returncode == 0
                    unit = dict(name=name, was_active=active)
                    if active:
                        self.intend(dict(moved, unit=unit, **entry))
                        self._command(['systemctl', 'stop', name])
        except (EnforcementError, OSError, subprocess.SubprocessError) as exc:
            # All or nothing: an entry moved aside with no record of it could never be put back by undo.
            try:
                self._put_back(path, moved)
                if system_unit:
                    self.run(['systemctl', 'daemon-reload'])
            except (EnforcementError, OSError, subprocess.SubprocessError) as again:
                kept = moved.get('kept') or f"a link to {moved.get('link_target')}"
                raise OutcomeUnknown(f'{exc}; putting {path} back also failed ({again}): it is {kept}') from None
            raise EnforcementError(f'{exc}; {path} was put back as it was') from None
        return dict(moved, unit=unit, **entry)

    def undo_disable_persistence(self, record):
        undo = record['undo']
        # If systemd fails after the entry is back, the undo is not recorded; running it again finishes it.
        self._put_back(undo['path'], undo, resume=True)
        if undo.get('system_unit'):
            self._command(['systemctl', 'daemon-reload'])
            if (undo.get('unit') or {}).get('was_active'):
                self._command(['systemctl', 'start', undo['unit']['name']])

    # --- devices
    def _plugged(self, target):
        """(port, interfaces) of the USB device a target names, checked to be that same plug-in now."""
        from . import device_watch
        match = device_watch.TARGET.fullmatch(target or '')
        if not match:
            raise EnforcementError('only one plug-in of one USB device (port, device number and identity) is cut off')
        port, number, key = match.groups()
        found = device_watch.usb_device(self.sysfs, port)
        if found is None:
            raise DeviceGone(f'no USB device is on port {port} now')
        now_key, now_number, interfaces, _ = found
        # Unplugged and plugged in again, or another device in that port: not the one decided on.
        if (now_key, now_number) != (key, number):
            raise DeviceGone(f'the device on port {port} is no longer the one decided on')
        return port, interfaces

    def _authorize(self, port, value):
        path = os.path.join(self.sysfs, 'bus/usb/devices', port, 'authorized')
        fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.write(fd, value)
        finally:
            os.close(fd)

    def block_device(self, target, decision):
        from . import device_watch
        port, interfaces = self._plugged(target)
        if device_watch._keyboard(dict(interfaces=interfaces)) and not device_watch.keyboards(self.sysfs, besides=port):
            # A new keyboard with no other keyboard left could be the one you have just plugged in to work with.
            raise EnforcementError('it is the only keyboard attached: cutting it off could lock you out')
        undo = dict(port=port, interfaces=interfaces)
        self.intend(undo)
        self._authorize(port, b'0')
        return undo

    def undo_block_device(self, record):
        try:
            port, _ = self._plugged(record['target'])
        except DeviceGone:
            # Unplugged since: plugged in again, it is a new plug-in and the kernel lets it work by default.
            return
        self._authorize(port, b'1')

    # --- accounts
    def _shadow(self, user):
        """(whether the password is already locked, the expiry day) from the shadow file.

        Read as bytes, each line ending at a line feed only, as glibc ends them. One account's name in bytes that are
        not UTF-8 must not stop another account being locked, nor one holding a character Python also ends a line at
        (U+2028, \\x1c, ...) give the end of its name as another account's line."""
        try:
            for line in Path(self.root, 'etc/shadow').read_bytes().decode('utf-8', 'surrogateescape').split('\n'):
                fields = line.split(':')
                if fields[0] == user and len(fields) > 7:
                    return fields[1].startswith('!'), fields[7]
        except OSError:
            pass
        return False, ''

    def lock_account(self, target, decision):
        try:
            if pwd.getpwnam(target).pw_uid == 0:
                raise EnforcementError('an account with UID 0 is never locked')
        except KeyError:
            raise EnforcementError(f'no account named {target}') from None
        locked, previous = self._shadow(target)
        undo = dict(previous_expiry=previous, password_was_locked=locked)
        self.intend(undo)
        # A locked password alone still lets SSH keys in; an expired account does not.
        self._command(['usermod', '--lock', '--expiredate', '1', target])
        return undo

    def undo_lock_account(self, record):
        expiry = record['undo'].get('previous_expiry') or ''
        # A password that was locked before stays locked: undo puts back what was there, nothing more.
        unlock = [] if record['undo'].get('password_was_locked') else ['--unlock']
        self._command(['usermod', *unlock, '--expiredate', expiry, record['target']])

    # --- evidence and notices
    def collect_evidence(self, target, decision):
        from . import evidence, memory_capture
        saved = dict(bundle=evidence.collect(root=self.root)['bundle'], memory=[])
        for process in decision['signal'].get('entities', {}).get('process_id', [])[:4]:
            match = engine.PROCESS_ID.fullmatch(process)
            if match:
                try:
                    saved['memory'].append(memory_capture.capture(int(match.group(1)), start=int(match.group(2)),
                                                                  root=self.root)['bundle'])
                except (memory_capture.MemoryCaptureError, OSError):
                    continue
        return saved

    def notify_resumed(self, ended):
        """Tell the alert destinations that paused processes run again: their time was up."""
        from .alerts import HostNotice, dispatcher_for
        from .config import load_settings
        settings = self.settings or load_settings(Path.home() / '.config/megalodon/settings.toml')
        dispatcher = dispatcher_for(settings.alerts)
        if dispatcher is None:
            raise EnforcementError('no alert destinations are configured')
        dispatcher.submit([HostNotice(
            'PAUSE_ENDED', 'HIGH', _now(),
            f"a paused process runs again, its pause over: {e['target']} (pause {e['undo_of']}"
            + (f", incident {e['incident']}" if e.get('incident') else '') + ')',
            ('T1489',), 'Enforcement resumed a process its playbook paused for suspend_minutes. If it is an '
                        'intruder\'s, pause or stop it again now.') for e in ended], any_severity=True)

    def notify(self, target, decision, *, settings=None):
        from .alerts import HostNotice, dispatcher_for
        from .config import load_settings
        dispatcher = dispatcher_for((settings or load_settings(
            Path.home() / '.config/megalodon/settings.toml')).alerts)
        if dispatcher is None:
            raise EnforcementError('no alert destinations are configured')
        signal_ = decision['signal']
        done = ', '.join(f"{a['action']} {a.get('target') or ''}".strip() for a in decision['actions']
                         if a['status'] == 'would_apply')
        dispatcher.submit([HostNotice(signal_['rule_id'], signal_['severity'], _now(),
                                      f"enforced by {decision['playbook']}: {done}", (), signal_['summary'])],
                          any_severity=True)
        return {}


# ------------------------------------------------------------------ the journal and the run

def _journal(path, records):
    target = Path(path).expanduser()
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    encoded = [(json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n').encode() for record in records]
    fd = os.open(target, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise EnforcementError(f'{target} must be a regular mode-600 file owned by you')
        reserve = JOURNAL_RESERVE if any(record.get('status') == 'pending' for record in records) else 0
        if info.st_size + sum(map(len, encoded)) + reserve > MAX_JOURNAL_BYTES:
            raise EnforcementError(f'{target} has no journal capacity; no record was appended')
        if info.st_size and os.pread(fd, 1, info.st_size - 1) != b'\n':
            # Never concatenate a new intent onto a torn record: it would disappear when the reader skips
            # that invalid line. Keep the bytes for review and refuse the new append before any new stop.
            raise EnforcementError(f'{target} ends with an incomplete record; journal repair is required')
        for data in encoded:
            remaining = memoryview(data)
            while remaining:
                written = os.write(fd, remaining)
                if written <= 0:
                    raise OSError(errno.EIO, 'enforcement journal write made no progress')
                remaining = remaining[written:]
        os.fsync(fd)
        # The first intent must retain its directory entry as well as its contents before SIGSTOP.
        parent = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        os.close(fd)


def entries(path=DEFAULT_JOURNAL):
    target = Path(path).expanduser()
    if not target.exists():
        return []
    out = []
    for line in engine._private_file(target, 'enforcement journal', MAX_JOURNAL_BYTES).decode().splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def _state(path):
    target = Path(path).expanduser()
    if not target.exists():
        return dict(offset=0, inode=None, applied=[])
    try:
        state = json.loads(engine._private_file(target, 'enforcement state', MAX_STATE_BYTES))
    except (ValueError, RecursionError):
        raise EnforcementError(f'{target} is not valid JSON') from None
    # Where the last run stopped in the ledger, and what it already did: a state changed by hand or by someone else
    # is refused with this message, not a traceback.
    if type(state) is not dict or type(state.get('offset', 0)) is not int or state.get('offset', 0) < 0 or \
            type(state.get('inode')) not in (int, type(None)) or type(state.get('applied', [])) is not list or \
            not all(type(key) is str for key in state.get('applied', [])):
        raise EnforcementError(f'{target} has an unsupported format')
    return state


def _complete_lines(path, offset):
    with open(path, 'rb') as stream:
        stream.seek(offset)
        data = stream.read(16 * 1024 * 1024)
    return data[:data.rfind(b'\n') + 1]


def _readable(decision):
    """Whether one ledger line is a decision with the parts a run and its actions read, of the types the engine
    writes them in."""
    plans = decision.get('actions', []) if type(decision) is dict else None
    if type(plans) is not list or type(decision.get('playbook')) not in (str, type(None)):
        return False
    for plan in plans:
        minutes = plan.get('minutes') if type(plan) is dict else None
        if type(plan) is not dict or type(plan.get('action')) is not str or type(plan.get('status')) is not str \
                or type(plan.get('target')) not in (str, type(None)) \
                or (minutes and (type(minutes) is not int or not 0 < minutes <= 10080)):
            return False
    planned = {plan['action'] for plan in plans if plan['status'] == 'would_apply'}
    if not planned:
        return True
    try:
        _parse(decision.get('decided_at'))
    except (TypeError, ValueError):
        return False
    signal, incident = decision.get('signal'), decision.get('incident')
    needed = ('key', 'rule_id') + (('severity', 'summary') if 'notify' in planned else ())    # what a notice says
    return (type(signal) is dict and all(name in signal for name in needed)
            and type(signal.get('entities', {})) is dict and type(incident) in (dict, type(None)))


def _decisions(ledger, state, skipped=None):
    """Decisions appended to the ledger since the last run.

    A line that is not a decision with the parts a run reads (one changed by hand or by someone else, or torn by a
    crash) is left out and counted in ``skipped``: read part way through the batch, it would stop the run after
    earlier decisions were carried out but before they were journaled, and every later run at the same line."""
    target = Path(ledger).expanduser()
    if not target.exists():
        return []
    info = target.stat()
    saved, offset = state.get('inode'), state.get('offset', 0)
    earlier = b''
    if saved == info.st_ino and offset <= info.st_size:
        pass
    else:
        # The engine rotates a full ledger to `.1`: what it appended after the last run is at the end of that copy.
        rotated = target.with_name(target.name + '.1')
        try:
            before = rotated.stat()
            if saved is not None and before.st_ino == saved and offset <= before.st_size:
                earlier = _complete_lines(rotated, offset)
        except OSError:
            pass
        offset = 0
    complete = _complete_lines(target, offset)
    state.update(inode=info.st_ino, offset=offset + len(complete))
    out = []
    for line in (earlier + complete).splitlines():
        if not line.strip():
            continue
        try:
            decision = json.loads(line)
        except (ValueError, RecursionError):
            decision = None
        if decision is not None and _readable(decision):
            out.append(decision)
        elif skipped is not None:
            skipped.append(line)
    return out


class _Lock:
    """One run or undo at a time: held from reading the state until the journal and state are written."""

    def __init__(self, journal):
        self.path = Path(journal).expanduser().with_name(Path(journal).name + '.lock')

    def __enter__(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        os.close(self.fd)        # closing releases the lock


def run(*, policy_path=DEFAULT_POLICY, response_policy=engine.DEFAULT_POLICY, ledger=engine.DEFAULT_LEDGER,
        journal=DEFAULT_JOURNAL, state_path=DEFAULT_STATE, now=None, executor=None, dry_run=False, protected=None,
        internal=None):
    """Resume pauses whose time is up, then carry out the allowed decisions recorded since the last run."""
    expired = []

    def read_policy():
        # A missing or invalid new-action policy never cancels an existing recovery obligation.
        try:
            target = Path(policy_path).expanduser()
            try:
                target.lstat()
            except FileNotFoundError:
                return None, None, f'no enforcement policy at {target}; new enforcement is off'
            policy = load_policy(target)
            return policy, None, 'New enforcement is off; due suspensions are still recovered.'
        except (EnforcementError, engine.ResponseError, OSError) as exc:
            return None, str(exc)[:500], 'New enforcement refused: the enforcement policy could not be validated.'

    def stopped(note, error=None):
        result = dict(schema=SCHEMA, action='dry_run' if dry_run else 'run', enabled=False,
                      decisions=0, applied=[], refused=[], expired=expired, note=note)
        if error is not None:
            result['policy_error'] = error
        return result

    def new_actions(policy, moment):
        try:
            rules = engine.load_policy(response_policy)
        except (engine.ResponseError, OSError) as exc:
            return stopped('New enforcement refused: the response policy could not be validated.', str(exc)[:500])
        return dict(_run(policy=policy, response_policy=response_policy, ledger=ledger, journal=journal,
                         state_path=state_path, now=moment, executor=executor, dry_run=dry_run,
                         protected=protected, rules=rules, internal=internal), expired=expired)

    policy, error, note = read_policy()
    if dry_run:
        moment = now if now is not None else _now()
        expired = [dict(r, status='would_resume') for r in due(journal, moment)]
        return new_actions(policy, moment) if policy and policy['enabled'] else stopped(note, error)
    if (policy is None or not policy['enabled']) and not due(journal, now):
        return stopped(note, error)          # no due recovery and no new actions: no lock or state writes
    # Admission precedes lock creation and every effect, including recovery under an invalid policy.
    _admit()
    with _Lock(journal):
        moment = now if now is not None else _now()
        expired = _expire(journal, executor, moment)
        # A queued run must see changes made while it waited, including the operator turning enforcement off.
        policy, error, note = read_policy()
        if any('journal_error' in entry for entry in expired):
            return stopped('New enforcement refused: recovery journal entries could not be persisted.', error)
        return new_actions(policy, moment) if policy and policy['enabled'] else stopped(note, error)


def due(journal=DEFAULT_JOURNAL, now=None):
    """Paused processes whose suspend_minutes are up."""
    now = now or _now()
    # A pause written by a clock since set back would otherwise wait for its end years ahead.
    return [r for r in _unresolved(journal) if r['action'] == 'suspend_process' and r.get('until')
            and (_parse(r['until']) <= now or _written_ahead(r, now))]


def expire(*, journal=DEFAULT_JOURNAL, executor=None, now=None):
    """Resume every pause whose time is up. Reads only, and creates nothing, when none is."""
    if not due(journal, now):
        return []
    _admit()
    with _Lock(journal):
        return _expire(journal, executor, now if now is not None else _now())


def _record_expiry(journal, entry):
    """Report an audit failure without starving recovery attempts for the other due processes."""
    try:
        _journal(journal, [entry])
    except (EnforcementError, OSError) as exc:
        # A successful resume still happened even if its audit write failed. Keep the two outcomes distinct;
        # another run may need to retry a hold whose completion could not be persisted.
        return dict(entry, status='failed', recovery_status=entry['status'], journal_error=str(exc)[:300])
    return entry


def _expire(journal, executor, now):
    executor = executor or Executor()
    done, resumed = [], []
    ending = due(journal, now)
    ending_ids = {r['id'] for r in ending}
    by_target = {}
    for record in ending:
        by_target.setdefault(record['target'], []).append(record)
    for target, records in by_target.items():
        # Another decision paused the same process, for longer or until undone: this pause is over, the
        # process stays paused until that one ends too.
        holding = [r['id'] for r in _unresolved(journal) if r['action'] == 'suspend_process'
                   and r['target'] == target and r['id'] not in ending_ids]
        outcome = dict(status='undone', reason='expired')
        if holding:
            outcome['note'] = f'still paused by {", ".join(holding)}'
        else:
            try:
                # All due holds share one exact process target, so attempt its recovery only once.
                executor.undo_suspend_process(records[0])
            except ProcessIdentityGone as exc:
                # Exited, or its PID now names another process: nothing is left to resume or signal.
                outcome['note'] = str(exc)[:300]
            except (EnforcementError, OSError) as exc:
                # A failed attempt must retain every due hold, so the next run can retry the process.
                outcome.update(status='failed', reason=f'could not resume it: {exc}'[:300])
        ended = [dict(schema=SCHEMA, id=secrets.token_hex(6), at=_iso(now), action=record['action'],
                      target=target, undo_of=record['id'], incident=record.get('incident'), **outcome)
                 for record in records]
        ended = [_record_expiry(journal, entry) for entry in ended]
        done.extend(ended)
        # A journal failure changes the reported audit status, not a successful signal. Announce that
        # recovery once for the target while preserving every failed audit result in the output.
        if outcome['status'] == 'undone' and not outcome.get('note'):
            resumed.append(ended[0])
    if resumed:
        # A paused process runs again, maybe an intruder's: said at once, not only in the journal. A notice
        # that cannot be sent never keeps a pause from ending.
        from .validation import ValidationError
        try:
            executor.notify_resumed(resumed)
            for entry in resumed:
                entry['notified'] = True
        except (EnforcementError, ValidationError, OSError, ValueError) as exc:
            for entry in resumed:
                entry.update(notified=False, notice=f'no notice sent: {exc}'[:300])
    return done


def _admit():
    from .execution_boundary import Stage0Denied, require_effects_allowed
    try:
        require_effects_allowed()
    except Stage0Denied:
        raise EnforcementError('this process is in Stage 0: no effects are allowed') from None


CONTAIN_FIRST = ('suspend_process', 'block_address', 'limit_service')
# Actions written to the journal as pending before they are tried, so a crash halfway leaves an ID to undo; and, for
# each, the error that proves the machine was not changed and what the failed record then says.
AHEAD = {'suspend_process': (SuspensionNotAttempted, 'stop_attempted'),
         'limit_service': (LimitNotInForce, 'limit_in_force')}


def _announced(record):
    """Whether a pending record holds what it takes to undo an action that may have been carried out."""
    return record.get('action') in AHEAD or isinstance(record.get('undo'), dict)


def _unchanged(record):
    """Whether a failed record says that the machine was not changed."""
    return record.get('changed') is False or (
        record.get('action') in AHEAD and record.get(AHEAD[record['action']][1]) is False)


def _in_order(plans):
    """A decision's plans with containment first, each group in the playbook's order."""
    return sorted(plans, key=lambda plan: plan.get('action') not in CONTAIN_FIRST)


def _support_refusal(decision, plan, rules, now, max_age):
    if plan['action'] in ('collect_evidence', 'notify'):
        return None
    playbook = next((p for p in rules.playbooks if p.name == decision.get('playbook')), None)
    if playbook is None:
        return 'the playbook is absent from the pinned response policy'
    if not playbook.require_corroboration:
        return None
    if decision.get('schema') != engine.SCHEMA or decision['signal'].get('collection_complete') is not True:
        return 'corroboration requires target-specific support from a complete v2 decision'
    kind, target = engine.support.identity(plan['action'], plan.get('target'))
    entities = decision['signal'].get('entities')
    values = entities.get(kind) if isinstance(entities, dict) else None
    if not isinstance(values, list) or target is None \
            or not any(engine.support.canonical(kind, value) == target for value in values):
        return 'the action target is not named directly by the triggering finding'
    return engine.support.refusal(plan.get('support'), plan['action'], plan.get('target'), now,
                                 min(max_age, timedelta(minutes=rules.max_observation_age_minutes)))


def _guardian_refusal(decision, plan, journal):
    """A guardian request is carried out only while the owner's approval of that exact request is in force."""
    from . import guardian
    return guardian.refusal(decision, plan, Path(journal).expanduser().with_name(guardian.STATE_NAME))


def _run(*, policy, response_policy, ledger, journal, state_path, now, executor, dry_run, protected, rules=None,
         internal=None):
    if rules is None:
        rules = engine.load_policy(response_policy)
    state = _state(state_path)
    skipped = []
    decisions = _decisions(ledger, state, skipped)
    executor = executor or Executor(quarantine=policy['quarantine'])
    # The guards look a persistence target up where the executor finds files; an executor without its own
    # machine folder acts on this machine.
    # The owner's own networks are read afresh, as the response engine reads them: a block decided before they were
    # listed is refused now.
    guards = engine.Guards(rules, {}, now, root=getattr(executor, 'files_root', '/'), protected=protected,
                           internal=engine.owner_networks() if internal is None else internal)
    applied_keys = set(state.get('applied', []))
    history = entries(journal)
    # The journal, unlike the cursor, is written before a suspension can take effect. A restart after the
    # intent, the stop, or its applied record must never send SIGSTOP for that same decision a second time.
    # So is every other action that changes the machine, with what undoes it. If the state could not be saved
    # afterwards (a full disk), the next run reads the same decisions again and must not carry it out twice.
    for entry in history:
        if entry.get('status') in ('pending', 'applied', 'failed') and 'undo_of' not in entry \
                and entry.get('decided_at') is not None and entry.get('signal_key') is not None:
            applied_keys.add(hashlib.sha256(json.dumps([entry['decided_at'], entry['signal_key'], entry['action'],
                                                       entry.get('target')]).encode()).hexdigest())
    hour_ago = now - timedelta(hours=1)
    # One that certainly changed nothing does not count, in this run or a later one.
    unchanged = {e.get('id') for e in history if e.get('status') == 'failed' and e.get('changed') is False}
    # One written by a clock since set back is not of the last hour.
    recent = len({e['id'] for e in history if (e.get('status') == 'applied' or
                  (e.get('status') == 'pending' and _announced(e) and e['id'] not in unchanged))
                  and e.get('action') not in ('collect_evidence', 'notify')
                  and hour_ago <= _parse(e['at']) <= now + timedelta(days=1)})
    applied, refused, records = [], [], []
    for decision in decisions:
        # Containment first: the process is paused, and the address blocked, before evidence is collected, which
        # can take a while; a process encrypting files or holding a shell would otherwise go on meanwhile. The
        # other actions keep the playbook's order.
        for plan in _in_order(decision.get('actions', [])):
            if plan.get('status') != 'would_apply' or plan['action'] not in policy['actions']:
                continue
            key = hashlib.sha256(json.dumps([decision['decided_at'], decision['signal']['key'], plan['action'],
                                             plan.get('target')]).encode()).hexdigest()
            if key in applied_keys:
                continue
            reason = None
            if decision.get('playbook') not in policy['playbooks']:
                reason = 'this playbook is not listed in the enforcement policy'
            elif decision.get('policy_sha256') != policy['digest'] or rules.digest != policy['digest']:
                reason = 'decided under a response policy other than the pinned one'
            elif now - _parse(decision['decided_at']) > policy['max_age']:
                reason = 'the decision is too old to act on'
            elif _parse(decision['decided_at']) > now:
                reason = 'the decision is in the future'
            elif plan['action'] not in ('collect_evidence', 'notify') and (why := engine.support.freshness(
                    decision['signal'].get('observed_at'), now,
                    min(policy['max_age'], timedelta(minutes=rules.max_observation_age_minutes)))):
                reason = why
            elif why := _support_refusal(decision, plan, rules, now, policy['max_age']):
                reason = why
            elif decision['playbook'] == engine.GUARDIAN_PLAYBOOK and (why := _guardian_refusal(
                    decision, plan, journal)):
                reason = why
            elif plan['action'] == 'disable_persistence' and decision['signal'].get('rule_id') != 'PERSISTENCE_ADDED':
                reason = NOT_ADDED
            elif plan.get('target') is not None and (why := guards.check(plan['action'], plan['target'])):
                reason = f'a guard refuses it now: {why}'
            elif plan['action'] not in ('collect_evidence', 'notify') and recent >= policy['max_per_hour']:
                reason = f'enforcement rate limit: {policy["max_per_hour"]} actions in the last hour'
            base = dict(schema=SCHEMA, id=key[:12], at=_iso(now), action=plan['action'], target=plan.get('target'),
                        playbook=decision.get('playbook'), rule_id=decision['signal']['rule_id'],
                        decided_at=decision['decided_at'], signal_key=decision['signal'].get('key'),
                        incident=(decision.get('incident') or {}).get('id'))
            if plan['action'] == 'suspend_process' and plan.get('minutes'):
                base['until'] = _iso(now + timedelta(minutes=int(plan['minutes'])))
            if reason:
                refused.append(dict(base, status='refused', reason=reason))
                continue
            if dry_run:
                applied.append(dict(base, status='would_enforce'))
                continue
            ahead = plan['action'] in AHEAD
            if ahead:
                if records:
                    _journal(journal, records)
                    records.clear()
                # A pending record means the stop may or may not have happened. It contains everything the
                # existing identity-checked undo/expiry needs, and remains recoverable on any interruption.
                intent = dict(base, status='pending', reason='suspension outcome not yet recorded')
                if plan['action'] == 'limit_service':
                    # Its end is known before it begins, a little late for the time nft may take: past it, the
                    # kernel has dropped the port and nothing is left to undo.
                    intent.update(reason='limit outcome not yet recorded', undo=dict(until=_iso(
                        _now() + timedelta(minutes=int(plan.get('minutes') or 15), seconds=90))))
                _journal(journal, [intent])
                recent += 1
            applied_keys.add(key)
            # Locked already, by a decision whose lock is still in force: what the account was like before then is
            # what this lock's undo, if it is the last one undone, has to put back, not the lock found now.
            earlier = plan['action'] == 'lock_account' and next(
                (r['undo'] for r in (*active(journal, now), *applied) if r['action'] == 'lock_account'
                 and r['target'] == plan['target'] and r.get('undo')), None)
            announced = []

            def intend(undo):
                # What undoes it is on disk before the machine is changed, whatever happens next.
                _journal(journal, [*records, dict(base, status='pending', reason='outcome not yet recorded',
                                                  undo=dict(earlier or undo))])
                records.clear()
                announced.append(True)

            if not ahead:
                executor.intend = intend
            try:
                more = dict(rules=rules, guards=guards) if plan['action'] == 'limit_service' else {}
                undo = getattr(executor, plan['action'])(plan.get('target'), decision, **more)
                if earlier:
                    undo = dict(earlier)
                record = dict(base, status='applied', undo=undo)
                if plan['action'] not in ('collect_evidence', 'notify') and not ahead:
                    recent += 1
                applied.append(record)
            except (EnforcementError, OSError, ValueError, subprocess.SubprocessError) as exc:
                record = dict(base, status='failed', reason=str(exc)[:500])
                if ahead and isinstance(exc, AHEAD[plan['action']][0]):
                    record[AHEAD[plan['action']][1]] = False
                elif announced and isinstance(exc, OutcomeUnknown):
                    recent += 1
                    record['note'] = f'it may have taken effect: undo it with `megalodon enforce undo {base["id"]}`'
                elif announced:
                    record['changed'] = False
                refused.append(record)
            # Do not wait for another action in this batch. If writing the outcome fails, the durable pending
            # record remains available to list, undo and timed recovery.
            _journal(journal, [*records, record])
            records.clear()
    if records:
        _journal(journal, records)
    if not dry_run:
        state['applied'] = sorted(applied_keys)[-MAX_APPLIED_KEYS:]
        engine._atomic_write(Path(state_path).expanduser(), json.dumps(state, sort_keys=True).encode())
    return dict(schema=SCHEMA, action='dry_run' if dry_run else 'run', enabled=policy['enabled'],
                decisions=len(decisions), skipped_lines=len(skipped), applied=applied, refused=refused,
                note='Undo any applied action with `megalodon enforce undo ID`.')


# Actions that another applied action on the same target can still hold after one of them is undone.
HELD = {'suspend_process': 'paused', 'block_address': 'blocked', 'lock_account': 'locked',
        'block_device': 'blocked', 'limit_service': 'limited'}
# Actions the kernel ends by itself.
TIMED = {'block_address': ('blocked', 'block'), 'limit_service': ('limited port', 'limit')}
# One element of an nftables set as `nft list` shows it, with the time it has left: 203.0.113.9 timeout 1h
# expires 59m59s996ms.
_ELEMENT = re.compile(r'([0-9A-Fa-f:.]+) timeout [0-9a-z]+ expires ([0-9a-z]+)')


def _expires(listing, address):
    """Whole seconds `address` has left in the set `listing` (nft list's output) shows it in; 0 if it is not there."""
    wanted = ipaddress.ip_address(address)
    for shown, left in _ELEMENT.findall(listing or ''):
        try:
            if ipaddress.ip_address(shown) != wanted:
                continue
        except ValueError:
            continue
        return _seconds(left)
    return 0


def _seconds(left):
    """Whole seconds of a time as nft shows it (59m59s996ms), the milliseconds rounded up."""
    units = dict(d=86400, h=3600, m=60, s=1)
    return sum(int(n) * units[u] for n, u in re.findall(r'(\d+)(ms|d|h|m|s)', left) if u != 'ms') + 1


def _block_ended(record, now):
    """Whether the time of an address block or a port's limit is up: its nftables element expired by itself, with
    nothing to undo."""
    until = (record.get('undo') or {}).get('until') if record.get('action') in TIMED else None
    try:
        # The kernel counts the element's timeout from when it was added, whatever the clock said: a block written
        # by a clock since set back has ended too, and undoing another block of the address must not renew it.
        return isinstance(until, str) and (_parse(until) <= now or _written_ahead(record, now))
    except ValueError:
        return False


def active(journal=DEFAULT_JOURNAL, now=None):
    """Applied actions and those of unknown outcome that have not been undone, nor ended by themselves."""
    records = _unresolved(journal)
    if any(r['action'] in TIMED for r in records):
        now = now or _now()
        records = [r for r in records if not _block_ended(r, now)]
    return records


def _unresolved(journal):
    records = entries(journal)
    undone = {r['undo_of'] for r in records if r.get('status') == 'undone'}
    actions = {}
    for record in records:
        if record.get('status') == 'applied':
            actions[record['id']] = record
        elif record.get('status') == 'pending' and _announced(record):
            # A later pending row must never hide an already confirmed application of the same action.
            if actions.get(record['id'], {}).get('status') != 'applied':
                actions[record['id']] = record
        elif record.get('status') == 'failed' and _unchanged(record) and 'undo_of' not in record:
            prior = actions.get(record['id'])
            if prior and prior.get('status') == 'pending' and all(
                    prior.get(key) == record.get(key) for key in ('target', 'decided_at', 'signal_key')):
                # Only a durable, matching record that nothing was changed (SIGSTOP never invoked) cancels an
                # intent. Missing flags, failed recovery, and ambiguous after-signal errors retain it.
                del actions[record['id']]
    return [r for r in actions.values() if r['id'] not in undone
            and r['action'] not in ('collect_evidence', 'notify')]


def undo(identifier, *, journal=DEFAULT_JOURNAL, executor=None, now=None):
    _admit()
    with _Lock(journal):
        return _undo(identifier, journal=journal, executor=executor, now=now)


def _undo(identifier, *, journal, executor, now):
    now = now or _now()
    pending = active(journal, now)
    record = next((r for r in pending if r['id'] == identifier), None)
    if record is None:
        ended = next((r for r in _unresolved(journal) if r['id'] == identifier), None)
        if ended is not None:
            did, what = TIMED[ended['action']]
            raise EnforcementError(f'{identifier} {did} {ended["target"]} until {ended["undo"]["until"]}: the '
                                   f'{what} ended by itself then, so nothing is left to undo')
        raise EnforcementError(f'no applied, not yet undone action has the ID {identifier}')
    executor = executor or Executor()
    others = [r for r in pending if record['action'] == r['action'] and r['action'] in HELD
              and r['target'] == record['target'] and r['id'] != identifier]
    holding = [r['id'] for r in others]
    if not holding:
        getattr(executor, 'undo_' + record['action'])(record)
    elif record['action'] in TIMED:
        # The address stays blocked, or the port limited, for the others, until the last of them ends.
        getattr(executor, 'hold_' + record['action'])(record, max(_parse(r['undo']['until']) for r in others))
    done = dict(schema=SCHEMA, id=secrets.token_hex(6), at=_iso(now), action=record['action'],
                target=record['target'], status='undone', undo_of=identifier, incident=record.get('incident'))
    if holding:
        done['note'] = f'still {HELD[record["action"]]} by {", ".join(holding)}'
    _journal(journal, [done])
    return done
