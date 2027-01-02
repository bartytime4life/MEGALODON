"""`megalodon checkup`: run the read-only checks once, keep everything for the owner, and write one page to send.

Each check is the ordinary `megalodon` command, run as its own process with a time limit, so one that crashes or
hangs costs only its own line. Two files come out of it, in a new folder only the owner can open:

- ``full.json``: everything each check printed. It names accounts, programs, files and addresses.
- ``to-send.txt``: built by adding allowed things, never by removing bad ones from the full file. What may be in it
  is fixed in this module: names of checks, rules and severities that MEGALODON ships with, whole numbers, and
  sentences written here. Anything else a check says is counted as "text left out".

Nothing here takes a baseline, turns anything on, records traffic, downloads, sends or changes a setting. It never
runs `report`, so what counts as "since you last looked" does not move.

What needs root runs only from root's own copy. `--with-administrator` asks sudo to run that copy, and takes from it
only what it may send, which is checked again here.
"""
from __future__ import annotations

from collections import deque
from datetime import timezone
from fnmatch import fnmatchcase
from importlib import import_module
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

SCHEMA = 'megalodon-checkup-v1'
ADMINISTRATOR_COPY = '/usr/local/bin/megalodon'
ROOT_PYTHON = '/usr/bin/python3'
LAUNCHER = re.compile(r'#!/bin/sh\nexec /usr/bin/env PYTHONPATH=(/[\w./-]+) '
                      r'/usr/bin/python3 -s -P -m megalodon "\$@"\n?')
MAX_OUTPUT = 16 * 1024 * 1024
MAX_NUMBER = 10 ** 9
ADMINISTRATOR_LIMIT = 1800
SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')
ACCOUNTS = ('you', 'administrator')

FOUND, CLEAN, FOUND_PARTLY, PARTLY = ('found something', 'found nothing',
                                      'found something, could not look everywhere', 'could not look everywhere')
FAILED, NOT_RUN, COUNTED = 'failed', 'not run', 'counted'      # counted: a list, where nothing is a finding
STATES = (FOUND_PARTLY, FAILED, PARTLY, NOT_RUN, FOUND, CLEAN, COUNTED)

# Why a check stopped or was not run: the only reasons that can be in the file to send.
REASONS = {
    'root': 'needs administrator rights',
    'baseline': 'needs a baseline you take first',
    'linux': 'runs on Linux only',
    'denied': 'a file could not be read',
    'missing': 'a file or program it needs is missing',
    'crashed': 'the check crashed',
    'stopped': 'the check was stopped',
    'slow': 'the check took too long',
    'answer': 'the answer could not be read',
    'copy': 'the administrator copy is missing or is not safe to run',
    'administrator': 'the administrator part did not finish: sudo refused, or that copy is too old',
    'first': 'a first run has nothing to compare with',
    'sync': 'no time service is running',
    'limit': 'there was more than one run lists',
    'home': 'looks in the home folder of an ordinary account',
    'other': 'for a reason that is left out here',
}
# What a check says it could not see, put into one of a few words. Anything else is counted as text left out.
GAPS = (('root', re.compile(r'run as root|only root|needs root', re.I)),
        ('denied', re.compile(r'permission denied|cannot be read|could not be read', re.I)),
        ('missing', re.compile(r'no such file|is not installed|not found', re.I)),
        ('sync', re.compile(r'^no time synchronization daemon')), ('first', re.compile(r'^this is the first clock')),
        ('limit', re.compile(r'too large to look through')))
STOPS = (('linux', re.compile(r'PLATFORM:LINUX_REQUIRED')), ('crashed', re.compile(r'Traceback \(most recent')),
         ('baseline', re.compile(r'\bno \S+(?: \S+)? baseline\b|baseline first', re.I)), *GAPS)

LOGS = ('/var/log/auth.log', '/var/log/secure')
APPS = {'discord': 'Discord', 'telegram': 'Telegram', 'mail': 'Thunderbird'}
MAX_FOLDERS, APP_SECONDS = 200_000, 30

_AUTH_RULES = ('ACCOUNT_CREATED', 'AUTH_DISTRIBUTED_GUESSING', 'AUTH_FAILURE_BURST', 'AUTH_SLOW_GUESSING',
               'AUTH_SUCCESS_AFTER_FAILURES', 'AUTH_SUCCESS_DURING_GUESSING', 'LOCAL_LOGIN_FAILURES', 'LURE_FOLLOWED',
               'LURE_USED', 'MAIL_LOGIN_GUESSING', 'PASSWORD_SPRAY', 'PRIVILEGE_GRANT', 'SUDO_DENIED', 'SUDO_FAILURES')


def _length(*path):
    def read(result):
        value = _at(result, path)
        return len(value) if isinstance(value, (list, dict)) else None
    return read


def _value(*path):
    return lambda result: _at(result, path)


def _at(result, path):
    for name in path:
        result = result.get(name) if isinstance(result, dict) else None
    return result


def _all_findings(result):
    """How many there were, when the list was cut short."""
    counts = result.get('severity_counts')
    if result.get('truncated') is not True or not isinstance(counts, dict):
        return None
    return sum(_number(counts.get(level)) or 0 for level in SEVERITIES)


def _packages(result):
    return sum(len(f['packages']) for f in result['findings']
               if isinstance(f, dict) and isinstance(f.get('packages'), list))


# name: what it looks at, its command, its time limit, who runs it, the module that lists its rules, and the numbers
# and fixed words that may be sent.
CHECKS = {
    'logins': dict(title='Sign-in log: password guessing', command=None, seconds=180, root=True, rules=None,
                   numbers={'findings in all': _all_findings, 'lines': _value('input', 'lines'),
                            'lines not understood': _value('input', 'unrecognized_lines'),
                            'failed sign-ins': _value('observed', 'failed_logins'),
                            'successful sign-ins': _value('observed', 'successful_logins')}),
    'binaries': dict(title='Programs against their packages', command=('binaries', 'verify'), seconds=600, root=False,
                     rules=None, numbers={'files': _value('files')}),
    'vulns': dict(title='Security updates waiting', command=('vulns', 'check'), seconds=240, root=True,
                  rules='vuln_check', numbers={'packages named': _packages},
                  words={'matching to exact flaws': (_value('cves', 'state'), ('compared', 'unknown'))}),
    'clock': dict(title='Whether the clock can be trusted', command=('clock', 'check'), seconds=60, root=False,
                  rules='clock_quality',
                  words={'clock': (_value('synchronization', 'state'), ('synchronized', 'unsynchronized', 'unknown'))}),
    'assistants': dict(title='AI assistants steered from elsewhere', command=('assistants', 'check'), seconds=120,
                       root=True, rules='ai_assistants', numbers={'assistants': _length('assistants')}),
    'doors': dict(title='Services with no password', command=('doors', 'check'), seconds=240, root=True,
                  rules='open_doors', numbers={'open ports': _length('listening')}),
    'access': dict(title='Who can become root', command=('access', 'check'), seconds=240, root='only',
                   rules='root_access', numbers={'accounts': _value('accounts'), 'ways to root': _length('ways')}),
    'keys': dict(title='SSH keys that can sign in', command=('keys', 'check'), seconds=240, root='only',
                 rules='login_keys', numbers={'keys': _length('keys'), 'private keys': _length('private_keys')}),
    'apps': dict(title='Folders where apps keep sign-ins', command=('checkup', '--app-folders'), seconds=60,
                 root='never', rules=None,
                 numbers={f'{label}, {words}': _value('apps', app, place) for app, label in APPS.items()
                          for place, words in (('usual', 'usual place'), ('elsewhere', 'another place'))}),
    'defense': dict(title='What is watching here', command=('defense', 'status', '--json'), seconds=60, root='both',
                    rules=None, numbers={'on': _value('counts', 'running'), 'off': _value('counts', 'off'),
                                         'not known': _value('counts', 'unknown')}),
}


def rules(check):
    """The rule names MEGALODON ships with for a check. No other text can be sent as a rule."""
    from .security_report import EXTRA_MEANINGS
    if check == 'logins':
        return frozenset(_AUTH_RULES)
    module = CHECKS[check]['rules']
    return frozenset(EXTRA_MEANINGS) | frozenset(getattr(import_module(f'megalodon.{module}'), 'RULES', {})
                                                 if module else ())


def _number(value):
    return value if type(value) is int and 0 <= value <= MAX_NUMBER else None


def _reason(text, patterns, default='other'):
    return next((name for name, pattern in patterns if pattern.search(text)), default)


# --- what one check's answer may say in the file to send ---

def _blank(check, account, state, *, reason=None, seconds=0):
    return dict(check=check, account=account, state=state, reason=reason, seconds=seconds, rules={}, gaps={},
                numbers={}, words={}, left_out=0)


def summarize(check, outcome, account='you'):
    """What may be sent about one check. `outcome`: exit (None when it took too long), result, stderr, seconds."""
    about, result, code = CHECKS[check], outcome['result'], outcome['exit']
    stderr = str(outcome.get('stderr') or '')
    record = _blank(check, account, FAILED, seconds=outcome.get('seconds', 0))
    if code is None:
        return dict(record, reason='slow')
    if code < 0:
        return dict(record, reason='stopped')
    if code > 1 or (result is None and stderr.strip()):
        reason = _reason(stderr, STOPS)
        return dict(record, reason=reason, state=NOT_RUN if reason in ('baseline', 'linux') else FAILED)
    counted = check in ('defense', 'apps')
    if counted and isinstance(result, dict) and isinstance(result.get('counts', result.get('apps')), dict):
        result = {'findings': [], **result}
    if not isinstance(result, dict) or not isinstance(result.get('findings'), list):
        return dict(record, reason='answer')
    known, found = rules(check), result['findings']
    for finding in found:
        rule, severity = ((finding.get('rule_id'), finding.get('severity')) if isinstance(finding, dict)
                          else (None, None))
        if not (isinstance(rule, str) and rule in known):
            record['left_out'] += 1
            continue
        levels = record['rules'].setdefault(rule, {})
        level = severity if isinstance(severity, str) and severity in SEVERITIES else 'level not known'
        levels[level] = levels.get(level, 0) + 1
    gaps = result.get('gaps') or []
    for gap in gaps if isinstance(gaps, list) else [gaps]:
        name = _reason(str(gap), GAPS)
        record['gaps'][name] = record['gaps'].get(name, 0) + 1
    if result.get('truncated'):
        record['gaps']['limit'] = record['gaps'].get('limit', 0) + 1
    if result.get('not_understood'):
        record['gaps']['other'] = record['gaps'].get('other', 0) + 1
    for label, read in about.get('numbers', {}).items():
        value = _number(read(result))
        if value is not None:
            record['numbers'][label] = value
    for label, (read, allowed) in about.get('words', {}).items():
        value = read(result)
        if value is not None:
            record['words'][label] = value if isinstance(value, str) and value in allowed else 'another answer'
    unknown = check == 'defense' and record['numbers'].get('not known')
    partly = bool(record['gaps'] or unknown)
    record['state'] = (FOUND_PARTLY if partly else FOUND) if found else (
        PARTLY if partly else COUNTED if counted else CLEAN)
    return record


def admit(record):
    """A record another copy sent, rebuilt from allowed things only. None when it is not one."""
    if not isinstance(record, dict) or record.get('check') not in CHECKS or record.get('state') not in STATES:
        return None
    check = record['check']
    safe = _blank(check, 'administrator', record['state'], seconds=_number(record.get('seconds')) or 0)
    reason = record.get('reason')
    safe['reason'] = reason if isinstance(reason, str) and reason in REASONS else None
    known, about = rules(check), CHECKS[check]
    refused = 0

    def items(name):
        value = record.get(name)
        return value.items() if isinstance(value, dict) else ()
    for rule, levels in items('rules'):
        counts = {level: _number(n) for level, n in (levels.items() if isinstance(levels, dict) else ())
                  if level in (*SEVERITIES, 'level not known') and _number(n)}
        if rule in known and counts:
            safe['rules'][rule] = counts
        else:
            refused += 1
    for name, n in items('gaps'):
        if name in REASONS and _number(n):
            safe['gaps'][name] = n
        else:
            refused += 1
    for label, n in items('numbers'):
        if label in about.get('numbers', {}) and _number(n) is not None:
            safe['numbers'][label] = n
        else:
            refused += 1
    for label, word in items('words'):
        allowed = about.get('words', {}).get(label)
        if allowed and word in (*allowed[1], 'another answer'):
            safe['words'][label] = word
        else:
            refused += 1
    safe['left_out'] = (_number(record.get('left_out')) or 0) + refused
    if refused and safe['state'] in (CLEAN, COUNTED):
        safe['state'] = PARTLY
    return safe


# --- running the checks ---

def _code():
    """What runs this same copy from any folder: the command, and the folder to name when it is not installed."""
    from .schedule import _source_root
    flags = ['-P', *(['-s'] if os.geteuid() == 0 else [])]      # never the current folder, nor root's own packages
    return ([sys.executable, *flags, '-m', 'megalodon'],
            _source_root(__file__, sys.path, os.environ.get('PYTHONPATH', '')))


def run(words, seconds):
    """Run one check and read what it printed. It is stopped, with everything it started, when its time is up."""
    command, source = _code()
    environment = dict(os.environ)
    if source:
        environment['PYTHONPATH'] = os.pathsep.join(dict.fromkeys(
            [source, *filter(None, os.environ.get('PYTHONPATH', '').split(os.pathsep))]))
    started = time.monotonic()
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        process = subprocess.Popen([*command, *words], stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                   start_new_session=True, env=environment)
        try:
            code = process.wait(seconds)
        except subprocess.TimeoutExpired:
            code = None
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)     # also what a check left running
            except (ProcessLookupError, PermissionError):
                pass
            process.wait()
        out.seek(0)
        err.seek(0)
        printed = out.read(MAX_OUTPUT + 1)
        said = err.read(65536).decode('utf-8', 'replace')
    try:
        result = json.loads(printed) if len(printed) <= MAX_OUTPUT else None
    except (ValueError, RecursionError):
        result = None
    return dict(exit=code, result=result, stderr=said, seconds=round(time.monotonic() - started),
                **({} if result is not None or not printed else
                   dict(printed=printed[:65536].decode('utf-8', 'replace'))))


def _words(check):
    if check != 'logins':
        return CHECKS[check]['command']
    log = next((name for name in LOGS if os.path.exists(name)), None)
    return ('auth-review', '--input', log) if log else ('auth-review', '--journal')


def _mine(check, root, administrator):
    """Whether this account runs a check now, or the reason why not (None: the other part covers it)."""
    who = CHECKS[check]['root']
    if root:
        if administrator:
            return True if who in (True, 'only', 'both') else None
        return 'home' if who == 'never' else True
    if who == 'only':
        return 'root'
    return None if administrator and who is True else True


def _system_folders():
    """Where root's Python loads code from besides its copy of MEGALODON, asked of that Python as this account."""
    done = subprocess.run([ROOT_PYTHON, '-s', '-P', '-c', 'import json, sys; print(json.dumps(sys.path))'],
                          env={}, cwd='/', stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=True)
    return [entry for entry in json.loads(done.stdout) if os.path.exists(entry)]


def _only_root_can_change(copy):
    """Whether nobody but root can change what the administrator's command runs. It is judged before sudo is asked,
    because Python runs code from that copy before the copy can judge itself. Only the two lines that INSTALL.md
    writes are understood: what any other program would load is not known, so it is not run."""
    from .schedule import _foreign, _loads_from
    try:
        if _foreign(copy):
            return False
        written = LAUNCHER.fullmatch(Path(copy).read_text(encoding='utf-8'))
        if not written:
            return False
        programs = [_foreign(program) for program in ('/bin/sh', '/usr/bin/env', ROOT_PYTHON)]
        return not any((*programs, *_loads_from(written[1]),
                        *(found for folder in _system_folders() for found in _loads_from(folder))))
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def _administrator(copy=ADMINISTRATOR_COPY):
    """Ask sudo to run root's own copy. Returns (records, why it did not work)."""
    if not _only_root_can_change(copy):
        return [], 'copy'
    with tempfile.TemporaryFile() as out:
        try:
            # sudo asks on the terminal. Its words and the other copy's progress go there, not into the answer.
            code = subprocess.run([shutil.which('sudo', path='/usr/bin:/bin') or '/usr/bin/sudo', '--', copy,
                                   'checkup', '--administrator-part'], stdout=out, timeout=ADMINISTRATOR_LIMIT).returncode
        except (OSError, subprocess.TimeoutExpired):
            return [], 'administrator'
        out.seek(0)
        try:
            answer = json.loads(out.read(MAX_OUTPUT))
        except (ValueError, RecursionError):
            answer = None
    sent = answer.get('records') if code == 0 and isinstance(answer, dict) else None
    records = [record for record in map(admit, sent if isinstance(sent, list) else []) if record]
    return records, None if records else 'administrator'


def checkup(*, administrator=False, runner=run, say=lambda text: None, ask=_administrator):
    """Every check once. Returns (records for the file to send, everything for the owner). With `administrator`, root
    runs only its part, and an ordinary account asks for that part first and runs the rest. What root's copy did not
    do is then tried without it."""
    root = os.geteuid() == 0
    account = ACCOUNTS[root]
    records, everything = [], {}
    if administrator and not root:
        say('First the part that needs administrator rights. sudo may ask for your password.')
        sent, why = ask()
        have = {record['check'] for record in sent}
        records += sent
        records += [_blank(check, 'administrator', NOT_RUN, reason=why or 'administrator') for check in CHECKS
                    if CHECKS[check]['root'] in (True, 'only', 'both') and check not in have]
    for check in CHECKS:
        mine = _mine(check, root, administrator if root else administrator and check in have)
        if mine is None:
            continue
        if mine is not True:
            if not any(record['check'] == check for record in records):
                records.append(_blank(check, account, NOT_RUN, reason=mine))
            continue
        say(f"Checking: {CHECKS[check]['title'].lower()}")
        try:
            outcome = runner(_words(check), CHECKS[check]['seconds'])
        except OSError as exc:
            outcome = dict(exit=2, result=None, stderr=str(exc), seconds=0)
        everything[check] = outcome
        try:
            records.append(summarize(check, outcome, account))
        except (TypeError, ValueError, AttributeError, KeyError):     # an answer of a shape nobody expected
            records.append(_blank(check, account, FAILED, reason='answer'))
    order = {name: n for n, name in enumerate(CHECKS)}
    records.sort(key=lambda record: (order[record['check']], ACCOUNTS.index(record['account'])))
    return records, everything


# --- the page to send ---

def left_alone():
    """Names of the scheduled checks the checkup does not run, by why."""
    from .schedule import JOBS
    here = {'vulns', 'clock', 'assistants', 'doors', 'access', 'keys', 'binaries', 'report'}
    baseline = sorted(job.name for job in JOBS if job.name not in here and job.manifest)
    other = sorted(job.name for job in JOBS if job.name not in here and not job.manifest)
    return baseline, other


def _count(items, names=lambda name: name):
    return ', '.join(f'{names(name)} {n}' for name, n in items.items())


def _lines(record):
    about = CHECKS[record['check']]
    who = ' (as administrator)' if record['account'] == 'administrator' else ''
    first = f"{about['title']}{who}: {record['state']}"
    if record['reason']:
        first += f", {REASONS[record['reason']]}"
    if record['state'] != NOT_RUN:
        first += f" ({record['seconds']} s)"
    lines = [first]
    if record['rules']:
        lines.append('  Rules: ' + '; '.join(f'{rule} {sum(levels.values())} ({_count(levels)})'
                                             for rule, levels in sorted(record['rules'].items())))
    gaps = {name: n for name, n in record['gaps'].items() if name != 'other'}
    if gaps:
        lines.append('  Not seen: ' + _count(gaps, REASONS.get))
    hidden = record['left_out'] + record['gaps'].get('other', 0)
    if record['numbers'] or record['words']:
        lines.append('  Counts: ' + '; '.join(f'{label} {value}' for label, value in
                                              (*record['numbers'].items(), *record['words'].items())))
    if hidden:
        lines.append(f'  Not shown: text left out {hidden}')
    return lines


def _system():
    """The system's name and version, only when they are ones this list knows or plain numbers."""
    names = {'ubuntu': 'Ubuntu', 'debian': 'Debian', 'fedora': 'Fedora', 'linuxmint': 'Linux Mint', 'pop': 'Pop!_OS',
             'rhel': 'RHEL', 'rocky': 'Rocky Linux', 'almalinux': 'AlmaLinux', 'arch': 'Arch Linux',
             'opensuse-leap': 'openSUSE Leap', 'opensuse-tumbleweed': 'openSUSE Tumbleweed', 'kali': 'Kali',
             'raspbian': 'Raspbian'}
    try:
        found = platform.freedesktop_os_release()
    except OSError:
        found = {}
    name, version = names.get(found.get('ID'), 'Linux, another kind'), found.get('VERSION_ID', '')
    return f'{name} {version}' if re.fullmatch(r'[0-9]{1,4}(\.[0-9]{1,4}){0,2}', version) else name


def _identity():
    from . import __version__
    from .build_identity import PACKAGE_DIGEST
    return __version__, PACKAGE_DIGEST[:12]


def page(records, *, now):
    version, code = _identity()
    short = sorted((record for record in records if record['state'] in (FOUND_PARTLY, PARTLY, FAILED, NOT_RUN)),
                   key=lambda record: STATES.index(record['state']))
    found = sum(record['state'] in (FOUND, FOUND_PARTLY) for record in records)
    baseline, other = left_alone()
    lines = ['MEGALODON checkup, safe to send',
             f"{now.astimezone(timezone.utc):%Y-%m-%d %H:%M} UTC · MEGALODON {version}, code {code} · {_system()} · "
             f"Python {platform.python_version()}", '',
             f'{len(records)} checks: {found} found something, {len(short)} could not look everywhere or did not run.',
             'This is what was seen once. It does not prove that the computer is safe.', '']
    groups = (('COULD NOT LOOK EVERYWHERE, OR DID NOT RUN', short),
              ('FOUND SOMETHING', [r for r in records if r['state'] == FOUND]),
              ('FOUND NOTHING', [r for r in records if r['state'] == CLEAN]),
              ('COUNTED', [r for r in records if r['state'] == COUNTED]))
    for title, members in groups:
        if members:
            lines += [title, *(line for record in members for line in _lines(record)), '']
    lines += ['NOT PART OF THE CHECKUP', f"Need a baseline or a list you make first: {', '.join(baseline)}",
              f"Run all the time, act, or need earlier records: {', '.join(other)}", '',
              'Names, addresses, folders and key comments are left out. This computer keeps them in the full file.']
    return '\n'.join(lines) + '\n'


# --- the two files ---

def _write(path, text):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as file:
        file.write(text)


def save(records, everything, *, now, parent=None):
    """A new folder that only this account can open, with both files. Returns (folder, the text to send)."""
    stem = Path(parent or Path.home()) / f'megalodon-checkup-{now.astimezone(timezone.utc):%Y%m%d-%H%M%S}'
    folder = stem
    for number in range(2, 100):
        try:
            folder.mkdir(mode=0o700)
            break
        except FileExistsError:
            folder = stem.with_name(f'{stem.name}-{number}')
    else:
        raise FileExistsError(f'{stem} and 97 more like it exist already')
    text = page(records, now=now)
    _write(folder / 'full.json', json.dumps(dict(schema=SCHEMA, at=now.isoformat(), records=records,
                                                 checks=everything), indent=2, sort_keys=True) + '\n')
    _write(folder / 'to-send.txt', text)
    return folder, text


# --- where apps keep their sign-ins ---

def _kind(name):
    lowered = name.lower()
    return ('discord' if lowered.startswith('discord') else 'telegram' if name == 'tdata' else
            'mail' if name == '.thunderbird' else None)


def app_folders(home=None, *, clock=time.monotonic):
    """Folders named as Discord, Telegram and Thunderbird name theirs, and whether the credential watch covers each.
    Reads folder names only, opens no file, and follows no link."""
    from .credential_watch import CATEGORIES
    home = Path(home or Path.home())
    apps = {app: dict(usual=0, elsewhere=0) for app in APPS}
    folders, gaps, seen, ends = [], [], 0, clock() + APP_SECONDS
    waiting = deque([(home, ())])      # nearest first, so a stop at the limit leaves out the deepest
    while waiting:
        if seen >= MAX_FOLDERS or clock() > ends:
            gaps.append('the home folder is too large to look through whole')
            break
        folder, parts = waiting.popleft()
        seen += 1
        try:
            with os.scandir(folder) as entries:
                inner = [entry.name for entry in entries if entry.is_dir(follow_symlinks=False)]
        except OSError as exc:
            gaps.append(f'{folder} could not be read: {exc.strerror}')
            continue
        for name in inner:
            here = (*parts, name)
            kind = _kind(name)
            if kind is None:
                waiting.append((folder / name, here))
                continue
            usual = any(len(pattern) > len(here) and all(map(fnmatchcase, here, pattern))
                        for pattern in (entry.split('/') for entry in CATEGORIES[kind]['home']))
            apps[kind]['usual' if usual else 'elsewhere'] += 1
            folders.append(str(folder / name))
    return dict(schema='megalodon-app-folders-v1', apps=apps, folders=sorted(folders), gaps=gaps, findings=[])
