"""Tamper detection: notice when MEGALODON itself is switched off, changed or blinded.

An intruder's first move is often to silence the defenses (ATT&CK T1685):
stop the timers, edit a baseline so a backdoor looks normal, point the alerts
somewhere else, or replace the sensor's own code. This module has two halves:

* `tamper baseline|check|accept` records MEGALODON's code, its scheduled
  units and their systemd state, and its configuration (alert settings,
  response policy, allow lists, every watch's baseline), and reports changes.
* `heartbeat send` posts a signed, numbered heartbeat off the machine, with a
  digest of that state and any tamper findings. `heartbeat monitor`, run on
  another machine, reports a heartbeat that went silent, was replayed, has a
  bad signature, or whose state changed. A machine that stops talking is the
  one case local checks cannot report themselves.

A root intruder can change the local baseline and, with the key, forge
heartbeats: the off-machine record of the state digest and of silence is
what such an intruder cannot take back.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import importlib.machinery
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import subprocess
import tempfile
import time
import tomllib
import urllib.request

SCHEMA = 'megalodon-tamper-v1'
REPORT_SCHEMA = 'megalodon-tamper-report-v1'
HEARTBEAT_SCHEMA = 'megalodon-heartbeat-v1'
DEFAULT_MANIFEST = '~/.config/megalodon/tamper.json'
DEFAULT_HEARTBEAT = '~/.config/megalodon/heartbeat.json'
DEFAULT_SEQUENCE = '~/.local/state/megalodon/heartbeat-sequence.json'
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_LINE_BYTES = 64 * 1024
RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
CONFIG_DIR = '~/.config/megalodon'
# Where the system's service manager looks for unit files and their drop-ins, in its order (systemd 255,
# `systemd-analyze unit-paths`); a file name in an earlier folder hides the same name in a later one.
SYSTEM_UNIT_FOLDERS = ('/etc/systemd/system.control', '/run/systemd/system.control', '/run/systemd/transient',
                       '/run/systemd/generator.early', '/etc/systemd/system', '/etc/systemd/system.attached',
                       '/run/systemd/system', '/run/systemd/system.attached', '/run/systemd/generator',
                       '/usr/local/lib/systemd/system', '/usr/lib/systemd/system', '/lib/systemd/system',
                       '/run/systemd/generator.late')

# What each recorded configuration file is, by name; anything else in the folder is a watch's baseline.
CONFIG_KINDS = {
    'settings.toml': ('ALERTS_CONFIG_CHANGED', 'HIGH', 'the settings, including where alerts go'),
    'response-policy.toml': ('POLICY_CHANGED', 'MEDIUM', 'the response policy'),
    'ancestry-allow.json': ('ALLOW_LIST_CHANGED', 'HIGH', 'the process ancestry allow list'),
    'credential-allow.json': ('ALLOW_LIST_CHANGED', 'HIGH', 'the credential reader allow list'),
    'heartbeat.json': ('HEARTBEAT_CONFIG_CHANGED', 'HIGH', 'the heartbeat destination and key'),
    'enforce.toml': ('ENFORCEMENT_CHANGED', 'HIGH', 'which response actions are carried out'),
}
# The files that decide what MEGALODON reports. Other files there (the HUD's own settings) change in normal use.
BASELINES = ('canary.json', 'listeners.json', 'persistence.json', 'binaries.json', 'log-integrity.json',
             'devices.json', 'webroot.json', 'egress.json', 'logins.json', 'boot.json',
             'ebpf.json', 'containers.json', 'hardening.json', 'packages.json',
             'secrets.json')
WATCHED = tuple(CONFIG_KINDS) + BASELINES
RULE_FOLDER = 'yara-rules'

RULES = {
    'SENSOR_CODE_CHANGED': ('CRITICAL', 'MEGALODON\'s own program files changed. Upgrades do this; so does an '
                                        'intruder blinding the sensor.'),
    'SENSOR_CODE_ADDED': ('HIGH', 'A new file appeared among MEGALODON\'s own program files.'),
    'SENSOR_CODE_REMOVED': ('HIGH', 'One of MEGALODON\'s own program files was removed.'),
    'SCHEDULE_REMOVED': ('HIGH', 'A scheduled MEGALODON timer or service was removed.'),
    'SCHEDULE_CHANGED': ('HIGH', 'A scheduled MEGALODON unit file changed, for example its command.'),
    'WATCH_DISABLED': ('HIGH', 'A scheduled MEGALODON timer or service is no longer enabled.'),
    'WATCH_STOPPED': ('HIGH', 'A scheduled MEGALODON timer or service is not running.'),
    'WATCH_OVERDUE': ('HIGH', 'A scheduled MEGALODON check has not run for several of its intervals.'),
    'ALERTS_CONFIG_CHANGED': ('HIGH', 'The settings changed, including where alerts are sent.'),
    'ALLOW_LIST_CHANGED': ('HIGH', 'An allow list changed, so something is no longer reported.'),
    'HEARTBEAT_CONFIG_CHANGED': ('HIGH', 'The heartbeat destination or key changed.'),
    'ENFORCEMENT_CHANGED': ('HIGH', 'The enforcement policy changed: which response actions are carried out.'),
    'DETECTION_RULES_CHANGED': ('HIGH', 'A YARA rule file changed, so different files are flagged.'),
    'POLICY_CHANGED': ('MEDIUM', 'The response policy changed.'),
    'BASELINE_CHANGED': ('MEDIUM', 'A watch\'s baseline changed. `accept` does this after review; so does an '
                                   'intruder making a backdoor look normal.'),
    'CONFIG_REMOVED': ('HIGH', 'A MEGALODON baseline or configuration file was removed.'),
    'CONFIG_ADDED': ('LOW', 'A new MEGALODON baseline or configuration file.'),
    # Reported by the off-machine monitor.
    'HEARTBEAT_SILENT': ('CRITICAL', 'No heartbeat arrived within the allowed gap: the machine, its network or '
                                     'MEGALODON stopped.'),
    'HEARTBEAT_FORGED': ('CRITICAL', 'A heartbeat\'s signature does not match the key.'),
    'HEARTBEAT_REPLAYED': ('HIGH', 'A heartbeat repeated or went back in sequence: a replay, or a reset sender.'),
    'TAMPER_BASELINE_LOST': ('HIGH', 'The machine stopped reporting a tamper baseline after earlier heartbeats '
                                     'had one: the local check was switched off.'),
    'HEARTBEAT_REPORTS_TAMPER': ('HIGH', 'The machine\'s own tamper check reported findings.'),
    'SENSOR_STATE_CHANGED': ('MEDIUM', 'The state digest in the heartbeats changed.'),
    'HEARTBEAT_GAP': ('MEDIUM', 'Heartbeats are missing from the sequence: lost deliveries, or a sender that was '
                                'stopped and restarted.'),
    'COMMAND_LOG_ROLLED_BACK': ('CRITICAL', 'The command log went back to an earlier line: its end was cut off, or '
                                            'it was replaced.'),
    'COMMAND_LOG_LOST': ('HIGH', 'The machine stopped reporting its command log after earlier heartbeats had one.'),
    'COMMAND_LOG_RESTARTED': ('MEDIUM', 'The command log was started over with a new key. `commands init --replace` '
                                        'does this; so does an intruder hiding what came before.'),
}


class TamperError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc)


def _iso(moment):
    return moment.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _sha256(path):
    digest, read = hashlib.sha256(), 0
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        while read <= MAX_FILE_BYTES:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            digest.update(chunk)
            read += len(chunk)
    finally:
        os.close(fd)
    return digest.hexdigest() if read <= MAX_FILE_BYTES else None


# ------------------------------------------------------------------ state

# What MEGALODON runs or reads as its own from the package folder. Python imports a module's extension module
# (`name.cpython-313-x86_64-linux-gnu.so`, `name.abi3.so`, `name.so`) in place of `name.py` beside it, and a `name.pyc`
# where there is no source; the dashboard serves `.mjs` modules as it does `.js` files, and serves the address map's
# `.mjs.gz` and `.css.gz` unpacked to the browser without checking them against their recorded digests.
CODE_SUFFIXES = tuple(dict.fromkeys(('.py', '.toml', '.json', '.js', '.mjs', '.css', '.html', '.pyc', '.so', '.pyd',
                                     '.mjs.gz', '.css.gz', *importlib.machinery.EXTENSION_SUFFIXES)))


def _code(package):
    files = {}
    for folder, dirs, names in os.walk(package):
        dirs[:] = sorted(d for d in dirs if d != '__pycache__')
        for name in sorted(names):
            if name.endswith(CODE_SUFFIXES):
                path = os.path.join(folder, name)
                files[os.path.relpath(path, package)] = _sha256(path)
    return files


def _alert_secrets(folder):
    """The URL and token files the alert settings point to: where alerts really go. Hashes only."""
    try:
        data = tomllib.loads(Path(folder, 'settings.toml').read_text(encoding='utf-8'))
    except (OSError, ValueError, RecursionError):
        return {}
    destinations = data.get('alerts', {}).get('destination', []) if isinstance(data.get('alerts'), dict) else []
    found = {}
    for destination in destinations if isinstance(destinations, list) else []:
        if not isinstance(destination, dict):
            continue
        for key in ('url_file', 'token_file'):
            value = destination.get(key)
            if isinstance(value, str) and value:
                path = os.path.expanduser(value)
                found[f'secret:{value}'] = _sha256(path) if os.path.lexists(path) else None
    return found


def _configs(folder):
    files = _alert_secrets(folder)
    for name in WATCHED:
        path = os.path.join(folder, name)
        if os.path.lexists(path):
            files[name] = _sha256(path)
    try:
        rules = sorted(os.listdir(os.path.join(folder, RULE_FOLDER)))
    except OSError:
        rules = []
    for name in rules:
        if name.endswith(('.yar', '.yara')):
            files[f'{RULE_FOLDER}/{name}'] = _sha256(os.path.join(folder, RULE_FOLDER, name))
    return files


def _units(unit_dir, system=False):
    from .schedule import MARKER, PREFIX, SCREEN_MARKER
    units = {}
    try:
        names = sorted(os.listdir(unit_dir))
    except OSError:
        return units
    for name in names:
        if not name.startswith(PREFIX):
            continue
        path = os.path.join(unit_dir, name)
        try:
            text = Path(path).read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        if MARKER in text or SCREEN_MARKER in text:
            units[name] = hashlib.sha256(text.encode()).hexdigest()
    # systemd runs a unit from the first folder of its search path that holds a file of its name, then applies every
    # `.conf` in its drop-in folders, wherever they are: a copy of the unit in an earlier folder, or a drop-in that
    # empties `ExecStart=` and gives another command, changes what runs while the recorded file stays as it was.
    # Each such file is recorded too, by its full path.
    unit_dir = os.path.abspath(unit_dir)
    folders = list(dict.fromkeys(os.path.abspath(f) for f in _unit_folders(system)))
    earlier = folders[:folders.index(unit_dir)] if unit_dir in folders else folders
    names = sorted(units)
    drop_ins = sorted({folder for name in names for folder in _drop_in_folders(name)})
    for folder in dict.fromkeys([unit_dir, *folders]):
        for name in names if folder in earlier else ():
            path = os.path.join(folder, name)
            if os.path.lexists(path):
                units[path] = _as_systemd_reads(path)
        for drop_in in drop_ins:
            try:
                confs = sorted(n for n in os.listdir(os.path.join(folder, drop_in)) if n.endswith('.conf'))
            except OSError:
                continue
            for conf in confs:
                path = os.path.join(folder, drop_in, conf)
                units[path] = _as_systemd_reads(path)
    return units


def _unit_folders(system):
    """Where the service manager that runs the units looks for unit files and drop-ins, in its order (systemd.unit(5),
    systemd 255)."""
    if system:
        return SYSTEM_UNIT_FOLDERS
    home = Path.home()
    runtime = os.environ.get('XDG_RUNTIME_DIR') or f'/run/user/{os.getuid()}'
    config = os.environ.get('XDG_CONFIG_HOME') or f'{home}/.config'
    data = os.environ.get('XDG_DATA_HOME') or f'{home}/.local/share'
    config_dirs = [d for d in (os.environ.get('XDG_CONFIG_DIRS') or '/etc/xdg').split(':') if d]
    data_dirs = [d for d in (os.environ.get('XDG_DATA_DIRS') or '/usr/local/share:/usr/share').split(':') if d]
    return (f'{config}/systemd/user.control', f'{runtime}/systemd/user.control', f'{runtime}/systemd/transient',
            f'{runtime}/systemd/generator.early', f'{config}/systemd/user',
            *(f'{d}/systemd/user' for d in config_dirs), '/etc/systemd/user', f'{runtime}/systemd/user',
            '/run/systemd/user', f'{runtime}/systemd/generator', f'{data}/systemd/user',
            *(f'{d}/systemd/user' for d in data_dirs), '/usr/local/lib/systemd/user', '/usr/lib/systemd/user',
            f'{runtime}/systemd/generator.late')


def _drop_in_folders(name):
    """The drop-in folders systemd reads for a unit: its own, those of its name cut after each dash, longest first
    (megalodon-egress.service reads megalodon-.service.d), and its type's (service.d)."""
    stem, _, kind = name.rpartition('.')
    parts = stem.split('-')
    return [f'{name}.d', *('-'.join(parts[:i]) + f'-.{kind}.d' for i in range(len(parts) - 1, 0, -1)), f'{kind}.d']


def _as_systemd_reads(path):
    """The digest of what systemd reads at ``path``, which follows a symbolic link: the link's target is recorded
    with it, so that pointing it elsewhere, or at /dev/null, is a change."""
    if os.path.islink(path):
        try:
            return f'link:{os.readlink(path)}:{_sha256(os.path.realpath(path))}'
        except OSError:
            return 'link:'
    return _sha256(path)


def _systemctl(system, *args):
    return subprocess.run(['systemctl', *([] if system else ['--user']), *args], check=False, capture_output=True,
                          text=True, timeout=30)


def _uptime():
    """Seconds since boot on CLOCK_MONOTONIC, the clock systemd's LastTriggerUSecMonotonic is on. /proc/uptime
    counts the time the machine slept as well (CLOCK_BOOTTIME), so after a suspend a timer that has just run would
    look overdue by as long as the machine slept."""
    return time.clock_gettime(time.CLOCK_MONOTONIC)


def unit_states(units, system, runner=None, uptime=None):
    """{unit: {enabled, active, last_run_age}} from systemd, for the recorded units that are enabled entries."""
    from .schedule import JOBS, PREFIX
    runner = runner or _systemctl
    intervals = {f'{PREFIX}{j.name}.timer': j.interval for j in JOBS if j.calendar}
    intervals.update({f'{PREFIX}{j.name}.service': None for j in JOBS if not j.calendar})
    wanted = [u for u in units if u in intervals]
    states = {}
    for unit in wanted:
        result = runner(system, 'show', unit, '-p', 'UnitFileState', '-p', 'ActiveState',
                        '-p', 'LastTriggerUSecMonotonic')
        values = dict(line.split('=', 1) for line in (result.stdout or '').splitlines() if '=' in line)
        last = values.get('LastTriggerUSecMonotonic', '')
        age = None
        if last.isdigit() and int(last) > 0 and uptime is not None:
            age = max(0.0, uptime - int(last) / 1e6)
        states[unit] = dict(enabled=values.get('UnitFileState', ''), active=values.get('ActiveState', ''),
                            last_run_age=age, interval=intervals[unit])
    return states


def snapshot(*, package=None, config_dir=CONFIG_DIR, unit_dir=None, system=None):
    from . import schedule
    package = package or os.path.dirname(os.path.abspath(__file__))
    system = schedule._system_mode(system)
    unit_dir = unit_dir or schedule.unit_dir(system)
    return dict(package=str(package), code=_code(package), config_dir=str(Path(config_dir).expanduser()),
                configs=_configs(Path(config_dir).expanduser()), unit_dir=str(unit_dir), system=system,
                units=_units(unit_dir, system))


def state_digest(state):
    """One SHA-256 over the code, configuration and units: what the heartbeat carries off the machine."""
    canonical = json.dumps({k: state[k] for k in ('code', 'configs', 'units')}, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(canonical.encode()).hexdigest()


# ------------------------------------------------------------------ baseline and check

def _write(path, value, mode=0o600):
    path = Path(path).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.megalodon-', dir=path.parent)
    try:
        os.fchmod(handle, mode)
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, sort_keys=True, indent=1)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def _read(path, schema, what, hint=''):
    path = Path(path).expanduser()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise TamperError(f'no {what} at {path}{hint}') from None
    except OSError as exc:
        raise TamperError(f'{what} {path} cannot be opened: {exc.strerror}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise TamperError(f'{what} {path} must be a mode-600 file owned by you')
        raw = os.read(fd, MAX_FILE_BYTES + 1)
    finally:
        os.close(fd)
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise TamperError(f'{what} {path} is not valid JSON') from None
    if type(value) is not dict or value.get('schema') != schema:
        raise TamperError(f'{what} {path} has an unsupported format')
    return value


def _baseline(manifest):
    """The tamper baseline, refused as such where a part the check reads has the wrong type: one changed by hand or
    by someone else stops the check with this message, not a traceback."""
    old = _read(manifest, SCHEMA, 'tamper baseline', '; run megalodon tamper baseline')
    if any(type(old.get(key)) is not dict for key in ('code', 'configs', 'units')) or \
            any(key in old and type(old[key]) is not str for key in ('config_dir',)) or \
            any(type(old.get(key)) not in (str, type(None)) for key in ('package', 'unit_dir')) or \
            type(old.get('system')) not in (bool, type(None)):
        raise TamperError(f'tamper baseline {Path(manifest).expanduser()} has an unsupported format')
    return old


def baseline(manifest=DEFAULT_MANIFEST, *, replace=False, **options):
    path = Path(manifest).expanduser()
    if path.exists() and not replace:
        raise TamperError(f'{path} exists; use accept to record the reviewed state')
    state = snapshot(**options)
    _write(path, dict(schema=SCHEMA, recorded_at=_iso(_now()), **state))
    return dict(schema=REPORT_SCHEMA, action='baseline', manifest=str(path), code_files=len(state['code']),
                configs=sorted(state['configs']), units=sorted(state['units']), state_digest=state_digest(state))


def _finding(rule, subject, detail):
    severity, summary = RULES[rule]
    return dict(rule_id=rule, severity=severity, techniques=['T1685'], subject=subject, detail=detail,
                summary=summary)


def compare(old, new, states=None):
    findings = []
    for name in sorted(set(old['code']) | set(new['code'])):
        before, after = old['code'].get(name), new['code'].get(name)
        if before == after:
            continue
        rule = ('SENSOR_CODE_ADDED' if before is None else 'SENSOR_CODE_REMOVED' if name not in new['code']
                else 'SENSOR_CODE_CHANGED')
        findings.append(_finding(rule, f'code:{name}', f'{name} in {new["package"]}'))
    for name in sorted(set(old['configs']) | set(new['configs'])):
        before, after = old['configs'].get(name), new['configs'].get(name)
        if before == after:
            continue
        if name.startswith('secret:'):
            # Only its digest is recorded; the report never shows what the file holds.
            what = 'removed' if name not in new['configs'] or after is None else 'changed'
            findings.append(_finding('ALERTS_CONFIG_CHANGED', f'config:{name}',
                                     f'the alert destination file {name[7:]} {what}'))
        elif name not in new['configs']:
            findings.append(_finding('CONFIG_REMOVED', f'config:{name}', f'{name} was removed'))
        elif name not in old['configs']:
            findings.append(_finding('CONFIG_ADDED', f'config:{name}', f'{name} is new'))
        else:
            rule, _, what = CONFIG_KINDS.get(name, ('BASELINE_CHANGED', '', f'the baseline {name}'))
            if name.startswith(RULE_FOLDER + '/'):
                rule, what = 'DETECTION_RULES_CHANGED', f'the YARA rule file {name}'

            findings.append(_finding(rule, f'config:{name}', f'{what} changed ({name})'))
    for name in sorted(set(old['units']) | set(new['units'])):
        if name.startswith('/'):
            # Another file systemd reads for the units: a drop-in, or a copy that hides the recorded file.
            if name not in old['units'] or name not in new['units'] or old['units'][name] != new['units'][name]:
                what = ('is new' if name not in old['units'] else 'was removed' if name not in new['units']
                        else 'changed')
                findings.append(_finding('SCHEDULE_CHANGED', f'unit:{name}',
                                         f'{name}, which systemd reads for the scheduled units, {what}'))
        elif name not in new['units']:
            findings.append(_finding('SCHEDULE_REMOVED', f'unit:{name}', f'{name} was removed'))
        elif name in old['units'] and old['units'][name] != new['units'][name]:
            findings.append(_finding('SCHEDULE_CHANGED', f'unit:{name}', f'{name} changed'))
    for unit, state in sorted((states or {}).items()):
        if state['enabled'] and state['enabled'] != 'enabled':
            findings.append(_finding('WATCH_DISABLED', f'unit:{unit}', f'{unit} is {state["enabled"]}'))
        if state['active'] and state['active'] != 'active':
            findings.append(_finding('WATCH_STOPPED', f'unit:{unit}', f'{unit} is {state["active"]}'))
        interval, age = state.get('interval'), state.get('last_run_age')
        if interval and age is not None and age > 3 * interval + 300:
            findings.append(_finding('WATCH_OVERDUE', f'unit:{unit}',
                                     f'{unit} last ran {int(age // 60)} minutes ago; it runs every '
                                     f'{max(1, interval // 60)} minutes'))
    findings.sort(key=lambda f: (RANK.index(f['severity']), f['subject']))
    return findings


def check(manifest=DEFAULT_MANIFEST, *, runner=None, uptime=None, **options):
    old = _baseline(manifest)
    options.setdefault('package', old.get('package'))
    options.setdefault('config_dir', old.get('config_dir', CONFIG_DIR))
    options.setdefault('unit_dir', old.get('unit_dir'))
    options.setdefault('system', old.get('system'))
    new = snapshot(**options)
    states, gaps = {}, []
    if new['units']:
        try:
            states = unit_states(new['units'], new['system'], runner=runner,
                                 uptime=uptime if uptime is not None else _uptime())
        except (OSError, subprocess.SubprocessError) as exc:
            gaps.append(f'systemd could not be asked about the scheduled units: {exc}')
    findings = compare(old, new, states)
    return dict(schema=REPORT_SCHEMA, action='check', manifest=str(Path(manifest).expanduser()),
                baseline_recorded_at=old.get('recorded_at'), checked_at=_iso(_now()), findings=findings,
                # Counted as a baseline counts them, so the two can be compared; `units` maps each to its state.
                code_files=len(new['code']), configs=sorted(new['configs']), unit_files=sorted(new['units']),
                units=states, state_digest=state_digest(new), gaps=gaps,
                note='After an upgrade or a reviewed change, `megalodon tamper accept` records the new state.')


def accept(manifest=DEFAULT_MANIFEST, **options):
    old = _baseline(manifest)
    for key in ('package', 'unit_dir', 'system'):
        options.setdefault(key, old.get(key))
    options.setdefault('config_dir', old.get('config_dir', CONFIG_DIR))
    return dict(baseline(manifest, replace=True, **options), action='accept')


# ------------------------------------------------------------------ heartbeat

MAX_COLLECTORS = 8


def _checked(url):
    from .alerts import AlertConfigError, check_url
    try:
        check_url(url, 'heartbeat')
    except AlertConfigError as exc:
        raise TamperError(str(exc)) from None
    return url


def init_heartbeat(url, config=DEFAULT_HEARTBEAT, *, replace=False):
    """Record where heartbeats go and a new signing key; the key is printed once for the receiver.

    `url` is one destination or a list of them: every collector gets the same heartbeat, signed with the same key,
    so each can check it independently and an intruder has to silence all of them."""
    urls = list(dict.fromkeys([url] if isinstance(url, str) else url))
    if not urls or len(urls) > MAX_COLLECTORS:
        raise TamperError(f'give between 1 and {MAX_COLLECTORS} heartbeat destinations')
    for each in urls:
        _checked(each)
    path = Path(config).expanduser()
    if path.exists() and not replace:
        raise TamperError(f'{path} exists; pass --replace to set a new destination and key')
    key = secrets.token_hex(32)
    _write(path, dict(schema=HEARTBEAT_SCHEMA + '-config', url=urls[0], urls=urls, key=key,
                      sensor=socket.gethostname()[:253]))
    return dict(config=str(path), url=urls[0], urls=urls, key=key,
                note='Give this key to every machine that receives these heartbeats (`megalodon fleet enroll '
                     '--key-file`, or `megalodon heartbeat monitor`); it is not shown again.')


def destinations(settings):
    """Every heartbeat destination, the first one first."""
    urls = settings.get('urls')
    if isinstance(urls, list) and urls and all(isinstance(u, str) and u for u in urls) and urls[0] == settings['url']:
        return list(dict.fromkeys(urls))
    return [settings['url']]


HEARTBEAT_HINT = '; run megalodon heartbeat init --url URL'


def heartbeat_settings(config=DEFAULT_HEARTBEAT, hint=HEARTBEAT_HINT):
    """The heartbeat configuration, refused as such where its destination or key has the wrong type or is not a
    key: one changed by hand or by someone else stops the heartbeat with this message, not a traceback."""
    path = Path(config).expanduser()
    settings = _read(path, HEARTBEAT_SCHEMA + '-config', 'heartbeat configuration', hint)
    try:
        key = bytes.fromhex(settings['key']) if type(settings.get('key')) is str else b''
    except ValueError:
        key = b''
    if not key or type(settings.get('url')) is not str or not settings['url'] or \
            type(settings.get('sensor', '')) is not str:
        raise TamperError(f'heartbeat configuration {path} has an unsupported format; run megalodon heartbeat init '
                          '--replace --url URL')
    return settings


def change_destinations(config=DEFAULT_HEARTBEAT, *, add=None, remove=None):
    """Add or remove a heartbeat destination, keeping the key, so the same key enrolls this machine anywhere."""
    path = Path(config).expanduser()
    settings = heartbeat_settings(path)
    urls = destinations(settings)
    if add is not None:
        if add in urls:
            raise TamperError(f'{add} is already a heartbeat destination')
        if len(urls) >= MAX_COLLECTORS:
            raise TamperError(f'at most {MAX_COLLECTORS} heartbeat destinations')
        urls.append(_checked(add))
    if remove is not None:
        if remove not in urls:
            raise TamperError(f'{remove} is not a heartbeat destination')
        if remove == urls[0]:
            # The first destination's push records are the default files: changing it means starting them over.
            raise TamperError('the first destination cannot be removed; run `heartbeat init --replace` to start over '
                              'with new destinations and a new key')
        urls.remove(remove)
    _write(path, dict(settings, url=urls[0], urls=urls))
    return dict(config=str(path), urls=urls)


def cursor_for(cursor_path, index, url):
    """The push record for one destination: the given file for the first, one named after the URL for others."""
    if index == 0:
        return cursor_path
    path = Path(cursor_path).expanduser()
    return path.with_name(f'{path.stem}-{hashlib.sha256(url.encode()).hexdigest()[:12]}{path.suffix}')


def delivery_error(exc):
    """What a failed delivery says. A reply that is not HTTP is named by its kind: its text is whatever the other
    end sent, not a message to repeat."""
    import http.client
    if isinstance(exc, http.client.HTTPException):
        return f'not an HTTP answer ({type(exc).__name__})'
    return str(exc)[:300] or type(exc).__name__


def each_destination(urls, run, cursor_path):
    """Run `run(url, cursor)` for each destination. A failure at one is recorded, and the rest still run: a reply
    that is not HTTP at all (an HTTPException, not an OSError) as well."""
    import http.client
    import urllib.error
    results = []
    for index, url in enumerate(urls):
        try:
            result = dict(run(url, cursor_for(cursor_path, index, url)), destination=url)
        except urllib.error.HTTPError as exc:
            result = dict(destination=url, sent=0, **(
                dict(note='takes none (HTTP 404): not a fleet collector') if exc.code == 404
                else dict(error=f'refused: HTTP {exc.code}')))
        except (OSError, ValueError, http.client.HTTPException) as exc:
            result = dict(destination=url, sent=0, error=delivery_error(exc))
        results.append(result)
    return results


def _sign(key, body):
    canonical = json.dumps(body, sort_keys=True, separators=(',', ':')).encode()
    return hmac.new(bytes.fromhex(key), canonical, hashlib.sha256).hexdigest()


def _sender_state(path):
    path = Path(path).expanduser()
    try:
        state = _read(path, HEARTBEAT_SCHEMA + '-sequence', 'heartbeat sequence')
    except TamperError:
        if path.exists():
            raise
        return dict(schema=HEARTBEAT_SCHEMA + '-sequence', sequence=0)
    if type(state.get('sequence')) is not int:
        raise TamperError(f'heartbeat sequence {path} has an unsupported format')
    return state


def _command_log_head(path):
    """The command log's last line, carried off the machine so a log cut short is seen from outside."""
    from . import command_log
    found = command_log.head(path or command_log.DEFAULT_STATE)
    return dict(command_log=found) if found else {}


def heartbeat(config=DEFAULT_HEARTBEAT, *, manifest=DEFAULT_MANIFEST, sequence_path=DEFAULT_SEQUENCE, now=None,
              runner=None, uptime=None, command_state=None, **options):
    """One signed heartbeat: sequence, time, state digest and the tamper check's findings."""
    settings = heartbeat_settings(config)
    sender = _sender_state(sequence_path)
    report = None
    if Path(manifest).expanduser().exists():
        sender['baseline_seen'] = True
        try:
            report = check(manifest, runner=runner, uptime=uptime, **options)
        except TamperError as exc:
            report = dict(findings=[_finding('CONFIG_REMOVED', 'config:tamper.json', str(exc))], state_digest=None)
    elif sender.get('baseline_seen'):
        # A baseline that existed and is gone switches every baseline check off: that is a finding, not silence.
        report = dict(findings=[_finding('CONFIG_REMOVED', 'config:tamper.json',
                                         f'the tamper baseline {Path(manifest).expanduser()} was removed')],
                      state_digest=None)
    sender['sequence'] += 1
    _write(sequence_path, sender)
    body = dict(schema=HEARTBEAT_SCHEMA, sensor=settings.get('sensor', ''), sequence=sender['sequence'],
                sent_at=_iso(now or _now()),
                state_digest=(report or {}).get('state_digest') or state_digest(snapshot(**options)),
                tamper_baseline=Path(manifest).expanduser().exists(),
                **_command_log_head(command_state),
                findings=[dict(rule_id=f['rule_id'], severity=f['severity'], subject=f['subject'])
                          for f in (report or {}).get('findings', [])][:20])
    body['mac'] = _sign(settings['key'], body)
    return settings, body


def send(settings, body, *, opener=None, timeout=10):
    data = json.dumps(body, sort_keys=True).encode()
    request = urllib.request.Request(settings['url'], data=data, method='POST',
                                     headers={'Content-Type': 'application/json',
                                              'User-Agent': 'MEGALODON-heartbeat/1'})
    opener = opener or urllib.request.build_opener(_NoRedirect)
    with opener.open(request, timeout=timeout) as response:
        return response.status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


# ------------------------------------------------------------------ the off-machine monitor

def _parse_time(value):
    try:
        return datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


# How far ahead of the monitor's clock a heartbeat may be dated and still count as a sign of life. Its date is the
# sender's: one dated a year ahead, signed with the key an intruder on the machine holds, would otherwise keep the
# machine from ever being reported silent once it stopped.
MAX_DATED_AHEAD = 300


def monitor(lines, key, *, max_gap=900, now=None, sensor=None):
    """Findings over received heartbeats (JSON lines, oldest first) from one sensor."""
    now = now or _now()
    findings, last, last_time, digest, refused, reported = [], None, None, None, 0, frozenset()
    alive, ahead = None, None       # the sequence of the heartbeat last_time is from; the latest dated too far ahead
    had_baseline = False
    log_sequence, log_key = None, None
    for line in lines:
        if len(line) > MAX_LINE_BYTES:
            refused += 1
            continue
        try:
            body = json.loads(line)
        except (ValueError, RecursionError):
            # Whoever can post to the receiver writes these lines: one nested past Python's limit is refused too.
            refused += 1
            continue
        if type(body) is not dict or body.get('schema') != HEARTBEAT_SCHEMA:
            refused += 1
            continue
        if sensor and body.get('sensor') != sensor:
            continue
        mac = body.pop('mac', '')
        try:
            valid = isinstance(mac, str) and hmac.compare_digest(mac, _sign(key, body))
        except (ValueError, TypeError):
            valid = False
        sequence, sent = body.get('sequence'), _parse_time(body.get('sent_at'))
        if not valid or type(sequence) is not int or sent is None:
            findings.append(_finding('HEARTBEAT_FORGED', f'heartbeat:{sequence}',
                                     f'heartbeat {sequence} from {body.get("sensor")!r} has a bad signature'))
            continue
        # Checked for every signed heartbeat, replayed or not: wiping the sender's sequence record as well as
        # its baseline makes every later heartbeat look replayed.
        if body.get('tamper_baseline') is True:
            had_baseline = True
        elif had_baseline:
            # Seen from outside, so it holds even if the sender's own record was wiped too.
            findings.append(_finding('TAMPER_BASELINE_LOST', f'heartbeat:{sequence}',
                                     f'heartbeat {sequence} has no tamper baseline; earlier ones did'))
            had_baseline = False
        if last is not None and sequence <= last:
            findings.append(_finding('HEARTBEAT_REPLAYED', f'heartbeat:{sequence}',
                                     f'heartbeat {sequence} arrived after {last}'))
            continue
        # After the replay check: a replayed old heartbeat carries an old line number too.
        log = body.get('command_log')
        if isinstance(log, dict) and type(log.get('sequence')) is int:
            if log_key is not None and log.get('key_id') != log_key:
                findings.append(_finding('COMMAND_LOG_RESTARTED', f'heartbeat:{sequence}',
                                         f'heartbeat {sequence} reports a command log with a new key'))
            elif log_sequence is not None and log['sequence'] < log_sequence:
                findings.append(_finding('COMMAND_LOG_ROLLED_BACK', f'heartbeat:{sequence}',
                                         f'heartbeat {sequence} reports command log line {log["sequence"]}; an '
                                         f'earlier heartbeat reported line {log_sequence}'))
            log_sequence, log_key = log['sequence'], log.get('key_id')
        elif log_sequence is not None:
            findings.append(_finding('COMMAND_LOG_LOST', f'heartbeat:{sequence}',
                                     f'heartbeat {sequence} reports no command log; earlier ones did, up to line '
                                     f'{log_sequence}'))
            log_sequence, log_key = None, None
        if last is not None and sequence > last + 1:
            findings.append(_finding('HEARTBEAT_GAP', f'heartbeat:{last + 1}-{sequence - 1}',
                                     f'heartbeats {last + 1} to {sequence - 1} never arrived'))
        if digest is not None and body.get('state_digest') != digest:
            findings.append(_finding('SENSOR_STATE_CHANGED', f'heartbeat:{sequence}',
                                     f'the state digest changed at heartbeat {sequence}'))
        # Read as the sender writes them, a list of findings, each a dict. A signed heartbeat in another shape (its
        # key is on the machine, where an intruder can use it) must not stop the view of every machine's.
        reports = [f for f in body.get('findings') if isinstance(f, dict)] \
            if type(body.get('findings')) is list else []
        current = frozenset((str(f.get('rule_id')), str(f.get('subject'))) for f in reports)
        if current and current != reported:      # each new set once, not every heartbeat that repeats it
            listed = ', '.join(f"{f.get('rule_id')} {f.get('subject')}" for f in reports[:5])
            findings.append(_finding('HEARTBEAT_REPORTS_TAMPER', f'heartbeat:{sequence}',
                                     f'heartbeat {sequence} reports: {listed}'))
        reported = current
        last, digest = sequence, body.get('state_digest')
        if (sent - now).total_seconds() > MAX_DATED_AHEAD:
            ahead = (sequence, sent)
        else:
            last_time, alive = sent, sequence
    # Said of a heartbeat dated too far ahead, whichever finding it is part of.
    dated = (f'; heartbeat {ahead[0]} is dated {_iso(ahead[1])}, '
             f'{int((ahead[1] - now).total_seconds() // 60)} minutes ahead of this clock, and does not count'
             if ahead else '')
    if last_time is None:
        findings.append(_finding('HEARTBEAT_SILENT', 'heartbeat:none', f'no valid heartbeat has been received{dated}'))
    elif (now - last_time).total_seconds() > max_gap:
        minutes = int((now - last_time).total_seconds() // 60)
        findings.append(_finding('HEARTBEAT_SILENT', f'heartbeat:{alive}',
                                 f'the last heartbeat ({alive}) was {minutes} minutes ago{dated}'))
    findings.sort(key=lambda f: RANK.index(f['severity']))
    return dict(schema=REPORT_SCHEMA, action='monitor', checked_at=_iso(now), last_sequence=last,
                command_log_sequence=log_sequence,
                command_log_key_id=log_key,
                last_sent_at=_iso(last_time) if last_time else None, findings=findings, refused_lines=refused)
