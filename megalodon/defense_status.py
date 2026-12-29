"""`megalodon defense status`: for each stage of an attack, what is watching for it here, what is off, what turning that
on would record, and the setting that does it.

It reads the settings file, the response policy and the response engine's own record of its passes. It changes nothing,
starts nothing and opens no connection. What it says is on is what the files say and what the last pass read: a check
that runs can still miss an attack.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import shlex

from . import attack_stage
from .attack_stage import OFF, RUNNING, STAGES, UNKNOWN, WATCHERS

SCHEMA = 'megalodon-defense-status-v1'
SETTINGS = '~/.config/megalodon/settings.toml'
ANY = 'any stage'
RECENT = timedelta(hours=1)
MARKS = {RUNNING: 'on ', OFF: 'off', UNKNOWN: ' ? '}
NOTE = ('This page changed nothing. "On" says a check runs, not that it would see every attack. "Off" is often right: '
        'some of these record more about you, and need a baseline or trap addresses only you can choose.')

# Rules in the network recording that are off until turned on: (setting, what it is, stages, what it records, example).
OPTIONS = (
    ('decoy_ports', 'decoy ports', ('looking',), 'who touches a port nothing here uses', '[2222, 3390, 4455]'),
    ('decoy_addresses', 'decoy addresses', ('looking',), 'who touches an address nothing here uses',
     '["192.168.1.250"]'),
    ('lan_integrity', 'forged answers on your own network', ('trying',),
     'which hardware address claims which network address (whole packets are read, addresses are kept in memory)',
     'true'),
    ('lookalike_domains', 'names that look like yours', ('trying',), 'the look-alike names asked for',
     '["example.com"] (it also needs dns_names = true)'),
    ('dns_names', 'names looked up (generated names, data hidden in lookups)', ('running code', 'taking'),
     'a flagged domain only. While it runs, every name looked up here passes through memory: a record of sites visited',
     'true'),
    ('tls_fingerprints', 'fingerprints of encrypted connections', ('running code',),
     'a flagged fingerprint or server name only. While it runs, server names pass through memory', 'true'),
    ('dns_bypass', 'devices that go round your name server', (ANY,), 'which device asked which outside name server',
     'true'),
    ('watchlist_path', 'your list of known bad addresses and names', (ANY,),
     'connections to and from anything on the list', '"~/.config/megalodon/feeds.watchlist"'),
)
HOW = {'auth': 'auth_log = "/var/log/auth.log" (or "journal")', 'mail': 'mail_log = "/var/log/mail.log"',
       'web': 'web_log = "/var/log/nginx/access.log" and web_scan = true',
       'network': 'audit_db = "managed" (the installed HUD) or the full path of the database `megalodon run` writes',
       'canary': 'canary_manifest = "~/.config/megalodon/canary.json"', 'process_review': 'process_review = true',
       'memory': 'memory_sweep = true', 'rootkit': 'rootkit_check = true'}


def _there(path):
    try:
        return bool(path) and Path(path).expanduser().exists()
    except (OSError, RuntimeError):
        return False


def _response(watch, now):
    """Each thing the response engine reads, as it is now."""
    rows = []
    for watcher in WATCHERS:
        name, setting, default, what, stages, records = watcher
        (state, why), how = watch.on(watcher), None
        if watch.missing:
            state, why, how = OFF, 'there is no response policy yet', 'megalodon respond init'
        elif state == RUNNING:
            state, why = _now(watch, watcher, now)
        elif state == OFF:
            baseline = attack_stage.BASELINES.get(name)
            value = HOW.get(name) or f'{setting} = "{default}"'
            line = f'{value} under [response.sources] in the response policy'
            if why == attack_stage.NO_BASELINE:
                line = None                     # named already: only the baseline is missing
                configured = watch.policy.sources.get(setting, default)
                if configured != default:
                    path = str(Path(configured).expanduser())
                    if path.isprintable() and Path(path).is_absolute():
                        baseline += ' --manifest ' + shlex.quote(path)
                    else:
                        baseline = f'Review {setting} in the response policy before creating a baseline.'
            elif baseline and _there(default):
                baseline = None                 # made already: only the policy leaves it out
            if name == 'canary' and baseline and '--manifest' not in baseline and watch.policy and not watch.policy.sources.get(setting):
                baseline += ' --manifest ~/.config/megalodon/canary.json'
            how = '; then: '.join(part for part in (line, baseline) if part)
        rows.append(dict(id=name, name=what, stages=list(stages), state=state, why=why, records=records, setting=how))
    return rows


def _now(watch, watcher, now):
    """A source that is set up: whether the last pass, which must be recent, read it."""
    if missed := watch._missed(now - RECENT, now):
        return UNKNOWN, missed
    if unread := watch.unread(watcher[0]):
        from .security_report import clean
        return UNKNOWN, f'its last run could not read everything ({clean(unread[0].partition(": ")[2], 200)})'
    if not watch.current(watcher[-1] if len(watcher) == 2 else watcher[0]):
        return UNKNOWN, 'no pass is on record that read it since it was turned on'
    return watch.recorded(now - RECENT, now) if watcher[0] == 'network' else (RUNNING, None)


def _options(path, recording):
    """The rules of the network recording that are off until turned on, as the settings file has them."""
    from .config import load_settings
    from .validation import ValidationError
    shown = Path(path).expanduser()
    why = None
    try:
        threat = load_settings(shown if shown.exists() else None).threat
    except (ValidationError, OSError, ValueError):
        threat, why = None, f'{shown} cannot be read as settings'
    rows = []
    for setting, what, stages, records, example in OPTIONS:
        state, reason = UNKNOWN, why
        if threat is not None:
            on = bool(getattr(threat, setting))
            if setting == 'lookalike_domains' and on and not threat.dns_names:
                on, reason = False, 'it needs dns_names = true as well'
            if on and not threat.enabled:
                on, reason = False, 'all of [threat_detection] is turned off'
            state = RUNNING if on else OFF
            if on and recording['state'] != RUNNING:
                state, reason = recording['state'], f'it is part of network recording: {recording["why"]}'
        rows.append(dict(id=setting, name=what, stages=list(stages), state=state, why=reason or (
            None if state == RUNNING else 'it is off until you turn it on'), records=records,
            setting=None if state == RUNNING or reason else f'{setting} = {example} under [threat_detection] in {path}'))
    return rows, shown.exists()


def _traps(watch, now):
    on = bool(watch.policy and (watch.policy.sources.get('web_tripwires') or watch.policy.sources.get('web_trails')))
    log = bool(watch.policy and watch.policy.sources.get('web_log'))
    state = OFF if watch.missing else UNKNOWN if watch.policy is None else RUNNING if on and log else OFF
    why = None
    if state == RUNNING:         # set up: whether the last pass read the log, with or without web_scan
        state, why = _now(watch, ('web', 'web_tripwires'), now)
    return dict(id='web_tripwires', name='trap addresses on your web site',
                stages=['looking', 'trying'] if watch.policy and watch.policy.sources.get('web_trails') else ['looking'], state=state,
                why=watch.why if watch.policy is None else why if state != OFF else
                'it needs web_log as well' if on else 'it is off until you turn it on',
                records='who asks for an address nothing leads to',
                setting='megalodon respond init' if watch.missing else None if state != OFF else 'web_tripwires = ["/old-admin/"] under [response.sources] in the '
                                                     'response policy')


def build(*, now=None, config=SETTINGS, policy=None, state=None):
    now = now or datetime.now(timezone.utc)
    watch = attack_stage.load(now, state_path=state, policy_path=policy)
    try:
        rows = _response(watch, now)
        options, found = _options(config, next(r for r in rows if r['id'] == 'network'))
        rows += [_traps(watch, now), *options]
    finally:
        watch.close()
    notes = [] if found else [f'There is no settings file at {config}, so the built-in settings are shown. If your '
                              'recording uses another file, name it with --config.']
    return dict(schema=SCHEMA, generated_at=now.strftime('%Y-%m-%dT%H:%M:%SZ'),
                stages=[dict(stage=stage, words=attack_stage.WORDS.get(stage, 'signs that fit more than one stage'),
                             watchers=[{k: v for k, v in row.items() if k != 'stages'} for row in rows
                                       if stage in row['stages']])
                        for stage in (*STAGES, ANY)],
                counts={state: sum(1 for r in rows if r['state'] == state) for state in (RUNNING, OFF, UNKNOWN)},
                notes=[*notes, NOTE], action_authority='none')


def text(result):
    counts = result['counts']
    out = [f"What watches for an attack here, at {result['generated_at']}",
           f"{counts[RUNNING]} on, {counts[OFF]} off, {counts[UNKNOWN]} not known.", '']
    said = set()
    for stage in result['stages']:
        out.append(stage['words'].upper())
        for row in stage['watchers']:
            again = row['id'] in said
            said.add(row['id'])
            why = f": {row['why']}" if row['why'] else ''
            out.append(f"  [{MARKS[row['state']]}] {row['name']}{why}" + (' (see above)' if again and why else ''))
            if row['state'] != RUNNING and not again:
                out.append(f"        would record: {row['records']}")
                if row['setting']:
                    out.append(f"        to turn on: {row['setting']}")
        out.append('')
    return '\n'.join([*out, *result['notes']]) + '\n'
