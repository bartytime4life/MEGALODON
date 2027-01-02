"""Offline break-in stories: six made-up attacks played start to finish through the real detectors, the response
engine and the timeline, with enforcement off.

``megalodon drill --stories`` is the companion to the layer drill. Where that proves each detector still fires, this
proves the whole chain still reads a *story*: a short run of events passes through MEGALODON's own detectors, the
findings become response-engine signals, the engine decides (in a throwaway policy, with nothing protected, so it
only writes what it *would* do), and each finding is placed on the attack timeline. Each story names what must be
found, at which stage, and what the engine would do, and the drill fails if any of that stops being true.

Nothing here reaches the network, changes a firewall, elevates privilege or touches a real file, store or log. Every
input is synthetic and every action is a shadow decision written to a temporary ledger. It needs no lab, so it runs
on every change. The ransomware story writes and encrypts throwaway files under a real inotify watch on Linux; it is
skipped elsewhere.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import tempfile
import time

from . import attack_stage, execution_boundary
from . import response_engine as re_

SCHEMA = 'megalodon-drill-stories-v1'
BASE = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
INSIDE, INSIDE2, PEER = '192.168.10.20', '192.168.10.21', '192.168.10.40'
ATTACKER, COLLECTOR = '203.0.113.7', '203.0.113.200'


def _iso(seconds: float) -> str:
    return (BASE + timedelta(seconds=seconds)).isoformat().replace('+00:00', 'Z')


def _stage(rule: str, severity: str) -> str:
    return attack_stage.stage_of({'rule_id': rule, 'severity': severity})


def _evaluation_time(signals) -> datetime:
    """The moment just after a story's last finding, so the response engine sees fresh evidence (within its ten-minute
    guard) and records real shadow decisions. Each story's findings fall inside one short window, so one time serves."""
    latest = None
    for signal in signals:
        try:
            when = datetime.fromisoformat(str(signal.observed_at).replace('Z', '+00:00'))
        except ValueError:
            continue
        if when.tzinfo is not None and (latest is None or when > latest):
            latest = when
    return (latest + timedelta(seconds=1)) if latest is not None else (BASE + timedelta(seconds=1))


@dataclass
class Story:
    name: str
    headline: str
    # Each must-find is (rule_id, the stage it belongs to). The story fails if the rule is not found or lands on
    # another stage than the timeline gives it.
    must_find: list[tuple]
    # Playbooks the shadow response pass must actually run (would_apply) for this story. The story fails if any is
    # refused or missing, so a broken response chain is caught, not hidden. Empty where the finding warrants only a
    # notify (no address or process to act on).
    must_act: list[str] = field(default_factory=list)
    found: list[dict] = field(default_factory=list)       # {rule_id, severity, stage}
    would_do: list[str] = field(default_factory=list)     # playbooks the engine would actually run (would_apply)
    would_not: list[str] = field(default_factory=list)    # actions the engine refused, with the guard that held them
    # What else must be true of the story, each (what, whether it was): any that is not fails it.
    checks: list[tuple] = field(default_factory=list)
    status: str = 'failed'
    detail: str = ''
    seconds: float = 0.0

    def to_dict(self):
        found_rules = {f['rule_id'] for f in self.found}
        missing = sorted(f'{rule} ({stage})' for rule, stage in self.must_find if rule not in found_rules)
        wrong_stage = sorted(
            f'{f["rule_id"]}: on "{f["stage"]}", expected "{stage}"'
            for rule, stage in self.must_find for f in self.found
            if f['rule_id'] == rule and f['stage'] != stage)
        return dict(name=self.name, headline=self.headline, status=self.status,
                    must_find=[{'rule_id': r, 'stage': s} for r, s in self.must_find],
                    found=sorted(self.found, key=lambda f: (attack_stage.index(f['stage']), f['rule_id'])),
                    missing=missing, on_the_wrong_stage=wrong_stage, would_do=sorted(set(self.would_do)),
                    would_not=sorted(set(self.would_not)),
                    checks=[{'what': w, 'ok': bool(ok)} for w, ok in self.checks],
                    detail=self.detail, seconds=round(self.seconds, 2))


# ------------------------------------------------------------------ the detectors each story drives

def _threat(events):
    """Rule IDs and their first finding, from the real threat detector over synthetic packets, as signals."""
    from .config import Settings
    from .models import PacketEvent
    from .threat_detector import ThreatDetector
    settings = Settings()
    detector = ThreatDetector(settings.threat, settings.blocking.allowlist, fast_scan=(
        settings.detection.port_scan_window_seconds, settings.detection.port_scan_distinct_ports))
    signals, seen = [], {}
    for kw in events:
        for result in detector.analyze(PacketEvent(**kw)):
            if result.suppressed_reason is not None or result.rule_id in seen:
                continue
            seen[result.rule_id] = result
            at = result.detected_at
            at = at.isoformat().replace("+00:00", "Z") if hasattr(at, "isoformat") else str(at)
            row = (0, at, result.rule_id, result.severity, result.src_ip, result.dst_ip,
                   result.message, json.dumps(result.evidence, default=str))
            signals.append(re_._detection_signal(f'network:{result.rule_id}', row))
    return signals


def _auth(lines):
    from .auth_review import review
    report, _ = review([(line + '\n').encode() for line in lines], source='auth', reference=BASE + timedelta(days=1))
    signals, _cursor = re_.auth_signals(report)
    return signals


def _web(lines):
    from . import web_review
    report, _ = web_review.review([(line + '\n').encode() for line in lines], source='web',
                                  reference=BASE + timedelta(days=1))
    signals, _cursor = re_.web_signals(report)
    return signals


def _ssh_fail(second, user='root', pid=1000):
    moment = BASE + timedelta(seconds=second)
    return (f'{moment.strftime("%b %d %H:%M:%S")} host sshd[{pid}]: Failed password for {user} '
            f'from {ATTACKER} port {40000 + pid} ssh2')


def _ssh_ok(second, user='root', pid=2000):
    moment = BASE + timedelta(seconds=second)
    return (f'{moment.strftime("%b %d %H:%M:%S")} host sshd[{pid}]: Accepted password for {user} '
            f'from {ATTACKER} port {50000 + pid} ssh2')


def _web_line(second, address, target, status=200, method='GET', size=256):
    moment = BASE + timedelta(seconds=second)
    return (f'{address} - - [{moment.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "{method} {target} HTTP/1.1" '
            f'{status} {size} "-" "-"')


def _syn(second, src, dst, port, flags=('SYN',), src_port=40000, **extra):
    return dict(observed_at=_iso(second), src_ip=src, dst_ip=dst, protocol='TCP', src_port=src_port,
                dst_port=port, tcp_flags=frozenset(flags), byte_count=60, interface='story', **extra)


# ------------------------------------------------------------------ the stories

def _guessed_password():
    lines = [_ssh_fail(s, pid=1000 + s) for s in range(0, 60, 6)] + [_ssh_ok(70)]
    return _auth(lines), 'An outside address fails the password many times, then one is let through.'


def _web_shell():
    lines = [_web_line(5 * n, ATTACKER, '/uploads/avatar.php?c=id', method='POST') for n in range(20)]
    return _web(lines), 'A script in the upload folder answers a POST: a planted web shell runs.'


def _ransomware(work):
    from . import ransomware_watch
    found = ransomware_watch.selftest(str(work / 'files'))
    signals = []
    for item in found:
        signals.append(re_.Signal(f'ransomware:{item.rule_id}', 'ransomware', item.rule_id, item.severity,
                                  _iso(0), item.message, re_._entities()))
    return signals, 'Throwaway files are encrypted and a ransom note appears under a live watch.'


def _stolen_key_moving():
    # Learn this admin host's usual peer, then, after the learning period, a first connection to a new inside host.
    events = []
    for day in range(2):
        events.append(_syn(day * 3600, INSIDE, PEER, 22))
    events.append(_syn(2 * 24 * 3600, INSIDE, INSIDE2, 22))
    return _threat(events), 'A credential lets an inside host reach an inside machine it never used before.'


def _flood_hides_a_login():
    events, second, net = [], 0.0, ATTACKER.rsplit('.', 1)[0]
    for burst in range(50):                       # many short-lived requests to one port, from many addresses
        for source in range(30):
            events.append(_syn(second, f'{net}.{source + 1}', INSIDE, 8080, src_port=40000 + burst))
            second += 0.006
    events.append(_syn(second + 5, f'{net}.1', INSIDE, 8080, src_port=60000))   # a late packet ages the tracked set
    flood = _threat(events)
    login = _auth([_ssh_fail(s, pid=3000 + s) for s in range(0, 48, 6)] + [_ssh_ok(60, pid=3100)])
    return flood + login, 'A flood of requests fills the logs while one sign-in slips through.'


def _thrown_out_and_back(work, story):
    """A break-in, a block and a removal, and a return two hours later. Everything is made in `work`, and the block and
    the removal are only written in a made-up journal there. Gives the first pass's signals."""
    import os
    import pwd
    from dataclasses import replace
    from . import persistence_watch, secret_reach, timeline, webroot_watch
    work = work.resolve()
    root, home = work / 'root', work / 'root/home/drill'
    uploads, units, app = root / 'var/www/uploads', root / 'etc/systemd/system', root / 'srv/app'
    for folder in (uploads, units, app, home):
        folder.mkdir(parents=True)
    me = pwd.getpwuid(os.getuid())
    (root / 'etc/passwd').write_text(f'drill:x:{me.pw_uid}:{me.pw_gid}::/home/drill:/usr/sbin/nologin\n')
    looks = dict(root=str(root), home=str(home), setuid_dirs=(), all_homes=False)
    web, startup = work / 'web.json', work / 'startup.json'
    webroot_watch.baseline(web, web_roots=[str(root / 'var/www')])
    persistence_watch.baseline(startup, **looks)
    planted = uploads / 'zz4470.php'

    def break_in(second, entries):
        planted.write_text('<?php echo "a harmless drill page"; ?>\n')
        for number in range(entries):
            (units / f'zz{4471 + number}.service').write_text('[Service]\nExecStart=/bin/true\n')
        found = re_.path_signals(webroot_watch.check(web), 'webroot', 'path')
        if entries:
            found += re_.persistence_signals(persistence_watch.check(startup, **looks))
        return [replace(signal, observed_at=_iso(second)) for signal in found]

    first = break_in(0, 6)
    # Put together here, so that no file holds even a made-up key.
    (app / '.env').write_text('AWS_ACCESS_KEY_ID=' + 'AKIA' + 'DRILL7ONLY7FAKE7' + '\n')
    (app / '.env').chmod(0o600)
    reached = secret_reach.reach(account='drill', root=str(root), search=('/srv',))['secrets']

    policy, ledger, state, journal = (work / n for n in ('policy.toml', 'ledger.jsonl', 'state.json', 'journal.jsonl'))
    re_.write_default_policy(policy)
    shared = dict(policy_path=policy, ledger=ledger, state_path=state, protected=set())
    re_.run(signals=first, now=BASE + timedelta(seconds=1), **shared)
    entry = next(e for e in timeline.events(ledger=ledger, journal=journal) if str(planted) in
                 (e.get('entities') or {}).get('file', ()))
    journal.write_text(''.join(json.dumps(dict(
        id=f'drill-{action}', incident=entry['incident'], at=_iso(60), action=action, target=target, status='applied',
        reason='made up by the drill')) + '\n' for action, target in (
            ('block_address', ATTACKER), ('quarantine_file', str(planted)))))
    journal.chmod(0o600)
    planted.unlink()
    re_.run(signals=re_.path_signals(webroot_watch.check(web), 'webroot', 'path'), now=BASE + timedelta(seconds=3600),
            looked=('webroot',), **shared)                  # a check in between, which finds it gone
    re_.run(signals=break_in(7200, 0), now=BASE + timedelta(seconds=7201), **shared)

    rows = timeline.incidents(now=BASE + timedelta(seconds=7300), ledger=ledger, journal=journal)['incidents']
    links = [(row, link) for row in rows for link in row['returns']['links']]
    groups = [row['returns']['together'] for row in rows if row['returns']['together']]
    story.checks = [
        ('the return is another incident, linked to the first as back after it was removed',
         any(link['how'] == 'removed_and_back' and link['incident'] == entry['incident'] and
             row['incident'] != entry['incident'] for row, link in links)),
        ('the six startup entries are told as one group', any(len(g['entries']) == 6 for g in groups)),
        ('the key only that account can read is on its list to replace',
         any(s['file'] == '/srv/app/.env' and s['group'] == 'cloud' for s in reached)),
    ]
    return first


def _run_story(story: Story, signals) -> None:
    for signal in signals:
        stage = _stage(signal.rule_id, signal.severity)
        story.found.append({'rule_id': signal.rule_id, 'severity': signal.severity, 'stage': stage})
    with tempfile.TemporaryDirectory(prefix='megalodon-story-') as base:
        policy = Path(base) / 'policy.toml'
        re_.write_default_policy(policy)
        ledger, state = Path(base) / 'ledger.jsonl', Path(base) / 'state.json'
        # Judge the story the moment after its last finding, so the evidence is fresh: a global time far in the future
        # would make every action fail the ten-minute freshness guard and hide a broken response chain behind a clean
        # "would do" list. Nothing is protected and this is a shadow pass, so the engine only records what it would do.
        now = _evaluation_time(signals)
        re_.run(policy_path=policy, ledger=ledger, state_path=state, signals=list(signals), protected=set(), now=now)
        for line in ledger.read_text().splitlines():
            decision = json.loads(line)
            book = decision.get('playbook')
            for action in decision.get('actions', []):
                verb = action.get('action')
                if action.get('status') == 'would_apply':
                    story.would_do.append(str(book or verb))
                elif verb not in (None, 'collect_evidence', 'notify'):
                    # A refused action is the chain declining to act; record it with its guard, never as a "would do".
                    story.would_not.append(f'{verb}: {action.get("guard", "refused")}')
    found_rules = {f['rule_id'] for f in story.found}
    ok_find = all(rule in found_rules for rule, _ in story.must_find)
    ok_stage = all(f['stage'] == stage for rule, stage in story.must_find for f in story.found if f['rule_id'] == rule)
    ok_act = set(story.must_act) <= set(story.would_do)
    ok_checks = all(ok for _, ok in story.checks)
    story.status = 'passed' if ok_find and ok_stage and ok_act and ok_checks else 'failed'


def run():
    """Play every story and return their outcomes. Raises only if effects are not allowed at all."""
    execution_boundary.require_effects_allowed()
    stories = [
        Story('guessed-password', 'A password is guessed, then one login is let through',
              [('AUTH_FAILURE_BURST', 'trying'), ('AUTH_SUCCESS_AFTER_FAILURES', 'got in')],
              must_act=['guessed-login']),
        Story('web-shell', 'A web shell is uploaded and answers',
              [('WEB_UPLOAD_SCRIPT_ANSWERED', 'running code')], must_act=['spread-web-attack']),
        Story('ransomware', 'Files are encrypted and a ransom note is dropped',
              [('RANSOMWARE_ENCRYPTION', 'running code'), ('RANSOM_NOTE', 'running code')], must_act=['ransomware']),
        Story('stolen-key-moving', 'A stolen key reaches a machine it never used before',
              [('LATERAL_NEW_EDGE', 'trying')]),
        Story('flood-hides-a-login', 'A flood hides a sign-in that slips through',
              [('DISTRIBUTED_SYN_FLOOD', attack_stage.NOT_PLACED), ('AUTH_SUCCESS_AFTER_FAILURES', 'got in')],
              must_act=['guessed-login']),
        Story('thrown-out-and-back', 'Somebody is thrown out and comes back two hours later',
              [('SCRIPT_IN_UPLOAD_FOLDER', _stage('SCRIPT_IN_UPLOAD_FOLDER', 'HIGH')),
               ('PERSISTENCE_ADDED', _stage('PERSISTENCE_ADDED', 'HIGH'))]),
    ]
    builders = {
        'guessed-password': _guessed_password, 'web-shell': _web_shell, 'stolen-key-moving': _stolen_key_moving,
        'flood-hides-a-login': _flood_hides_a_login,
    }
    with tempfile.TemporaryDirectory(prefix='megalodon-stories-') as base:
        for story in stories:
            started = time.monotonic()
            try:
                if story.name == 'ransomware':
                    if not sys.platform.startswith('linux'):
                        story.status, story.detail = 'skipped', 'needs Linux (a live inotify watch)'
                        story.seconds = time.monotonic() - started
                        continue
                    work = Path(base) / 'ransomware'
                    work.mkdir(mode=0o700)
                    signals, story.detail = _ransomware(work)
                elif story.name == 'thrown-out-and-back':
                    if not sys.platform.startswith('linux'):
                        story.status, story.detail = 'skipped', 'needs Linux (its startup entries and accounts)'
                        story.seconds = time.monotonic() - started
                        continue
                    work = Path(base) / 'back'
                    work.mkdir(mode=0o700)
                    signals = _thrown_out_and_back(work, story)
                    story.detail = ('A page is planted with six startup entries, a key is readable, the address is blocked '
                                    'on paper, and the same page is there again two hours later.')
                else:
                    signals, story.detail = builders[story.name]()
                _run_story(story, signals)
            except Exception as exc:              # a story reports a broken chain instead of stopping the drill
                story.detail = f'{type(exc).__name__}: {exc}'[:300]
                story.status = 'failed'
            story.seconds = time.monotonic() - started
    counts = {status: sum(1 for s in stories if s.status == status) for status in ('passed', 'failed', 'skipped')}
    return dict(schema=SCHEMA, stories=[s.to_dict() for s in stories], **counts,
                note='Synthetic break-in stories played through the real detectors and a shadow response pass; no '
                     'network, no enforcement, no real file, store or log is touched.')
