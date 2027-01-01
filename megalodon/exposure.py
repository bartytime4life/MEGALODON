"""Rank which internet-facing service to close first, as context for the owner.

Three readers already look at the ways in: ``megalodon doors`` finds services that
let a stranger in without a password, ``megalodon vulns`` finds services that
listen beyond this machine with a security fix waiting, and the response engine's
own records show which services attackers actually reached or tried. Each reports
on its own. ``megalodon exposure rank`` puts them in one order, worst first, so
the owner knows what to close first.

It is **context only**: it reads the last kept ``doors`` and ``vulns`` results and
the engine's recent records, ranks them, and explains each. It is never a second
source that lets a playbook block, and it is never written into the engine's
state. When a feed is missing — ``doors`` or ``vulns`` has not been run, or there
is no incident history — it says the rank is partial and names what is missing,
rather than implying there is nothing to close. The same goes for a ``doors`` or
``vulns`` result that is over a week old or that names a gap of its own.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

SCHEMA = 'megalodon-exposure-rank-v1'
DEFAULT_HOURS = 168

# Findings that name a service reachable from beyond this machine. Doors: a stranger gets in. Vulns: a listening
# service with a fix waiting. Other vulns findings (pending updates, kernel) are not one exposed service.
VULN_EXPOSED_RULES = frozenset({'VULNERABLE_EXPOSED_SERVICE', 'FIX_NOT_RUNNING_EXPOSED'})

SEVERITY_WEIGHT = {'CRITICAL': 100, 'HIGH': 70, 'MEDIUM': 40, 'LOW': 20, 'INFO': 5}
RANK_ORDER = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')
DOOR_BONUS = 15          # a door that lets a stranger in ranks above a fix waiting at the same severity
# What this computer's own firewall does in front of a service moves it among the others; its severity stays as it was.
FIREWALL_MOVES = {'blocked': -30, 'some': -10}
TARGETED_BONUS = 25      # a service attackers actually reached this week comes first
MAX_SERVICES = 500
MAX_RESULT_AGE = timedelta(days=7)          # an older doors or vulns result does not describe what listens now
CLOCK_SLACK = timedelta(minutes=10)


def _severity_of(record_findings, rules=None):
    worst = None
    for finding in record_findings:
        if rules is not None and finding.get('rule_id') not in rules:
            continue
        level = finding.get('severity')
        if level in SEVERITY_WEIGHT and (worst is None or RANK_ORDER.index(level) < RANK_ORDER.index(worst)):
            worst = level
    return worst


def _ports_from_listening(listening):
    ports = set()
    for entry in listening or ():
        if isinstance(entry, str) and ':' in entry:
            tail = entry.rsplit(':', 1)[1]
            if tail.isdigit():
                ports.add(int(tail))
    return ports


def _result_findings(record):
    """The findings in a kept result record, or None when the feed is missing or cannot be trusted."""
    if not isinstance(record, dict) or not record or record.get('error') or not record.get('ran'):
        return None
    result = record.get('result')
    if not isinstance(result, dict):
        return None
    findings = result.get('findings')
    return findings if isinstance(findings, list) else []


def _shortfall(check, record, now):
    """Why a kept result cannot stand for this machine now, or None: how old it is, or what it could not read."""
    from . import timeline
    again = f'(run `megalodon {check} check`)'
    at = timeline._parse(record.get('at'))
    if at is None:
        return f'{check}, whose last run has no date {again}'
    if at > now + CLOCK_SLACK:
        return f"{check}, dated ahead of this computer's clock {again}"
    if now - at > MAX_RESULT_AGE:
        return f'{check}, last run {(now - at).days} days ago {again}'
    if record['result'].get('gaps') or record.get('truncated') or record.get('carried'):
        return f'{check}, which could not look everywhere (`megalodon {check} check` says why)'
    return None


class _Service:
    def __init__(self, port, service):
        self.port = port
        self.service = service
        self.severity = None
        self.sources = set()
        self.reasons = []
        self.targeted = False
        self.firewall = None        # firewall_view's answer for its port, where the doors check kept one

    def add(self, severity, source, reason):
        if severity in RANK_ORDER and (self.severity is None
                                       or RANK_ORDER.index(severity) < RANK_ORDER.index(self.severity)):
            self.severity = severity
        self.sources.add(source)
        if reason not in self.reasons:
            self.reasons.append(reason)

    def _close(self):
        steps = []
        if 'doors' in self.sources:
            steps.append('turn on a login for it, or stop it listening beyond this machine')
        if 'vulns' in self.sources:
            steps.append('install the waiting fix and restart it, or stop it until you do')
        return '; '.join(steps) or 'review why it is reachable and close or protect it'

    def score(self):
        base = SEVERITY_WEIGHT.get(self.severity, 0)
        return max(0, FIREWALL_MOVES.get(self.firewall, 0) + base) + (DOOR_BONUS if 'doors' in self.sources else 0) + (TARGETED_BONUS if self.targeted else 0)

    def as_dict(self):
        return dict(service=self.service, port=self.port, severity=self.severity or 'INFO',
                    sources=sorted(self.sources), firewall=self.firewall, targeted_this_week=self.targeted,
                    reasons=self.reasons, close=self._close(), score=self.score())


def _fronts(doors_record):
    """What the last doors result says stands in front of each port, if it says so in a form this knows."""
    from .firewall_view import ANSWERS
    result = doors_record.get('result') if isinstance(doors_record, dict) else None
    front = result.get('firewall') if isinstance(result, dict) else None
    ports = front.get('ports') if isinstance(front, dict) else None
    return {key: said for key, said in (ports.items() if isinstance(ports, dict) else ())
            if isinstance(said, dict) and said.get('answer') in ANSWERS and isinstance(said.get('text'), str)}


def rank(doors_record, vulns_record, *, targeted_ports=(), now=None, hours=DEFAULT_HOURS):
    """One ranked list of internet-facing services to close first. Pure: callers pass the kept records and the
    ports attackers reached recently. Context only; this is never a response-engine source."""
    now = now or datetime.now(timezone.utc)
    targeted_ports = {int(p) for p in targeted_ports}
    services: dict = {}
    missing = []
    fronts = _fronts(doors_record)

    def service_for(port, name):
        key = ('port', port) if port is not None else ('name', name)
        return services.setdefault(key, _Service(port, name))

    doors = _result_findings(doors_record)
    if doors is None:
        missing.append('doors (run `megalodon doors check`)')
    else:
        missing += filter(None, [_shortfall('doors', doors_record, now)])
        for finding in doors:
            if not isinstance(finding, dict):
                continue
            port = finding.get('port') if isinstance(finding.get('port'), int) else None
            name = finding.get('service') or finding.get('subject') or 'a service'
            entry = service_for(port, name)
            entry.add(finding.get('severity'), 'doors',
                      f"{finding.get('rule_id', 'a door')}: lets a stranger in without a password")

    vulns = _result_findings(vulns_record)
    if vulns is None:
        missing.append('vulns (run `megalodon vulns check`)')
    else:
        missing += filter(None, [_shortfall('vulns', vulns_record, now)])
        for finding in vulns:
            if not isinstance(finding, dict) or finding.get('rule_id') not in VULN_EXPOSED_RULES:
                continue
            ports = _ports_from_listening(finding.get('listening'))
            name = finding.get('subject') or 'a listening service'
            for port in (sorted(ports) or [None]):
                entry = service_for(port, name)
                entry.add(finding.get('severity'), 'vulns',
                          f"{finding.get('rule_id')}: a security fix is waiting for a service that listens here")

    if not targeted_ports:
        missing.append('recent attacks (no incident history in the window)')
    for entry in services.values():
        if entry.port is not None and entry.port in targeted_ports:
            entry.targeted = True
            entry.reasons.append('attackers reached or tried this service recently')
    for entry in services.values():
        front = fronts.get(f'tcp:{entry.port}')
        if front:
            entry.firewall = front['answer']
            entry.reasons.append(front['text'])

    ranked = sorted((s.as_dict() for s in services.values()),
                    key=lambda s: (-s['score'], RANK_ORDER.index(s['severity']), s['port'] is None,
                                   s['port'] or 0))
    return dict(schema=SCHEMA, action='rank', ranked_at=now.strftime('%Y-%m-%dT%H:%M:%SZ'), hours=hours,
                services=ranked[:MAX_SERVICES], partial=bool(missing), missing=sorted(set(missing)),
                note=('Context only: this ranks what the doors, vulns and incident readers already found, so you can '
                      'close the worst first. It blocks nothing and is not a detection source. '
                      + ('Some feeds were missing, old or incomplete, so the rank is partial.' if missing else
                         'All three feeds were read.')))


def recent_targets(now=None, *, hours=DEFAULT_HOURS, ledger=None, observations=None, journal=None):
    """Local ports attackers reached or tried within the window, from the engine's own recorded events."""
    from . import timeline
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=hours)
    ports = set()
    kwargs = {k: v for k, v in dict(ledger=ledger, observations=observations, journal=journal).items() if v}
    try:
        recorded = timeline.events(**kwargs)
    except (OSError, ValueError):
        return ports
    for event in recorded:
        moment = timeline._parse(event.get('at')) if hasattr(timeline, '_parse') else None
        if moment is not None and moment < cutoff:
            continue
        for value in (event.get('entities') or {}).get('port', []):
            if isinstance(value, str) and value.isdigit():
                ports.add(int(value))
    return ports
