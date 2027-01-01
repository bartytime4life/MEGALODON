"""The scheduled host checks, as `megalodon report` sees them, bounded for the HUD.

`megalodon report` reads the kept result of every check (beacon rhythms, persistence, logins, clock,
TPM and the rest) and says what each found, whether it ran, and what to type next. The HUD had no view of
it. This module projects that report into a small, fixed-shape document the Findings workbench can show:
a verdict, each check's status, and its first few findings with the command that shows the rest.

Read-only. Nothing here runs a check, accepts a finding or changes a baseline; commands are text to copy.
The report is built in one background thread at most once per TTL, so a slow systemd query never holds up
an HTTP request.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import re
from threading import Lock, Thread
import time

from .attack_stage import STAGES
from .clock_quality import WORST as CLOCK_QUALITIES

SCHEMA = 'megalodon-host-checks-v1'
TTL_SECONDS = 120
MAX_CHECKS = 48
MAX_FINDINGS = 3
MAX_INCIDENTS = 5
MAX_FIXES = 6
MAX_STAGE_TEXT = 1200
MAX_EXPOSURE = 8                                                            # ranked services shown; the rest is a count
MAX_REASONS = 4                                                            # why a service is ranked, per service
MAX_MISSING = 6                                                            # feeds named as missing when the rank is partial
FIX_OUTCOMES = ('still_present', 'cannot_tell', 'fixed')                    # fix_proof's outcomes
EXPOSURE_SOURCES = ('doors', 'vulns')                                      # readers exposure.rank draws on
WEAKNESS = ('fix_waiting', 'none_waiting', 'unknown', 'not_named')      # attack_weakness's states
RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')
STATUSES = ('findings', 'error', 'never_run', 'watching', 'clean')
VERDICTS = ('act', 'review', 'gaps', 'clear', 'elsewhere')
_CONTROL = re.compile(r'[\x00-\x1f\x7f\u2028\u2029]')
_NAME = re.compile(r'^[a-z][a-z0-9-]{0,31}$')
_RULE = re.compile(r'^[A-Za-z0-9_.:-]{1,80}$')
_INCIDENT = re.compile(r'^[0-9a-f]{4,40}$')
_STAMP = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')


def _text(value, limit):
    """Display text on one line, cut to `limit` characters; None for anything else or nothing left."""
    if not isinstance(value, str):
        return None
    value = _CONTROL.sub(' ', value).strip()
    if not value:
        return None
    return value if len(value) <= limit else value[: limit - 1].rstrip() + '…'


def _count(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _stamp(value):
    return value if isinstance(value, str) and _STAMP.match(value) else None


def _quality(item):
    """How far the clock could be trusted at a recorded time, or None when no log was kept. A label this module does
    not know is 'unknown', never synchronized."""
    value = item.get('clock_quality')
    return value if value is None or value in CLOCK_QUALITIES else 'unknown'


def _clock_counts(value):
    """Kept findings by clock label, or None when the report has no log to label them from."""
    return {q: _count(value.get(q)) for q in CLOCK_QUALITIES} if isinstance(value, dict) else None


def _finding(item):
    severity = item.get('severity') if item.get('severity') in RANK else 'INFO'
    rule = item.get('rule_id') if isinstance(item.get('rule_id'), str) and _RULE.match(item['rule_id']) else 'FINDING'
    choices = item.get('choices') if isinstance(item.get('choices'), list) else []
    first = choices[0] if choices and isinstance(choices[0], dict) else {}
    repeats = _count(item.get('repeats'))
    return dict(rule_id=rule, severity=severity, where=_text(item.get('where'), 256),
                detail=_text(item.get('detail'), 400), meaning=_text(item.get('meaning'), 300),
                command=_text(first.get('command'), 300), repeats=repeats if repeats > 1 else 1,
                recorded_at=_stamp(item.get('recorded_at')), clock_quality=_quality(item))


def _fixes(value):
    """What became of the fixes the updates check followed, or None when it followed none. Only an outcome this module
    knows, with its words and its before and after, is shown."""
    if not isinstance(value, dict) or not isinstance(value.get('items'), list):
        return None
    counts = value.get('counts') if isinstance(value.get('counts'), dict) else {}
    counts = {outcome: _count(counts.get(outcome)) for outcome in FIX_OUTCOMES}
    items = [dict(outcome=i['outcome'], name=_text(i.get('name'), 100), cves=_text(i.get('cves'), 200),
                  reason=_text(i.get('reason'), 600), before=_text(i.get('before'), 300),
                  after=_text(i.get('after'), 300))
             for i in value['items'] if isinstance(i, dict) and i.get('outcome') in FIX_OUTCOMES]
    items = [i for i in items if all(i[k] for k in ('name', 'reason', 'before', 'after'))][:MAX_FIXES]
    waiting, more = _text(value.get('waiting'), 700), _count(value.get('more'))
    listed = value['items'] if len(value['items']) > len(items) else items
    if not sum(counts.values()) or not (items or waiting):
        return None
    return dict(counts=counts, items=items, more=more + len(listed) - len(items), waiting=waiting)


def _check(view):
    status = view.get('status') if view.get('status') in STATUSES else 'error'
    findings = [f for f in view.get('findings') or [] if isinstance(f, dict)]
    if (status == 'findings') != bool(findings):
        # The report lists findings exactly when a check's status says so; anything else is not trusted as either.
        status, findings = 'error', []
    severities = view.get('severities') if isinstance(view.get('severities'), dict) else {}
    return dict(
        check=view['check'], title=_text(view.get('title'), 80) or view['check'],
        group=_text(view.get('group'), 80) or 'Other checks',
        status=status, status_text=_text(view.get('status_text'), 400) or status.replace('_', ' '),
        last_run=_stamp(view.get('last_run')), stale=view.get('stale') is True, live=view.get('live') is True,
        clock_quality=_quality(view), finding_count=_count(view.get('finding_count')),
        severities={level: _count(severities.get(level)) for level in RANK},
        findings=[_finding(f) for f in findings[:MAX_FINDINGS]],
        fixes=_fixes(view.get('fixes')), next=_text(view.get('next'), 300),
    )


def _incident(item):
    """One incident, with what is known of a fix waiting for the service it attacked. Context only: the text says
    what the last updates check saw, and changes no severity, count or verdict here."""
    known = item.get('weakness') if isinstance(item.get('weakness'), dict) else {}
    state, text = known.get('state'), _text(known.get('text'), 700)
    if state not in WEAKNESS or (state != 'not_named') != bool(text):
        state, text = 'not_named', None
    known = item.get('stage') if isinstance(item.get('stage'), dict) else {}
    said = known.get('text') if isinstance(known.get('text'), list) else []
    said = _text(' '.join(t for t in said if isinstance(t, str)), MAX_STAGE_TEXT)
    stage = known.get('furthest') if known.get('furthest') in STAGES and said else None
    rules = [r for r in item.get('rules') or [] if isinstance(r, str) and _RULE.match(r)]
    choices = item.get('choices') if isinstance(item.get('choices'), list) else []
    first = choices[0] if choices and isinstance(choices[0], dict) else {}
    return dict(incident=item['incident'], severity=item.get('severity') if item.get('severity') in RANK else 'INFO',
                rules=rules[:6], last=_stamp(item.get('last')), weakness=state, weakness_text=text,
                stage=stage, stage_text=said,
                command=_text(first.get('command'), 300))


def _order(check):
    worst = next((i for i, level in enumerate(RANK) if check['severities'][level]), len(RANK))
    return (STATUSES.index(check['status']) if check['status'] != 'findings' else -1, worst,
            not check['stale'], check['title'])


def _port(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 65535 else None


def _exposure(rank) -> dict | None:
    """`exposure rank` as a small, read-only "close these first" block, or None when it could not be built. Context
    only: this ranks what the doors and vulns checks already found; it is never a detection source and blocks
    nothing. A missing feed keeps `partial` true and names what to run, so an empty list never reads as "nothing
    to close"."""
    if not isinstance(rank, dict):
        return None
    source = [s for s in rank.get('services') or [] if isinstance(s, dict)]
    services = []
    for s in source[:MAX_EXPOSURE]:
        services.append(dict(
            service=_text(s.get('service'), 128) or 'a service', port=_port(s.get('port')),
            severity=s.get('severity') if s.get('severity') in RANK else 'INFO',
            sources=[x for x in (s.get('sources') or []) if x in EXPOSURE_SOURCES],
            targeted=s.get('targeted_this_week') is True, close=_text(s.get('close'), 300),
            reasons=[r for r in (_text(x, 200) for x in (s.get('reasons') or [])) if r][:MAX_REASONS]))
    missing = [m for m in (_text(x, 200) for x in (rank.get('missing') or [])) if m][:MAX_MISSING]
    return dict(services=services, more=max(0, len(source) - len(services)),
                partial=rank.get('partial') is True, missing=missing, note=_text(rank.get('note'), 400))


def project(report: dict, *, generated_at: str | None = None, exposure=None) -> dict:
    """The HUD's bounded view of a `security_report.build()` result."""
    root = report.get('root_schedule') if isinstance(report.get('root_schedule'), dict) else None
    # Root runs this machine's checks and keeps their results where this account cannot read them. This account's
    # own results are older ones, which `megalodon report` leaves out too: show none, and root's report command.
    views = [] if root else [v for v in report.get('checks') or [] if isinstance(v, dict)
                             and isinstance(v.get('check'), str) and _NAME.match(v['check'])]
    checks = sorted((_check(v) for v in views), key=_order)[:MAX_CHECKS]
    found = [] if root else [i for i in report.get('incidents') or [] if isinstance(i, dict)
                             and isinstance(i.get('incident'), str) and _INCIDENT.match(i['incident'])]
    counts = report.get('counts') if isinstance(report.get('counts'), dict) else {}
    coverage = report.get('coverage') if isinstance(report.get('coverage'), dict) else {}
    verdict = report.get('verdict') if report.get('verdict') in VERDICTS else 'gaps'
    if root:
        verdict = 'elsewhere'
    return dict(
        schema=SCHEMA, state='ready', action_authority='none',
        generated_at=_stamp(generated_at) or _stamp(report.get('generated_at'))
        or datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        verdict=verdict, headline=_text(report.get('headline'), 300) or 'Host check status.',
        counts={level: 0 if root else _count(counts.get(level)) for level in RANK},
        coverage={key: 0 if root else _count(coverage.get(key)) for key in ('checks', 'ran', 'never_run', 'errors', 'stale')},
        clock_quality=None if root else _clock_counts(report.get('clock_quality')),
        checks=checks, more_checks=max(0, len(views) - len(checks)),
        # In the report's own order: worst first, and of one severity an attacked service with a fix waiting first.
        incidents=[_incident(i) for i in found[:MAX_INCIDENTS]], more_incidents=max(0, len(found) - MAX_INCIDENTS),
        incident_gap=None if root else _text(report.get('incident_gap'), 300),
        full_report='megalodon report',
        root_report=(_text(root.get('command'), 400) or 'sudo megalodon report') if root else None,
        # Context only, and this account's own: under a root schedule this account's doors/vulns are older, so the
        # rank is left out just as the checks above are.
        exposure=None if root else _exposure(exposure),
    )


def _rank():
    """exposure.rank over this account's kept doors/vulns results and recently targeted ports, or None if it cannot
    be built. Isolated so a reader that fails never takes down the host-checks view."""
    from . import exposure, results
    try:
        return exposure.rank(results.last('doors'), results.last('vulns'),
                             targeted_ports=exposure.recent_targets())
    except (OSError, ValueError, TypeError, KeyError, results.ResultError):
        return None


def _build():
    from . import security_report
    return project(security_report.build(), exposure=_rank())


class HostChecks:
    """The last projected report, refreshed by one background thread at most once per `ttl` seconds."""

    def __init__(self, build=_build, ttl: float = TTL_SECONDS, monotonic=time.monotonic, schema: str = SCHEMA):
        self._build, self._ttl, self._monotonic, self._schema = build, ttl, monotonic, schema
        self._lock = Lock()
        self._value: dict | None = None
        self._at: float | None = None
        self._refreshing = False

    def snapshot(self) -> dict:
        with self._lock:
            stale = self._at is None or self._monotonic() - self._at >= self._ttl
            if stale and not self._refreshing:
                self._refreshing = True
                Thread(target=self._refresh, daemon=True, name='megalodon-host-checks').start()
            if self._value is None:
                return dict(schema=self._schema, state='pending', action_authority='none')
            return deepcopy(self._value)

    def _refresh(self) -> None:
        try:
            value = self._build()
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            value = dict(schema=self._schema, state='unavailable', action_authority='none')
        except BaseException:
            with self._lock:
                self._refreshing = False
            raise
        with self._lock:
            self._value, self._at, self._refreshing = value, self._monotonic(), False
