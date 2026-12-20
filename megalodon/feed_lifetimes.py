"""How long a feed keeps an indicator listed: a Kaplan-Meier survival estimate from the feed's own refreshes.

Each successful download is compared with the last one. An indicator that appears opens a listing spell; one that
drops out closes it. Spells still open are right-censored: the indicator has been listed at least that long. The
estimate gives the median listing time and the time by which 90% of indicators were removed, which is what a
source's `lifetime_days` (decay) should roughly match. Nothing here is downloaded; only the refresh records history.

Spells already open on the first recorded download have no known start, so they are left out of the estimate and
counted. A truncated download (more indicators than max_entries) closes nothing, because a cut-off indicator was not
removed by the feed. Removal is noticed at the next download, so times are only as fine as the refresh interval.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import math
from pathlib import Path

SCHEMA = 'megalodon-feed-listing-v1'
REPORT_SCHEMA = 'megalodon-feed-lifetimes-v1'
MAX_CLOSED = 20000
MIN_EVENTS = 20
REMOVED_SHARE = 0.9
# Survival is a product of floats: a curve that lands exactly on a quantile must still count as reaching it.
_TOLERANCE = 1e-9
# Open spells kept beyond max_entries (indicators missed by truncated downloads), as a multiple of max_entries.
OPEN_SLACK = 2
CHECKPOINT_DAYS = (7, 30, 90, 180)
_FMT = '%Y-%m-%dT%H:%M:%SZ'


def _parse(stamp):
    try:
        return datetime.strptime(stamp, _FMT).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _days(start, end):
    a, b = _parse(start), _parse(end)
    if a is None or b is None or b < a:
        return None
    return (b - a).total_seconds() / 86400


def _path(state_dir, name):
    return Path(state_dir).expanduser() / f'{name}.listing.json'


def load(state_dir, name):
    """The source's listing history, or None when there is none or it cannot be trusted."""
    try:
        value = json.loads(_path(state_dir, name).read_text(encoding='utf-8'))
    except (OSError, ValueError, RecursionError):
        return None
    if type(value) is not dict or value.get('schema') != SCHEMA:
        return None
    first, last, opened, closed = (value.get(k) for k in ('first_fetch', 'last_fetch', 'open', 'closed'))
    if _parse(first) is None or _parse(last) is None or type(opened) is not dict or type(closed) is not list:
        return None
    if any(type(k) is not str or (v is not None and _parse(v) is None) for k, v in opened.items()):
        return None
    if any(type(s) is not list or len(s) != 2 or _days(s[0], s[1]) is None for s in closed):
        return None
    gap = value.get('max_gap_hours', 0)
    if type(gap) not in (int, float) or not 0 <= gap < float('inf'):
        return None
    counters = {k: value.get(k, 0) for k in ('skipped_closures', 'discarded_open')}
    if any(type(v) is not int or v < 0 for v in counters.values()):
        return None
    return dict(value, max_gap_hours=gap, **counters)


def record(state_dir, name, keys, stamp, *, truncated, url, write, limit=None):
    """Fold one successful download (its indicator keys) into the history; `write(path, bytes)` stores it.
    `limit` is the source's max_entries: open spells a truncated download could not confirm are kept up to
    OPEN_SLACK times that, oldest dropped first and counted."""
    history = load(state_dir, name)
    if history is not None and history.get('url') != url:
        history = None  # A new URL is a different list: its history starts again.
    keys = set(keys)
    if history is None:
        # Indicators already listed on the first download have no known start (None): never in the estimate.
        history = dict(schema=SCHEMA, url=url, first_fetch=stamp, last_fetch=stamp, max_gap_hours=0,
                       open={k: None for k in keys}, closed=[], skipped_closures=0, discarded_open=0)
    else:
        gap = _days(history['last_fetch'], stamp)
        if gap is None:
            return history  # A clock that went backwards is not a removal.
        history['max_gap_hours'] = round(max(history['max_gap_hours'], gap * 24), 2)
        opened = history['open']
        gone = [k for k in opened if k not in keys]
        if truncated:
            # The feed listed more than max_entries: a missing indicator may only have been cut off.
            history['skipped_closures'] += len(gone)
        else:
            for key in gone:
                start = opened.pop(key)
                if start is not None:
                    history['closed'].append([start, stamp])
        for key in keys:
            opened.setdefault(key, stamp)
        if limit is not None and len(opened) > OPEN_SLACK * max(1, limit):
            # Only spells this download did not list are uncertain; drop the oldest of those.
            uncertain = sorted((k for k in opened if k not in keys), key=lambda k: (opened[k] is not None,
                                                                                    opened[k] or '', k))
            excess = len(opened) - OPEN_SLACK * max(1, limit)
            for key in uncertain[:excess]:
                del opened[key]
            history['discarded_open'] += min(excess, len(uncertain))
        history['closed'] = history['closed'][-MAX_CLOSED:]
        history['last_fetch'] = stamp
    write(_path(state_dir, name), json.dumps(history, sort_keys=True).encode('utf-8'))
    return history


def kaplan_meier(durations, events):
    """Product-limit estimate. Returns [(t, at_risk, removed, survival, greenwood_se)] at each removal time."""
    pairs = sorted(zip(durations, events, strict=True))
    at_risk, survival, variance, curve, i = len(pairs), 1.0, 0.0, [], 0
    while i < len(pairs):
        t, removed, leaving = pairs[i][0], 0, 0
        while i < len(pairs) and pairs[i][0] == t:
            removed += pairs[i][1]
            leaving += 1
            i += 1
        if removed:
            survival *= 1 - removed / at_risk
            if at_risk > removed:
                variance += removed / (at_risk * (at_risk - removed))
            curve.append((t, at_risk, removed, survival, survival * math.sqrt(variance)))
        at_risk -= leaving
    return curve


def _time_to(curve, level):
    for t, _, _, survival, _ in curve:
        if survival <= level + _TOLERANCE:
            return t
    return None


def _survival_at(curve, t):
    value, se = 1.0, 0.0
    for time, _, _, survival, error in curve:
        if time > t:
            break
        value, se = survival, error
    return value, se


def estimate(history):
    """The source's listing-time estimate from its history. A spell still open is censored at the last
    successful refresh, the last time it was known to be listed, not at the time of the report."""
    durations, events = [], []
    for start, end in history['closed']:
        durations.append(_days(start, end))
        events.append(1)
    unknown = 0
    for start in history['open'].values():
        if start is None:
            unknown += 1
            continue
        age = _days(start, history['last_fetch'])
        if age is not None:
            durations.append(age)
            events.append(0)
    removed = sum(events)
    result = dict(first_fetch=history['first_fetch'], last_fetch=history['last_fetch'], spells=len(durations),
                  removed=removed, still_listed=len(durations) - removed, listed_before_history=unknown,
                  resolution_hours=history['max_gap_hours'], skipped_closures=history['skipped_closures'],
                  discarded_open=history.get('discarded_open', 0))
    gaps = []
    if history.get('discarded_open', 0):
        gaps.append(f"{history.get('discarded_open', 0)} open listing(s) a truncated refresh could not confirm were "
                    'discarded to keep the history bounded')
    if history['skipped_closures']:
        gaps.append(f"{history['skipped_closures']} removal(s) not counted: the feed listed more than max_entries")
    if unknown:
        gaps.append(f'{unknown} indicator(s) listed before the history began are left out (start unknown)')
    if removed < MIN_EVENTS:
        result.update(status='insufficient_evidence', gaps=gaps + [
            f'{removed} removal(s) seen; at least {MIN_EVENTS} are needed for an estimate'])
        return result
    curve = kaplan_meier(durations, events)
    median, most = _time_to(curve, 0.5), _time_to(curve, 1 - REMOVED_SHARE)
    result.update(status='estimated', median_days=None if median is None else round(median, 2),
                  removed_90_days=None if most is None else round(most, 2),
                  survival={str(d): dict(zip(('listed', 'se'), (round(v, 4) for v in _survival_at(curve, d)), strict=True))
                            for d in CHECKPOINT_DAYS})
    if most is None:
        gaps.append('fewer than 90% of indicators have been removed yet: no lifetime_days suggestion')
    else:
        result['suggested_lifetime_days'] = min(3650, max(1, math.ceil(most)))
    result['gaps'] = gaps
    return result


def report(settings, now=None):
    now = now or datetime.now(timezone.utc).strftime(_FMT)
    result = dict(schema=REPORT_SCHEMA, at=now, sources={})
    for source in settings.sources:
        history = load(settings.state_dir, source.name)
        if history is None or history.get('url') != source.url:
            result['sources'][source.name] = dict(status='no_history', gaps=[
                'no listing history yet: it starts with the next successful refresh'])
            continue
        item = estimate(history)
        item['configured_lifetime_days'] = source.lifetime_days
        result['sources'][source.name] = item
    return result
