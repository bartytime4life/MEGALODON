"""Rhythm check: find beacons the interval rule misses, and rhythms that went silent, with a Dirac comb fit.

Paul Dirac wrote a sharp event as an impulse, δ(t - t₀), and a perfectly regular train of them as a comb,
Σ δ(t - kT). A command-and-control implant that calls home on a timer draws such a comb, blurred: each
"tooth" is widened by the implant's jitter, and a tooth is missing wherever a callback failed. Dirac also
described a missing state in a full sea as a *hole* that behaves like a particle of its own. Here a hole is a
callback that a learned rhythm should have made and did not.

`megalodon rhythm check` reads outbound contact starts (TCP SYN without ACK, flagless flow records, and UDP
packets, merged when they fall within a few seconds of each other) from the audit store or from JSON lines /
Zeek conn.log files, groups them by internal source, destination and port, and fits a comb to the gaps:

* each gap is assigned to the nearest whole number of periods (one, or several when callbacks were missed);
* a gap is on the comb when gap / multiple lies inside the tooth around the period. The tooth is as wide as
  a timer whose sleep is shortened by up to ``max_jitter`` (50% by default) would make it;
* a fit needs ``min_teeth`` gaps on the comb, ``inlier_share`` of all gaps on it, and three in four of them single
  periods (one missed callback per gap at most by default), so half or double the true period does not fit.

It reports:

* ``BEACON_COMB`` (MEDIUM): a regular rhythm from an internal host to a public address that is not on the
  expected-rhythms list. ``interval_rule_sees`` says whether the live ``BEACONING`` rule would also see it
  (it needs the last nine starts within 10% of their median gap, at most an hour apart), and
  ``why_interval_rule_misses`` says what this fit tolerated that the rule does not: jitter, missed
  callbacks or a long period.
* ``RHYTHM_SILENT`` (MEDIUM for an expected rhythm, LOW otherwise): a fitted rhythm whose next
  ``silent_teeth`` callbacks are missing at the time the check is read for. An expected rhythm that goes quiet
  (a log shipper, time sync, an update check, a monitoring agent) is how telemetry being switched off
  looks from the network (ATT&CK T1685).

Holes inside the record (missed callbacks) are counted and drawn, not reported as findings.

Limits: a regular rhythm is not malicious by itself; browsers, chat clients, time sync and update checkers
keep rhythms too, which is why the expected-rhythms list exists. Contact starts are read from whatever the
store or file holds, so a capture gap looks like a hole; ``as_of`` defaults to the newest record read so a
file is never judged against the wall clock. Destinations behind one shared address (a CDN) mix rhythms
together. Nothing is sent, blocked or changed. The HTML view is a static file with no script.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from functools import cached_property
from datetime import datetime, timezone
import html
import ipaddress
import json
import math
from pathlib import Path
import statistics

from .threat_detector import internal_networks as _parse_internal, is_internal, is_public

SCHEMA = 'megalodon-rhythm-v1'
MAX_RECORDS = 2_000_000
MAX_PAIRS = 50_000
MAX_STARTS_PER_PAIR = 20_000
MAX_CANDIDATES = 256
MAX_EXPECTED = 4096
MAX_LINE_BYTES = 64 * 1024
TECHNIQUES = {'BEACON_COMB': 'T1071', 'RHYTHM_SILENT': 'T1685'}
# What each finding means, for `megalodon report`.
RULES = {
    'BEACON_COMB': 'A machine here contacts one public address on a steady rhythm, as remote-control malware '
                   'calling home does, though updates and keep-alives do too.',
    'RHYTHM_SILENT': 'A contact that kept a steady rhythm has stopped: a log shipper, time sync or other '
                     'expected callback may have been switched off.',
}
# Known rhythms the scheduled check reads when it is given no --expected file.
DEFAULT_EXPECTED = '~/.config/megalodon/expected-rhythms.txt'
# Interval rule defaults in megalodon/threat_detector.py (ThreatDetectionSettings).
INTERVAL_RULE = dict(min_intervals=8, min_interval_seconds=5, max_interval_seconds=3600, jitter_percent=10)


class RhythmError(ValueError):
    pass


@dataclass(frozen=True)
class Settings:
    min_teeth: int = 8
    max_jitter: float = 0.5
    min_period_seconds: float = 10.0
    max_period_seconds: float = 86_400.0
    merge_seconds: float = 5.0
    max_multiple: int = 2
    inlier_share: float = 0.8
    single_share: float = 0.75
    silent_teeth: int = 3
    # The owner's own networks outside private space (threat_detection.internal_networks).
    internal_networks: tuple = ()

    def __post_init__(self):
        checks = ((self.min_teeth, 3, 10_000), (self.max_jitter, 0.0, 0.9), (self.min_period_seconds, 1, 86_400),
                  (self.max_period_seconds, 1, 30 * 86_400), (self.merge_seconds, 0, 3600),
                  (self.max_multiple, 1, 16), (self.inlier_share, 0.5, 1.0), (self.single_share, 0.5, 1.0),
                  (self.silent_teeth, 1, 1000))
        for value, low, high in checks:
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
                raise RhythmError(f'setting out of range: {value!r}')
        if self.min_period_seconds > self.max_period_seconds:
            raise RhythmError('min_period_seconds must not exceed max_period_seconds')
        try:
            networks = _parse_internal(tuple(str(n) for n in self.internal_networks))
        except (TypeError, ValueError) as exc:
            raise RhythmError(str(exc)) from None
        object.__setattr__(self, 'internal_networks', tuple(str(n) for n in networks))

    @cached_property
    def networks(self) -> tuple:
        """internal_networks parsed, for is_internal and is_public."""
        return _parse_internal(self.internal_networks)

    @property
    def half_width(self) -> float:
        """Relative half-width of a tooth, centred on the period.

        A timer that sleeps S shortened by up to j*S gives gaps in [S(1-j), S]; centred on S(1-j/2) that is a
        half-width of (j/2) / (1 - j/2) of the centre. The floor keeps a perfect timer's tooth usable."""
        return max(0.05, (self.max_jitter / 2) / (1 - self.max_jitter / 2))


# ----------------------------------------------------------------------------- input

def _epoch(value) -> float:
    if isinstance(value, bool):
        raise RhythmError('invalid time')
    if isinstance(value, (int, float)):
        number = float(value)
    elif isinstance(value, str):
        text = value.strip()
        try:
            number = float(text)
        except ValueError:
            try:
                parsed = datetime.fromisoformat(text.replace('Z', '+00:00'))
            except ValueError:
                raise RhythmError('invalid time') from None
            if parsed.tzinfo is None:
                raise RhythmError('time without a zone') from None
            number = parsed.timestamp()
    else:
        raise RhythmError('invalid time')
    if not math.isfinite(number) or not 0 <= number < 2**40:
        raise RhythmError('invalid time')
    return number


def _address(value) -> str:
    if not isinstance(value, str) or len(value) > 64:
        raise RhythmError('invalid address')
    try:
        parsed = ipaddress.ip_address(value.strip())
    except ValueError:
        raise RhythmError('invalid address') from None
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    return str(parsed)


def _port(value) -> int:
    if isinstance(value, bool):
        raise RhythmError('invalid port')
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise RhythmError('invalid port') from None
    if not 0 <= number <= 65535:
        raise RhythmError('invalid port')
    return number


def is_contact_start(protocol: str, flags) -> bool:
    """TCP SYN without ACK or a flagless flow record (the interval rule's test), or any UDP packet."""
    protocol = (protocol or '').upper()
    if protocol == 'UDP':
        return True
    if protocol != 'TCP':
        return False
    if isinstance(flags, str):
        flags = {part for part in flags.replace(',', ' ').replace('|', ' ').upper().split() if part}
    elif flags is None:
        flags = ()
    elif not isinstance(flags, (list, tuple, set, frozenset)) or not all(isinstance(f, str) for f in flags):
        raise RhythmError('invalid flags')
    flags = {f.upper() for f in flags}
    return not flags or ('SYN' in flags and 'ACK' not in flags)


def record(time, src, dst, port, protocol='TCP', flags=()) -> tuple | None:
    """One contact start as (epoch seconds, source, destination, port, protocol), or None when not a start."""
    protocol = str(protocol or 'TCP').upper()
    if not is_contact_start(protocol, flags):
        return None
    return (_epoch(time), _address(src), _address(dst), _port(port), protocol)


def _json_record(item: dict) -> tuple:
    def pick(*names):
        for name in names:
            if name in item:
                return item[name]
        raise RhythmError(f'missing field {names[0]}')
    flags = item.get('tcp_flags', item.get('flags', ()))
    if 'history' in item and 'tcp_flags' not in item and 'flags' not in item:
        flags = ()  # A Zeek conn record is one connection: treat it as one start.
    time = _epoch(pick('time', 'ts', 'observed_at'))
    src, dst = _address(pick('src', 'src_ip', 'id.orig_h')), _address(pick('dst', 'dst_ip', 'id.resp_h'))
    port = _port(pick('port', 'dst_port', 'id.resp_p'))
    # Every valid record, start or not, shows the record reaches this time.
    return record(time, src, dst, port, item.get('protocol', item.get('proto', 'TCP')), flags), time


def read_file(path: Path) -> tuple[list[tuple], int, float | None]:
    """Read JSON lines (time, src, dst, port, protocol, flags) or a Zeek conn.log (TSV or JSON).

    Returns the contact starts, the number of lines skipped as malformed, and the newest valid record's time
    (start or not), which is how far the file's record reaches."""
    records, skipped, fields, newest = [], 0, None, None
    with open(path, 'rb') as handle:
        for raw in handle:
            if len(raw) > MAX_LINE_BYTES:
                skipped += 1
                continue
            line = raw.decode('utf-8', 'replace').rstrip('\r\n')
            if not line.strip():
                continue
            if line.startswith('#'):
                if line.startswith('#fields'):
                    fields = line.split('\t')[1:]
                continue
            try:
                if fields is not None:
                    item = dict(zip(fields, line.split('\t'), strict=False))
                    item = {k: v for k, v in item.items() if v not in ('-', '(empty)')}
                    item.setdefault('history', '')
                else:
                    item = json.loads(line)
                    if not isinstance(item, dict):
                        raise RhythmError('not an object')
                start, start_time = _json_record(item)
            except (RhythmError, ValueError, TypeError, RecursionError):
                skipped += 1
                continue
            newest = start_time if newest is None else max(newest, start_time)
            if start is not None:
                records.append(start)
                if len(records) > MAX_RECORDS:
                    raise RhythmError(f'more than {MAX_RECORDS} contact starts in one check')
    return records, skipped, newest


def read_expected(path: Path) -> list[dict]:
    """Expected rhythms, one per line: ADDRESS[/PREFIX][:PORT] [label]. IPv6 with a port: [ADDR]:PORT."""
    entries = []
    for number, raw in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        target, _, label = line.partition(' ')
        port = None
        if target.startswith('['):
            address, _, rest = target[1:].partition(']')
            if rest.startswith(':'):
                port = rest[1:]
        elif target.count(':') == 1:
            address, port = target.split(':')
        else:
            address = target
        try:
            network = ipaddress.ip_network(address, strict=False)
            entries.append(dict(network=network, port=None if port in (None, '', '*') else _port(port),
                                label=label.strip()[:80] or str(network)))
        except (ValueError, RhythmError):
            raise RhythmError(f'line {number}: expected ADDRESS[/PREFIX][:PORT] [label]') from None
        if len(entries) > MAX_EXPECTED:
            raise RhythmError(f'more than {MAX_EXPECTED} expected rhythms')
    return entries


def _expected_label(expected: list[dict], dst: str, port: int) -> str | None:
    address = ipaddress.ip_address(dst)
    for entry in expected:
        if address.version == entry['network'].version and address in entry['network'] \
                and entry['port'] in (None, port):
            return entry['label']
    return None


# ----------------------------------------------------------------------------- the comb fit

def starts_by_pair(records, settings: Settings) -> tuple[dict, dict, int]:
    """Group starts from internal sources by (source, destination, port); merge retransmits and parallel sockets.

    Also returns each group's TCP start times alone, which are all the live BEACONING rule counts."""
    pairs: dict[tuple, list[float]] = {}
    tcp: dict[tuple, list[float]] = {}
    dropped = 0
    for time, src, dst, port, protocol in sorted(records, key=lambda r: r[0]):
        if not is_internal(src, settings.networks) or src == dst:
            continue
        key = (src, dst, port)
        starts = pairs.get(key)
        if starts is None:
            if len(pairs) >= MAX_PAIRS:
                dropped += 1
                continue
            starts = pairs[key] = []
        if protocol == 'TCP':
            times = tcp.setdefault(key, [])
            if len(times) >= MAX_STARTS_PER_PAIR:
                times.pop(0)
            times.append(time)
        if starts and time - starts[-1] < settings.merge_seconds:
            continue
        if len(starts) >= MAX_STARTS_PER_PAIR:
            starts.pop(0)
        starts.append(time)
    return pairs, tcp, dropped


def _classify(gaps, period, settings):
    half = settings.half_width
    rows = []
    for gap in gaps:
        multiple = max(1, round(gap / period))
        on = multiple <= settings.max_multiple and abs(gap / multiple - period) <= half * period
        rows.append((gap, multiple, on))
    return rows


def _candidates(gaps, settings):
    usable = sorted(g for g in gaps if settings.min_period_seconds * (1 - settings.half_width)
                    <= g <= settings.max_period_seconds * (1 + settings.half_width))
    if len(usable) <= MAX_CANDIDATES:
        return sorted(set(usable))
    step = (len(usable) - 1) / (MAX_CANDIDATES - 1)
    return sorted({usable[round(i * step)] for i in range(MAX_CANDIDATES)})


def fit(times: list[float], settings: Settings = Settings()) -> dict | None:
    """Fit a blurred Dirac comb to ascending start times; None when no comb fits."""
    gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
    if len(gaps) < settings.min_teeth:
        return None
    best = None
    for candidate in _candidates(gaps, settings):
        period = candidate
        for _ in range(3):  # Re-centre the tooth on the fitted period.
            rows = _classify(gaps, period, settings)
            on = [g / m for g, m, ok in rows if ok]
            if not on:
                break
            period = statistics.median(on)
        rows = _classify(gaps, period, settings)
        inliers = [(g, m) for g, m, ok in rows if ok]
        singles = sum(1 for _, m in inliers if m == 1)
        if not inliers or singles < settings.single_share * len(inliers):
            continue
        if not settings.min_period_seconds <= period <= settings.max_period_seconds:
            continue  # An inadmissible period must not hide an admissible one.
        score = (len(inliers), singles, -abs(period - candidate))
        if best is None or score > best[0]:
            best = (score, period, rows)
    if best is None:
        return None
    _, period, rows = best
    inliers = [(g, m) for g, m, ok in rows if ok]
    if not settings.min_period_seconds <= period <= settings.max_period_seconds:
        return None
    if len(inliers) < settings.min_teeth or len(inliers) < settings.inlier_share * len(gaps):
        return None
    per_tooth = sorted(g / m for g, m in inliers)
    spread = statistics.pstdev(per_tooth) / period if len(per_tooth) > 1 else 0.0
    shortest, longest = per_tooth[0], per_tooth[-1]
    missed = sum(m - 1 for _, m in inliers)
    holes = []
    for (gap, multiple, ok), start in zip(rows, times, strict=False):
        if ok and multiple > 1:
            step = gap / multiple
            holes.extend(start + step * k for k in range(1, multiple))
    return dict(
        period_seconds=round(period, 3),
        teeth=len(inliers) + 1,
        gaps=len(gaps),
        on_comb_share=round(len(inliers) / len(gaps), 3),
        regularity=round(max(0.0, 1 - spread), 3),
        jitter_estimate=round((longest - shortest) / longest, 3) if longest else 0.0,
        missed_callbacks=missed,
        holes=[round(h, 3) for h in holes],
        tooth_shape=_tooth_shape(per_tooth, period, settings),
        gaps_on_comb=[[round(g, 3), m, ok] for g, m, ok in rows],
    )


def _tooth_shape(per_tooth, period, settings, bins=12):
    """How gaps fill the tooth: a flat histogram with a hard edge is what a uniform sleep jitter draws."""
    half = settings.half_width
    low, high = period * (1 - half), period * (1 + half)
    counts = [0] * bins
    for value in per_tooth:
        index = min(bins - 1, max(0, int((value - low) / (high - low) * bins)))
        counts[index] += 1
    return counts


def interval_rule_sees(times: list[float]) -> bool:
    """Whether the live BEACONING rule (defaults) would fire on this start sequence at some point."""
    window, kept = [], []
    for time in times:
        if kept and time - kept[-1] < INTERVAL_RULE['min_interval_seconds']:
            continue
        kept.append(time)
        window.append(time)
        window = window[-(INTERVAL_RULE['min_intervals'] + 1):]
        if len(window) <= INTERVAL_RULE['min_intervals']:
            continue
        gaps = sorted(b - a for a, b in zip(window, window[1:], strict=False))
        median = gaps[(len(gaps) - 1) // 2]
        if median > INTERVAL_RULE['max_interval_seconds']:
            continue
        deviation = max(abs(gaps[0] - median), abs(gaps[-1] - median))
        if deviation * 100 <= INTERVAL_RULE['jitter_percent'] * median:
            return True
    return False


def _misses(comb: dict) -> list[str]:
    reasons = []
    if comb['period_seconds'] > INTERVAL_RULE['max_interval_seconds']:
        reasons.append('period over one hour')
    if comb['jitter_estimate'] * 100 > INTERVAL_RULE['jitter_percent'] * 2:
        reasons.append(f"jitter about {round(comb['jitter_estimate'] * 100)}%")
    if comb['missed_callbacks']:
        reasons.append(f"{comb['missed_callbacks']} missed callback(s)")
    return reasons or ['no gap of nine consecutive starts stayed within 10% of its median']


def silent_teeth(last: float, as_of: float, period: float, settings: Settings) -> int:
    """Callbacks overdue at `as_of`: the next one is late only once it has left its tooth."""
    elapsed = (as_of - last) / period
    if elapsed <= 1 + settings.half_width:
        return 0
    return max(1, math.floor(elapsed - settings.half_width))


def check(records, *, expected=(), as_of: float | None = None, settings: Settings = Settings(),
          skipped: int = 0, source: str = 'file') -> dict:
    expected = list(expected)
    pairs, tcp, dropped = starts_by_pair(records, settings)
    newest = max((r[0] for r in records), default=None)
    if as_of is None:
        as_of = newest
    rhythms, findings = [], []
    for (src, dst, port), times in pairs.items():
        comb = fit(times, settings)
        if comb is None:
            continue
        label = _expected_label(expected, dst, port)
        public = is_public(dst, settings.networks)
        missing = silent_teeth(times[-1], as_of, comb['period_seconds'], settings) if as_of is not None else 0
        sees = interval_rule_sees(tcp.get((src, dst, port), []))
        rhythm = dict(src=src, dst=dst, port=port, expected=label, public=public,
                      first=times[0], last=times[-1], starts=[round(t, 3) for t in times[-400:]],
                      starts_total=len(times), overdue_callbacks=missing,
                      interval_rule_sees=sees, **comb)
        kind = 'expected' if label else ('beacon' if public else 'internal')
        rhythm['kind'] = kind
        if kind == 'beacon':
            text = (f"{comb['teeth']} contacts from {src} to {dst}:{port} keep a "
                    f"~{_duration(comb['period_seconds'])} rhythm "
                    f"({round(comb['on_comb_share'] * 100)}% of gaps on the comb)")
            finding = dict(rule_id='BEACON_COMB', severity='MEDIUM', technique=TECHNIQUES['BEACON_COMB'],
                           techniques=[TECHNIQUES['BEACON_COMB']], src=src, dst=dst, port=port,
                           location=f'{src} -> {dst}:{port}', summary=text, interval_rule_sees=sees)
            if not sees:
                finding['why_interval_rule_misses'] = _misses(comb)
            findings.append(finding)
        if missing >= settings.silent_teeth:
            name = f" ({label})" if label else ''
            findings.append(dict(
                rule_id='RHYTHM_SILENT', severity='MEDIUM' if label else 'LOW',
                technique=TECHNIQUES['RHYTHM_SILENT'], techniques=[TECHNIQUES['RHYTHM_SILENT']],
                src=src, dst=dst, port=port, location=f'{src} -> {dst}:{port}',
                summary=(f"the ~{_duration(comb['period_seconds'])} rhythm from {src} to {dst}:{port}{name} "
                         f"has missed {missing} callbacks since {_utc(times[-1])}"),
                overdue_callbacks=missing, expected=label))
        rhythms.append(rhythm)
    order = {'beacon': 0, 'expected': 1, 'internal': 2}
    rhythms.sort(key=lambda r: (order[r['kind']], r['interval_rule_sees'], -r['teeth']))
    findings.sort(key=lambda f: (f['severity'] != 'MEDIUM', f['rule_id'], f['src'], f['dst'], f['port']))
    gaps = []
    if skipped:
        gaps.append(f'{skipped} malformed input line(s) were skipped.')
    if dropped:
        gaps.append(f'{dropped} start(s) beyond {MAX_PAIRS} source/destination/port groups were not read.')
    if source == 'store-truncated':
        gaps.append('The store held more starts than one check reads; the newest were read.')
    return dict(
        schema=SCHEMA, source=source, as_of=_utc(as_of) if as_of is not None else None,
        settings=asdict(settings), contact_starts=len(records), groups=len(pairs),
        rhythms=rhythms, findings=findings, gaps=gaps,
        limitations=['A regular rhythm is not malicious by itself; list known services as expected rhythms.',
                     'A capture or retention gap looks like missed callbacks.',
                     'Addresses shared by many services (CDNs) mix their rhythms.'],
    )


def _utc(value: float) -> str:
    return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def _duration(seconds: float) -> str:
    if seconds >= 3600:
        return f'{seconds / 3600:.1f} h'
    if seconds >= 60:
        return f'{seconds / 60:.1f} min'
    return f'{seconds:.0f} s'


# ----------------------------------------------------------------------------- the store

# Newest first, so a store with more starts than one check reads keeps the newest ones.
STORE_QUERY = ('SELECT id,observed_at,src_ip,dst_ip,protocol,dst_port,tcp_flags FROM events '
               'WHERE observed_at>=:start AND (observed_at<:before OR (observed_at=:before AND id<:id)) '
               "AND protocol IN ('TCP','UDP') AND dst_port IS NOT NULL ORDER BY observed_at DESC,id DESC LIMIT 5000")


def read_store(store, hours: float, *, now: float | None = None, limit: int = MAX_RECORDS) -> tuple[list, bool]:
    """Contact starts from the audit store's events for the last `hours`, read in bounded pages."""
    from .validation import parse_flags

    now = datetime.now(timezone.utc).timestamp() if now is None else now
    # The store spells UTC as +00:00; compare in the same spelling.
    start = datetime.fromtimestamp(now - hours * 3600, timezone.utc).isoformat()
    # Above any stored spelling of a time and any row id.
    before, last_id, records, truncated = '9999', 2**63 - 1, [], False
    while True:
        rows = store.rhythm_page(STORE_QUERY, dict(start=start, before=before, id=last_id))
        for row in rows:
            try:
                flags = row['tcp_flags'] or ''
                flags = parse_flags(json.loads(flags) if flags.startswith('[') else flags)
                item = record(row['observed_at'], row['src_ip'], row['dst_ip'], row['dst_port'],
                              row['protocol'], flags)
            except (RhythmError, ValueError, TypeError, RecursionError):
                continue
            if item is not None:
                records.append(item)
        if len(records) >= limit:
            truncated = len(rows) == 5000 or len(records) > limit
            records = records[:limit]
            break
        if len(rows) < 5000:
            break
        before, last_id = rows[-1]['observed_at'], rows[-1]['id']
    records.reverse()
    return records, truncated


# ----------------------------------------------------------------------------- the comb strip view

_COLORS = dict(beacon='#e4572e', expected='#4c9f70', internal='#6c8ebf', hole='#d99a00')


def _strip(rhythm: dict, settings: Settings, as_of: float, width=880, height=70) -> str:
    starts = rhythm['starts']
    period = rhythm['period_seconds']
    first = starts[0]
    end = max(as_of, starts[-1])
    # A long silence would squeeze the record to a sliver: show a few overdue teeth, then say how many more.
    shown_overdue = min(rhythm['overdue_callbacks'], 12)
    clipped = rhythm['overdue_callbacks'] > shown_overdue
    view_end = starts[-1] + (shown_overdue + 1.5) * period if clipped else end
    span = max(view_end - first, period)
    x = lambda t: 10 + (t - first) / span * (width - 20)  # noqa: E731
    half = settings.half_width
    color = _COLORS[rhythm['kind']]
    parts = [f'<svg class="strip" viewBox="0 0 {width} {height}" role="img" '
             f'aria-label="{html.escape(_strip_label(rhythm))}">',
             f'<line x1="10" y1="52" x2="{width - 10}" y2="52" stroke="#556" stroke-width="1"/>']
    # Each tooth: the window where the next contact was expected, given the one before.
    for a, b in zip(starts, starts[1:], strict=False):
        multiple = max(1, round((b - a) / period))
        for k in range(1, min(multiple, settings.max_multiple) + 1):
            centre = a + k * (b - a) / multiple if multiple > 1 else a + period
            lo, hi = x(centre - half * period), x(centre + half * period)
            parts.append(f'<rect x="{lo:.1f}" y="22" width="{max(1.0, hi - lo):.1f}" height="30" '
                         f'class="tooth"/>')
    for t in starts:
        parts.append(f'<line x1="{x(t):.1f}" y1="52" x2="{x(t):.1f}" y2="14" stroke="{color}" '
                     f'stroke-width="1.5"/>')
    for t in rhythm['holes']:
        if t >= first:
            parts.append(f'<circle cx="{x(t):.1f}" cy="40" r="4" fill="none" stroke="{_COLORS["hole"]}" '
                         f'stroke-width="1.5"/>')
    for k in range(1, shown_overdue + 1):
        t = starts[-1] + k * period
        if t <= end:
            parts.append(f'<circle cx="{x(t):.1f}" cy="40" r="4" fill="none" stroke="{_COLORS["hole"]}" '
                         f'stroke-width="1.5" stroke-dasharray="2 2"/>')
    if clipped:
        more = rhythm['overdue_callbacks'] - shown_overdue
        parts.append(f'<text x="{width - 10}" y="10" class="axis" text-anchor="end">'
                     f'… {more} more overdue until {html.escape(_utc(end))}</text>')
        right = _utc(view_end)
    else:
        parts.append(f'<line x1="{x(end):.1f}" y1="8" x2="{x(end):.1f}" y2="60" stroke="#aab" '
                     f'stroke-dasharray="3 3"/>')
        right = f'{_utc(end)} (read for)'
    parts.append(f'<text x="10" y="68" class="axis">{html.escape(_utc(first))}</text>')
    parts.append(f'<text x="{width - 10}" y="68" class="axis" text-anchor="end">{html.escape(right)}</text>')
    parts.append('</svg>')
    return ''.join(parts)


def _shape(rhythm: dict, width=150, height=56) -> str:
    counts = rhythm['tooth_shape']
    peak = max(counts) or 1
    bar = width / len(counts)
    color = _COLORS[rhythm['kind']]
    parts = [f'<svg class="shape" viewBox="0 0 {width} {height}" role="img" '
             f'aria-label="How gaps fill the tooth around the period">']
    for i, count in enumerate(counts):
        h = count / peak * (height - 14)
        parts.append(f'<rect x="{i * bar + 1:.1f}" y="{height - 12 - h:.1f}" width="{bar - 2:.1f}" '
                     f'height="{h:.1f}" fill="{color}" fill-opacity="0.8"/>')
    parts.append(f'<line x1="{width / 2}" y1="0" x2="{width / 2}" y2="{height - 12}" stroke="#aab" '
                 f'stroke-dasharray="2 2"/><text x="{width / 2}" y="{height - 1}" class="axis" '
                 f'text-anchor="middle">period</text></svg>')
    return ''.join(parts)


def _strip_label(rhythm: dict) -> str:
    return (f"{rhythm['kind']} rhythm {rhythm['src']} to {rhythm['dst']}:{rhythm['port']}, period "
            f"{_duration(rhythm['period_seconds'])}, {rhythm['teeth']} contacts, "
            f"{rhythm['missed_callbacks']} missed inside the record, {rhythm['overdue_callbacks']} overdue")


def render_html(result: dict, settings: Settings = Settings(), limit: int = 40) -> str:
    as_of = _epoch(result['as_of']) if result['as_of'] else 0.0
    rows = []
    for rhythm in result['rhythms'][:limit]:
        name = {'beacon': 'Unexpected rhythm to a public address', 'expected': 'Expected rhythm',
                'internal': 'Rhythm inside the network'}[rhythm['kind']]
        if rhythm['expected']:
            name += f" ({rhythm['expected']})"
        facts = [f"every ~{_duration(rhythm['period_seconds'])}", f"{rhythm['teeth']} contacts",
                 f"{round(rhythm['on_comb_share'] * 100)}% of gaps on the comb",
                 f"jitter ~{round(rhythm['jitter_estimate'] * 100)}%",
                 f"{rhythm['missed_callbacks']} missed inside the record"]
        if rhythm['overdue_callbacks']:
            facts.append(f"{rhythm['overdue_callbacks']} overdue now")
        if rhythm['kind'] == 'beacon':
            facts.append('interval rule sees it' if rhythm['interval_rule_sees']
                         else 'interval rule misses it')
        rows.append(
            f'<section class="row {rhythm["kind"]}"><h2>{html.escape(name)}: '
            f'{html.escape(rhythm["src"])} → {html.escape(rhythm["dst"])}:{rhythm["port"]}</h2>'
            f'<p>{html.escape(" · ".join(facts))}</p>'
            f'<div class="pair">{_strip(rhythm, settings, as_of)}{_shape(rhythm)}</div></section>')
    findings = ''.join(f'<li><b>{html.escape(f["rule_id"])}</b> ({html.escape(f["severity"])}): '
                       f'{html.escape(f["summary"])}</li>' for f in result['findings'])
    more = len(result['rhythms']) - limit
    return f'''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>MEGALODON rhythm check</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<style>
body{{background:#0d1117;color:#d8dee9;font:14px/1.45 system-ui,sans-serif;margin:24px auto;max-width:1080px}}
h1{{font-size:20px}} h2{{font-size:14px;margin:0 0 2px}} p{{margin:0 0 6px;color:#aab}}
.row{{border-left:3px solid #556;padding:8px 12px;margin:12px 0;background:#131a24}}
.beacon{{border-color:{_COLORS["beacon"]}}} .expected{{border-color:{_COLORS["expected"]}}}
.internal{{border-color:{_COLORS["internal"]}}}
.pair{{display:flex;gap:12px;align-items:flex-end}} .strip{{flex:1;min-width:0}} .shape{{width:150px}}
.axis{{fill:#8890a0;font-size:10px}} .tooth{{fill:#8fa3bf;fill-opacity:0.18}} .key span{{margin-right:16px}}
@media (prefers-color-scheme: light){{body{{background:#fff;color:#1b1f24}} p{{color:#4a5260}} .row{{background:#f4f6f8}}}}
</style></head><body>
<h1>Rhythm check — {len(result["rhythms"])} rhythm(s), {len(result["findings"])} finding(s)</h1>
<p>Read for {html.escape(result["as_of"] or "unknown")} from {result["contact_starts"]} contact starts
in {result["groups"]} source/destination/port groups. Each spike is one contact. Shaded windows are the
comb's teeth: where the next contact was expected. Hollow rings are holes: expected contacts that did not
happen (dashed after the last contact). The small chart shows how gaps fill the tooth; a flat block with hard
edges is what a timer with random sleep jitter draws.</p>
<ul>{findings or "<li>No findings.</li>"}</ul>
{"".join(rows)}
{f"<p>{more} more rhythm(s) are in the JSON output.</p>" if more > 0 else ""}
<p>{html.escape(" ".join(result["limitations"] + result["gaps"]))}</p>
</body></html>
'''
