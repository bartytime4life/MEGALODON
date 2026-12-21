"""Fixed-size trends for one saved report. No second evidence read or live lookup."""
from collections import Counter
from html import escape

from .host_telemetry import APPS, MAX_PROCESSES

BINS = 48
CHANNELS = {
    ('flows', 'suricata-eve'): 'Suricata flows',
    ('findings', 'suricata-eve'): 'Suricata alerts',
    ('flows', 'zeek-conn'): 'Zeek connections',
    ('flows', 'zeek-sample'): 'Zeek samples',
}


def _valid(value, limit):
    return type(value) in (int, float) and 0 <= value <= limit


def _growth(samples, start, end, oldest):
    """Change in used + evicted bytes within contiguous runs of catalog samples."""
    result = [None] * BINS
    if oldest is None:
        return result
    previous = None
    first = None
    interrupted = False
    for point in samples:
        if not (type(point) is list and len(point) == 2
                and type(point[0]) in (float, int) and abs(point[0]) < 1e12
                and type(point[1]) is int and _valid(point[1], 2**63 - 1)):
            return [None] * BINS
        stamp, size = point
        if not max(start, oldest) <= stamp < end:
            continue
        if previous is not None and stamp <= previous:
            return [None] * BINS
        index = min(BINS - 1, int((stamp - start) / (end - start) * BINS))
        if first is None or first[0] != index:
            first = (index, size)
            interrupted = False
        elif stamp - previous > 120 or interrupted:
            interrupted = True
            result[index] = None
        else:
            result[index] = size - first[1]
        previous = stamp
    return result


class ReportHistory:
    """Accumulate known app samples before suite resource bins are compacted."""

    def __init__(self):
        self.rows = [0] * BINS
        self.channels = {name: [0] * BINS for name in CHANNELS.values()}
        self.apps = {}
        self.partial = 0

    def observe(self, index, category, source, data):
        self.rows[index] += 1
        channel = CHANNELS.get((category, source))
        if channel:
            self.channels[channel][index] += 1
        if category != 'resources' or source != 'local host counters':
            return
        coverage = data.get('coverage')
        apps = data.get('apps')
        if (type(coverage) is not dict or coverage.get('processes') != 'complete'
                or type(apps) is not list or len(apps) > len(APPS)):
            self.partial += 1
            return
        ids = [app.get('id') for app in apps if type(app) is dict]
        if (len(ids) != len(apps) or any(type(key) is not str or key not in APPS for key in ids)
                or len(set(ids)) != len(ids)):
            self.partial += 1
            return
        for app in apps:
            if type(app.get('process_count')) is not int or not 1 <= app['process_count'] <= MAX_PROCESSES:
                continue
            key = app['id']
            if key not in self.apps:
                self.apps[key] = [Counter() for _ in range(BINS)]
            bucket = self.apps[key][index]
            for field, limit in (('cpu_percent', 100), ('rss_bytes', 2**63 - 1)):
                reading = app.get(field)
                if _valid(reading, limit) and (field != 'rss_bytes' or type(reading) is int):
                    bucket[field] += reading
                    bucket[field + '_n'] += 1

    def finish(self, samples, start, end, oldest):
        apps = {}
        for key, series in self.apps.items():
            apps[key] = {}
            for field in ('cpu_percent', 'rss_bytes'):
                apps[key][field] = [
                    round(bucket[field] / bucket[field + '_n'], 3) if bucket[field + '_n'] else None
                    for bucket in series
                ]
        return dict(rows=self.rows, channels=self.channels, apps=apps,
                    excluded_app_samples=self.partial, growth=_growth(samples, start, end, oldest))


def _run(series):
    """Longest stretch of intervals without a returned row."""
    longest = length = 0
    for item in series:
        length = 0 if item else length + 1
        longest = max(length, longest)
    return longest


def _track(title, series, metric, summary, interval, *, scale=None, binary=False, signed=False):
    """A zero has a baseline tick. A missing observation has a short dash."""
    maximum = scale or max((abs(n) for n in series if n is not None), default=0) or 1
    marks = []
    baseline = 22 if signed else 42
    for i, n in enumerate(series):
        x = 10 * i
        if n is None or (binary and not n):
            marks.append(f'<path class="gap" d="M{x+1} 24h6"/>')
            continue
        height = 39 if binary else (19 if signed else 39) * abs(n) / maximum
        top = baseline - height if n >= 0 else baseline
        marks.append(f'<rect x="{x}" y="{top:.3f}" width="8" height="{height:.3f}" rx="1"/>'
                     f'<path d="M{x} {baseline+2}h8"/>')
    cells = ''.join(
        f'<li><span>{escape(interval(i))}</span><b>{escape(metric(n)) if n is not None else "—"}</b></li>'
        for i, n in enumerate(series)
    )
    return (
        '<details class="rh-track"><summary><span>' + escape(title) + '</span>'
        '<svg viewBox="0 0 480 48" preserveAspectRatio="none" aria-hidden="true">'
        + ''.join(marks) + '</svg><b>' + escape(summary) + '</b></summary>'
        '<ol aria-label="Interval start and value">' + cells + '</ol></details>'
    )


def _panel(title, hint, body, tone, interval, *, overview=''):
    return (
        f'<section class="rh-panel rh-{tone}"><h3>{title}</h3><p>{hint}</p>{overview}'
        f'<div class="rh-axis"><span>{escape(interval(0))}</span><span>{escape(interval(BINS))}</span></div>'
        + body + '</section>'
    )


def _apps(history, interval, size):
    apps = history['apps']
    rows = []
    for key in APPS:
        if key not in apps:
            continue
        for field, unit, fmt in [('cpu_percent', 'CPU', lambda n: f'{n:g}%'), ('rss_bytes', 'RAM', size)]:
            series = apps[key][field]
            known = [n for n in series if n is not None]
            if not known:
                continue
            label = f'{len(known)}/48 · peak {fmt(max(known))}'
            rows.append(_track(f'{APPS[key][0]} · {unit}', series, fmt, label, interval))
    hint = ('Interval means while a process was present. Each row scales to its own peak. '
            'CPU uses whole-PC capacity. Resident memory can include shared pages.')
    if history['excluded_app_samples']:
        hint += f" Excluded {history['excluded_app_samples']:,} incomplete or invalid app samples."
    return _panel('Application resource trends', hint,
                  ''.join(rows) or '<p>No eligible per-app readings were retained.</p>', 'apps', interval)


def _storage(value, history, interval, size):
    storage = value.get('storage', {})
    used = storage.get('used_bytes')
    cap = (storage.get('policy') or {}).get('cap_bytes')
    usage = ''
    if _valid(used, 2**63 - 1) and _valid(cap, 2**63 - 1) and cap:
        usage = f'At report generation, {size(used)} of {size(cap)} was in use. '
    rows = history['rows']
    body = _track('Retained rows', rows, lambda n: f'{n:,}', f'{sum(rows):,} rows', interval)
    changes = history['growth']
    known = [n for n in changes if n is not None]
    if known:
        def delta(n):
            return ('−' if n < 0 else '+' if n else '') + size(abs(n))
        body += _track('Adjusted growth', changes, delta, f'{len(known)}/48 measured', interval, signed=True)
        body += ('<p>Growth compares the first and last space readings within each interval, adding back '
                 'reclaimed bytes. Below the center means a decrease. Intervals need two readings and no '
                 'sample gap over two minutes. Storage samples cover at most the latest 1,441 readings.</p>')
    else:
        body += '<p>Too few consecutive space readings to show growth for this period.</p>'
    return _panel('Storage history', usage + 'One retained row may summarize many events.', body, 'storage', interval)


def _overlap(channels, interval, *, complete=True):
    """Each channel contributes at most one presence per interval, regardless of volume."""
    counts = [sum(bool(channels[name][i]) for name in CHANNELS.values()) for i in range(BINS)]
    shared = sum(n >= 2 for n in counts)
    empty = counts.count(0)
    longest = _run(counts)
    if longest:
        first = next(i for i in range(BINS) if not any(counts[i:i + longest]))
        window = f'{escape(interval(first))} → {escape(interval(first + longest))}'
        label = 'Longest gap (first tie)' if _run(counts[first + longest:]) == longest else 'Longest gap'
        note = f'{label} · {longest} interval{"s" if longest != 1 else ""} · {window}'
        if complete and empty < BINS and not counts[-1]:
            tail = next(i for i, n in enumerate(reversed(counts)) if n)
            if first + longest == BINS:
                note += ' · This gap reaches the end of the report.'
            else:
                note += f' · No channel returned rows from {escape(interval(BINS - tail))} to the end of the report.'
            note += ' Check collection and retention for that period.'
    else:
        note = 'At least one channel returned rows in each interval.'
    stats = ((BINS - empty, 'At least one'), (shared, 'Two or more'), (empty, 'No rows'))
    summary = ''.join(f'<div><dt>{caption}</dt><dd>{n}<small> / {BINS}</small></dd></div>'
                      for n, caption in stats)
    return (
        '<dl class="rh-overlap">' + summary + '</dl>'
        '<p class="rh-window">' + note + '</p>'
    ), _track('Channels with rows', counts, lambda n: f'{n} of 4 channels',
              'Scale · 0 to 4', interval, scale=len(CHANNELS))


def _sensors(history, interval, *, complete=True):
    summary, track = _overlap(history['channels'], interval, complete=complete)
    half = BINS // 2
    comparison = (f'Compare intervals with rows in the first and second halves ({half} each). '
                  f'The second half starts at {escape(interval(half))}. '
                  if complete else 'Incomplete totals prevent a comparison between halves. ')
    rows = [track]
    for name in CHANNELS.values():
        series = history['channels'][name]
        present = sum(bool(n) for n in series)
        label = f'{present}/48 · longest gap {_run(series)}' if present else '0/48 · no rows'
        if complete and present:
            first = sum(bool(n) for n in series[:half])
            label += f' · First {first}/{half} · Second {present - first}/{half}'
        rows.append(_track(name, series, lambda n: f'{n:,} rows' if n else 'No rows',
                           label, interval, binary=True))
    return _panel('Sensor coverage gaps',
                  comparison + 'Bars count distinct channels per interval. '
                  'Quiet periods, disabled feeds, and missing evidence can look alike. Alerts alone cannot prove uptime.',
                  ''.join(rows), 'sensors', interval, overview=summary)


def _ai(value, interval, index):
    states = ('observed', 'awaiting_confirmation', 'failed', 'applied', 'other')
    series = {state: [0] * BINS for state in states}
    for item in value['responses']:
        if item['source'] == 'qwen':
            state = item['state'] if item['state'] in states else 'other'
            series[state][index(item['observed_at'])] += 1
    rows = []
    peak = max(map(max, series.values()))
    for state, values in series.items():
        if any(values):
            rows.append(_track(state.replace('_', ' ').capitalize(), values, lambda n: f'{n:,}',
                               f'{sum(values):,} recorded', interval, scale=peak))
    hint = ('Saved Qwen tool receipt states by time, on a shared scale. These exclude initial attempts, '
            'defense receipts and untimed role decisions. A label cannot verify a host change.')
    if value['coverage'].get('response_details_truncated'):
        hint += ' Some receipt details are missing.'
    return _panel('AI tool history', hint, ''.join(rows) or '<p>No Qwen tool outcomes in the retained details.</p>',
                  'ai', interval)


def briefing(value, interval, size, epoch, priority_labels):
    history = value.get('report_history')
    if not history:
        return ''  # Earlier reports have no interval-level coverage or app evidence.
    start, end = epoch(value['start']), epoch(value['end'])
    marks = [interval(i) for i in range(BINS + 1)]
    if len(set(marks)) < len(marks):
        marks = [f'{label} · {i + 1}/48' if i < BINS else label + ' · end' for i, label in enumerate(marks)]

    def index(stamp):
        return max(0, min(BINS - 1, int((epoch(stamp) - start) / (end - start) * BINS)))

    minutes = (end - start) / (60 * BINS)
    duration = f'{minutes:g} min' if minutes >= 1 else f'{minutes * 60:g} sec'
    title = 'Daily executive briefing' if history['daily'] else 'Executive briefing'
    priority = sum(n for k, n in value['finding_severities'].items() if k in priority_labels)
    channels = sum(any(series) for series in history['channels'].values())
    receipts = sum(row['source'] == 'qwen' for row in value['responses'])
    measured = sum(any(n is not None for n in a['cpu_percent'] + a['rss_bytes'])
                   for a in history['apps'].values())
    if not value['coverage']['aggregation_complete']:
        lead = 'Incomplete totals. Check the coverage notes before comparing activity.'
    elif not any(history['rows']):
        lead = 'No matching records. Check the dates and retained history before drawing conclusions.'
    elif priority:
        lead = 'Start with the high-priority findings. Check each source and time against expected activity.'
    elif not channels:
        lead = 'No sensor rows returned for the four channels. Check collection and retention before interpreting the totals.'
    else:
        lead = 'Review gaps in the sensor records. A quiet interval cannot establish continuous coverage.'
    cards = [('High-priority labels', f'{priority:,}'), ('Channels with rows', f'{channels} / 4'),
             ('Apps with readings', str(measured)), ('Saved Qwen outcomes', f'{receipts:,}')]
    tiles = ''.join(f'<div><dt>{label}</dt><dd>{count}</dd></div>' for label, count in cards)
    stamp = marks.__getitem__
    return (
        f'<section class="rh"><h2>{title}</h2><p class="rh-lead">{lead}</p><dl class="rh-facts">{tiles}</dl>'
        f'<p class="rh-key">Partial coverage · 48 intervals of {duration} each, earliest first. Select a row for values. '
        'A tick marks a measurement, including zero. A dash means no reading.</p>'
        + _sensors(history, stamp, complete=value['coverage']['aggregation_complete'] is True)
        + _apps(history, stamp, size)
        + _storage(value, history, stamp, size) + _ai(value, stamp, index) + '</section>'
    )


HISTORY_CSS = """
.rh{font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.rh-lead{padding:10px 14px;background:#11313a;border-left:3px solid var(--cyan);max-width:none}
.rh-facts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
.rh-facts div,.rh-panel{background:#0d222d;border:1px solid var(--line);border-radius:14px;padding:15px}
.rh-facts dt,.rh-key,.rh-panel p,.rh-axis{font-size:13px;color:var(--muted)}
.rh-facts dd{margin:3px 0 0;font-size:22px;font-weight:bold;color:var(--cyan)}
.rh-facts div:first-child dd{color:var(--gold)}
.rh-panel{--accent:var(--cyan);margin:12px 0;container-type:inline-size}
.rh-panel h3{margin:0;font-size:18px}.rh-panel p{max-width:none;margin:5px 0 10px}
.rh-overlap{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));margin:16px 0 0;
 background:linear-gradient(112deg,#133941,#15283c 62%,#2b2b32);border-radius:10px 10px 0 0}
.rh-overlap div{padding:12px clamp(6px,2cqi,22px);border-top:3px solid currentColor;color:var(--cyan)}
.rh-overlap div:nth-child(2),.rh-sensors details:first-of-type{color:#acbeff;--accent:#acbeff}
.rh-overlap div:last-child{color:var(--gold)}
.rh-overlap dt{min-height:2.6em;font-size:13px;color:var(--ink)}
.rh-overlap dd{margin:4px 0 0;font-size:clamp(20px,4cqi,30px);font-weight:700;line-height:1.2}
.rh-overlap small{font-size:12px;font-weight:400;color:var(--muted)}
.rh-panel .rh-window{margin:0 0 16px;background:#091c27;padding:10px 14px;
 border-radius:0 0 10px 10px;color:var(--ink)}
.rh-sensors details:first-of-type summary svg{height:48px}
.rh-sensors details+details{border-top:1px solid var(--line)}
@media print{
 .rh-overlap,.rh-panel .rh-window{background:white;break-inside:avoid}
 .rh-overlap div:nth-child(2),.rh-sensors details:first-of-type{color:var(--ink);--accent:var(--ink)}
}
.rh-apps{--accent:#acbeff}.rh-storage{--accent:#f0c575}.rh-ai{--accent:#ddbafa}
.rh-axis{display:flex;justify-content:space-between;gap:8px;font-size:12px}
.rh-axis span:last-child{text-align:right}
@container(min-width:721px){.rh-axis{margin-inline:calc(25% + 7px)}}
.rh-track{margin-top:3px}
.rh-track summary{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,2fr) minmax(0,1fr);
 gap:6px 14px;align-items:center;min-height:54px;font-size:14px}
.rh-track summary::-webkit-details-marker{display:none}
.rh-track summary span:before{content:'+';margin-right:8px;color:var(--accent)}
.rh-track[open] summary span:before{content:'−'}
.rh-track summary:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.rh-track summary b{text-align:right;font-size:13px;color:var(--accent)}
.rh-track summary svg{height:48px;width:100%;fill:var(--accent);background:#081b26}
.rh-sensors summary svg{height:25px}.rh-track path{stroke:var(--accent);stroke-width:2}
.rh-track path.gap{stroke:#92a9b7;stroke-width:3}
.rh-track ol{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(230px,100%),1fr));gap:2px 20px;padding:0}
.rh-track li{display:flex;justify-content:space-between;gap:8px;margin:0;font-size:12px;
 color:var(--muted);border-bottom:1px solid var(--line);padding:5px 0}
.rh-track li b{text-align:right;color:var(--ink)}
@container(max-width:720px){
 .rh-track summary{grid-template-columns:repeat(2,minmax(0,1fr));gap:6px}
 .rh-track summary svg{grid-column:1/-1;grid-row:2}
}
@media(max-width:680px){
 .rh-facts{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}.rh-facts div,.rh-panel{padding:10px}
}
@media print{
 .rh-lead,.rh-facts div,.rh-panel,.rh-track summary svg{background:white}
 .rh-panel{--accent:var(--cyan);padding:8px}.rh-track summary{display:grid!important;break-inside:avoid;
 font-size:11px;min-height:0;padding:5px 0}.rh-track summary svg{height:29px}
 .rh-track summary span:before{content:none!important}.rh-track:not([open]) ol,.rh-key{display:none!important}
 .rh-panel h3,.rh-panel p,.rh-axis{break-after:avoid}
}
@media(forced-colors:active){.rh-track summary svg{fill:CanvasText}.rh-track path{stroke:CanvasText}}
"""
