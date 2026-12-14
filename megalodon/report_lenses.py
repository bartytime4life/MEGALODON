"""Script-free report navigation. Only use aggregates already in the selected report."""

import html
import math


PRIORITY_LABELS = frozenset({'MEGALODON / HIGH', 'MEGALODON / CRITICAL', 'suricata-eve / 1'})


def _choice(group, i, label, *, selected=False):
    identity = f'{group}-{i}'
    return (
        f'<input class="choice" type="radio" name="{group}" id="{identity}"'
        + (' checked' if selected else '')
        + f'><label for="{identity}">{label}</label>'
    )


def _orbit(size):
    # These are guide lines for a count display, not links inferred between hosts.
    grid = ['<circle cx="160" cy="160" r="146"/>']
    for r in (48, 96):
        grid.append(f'<ellipse cx="160" cy="160" rx="{r}" ry="146"/>')
        grid.append(f'<ellipse cx="160" cy="160" rx="146" ry="{r}"/>')
    for i in range(size):
        x, y = (320 if i % 2 else 0), 40 + 80 * (i // 2)
        mid = 240 if x else 80
        grid.append(f'<path d="M{x} {y} Q{mid} {y} 160 160"/>')
    return (
        '<svg class="orbit" preserveAspectRatio="none" aria-hidden="true" viewBox="0 0 320 320">'
        + ''.join(grid)
        + '<circle class="ticks" cx="160" cy="160" r="124" stroke-dasharray="2 6"/>'
        + '<circle cx="160" cy="160" r="108"/></svg>'
    )


def _address_pairs(endpoints):
    omitted = {'Other / grouping limit', 'Unknown', 'Unavailable', ''}
    return sorted(((key, n) for key, n in endpoints.items() if key not in omitted and n > 0),
                  key=lambda pair: -pair[1])[:8]


def _addresses(pairs, findings, truncated):
    if not pairs:
        return '<p class="notice">No address counts were retained. Missing records do not establish inactivity.</p>'
    parts = ['<div class="address-map" role="group" aria-label="Address appearances">', _orbit(len(pairs))]
    for i, (raw_name, count) in enumerate(pairs):
        # One mention per retained finding, even when both ends have the same label.
        matches = sum(raw_name in (r.get('src_ip'), r.get('dst_ip')) for r in findings)
        mention = '1 saved finding mentions' if matches == 1 else f'{matches:,} saved findings mention'
        note = 'Some finding details are missing.' if truncated else 'A match does not establish device identity.'
        name = html.escape(raw_name)
        parts.append(_choice('place', i, f'<bdi>{name}</bdi><small>{count:,}</small>', selected=i == 0))
        parts.append(
            f'<div class="address-value"><bdi>{name}</bdi><strong>{count:,}</strong>'
            + ('appearance' if count == 1 else 'appearances') + '</div>'
            + f'<p class="mentions" role="status">{mention} this address. {note}</p>'
        )
    parts.append('</div><p class="caption">Top address counts, not links between devices. '
                 'Both ends of a packet count.</p>')
    return ''.join(parts)


def _levels(rows, field):
    """Indexes shared by the comparison and resource plots. Zero is a reading."""
    levels = {}
    for row in rows:
        i, n = row.get('bin'), row.get(field)
        if (type(i) is int and 0 <= i < 48 and type(n) in (int, float)
                and 0 <= n <= 100 and math.isfinite(n)):
            levels[i] = n
    return levels


def _peak(timeline, levels, interval):
    """A shared time interval is not evidence that one measurement caused another."""
    peak = max(timeline)
    i = timeline.index(peak)
    when = html.escape(interval(i))
    label = 'First tied peak' if timeline.count(peak) > 1 else 'Peak'
    cpu = f'{levels[i]:.1f}% average PC CPU' if i in levels else 'No PC CPU reading'
    return (f'{label} · {when} · {peak:,} packet record{"s" if peak != 1 else ""}'
            f' · {cpu} in that interval.')


def _time_label(mark, include_day):
    # Keep the full date and time zone in the accessible label.
    if ' · ' in mark:
        return html.escape(mark.rsplit(' · ', 1)[1])
    day, _, rest = mark.partition(', ')
    clock = html.escape(rest.split(' ', 1)[0])
    if not rest:
        return html.escape(day)
    return f'{html.escape(day)}<br>{clock}' if include_day else clock


def _window_change(groups, i, levels):
    covered = sum(j in levels for j in range(i*6, i*6+6))
    if not groups[i]:
        comparison = 'No packet records in this window.'
    elif not i or not groups[i-1]:
        comparison = 'No previous window with records to compare.'
    else:
        delta = groups[i] - groups[i-1]
        direction = 'more' if delta > 0 else 'fewer'
        comparison = (f'{abs(delta):,} {direction} than in the previous window.' if delta
                      else 'Same count as the previous window.')
    return f'{comparison} CPU readings: {covered} of 6.'


def _paired(timeline, levels, interval, start, include_day):
    """Six columns, one time axis, two explicitly different scales."""
    maximum = max(timeline)
    parts = ['<div class="paired" role="group" aria-label="Six intervals in time order">']
    for i in range(start, start+6):
        records, cpu = timeline[i], levels.get(i)
        time = html.escape(interval(i), quote=True)
        load = 'No CPU reading' if cpu is None else f'{cpu:.1f}% average PC CPU'
        cpu_bar = ('<path d="M3 90L39 54M20 90L39 71M3 73L22 54" stroke="currentColor" stroke-width="2"/>'
                   if cpu is None else
                   f'<rect class="paired-cpu" x="3" y="{90-.36*cpu:.3f}" width="36" height="{.36*cpu:.3f}" rx="2"/>')
        value = '—' if cpu is None else f'{cpu:.1f}%'
        height = records / maximum * 42
        title = f'{time}: {records:,} packet records · {load}'
        parts.append(
            f'<div role="img" aria-label="{title}" title="{title}">'
            f'<small>{_time_label(interval(i), include_day)}</small>'
            f'<b>{records:,}</b><svg viewBox="0 0 42 92" preserveAspectRatio="none" aria-hidden="true">'
            '<path d="M2 44H40M2 91H40" stroke="currentColor" opacity=".5"/>'
            f'<rect x="3" y="{44-height:.3f}" width="36" height="{height:.3f}" rx="2"/>'
            f'{cpu_bar}</svg><b>{value}</b></div>')
    return ''.join(parts) + '</div>'


def _activity(timeline, levels, interval):
    # The same 48 fixed bins as the full timeline, grouped into eight touch targets.
    if len(timeline) != 48 or not any(timeline):
        return '<p class="notice">No packet activity measurements to plot. Missing records do not mean no activity.</p>'
    groups = [sum(timeline[i:i + 6]) for i in range(0, 48, 6)]
    peak = max(groups)
    include_day = interval(0).split(',')[0] != interval(47).split(',')[0]
    parts = ['<div class="intervals" role="group" aria-label="Packet records in eight equal time windows">']
    for i, count in enumerate(groups):
        size = 140 * count / peak
        start, end = html.escape(interval(i * 6)), html.escape(interval(i * 6 + 6))
        bar = (
            f'<svg viewBox="0 0 32 150" preserveAspectRatio="none" aria-hidden="true">'
            f'<rect x="3" width="26" y="{145-size:.3f}" height="{size:.3f}" rx="3"/></svg>'
            f'<b>{_time_label(interval(i*6), include_day)}</b><span class="paper-count" aria-hidden="true">{count:,}</span><span class="sr">{start} to {end}, {count:,} packet records</span>'
        )
        parts.append(_choice('window', i, bar, selected=i == groups.index(peak)))
        parts.append(f'<div class="interval-value" role="status"><strong>{count:,} packet records</strong>'
                     f'<span>{start} → {end}</span>'
                     '<div class="pair-key"><b>Packet records</b> / <b>PC CPU · 0–100%</b> / — No reading</div>'
                     + _paired(timeline, levels, interval, i*6, include_day)
                     + '<p>' + _window_change(groups, i, levels) + '</p></div>')
    parts.append('</div><p class="caption">Choose a time window. Empty bars mean no records returned, not proof of inactivity.</p>')
    return ''.join(parts)


def _resources(rows):
    parts = []
    for field, title in (('system_cpu_percent', 'Whole PC · CPU'),
                         ('suite_cpu_percent', 'MEGALODON · CPU'),
                         ('suite_memory_percent', 'MEGALODON · RAM')):
        bars, levels = [], _levels(rows, field)
        for i, n in sorted(levels.items()):
            x = i * 10
            bars.append(f'<rect x="{x}" y="{100-n:.3f}" width="8" height="{n:.3f}"/>'
                        f'<path d="M{x} 103h8" stroke="currentColor" stroke-width="3"/>')
        peak = f'Peak {max(levels.values()):.1f}%' if levels else 'Unavailable'
        parts.append(f'<div class="load-row"><strong>{title}</strong><span>{peak}</span>'
                     f'<svg viewBox="0 0 480 106" preserveAspectRatio="none" role="img" '
                     f'aria-label="{title}, {len(levels)} of 48 intervals, {peak}">'
                     + ''.join(bars) + '</svg></div>')
    return ''.join(parts) + ('<p class="caption">Interval averages · 0–100% of PC capacity. '
                             'A tick below a bar means a measurement was retained, even at zero.</p>')


def _review(value, urgent, when):
    total = value['summary']['finding_count']
    coverage = value['coverage']
    incomplete = not coverage.get('aggregation_complete')
    angle = 100 * urgent / total if total else 0
    message = (f'{urgent:,} high-priority ' + ('finding needs' if urgent == 1 else 'findings need') + ' review.'
               if urgent else 'No priority labels counted. Review the source details.' if total else 'No findings were returned. This is not an all-clear.')
    if coverage.get('matched_records') == 0 and not total and not incomplete:
        message = 'No matching evidence. Check the time range.'
    elif incomplete and not urgent:
        message = 'Some records could not be counted. Check coverage.'
    tint = 'attention' if urgent or incomplete else 'neutral'
    parts = [
        f'<aside class="review {tint}" aria-label="What needs attention"><h2>What needs attention</h2>',
        '<div class="review-lead"><div class="review-ring" aria-hidden="true">'
        '<svg viewBox="0 0 100 100" aria-hidden="true"><circle cx="50" cy="50" r="43"/>'
        f'<circle class="arc" cx="50" cy="50" r="43" pathLength="100" stroke-dasharray="{angle:.5f} 100"/>'
        f'</svg><strong>{urgent:,}</strong></div>'
        f'<div><strong>{message}</strong><small>{total:,} total findings · source labels only</small></div></div>'
    ]
    if total:
        ranked = []
        for row in value['findings']:
            source = 'MEGALODON' if row['source'] == 'MEGALODON detector' else row['source']
            if not urgent or f"{source} / {row['severity']}" in PRIORITY_LABELS:
                ranked.append(row)
            if len(ranked) == 3:
                break
        parts.append('<details><summary>Review ' + ('priority records' if urgent else 'sample records') + '</summary>')
        parts.append('<p>Compare the time with planned work. If it is unfamiliar, share the reference with the person responsible for this device. A label alone does not establish intent.</p>')
        for row in ranked:
            parts.append('<article><strong>' + html.escape(str(row['title'])[:256]) + '</strong><small>'
                         + html.escape(when(row['observed_at'])) + ' · ' + html.escape(str(row['severity'])[:40])
                         + '</small><small>Ref: ' + html.escape(str(row['evidence_reference'])[:512]) + '</small></article>')
        if not ranked:
            parts.append('<p>No corresponding details were retained.</p>')
        elif len(ranked) < (urgent or total):
            parts.append('<p>Only a sample is shown. See the full retained details below.</p>')
        parts.append('</details>')
    gaps = coverage['gaps']
    parts.append('<details><summary>Check coverage <span>' + ('Incomplete' if incomplete else 'Limited')
                 + '</span></summary><p>'
                 + ('Some rows or details could not be processed.' if incomplete else 'Available rows were processed. This does not prove continuous coverage.')
                 + '</p><ul>' + ''.join('<li>' + html.escape(str(g)[:2048]) + '</li>' for g in gaps)
                 + '</ul></details>')
    parts.append('<details><summary>Review recorded outcomes <span>'
                 + f"{len(value['responses']):,} saved</span></summary>"
                 + '<p>Check the state and time in Recorded response outcomes. A proposal or note does not confirm a change.</p>')
    if coverage.get('response_details_truncated'):
        parts.append('<p>Some outcome details are missing.</p>')
    for row in value['responses'][:3]:
        parts.append('<article>' + html.escape(str(row['state'])[:128]) + '<small>'
                     + html.escape(when(row['observed_at'])) + '</small></article>')
    parts.append('</details></aside>')
    return ''.join(parts)


def overview(value, interval, when, size_label):
    summary = value['summary']
    urgent = sum(n for label, n in value.get('finding_severities', {}).items() if label in PRIORITY_LABELS)
    metrics = [('Packet records', f"{summary['packet_records']:,}"),
               ('Reported packet data', size_label(summary['packet_bytes'])),
               ('Findings', f"{summary['finding_count']:,}"),
               ('Resource samples', f"{summary['resource_samples']:,}")]
    head = ''.join(f'<div class="stat"><strong>{n}</strong>{k}</div>' for k, n in metrics)
    pairs = _address_pairs(value['endpoints'])
    timeline, levels = value['timeline'], _levels(value['resources'], 'system_cpu_percent')
    # Short reports may have several buckets in the same displayed minute.
    marks = [interval(i) for i in range(49)]
    if len(set(marks)) < len(marks):
        marks = [f'{t} · {i+1}/48' if i < 48 else f'{t} · end' for i, t in enumerate(marks)]
    interval = marks.__getitem__
    # Start with the comparison when both series exist. Never infer a zero from a gap.
    has_packets = len(timeline) == 48 and any(timeline)
    if has_packets and (levels or not pairs):
        initial = 1
    elif pairs:
        initial = 0
    else:
        initial = 2 if value['resources'] else 0
    highlight = ''
    if has_packets:
        highlight = ('<p class="day-peak">' + _peak(timeline, levels, interval)
                     + f' CPU readings: {len(levels)} of 48 intervals.</p>')
    choices = ''.join(_choice('lens', i, name, selected=i == initial)
                      for i, name in enumerate(('Addresses', 'Activity', 'PC load')))
    return (
        '<header class="hero"><div class="eyebrow">MEGALODON / LOCAL REPORT</div>'
        '<div class="report-title"><h1>Network activity</h1><p>'
        + html.escape(when(value['start'])) + ' → ' + html.escape(when(value['end']))
        + '</p></div><div class="stats">' + head + '</div>' + highlight + '</header>'
        '<div class="overview"><section class="lenses" aria-label="Visual report views">'
        + choices
        + '<div class="lens addresses">' + _addresses(pairs, value['findings'], value['coverage'].get('finding_details_truncated')) + '</div>'
        + '<div class="lens activity">' + _activity(timeline, levels, interval) + '</div>'
        + '<div class="lens loads">' + _resources(value['resources']) + '</div></section>'
        + _review(value, urgent, when) + '</div>'
        '<input type="checkbox" id="brief-print"><label for="brief-print">Print visual summary only</label>'
        '<p class="summary-only">Summary only · See the original report for measurements, source details and references.</p>'
    )


LENS_CSS = """
#brief-print{width:20px;height:20px;accent-color:var(--cyan);cursor:pointer;vertical-align:middle;margin:0}
[for="brief-print"]{display:inline-flex;align-items:center;min-height:44px;vertical-align:middle;cursor:pointer;padding-left:10px}
.summary-only,.paper-count{display:none}
.report-title,.overview,.lenses,.review-lead,.review-ring,.intervals,.load-row,.address-map{display:grid}
.report-title{grid-template-columns:1fr auto;align-items:center;gap:0 12px}
.report-title p{color:var(--muted);font-size:14px}
.hero .stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}
.hero .stat{padding-left:14px;border-left:2px solid var(--line);color:var(--muted);font-size:.88rem}
.hero .stat strong{line-height:1.25;font-size:clamp(20px,2.5vw,29px);overflow-wrap:anywhere}
.overview{grid-template-columns:minmax(0,1.85fr) minmax(300px,1fr);gap:18px;margin:22px 0 26px;align-items:start}
.lenses,.review{min-width:0;background:#0d222d;border:1px solid var(--line);border-radius:14px;padding:20px;overflow-wrap:anywhere}
.lenses{grid-template-columns:repeat(3,minmax(0,1fr));gap:6px;position:relative}
.choice,.sr{width:1px;height:1px;position:absolute;clip-path:inset(50%);overflow:hidden;white-space:nowrap}
.choice+label{display:flex;justify-content:center;align-items:center;color:var(--muted);cursor:pointer;min-height:46px;
  border:1px solid var(--line);background:#122e3a;border-radius:9px;text-align:center;font-weight:600;font-size:14px;line-height:1.35}
.choice+label:hover{border-color:var(--cyan)}
.choice:checked+label{background:#113e44;color:#a1fbef;border-color:var(--cyan);box-shadow:inset 0 -3px #4fc9b8}
.choice:focus-visible+label,summary:focus-visible{outline:3px solid var(--gold);outline-offset:2px}
.lens{display:none;grid-column:1/-1;margin-top:12px;min-width:0}
#lens-0:checked~.addresses,#lens-1:checked~.activity,#lens-2:checked~.loads{display:block}
.caption{font-size:13px;color:var(--muted);margin:8px auto 0;text-align:center}
.address-map{position:relative;grid-template-columns:27% 46% 27%;grid-template-rows:repeat(4,minmax(70px,1fr)) auto;min-height:314px;
  background:radial-gradient(ellipse at 50% 50%,#1c525b88,transparent 70%);align-items:center;gap:6px 0}
.orbit{grid-area:1/2/5/3;position:absolute;inset:0;margin:auto;width:100%;height:100%;stroke:#377682;stroke-width:1;fill:none;pointer-events:none}
.ticks{stroke-width:6;stroke:#4cacaa}
.address-map .choice+label{grid-column:1;flex-direction:column;position:relative;font:600 14px/1.4 ui-monospace,monospace;
  min-height:60px;padding:5px 14px 5px 6px;min-width:0;background:#0b1c27;border-color:transparent}
.address-map .choice+label bdi{display:block;max-width:100%;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.address-map .choice+label:after{content:'';position:absolute;right:0;top:50%;transform:translate(50%,-50%);width:13px;height:13px;
  border-radius:50%;background:#0c313c;border:2px solid var(--cyan)}
.address-map .choice:checked+label:after{background:var(--cyan);box-shadow:0 0 0 5px #6fc8c827,0 0 17px #62d3ca91}
.address-map .choice:checked+label,.address-map .choice+label:hover{border-color:var(--cyan);background:#11353f}
.address-map label:nth-of-type(even){grid-column:3;padding:5px 6px 5px 14px}
.address-map label:nth-of-type(even):after{left:0;right:auto;transform:translate(-50%,-50%)}
.address-value{display:none;grid-area:1/2/5/3;position:relative;justify-self:center;text-align:center;align-content:center;
  width:min(66%,202px);min-height:112px;padding:10px 6px;color:var(--muted);font-size:12px;background:#0e303b;
  border:1px solid #48727b;border-radius:16px;box-shadow:0 0 34px #0d3945}
.choice:checked+label+.address-value{display:grid}
.mentions{grid-column:1/-1;grid-row:5;display:none;margin:6px 0 0;text-align:center;color:var(--cyan);font-size:13px}
.choice:checked+label+.address-value+.mentions{display:block}
.address-value strong{font-size:clamp(18px,2.2vw,27px);color:var(--cyan)}
.address-value bdi{color:var(--ink);font-weight:650}
.day-peak{font-size:.91rem;color:var(--ink);line-height:1.55;margin:10px 0 0;padding:9px 14px;
  border-left:3px solid var(--cyan);background:#11313a;max-width:none}
.intervals{position:relative;grid-template-columns:repeat(8,minmax(0,1fr));grid-template-rows:auto 106px;gap:4px}
.pair-key{font-size:13px;color:var(--muted);margin:14px 0 6px}
.paired{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:4px;font-size:clamp(10px,1.2vw,14px);font-variant-numeric:tabular-nums}
.paired div{border-radius:6px;background:#081c27;padding:6px 0;display:grid;gap:3px}
.paired small{color:var(--muted);font-size:.93em}
.intervals label b{font-size:clamp(10px,1.1vw,13px)}
.paired svg{width:100%;height:94px;fill:var(--cyan);color:#768c98}
.paired .paired-cpu{fill:#cab1ff}
.paired b:first-of-type,.pair-key b:first-child{color:var(--cyan)}
.paired b:last-child,.pair-key b:last-child{color:#d5c0ff}
.interval-value p{font-size:.88rem;margin:10px 0 15px;line-height:1.4}
@media(max-width:480px){.paired{gap:2px}.paired div{padding:4px 0}.paired svg{height:72px}}
.intervals .choice+label{flex-direction:column;justify-content:space-evenly;grid-row:2;background:#0a1b24;min-width:0}
.intervals label svg{height:63px;width:100%;fill:#438f95}
.intervals .choice:checked+label svg{fill:var(--cyan)}
.interval-value{display:none;grid-area:1/1/2/-1;text-align:center;align-content:center}
.interval-value strong{font-size:1.35rem;color:var(--cyan)}
.interval-value span{font-size:13px;color:var(--muted)}
.choice:checked+label+.interval-value{display:grid}
.load-row{grid-template-columns:1fr auto;gap:4px;margin:6px 0 13px;font-size:14px}
.load-row svg{grid-column:1/-1;width:100%;height:70px;fill:#62c6bf;color:var(--muted);background:#091923}
.load-row:nth-child(2) svg{fill:#88b2f4}.load-row:nth-child(3) svg{fill:#f1c575}
.review h2{margin:0;font-size:20px}
.review-lead{grid-template-columns:86px minmax(0,1fr);gap:14px;align-items:center;padding:18px 0}
.review-ring{align-items:center;justify-items:center;font-size:17px;color:var(--muted)}
.review-ring>*{grid-area:1/1}
.review-ring svg{width:100%;fill:none;stroke:var(--line);stroke-width:9;transform:rotate(-90deg)}
.review-ring .arc{stroke:var(--gold)}.attention .review-lead strong,.review summary span{color:var(--gold)}
.review small{display:block;line-height:1.5;margin-top:4px}
.review details{margin:0;font-size:14px}.review summary{padding:15px 0}
.review summary span{font-size:12px;margin-left:8px}
.review article{margin:0 0 10px;padding:12px;border-left:2px solid var(--cyan);background:#133340}
.review ul{padding-left:20px}
@media(max-width:1000px){.overview,.report-title{grid-template-columns:1fr}.report-title p{margin:0}.lenses,.review{padding:15px}}
@media(max-width:680px){
 .hero .stats{grid-template-columns:repeat(2,minmax(0,1fr))}
 .hero .stat{padding-left:8px}.overview{gap:12px}.lenses{padding:10px;gap:4px}.choice+label{font-size:13px}
 .address-map{grid-template-columns:repeat(2,minmax(0,1fr));grid-template-rows:154px;gap:6px}
 .address-map .choice+label,.address-map label:nth-of-type(even){grid-column:auto;min-height:50px;font-size:12px;padding:5px 6px}
 .address-map .choice+label:after{display:none}
 .orbit{grid-area:1/1/2/3;width:154px;height:154px;top:0;bottom:auto}
 .mentions{grid-row:2}
 .review{grid-row:1}.review-lead{padding:9px 0;grid-template-columns:64px minmax(0,1fr)}
 .review summary{padding:12px 0}.review h2{font-size:17px}
 .address-value{grid-area:1/1/2/3;min-height:88px;padding:4px 6px;width:min(70%,174px)}
 .intervals{grid-template-columns:repeat(4,minmax(0,1fr));grid-template-rows:auto 90px 90px;gap:5px}
 .intervals .choice+label{grid-row:auto}.intervals label svg{height:56px}
 .interval-value span{font-size:12px}.load-row{font-size:12px}
}
@media print{
 #brief-print,[for="brief-print"]{display:none}
 #brief-print:checked~section,#brief-print:checked~.chart-grid,#brief-print:checked~details{display:none!important}
 #brief-print:checked~.summary-only{display:block;font-size:10px;line-height:1.2;margin:4px 0;font-weight:650}
 #brief-print:checked~footer{margin-top:8px;padding:4px 0;font-size:10px}
 #brief-print:checked~footer p{margin:2px 0}
 .overview{display:block;margin:5px 0}.lenses,.review,.review article,.address-map .choice+label,.address-map .choice:checked+label,.address-value{background:white;box-shadow:none;color:var(--ink)}
 .lenses,.review{break-inside:avoid;padding:9px;margin-bottom:6px}
 .mentions,.lenses>label,.caption,.orbit,.address-value,.address-map .choice:checked+label+.address-value,.address-map .choice+label:after{display:none!important}
 .lenses .addresses{display:block!important;margin:0}
 .addresses:before{content:'Leading addresses · appearances in packet records';font-weight:700}
 .address-map{background:none;grid-template-columns:repeat(4,minmax(0,1fr));grid-template-rows:auto;min-height:0;gap:4px}
 .address-map .choice+label,.address-map label:nth-of-type(even){grid-column:auto;font-size:10px;min-height:0;padding:4px;border:1px solid var(--line)}
 .address-map .choice+label bdi{white-space:normal}.lenses .addresses{grid-column:1/-1}
 .hero{padding:6px 0}.hero .stats{padding:8px 0}.hero .stat{font-size:10px}.hero .stat strong{font-size:18px}
 .report-title h1{font-size:22px;margin:4px 0}.report-title p{font-size:10px}
 .review{break-inside:auto;display:grid;grid-template-columns:1fr 1fr;gap:0 14px}
 .review h2,.review-lead{grid-column:1/-1}
 .review details:first-of-type{grid-column:1;grid-row:3/5}
 .review article small{margin:1px 0}.review article{margin:3px 0}
 .review .review-lead{padding:3px 0;grid-template-columns:48px 1fr}
 .address-map .choice:checked+label{border-color:var(--line)}
 .review li{margin:0}.review ul{margin:4px 0}.review details{break-inside:avoid}.review h2{font-size:15px}
 .review details,.review p,.review article{font-size:11px;margin:0}.review article{padding:4px}
 .lenses{grid-template-columns:1fr 1fr;gap:10px}
 .lenses .activity,.lenses .loads{display:block!important;grid-column:auto;margin-top:0}
 .lenses .activity:before{content:'Packet records · eight equal windows';font-weight:650}
 .lenses .loads:before{content:'PC load · 0–100% of capacity';font-weight:650}
 .intervals{min-height:0;grid-template-columns:repeat(8,minmax(0,1fr));grid-template-rows:106px;gap:2px}
 .intervals .choice+label,.intervals .choice:checked+label{grid-row:1;border:0;border-radius:0;box-shadow:none;background:white;
   color:var(--ink);font-size:8px;min-height:0;border-bottom:1px solid var(--line)}
 .intervals label svg,.intervals .choice:checked+label svg{fill:#13736e;height:70px}
 .intervals .choice:checked+label+.interval-value{display:none}
 .day-peak{font-size:10px;padding:2px 0;margin:0;background:white;border:none}
 .intervals label b{font-size:8px;line-height:1.05}.intervals .sr{display:none}.paper-count{display:inline}
 .loads .caption{display:block!important;font-size:8px;text-align:left;margin:4px 0}
 .load-row{margin:2px 0;font-size:9px;gap:0}.load-row svg{height:19px;background:transparent;color:#526c76;fill:#18726d}
 .load-row:nth-child(2) svg{fill:#345d96}.load-row:nth-child(3) svg{fill:#967115}
 .review summary{padding:6px 0}.review-ring strong{font-size:13px}
}
"""
