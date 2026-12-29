"""Render the documentation coverage chart, matrix and packet-review diagram."""

import argparse
from collections import Counter
import csv
from io import BytesIO
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont


ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / 'docs/cybersecurity-coverage.tsv'
DOC = ROOT / 'docs/cybersecurity-coverage.md'
ASSETS = ROOT / 'assets/docs'
FONTS = Path('/usr/share/fonts/truetype/dejavu')
FUNCTIONS = ('Govern', 'Identify', 'Protect', 'Detect', 'Respond', 'Recover')
INK = '#F0F8FF'
SECONDARY = '#C6DFEA'


# Source revision assessed by the documentation, independent of the rendering host.
# Two rows were reassessed December 29. The other 34 keep their December 17 basis.
REVIEW = 'ID-06, RC-04: 29 DEC 2026  /  3cf3ba68'
EARLIER = 'Other 34 rows: 17 DEC 2026  /  4f368b5e'
PAPER = '#031321'
RULE = '#39607a'
STATUS_STYLE = {
    'Has': ('Implemented', '✓', '#0b4647', '#73F7DB'),
    'Partial / held': ('Partial / held', '◐', '#473423', '#FFD18C'),
    'Should have': ('Proposed', '○', '#163a59', '#a7d9ff'),
}


def font(size, *, bold=False):
    weight = '-Bold' if bold else ''
    return ImageFont.truetype(str(FONTS / f'DejaVuSans{weight}.ttf'), size)


def canvas(title, subtitle, *, height, basis=REVIEW):
    image = Image.new('RGB', (1200, height), PAPER)
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, 1199, 10), fill='#5BF5DC')
    draw.text((44, 32), 'MEGALODON', font=font(21, bold=True), fill='#5BF5DC')
    draw.text((1154, 32), basis, font=font(20), fill=SECONDARY, anchor='ra')
    stamp = (EARLIER if basis == REVIEW
             else 'Source illustration  /  No live telemetry')
    draw.text((1154, 59), stamp,
              font=font(14), fill=SECONDARY, anchor='ra')
    draw.text((42, 77), title, font=font(49, bold=True), fill=INK)
    draw.text((45, 149), subtitle, font=font(25), fill=SECONDARY)
    return image, draw


def coverage(rows):
    counts = Counter(row['status'] for row in rows)
    groups = [[row for row in rows if row['function'] == name] for name in FUNCTIONS]
    columns = 6
    height = 362 + 63 * sum((len(group) + columns - 1) // columns for group in groups)
    image, draw = canvas('Coverage by function',
                         f'{len(rows)} outcomes reviewed across {len(FUNCTIONS)} functions',
                         height=height)
    for index, (status, style) in enumerate(STATUS_STYLE.items()):
        label, symbol, tint, ink = style
        x = 44 + index * 377
        draw.rounded_rectangle((x, 211, x + 359, 301), radius=9, fill=tint)
        draw.text((x + 16, 219), f'{symbol}  {label}', font=font(24, bold=True), fill=ink)
        total = counts[status]
        draw.text((x + 16, 256), f'{total} of {len(rows)}   ·   {total / len(rows):.1%}',
                  font=font(24), fill=ink)

    y = 325
    for name, group in zip(FUNCTIONS, groups, strict=True):
        draw.text((44, y + 9), name, font=font(28, bold=True), fill=INK)
        for index, row in enumerate(group):
            if index and index % columns == 0:
                y += 63
            x = 210 + (index % columns) * 159
            _, symbol, tint, ink = STATUS_STYLE[row['status']]
            draw.rounded_rectangle((x, y, x + 149, y + 48), radius=6, fill=tint)
            draw.text((x + 74, y + 24), f"{symbol} {row['id']}",
                      font=font(25, bold=True), fill=ink, anchor='mm')
        y += 63
    draw.text((44, height - 34), 'Each cell is one outcome. Look up its ID in the coverage ledger.',
              font=font(22), fill=SECONDARY)
    return image


def compact_coverage(rows):
    image = Image.new('RGB', (600, 680), PAPER)
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, 599, 7), fill='#5BF5DC')
    draw.text((24, 25), 'MEGALODON', font=font(18, bold=True), fill='#5BF5DC')
    draw.text((576, 25), REVIEW, font=font(16), fill=SECONDARY, anchor='ra')
    draw.text((24, 65), 'Coverage by function', font=font(37, bold=True), fill=INK)
    draw.text((24, 122), f'{len(rows)} outcomes across {len(FUNCTIONS)} functions',
              font=font(23), fill=SECONDARY)
    columns = (216, 368, 518)
    for x, (label, _, _, _) in zip(columns, STATUS_STYLE.values(), strict=True):
        draw.text((x, 193), label, font=font(18, bold=True), fill=INK, anchor='mm')
    for index, name in enumerate((*FUNCTIONS, 'Total')):
        selected = rows if name == 'Total' else [row for row in rows if row['function'] == name]
        counts = Counter(row['status'] for row in selected)
        y = 240 + 54 * index
        if name == 'Total':
            draw.line((24, y - 27, 578, y - 27), fill=INK, width=2)
        draw.text((24, y), name, font=font(24, bold=True), fill=INK, anchor='lm')
        for x, (status, style) in zip(columns, STATUS_STYLE.items(), strict=True):
            _, _, tint, ink = style
            draw.rounded_rectangle((x - 61, y - 20, x + 61, y + 20), radius=5, fill=tint)
            draw.text((x, y), str(counts[status]), font=font(25, bold=True), fill=ink, anchor='mm')
    draw.text((24, 618), 'Each outcome counts once.', font=font(20), fill=SECONDARY)
    draw.text((24, 654), EARLIER, font=font(15), fill=SECONDARY)
    return image


def panel(draw, left, top, right, bottom, title, lines, *, tint, ink):
    draw.rounded_rectangle((left, top, right, bottom), radius=12, fill=tint)
    draw.text((left + 23, top + 17), title, font=font(29, bold=True), fill=ink)
    for i, line in enumerate(lines):
        draw.text((left + 23, top + 69 + 37 * i), line, font=font(25), fill=INK)


def flow():
    image, draw = canvas('From packet to finding',
                         'Traffic and Findings can reopen the same recorded evidence.', height=665,
                         basis='SOURCE c430a545 / 21 DEC 2026')
    panel(draw, 44, 210, 573, 406, 'Traffic view', (
        'Choose Inspect packets.',
        'Select a row. Read Evidence quality',
        'and the recording’s receipt counters.',
    ), tint='#103239', ink='#73F7DB')
    panel(draw, 610, 210, 1156, 406, 'Findings', (
        'Inspect the linked packet and',
        'direction of the recorded exchange.',
        'Read gaps alongside the timeline.',
    ), tint='#182D4C', ink='#a7d9ff')
    draw.text((44, 435), '→  Open exact finding', font=font(26, bold=True), fill=INK)
    draw.text((465, 435), 'Available for a fresh, qualified match.', font=font(25), fill=SECONDARY)
    draw.text((44, 482), '←  Return to saved packet', font=font(26, bold=True), fill=INK)
    draw.text((465, 482), 'Rechecks the recording and row before reopening.', font=font(25), fill=SECONDARY)
    draw.line((44, 548, 1156, 548), fill=RULE, width=2)
    draw.text((44, 576), 'Need packet bytes?', font=font(27, bold=True), fill=INK)
    draw.text((375, 577), 'Open the saved capture in Wireshark desktop.', font=font(26), fill=SECONDARY)
    return image


def evidence_link(value, name):
    target = value if value.startswith('https://') else f'../{value}'
    return f'[{name}]({target})'


def matrix(rows):
    result = ['## Outcome counts', '', '| Function | Has | Partial / held | Should have | Total |',
              '| --- | ---: | ---: | ---: | ---: |']
    grouped = {function: [row for row in rows if row['function'] == function] for function in FUNCTIONS}
    for function, items in [*grouped.items(), ('All outcomes', rows)]:
        counts = Counter(row['status'] for row in items)
        result.append(f'| {function} | ' + ' | '.join(str(counts[status]) for status in STATUS_STYLE) + f' | {len(items)} |')

    for function, items in grouped.items():
        result.extend(('', f'## {function}', '', '| Outcome | Status | Evidence | Scope and next evidence |',
                       '| --- | --- | --- | --- |'))
        for row in items:
            links = ', '.join(evidence_link(row[key], label) for key, label in (('source', 'Source'), ('evidence', 'Check or record')))
            result.append(f"| {row['id']} {row['outcome']} | {row['status']} | {links} | {row['limit']} |")
    return '\n'.join(result)


def png(image):
    output = BytesIO()
    image.save(output, format='PNG', optimize=True)
    return output.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='Check outputs without writing files.')
    options = parser.parse_args()
    with LEDGER.open(encoding='utf-8', newline='') as stream:
        rows = list(csv.DictReader(stream, delimiter='\t'))
    if (not rows or len({row['id'] for row in rows}) != len(rows)
            or set(row['function'] for row in rows) != set(FUNCTIONS)
            or any(row['status'] not in STATUS_STYLE for row in rows)):
        parser.error('The coverage ledger contains an invalid outcome.')
    before, content = DOC.read_text(encoding='utf-8').split('<!-- coverage:start -->\n')
    _, after = content.split('<!-- coverage:end -->')
    outputs = {
        DOC: (before + '<!-- coverage:start -->\n' + matrix(rows) + '\n<!-- coverage:end -->' + after).encode('utf-8'),
        ASSETS / 'cybersecurity-coverage.png': png(coverage(rows)),
        ASSETS / 'cybersecurity-coverage-mobile.png': png(compact_coverage(rows)),
        ASSETS / 'packet-review-workflow.png': png(flow()),
    }
    for path, data in outputs.items():
        if options.check:
            if path.read_bytes() != data:
                parser.error(f'{path.relative_to(ROOT)} is out of date.')
        else:
            path.write_bytes(data)


if __name__ == '__main__':
    main()
