"""Render the documentation coverage chart, matrix and packet-review diagram."""

import argparse
from collections import Counter
import csv
from io import BytesIO
from math import cos, radians, sin
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont


ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / 'docs/cybersecurity-coverage.tsv'
DOC = ROOT / 'docs/cybersecurity-coverage.md'
ASSETS = ROOT / 'assets/docs'
FONTS = Path('/usr/share/fonts/truetype/dejavu')
COLORS = {
    'Has': '#006C60',
    'Partial / held': '#916202',
    'Should have': '#465A8C',
}
FUNCTIONS = ('Govern', 'Identify', 'Protect', 'Detect', 'Respond', 'Recover')
BACKGROUND = '#F4F6F8'
INK = '#142439'
SECONDARY = '#42546A'


def font(size, *, bold=False):
    weight = '-Bold' if bold else ''
    return ImageFont.truetype(str(FONTS / f'DejaVuSans{weight}.ttf'), size)


def canvas(title, subtitle):
    image = Image.new('RGB', (1440, 780), BACKGROUND)
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, 1439, 12), fill=COLORS['Has'])
    draw.text((72, 54), title, font=font(50, bold=True), fill=INK)
    draw.text((74, 126), subtitle, font=font(25), fill=SECONDARY)
    return image, draw


def pie(rows):
    count = Counter(row['status'] for row in rows)
    total = len(rows)
    image, draw = canvas('MEGALODON cybersecurity coverage', f'{total} assessed outcomes · Six cybersecurity functions')
    boxes = (95, 203, 585, 693)
    start = -90
    for status, color in COLORS.items():
        outcomes = count[status]
        if not outcomes:
            continue
        end = start + 360 * outcomes / total
        draw.pieslice(boxes, start, end, fill=color, outline=BACKGROUND, width=5)
        angle = radians((start + end) / 2)
        draw.text((340 + 156 * cos(angle), 448 + 156 * sin(angle)), str(outcomes),
                  fill='white', font=font(52, bold=True), anchor='mm')
        start = end

    descriptions = {
        'Has': 'Implemented within the stated scope',
        'Partial / held': 'Incomplete, gated or awaiting verification',
        'Should have': 'Proposed outcome without an accepted path',
    }
    for index, (status, color) in enumerate(COLORS.items()):
        y = 237 + index * 151
        draw.rounded_rectangle((643, y, 1366, y + 120), radius=13, fill='white', outline='#D4DCE4', width=2)
        draw.rounded_rectangle((672, y + 34, 698, y + 60), radius=6, fill=color)
        draw.text((720, y + 24), status, fill=INK, font=font(32, bold=True))
        draw.text((1334, y + 24), f'{100 * count[status] / total:.1f}%', fill=color,
                  font=font(35, bold=True), anchor='rt')
        draw.text((720, y + 75), descriptions[status], fill=SECONDARY, font=font(23))
    draw.text((75, 732), 'Equal-weight outcome counts. Percentages are rounded independently.',
              font=font(22), fill=SECONDARY)
    return image


def flow():
    image, draw = canvas('Review a packet in MEGALODON', 'Saved records, linked findings and desktop capture inspection')
    columns = (72, 516, 960)
    rows = (
        (
            ('Live network', 'Choose Inspect packets.'),
            ('Packet inspector', 'Search the returned records.'),
            ('Packet details', 'Read endpoints, flags and run.'),
        ),
        (
            ('Findings', 'Select a recorded finding.'),
            ('Linked packet', 'Read the qualified record.'),
            ('Conversation', 'Review bounded matching rows.'),
        ),
    )
    for index, row in enumerate(rows):
        y = 208 + 168 * index
        color = tuple(COLORS.values())[index * 2]
        for column, (heading, label) in enumerate(row):
            x = columns[column]
            draw.rounded_rectangle((x, y, x + 408, y + 132), radius=14, fill='white', outline=color, width=3)
            draw.text((x + 24, y + 26), heading, font=font(32, bold=True), fill=INK)
            draw.text((x + 24, y + 77), label, font=font(23), fill=SECONDARY)
            if column < len(row) - 1:
                draw.line((x + 414, y + 66, x + 435, y + 66), fill=color, width=3)
                draw.polygon(((x + 435, y + 60), (x + 443, y + 66), (x + 435, y + 72)), fill=color)

    draw.rounded_rectangle((72, 565, 1368, 687), radius=14, fill='#E6EBF3')
    draw.text((96, 589), 'Saved capture in Wireshark desktop', font=font(30, bold=True), fill=INK)
    draw.text((96, 636), 'Open the capture file there for packet bytes and protocol dissection.', font=font(23), fill=SECONDARY)
    draw.text((75, 733), 'Source-based workflow diagram. The HUD paths read saved metadata.', font=font(22), fill=SECONDARY)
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
        result.append(f'| {function} | ' + ' | '.join(str(counts[status]) for status in COLORS) + f' | {len(items)} |')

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
            or any(row['status'] not in COLORS for row in rows)):
        parser.error('The coverage ledger contains an invalid outcome.')
    before, content = DOC.read_text(encoding='utf-8').split('<!-- coverage:start -->\n')
    _, after = content.split('<!-- coverage:end -->')
    outputs = {
        DOC: (before + '<!-- coverage:start -->\n' + matrix(rows) + '\n<!-- coverage:end -->' + after).encode('utf-8'),
        ASSETS / 'cybersecurity-coverage.png': png(pie(rows)),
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
