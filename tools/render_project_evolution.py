"""Render the project evolution chart from its checked-in ledger."""

import argparse
import csv
from collections import Counter
from datetime import date, timedelta
from io import BytesIO
import os
from pathlib import Path
import subprocess

from PIL import Image, ImageDraw, ImageFont


ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / 'docs/project-evolution.tsv'
ASSETS = ROOT / 'assets/docs'
FONTS = Path('/usr/share/fonts/truetype/dejavu')

# Source revision counted by the ledger, independent of the rendering host.
REVIEW = '29 DEC 2026  /  e25f95d4'
CUTOFF = 'e25f95d4a194dfec7a2a0bf4b2381c790e51b34c'
FIRST, LAST = date(2026, 9, 6), date(2026, 12, 29)
PAPER, RULE = '#031321', '#39607a'
INK, SECONDARY = '#F0F8FF', '#C6DFEA'
BRAND, BAR, PARTIAL = '#5BF5DC', '#49cdd5', '#FFCB80'
MARKER_TINT, MARKER_INK = '#163a59', '#a7d9ff'


def font(size, *, bold=False):
    weight = '-Bold' if bold else ''
    return ImageFont.truetype(str(FONTS / f'DejaVuSans{weight}.ttf'), size)


def short(day):
    return f'{day.day} {day:%b}'


def load():
    with LEDGER.open(encoding='utf-8', newline='') as stream:
        rows = list(csv.DictReader(stream, delimiter='\t'))
    for row in rows:
        row['date'] = date.fromisoformat(row['date'])
        row['value'] = int(row['value']) if row['value'] else None
    grouped = {kind: [row for row in rows if row['kind'] == kind]
               for kind in ('week', 'month', 'milestone', 'size')}
    weeks, months = grouped['week'], grouped['month']
    if (not all(grouped.values()) or set(row['kind'] for row in rows) != set(grouped)
            or sum(row['value'] for row in weeks) != sum(row['value'] for row in months)
            or any(row['date'].weekday() for row in weeks)
            or any(not FIRST <= row['date'] <= LAST for row in grouped['milestone'])
            or any(not (ROOT / row['source']).is_file() for row in grouped['milestone'])):
        raise ValueError('The evolution ledger is inconsistent.')
    return grouped


def header(draw, width, title, subtitle, *, scale=1.0):
    pad = round(44 * scale)
    draw.rectangle((0, 0, width - 1, round(10 * scale)), fill=BRAND)
    draw.text((pad, round(32 * scale)), 'MEGALODON', font=font(round(21 * scale), bold=True), fill=BRAND)
    draw.text((width - pad, round(32 * scale)), REVIEW, font=font(round(20 * scale)), fill=SECONDARY, anchor='ra')
    draw.text((pad - 2, round(77 * scale)), title, font=font(round(49 * scale), bold=True), fill=INK)
    draw.text((pad, round(149 * scale)), subtitle, font=font(round(25 * scale)), fill=SECONDARY)


def bar(draw, left, right, base, top, fill):
    draw.rounded_rectangle((left, top, right, base), radius=4, fill=fill)
    if base - top > 4:
        draw.rectangle((left, base - 4, right, base), fill=fill)


def evolution(data):
    weeks, milestones, sizes = data['week'], data['milestone'], data['size']
    total = sum(row['value'] for row in weeks)
    days = (LAST - FIRST).days + 1
    # A list longer than seven rows pushes the footnote and the frame down.
    extra = max(0, (len(milestones) + 1) // 2 - 7) * 38
    image = Image.new('RGB', (1200, 1040 + extra), PAPER)
    draw = ImageDraw.Draw(image)
    header(draw, 1200, 'Development history',
           f'{total:,} commits on main in {days} days, {short(FIRST)} to {short(LAST)} 2026')

    # Three headline tiles share one neutral treatment; none is a status.
    tiles = ((f'{total:,}', 'commits on main'),
             (str(sizes[-1]['value']), f"Markdown files on {short(sizes[-1]['date'])}"),
             (f"{sizes[0]['value']} → {sizes[-1]['value']}", f"documents, {short(sizes[0]['date'])} to {short(sizes[-1]['date'])}"))
    for index, (value, label) in enumerate(tiles):
        x = 44 + index * 377
        draw.rounded_rectangle((x, 211, x + 359, 301), radius=9, fill='#0c2a3d')
        draw.text((x + 16, 219), value, font=font(30, bold=True), fill=INK)
        draw.text((x + 16, 262), label, font=font(21), fill=SECONDARY)

    left, right, base, top = 92, 1156, 600, 372
    peak = max(row['value'] for row in weeks)
    ceiling = 220
    draw.text((44, 326), 'Commits per week', font=font(24, bold=True), fill=INK)
    draw.text((1156, 329), 'Weeks start on Monday, Central time', font=font(20), fill=SECONDARY, anchor='ra')
    for tick in (0, 100, 200):
        y = base - (base - top) * tick / ceiling
        draw.line((left, y, right, y), fill=RULE, width=1)
        draw.text((left - 10, y), str(tick), font=font(19), fill=SECONDARY, anchor='rm')
    slot = (right - left) / len(weeks)
    for index, row in enumerate(weeks):
        x = left + slot * index
        partial = index in (0, len(weeks) - 1)
        height = (base - top) * row['value'] / ceiling
        bar(draw, x + 8, x + slot - 8, base, base - height, PARTIAL if partial else BAR)
        if partial or row['value'] == peak:
            draw.text((x + slot / 2, base - height - 8), str(row['value']), font=font(20, bold=True), fill=INK, anchor='mb')
        if index == 0 or (index % 2 == 1 and index > 1):
            draw.text((x + slot / 2, base + 12), short(row['date']), font=font(18), fill=SECONDARY, anchor='ma')
    draw.rounded_rectangle((92, 648, 112, 664), radius=3, fill=PARTIAL)
    draw.text((122, 656), f'Amber bars cover partial weeks. The count runs from {FIRST:%A} {FIRST.day} {FIRST:%B} '
              f'to {LAST:%A} {LAST.day} {LAST:%B}.',
              font=font(18), fill=SECONDARY, anchor='lm')

    draw.text((44, 700), 'When each area first appeared', font=font(24, bold=True), fill=INK)
    axis_left = left + slot * (FIRST - weeks[0]['date']).days / 7
    axis_right = left + slot * ((LAST - weeks[0]['date']).days + 1) / 7
    line_y = 760
    draw.line((axis_left, line_y, axis_right, line_y), fill=SECONDARY, width=2)
    previous = None
    for number, row in enumerate(milestones, 1):
        x = left + slot * ((row['date'] - weeks[0]['date']).days + 0.5) / 7
        raised = previous is not None and x - previous[0] < 34 and not previous[1]
        y = line_y - 30 if raised else line_y
        if raised:
            draw.line((x, y, x, line_y), fill=SECONDARY, width=2)
        draw.ellipse((x - 15, y - 15, x + 15, y + 15), fill=MARKER_TINT, outline=PAPER, width=2)
        draw.text((x, y), str(number), font=font(17, bold=True), fill=MARKER_INK, anchor='mm')
        previous = (x, raised)
    half = (len(milestones) + 1) // 2
    for number, row in enumerate(milestones, 1):
        column, line = divmod(number - 1, half)
        # Rows tighten once a column holds six, so the list stays above the footnote.
        x, y = 44 + column * 562, 806 + line * (33 if half <= 5 else 30)
        draw.ellipse((x, y - 13, x + 26, y + 13), fill=MARKER_TINT)
        draw.text((x + 13, y), str(number), font=font(15, bold=True), fill=MARKER_INK, anchor='mm')
        draw.text((x + 38, y), short(row['date']), font=font(19, bold=True), fill=INK, anchor='lm')
        draw.text((x + 126, y), row['label'], font=font(18), fill=INK, anchor='lm')
    draw.text((44, 1008 + extra), 'A marker is the day a guide for that area first reached main. Counts are first-parent commits.',
              font=font(19), fill=SECONDARY)
    return image


def compact(data):
    months, milestones, sizes = data['month'], data['milestone'], data['size']
    total = sum(row['value'] for row in months)
    image = Image.new('RGB', (600, max(880, 566 + 33 * len(milestones))), PAPER)
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, 599, 7), fill=BRAND)
    draw.text((24, 25), 'MEGALODON', font=font(18, bold=True), fill=BRAND)
    draw.text((576, 25), REVIEW, font=font(16), fill=SECONDARY, anchor='ra')
    draw.text((24, 65), 'Development history', font=font(37, bold=True), fill=INK)
    draw.text((24, 122), f'{total:,} commits, {short(FIRST)} to {short(LAST)} 2026', font=font(23), fill=SECONDARY)
    draw.text((24, 178), 'Commits by month', font=font(21, bold=True), fill=INK)
    ceiling = max(row['value'] for row in months)
    for index, row in enumerate(months):
        y = 218 + index * 50
        partial = index == len(months) - 1
        draw.text((24, y + 17), row['label'], font=font(21), fill=INK, anchor='lm')
        width = 330 * row['value'] / ceiling
        draw.rounded_rectangle((156, y, 156 + width, y + 34), radius=4, fill=PARTIAL if partial else BAR)
        draw.rectangle((156, y, 160, y + 34), fill=PARTIAL if partial else BAR)
        draw.text((166 + width, y + 17), str(row['value']), font=font(21, bold=True), fill=INK, anchor='lm')
    draw.text((24, 432), f"Docs grew from {sizes[0]['value']} on {short(sizes[0]['date'])} to {sizes[-1]['value']} on {short(sizes[-1]['date'])}.",
              font=font(19), fill=SECONDARY)
    draw.line((24, 470, 576, 470), fill=RULE, width=2)
    draw.text((24, 492), 'When each area first appeared', font=font(21, bold=True), fill=INK)
    for index, row in enumerate(milestones):
        y = 546 + index * 33
        draw.text((24, y), short(row['date']), font=font(18, bold=True), fill=INK, anchor='lm')
        draw.text((104, y), row['label'], font=font(18), fill=INK, anchor='lm')
    return image


def png(image):
    output = BytesIO()
    image.save(output, format='PNG', optimize=True)
    return output.getvalue()


def verify_git(data):
    """Recount first-parent commits by author date in Central time."""
    stamps = subprocess.run(
        ('git', '-C', str(ROOT), 'log', '--first-parent', '--format=%ad', '--date=format-local:%Y-%m-%d',
         CUTOFF),
        check=True, capture_output=True, text=True, env={**os.environ, 'TZ': 'America/Chicago'}).stdout.split()
    days = [date.fromisoformat(stamp) for stamp in stamps]
    weeks = Counter(day - timedelta(days=day.weekday()) for day in days)
    months = Counter(day.replace(day=1) for day in days)
    return (weeks == {row['date']: row['value'] for row in data['week']}
            and months == {row['date']: row['value'] for row in data['month']}
            and min(days) == FIRST and max(days) == LAST)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='Check outputs without writing files.')
    parser.add_argument('--verify-git', action='store_true',
                        help='Recount the ledger from a full local history; needs Git and an unshallow clone.')
    options = parser.parse_args()
    try:
        data = load()
    except (KeyError, ValueError) as error:
        parser.error(str(error))
    if options.verify_git and not verify_git(data):
        parser.error('The evolution ledger does not match the counted history.')
    outputs = {
        ASSETS / 'project-evolution.png': png(evolution(data)),
        ASSETS / 'project-evolution-mobile.png': png(compact(data)),
    }
    for path, content in outputs.items():
        if options.check:
            if not path.is_file() or path.read_bytes() != content:
                parser.error(f'{path.relative_to(ROOT)} is out of date.')
        else:
            path.write_bytes(content)


if __name__ == '__main__':
    main()
