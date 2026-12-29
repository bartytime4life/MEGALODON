"""Draw assets/docs/atlas/growth.svg from the tree checkpoints.

    python tools/render_growth.py          # write
    python tools/render_growth.py --check  # compare

One point is the last checkpoint of a day in docs/history/atlas/checkpoints.tsv,
placed by its date. Add a row there to extend the chart.
"""
from __future__ import annotations

import argparse
import csv
from datetime import date
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "docs/history/atlas/checkpoints.tsv"
TARGET = ROOT / "assets/docs/atlas/growth.svg"
SERIES = (("markdown", "Markdown", "#ffca77", 58), ("package_python", "Package Python", "#56efdb", 334),
          ("python_test_modules", "Test modules", "#a6bafe", 610))
LEFT, RIGHT, BOTTOM, TOP, HIGHEST = 90, 845, 457, 187, 700


def render():
    with SOURCE.open(encoding="utf-8", newline="") as file:
        days = {date.fromisoformat(row["checkpoint"]): row for row in csv.DictReader(file, delimiter="\t")}
    first, last = min(days), max(days)
    if max(int(row[key]) for row in days.values() for key, *_ in SERIES) > HIGHEST:
        raise SystemExit("Raise HIGHEST: a count no longer fits the chart.")

    def x(day):
        return LEFT + (day - first).days * (RIGHT - LEFT) / (last - first).days

    def y(count):
        return BOTTOM - count * (BOTTOM - TOP) / HIGHEST
    out = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 940 580" width="940" height="580" role="img">',
           f'<title>Three kinds of files on main</title><desc>Snapshots from {first:%B} {first.day} through {last:%B} {last.day}, {last.year}: '
           "every Sunday, and the last day shown. All lines start from the same zero baseline. Exact counts are in the linked checkpoints table.</desc>",
           '<rect width="940" height="580" rx="20" fill="#051927"/><g font-family="DejaVu Sans,sans-serif" fill="#f1fbff">',
           f'<text x="49" y="55" font-size="22" letter-spacing="3" fill="#6ee7da">REPOSITORY HISTORY  /  {last.year}</text>',
           '<text x="46" y="111" font-size="41" font-weight="bold">What grew alongside the code?</text>']
    for count in range(0, HIGHEST + 1, 100):
        out.append(f'<path stroke="#2e4958" d="M{LEFT} {y(count):.1f}H{RIGHT}"/>'
                   f'<text font-size="19" text-anchor="end" x="78" y="{y(count) + 7:.1f}">{count}</text>')
    ordered = sorted(days)
    for n in range(5):
        # Five evenly spaced dates; the first and last are the ends of the record.
        day = date.fromordinal(first.toordinal() + round((last - first).days * n / 4))
        out.append(f'<text x="{x(day):.1f}" y="496" font-size="21" text-anchor="middle">{day:%d %b}</text>')
    for key, label, color, left in SERIES:
        points = [(x(day), y(int(days[day][key]))) for day in ordered]
        out.append(f'<text x="{left}" y="158" font-size="23" font-weight="bold" fill="{color}">{label}  {days[last][key]}</text>'
                   f'<polyline stroke="{color}" points="{" ".join(f"{a:.1f},{b:.1f}" for a, b in points)}" fill="none" stroke-width="4" stroke-linejoin="round"/>'
                   + "".join(f'<circle cx="{a:.1f}" cy="{b:.1f}" r="4.6" fill="{color}"/>' for a, b in points))
    out.append('<text x="49" y="542" font-size="19" fill="#b9ced8">Files at each checkpoint   ·   Not a count of features   ·   '
               f'main @ {days[last]["main_sha"][:8]}</text></g></svg>')
    return "\n".join(out) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare, and write nothing")
    args = parser.parse_args(argv)
    if args.check:
        if TARGET.read_text(encoding="utf-8") != render():
            print("out of date: growth.svg")
            return 1
        return 0
    TARGET.write_text(render(), encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
