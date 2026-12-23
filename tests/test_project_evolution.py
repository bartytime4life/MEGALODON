"""Offline consistency checks for the project evolution ledger and its guide."""
import csv
from datetime import date
import hashlib
import os
from pathlib import Path
import re

import pytest

ROOT = Path(__file__).resolve().parents[1]

# Only the explicitly identified extracted sdist omits the evolution inputs.
# A missing ledger in a full checkout must fail, not skip.
pytestmark = pytest.mark.skipif(
    os.environ.get("MEGALODON_DOCS_SDIST") == "1" and (ROOT / "PKG-INFO").is_file(),
    reason="the evolution ledger and pictures are not part of the source distribution")


def ledger():
    with (ROOT / "docs/project-evolution.tsv").open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream, delimiter="\t"))


def test_weekly_and_monthly_counts_describe_the_same_history():
    rows = ledger()
    weeks = [row for row in rows if row["kind"] == "week"]
    months = [row for row in rows if row["kind"] == "month"]
    assert sum(int(row["value"]) for row in weeks) == sum(int(row["value"]) for row in months) == 1313
    days = [date.fromisoformat(row["date"]) for row in weeks]
    assert all(day.weekday() == 0 for day in days)
    assert all((later - earlier).days == 7 for earlier, later in zip(days, days[1:], strict=False))


def test_every_marker_names_a_tracked_guide_inside_the_charted_period():
    markers = [row for row in ledger() if row["kind"] == "milestone"]
    assert len(markers) == 14
    for row in markers:
        assert date(2026, 9, 6) <= date.fromisoformat(row["date"]) <= date(2026, 12, 22)
        assert (ROOT / row["source"]).is_file()
        assert row["label"] and len(row["label"]) <= 46


def test_recorded_digests_match_the_committed_charts():
    guide = (ROOT / "assets/docs/README.md").read_text(encoding="utf-8")
    recorded = dict(re.findall(r"\| \[(project-evolution[\w-]*\.png)\]\([^)]+\) \| [^|]+ \| `([0-9a-f]{64})` \|", guide))
    assert set(recorded) == {"project-evolution.png", "project-evolution-mobile.png"}
    for name, expected in recorded.items():
        assert hashlib.sha256((ROOT / "assets/docs" / name).read_bytes()).hexdigest() == expected
