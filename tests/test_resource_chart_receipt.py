"""Recompute the historical chart table without timing a CI runner."""
import json
import math
from pathlib import Path
from statistics import median


def test_chart_receipt_matches_published_table():
    docs = Path(__file__).resolve().parents[1] / "docs"
    data = json.loads((docs/"benchmarks/resource-charts.json").read_text(encoding="utf-8"))
    guide = (docs/"performance-lab.md").read_text(encoding="utf-8")
    assert data["base"] != data["candidate"]
    assert all(data[k] in guide for k in ("base", "candidate"))
    for case, label in (("stable", "Unchanged observations"), ("one_rate", "One app read rate changes")):
        cells = []
        hashes = set()
        for phase, count in (("before", 162), ("after", 0)):
            trials = data["trials"][phase]
            assert len(trials) == 3
            times = []
            for trial in trials:
                run = trial[case]
                assert trial["width_at_390"] == 390
                assert (run["requests"], run["draws"], len(run["durations"])) == (81, count, 75)
                assert all(math.isfinite(t) and t >= 0 for t in run["durations"])
                times.extend(run["durations"])
                hashes.add(run["table_sha256"])
            p95 = sorted(times)[math.ceil(.95*len(times))-1]
            cells.append(f"{median(times):.1f} / {p95:.1f} ms")
        assert len(hashes) == 1
        assert f"| {label} | {cells[0]} | {cells[1]} | 162 → 0 |" in guide
