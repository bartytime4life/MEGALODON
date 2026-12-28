"""Check historical replay invariants without enforcing machine-specific timings."""
import json
from pathlib import Path
from statistics import median


def test_advancing_panel_receipt():
    docs = Path(__file__).resolve().parents[1] / "docs"
    receipt = json.loads((docs / "benchmarks/advancing-panel.json").read_text(encoding="utf-8"))
    guide = (docs / "performance-lab.md").read_text(encoding="utf-8")
    assert receipt["base"] in guide
    for case in ("stable", "one_rate"):
        times, edits, hashes = [], [], set()
        for side in ("before", "after"):
            trials = [r[case] for r in receipt[side]]
            assert len(trials) == 5
            assert all(t["requests"] == 81 and t["draws"] == 162 for t in trials)
            hashes.update(t["dom_sha256"] for t in trials)
            times.append(median(t["median_ms"] for t in trials))
            edits.append(median(t["mutations"] for t in trials))
        assert len(hashes) == 1 and edits[1] < edits[0]
        assert f"{times[0]:.1f} → {times[1]:.1f} ms | {edits[0]:,} → {edits[1]:,}" in guide
