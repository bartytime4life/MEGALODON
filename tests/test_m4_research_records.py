"""Replay saved synthetic answers only. No provider or generated code runs."""

import json
from pathlib import Path


def test_m4_saved_answers():
    docs = Path(__file__).resolve().parents[1] / "docs"
    data = json.loads((docs / "research/qwen-m4-2026-12-13.json").read_text(encoding="utf-8"))
    report = (docs / "qwen-m4-research.md").read_text(encoding="utf-8")
    groups = {
        "4B": ("small", "small-structured"),
        "Quick": ("quick", "barta-m4-quick-structured"),
        "Research": ("baseline", "barta-m4-research-structured"),
        "MLX": ("mlx38", "mlx38-structured", "low"),
    }
    assert len(data["cases"]) == 6
    assert set(data["runs"]) == {f"{name}.jsonl" for group in groups.values() for name in group}
    for profile, group in groups.items():
        scores = []
        for name in group:
            rows = data["runs"][f"{name}.jsonl"]
            assert [row["case"] for row in rows] == list(range(1, 7))
            for row, case in zip(rows, data["cases"], strict=True):
                try:
                    actual = json.loads(row["answer"])
                except json.JSONDecodeError:
                    accepted = False
                else:
                    accepted = json.dumps(actual, sort_keys=True) == json.dumps(
                        case["expected"], sort_keys=True
                    )
                assert row["correct"] is accepted, (name, row["case"])
            scores.append(f"{sum(row['correct'] for row in rows)}/6")
        if len(scores) == 2:
            scores.append("Untested")
        assert f"| {profile} | {' | '.join(scores)} |" in report.splitlines()
