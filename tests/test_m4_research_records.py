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


def test_m4_matched_runs():
    from statistics import median

    docs = Path(__file__).resolve().parents[1] / "docs"
    research = docs / "research"
    data = json.loads((research / "qwen-m4-comparison.json").read_text(encoding="utf-8"))
    cases = json.loads((research / data["cases_file"]).read_text(encoding="utf-8"))["cases"]
    report = (docs / "qwen-m4-research.md").read_text(encoding="utf-8").splitlines()
    assert len(data["system_prompts"]) == len(cases) == 6
    assert len(data["runs"]) == 5
    assert {(r["model"], r["mode"]) for r in data["runs"]} == {
        ("Qwen4", "Direct"), ("Qwen4", "Guided"), ("Qwen4", "Low"),
        ("Qwen3.8 MLX", "Guided"), ("Qwen3.8 MLX", "Low"),
    }
    for run in data["runs"]:
        rows = run["rows"]
        assert [row["case"] for row in rows] == list(range(1, 7))
        for row, case in zip(rows, cases, strict=True):
            try:
                actual = json.loads(row["answer"])
            except json.JSONDecodeError:
                actual = None
            assert row["correct"] is (
                json.dumps(actual, sort_keys=True) == json.dumps(case["expected"], sort_keys=True)
            )
        seconds = [r["seconds"] for r in rows]
        assert (
            f"| {run['model']} | {run['mode']} | {sum(r['correct'] for r in rows)}/6 | "
            f"{median(r['tps'] for r in rows):.2f} | {median(seconds):.2f} | {sum(seconds):.2f} |"
        ) in report
        if run["model"] == "Qwen4" and run["mode"] == "Low":
            assert rows[3]["finish"] == "length" and rows[3]["tokens"] == 1536
            assert rows[3]["unfinished_thinking"] and not rows[3]["answer"]
