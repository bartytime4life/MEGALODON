"""Recompute the Linux help tables without running a provider or the HUD."""

import hashlib
import json
import re
from pathlib import Path
from statistics import median

DOCS = Path(__file__).resolve().parents[1] / "docs"
RECORD = DOCS / "research/qwen-linux-help-2026-12-13.json"
REPORT = DOCS / "qwen-linux-help.md"


def unique(items):
    assert len(dict(items)) == len(items)
    return dict(items)


def load():
    return json.loads(RECORD.read_text(encoding="utf-8"), object_pairs_hook=unique)


def test_frozen_help_inputs():
    data = load()
    pack = json.dumps(data["pack"], indent=2, ensure_ascii=False) + "\n"
    assert hashlib.sha256(pack.encode()).hexdigest() == (
        "bcaac96379cb8202d46f884f4fa8df6acb2c2b5aa9e10c7feb1382393b0175e4"
    )
    assert hashlib.sha256(data["revision"].encode()).hexdigest() == (
        "d30c450d7afa7e1509eea9986ec40b624ded9d3aa625e3c342a9741a0de9074a"
    )


def test_help_generation_table():
    data = load()
    cases = data["pack"]["cases"]
    lines = REPORT.read_text(encoding="utf-8").splitlines()
    assert set(data["runs"]) == {"initial", "revised"}
    for prompt, rows in data["runs"].items():
        assert len(rows) == 42
        answers = {}
        for profile in ("fast", "long", "deep"):
            block = [r for r in rows if r["profile"] == profile]
            decisions = positives = negatives = 0
            errors = []
            answers[profile] = []
            for row, case in zip(block, cases, strict=True):
                assert row["id"] == case["id"]
                assert row["version"] == "0.40.21" and row["stop"] == "stop"
                assert type(row["elapsed_ms"]) is int and row["elapsed_ms"] > 0
                if row["outcome"] == "ERROR":
                    assert row["reason"] == "format"
                    errors.append(row["id"])
                    continue
                payload = {k: row[k] for k in ("outcome", "explanation", "sources")}
                answers[profile].append(payload)
                if prompt == "revised":
                    assert json.loads(row["raw"], object_pairs_hook=unique) == payload
                assert row["outcome"] in ("ANSWER", "ABSTAIN")
                assert 1 <= len(row["explanation"].split()) <= 45
                ids = row["sources"]
                assert isinstance(ids, list) and len(ids) == len(set(ids))
                assert set(ids) <= set(data["pack"]["manual"])
                if row["outcome"] == case["expected"]:
                    decisions += 1
                    if set(ids) == set(case["sources"]):
                        if case["expected"] == "ANSWER":
                            positives += 1
                        else:
                            negatives += 1
            rejected = prompt == "initial" and profile == "deep"
            assert errors == (["T02", "T05", "T10", "T13"] if rejected else [])
            typical = median(row["elapsed_ms"] for row in block[1:])
            assert (
                f"| {prompt.title()} | {profile.title()} | {decisions}/14 | "
                f"{positives}/10 | {negatives}/4 | {positives + negatives}/14 | "
                f"{len(errors)} | {block[0]['elapsed_ms']} | {typical} |"
            ) in lines
        assert answers["fast"] == answers["long"]


def tokens(text):
    return set(re.findall("[a-z0-9]+", text.lower()))


def test_help_retrieval_table():
    data = load()
    manual = data["pack"]["manual"]
    cases = [case for case in data["pack"]["cases"] if case["sources"]]
    lines = REPORT.read_text(encoding="utf-8").splitlines()
    for method, name in (("lexical", "Word overlap"), ("embed", "Qwen3 embedding 0.6B")):
        misses = {1: [], 3: []}
        for row, case in zip(data["retrieval"], cases, strict=True):
            assert row["id"] == case["id"]
            scores = row[method]
            assert scores.keys() == manual.keys()
            assert all(-1 <= score <= 1 for score in scores.values())
            if method == "lexical":
                query = tokens(case["question"])
                for key, text in manual.items():
                    words = tokens(text)
                    assert scores[key] == len(query & words) / len(query | words)
            ranked = sorted(scores, key=lambda key: (-scores[key], key))
            for k in misses:
                if not set(case["sources"]).issubset(ranked[:k]):
                    misses[k].append(case["id"])
        assert misses[3] == (["T01", "T04"] if method == "lexical" else [])
        assert f"| {name} | {10-len(misses[1])}/10 | {10-len(misses[3])}/10 |" in lines
