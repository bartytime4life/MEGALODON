"""Recompute pilot results from saved fictional responses with no provider."""

import hashlib
import json
import math
from collections import Counter
from pathlib import Path
from statistics import median

ROOT = Path(__file__).resolve().parent
SHA256 = "a7b1b915d5eb08d1080812550e71e9447d7557ebb8eaedf7af6d8834f3b3f1fa"


def unique(pairs):
    obj = dict(pairs)
    if len(pairs) != len(obj):
        raise ValueError("Duplicate field")
    return obj


def reject(value):
    raise ValueError(value)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, allow_nan=False)


def score(answer, expected, finish):
    if finish != "stop":
        return "incomplete"
    try:
        obj = json.loads(answer, object_pairs_hook=unique, parse_constant=reject)
        if not isinstance(obj, dict) or obj.keys() != expected.keys():
            return "fields"
        return "exact" if canonical(obj) == canonical(expected) else "values"
    except ValueError:
        return "syntax"


def cases():
    raw = (ROOT / "cases.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError("Case digest mismatch")
    return json.loads(raw)


def read(name):
    deck = cases()
    records = []
    end = 0
    for i, line in enumerate(
        (ROOT / (name + ".jsonl")).read_text(encoding="utf-8").splitlines()
    ):
        row = json.loads(line, object_pairs_hook=unique, parse_constant=reject)
        case = deck[i % len(deck)]
        if row["id"] != case["id"] or row["start"] + 0.001 < end:
            raise ValueError("Out-of-order record")
        if not all(
            row[k] > 0 for k in ("tokens", "eval_ns", "seconds", "resident_bytes")
        ):
            raise ValueError("Invalid measurement")
        end = row["start"] + row["seconds"]
        row["group"] = case["group"]
        row["result"] = score(row["answer"], case["expected"], row["finish"])
        row["tps"] = row["tokens"] * 1e9 / row["eval_ns"]
        records.append(row)
    return records


def summary(rows):
    latencies = sorted(r["seconds"] for r in rows)
    return dict(
        requests=len(rows),
        exact=sum(r["result"] == "exact" for r in rows),
        median_s=round(median(latencies), 2),
        p95_s=latencies[math.ceil(0.95 * len(rows)) - 1],
        median_tps=round(median(r["tps"] for r in rows), 2),
        end_s=round(rows[-1]["start"] + rows[-1]["seconds"], 3),
        min_free_pct=min(r["free_pct"] for r in rows),
        max_model_gb=round(max(r["resident_bytes"] for r in rows) / 1e9, 2),
    )


def report():
    first, repeated = read("first"), read("endurance")
    if len(first) != 100 or not repeated or repeated[-1]["start"] >= 1800:
        raise ValueError("Check phase boundaries")
    if repeated[-1]["start"] + repeated[-1]["seconds"] < 1799:
        raise ValueError("Endurance run incomplete")
    for label, rows in (("first", first), ("endurance", repeated)):
        print(label, summary(rows), dict(Counter(r["result"] for r in rows)))
        for group in sorted({r["group"] for r in rows}):
            part = [r for r in rows if r["group"] == group]
            print(group, sum(r["result"] == "exact" for r in part), "/", len(part))
    pairs = Counter(
        (first[r["id"] - 1]["result"] == "exact", r["result"] == "exact")
        for r in repeated
    )
    print("Exact on (first, repeat)", dict(pairs))
    for start in range(0, 1800, 600):
        part = [r for r in repeated if start <= r["start"] < start + 600]
        print("Window starting at second", start, summary(part))


if __name__ == "__main__":
    report()
