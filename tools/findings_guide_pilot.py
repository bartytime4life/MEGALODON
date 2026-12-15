"""Score one matched pair of fictional Findings worksheets offline."""

import json
from statistics import median
import sys

from megalodon.model_evidence_io import parse_evidence_json, read_evidence_bytes

SCHEMA = "findings-guide-pilot-v1"
# Independent origins, first holder, second holder, both activities authorized.
KEY = {"A": "NAAY", "B": "YABN", "C": "?B??", "D": "N???"}
FIELDS = ("YN?", "AB?", "AB?", "YN?")
LIMIT = 180


def require(condition):
    if not condition:
        raise ValueError("INVALID_WORKSHEET")


def review(row, expected):
    require(type(row) is dict and row.keys() == {"seconds", "answer"})
    seconds, answer = row["seconds"], row["answer"]
    require(type(seconds) is int and 1 <= seconds <= LIMIT)
    require(type(answer) is str and len(answer) == len(FIELDS))
    require(all(c in allowed + "-" for c, allowed in zip(answer, FIELDS, strict=True)))
    # Deadline is exclusive. Even a complete late answer cannot earn credit.
    timeout = seconds == LIMIT
    correct = not timeout and answer == expected
    unsupported = sum(c not in "?-" and c != truth
                      for c, truth in zip(answer, expected, strict=True))
    return {
        "elapsed_seconds": seconds,
        "correct": correct,
        "correct_seconds": seconds if correct else None,
        "timeout": timeout,
        "incomplete": "-" in answer,
        "unsupported_claims": unsupported,
    }


def summarize(rows):
    require(type(rows) is dict and rows.keys() == KEY.keys())
    cases = {case: review(rows[case], key) for case, key in KEY.items()}
    items = list(cases.values())
    times = [r["correct_seconds"] for r in items if r["correct"]]
    return {
        "reviews": len(items),
        "correct": len(times),
        "missed": len(items) - len(times),
        "timeouts": sum(r["timeout"] for r in items),
        "incomplete": sum(r["incomplete"] for r in items),
        "unsupported_claims": sum(r["unsupported_claims"] for r in items),
        "total_seconds": sum(r["elapsed_seconds"] for r in items),
        "median_correct_seconds": median(times) if times else None,
        "cases": cases,
    }


def score(value):
    require(type(value) is dict and value.keys() == {"schema", "plain", "guided"})
    require(value["schema"] == SCHEMA)
    plain, guided = summarize(value["plain"]), summarize(value["guided"])
    differences = {}
    for case in KEY:
        left, right = plain["cases"][case], guided["cases"][case]
        if left["correct"] and right["correct"]:
            differences[case] = right["elapsed_seconds"] - left["elapsed_seconds"]
    return {
        "schema": SCHEMA,
        "scope": "supplied fictional worksheets, timing and reviewer origin unverified",
        "plain": plain,
        "guided": guided,
        "both_correct_pairs": len(differences),
        "guided_minus_plain_seconds_when_both_correct": differences,
        "model_executed": False,
        "operational_ai_authorized": False,
    }


def main(argv):
    try:
        require(len(argv) == 1)
        result = score(parse_evidence_json(read_evidence_bytes(argv[0], maximum=4096)))
    except ValueError:
        print(json.dumps({"schema": SCHEMA, "state": "REFUSED"}))
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
