"""Compare three supplied Help reviews offline. No model or participant is contacted."""
from __future__ import annotations

import argparse
import json
from math import ceil
from pathlib import Path
from statistics import median
import sys

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from megalodon.model_evidence_io import parse_evidence_json, read_evidence_bytes  # noqa: E402
from tools import local_ai_help_handoff as handoff  # noqa: E402
from tools import local_ai_help_review as review  # noqa: E402

SCHEMA = "megalodon-doc-help-comparison-v1"
ARMS = ("help", "excerpts", "explanation")
DEADLINE = 180


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError("HELP_COMPARISON_INVALID")


def _summarize(rows: list, scores: dict, times: dict) -> tuple[dict, dict]:
    """Match timings by opaque case ID. Only the v1 scorer decides correctness."""
    _require(type(times) is dict and times.keys() == review.CASE_IDS)
    for row in rows:
        seconds = times[row["id"]]
        _require(seconds is None or (type(seconds) is int and 1 <= seconds <= DEADLINE))
        if seconds is None or seconds == DEADLINE:
            _require(row["outcome"] == "ERROR")

    failed = set(scores["failed_case_ids"])
    correct = {case: seconds for case, seconds in times.items() if case not in failed}
    ordered = sorted(correct.values())
    # Keep the full outcome matrix and claim counts, but no private per-case results.
    summary = {key: value for key, value in scores.items() if key != "failed_case_ids"}
    summary.update(
        attempts=len(rows),
        correct=len(correct),
        missed=len(failed),
        abstentions=sum(row["outcome"] == "ABSTAIN" for row in rows),
        timeouts=sum(t == DEADLINE for t in times.values()),
        missing_times=sum(t is None for t in times.values()),
        median_correct_seconds=median(ordered) if ordered else None,
        p90_correct_seconds=ordered[ceil(0.9 * len(ordered)) - 1] if ordered else None,
    )
    return summary, correct


def _paired(control: dict, explanation: dict) -> dict:
    differences = [explanation[k] - control[k] for k in control.keys() & explanation.keys()]
    return {
        "both_correct": len(differences),
        "median_explanation_minus_control_seconds": median(differences) if differences else None,
    }


def compare(records: list, *, expected_spec_sha256: str) -> dict:
    """Compare like rounds and cases, without authenticating any supplied labels."""
    _require(type(records) is list and len(records) == len(ARMS))
    _require(review._digest_syntax(expected_spec_sha256))
    rounds = [{"round": index, "arms": {}} for index in range(1, 4)]
    correct = {}
    for arm, record in zip(ARMS, records, strict=True):
        _require(review._fields(record, "schema arm spec review seconds_by_case"))
        _require(record["schema"] == SCHEMA and record["arm"] == arm)
        spec = record["spec"]
        _require(handoff.spec_digest(spec) == expected_spec_sha256)
        supplied = record["review"]
        scores = review.score(supplied, expected_key_sha256=spec["key_sha256"])
        times = record["seconds_by_case"]
        _require(type(times) is list and len(times) == len(rounds))
        correct[arm] = []
        for result, rows, scored, elapsed in zip(
            rounds, supplied["rounds"], scores["rounds"], times, strict=True
        ):
            summary, accepted = _summarize(rows, scored, elapsed)
            result["arms"][arm] = summary
            correct[arm].append(accepted)

    for index, result in enumerate(rounds):
        result["paired_with_explanation"] = {
            control: _paired(correct[control][index], correct["explanation"][index])
            for control in ("help", "excerpts")
        }
    return {
        "schema": SCHEMA,
        "state": "SUPPLIED_HELP_REVIEWS_COMPARED",
        "rounds": rounds,
        "timing_verified": False,
        **review._authority(),
    }


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ValueError("HELP_COMPARISON_INVALID")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(prog="local_ai_help_comparison", description=__doc__, allow_abbrev=False)
    parser.add_argument("records", nargs=3, metavar="FILE",
                        help="Three files in order: built-in Help, fixed excerpts, explanation.")
    parser.add_argument("--expected-spec-sha256", required=True, action="append",
                        help="One independently retained pre-run specification digest.")
    try:
        args = parser.parse_args(argv)
        _require(len(args.expected_spec_sha256) == 1)
        expected = args.expected_spec_sha256[0]
        _require(review._digest_syntax(expected))
        records = [parse_evidence_json(read_evidence_bytes(path)) for path in args.records]
        result = compare(records, expected_spec_sha256=expected)
    except ValueError:
        print(json.dumps({"schema": SCHEMA, "state": "REFUSED",
                          "error_code": "HELP_COMPARISON_INVALID", **review._authority()},
                         sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
