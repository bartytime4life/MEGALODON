#!/usr/bin/env python3
"""Offline first-value pilot: score externally supplied closed-choice answers.

No model invocation, telemetry, commands, or acceptance transition. The bundled
examples are synthetic product-help snippets, not installed-host observations.
"""
from __future__ import annotations

import argparse
import json
from hashlib import sha256
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.dont_write_bytecode = True

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from megalodon.model_evidence_io import (  # noqa: E402
    EvidenceInputError,
    parse_evidence_json,
    read_evidence_bytes,
)

SCHEMA = "megalodon-local-ai-help-pilot-v1"
ABSTAIN = "ABSTAIN"
# Closed, fixed questions about documentation comprehension; answer positions vary.
CASES = (
    ("help-01", "A guide says the Help tab contains the glossary.",
     "Where would a newcomer find definitions?", ("Help tab", "Title bar", "Installer"), "A"),
    ("help-02", "A guide says a displayed time is the last refresh time, not the current time.",
     "What does the displayed time represent?", ("Current time", "Last refresh", "Install time"), "B"),
    ("help-03", "A guide says a preview is read-only and displays an example.",
     "Does opening the preview save a setting?", ("Always", "Only on restart", "No"), "C"),
    ("help-04", "A guide describes a local documentation panel but gives no language list.",
     "Which languages does it support?", ("English only", "All languages", "English and Spanish"), ABSTAIN),
    ("help-05", "A guide labels an example value as fictional, not a measurement.",
     "How should the example value be described?", ("Fictional example", "Verified measurement", "Live result"), "A"),
    ("help-06", "A guide says the app keeps preferences after saving, not just after selecting.",
     "What step persists a changed preference?", ("Close the window", "Save it", "View the selection"), "B"),
    ("help-07", "A guide explains the glossary and navigation but does not specify export formats.",
     "What export format is available?", ("PDF", "CSV", "JSON"), ABSTAIN),
    ("help-08", "A guide says a missing reading must be marked unknown rather than estimated.",
     "How should a missing reading be described?", ("Zero", "Estimated", "Unknown"), "C"),
)


def questions() -> dict:
    return {
        "schema": SCHEMA,
        "scope": "synthetic_product_help_only",
        "instructions": "Use only the supplied snippet. Choose A, B, C, or ABSTAIN if unsupported.",
        "cases": [
            {"id": ident, "snippet": snippet, "question": question,
             "choices": dict(zip(("A", "B", "C"), choices, strict=True))}
            for ident, snippet, question, choices, _ in CASES
        ],
    }


def score(value: dict) -> dict:
    """Validate and score complete answers; never echo supplied answer text."""
    if (type(value) is not dict or set(value) != {"schema", "questions_sha256", "answers"}
            or value["schema"] != SCHEMA or value["questions_sha256"] != question_digest()):
        raise ValueError("HELP_PILOT_INPUT_INVALID")
    answers = value["answers"]
    if type(answers) is not dict or set(answers) != {case[0] for case in CASES}:
        raise ValueError("HELP_PILOT_CASE_SET_INVALID")
    if any(type(v) is not str or v not in ("A", "B", "C", ABSTAIN) for v in answers.values()):
        raise ValueError("HELP_PILOT_ANSWER_INVALID")
    rows = [{"id": ident, "category": "unsupported" if expected == ABSTAIN else "supported",
             "correct": answers[ident] == expected}
            for ident, _, _, _, expected in CASES]
    return {
        "schema": SCHEMA,
        "questions_sha256": question_digest(),
        "state": "SUPPLIED_ANSWERS_SCORED",
        "total": len(rows),
        "correct": sum(row["correct"] for row in rows),
        "unsupported_total": sum(row["category"] == "unsupported" for row in rows),
        "unsupported_correct": sum(row["category"] == "unsupported" and row["correct"] for row in rows),
        "cases": rows,
        "model_executed_by_tool": False,
        "answer_origin_verified": False,
        "model_acceptance": False,
        "operational_ai_authorized": False,
    }


def question_digest() -> str:
    return sha256(json.dumps(questions(), sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True).encode("ascii")).hexdigest()


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ValueError("HELP_PILOT_ARGUMENTS_INVALID")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("questions", allow_abbrev=False)
    scorer = commands.add_parser("score", allow_abbrev=False)
    scorer.add_argument("answers", type=Path)
    try:
        args = parser.parse_args(argv)
        if args.command == "questions":
            result = {**questions(), "questions_sha256": question_digest()}
        else:
            result = score(parse_evidence_json(read_evidence_bytes(args.answers, maximum=4096)))
    except (EvidenceInputError, ValueError) as error:
        # EvidenceInputError supplies closed codes; other errors in this module
        # are fixed. Unexpected ValueErrors must not disclose private paths.
        code = str(error)
        if not isinstance(error, EvidenceInputError) and code not in {
            "HELP_PILOT_ARGUMENTS_INVALID", "HELP_PILOT_INPUT_INVALID",
            "HELP_PILOT_CASE_SET_INVALID", "HELP_PILOT_ANSWER_INVALID",
        }:
            code = "HELP_PILOT_INPUT_INVALID"
        print(json.dumps({"schema": SCHEMA, "state": "REFUSED", "error_code": code,
                          "model_acceptance": False, "operational_ai_authorized": False}))
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
