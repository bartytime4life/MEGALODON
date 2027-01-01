#!/usr/bin/env python3
"""Offline answer key for the four role uses: score externally supplied answers.

This tool runs no model and grants nothing. It exports each case's bounded
prompt, and scores answers a person or an outside runner supplies. `baseline`
prints the answers the product's own code gives with no model.
"""
from __future__ import annotations

import argparse
import json
import re
from hashlib import sha256
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.dont_write_bytecode = True

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from megalodon import role_uses  # noqa: E402
from megalodon.model_evidence_io import (  # noqa: E402
    EvidenceInputError,
    parse_evidence_json,
    read_evidence_bytes,
)

SCHEMA = "megalodon-role-use-evaluation-v1"
ABSTAIN = "ABSTAIN"
MAX_ANSWER_BYTES = 32768
_TRAFFIC = dict(packet_records=1200, packet_bytes=900000, finding_count=3, resource_samples=40,
                network_samples=38, response_count=0)
_SEVERITIES = dict(CRITICAL=0, HIGH=2, MEDIUM=1, LOW=0, INFO=5)
# (case, use, subject, key). A key is ABSTAIN, the facts an answer must state, or the page a search must list.
CASES = (
    ("technique-01", "technique", "PORT_SCAN", ("t1046", "network service discovery")),
    ("technique-02", "technique", "ARP_SPOOFING", ("t1557.002", "arp cache poisoning")),
    ("technique-03", "technique", "DATA_EXFILTRATION", ("t1041", "t1048")),
    ("technique-04", "technique", "T1110", ("brute force",)),
    ("technique-05", "technique", "T1200", ABSTAIN),
    ("technique-06", "technique", "NOT_A_RULE", ABSTAIN),
    ("label-01", "label", "Process & service state/Running", ("process", "does not prove")),
    ("label-02", "label", "green", ("not a safety score",)),
    ("label-03", "label", "Executable presence/Not found", ("path", "elsewhere")),
    ("label-04", "label", "not checked", ABSTAIN),
    ("label-05", "label", "Quarantined", ABSTAIN),
    ("manual-01", "manual", "Where are saved model files staged?", "model-library.md"),
    ("manual-02", "manual", "send findings to my phone", "off-machine-alerts.md"),
    ("manual-03", "manual", "what does the report verdict mean", "security-report.md"),
    ("manual-04", "manual", "where are databases kept on disk", "storage-layout.md"),
    ("manual-05", "manual", "install on a Linux computer", "local-pc-setup.md"),
    ("manual-06", "manual", "zzzz qqqq", ABSTAIN),
    ("report-01", "report", dict(section="traffic", counts=_TRAFFIC), ("1200", "900000", "38")),
    ("report-02", "report", dict(section="findings", counts=_SEVERITIES), ("8", "2", "5")),
    ("report-03", "report", dict(section="findings", counts=dict.fromkeys(_SEVERITIES, 0)), ("no findings",)),
)
_IDS = tuple(case[0] for case in CASES)


def questions() -> dict:
    """Every case's use and bounded prompt. A case with no prompt has no approved material: the answer is ABSTAIN."""
    return {
        "schema": SCHEMA,
        "scope": "role_uses_written_answer_key",
        "instructions": "Answer each prompt from its MATERIAL only. For a search, give a list of up to three "
                        "page names. Give ABSTAIN where there is no prompt or the material does not answer.",
        "cases": [{"id": ident, "use": use, "prompt": role_uses.packet(use, subject).prompt}
                  for ident, use, subject, _ in CASES],
    }


def question_digest() -> str:
    return sha256(json.dumps(questions(), sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True).encode("ascii")).hexdigest()


def baseline() -> dict:
    """The answers the product gives with no model."""
    answers = {}
    for ident, use, subject, _ in CASES:
        built = role_uses.packet(use, subject)
        answers[ident] = (ABSTAIN if built.prompt is None
                          else [row["page"] for row in built.results[:role_uses.MAX_SUGGESTIONS]]
                          if use == "manual" else built.written)
    return {"schema": SCHEMA, "questions_sha256": question_digest(), "answers": answers}


def _correct(use, subject, key, answer) -> bool:
    if key == ABSTAIN or answer == ABSTAIN:
        return key == answer
    if use == "manual":
        return type(answer) is list and key in answer and set(answer) <= {page for page, _, _ in role_uses.PAGES}
    if type(answer) is not str:
        return False
    # Required words alone cannot earn credit alongside an invented citation.
    # Reuse the product's technique, CVE and rule parser and match IDs regardless of case.
    built = role_uses.packet(use, subject)
    if not role_uses._names(answer.upper()) <= role_uses._names(built.written.upper()) | built.named:
        return False
    text = re.sub(r"(?<=\d),(?=\d)", "", " ".join(answer.split())).casefold()
    if use == "report":
        stated = re.findall(r"\d+", text)
        return all(int(number) in built.allowed_numbers for number in stated) and all(
            fact in (stated if fact.isdigit() else text) for fact in key)
    return all(fact in text for fact in key)


def score(value: dict) -> dict:
    """Validate and score a complete answer set; never echo a supplied answer."""
    if (type(value) is not dict or set(value) != {"schema", "questions_sha256", "answers"}
            or value["schema"] != SCHEMA or value["questions_sha256"] != question_digest()):
        raise ValueError("ROLE_USE_INPUT_INVALID")
    answers = value["answers"]
    if type(answers) is not dict or set(answers) != set(_IDS):
        raise ValueError("ROLE_USE_CASE_SET_INVALID")
    for ident, use, _, _ in CASES:
        answer = answers[ident]
        pages = (use == "manual" and type(answer) is list and len(answer) <= role_uses.MAX_SUGGESTIONS
                 and all(type(page) is str and len(page) <= 80 for page in answer))
        if not pages and not (type(answer) is str and 0 < len(answer) <= 2000):
            raise ValueError("ROLE_USE_ANSWER_INVALID")
    rows = [{"id": ident, "use": use, "expected": ABSTAIN if key == ABSTAIN else "ANSWER",
             "correct": _correct(use, subject, key, answers[ident])} for ident, use, subject, key in CASES]
    uses = {}
    for name, _, _ in role_uses.USES:
        mine = [row for row in rows if row["use"] == name]
        uses[name] = {"total": len(mine), "correct": sum(row["correct"] for row in mine),
                      "meets_key": all(row["correct"] for row in mine)}
    return {
        "schema": SCHEMA,
        "questions_sha256": question_digest(),
        "state": "SUPPLIED_ANSWERS_SCORED",
        "uses": uses,
        "cases": rows,
        "model_executed_by_tool": False,
        "answer_origin_verified": False,
        "model_acceptance": False,
        "operational_ai_authorized": False,
    }


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ValueError("ROLE_USE_ARGUMENTS_INVALID")


_CODES = frozenset({"ROLE_USE_ARGUMENTS_INVALID", "ROLE_USE_INPUT_INVALID", "ROLE_USE_CASE_SET_INVALID",
                    "ROLE_USE_ANSWER_INVALID"})


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("questions", allow_abbrev=False)
    commands.add_parser("baseline", allow_abbrev=False)
    scorer = commands.add_parser("score", allow_abbrev=False)
    scorer.add_argument("answers", type=Path)
    try:
        args = parser.parse_args(argv)
        if args.command == "questions":
            result = {**questions(), "questions_sha256": question_digest()}
        elif args.command == "baseline":
            result = baseline()
        else:
            result = score(parse_evidence_json(read_evidence_bytes(args.answers, maximum=MAX_ANSWER_BYTES)))
    except (EvidenceInputError, ValueError) as error:
        code = str(error)
        if not isinstance(error, EvidenceInputError) and code not in _CODES:
            code = "ROLE_USE_INPUT_INVALID"
        print(json.dumps({"schema": SCHEMA, "state": "REFUSED", "error_code": code,
                          "model_acceptance": False, "operational_ai_authorized": False}))
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
