"""Score the frozen synthetic review tasks. Never ingest operator data."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import NamedTemporaryFile

from megalodon.detector_registry import RULE_IDS
from megalodon.reference import evaluate_corpus

MANIFEST = "889a087d4caf324fce20bd606f98b465f324d126af020cc70716195cfacdddbd"
LABELLED_DIGEST = "1cb0ca928edb61d16718b645f10daf89447669ba3609a389a3bd33363eef69f3"
RULES = ("DNS_TUNNELING", "PORT_SCAN", "SYN_FLOOD")
# Scenario review intent, in RULES order. No event or maliciousness labels.
# + review, - no review, ? indeterminate, . no task assigned.
TASKS = {
    "routine-dual-stack-v1": "---",
    "threshold-matrix-v1": "+++",
    "cooldown-boundaries-v1": "???",
    "mixed-triage-v1": "+++",
    "authorized-lookalikes-v1": "---",
    "ipv6-parity-v1": "+++",
    "syn-window-cutoff-v1": "..+",
    "syn-window-outside-v1": "..-",
    "port-distinct-ipv6-v1": ".+.",
    "port-repeated-ipv6-v1": ".-.",
    "dns-protocol-gates-v1": "+..",
    "source-cap-pressure-v1": "...",
}


def task_digest():
    document = {"manifest": MANIFEST, "rules": RULES, "tasks": TASKS}
    return sha256(json.dumps(document, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def score(rule, column, observations):
    cells = {key: [] for key in ("tp", "fp", "fn", "tn", "unlabelled", "indeterminate")}
    for name, labels in TASKS.items():
        count = observations[name][rule]
        if type(count) is not int or count < 0:
            raise ValueError("invalid observation")
        cell = {
            "+": "tp" if count else "fn",
            "-": "fp" if count else "tn",
            "?": "indeterminate",
            ".": "unlabelled",
        }[labels[column]]
        cells[cell].append(name)
    counts = {key: len(names) for key, names in cells.items()}
    return {
        "rule": rule,
        "counts": counts,
        "denominators": {
            "population": len(TASKS),
            "scored": sum(counts[k] for k in ("tp", "fp", "fn", "tn")),
            "positive": counts["tp"] + counts["fn"],
            "negative": counts["tn"] + counts["fp"],
            "flagged_scored": counts["tp"] + counts["fp"],
        },
        "scenario_ids": cells,
    }


def receipts():
    report = evaluate_corpus()
    rows = report["scenarios"]
    observations = {row["scenario_id"]: row["observed"] for row in rows}
    if (
        report["manifest_sha256"] != MANIFEST
        or report["quality_label"] != "synthetic-only"
        or task_digest() != LABELLED_DIGEST
        or RULE_IDS != RULES
        or len(rows) != len(TASKS)
        or observations.keys() != TASKS.keys()
        or any(set(values) != set(RULES) for values in observations.values())
        or report["validated_total_records"] != 6492
        or sum(row["records"] for row in rows) != 6492
    ):
        raise ValueError("incomplete or changed synthetic population")
    return [
        {
            "schema": "synthetic-review-receipt-v1",
            "scope": "synthetic-only, uncalibrated, one review decision per scenario",
            "criterion": "any emission vs authored review task, no operational inference",
            "manifest_sha256": MANIFEST,
            "labelled_corpus_sha256": LABELLED_DIGEST,
            "loss": {"capture": "not_applicable", "imported": 6492, "missing_on_import": 0},
            **score(rule, column, observations),
        }
        for column, rule in enumerate(RULES)
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path, help="existing private output directory")
    args = parser.parse_args()
    # Complete validation and serialization before creating any output.
    data = json.dumps(receipts(), sort_keys=True, indent=2, allow_nan=False) + "\n"
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.directory,
                            prefix="detector-reviews-", suffix=".json", delete=False) as output:
        output.write(data)
    print(Path(output.name).name)


if __name__ == "__main__":
    main()
