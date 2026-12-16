"""Offline case impact of a hypothetical restriction on any finding."""

from .accuracy_receipt import RULES, AccuracyReceiptError, build_receipt

# This independent service-continuity judgement applies only to these fixtures.
# A positive behaviour label alone says nothing about authorization.
_MANIFEST = "a338f81db4c972f64ef368625c0c58d98e32570501841b475de2d9c3d6e638f1"
_PRESERVE = frozenset({
    "web-handshakes-routine", "scan-authorized-inventory", "ftp-passive-data",
    "service-repeat-one-port", "dns-routine-short", "dns-long-legitimate",
})


def _category(case: dict) -> str:
    if not case["rows_replayed"] or case["rows_read"] != case["rows_replayed"]:
        return "incomplete"
    labels = case["labels"]
    if any(labels.get(rule) not in ("positive", "negative") for rule in RULES):
        return "uncertain"
    if case["id"] in _PRESERVE:
        return "preserve"
    if "positive" in labels.values():
        return "labelled_behavior"
    return "uncertain"


def shadow_impact(*, source_commit: str, source_tree: str) -> dict:
    receipt = build_receipt(source_commit=source_commit, source_tree=source_tree)
    corpus = receipt["corpus"]
    if corpus["kind"] != "bundled" or corpus["manifest_sha256"] != _MANIFEST:
        raise AccuracyReceiptError("SHADOW_FIXTURE_REVIEW_REQUIRED")
    groups = {name: {"matched": [], "quiet": []} for name in (
        "preserve", "labelled_behavior", "uncertain", "incomplete",
    )}
    results = receipt["results"]
    for case in results["cases"]:
        outcome = "matched" if any(case["findings"].values()) else "quiet"
        groups[_category(case)][outcome].append(case["id"])
    return {
        "schema": "megalodon-shadow-impact-v1",
        "source_identity": receipt["source_identity"],
        "corpus_id": corpus["corpus_id"],
        "manifest_sha256": _MANIFEST,
        "results_sha256": receipt["results_sha256"],
        "scope": "Synthetic only. One hypothetical interruption per case with any "
                 "unsuppressed finding. Actual disruption and prevention are unknown.",
        "cases": corpus["cases"],
        "matched_cases": sum(len(group["matched"]) for group in groups.values()),
        "potential_disruptions": len(groups["preserve"]["matched"]),
        "quiet_labelled_behaviors": len(groups["labelled_behavior"]["quiet"]),
        "excluded_cases": sum(len(ids) for name in ("incomplete", "uncertain")
                              for ids in groups[name].values()),
        "groups": groups,
        "loss": {k: v for k, v in results["loss"].items() if k != "basis"},
        "action_status": "not_attempted",
        "network_access_performed": False,
        "persistence_status": "not_attempted",
        "release": "HOLD",
    }
