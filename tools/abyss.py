"""ABYSS: compare selected offline summaries. No collectors or model calls."""
import hashlib
import json
import sys

FIELDS = {
    "replay": ("events", "scanned_records", "skipped_records"),
    "trust": ("findings", "gaps", "local_roots"),
    "feed": ("hits", "indicators", "missing_lists"),
    "domain": ("flagged", "evaluated", "refused"),
}
LIMIT = 65536


def require(ok):
    if not ok:
        raise ValueError("invalid summary")


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def review(raw):
    require(len(raw) <= LIMIT)
    data = json.loads(raw, object_pairs_hook=unique)
    require(type(data) is dict and set(data) == {"schema", "pairs"})
    require(data["schema"] == "abyss-input-v1")
    pairs = data["pairs"]
    require(type(pairs) is dict and 0 < len(pairs) <= len(FIELDS))
    registry = []
    for kind, pair in sorted(pairs.items()):
        require(kind in FIELDS and type(pair) is dict and set(pair) == {"reference", "current"})
        values = []
        for side in ("reference", "current"):
            item = pair[side]
            require(type(item) is dict and set(item) == {"scope", *FIELDS[kind]})
            require(type(item["scope"]) is int and 1 <= item["scope"] <= 9999)
            counts = tuple(item[key] for key in FIELDS[kind])
            require(all(type(n) is int and 0 <= n <= 10**9 for n in counts))
            x, y, z = counts
            if kind == "replay":
                require(x + z == y)
            if kind == "domain":
                require(x <= y)
            values.append(counts)
        (a, b, c), (x, y, z) = values
        decision, reason, priority = "NO_SIGNAL", "no_selected_change", 0
        if pair["reference"]["scope"] != pair["current"]["scope"]:
            decision, reason = "ABSTAIN", "different_scope"
        elif kind == "trust" and (b or y):
            decision, reason = "ABSTAIN", "trust_coverage_gap"
        elif kind != "trust" and (c or z):
            decision, reason = "ABSTAIN", "incomplete_input"
        elif kind in ("domain", "replay") and not min(b, y):
            decision, reason = "ABSTAIN", "empty_sample"
        elif kind == "trust" and (x != a or z != c):
            decision, reason, priority = "REVIEW", "trust_counts_changed", 2
        elif kind == "feed" and (x != a or y != b):
            decision, reason, priority = "REVIEW", "feed_counts_changed", 1
        elif kind == "domain" and a * y != x * b:
            decision, reason, priority = "REVIEW", "domain_signal_rate_changed", 1
        elif kind == "replay" and x != a:
            decision, reason, priority = "REVIEW", "replay_volume_changed", 1
        registry.append(dict(id=digest([kind, pair]), specialist=kind,
                             reference=values[0], current=values[1], fields=FIELDS[kind],
                             decision=decision, reason=reason, review_priority=priority))
    return dict(schema="abyss-review-v1", authority="ADVISORY_ONLY", model="UNBOUND",
                release="HOLD", registry=sorted(registry, key=lambda r: -r["review_priority"]))


def ledger(raw):
    """One bounded JSON array of projected receipts in; one deterministic ledger out."""
    require(len(raw) <= LIMIT)
    records = json.loads(raw, object_pairs_hook=unique)
    require(type(records) is list and 1 <= len(records) <= 64)
    entries = {}

    def count(n):
        require(type(n) is int and 0 <= n <= 10**15)

    def fingerprint(value, size):
        require(type(value) is str and len(value) == size and all(c in "0123456789abcdef" for c in value))

    for rec in records:
        require(type(rec) is dict and set(rec) == {
            "schema", "rule", "status", "source_commit", "source_tree", "tuning", "held",
            "tuning_refused", "tuning_excluded", "tuning_loss", "held_loss", "archives_known",
            "current", "proposed",
        })
        require(rec["schema"] == "abyss-evidence-v1")
        require(rec["rule"] in ("PORT_SCAN", "SLOW_SCAN", "DATA_EXFILTRATION"))
        require(rec["status"] in ("replayed", "replayed_with_exclusions", "insufficient_evidence"))
        require(type(rec["archives_known"]) is bool)
        for key in ("source_commit", "source_tree"):
            fingerprint(rec[key], 40)
        for key in ("tuning", "held"):
            fingerprint(rec[key], 64)
        require(rec["tuning"] != rec["held"])
        reasons = []
        if not rec["archives_known"]:
            reasons.append("archive_identity_missing")
        if rec["status"] != "replayed":
            reasons.append(rec["status"])
        for key in ("tuning_refused", "tuning_excluded", "tuning_loss", "held_loss"):
            if rec[key] is None and key.endswith("_loss"):
                reasons.append(key + "_unknown")
            else:
                count(rec[key])
                if rec[key]:
                    reasons.append(key)
        for side in ("current", "proposed"):
            item = rec[side]
            require(type(item) is dict and set(item) == {
                "results_sha256", "positives", "negatives", "outside", "refused",
            })
            fingerprint(item["results_sha256"], 64)
            for key in ("positives", "negatives", "outside", "refused"):
                count(item[key])
            if not item["positives"] or not item["negatives"]:
                reasons.append(side + "_missing_class")
            if item["outside"] or item["refused"]:
                reasons.append(side + "_incomplete")
        if any(rec["current"][k] != rec["proposed"][k] for k in ("positives", "negatives")):
            reasons.append("unequal_support")
        key = digest(rec)
        entries[key] = dict(id=key, evidence=rec, decision="ABSTAIN" if reasons else "REVIEW",
                            reasons=reasons or ["independent_review_required"])
    return dict(schema="abyss-ledger-v1", authority="ADVISORY_ONLY", release="HOLD", model="UNBOUND",
                duplicates=len(records) - len(entries), registry=[entries[k] for k in sorted(entries)])


if __name__ == "__main__":
    try:
        require(sys.argv[1:] in ([], ["--ledger"]))
        process = ledger if sys.argv[1:] else review
        report = process(sys.stdin.buffer.read(LIMIT + 1))
    except (ValueError, TypeError, RecursionError, OSError):
        print('{"decision":"ERROR","reason":"invalid_input"}')
        sys.exit(1)
    print(json.dumps(report, sort_keys=True))
    sys.exit(2 if any(r["decision"] == "ABSTAIN" for r in report["registry"]) else 0)
