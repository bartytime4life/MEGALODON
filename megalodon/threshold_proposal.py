"""Propose a count threshold from the tail of normal traffic (peaks over threshold), and never adopt it.

This is the "propose" half of the threshold contract in docs/lab-scenarios.md ("Adopting a threshold"): a value
tuned on one corpus is only a proposal, its evidence must come from a different held-out corpus, and only the owner
changes a setting. Nothing here writes a setting.

For one count rule, every case labelled negative for it is read as normal traffic. The rule's own count (distinct
ports, or bytes sent) is measured over the rule's own sliding window, and the peak of each key in each window-long
block is one sample. Extreme value theory says the part of such samples above a high level follows a generalized
Pareto distribution (Pickands-Balkema-de Haan). Its scale and shape are fitted by probability-weighted moments
(Hosking and Wallis, 1987), which need no optimizer and stay stable on a few dozen points. The proposal is the
smallest setting whose expected false alerts on this traffic stay within the target rate, read off that fitted tail.

When fewer than MIN_EXCEEDANCES samples lie above the level, no tail is fitted and no value is proposed: the report
gives the largest count seen instead. With a held-out corpus, both the current and the proposed value are replayed
through the real detectors on it, and the two receipts' counts for the rule are returned side by side.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict
import hashlib
import math

from . import accuracy_receipt as ar
from .capture import _jsonl_event
from .config import DetectionSettings
from .detector import Detector
from .threat_detector import ThreatDetectionSettings, ThreatDetector, _canonical, _port_probe, is_internal, is_public
from .validation import ValidationError

SCHEMA = "megalodon-threshold-proposal-v1"
_US = 1_000_000
_MIB = 1024 * 1024
LEVEL_QUANTILE = 0.90       # the tail starts above this share of the samples
MIN_EXCEEDANCES = 20        # fewer points above the level than this fit no tail
MAX_SHAPE = 0.5             # probability-weighted moments are unreliable for heavier tails
DEFAULT_DAYS_PER_ALERT = 30


def _core_probe(event) -> bool:
    # Detector.analyze counts TCP to a port without ACK or RST toward PORT_SCAN, from one source to any host.
    return event.protocol == "TCP" and event.dst_port is not None and not event.tcp_flags.intersection({"ACK", "RST"})


def _upload(event) -> bool:
    return event.byte_count > 0 and is_internal(str(event.src_ip)) and is_public(str(event.dst_ip))


# rule -> (settings class, setting name, window setting name, unit of the setting in counted units, measure)
RULES = {
    "PORT_SCAN": (DetectionSettings, "port_scan_distinct_ports", "port_scan_window_seconds", 1, "ports"),
    "SLOW_SCAN": (ThreatDetectionSettings, "slow_scan_distinct_ports", "slow_scan_window_seconds", 1, "ports"),
    "DATA_EXFILTRATION": (ThreatDetectionSettings, "exfiltration_threshold_mib", "exfiltration_window_seconds",
                          _MIB, "bytes"),
}


class ThresholdProposalError(ValueError):
    pass


def _fail(code: str):
    raise ThresholdProposalError(code)


def _key(rule, event):
    # One host is one key whatever its spelling (an IPv4-mapped IPv6 address is its IPv4 address), as the detectors
    # key it, so two spellings cannot split one host's count and lower the proposal.
    src, dst = str(_canonical(str(event.src_ip))), str(_canonical(str(event.dst_ip)))
    if rule == "PORT_SCAN":
        return (src,) if _core_probe(event) else None
    if rule == "SLOW_SCAN":
        return (src, dst) if src != dst and _port_probe(event) else None
    return (src, dst) if _upload(event) else None


def _peaks(rule: str, events: list, window_seconds: int) -> list[int]:
    """The rule's count over its sliding window, peaked per key per window-long block of time."""
    streams = defaultdict(list)
    for event in events:
        key = _key(rule, event)
        if key is not None:
            streams[key].append(event)
    width = window_seconds * _US
    peaks: list[int] = []
    for stream in streams.values():
        stream.sort(key=lambda event: event.observed_at)
        blocks: dict[int, int] = {}
        if RULES[rule][4] == "ports":
            seen: dict[int, int] = {}      # port -> last time, oldest first
            for event in stream:
                now = int(event.observed_at.timestamp() * _US)
                seen.pop(event.dst_port, None)
                seen[event.dst_port] = now
                for port in [port for port, moment in seen.items() if moment < now - width]:
                    del seen[port]
                block = now // width
                blocks[block] = max(blocks.get(block, 0), len(seen))
        else:
            # As _exfiltration does: per-second buckets, the window's seconds counted inclusively.
            buckets: list[list[int]] = []
            total = 0
            for event in stream:
                second = int(event.observed_at.timestamp())
                if buckets and buckets[-1][0] >= second:
                    buckets[-1][1] += event.byte_count
                else:
                    buckets.append([second, event.byte_count])
                total += event.byte_count
                cutoff = buckets[-1][0] - window_seconds + 1
                while buckets and buckets[0][0] < cutoff:
                    total -= buckets.pop(0)[1]
                block = second // window_seconds
                blocks[block] = max(blocks.get(block, 0), total)
        peaks.extend(blocks.values())
    return peaks


def fit_tail(samples: list[float], level_quantile: float = LEVEL_QUANTILE) -> dict[str, object]:
    """Peaks over threshold: the level, and a generalized Pareto fit to what lies above it.

    The exceedances y = x - level are fitted by probability-weighted moments: with a0 their mean and
    a1 = mean of y_(i) * (k - i) / (k - 1) over the ascending order statistics (i = 1..k), the shape is
    xi = 2 - a0 / (a0 - 2 a1) and the scale sigma = 2 a0 a1 / (a0 - 2 a1). Exponential data gives xi = 0.
    """
    ordered = sorted(samples)
    n = len(ordered)
    if n == 0:
        return {"method": "no_samples", "samples": 0}
    level = ordered[min(n - 1, int(math.floor(level_quantile * n)))]
    over = [value - level for value in ordered if value > level]
    k = len(over)
    base = {"samples": n, "level": level, "exceedances": k, "largest": ordered[-1]}
    if k < MIN_EXCEEDANCES:
        return {"method": "insufficient_tail", **base}
    a0 = sum(over) / k
    a1 = sum(value * (k - i) / (k - 1) for i, value in enumerate(over, start=1)) / k
    denominator = a0 - 2 * a1
    if denominator <= 0:
        return {"method": "tail_too_heavy", **base}
    shape = 2 - a0 / denominator
    scale = 2 * a0 * a1 / denominator
    if scale <= 0 or shape >= MAX_SHAPE:
        return {"method": "tail_too_heavy", **base, "shape": round(shape, 6)}
    return {"method": "generalized_pareto_pwm", **base, "shape": round(shape, 6), "scale": round(scale, 6)}


def return_level(fit: dict[str, object], probability: float, ordered: list[float]) -> float | None:
    """The count a sample exceeds with the given probability, from the fitted tail or, inside the body, the data."""
    n = len(ordered)
    if fit.get("method") != "generalized_pareto_pwm" or probability <= 0:
        return None
    tail_share = fit["exceedances"] / n
    if probability >= tail_share:
        # Inside the observed body: the empirical quantile is the better estimate.
        return float(ordered[min(n - 1, int(math.ceil((1 - probability) * n)) - 1)])
    shape, scale, level = fit["shape"], fit["scale"], fit["level"]
    ratio = tail_share / probability
    if abs(shape) < 1e-9:
        return level + scale * math.log(ratio)
    return level + scale / shape * (ratio ** shape - 1)


def _corpus(corpus, bundled):
    root, kind = ar._corpus_root(corpus, bundled)
    raw = ar._read_limited(root.joinpath("manifest.json"), ar.MAX_MANIFEST_BYTES, "MANIFEST_UNREADABLE")
    manifest = ar.parse_manifest(raw)
    if "lab_view" in manifest:      # a rehearsal is no sample of normal traffic, and its addresses mean something else
        raise ar.AccuracyReceiptError("LAB_VIEW_NOT_SUPPORTED")
    return root, kind, raw, manifest


def _events(root, case, manifest) -> tuple[list, float, int]:
    """The rows the real detectors admit, in arrival order, as a receipt replays them; and how many were refused.

    Future-dated and per-source reordered rows are refused by the detectors' own checks, so they never become
    calibration evidence.
    """
    data = ar._read_case(root, case["file"])
    if hashlib.sha256(data).hexdigest() != case["sha256"]:
        _fail("CASE_DIGEST_MISMATCH")
    profile, clock = manifest["detector_profile"], manifest["detector_clock"]
    core = Detector(profile, clock=lambda: clock)
    threats = ThreatDetector(manifest.get("threat_profile") or ThreatDetectionSettings(),
                             fast_scan=(profile.port_scan_window_seconds, profile.port_scan_distinct_ports))
    events, refused = [], 0
    for line in data.split(b"\n"):
        if not line:
            continue
        try:
            if len(line) > ar.MAX_LINE_BYTES:
                raise ValidationError("line too long")
            event = _jsonl_event(line.decode("utf-8"))
            core.analyze(event)
            threats.analyze(event)
        except (KeyError, TypeError, OverflowError, ValidationError, UnicodeDecodeError, ValueError):
            refused += 1
            continue
        events.append(event)
    if not events:
        return events, 0.0, refused
    times = [event.observed_at.timestamp() for event in events]
    return events, max(times) - min(times), refused


def _settings(manifest, settings_class):
    if settings_class is DetectionSettings:
        return manifest["detector_profile"]
    return manifest.get("threat_profile") or ThreatDetectionSettings()


def propose(rule: str, *, corpus=None, bundled: str | None = None, days_per_alert: float = DEFAULT_DAYS_PER_ALERT,
            held_out=None, held_out_bundled: str | None = None, source_commit: str | None = None,
            source_tree: str | None = None) -> dict[str, object]:
    """A proposal for one rule's threshold from one corpus; optionally its replay on a held-out corpus."""
    if rule not in RULES:
        _fail("RULE_NOT_SUPPORTED")
    if not (isinstance(days_per_alert, (int, float)) and 0 < days_per_alert <= 3650):
        _fail("INVALID_TARGET")
    settings_class, setting, window_setting, unit, measure = RULES[rule]
    root, kind, raw, manifest = _corpus(corpus, bundled)
    current_settings = _settings(manifest, settings_class)
    current = getattr(current_settings, setting)
    window = getattr(current_settings, window_setting)
    samples: list[int] = []
    negatives = refused_rows = 0
    span_seconds = 0.0
    excluded: list[str] = []
    for case in manifest["cases"]:
        if case["labels"].get(rule) != "negative":
            continue
        negatives += 1
        events, span, refused = _events(root, case, manifest)
        refused_rows += refused
        if not events:
            excluded.append(case["id"])     # nothing admitted: no exposure and no samples, as a receipt degrades it
            continue
        # A case shorter than one window still exposes one window of traffic.
        span_seconds += max(span, float(window))
        samples.extend(_peaks(rule, events, window))
    days = span_seconds / 86400
    ordered = sorted(samples)
    fit = fit_tail(ordered)
    result: dict[str, object] = {
        "schema": SCHEMA,
        "status": "proposal_only",
        "rule": rule,
        "setting": setting,
        "setting_unit": "MiB" if unit == _MIB else "distinct ports",
        "current_value": current,
        "window_seconds": window,
        "tuning_corpus": {
            "corpus_id": manifest["corpus_id"], "kind": kind, "origin": manifest["origin"],
            "manifest_sha256": hashlib.sha256(raw).hexdigest(), "negative_cases": negatives,
            "negative_cases_excluded": excluded, "rows_refused": refused_rows, "exposure_days": round(days, 6),
        },
        "sample": f"peak {measure} per key in each {window}s block, from cases labelled negative for {rule}",
        "tail": fit,
        "target": {"days_per_false_alert": days_per_alert},
        "proposed_value": None,
        "network_access_performed": False,
        "settings_changed": False,
        "adoption": "Not adopted. The contract in docs/lab-scenarios.md (Adopting a threshold) needs a held-out "
                    "corpus with a different digest, its receipt, and one recorded owner action naming the rule, "
                    "the old and new values and both corpus digests.",
    }
    if samples and days > 0 and fit["method"] == "generalized_pareto_pwm":
        per_day = len(samples) / days
        probability = (1 / days_per_alert) / per_day
        result["target"].update(samples_per_day=round(per_day, 6), exceedance_probability=round(probability, 9))
        level = return_level(fit, probability, ordered) if probability < 1 else None
        if level is None:
            result["note"] = ("No proposal: the target allows at least as many alerts as this traffic has samples, "
                              "so any value meets it. Choose a stricter --days-per-alert.")
        else:
            result["return_level"] = round(level, 3)
            if probability * len(samples) < 1 and level < ordered[-1]:
                # The target allows less than one such alert in this whole corpus, yet the normal traffic already
                # reached a higher count: a bounded fit (common with ties among small whole counts) has put its end
                # point below the data. The proposal never sits below a count normal traffic was seen to reach.
                level = float(ordered[-1])
                result["floored_at_largest_seen"] = True
            # The rule fires at count >= setting * unit: the smallest setting strictly above the return level.
            proposed = math.floor(level / unit) + 1
            low, high = _bounds(settings_class, setting, current_settings)
            if proposed > high:
                # The detector could never count that far (PORT_SCAN keeps at most max_events_per_source_window
                # rows per source), or the setting refuses it: abstain rather than propose an unusable value.
                result["note"] = (f"No proposal: the target needs {setting} = {proposed}, above the most this "
                                  f"detector can count or accept ({high}).")
            else:
                result["proposed_value"] = max(proposed, low)
                result["direction"] = ("raise" if result["proposed_value"] > current
                                       else "lower" if result["proposed_value"] < current else "keep")
    else:
        result["note"] = ("No proposal: the tail could not be fitted here "
                          f"({fit['method']}). Largest count seen: {fit.get('largest', 'none')}. A proposal needs at least "
                          f"{MIN_EXCEEDANCES} samples above the {int(LEVEL_QUANTILE * 100)}th percentile.")
    if held_out is not None or held_out_bundled is not None:
        result["held_out"] = _held_out(rule, result, held_out, held_out_bundled, source_commit, source_tree,
                                       tuning=manifest)
    return result


def _bounds(settings_class, setting, settings):
    if settings_class is DetectionSettings:
        return 1, settings.max_events_per_source_window
    limits = {"slow_scan_distinct_ports": (2, 4096), "exfiltration_threshold_mib": (1, 65536)}
    return limits[setting]


def _check_comparison(tuning, held, rule):
    # Compare validated identities, not filenames, corpus names or labels.
    known = {case["sha256"] for case in tuning["cases"]}
    if any(case["sha256"] in known for case in held["cases"]):
        _fail("HELD_OUT_CASE_OVERLAP")
    archive = tuning.get("source", {}).get("archive_sha256")
    if archive and archive == held.get("source", {}).get("archive_sha256"):
        _fail("HELD_OUT_SHARED_ARCHIVE")

    # Compare defaults as well as explicit settings. Only the two fields
    # overwritten in both replays may differ in the selected profile.
    selected, setting, window = RULES[rule][:3]
    for profile in (DetectionSettings, ThreatDetectionSettings):
        left = asdict(_settings(tuning, profile))
        right = asdict(_settings(held, profile))
        if profile is selected:
            for key in (setting, window):
                left.pop(key)
                right.pop(key)
        if left != right:
            _fail("HELD_OUT_PROFILE_MISMATCH")


def _research_record(rule, tuning, held, result, rows, status, held_digest, commit, tree):
    """Project aggregate evidence only. Missing loss data is not zero loss."""
    def dropped(manifest):
        loss = manifest.get("capture_loss", {})
        return loss.get("dropped_packets") if loss.get("status") == "declared" else None

    def arm(row):
        matrix = row.get("matrix", {})
        coverage = row["coverage"]
        return {
            "results_sha256": row["results_sha256"],
            "positives": matrix.get("true_positive", 0) + matrix.get("false_negative", 0),
            "negatives": matrix.get("true_negative", 0) + matrix.get("false_positive", 0),
            "outside": sum(row.get("outside_matrix", {}).values()),
            "refused": coverage["rows_refused_by_admission"] + coverage["rows_refused_by_detector"],
        }

    return {
        "schema": "abyss-evidence-v1", "rule": rule, "status": status,
        "source_commit": commit, "source_tree": tree,
        "tuning": result["tuning_corpus"]["manifest_sha256"], "held": held_digest,
        "tuning_refused": result["tuning_corpus"]["rows_refused"],
        "tuning_excluded": len(result["tuning_corpus"]["negative_cases_excluded"]),
        "tuning_loss": dropped(tuning), "held_loss": dropped(held),
        "archives_known": bool(tuning.get("source") and held.get("source")),
        "current": arm(rows["current"]), "proposed": arm(rows["proposed"]),
    }


def mcnemar_exact(only_current_wrong: int, only_proposed_wrong: int) -> float:
    """Two-sided exact McNemar p-value: the chance, if neither value were better, that the cases on which exactly
    one value is wrong split at least this unevenly. Under that null each such case is a fair coin, so this is a
    binomial test on the discordant pairs (McNemar 1947; the exact form avoids the chi-square approximation, which
    is poor below about 25 discordant cases). Exact integers until the final division."""
    n = only_current_wrong + only_proposed_wrong
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, k) for k in range(min(only_current_wrong, only_proposed_wrong) + 1))
    return min(1.0, round(2 * tail / 2 ** n, 6))


def _paired(rows):
    """Compare both values case by case on the same held-out cases: a paired test, not two separate rates."""
    current = set(rows["current"].get("cases_misclassified", ()))
    proposed = set(rows["proposed"].get("cases_misclassified", ()))
    fixed, broken = len(current - proposed), len(proposed - current)
    p_value = mcnemar_exact(fixed, broken)
    return {
        "test": "McNemar exact (two-sided binomial on discordant cases)",
        "only_current_wrong": fixed, "only_proposed_wrong": broken, "both_wrong": len(current & proposed),
        "p_value": p_value,
        # The smallest p-value this many discordant cases could ever give: below 0.05 needs at least 6.
        "best_possible_p": mcnemar_exact(fixed + broken, 0),
        "reading": ("no case differs: the two values cannot be told apart on this corpus" if fixed + broken == 0
                    else "the difference could be chance at the 5% level" if p_value >= 0.05
                    else "the proposed value is wrong on fewer cases than chance explains" if fixed > broken
                    else "the proposed value is wrong on more cases than chance explains"),
    }


def _held_out(rule, result, corpus, bundled, source_commit, source_tree, *, tuning):
    if not source_commit or not source_tree:
        _fail("SOURCE_IDENTITY_REQUIRED")
    _root, _kind, raw, _manifest = _corpus(corpus, bundled)
    digest = hashlib.sha256(raw).hexdigest()
    if digest == result["tuning_corpus"]["manifest_sha256"]:
        # Contract rule 1: a value tuned on a corpus always looks good on that corpus.
        _fail("HELD_OUT_IS_TUNING_CORPUS")
    if result["proposed_value"] is None:
        return {"manifest_sha256": digest, "status": "not_replayed", "reason": "no proposed value"}
    _check_comparison(tuning, _manifest, rule)
    setting, window_setting = result["setting"], RULES[rule][2]
    rows = {}
    excluded = False
    for name, value in (("current", result["current_value"]), ("proposed", result["proposed_value"])):
        # The tuning window goes with both values, so the comparison measures the threshold that was proposed even
        # when the held-out corpus declares another window.
        overrides = {setting: value, window_setting: result["window_seconds"]}
        try:
            receipt = ar.build_receipt(source_commit=source_commit, source_tree=source_tree, corpus=corpus,
                                       bundled=bundled, settings_overrides=overrides)
        except ar.AccuracyReceiptError as exc:
            _fail(str(exc))
        if receipt["corpus"]["manifest_sha256"] != digest:
            _fail("HELD_OUT_MANIFEST_CHANGED")
        matrix = receipt["results"]["rules"].get(rule)
        loss = receipt["results"]["loss"]
        coverage = {key: loss[key] for key in ("rows_read", "rows_replayed", "rows_refused_by_admission",
                                                "rows_refused_by_detector", "cases_degraded")}
        excluded = excluded or bool(loss["cases_degraded"] or loss["rows_refused_by_admission"]
                                    or loss["rows_refused_by_detector"])
        rows[name] = {"value": value, "settings_overrides": overrides, "results_sha256": receipt["results_sha256"],
                      "coverage": coverage,
                      **({"matrix": matrix["matrix"], "outside_matrix": matrix["outside_matrix"],
                          "cases_misclassified": matrix["cases_misclassified"]}
                         if matrix else {"status": "rule_not_scored_on_held_out_corpus"})}
    status = "replayed_with_exclusions" if excluded else "replayed"
    if any(not any(row.get("matrix", {}).values()) for row in rows.values()):
        status = "insufficient_evidence"
    paired = None if status == "insufficient_evidence" else _paired(rows)
    return {"corpus_id": _manifest["corpus_id"], "manifest_sha256": digest,
            "status": status, **rows, "paired_comparison": paired,
            "research_record": _research_record(rule, tuning, _manifest, result, rows, status, digest,
                                                source_commit, source_tree),
            "basis": "Both values replayed through the real detectors on the held-out corpus only, with the tuning "
                     "window. Excluded cases and refused rows are listed under coverage and outside_matrix, never "
                     "counted as quiet results."}


SUPPORTED = tuple(RULES)