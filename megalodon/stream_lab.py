"""Bounded synthetic stream qualification; python -m megalodon.stream_lab --help."""
import argparse
import hashlib
import json
import random
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from math import sqrt
from pathlib import Path

from . import public_suffix
from .models import PacketEvent
from .threat_detector import ThreatDetectionSettings, ThreatDetector

LAN = "ROGUE_DHCP"
DNS = "OAST_CALLBACK"
SCHEMA = "synthetic-stream/2"
METHOD = "one rule per trial, all expected triggers with network, source and prior; v2"
START = datetime(2027, 1, 1, tzinfo=timezone.utc)
# Owner-independent fixture labels: a second distinct server within 60s,
# inclusive, in the SAME network. Lookup names are synthetic and opt-in.
TRUTH = {
    "dual": (LAN, True), "overlap": (LAN, True), "boundary": (LAN, True),
    "expired": (LAN, False), "separate": (LAN, False),
    "repeat": (LAN, False), "late": (LAN, True),
    "skew": (LAN, "insufficient_evidence"),
    "loss": (LAN, "insufficient_evidence"),
    "broken": (LAN, "invalid"),
    "lookup": (DNS, True), "ordinary": (DNS, False),
    "private": (DNS, "unobservable"),
}
PASS = {"TP", "TN"}
FAIL = {"FP", "FN", "mismatch"}


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def config_digest(case):
    return digest({k: case[k] for k in ("config", "background", "window_ms")})


def expectations(key):
    # Independent specification. Never read the emitted packets or detector state.
    rule, label = TRUTH[key]
    if label is not True:
        return []
    if rule == DNS:
        return [dict(ref="target", zone="A", source=address(4), prior=[])]
    targets = [dict(ref="target", zone="A", source=address(2), prior=[address(1)])]
    if key == "dual":
        targets.append(dict(ref="peer", zone="B", source=address(5), prior=[address(3)]))
    return targets


def fixture(key, seed, window, background=5):
    rule, label = TRUTH[key]
    rng = random.Random(f"{key}:{seed}")
    config = dict(dns_names=rule == DNS and key != "private",
                  lan_integrity=rule == LAN, dhcp_window_seconds=60)
    timeline = []

    def event(ref, kind, source, at, zone="A", delay=0, skew=0, lost=False):
        timeline.append(dict(ref=ref, kind=kind, source=source, zone=zone,
                             time_ms=at, stamp_ms=at + skew, arrival_ms=at + delay,
                             uncertainty_ms=abs(skew), lost=lost))

    for i in range(background):
        event(f"bg{i}", "normal", 10+i, rng.randrange(0, 9000),
              rng.choice("AB"), rng.randrange(0, 1000), rng.randrange(-20, 21))
    if rule == LAN:
        event("prior", "offer", 1, 0, delay=9000 if key == "late" else 0,
              lost=key == "loss")
        event("parallel", "offer", 3, 0, "B")
        at = {"expired": 61000, "boundary": 60000, "skew": 60001,
              "late": 1000}.get(key, rng.randrange(2000, 8000))
        if key != "broken":
            event("target", "offer", 1 if key == "repeat" else 2, at,
                  "C" if key == "separate" else "A", rng.randrange(0, 500),
                  -10 if key == "skew" else 0)
        if key == "dual":
            event("peer", "offer", 5, at, "B", delay=1200)
        if key == "overlap":
            timeline.append(dict(timeline[-1], arrival_ms=at+800))
    else:
        event("target", "ordinary" if key == "ordinary" else "lookup", 4, 5000,
              delay=rng.randrange(1, 500))
    timeline.sort(key=lambda e: (e["arrival_ms"], e["ref"]))
    required = {"target"}
    if rule == LAN:
        required.add("prior")
    if key == "dual":
        required.update(("parallel", "peer"))
    visible = {e["ref"] for e in timeline if not e["lost"] and e["arrival_ms"] <= window}
    expected = label
    if not required <= {e["ref"] for e in timeline}:
        expected = "invalid"
    elif type(label) is bool and not required <= visible:
        expected = "insufficient_evidence"
    return dict(id=f"{key}:{seed}", seed=seed, rule=rule, expected=expected,
                expected_alerts=expectations(key), required_refs=sorted(required),
                config=config, background=background, window_ms=window, timeline=timeline, schema=SCHEMA,
                limitation="Synthetic metadata only; no deployment inference",
                confidence="fixture label" if type(expected) is bool else "unscored")


def address(i):
    return f"192.168.1.{i}"


def packet(e, config):
    stamp = START + timedelta(milliseconds=e["stamp_ms"])
    src = address(e["source"])
    if e["kind"] == "offer":
        return PacketEvent(stamp, src, "255.255.255.255", "UDP", src_port=67,
                           dst_port=68, dhcp_message_type=2)
    if e["kind"] == "normal":
        return PacketEvent(stamp, src, address(20), "UDP", src_port=9000, dst_port=9001)
    name = "ordinary.example" if e["kind"] == "ordinary" else (
        "oob-" + "0123456789abcdef"*2 + ".waiting.example")
    return PacketEvent(stamp, src, address(20), "DNS", src_port=5353, dst_port=53,
                       dns_query_name=name if config["dns_names"] else None)


def ordered_events(case, mode):
    events = [e for e in case["timeline"] if not e["lost"]
              and e["arrival_ms"] <= case["window_ms"]]
    if mode == "stream":
        events.sort(key=lambda e: (e["stamp_ms"], e["zone"], e["ref"], e["arrival_ms"]))
    else:
        events.sort(key=lambda e: (e["arrival_ms"], e["zone"], e["ref"]))
    return events


def replay(case, mode):
    settings = ThreatDetectionSettings(**case["config"])
    events = ordered_events(case, mode)
    history, alerts = {}, []
    watermarks = {}
    for e in events:
        zone = e["zone"]
        watermark = max(watermarks.get(zone, 0), e["arrival_ms"])
        watermarks[zone] = watermark
        if zone not in history or mode == "isolated":
            history[zone] = ThreatDetector(settings)
        for alert in history[zone].analyze(packet(e, case["config"])):
            if alert.rule_id == case["rule"]:
                alerts.append(dict(ref=e["ref"], zone=zone, source=alert.src_ip,
                                   prior=alert.evidence.get("known_servers", []),
                                   latency_ms=watermark-e["time_ms"]))
    return alerts


def score(case, alerts):
    label = case["expected"]
    if type(label) is not bool:
        return label
    if not label:
        return "FP" if alerts else "TN"
    if not alerts:
        return "FN"
    if not all(attributed(case, a) and correlated(case, a) for a in alerts):
        return "mismatch"
    if {a["ref"] for a in alerts} != {t["ref"] for t in case["expected_alerts"]}:
        return "FN"
    return "TP"


def attributed(case, a):
    return any((a["ref"], a["zone"], a["source"]) == (t["ref"], t["zone"], t["source"])
               for t in case["expected_alerts"])


def correlated(case, a):
    return any((a["ref"], a["prior"]) == (t["ref"], t["prior"])
               for t in case["expected_alerts"])


def rate(k, n):
    interval = None
    if n:
        p = k/n
        z = 1.96
        center = k + z*z/2
        margin = z*sqrt(k*(1-p) + z*z/4)
        interval = [max(0, (center-margin)/(n+z*z)), min(1, (center+margin)/(n+z*z))]
    return dict(count=k, n=n, value=k/n if n else None, wilson95=interval)


def metrics(rows):
    counts = Counter(r["status"] for r in rows)
    tp, tn, fp, fn = (counts[x] for x in ("TP", "TN", "FP", "FN"))
    bad = counts["mismatch"]
    pos, neg = tp + fn + bad, tn + fp
    hits = [(r, a) for r in rows if r["expected"] is True for a in r["actual"]]
    alerts = [a for r in rows if type(r["expected"]) is bool for a in r["actual"]]
    duplicates = sum(len(r["actual"]) - len({(a["ref"], a["zone"], a["source"])
                     for a in r["actual"]}) for r in rows if type(r["expected"]) is bool)
    den = 2*tp + fp + fn + 2*bad
    latency = [min(a["latency_ms"] for a in r["actual"] if a["ref"] == t["ref"])
               for r in rows if r["status"] == "TP" for t in r["expected_alerts"]]
    targets = [t for r in rows if r["expected"] is True for t in r["expected_alerts"]]
    matched = {(r["id"], a["ref"]) for r, a in hits if attributed(r, a) and correlated(r, a)}
    return dict(trials=len(rows), event_recall=rate(len(matched), len(targets)), outcomes=dict(counts), precision=rate(tp, tp+fp+bad),
                recall=rate(tp, pos), f1=2*tp/den if den else None,
                false_positive_rate=rate(fp, neg), false_negative_rate=rate(fn+bad, pos),
                specificity=rate(tn, neg), coverage=rate(pos+neg, len(rows)),
                duplicates=rate(duplicates, len(alerts)),
                attribution=rate(sum(attributed(r, a) for r, a in hits), len(hits)),
                correlation=rate(sum(correlated(r, a) for r, a in hits), len(hits)),
                latency_n=len(latency), mean_latency_ms=sum(latency)/len(latency) if latency else None)


def validate_settings(revision, mode, seeds, window, workers=1, background=5):
    if not (isinstance(revision, str) and re.fullmatch(r"[A-Za-z0-9._/-]{1,128}", revision)
            and all(type(x) is int for x in (seeds, workers, window, background))
            and 0 <= background <= 8 and 1 <= seeds <= 32 and 1 <= workers <= 8 and 0 <= window <= 300000
            and mode in ("isolated", "stream")):
        raise ValueError("invalid replay settings")


def summarize(rows):
    return {rule: metrics([r for r in rows if rule in ("all", r["rule"])])
            for rule in ("all", LAN, DNS)}


def run(revision, mode="stream", seeds=1, window=70000, workers=1, background=5):
    validate_settings(revision, mode, seeds, window, workers, background)
    public_suffix.load()  # Validate packaged data once before starting threads.

    def trial(pair):
        case = fixture(*pair, window, background)
        alerts = replay(case, mode)
        return dict(**case, fixture_digest=digest(case), config_digest=config_digest(case),
                    actual=alerts, actual_digest=digest(alerts), status=score(case, alerts))

    inputs = [(key, i) for i in range(seeds) for key in TRUTH]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        rows = list(pool.map(trial, inputs))
    return dict(schema=SCHEMA, source_class="synthetic", revision=revision, mode=mode,
                method=METHOD, background=background, window_ms=window, seeds=seeds, cases=rows,
                metrics=summarize(rows))


def validate_alerts(case, alerts, mode):
    # Verify references and virtual timing without consulting the current detector.
    clocks = {}
    possible = set()
    for e in ordered_events(case, mode):
        zone = e["zone"]
        clocks[zone] = max(clocks.get(zone, 0), e["arrival_ms"])
        possible.add((e["ref"], zone, clocks[zone] - e["time_ms"]))
    if not isinstance(alerts, list) or len(alerts) > 32:
        raise ValueError("invalid observation count")
    sources = {address(e["source"]) for e in case["timeline"]}
    for a in alerts:
        if (not isinstance(a, dict) or set(a) != {"ref", "zone", "latency_ms", "source", "prior"}
                or type(a["latency_ms"]) is not int
                or (a["ref"], a["zone"], a["latency_ms"]) not in possible
                or a["source"] not in sources or not isinstance(a["prior"], list)
                or len(a["prior"]) > 4 or not set(a["prior"]) <= sources):
            raise ValueError("invalid observation evidence")


def index(report):
    if (report["schema"], report["method"], report["source_class"]) != (SCHEMA, METHOD, "synthetic"):
        raise ValueError("incompatible report")
    validate_settings(report["revision"], report["mode"], report["seeds"], report["window_ms"],
                      background=report["background"])
    if not 1 <= len(report["cases"]) <= len(TRUTH)*report["seeds"]:
        raise ValueError("invalid case count")
    result = {}
    for row in report["cases"]:
        key = row["id"]
        case = {k: v for k, v in row.items()
                if k not in ("fixture_digest", "config_digest", "actual", "actual_digest", "status")}
        name = key.split(":")[0]
        if (name not in TRUTH or type(row["seed"]) is not int or not 0 <= row["seed"] < report["seeds"]
                or digest(case) != digest(fixture(name, row["seed"], report["window_ms"], report["background"]))
                or key in result or digest(case) != row["fixture_digest"]
                or config_digest(case) != row["config_digest"]
                or digest(row["actual"]) != row["actual_digest"]):
            raise ValueError("duplicate or inconsistent trial")
        validate_alerts(case, row["actual"], report["mode"])
        if score(case, row["actual"]) != row["status"]:
            raise ValueError("duplicate or inconsistent trial")
        result[key] = row
    if digest(summarize(report["cases"])) != digest(report["metrics"]):
        raise ValueError("inconsistent metrics")
    return result


def compare(base, candidate):
    old, new = index(base), index(candidate)
    if not old.keys() & new.keys() or base["window_ms"] != candidate["window_ms"]:
        raise ValueError("no compatible pairs")
    changes = {}
    outcomes = {}
    for key in sorted(old.keys() | new.keys()):
        if key not in old:
            change = "newly covered"
        elif key not in new:
            change = "missing"
        else:
            a, b = old[key], new[key]
            if a["fixture_digest"] != b["fixture_digest"]:
                raise ValueError("fixture changed: " + key)
            x, y = a["status"], b["status"]
            if x not in PASS | FAIL or y not in PASS | FAIL:
                change = "inconclusive"
            elif x in PASS and y in FAIL:
                change = "regressed"
            elif x in FAIL and y in PASS:
                change = "improved"
            else:
                change = "unchanged" if x == y else "inconclusive"
        changes[key] = change
        outcomes[key] = [side.get(key, {}).get("status") for side in (old, new)]
    return dict(schema=SCHEMA, method=METHOD, outcomes=outcomes, source_class="synthetic",
                baseline=base["revision"], candidate=candidate["revision"],
                modes=[base["mode"], candidate["mode"]], changes=changes,
                totals=dict(Counter(changes.values())))


def markdown(report):
    lines = ["# Synthetic stream evaluation", "", "Stage 0 / AI UNBOUND / release HOLD", ""]
    if "changes" in report:
        lines += [f"{report['baseline']} -> {report['candidate']} ({' -> '.join(report['modes'])})",
                  "", "| Trial | Before | After | Change |", "|---|---|---|---|"]
        for k, v in report["changes"].items():
            before, after = report["outcomes"][k]
            lines.append(f"| {k} | {before or '-'} | {after or '-'} | {v} |")
    else:
        lines += [f"{report['revision']} / {report['mode']}", "",
                  "| Rule | Metric | Value |", "|---|---|---|"]
        for rule, measures in report["metrics"].items():
            for k, v in measures.items():
                display = v if v is not None else 'undefined'
                if isinstance(v, dict) and "value" in v:
                    if v["n"]:
                        lo, hi = v["wilson95"]
                        display = f"{v['count']}/{v['n']} (95% Wilson {lo:.3f} to {hi:.3f})"
                    else:
                        display = "undefined (n=0)"
                lines.append(f"| {rule} | {k} | {display} |")
        lines += ["", "| Trial | Outcome |", "|---|---|"]
        lines.extend(f"| {r['id']} | {r['status']} |" for r in report["cases"])
    return "\n".join(lines)


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON field")
    return obj


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--markdown", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)
    bench = sub.add_parser("run")
    bench.add_argument("--revision", required=True)
    bench.add_argument("--mode", choices=("stream", "isolated"), default="stream")
    bench.add_argument("--seeds", type=int, default=1)
    bench.add_argument("--window", type=int, default=70000, help="observation horizon (ms)")
    bench.add_argument("--background", type=int, default=5, help="benign events per trial (0-8)")
    bench.add_argument("--workers", type=int, default=1)
    diff = sub.add_parser("compare")
    diff.add_argument("reports", nargs=2, type=Path)
    diff.add_argument("--fail-on-regression", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            report = run(args.revision, args.mode, args.seeds, args.window, args.workers, args.background)
        else:
            reports = []
            for path in args.reports:
                with path.open("rb") as stream:
                    raw = stream.read(4_000_001)
                if len(raw) > 4_000_000:
                    raise ValueError("oversized report")
                reports.append(json.loads(raw, object_pairs_hook=unique_object))
            report = compare(*reports)
    except (AttributeError, KeyError, TypeError, ValueError, OSError, RecursionError) as exc:
        parser.error(str(exc))
    print(markdown(report) if args.markdown else json.dumps(report, sort_keys=True, indent=2))
    return int(args.command == "compare" and args.fail_on_regression
               and "regressed" in report["totals"])


if __name__ == "__main__":
    raise SystemExit(main())
