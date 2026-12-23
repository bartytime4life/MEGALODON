"""Replay an automated attacker's documented pacing through MEGALODON's own rules.

An adversary profile is a small set of numbers taken from a tool's published
source: how many ports or pages it tries, how fast, and how many at once. This
module turns each profile into synthetic event metadata or access-log lines,
feeds them to the same detectors the service runs (the core rules, the threat
rules, and the web log review) at their default settings, and reports which
rules fired and how many seconds into the activity each first fired.

The first profiles come from ARTEX, an open-source, LLM-driven penetration
testing platform, read at one pinned commit (see ``SOURCE``). Only numbers and
behaviour are taken; no ARTEX code, wordlist or text is included, and ARTEX's
own license does not extend to this file.

A replay is an exercise of fixed rules against modelled timing. It is not
evidence that a real attack would be seen: capture placement, loss, encryption
and the attacker's own choices decide that. Nothing here opens a socket,
starts capture, writes a database or takes a host action.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import random

from .config import DetectionSettings
from .detector import Detector
from .models import PacketEvent
from .threat_detector import ThreatDetectionSettings, ThreatDetector
from .web_review import review as review_web_log

SCHEMA = "adversary-replay-v1"
SOURCE = {
    "project": "ARTEX",
    "repository": "https://github.com/BaaRai/ARTEX",
    "commit": "62841c20955b1461e69fc60daa6ef7c24706d52d",
    "read_on": "2026-12-15",
    "license_note": "ARTEX is AGPL-3.0; only published numbers and behaviour are used here, no code or data.",
}
START = datetime(2026, 1, 1, tzinfo=timezone.utc)
ATTACKER = "203.0.113.77"     # RFC 5737 documentation address: the egress the target sees
TARGET = "192.0.2.10"
SEED = 1418


@dataclass(frozen=True)
class Profile:
    name: str
    activity: str            # "port_scan" (TCP connect probes), "path_fuzz" (HTTP requests for pages that are not
    #                          there), "param_fuzz" (parameter names asked of one page) or "id_walk" (object numbers)
    probes: int              # ports tried, or pages asked for
    per_second: float        # pacing ceiling
    jitter: float            # extra delay, as a fraction of the interval, drawn uniformly
    basis: tuple[str, ...]   # where each number came from, or that it is a stated assumption
    ports: tuple[int, ...] = ()          # an explicit port list; empty means 1..1000 in shuffled order
    decoy_ports: tuple[int, ...] = ()    # threat-rule decoy ports the defender has configured


# Pacing from ARTEX egress/egress.go `Profiles` (RPS, Jitter) and agent/noise_profile.go, which tells the agent to
# run nmap with `--max-rate <RPS>` and ffuf with `-rate <RPS>`. Probe counts from cmd/artex-nmap/main.go
# (defaultTopPorts = 1000) and wordlists/README.md (common.txt holds 391 entries).
_NMAP = ("cmd/artex-nmap/main.go: TCP connect scan of the 1000 most frequent ports by default, "
         "at most 1024 connections per run, 16 in flight",)
# A short list of commonly checked services, for an agent that scans only what it expects (an assumption).
SHORT_LIST = (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 993, 995, 1433, 1521, 2049, 3306,
              3389, 5432, 5900, 5985, 6379, 8000, 8080, 8443, 9200, 27017)
_FFUF = ("wordlists/README.md: common.txt, 391 entries, for /FUZZ content discovery",)
_SHORT = ("cmd/artex-nmap/main.go accepts -p <ports>; a 30-port list of common services is an assumption "
          "standing for an agent that checks only what it expects",
          "egress/egress.go quiet: RPS 2, Jitter 0.5; nmap --max-rate 2")
# Probing of pages that exist, from ARTEX read again at 2079da7 (2026-12-15).
_PARAMS = ("wordlists/README.md: a bundled list of 949 parameter names, for ffuf against one page",)
_BOLA = ("traffic/producer_consumer.go (#1537): identifiers one account's traffic produced are replayed as "
         "another; 200 consecutive order numbers is an assumption standing for an agent walking from one it saw",)
PROFILES = (
    Profile("artex-scan-unpaced", "port_scan", 1000, 100.0, 0.0, _NMAP + (
        "noise profile off (the default): no rate is set; 100 ports/s is an assumption, well under what "
        "16 connections in flight allow on a local network",)),
    Profile("artex-scan-aggressive", "port_scan", 1000, 20.0, 0.1, _NMAP + (
        "egress/egress.go aggressive: RPS 20, Jitter 0.1; nmap --max-rate 20",)),
    Profile("artex-scan-balanced", "port_scan", 1000, 5.0, 0.2, _NMAP + (
        "egress/egress.go balanced: RPS 5, Jitter 0.2; nmap --max-rate 5",)),
    Profile("artex-scan-quiet", "port_scan", 1000, 2.0, 0.5, _NMAP + (
        "egress/egress.go quiet: RPS 2, Jitter 0.5; nmap --max-rate 2",)),
    Profile("artex-scan-quiet-short-list", "port_scan", 30, 2.0, 0.5, _SHORT, SHORT_LIST),
    Profile("artex-scan-quiet-short-list-decoy-23", "port_scan", 30, 2.0, 0.5, _SHORT + (
        "defender setting: threat_detection.decoy_ports = [23], a port no service on this network uses",),
        SHORT_LIST, (23,)),
    Profile("artex-fuzz-aggressive", "path_fuzz", 391, 20.0, 0.1, _FFUF + (
        "egress/egress.go aggressive: RPS 20; ffuf -rate 20",)),
    Profile("artex-fuzz-quiet", "path_fuzz", 391, 2.0, 0.5, _FFUF + (
        "egress/egress.go quiet: RPS 2; ffuf -rate 2",)),
    Profile("artex-params-aggressive", "param_fuzz", 949, 20.0, 0.1, _PARAMS + (
        "egress/egress.go aggressive: RPS 20; ffuf -rate 20",)),
    Profile("artex-params-quiet", "param_fuzz", 949, 2.0, 0.5, _PARAMS + (
        "egress/egress.go quiet: RPS 2; ffuf -rate 2",)),
    Profile("artex-id-walk-balanced", "id_walk", 200, 5.0, 0.2, _BOLA + (
        "egress/egress.go balanced: RPS 5, Jitter 0.2",)),
    Profile("artex-id-walk-quiet", "id_walk", 200, 2.0, 0.5, _BOLA + (
        "egress/egress.go quiet: RPS 2, Jitter 0.5",)),
)


@dataclass(frozen=True)
class CampaignRun:
    """A whole task's findings from one address, spread evenly over its run: what the campaign correlator sees."""
    name: str
    hours: float
    findings: int
    basis: tuple[str, ...]


# docs/local-models.md at 2079da7: on a 27B local model with 2 workers, four runs in a row met all 7 goals "in
# between 2 and a little over 6 hours". The findings per run, their kinds and their even spacing are assumptions.
_RUNS = ("docs/local-models.md (2079da7): local-model runs met their goals in 2 to a little over 6 hours",
         "assumption: 15 distinct findings (5 kinds against 3 hosts) spread evenly over the run")
CAMPAIGN_RUNS = (
    CampaignRun("artex-run-15-minutes", 0.25, 15, ("assumption: a hosted frontier model finishing in 15 minutes",
                                                   _RUNS[1])),
    CampaignRun("artex-run-2-hours", 2.0, 15, _RUNS),
    CampaignRun("artex-run-6-hours", 6.0, 15, _RUNS),
)
CAMPAIGN_KINDS = ("PORT_SCAN", "WEB_PATH_SCAN", "WEB_PARAM_SCAN", "WEB_ID_WALK", "BRUTE_FORCE")
CAMPAIGN_WINDOWS = (600, 3600, 21600)    # the default, an hour, six hours: response.campaign.window_seconds
HOSTS = (TARGET, "192.0.2.11", "192.0.2.12")


def replay_campaign(run: CampaignRun) -> dict[str, object]:
    """Whether AUTOMATED_CAMPAIGN is raised, and when, at each window, for findings spread over a whole run."""
    from . import campaign
    from .response_engine import Signal, _campaign_signal, _entities
    gap = run.hours * 3600 / run.findings
    raised: dict[str, object] = {}
    for window in CAMPAIGN_WINDOWS:
        state: dict = {}
        first = None
        for i in range(run.findings):
            when = START + timedelta(seconds=i * gap)
            signal = Signal(f"replay:{i}", "network", CAMPAIGN_KINDS[i % len(CAMPAIGN_KINDS)], "MEDIUM",
                            when.strftime("%Y-%m-%dT%H:%M:%SZ"), "replayed finding",
                            _entities(address=[ATTACKER], peer=[ATTACKER, HOSTS[i % len(HOSTS)]]))
            found = campaign.observe(state, [signal], when, campaign.Settings(window_seconds=window),
                                     _campaign_signal)
            if found and first is None:
                first = {"seconds": round(i * gap, 1), "severity": found[0].severity}
        raised[str(window)] = first
    return {"run": run.name, "hours": run.hours, "findings": run.findings,
            "minutes_between_findings": round(gap / 60, 1), "raised_by_window_seconds": raised,
            "verdict": _verdict(raised[str(CAMPAIGN_WINDOWS[0])] is not None), "basis": list(run.basis)}


# What a replay can conclude. Every modelled event reaches the rules, so a replay that finds nothing shows a blind spot
# of the rules, not of a sensor. A deployment cannot say "nothing happened" from silence alone: it needs proof that
# the sensor saw the traffic, which a replay does not measure.
VERDICTS = {
    "found": "a rule fired on the modelled activity",
    "missed_in_full_view": "every modelled event reached the rules and none fired: a blind spot of the rules",
}
DEPLOYMENT_VERDICTS = {
    "found": "a rule fired on observed traffic",
    "not_found_with_coverage": "nothing fired, and the sensor is shown to have seen that traffic (capture health, "
                               "a known test probe seen)",
    "not_observable": "nothing fired, and nothing shows the sensor saw that traffic: silence is not a result",
}


def _verdict(fired: bool) -> str:
    return "found" if fired else "missed_in_full_view"


def _times(profile: Profile, rng: random.Random) -> list[float]:
    interval = 1.0 / profile.per_second
    elapsed, out = 0.0, []
    for _ in range(profile.probes):
        out.append(elapsed)
        elapsed += interval * (1.0 + profile.jitter * rng.random())
    return out


def _port_events(profile: Profile, rng: random.Random) -> list[PacketEvent]:
    ports = list(profile.ports) or list(range(1, 1001))
    rng.shuffle(ports)
    return [
        PacketEvent(observed_at=START + timedelta(seconds=t), src_ip=ATTACKER, dst_ip=TARGET, protocol="TCP",
                    src_port=40000 + i % 20000, dst_port=ports[i], tcp_flags=frozenset({"SYN"}), byte_count=60)
        for i, t in enumerate(_times(profile, rng))
    ]


def _log_lines(profile: Profile, rng: random.Random) -> list[bytes]:
    # Pages that are not there; one page that exists asked for parameter names; object numbers walked from one seen.
    request, status = {"path_fuzz": ("/probe-{:04d}", 404), "param_fuzz": ("/search?probe{:04d}=1", 200),
                       "id_walk": ("/api/orders/{}", 200)}[profile.activity]
    offset = 1001 if profile.activity == "id_walk" else 0
    lines = []
    for i, t in enumerate(_times(profile, rng)):
        when = (START + timedelta(seconds=t)).strftime("%d/%b/%Y:%H:%M:%S +0000")
        target = request.format(i + offset)
        lines.append(f'{ATTACKER} - - [{when}] "GET {target} HTTP/1.1" {status} 153 "-" "-"'.encode())
    return lines


def _first(findings: list[tuple[str, datetime]]) -> dict[str, float]:
    first: dict[str, float] = {}
    for rule, when in findings:
        seconds = round((when - START).total_seconds(), 1)
        first[rule] = min(first.get(rule, seconds), seconds)
    return dict(sorted(first.items()))


def replay(profile: Profile) -> dict[str, object]:
    rng = random.Random(f"{SEED}:{profile.name}")
    found: list[tuple[str, datetime]] = []
    if profile.activity == "port_scan":
        events = _port_events(profile, rng)
        end = events[-1].observed_at
        core = Detector(DetectionSettings(), clock=lambda: end)
        threat = ThreatDetector(ThreatDetectionSettings(decoy_ports=profile.decoy_ports))
        for event in events:
            for result in core.analyze(event) + threat.analyze(event):
                if result.suppressed_reason is None:
                    found.append((result.rule_id, event.observed_at))
        span = (end - START).total_seconds()
    elif profile.activity in ("path_fuzz", "param_fuzz", "id_walk"):
        lines = _log_lines(profile, rng)
        hits: list[dict] = []
        review_web_log(lines, source="adversary-replay", on_finding=hits.append,
                       reference=START + timedelta(days=1))
        found = [(hit["rule_id"], datetime.fromisoformat(hit["observed_at"])) for hit in hits]
        span = _times(profile, random.Random(f"{SEED}:{profile.name}"))[-1]
    else:
        raise ValueError("unknown activity")
    return {
        "profile": profile.name,
        "activity": profile.activity,
        "probes": profile.probes,
        "per_second": profile.per_second,
        "span_seconds": round(span, 1),
        "fired": _first(found),
        "verdict": _verdict(bool(found)),
        "basis": list(profile.basis),
        "defender_settings": {"decoy_ports": list(profile.decoy_ports)} if profile.decoy_ports else "defaults",
    }


def replay_all() -> dict[str, object]:
    return {
        "schema": SCHEMA,
        "source": SOURCE,
        "settings": "MEGALODON defaults: core rules, threat rules and web log review",
        "fired_meaning": "rule -> seconds from the first probe to that rule's first finding",
        "verdicts": VERDICTS,
        "deployment_coverage": "not_measured",
        "deployment_verdicts": DEPLOYMENT_VERDICTS,
        "profiles": [replay(profile) for profile in PROFILES],
        "campaign_settings": "response.campaign defaults but window_seconds; raised_by_window_seconds maps each "
                             "window to the first AUTOMATED_CAMPAIGN (seconds from the first finding), or null",
        "campaigns": [replay_campaign(run) for run in CAMPAIGN_RUNS],
        "limits": [
            "Timing is modelled from published settings; real runs add network delay, retries and operator choices.",
            "One attacker address is modelled: ARTEX sends a task's traffic through its own egress proxy, so a "
            "target sees one source per task unless the operator adds more.",
            "Capture placement, loss and encryption are not modelled. A rule firing here says the rule can see "
            "this pacing, not that a sensor will.",
        ],
        "network_access_performed": False,
        "persistence_status": "not_attempted",
        "action_status": "not_attempted",
    }
