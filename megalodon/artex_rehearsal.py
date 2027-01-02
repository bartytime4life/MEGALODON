"""Rehearse what MEGALODON says about ARTEX 0.7.3's new behaviour, on made-up data held in memory.

Four cases: a trap that fits its site, a trap that gives itself away, an address to call home at sent to a web
server, and the lookup that follows when it worked. No socket is opened, no file is read or written, and the
findings go nowhere: no alert, no store, no action. It shows what the code says, not what a deployment sees.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .models import PacketEvent
from .threat_detector import ThreatDetectionSettings, ThreatDetector
from .trap_look import Trap
from .web_exposure import review as review_recording
from .web_review import review as review_web_log

SCHEMA = "megalodon-artex-rehearsal-v1"
SITE = "www.example.com"
VISITOR, WEB_SERVER, RESOLVER = "203.0.113.77", "192.168.1.10", "192.168.1.1"
NAME = "oob-" + "0123456789abcdef" * 2 + ".waiting.example"      # a made-up code on a reserved name
START = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
USUAL = (("Server", "nginx"), ("X-Request-Id", "r1"), ("Content-Security-Policy", "default-src 'self'"))


def _page(path: str, text: str, headers: tuple = USUAL) -> dict:
    return {"request": {"method": "GET", "url": f"https://{SITE}{path}", "headers": []},
            "response": {"status": 200, "headers": [{"name": k, "value": v} for k, v in headers],
                         "content": {"mimeType": "text/html", "size": len(text), "text": text}}}


def _trap(headers: tuple) -> dict:
    pages = [_page(f"/page-{n}", f"<p>Ordinary page {n}</p>") for n in range(6)]
    recording = {"log": {"version": "1.2", "entries": [*pages, _page("/old-admin", "Made-up sign-in page. " * 10, headers)]}}
    return review_recording(recording, [SITE], traps=[Trap("/old-admin", "/old-admin", False)])["traps"][0]


def _incoming() -> list[tuple[str, str]]:
    line = (f'{VISITOR} - - [{START:%d/%b/%Y:%H:%M:%S} +0000] "GET /go?url=http://{NAME}/ HTTP/1.1" 200 64 "-" "-"\n')
    report, _ = review_web_log([line.encode()], source="artex-rehearsal", reference=START + timedelta(hours=1))
    return [(item["rule_id"], item["severity"]) for item in report["findings"]]


def _outgoing(settings: ThreatDetectionSettings) -> list[tuple[str, str]]:
    event = PacketEvent(START + timedelta(seconds=5), WEB_SERVER, RESOLVER, "DNS", src_port=5353, dst_port=53,
                        dns_query_name=NAME)
    return [(item.rule_id, item.severity) for item in ThreatDetector(settings).analyze(event)]


def rehearse() -> dict:
    believable, fake = _trap(USUAL), _trap((("Server", "trapd/1"),))
    cases = [
        {"case": "A trap with your site's own headers and its own text", "command": "web-exposure --trap",
         "expected": "no_giveaway", "found": believable["verdict"]},
        {"case": "A trap that names another server and lacks your site's headers", "command": "web-exposure --trap",
         "expected": "looks_fake", "found": fake["verdict"]},
        {"case": "A visitor sends your web server an address to call home at", "command": "web-review",
         "expected": "WEB_ATTACK_SENT MEDIUM", "found": ", ".join(map(" ".join, _incoming())) or "nothing"},
        {"case": "Your web server looks that address up, so the attack probably ran", "command": "packet rules",
         "expected": "OAST_CALLBACK HIGH",
         "found": ", ".join(map(" ".join, _outgoing(ThreatDetectionSettings(dns_names=True)))) or "nothing"},
        {"case": "The same lookup with DNS names off, which is how MEGALODON comes", "command": "packet rules",
         "expected": "nothing", "found": ", ".join(map(" ".join, _outgoing(ThreatDetectionSettings()))) or "nothing"},
    ]
    for case in cases:
        case["as_expected"] = case["found"] == case["expected"]
    return {
        "schema": SCHEMA, "source_class": "synthetic", "cases": cases,
        "all_as_expected": all(case["as_expected"] for case in cases),
        "means": ("The code answers these made-up cases as written. It does not show that your traps are set, that "
                  "your web log is read, or that DNS names are turned on."),
        "network_access_performed": False, "action_status": "not_attempted",
    }
