"""Keep the pictures of newer features in step with the code, the changelog and the guides."""
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import re
import sys
from xml.etree import ElementTree

import pytest

ROOT = Path(__file__).resolve().parents[1]
ART = ROOT / "assets/docs/features"

if not ART.is_dir():
    pytest.skip("documentation assets are not included in this distribution", allow_module_level=True)

sys.path.insert(0, str(ROOT / "tools"))
import render_feature_guide as guide  # noqa: E402
import render_growth  # noqa: E402
from megalodon.config import DetectionSettings  # noqa: E402
from megalodon.detector import Detector  # noqa: E402
from megalodon.models import PacketEvent  # noqa: E402
from megalodon.threat_detector import ThreatDetector  # noqa: E402

MADE_UP = {"shared-attack", "attack-stages"}


def test_diagrams_match_their_sources_and_label_what_is_made_up():
    for name, text in guide.render():
        assert (ART / name).read_text(encoding="utf-8") == text, f"{name}: run tools/render_feature_guide.py"
        svg = ElementTree.fromstring(text)
        for tag in ("title", "desc"):
            assert svg.findtext("{http://www.w3.org/2000/svg}" + tag)
        assert (guide.MADE_UP in text) == (name.removesuffix(".svg").removesuffix("-narrow") in MADE_UP)


def test_growth_chart_matches_the_checkpoints():
    assert render_growth.TARGET.read_text(encoding="utf-8") == render_growth.render(), "run tools/render_growth.py"


def test_pictures_have_recorded_digests():
    inventory = (ROOT / "assets/docs/README.md").read_text(encoding="utf-8")
    for path in [*ART.iterdir(), render_growth.TARGET]:
        assert f"[{path.name}]({path.parent.name}/{path.name})" in inventory
        assert hashlib.sha256(path.read_bytes()).hexdigest() in inventory, path.name


def test_wiki_pins_these_pictures_to_a_full_commit():
    wiki = "\n".join(page.read_text(encoding="utf-8") for page in (ROOT / "docs/wiki").glob("*.md"))
    for commit, name in re.findall(r"/MEGALODON/([^/\s]+)/assets/docs/features/([\w.-]+)", wiki):
        assert re.fullmatch("[0-9a-f]{40}", commit) and (ART / name).is_file()


def test_the_chart_counts_every_merge_the_changelog_lists():
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    days = guide.changed_days(text)
    said = int(re.search(r"(\d+) changes were merged", text)[1])
    assert sum(day[1] for day in days) == said
    entries = sum(line.startswith("- **") for line in re.split(r"\n## (?=\w+ \d+, )", text, maxsplit=1)[1].split("## Earlier work")[0].splitlines())
    assert sum(sum(day[2].values()) for day in days) == entries


def test_an_unknown_cell_is_never_drawn_as_working():
    assert guide.state("Works ([test](../tests/x.py))") == "works"
    assert guide.state("Reports a gap: they hold no request") == "gap"
    assert guide.state("**Not named.** Its lines are syslog") == "silent"
    assert guide.state("Not tested") == "unknown"
    with pytest.raises(SystemExit, match="Cannot place"):
        guide.state("Probably fine")


@pytest.mark.parametrize("senders, step, expected", [(1, .02, "PORT_SCAN"), (guide.SENDERS, .5, "SHARED_PORT_SCAN")])
def test_the_shared_attack_example_is_what_the_rules_report(senders, step, expected):
    start, target = datetime(2026, 12, 29, 12, tzinfo=timezone.utc), "192.168.1.20"

    def packet(at, src, dst, sport, port, flags):
        return PacketEvent(start + timedelta(seconds=at), src, dst, "TCP", sport, port, frozenset(flags), byte_count=60)
    # The attacked computer's own traffic shows that its answers would have been seen.
    events = [packet(at, target, "203.0.113.9", 50001, 443, {"ACK"}) for at in range(0, 90, 5)]
    events += [packet(n * step, f"198.51.{n % senders + 1}.7", target, 40000, 2000 + n, {"SYN"}) for n in range(guide.DOORS)]
    core, more = Detector(DetectionSettings()), ThreatDetector()
    found = {finding.rule_id for event in sorted(events, key=lambda e: e.observed_at)
             for detector in (core, more) for finding in detector.analyze(event)}
    assert {"PORT_SCAN", "SHARED_PORT_SCAN"} & found == {expected}
