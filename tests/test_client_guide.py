"""Keep the client-facing pictures and command page in step with the code."""
import hashlib
from pathlib import Path
import re
import sys
from xml.etree import ElementTree

import pytest

ROOT = Path(__file__).resolve().parents[1]
ART = ROOT / "assets/docs/client"

if not ART.is_dir():
    pytest.skip("documentation assets are not included in this distribution", allow_module_level=True)

sys.path.insert(0, str(ROOT / "tools"))
import render_client_guide  # noqa: E402
import render_client_wiki  # noqa: E402
import render_command_reference  # noqa: E402


def test_diagrams_match_the_rules_checks_schedule_and_commands():
    for name, text in render_client_guide.render():
        assert (ART / name).read_text(encoding="utf-8") == text, f"{name}: run tools/render_client_guide.py"
        svg = ElementTree.fromstring(text)
        for tag in ("title", "desc"):
            assert svg.findtext("{http://www.w3.org/2000/svg}" + tag)


def test_every_command_is_listed_with_a_guide_that_exists():
    page = (ROOT / render_command_reference.TARGET).read_text(encoding="utf-8")
    assert page == render_command_reference.render(), "run tools/render_command_reference.py"
    for _, group in render_command_reference.FAMILIES.values():
        for guide in group.values():
            assert (ROOT / "docs" / guide.partition("#")[0]).is_file(), guide


def test_pictures_have_recorded_digests():
    inventory = (ROOT / "assets/docs/README.md").read_text(encoding="utf-8")
    for path in ART.iterdir():
        assert f"[{path.name}](client/{path.name})" in inventory
        assert hashlib.sha256(path.read_bytes()).hexdigest() in inventory, path.name


def test_wiki_pins_client_pictures_to_one_commit():
    wiki = "\n".join(page.read_text(encoding="utf-8") for page in (ROOT / "docs/wiki").glob("*.md"))
    found = re.findall(r"/MEGALODON/([^/\s]+)/assets/docs/client/([\w.-]+)", wiki)
    assert found and len({commit for commit, _ in found}) == 1
    assert all(re.fullmatch("[0-9a-f]{40}", commit) and (ART / name).is_file() for commit, name in found)


def test_wiki_editions_match_their_guides():
    for source, page in render_client_wiki.PAGES.items():
        text = (ROOT / "docs/wiki" / f"{page}.md").read_text(encoding="utf-8")
        assert text == render_client_wiki.render(source), f"{page}: run tools/render_client_wiki.py"
