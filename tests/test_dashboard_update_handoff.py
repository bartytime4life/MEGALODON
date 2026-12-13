"""The HUD hands the operator off to fixed OS-specific maintenance guides."""
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

from megalodon.dashboard_assets import INDEX_HTML
from megalodon.dashboard_settings import update_handoff


class MaintenanceLinks(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.links = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if attributes.get("id") in {"update-megalodon", "uninstall-megalodon"}:
            self.links.append((tag, attributes))


@pytest.mark.parametrize(("platform", "update_anchor", "uninstall_anchor"), [
    ("linux", "#choose-the-installation-you-are-updating", "#linux-desktop--standard-removal"),
    ("win32", "#windows-core-evaluation", "#windows-core-evaluation"),
    ("darwin", "#macos-core-evaluation", "#macos-core-evaluation"),
    ("other", "", ""),
    ('linux"><script>', "", ""),
])
def test_maintenance_handoffs_are_fixed(platform, update_anchor, uninstall_anchor):
    html = update_handoff(platform)
    links = MaintenanceLinks(html).links
    assert [attrs["id"] for _, attrs in links] == ["update-megalodon", "uninstall-megalodon"]
    base = "https://github.com/bartytime4life/MEGALODON/blob/main/"
    assert [attrs["href"] for _, attrs in links] == [
        base + "docs/updating.md" + update_anchor,
        base + "UNINSTALL.md" + uninstall_anchor,
    ]
    for tag, attributes in links:
        assert tag == "a"
        assert attributes["rel"] == "noopener noreferrer"
        assert attributes["target"] == "_blank"
        assert not any(name.startswith("on") for name in attributes)
        assert "download" not in attributes
    assert "Update MEGALODON" in html
    assert "Uninstall MEGALODON" in html
    assert "Uninstall starts with review, not deletion" in html
    assert "Nothing is downloaded or run by the HUD" in html
    if platform == "linux":
        assert "installed desktop menu or terminal prompt" in html
        assert "older managers" in html
    assert not any(tag in html for tag in ("<script", "<form", "<button", "<iframe", "<img"))
    assert "Download MEGALODON" not in html


def test_one_of_each_maintenance_link_in_setup_overview():
    links = MaintenanceLinks(INDEX_HTML).links
    assert len(links) == 2
    assert update_handoff(sys.platform) in INDEX_HTML
    overview = INDEX_HTML.split('id="setup-category-overview"', 1)[1].split(
        'id="setup-category-traffic"', 1
    )[0]
    assert MaintenanceLinks(overview).links == links
    assert "Software maintenance" in overview


def test_maintenance_guides_and_readme_entry_points():
    root = Path(__file__).resolve().parents[1]
    readme = (root / "README.md").read_text(encoding="utf-8")
    assert "[Update MEGALODON](docs/updating.md)" in readme
    assert "[Uninstall MEGALODON](UNINSTALL.md)" in readme
    legacy_anchor = "#older-manager-one-time-reviewed-source-bootstrap"
    for path in ("README.md", "INSTALL.md", "docs/local-pc-setup.md", "docs/gui-quick-start.md", "docs/wiki/quick-start.md"):
        assert legacy_anchor in (root / path).read_text(encoding="utf-8")
    update = (root / "docs/updating.md").read_text(encoding="utf-8")
    assert "selected_release" in update
    assert 'git -C "$repo" worktree add --detach "$stage" "$release"' in update
    assert 'git -C "$repo" merge-base --is-ancestor "$release" FETCH_HEAD' in update
    for path, headings in (
        ("docs/updating.md", ("Choose the installation you are updating", "Linux application only",
                              "Windows core evaluation", "macOS core evaluation")),
        ("UNINSTALL.md", ("Linux desktop — standard removal", "Windows core evaluation", "macOS core evaluation")),
    ):
        sections = (root / path).read_text(encoding="utf-8").splitlines()
        for heading in headings:
            assert any(line in sections for line in ("## " + heading, "### " + heading))


def test_desktop_checks_are_separate_from_changes():
    root = Path(__file__).resolve().parents[1]
    for name in ("README.md", "INSTALL.md", "UNINSTALL.md", "docs/local-pc-setup.md",
                 "docs/updating.md", "docs/wiki/quick-start.md"):
        guide = (root / name).read_text(encoding="utf-8")
        for block in re.findall(r"^```bash\n(.*?)^```", guide, re.M | re.S):
            if "megalodon-manage" not in block:
                continue
            actions = re.findall(r'megalodon-manage"?\s+(\S+)', block)
            if any(action in {"repair", "maintenance", "uninstall"} for action in actions):
                assert len(actions) == 1, (name, block)


def test_desktop_removal_reference_opens_confirmation():
    from megalodon.dashboard_tool_assets import LIFECYCLE_JS
    from megalodon.tool_installer import terminal_command

    command = terminal_command("core", "uninstall")
    assert command == "~/.local/bin/megalodon-manage maintenance uninstall"
    assert f'uninstall: "{command}"' in LIFECYCLE_JS
    assert "megalodon-manage uninstall" not in LIFECYCLE_JS
