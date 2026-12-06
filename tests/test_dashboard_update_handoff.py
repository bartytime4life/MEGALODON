"""The HUD hands the operator off to one fixed OS-specific update guide."""
import sys
from html.parser import HTMLParser

import pytest

from megalodon.dashboard_assets import INDEX_HTML
from megalodon.dashboard_settings import update_handoff


class UpdateLinks(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.links = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if attributes.get("id") == "update-megalodon":
            self.links.append((tag, attributes))


@pytest.mark.parametrize(("platform", "anchor"), [
    ("linux", "#linux-application-only"),
    ("win32", "#windows-core-evaluation"),
    ("darwin", "#macos-core-evaluation"),
    ("other", ""),
    ('linux"><script>', ""),
])
def test_single_update_handoff_is_fixed(platform, anchor):
    html = update_handoff(platform)
    [(tag, attributes)] = UpdateLinks(html).links
    assert tag == "a"
    assert attributes["href"] == (
        "https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md" + anchor
    )
    assert attributes["rel"] == "noopener noreferrer"
    assert attributes["target"] == "_blank"
    assert "Update MEGALODON" in html
    assert "Nothing is downloaded or run by the HUD" in html
    assert "<script" not in html and "onclick" not in html
    assert "Uninstall" not in html and "Download MEGALODON" not in html


def test_one_visible_update_link_in_setup_overview():
    [(_, attributes)] = UpdateLinks(INDEX_HTML).links
    assert update_handoff(sys.platform) in INDEX_HTML
    assert "docs/updating.md" in attributes["href"]
    overview = INDEX_HTML.split('id="setup-category-overview"', 1)[1].split(
        'id="setup-category-traffic"', 1
    )[0]
    assert 'id="update-megalodon"' in overview
