"""All eight task views use existing destinations and carry their own limits."""
from html.parser import HTMLParser
from collections import Counter

from megalodon.dashboard_assets import INDEX_HTML, DASHBOARD_JS
from megalodon.dashboard_workspaces import WORKSPACE_JS


class TaskViews(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = Counter()
        self.links = []
        self.readings = []
        self.words = Counter()
        self.tab = None
        self.depth = 0
        self.band = False

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        identifier = fields.get("id", "")
        self.ids[identifier] += 1
        if tag == "section":
            if identifier.startswith("workspace-") and fields.get("role") == "tabpanel":
                assert self.tab is None
                self.tab = identifier[10:]
            if self.tab:
                self.depth += 1
        if fields.get("class") == "task-band":
            assert identifier == "task-" + self.tab
            self.band = True
        if self.band and tag == "a":
            self.links.append(fields["href"].removeprefix("#"))
        if "data-reading" in fields:
            self.readings.append(fields["data-reading"])

    def handle_endtag(self, tag):
        if tag == "nav":
            self.band = False
        if tag == "section" and self.tab:
            self.depth -= 1
            if not self.depth:
                self.tab = None

    def handle_data(self, data):
        if self.tab:
            self.words[self.tab] += len(data.split())


def test_task_views_are_local_and_have_single_destinations():
    view = TaskViews()
    view.feed(INDEX_HTML)
    assert len(view.words) == 8
    for key in view.words:
        assert view.ids["task-" + key] == 1
    assert INDEX_HTML.count("What this can’t tell you") >= 8
    assert not [key for key, count in view.ids.items() if key and count > 1]
    assert view.links and view.readings
    for key in view.links + view.readings:
        assert view.ids[key] == 1, key
    assert WORKSPACE_JS in DASHBOARD_JS
    for effect in ("fetch(", "innerHTML", "setInterval", "localStorage", ".click("):
        assert effect not in WORKSPACE_JS
    for key, base in (("live", 3825), ("setup", 8083), ("help", 4032)):
        assert view.words[key] <= base * .60
