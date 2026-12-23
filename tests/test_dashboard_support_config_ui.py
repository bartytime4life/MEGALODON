"""Explicit setup actions, truthful capture state and protected configuration drafts."""
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from megalodon.dashboard_assets import INDEX_HTML, DASHBOARD_CSS, DASHBOARD_JS
from megalodon.dashboard_support_config import SUPPORT_CONFIG_CSS, SUPPORT_CONFIG_JS
from megalodon.dashboard_settings import SETTINGS_JS


@pytest.mark.parametrize("script", ["support_config_browser.cjs", "support_config_visibility.cjs", "support_setup_visibility.cjs", "support_refresh_browser.cjs", "model_library_browser.cjs", "model_roles_browser.cjs", "ollama_model_test_browser.cjs", "local_ai_usability_browser.cjs", "startup_preferences_browser.cjs", "support_status_browser.cjs", "network_defense_browser.cjs"])
def test_support_config_behavior(script):
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node unavailable")
    fixture = dict(schema="megalodon-support-config-v1", token="b" * 32,
                   interfaces=[dict(name="eth0", default=True, up=True), dict(name="wlan0", default=False, up=False)],
                   settings=dict(interface="eth0", nmap_target="127.0.0.1/32", scan_folder="Downloads"),
                   tool_directories={}, tool_directories_status="ready",
                   job=dict(state="idle", action=None, message="Ready.", started_at=None, finished_at=None),
                   capture=dict(state="idle", interface="", received=0, accepted=0, skipped=0,
                                started_at=None, finished_at=None, message="Not capturing."), tools=[],
                   background=dict(enabled=False, state="stopped", message="Background off.", session_count=0),
                   geography_enabled=False,
                   command="~/.local/share/megalodon/current/venv/bin/python -I -m megalodon.support_config")
    # Use the real release-fenced producer: no synthetic binding or provider I/O.
    from megalodon.config import AISettings
    from megalodon.model_lifecycle import ModelLifecycle
    from megalodon.model_telemetry import ModelTelemetry
    settings = AISettings(enabled=True)
    unbound_model = ModelTelemetry(lambda: settings).snapshot()
    unbound_model.update(selection_state='restored',keep_ready=True, lifecycle=ModelLifecycle(lambda: settings).snapshot())
    from megalodon.model_library import ModelLibrary
    library = ModelLibrary(Path('/unused-home')).snapshot()
    from megalodon.model_test import ModelTest
    model_test = ModelTest(lambda:settings).snapshot()
    result = subprocess.run([node, str(Path(__file__).with_name(script))],
                            input=json.dumps(dict(code=SUPPORT_CONFIG_JS, settings_code=SETTINGS_JS, fixture=fixture, unbound_model=unbound_model, library=library, model_test=model_test)),
                            capture_output=True, text=True, timeout=10, check=False)
    assert result.returncode == 0, result.stderr


def test_support_config_composition():
    assert 'id="support-config" class="support-config settings-console" aria-labelledby="setup-title">' in INDEX_HTML
    assert SUPPORT_CONFIG_CSS in DASHBOARD_CSS
    assert SUPPORT_CONFIG_JS in DASHBOARD_JS
    assert INDEX_HTML.index('id="support-apps-configure"') > INDEX_HTML.index('id="workspace-interfaces"')
    assert 'aria-expanded="false" aria-controls="support-config"' in INDEX_HTML
    assert 'id="workspace-setup"' in INDEX_HTML
    assert 'id="support-config-capture-stop"' in INDEX_HTML
    assert 'id="support-config-tool-directory"' in INDEX_HTML
    assert '>Close managed Wireshark</button>' in INDEX_HTML
    assert INDEX_HTML.count('id="support-config-wireshark-inspect"') == 1
    assert INDEX_HTML.index('id="support-config-wireshark-inspect"') < INDEX_HTML.index('id="support-config-wireshark-open"')
    assert 'href="#room-traffic-title">View traffic charts</a>' in INDEX_HTML
    assert 'href="#support-capture-title">Set up traffic or open Wireshark</a>' in INDEX_HTML
    assert 'Save any capture you want to keep before closing.' in INDEX_HTML
    assert 'Configure local tools' in INDEX_HTML
    assert 'No capture starts here.' not in INDEX_HTML
    assert 'Other saved-file imports use their adapter commands.' in INDEX_HTML
    assert 'innerHTML' not in SUPPORT_CONFIG_JS
    assert 'localStorage' not in SUPPORT_CONFIG_JS


def test_network_defense_controls_survive_settings_composition_once():
    for identifier in ('support-network-defense','support-notifications-toggle',
                       'support-rules-home-net','support-rules-stage','support-rules-activate',
                       'support-rules-check','support-rules-rollback'):
        assert INDEX_HTML.count(f'id="{identifier}"') == 1
    assert INDEX_HTML.index('id="support-network-defense"') < INDEX_HTML.index('id="support-rules-activate"')


def test_model_loading_is_secondary_to_explicit_selection_and_test():
    from html.parser import HTMLParser

    class ModelLayout(HTMLParser):
        def __init__(self):
            super().__init__()
            self.details = []
            self.parents = {}

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "details":
                self.details.append(attrs.get("id", ""))
            if attrs.get("id"):
                self.parents[attrs["id"]] = tuple(self.details)

        def handle_endtag(self, tag):
            if tag == "details":
                self.details.pop()

    layout = ModelLayout()
    layout.feed(INDEX_HTML)
    advanced = "support-model-loading-options"
    assert advanced in layout.parents["support-model-load"]
    for control in ("support-model-select", "support-model-save", "support-model-test", "support-model-next"):
        assert advanced not in layout.parents[control]
    assert 'id="support-model-loading-options" open' not in INDEX_HTML


def test_publisher_review_controls_expose_no_passive_navigation_target():
    from html.parser import HTMLParser

    class ReviewControls(HTMLParser):
        def __init__(self):
            super().__init__()
            self.controls = {}

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if attrs.get("id") in {"model-library-review-source", "model-library-review-license"}:
                self.controls[attrs["id"]] = (tag, attrs)

    parser = ReviewControls()
    parser.feed(INDEX_HTML)
    assert len(parser.controls) == 2
    for tag, attrs in parser.controls.values():
        assert tag == "button" and attrs["type"] == "button" and "disabled" in attrs
        assert not {"href", "src", "data-url"}.intersection(attrs)


def test_existing_model_path_keeps_file_tools_available_but_secondary():
    from html.parser import HTMLParser

    class Disclosures(HTMLParser):
        def __init__(self):
            super().__init__()
            self.stack, self.parents, self.closed = [], {}, set()

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "details":
                self.stack.append(attrs.get("id"))
                if "open" not in attrs:
                    self.closed.add(attrs.get("id"))
            if attrs.get("id"):
                self.parents[attrs["id"]] = tuple(self.stack)

        def handle_endtag(self, tag):
            if tag == "details":
                self.stack.pop()

    layout = Disclosures()
    layout.feed(INDEX_HTML)
    disclosure = "model-library-options"
    assert disclosure in layout.closed
    for control in ("model-library-reuse", "model-library-download", "model-library-check", "model-library-cancel"):
        assert disclosure in layout.parents[control]
    for control in ("support-model-refresh", "support-model-save", "support-model-test"):
        assert disclosure not in layout.parents[control]
