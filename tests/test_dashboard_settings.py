"""Setup reorganization preserves working controls and local authorization."""
from collections import Counter
from html.parser import HTMLParser
import json
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest

from megalodon.dashboard_assets import INDEX_HTML, DASHBOARD_JS, DASHBOARD_CSS
from megalodon.dashboard_heartbeat import HEARTBEAT_JS
from megalodon.dashboard_settings import SETTINGS_CSS
from megalodon.dashboard_integrations import INTEGRATIONS_JS


class Elements(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.ids = []
        self.controls = set()
        self.panels = []
        self.feed(html)

    def handle_starttag(self, tag, attributes):
        value = dict(attributes)
        if value.get('id'):
            self.ids.append(value['id'])
            if tag in {'input', 'select', 'button', 'textarea'}:
                self.controls.add(value['id'])
        if 'data-setup-category' in value:
            self.panels.append(value)


def before_settings():
    source = Path('megalodon/dashboard_assets.py').read_text()
    source = source.replace('INDEX_HTML = compose_workspaces(INDEX_HTML)', '')
    namespace = {'__package__': 'megalodon'}
    original='INDEX_HTML = compose_findings(compose_settings(INDEX_HTML))'
    assert original in source
    exec(compile(source.replace(original, 'INDEX_HTML = compose_findings(INDEX_HTML)'), '<before-settings>', 'exec'), namespace)
    return namespace['INDEX_HTML']


def test_readiness_starts_with_the_platform_check(monkeypatch):
    from megalodon import dashboard_settings

    original = before_settings()
    monkeypatch.setattr(dashboard_settings, 'sys', SimpleNamespace(platform='linux'))
    linux = dashboard_settings.compose_settings(original)
    assert '<h3 id="setup-check-title">System Health Center</h3>' in linux
    assert '<div id="setup-check-breakdown" role="group" aria-labelledby="setup-check-breakdown-title" hidden>' in linux
    assert linux.index('id="setup-check"') < linux.index('id="settings-apps-summary"') < linux.index('Software maintenance')
    assert 'href="#setup-category-apps"><span>Optional apps' in linux
    assert linux.count('href="#process-network-title"') == linux.count('id="process-network-title"') == 1
    assert linux.count('id="ubuntu-update-open"') == linux.count('id="desktop-update-open"') == 1
    assert linux.index('id="desktop-update-open"') < linux.index('id="ubuntu-update-open"')
    assert '"$HOME/.local/bin/megalodon-manage" maintenance update' in linux
    monkeypatch.setattr(dashboard_settings, 'sys', SimpleNamespace(platform='darwin'))
    mac = dashboard_settings.compose_settings(original)
    assert 'href="#process-network-title"' not in mac
    assert 'ubuntu-update-open' not in mac and 'desktop-update-open' not in mac
    overview = mac.split('id="setup-category-overview"', 1)[1].split('id="setup-category-traffic"', 1)[0]
    visible, hidden = overview.split('<div hidden>', 1)
    assert 'System Health Center' in visible and 'Check Mac software' in visible
    assert 'href="#macos-software-title"' in visible and 'id="macos-software-title"' in mac
    assert 'id="settings-apps-summary"' in hidden and 'id="setup-check"' in hidden

    monkeypatch.setattr(dashboard_settings, 'sys', SimpleNamespace(platform='win32'))
    windows = dashboard_settings.compose_settings(original)
    assert 'href="#process-network-title"' not in windows
    visible = windows.split('id="setup-category-overview"', 1)[1].split('<div hidden>', 1)[0]
    assert 'System Health Center' in visible and 'Installation status is unknown' in visible
    assert 'id="setup-check"' not in visible and 'href="#windows-software-title"' in visible


def test_composition_retains_every_existing_control_without_runtime_reparenting():
    before, after = Elements(before_settings()), Elements(INDEX_HTML)
    expected = before.controls | {'df-check', 'df-run', 'router-guide-profile', 'switch-guide-profile', 'router-guide-mode'}
    if sys.platform == 'linux':
        expected.update({'desktop-update-open', 'ubuntu-update-open'})
        assert '<summary>Ubuntu maintenance</summary>' not in INDEX_HTML
        assert INDEX_HTML.index('id="desktop-update-open"') < INDEX_HTML.index('id="ubuntu-update-open"')
    if sys.platform in ('win32', 'darwin'):
        expected.update({'platform-json', 'platform-select'})
    if sys.platform == 'win32':
        from megalodon.dashboard_installers import WINDOWS

        expected.update(f'windows-review-{i}' for i in range(len(WINDOWS)))
    if sys.platform == 'darwin':
        from megalodon.dashboard_macos import BREW_COMMANDS, GUIDANCE

        expected.update({'macos-check', 'macos-search', 'macos-task', 'macos-reset'})
        expected.add('macos-group-copy')
        expected.update('macos-pick-' + key for key in BREW_COMMANDS)
        expected.update('macos-copy-' + key for key in BREW_COMMANDS)
        expected.update('macos-recheck-' + key for key in GUIDANCE)
    assert after.controls == expected
    assert not [key for key, count in Counter(after.ids).items() if count > 1]
    assert [panel['data-setup-category'] for panel in after.panels] == ['overview', 'traffic', 'ai', 'apps', 'storage', 'advanced']
    assert ['hidden' in panel for panel in after.panels] == [False, True, True, True, True, True]
    assert SETTINGS_CSS in DASHBOARD_CSS
    assert '#workspace-setup [hidden] { display:none!important; }' in DASHBOARD_CSS


def test_local_install_session_recovers_without_terminal_paste_or_ambiguous_replay():
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node unavailable')
    start = INTEGRATIONS_JS.index('const supportAppNames')
    end = INTEGRATIONS_JS.index('const integrationStatuses')
    scripts = {'code': HEARTBEAT_JS, 'support': INTEGRATIONS_JS[start:end]}
    assert 'href="#support-app-launch-title"' in INDEX_HTML
    result = subprocess.run([node, str(Path(__file__).with_name('heartbeat_session.cjs'))],
                            input=json.dumps(scripts), capture_output=True,
                            text=True, timeout=10, check=False)
    assert result.returncode == 0, result.stderr


def test_generated_frontend_is_valid_javascript():
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node unavailable')
    result = subprocess.run([node, '--check'], input=DASHBOARD_JS,
                            text=True, capture_output=True, timeout=10, check=False)
    assert result.returncode == 0, result.stderr
