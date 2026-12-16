"""Bounded local supplier review in the assembled INTEL workspace."""

from pathlib import Path
import re
import shutil
import subprocess

import pytest


def test_abb_controls_and_script_are_confined_to_intel():
    from megalodon.dashboard_abb import ABB_HTML, ABB_JS
    from megalodon.dashboard_assets import DASHBOARD_JS, INDEX_HTML

    intel = INDEX_HTML.split('id="workspace-intel" role="tabpanel"', 1)[1].split('</section>', 1)[0]
    assert ABB_HTML in intel and INDEX_HTML.count('id="ki-abb-file"') == 1
    assert ABB_HTML.count('target="_blank" rel="noopener noreferrer"') == 2
    assert DASHBOARD_JS.count(ABB_JS) == 1
    assert not re.search(r'\.(?:href|src)\s*=(?!=)', ABB_JS)
    for api in ('fetch(', 'XMLHttpRequest', 'innerHTML', 'localStorage', 'sessionStorage', 'window.open'):
        assert api not in ABB_JS


def test_abb_file_history_and_remediation_labels():
    from megalodon.dashboard_abb import ABB_JS

    node = shutil.which('node')
    if not node:
        pytest.skip('Node unavailable')
    result = subprocess.run([node, str(Path(__file__).with_name('abb_browser.cjs'))],
                            input=ABB_JS, capture_output=True, text=True, timeout=10, check=False)
    assert result.returncode == 0, result.stderr
