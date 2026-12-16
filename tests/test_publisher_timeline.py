"""Check assembled INTEL controls and offline supplier file interactions."""
from pathlib import Path
import re
import shutil
import subprocess

import pytest


def test_publisher_timeline_in_intel():
    from megalodon.dashboard_assets import DASHBOARD_JS, INDEX_HTML

    panel = INDEX_HTML.split('id="workspace-intel"', 1)[1].split('</section>', 1)[0]
    for name in ('ki-timeline', 'ki-timeline-status', 'ki-ms-file', 'ki-cisco-file'):
        assert f'id="{name}"' in panel
    from megalodon.dashboard_publishers import TIMELINE_HTML, TIMELINE_JS

    assert TIMELINE_HTML in panel and DASHBOARD_JS.count(TIMELINE_JS) == 1
    assert TIMELINE_HTML.count('target="_blank" rel="noopener noreferrer"') == 2
    assert not re.search(r'\.(?:href|src)\s*=(?!=)', TIMELINE_JS)
    for surface in ('fetch(', 'XMLHttpRequest', 'innerHTML', 'localStorage', 'sessionStorage', 'window.open'):
        assert surface not in TIMELINE_JS


def test_publisher_timeline_selections():
    from megalodon.dashboard_intelligence import KNOWLEDGE_JS

    node = shutil.which('node')
    if not node:
        pytest.skip('Node unavailable')
    result = subprocess.run([node, str(Path(__file__).with_name('publisher_timeline.cjs'))],
                            input=KNOWLEDGE_JS, text=True, capture_output=True, timeout=10, check=False)
    assert result.returncode == 0, result.stderr
