"""Current source/query identity and truthful local-learning status."""
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from megalodon.dashboard_intelligence import KNOWLEDGE_JS


@pytest.mark.parametrize('scenario', ['supplier', 'supplier-kev', 'supplier-epss', 'supplier-cve', 'supplier-patch', 'success', 'failure', 'edited', 'repeated', 'paused', 'status-failure', 'status-overlap', 'status-malformed-knowledge', 'status-malformed-patterns', 'status-malformed-null', 'status-malformed-boolean', 'status-malformed-token', 'status-malformed-count', 'status-malformed-setting',
                                      'before-status', 'library-result', 'library-empty', 'library-late', 'library-error',
                                      'device-success', 'device-failure', 'device-deselected'])
def test_reference_search_and_learning_status(scenario):
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node unavailable')
    result = subprocess.run([node, str(Path(__file__).with_name('intelligence_browser.cjs'))],
                            input=json.dumps(dict(code=KNOWLEDGE_JS, scenario=scenario)),
                            text=True, capture_output=True, timeout=10, check=False)
    assert result.returncode == 0, result.stderr


def test_intel_workspace_owns_the_only_notice_picker():
    from megalodon.dashboard_assets import DASHBOARD_JS, INDEX_HTML

    assert 'id="workspace-tab-intel" type="button" role="tab" aria-controls="workspace-intel"' in INDEX_HTML
    panel = INDEX_HTML.split('id="workspace-intel" role="tabpanel"', 1)[1].split('</section>', 1)[0]
    assert INDEX_HTML.count('id="ki-usn-file"') == 1
    assert 'id="ki-usn-file"' in panel
    assert 'id="ki-usn-filter"' in panel
    assert '<div id="ki-usn-index" hidden' in panel
    assert 'id="ki-usn-counts"' in panel
    assert '<select id="ki-usn-exact" disabled' in panel
    assert '<p id="ki-usn-trace" role="status"' in panel
    assert '<div id="ki-usn-history" hidden>' in panel
    assert '<ol id="ki-usn-events" aria-labelledby="ki-usn-history-title">' in panel
    assert INDEX_HTML.count('id="ki-usn-history-title"') == 1
    assert INDEX_HTML.count('id="ki-usn-exact"') == 1
    assert DASHBOARD_JS.count(KNOWLEDGE_JS) == 1
    assert 'id="ki-usn-compare" disabled>Compare with local KEV' in panel
    assert 'id="ki-usn-epss" disabled>Rank by local EPSS' in panel
    assert 'id="ki-usn-epss-coverage" role="status"' in panel
    assert 'id="ki-usn-coverage" role="status"' in panel
    assert 'href="#workspace-intel"' in INDEX_HTML
    assert "'workspace-intel': 'intel'" in DASHBOARD_JS


def test_readiness_links_to_existing_evidence_without_claiming_local_status():
    from megalodon.dashboard_assets import INDEX_HTML

    panel = INDEX_HTML.split('id="workspace-intel"', 1)[1].split('</ul>', 1)[0]
    assert 'Local patch status unknown' in panel
    for name in ('title', 'status', 'metrics', 'dates', 'review', 'summary', 'queue', 'names'):
        assert f'id="ki-patch-{name}"' in panel
        assert INDEX_HTML.count(f'id="ki-patch-{name}"') == 1
    assert '<details id="ki-patch-review" hidden>' in panel
    assert 'No advisory preview.' in panel and 'No notice preview.' in panel
    for target in ('osquery-title', 'ki-ubuntu', 'ki-abb', 'ops-sensor-coverage', 'fw-desk'):
        assert f'href="#{target}"' in panel
        assert INDEX_HTML.count(f'id="{target}"') == 1


def test_intel_directory_uses_fixed_publisher_links():
    from html.parser import HTMLParser
    from urllib.parse import urlsplit

    from megalodon.dashboard_assets import INDEX_HTML

    class Links(HTMLParser):
        def handle_starttag(self, tag, attrs):
            if tag == 'a':
                links.append(dict(attrs))

    links = []
    directory = INDEX_HTML.split('id="ki-directory"', 1)[1].split('</ul>', 1)[0]
    Links().feed(directory)
    assert len(links) == 19
    assert {urlsplit(link['href']).netloc for link in links} == {
        'www.cisa.gov', 'www.ncsc.gov.uk', 'www.cert.europa.eu',
        'ubuntu.com', 'learn.microsoft.com', 'support.apple.com', 'source.android.com',
        'www.mozilla.org', 'www.nvidia.com', 'www.githubstatus.com', 'www.cloudflarestatus.com',
        'status.cloud.google.com', 'status.openai.com', 'www.apple.com', 'www.microsoft.com',
        'www.malwarebytes.com', 'www.eset.com', 'www.threatatlas.live', 'www.ransomware.live',
    }
    for link in links:
        url = urlsplit(link['href'])
        assert url.scheme == 'https' and not url.query and not url.fragment
        assert link['target'] == '_blank'
        assert set(link['rel'].split()) == {'noopener', 'noreferrer'}
