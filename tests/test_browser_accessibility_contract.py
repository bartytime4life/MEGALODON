"""Offline contract for the browser-lane accessibility scan.

The Chrome scan itself runs only in the Linux browser lane. These checks keep
its engine pin, refusals, workflow wiring and the HUD markup it relies on in
the required test job, without a browser or network access.
"""
import importlib.util
import io
import json
from pathlib import Path
import re
import tarfile

import pytest

from megalodon.dashboard_assets import DASHBOARD_JS, INDEX_HTML

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("browser_accessibility", ROOT / "tests/browser_accessibility.py")
scan = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(scan)
WORKFLOW = ROOT / ".github/workflows/browser-acceptance.yml"
ENGINE = '"$RUNNER_TEMP/' + scan.AXE_TARBALL + '"'


def tarball(*, version=scan.AXE_VERSION, script=b"window.axe = {};", link=False, omit=()):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        files = {"package/package.json": json.dumps({"name": "axe-core", "version": version}).encode(),
                 scan.AXE_SCRIPT: script}
        for name, body in files.items():
            if name in omit:
                continue
            info = tarfile.TarInfo(name)
            if link and name == scan.AXE_SCRIPT:
                info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
                archive.addfile(info)
            else:
                info.size = len(body)
                archive.addfile(info, io.BytesIO(body))
    return data.getvalue()


def pinned(monkeypatch, tmp_path, data):
    path = tmp_path / scan.AXE_TARBALL
    path.write_bytes(data)
    monkeypatch.setattr(scan, "AXE_INTEGRITY", scan.integrity(data))
    return path


def test_engine_pin_names_one_published_tarball_and_its_sha512():
    assert scan.AXE_VERSION == "4.14.1"
    assert scan.AXE_URL == "https://registry.npmjs.org/axe-core/-/axe-core-4.14.1.tgz"
    assert re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", scan.AXE_INTEGRITY)
    assert scan.WCAG_TAGS == ("wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa")
    assert scan.BLOCKING == ("critical", "serious")
    assert scan.CONTRASTS == ("no-preference", "more") and scan.WIDTHS == (1440, 390)


def test_engine_with_the_pinned_digest_loads_its_script(monkeypatch, tmp_path):
    assert scan.load_engine(pinned(monkeypatch, tmp_path, tarball())) == "window.axe = {};"


def test_engine_bytes_that_differ_from_the_pin_are_refused(tmp_path):
    path = tmp_path / scan.AXE_TARBALL
    path.write_bytes(tarball())
    with pytest.raises(SystemExit, match=r"^AXE_ENGINE_MISMATCH$"):
        scan.load_engine(path)


@pytest.mark.parametrize("data", [
    tarball(version="4.14.0"),
    tarball(omit=("package/package.json",)),
    tarball(omit=(scan.AXE_SCRIPT,)),
    tarball(link=True),
    tarball(script=b"\xff\xfe"),
    b"not a gzip archive",
], ids=["other-version", "no-manifest", "no-script", "linked-script", "not-utf8", "not-gzip"])
def test_pinned_engine_that_is_not_the_expected_package_is_refused(monkeypatch, tmp_path, data):
    with pytest.raises(SystemExit, match=r"^AXE_ENGINE_INVALID$"):
        scan.load_engine(pinned(monkeypatch, tmp_path, data))


def test_engine_larger_than_the_bound_is_refused_before_hashing(monkeypatch, tmp_path):
    path = pinned(monkeypatch, tmp_path, tarball())
    monkeypatch.setattr(scan, "AXE_MAX_BYTES", path.stat().st_size - 1)
    with pytest.raises(SystemExit, match=r"^AXE_ENGINE_TOO_LARGE$"):
        scan.load_engine(path)


def test_only_serious_and_critical_violations_block():
    found = [dict(id=rule, impact=impact) for rule, impact in
             (("a", "minor"), ("b", "moderate"), ("c", "serious"), ("d", "critical"), ("e", None))]
    assert [item["id"] for item in scan.blocking(found)] == ["c", "d"]


def test_browser_lane_fetches_the_pinned_engine_then_scans_and_keeps_the_report():
    text = WORKFLOW.read_text()
    fetch = text.split("      - name: Fetch the pinned accessibility engine\n", 1)[1].split("\n      - name:", 1)[0]
    assert "set -euo pipefail" in fetch
    assert ("curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-filesize 4194304 \\\n"
            f"            --output {ENGINE} {scan.AXE_URL}") in fetch
    run = text.split("      - name: Scan the assembled HUD for WCAG 2.2 AA violations in Chrome\n", 1)[1]
    assert run.split("\n      - name:", 1)[0].strip() == (
        f"run: python tests/browser_accessibility.py {ENGINE} artifacts/accessibility/")
    assert text.index("Fetch the pinned accessibility engine") < text.index("Scan the assembled HUD")
    keep = text.split("      - name: Retain the accessibility scan report\n", 1)[1].split("\n      - name:", 1)[0]
    assert "if: always()" in keep and "path: artifacts/accessibility/" in keep
    for step in (fetch, run.split("\n      - name:", 1)[0]):
        assert not any(flag in step for flag in ("|| true", "continue-on-error", "--insecure", " -k "))


def test_action_results_are_announced_from_the_initial_markup():
    for name in scan.ANNOUNCED_STATUSES:
        tag = re.search(rf'<[a-z]+\b[^>]*\bid="{name}"[^>]*>', INDEX_HTML)
        assert tag, name
        assert re.search(r'\brole="status"', tag[0]) and 'aria-live="polite"' in tag[0], tag[0]


def test_hud_markup_avoids_the_structures_the_scan_refused():
    story = re.search(r'<div id="fw-story"[^>]*>', INDEX_HTML)[0]
    assert 'role="group"' in story
    mix = re.search(r'<div class="protocol-mix" id="protocol-mix"[^>]*>', INDEX_HTML)[0]
    assert 'role="group"' in mix
    metrics = INDEX_HTML.split('<dl class="security-lab-metrics">', 1)[1].split("</dl>", 1)[0]
    assert not re.search(r"</dd><small>", metrics)
    runs = INDEX_HTML.split('id="ingestion-runs-list"', 1)[1].split("</div>", 1)[0]
    assert '<p class="ingestion-runs-empty" role="listitem">' in runs
    helper = DASHBOARD_JS.split("function ingestionRunsEmpty(text) {", 1)[1].split("\n}", 1)[0]
    assert "setAttribute('role', 'listitem')" in helper
    assert "'ingestion-runs-empty')" not in DASHBOARD_JS.replace(helper, "")
    assert DASHBOARD_JS.count("ingestionRunsEmpty(") == 5
