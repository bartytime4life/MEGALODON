"""Exercise the browser reducer against output from the synthetic producer."""

import json
from pathlib import Path
import shutil
import subprocess

import pytest

from megalodon import maintenance_snapshot as snap
from megalodon.dashboard_maintenance_snapshot import SNAPSHOT_JS
from test_maintenance_snapshot import machine  # noqa: F401


def test_local_report_review(machine):  # noqa: F811
    node = shutil.which("node")
    if not node:
        pytest.skip("Node unavailable")
    result = subprocess.run([node, str(Path(__file__).with_name("maintenance_snapshot.cjs"))],
                            input=json.dumps([SNAPSHOT_JS, snap.snapshot("Desk01")]),
                            capture_output=True, timeout=10, text=True)
    assert result.returncode == 0, result.stderr


def test_snapshot_picker_and_portable_viewer():
    import runpy
    from io import BytesIO
    from zipfile import ZipFile

    from megalodon.dashboard_assets import INDEX_HTML
    from megalodon.dashboard_maintenance_snapshot import SNAPSHOT_HTML

    def usable(markup):
        return markup.count('id="msnap-file"') == 1 and SNAPSHOT_HTML in markup

    assert usable(INDEX_HTML)
    assert not usable(INDEX_HTML.replace('id="msnap-file"', 'id="wrong"'))
    assert not usable(INDEX_HTML + SNAPSHOT_HTML)
    tool = runpy.run_path(str(Path(__file__).parents[1] / "tools" / "build_maintenance_kit.py"))
    package = tool["build"]()
    assert package == tool["build"]()
    with ZipFile(BytesIO(package)) as files:
        page = files.read("Review.html").decode()
        assert usable(page) and SNAPSHOT_JS in page and "default-src 'none'" in page
        with ZipFile(BytesIO(files.read("MEGALODON-Check.pyz"))) as app:
            assert b"--guided" in files.read("Start-Maintenance.cmd")
            assert "megalodon/maintenance_snapshot.py" in app.namelist()
            assert "__main__.py" in app.namelist()
