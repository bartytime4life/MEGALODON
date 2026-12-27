"""Build a deterministic, standard-library-only acceptance kit from this checkout."""

import io
from pathlib import Path
import sys
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from megalodon.dashboard_maintenance_snapshot import SNAPSHOT_CSS, SNAPSHOT_HTML, SNAPSHOT_JS

ROOT = Path(__file__).resolve().parents[1]
MODULES = ("__init__", "execution_boundary", "maintenance_check", "windows_history",
           "windows_inventory", "windows_components", "maintenance_snapshot")


def archive(entries):
    data = io.BytesIO()
    with ZipFile(data, "w") as output:
        for name, value in entries.items():
            output.writestr(ZipInfo(name), value, compress_type=ZIP_DEFLATED)
    return data.getvalue()


def viewer():
    return """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>MEGALODON · Local maintenance evidence</title>
<style>
body{margin:0 auto;max-width:960px;background:#05141f;color:#e4eff6;font:16px/1.55 system-ui,sans-serif;padding:3vw}
header{color:#8cdacb;font-weight:700;letter-spacing:.13em;font-size:.8rem}
h1{font-size:clamp(1.6rem,5vw,2.35rem);line-height:1.2;margin:.5rem 0 1.2rem}
h3{margin:0}button,summary{cursor:pointer}
""" + SNAPSHOT_CSS + """</style></head><body>
<header>MEGALODON · OFFLINE REVIEW</header>
<main><h1>Patch &amp; Remediation Center</h1>""" + SNAPSHOT_HTML + """</main>
<script>""" + SNAPSHOT_JS + "</script></body></html>"


def build():
    files = {"__main__.py": "from megalodon.maintenance_snapshot import main\nraise SystemExit(main())\n"}
    for name in MODULES:
        path = f"megalodon/{name}.py"
        files[path] = (ROOT / path).read_bytes()
    launcher = (ROOT / "tools/Start-Maintenance.cmd").read_text(encoding="ascii").replace("\n", "\r\n")
    return archive({"Start-Maintenance.cmd": launcher, "MEGALODON-Check.pyz": archive(files), "Review.html": viewer(),
                    "README.txt": (ROOT / "docs/windows-maintenance-kit.md").read_bytes(),
                    "LICENSE": (ROOT / "LICENSE").read_bytes(), "NOTICE": (ROOT / "NOTICE").read_bytes()})


if __name__ == "__main__":
    with open(sys.argv[1], "xb") as target:
        target.write(build())
