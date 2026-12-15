"""Exercise the HUD handoff without invoking a package manager."""
import base64
from io import BytesIO
from pathlib import Path
import runpy
import sys
import shutil
import subprocess
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from megalodon import dashboard_settings, dashboard_assets
from megalodon.dashboard_installers import FORMULAE, WINDOWS, mac_archive, mac_script
from megalodon.dashboard_macos import macos_setup


@pytest.mark.parametrize("key", FORMULAE)
def test_mac_download(key):
    data = mac_archive(key)
    html = macos_setup("darwin")
    gated = html.split(f'<div id="macos-recipe-{key}" hidden>', 1)[1].split('</div>', 1)[0]
    assert f'download="Install-{key}-Mac.zip"' in gated
    assert html.count("data:application/zip;base64," + base64.b64encode(data).decode()) == 1
    with ZipFile(BytesIO(data)) as archive:
        entry, = archive.infolist()
        assert entry.filename == f"Install-{key}.command"
        assert entry.external_attr >> 16 == 0o100700
        script = archive.read(entry)
    assert script == mac_script(key)
    assert f"run_brew install {key};".encode() in script
    assert b"sudo" not in script and b"default button \"Cancel\"" in script
    if shutil.which("bash"):
        subprocess.run(["bash", "-n"], input=script, check=True)


@pytest.mark.parametrize("key", ["", "git", "../clamav", "clamav --debug", "yara\n"])
def test_reject_non_catalog(key):
    with pytest.raises(ValueError):
        mac_archive(key)


@pytest.mark.parametrize("platform", ["win32", "darwin", "linux"])
def test_platform_view(platform, monkeypatch):
    monkeypatch.setattr(dashboard_settings, "sys", SimpleNamespace(platform=platform))
    # Recompose the actual page without replacing the cached dashboard.
    monkeypatch.delitem(sys.modules, dashboard_assets.__name__)
    html = runpy.run_module(dashboard_assets.__name__)["INDEX_HTML"]
    assert html.count("data:application/zip;base64,") == (6 if platform == "darwin" else 0)
    assert ('id="windows-software-title"' in html) == (platform == "win32")
    if platform == "win32":
        overview = html.split('id="setup-category-overview"', 1)[1].split('<div hidden>', 1)[0]
        assert 'href="#windows-software-title"' in overview
        assert 'id="update-megalodon"' in overview and 'id="uninstall-megalodon"' in overview
        assert 'id="setup-check"' not in overview
        apps = html.split('id="setup-category-apps"', 1)[1].split('<div hidden>', 1)[0]
        assert apps.count('class="platform-install"') == len(WINDOWS) == 8
        assert apps.count('rel="noopener noreferrer"') == 8
        assert 'id="macos-check"' not in html
    for name, url, _ in WINDOWS:
        assert url.startswith("https://")
        assert (f'href="{url}">Get {name} for Windows' in html) == (platform == "win32")


@pytest.mark.skipif(not Path("/bin/bash").exists(), reason="requires Bash")
@pytest.mark.parametrize("mode,code,calls", [
    ("missing", 2, []), ("cancel", 0, []), ("present", 0, ["list"]),
    ("list-error", 1, ["list"]), ("install-error", 1, ["list", "install"]),
    ("absent", 1, ["list", "install", "list"]), ("ok", 0, ["list", "install", "list"]),
])
def test_simulated_mac_handoff(tmp_path, mode, code, calls):
    script = mac_script("clamav").decode()
    script = script.replace("cd / || exit 2", "cd . || exit 2").replace('"$EUID"', '"501"')
    script = script.replace("[ ! -t 0 ]", "false").replace("/usr/bin/uname -s", "echo Darwin")
    script = script.replace("/usr/bin/uname -m", "echo arm64")
    script = script.replace("/usr/bin/osascript", "false" if mode == "cancel" else "true")
    for prefix in ("/opt/homebrew", "/usr/local"):
        script = script.replace(prefix + "/bin/brew", "./fake")
    assert "/bin/brew" not in script and "/usr/bin/osascript" not in script
    (tmp_path / "mode").write_text(mode)
    fake = tmp_path / "fake"
    if mode != "missing":
        fake.write_text("""#!/bin/bash
echo "$1" >> calls
mode=$(cat mode)
case "$*" in
  'list --formula -1')
    [ "$mode" != list-error ] || exit 3
    if [ "$mode" = present ] || [ -f done ]; then echo clamav; fi ;;
  'install clamav')
    [ "$mode" != install-error ] || exit 3
    if [ "$mode" = ok ]; then touch done; fi ;;
  *) exit 4 ;;
esac
""")
        fake.chmod(0o700)
    result = subprocess.run(["/bin/bash"], input=script, text=True, cwd=tmp_path)
    assert result.returncode == code
    log = tmp_path / "calls"
    assert (log.read_text().splitlines() if log.exists() else []) == calls
