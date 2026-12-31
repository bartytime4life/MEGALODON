"""Exercise the HUD handoff without invoking a package manager."""
import base64
from io import BytesIO
import json
from pathlib import Path
import runpy
import sys
import shutil
import subprocess
from zipfile import ZipFile

import pytest

import megalodon
from megalodon import dashboard_settings, dashboard_assets
from megalodon.dashboard_installers import FORMULAE, RECEIPT_JS, WINDOWS, WINDOWS_JS, mac_archive, mac_script
from megalodon.dashboard_macos import MACOS_CSS, MACOS_JS, macos_setup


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
    # Rebuild both import-time bundles and restore the cached package afterwards.
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.delattr(megalodon, "dashboard_settings")
    monkeypatch.delitem(sys.modules, dashboard_settings.__name__)
    monkeypatch.delitem(sys.modules, dashboard_assets.__name__)
    bundle = runpy.run_module(dashboard_assets.__name__)
    html = bundle["INDEX_HTML"]
    js = bundle["DASHBOARD_JS"]
    assert (MACOS_JS in js) == (platform == "darwin")
    assert (WINDOWS_JS in js) == (platform == "win32")
    assert js.count(RECEIPT_JS) == int(platform in ("darwin", "win32"))
    assert (MACOS_CSS in bundle["DASHBOARD_CSS"]) == (platform in ("darwin", "win32"))
    assert html.count("data:application/zip;base64,") == (6 if platform == "darwin" else 0)
    assert ('id="windows-software-title"' in html) == (platform == "win32")
    assert html.count('id="platform-select"') == int(platform in ("win32", "darwin"))
    assert html.count('id="platform-save"') == int(platform in ("win32", "darwin"))
    if platform == "win32":
        assert html.count('id="windows-review-') == len(WINDOWS)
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


def test_windows_receipt_only_records_manual_answers():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node needed for Windows manual review")
    script = r"""
const assert = require('node:assert/strict');
const {js, names} = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const nodes = new Map();
function get(id) {
  if (!nodes.has(id)) nodes.set(id, {
    removeAttribute(k){delete this[k];}, addEventListener(k,fn){this[k]=fn;}
  });
  return nodes.get(id);
}
const document={getElementById:get};
const start = () => require('node:vm').runInNewContext(js,{document});
const options = ['unreviewed','seen','not_seen','skipped'].map(value=>({value}));
names.forEach((_,i)=>{ get('windows-review-'+i).options = options; });
const last = get('windows-review-'+(names.length-1));
last.options = options.slice(1);
start();
assert.equal(get('windows-review-0').change,undefined);
last.options = options;
start();
const first=get('windows-review-0'), second=get('windows-review-1');
const link=get('platform-save'), panel=get('platform-receipt'), preview=get('platform-json');
assert.equal(panel.hidden,true);
first.value='not_seen'; first.change();
second.value='untrusted'; second.change();
assert.equal(panel.hidden,false);
assert.match(get('windows-progress').textContent,/1 of 8/);
assert.equal(decodeURIComponent(link.href.split(',')[1]),preview.value);
const fallback=get('platform-fallback'), status=get('platform-save-status');
link.download='manual review.json';
assert.equal(status.textContent,'');
assert.ok(!fallback.open);
link.onclick?.(); // Simulate activation with no browser download.
assert.equal(fallback.open,true);
assert.match(status.textContent,/not verified/);
assert.ok(status.textContent.includes(link.download));
assert.match(status.textContent,/cancelled or missing/);
assert.equal(decodeURIComponent(link.href.split(',')[1]),preview.value);
assert.deepEqual(JSON.parse(preview.value), {
  schema:'windows-manual-review-v1', source:'self_report', installation_status:'unknown',
  tools:names.map((name,i)=>({name,answer:i===0?'not_seen':'unreviewed'}))
});
const select=get('platform-select');
let selected='';
preview.focus=()=>{document.activeElement=preview;};
const complete=()=>{selected=preview.value;preview.selectionStart=0;preview.selectionEnd=selected.length;};
preview.select=complete;
select.onclick();
assert.equal(selected,decodeURIComponent(link.href.split(',')[1]));
assert.match(status.textContent,/selected/);
assert.doesNotMatch(status.textContent,/copied|saved/i);
for(const refuse of [()=>{},()=>{preview.selectionEnd=2;},()=>{throw Error('unavailable');}]){
  preview.selectionStart=preview.selectionEnd=0;
  preview.select=refuse;
  select.onclick();
  assert.match(status.textContent,/select all manually/i);
  assert.doesNotMatch(status.textContent,/text selected|copied|saved/i);
  assert.equal(preview.value,decodeURIComponent(link.href.split(',')[1]));
}
preview.select=complete;
document.activeElement=select;
preview.focus=()=>{};
select.onclick();
assert.match(status.textContent,/select all manually/i);
preview.focus=()=>{document.activeElement=preview;};
first.value='seen'; first.change();
assert.equal(status.textContent,'');
select.onclick();
assert.equal(JSON.parse(selected).tools[0].answer,'seen');
first.value='unreviewed'; first.change();
assert.equal(select.onclick,null);
assert.equal(panel.hidden,true);
assert.equal(link.href,undefined);
assert.equal(fallback.open,false);
assert.equal(link.onclick,null);
assert.equal(status.textContent,'');
assert.equal(preview.value,'');
"""
    inputs = dict(js=WINDOWS_JS, names=[name for name, _, _ in WINDOWS])
    subprocess.run([node, "-e", script], input=json.dumps(inputs), check=True, text=True, timeout=10)
