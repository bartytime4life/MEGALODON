"""Mac readiness catalog, closed metadata receipt and request admission."""
import base64
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
import json
import re
import shutil
import stat
import subprocess
import sys
from threading import Thread
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from megalodon import dashboard, execution_boundary, macos_readiness as mac
from megalodon.dashboard_macos import CATALOG, macos_setup, MACOS_JS, REFERENCE_GROUPS


def test_only_mac_receives_catalog():
    assert macos_setup("linux") == macos_setup("win32") == macos_setup("<script>") == ""
    html = macos_setup("darwin")
    assert "Check Mac software" in html and "Not seen does not mean not installed" in html
    assert "Hardware and Rosetta" in html and "Live sensor coverage is unverified" in html
    assert tuple(row[0] for row in CATALOG) == mac.TOOL_IDS
    assert all(f'macos-presence-{key}"' in html and url in html for key, _, _, url in CATALOG)
    assert html.count('rel="noopener noreferrer"') == len(CATALOG) + sum(len(entries) for _, entries in REFERENCE_GROUPS) + 4
    assert "innerHTML" not in MACOS_JS and "X-Megalodon-Check" in MACOS_JS


def test_mac_check_distinguishes_presence_from_coverage_and_clears_previous_results():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node needed for Mac readiness presentation")
    script = r"""
const assert=require('node:assert/strict'), vm=require('node:vm');
const {code,ids}=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const nodes=new Map(), get=id=>{
  if(!nodes.has(id)) nodes.set(id,{textContent:'',removeAttribute(k){delete this[k];},addEventListener(k,fn){this[k]=fn;}});
  return nodes.get(id);
};
const button=get('macos-check'), status=get('macos-check-status');
const search=get('macos-search'),task=get('macos-task');
const makeGroup=(heading, title)=>{
  const row={dataset:{macApp:'reference'},querySelector:key=>({textContent:key==='strong'?title:'description'})};
  return {querySelector:()=>({textContent:heading}),querySelectorAll:()=>[row]};
};
const groups=[makeGroup('Core','Python'),makeGroup('Research','Qwen4')];
button.closest=()=>({querySelectorAll:()=>groups});
search.value=task.value='';
search.focus=()=>{search.focused=true;};
let calls=0;
const copied=[];
const navigator={clipboard:{writeText:async text=>{copied.push(text);}}};
const report={schema:'macos-evaluation-readiness-v1',macos_version:'26.7.3',process_arch:'arm64',
  python_version:'3.14.8',sqlite_version:'3.45.2',
  tools:ids.map(id=>({id,presence:id==='zeek'?'found':id==='suricata'?'unknown':'not_seen'}))};
const fetch=async(path,options)=>{
  assert.equal(path,'/api/macos-readiness');assert.equal(options.method,undefined);calls++;
  return {ok:true,json:async()=>report};
};
vm.runInNewContext(code,{navigator,document:{getElementById:get},window:{setTimeout,clearTimeout},fetch,AbortController});
(async()=>{
  search.value=' QWEN4 ';search.input();
  assert.deepEqual(groups.map(g=>g.hidden),[true,false]);
  task.value='Core';task.change();
  assert.match(get('macos-matches').textContent,/No matches/);
  get('macos-reset').click();
  assert.deepEqual(groups.map(g=>g.hidden),[false,false]);
  assert.equal(search.focused,true);
  assert.equal(calls,0);
  await button.click();assert.equal(calls,1);
  assert.match(status.textContent,/1 found .* 16 not seen .* 1 unknown/);
  const save=get('platform-save'), preview=get('platform-json'), panel=get('platform-receipt');
  assert.equal(panel.hidden,false);
  assert.deepEqual(JSON.parse(preview.value),report);
  assert.equal(decodeURIComponent(save.href.split(',')[1]),preview.value);
  assert.equal(get('macos-arch').textContent,'arm64');
  assert.equal(get('macos-presence-suricata').textContent,'Unknown');
  assert.equal(get('macos-presence-zeek').textContent,'Location found');
  assert.equal(get('macos-recipe-clamav').hidden,true);
  report.tools[0].presence='found';
  await get('macos-recheck-clamav').click();
  assert.equal(get('macos-recipe-clamav').hidden,false);
  assert.equal(get('macos-recipe-suricata').hidden,true);
  assert.equal(get('macos-recipe-zeek').hidden,true);
  await get('macos-copy-zeek').click();
  await get('macos-copy-clamav').click();
  assert.deepEqual(copied,['brew install clamav']);
  assert.match(get('macos-feedback-clamav').textContent,/Nothing was installed/);
  navigator.clipboard=null;
  await get('macos-copy-yara').click();
  assert.match(get('macos-feedback-yara').textContent,/manually/);
  report.macos_version='26x7x3';await button.click();
  assert.equal(panel.hidden,true);
  assert.equal(preview.value,'');
  assert.equal(save.href,undefined);
  assert.equal(get('macos-arch').textContent,'Not checked');
  assert.equal(get('macos-presence-zeek').textContent,'Not checked');
  assert.match(status.textContent,/No current result/);
  report.macos_version='26.7.3';report.tools[0].presence=['found'];await button.click();
  assert.match(status.textContent,/No current result/);
  assert.equal(calls,4);
  assert.equal(get('macos-recipe-clamav').hidden,true);
  assert.equal(get('macos-feedback-clamav').textContent,'');
  assert.deepEqual(copied,['brew install clamav']);
})().catch(error=>{console.error(error);process.exitCode=1;});
"""
    subprocess.run([node, "-e", script], input=json.dumps(dict(code=MACOS_JS, ids=mac.TOOL_IDS)),
                   check=True, text=True, timeout=10)


@pytest.mark.parametrize("stall", ["headers", "body"])
def test_mac_deadline_allows_retry_and_rejects_late_receipt(stall):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node needed for Mac readiness presentation")
    script = r"""
const assert = require('node:assert/strict'), vm = require('node:vm');
const {code,ids,stall} = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const nodes = new Map();
function get(id) {
  if (!nodes.has(id)) nodes.set(id, {removeAttribute(k){delete this[k];},addEventListener(k,fn){this[k]=fn;}});
  return nodes.get(id);
}
const check=get('macos-check'), status=get('macos-check-status'), panel=get('platform-receipt');
const preview=get('platform-json'), save=get('platform-save');
let timer, calls=0, release, signal;
const window={
  setTimeout(fn,ms){assert.equal(ms,5000);assert.equal(timer,undefined);timer=fn;return 1;},
  clearTimeout(id){assert.equal(id,1);timer=undefined;}
};
const gate=new Promise(resolve=>{release=resolve;});
const tick=()=>new Promise(setImmediate);
const fetch=async (path,options)=>{
  const n=++calls;
  if(n===2) {
    signal=options.signal;
    // The mock deliberately ignores cancellation.
    if(stall==='headers')await gate;
  }
  return {ok:true,json:async()=>{
    if(n===2 && stall==='body')await gate;
    return {schema:'macos-evaluation-readiness-v1',macos_version:'15.'+n,process_arch:'arm64',
      python_version:'3.14.8',sqlite_version:'3.45.2',tools:ids.map(id=>({id,presence:'unknown'}))};
  }};
};
vm.runInNewContext(code,{document:{getElementById:get},window,fetch,AbortController});
(async()=>{
  await check.click();
  assert.equal(JSON.parse(preview.value).macos_version,'15.1');
  const pending=check.click();
  await tick();
  assert.equal(check.disabled,true);
  assert.equal(panel.hidden,true);
  assert.equal(preview.value,'');
  assert.equal(signal.aborted,false);
  await check.click();
  assert.equal(calls,2);
  timer();
  await tick();
  assert.equal(signal.aborted,true);
  assert.equal(check.disabled,false,'The operator must be able to retry at the deadline');
  await pending;
  assert.equal(timer,undefined);
  assert.match(status.textContent,/timed out/);
  assert.equal(save.href,undefined);
  assert.equal(panel.hidden,true);
  assert.equal(preview.value,'');
  await check.click();
  const current=preview.value;
  assert.equal(JSON.parse(current).macos_version,'15.3');
  release();
  await tick();
  assert.equal(calls,3);
  assert.equal(timer,undefined);
  assert.equal(preview.value,current);
  assert.equal(decodeURIComponent(save.href.split(',')[1]),current);
  assert.equal(get('macos-version').textContent,'15.3');
})().catch(error=>{console.error(error);process.exitCode=1;});
"""
    subprocess.run([node, "-e", script], text=True, check=True, timeout=10,
                   input=json.dumps(dict(code=MACOS_JS, ids=mac.TOOL_IDS, stall=stall)))


def test_presence_checks_both_fixed_prefixes_and_never_returns_paths(monkeypatch):
    calls = []

    def fake_stat(path):
        calls.append(path)
        if path == "/usr/local/bin/brew":
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o755)
        raise FileNotFoundError

    with monkeypatch.context() as scoped:
        scoped.setattr(mac.os, "stat", fake_stat)
        assert mac._presence("brew", (), ()) == "found"
    assert calls == ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"]


def test_presence_unknown_on_unreadable_and_not_seen_on_absence(monkeypatch):
    with monkeypatch.context() as scoped:
        scoped.setattr(mac.os, "stat", Mock(side_effect=PermissionError))
        assert mac._presence("brew", (), ()) == "unknown"
    with monkeypatch.context() as scoped:
        scoped.setattr(mac.os, "stat", Mock(side_effect=FileNotFoundError))
        assert mac._presence("brew", (), ()) == "not_seen"
    with monkeypatch.context() as scoped:
        scoped.setattr(mac.os, "stat", Mock(return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o644)))
        assert mac._presence("brew", (), ()) == "not_seen"


def test_bundle_presence_is_directory_only(monkeypatch):
    with monkeypatch.context() as scoped:
        scoped.setattr(mac.os, "stat", Mock(return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o755)))
        assert mac._presence(None, (), ("/Applications/Wireshark.app",)) == "found"
        assert mac._presence("brew", (), ()) == "not_seen"


def test_mac_report_closed_and_cache(monkeypatch):
    probe = Mock(return_value="not_seen")
    monkeypatch.setattr(mac, "_presence", probe)
    with monkeypatch.context() as scoped:
        scoped.setattr(mac.sys, "platform", "darwin")
        scoped.setattr(mac.platform, "mac_ver", lambda: ("26.6.2", (), "arm64"))
        scoped.setattr(mac.platform, "machine", lambda: "arm64")
        scoped.setattr(mac.platform, "python_version", lambda: "3.12.10")
        checks = mac.MacOSChecks()
        first = checks.snapshot()
        assert checks.snapshot() == first
    receipt = json.loads(first)
    assert set(receipt) == {"schema", "macos_version", "process_arch", "python_version", "sqlite_version", "tools"}
    assert receipt["process_arch"] == "arm64" and receipt["macos_version"] == "26.6.2"
    assert [x["id"] for x in receipt["tools"]] == list(mac.TOOL_IDS)
    assert all(x["presence"] == "not_seen" for x in receipt["tools"])
    assert probe.call_count == len(mac.TOOL_IDS) and len(first) <= mac.MAX_BYTES
    assert b"/Applications" not in first and b"/opt/homebrew" not in first


def test_non_mac_and_stage0_refuse_before_probes(monkeypatch):
    probe = Mock(side_effect=AssertionError("unexpected observation"))
    monkeypatch.setattr(mac, "_presence", probe)
    with monkeypatch.context() as scoped:
        scoped.setattr(mac.sys, "platform", "linux")
        with pytest.raises(ValueError):
            mac.report()
    with monkeypatch.context() as scoped:
        scoped.setattr(mac.sys, "platform", "darwin")
        scoped.setattr(mac, "require_effects_allowed", Mock(side_effect=execution_boundary.Stage0Denied))
        with pytest.raises(execution_boundary.Stage0Denied):
            mac.MacOSChecks().snapshot()
    probe.assert_not_called()


def test_http_endpoint_requires_sign_in_header_fixed_route(monkeypatch):
    collector = SimpleNamespace(snapshot=Mock(return_value=b'{"fixture":true}'))
    handler = type("MacReadinessHandler", (dashboard.DashboardHandler,), {
        "macos_checks": collector, "http_read_password": "fixture-password",
    })
    with monkeypatch.context() as scoped:
        scoped.setattr(dashboard.sys, "platform", "darwin")
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def request(path="/api/macos-readiness", *, headers=None):
            conn = HTTPConnection("127.0.0.1", server.server_port, timeout=4)
            try:
                conn.request("GET", path, headers=headers or {})
                response = conn.getresponse()
                body = response.read()
                return response.status, body
            finally:
                conn.close()

        auth = {"Authorization": "Basic " + base64.b64encode(b"megalodon:fixture-password").decode()}
        explicit = {**auth, "X-Megalodon-Check": "1"}
        try:
            assert request(headers={"X-Megalodon-Check": "1"})[0] == 401
            assert request(headers=auth)[0] == 403
            assert request("/api/macos-readiness?tool=brew", headers=explicit)[0] == 400
            collector.snapshot.assert_not_called()
            assert request(headers=explicit) == (200, b'{"fixture":true}')
            collector.snapshot.assert_called_once()
            handler.http_read_password = None
            assert request(headers={"X-Megalodon-Check": "1"})[0] == 403
            assert collector.snapshot.call_count == 1
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=4)


@pytest.mark.skipif(sys.platform != "darwin", reason="requires real macOS metadata")
def test_native_mac_fixed_location_metadata():
    report = json.loads(mac.MacOSChecks().snapshot())
    assert report["schema"] == mac.SCHEMA
    assert report["macos_version"] != "unknown"
    assert report["process_arch"] in {"arm64", "x86_64"}
    assert all(row["presence"] in mac.STATUSES for row in report["tools"])
    from megalodon.dashboard_assets import INDEX_HTML
    assert "Prepare your Mac" in INDEX_HTML


def test_mac_catalog_groups_each_presence_once_and_keeps_optional_tools_out_of_core():
    from megalodon.dashboard_macos import MAC_GROUPS

    html = macos_setup("darwin")
    assert MAC_GROUPS[0] == ("Required for the core", ("python",))
    assert sorted(key for _, keys in MAC_GROUPS for key in keys) == sorted(mac.TOOL_IDS)
    for heading, keys in MAC_GROUPS:
        section = html.split(f"<h4>{heading}</h4>", 1)[1].split("</ul>", 1)[0]
        for key in keys:
            target = f'id="macos-presence-{key}"'
            assert html.count(target) == 1 and target in section
    assert "does not enable MEGALODON inference" in html
    assert "Mac sample does not import its output" in html
    assert set(mac.TOOL_IDS) == {
        "homebrew", "python", "git", "developer-tools", "wireshark", "tshark", "ollama",
        "zeek", "suricata", "clamav", "osquery", "nmap", "lynis", "aide", "yara",
        "lulu", "knockknock", "blockblock",
    }


def test_mac_setup_uses_fixed_recipes_and_known_locations(monkeypatch):
    from megalodon.dashboard_macos import BREW_COMMANDS, GUIDANCE

    html = macos_setup("darwin")
    choices = {"clamav", "yara", "aide", "lynis", "zeek", "suricata"}
    assert set(BREW_COMMANDS) == choices
    assert set(GUIDANCE) == set(mac.TOOL_IDS)
    for key in mac.TOOL_IDS:
        assert html.count(f'id="macos-copy-{key}"') == int(key in choices)
        assert html.count(f'id="macos-recheck-{key}"') == int(key in GUIDANCE)
    for key, command in BREW_COMMANDS.items():
        assert command == f"brew install {key}"
        assert f'id="macos-recipe-{key}" hidden' in html
        assert f"<code>{command}</code>" in html

    known = {
        "/Applications/LuLu.app", "/Applications/KnockKnock.app",
        "/Library/Objective-See/BlockBlock/BlockBlock.app",
    }

    def fake_stat(path):
        if path in known:
            return SimpleNamespace(st_mode=stat.S_IFDIR)
        if path == "/opt/homebrew/bin/yara":
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o755)
        raise FileNotFoundError

    with monkeypatch.context() as scoped:
        scoped.setattr(mac.os, "stat", fake_stat)
        found = {key for key, *locations in mac.TOOLS if mac._presence(*locations) == "found"}
    assert found == {"lulu", "knockknock", "blockblock", "yara"}

def test_native_guides_match_mac_setup_and_manual_entries_stay_separate():
    from megalodon.dashboard_macos import MAC_GROUPS

    swift = (Path(__file__).resolve().parents[1] /
             "packaging/macos/MEGALODONSetup.swift").read_text(encoding="utf-8")
    menu = swift.split("private let optionalGuides:", 1)[1].split("final class SetupDelegate", 1)[0]
    names = {key: (name, url) for key, name, _, url in CATALOG}
    assert names["python"][1] in swift and 'title: "Python downloads"' in swift
    expected = [(heading, [names[k] for k in keys]) for heading, keys in MAC_GROUPS[1:]]
    expected.extend((h, [(n, u) for n, _, u in items]) for h, items in REFERENCE_GROUPS)
    actual = [(heading, re.findall(r'\("([^"]+)", "(https://[^"]+)"\)', body))
              for heading, body in re.findall(r'\("([^"]+)", \[(.*?)\]\),', menu, re.S)]
    assert actual == expected
    html = macos_setup("darwin")
    assert html.count('data-mac-app="reference"') == sum(len(items) for _, items in REFERENCE_GROUPS)
    assert html.count('class="macos-presence">Not checked') == len(mac.TOOL_IDS)
    for heading, entries in REFERENCE_GROUPS:
        group = html.split(f"<h4>{heading}</h4>", 1)[1].split("</ul>", 1)[0]
        assert "macos-recheck-" not in group and "macos-copy-" not in group
        for name, _, url in entries:
            assert f"<strong>{name}</strong>" in group and f'href="{url}"' in group
    assert html.count('<option value=') == len(expected) + 2
