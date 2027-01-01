"""Mac fix check: which known Safari flaws this Mac's versions still carry. Made-up versions only."""
from datetime import date
import json
import plistlib
from unittest.mock import Mock

import pytest

from megalodon import cli, execution_boundary, macos_fixes as fixes

WAY_IN, WAY_OUT = "CVE-2026-132519", "CVE-2026-113897"
DAY = date(2027, 1, 1)
# Written before the check. (macOS, Safari, way in, way out)
CASES = (
    ("27.3.1", "27.3.1", "fix_installed", "fix_installed"),
    ("27.2.1", "27.2", "fix_missing", "fix_installed"),
    ("27.0.1", "27.0", "fix_missing", "fix_missing"),
    ("26.7.5", "27.2", "fix_missing", "fix_installed"),    # the newer macOS has the gap
    ("26.7.3", "27.3", "fix_installed", "fix_installed"),  # the older one is fixed
    ("15.8.5", "26.6", "fix_missing", "fix_missing"),
    ("26.7.5", "unknown", "not_known", "not_known"),
    ("14.8.10", "26.6", "not_known", "not_known"),
    ("28.0", "28.0", "not_known", "not_known"),
)


def answers(report):
    return {flaw["cve"]: flaw["answer"] for flaw in report["flaws"]}


@pytest.mark.parametrize("macos,safari,way_in,way_out", CASES)
def test_the_agreed_cases(macos, safari, way_in, way_out):
    report = fixes.judge(macos, safari, DAY)
    assert answers(report) == {WAY_IN: way_in, WAY_OUT: way_out}
    expected = ("fix_missing" if "fix_missing" in (way_in, way_out)
                else "not_known" if "not_known" in (way_in, way_out) else "fix_installed")
    assert report["answer"] == expected
    assert report["macos_version"] == macos and report["safari_version"] == safari


def test_versions_compare_as_numbers_and_unreadable_is_never_installed():
    assert answers(fixes.judge("27.10", "27.10", DAY)) == {WAY_IN: "fix_installed", WAY_OUT: "fix_installed"}
    assert answers(fixes.judge("26.7.5", "27.10.1", DAY))[WAY_IN] == "fix_installed"
    assert answers(fixes.judge("27.3", "unknown", DAY))[WAY_IN] == "fix_installed"   # macOS decides on 27
    for macos, safari in (("unknown", "27.3.1"), ("", ""), ("27.3; rm", "27.3"), (None, None), ("26.7.5", "27.3b")):
        report = fixes.judge(macos, safari, DAY)
        assert report["answer"] == "not_known" and set(answers(report).values()) == {"not_known"}


def test_result_says_what_it_cannot_tell_and_never_says_safe():
    for macos, safari in (("27.3.1", "27.3.1"), ("26.7.5", "27.2"), ("14.8.10", "26.6")):
        report = fixes.judge(macos, safari, DAY)
        text = json.dumps(report).lower()
        assert "up to date" not in text and "safe" not in text.replace("safari", "")
        assert "under attack" not in text
        assert any("already" in line for line in report["limits"])
        assert any("no others" in line for line in report["limits"])
        assert all(flaw["page"].startswith("https://support.apple.com/en-us/") for flaw in report["flaws"])
    assert "Safari update" in fixes.judge("26.7.5", "27.2", DAY)["next_step"]
    assert "Software Update" in fixes.judge("27.2.1", "27.2", DAY)["next_step"]


def test_an_old_table_is_said_beside_the_answer():
    assert fixes.judge("27.3.1", "27.3.1", date(2027, 1, 31))["table_stale"] is False
    stale = fixes.judge("27.3.1", "27.3.1", date(2027, 2, 1))
    assert stale["table_stale"] is True and stale["answer"] == "fix_installed"
    assert "31 days" in stale["summary"]
    assert set(stale) == set(fixes.KEYS)


def test_safari_version_is_read_from_the_first_readable_plist(tmp_path):
    good, binary, bad, wrong = (tmp_path / name for name in ("a.plist", "b.plist", "c.plist", "d.plist"))
    good.write_bytes(plistlib.dumps({"CFBundleShortVersionString": "27.3.1", "CFBundleVersion": "622.1"}))
    binary.write_bytes(plistlib.dumps({"CFBundleShortVersionString": "27.2"}, fmt=plistlib.FMT_BINARY))
    bad.write_bytes(b"not a plist")
    wrong.write_bytes(plistlib.dumps({"CFBundleShortVersionString": "27.3 (beta)"}))
    missing = tmp_path / "none.plist"
    assert fixes.safari_version((str(missing), str(good), str(binary))) == "27.3.1"
    assert fixes.safari_version((str(binary),)) == "27.2"
    for paths in ((str(missing),), (str(bad),), (str(wrong),), (str(tmp_path),), ()):
        assert fixes.safari_version(paths) == "unknown"
    big = tmp_path / "big.plist"
    big.write_bytes(b" " * (fixes.MAX_PLIST + 1))
    assert fixes.safari_version((str(big),)) == "unknown"


def test_report_refuses_off_mac_and_in_stage0_before_reading(monkeypatch):
    read = Mock(side_effect=AssertionError("unexpected read"))
    monkeypatch.setattr(fixes, "safari_version", read)
    monkeypatch.setattr(fixes.sys, "platform", "linux")
    with pytest.raises(ValueError):
        fixes.report()
    monkeypatch.setattr(fixes.sys, "platform", "darwin")
    monkeypatch.setattr(fixes, "require_effects_allowed", Mock(side_effect=execution_boundary.Stage0Denied))
    with pytest.raises(execution_boundary.Stage0Denied):
        fixes.report()
    read.assert_not_called()


def test_report_holds_only_the_two_versions(monkeypatch):
    monkeypatch.setattr(fixes.sys, "platform", "darwin")
    monkeypatch.setattr(fixes.platform, "mac_ver", lambda: ("26.7.5", (), "arm64"))
    monkeypatch.setattr(fixes, "safari_version", lambda paths=fixes.SAFARI_PLISTS: "27.2")
    report = fixes.report(DAY)
    assert set(report) == set(fixes.KEYS) and report["schema"] == fixes.SCHEMA
    assert answers(report) == {WAY_IN: "fix_missing", WAY_OUT: "fix_installed"}
    assert "/Applications" not in json.dumps(report) and len(json.dumps(report)) < fixes.MAX_BYTES


@pytest.mark.parametrize("macos,safari,code", [("27.3.1", "27.3.1", 0), ("26.7.5", "27.2", 1), ("14.8.10", "26.6", 3)])
def test_terminal_command_gives_three_different_exit_codes(monkeypatch, capsys, macos, safari, code):
    monkeypatch.setattr(cli.sys, "platform", "darwin")
    monkeypatch.setattr(fixes, "report", lambda: fixes.judge(macos, safari, DAY))
    assert cli._dispatch(cli.build_parser().parse_args(["vulns", "mac"])) == code
    assert json.loads(capsys.readouterr().out)["schema"] == fixes.SCHEMA


def test_vulns_check_on_a_mac_points_here_and_does_not_pass(monkeypatch, capsys):
    from megalodon import vuln_check
    monkeypatch.setattr(cli.sys, "platform", "darwin")
    monkeypatch.setattr(vuln_check, "check", Mock(side_effect=AssertionError("Linux check ran on a Mac")))
    assert cli._dispatch(cli.build_parser().parse_args(["vulns", "check"])) == 2
    out = capsys.readouterr()
    assert out.out == "" and "megalodon vulns mac" in out.err and "apt" not in out.err


def test_vulns_mac_refuses_off_a_mac(monkeypatch, capsys):
    monkeypatch.setattr(cli.sys, "platform", "linux")
    assert cli._dispatch(cli.build_parser().parse_args(["vulns", "mac"])) == 2
    out = capsys.readouterr()
    assert out.out == "" and "only runs on a Mac" in out.err


@pytest.mark.skipif(fixes.sys.platform != "darwin", reason="requires a real Mac")
def test_native_mac_versions_are_read_and_the_answer_matches_the_table():
    report = fixes.report()
    print("MAC_FIX_CHECK", json.dumps({k: report[k] for k in ("macos_version", "safari_version", "answer")}),
          json.dumps(answers(report)))
    assert report["macos_version"] != "unknown" and report["safari_version"] != "unknown"
    # Whatever this machine has, the answer must be the table's answer for the versions read.
    assert report == fixes.judge(report["macos_version"], report["safari_version"], date.today())
    major = int(report["macos_version"].split(".")[0])
    assert (report["answer"] == "not_known") == (major not in (15, 26, 27))


def test_setup_view_shows_the_answer_first_and_names_the_limits():
    from megalodon.dashboard_macos import MACOS_JS, macos_setup
    html = macos_setup("darwin")
    assert macos_setup("linux") == ""
    assert html.index('id="macos-fixes-answer"') < html.index('id="macos-fixes-macos"') < html.index('id="macos-fixes-next"')
    assert html.index('id="macos-fixes"') < html.index('id="macos-check"')
    for n, flaw in enumerate(fixes.FLAWS):
        assert flaw["cve"] in html and f'id="macos-fix-answer-{n}"' in html
        assert all(row[2] in html for row in flaw["fixed"].values())
    assert "cannot tell whether this Mac was already attacked" in html and "Chrome or Firefox" in html
    assert "megalodon vulns mac" in html and "/api/macos-fixes" in MACOS_JS and "innerHTML" not in MACOS_JS


def test_setup_view_renders_only_a_well_formed_result():
    import shutil
    import subprocess
    from megalodon.dashboard_macos import MACOS_JS
    node = shutil.which("node")
    if not node:
        pytest.skip("Node needed for the Mac fix presentation")
    script = r"""
const assert=require('node:assert/strict'), vm=require('node:vm');
const {code,good,unknown}=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const nodes=new Map(), get=id=>{
  if(!nodes.has(id)) nodes.set(id,{textContent:'',dataset:{},addEventListener(k,fn){this[k]=fn;}});
  return nodes.get(id);
};
// Only the fix panel exists here; the readiness script must stand down without its button.
const document={getElementById:id=>id.startsWith('macos-fix')?get(id):null};
let reply, asked=[];
const fetch=async(path,options)=>{asked.push([path,options.headers['X-Megalodon-Check']]);return reply;};
const window={setTimeout:()=>1,clearTimeout:()=>{}};
vm.runInNewContext(code,{document,fetch,window,AbortController,Promise,Symbol,WeakMap,Map,Object,Array,Error,JSON});
const button=get('macos-fixes-check'), answer=get('macos-fixes-answer');
const ok=body=>({ok:true,status:200,json:async()=>body});
(async()=>{
  reply=ok(good); await button.click();
  assert.deepEqual(asked,[['/api/macos-fixes','1']]);
  assert.equal(answer.textContent,good.summary); assert.equal(answer.dataset.answer,'fix_missing');
  assert.equal(get('macos-fixes-macos').textContent,'26.7.5'); assert.equal(get('macos-fixes-safari').textContent,'27.2');
  assert.equal(get('macos-fix-answer-0').textContent,'Fix missing'); assert.equal(get('macos-fix-answer-1').textContent,'Fix installed');
  assert.match(get('macos-fixes-next').textContent,/Safari update/); assert.equal(button.disabled,false);
  reply=ok(unknown); await button.click();
  assert.equal(answer.dataset.answer,'not_known'); assert.equal(get('macos-fix-answer-0').textContent,'Not known');
  // A result that claims more than its rows, or is not this check's, shows nothing.
  const bad=[{...good,answer:'fix_installed'},{...good,schema:'other'},{...good,flaws:good.flaws.slice(1)},
    {...good,macos_version:'<b>'},{...good,flaws:[{...good.flaws[0],cve:'CVE-1'},good.flaws[1]]},null,[]];
  for (const body of bad) {
    reply=ok(body); await button.click();
    assert.match(answer.textContent,/^Not checked/); assert.equal(answer.dataset.answer,'');
    assert.equal(get('macos-fixes-safari').textContent,'Not checked'); assert.equal(get('macos-fix-answer-0').textContent,'Not checked');
  }
  reply={ok:false,status:403}; await button.click();
  assert.match(answer.textContent,/sign-in/);
  reply={ok:false,status:503}; await button.click();
  assert.match(answer.textContent,/unavailable/); assert.equal(button.disabled,false);
})().catch(error=>{console.error(error);process.exitCode=1;});
"""
    subprocess.run([node, "-e", script], text=True, check=True, timeout=10, input=json.dumps(dict(
        code=MACOS_JS, good=fixes.judge("26.7.5", "27.2", DAY), unknown=fixes.judge("14.8.10", "26.6", DAY))))


def test_http_endpoint_needs_sign_in_and_the_explicit_header(monkeypatch):
    import base64
    from http.client import HTTPConnection
    from http.server import ThreadingHTTPServer
    from threading import Thread
    from megalodon import dashboard

    read = Mock(return_value=fixes.judge("26.7.5", "27.2", DAY))
    handler = type("MacFixHandler", (dashboard.DashboardHandler,), {
        "macos_fixes": staticmethod(read), "http_read_password": "fixture-password"})
    monkeypatch.setattr(dashboard.sys, "platform", "darwin")
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def request(path="/api/macos-fixes", headers=None):
        conn = HTTPConnection("127.0.0.1", server.server_port, timeout=4)
        try:
            conn.request("GET", path, headers=headers or {})
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    auth = {"Authorization": "Basic " + base64.b64encode(b"megalodon:fixture-password").decode()}
    explicit = {**auth, "X-Megalodon-Check": "1"}
    try:
        assert request(headers={"X-Megalodon-Check": "1"})[0] == 401
        assert request(headers=auth)[0] == 403
        assert request("/api/macos-fixes?cve=1", headers=explicit)[0] == 400
        read.assert_not_called()
        status, body = request(headers=explicit)
        assert status == 200 and json.loads(body)["answer"] == "fix_missing"
        read.side_effect = ValueError
        assert request(headers=explicit)[0] == 503
        monkeypatch.setattr(dashboard.sys, "platform", "linux")
        assert request(headers=explicit)[0] == 403
        assert read.call_count == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=4)
