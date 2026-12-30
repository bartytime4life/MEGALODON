"""The HUD's approval screen: it shows one exact request, and only the owner's two clicks on it approve it."""
from __future__ import annotations

from datetime import timedelta
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import subprocess
import sys
from threading import Lock, Thread
from types import SimpleNamespace

import pytest

from megalodon import guardian as gd
from megalodon import guardian_view as gv
from megalodon import response_engine as re_
from megalodon.dashboard import DashboardHandler
from megalodon.dashboard_assets import DASHBOARD_CSS, DASHBOARD_JS, INDEX_HTML
from megalodon.dashboard_guardian import GUARDIAN_JS
from megalodon.guardian_contract import MAX_TARGET, SEVERITIES
from megalodon.dashboard_refresh import REVIEW_HELPERS_JS
from test_guardian import EVIL, Desk

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="enforcement is Linux only")
REVERSED = "invoice\u202efdp.exe"


@pytest.fixture
def desk(tmp_path):
    made = Desk(tmp_path)
    made.g.enable()
    made.jobs, made.root = {"enforce"}, None
    made.screen = gv.GuardianScreen(made.g, policy=made.enforce, jobs=lambda: (made.jobs, made.root), root=None)
    return made


def audit(desk):
    return [json.loads(line) for line in desk.g.audit.read_text().splitlines()]


def test_the_board_shows_the_exact_request_and_its_code(desk):
    identifier, code = desk.asked()
    view = desk.screen.snapshot()
    [item] = view["waiting"]
    assert view["state"] == "ready" and item["request"] == identifier and item["code"] == code
    assert item["target"] == str(desk.files / "bad.bin") and not item["spelled_out"] and item["minutes"] is None
    assert item["carry"] == "ready" and item["stops"] is None and item["finding"]["summary"] == EVIL
    assert item["expires_at"] == re_._iso(desk.now + timedelta(minutes=10))


def test_approving_on_the_screen_is_the_terminal_approval(desk):
    identifier, code = desk.asked()
    done = desk.screen.action(dict(action="approve", request=identifier, code=code))
    assert done["accepted"] and done["waiting"] == [] and done["recent"][0]["status"] == "approved"
    assert audit(desk)[-1]["event"] == "approved" and audit(desk)[-1]["via"] == "hud"
    [applied] = desk.carry()["applied"]
    assert not (desk.files / "bad.bin").exists()
    [row] = desk.screen.snapshot()["recent"]
    assert row["status"] == "applied" and row["undo"] == applied["id"]
    again = desk.screen.action(dict(action="approve", request=identifier, code=code))
    assert not again["accepted"] and "already approved" in again["said"]


def test_a_code_for_another_request_approves_nothing(desk):
    first, _code = desk.asked("one.bin")
    _second, other = desk.asked("two.bin")
    assert not desk.screen.action(dict(action="approve", request=first, code=other))["accepted"]
    assert desk.g.outcome(first)["status"] == "waiting"


def test_deny_and_turning_off(desk):
    first, _ = desk.asked("one.bin")
    second, code = desk.asked("two.bin")
    assert desk.screen.action(dict(action="deny", request=first))["accepted"]
    desk.screen.action(dict(action="approve", request=second, code=code))
    off = desk.screen.action(dict(action="disable"))
    assert off["accepted"] and off["state"] == "off" and desk.g.outcome(second)["status"] == "withdrawn"
    assert desk.carry()["applied"] == [] and (desk.files / "two.bin").exists()
    assert [row["via"] for row in audit(desk)[-3:]] == ["hud"] * 3


def test_a_request_that_can_no_longer_be_approved_has_no_code(desk):
    desk.asked()
    desk.response.write_text(desk.response.read_text() + "\n# changed\n")
    [item] = desk.screen.snapshot()["waiting"]
    assert item["code"] is None and item["stops"] == "POLICY_CHANGED"
    desk.now += timedelta(minutes=11)
    view = desk.screen.snapshot()
    assert view["waiting"] == [] and view["recent"][0]["status"] == "expired"


def test_hidden_characters_are_spelled_out_and_long_targets_go_to_the_terminal(desk):
    desk.asked(REVERSED)
    [item] = desk.screen.snapshot()["waiting"]
    assert item["target"].endswith("invoice\\u{202e}fdp.exe") and item["spelled_out"]
    raw = desk.g.board()["waiting"][0]
    long = desk.screen._waiting(dict(raw, target="/" + "a" * 2000), dict.fromkeys(gd.ACTIONS, "ready"))
    assert long["code"] is None and long["stops"] == "TOO_LONG_TO_SHOW" and len(long["target"]) == MAX_TARGET


@pytest.mark.parametrize("old,new,carry", [
    ("enabled = true", "enabled = false", "off"),
    ('actions = ["quarantine_file"]', "actions = []", "not_listed"),
    (f'playbooks = ["{gd.PLAYBOOK}"]', "playbooks = []", "not_listed"),
    ("[enforce]", "[other]", "not_set_up"),
])
def test_it_says_when_approval_would_not_be_carried_out(desk, old, new, carry):
    desk.asked()
    text = desk.enforce.read_text()
    assert old in text
    desk.enforce.write_text(text.replace(old, new))
    assert desk.screen.snapshot()["waiting"][0]["carry"] == carry


def test_unscheduled_enforcement_root_and_a_broken_policy_are_told_apart(desk):
    desk.asked()
    desk.jobs = set()
    assert desk.screen.snapshot()["waiting"][0]["carry"] == "not_scheduled"
    desk.response.unlink()
    view = desk.screen.snapshot()
    assert view["state"] == "unavailable" and view["problem"] and view["waiting"] == []
    assert desk.screen.action(dict(action="disable"))["state"] == "off"         # stopping still works
    desk.root = "sudo megalodon"
    view = desk.screen.snapshot()
    assert view["state"] == "elsewhere" and view["command"] == "sudo megalodon guardian"


@pytest.mark.parametrize("body", [
    None, [], {}, dict(action="enable"), dict(action="disable", request="req-" + "0" * 16),
    dict(action="approve", request="req-" + "0" * 16), dict(action="deny", request="../x"),
    dict(action="approve", request="req-" + "0" * 16, code="0" * 12, target="/etc/passwd"),
    dict(action="approve", request="req-" + "0" * 16, code=None), dict(action=["deny"], request="req-" + "0" * 16),
])
def test_only_three_exact_answers_exist(desk, body):
    with pytest.raises(ValueError):
        desk.screen.validate(body)


@pytest.fixture
def api(desk, monkeypatch):
    monkeypatch.setattr("megalodon.dashboard._tool_management_user", lambda: True)
    handler = type("GuardianHandler", (DashboardHandler,), dict(
        guardian_screen=desk.screen, maintenance_lock=Lock(), http_read_password=None, http_password_verifier=None))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()

    def request(method, path="/api/guardian", body=None, **changes):
        raw = b"" if body is None else body if isinstance(body, bytes) else json.dumps(body).encode()
        host = f"127.0.0.1:{server.server_port}"
        headers = {"Host": host, "X-Megalodon-Check": "1"} if method == "GET" else {
            "Host": host, "Origin": f"http://{host}", "Content-Type": "application/json",
            "X-Megalodon-Guardian-Token": desk.screen.token, "Content-Length": str(len(raw))}
        for name, value in changes.items():
            headers[name.replace("_", "-")] = value
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        connection.putrequest(method, path, skip_host=True)
        for name, value in headers.items():
            if value is not None:
                connection.putheader(name, value)
        connection.endheaders(raw)
        response = connection.getresponse()
        result = response.status, json.loads(response.read())
        connection.close()
        return result

    yield SimpleNamespace(request=request, handler=handler)
    server.shutdown()
    server.server_close()
    worker.join(2)


def test_the_route_reads_and_answers(desk, api):
    identifier, code = desk.asked()
    status, view = api.request("GET")
    assert status == 200 and view["waiting"][0]["code"] == code
    assert api.request("POST", body=dict(action="approve", request=identifier, code="0" * 12))[0] == 409
    with api.handler.maintenance_lock:                  # an answer never waits for another HUD operation
        status, view = api.request("POST", body=dict(action="approve", request=identifier, code=code))
    assert status == 200 and view["accepted"] and desk.g.outcome(identifier)["status"] == "approved"


@pytest.mark.parametrize("changes", [
    {"X_Megalodon_Guardian_Token": None}, {"X_Megalodon_Guardian_Token": "0" * 32}, {"Origin": None},
    {"Origin": "http://foreign.invalid"}, {"Content_Type": "text/plain"}, {"Content_Encoding": "gzip"},
])
def test_another_page_cannot_answer(desk, api, changes):
    identifier, code = desk.asked()
    assert api.request("POST", body=dict(action="approve", request=identifier, code=code), **changes)[0] == 403
    assert desk.g.outcome(identifier)["status"] == "waiting"


def test_the_route_is_closed_to_everything_else(desk, api, monkeypatch):
    assert api.request("GET", X_Megalodon_Check=None)[0] == 403
    assert api.request("GET", "/api/guardian?x=1")[0] == 400
    assert api.request("GET", Host="evil.invalid")[0] == 400
    assert api.request("POST", body=dict(action="enable"))[0] == 400
    assert api.request("POST", body=b'{"action":"deny","action":"disable"}')[0] == 400
    assert api.request("POST", body=b" " * 300)[0] == 400
    monkeypatch.setattr("megalodon.dashboard._tool_management_user", lambda: False)
    assert api.request("GET")[0] == 403 and api.request("POST", body=dict(action="disable"))[0] == 403
    assert desk.g.status()["enabled"]


def test_a_password_protected_hud_asks_for_it_first(desk, api):
    api.handler.http_read_password = "synthetic-password"
    assert api.request("GET")[0] == 401 and api.request("POST", body=dict(action="disable"))[0] == 401
    assert desk.g.status()["enabled"]


def test_the_panel_is_assembled_once():
    assert INDEX_HTML.count('id="fw-guardian"') == INDEX_HTML.count('id="guardian-notice"') == 1
    assert 'id="fw-guardian-body"' in INDEX_HTML.split('id="findings-workbench"', 1)[1]
    assert "#fw-guardian" in DASHBOARD_CSS and "'fw-guardian-title': 'findings'" in DASHBOARD_JS
    for forbidden in ("innerHTML", "setInterval", "localStorage", "action:'enable'"):
        assert forbidden not in GUARDIAN_JS
    assert GUARDIAN_JS.count("action:'approve'") == 1


def test_the_dashboard_still_imports_where_requests_cannot_exist():
    code = ("import sys\nfor name in ('fcntl', 'pwd', 'grp'): sys.modules[name] = None\n"
            "import megalodon.dashboard\nassert 'megalodon.guardian' not in sys.modules")
    done = subprocess.run([sys.executable, "-c", code], cwd=Path(gv.__file__).parents[1], text=True, capture_output=True,
                          timeout=60)
    assert done.returncode == 0, done.stderr


def test_the_screen_knows_every_severity():
    assert SEVERITIES == tuple(re_.RANK)


def test_the_view_starts_nothing_and_cannot_carry_out():
    source = Path(gv.__file__).read_text()
    for word in ("subprocess", "socket", "urllib", "os.kill", "Executor", "enforcement.run", ".enable("):
        assert word not in source


def test_the_page_needs_two_clicks_and_rejects_forged_boards(desk):
    if not shutil.which("node"):
        pytest.skip("Node unavailable")
    desk.asked("<img src=x onerror=alert(1)>.bin")
    desk.asked("two.bin")
    view = desk.screen._waiting(dict(desk.g.board()["waiting"][0], target="/" + "\U0001f600" * 1023, finding=dict(
        rule_id="", severity="HIGH", source="", summary="\U0001f600" * 500, last_seen="")),
        dict.fromkeys(gd.ACTIONS, "ready"))
    boards = dict(emoji=dict(desk.screen.snapshot(), waiting=[view]))
    boards.update(ready=desk.screen.snapshot())
    boards["root"] = dict(boards["ready"], passphrase=True, command="sudo megalodon guardian")
    boards["denied"] = desk.screen.action(dict(action="deny", request=boards["ready"]["waiting"][0]["request"]))
    desk.jobs = set()
    boards["unscheduled"] = desk.screen.snapshot()
    desk.screen.action(dict(action="disable"))
    boards["off"] = desk.screen.snapshot()
    desk.root = "sudo megalodon"
    boards["elsewhere"] = desk.screen.snapshot()
    completed = subprocess.run([shutil.which("node"), str(Path(__file__).with_name("guardian_browser.cjs"))],
                               input=json.dumps(dict(code=REVIEW_HELPERS_JS + GUARDIAN_JS, **boards)),
                               text=True, capture_output=True, timeout=20)
    assert completed.returncode == 0, completed.stderr + completed.stdout


def test_guardian_display_poll_lifecycle():
    node = shutil.which("node")
    if node is None:
        pytest.skip("needs Node.js")
    subprocess.run(
        [node, str(Path(__file__).with_name("guardian_poll.cjs"))],
        input=GUARDIAN_JS, text=True, check=True, timeout=15,
    )
