"""`megalodon doors check` on Open WebUI: a web front end for model servers whose admins run Python on it, which makes
whoever reaches it its admin when its login is off, when it has no account yet, or when it takes the login from a
header. Its answers are given by stand-in servers on this machine's own ports."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

import pytest

from megalodon import open_doors, security_report

from test_open_doors import answers, go_like_tls_docker, http_service, listener, process, raw_service, trickling


def config(auth=True, onboarding=False, trusted=False, login_form=True, **more):
    """What Open WebUI's sign-in page is told before any login (GET /api/config)."""
    body = dict(status=True, name="Open WebUI", version="0.0.0",
                features=dict(auth=auth, auth_trusted_header=trusted, enable_signup=False, enable_login_form=login_form))
    if onboarding:
        body["onboarding"] = True
    body.update(more)
    return body


def ask(body, status=200):
    with http_service({"/api/config": (status, body)}) as port:
        return open_doors.ask_open_webui("127.0.0.1", port)


# ------------------------------------------------------------------ the question

@pytest.mark.parametrize("body, says", [
    pytest.param(config(auth=False), "WEBUI_AUTH=False", id="login off"),
    pytest.param(config(auth=False, login_form=False), "WEBUI_AUTH=False", id="login off, whatever its form"),
    pytest.param(config(onboarding=True), "first visitor", id="no account yet"),
    pytest.param(config(trusted=True), "WEBUI_AUTH_TRUSTED_EMAIL_HEADER", id="login from a header"),
    pytest.param(config(trusted=True, login_form=False), "WEBUI_AUTH_TRUSTED_EMAIL_HEADER",
                 id="login from a header, its form off"),
    pytest.param(config(onboarding=True, trusted=True, login_form=False), "WEBUI_AUTH_TRUSTED_EMAIL_HEADER",
                 id="no account yet, its form off, and a login from a header: sign-in takes the header whatever the form"),
])
def test_an_open_webui_that_makes_a_stranger_its_admin_is_open_and_says_how(body, says):
    answer = ask(body)
    assert answer == "open" and says in answer.why and "run Python" in answer.why


@pytest.mark.parametrize("body, status, expected", [
    pytest.param(config(), 200, "closed", id="a login, and an account made"),
    pytest.param(config(onboarding=False), 200, "closed", id="onboarding said false"),
    pytest.param({"detail": "Not authenticated"}, 401, "closed", id="refused"),
    pytest.param({"detail": "Not Found"}, 404, "no_answer", id="not found: another service"),
    pytest.param(config(onboarding=True, login_form=False), 200, "no_answer",
                 id="no account yet, its form off: who may make the first is not said"),
    pytest.param({"status": True, "name": "something else"}, 200, "no_answer", id="no features"),
    pytest.param(config(auth="false"), 200, "no_answer", id="auth that is not true or false"),
    pytest.param(dict(config(auth=False), status=False), 200, "no_answer", id="a status that is not true"),
    pytest.param(dict(config(auth=False), features=[]), 200, "no_answer", id="features that are not a table"),
    pytest.param([config(auth=False)], 200, "no_answer", id="a list"),
])
def test_an_open_webui_that_guards_its_door_or_says_nothing_is_not_open(body, status, expected):
    answer = ask(body, status)
    assert answer == expected and not hasattr(answer, "why")


def test_an_open_webui_on_tls_is_asked_again_over_tls(tmp_path):
    with go_like_tls_docker(tmp_path, client_certificate=False, body=config(auth=False), plain_400=False) as port:
        assert open_doors.ask_open_webui("127.0.0.1", port) == "open"
    with go_like_tls_docker(tmp_path, client_certificate=True, body=config(auth=False), plain_400=False) as port:
        assert open_doors.ask_open_webui("127.0.0.1", port) == "closed", "a demanded client certificate is a login"


def test_an_answer_that_trickles_in_is_cut_off_at_the_deadline(monkeypatch):
    monkeypatch.setattr(open_doors, "DEADLINE", 1.0)
    with raw_service(trickling(b"HTTP/1.1 200 OK\r\nX: ")) as port:
        began = time.monotonic()
        assert open_doors.ask_open_webui("127.0.0.1", port) == "no_answer"
        assert time.monotonic() - began < 6


def test_how_a_door_is_open_survives_being_asked_in_several_zones():
    said = iter(["no_answer", open_doors.Open("its login is turned off"), "closed"])
    answer = open_doors._ask(lambda *args: next(said), ["fe80::1%2", "fe80::1%3", "fe80::1%4"], 8080, "/")
    assert answer == "open" and answer.why == "its login is turned off"


# ------------------------------------------------------------------ recognising it

@pytest.mark.parametrize("args", [
    pytest.param(["/usr/local/bin/python3", "-m", "uvicorn", "open_webui.main:app", "--host", "0.0.0.0", "--port",
                  "9999", "--forwarded-allow-ips", "*"], id="its image"),
    pytest.param(["/home/someone/.venv/bin/python3", "/home/someone/.venv/bin/open-webui", "serve", "--port", "9999"],
                 id="a pip install"),
])
def test_open_webui_is_known_by_how_it_was_started_whatever_its_port(args):
    assert open_doors.recognise(listener(9999, process(args=args))) == [("open_webui", "started")]


def test_open_webui_is_guessed_from_its_ports_and_nothing_else_is_taken_for_it():
    assert open_doors.recognise(listener(8080)) == [("open_webui", "port")]
    assert open_doors.recognise(listener(3000)) == [("open_webui", "port")]
    other = process(args=["python3", "-m", "uvicorn", "shop.main:app", "--port", "9999"])
    assert open_doors.recognise(listener(9999, other)) == []
    named_later = process(args=["python3", "-m", "tool", "--note", "open-webui"])
    assert open_doors.recognise(listener(9999, named_later)) == []


# ------------------------------------------------------------------ the check's decisions

IMAGE = ["python3", "-m", "uvicorn", "open_webui.main:app", "--host", "0.0.0.0", "--port", "8080"]


def test_an_open_webui_open_to_the_network_is_an_open_code_runner_that_says_how(tmp_path):
    why = "its login is turned off (WEBUI_AUTH=False), so every visitor is signed in as its admin"
    questions, asked = answers()
    questions["open_webui"] = lambda host, port, base="/": (asked.append(port), open_doors.Open(why))[1]
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=questions,
                              found=[listener(8080, process(args=IMAGE, uid=0))])
    [finding] = result["findings"]
    assert (finding["rule_id"], finding["severity"], finding["service"]) == ("OPEN_CODE_RUNNER", "CRITICAL",
                                                                              "open_webui")
    assert finding["detail"].endswith(f"from the network; {why}") and "answered without a login" not in finding["detail"]
    assert asked == [8080] and "open_webui.main" not in json.dumps(result), "command lines are never kept"


def test_from_this_machine_only_open_webui_counts_when_it_runs_as_root(tmp_path):
    loopback = dict(scope="loopback", addresses=("127.0.0.1",))
    questions, asked = answers(open_webui="open")
    found = [listener(8080, process(args=IMAGE, uid=0), **loopback),
             listener(8081, process(args=IMAGE, uid=1000), **loopback),    # the user's own: no way up
             listener(3000, process(uid=0), **loopback)]                   # only its port says Open WebUI
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=questions, found=found)
    [finding] = result["findings"]
    assert finding["rule_id"] == "ROOT_CODE_RUNNER_LOCAL" and finding["port"] == 8080
    assert [a[2] for a in asked] == [8080]


def test_a_guarded_open_webui_is_closed_and_one_kept_open_is_allowed(tmp_path):
    questions, _ = answers(open_webui="closed")
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=questions,
                              found=[listener(8080, process(args=IMAGE))])
    assert result["findings"] == [] and result["closed"] == ["open_webui:8080"]
    allowed = tmp_path / "doors.json"
    open_doors.allow("open_webui:3000", allowed)
    questions, _ = answers(open_webui="open")
    result = open_doors.check(allowed_file=allowed, questions=questions, found=[listener(3000)])
    assert result["findings"] == [] and [a["key"] for a in result["allowed"]] == ["open_webui:3000"]


def test_the_report_offers_open_webuis_own_fix():
    finding = dict(rule_id="OPEN_CODE_RUNNER", severity="CRITICAL", service="open_webui", port=8080)
    choices = security_report._choices("doors", finding, "OPEN_CODE_RUNNER", None)
    [fix] = [c for c in choices if c["choice"] == "fix"]
    assert "WEBUI_AUTH=False" in fix["label"] and "admin@localhost" in fix["label"] and "127.0.0.1" in fix["label"]
    assert fix["command"].startswith("sudo docker inspect") and "WEBUI_SECRET_KEY" not in fix["command"]
    assert "megalodon doors allow open_webui:8080" in [c["command"] for c in choices]
    jupyter = dict(finding, service="jupyter", port=8888)
    [fix] = [c for c in security_report._choices("doors", jupyter, "OPEN_CODE_RUNNER", None) if c["choice"] == "fix"]
    assert fix["label"] == security_report.DOOR_FIXES["OPEN_CODE_RUNNER"][0], "other services keep their rule's fix"


# ------------------------------------------------------------------ live

def _stand_in(tmp_path, body):
    """A stand-in Open WebUI started as a pip install is (`open-webui serve`), on every address."""
    program = tmp_path / "bin" / "open-webui"
    program.parent.mkdir()
    program.write_text(
        "import http.server, json, sys\n"
        f"body = json.dumps({body!r}).encode()\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        found = self.path == '/api/config'\n"
        "        self.send_response(200 if found else 404)\n"
        "        data = body if found else b'{}'\n"
        "        self.send_header('Content-Length', str(len(data))); self.end_headers(); self.wfile.write(data)\n"
        "    def log_message(self, *a): pass\n"
        "s = http.server.HTTPServer(('0.0.0.0', 0), H)\n"
        "print(s.server_address[1], flush=True)\n"
        "s.serve_forever()\n")
    return subprocess.Popen([sys.executable, str(program), "serve"], stdout=subprocess.PIPE, text=True)


@pytest.mark.parametrize("body, open_", [(config(onboarding=True), True), (config(), False)])
def test_an_open_webui_listening_on_every_address_is_asked_live(tmp_path, body, open_):
    server = _stand_in(tmp_path, body)
    try:
        port = int(server.stdout.readline())
        deadline = time.monotonic() + 10
        while True:
            result = open_doors.check(allowed_file=tmp_path / "none.json")
            mine = [f for f in result["findings"] if f["port"] == port]
            if mine or f"open_webui:{port}" in result["closed"] or time.monotonic() > deadline:
                break
            time.sleep(0.2)
        if open_:
            [finding] = mine
            assert finding["rule_id"] == "OPEN_CODE_RUNNER" and finding["service"] == "open_webui"
            assert "first visitor" in finding["detail"]
            assert finding["evidence"]["program"] == os.path.realpath(sys.executable)
        else:
            assert mine == [] and f"open_webui:{port}" in result["closed"]
        assert str(tmp_path) not in json.dumps(result), "command lines are never kept"
    finally:
        server.terminate()
        server.wait(10)
