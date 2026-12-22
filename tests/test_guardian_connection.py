"""The connection an outside agent uses: one restricted entry point here, and a small MCP adapter beside the agent."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import sys
import time
import tracemalloc

import pytest

from megalodon import guardian as gd
from megalodon import response_engine as re_

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import guardian_mcp as mcp  # noqa: E402

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="guardian requests are Linux only")


@pytest.fixture
def desk(tmp_path):
    files = tmp_path / "files"
    files.mkdir()
    policy = tmp_path / "response.toml"
    policy.write_text(f'[response]\nquarantine_roots = ["{files}"]\n' + gd.PLAYBOOK_TOML)
    os.chmod(policy, 0o600)
    made = gd.Guardian(policy=policy, ledger=tmp_path / "ledger.jsonl", response_state=tmp_path / "state.json",
                       journal=tmp_path / "enforced.jsonl", protected=set(), internal=())
    made.enable()
    (files / "bad.bin").write_bytes(b"harmless")
    re_.run(signals=[re_.Signal("k", "malware", "CLAMAV_SIGNATURE", "HIGH", re_._iso(re_._now()), "secret words",
                                re_._entities(file=[str(files / "bad.bin")]))],
            policy_path=policy, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json", protected=set(),
            internal=())
    return made


def send(desk, data, **kw):
    if not isinstance(data, bytes):
        data = json.dumps(data).encode()
    out, into = os.pipe()
    try:
        os.write(into, data)
        os.close(into)
        return gd.intake(desk, out, **kw)
    finally:
        os.close(out)


def call(name, **fields):
    return dict(schema=gd.CALL_SCHEMA, call=name, **fields)


def test_the_four_calls_work_and_leave_the_decision_to_the_owner(desk):
    incident = send(desk, call("incidents"))["incidents"][0]["incident"]
    case = send(desk, call("case", incident=incident))
    reply = send(desk, call("request", request=dict(schema=gd.REQUEST_SCHEMA, case=case["case"],
                                                    action="quarantine_file", target="t1",
                                                    reason="MALWARE_SUSPECTED")))
    assert reply["status"] == "waiting_for_owner"
    outcome = send(desk, call("outcome", request=reply["request"]))
    assert outcome["status"] == "waiting"
    assert "bad.bin" not in json.dumps([case, reply, outcome])


@pytest.mark.parametrize("name", ["approve", "deny", "enable", "disable", "status", "show", "playbook", "rehearse",
                                  "intake", "", "__class__"])
def test_no_owner_step_can_be_called(desk, name):
    before = desk.state.read_bytes()
    assert send(desk, call(name))["code"] == "NOT_A_REQUEST"
    assert send(desk, call(name, request="req-" + "0" * 16))["code"] == "NOT_A_REQUEST"
    assert desk.state.read_bytes() == before


@pytest.mark.parametrize("data", [
    b"", b"\xff\n", b"[]", b"null", b'"incidents"', b"[" * 4000, b'{"a":' * 700,
    b'{"schema":"megalodon-guardian-call-v1","call":"incidents","call":"approve"}',
    json.dumps(dict(schema=gd.CALL_SCHEMA, call="incidents", extra=1)).encode(),
    json.dumps(dict(schema=gd.CALL_SCHEMA, call=["incidents"])).encode(),
    json.dumps(dict(schema="v0", call="incidents")).encode(),
    json.dumps(dict(schema=gd.CALL_SCHEMA, call="incidents")).encode() + b"\n{}",
])
def test_malformed_calls_are_refused(desk, data):
    assert send(desk, data) == dict(schema=gd.REPLY_SCHEMA, status="refused", code="NOT_A_REQUEST")


@pytest.mark.parametrize("name, field, value, code", [
    ("case", "incident", ["x"], "UNKNOWN_INCIDENT"), ("case", "incident", "../..", "UNKNOWN_INCIDENT"),
    ("outcome", "request", {"a": 1}, "UNKNOWN_REQUEST"), ("outcome", "request", None, "UNKNOWN_REQUEST"),
    ("request", "request", "text", "NOT_A_REQUEST"), ("request", "request", [[[]]], "NOT_A_REQUEST")])
def test_wrong_values_get_a_fixed_code(desk, name, field, value, code):
    assert send(desk, call(name, **{field: value}))["code"] == code


def test_a_caller_that_stalls_or_floods_is_cut_off(desk):
    assert send(desk, b" " * (gd.MAX_CALL_BYTES + 1))["code"] == "REQUEST_TOO_LARGE"
    out, into = os.pipe()
    try:
        os.write(into, b'{"schema"')                      # and never finishes
        started = time.monotonic()
        assert gd.intake(desk, out, seconds=0.2)["code"] == "TOO_SLOW"
        assert time.monotonic() - started < 5
    finally:
        os.close(out)
        os.close(into)


def test_a_local_problem_names_nothing_to_the_caller(desk):
    desk.policy.unlink()
    assert send(desk, call("incidents")) == dict(schema=gd.REPLY_SCHEMA, status="refused", code="UNAVAILABLE")
    desk.state.write_text("{")
    assert send(desk, call("outcome", request="req-" + "0" * 16))["code"] == "UNAVAILABLE"


# ---------------------------------------------------------------- the adapter beside the agent

ECHO = [sys.executable, "-c", "import sys,json;print(json.dumps(dict(schema='megalodon-guardian-reply-v1',"
                              "status='ok',sent=json.loads(sys.stdin.read()),argv=sys.argv[1:])))"]
REQUEST = dict(case="case-" + "a" * 16, action="block_address", target="t1", reason="DATA_LEAVING")


def talk(*messages, command=ECHO):
    sink = io.BytesIO()
    lines = b"".join(m if isinstance(m, bytes) else json.dumps(m).encode() + b"\n" for m in messages)
    code = mcp.serve(command, io.BytesIO(lines), sink)
    return code, [json.loads(line) for line in sink.getvalue().splitlines()]


def rpc(method, number=1, **params):
    return dict(jsonrpc="2.0", id=number, method=method, params=params)


def tool(name, arguments, command=ECHO):
    result = talk(rpc("tools/call", name=name, arguments=arguments), command=command)[1][0]["result"]
    return result["isError"], json.loads(result["content"][0]["text"])


def test_the_adapter_and_megalodon_agree_on_the_contract():
    assert (mcp.CALL_SCHEMA, mcp.REQUEST_SCHEMA, tuple(mcp.ACTIONS), tuple(mcp.REASONS)) == (
        gd.CALL_SCHEMA, gd.REQUEST_SCHEMA, gd.ACTIONS, gd.REASONS)
    assert set(mcp.REPLY_SCHEMAS) == {gd.REPLY_SCHEMA, gd.CASE_SCHEMA}


def test_handshake_and_tool_list():
    code, replies = talk(rpc("initialize", protocolVersion="2025-06-18"),
                         dict(jsonrpc="2.0", method="notifications/initialized"),
                         rpc("tools/list", 2), rpc("ping", 3), rpc("resources/list", 4), b"not json\n", b"[]\n")
    assert code == 0 and len(replies) == 6, "a notification gets no answer"
    assert replies[0]["result"]["protocolVersion"] == "2025-06-18"
    assert [t["name"] for t in replies[1]["result"]["tools"]] == [
        "list_incidents", "read_case", "request_action", "read_outcome"]
    assert [r["error"]["code"] for r in replies[3:]] == [-32601, -32700, -32600]


def test_tool_calls_become_fixed_calls_and_never_part_of_the_command():
    error, reply = tool("request_action", REQUEST)
    assert not error and reply["argv"] == []
    assert reply["sent"] == dict(schema=gd.CALL_SCHEMA, call="request",
                                 request=dict(REQUEST, schema=gd.REQUEST_SCHEMA))


@pytest.mark.parametrize("name, arguments", [
    ("approve", {}), ("list_incidents", dict(x="1")), ("read_case", {}), ("read_case", dict(incident="-oProxyCommand=x")),
    ("read_case", dict(incident="a" * 12 + "\n")), ("request_action", dict(REQUEST, action="delete_file")),
    ("request_action", dict(REQUEST, target="/etc/passwd")), ("request_action", dict(REQUEST, note="please")),
    ("request_action", dict(REQUEST, reason=["DATA_LEAVING"])), (["x"], {}), ("read_outcome", ["x"])])
def test_arguments_outside_the_schema_are_never_sent(name, arguments, tmp_path):
    ran = tmp_path / "ran"
    error, reply = tool(name, arguments, command=[sys.executable, "-c", f"open({str(ran)!r}, 'w')"])
    assert error and reply == dict(status="refused", code="NOT_A_REQUEST") and not ran.exists()


@pytest.mark.parametrize("script", [
    "print('Welcome to Ubuntu')", "print('{\"schema\":\"other\",\"status\":\"ok\"}')", "print('[1]')",
    "import sys;sys.stderr.write('/home/owner/secret');sys.exit(255)", "print(' ' * 300000)"])
def test_an_unreachable_or_odd_far_end_is_one_fixed_code(script):
    assert tool("list_incidents", {}, command=[sys.executable, "-c", script]) == (
        True, dict(status="refused", code="NOT_REACHED"))
    assert mcp.forward(["/nonexistent"], {})["code"] == "NOT_REACHED"


def test_a_slow_far_end_and_an_endless_line_are_cut_off():
    assert mcp.forward([sys.executable, "-c", "import time;time.sleep(30)"], {}, seconds=0.3)["code"] == "NOT_REACHED"
    assert talk(b"x" * (mcp.MAX_LINE + 5)) == (2, [])
    assert mcp.main(["ssh", "host"]) == 2


@pytest.mark.parametrize("script", [
    # Endless output, and a wrapper whose own child keeps the output open after the wrapper is gone.
    "import os\nwhile True: os.write(1, b'x' * 65536)",
    "import subprocess,sys;subprocess.Popen([sys.executable,'-c','import time;time.sleep(5)'])",
])
def test_reply_limits_hold_while_the_far_end_is_still_running(script, monkeypatch):
    children, start = [], mcp.subprocess.Popen

    def spawn(*args, **options):
        children.append(start(*args, **options))
        return children[-1]

    monkeypatch.setattr(mcp.subprocess, "Popen", spawn)
    began = time.monotonic()
    tracemalloc.start()
    try:
        reply = mcp.forward([sys.executable, "-c", script], {}, seconds=2)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert reply == dict(status="refused", code="NOT_REACHED")
    assert peak < 4 * mcp.MAX_REPLY and time.monotonic() - began < 4
    assert children[0].returncode is not None


def test_a_reply_at_the_limit_is_read_and_one_byte_more_is_not():
    reply = '{"schema":"megalodon-guardian-reply-v1","status":"ok"}'
    for extra, status in ((0, "ok"), (1, "refused")):
        script = f"print({reply!r}.ljust({mcp.MAX_REPLY + extra}), end='')"
        assert mcp.forward([sys.executable, "-c", script], {})["status"] == status
