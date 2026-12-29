"""Fleet view: a collector that receives real heartbeats and alerts from enrolled machines and shows them together."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import shutil
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.request

import pytest

from megalodon import alerts, fleet, tamper


@pytest.fixture
def collector(tmp_path):
    data = tmp_path / "fleet"
    httpd = fleet.server("127.0.0.1", 0, data=data)
    view = fleet.view_server("127.0.0.1", 0, data=data)
    fleet.serve_in_background(httpd)
    fleet.serve_in_background(view)
    yield data, f"http://127.0.0.1:{httpd.server_address[1]}", f"http://127.0.0.1:{view.server_address[1]}"
    for server in (httpd, view):
        server.shutdown()
        server.server_close()


def machine(tmp_path, url, name):
    """A sender set up the way `megalodon heartbeat init` sets one up."""
    config = tmp_path / f"{name}-heartbeat.json"
    key = tamper.init_heartbeat(url + "/heartbeat", config=config)["key"]
    settings = json.loads(config.read_text())
    settings["sensor"] = name
    config.write_text(json.dumps(settings))
    return config, key


def beat(tmp_path, config, name, **body_changes):
    settings, body = tamper.heartbeat(config, manifest=tmp_path / f"{name}-no-tamper.json",
                                      sequence_path=tmp_path / f"{name}-sequence.json", runner=lambda *a: "",
                                      uptime=lambda: 1.0)
    body.update(body_changes)
    try:
        return tamper.send(settings, body)
    except urllib.error.HTTPError as exc:
        return exc.code


def post(url, value, headers=None):
    request = urllib.request.Request(url, data=json.dumps(value).encode(), method="POST",
                                     headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code


def test_heartbeats_and_alerts_from_two_machines(collector, tmp_path):
    data, url, view = collector
    config_a, key_a = machine(tmp_path, url, "web-1")
    _config_b, key_b = machine(tmp_path, url, "db-1")
    token_a = fleet.enroll("web-1", key_a, data=data)["alert_token"]
    fleet.enroll("db-1", key_b, data=data)
    assert oct((data / "machines.json").stat().st_mode & 0o777) == "0o600"
    assert token_a not in (data / "machines.json").read_text(), "only the token's SHA-256 is kept"
    assert beat(tmp_path, config_a, "web-1") == 200
    assert beat(tmp_path, config_a, "web-1") == 200
    # A real alert, formatted and sent the way a webhook destination with format = "json" sends it.
    destination = alerts.AlertDestination(name="fleet", kind="webhook", url_file="unused", format="json")
    notice = alerts.HostNotice("EGRESS_NEW_PROGRAM", "HIGH", datetime.now(timezone.utc), "curl connects out",
                               summary="new outbound program")
    body, headers = alerts.webhook_request(destination, url + "/alert", token_a,
                                           alerts.record(notice, detail="full", sensor="claims-to-be-db-1"))
    alerts.post(url + "/alert", body, headers)                  # raises unless the collector accepted it
    report = fleet.status(data=data)
    rows = {row["machine"]: row for row in report["machines"]}
    assert rows["web-1"]["state"] == "attention" and rows["web-1"]["last_sequence"] == 2
    assert rows["web-1"]["heartbeat_findings"] == [], "real heartbeats verify; the alert is what needs attention"
    assert rows["web-1"]["alerts"]["HIGH"] == 1 and rows["web-1"]["recent"][0]["rule_id"] == "EGRESS_NEW_PROGRAM"
    assert rows["db-1"]["state"] == "silent", "enrolled, never heard from"
    stored = json.loads((data / "machines/web-1/alerts.jsonl").read_text().splitlines()[0])
    assert stored["machine"] == "web-1" and stored["claimed_sensor"] == "claims-to-be-db-1", \
        "the token decides the machine, not what the alert claims"
    # The view, on its own loopback listener; the receiving listener never shows it.
    with urllib.request.urlopen(view + "/status", timeout=5) as response:
        assert json.loads(response.read())["summary"] == dict(ok=0, attention=1, silent=1)
    for path in ("/status", "/"):
        with pytest.raises(urllib.error.HTTPError) as hidden:
            urllib.request.urlopen(url + path, timeout=5)
        assert hidden.value.code == 404, "a proxy in front of the receiver forwards from loopback"
    assert post(view + "/alert", dict(rule_id="X", severity="HIGH"), {"Authorization": f"Bearer {token_a}"}) == 404
    with urllib.request.urlopen(view + "/", timeout=5) as response:
        page = response.read().decode()
        assert "web-1" in page and "<script" not in page
        assert "default-src 'none'" in response.headers["Content-Security-Policy"]


_FAMILIES = []


class _Socket:
    """A socket that records the family it was opened with and binds nowhere."""

    def __init__(self, family, kind, *args):
        _FAMILIES.append(family)
        self.address = None

    def setsockopt(self, *args):
        pass

    def bind(self, address):
        self.address = address

    def listen(self, backlog):
        pass

    def getsockname(self):
        return self.address

    def close(self):
        pass


@pytest.mark.parametrize("host, family", [("::1", socket.AF_INET6), ("::", socket.AF_INET6),
                                          ("127.0.0.1", socket.AF_INET), ("localhost", socket.AF_INET)])
def test_the_listeners_socket_suits_the_address(tmp_path, monkeypatch, host, family):
    """An IPv6 address (`--listen [::]:8650`, `--view [::1]:8651`) gets an IPv6 socket: the standard library's
    server opens an IPv4 one, which cannot take it. A name or an IPv4 address keeps its IPv4 socket."""
    monkeypatch.setattr(socket, "getfqdn", lambda name: name)
    monkeypatch.setattr(socket, "socket", _Socket)
    _FAMILIES.clear()
    fleet.server(host, 8650, data=tmp_path / "fleet", plain_http=True)
    if host != "::":
        fleet.view_server(host, 8651, data=tmp_path / "fleet")
    assert set(_FAMILIES) == {family}


def _ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6) as probe:
            probe.bind(("::1", 0))
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _ipv6_loopback(), reason="this machine's kernel has no IPv6 loopback")
def test_a_collector_and_view_on_ipv6_loopback(tmp_path, monkeypatch):
    """A collector on `::1` receives a real heartbeat, and its view on `::1` shows it."""
    # urllib does not match the URL's `[::1]` against `::1` in no_proxy: with a proxy set, both requests would go to it.
    for name in [name for name in os.environ if name.lower().endswith("_proxy")]:
        monkeypatch.delenv(name)
    data = tmp_path / "fleet"
    httpd = fleet.server("::1", 0, data=data)
    view = fleet.view_server("::1", 0, data=data)
    assert httpd.socket.family == view.socket.family == socket.AF_INET6
    fleet.serve_in_background(httpd)
    fleet.serve_in_background(view)
    try:
        url = f"http://[::1]:{httpd.server_address[1]}"
        config, key = machine(tmp_path, url, "web-1")
        fleet.enroll("web-1", key, data=data)
        assert beat(tmp_path, config, "web-1") == 200
        with urllib.request.urlopen(f"http://[::1]:{view.server_address[1]}/status", timeout=5) as response:
            assert json.loads(response.read())["summary"] == dict(ok=1, attention=0, silent=0), \
                "the view on IPv6 loopback serves this machine"
    finally:
        for server in (httpd, view):
            server.shutdown()
            server.server_close()


def test_forged_unknown_and_oversized_posts(collector, tmp_path):
    data, url, _view = collector
    config, key = machine(tmp_path, url, "web-1")
    token = fleet.enroll("web-1", key, data=data)["alert_token"]
    stranger_config, _ = machine(tmp_path, url, "stranger")
    assert beat(tmp_path, stranger_config, "stranger") == 403, "not enrolled"
    assert beat(tmp_path, config, "web-1") == 200
    forged = dict(schema=tamper.HEARTBEAT_SCHEMA, sensor="web-1", sequence=2, sent_at="2026-11-19T00:00:00Z",
                  state_digest="0" * 64, tamper_baseline=False, findings=[], mac="0" * 64)
    assert post(url + "/heartbeat", forged) == 401
    assert "HEARTBEAT_FORGED" in fleet.status(data=data)["machines"][0]["heartbeat_findings"], \
        "a forged heartbeat is kept and shown"
    alert = dict(rule_id="X", severity="HIGH")
    assert post(url + "/alert", alert) == 401
    assert post(url + "/alert", alert, {"Authorization": "Bearer wrong"}) == 401
    assert post(url + "/alert", dict(rule_id="X", severity="loud"), {"Authorization": f"Bearer {token}"}) == 400
    assert post(url + "/alert", dict(rule_id="X", severity="HIGH", pad="x" * fleet.MAX_BODY),
                {"Authorization": f"Bearer {token}"}) == 413
    assert post(url + "/nowhere", alert) == 404


def test_an_alert_whose_rule_holds_a_lone_surrogate_does_not_stop_the_page(collector, tmp_path):
    """JSON can carry any lone surrogate (\\ud800), which UTF-8 cannot. One enrolled machine's alert naming its rule
    that way stopped the view's page for every machine; the page now shows it as an escape."""
    data, url, view = collector
    tokens = {name: fleet.enroll(name, machine(tmp_path, url, name)[1], data=data)["alert_token"]
              for name in ("web-1", "db-1")}
    assert post(url + "/alert", dict(rule_id="WEB_SHELL_PATTERN", severity="HIGH"),
                {"Authorization": f"Bearer {tokens['web-1']}"}) == 200
    assert post(url + "/alert", dict(rule_id="X\ud800", severity="HIGH"),
                {"Authorization": f"Bearer {tokens['db-1']}"}) == 200
    with urllib.request.urlopen(view + "/", timeout=5) as response:
        page = response.read().decode()
    assert "web-1" in page and "WEB_SHELL_PATTERN" in page and "X\\ud800" in page


def test_json_nested_past_pythons_limit_is_refused_not_dropped(collector):
    """Anyone can reach the receiver: a body that only nests deeply gets a refusal, not a closed connection."""
    _data, url, _view = collector
    for path in ("/heartbeat", "/events", "/evidence", "/alert"):
        request = urllib.request.Request(url + path, data=b"[" * 50000, method="POST",
                                         headers={"Content-Type": "application/json"})
        with pytest.raises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(request, timeout=5)
        assert refused.value.code == 400 and json.loads(refused.value.read()) == dict(error="not JSON")


def test_the_view_is_refused_off_this_machine(collector, tmp_path, monkeypatch):
    _data, _url, view = collector
    monkeypatch.setattr(fleet.Handler, "_local", lambda self: False)
    with pytest.raises(urllib.error.HTTPError) as refused:
        urllib.request.urlopen(view + "/status", timeout=5)
    assert refused.value.code == 403
    with pytest.raises(fleet.FleetError, match="loopback only"):
        fleet.view_server("0.0.0.0", 0, data=tmp_path / "fleet")


def test_a_replaced_key_and_sensor_names(collector, tmp_path):
    data, url, _view = collector
    config, key = machine(tmp_path, url, "web-1")
    fleet.enroll("web-1", key, data=data)
    assert beat(tmp_path, config, "web-1") == 200
    # The machine is set up again with a new key; its old heartbeats are kept aside, not judged by the new key.
    config.unlink()
    (tmp_path / "web-1-sequence.json").unlink()
    config, key = machine(tmp_path, url, "web-1")
    fleet.enroll("web-1", key, data=data, replace=True)
    assert beat(tmp_path, config, "web-1") == 200
    row = fleet.status(data=data)["machines"][0]
    assert row["state"] == "ok" and row["heartbeat_findings"] == [] and row["last_sequence"] == 1
    assert any(p.name.startswith("heartbeats-before-") for p in (data / "machines/web-1").iterdir())
    # One sensor name, one machine.
    with pytest.raises(fleet.FleetError, match="already belongs to web-1"):
        fleet.enroll("web-2", "b" * 64, sensor="web-1", data=data)
    fleet.enroll("db-1", "c" * 64, data=data)
    with pytest.raises(fleet.FleetError, match="already belongs to db-1"):
        fleet.enroll("web-3", "d" * 64, sensor="db-1", data=data)


def test_silence_rules_and_refusals(tmp_path, monkeypatch, capsys):
    data = tmp_path / "fleet"
    with pytest.raises(fleet.FleetError, match="64 hexadecimal"):
        fleet.enroll("web-1", "short", data=data)
    with pytest.raises(fleet.FleetError, match="letters"):
        fleet.enroll("../etc", "a" * 64, data=data)
    fleet.enroll("web-1", "a" * 64, data=data)
    with pytest.raises(fleet.FleetError, match="already enrolled"):
        fleet.enroll("web-1", "b" * 64, data=data)
    with pytest.raises(fleet.FleetError, match="needs --certificate"):
        fleet.server("0.0.0.0", 0, data=data)
    os.chmod(data / "machines.json", 0o644)
    with pytest.raises(fleet.FleetError, match="mode-600"):
        fleet.status(data=data)
    os.chmod(data / "machines.json", 0o600)
    # A machine heard from long ago is silent.
    old = dict(schema=tamper.HEARTBEAT_SCHEMA, sensor="web-1", sequence=1, sent_at="2026-11-19T00:00:00Z",
               state_digest="0" * 64, tamper_baseline=False, findings=[])
    old["mac"] = tamper._sign("a" * 64, old)
    assert fleet.receive_heartbeat(old, data=data) == (200, "ok")
    later = datetime(2026, 11, 19, 1, 0, tzinfo=timezone.utc)
    report = fleet.status(data=data, now=later)
    assert report["machines"][0]["state"] == "silent"
    assert report["findings"][0]["detail"].startswith("web-1: the last heartbeat (1) was 60 minutes ago")
    from megalodon.cli import main
    with pytest.raises(SystemExit) as exit_:
        main(["fleet", "status", "--data", str(data)])
    assert exit_.value.code == 1
    assert json.loads(capsys.readouterr().out)["summary"]["silent"] == 1
    assert fleet.remove("web-1", data=data)["removed"] and fleet.status(data=data)["machines"] == []


def test_a_client_that_connects_and_says_nothing_does_not_hold_up_the_others(tmp_path, monkeypatch):
    # Off this machine the collector speaks TLS. A client that opened a connection and never began the handshake used
    # to stop the listener in its accept: no machine's heartbeat or alert was taken until that client went away.
    if not shutil.which("openssl"):
        pytest.skip("openssl is not installed to make a stand-in certificate")
    certificate, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", str(key), "-out", str(certificate), "-days", "2", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
    monkeypatch.setattr(fleet.Handler, "timeout", 1)
    httpd = fleet.server("127.0.0.1", 0, data=tmp_path / "fleet", certificate=certificate, private_key=key)
    fleet.serve_in_background(httpd)
    port = httpd.server_address[1]
    try:
        with socket.create_connection(("127.0.0.1", port)) as silent:
            time.sleep(0.2)
            context = ssl.create_default_context(cafile=str(certificate))
            request = urllib.request.Request(f"https://127.0.0.1:{port}/heartbeat", data=b"{}", method="POST")
            with pytest.raises(urllib.error.HTTPError) as answer:
                urllib.request.urlopen(request, timeout=5, context=context)
            assert answer.value.code == 400, "answered while the silent client is still connected"
            silent.settimeout(5)
            assert silent.recv(1) == b"", "and the silent client is let go once its time is up"
    finally:
        httpd.shutdown()
        httpd.server_close()


def _cut_short(port):
    """A heartbeat request that promises ten bytes and sends two."""
    return f"POST /heartbeat HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 10\r\n\r\n{{}}".encode()


def _settled(capsys, seconds=3.0):
    """What the collector wrote to its log once its connection threads have finished."""
    written, until = "", time.monotonic() + seconds
    while time.monotonic() < until:
        time.sleep(0.1)
        written += capsys.readouterr().err
    return written


def test_a_view_request_with_no_headers_is_refused_not_a_traceback(collector, capsys):
    # HTTP/0.9: a request line and nothing else. The standard server reads no headers for it.
    port = int(collector[2].rsplit(":", 1)[1])
    with socket.create_connection(("127.0.0.1", port)) as old:
        old.sendall(b"GET /status\r\n\r\n")
        old.settimeout(5)
        reply = b""
        while chunk := old.recv(4096):
            reply += chunk
    assert b"the view answers requests for this machine only" in reply
    assert "Traceback" not in _settled(capsys, 1.0)


def test_a_client_that_goes_away_mid_request_leaves_no_traceback_in_the_log(collector, capsys):
    port = int(collector[1].rsplit(":", 1)[1])
    client = socket.create_connection(("127.0.0.1", port))
    client.sendall(_cut_short(port))
    time.sleep(0.3)
    client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")   # close with a reset
    client.close()
    assert "Traceback" not in _settled(capsys, 1.5)
    request = urllib.request.Request(collector[1] + "/heartbeat", data=b"{}", method="POST")
    with pytest.raises(urllib.error.HTTPError) as answer:
        urllib.request.urlopen(request, timeout=5)
    assert answer.value.code == 400, "and the collector still answers"


def test_a_client_that_falls_silent_mid_request_is_let_go_without_a_traceback(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(fleet.Handler, "timeout", 1)
    httpd = fleet.server("127.0.0.1", 0, data=tmp_path / "fleet")
    fleet.serve_in_background(httpd)
    port = httpd.server_address[1]
    try:
        with socket.create_connection(("127.0.0.1", port)) as silent:
            silent.sendall(_cut_short(port))
            silent.settimeout(5)
            assert silent.recv(1) == b"", "let go once its time is up"
        assert "Traceback" not in _settled(capsys, 1.0)
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_a_machine_name_that_is_refused_says_why(tmp_path):
    for name in ("x" * 254, ".hidden", "-x", "a b", ""):
        with pytest.raises(fleet.FleetError, match=r"starts with a letter or digit.*up to 253 characters"):
            fleet.enroll(name, "0" * 64, data=tmp_path / "fleet")
    assert fleet.enroll("x" * 253, "0" * 64, data=tmp_path / "fleet")["alert_token"]


def test_a_missing_key_file_is_called_a_key_file(tmp_path, capsys):
    from megalodon.cli import main
    with pytest.raises(SystemExit) as exit_:
        main(["fleet", "enroll", "web-1", "--key-file", str(tmp_path / "web-1.key"), "--data", str(tmp_path / "f")])
    err = capsys.readouterr().err
    assert exit_.value.code == 2 and f"key file {tmp_path / 'web-1.key'} cannot be opened" in err
    assert "alert secret" not in err, "a heartbeat key is not an alert secret"


def test_two_requests_that_find_a_file_full_together_lose_nothing(tmp_path, monkeypatch):
    import threading
    monkeypatch.setattr(fleet, "MAX_FILE", 200)
    folder = tmp_path / "machines/web-1"
    folder.mkdir(parents=True)
    (folder / "alerts.1.jsonl").write_text('{"n":"older"}\n')
    (folder / "alerts.jsonl").write_text('{"n":"kept"}\n' * 15)        # nearly full: the next line rotates it
    real, moving, go = os.replace, threading.Event(), threading.Event()

    def replace(source, target):
        if not moving.is_set():
            moving.set()
            go.wait(1)          # the first request, part way through moving the full file aside
        return real(source, target)
    monkeypatch.setattr(os, "replace", replace)
    first = threading.Thread(target=fleet._append, args=(tmp_path, "web-1", "alerts", {"n": "a"}))
    first.start()
    assert moving.wait(5)
    second = threading.Thread(target=lambda: (fleet._append(tmp_path, "web-1", "alerts", {"n": "b"}), go.set()))
    second.start()
    first.join(5)
    second.join(5)
    lines = [json.loads(line)["n"] for name in ("alerts.1.jsonl", "alerts.jsonl")
             for line in (folder / name).read_text().splitlines()]
    assert lines.count("kept") == 15 and sorted(lines[15:]) == ["a", "b"], lines


@pytest.mark.parametrize("reported", [[{"rule_id": "X", "subject": ["a"]}], [{"rule_id": {"a": 1}, "subject": "s"}],
                                      ["junk", {"rule_id": "Y", "subject": "s"}], 1, True])
def test_a_signed_heartbeat_in_another_shape_does_not_stop_the_view(collector, tmp_path, reported):
    """A machine signs its heartbeats with a key kept on it, where an intruder can use it. A heartbeat whose findings
    are not a list of findings, each a dict of text, must not stop the status of every machine: what is a finding is
    still reported, and the rest read as none."""
    data, url, view = collector
    config_a, key_a = machine(tmp_path, url, "web-1")
    config_b, key_b = machine(tmp_path, url, "db-1")
    fleet.enroll("web-1", key_a, data=data)
    fleet.enroll("db-1", key_b, data=data)
    assert beat(tmp_path, config_a, "web-1") == 200
    settings, body = tamper.heartbeat(config_b, manifest=tmp_path / "db-1-no-tamper.json",
                                      sequence_path=tmp_path / "db-1-sequence.json", runner=lambda *a: "",
                                      uptime=lambda: 1.0)
    body.pop("mac")
    body["findings"] = reported
    body["mac"] = tamper._sign(settings["key"], body)
    assert post(url + "/heartbeat", body) == 200
    with urllib.request.urlopen(view + "/status", timeout=5) as response:
        rows = {row["machine"]: row for row in json.loads(response.read())["machines"]}
    assert rows["web-1"]["state"] == "ok"
    assert rows["db-1"]["last_sequence"] == 1
    assert ("HEARTBEAT_REPORTS_TAMPER" in rows["db-1"]["heartbeat_findings"]) == (type(reported) is list)


def test_the_view_answers_only_requests_that_name_this_machine(collector):
    """The view is on loopback, but a page in a browser on the collector whose own name was pointed at 127.0.0.1 (DNS
    rebinding) reaches it too, under that name. Requests must name this machine: a loopback address or localhost,
    with any port, as through an SSH tunnel from another local port."""
    import http.client
    _data, _url, view = collector
    port = int(view.rsplit(":", 1)[1])

    def status(*hosts):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            connection.putrequest("GET", "/status", skip_host=True)
            for host in hosts:
                connection.putheader("Host", host)
            connection.endheaders()
            return connection.getresponse().status
        finally:
            connection.close()

    for host in (f"127.0.0.1:{port}", "localhost:9000", "LOCALHOST", "[::1]:8651", "127.0.0.2"):
        assert status(host) == 200, host
    for hosts in (("attacker.example",), (f"attacker.example:{port}",), ("127.0.0.1.attacker.example",), ("",),
                  (), ("localhost", "attacker.example")):
        assert status(*hosts) == 400, hosts


@pytest.mark.parametrize("option, value", [
    ("--listen", "127.0.0.1:70000"), ("--listen", "127.0.0.1:0"), ("--listen", "127.0.0.1:8650\u00b2"),
    ("--view", "127.0.0.1:65536"), ("--view", "127.0.0.1:\u0668\u0666\u0665\u0661"),
])
def test_serve_refuses_a_port_that_is_not_one(option, value, tmp_path, monkeypatch, capsys):
    """A port past 65535 stopped `fleet serve` with an OverflowError from bind(), and "²" (which str.isdigit()
    takes) with int()'s ValueError; neither is an address:port to listen on."""
    from megalodon import cli
    monkeypatch.setattr(fleet, "server", lambda *a, **k: pytest.fail("nothing is served"))
    monkeypatch.setattr(fleet, "view_server", lambda *a, **k: pytest.fail("nothing is served"))
    argv = ["fleet", "serve", "--data", str(tmp_path / "data"), "--plain-http", option, value]
    if option == "--view":
        argv += ["--listen", "127.0.0.1:8650"]
        monkeypatch.setattr(fleet, "server", lambda *a, **k: _Unserved())
    with pytest.raises(SystemExit) as exit_:
        cli.main(argv)
    err = capsys.readouterr().err
    assert exit_.value.code == 2 and f"megalodon: {option} is " in err and "Traceback" not in err


class _Unserved:
    def serve_forever(self):
        pytest.fail("nothing is served")

    def server_close(self):
        pass



def test_a_fleet_with_nothing_enrolled_says_so(tmp_path, capsys):
    """Nothing enrolled is not a quiet fleet: every view says that no computer was looked at."""
    from megalodon import cli, timeline
    data = tmp_path / "fleet"

    def run(*command):
        with pytest.raises(SystemExit) as end:
            cli.main(["fleet", *command, "--data", str(data)])
        assert end.value.code == 0
        return capsys.readouterr().out

    for command in (["status"], ["advise"], ["timeline", "--format", "json"], ["evidence"], ["evidence", "--verify"]):
        gaps = json.loads(run(*command))["gaps"]
        assert len(gaps) == 1 and gaps[0].startswith("no computer is enrolled"), command
    assert "Could not tell: no computer is enrolled" in run("timeline")
    assert "no computer is enrolled" in fleet.page(fleet.status(data=data))
    assert "no computer is enrolled" in timeline.list_page(fleet.fleet_timeline(data=data))
    fleet.enroll("web-1", "ab" * 32, data=data)
    assert [fleet.status(data=data)["gaps"], fleet.advise(data=data)["gaps"],
            fleet.fleet_timeline(data=data)["gaps"]] == [[], [], []]
