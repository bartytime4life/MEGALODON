"""`megalodon doors check`: network services that let anyone in with no password (megalodon/open_doors.py)."""
from __future__ import annotations

from contextlib import contextmanager
import http.server
import ipaddress
import json
import os
import shutil
import socket
import struct
import ssl
import subprocess
import sys
import threading
import time

import pytest

from megalodon import open_doors


# ------------------------------------------------------------------ stand-in services on this machine's own ports

@contextmanager
def http_service(routes, host="127.0.0.1"):
    """An HTTP server answering {path: (status, body)}; anything else is 404."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            status, body = routes.get(self.path, (404, {"message": "not here"}))
            data = json.dumps(body).encode() if not isinstance(body, bytes) else body
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass
    server = http.server.ThreadingHTTPServer((host, 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


@contextmanager
def raw_service(answer, host="127.0.0.1", port=0):
    """A TCP server that runs `answer(connection)` for each connection."""
    listener = socket.socket()
    listener.bind((host, port))
    listener.listen(4)
    stop = threading.Event()

    def serve():
        listener.settimeout(0.2)
        while not stop.is_set():
            try:
                connection, _ = listener.accept()
            except OSError:
                continue
            with connection:
                connection.settimeout(3)
                try:
                    answer(connection)
                except OSError:
                    pass
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        thread.join(2)
        listener.close()


def vnc(version, offered):
    def answer(connection):
        connection.sendall(version)
        connection.recv(12)
        if version < b"RFB 003.007\n":
            connection.sendall(offered[0].to_bytes(4, "big"))
        else:
            connection.sendall(bytes([len(offered)]) + bytes(offered))
    return answer


def vencrypt(subtypes, version=b"\0\2", rfb=b"RFB 003.008\n", then=None):
    """A VNC server offering only VeNCrypt, with `subtypes`. `then(connection)` serves the subtype chosen."""
    def answer(connection):
        connection.sendall(rfb)
        connection.recv(12)
        connection.sendall(bytes([1, 19]))
        if connection.recv(1) != bytes([19]):
            return
        connection.sendall(version)
        if version != b"\0\2" or connection.recv(2) != b"\0\2":
            return
        connection.sendall(b"\0" + bytes([len(subtypes)]) + struct.pack(f">{len(subtypes)}I", *subtypes))
        chosen = connection.recv(4)
        if then and len(chosen) == 4:
            then(connection, struct.unpack(">I", chosen)[0])
    return answer


@pytest.fixture
def stand_in_certificate(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl is not installed to make a stand-in certificate")
    key, cert = tmp_path / "stand-in.key", tmp_path / "stand-in.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=stand-in"],
                   check=True, capture_output=True)
    return cert, key


def x509_none(certificate, verdict=b"\0\0\0\0", demand_client=False, trickle=False):
    """Serves VeNCrypt X509None as TigerVNC does: 1 to accept the choice, TLS, then the login step's verdict."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*certificate)
    if demand_client:
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(certificate[0])

    def then(connection, chosen):
        if chosen != 260:
            return
        connection.sendall(b"\1")
        with context.wrap_socket(connection, server_side=True) as tls:
            # Trickled, each byte of the verdict comes just inside the socket timeout, which bounds each read (and
            # the TLS handshake as a whole), not the four of them.
            for byte in [verdict[i:i + 1] for i in range(4)] if trickle else [verdict]:
                if trickle:
                    time.sleep(2.5)
                tls.sendall(byte)
            time.sleep(0.2)
    return then


def redis(reply):
    def answer(connection):
        connection.recv(64)
        connection.sendall(reply)
    return answer


# ------------------------------------------------------------------ each question

def test_a_jupyter_server_that_lists_its_kernels_without_a_token_is_open():
    with http_service({"/api/kernels": (200, [])}) as port:
        assert open_doors.ask_jupyter("127.0.0.1", port) == "open"
    with http_service({"/lab/api/kernels": (200, [{"id": "k"}])}) as port:
        assert open_doors.ask_jupyter("127.0.0.1", port, "/lab/") == "open"
        assert open_doors.ask_jupyter("127.0.0.1", port) == "no_answer", "not found is not a login"


def test_a_jupyter_server_that_asks_for_a_token_is_closed():
    with http_service({"/api/kernels": (403, {"message": "Forbidden"})}) as port:
        assert open_doors.ask_jupyter("127.0.0.1", port) == "closed"
    with http_service({"/api/kernels": (200, {"not": "a list"})}) as port:
        assert open_doors.ask_jupyter("127.0.0.1", port) == "no_answer", "a 200 that is not a kernel list is not one"


def test_a_docker_api_that_gives_its_version_is_open():
    with http_service({"/version": (200, {"ApiVersion": "1.47", "Version": "27.0"})}) as port:
        assert open_doors.ask_docker("127.0.0.1", port) == "open"
    with http_service({"/version": (200, {"Version": "1"})}) as port:
        assert open_doors.ask_docker("127.0.0.1", port) == "no_answer"
    with http_service({"/version": (400, b"Bad Request")}) as port:
        assert open_doors.ask_docker("127.0.0.1", port) == "no_answer", "a 400 from a server that is not TLS is no login"


def go_like_tls_docker(tmp_path, client_certificate, only_tls13=False, body=None, plain_400=True, tls12_ciphers=None):
    """A stand-in Docker daemon on TLS, answering plain HTTP with 400 as Go's server does (or, without `plain_400`,
    hanging up on it as a notebook server on TLS does). With `client_certificate` it demands one (`--tlsverify`);
    without, anyone gets in (`--tls`). It answers `body` (the engine's version). Its key is made now and thrown away."""
    if not shutil.which("openssl"):
        pytest.skip("openssl is not installed to make a stand-in certificate")
    key, cert = tmp_path / "stand-in.key", tmp_path / "stand-in.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=stand-in"],
                   check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    if only_tls13:
        context.minimum_version = ssl.TLSVersion.TLSv1_3
    if tls12_ciphers:
        context.set_ciphers(tls12_ciphers)
    if client_certificate:
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cert)

    def answer(connection):
        if connection.recv(1, socket.MSG_PEEK) != b"\x16":
            connection.recv(4096)
            if not plain_400:
                return
            connection.sendall(b"HTTP/1.0 400 Bad Request\r\nConnection: close\r\n\r\n"
                               b"Client sent an HTTP request to an HTTPS server.\n")
            return
        with context.wrap_socket(connection, server_side=True) as tls:
            request = b""
            while b"\r\n\r\n" not in request:
                chunk = tls.recv(4096)
                if not chunk:
                    return
                request += chunk
            data = json.dumps({"ApiVersion": "1.47", "Version": "27.0"} if body is None else body).encode()
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                        b"Content-Length: " + str(len(data)).encode() + b"\r\n\r\n" + data)
    return raw_service(answer)


def test_a_docker_api_on_tls_without_client_certificates_is_open(tmp_path):
    with go_like_tls_docker(tmp_path, client_certificate=False) as port:
        assert open_doors.ask_docker("127.0.0.1", port) == "open", "TLS alone is not a login"


def test_a_docker_api_that_demands_a_client_certificate_is_closed(tmp_path):
    with go_like_tls_docker(tmp_path, client_certificate=True) as port:
        assert [open_doors.ask_docker("127.0.0.1", port) for _ in range(20)] == ["closed"] * 20


def test_a_notebook_server_on_tls_without_a_login_is_open(tmp_path):
    """TLS alone keeps nobody out: asked over TLS with no client certificate, it lists its kernels."""
    with go_like_tls_docker(tmp_path, client_certificate=False, body=[], plain_400=False) as port:
        assert open_doors.ask_jupyter("127.0.0.1", port) == "open"
    with go_like_tls_docker(tmp_path, client_certificate=True, body=[], plain_400=False) as port:
        assert open_doors.ask_jupyter("127.0.0.1", port) == "closed", "a demanded client certificate is a login"
    with http_service({"/api/kernels": (400, b"Bad Request")}) as port:
        assert open_doors.ask_jupyter("127.0.0.1", port) == "no_answer", "a 400 from a server that is not TLS"


def test_tls_is_asked_on_1_2_first_where_a_certificate_demand_is_part_of_the_handshake(tmp_path, monkeypatch):
    """In TLS 1.3 the demand comes after the handshake, and a busy machine can turn the refusal into a reset."""
    newest = []
    real = open_doors._get_once

    def recording(connection, *args):
        if isinstance(connection, open_doors.http.client.HTTPSConnection):
            newest.append(connection._context.maximum_version)
        return real(connection, *args)
    monkeypatch.setattr(open_doors, "_get_once", recording)
    with go_like_tls_docker(tmp_path, client_certificate=True) as port:
        assert open_doors.ask_docker("127.0.0.1", port) == "closed"
    # OpenSSL refuses the missing certificate in 1.2 with a generic handshake alert, so 1.3 is asked to tell it apart.
    assert newest == [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.MAXIMUM_SUPPORTED]
    newest.clear()
    with go_like_tls_docker(tmp_path, client_certificate=False, only_tls13=True) as port:
        assert open_doors.ask_docker("127.0.0.1", port) == "open", "a server that refuses 1.2 is asked on 1.3"
    assert newest == [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.MAXIMUM_SUPPORTED]


def test_tls_1_2_ciphers_that_do_not_match_are_not_a_login(tmp_path):
    """OpenSSL gives the same alert for ciphers that don't match as for a missing client certificate; TLS 1.3 tells."""
    with go_like_tls_docker(tmp_path, client_certificate=False, tls12_ciphers="AES128-SHA:@SECLEVEL=0") as port:
        assert open_doors.ask_docker("127.0.0.1", port) == "open"
    with go_like_tls_docker(tmp_path, client_certificate=False, tls12_ciphers="AES128-SHA:@SECLEVEL=0", body=[],
                            plain_400=False) as port:
        assert open_doors.ask_jupyter("127.0.0.1", port) == "open"
    with go_like_tls_docker(tmp_path, client_certificate=True, tls12_ciphers="AES128-SHA:@SECLEVEL=0") as port:
        assert open_doors.ask_docker("127.0.0.1", port) == "closed", "a demanded certificate is still a login"


@pytest.mark.parametrize("in_1_3, expected", [
    ((200, {"ApiVersion": "1.47"}), (200, {"ApiVersion": "1.47"})),  # ciphers that didn't match: 1.3 lets it in
    ("certificate required", "certificate required"),
    ("handshake failed", "certificate required"),
    (None, "certificate required"),                # 1.3 says nothing (a reset on a busy machine): 1.2's refusal stands
    ("protocol refused", "certificate required"),  # no 1.3: 1.2's refusal stands
])
def test_after_a_generic_tls_1_2_refusal_tls_1_3_decides(monkeypatch, in_1_3, expected):
    answers = iter(["handshake failed", in_1_3])
    monkeypatch.setattr(open_doors, "_get_once", lambda *args: next(answers))
    assert open_doors._get("127.0.0.1", 1, "/version", tls=True) == expected


@pytest.mark.parametrize("reason, tls, meaning", [
    ("TLSV13_ALERT_CERTIFICATE_REQUIRED", True, "certificate required"),
    ("SSLV3_ALERT_BAD_CERTIFICATE", True, "certificate required"),     # what Go's server sends in 1.2
    ("SSLV3_ALERT_HANDSHAKE_FAILURE", True, "handshake failed"),       # OpenSSL's, for either cause
    ("TLSV1_ALERT_PROTOCOL_VERSION", True, "protocol refused"),
    ("UNSUPPORTED_PROTOCOL", True, "protocol refused"),
    ("WRONG_VERSION_NUMBER", True, None),                              # not TLS at all
    ("SSLV3_ALERT_HANDSHAKE_FAILURE", False, None),
])
def test_each_tls_refusal_is_read_for_what_it_says(reason, tls, meaning):
    class Refusing:
        def request(self, *args, **kwargs):
            error = ssl.SSLError(1, reason)
            error.reason = reason
            raise error

        def close(self):
            pass
    assert open_doors._get_once(Refusing(), "127.0.0.1", 1, "/", tls) == meaning


def test_without_a_generic_refusal_nothing_falls_back_to_one(monkeypatch):
    answers = iter(["protocol refused", None])
    monkeypatch.setattr(open_doors, "_get_once", lambda *args: next(answers))
    assert open_doors._get("127.0.0.1", 1, "/version", tls=True) is None, "no answer is not a login"


def test_a_debugger_that_gives_its_version_is_open():
    with http_service({"/json/version": (200, {"Browser": "node.js/v22", "Protocol-Version": "1.1"})}) as port:
        assert open_doors.ask_debugger("127.0.0.1", port) == "open"
    with http_service({"/json/version": (200, {"name": "something else"})}) as port:
        assert open_doors.ask_debugger("127.0.0.1", port) == "no_answer"


def test_a_model_server_that_lists_its_models_is_open():
    with http_service({"/api/tags": (200, {"models": []})}) as port:
        assert open_doors.ask_ollama("127.0.0.1", port) == "open"
    with http_service({"/api/tags": (401, {"error": "unauthorized"})}) as port:
        assert open_doors.ask_ollama("127.0.0.1", port) == "closed"


def test_a_vite_dev_server_that_serves_its_client_script_is_open():
    client = b'console.debug("[vite] connecting...");\nimport.meta.hot;'
    with http_service({"/@vite/client": (200, client)}) as port:
        assert open_doors.ask_vite("127.0.0.1", port) == "open"
    # A built site answers every path with its page: that is not a dev server.
    with http_service({"/@vite/client": (200, b"<!doctype html><title>shop</title>")}) as port:
        assert open_doors.ask_vite("127.0.0.1", port) == "no_answer"
    with http_service({"/@vite/client": (403, b"Blocked request. This host is not allowed.")}) as port:
        assert open_doors.ask_vite("127.0.0.1", port) == "closed"


def test_redis_that_answers_ping_is_open_and_one_that_asks_for_a_password_is_closed():
    with raw_service(redis(b"+PONG\r\n")) as port:
        assert open_doors.ask_redis("127.0.0.1", port) == "open"
    with raw_service(redis(b"-NOAUTH Authentication required.\r\n")) as port:
        assert open_doors.ask_redis("127.0.0.1", port) == "closed"
    with raw_service(redis(b"SSH-2.0-OpenSSH\r\n")) as port:
        assert open_doors.ask_redis("127.0.0.1", port) == "no_answer"


@pytest.mark.parametrize("reply, answer", [
    (b"-ERR operation not permitted\r\n", "closed"),                    # an older Redis asking for a password
    (b"-DENIED Redis is running in protected mode\r\n", "closed"),
    # A full server says nothing of a login: with no password and its clients at maxclients, Redis 7.0.15 answers so.
    (b"-ERR max number of clients reached\r\n", "no_answer"),
    (b"-ERR unknown command 'PING', with args beginning with: \r\n", "no_answer"),   # PING renamed
])
def test_only_a_redis_error_about_a_login_is_closed(reply, answer):
    with raw_service(redis(reply)) as port:
        assert open_doors.ask_redis("127.0.0.1", port) == answer


@pytest.mark.parametrize("version", [b"RFB 003.008\n", b"RFB 003.007\n"])
def test_vnc_that_offers_no_password_is_open(version):
    with raw_service(vnc(version, [1, 2])) as port:
        assert open_doors.ask_vnc("127.0.0.1", port) == "open"
    with raw_service(vnc(version, [2])) as port:
        assert open_doors.ask_vnc("127.0.0.1", port) == "closed"


@pytest.mark.parametrize("subtypes, expected", [
    ([257], "open"),             # TLSNone: anonymous TLS, so no certificate can be asked of anyone
    ([259, 1], "open"),          # VeNCrypt also lists plain None
    ([256, 258, 259, 261, 262], "closed"),   # a user name and password, or a VNC password, inside or outside TLS
])
def test_vnc_that_offers_vencrypt_is_judged_by_vencrypt_s_own_list(subtypes, expected):
    with raw_service(vencrypt(subtypes)) as port:
        assert open_doors.ask_vnc("127.0.0.1", port) == expected


def test_vnc_whose_vencrypt_this_does_not_read_is_closed_as_before():
    with raw_service(vencrypt([257], version=b"\0\1")) as port:
        assert open_doors.ask_vnc("127.0.0.1", port) == "closed"


def test_vnc_that_takes_x509none_without_a_client_certificate_is_open(stand_in_certificate):
    with raw_service(vencrypt([260, 262], then=x509_none(stand_in_certificate))) as port:
        answer = open_doors.ask_vnc("127.0.0.1", port)
    assert answer == "open" and "X509None" in answer.why


@pytest.mark.parametrize("server", [
    dict(demand_client=True),          # the server asks a certificate of the client: that is a login
    dict(verdict=b"\0\0\0\1"),        # the server says the login step failed
])
def test_vnc_that_takes_x509none_only_with_a_client_certificate_is_closed(stand_in_certificate, server):
    with raw_service(vencrypt([260], then=x509_none(stand_in_certificate, **server))) as port:
        assert open_doors.ask_vnc("127.0.0.1", port) == "closed"


def test_vnc_x509none_is_not_chosen_where_rfb_3_7_sends_no_verdict(stand_in_certificate):
    chosen = []
    with raw_service(vencrypt([260], rfb=b"RFB 003.007\n", then=lambda c, kind: chosen.append(kind))) as port:
        assert open_doors.ask_vnc("127.0.0.1", port) == "closed"
    assert chosen == []


def test_vnc_x509none_verdict_that_trickles_in_is_cut_off_at_the_deadline(stand_in_certificate, monkeypatch):
    monkeypatch.setattr(open_doors, "DEADLINE", 1.0)
    with raw_service(vencrypt([260], then=x509_none(stand_in_certificate, trickle=True))) as port:
        began = time.monotonic()
        assert open_doors.ask_vnc("127.0.0.1", port) == "no_answer"
        assert time.monotonic() - began < 6


def test_vnc_x509none_deadline_that_passes_in_the_handshake_ends_the_question(stand_in_certificate, monkeypatch):
    """The deadline passes while the client waits in the TLS handshake; the server then finishes the handshake and
    trickles in the verdict, each byte inside the socket timeout."""
    monkeypatch.setattr(open_doors, "DEADLINE", 1.0)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*stand_in_certificate)

    def then(connection, chosen):
        connection.sendall(b"\1")
        time.sleep(1.3)                            # the client's hello waits, past the deadline
        with context.wrap_socket(connection, server_side=True) as tls:
            for byte in b"\0\0\0\0":
                time.sleep(2.5)
                tls.sendall(bytes([byte]))
    with raw_service(vencrypt([260], then=then)) as port:
        began = time.monotonic()
        assert open_doors.ask_vnc("127.0.0.1", port) == "no_answer"
        assert time.monotonic() - began < 6


def test_old_vnc_that_chooses_no_password_itself_is_open():
    with raw_service(vnc(b"RFB 003.003\n", [1])) as port:
        assert open_doors.ask_vnc("127.0.0.1", port) == "open"
    with raw_service(vnc(b"RFB 003.003\n", [2])) as port:
        assert open_doors.ask_vnc("127.0.0.1", port) == "closed"


def libvirt(logins, status=0, serial=None, kind=1, size=None, program=0x20008086, extra=b""):
    """libvirt's reply to the call that lists a port's logins (REMOTE_PROC_AUTH_LIST), given only to that call."""
    def answer(connection):
        call = connection.recv(64)
        fields = struct.unpack(">7I", call) if len(call) == 28 else ()
        if fields[:5] != (28, 0x20008086, 1, 66, 0) or fields[6] != 0:
            return                                          # not that call: libvirt drops the connection
        body = struct.pack(f">{1 + len(logins)}I", len(logins), *logins) + extra
        connection.sendall(struct.pack(">7I", size or 28 + len(body), program, 1, 66, kind,
                                       fields[5] if serial is None else serial, status) + body)
    return answer


@pytest.mark.parametrize("reply, expected", [
    (libvirt([0]), "open"),                                  # REMOTE_AUTH_NONE
    (libvirt([1]), "closed"),                                # SASL
    (libvirt([2]), "closed"),                                # polkit
    (libvirt([1, 0]), "open"),
    (libvirt([7]), "no_answer"),                             # a login this check doesn't know
    (libvirt([]), "no_answer"),
    (libvirt([0], status=1), "no_answer"),                   # an error, not a list
    (libvirt([0], serial=9), "no_answer"),                   # a reply to another call
    (libvirt([0], kind=0), "no_answer"),
    (libvirt([0], program=0x6B656570), "no_answer"),         # another program's message
    (libvirt([0], size=40), "no_answer"),                    # says more than it sends
    (libvirt([0], size=33), "no_answer"),
    (libvirt([0], extra=b"\0\0\0\0"), "no_answer"),               # more than its list
    (libvirt([0], size=1 << 20), "no_answer"),
    (libvirt([0] * 21), "no_answer"),                        # longer than libvirt's list can be
])
def test_libvirt_says_which_login_its_port_takes(reply, expected):
    with raw_service(reply) as port:
        assert open_doors.ask_libvirt("127.0.0.1", port) == expected


def test_libvirt_that_does_not_speak_its_protocol_is_no_answer():
    with raw_service(redis(b"+PONG\r\n")) as port:
        assert open_doors.ask_libvirt("127.0.0.1", port) == "no_answer"
    with raw_service(lambda connection: None) as port:
        assert open_doors.ask_libvirt("127.0.0.1", port) == "no_answer"


HTTP_QUESTIONS = (open_doors.ask_jupyter, open_doors.ask_docker, open_doors.ask_debugger, open_doors.ask_ollama)
HTTP_PATHS = ("/api/kernels", "/version", "/json/version", "/api/tags")


def test_an_answer_the_parser_gives_up_on_is_no_answer(monkeypatch):
    """However deep a parser can go (Python 3.14 parses far deeper than 3.11), one that gives up mid-answer must not
    end the check: the answer is no answer."""
    def gives_up(*args, **kwargs):
        raise RecursionError("maximum recursion depth exceeded")
    with http_service({path: (200, []) for path in HTTP_PATHS}) as port:
        monkeypatch.setattr(open_doors.json, "loads", gives_up)
        for ask in HTTP_QUESTIONS:
            assert ask("127.0.0.1", port) == "no_answer", ask.__name__


def test_deeply_nested_json_never_ends_the_check():
    """Live, on this interpreter: nesting within the size read either parses or is no answer; it never escapes."""
    depth = 30000
    assert 2 * depth < open_doors.MAX_ANSWER_BYTES
    nested = b"[" * depth + b"]" * depth
    try:
        json.loads(nested)
        parses = True
    except RecursionError:
        parses = False
    with http_service({path: (200, nested) for path in HTTP_PATHS}) as port:
        for ask in HTTP_QUESTIONS:
            answer = ask("127.0.0.1", port)
            assert answer in ("open", "closed", "no_answer"), ask.__name__
            if not parses:
                assert answer == "no_answer", ask.__name__


def trickling(first, then=b"x", every=0.2, for_at_most=15.0):
    """A service that sends `first`, then one byte of `then` every `every` seconds: never quiet long enough for a
    socket timeout, and never done. It gives up after `for_at_most` seconds, so a probe without a deadline still ends."""
    def answer(connection):
        connection.recv(4096)
        connection.sendall(first)
        stop = time.monotonic() + for_at_most
        while time.monotonic() < stop:
            time.sleep(every)
            connection.sendall(then)
    return answer


@pytest.mark.parametrize("name, ask, first", [
    # Codex's case: a whole kernel list, then trailers that never end.
    ("chunked trailers", open_doors.ask_jupyter,
     b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n[]\r\n0\r\nX: "),
    ("headers", open_doors.ask_docker, b"HTTP/1.1 200 OK\r\nX: "),
    # A connection-closing answer hands the socket from the connection to the response; the deadline must follow it.
    ("a body after Connection: close", open_doors.ask_jupyter, b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n["),
    ("an HTTP/1.0 body", open_doors.ask_docker, b"HTTP/1.0 200 OK\r\n\r\n{"),
    ("a reply line", open_doors.ask_redis, b"+PONG"),             # a whole PONG, on a line that never ends
    ("a VNC banner", open_doors.ask_vnc, b"RFB"),
])
def test_an_answer_that_trickles_in_is_cut_off_at_the_deadline(monkeypatch, name, ask, first):
    monkeypatch.setattr(open_doors, "DEADLINE", 1.0)
    with raw_service(trickling(first)) as port:
        began = time.monotonic()
        assert ask("127.0.0.1", port) == "no_answer", name
        assert time.monotonic() - began < 6, f"{name}: the question ended at its deadline"


def test_a_tls_handshake_that_trickles_in_is_cut_off_at_the_deadline(monkeypatch):
    monkeypatch.setattr(open_doors, "DEADLINE", 1.0)
    # The start of a TLS record that promises 16 KiB, sent a byte at a time.
    with raw_service(trickling(b"\x16\x03\x03\x40\x00")) as port:
        began = time.monotonic()
        assert open_doors._get("127.0.0.1", port, "/version", tls=True) is None
        assert time.monotonic() - began < 6


def test_a_tls_body_after_connection_close_that_trickles_in_is_cut_off_at_the_deadline(tmp_path, monkeypatch):
    if not shutil.which("openssl"):
        pytest.skip("openssl is not installed to make a stand-in certificate")
    monkeypatch.setattr(open_doors, "DEADLINE", 1.0)
    key, cert = tmp_path / "stand-in.key", tmp_path / "stand-in.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=stand-in"],
                   check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    trickle = trickling(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{")

    def answer(connection):
        with context.wrap_socket(connection, server_side=True) as tls:
            trickle(tls)
    with raw_service(answer) as port:
        began = time.monotonic()
        assert open_doors._get("127.0.0.1", port, "/version", tls=True) is None
        assert time.monotonic() - began < 6


def test_a_tls_error_after_the_deadline_is_not_read_as_a_refusal(monkeypatch):
    """Cut off mid-handshake, the error that follows says nothing about a login."""
    monkeypatch.setattr(open_doors, "DEADLINE", 0.5)
    ours, theirs = socket.socketpair()

    class CutOff:
        sock = ours

        def request(self, *args, **kwargs):
            ours.recv(1)                           # held until the deadline shuts the socket down
            error = ssl.SSLError(1, "SSLV3_ALERT_HANDSHAKE_FAILURE")
            error.reason = "SSLV3_ALERT_HANDSHAKE_FAILURE"
            raise error

        def close(self):
            pass
    try:
        assert open_doors._get_once(CutOff(), "127.0.0.1", 1, "/", True) is None
    finally:
        ours.close()
        theirs.close()


def test_the_check_stops_asking_when_its_time_is_up_and_says_which_ports_were_left(tmp_path, monkeypatch):
    found = [listener(port, process(args=["jupyter-lab"], pid=port)) for port in (8888, 8889, 8890)]
    monkeypatch.setattr(open_doors, "CHECK_BUDGET", -1)
    questions, asked = answers(jupyter="open")
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=questions, found=found)
    assert asked == [] and result["findings"] == []
    assert any("8888, 8889, 8890 were not asked" in gap for gap in result["gaps"])

    def slow(host, port, base):
        time.sleep(0.3)
        return "open"
    monkeypatch.setattr(open_doors, "CHECK_BUDGET", 0.2)
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=dict(jupyter=slow), found=found)
    assert [f["port"] for f in result["findings"]] == [8888]
    assert any("8889, 8890 were not asked" in gap for gap in result["gaps"])


def test_nothing_listening_is_no_answer():
    with socket.socket() as spare:
        spare.bind(("127.0.0.1", 0))
        port = spare.getsockname()[1]
    for ask in open_doors.QUESTIONS.values():
        assert ask("127.0.0.1", port) == "no_answer"


# ------------------------------------------------------------------ recognising a service

def process(program="/usr/bin/python3", name="python3", args=(), uid=1000, pid=10):
    return dict(pid=pid, program=program, name=name, args=list(args), uid=uid)


def listener(port, *processes, scope="network", addresses=("0.0.0.0",)):
    return dict(port=port, addresses=[ipaddress.ip_address(a) for a in addresses], scope=scope,
                processes=list(processes))


def test_a_notebook_server_is_known_by_its_command_whatever_its_port():
    jupyter = process(args=["python3", "/snap/toolkit/51/bin/jupyter-lab", "--ip=0.0.0.0"])
    assert open_doors.recognise(listener(4000, jupyter)) == [("jupyter", "started")]
    module = process(args=["python3", "-m", "jupyter", "notebook"])
    assert open_doors.recognise(listener(4000, module)) == [("jupyter", "started")]
    other = process(args=["python3", "-m", "http.server"])
    assert open_doors.recognise(listener(4000, other)) == []


def test_a_debugger_is_known_by_its_flag_and_a_service_by_its_name_before_its_port():
    node = process("/usr/bin/node", "node", ["node", "--inspect=0.0.0.0:4321", "app.js"])
    assert open_doors.recognise(listener(4321, node)) == [("debugger", "started")]
    redis_server = process("/usr/bin/redis-server", "redis-server", ["redis-server *:6380"])
    assert open_doors.recognise(listener(6380, redis_server)) == [("redis", "name")]
    assert open_doors.recognise(listener(5901)) == [("vnc", "port")], "with no visible program, by port alone"


@pytest.mark.parametrize("program, args", [
    # node 22 opens its inspector for each of these, and Chromium its DevTools port.
    ("/usr/bin/node", ["node", "--inspect_brk=0.0.0.0:9444", "app.js"]),
    ("/usr/bin/node", ["node", "--inspect_wait=0.0.0.0:9446", "app.js"]),
    ("/opt/chrome/chrome", ["chrome", "-remote-debugging-port=9557"]),
])
def test_a_debugger_is_known_by_every_spelling_its_program_takes(program, args):
    started = process(program, os.path.basename(program), args)
    assert open_doors.recognise(listener(9444, started)) == [("debugger", "started")]


@pytest.mark.parametrize("program, args", [
    # node refuses "-inspect" (bad option); Chromium opens no port for "--remote_debugging_port".
    ("/usr/bin/node", ["node", "-inspect=0.0.0.0:9445", "app.js"]),
    ("/opt/chrome/chrome", ["chrome", "--remote_debugging_port=9558"]),
])
def test_a_spelling_the_program_does_not_take_is_not_a_debugger(program, args):
    assert open_doors.recognise(listener(9445, process(program, os.path.basename(program), args))) == []

@pytest.mark.parametrize("program", ["/usr/bin/X0tigervnc", "/usr/bin/x0vncserver"])
def test_tigervnc_sharing_a_running_desktop_is_known_by_its_name_on_any_port(program):
    """Debian's x0vncserver is a script that runs X0tigervnc; elsewhere x0vncserver is the program itself."""
    sharing = process(program, os.path.basename(program), [program, "-rfbport", "5999"])
    assert open_doors.recognise(listener(5999, sharing)) == [("vnc", "name")]


def test_the_notebook_path_comes_from_its_base_url():
    lab = listener(8888, process(args=["jupyter-lab", "--NotebookApp.base_url=jupyter"]))
    assert open_doors._base_url(lab) == "/jupyter/"
    lab = listener(8888, process(args=["jupyter-lab", "--ServerApp.base_url", "/a/b/"]))
    assert open_doors._base_url(lab) == "/a/b/"
    assert open_doors._base_url(listener(8888, process(args=["jupyter-lab"]))) == "/"


def test_the_question_is_asked_on_this_machines_own_address():
    assert open_doors._target(listener(1, addresses=("0.0.0.0",))) == "127.0.0.1"
    assert open_doors._target(listener(1, addresses=("::",))) == "::1"
    assert open_doors._target(listener(1, addresses=("192.168.86.22",))) == "192.168.86.22"
    assert open_doors._target(listener(1, addresses=("192.168.86.22", "127.0.0.1"))) == "127.0.0.1"


# ------------------------------------------------------------------ the check's decisions, from given answers

def answers(**given):
    asked = []

    def make(service):
        def ask(host, port, base="/"):
            asked.append((service, host, port, base))
            return given.get(service, "no_answer")
        return ask
    return {service: make(service) for service in open_doors.QUESTIONS}, asked


def test_an_open_notebook_server_run_as_root_for_the_network_is_critical(tmp_path, monkeypatch):
    monkeypatch.setattr(open_doors, "local_addresses", lambda: {4: [], 6: []})
    root_jupyter = process(args=["python3", "/snap/t/51/bin/jupyter-lab", "--NotebookApp.base_url=jupyter"], uid=0)
    questions, asked = answers(jupyter="open")
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=questions,
                              found=[listener(8888, root_jupyter)])
    [finding] = result["findings"]
    assert finding["rule_id"] == "OPEN_CODE_RUNNER" and finding["severity"] == "CRITICAL"
    assert finding["service"] == "jupyter" and finding["port"] == 8888
    assert "as root" in finding["detail"] and "from the network" in finding["detail"]
    assert asked == [("jupyter", "127.0.0.1", 8888, "/jupyter/")]
    assert "--NotebookApp" not in json.dumps(result), "command lines are never kept"


def test_a_vite_dev_server_open_to_the_network_is_reported_and_one_on_loopback_is_not(tmp_path, monkeypatch):
    monkeypatch.setattr(open_doors, "local_addresses", lambda: {4: [], 6: []})
    vite = process("/usr/bin/node", "node", ["node", "/home/u/Projects/site/node_modules/.bin/vite", "--host"])
    assert open_doors.recognise(listener(5197, vite))[0] == ("vite", "started")
    other = process("/usr/bin/node", "node", ["node", "/home/u/Projects/site/node_modules/vite/bin/vite.js"])
    assert open_doors.recognise(listener(4000, other)) == [("vite", "started")]
    questions, _ = answers(vite="open")
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=questions, found=[listener(5197, vite)])
    [finding] = result["findings"]
    assert (finding["rule_id"], finding["severity"], finding["service"]) == ("OPEN_DEV_SERVER", "MEDIUM", "vite")
    local = listener(5173, vite, scope="loopback", addresses=("127.0.0.1",))
    assert open_doors.check(allowed_file=tmp_path / "none.json", questions=questions, found=[local])["findings"] == []


def test_a_door_that_asks_for_a_login_is_closed_and_not_reported(tmp_path):
    questions, _ = answers(jupyter="closed")
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=questions,
                              found=[listener(8888, process(args=["jupyter-lab"]))])
    assert result["findings"] == [] and result["closed"] == ["jupyter:8888"]


def test_a_port_guess_that_does_not_answer_tries_the_next_and_then_nothing(tmp_path):
    questions, asked = answers()
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=questions, found=[listener(8888)])
    assert result["findings"] == [] and [a[0] for a in asked] == ["jupyter"]


def test_from_this_machine_only_a_root_code_runner_is_a_way_to_root(tmp_path):
    loopback = dict(scope="loopback", addresses=("127.0.0.1",))
    questions, asked = answers(jupyter="open", docker="open", ollama="open")
    found = [listener(8888, process(args=["jupyter-lab"], uid=0), **loopback),
             listener(8889, process(args=["jupyter-lab"], uid=1000), **loopback),     # the user's own: no way up
             listener(8890, process(uid=0), **loopback),                              # only its port says jupyter
             listener(11434, process("/usr/bin/ollama", "ollama", uid=0), **loopback)]  # not a code runner
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=questions, found=found)
    [finding] = result["findings"]
    assert finding["rule_id"] == "ROOT_CODE_RUNNER_LOCAL" and finding["port"] == 8888
    assert "from this machine only" in finding["detail"]
    assert [a[2] for a in asked] == [8888]
    assert not any("asked on loopback" in gap for gap in result["gaps"]), "loopback is where a loopback door is"


def test_each_open_service_gets_its_own_rule(tmp_path):
    questions, _ = answers(redis="open", vnc="open", ollama="open", docker="open", debugger="open")
    found = [listener(6379), listener(5900), listener(11434), listener(2375),
             listener(4321, process("/usr/bin/node", "node", ["node", "--inspect=0.0.0.0:4321"]))]
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=questions, found=found)
    rules = {f["service"]: (f["rule_id"], f["severity"]) for f in result["findings"]}
    assert rules == dict(docker=("OPEN_CODE_RUNNER", "CRITICAL"), debugger=("OPEN_CODE_RUNNER", "CRITICAL"),
                         redis=("OPEN_DATA_STORE", "HIGH"), vnc=("OPEN_REMOTE_DESKTOP", "HIGH"),
                         ollama=("OPEN_MODEL_SERVER", "MEDIUM"))
    assert [f["severity"] for f in result["findings"]] == ["CRITICAL", "CRITICAL", "HIGH", "HIGH", "MEDIUM"]


@pytest.mark.parametrize("settings, rule", [
    (None, "REMOTE_CONTROL_UNVERIFIED"),
    ('listen_tcp = 1\nauth_tcp = "none"\n', "OPEN_CODE_RUNNER"),
    ('auth_tcp = "sasl"\n', None),
    ("# auth_tcp = \"none\"\nlisten_tcp = 1\n", None),           # commented out: libvirt's own default asks for login
])
def test_libvirt_is_judged_from_its_settings(tmp_path, settings, rule):
    if settings is not None:
        (tmp_path / "etc/libvirt").mkdir(parents=True)
        (tmp_path / "etc/libvirt/libvirtd.conf").write_text(settings)
    libvirtd = process("/usr/sbin/libvirtd", "libvirtd", uid=0)
    questions, asked = answers()
    result = open_doors.check(str(tmp_path), allowed_file=tmp_path / "none.json", questions=questions,
                              found=[listener(16509, libvirtd)])
    assert [f["rule_id"] for f in result["findings"]] == ([rule] if rule else [])
    assert [a[0] for a in asked] == ["libvirt"], "asked first; with no answer, its settings judge"


@pytest.mark.parametrize("holder, rule", [
    (process("/usr/sbin/virtproxyd", "virtproxyd", uid=0), "OPEN_CODE_RUNNER"),   # its own file says none
    (process("/usr/sbin/libvirtd", "libvirtd", uid=0), None),                     # its own file asks for a login
    (process("/usr/lib/systemd/systemd", "systemd", uid=0), "REMOTE_CONTROL_UNVERIFIED"),   # unknown: files differ
])
def test_libvirt_is_judged_from_the_settings_of_the_daemon_that_listens(tmp_path, holder, rule):
    (tmp_path / "etc/libvirt").mkdir(parents=True)
    (tmp_path / "etc/libvirt/libvirtd.conf").write_text('auth_tcp = "sasl"\n')
    (tmp_path / "etc/libvirt/virtproxyd.conf").write_text('auth_tcp = "none"\n')
    result = open_doors.check(str(tmp_path), allowed_file=tmp_path / "none.json", questions=answers()[0],
                              found=[listener(16509, holder)])
    assert [f["rule_id"] for f in result["findings"]] == ([rule] if rule else [])
    # The other way round, libvirtd's own "none" is not hidden by virtproxyd's login.
    (tmp_path / "etc/libvirt/libvirtd.conf").write_text('auth_tcp = "none"\n')
    (tmp_path / "etc/libvirt/virtproxyd.conf").write_text('auth_tcp = "sasl"\n')
    assert open_doors.libvirt_login(str(tmp_path), "libvirtd") == "none"
    assert open_doors.libvirt_login(str(tmp_path), "virtproxyd") == "set"
    assert open_doors.libvirt_login(str(tmp_path)) is None


def test_a_door_on_every_address_is_asked_as_the_network_reaches_it(tmp_path, monkeypatch):
    lan = {4: ["192.168.86.22"], 6: ["2001:db8::22"]}
    assert open_doors._target(listener(1, addresses=("0.0.0.0",)), lan) == "192.168.86.22"
    assert open_doors._target(listener(1, addresses=("::",)), lan) == "2001:db8::22"
    assert open_doors._target(listener(1, addresses=("::",)), {4: ["192.168.86.22"], 6: []}) == "::1"
    assert open_doors._target(listener(1, addresses=("127.0.0.1",)), lan) == "127.0.0.1"
    assert open_doors._target(listener(1, addresses=("10.0.0.5",)), lan) == "10.0.0.5"
    redis_server = process("/usr/bin/redis-server", "redis-server", uid=999)
    monkeypatch.setattr(open_doors, "local_addresses", lambda: {4: [], 6: []})
    questions, asked = answers(redis="open")
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=questions,
                              found=[listener(6379, redis_server)])
    assert asked == [("redis", "127.0.0.1", 6379, "/")]
    assert any("asked on loopback" in gap and "6379" in gap for gap in result["gaps"]), "the fallback is said"


def test_this_machines_own_addresses_are_read_from_its_routing_table():
    own = open_doors.local_addresses()
    assert set(own) == {4, 6}
    for version, addresses in own.items():
        for address in addresses:
            parsed = ipaddress.ip_address(address)
            assert parsed.version == version and not parsed.is_loopback
    network = _network_address()
    if network is not None:
        assert network in own[4]


def test_link_local_addresses_are_read_with_each_interface_that_has_them(tmp_path):
    table = tmp_path / "if_inet6"
    table.write_text(
        "fe800000000000000000000000000001 02 40 20 80     eth0\n"
        "fe800000000000000000000000000001 03 40 20 80     eth1\n"
        "fe800000000000000000000000000001 02 40 20 80     eth0\n"
        "fe80000000000000021122fffe334455 0a 40 20 80     eth2\n"
        "20010db8000000000000000000000022 02 40 00 00     eth0\n"
        "00000000000000000000000000000001 01 80 10 80       lo\n"
        "20010db8000000000000000000000023 02 40 20 80     eth0\n"
        "zz800000000000000000000000000001 02 40 20 80     eth0\n"
        "fe800000000000000000000000000002 zz 40 20 80     eth0\n")
    assert open_doors.link_local_interfaces(table) == {"fe80::1": ["2", "3"], "fe80::211:22ff:fe33:4455": ["10"]}
    assert open_doors.link_local_interfaces(tmp_path / "absent") == {}


def test_a_door_on_a_link_local_address_is_asked_in_the_zone_of_its_interface(tmp_path, monkeypatch):
    """/proc/net/tcp6 has no interface, and a link-local address is reached only through one: each that has it."""
    zones = {"fe80::1": ["2", "3"]}
    assert open_doors._targets(listener(1, addresses=("fe80::1",)), zones=zones) == ["fe80::1%2", "fe80::1%3"]
    assert open_doors._targets(listener(1, addresses=("fe80::9",)), zones=zones) == []
    assert open_doors._targets(listener(1, addresses=("2001:db8::22",)), zones=zones) == ["2001:db8::22"]
    assert open_doors._targets(listener(1, addresses=("169.254.1.1",)), zones=zones) == ["169.254.1.1"]
    lab = process(args=["jupyter-lab"])
    asked = []

    def jupyter(host, port, base):
        asked.append(host)
        return "open" if host == "fe80::1%3" else "no_answer"
    monkeypatch.setattr(open_doors, "link_local_interfaces", lambda: zones)
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=dict(jupyter=jupyter),
                              found=[listener(8888, lab, addresses=("fe80::1",))])
    assert asked == ["fe80::1%2", "fe80::1%3"], "each interface that has the address is asked"
    [finding] = result["findings"]
    assert finding["port"] == 8888 and finding["evidence"]["addresses"] == ["[fe80::1]:8888"]
    assert result["gaps"] == []
    # Each interface can hold its own service on the port: a guarded one in one zone doesn't hide an open one.
    for in_2, in_3, outcome in (("closed", "open", "open"), ("open", "closed", "open"), ("closed", "no_answer", "closed"),
                                ("no_answer", "closed", "closed"), ("no_answer", "no_answer", None)):
        asked.clear()
        given = {"fe80::1%2": in_2, "fe80::1%3": in_3}

        def zoned(host, port, base):
            asked.append(host)
            return given[host]
        result = open_doors.check(allowed_file=tmp_path / "none.json", questions=dict(jupyter=zoned),
                                  found=[listener(8888, lab, addresses=("fe80::1",))])
        assert asked == ["fe80::1%2", "fe80::1%3"], (in_2, in_3)
        assert [f["port"] for f in result["findings"]] == ([8888] if outcome == "open" else []), (in_2, in_3)
        assert ("jupyter:8888" in result["closed"]) == (outcome == "closed"), (in_2, in_3)
    monkeypatch.setattr(open_doors, "link_local_interfaces", lambda: {})
    asked.clear()
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=dict(jupyter=jupyter),
                              found=[listener(8888, lab, addresses=("fe80::1",))])
    assert asked == [] and result["findings"] == []
    assert [gap for gap in result["gaps"] if "8888" in gap and "fe80::1" in gap and "not asked" in gap]


def test_a_zone_is_used_to_connect_and_kept_out_of_the_name_given_to_the_server(tmp_path, monkeypatch):
    """The connection goes to fe80::1%2; the Host header and the TLS server name are the address alone."""
    requests, connected, names = [], [], []
    real_connect, real_get_once = socket.create_connection, open_doors._get_once

    def connect(address, *rest, **options):
        connected.append(address)
        return real_connect(("127.0.0.1", address[1]), *rest, **options)

    def get_once(connection, *args):
        names.append((type(connection).__name__, connection.host))
        return real_get_once(connection, *args)
    monkeypatch.setattr(socket, "create_connection", connect)
    monkeypatch.setattr(open_doors, "_get_once", get_once)

    def docker(connection):
        request = b""
        while b"\r\n\r\n" not in request:
            request += connection.recv(4096)
        requests.append(request)
        body = json.dumps({"ApiVersion": "1.47", "Version": "27.0"}).encode()
        connection.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " + str(len(body)).encode()
                           + b"\r\n\r\n" + body)
    with raw_service(docker) as port:
        assert open_doors.ask_docker("fe80::1%2", port) == "open"
    assert connected == [("fe80::1%2", port)] and names == [("HTTPConnection", "fe80::1")]
    assert f"Host: [fe80::1]:{port}\r\n".encode() in requests[0]
    connected.clear()
    names.clear()
    with go_like_tls_docker(tmp_path, client_certificate=False) as port:
        assert open_doors.ask_docker("fe80::1%2", port) == "open"
    assert connected == [("fe80::1%2", port)] * 2
    assert names == [("HTTPConnection", "fe80::1"), ("HTTPSConnection", "fe80::1")]
    connected.clear()
    with raw_service(redis(b"+PONG\r\n")) as port:
        assert open_doors.ask_redis("fe80::1%2", port) == "open"
    assert connected == [("fe80::1%2", port)]


def test_an_open_door_on_a_link_local_address_is_found_live(tmp_path):
    """A stand-in notebook server bound to this machine's own link-local address, which needs its interface."""
    zones = open_doors.link_local_interfaces()
    if not zones or not socket.has_ipv6:
        pytest.skip("this machine has no IPv6 link-local address")
    address, [index, *_] = next(iter(zones.items()))
    server = socket.socket(socket.AF_INET6)
    try:
        server.bind((address, 0, 0, int(index)))
    except OSError as exc:
        server.close()
        pytest.skip(f"cannot listen on {address}%{index}: {exc}")
    server.listen(4)
    server.settimeout(0.2)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                connection, _ = server.accept()
            except OSError:
                continue
            with connection:
                connection.settimeout(3)
                try:
                    connection.recv(4096)
                    connection.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n[]")
                except OSError:
                    pass
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        port = server.getsockname()[1]
        lab = process(args=["jupyter-lab"])
        result = open_doors.check(allowed_file=tmp_path / "none.json", found=[listener(port, lab, addresses=(address,))])
        [finding] = result["findings"]
        assert finding["port"] == port and finding["rule_id"] == "OPEN_CODE_RUNNER" and result["gaps"] == []
    finally:
        stop.set()
        thread.join(2)
        server.close()


def test_redis_in_protected_mode_answers_loopback_but_is_not_open_to_the_network(tmp_path):
    """Protected mode answers PING from loopback and refuses everyone else; the network's answer is what counts.

    Two explicit listeners share a port and answer by who asks, as Redis does. Bind the network listener to the first
    local IPv4 address, which is the address the check selects for a wildcard listener. It can be a Docker bridge
    rather than the default route's address. Keep the loopback control without listening on every interface.
    """
    network_host = next(iter(open_doors.local_addresses()[4]), None)
    if network_host is None:
        pytest.skip("this machine has no network address")

    def protected_mode(connection):
        connection.recv(64)
        from_loopback = ipaddress.ip_address(connection.getpeername()[0]).is_loopback
        connection.sendall(b"+PONG\r\n" if from_loopback else b"-DENIED Redis is running in protected mode\r\n")
    with raw_service(protected_mode) as port, raw_service(protected_mode, network_host, port):
        assert open_doors.ask_redis("127.0.0.1", port) == "open", "asked on loopback, it would be reported open"
        assert open_doors.ask_redis(network_host, port) == "closed", "the network path must answer with refusal"
        redis_server = process("/usr/bin/redis-server", "redis-server", uid=999)
        result = open_doors.check(allowed_file=tmp_path / "none.json", found=[listener(port, redis_server)])
        assert result["findings"] == [] and result["closed"] == [f"redis:{port}"]
        assert not any("asked on loopback" in gap for gap in result["gaps"])


@pytest.mark.parametrize("port, settings, rule", [
    # TLS checks a client certificate by default: a login, whatever auth_tcp says for the TCP port.
    (16514, 'listen_tcp = 0\nlisten_tls = 1\nauth_tcp = "none"\n', None),
    (16514, 'tls_no_verify_certificate = 1\n', "OPEN_CODE_RUNNER"),           # no certificate check, auth_tls none
    (16514, 'tls_no_verify_certificate = 1\nauth_tls = "sasl"\n', None),
    (16600, 'tcp_port = "16600"\nauth_tcp = "none"\n', "OPEN_CODE_RUNNER"),  # its TCP port, moved
    (16600, 'auth_tcp = "none"\n', "REMOTE_CONTROL_UNVERIFIED"),              # a port its settings don't place
    (16509, 'tcp_port = "16600"\nauth_tcp = "none"\n', "REMOTE_CONTROL_UNVERIFIED"),
])
def test_libvirt_is_judged_by_the_transport_of_its_port(tmp_path, port, settings, rule):
    (tmp_path / "etc/libvirt").mkdir(parents=True)
    (tmp_path / "etc/libvirt/libvirtd.conf").write_text(settings)
    libvirtd = process("/usr/sbin/libvirtd", "libvirtd", uid=0)
    result = open_doors.check(str(tmp_path), allowed_file=tmp_path / "none.json", questions=answers()[0],
                              found=[listener(port, libvirtd)])
    assert [f["rule_id"] for f in result["findings"]] == ([rule] if rule else [])
    assert (f"libvirt:{port}" in result["closed"]) == (rule is None)


@pytest.mark.parametrize("port, settings, rule", [
    # The first time a setting is given is the one libvirt uses (virConfGetValue looks from the top).
    (16509, 'auth_tcp = "none"\nauth_tcp = "sasl"\n', "OPEN_CODE_RUNNER"),
    (16509, 'auth_tcp = "sasl"\nauth_tcp = "none"\n', None),
    # `;` ends a statement as a line end does.
    (16509, 'listen_tcp = 1; auth_tcp = "none"\n', "OPEN_CODE_RUNNER"),
    # A string may be in single or triple quotes.
    (16509, "auth_tcp = 'none'\n", "OPEN_CODE_RUNNER"),
    (16509, 'auth_tcp = """none"""\n', "OPEN_CODE_RUNNER"),
    (16509, 'auth_tcp = "none" # no login on the LAN\r\n', "OPEN_CODE_RUNNER"),
    # A number may have a `+`: 1, no certificate check.
    (16514, 'tls_no_verify_certificate = +1\n', "OPEN_CODE_RUNNER"),
    (16514, 'tls_no_verify_certificate = 01\nauth_tls = "none"\n', "OPEN_CODE_RUNNER"),
    # Inside a triple-quoted string, a line is only text.
    (16509, 'unix_sock_group = """\nauth_tcp = "none"\n"""\n', None),
    # A file libvirt refuses, so no daemon starts with it, says nothing about this one.
    (16509, 'auth_tcp = "sasl" x\n', "REMOTE_CONTROL_UNVERIFIED"),          # a statement without a separator
    (16509, 'auth_tcp = "Sasl"\n', "REMOTE_CONTROL_UNVERIFIED"),            # a login libvirt doesn't know
    (16509, 'auth_tcp = " sasl"\n', "REMOTE_CONTROL_UNVERIFIED"),
    (16509, 'tcp_port = 16509\nauth_tcp = "sasl"\n', "REMOTE_CONTROL_UNVERIFIED"),   # a port must be a string
    (16514, 'tls_no_verify_certificate = -0\n', "REMOTE_CONTROL_UNVERIFIED"),         # a yes or no can't be signed
    (16514, 'tls_no_verify_certificate = 2\n', "REMOTE_CONTROL_UNVERIFIED"),
    (16509, 'auth_tcp = "sasl\nauth_tcp = "none"\n', "REMOTE_CONTROL_UNVERIFIED"),   # a string ends on its line
])
def test_libvirt_settings_are_read_as_libvirt_reads_them(tmp_path, port, settings, rule):
    (tmp_path / "etc/libvirt").mkdir(parents=True)
    (tmp_path / "etc/libvirt/libvirtd.conf").write_text(settings)
    libvirtd = process("/usr/sbin/libvirtd", "libvirtd", uid=0)
    result = open_doors.check(str(tmp_path), allowed_file=tmp_path / "none.json", questions=answers()[0],
                              found=[listener(port, libvirtd)])
    assert [f["rule_id"] for f in result["findings"]] == ([rule] if rule else [])


def test_a_settings_file_libvirt_refuses_does_not_agree_with_the_other(tmp_path):
    """A socket systemd holds is judged by both of the system's files; one libvirt would refuse says nothing, so the
    other's login can't stand for both."""
    (tmp_path / "etc/libvirt").mkdir(parents=True)
    (tmp_path / "etc/libvirt/libvirtd.conf").write_text('auth_tcp = "sasl" ; ; \n')
    (tmp_path / "etc/libvirt/virtproxyd.conf").write_text('auth_tcp = "sasl"\n')
    assert open_doors.libvirt_login(str(tmp_path)) is None
    (tmp_path / "etc/libvirt/libvirtd.conf").write_text('auth_tcp = "sasl" ;\n')
    assert open_doors.libvirt_login(str(tmp_path)) == "set"
    (tmp_path / "etc/libvirt/libvirtd.conf").unlink()
    assert open_doors.libvirt_login(str(tmp_path)) == "set", "a file that isn't there is not counted, as before"


@pytest.mark.parametrize("settings, rule", [
    ('tls_no_verify_certificate = 1\nauth_tls = "none"\n', "OPEN_CODE_RUNNER"),   # no certificate check, no login
    ('', None),                                                                   # a client certificate is checked
])
def test_a_libvirt_tls_socket_held_by_systemd_is_judged_from_both_settings_files(tmp_path, settings, rule):
    """Before the daemon starts, systemd holds its TLS socket: only the port says it is libvirt's."""
    systemd = process("/usr/lib/systemd/systemd", "systemd", uid=0, pid=1)
    assert open_doors.recognise(listener(16514, systemd)) == [("libvirt", "port")]
    assert open_doors.recognise(listener(16514)) == [("libvirt", "port")], "an owner hidden from an unprivileged scan"
    (tmp_path / "etc/libvirt").mkdir(parents=True)
    for name in ("libvirtd.conf", "virtproxyd.conf"):
        (tmp_path / "etc/libvirt" / name).write_text(settings)
    for holders in ((systemd,), ()):
        result = open_doors.check(str(tmp_path), allowed_file=tmp_path / "none.json", questions=answers()[0],
                                  found=[listener(16514, *holders)])
        assert [f["rule_id"] for f in result["findings"]] == ([rule] if rule else [])
        assert ("libvirt:16514" in result["closed"]) == (rule is None)


@pytest.mark.parametrize("said, settings, rule, note", [
    ("open", 'auth_tcp = "sasl"\n', "OPEN_CODE_RUNNER", "answered without a login"),   # its answer, not its file
    ("closed", 'auth_tcp = "none"\n', None, None),
    ("no_answer", 'auth_tcp = "none"\n', "OPEN_CODE_RUNNER", "its settings take connections with no login"),
    ("no_answer", "", "REMOTE_CONTROL_UNVERIFIED", None),
])
def test_libvirt_is_asked_which_login_it_takes_before_its_settings_are_read(tmp_path, said, settings, rule, note):
    (tmp_path / "var/snap/hv/common/etc/libvirt").mkdir(parents=True)
    (tmp_path / "var/snap/hv/common/etc/libvirt/libvirtd.conf").write_text(settings)
    libvirtd = process("/snap/hv/104/usr/sbin/libvirtd", "libvirtd", uid=0)
    questions, asked = answers(libvirt=said)
    result = open_doors.check(str(tmp_path), allowed_file=tmp_path / "none.json", questions=questions,
                              found=[listener(16509, libvirtd)])
    assert [f["rule_id"] for f in result["findings"]] == ([rule] if rule else [])
    assert (result["closed"] == ["libvirt:16509"]) == (rule is None)
    assert [(a[0], a[2]) for a in asked] == [("libvirt", 16509)] and result["asked"] == 1
    if note:
        assert result["findings"][0]["detail"].endswith(note)


@pytest.mark.parametrize("port, settings, asked_ports", [
    (16514, "", []),                                         # its TLS port: plain words would only break TLS there
    (16600, 'tls_port = "16600"\n', []),                     # its TLS port, moved
    (16514, 'tls_port = "16600"\n', [16514]),                # no longer its TLS port
])
def test_libvirt_is_not_asked_on_its_tls_port(tmp_path, port, settings, asked_ports):
    (tmp_path / "etc/libvirt").mkdir(parents=True)
    (tmp_path / "etc/libvirt/libvirtd.conf").write_text(settings)
    questions, asked = answers(libvirt="open")
    open_doors.check(str(tmp_path), allowed_file=tmp_path / "none.json", questions=questions,
                     found=[listener(port, process("/usr/sbin/libvirtd", "libvirtd", uid=0))])
    assert [a[2] for a in asked] == asked_ports


def test_libvirt_is_judged_from_its_settings_when_the_questions_are_spent(tmp_path, monkeypatch):
    monkeypatch.setattr(open_doors, "MAX_PROBES", 0)
    (tmp_path / "etc/libvirt").mkdir(parents=True)
    (tmp_path / "etc/libvirt/libvirtd.conf").write_text('auth_tcp = "none"\n')
    questions, asked = answers(libvirt="closed")
    result = open_doors.check(str(tmp_path), allowed_file=tmp_path / "none.json", questions=questions,
                              found=[listener(16509, process("/usr/sbin/libvirtd", "libvirtd", uid=0))])
    assert asked == [] and [f["rule_id"] for f in result["findings"]] == ["OPEN_CODE_RUNNER"]


SNAP_LIBVIRTD = "/snap/openstack-hypervisor/104/usr/sbin/libvirtd"


@pytest.mark.parametrize("program, args, expected", [
    ("/usr/sbin/libvirtd", [], ("etc/libvirt/libvirtd.conf", True)),
    (SNAP_LIBVIRTD, [SNAP_LIBVIRTD, "--pid", "/var/snap/openstack-hypervisor/104/libvirt.pid", "--listen"],
     ("var/snap/openstack-hypervisor/common/etc/libvirt/libvirtd.conf", False)),
    ("/snap/hv_2/9/usr/sbin/libvirtd", [], ("var/snap/hv_2/common/etc/libvirt/libvirtd.conf", False)),  # instance
    ("/usr/sbin/libvirtd", ["libvirtd", "-f", "/srv/l.conf"], ("srv/l.conf", True)),
    ("/usr/sbin/libvirtd", ["libvirtd", "-f/srv/l.conf"], ("srv/l.conf", True)),
    ("/usr/sbin/libvirtd", ["libvirtd", "--config", "/srv/l.conf", "--listen"], ("srv/l.conf", True)),
    ("/usr/sbin/libvirtd", ["libvirtd", "--config=/srv/l.conf"], ("srv/l.conf", True)),
    (SNAP_LIBVIRTD, [SNAP_LIBVIRTD, "--config=/srv/l.conf"], ("srv/l.conf", False)),
    ("/usr/sbin/libvirtd", ["libvirtd", "--config", "l.conf"], (None, True)),         # relative: not placed
    ("/usr/sbin/libvirtd", ["libvirtd", "-f"], (None, True)),
    ("/usr/sbin/libvirtd", ["libvirtd", "--", "-f", "/srv/l.conf"], ("etc/libvirt/libvirtd.conf", True)),
    ("/usr/sbin/libvirtd", ["-f", "/srv/l.conf"], ("etc/libvirt/libvirtd.conf", True)),  # the program's own name
    ("/home/u/snap/x/usr/sbin/libvirtd", [], ("etc/libvirt/libvirtd.conf", True)),   # not the snaps folder
    # As libvirtd's getopt_long reads them: the last file given wins, and other options' values are not files.
    ("/usr/sbin/libvirtd", ["libvirtd", "-f", "/srv/a.conf", "--config=/srv/b.conf"], ("srv/b.conf", True)),
    ("/usr/sbin/libvirtd", ["libvirtd", "--config", "/srv/a.conf", "-f/srv/b.conf"], ("srv/b.conf", True)),
    ("/usr/sbin/libvirtd", ["libvirtd", "-f", "/srv/a.conf", "-f", "l.conf"], (None, True)),   # last: relative
    ("/usr/sbin/libvirtd", ["libvirtd", "-lf", "/srv/l.conf"], ("srv/l.conf", True)),          # joined short options
    ("/usr/sbin/libvirtd", ["libvirtd", "-vdf/srv/l.conf"], ("srv/l.conf", True)),
    ("/usr/sbin/libvirtd", ["libvirtd", "-p", "-f/srv/l.conf"], ("etc/libvirt/libvirtd.conf", True)),  # a PID file
    ("/usr/sbin/libvirtd", ["libvirtd", "-pf", "/srv/l.conf"], ("etc/libvirt/libvirtd.conf", True)),   # PID file "f"
    ("/usr/sbin/libvirtd", ["libvirtd", "--pid-file", "--config=/srv/l.conf"], ("etc/libvirt/libvirtd.conf", True)),
    ("/usr/sbin/libvirtd", ["libvirtd", "-t", "30", "-f", "/srv/l.conf"], ("srv/l.conf", True)),
    ("/usr/sbin/libvirtd", ["libvirtd", "--timeout=30", "--config", "/srv/l.conf"], ("srv/l.conf", True)),
    ("/usr/sbin/libvirtd", ["libvirtd", "--conf=/srv/l.conf"], ("srv/l.conf", True)),          # abbreviated
    ("/usr/sbin/libvirtd", ["libvirtd", "--c", "/srv/l.conf"], ("srv/l.conf", True)),
    ("/usr/sbin/libvirtd", ["libvirtd", "--v", "/srv/l.conf"], ("etc/libvirt/libvirtd.conf", True)),  # ambiguous
    ("/usr/sbin/libvirtd", ["libvirtd", "--configs=/srv/l.conf"], ("etc/libvirt/libvirtd.conf", True)),
    ("/usr/sbin/libvirtd", ["libvirtd", "extra", "-f", "/srv/l.conf"], ("srv/l.conf", True)),  # not an option, passed
])
def test_a_libvirt_daemon_reads_the_settings_it_was_given_or_its_snaps_own(program, args, expected):
    holder = process(program, "libvirtd", args, uid=0)
    assert open_doors._libvirt_settings_file("libvirtd", holder) == expected


@pytest.mark.parametrize("settings, rule", [
    # A snap builds its own libvirt, some without SASL: then no auth_tcp means no login, so it can't be assumed.
    ('listen_tls = 0\nlisten_tcp = 1\ntcp_port = "16509"\n', "REMOTE_CONTROL_UNVERIFIED"),
    ('listen_tcp = 1\nauth_tcp = "none"\n', "OPEN_CODE_RUNNER"),
    ('listen_tcp = 1\nauth_tcp = "sasl"\n', None),
    (None, "REMOTE_CONTROL_UNVERIFIED"),
])
def test_a_snaps_libvirt_is_judged_from_its_snaps_settings(tmp_path, settings, rule):
    (tmp_path / "etc/libvirt").mkdir(parents=True)
    # The system's file is not the snap's: its login must not hide the snap's.
    (tmp_path / "etc/libvirt/libvirtd.conf").write_text('auth_tcp = "sasl"\n')
    if settings is not None:
        (tmp_path / "var/snap/openstack-hypervisor/common/etc/libvirt").mkdir(parents=True)
        (tmp_path / "var/snap/openstack-hypervisor/common/etc/libvirt/libvirtd.conf").write_text(settings)
    holder = process(SNAP_LIBVIRTD, "libvirtd", [SNAP_LIBVIRTD, "--listen"], uid=0)
    result = open_doors.check(str(tmp_path), allowed_file=tmp_path / "none.json", questions=answers()[0],
                              found=[listener(16509, holder)])
    assert [f["rule_id"] for f in result["findings"]] == ([rule] if rule else [])
    assert (result["closed"] == ["libvirt:16509"]) == (rule is None)


def test_libvirt_given_a_settings_file_is_judged_from_it(tmp_path):
    (tmp_path / "etc/libvirt").mkdir(parents=True)
    (tmp_path / "etc/libvirt/libvirtd.conf").write_text('auth_tcp = "sasl"\n')
    (tmp_path / "srv").mkdir()
    (tmp_path / "srv/l.conf").write_text('auth_tcp = "none"\n')
    holder = process("/usr/sbin/libvirtd", "libvirtd", ["libvirtd", "-f", "/srv/l.conf"], uid=0)
    assert open_doors.libvirt_login(str(tmp_path), "libvirtd", 16509, holder) == "none"
    assert open_doors.libvirt_login(str(tmp_path), "libvirtd", 16509) == "set", "the system's file, with no holder"
    relative = process("/usr/sbin/libvirtd", "libvirtd", ["libvirtd", "-f", "srv/l.conf"], uid=0)
    assert open_doors.libvirt_login(str(tmp_path), "libvirtd", 16509, relative) is None


def test_a_docker_api_on_its_tls_port_with_its_owner_hidden_is_asked(tmp_path):
    """2376 is the Docker API's TLS port: with no owner seen, only the port says what it is, and TLS alone is no login."""
    assert open_doors.recognise(listener(2376)) == [("docker", "port")]
    assert open_doors.recognise(listener(2375)) == [("docker", "port")]
    questions, asked = answers(docker="open")
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=questions, found=[listener(2376)])
    assert [a[0] for a in asked] == ["docker"] and [a[2] for a in asked] == [2376]
    [finding] = result["findings"]
    assert finding["rule_id"] == "OPEN_CODE_RUNNER" and finding["service"] == "docker" and finding["port"] == 2376


def test_each_address_family_of_a_port_is_its_own_door():
    ip = ipaddress.ip_address
    sockets = {1: (ip("0.0.0.0"), 8888), 2: (ip("::"), 8888), 3: (ip("127.0.0.1"), 8888), 4: (ip("::1"), 8888),
               5: (ip("::ffff:127.0.0.1"), 8888), 6: (ip("192.168.86.22"), 8888), 7: (ip("127.0.0.2"), 8888)}
    holders = {1: [100], 2: [200], 3: [300], 4: [400], 5: [300], 7: [500]}
    doors = {(endpoint, tuple(map(str, addresses)), tuple(pids))
             for _, endpoint, addresses, pids in open_doors.group_doors(sockets, holders)}
    assert doors == {
        ("any", ("0.0.0.0",), (100,)),                                 # an IPv4 server on every address
        ("any", ("::",), (200,)),                                      # a separate IPv6-only one
        ("127.0.0.1", ("127.0.0.1", str(ip("::ffff:127.0.0.1"))), (300,)),  # IPv4 loopback, also as mapped
        ("::1", ("::1",), (400,)),
        ("127.0.0.2", ("127.0.0.2",), (500,)),                         # another loopback address: another door
        ("192.168.86.22", ("192.168.86.22",), ()),
    }


def test_a_guarded_ipv4_server_does_not_hide_an_open_ipv6_one(tmp_path, monkeypatch):
    monkeypatch.setattr(open_doors, "local_addresses", lambda: {4: ["192.168.86.22"], 6: ["2001:db8::22"]})
    asked = []

    def jupyter(host, port, base):
        asked.append(host)
        return "open" if ":" in host else "closed"
    found = [listener(8888, process(args=["jupyter-lab"], pid=100), addresses=("0.0.0.0",)),
             listener(8888, process(args=["jupyter-lab"], pid=200), addresses=("::",))]
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=dict(jupyter=jupyter), found=found)
    assert asked == ["192.168.86.22", "2001:db8::22"], "each family is asked on its own address"
    [finding] = result["findings"]
    assert finding["evidence"]["addresses"] == ["[::]:8888"] and "jupyter:8888" in result["closed"]


def test_one_program_open_on_both_families_is_one_finding(tmp_path, monkeypatch):
    monkeypatch.setattr(open_doors, "local_addresses", lambda: {4: ["192.168.86.22"], 6: ["2001:db8::22"]})
    lab = process(args=["jupyter-lab"], pid=100)
    questions, asked = answers(jupyter="open")
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=questions,
                              found=[listener(8888, lab, addresses=("0.0.0.0",)), listener(8888, lab, addresses=("::",))])
    assert len(asked) == 2
    [finding] = result["findings"]
    assert finding["evidence"]["addresses"] == ["0.0.0.0:8888", "[::]:8888"] and "[::]:8888" in finding["detail"]
    allow = tmp_path / "doors.json"
    open_doors.allow("jupyter:8888", allow)
    kept = open_doors.check(allowed_file=allow, questions=answers(jupyter="open")[0],
                            found=[listener(8888, lab, addresses=("0.0.0.0",)), listener(8888, lab, addresses=("::",))])
    assert kept["findings"] == [] and len(kept["allowed"]) == 1 and "[::]:8888" in kept["allowed"][0]["detail"]


def test_a_guarded_server_on_127_0_0_1_does_not_hide_an_open_one_on_127_0_0_2(tmp_path):
    asked = []

    def jupyter(host, port, base):
        asked.append(host)
        return "open" if host == "127.0.0.2" else "closed"
    found = [listener(8888, process(args=["jupyter-lab"], uid=0, pid=100), scope="loopback", addresses=("127.0.0.1",)),
             listener(8888, process(args=["jupyter-lab"], uid=0, pid=200), scope="loopback", addresses=("127.0.0.2",))]
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=dict(jupyter=jupyter), found=found)
    assert asked == ["127.0.0.1", "127.0.0.2"], "each loopback address is asked on its own"
    [finding] = result["findings"]
    assert finding["rule_id"] == "ROOT_CODE_RUNNER_LOCAL" and finding["subject"] == "listener:tcp:127.0.0.2:8888"
    assert "jupyter:8888" in result["closed"]


def test_a_question_that_fails_is_a_gap_and_the_rest_are_still_asked(tmp_path):
    def jupyter(host, port, base):
        if port == 8888:
            raise RuntimeError("a service answered something unforeseen")
        return "open"
    found = [listener(8888, process(args=["jupyter-lab"], pid=100)), listener(8889, process(args=["jupyter-lab"], pid=200))]
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=dict(jupyter=jupyter), found=found)
    assert [f["port"] for f in result["findings"]] == [8889]
    assert any("8888" in gap and "jupyter" in gap and "RuntimeError" in gap for gap in result["gaps"])


def test_a_port_is_one_door_per_endpoint():
    ip = ipaddress.ip_address
    assert [open_doors._endpoint(ip(a)) for a in ("127.0.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0", "::",
                                                     "192.168.86.22", "::ffff:192.168.86.22", "fd00::5")] == \
        ["127.0.0.1", "::1", "127.0.0.1", "any", "any", "192.168.86.22", "192.168.86.22", "fd00::5"]
    assert open_doors._subject(listener(8888, scope="loopback", addresses=("127.0.0.1",))) == "listener:tcp:8888"
    assert open_doors._subject(listener(8888, scope="loopback", addresses=("::1",))) == "listener:tcp:8888"
    assert open_doors._subject(listener(8888, scope="loopback", addresses=("127.0.0.2",))) == \
        "listener:tcp:127.0.0.2:8888"
    assert open_doors._subject(listener(8888, addresses=("0.0.0.0", "::"))) == "listener:tcp:8888"
    assert open_doors._subject(listener(8888, addresses=("192.168.86.22",))) == "listener:tcp:192.168.86.22:8888"
    assert open_doors._subject(listener(8888, addresses=("fd00::5",))) == "listener:tcp:[fd00::5]:8888"


def test_an_allowed_door_is_listed_but_not_a_finding(tmp_path):
    allowed = tmp_path / "doors.json"
    record = open_doors.allow("ollama:11434", allowed)
    assert record["allowed"] == ["ollama:11434"] and (allowed.stat().st_mode & 0o777) == 0o600
    questions, _ = answers(ollama="open", redis="open")
    result = open_doors.check(allowed_file=allowed, questions=questions, found=[listener(11434), listener(6379)])
    assert [f["service"] for f in result["findings"]] == ["redis"]
    assert [a["key"] for a in result["allowed"]] == ["ollama:11434"]


def test_allow_refuses_what_is_not_a_door_and_a_file_others_can_change(tmp_path):
    with pytest.raises(open_doors.DoorsError):
        open_doors.allow("telnet:23", tmp_path / "doors.json")
    with pytest.raises(open_doors.DoorsError):
        open_doors.allow("ollama:99999", tmp_path / "doors.json")
    # str.isdigit() takes these: int() refused the first with a ValueError, not a DoorsError, and read the second
    # (Arabic-Indic digits) as 11434, a port `doors check` never names that way.
    for door in ("ollama:11434\u00b2", "ollama:\u0661\u0661\u0664\u0663\u0664"):
        with pytest.raises(open_doors.DoorsError):
            open_doors.allow(door, tmp_path / "doors.json")
    assert not (tmp_path / "doors.json").exists()
    shared = tmp_path / "shared.json"
    shared.write_text(json.dumps(dict(schema=open_doors.ALLOW_SCHEMA, allowed=["redis:6379"])))
    os.chmod(shared, 0o666)
    questions, _ = answers(redis="open")
    result = open_doors.check(allowed_file=shared, questions=questions, found=[listener(6379)])
    assert [f["service"] for f in result["findings"]] == ["redis"], "an untrusted allow file allows nothing"
    assert any("another account" in gap for gap in result["gaps"])


def test_only_so_many_questions_are_asked(tmp_path, monkeypatch):
    monkeypatch.setattr(open_doors, "MAX_PROBES", 2)
    questions, asked = answers()
    result = open_doors.check(allowed_file=tmp_path / "none.json", questions=questions,
                              found=[listener(6379), listener(6379), listener(6379), listener(6379)])
    assert len(asked) == 2 and any("first 2" in gap for gap in result["gaps"])
    # One listener that may be three services is asked no more than the limit either.
    many = process("/usr/bin/redis-server", "redis-server", ["redis-server", "--inspect=1"])
    questions, asked = answers()
    open_doors.check(allowed_file=tmp_path / "none.json", questions=questions, found=[listener(8888, many)])
    assert [a[0] for a in asked] == ["redis", "debugger"]


# ------------------------------------------------------------------ the machine's own listeners, live

def test_this_machines_listeners_are_found_with_their_programs():
    with socket.socket() as wide, socket.socket() as near:
        wide.bind(("0.0.0.0", 0))
        wide.listen(1)
        near.bind(("127.0.0.1", 0))
        near.listen(1)
        found, _ = open_doors.listeners()
        by_port = {item["port"]: item for item in found}
        wide_port, near_port = wide.getsockname()[1], near.getsockname()[1]
        assert by_port[wide_port]["scope"] == "network" and by_port[near_port]["scope"] == "loopback"
        mine = [p for p in by_port[wide_port]["processes"] if p["pid"] == os.getpid()]
        assert mine and mine[0]["program"] == os.path.realpath(sys.executable) and mine[0]["uid"] == os.geteuid()


def test_an_open_notebook_server_listening_on_every_address_is_found_live(tmp_path):
    """A stand-in notebook server, started as one is (a program named jupyter-lab), with no token, on 0.0.0.0."""
    program = tmp_path / "bin" / "jupyter-lab"
    program.parent.mkdir()
    program.write_text(
        "import http.server, json, sys\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        body = json.dumps([] if self.path == '/nb/api/kernels' else {}).encode()\n"
        "        self.send_response(200 if self.path == '/nb/api/kernels' else 404)\n"
        "        self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)\n"
        "    def log_message(self, *a): pass\n"
        "s = http.server.HTTPServer(('0.0.0.0', 0), H)\n"
        "print(s.server_address[1], flush=True)\n"
        "s.serve_forever()\n")
    server = subprocess.Popen([sys.executable, str(program), "--ServerApp.base_url=nb", "--ServerApp.token="],
                              stdout=subprocess.PIPE, text=True)
    try:
        port = int(server.stdout.readline())
        deadline = time.monotonic() + 10
        while True:
            result = open_doors.check(allowed_file=tmp_path / "none.json")
            mine = [f for f in result["findings"] if f["port"] == port]
            if mine or time.monotonic() > deadline:
                break
            time.sleep(0.2)
        [finding] = mine
        assert finding["rule_id"] == "OPEN_CODE_RUNNER" and finding["service"] == "jupyter"
        assert finding["evidence"]["program"] == os.path.realpath(sys.executable)
        assert "--ServerApp" not in json.dumps(result) and str(program) not in json.dumps(result)
    finally:
        server.terminate()
        server.wait(10)


def _network_address():
    """This machine's own address toward the network (no packet is sent), or None."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 9))
            address = probe.getsockname()[0]
        except OSError:
            return None
    return None if ipaddress.ip_address(address).is_loopback or address == "0.0.0.0" else address


def _notebook_stand_in(tmp_path):
    """A stand-in notebook server program, named as one is: `jupyter-lab HOST PORT STATUS` (STATUS 200 is open)."""
    program = tmp_path / "bin" / "jupyter-lab"
    program.parent.mkdir()
    program.write_text(
        "import http.server, json, sys\n"
        "host, port, status = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        body = json.dumps([] if status == 200 else {'message': 'Forbidden'}).encode()\n"
        "        self.send_response(status if self.path == '/api/kernels' else 404)\n"
        "        self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)\n"
        "    def log_message(self, *a): pass\n"
        "s = http.server.HTTPServer((host, port), H)\n"
        "print(s.server_address[1], flush=True)\n"
        "s.serve_forever()\n")
    return program


@pytest.mark.skipif(os.geteuid() != 0, reason="a loopback door is reported only when run as root")
def test_a_guarded_server_on_127_0_0_1_does_not_hide_an_open_one_on_127_0_0_2_live(tmp_path):
    program = _notebook_stand_in(tmp_path)
    servers = []
    try:
        servers.append(subprocess.Popen([sys.executable, str(program), "127.0.0.1", "0", "403"],
                                        stdout=subprocess.PIPE, text=True))
        port = int(servers[0].stdout.readline())
        try:
            servers.append(subprocess.Popen([sys.executable, str(program), "127.0.0.2", str(port), "200"],
                                            stdout=subprocess.PIPE, text=True))
            assert int(servers[1].stdout.readline()) == port
        except ValueError:
            pytest.skip("127.0.0.2 could not be listened on")
        deadline = time.monotonic() + 10
        while True:
            result = open_doors.check(allowed_file=tmp_path / "none.json")
            mine = [f for f in result["findings"] if f["port"] == port]
            if mine or time.monotonic() > deadline:
                break
            time.sleep(0.2)
        [finding] = mine
        assert finding["rule_id"] == "ROOT_CODE_RUNNER_LOCAL"
        assert finding["evidence"]["addresses"] == [f"127.0.0.2:{port}"]
        assert finding["subject"] == f"listener:tcp:127.0.0.2:{port}"
        assert f"jupyter:{port}" in result["closed"], "the guarded one on 127.0.0.1 was asked too"
    finally:
        for server in servers:
            server.terminate()
            server.wait(10)


def test_a_guarded_loopback_server_does_not_hide_an_open_one_on_the_network_address(tmp_path):
    """Two stand-in notebook servers on one port: a guarded one on loopback, an open one on the network address."""
    network = _network_address()
    if network is None:
        pytest.skip("this machine has no network address")
    program = _notebook_stand_in(tmp_path)
    servers = []
    try:
        servers.append(subprocess.Popen([sys.executable, str(program), "127.0.0.1", "0", "403"],
                                        stdout=subprocess.PIPE, text=True))
        port = int(servers[0].stdout.readline())
        try:
            servers.append(subprocess.Popen([sys.executable, str(program), network, str(port), "200"],
                                            stdout=subprocess.PIPE, text=True))
            assert int(servers[1].stdout.readline()) == port
        except ValueError:
            pytest.skip("the network address could not be listened on")
        deadline = time.monotonic() + 10
        while True:
            result = open_doors.check(allowed_file=tmp_path / "none.json")
            mine = [f for f in result["findings"] if f["port"] == port]
            if mine or time.monotonic() > deadline:
                break
            time.sleep(0.2)
        [finding] = mine
        assert finding["rule_id"] == "OPEN_CODE_RUNNER" and finding["evidence"]["addresses"] == [f"{network}:{port}"]
        assert finding["subject"] == f"listener:tcp:{network}:{port}"
        if os.geteuid() == 0:
            assert f"jupyter:{port}" in result["closed"], "the root-run loopback one was asked too, and is guarded"
    finally:
        for server in servers:
            server.terminate()
            server.wait(10)


def run(argv):
    from megalodon import cli
    try:
        cli.entry(argv)
    except SystemExit as exit_:
        return exit_.code
    return None


def test_the_command_prints_the_report_and_exits_1_on_findings(monkeypatch, capsys, tmp_path):
    found = dict(findings=[dict(rule_id="OPEN_CODE_RUNNER", severity="CRITICAL", techniques=["T1190"],
                                detail="jupyter on port 8888", service="jupyter", port=8888)])
    monkeypatch.setattr(open_doors, "check", lambda *a, **k: dict(found, gaps=[]))
    assert run(["doors", "check"]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["rule_id"] == "OPEN_CODE_RUNNER"
    monkeypatch.setattr(open_doors, "check", lambda *a, **k: dict(findings=[], gaps=[]))
    assert run(["doors", "check"]) == 0
    monkeypatch.setattr(open_doors, "DEFAULT_ALLOWED", str(tmp_path / "doors.json"))
    assert run(["doors", "allow", "ollama:11434"]) == 0
    assert json.loads((tmp_path / "doors.json").read_text())["allowed"] == ["ollama:11434"]
    assert run(["doors", "allow", "nonsense"]) == 2


def test_the_report_names_each_rule_and_offers_its_fix():
    from megalodon import security_report
    for rule in open_doors.RULES:
        assert security_report._meaning("doors", rule) == open_doors.RULES[rule][2]
        assert rule in security_report.DOOR_FIXES
    finding = dict(rule_id="OPEN_DATA_STORE", severity="HIGH", service="redis", port=6379)
    choices = security_report._choices("doors", finding, "OPEN_DATA_STORE", None)
    assert "megalodon doors allow redis:6379" in [c["command"] for c in choices]
    assert not any("enforce" in json.dumps(c) for c in choices), "an open door is fixed, not contained"
