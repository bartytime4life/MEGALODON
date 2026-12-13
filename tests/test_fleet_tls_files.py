"""The fleet collector's TLS certificate and private key: a mistake with either is named, never passed over."""
from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from megalodon import fleet


@pytest.fixture(scope="module")
def pems(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("openssl is not installed to make stand-in certificates")
    folder = tmp_path_factory.mktemp("tls")

    def pair(name):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-keyout", str(folder / f"{name}.key"), "-out", str(folder / f"{name}.crt"),
                        "-days", "2", "-subj", "/CN=localhost"], check=True, capture_output=True)

    pair("one")
    pair("two")
    subprocess.run(["openssl", "ec", "-in", str(folder / "one.key"), "-aes256", "-passout", "pass:stand-in",
                    "-out", str(folder / "locked.key")], check=True, capture_output=True)
    (folder / "empty.pem").write_bytes(b"")
    (folder / "words.pem").write_text("not a certificate\n")
    (folder / "both.pem").write_bytes((folder / "one.crt").read_bytes() + (folder / "one.key").read_bytes())
    (folder / "folder").mkdir()
    return folder


def _refusal(tmp_path, certificate, private_key):
    with pytest.raises(fleet.FleetError) as refused:
        fleet.server("127.0.0.1", 0, data=tmp_path / "fleet", certificate=certificate, private_key=private_key)
    return str(refused.value)


def test_a_private_key_with_no_certificate_is_refused_not_served_in_the_clear(tmp_path, pems):
    # The collector used to start, on loopback, without TLS and without a word about the key it was given.
    assert "--private-key needs --certificate" in _refusal(tmp_path, None, pems / "one.key")


def test_a_certificate_or_key_that_cannot_be_read_is_named(tmp_path, pems):
    for certificate, key, named in ((pems / "missing.crt", pems / "one.key", "missing.crt"),
                                    (pems / "one.crt", pems / "missing.key", "missing.key"),
                                    (pems / "folder", pems / "one.key", "folder"),
                                    (pems / "one.crt", pems / "folder", "folder")):
        message = _refusal(tmp_path, certificate, key)
        assert str(pems / named) in message and "could not be read" in message, message
        assert "Errno" not in message, message


def test_a_file_that_is_not_a_certificate_or_key_is_named(tmp_path, pems):
    for certificate, key, named in ((pems / "empty.pem", pems / "one.key", "empty.pem"),
                                    (pems / "words.pem", pems / "one.key", "words.pem"),
                                    (pems / "one.key", pems / "one.crt", "one.key"),
                                    (pems / "one.crt", pems / "empty.pem", "empty.pem"),
                                    (pems / "one.crt", pems / "words.pem", "words.pem"),
                                    (pems / "one.crt", None, "one.crt")):
        message = _refusal(tmp_path, certificate, key)
        assert str(pems / named) in message, message
        assert "_ssl.c" not in message and "PEM lib" not in message, message


def test_a_key_that_belongs_to_another_certificate_says_so(tmp_path, pems):
    message = _refusal(tmp_path, pems / "one.crt", pems / "two.key")
    assert "does not belong to" in message and str(pems / "two.key") in message and "_ssl.c" not in message, message


def test_a_key_behind_a_passphrase_says_so(tmp_path, pems, monkeypatch):
    # With no terminal to ask on, the answer was "[Errno 22] Invalid argument", or "PEM lib".
    monkeypatch.setattr(fleet, "_terminal", lambda: False)
    message = _refusal(tmp_path, pems / "one.crt", pems / "locked.key")
    assert "passphrase" in message and str(pems / "locked.key") in message, message
    assert "Errno" not in message and "_ssl.c" not in message, message


def test_a_key_behind_a_passphrase_is_still_asked_for_on_a_terminal(tmp_path, pems, monkeypatch):
    # Control: with a terminal the passphrase is OpenSSL's to ask for, as before; here its answer is stood in for.
    assert fleet._terminal() in (True, False)
    monkeypatch.setattr(fleet, "_terminal", lambda: True)
    asked = []
    real = fleet.ssl.SSLContext.load_cert_chain

    def answering(self, certfile, keyfile=None, password=None):
        asked.append(keyfile)
        return real(self, certfile, keyfile, password="stand-in" if len(asked) == 1 else "wrong")

    monkeypatch.setattr(fleet.ssl.SSLContext, "load_cert_chain", answering)
    fleet.server("127.0.0.1", 0, data=tmp_path / "fleet", certificate=pems / "one.crt",
                 private_key=pems / "locked.key").server_close()
    message = _refusal(tmp_path, pems / "one.crt", pems / "locked.key")
    assert "passphrase" in message and "was not accepted" in message and len(asked) == 2, message


def test_a_terminal_is_one_openssl_can_ask_on_even_with_standard_input_redirected(tmp_path, pems):
    # OpenSSL asks on /dev/tty, the controlling terminal, so `fleet serve ... < /dev/null` from a terminal can still
    # be asked for a passphrase; with no controlling terminal and no terminal on standard input, it cannot.
    import pty

    def answer(controlling):
        pid, master = pty.fork() if controlling else (os.fork(), None)
        if pid == 0:
            code = 3
            try:
                if not controlling:
                    os.setsid()
                os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
                code = 1 if fleet._terminal() else 0
            finally:
                os._exit(code)
        try:
            return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        finally:
            if master is not None:
                os.close(master)

    assert answer(controlling=True) == 1
    assert answer(controlling=False) == 0


def test_good_certificate_files_still_start_the_collector(tmp_path, pems):
    # Controls: a certificate with its key, and one file holding both, as load_cert_chain has always taken.
    for certificate, key in ((pems / "one.crt", pems / "one.key"), (pems / "both.pem", None)):
        httpd = fleet.server("127.0.0.1", 0, data=tmp_path / "fleet", certificate=certificate, private_key=key)
        try:
            assert httpd.socket.context.minimum_version.name == "TLSv1_2"
        finally:
            httpd.server_close()
