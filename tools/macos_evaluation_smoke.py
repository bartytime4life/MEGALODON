"""Hosted-only Mac source launcher smoke: synthetic data and loopback HTTP."""
from __future__ import annotations

import base64
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import platform
import pty
import re
import selectors
import signal
import socket
import subprocess
import sys
import time

LIMIT = 65536
PORT = 8797


def require(condition: bool, code: str) -> None:
    if not condition:
        raise RuntimeError(code)


def read_until(master: int, selector: selectors.BaseSelector, buffer: bytearray, pattern: bytes) -> re.Match:
    deadline = time.monotonic() + 30
    while True:
        match = re.search(pattern, buffer)
        if match:
            return match
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            # Record only fixed output milestones, never the transcript/secret.
            markers = (("sample", b"Preparing synthetic sample"),
                       ("ready", b"Synthetic sample ready."),
                       ("password_label", b"MEGALODON local dashboard sign-in password:"),
                       ("listening", b"MEGALODON dashboard listening"))
            observed = ",".join(name for name, marker in markers if marker in buffer) or "none"
            raise RuntimeError("MACOS_LAUNCHER:TERMINAL_TIMEOUT:" + observed)
        for key, _ in selector.select(remaining):
            part = os.read(key.fd, 4096)
            if not part:
                # Fixed stage codes only: never print the transcript or passwords.
                match = re.search(rb"MACOS_EVALUATION:(?:SAMPLE_FAILED:(?:STORAGE_PATH:[A-Z_]{1,48}|UNCLASSIFIED)|SAMPLE_RECEIPT_REFUSED)", buffer)
                if match:
                    raise RuntimeError(match.group().decode("ascii"))
                phase = ("DASHBOARD_BEFORE_SIGN_IN" if b"Synthetic sample ready." in buffer
                         else "SAMPLE_OR_ENVIRONMENT")
                diagnostic = re.search(rb"megalodon: ((?:DASHBOARD_STORE|STORAGE_PATH):[A-Z_]{1,48})\r?\n", buffer)
                suffix = ":" + diagnostic.group(1).decode("ascii") if diagnostic else ""
                raise RuntimeError("MACOS_LAUNCHER:TERMINAL_CLOSED:" + phase + suffix)
            buffer.extend(part)
            require(len(buffer) <= LIMIT, "MACOS_LAUNCHER:TERMINAL_LIMIT")


def request(path: str, authorization: str | None = None) -> tuple[int, bytes]:
    headers = {"Authorization": authorization} if authorization else {}
    connection = HTTPConnection("127.0.0.1", PORT, timeout=3)
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        body = response.read(LIMIT + 1)
        require(len(body) <= LIMIT or path == "/", "MACOS_LAUNCHER:RESPONSE_LIMIT")
        return response.status, body
    finally:
        connection.close()


def main() -> None:
    require(sys.platform == "darwin" and os.geteuid() != 0, "MACOS_LAUNCHER:NATIVE_REQUIRED")
    require(platform.machine() in {"arm64", "x86_64"}, "MACOS_LAUNCHER:ARCH")
    root = Path(__file__).resolve().parent.parent
    require((root / ".venv/bin/python").is_file(), "MACOS_LAUNCHER:VENV_REQUIRED")
    # Fail if the fixed launcher port is already in use; never terminate any
    # existing listener. This is a disposable hosted runner, not a host install.
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", PORT))
    before = set(root.glob("macos-evaluation-*"))
    master, slave = pty.openpty()
    child = None
    try:
        child = subprocess.Popen([str(root / "Open-MEGALODON-Evaluation.command")],
                                 cwd=root, stdin=slave, stdout=slave, stderr=slave,
                                 start_new_session=True)
        os.close(slave)
        slave = -1
        with selectors.DefaultSelector() as selector:
            selector.register(master, selectors.EVENT_READ)
            transcript = bytearray()
            read_until(master, selector, transcript, rb"Type OPEN SYNTHETIC EVALUATION to continue:")
            os.write(master, b"OPEN SYNTHETIC EVALUATION\n")
            match = read_until(master, selector, transcript,
                               rb"MEGALODON local dashboard sign-in password: ([A-Za-z0-9_-]{8,32})[\r\n]+")
            credential = "Basic " + base64.b64encode(b"megalodon:" + match.group(1)).decode("ascii")
            # Never print or retain the terminal credential/transcript.
            transcript.clear()
            deadline = time.monotonic() + 20
            while True:
                require(child.poll() is None, "MACOS_LAUNCHER:PREMATURE_EXIT")
                try:
                    status, body = request("/healthz")
                    if status == 200 and json.loads(body).get("status") == "ready":
                        break
                except (OSError, ValueError):
                    pass
                require(time.monotonic() < deadline, "MACOS_LAUNCHER:LOOPBACK_TIMEOUT")
                time.sleep(0.2)
            require(request("/api/summary")[0] == 401, "MACOS_LAUNCHER:AUTH_REQUIRED")
            status, body = request("/api/summary", credential)
            require(status == 200 and isinstance(json.loads(body), dict), "MACOS_LAUNCHER:SUMMARY")
            status, body = request("/", credential)
            require(status == 200 and b"MEGALODON" in body, "MACOS_LAUNCHER:HTML")
        # Only the new process group created above; no host service or PID search.
        os.killpg(child.pid, signal.SIGINT)
        child.wait(timeout=15)
        require(child.returncode in {0, 130, -signal.SIGINT}, "MACOS_LAUNCHER:STOP")
    finally:
        if child is not None and child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=5)
        if slave >= 0:
            os.close(slave)
        os.close(master)
    require(set(root.glob("macos-evaluation-*")) == before, "MACOS_LAUNCHER:DISPOSABLE_DATA_REMAINS")
    print(json.dumps({"status": "passed", "platform": "macos", "process_arch": platform.machine(),
                      "scope": "synthetic_sample_signed_in_loopback_dashboard",
                      "native_desktop_acceptance": False, "release_authorized": False}, sort_keys=True))


if __name__ == "__main__":
    main()
