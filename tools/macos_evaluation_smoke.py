"""Hosted-only Mac source launcher smoke: synthetic data and loopback HTTP."""
from __future__ import annotations

import base64
import errno
import fcntl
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
import termios
import time

LIMIT = 65536
HTML_LIMIT = 512 * 1024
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


def stop_timeout(master: int, group: int, tail: bytearray) -> str:
    """Name why the launcher outlived Ctrl+C: fixed markers, counts and states only."""
    pending = bytearray(4)
    try:
        fcntl.ioctl(master, termios.FIONREAD, pending)
        unread = int.from_bytes(pending, sys.byteorder)
    except OSError:
        unread = -1
    # Read what is waiting, but never print or keep it beyond fixed markers.
    with selectors.DefaultSelector() as selector:
        selector.register(master, selectors.EVENT_READ)
        deadline = time.monotonic() + 2
        while len(tail) < LIMIT and selector.select(max(0.0, deadline - time.monotonic())):
            try:
                part = os.read(master, min(4096, LIMIT - len(tail)))
            except OSError:
                break
            if not part:
                break
            tail.extend(part)
    markers = (("dashboard_stopped", b"MEGALODON dashboard stopped."),
               ("evaluation_stopped", b"Evaluation stopped"), ("traceback", b"Traceback"))
    seen = ",".join(name for name, marker in markers if marker in tail) or "none"
    tail.clear()
    # Only this smoke's own process group; command names, no arguments or paths.
    listing = subprocess.run(["/bin/ps", "-A", "-o", "pgid=,pid=,ppid=,stat=,wchan=,comm="],
                             capture_output=True, text=True, timeout=10, check=False).stdout
    states = []
    for line in listing.splitlines():
        fields = line.split(None, 5)
        if len(fields) == 6 and fields[0] == str(group):
            states.append("/".join((*fields[1:5], Path(fields[5]).name)))
    return f"unread={unread}:markers={seen}:group=" + (";".join(states) or "none")


def wait_for_stop(master: int, child: subprocess.Popen, timeout: float = 15) -> None:
    """Drain the private terminal during shutdown, keeping the original exit deadline."""
    deadline = time.monotonic() + timeout
    tail = bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(master, selectors.EVENT_READ)
            while child.poll() is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                if not selector.select(min(0.1, remaining)):
                    continue
                try:
                    part = os.read(master, min(4096, LIMIT + 1 - len(tail)))
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    break  # Some PTYs report EIO when the last slave descriptor closes.
                if not part:
                    break
                tail.extend(part)
                require(len(tail) <= LIMIT, "MACOS_LAUNCHER:TERMINAL_LIMIT")
        child.wait(timeout=max(0.0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        raise RuntimeError("MACOS_LAUNCHER:STOP_TIMEOUT:" + stop_timeout(master, child.pid, tail)) from None
    finally:
        tail.clear()


def request(path: str, authorization: str | None = None) -> tuple[int, bytes]:
    headers = {"Authorization": authorization} if authorization else {}
    connection = HTTPConnection("127.0.0.1", PORT, timeout=3)
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        # The dashboard sends a fixed Content-Length. Closing after a prefix
        # can interrupt the server's write while the launcher is stopping.
        limit = HTML_LIMIT if path == "/" else LIMIT
        length = response.getheader("Content-Length")
        require(bool(re.fullmatch(r"[1-9][0-9]{0,5}", length or "")), "MACOS_LAUNCHER:RESPONSE_LENGTH")
        size = int(length)
        require(size <= limit, "MACOS_LAUNCHER:RESPONSE_LIMIT")
        body = response.read(size)
        require(len(body) == size, "MACOS_LAUNCHER:RESPONSE_INCOMPLETE")
        return response.status, body
    finally:
        connection.close()


def check_sample(credential: str) -> None:
    """Check the fixed fixture and served assets without running browser actions."""
    require(request("/api/summary")[0] == 401, "MACOS_LAUNCHER:AUTH_REQUIRED")
    status, body = request("/api/summary", credential)
    expected = {"events": 13, "detections": 0, "actions": 0, "high_or_critical": 0}
    try:
        summary = json.loads(body)
    except (ValueError, RecursionError):
        raise RuntimeError("MACOS_LAUNCHER:SUMMARY") from None
    require(status == 200 and summary == expected and all(type(n) is int for n in summary.values()),
            "MACOS_LAUNCHER:SUMMARY")

    status, html = request("/", credential)
    markers = (b"MEGALODON", b"Live monitoring off", b"Prepare your Mac",
               b'id="macos-group-copy"', b"/assets/dashboard.js")
    require(status == 200 and all(marker in html for marker in markers), "MACOS_LAUNCHER:HTML")
    for field, text in ((b"mac-sample-title", b"Synthetic sample"), (b"sample-events", b"13"),
                        (b"sample-detections", b"0"), (b"sample-actions", b"0")):
        values = re.findall(rb'\sid="' + field + rb'"[^<>]*>([^<]*)<', html)
        require(len(values) == 1 and values[0].strip() == text, "MACOS_LAUNCHER:SAMPLE_FIELD")

    status, script = request("/assets/dashboard.js", credential)
    require(status == 200 and b"/api/macos-readiness" in script
            and all(route not in script and route not in html
                    for route in (b"/api/operations", b"/api/storage/history")),
            "MACOS_LAUNCHER:SAMPLE_SCRIPT")


def check_launcher_port() -> None:
    # Match HTTPServer's address reuse for closed connections in TIME_WAIT.
    # Do not request SO_REUSEPORT or contact an existing listener.
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("127.0.0.1", PORT))


def main() -> None:
    require(sys.platform == "darwin" and os.geteuid() != 0, "MACOS_LAUNCHER:NATIVE_REQUIRED")
    require(platform.machine() in {"arm64", "x86_64"}, "MACOS_LAUNCHER:ARCH")
    root = Path(__file__).resolve().parent.parent
    require((root / ".venv/bin/python").is_file(), "MACOS_LAUNCHER:VENV_REQUIRED")
    check_launcher_port()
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
                               rb"MEGALODON local dashboard sign-in password: ([A-Za-z0-9_-]{8,32})[\r\n]+"
                               rb"MEGALODON dashboard listening on http://127\.0\.0\.1:([0-9]{4,5})/[\r\n]+")
            # A launch that fell back to a different port does not own our target.
            require(match.group(2) == str(PORT).encode("ascii"), "MACOS_LAUNCHER:PORT_CHANGED")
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
            check_sample(credential)
        # Only the new process group created above; no host service or PID search.
        os.killpg(child.pid, signal.SIGINT)
        wait_for_stop(master, child)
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
