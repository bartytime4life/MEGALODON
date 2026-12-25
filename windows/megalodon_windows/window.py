"""Open the desktop in its own window, reuse a running copy, and stop with the window."""
import ctypes
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Thread
import time
import webbrowser

GRACE = 4
PATIENCE = 40


class WindowUnavailable(RuntimeError):
    """No browser window appeared. The classic window still works."""


# Edge ships with Windows 11. Chrome accepts the same switches.
BROWSERS = (("ProgramFiles(x86)", r"Microsoft\Edge\Application\msedge.exe"),
            ("ProgramFiles", r"Microsoft\Edge\Application\msedge.exe"),
            ("ProgramFiles", r"Google\Chrome\Application\chrome.exe"))


def browser():
    for base, tail in BROWSERS:
        if os.environ.get(base):
            path = Path(os.environ[base]) / tail
            if path.is_file():
                return path
    return None


def open_window(address, folder):
    """A window without tabs or an address bar, with its own private profile."""
    program = browser()
    if program is None:
        return webbrowser.open(address)
    subprocess.Popen([str(program), "--app=" + address, "--user-data-dir=" + str(folder / "window"),
                      "--no-first-run", "--no-default-browser-check", "--disable-extensions",
                      "--disable-sync", "--disable-background-networking", "--window-size=1480,980"],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return True


def request(session, method, path, body=None, timeout=3):
    connection = HTTPConnection("127.0.0.1", session["port"], timeout=timeout)
    try:
        headers = {"Cookie": f"megalodon_{session['port']}={session['key']}", "X-Megalodon-Action": "1"}
        connection.request(method, path, body=json.dumps(body) if body else None, headers=headers)
        reply = connection.getresponse()
        return json.loads(reply.read(65536)) if reply.status == 200 else None
    finally:
        connection.close()


def running(path, build):
    """The saved session if that copy still answers and is this same version."""
    try:
        session = json.loads(path.read_text(encoding="ascii"))
        session = dict(port=int(session["port"]), key=str(session["key"]))
        alive = request(session, "GET", "/alive")
        if alive is None:
            return None
        if alive["build"] == build:
            return session
        request(session, "POST", "/quit", {"do": "quit"})   # An update replaced it.
    except (OSError, HTTPException, ValueError, KeyError, TypeError):
        pass
    return None


def installed_folder():
    folder = Path(sys.prefix).resolve().parent.parent / "windows"
    if not folder.is_dir() or folder.is_junction() or folder.is_symlink():
        raise RuntimeError("Windows monitor installation incomplete")
    return folder


def run(live, inspect=False):
    from .server import Server
    from .service import Desktop

    if ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("Start MEGALODON as a regular user")
    folder = installed_folder()
    saved, build = folder / "session.json", str(Path(__file__).resolve().parent)
    session = running(saved, build)
    if session:
        if live or inspect:
            request(session, "POST", "/act", {"do": "live"}, timeout=30)
        if inspect:
            request(session, "POST", "/act", {"do": "inspect"}, timeout=30)
        open_window(f"http://127.0.0.1:{session['port']}/open?key={session['key']}", folder)
        return
    desktop = Desktop(folder, live=live)
    server = Server(desktop, folder / "MEGALODON.ico", build)
    try:
        saved.write_text(json.dumps(dict(port=server.server_port, key=server.key)), encoding="ascii")
        desktop.start()
        Thread(target=server.serve_forever, name="megalodon-window", daemon=True).start()
        opened = time.monotonic()
        shown = open_window(server.address, folder)
        Thread(target=desktop.startup.first_icon, name="megalodon-icon", daemon=True).start()
        while not server.quit and not server.abandoned(GRACE):
            time.sleep(0.25)
            if inspect and server.windows and desktop.version > 1:
                inspect = False
                try:
                    desktop.call("inspect")
                except (ValueError, TimeoutError):
                    pass    # The window shows why.
            if server.last_window is None and (not shown or time.monotonic() - opened > PATIENCE):
                raise WindowUnavailable("The window did not open")
    finally:
        desktop.stop()
        server.shutdown()
        server.server_close()
        try:
            if json.loads(saved.read_text(encoding="ascii"))["key"] == server.key:
                saved.unlink()
        except (OSError, ValueError, KeyError, TypeError):
            pass
