"""Fixed list of companion apps: find them, open them, or start their publisher's installer.

A request names an entry in this list. It can never supply a path, a command or a link.
"""
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import subprocess
from threading import Thread
import time
import webbrowser

from megalodon.execution_boundary import require_effects_allowed

from .inspection import ENGINE

PROGRAMS = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
PROGRAMS_X86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
LOCAL = Path(os.environ.get("LOCALAPPDATA", r"C:\Users\Default\AppData\Local"))
SYSTEM = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32"
WINGET = LOCAL / "Microsoft" / "WindowsApps" / "winget.exe"

# role: "core" apps are part of protection setup. "used" apps feed something in
# this window. "beside" apps run on their own; MEGALODON does not read them here.
APPS = {
    "suricata": dict(name="Suricata", role="core", what="Reads traffic and matches ET Open rules.",
                     paths=[ENGINE], site="https://suricata.io/download/"),
    "npcap": dict(name="Npcap", role="core", what="The driver that lets Suricata see traffic.",
                  paths=[SYSTEM / "Npcap" / "wpcap.dll"], site="https://npcap.com/"),
    "git": dict(name="Git", role="used", what="Lets Update Now bring in new app versions.",
                paths=[PROGRAMS / "Git" / "cmd" / "git.exe"], winget="Git.Git", site="https://git-scm.com/download/win"),
    "ollama": dict(name="Ollama", role="used", what="Runs AI models on this PC. This window only checks that it answers.",
                   paths=[LOCAL / "Programs" / "Ollama" / "ollama app.exe"], open=True, hidden="hidden",
                   winget="Ollama.Ollama", site="https://ollama.com/download/windows"),
    "wireshark": dict(name="Wireshark", role="beside", what="Look inside a capture packet by packet.",
                      paths=[PROGRAMS / "Wireshark" / "Wireshark.exe"], open=True,
                      winget="WiresharkFoundation.Wireshark", site="https://www.wireshark.org/download.html"),
    # Windows Package Manager only carries a 2019 Nmap, so its card links to the publisher.
    "nmap": dict(name="Nmap", role="beside", what="List devices and open ports on a network you own.",
                 paths=[PROGRAMS_X86 / "Nmap" / "nmap.exe", PROGRAMS / "Nmap" / "nmap.exe"],
                 site="https://nmap.org/download.html#windows"),
    "clamav": dict(name="ClamAV", role="beside", what="A second opinion on files. Defender already scans this PC.",
                   paths=[PROGRAMS / "ClamAV" / "clamscan.exe"], winget="Cisco.ClamAV", site="https://www.clamav.net/downloads"),
    "osquery": dict(name="osquery", role="beside", what="Ask questions about this PC in SQL.",
                    paths=[PROGRAMS / "osquery" / "osqueryi.exe"], winget="osquery.osquery",
                    site="https://osquery.io/downloads/official"),
}
WINDOWS_TOOLS = {
    "security": ("Windows Security", "Virus scans and Defender", "windowsdefender:"),
    "firewall": ("Windows Firewall", "Every inbound and outbound rule", str(SYSTEM / "wf.msc")),
    "events": ("Event Viewer", "Defender and system logs", str(SYSTEM / "eventvwr.msc")),
    "resources": ("Resource Monitor", "Which app uses the network now", str(SYSTEM / "resmon.exe")),
    "tasks": ("Task Manager", "Stop an app that misbehaves", str(SYSTEM / "Taskmgr.exe")),
}
NEW_CONSOLE = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)


def location(key):
    for path in APPS[key]["paths"]:
        try:
            if path.is_file():
                return path
        except OSError:
            continue
    return None


def local_models(port=11434):
    """Ask the local Ollama service for its model list. Nothing is sent to a model."""
    connection = HTTPConnection("127.0.0.1", port, timeout=1.5)
    try:
        connection.request("GET", "/api/tags")
        reply = connection.getresponse()
        data = reply.read(262145)
        if reply.status != 200 or len(data) > 262144:
            return None
        models = json.loads(data)["models"]
        return [str(item["name"])[:80] for item in models[:20]]
    except (OSError, HTTPException, ValueError, KeyError, TypeError, RecursionError):
        return None
    finally:
        connection.close()


class Apps:
    """Check in the background: a slow disk or service must not hold up live readings."""

    def __init__(self):
        self.rows = []
        self.checked = None
        self.job = None
        self.next = 0

    def poll(self):
        if time.monotonic() >= self.next and (self.job is None or not self.job.is_alive()):
            self.next = time.monotonic() + 30
            self.job = Thread(target=self.check, name="megalodon-apps", daemon=True)
            self.job.start()

    def check(self):
        winget = os.path.lexists(WINGET)
        rows = []
        for key, app in APPS.items():
            found = location(key)
            note = ""
            if key == "ollama" and found:
                models = local_models()
                note = ("Not running" if models is None else
                        f"Answering · {len(models)} model{'' if len(models) == 1 else 's'}")
            rows.append(dict(id=key, name=app["name"], role=app["role"], what=app["what"], found=bool(found),
                             note=note, open=bool(found and app.get("open")),
                             install=bool(not found and winget and app.get("winget"))))
        self.rows, self.checked = rows, int(time.time())

    def open(self, key):
        require_effects_allowed()
        if key in WINDOWS_TOOLS:
            os.startfile(WINDOWS_TOOLS[key][2])
            return f"Opening {WINDOWS_TOOLS[key][0]}."
        path = location(key) if key in APPS and APPS[key].get("open") else None
        if path is None:
            raise ValueError("That app is not installed.")
        subprocess.Popen([str(path)], cwd=path.parent, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.next = time.monotonic() + 4
        return f"Opening {APPS[key]['name']}."

    def start_hidden(self, key):
        """Start a support app without its window. A copy that already answers is left alone."""
        require_effects_allowed()
        path = location(key) if "hidden" in APPS.get(key, {}) else None
        if path is None:
            raise ValueError("That app is not installed.")
        if local_models() is None:
            subprocess.Popen([str(path), APPS[key]["hidden"]], cwd=path.parent, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.next = time.monotonic() + 8

    def install(self, key):
        """Show Windows' own package manager in its own window. It asks for every consent itself."""
        require_effects_allowed()
        app = APPS.get(key, {})
        if not app.get("winget") or location(key) or not os.path.lexists(WINGET):
            raise ValueError("That app cannot be installed from here.")
        subprocess.Popen([str(SYSTEM / "cmd.exe"), "/d", "/k", str(WINGET), "install", "--id", app["winget"],
                          "--exact", "--source", "winget"], cwd=SYSTEM, creationflags=NEW_CONSOLE)
        self.next = time.monotonic() + 15
        return f"A window is installing {app['name']}. Answer its questions, then come back."

    def site(self, key):
        require_effects_allowed()
        if key not in APPS:
            raise ValueError("Unknown app.")
        webbrowser.open(APPS[key]["site"])
        return f"Opening the {APPS[key]['name']} site in your browser."
