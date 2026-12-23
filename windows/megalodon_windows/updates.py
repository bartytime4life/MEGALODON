"""Coordinate independent desktop and ET Open updates from the Protection tab."""
import os
from pathlib import Path
import re
import subprocess

from .protection import POWERSHELL, RuleUpdate, require_effects_allowed


PACKAGE = Path(__file__).parent


def revision(path=PACKAGE / "desktop-revision.txt"):
    try:
        if path.stat().st_size > 64:
            return ""
        value = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        return ""
    return value if re.fullmatch("[0-9a-f]{40}", value) else ""


class DesktopUpdates:
    def __init__(self):
        self.rules = RuleUpdate()
        self.app = None
        self.app_ok = False
        self.result = ""
        self.running = revision()

    @property
    def process(self):
        return self.app or self.rules.process

    @property
    def message(self):
        if not self.result:
            return ""
        rules = self.rules.message
        if self.rules.process is not None:
            rules = "ET Open updating. Check Windows consent."
        elif self.rules.succeeded:
            rules = rules.split("  ·")[0]
        return f"{self.result}  |  {rules}"

    @property
    def succeeded(self):
        return self.app_ok and self.rules.succeeded

    def start(self):
        if self.process is not None:
            return
        require_effects_allowed()
        self.rules.start()
        self.app_ok = False
        if not self.running:
            self.result = "App uses manual setup"
            return
        env = dict(os.environ, PSModulePath=str(POWERSHELL.parent / "Modules"),
                   GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="Never")
        try:
            self.app = subprocess.Popen(
                [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
                 "RemoteSigned", "-File", str(PACKAGE / "Update-Desktop.ps1")],
                env=env, cwd=POWERSHELL.parent, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW)
            self.result = "Checking app " + self.running[:8]
        except OSError:
            self.result = "App updater unavailable"

    def poll(self):
        self.rules.poll()
        if self.app is None:
            return
        code = self.app.poll()
        if code is None:
            return
        self.app = None
        self.app_ok = code in (0, 10)
        self.result = {
            0: "App updated. Reopen from Start",
            10: f"App {self.running[:8]} already current",
            11: "App update already running",
            12: "App update declined",
            13: "App needs Git for Windows",
            14: "Check app shortcuts and reopen from Start",
            15: "App history differs. Review source manually",
            16: "App download failed. Check connectivity",
            17: "App setup failed. Keep the previous version",
            18: "App shortcut recovery needed. See Windows guide",
        }.get(code, "App update failed. See Windows guide")
