"""What opening MEGALODON also starts, and the desktop icon. The choices stay on this PC."""
from base64 import b64encode
import json
from pathlib import Path
import subprocess
from threading import Thread

from megalodon.execution_boundary import require_effects_allowed

from .protection import POWERSHELL

ICON_SCRIPT = Path(__file__).with_name("Desktop-Icon.ps1")
# Ollama only answers on this PC, and the window only checks that it answers.
# Looking for a new version contacts GitHub, so that waits until it is chosen.
DEFAULTS = {"ollama": True, "check": False}
QUIET = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
# A fixed command. It starts the task that setup installed and never turns a disabled one back on.
START_MONITOR = """
$ErrorActionPreference = 'Stop'
$name = 'MEGALODON Boot Monitor'
$task = Get-ScheduledTask -TaskName $name -TaskPath '\\' -ErrorAction SilentlyContinue
if (!$task) { exit 4 }
if ($task.State -eq 'Disabled') { exit 3 }
if ($task.State -eq 'Running') { Stop-ScheduledTask -InputObject $task }
Start-ScheduledTask -InputObject $task
"""
ASK_WINDOWS = """
$ErrorActionPreference = 'Stop'
try {
  $job = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList '-NoProfile -NonInteractive -EncodedCommand %s' -Verb RunAs -WindowStyle Hidden -PassThru -Wait
  exit $job.ExitCode
} catch {
  if ($_.Exception.GetBaseException().NativeErrorCode -eq 1223) { exit 1223 }
  exit 1
}
""" % b64encode(START_MONITOR.encode("utf-16-le")).decode()
MONITOR_RESULTS = {
    0: "Protection was started. Its first report can take a minute.",
    3: "Protection was turned off on this PC. To turn it on, run the setup file and choose 1.",
    4: "The protection task was not found. Run the setup file and choose 1.",
    1223: "Protection was not started. Windows needs your permission.",
}


class Startup:
    def __init__(self, folder, apps, updates):
        self.path = Path(folder) / "startup.json"
        self.apps, self.updates = apps, updates
        self.choices, self.icon_made, self.begun = dict(DEFAULTS), False, False
        self.monitor, self.message = None, ""
        try:
            if self.path.stat().st_size < 4096:
                saved = json.loads(self.path.read_text(encoding="ascii"))
                self.choices.update({key: saved[key] for key in DEFAULTS if type(saved.get(key)) is bool})
                self.icon_made = saved.get("icon") is True
        except (OSError, ValueError, AttributeError, RecursionError):
            pass

    def save(self):
        self.path.write_text(json.dumps(dict(self.choices, icon=self.icon_made)), encoding="ascii")

    def snapshot(self):
        return dict(self.choices, message=self.message, starting=self.monitor is not None)

    def begin(self):
        """Once per launch, when this PC is first read. Demo starts nothing."""
        if self.begun:
            return
        self.begun = True
        self.support([key for key in DEFAULTS if self.choices[key]])

    def support(self, keys):
        Thread(target=self.work, args=(keys,), name="megalodon-support", daemon=True).start()

    def work(self, keys):
        if "ollama" in keys:
            try:
                self.apps.start_hidden("ollama")
            except (OSError, ValueError):
                pass    # The Apps list shows that it is not running.
        if "check" in keys:
            self.updates.look()

    def toggle(self, key):
        if key not in DEFAULTS:
            raise ValueError("Unknown choice.")
        self.choices[key] = not self.choices[key]
        self.save()
        if self.choices[key]:
            self.support([key])
        return "Saved."

    # --- desktop icon -------------------------------------------------------
    def icon(self):
        require_effects_allowed()
        code = subprocess.run([str(POWERSHELL), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned",
                               "-File", str(ICON_SCRIPT)], cwd=POWERSHELL.parent, timeout=25, check=False, **QUIET).returncode
        if code:
            raise ValueError({2: "The Start menu entry is missing. Run the setup file again.",
                              3: "Your desktop already has a different MEGALODON icon, so it was left alone."
                              }.get(code, "The desktop icon could not be made."))
        self.icon_made = True
        self.save()
        return "MEGALODON is on your desktop. Double-click it to start."

    def first_icon(self):
        """Once per installation. An icon that was deleted stays deleted."""
        if not self.icon_made:
            try:
                self.icon()
            except (OSError, ValueError, subprocess.SubprocessError):
                pass

    # --- background protection ----------------------------------------------
    def start_monitor(self):
        require_effects_allowed()
        if self.monitor is None:
            self.monitor = subprocess.Popen([str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command", ASK_WINDOWS],
                                            cwd=POWERSHELL.parent, **QUIET)
        self.message = "Starting protection. Approve the Windows prompt."
        return self.message

    def poll(self):
        """True when a start request has just finished."""
        if self.monitor is None or (code := self.monitor.poll()) is None:
            return False
        self.monitor = None
        self.message = MONITOR_RESULTS.get(code, "Protection could not be started. Restart Windows, or run the setup file and choose 1.")
        return True
