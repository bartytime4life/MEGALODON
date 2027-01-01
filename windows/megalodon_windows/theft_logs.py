"""Two signs of password theft in the ordinary Windows logs. Off until it is turned on, and read-only.

Chrome writes event 257 to the Application log when it refuses a program that asks for its key. Any account can read
that. The Security log needs an administrator, so the background monitor reads short-lived scheduled tasks there and
leaves what it found in a small file. A log that is off, old or unreadable is reported as unknown, never as clean.
"""
import json
from pathlib import Path
import subprocess
import time

from megalodon.execution_boundary import require_effects_allowed

from .guardian import read_json, save_json
from .protection import BOOT_STATUS, POWERSHELL

TASKS = BOOT_STATUS.with_name("tasks.json")
EVERY = 600
STALE = 1200            # the monitor writes its file every five minutes
DAY = 86400
# A fixed command. Only the time of each event is read: its text can name files and programs.
READ_CHROME = r"""
$ErrorActionPreference = 'Stop'
$times = @()
$since = $null
$readable = $true
try {
  $oldest = Get-WinEvent -LogName Application -Oldest -MaxEvents 1
  $since = [DateTimeOffset]::new($oldest.TimeCreated).ToUnixTimeSeconds()
  $times = @(Get-WinEvent -LogName Application -MaxEvents 51 -FilterXPath "*[System[Provider[@Name='Chrome'] and EventID=257 and TimeCreated[timediff(@SystemTime) <= 86400000]]]" | ForEach-Object {
    [DateTimeOffset]::new($_.TimeCreated).ToUnixTimeSeconds()
  })
} catch {
  if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {$readable = $false}
}
@{ readable = $readable; times = $times; since = $since } | ConvertTo-Json -Compress
"""
WHY = {
    "missing": "The background monitor has not written this yet. It needs protection, set up again from this version.",
    "old": "The background monitor stopped reporting.",
    "off": "Windows is not recording scheduled tasks. An administrator has to turn that on once.",
    "unread": "The Security log could not be read.",
    "partly": "There were too many to read or show them all.",
}


def chrome_result(raw):
    """(times of Chrome's refusals in the last day, oldest event in the log), or nothing when it could not be read."""
    value = json.loads(raw)
    times, since = value["times"], value["since"]
    if value["readable"] is not True or type(times) is not list or any(type(at) is not int for at in [since, *times]):
        return None
    return sorted(times, reverse=True), since


def task_result(data, now):
    """What the background monitor left: (why it is unknown or nothing, tasks, how far back)."""
    try:
        at, since, audit = data["timestamp"], data["since"], data["audit"]
        if type(at) is not int:
            return "missing", [], None
        if not -60 <= now - at <= STALE:
            return "old", [], None
        tasks = [dict(at=row["time"], seconds=row["seconds"], name=str(row["name"])[:200], program=str(row["program"])[:200])
                 for row in data["short"][:20]]
        if data["readable"] is not True:
            return "unread", [], None
        if any(type(value) is not int for row in tasks for value in (row["at"], row["seconds"])) or type(since) is not int:
            return "unread", [], None    # A row that makes no sense is a gap, not a quiet day.
        # Tasks found before the setting was turned off again still count.
        why = "off" if audit is False else "unread" if audit is not True else "partly" if data["complete"] is not True or len(data["short"]) > 20 else ""
        return why, tasks, since if audit is True else None    # With recording off, no stretch of time is known.
    except (KeyError, TypeError, AttributeError):
        return "missing", [], None


class TheftLogs:
    def __init__(self, folder, tasks=TASKS, clock=time.time, start=None):
        self.path, self.tasks_path, self.clock = Path(folder) / "theft-logs.json", tasks, clock
        self.start = start or self.launch
        self.on = read_json(self.path).get("on") is True
        self.forget()
        self.process = None

    def forget(self):
        self.chrome, self.chrome_at, self.asked = None, None, None
        self.tasks = ("missing", [], None)

    @staticmethod
    def launch():
        require_effects_allowed()
        return subprocess.Popen([str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command", READ_CHROME],
                                cwd=POWERSHELL.parent, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))

    def turn_on(self):
        save_json(self.path, dict(on=True))
        self.on = True
        self.poll()
        return "On. Two Windows logs are read, and no Windows setting was changed."

    def turn_off(self):
        self.on = False
        self.close()
        self.forget()
        save_json(self.path, dict(on=False))
        return "Off. No Windows setting was changed."

    def close(self):
        if self.process:
            if self.process.poll() is None:
                self.process.kill()
            self.process.communicate()
        self.process = None

    def poll(self):
        """Only called while this PC is being read. It never waits for Windows."""
        if not self.on:
            return
        now = int(self.clock())
        self.tasks = task_result(read_json(self.tasks_path), now)
        try:
            if self.process is None and (self.asked is None or not 0 <= now - self.asked < EVERY):
                self.asked = now
                self.process = self.start()
            elif self.process is not None:
                if self.process.poll() is None:
                    if 0 <= now - self.asked < 30:
                        return
                    raise ValueError("no answer")
                code, raw = self.process.returncode, self.process.communicate()[0]
                self.process = None
                self.chrome, self.chrome_at = None if code else chrome_result(raw), now
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            self.close()
            self.chrome, self.chrome_at = None, now

    def snapshot(self):
        why, tasks, since = self.tasks
        times, log_since = self.chrome or ([], None)
        return dict(on=self.on, checked=self.chrome_at,
                    chrome="waiting" if self.chrome_at is None else "unknown" if self.chrome is None
                    else "found" if times else "not seen", refusals=sorted(set(times), reverse=True)[:50],
                    chrome_more=len(times) > 50,
                    chrome_since=None if log_since is None else max(log_since, self.chrome_at - DAY),
                    tasks="found" if tasks else "unknown" if why else "not seen", short=tasks, since=since,
                    why=WHY.get(why, ""))
