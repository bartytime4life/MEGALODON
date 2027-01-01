"""The guardian's room: advice about what this window found, and decoy files as traps.

The advice comes from ``megalodon.advisor``. A local Ollama model adds to it only after someone picks one here. The
model is sent rule names, severities, counts and ages. It never gets an app name, an address or a path.
"""
from datetime import datetime
import ctypes
import json
import os
from pathlib import Path
import secrets
import stat
import sys
from threading import Event, RLock, Thread
import time

from megalodon import advisor
from megalodon.canary import TEMPLATES
from megalodon.execution_boundary import require_effects_allowed

NOT_INDEXED = 0x2000
TWO_DAYS = 2 * 86400 * 10**9
SETTLE = 20            # seconds in which Windows' own scan of a new file is not taken for a visitor
AUTO_GAP = 300         # seconds between questions the window asks by itself
DAY = 86400
RULES = {"New TCP listener": "NEW_LISTENER", "Wider bind": "LISTENER_EXPOSED",
         "Listener app changed": "LISTENER_PROGRAM_CHANGED", "Possible AI service bind": "AI_SERVICE_EXPOSED",
         "Possible ADB bind": "ADB_EXPOSED", "First connection for app": "FIRST_CONNECTION"}
# Opening a decoy is reported below a change: a virus scan or a backup may open it too.
TOUCHED = {"CANARY_READ": ("MEDIUM", "Decoy file opened"), "CANARY_MODIFIED": ("CRITICAL", "Decoy file changed"),
           "CANARY_REMOVED": ("CRITICAL", "Decoy file gone")}


def save_json(path, value):
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(json.dumps(value), encoding="utf-8")
    os.replace(temporary, path)


def read_json(path, limit=65536):
    try:
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
        value = json.loads(data) if len(data) <= limit else None
    except (OSError, ValueError, RecursionError):
        return {}
    return value if type(value) is dict else {}


class Traps:
    """Decoy files in one new folder. Only files made here are ever changed or removed."""

    def __init__(self, record, home=None, clock=time.time):
        self.path, self.home, self.clock = record, home or Path.home(), clock
        self.lock = RLock()
        self.record = self.read()

    def read(self):
        data = read_json(self.path)
        try:
            files = {str(name): {key: int(row[key]) for key in ("device", "inode", "size", "mtime", "atime")}
                     for name, row in data["files"].items()}
            touched = {str(name): (str(rule), int(at)) for name, (rule, at) in data["touched"].items()
                       if rule in TOUCHED and name in files}
            names = {name for name, _ in TEMPLATES}
            if not files or not set(files) <= names or Path(data["folder"]).parent != self.home:
                return None
            return dict(folder=str(data["folder"]), files=files, touched=touched, made=int(data["made"]),
                        settled=data["settled"] is True, reads=data["reads"] is True)
        except (KeyError, ValueError, TypeError, AttributeError, OverflowError):
            return None

    def write(self):
        save_json(self.path, self.record)

    @staticmethod
    def facts(path):
        info = os.stat(path, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode):
            raise FileNotFoundError(path)
        return dict(device=info.st_dev, inode=info.st_ino, size=info.st_size, mtime=info.st_mtime_ns,
                    atime=info.st_atime_ns)

    def arm(self, path):
        """Set the last-opened time two days back, so the next opening moves it."""
        changed = self.facts(path)["mtime"]
        os.utime(path, ns=(changed - TWO_DAYS, changed))
        return self.facts(path)

    def notices_reading(self, folder):
        """Windows can be set not to record when a file was opened. Try it rather than trust a setting."""
        probe = folder / f".{secrets.token_hex(6)}"
        try:
            probe.write_bytes(b"probe\n")
            before = self.arm(probe)["atime"]
            probe.read_bytes()
            return self.facts(probe)["atime"] != before
        finally:
            probe.unlink(missing_ok=True)

    def plant(self):
        require_effects_allowed()
        with self.lock:
            if self.record:
                raise ValueError("Decoy files are already set.")
            for number in range(1, 10):
                folder = self.home / ("Account backups" + (f" {number}" if number > 1 else ""))
                try:
                    folder.mkdir()
                    break
                except FileExistsError:
                    continue
            else:
                raise ValueError("Remove an old “Account backups” folder from your user folder first.")
            made = []
            try:
                if sys.platform == "win32":
                    # Keep Windows Search from opening them.
                    ctypes.windll.kernel32.SetFileAttributesW(str(folder), NOT_INDEXED)
                reads, files = self.notices_reading(folder), {}
                for name, text in TEMPLATES:
                    path = folder / name
                    with path.open("x", encoding="utf-8") as stream:
                        made.append(path)
                        stream.write(text(secrets.token_hex(16)))
                    files[name] = self.arm(path)
                self.record = dict(folder=str(folder), files=files, touched={}, made=int(self.clock()),
                                   settled=False, reads=reads)
                self.write()
            except BaseException:
                self.record = None
                for path in made:
                    path.unlink(missing_ok=True)
                folder.rmdir()
                raise
            return f"Decoy files are in {folder}. Leave them alone, and tell people who share this PC."

    def check(self):
        """Compare each decoy with what was put there. A touched one stays reported until someone answers for it."""
        with self.lock:
            if not self.record:
                return
            changed, now = False, int(self.clock())
            settling = not self.record["settled"]
            for name, known in self.record["files"].items():
                if self.record["touched"].get(name, ("CANARY_READ",))[0] != "CANARY_READ":
                    continue
                path, rule, at = Path(self.record["folder"]) / name, None, now
                try:
                    seen = self.facts(path)
                except FileNotFoundError:
                    rule = "CANARY_REMOVED"
                except OSError:
                    continue            # Held open by another program just now. Look again next time.
                else:
                    if any(seen[key] != known[key] for key in ("device", "inode", "size", "mtime")):
                        rule = "CANARY_MODIFIED"
                    elif self.record["reads"] and seen["atime"] != known["atime"]:
                        if settling:
                            continue
                        rule, at = "CANARY_READ", min(now, max(self.record["made"], seen["atime"] // 10**9))
                if rule and self.record["touched"].get(name, ("",))[0] != rule:
                    self.record["touched"][name] = (rule, at)
                    changed = True
            if settling and now - self.record["made"] >= SETTLE:
                self.rearm()
                changed = True
            if changed:
                self.write()

    def rearm(self):
        for name in self.record["files"]:
            if name not in self.record["touched"]:
                try:
                    self.record["files"][name] = self.arm(Path(self.record["folder"]) / name)
                except OSError:
                    continue
        self.record["settled"] = True

    def mine(self):
        """The owner did it: start again."""
        with self.lock:
            if not self.record:
                raise ValueError("No decoy files are set.")
            if any(rule != "CANARY_READ" for rule, _ in self.record["touched"].values()):
                self.remove()
                self.plant()
                return "A fresh set of decoy files is in place."
            self.record["touched"] = {}
            self.rearm()
            self.write()
            return "The decoy files are watched again."

    def remove(self):
        require_effects_allowed()
        with self.lock:
            if not self.record:
                raise ValueError("No decoy files are set.")
            folder, kept = Path(self.record["folder"]), False
            for name, known in self.record["files"].items():
                try:
                    seen = self.facts(folder / name)
                    if any(seen[key] != known[key] for key in ("device", "inode", "size", "mtime")):
                        kept = True         # Someone changed it. That is evidence, not litter.
                    else:
                        (folder / name).unlink()
                except FileNotFoundError:
                    continue
            try:
                folder.rmdir()
            except OSError:
                kept = kept or folder.exists()
            self.record = None
            self.path.unlink(missing_ok=True)
            return (f"Decoy files are off. Files that were changed or are not MEGALODON’s stay in {folder}." if kept
                    else "Decoy files are removed.")

    def snapshot(self):
        with self.lock:
            if not self.record:
                return dict(on=False, folder="", reads=False, count=0, touched=[])
            return dict(on=True, folder=self.record["folder"], reads=self.record["reads"],
                        count=len(self.record["files"]),
                        touched=[dict(file=name, rule=rule, at=at, level=TOUCHED[rule][0], title=TOUCHED[rule][1])
                                 for name, (rule, at) in self.record["touched"].items()])


def clock_time(text, now):
    """A session time such as 14:03:22 as seconds. One later than now was yesterday."""
    try:
        at = datetime.combine(datetime.fromtimestamp(now).date(),
                              datetime.strptime(text, "%H:%M:%S").time()).timestamp()
    except ValueError:
        return now
    return at if at <= now + 5 else at - DAY


class Guardian:
    """Advice and traps for the window. Checks and questions run on their own threads."""

    def __init__(self, folder, *, traps=None, port=advisor.PORT, clock=time.time):
        self.folder, self.port, self.clock = folder, port, clock
        self.traps = traps or Traps(folder / "decoys.json")
        self.settings = folder / "guardian.json"
        chosen = read_json(self.settings).get("model")
        self.model = chosen if type(chosen) is str and len(chosen) <= 64 else ""
        self.models, self.problem, self.looked = [], "", False
        self.case, self.key, self.demo = advisor.make_case("windows", []), "", True
        self.answer = self.answered = None     # the last reply, and the case it was about
        self.failed = self.failed_about = ""
        self.job, self.doing, self.progress = None, "", ""
        self.test = None
        self.done, self.asked, self.asked_level = 0, 0.0, 0
        self.counts = self.done_counts = (0, 0)     # inspection alerts and Defender blocks have no single time
        self.lock = RLock()
        self.stopping = Event()
        self.thread = Thread(target=self.run, name="megalodon-guardian", daemon=True)

    # --- its own thread ------------------------------------------------------
    def start(self):
        self.thread.start()

    def close(self):
        self.stopping.set()

    def run(self):
        due = 0
        while not self.stopping.is_set():
            try:
                self.traps.check()
            except (OSError, ValueError):
                pass                # A full disk or a busy file must not end the watch.
            if time.monotonic() >= due:
                due = time.monotonic() + 30
                self.find_models()
            self.ask_by_itself()
            self.stopping.wait(5)

    def find_models(self):
        try:
            found, problem = advisor.models(port=self.port), ""
        except (advisor.AdviceError, ValueError) as exc:
            found, problem = [], str(exc)
        self.models, self.problem, self.looked = [m for m in found if len(m["name"]) <= 64], problem, True

    def ask_by_itself(self):
        with self.lock:
            fresh = (self.model and not self.demo and self.answered != self.key and self.failed_about != self.key
                     and any(m["name"] == self.model for m in self.models))
            level = advisor.LEVELS.index(advisor.from_rules(self.case)["level"])
            # Something more urgent than the last question does not wait for the pause between questions.
            if fresh and level and (not self.asked or level > self.asked_level
                                    or time.monotonic() - self.asked >= AUTO_GAP):
                self.begin("ask", self.ask)

    # --- buttons -------------------------------------------------------------
    def act(self, name, value=None):
        action = {"guardian-model": self.choose, "guardian-off": self.off, "guardian-ask": self.ask_now,
                  "guardian-test": self.test_now, "guardian-done": self.finished, "traps-on": self.set_traps,
                  "traps-off": self.traps.remove, "traps-mine": self.traps.mine}.get(name)
        if action is None:
            raise ValueError("Unknown action.")
        return action() if value is None else action(value)

    def choose(self, name):
        require_effects_allowed()
        if name not in [m["name"] for m in self.models]:
            raise ValueError("That model is not on this PC.")
        self.model, self.answer, self.answered, self.failed, self.test = name, None, None, "", None
        save_json(self.settings, dict(model=name))
        return f"{name} adds to the advice from now on. It runs on this PC."

    def off(self):
        self.model, self.answer, self.answered, self.failed, self.test = "", None, None, "", None
        self.settings.unlink(missing_ok=True)
        return "Advice comes from fixed rules only."

    def set_traps(self):
        return self.traps.plant()

    def finished(self):
        """The owner looked at everything shown. Only newer findings are advised on after this."""
        self.done, self.done_counts = int(self.clock()), self.counts
        return "Done. New findings start a new list."

    def ask_now(self):
        if not self.model:
            raise ValueError("Choose a local model first.")
        if not self.case["findings"]:
            raise ValueError("There is nothing to ask about right now.")
        self.begin("ask", self.ask, busy="The local AI is still answering.")
        return "Asking the local AI. This can take a minute."

    def test_now(self):
        if not self.model:
            raise ValueError("Choose a local model first.")
        self.begin("test", self.practise, busy="The local AI is still answering.")
        return f"Testing with {len(advisor.PRACTICE)} made-up cases. This can take a few minutes."

    def begin(self, name, work, busy=""):
        with self.lock:
            if self.job and self.job.is_alive():
                if busy:
                    raise ValueError(busy)
                return
            self.doing = name
            self.job = Thread(target=self.finish, args=(work, self.model), name="megalodon-advice", daemon=True)
            self.job.start()

    def finish(self, work, model):
        try:
            work(model)
        except (advisor.AdviceError, ValueError, OSError) as exc:
            if model == self.model:
                self.failed = str(exc) if isinstance(exc, ValueError) else "The local AI could not be reached."
        finally:
            self.doing = self.progress = ""

    def ask(self, model):
        with self.lock:
            case, key = self.case, self.key
            self.failed, self.failed_about, self.asked = "", key, time.monotonic()
            self.asked_level = advisor.LEVELS.index(advisor.from_rules(case)["level"])
        reply = advisor.ask(case, model, port=self.port)
        with self.lock:
            if model == self.model:
                self.answer, self.answered = dict(reply, case=case, model=model, at=int(self.clock())), key

    def practise(self, model):
        self.failed = ""

        def progress(done, total):
            self.progress = f"{done + 1} of {total}"
        result = advisor.practice("windows", model, port=self.port, progress=progress)
        if model == self.model:
            self.test = dict(result, at=int(self.clock()))

    # --- what the window found -----------------------------------------------
    def look(self, *, demo, review=(), groups=(), alerts=0, blocked=0, sample=(), leftovers=None, theft=None):
        """Turn the window's findings into a case. Only the rule, severity, count and age of each are used."""
        now, rows = self.clock(), []

        def add(rule, level, at, count=1):
            if at > self.done:
                rows.append((rule, level, count, max(0, int((now - at) // 60))))
        if demo:
            rows = [(rule, level, 1, None) for rule, level in sample]
        else:
            for stamp, level, label, *_ in review:
                add(RULES.get(label, advisor.OTHER), level, clock_time(stamp, now))
            for sid, events in groups:
                fresh = [e for e in events if e[0] > self.done]
                if fresh:
                    level = {1: "HIGH", 2: "MEDIUM"}.get(min(e[1] for e in fresh), "LOW")
                    add("SSH_SCAN" if sid == 2001219 else "WARNING_PATTERN", level, fresh[-1][0], len(fresh))
            self.counts = (alerts, blocked)
            for rule, level, seen, before in (("WARNING_PATTERN", "MEDIUM", alerts, self.done_counts[0]),
                                              ("REPUTATION_BLOCK", "LOW", blocked, self.done_counts[1])):
                if seen > before:
                    rows.append((rule, level, seen - before, None))
            for item in self.traps.snapshot()["touched"]:
                rows.append((item["rule"], item["level"], 1, max(0, int((now - item["at"]) // 60))))
            for item in (leftovers or {}).get("items", ()):
                # It is still there, so "I looked at these" does not clear it. Turning the check off does.
                rows.append((advisor.OTHER, item["level"], 1, max(0, int((now - leftovers["at"]) // 60))))
            for at in (theft or {}).get("refusals", ()):
                add(advisor.OTHER, "MEDIUM", at)
            for task in (theft or {}).get("short", ()):
                add(advisor.OTHER, "MEDIUM", task["at"])
        case = advisor.make_case("windows", rows, traps_set=["decoy_files"] if self.traps.record else [])
        with self.lock:
            self.demo, self.case = demo, case
            # The same findings growing older or repeating are not a new question.
            self.key = json.dumps([demo, [(f["rule"], f["severity"]) for f in case["findings"]]])

    def snapshot(self):
        with self.lock:
            answer = self.answer if self.answer and self.answered == self.key and self.answer["model"] == self.model else None
            advice = advisor.advise(self.case, answer)
            return dict(advice=advice, answered=answer and answer["at"], model=self.model, models=self.models,
                        looked=self.looked, problem=self.problem, failed=self.failed, doing=self.doing,
                        progress=self.progress, test=self.test, traps=self.traps.snapshot())
