"""Web server worker crashes: memory faults in nginx and Apache workers, one at a time and in bursts.

A memory-corruption exploit against a web server (a heap overflow in its HTTP/2 code, say) often crashes a worker
before it works: the attacker's guess about the heap is wrong, a write lands on the wrong object, and the worker dies
on a fault signal. nginx and Apache start a new worker at once and keep serving, so the only trace is a line in the
error log, which nobody reads while the site still answers:

* nginx: ``worker process 5678 exited on signal 11 (core dumped)``;
* Apache: ``AH00051: child pid 5678 exit signal Segmentation fault (11), possible coredump in /etc/apache2``;
* the kernel, for either: ``nginx[5678]: segfault at 0 ip ... error 4 in nginx[...]`` (kern.log, or
  ``journalctl -k -o short-iso``), and ``traps: nginx[5678] general protection fault ...``.

`megalodon web-crashes --input LOG` reads such a log and reports:

* ``WEB_WORKER_CRASH`` (MEDIUM): a web server worker ended on a fault signal (SIGSEGV 11, SIGBUS 7, SIGABRT 6,
  SIGILL 4, SIGFPE 8). One finding per server per hour, with the number of crashes it covers.
* ``WEB_CRASH_REPEAT`` (HIGH): 3 or more such crashes of one server within 10 minutes. Repeated memory faults are
  what failed exploit attempts against a memory bug look like; a broken module or bad hardware looks the same, so
  the finding asks for a check, not a conclusion.

Why now: in December 2026 OpenAI described "dynamic weird machine programming", in which GPT-6 Cyber steered an
exploit for CVE-2026-123007 (an nginx HTTP/2 heap overflow, fixed in nginx 1.31.9 and 1.30.7) while it ran. On a
heavily loaded Rocky Linux test server, the hand-written exploit stopped in every run observed, and the
model-driven one reached code execution in every trial (OpenAI gave no trial counts). The written exploit stopped
where going on would have crashed the worker; the model looked at live memory and chose another path. So an
adaptive exploit may crash nothing at all: a clean error log does not show that no one tried. What crashes still
show is the clumsier attempts, scanners that fire published exploits, and the early tries of anyone tuning one.

A signal 9 (killed, often by the out-of-memory killer) or 15 (asked to stop) is not a fault and is not reported.

Read only, bounded like the access log review: input up to 64 MiB, lines up to 8 KiB, at most 500 findings. Times
are kept as the log wrote them (nginx and Apache write local time without a zone), so windows are measured within
one log; mixing logs written in different zones can split or join bursts.
"""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
import re
from typing import Any, Iterable

from .web_review import read_lines  # noqa: F401  (the same bounded reader, re-exported for the CLI)

SCHEMA = "megalodon-web-crash-review-v1"
CRASH_RULE = "WEB_WORKER_CRASH"
REPEAT_RULE = "WEB_CRASH_REPEAT"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
RULES = {
    CRASH_RULE: ("MEDIUM", ["T1190"], "A web server worker ended on a fault signal and was replaced."),
    REPEAT_RULE: ("HIGH", ["T1190", "T1499.004"],
                  "A web server's workers crashed on fault signals again and again within minutes: what failed "
                  "exploit attempts against a memory bug look like."),
}
# The signals that end a process for a fault in what it ran, by number, with the name Linux gives each.
FAULT_SIGNALS = {4: "SIGILL", 6: "SIGABRT", 7: "SIGBUS", 8: "SIGFPE", 11: "SIGSEGV"}
_SIGNAL_NAMES = {"illegal instruction": 4, "aborted": 6, "bus error": 7, "floating point exception": 8,
                 "segmentation fault": 11}
# The process names of the web servers watched, as the kernel prints them (at most 15 characters).
SERVERS = {"nginx": "nginx", "openresty": "nginx", "apache2": "apache2", "httpd": "apache2"}
REPEAT_COUNT = 3
REPEAT_WINDOW = timedelta(minutes=10)
COOLDOWN = timedelta(hours=1)
MAX_LINE_BYTES = 8 * 1024
MAX_FINDINGS = 500
MAX_CRASHES = 200_000      # crash lines kept to be put in time order; past it, later ones are counted as dropped
# nginx and the kernel can both log one crash, a moment apart: the same worker and signal within this is one crash.
# A process number used again later (after a reboot, or once numbers wrap) is a new worker.
DUPLICATE_WINDOW = timedelta(seconds=60)
_MONTHS = {name: number for number, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}

_NGINX = re.compile(r"^(?P<stamp>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[\w+\] \d+#\d+: "
                    r"worker process (?P<pid>\d{1,10}) exited on signal (?P<signal>\d{1,3})\b")
_APACHE = re.compile(r"^\[(?:\w{3} )?(?P<month>\w{3}) +(?P<day>\d{1,2}) (?P<time>\d\d:\d\d:\d\d)(?:\.\d+)? "
                     r"(?P<year>\d{4})\].*?\bchild pid (?P<pid>\d{1,10}) exit signal (?P<name>[A-Za-z ]{1,40}?) "
                     r"\((?P<signal>\d{1,3})\)")
_ISO = re.compile(r"^(?P<stamp>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\S* \S+ kernel: (?P<rest>.*)$")
_CLASSIC = re.compile(r"^(?P<month>\w{3}) +(?P<day>\d{1,2}) (?P<time>\d\d:\d\d:\d\d) \S+ kernel: (?P<rest>.*)$")
# How any line of those logs starts, a crash or not. An error log's messages can run over several lines, so one such
# line is enough; a file with none is some other file, and finding no crash in it says nothing.
_LOG_LINE = re.compile(r"^(?:\d{4}/\d\d/\d\d \d\d:\d\d:\d\d \[\w+\] |\[(?:\w{3} )?\w{3} +\d{1,2} \d\d:\d\d:\d\d(?:\.\d+)? \d{4}\]"
                       r"|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S* \S+ \S|[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d \S+ \S"
                       r"|-- (?:Boot [0-9a-f]{32}|No entries|Journal begins at .*|Logs begin at .*) ?-*)")      # journalctl's own
FORMATS = "an nginx or Apache error log, or a kernel log"
_SEGFAULT = re.compile(r"^(?:\[\s*\d+\.\d+\] )?(?:traps: )?(?P<comm>[\w.\-]{1,15})\[(?P<pid>\d{1,10})\]:? "
                       r"(?P<what>segfault at|general protection(?: fault)?|trap invalid opcode|trap divide error)")
_KERNEL_SIGNAL = {"segfault at": 11, "general protection": 11, "general protection fault": 11,
                  "trap invalid opcode": 4, "trap divide error": 8}


def _stamp(text: str, layout: str) -> datetime | None:
    """The time a line gives, or None for a date that does not exist (a 42nd month, February 30)."""
    try:
        return datetime.strptime(text, layout)
    except ValueError:
        return None


def parse(line: str, reference: datetime) -> tuple[datetime, str, int, str, str] | None:
    """(time, server, signal, pid, source kind) for a line that records a web server worker's fault, or None.

    `reference` dates a classic syslog line, which carries no year: the latest year that does not put it more than
    a day after `reference`.
    """
    match = _NGINX.match(line)
    if match:
        signal = int(match["signal"])
        when = _stamp(match["stamp"], "%Y/%m/%d %H:%M:%S")
        if when is None:
            return None
        return (when, "nginx", signal, match["pid"], "nginx error log") if signal in FAULT_SIGNALS else None
    match = _APACHE.match(line)
    if match and match["month"] in _MONTHS:
        signal = int(match["signal"])
        if signal not in FAULT_SIGNALS:
            return None
        hour, minute, second = (int(part) for part in match["time"].split(":"))
        try:
            when = datetime(int(match["year"]), _MONTHS[match["month"]], int(match["day"]), hour, minute, second)
        except ValueError:
            return None
        return when, "apache2", signal, match["pid"], "Apache error log"
    match = _ISO.match(line)
    when = None
    if match:
        when, rest = _stamp(match["stamp"], "%Y-%m-%dT%H:%M:%S"), match["rest"]
        if when is None:
            return None
    else:
        match = _CLASSIC.match(line)
        if not match or match["month"] not in _MONTHS:
            return None
        rest = match["rest"]
        hour, minute, second = (int(part) for part in match["time"].split(":"))
        for year in (reference.year + 1, reference.year, reference.year - 1):
            try:
                candidate = datetime(year, _MONTHS[match["month"]], int(match["day"]), hour, minute, second)
            except ValueError:
                continue
            if candidate <= reference + timedelta(days=1):
                when = candidate
                break
        if when is None:
            return None
    fault = _SEGFAULT.match(rest)
    if not fault or fault["comm"] not in SERVERS:
        return None
    return when, SERVERS[fault["comm"]], _KERNEL_SIGNAL[fault["what"]], fault["pid"], "kernel log"


class CrashReviewer:
    def __init__(self, *, reference: datetime | None = None, since: datetime | None = None):
        self.reference = (reference or datetime.now()).replace(tzinfo=None)
        self.since = since.replace(tzinfo=None) if since is not None else None
        self.before_window = 0
        self.findings: list[dict[str, Any]] = []
        self.counts: Counter = Counter()
        self.lines = self.crashes = self.skipped_long = self.known = 0
        self.signals: Counter = Counter()
        self.sources: Counter = Counter()
        self.seen: dict[tuple[str, str, int], datetime] = {}   # (server, pid, signal): when last seen
        self.pending: list[tuple[datetime, int, str, int, str, str]] = []
        self.dropped = 0
        self.recent: dict[str, deque] = defaultdict(deque)
        self.last: dict[tuple[str, str], datetime] = {}
        self.open_crash: dict[str, dict[str, Any]] = {}
        self.first: datetime | None = None
        self.latest: datetime | None = None

    def feed(self, lines: Iterable[bytes]) -> None:
        for raw in lines:
            self.lines += 1
            if len(raw) > MAX_LINE_BYTES:
                self.skipped_long += 1
                continue
            text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            self.known += _LOG_LINE.match(text) is not None
            parsed = parse(text, self.reference)
            if not parsed:
                continue
            if len(self.pending) >= MAX_CRASHES:
                self.dropped += 1
                continue
            when, server, signal, pid, source = parsed
            self.pending.append((when, len(self.pending), server, signal, pid, source))

    def not_understood(self, lines: int, known: int) -> str | None:
        """What to say of `lines` lines when none of them is one of these logs' own, or None."""
        if known or not lines:
            return None
        return (f"this log was not understood: none of its {lines} line{'' if lines == 1 else 's'} is from "
                f"{FORMATS}, so crashes were not looked for")

    def _flush(self) -> None:
        """Take the crashes in time order: a log can be read in reverse, or slices joined out of order."""
        pending, self.pending = sorted(self.pending), []
        for when, _, server, signal, pid, source in pending:
            if self.since is not None and when < self.since:
                self.before_window += 1     # an older crash, already reported by an earlier scheduled check
                continue
            self._crash(when, server, signal, pid, source)

    def _crash(self, when: datetime, server: str, signal: int, pid: str, source: str) -> None:
        # nginx and the kernel can both log one crash: keep the first line for a worker and signal.
        key = (server, pid, signal)
        earlier = self.seen.get(key)
        self.seen[key] = when
        if earlier is not None and when - earlier <= DUPLICATE_WINDOW:
            return
        self.crashes += 1
        self.signals[FAULT_SIGNALS[signal]] += 1
        self.sources[source] += 1
        self.first = when if self.first is None else min(self.first, when)
        self.latest = when if self.latest is None else max(self.latest, when)
        recent = self.recent[server]
        recent.append(when)
        while recent and when - recent[0] > REPEAT_WINDOW:
            recent.popleft()
        open_crash = self.open_crash.get(server)
        if open_crash is not None and when - datetime.fromisoformat(open_crash["first_seen"]) <= COOLDOWN:
            open_crash["crashes"] += 1
            open_crash["evidence"]["crashes"] += 1
            open_crash["last_seen"] = when.isoformat()
        elif self._take(CRASH_RULE, server, when):
            self.open_crash[server] = self._finding(
                CRASH_RULE, server, when,
                evidence={"crashes": 1, "signal": FAULT_SIGNALS[signal], "worker_pid": pid, "source": source},
                summary=f"One {server} worker (pid {pid}) ended on {FAULT_SIGNALS[signal]} and was replaced.")
        if len(recent) >= REPEAT_COUNT and self._take(REPEAT_RULE, server, when):
            span = (recent[-1] - recent[0]).total_seconds()
            self._finding(
                REPEAT_RULE, server, when,
                evidence={"crashes_in_window": len(recent), "window_seconds": int(REPEAT_WINDOW.total_seconds()),
                          "span_seconds": int(span), "first_in_window": recent[0].isoformat()},
                summary=f"{len(recent)} {server} workers crashed on fault signals within {int(span)} seconds.")

    def _take(self, rule: str, server: str, when: datetime) -> bool:
        last = self.last.get((rule, server))
        if last is not None and when - last < COOLDOWN:
            return False
        self.last[(rule, server)] = when
        return True

    def _finding(self, rule: str, server: str, when: datetime, *, evidence: dict, summary: str) -> dict[str, Any]:
        severity, attack, meaning = RULES[rule]
        self.counts[severity] += 1
        finding = {"rule_id": rule, "severity": severity, "attack": list(attack), "server": server,
                   "location": f"{server} workers",
                   "first_seen": when.isoformat(), "last_seen": when.isoformat(), "summary": summary,
                   "meaning": meaning, "evidence": evidence,
                   "next_steps": [
                       f"Check that {server} has its latest security fix: `megalodon vulns check`, and the "
                       "vendor's advisories for the version running.",
                       "Read the error log lines just before each crash and the access log for the same minutes, "
                       "for one address or one kind of request in common (HTTP/2 in particular).",
                       "Keep any core dump private: it can hold request data and keys.",
                   ]}
        finding["crashes"] = evidence.get("crashes", evidence.get("crashes_in_window"))
        if len(self.findings) < MAX_FINDINGS:
            self.findings.append(finding)
        else:
            rank = SEVERITIES.index
            weakest = max(range(len(self.findings)), key=lambda i: rank(self.findings[i]["severity"]))
            if rank(severity) < rank(self.findings[weakest]["severity"]):
                self.findings[weakest] = finding
        return finding

    def report(self, source: str) -> dict[str, Any]:
        self._flush()
        findings = sorted(self.findings, key=lambda f: (SEVERITIES.index(f["severity"]), f["first_seen"]))
        return {
            "schema": SCHEMA,
            "source": source,
            "lines_read": self.lines,
            "lines_too_long": self.skipped_long,
            "not_understood": self.not_understood(self.lines, self.known),
            "crashes_dropped": self.dropped,
            "since": self.since.isoformat() if self.since is not None else None,
            "crashes_before_since": self.before_window,
            "fault_crashes": self.crashes,
            "crashes_by_signal": dict(sorted(self.signals.items())),
            "crashes_by_source": dict(sorted(self.sources.items())),
            "first_crash": self.first.isoformat() if self.first else None,
            "last_crash": self.latest.isoformat() if self.latest else None,
            "severity_counts": {severity: self.counts.get(severity, 0) for severity in SEVERITIES},
            "findings": findings,
            "limits": [
                "No crashes does not mean no attack: an exploit that reads memory and adapts as it runs (OpenAI's "
                "December 2026 nginx demonstration) can avoid crashing a worker at all.",
                "The crash line names no client: which request crashed a worker is not in it. Compare the access "
                "log for the same minutes.",
                "A buggy module, bad memory or an out-of-date build crashes workers too; a burst asks for a check, "
                "not a conclusion.",
                "Signals 9 and 15 (killed, asked to stop) are not faults and are not counted.",
                "Times are as the log wrote them, without a zone.",
            ],
        }


def review(lines: Iterable[bytes], *, source: str, reference: datetime | None = None,
           since: datetime | None = None) -> dict[str, Any]:
    reviewer = CrashReviewer(reference=reference, since=since)
    reviewer.feed(lines)
    return reviewer.report(source)


# The logs `megalodon web-crashes check` reads on this machine when none is named: each web server's error log
# where Debian, Ubuntu, Fedora and RHEL put it, and the kernel's log (kern.log, or messages where there is none).
DEFAULT_LOGS = ("/var/log/nginx/error.log", "/var/log/apache2/error.log", "/var/log/httpd/error_log",
                "/var/log/kern.log")
KERNEL_FALLBACK = "/var/log/messages"


def default_logs(hours: float, *, now: float | None = None, logs: Iterable[str] = DEFAULT_LOGS,
                 fallback: str = KERNEL_FALLBACK) -> list[str]:
    """The logs present here, each with its last rotated copy (``.1``) when that was written within `hours`, so a
    daily rotation does not hide the crashes just before it."""
    import os
    import time
    now = time.time() if now is None else now
    found = []
    logs = list(logs)
    if not os.path.lexists(logs[-1]) and os.path.lexists(fallback):
        logs[-1] = fallback
    for path in logs:
        rotated = f"{path}.1"
        try:
            if os.path.lexists(rotated) and now - os.lstat(rotated).st_mtime <= hours * 3600:
                found.append(rotated)
        except OSError:
            pass
        if os.path.lexists(path):
            found.append(path)
    return found


def _installed_servers() -> list[str]:
    import shutil
    return [name for name in ("nginx", "apache2", "httpd") if shutil.which(name, path="/usr/sbin:/usr/bin:/sbin:/bin")]


def check(paths: Iterable[str], *, hours: float, now: datetime | None = None, read=None,
          installed=None, named: bool = False) -> dict[str, Any]:
    """One scheduled look at this machine's logs: crashes within the last `hours`, every log in one review (so a
    crash nginx and the kernel both logged counts once), and a gap for each log that could not be read."""
    from .validation import ValidationError
    read = read or read_lines
    now = (now or datetime.now()).replace(tzinfo=None)
    paths = list(paths)
    gaps: list[str] = []
    readable: list[str] = []

    def lines():
        for path in paths:
            before = reviewer.lines, reviewer.known
            try:
                for line in read(path):
                    yield line
                readable.append(path)
                said = reviewer.not_understood(reviewer.lines - before[0], reviewer.known - before[1])
                if said:
                    gaps.append(f"{path}: {said}")
            except (ValidationError, OSError) as exc:
                text = str(exc)
                if "cannot be opened" in text and ("Permission" in text or "not permitted" in text):
                    gaps.append(f"{path} could not be read: it needs root or the adm group")
                else:
                    gaps.append(f"{path} could not be read: {text}")

    reviewer = CrashReviewer(reference=now, since=now - timedelta(hours=hours))
    reviewer.feed(lines())
    report = reviewer.report(", ".join(paths) or "none")
    report["schema"] = CHECK_SCHEMA
    report["logs_read"] = readable
    report["hours"] = hours
    servers = installed() if installed is not None else _installed_servers()
    from pathlib import PurePosixPath
    if not named and servers and not any(PurePosixPath(path).parent.name in ("nginx", "apache2", "httpd")
                                         for path in paths):
        # A machine with no web server has nothing to report here; one with a server but no log is not watched.
        gaps.append(f"{', '.join(servers)} is installed, but no error log was found where it usually writes one "
                    "(/var/log/nginx, /var/log/apache2, /var/log/httpd): name it with --log")
    report["gaps"] = gaps
    return report


CHECK_SCHEMA = "megalodon-web-crash-check-v1"
