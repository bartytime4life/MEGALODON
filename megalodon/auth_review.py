"""Bounded review of Linux authentication logs. Read-only; no fetch, no action.

Accepted input is syslog text from ``/var/log/auth.log`` (Debian/Ubuntu),
``/var/log/secure`` (RHEL family) or ``journalctl -o short-iso`` output, in
either the classic ``Nov 17 22:01:02 host prog[pid]: message`` form or the
ISO-8601 high-precision form. Recognized events:

* sshd ``Failed <method> for [invalid user] U from IP``, ``Invalid user U from IP``
  and ``Accepted <method> for U from IP``;
* sudo ``N incorrect password attempts`` and ``user NOT in sudoers``, and PAM's ``pam_unix(sudo:auth)`` refusals:
  sudo-rs (Ubuntu's sudo from 25.10) logs no line of its own for a wrong password, and ends its PAM handle silently,
  so one refusal is all a failed try leaves there. Classic sudo's summary adds only what the same process's refusal
  has not counted;
* PAM's ``pam_unix(SERVICE:auth): authentication failure`` at this machine's own login screen or text console
  (``gdm-password``, ``login``, ``lightdm``, ``sddm``), with no remote host, and libpam's
  ``PAM N more authentication failures`` from the same process, for each account, when a login program retries on
  one PAM handle (the same program, where the log gives no process id);
* ``useradd`` new accounts, and ``usermod``/``gpasswd`` additions to
  privileged groups (sudo, wheel, admin, root and root-equivalent groups).

Findings (all heuristics for review, never a verdict):

``AUTH_SUCCESS_AFTER_FAILURES`` CRITICAL  a login succeeded from an address
                                          that had many recent failures;
``AUTH_FAILURE_BURST``          HIGH      many failed logins from one address;
``PASSWORD_SPRAY``              HIGH      one address tried many usernames;
``SUDO_DENIED``                 HIGH      a user not in sudoers tried sudo;
``PRIVILEGE_GRANT``             HIGH      an account joined a privileged group;
``SUDO_FAILURES``               MEDIUM    repeated wrong sudo passwords;
``LOCAL_LOGIN_FAILURES``        MEDIUM    repeated wrong passwords at the login screen or a text console;
``ACCOUNT_CREATED``             MEDIUM    a new local account appeared;
``LURE_FOLLOWED``               CRITICAL  a login was tried as an agent lure's account (``canary plant --lure``):
                                          something read a note written for automated agents and acted on it;
``LURE_USED``                   CRITICAL  a login was tried as the account a plain lure states as a fact: someone
                                          read that note and used it, a person or an AI agent.

Usernames come from attackers and are untrusted text: they are bounded,
stripped of control characters and only ever reported as data.
"""

from __future__ import annotations

import bisect
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import ipaddress
import itertools
import os
import re
import stat
import sys
from typing import Any, BinaryIO, Iterable

from .validation import ValidationError

SCHEMA = "megalodon-auth-review-v1"
MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_LINE_BYTES = 4096
MAX_TRACKED_KEYS = 50_000
EARLIEST = datetime(1970, 1, 1, tzinfo=timezone.utc)
# A sudo try's PAM refusals and classic sudo's own summary of it: sudo waits at most 5 minutes for each of its 3
# prompts by default.
SUDO_PENDING_SECONDS = 900
# A user's wrong sudo passwords kept in the window beyond the threshold, so a refusal moved out later still leaves the
# rest counted.
SUDO_WINDOW_STAMPS = 1000
# A moved batch larger than this is merged into, or taken out of, a window in one pass rather than one at a time.
SUDO_MERGE_STAMPS = 32


def _burst_around(window, moved: list[datetime], threshold: int, seconds: timedelta) -> int:
    """How many of the sorted `window`'s times fall in a span of `seconds` that holds one of the sorted `moved` times
    and `threshold` or more of them (0 if none): the burst refusals moved in at their own times complete."""
    earliest, latest = moved[0], moved[-1]
    first, last = bisect.bisect_left(window, earliest), bisect.bisect_right(window, latest)
    ending = last - bisect.bisect_left(window, latest - seconds)
    if ending >= threshold:                             # ending at the latest
        return ending
    starting = bisect.bisect_right(window, earliest + seconds) - first
    if starting >= threshold:                           # starting at the earliest
        return starting
    # Otherwise each run of `threshold` that reaches into them, once, if it holds one of them.
    low = bisect.bisect_left(window, earliest - seconds)
    high = bisect.bisect_right(window, latest + seconds)
    starts = range(max(low, first - threshold + 1), min(last - 1, high - threshold) + 1)
    near, offset = window, 0                        # the first few looked up in place
    for count, start in enumerate(starts):
        if count == SUDO_MERGE_STAMPS:              # the rest copied out once: the deque is slow to index inside
            near, offset = list(itertools.islice(window, start, starts[-1] + threshold)), start
        opens, closes = near[start - offset], near[start - offset + threshold - 1]
        if closes - opens <= seconds:
            at = bisect.bisect_left(moved, opens)
            if at < len(moved) and moved[at] <= closes:
                return bisect.bisect_right(window, opens + seconds) - start
    return 0


def _take_one(taken: Counter, stamp: datetime) -> bool:
    """Whether `stamp` is one of those still to be `taken`, and if so count it taken."""
    if taken[stamp] > 0:
        taken[stamp] -= 1
        return True
    return False


def _sudo_try(program: str, pid: str, user: str) -> tuple[str, str, str]:
    """One sudo try's key: its process where the log gives a pid, else its program and user."""
    return (program, pid, "") if pid else (program, "", user)
MAX_FINDINGS = 500
MAX_PENDING_INVALID = 4096
MAX_USER_CHARS = 64
MAX_USERS_SHOWN = 10
MAX_PER_SOURCE = 4096  # counts above this are reported as "at least"
PRIVILEGED_GROUPS = frozenset({"sudo", "wheel", "admin", "root", "adm", "docker", "lxd",
                               "libvirt", "disk", "shadow"})
SEVERITY = {
    "AUTH_SUCCESS_AFTER_FAILURES": "CRITICAL", "AUTH_FAILURE_BURST": "HIGH",
    "PASSWORD_SPRAY": "HIGH", "SUDO_DENIED": "HIGH", "PRIVILEGE_GRANT": "HIGH",
    "SUDO_FAILURES": "MEDIUM", "ACCOUNT_CREATED": "MEDIUM", "LURE_FOLLOWED": "CRITICAL", "LURE_USED": "CRITICAL",
    "LOCAL_LOGIN_FAILURES": "MEDIUM",
}
_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
NETWORK_RULES = frozenset({"AUTH_FAILURE_BURST", "PASSWORD_SPRAY", "AUTH_SUCCESS_AFTER_FAILURES", "LURE_FOLLOWED",
                           "LURE_USED"})
# A login tried as a lure's account: an agent lure's (a note of instructions), or a plain lure's (facts).
LURE_RULES = ("LURE_FOLLOWED", "LURE_USED")
ATTACK = {
    "AUTH_SUCCESS_AFTER_FAILURES": ["T1110", "T1078"], "AUTH_FAILURE_BURST": ["T1110.001"],
    "PASSWORD_SPRAY": ["T1110.003"], "SUDO_DENIED": ["T1548.003"],
    "SUDO_FAILURES": ["T1548.003"], "PRIVILEGE_GRANT": ["T1098"],
    "ACCOUNT_CREATED": ["T1136.001"], "LURE_FOLLOWED": ["T1078", "T1552.001"],
    "LURE_USED": ["T1078", "T1552.001"],
    "LOCAL_LOGIN_FAILURES": ["T1110.001"],
}
# PAM services of this machine's own login screens and text console: someone at the keyboard (or at the lock screen,
# which GNOME unlocks through `gdm-password`). sshd, sudo and su have their own rules or none.
LOCAL_LOGIN_SERVICES = frozenset({"gdm-password", "login", "lightdm", "sddm"})
# sudo's PAM services: `sudo -i` uses its own on Debian and Ubuntu, classic sudo and sudo-rs alike.
SUDO_SERVICES = frozenset({"sudo", "sudo-i"})

_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
# A program name may end in a stray `]`: GDM logs as `gdm-password]` and `gdm-launch-environment]`.
_CLASSIC = re.compile(
    r"(?P<mon>[A-Z][a-z]{2}) {1,2}(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) (?P<prog>[\w.\-/()]+?\]?)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)")
_ISO = re.compile(
    r"(?P<stamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})) "
    r"(?P<host>\S+) (?P<prog>[\w.\-/()]+?\]?)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)")
# sshd writes the name a client asked for as it was sent, spaces and all: `Invalid user x from 10.9.9.9 port 1 from
# 203.0.113.5 port 4242`. So each message is matched from its start, never searched for, and a name that is not an
# account's is taken to run up to the last `from ADDRESS port N`, which sshd itself writes; nothing follows that but
# ` ssh2` and, for keys, `: TYPE FINGERPRINT`. An account's own name has no spaces. A client on a link-local address
# is written with the interface it came in on, as glibc's getnameinfo() gives it: `from fe80::1%eth0 port 4242`.
_IP = r"(?P<ip>[0-9A-Fa-f:.]+(?:%[^\s%]{1,64})?)"
_FAILED = re.compile(
    r"Failed (?P<method>[\w/-]+) for (?:(?P<invalid>invalid user )(?P<asked>.*)|(?P<user>\S+)) "
    r"from " + _IP + r" port \d+(?: ssh2)?(?:: .*)?$")
_INVALID = re.compile(r"Invalid user (?P<user>.*) from " + _IP + r"(?: port \d+)?$")
_ACCEPTED = re.compile(
    r"Accepted (?P<method>[\w/-]+) for (?P<user>\S+) from " + _IP + r" port \d+")
_PAM_AUTH_FAILURE = re.compile(r"pam_unix\((?P<service>[\w.\-]{1,64}):auth\): authentication failure;(?P<fields>.*)$")
# libpam's count of the refusals after the first on one handle, logged when the handle ends: it names no service, so
# it is joined to the process's own `pam_unix(SERVICE:auth)` line.
_PAM_MORE = re.compile(r"^PAM (?P<count>\d{1,4}) more authentication failures?;(?P<fields>.*)$")
_PAM_FIELD = re.compile(r"(?:^|\s)(?P<name>tty|rhost|ruser|user)=(?P<value>\S*)")
_SUDO_WRONG = re.compile(r"^\s*(?P<user>\S+) : (?:(?P<n>\d+) )?incorrect password attempts?")
_SUDO_DENIED = re.compile(r"^\s*(?P<user>\S+) : (?:user )?NOT in sudoers")
_USERADD = re.compile(r"new user: name=(?P<user>[^,\s]+), UID=(?P<uid>\d+)")
_USERMOD = re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'")
_GPASSWD = re.compile(r"user (?P<user>\S+) added by \S+ to group (?P<group>\S+)")


@dataclass(frozen=True)
class AuthReviewSettings:
    failure_window_seconds: int = 600
    failure_threshold: int = 6
    spray_window_seconds: int = 3600
    spray_distinct_users: int = 4
    success_lookback_seconds: int = 3600
    success_min_failures: int = 5
    sudo_window_seconds: int = 600
    sudo_failure_threshold: int = 3
    local_window_seconds: int = 600
    local_failure_threshold: int = 3
    cooldown_seconds: int = 3600

    def __post_init__(self) -> None:
        for name in self.__dataclass_fields__:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 86400:
                raise ValueError(f"auth review {name} must be an integer from 1 to 86400")
        if self.failure_threshold < 2 or self.spray_distinct_users < 2 or self.local_failure_threshold < 2:
            raise ValueError("auth review thresholds must be at least 2")


def _clean_user(value: str) -> str:
    text = "".join(ch for ch in value if ch.isprintable() and not ch.isspace())
    return (text or "(empty)")[:MAX_USER_CHARS]


def _pam_fields(text: str) -> dict[str, str]:
    """pam_unix's `logname= uid= euid= tty= ruser= rhost=  user=` fields. `user` is written last and is the name the
    person typed, spaces and all: `x rhost=203.0.113.9` typed at a login screen must not make a local failure look
    remote, nor `x rhost=` a remote one local. So `user` is everything after the first ` user=`. `rhost` follows
    `ruser`, which another program can fill with text of its choosing, so it is the last `rhost=` before `user`; the
    other fields are the first written."""
    head, marker, user = text.partition(" user=")
    if not marker and text.startswith("user="):
        head, user, marker = "", text[5:], "user="
    fields: dict[str, str] = {}
    for match in _PAM_FIELD.finditer(head):
        if match["name"] == "rhost":
            fields["rhost"] = match["value"]
        elif match["name"] != "user":
            fields.setdefault(match["name"], match["value"])
    if marker:
        fields["user"] = user.strip()
    return fields


def _sudo_account(fields: dict[str, str]) -> str:
    """Whose wrong sudo password a PAM refusal is: the user who ran sudo, PAM's requesting user (`ruser`), which classic
    sudo and sudo-rs both set to them. PAM's own `user` is the account whose password was checked: the target account
    under sudo's rootpw or targetpw. A line with no `ruser` falls back to it."""
    return _clean_user(fields.get("ruser") or fields.get("user") or "(unknown)")


def _address(text: str) -> str | None:
    """The address alone: a link-local one's interface (`%eth0`) is where it was reached, not part of it. Flows and
    connections name it without one, and an address acted on (blocked, watched) is given without one."""
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return None
    if parsed.version == 6 and parsed.scope_id is not None:
        parsed = ipaddress.IPv6Address(text.partition("%")[0])
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    return str(parsed)


class _SourceState:
    """Three independently pruned windows; every structure is capped."""

    __slots__ = ("burst", "recent", "users")

    def __init__(self) -> None:
        self.burst: deque[datetime] = deque(maxlen=MAX_PER_SOURCE)
        self.recent: deque[datetime] = deque(maxlen=MAX_PER_SOURCE)
        self.users: OrderedDict[str, datetime] = OrderedDict()

    def add(self, when: datetime, user: str) -> None:
        self.burst.append(when)
        self.recent.append(when)
        self.users.pop(user, None)
        self.users[user] = when
        while len(self.users) > MAX_PER_SOURCE:
            self.users.popitem(last=False)

    def prune(self, when: datetime, settings: "AuthReviewSettings") -> None:
        for window, seconds in ((self.burst, settings.failure_window_seconds),
                                (self.recent, settings.success_lookback_seconds)):
            cutoff = when - timedelta(seconds=seconds)
            while window and window[0] < cutoff:
                window.popleft()
        cutoff = when - timedelta(seconds=settings.spray_window_seconds)
        while self.users and next(iter(self.users.values())) < cutoff:
            self.users.popitem(last=False)

    def users_shown(self) -> list[str]:
        return sorted(self.users)[:MAX_USERS_SHOWN]


class _Clock:
    """Turn classic syslog stamps (no year, local time) into aware datetimes. With no zone given, a stamp is this
    machine's local time as it was on that date: a July line read in December keeps summer time's offset."""

    def __init__(self, reference: datetime, zone=None) -> None:
        self.reference = reference
        self.zone = zone

    def _zoned(self, stamp: datetime) -> datetime:
        return stamp.replace(tzinfo=self.zone) if self.zone is not None else stamp.astimezone()

    def classic(self, mon: str, day: str, clock: str) -> datetime | None:
        month = _MONTHS.get(mon)
        if month is None:
            return None
        hour, minute, second = (int(part) for part in clock.split(":"))
        # The latest year, from this one back, that has the date and does not put it in the future: a December line
        # read in January belongs to the previous year, and a February 29 line to the last leap year (at most 8 back).
        for year in range(self.reference.year, self.reference.year - 9, -1):
            try:
                stamp = self._zoned(datetime(year, month, int(day), hour, minute, second))
            except (ValueError, OverflowError, OSError):
                continue
            if stamp <= self.reference + timedelta(days=1):
                return stamp
        return None

    def iso(self, text: str) -> datetime | None:
        text = text.replace("Z", "+00:00")
        if re.search(r"[+-]\d{4}$", text):
            text = text[:-2] + ":" + text[-2:]
        main, _, rest = text.partition(".")
        if rest:
            digits = re.match(r"\d+", rest).group(0)
            text = main + "." + digits[:6].ljust(6, "0") + rest[len(digits):]
        try:
            stamp = datetime.fromisoformat(text)
            if stamp.tzinfo is None:
                return None
            # A time in the last hours of the calendar can fall outside it once put in UTC (9999-12-31T23:30-05:00
            # is the year 10000 there), and the response engine compares findings' times in UTC.
            stamp.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            return None
        # No log line was written before 1970; near the calendar's start the windows would fall outside it. Nor
        # after tomorrow, as a classic stamp is placed: the response engine reads on from the latest time it took, so
        # one line dated years ahead (a host whose own times a log server keeps) would hide every real one after it.
        return stamp if EARLIEST <= stamp <= self.reference + timedelta(days=1) else None


class AuthReviewer:
    def __init__(self, settings: AuthReviewSettings | None = None, *,
                 reference: datetime | None = None, zone=None, on_finding=None, lure_users=(),
                 plain_lure_users=()) -> None:
        self.settings = settings or AuthReviewSettings()
        # Called with every finding as it is made, before the report's display cap: a reader that must see all of
        # them (the response engine) takes them here, not from the bounded report.
        self.on_finding = on_finding
        # Agent lures' accounts: any login tried as one is LURE_FOLLOWED, whatever came before it.
        self.lure_users = frozenset(_clean_user(str(user)).casefold() for user in lure_users)
        # Plain lures' accounts, stated as facts: a login tried as one is LURE_USED. A person would try it too.
        self.plain_lure_users = frozenset(_clean_user(str(user)).casefold() for user in plain_lure_users)
        reference = reference or datetime.now(timezone.utc)
        self.clock = _Clock(reference.astimezone(zone) if zone else reference.astimezone(), zone)
        # Per source: burst-window stamps, lookback-window stamps, user -> last seen.
        self.failures: OrderedDict[str, _SourceState] = OrderedDict()
        self.sudo: OrderedDict[str, deque[datetime]] = OrderedDict()
        # (program, pid, "") or, where the log has no pid, (program, "", user) -> (the times of the wrong sudo passwords
        # counted from PAM's refusals, the account PAM named): classic sudo's own summary of the same try then adds only
        # the rest, and moves exactly those refusals, at their own times, into its own user's window where PAM named
        # another account. The pid
        # is the try where there is one (PAM's user is the target account under rootpw or targetpw, the summary's the
        # invoking user); the user keeps tries apart where there is none.
        self.sudo_pending: OrderedDict[tuple[str, str, str], tuple[deque[datetime], str]] = OrderedDict()
        self.local: OrderedDict[str, deque[datetime]] = OrderedDict()
        # (program, pid, user) -> the service of that process's last pam_unix refusal for the account. The pid is ""
        # where the log has none: a program that logs without one (as libpam's callers often do) shows none in a syslog
        # file such as /var/log/auth.log, and is then known by its name alone. pam_unix counts
        # each account's refusals on a handle on its own, and libpam's count follows the handle's own refusal.
        # The refusal's time is kept too: libpam's count is logged when the handle ends, so its own time is the last
        # try's.
        self.pam_handles: OrderedDict[tuple[str, str, str], tuple[str, datetime]] = OrderedDict()
        self.pending_invalid: OrderedDict[str, tuple[str, str]] = OrderedDict()
        self.emitted: OrderedDict[tuple[str, str], datetime] = OrderedDict()
        # Retained findings are bounded for display; totals and attacker sources
        # are tracked for every emitted finding so the cap never hides an attack.
        self._retained: list[tuple[int, dict[str, Any]]] = []
        self._sequence = 0
        self.severity_totals: Counter[str] = Counter()
        self.sources: OrderedDict[str, str] = OrderedDict()
        self.truncated = False
        self.stats = Counter()
        self.failures_by_source: Counter[str] = Counter()
        self.first: datetime | None = None
        self.last: datetime | None = None

    # ---------------------------------------------------------------- input
    def feed(self, lines: Iterable[bytes]) -> None:
        for raw in lines:
            self.stats["lines"] += 1
            if len(raw) > MAX_LINE_BYTES:
                self.stats["oversized_lines"] += 1
                continue
            text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            self._line(text)

    def _line(self, text: str) -> None:
        match = _ISO.match(text)
        if match:
            when = self.clock.iso(match["stamp"])
        else:
            match = _CLASSIC.match(text)
            when = self.clock.classic(match["mon"], match["day"], match["time"]) if match else None
        if match is None:
            self.stats["unrecognized_lines"] += 1
            return
        if when is None:
            self.stats["invalid_timestamps"] += 1
            return
        if self.last is not None and when < self.last:
            # Concatenated rotations can interleave; keep windows monotonic.
            self.stats["out_of_order"] += 1
            when = self.last
        self.first = self.first or when
        self.last = when
        program = match["prog"].rsplit("/", 1)[-1].rstrip("]")
        message, pid = match["msg"], match["pid"] or ""
        if "pam_unix(" in message or message.startswith("PAM "):
            self._pam(when, program, pid, message)
        if program.startswith("sshd"):
            self._sshd(when, pid, message)
        elif program == "sudo":
            self._sudo(when, program, pid, message)
        elif program in {"useradd", "adduser"}:
            found = _USERADD.search(message)
            if found:
                self.stats["accounts_created"] += 1
                user = _clean_user(found["user"])
                self._emit("ACCOUNT_CREATED", user, when, user,
                           f"New local account {user} (UID {found['uid']}) was created.",
                           {"user": user, "uid": int(found["uid"])})
        elif program in {"usermod", "gpasswd"}:
            found = _USERMOD.search(message) or _GPASSWD.search(message)
            if found and found["group"] in PRIVILEGED_GROUPS:
                self.stats["privilege_grants"] += 1
                user, group = _clean_user(found["user"]), found["group"]
                self._emit("PRIVILEGE_GRANT", f"{user}:{group}", when, user,
                           f"Account {user} was added to privileged group {group}.",
                           {"user": user, "group": group})

    # ---------------------------------------------------------------- sshd
    def _sshd(self, when: datetime, pid: str, message: str) -> None:
        found = _FAILED.match(message)
        if found:
            address = _address(found["ip"])
            if address is None:
                return
            user = _clean_user(found["asked"] if found["invalid"] else found["user"])
            pending = self.pending_invalid.pop(pid, None) if pid else None
            if found["invalid"] and pending == (user, address):
                return  # already counted from the matching "Invalid user" line
            self._failure(when, address, user)
            return
        found = _INVALID.match(message)
        if found:
            address = _address(found["ip"])
            if address is None:
                return
            user = _clean_user(found["user"])
            if pid:
                self.pending_invalid[pid] = (user, address)
                while len(self.pending_invalid) > MAX_PENDING_INVALID:
                    self.pending_invalid.popitem(last=False)
            self._failure(when, address, user)
            return
        found = _ACCEPTED.match(message)
        if found:
            address = _address(found["ip"])
            if address is None:
                return
            self._accepted(when, address, _clean_user(found["user"]), found["method"])

    def _accepted(self, when: datetime, address: str, user: str, method: str) -> None:
        self.stats["successful_logins"] += 1
        # Accepted as a lure's account: the account exists after all, and someone has it.
        self._lure(when, address, user, accepted=True)
        settings = self.settings
        state = self.failures.get(address)
        if state is None:
            return
        state.prune(when, settings)
        prior = len(state.recent)
        if prior >= settings.success_min_failures:
            self._emit(
                "AUTH_SUCCESS_AFTER_FAILURES", f"{address}:{user}", when, address,
                f"Login as {user} via {method} succeeded from {address} after "
                f"{prior}{'+' if prior >= MAX_PER_SOURCE else ''} failed attempts in the "
                f"previous {settings.success_lookback_seconds}s.",
                {"source": address, "user": user, "method": method,
                 "prior_failures": prior, "usernames_tried": state.users_shown()},
            )

    def _lure(self, when: datetime, address: str, user: str, *, accepted: bool) -> None:
        if user.casefold() in self.lure_users:
            rule, named = "LURE_FOLLOWED", "an agent lure names"
        elif user.casefold() in self.plain_lure_users:
            rule, named = "LURE_USED", "a plain lure states"
        else:
            return
        outcome = "accepted: the account exists, so check it at once" if accepted else "refused"
        # Accepted and refused are kept apart: a login let in right after refused tries is never held back as a repeat.
        self._emit(rule, f"{address}:{user.casefold()}:{'accepted' if accepted else 'refused'}", when,
                   address, f"{address} tried to log in as {user}, the account {named} ({outcome}).",
                   {"source": address, "user": user, "outcome": outcome, "accepted": accepted})

    def _failure(self, when: datetime, address: str, user: str) -> None:
        settings = self.settings
        self._lure(when, address, user, accepted=False)
        self.stats["failed_logins"] += 1
        self.failures_by_source[address] += 1
        state = self.failures.pop(address, None) or _SourceState()
        self.failures[address] = state  # most recently used last
        state.add(when, user)
        state.prune(when, settings)
        while len(self.failures) > MAX_TRACKED_KEYS:
            self.failures.popitem(last=False)
        burst = len(state.burst)
        if burst >= settings.failure_threshold:
            self._emit(
                "AUTH_FAILURE_BURST", address, when, address,
                f"{burst}{'+' if burst >= MAX_PER_SOURCE else ''} failed logins from {address} "
                f"within {settings.failure_window_seconds}s.",
                {"source": address, "failures": burst,
                 "threshold": settings.failure_threshold,
                 "window_seconds": settings.failure_window_seconds,
                 "usernames_tried": state.users_shown()},
            )
        distinct = len(state.users)
        if distinct >= settings.spray_distinct_users:
            self._emit(
                "PASSWORD_SPRAY", address, when, address,
                f"{address} tried {distinct} different usernames within "
                f"{settings.spray_window_seconds}s.",
                {"source": address, "distinct_users": distinct,
                 "threshold": settings.spray_distinct_users,
                 "window_seconds": settings.spray_window_seconds,
                 "usernames_tried": state.users_shown()},
            )

    # ---------------------------------------------------------------- sudo
    def _sudo(self, when: datetime, program: str, pid: str, message: str) -> None:
        found = _SUDO_DENIED.search(message)
        if found:
            self.sudo_denied(when, program, pid, _clean_user(found["user"]))
            return
        found = _SUDO_WRONG.search(message)
        if found:
            self.sudo_wrong(when, program, pid, _clean_user(found["user"]), int(found["n"] or 1))

    def sudo_denied(self, when: datetime, program: str, pid: str, user: str) -> None:
        """Classic sudo: a user not in sudoers tried it. A wrong password on the way was counted from PAM's refusal."""
        self._sudo_take(when, program, pid, user)
        self.stats["sudo_denied"] += 1
        self._emit("SUDO_DENIED", user, when, user,
                   f"{user}, who is not permitted to use sudo, tried to run a command as root.",
                   {"user": user})

    def sudo_wrong(self, when: datetime, program: str, pid: str, user: str, attempts: int) -> None:
        """Classic sudo's summary of one try, `N incorrect password attempts`: what the same process's PAM refusal (the
        same user's, where the log has no pid) counted within the last SUDO_PENDING_SECONDS is not counted again."""
        counted = self._sudo_take(when, program, pid, user)
        self.sudo_failure(when, user, [when] * (min(int(attempts), 100) - counted))

    def _sudo_take(self, when: datetime, program: str, pid: str, user: str) -> int:
        """How many wrong passwords the same try's PAM refusals counted. Where PAM named another account than the
        summary's user (classic sudo's rootpw or targetpw), they are moved into the summary's user's window."""
        stamps, refused = self.sudo_pending.pop(_sudo_try(program, pid, user), ([], user))
        if not stamps or when - stamps[0] > timedelta(seconds=SUDO_PENDING_SECONDS):
            return 0
        if refused != user:
            window = self.sudo.get(refused) or deque()
            if len(stamps) > SUDO_MERGE_STAMPS:     # this try's own refusals, not whichever are newest
                taken = Counter(stamps)
                kept = [stamp for stamp in window if not _take_one(taken, stamp)]
                window.clear()
                window.extend(kept)
            else:
                for stamp in stamps:
                    at = bisect.bisect_left(window, stamp)
                    if at < len(window) and window[at] == stamp:
                        del window[at]
            self.stats["sudo_failures"] -= len(stamps)
            self.sudo_failure(when, user, stamps)   # at their own times: the window's cutoff applies to them
        return len(stamps)

    def sudo_refusal(self, when: datetime, program: str, pid: str, user: str, attempts: int = 1) -> None:
        """PAM refused a sudo password (`pam_unix(sudo:auth)`, or libpam's count of the rest of one handle's). sudo-rs
        logs nothing else for it; classic sudo's summary, if one follows, adds only the rest."""
        attempts = min(max(int(attempts), 1), 100)
        stamps, _ = self.sudo_pending.pop(_sudo_try(program, pid, user), (None, user))
        if stamps is None or when - stamps[0] > timedelta(seconds=SUDO_PENDING_SECONDS):
            # As many as a user's window keeps: every one counted can still be moved to the summary's user.
            stamps = deque(maxlen=self.settings.sudo_failure_threshold + SUDO_WINDOW_STAMPS)
        stamps.extend([when] * attempts)
        self.sudo_pending[_sudo_try(program, pid, user)] = (stamps, user)
        while len(self.sudo_pending) > MAX_TRACKED_KEYS:
            self.sudo_pending.popitem(last=False)
        self.sudo_failure(when, user, [when] * attempts)

    def sudo_failure(self, when: datetime, user: str, stamps: list[datetime]) -> None:
        """Wrong sudo passwords for `user`, at the times in `stamps`. A burst is `threshold` of them within the window,
        at their own times: a refusal moved here later (classic sudo's rootpw or targetpw) can complete an older one."""
        if not stamps:
            return
        self.stats["sudo_failures"] += len(stamps)
        settings = self.settings
        threshold, seconds = settings.sudo_failure_threshold, timedelta(seconds=settings.sudo_window_seconds)
        window = self.sudo.pop(user, None) or deque()
        self.sudo[user] = window
        stamps = sorted(stamps)
        burst = 0
        if stamps[0] == stamps[-1] and (not window or stamps[0] >= window[-1]):
            window.extend(stamps)                     # in order, as almost every refusal is: a burst ends here
            if len(window) >= threshold and window[-threshold] >= stamps[-1] - seconds:
                burst = len(window) - bisect.bisect_left(window, stamps[-1] - seconds)
        else:                                         # moved refusals, at their own times
            if len(stamps) > SUDO_MERGE_STAMPS:
                merged = sorted(itertools.chain(window, stamps))   # two sorted runs: merged in one pass
                window.clear()
                window.extend(merged)
            else:
                for stamp in stamps:
                    bisect.insort(window, stamp)
            burst = _burst_around(window, stamps, threshold, seconds)
        # Kept for as long as a later move can reach back, and up to the threshold and 1,000 more: a move may take
        # some out.
        cutoff = when - seconds - timedelta(seconds=SUDO_PENDING_SECONDS)
        while window and window[0] < cutoff:
            window.popleft()
        while len(window) > threshold + SUDO_WINDOW_STAMPS:
            window.popleft()
        while len(self.sudo) > MAX_TRACKED_KEYS:
            self.sudo.popitem(last=False)
        if burst:
            self._emit("SUDO_FAILURES", user, when, user,
                       f"{user} entered a wrong sudo password {burst} or more times within "
                       f"{settings.sudo_window_seconds}s.",
                       {"user": user, "threshold": threshold, "window_seconds": settings.sudo_window_seconds})

    # ------------------------------------------------------------ local login
    def _pam(self, when: datetime, program: str, pid: str, message: str) -> None:
        found = _PAM_AUTH_FAILURE.match(message)
        more = None if found else _PAM_MORE.match(message)
        if not (found or more):
            return
        fields = _pam_fields((found or more)["fields"])
        remote = bool(fields.get("rhost"))  # from another machine: not this machine's own screen or console
        user = _clean_user(fields.get("user") or "(unknown)")
        tty = _clean_user(fields.get("tty") or "(none)")
        if more:
            self.local_more_failures(when, program, pid, int(more["count"]), user, tty, remote=remote,
                                     invoker=_sudo_account(fields))
            return
        self.local_handle(when, program, pid, user, found["service"])   # every service: a later count is its own
        if found["service"] in LOCAL_LOGIN_SERVICES and not remote:
            self.local_failure(when, found["service"], user, tty)
        elif found["service"] in SUDO_SERVICES:
            self.sudo_refusal(when, program, pid, _sudo_account(fields))

    def local_handle(self, when: datetime, program: str, pid: str, user: str, service: str) -> None:
        """A process refused a password for an account through a PAM service: its later `PAM N more` count for that
        account is that service's, whichever service it is. `pid` is "" where the log gives none."""
        self.pam_handles.pop((program, pid, user), None)
        self.pam_handles[(program, pid, user)] = (service, when)
        while len(self.pam_handles) > MAX_TRACKED_KEYS:
            self.pam_handles.popitem(last=False)

    def local_more_failures(self, when: datetime, program: str, pid: str, count: int, user: str, tty: str, *,
                            remote: bool, invoker: str = "") -> None:
        """libpam's count of refusals after the first on one handle (a login program retrying): counted for the
        service the same process last refused that account through, when that is a local login service and the handle
        was not another machine's. Through a sudo service they are `invoker`'s, the user who ran sudo, where known.

        The tries fell between the handle's first refusal and `when`, the handle's end. They count towards a burst
        only when that whole span fits in the window; tries spread over longer are counted, but not as a burst."""
        service, first = self.pam_handles.pop((program, pid, user), (None, None))
        if service in SUDO_SERVICES and count >= 1:
            self.sudo_refusal(when, program, pid, invoker or user, attempts=count)
            return
        if service not in LOCAL_LOGIN_SERVICES or remote or count < 1:
            return
        timed = when - first <= timedelta(seconds=self.settings.local_window_seconds)
        self.local_failure(when, service, user, tty, attempts=count, timed=timed)

    def local_failure(self, when: datetime, service: str, user: str, tty: str, attempts: int = 1, *,
                      timed: bool = True) -> None:
        """Wrong passwords at this machine's own login screen or console. One is a typo; several in a short time
        are someone trying passwords at the keyboard. `timed` false: the tries' times are not known closely enough
        to tell a burst, so they are counted only."""
        attempts = min(max(int(attempts), 1), 100)
        self.stats["local_login_failures"] += attempts
        if not timed:
            return
        settings = self.settings
        window = self.local.pop(user, None) or deque()
        self.local[user] = window
        for _ in range(attempts):
            window.append(when)
        cutoff = when - timedelta(seconds=settings.local_window_seconds)
        while window and window[0] < cutoff:
            window.popleft()
        while len(window) > settings.local_failure_threshold:
            window.popleft()
        while len(self.local) > MAX_TRACKED_KEYS:
            self.local.popitem(last=False)
        if len(window) >= settings.local_failure_threshold:
            self._emit("LOCAL_LOGIN_FAILURES", user, when, user,
                       f"A wrong password for {user} was typed at this machine's {service} {len(window)} or more "
                       f"times within {settings.local_window_seconds}s.",
                       {"user": user, "service": service, "tty": tty,
                        "threshold": settings.local_failure_threshold,
                        "window_seconds": settings.local_window_seconds})

    # ------------------------------------------------------------- findings
    def _emit(self, rule: str, key: str, when: datetime, subject: str,
              message: str, evidence: dict[str, Any]) -> None:
        marker = (rule, key)
        previous = self.emitted.get(marker)
        if previous is not None and when - previous < timedelta(seconds=self.settings.cooldown_seconds):
            return
        self.emitted[marker] = when
        self.emitted.move_to_end(marker)
        while len(self.emitted) > MAX_TRACKED_KEYS:
            self.emitted.popitem(last=False)
        severity = SEVERITY[rule]
        self.severity_totals[severity] += 1
        source = evidence.get("source")
        if rule in NETWORK_RULES and source:
            parsed = ipaddress.ip_address(source)
            if not (parsed.is_loopback or parsed.is_unspecified) and source not in self.sources:
                self.sources[source] = f"auth-review {rule}"
                while len(self.sources) > MAX_TRACKED_KEYS:
                    self.sources.popitem(last=False)
        finding = {
            "rule_id": rule, "severity": severity, "observed_at": when.isoformat(),
            "subject": subject, "message": message, "evidence": evidence,
            "attack": ATTACK[rule],
            # What makes this finding itself: an account joining two groups at once is two findings.
            "identity": key,
        }
        if self.on_finding is not None:
            self.on_finding(finding)
        self._sequence += 1
        if len(self._retained) < MAX_FINDINGS:
            self._retained.append((self._sequence, finding))
            return
        self.truncated = True
        # Keep the most severe: replace the newest of the least severe retained findings.
        worst = max(range(len(self._retained)),
                    key=lambda i: (_RANK[self._retained[i][1]["severity"]], self._retained[i][0]))
        if _RANK[severity] < _RANK[self._retained[worst][1]["severity"]]:
            self._retained[worst] = (self._sequence, finding)

    @property
    def findings(self) -> list[dict[str, Any]]:
        return [finding for _, finding in sorted(self._retained, key=lambda item: item[0])]

    def report(self, source: str) -> dict[str, Any]:
        severities = self.severity_totals
        return {
            "schema": SCHEMA,
            "source": source,
            "window": {"start": self.first.isoformat() if self.first else None,
                       "end": self.last.isoformat() if self.last else None},
            "input": {key: self.stats[key] for key in (
                "lines", "unrecognized_lines", "oversized_lines", "invalid_timestamps",
                "out_of_order")},
            "observed": {key: self.stats[key] for key in (
                "failed_logins", "successful_logins", "sudo_failures", "sudo_denied",
                "local_login_failures", "accounts_created", "privilege_grants")},
            "top_failing_sources": [
                {"source": address, "failures": count}
                for address, count in self.failures_by_source.most_common(10)
            ],
            "severity_counts": {name: severities.get(name, 0)
                                for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW")},
            "findings": self.findings,
            "truncated": self.truncated,
            "settings": dict(self.settings.__dict__),
            "limitations": [
                "Only lines in the supplied log are reviewed; rotated or forwarded logs may be missing.",
                "Classic syslog lines carry no year or zone; local time and the current year are assumed.",
                "A failure count is not proof of an attack, and a quiet log is not proof of safety.",
                "Usernames are attacker-supplied text and are shown only as bounded data.",
            ],
            "network_access_performed": False,
            "action_status": "not_attempted",
        }

    def attacker_sources(self) -> list[tuple[str, str]]:
        """Addresses behind network-attributable findings, for an optional watchlist."""
        return sorted(self.sources.items())


def read_lines(path: str) -> Iterable[bytes]:
    """Yield bounded lines from a regular file, or stdin when ``path`` is ``-``."""
    if path == "-":
        stream: BinaryIO = sys.stdin.buffer
        total = 0
        for line in stream:
            total += len(line)
            if total > MAX_INPUT_BYTES:
                raise ValidationError("auth log input exceeds the 64 MiB limit")
            yield line
        return
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
             | getattr(os, "O_NONBLOCK", 0))
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        hint = " (reading auth logs usually needs membership in the adm group)" \
            if exc.errno in {1, 13} else ""
        raise ValidationError(f"auth log cannot be opened: {exc.strerror}{hint}") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise ValidationError("auth log must be a regular file or '-' for stdin")
        if info.st_size > MAX_INPUT_BYTES:
            raise ValidationError("auth log exceeds the 64 MiB limit; review a rotated slice")
    except BaseException:
        os.close(descriptor)
        raise
    with os.fdopen(descriptor, "rb") as stream:
        total = 0
        for line in stream:
            total += len(line)
            if total > MAX_INPUT_BYTES:
                raise ValidationError("auth log grew past the 64 MiB limit while reading")
            yield line


JOURNALCTL = ("/usr/bin/journalctl", "/bin/journalctl")
JOURNAL_FACILITIES = ("SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10")      # auth and authpriv: what auth.log holds
JOURNAL_TIMEOUT = 120


def read_journal(since: datetime, notes: list[str]) -> list[bytes]:
    """The systemd journal's auth and authpriv messages since ``since``, as lines ``review`` reads, bounded as a log
    file is. journalctl only reads. What it warns of (no journal files; only this user's own messages) is added to
    ``notes``: the review is then partial, not failed."""
    import subprocess
    import tempfile
    import threading
    program = next((path for path in JOURNALCTL if os.path.isfile(path)), None)
    if program is None:
        raise ValidationError("the journal cannot be read: journalctl is not installed")
    argv = [program, "--no-pager", "--utc", "-o", "short-iso-precise", f"--since=@{int(since.timestamp())}",
            *JOURNAL_FACILITIES]
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": "", "SYSTEMD_LESS": ""}
    with tempfile.TemporaryFile() as errors:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors, env=env,
                                   close_fds=True)
        timer = threading.Timer(JOURNAL_TIMEOUT, process.kill)
        timer.start()
        lines: list[bytes] = []
        total = 0
        try:
            for line in process.stdout:
                total += len(line)
                if total > MAX_INPUT_BYTES:
                    raise ValidationError("the journal's auth messages exceed the 64 MiB limit")
                lines.append(line)
        finally:
            if total > MAX_INPUT_BYTES:
                process.kill()
            process.stdout.close()
            code = process.wait()
            timer.cancel()
        errors.seek(0)
        said = errors.read(4096).decode("utf-8", "replace")
    if code != 0:
        if code < 0:
            raise ValidationError(f"journalctl did not finish within {JOURNAL_TIMEOUT} s")
        first = next((line.strip() for line in said.splitlines() if line.strip()), f"exit status {code}")
        raise ValidationError(f"the journal cannot be read: {first[:200]}")
    if "No journal files were found" in said:
        notes.append("the journal holds no files here: journald keeps none, or keeps them where this user cannot "
                     "see them")
    elif "not seeing messages from other users and the system" in said:
        notes.append("the journal shows only this user's own messages, not logins: run as root, or in the adm or "
                     "systemd-journal group")
    return lines


def review(lines: Iterable[bytes], *, source: str, settings: AuthReviewSettings | None = None,
           reference: datetime | None = None, zone=None, on_finding=None,
           lure_users=(), plain_lure_users=()) -> tuple[dict[str, Any], AuthReviewer]:
    reviewer = AuthReviewer(settings, reference=reference, zone=zone, on_finding=on_finding, lure_users=lure_users,
                            plain_lure_users=plain_lure_users)
    reviewer.feed(lines)
    return reviewer.report(source), reviewer
