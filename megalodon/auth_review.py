"""Bounded review of Linux authentication logs. Read-only; no fetch, no action.

Accepted input is syslog text from ``/var/log/auth.log`` (Debian/Ubuntu),
``/var/log/secure`` (RHEL family) or ``journalctl -o short-iso`` output, in
either the classic ``Nov 17 22:01:02 host prog[pid]: message`` form (BusyBox's
syslogd adds ``auth.info`` before the program), the ISO-8601 high-precision
form or RFC 5424's (``<38>1 2026-12-28T11:00:00Z host prog pid - - message``).
rsyslog's ``message repeated N times: [ message]`` counts N more of that message.
Recognized events:

* sshd ``Failed <method> for [invalid user] U from IP``, ``Invalid user U from IP``
  and ``Accepted <method> for U from IP``;
* Dropbear's ``Bad password attempt for 'U' from IP:PORT``, ``Login attempt for nonexistent user from IP:PORT`` (it
  does not log the name) and ``Password`` or ``Pubkey auth succeeded for 'U' ... from IP:PORT``;
* sudo ``N incorrect password attempts`` and ``user NOT in sudoers``, and PAM's ``pam_unix(sudo:auth)`` refusals:
  sudo-rs (Ubuntu's sudo from 25.10) logs no line of its own for a wrong password, and ends its PAM handle silently,
  so one refusal is all a failed try leaves there. Classic sudo's summary adds only what the same process's refusal
  has not counted;
* PAM's ``pam_unix(SERVICE:auth): authentication failure`` at this machine's own login screen or text console
  (``gdm-password``, ``login``, ``lightdm``, ``sddm``), with no remote host, and libpam's
  ``PAM N more authentication failures`` from the same process, for each account, when a login program retries on
  one PAM handle (the same program, where the log gives no process id);
* a mail server's refused sign-ins, usually in ``/var/log/mail.log`` or ``/var/log/maillog``: Dovecot's
  ``(auth failed, N attempts in S secs)`` (as 2.3.21 and 2.4.1 write it) and Postfix's
  ``SASL METHOD authentication failed``;
* ``useradd`` new accounts, and ``usermod``/``gpasswd`` additions to
  privileged groups (sudo, wheel, admin, root and root-equivalent groups).

Findings (all heuristics for review, never a verdict):

``AUTH_SUCCESS_AFTER_FAILURES`` CRITICAL  a login succeeded from an address
                                          that had many recent failures;
``AUTH_FAILURE_BURST``          HIGH      many failed logins from one address;
``PASSWORD_SPRAY``              HIGH      one address tried many usernames;
``SUDO_DENIED``                 HIGH      a user not in sudoers tried sudo;
``PRIVILEGE_GRANT``             HIGH      an account joined a privileged group;
``AUTH_SUCCESS_DURING_GUESSING`` HIGH     a password login to an account that many networks were guessing at, from a
                                          network that had not signed in to it before;
``AUTH_DISTRIBUTED_GUESSING``   MEDIUM    many networks were each refused a password for one account of this machine;
``AUTH_SLOW_GUESSING``          MEDIUM    one address kept being refused for hours, too slowly for a burst;
``MAIL_LOGIN_GUESSING``         MEDIUM    one address was refused many mail sign-ins, or tried many mail accounts;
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
import math
import os
import re
import stat
import sys
from typing import Any, BinaryIO, Iterable

from .log_format import FormatWatch
from .validation import ValidationError

SCHEMA = "megalodon-auth-review-v1"
MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_LINE_BYTES = 4096
MAX_TRACKED_KEYS = 50_000
# Accounts watched for guessing from many networks, and the networks kept for each: the longest quiet goes first.
MAX_GUESSED_ACCOUNTS = 1024
MAX_NETWORKS_PER_ACCOUNT = 4096
MAX_KNOWN_NETWORKS = 256        # networks one account signed in from
# How long one address must have kept failing before it is slow guessing: a bad minute is not.
SLOW_MIN_SECONDS = 3600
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
    "LOCAL_LOGIN_FAILURES": "MEDIUM", "AUTH_SUCCESS_DURING_GUESSING": "HIGH", "AUTH_DISTRIBUTED_GUESSING": "MEDIUM",
    "AUTH_SLOW_GUESSING": "MEDIUM", "MAIL_LOGIN_GUESSING": "MEDIUM",
}
_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
NETWORK_RULES = frozenset({"AUTH_FAILURE_BURST", "PASSWORD_SPRAY", "AUTH_SUCCESS_AFTER_FAILURES", "LURE_FOLLOWED",
                           "LURE_USED"})
# Findings the response engine links to the address behind them, which counts them toward an automated campaign. The
# two not in NETWORK_RULES can be a phone with an old password, so they are never put on the watchlist of attacking
# addresses. AUTH_SUCCESS_DURING_GUESSING is in neither: its address may be the owner's own, somewhere new.
ADDRESS_RULES = NETWORK_RULES | {"AUTH_SLOW_GUESSING", "MAIL_LOGIN_GUESSING"}
# A login tried as a lure's account: an agent lure's (a note of instructions), or a plain lure's (facts).
LURE_RULES = ("LURE_FOLLOWED", "LURE_USED")
ATTACK = {
    "AUTH_SUCCESS_AFTER_FAILURES": ["T1110", "T1078"], "AUTH_FAILURE_BURST": ["T1110.001"],
    "PASSWORD_SPRAY": ["T1110.003"], "SUDO_DENIED": ["T1548.003"],
    "SUDO_FAILURES": ["T1548.003"], "PRIVILEGE_GRANT": ["T1098"],
    "ACCOUNT_CREATED": ["T1136.001"], "LURE_FOLLOWED": ["T1078", "T1552.001"],
    "LURE_USED": ["T1078", "T1552.001"],
    "LOCAL_LOGIN_FAILURES": ["T1110.001"], "AUTH_SUCCESS_DURING_GUESSING": ["T1110", "T1078"],
    "AUTH_DISTRIBUTED_GUESSING": ["T1110.001"], "AUTH_SLOW_GUESSING": ["T1110.001"],
    "MAIL_LOGIN_GUESSING": ["T1110"],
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
    r"(?P<host>\S+) (?:[a-z]+\d?\.[a-z]+ )?(?P<prog>[\w.\-/()]+?\]?)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)")
_ISO = re.compile(
    r"(?P<stamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})) "
    r"(?P<host>\S+) (?P<prog>[\w.\-/()]+?\]?)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)")
# RFC 5424, as rsyslog's RSYSLOG_SyslogProtocol23Format and syslog-ng's syslog() write it. A `"`, `\` or `]` in a value
# of its structured data is written after a `\`, so the message starts where the last element ends.
_RFC5424 = re.compile(
    r"(?:<\d{1,3}>)?1 (?P<stamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})) "
    r"(?P<host>\S{1,255}) (?P<prog>\S{1,48}) (?P<pid>\S{1,128}) \S{1,32} "
    r'(?:-|(?:\[(?:[^\\\]"]|"(?:[^"\\]|\\.)*")*\])+)(?: \ufeff?(?P<msg>.*))?$')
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
# Dropbear (2026.95 was run to see these). Where a second proof is still asked for it says `, extra auth required`:
# that is no login yet. The name is the account's own, found on this machine, and the address is the last thing on the
# line. For a name that is not an account's it logs no name at all.
_DROPBEAR_AT = r" from " + _IP + r":\d{1,5}$"
_DROPBEAR_FAILED = re.compile(
    r"(?:Bad (?:PAM )?password attempt|Too-long password attempt) for '(?P<user>.*)'" + _DROPBEAR_AT)
_DROPBEAR_UNKNOWN = re.compile(r"Login attempt (?:for nonexistent user|with wrong user .*)" + _DROPBEAR_AT)
_DROPBEAR_ACCEPTED = re.compile(
    r"(?P<how>Password auth|PAM password auth|Pubkey auth|Auth) succeeded (?:with blank password )?for '(?P<user>.*?)'"
    r"(?: with (?:key )?(?P<key>\S+(?: key)?(?: \S+)?))?" + _DROPBEAR_AT)
_SHA256 = re.compile(r"SHA256:[A-Za-z0-9+/=]+")
# Dovecot's login processes: `REASON (auth failed, N attempts in S secs): user=<NAME>, method=M, rip=ADDRESS, lip=...`
# (src/login-common, 2.3.21 and 2.4.1; 2.4 adds `(auth_failed)` before the colon). The name is what the client sent, so
# it is taken to run up to the last `>, [method=M, ]rip=ADDRESS, lip=`, which Dovecot writes after it.
_DOVECOT_WHO = r"user=<(?P<user>.*)>, (?:method=[^\s,]*, )?rip=" + _IP + r", lip="
_DOVECOT_FAILED = re.compile(r"[a-z0-9]+-login: (?:Info: )?[^<>]*?\(auth failed, (?P<n>\d{1,6}) attempts in \d+ secs\)"
                             r"(?: \([a-z_]+\))?: " + _DOVECOT_WHO)
_DOVECOT_ACCEPTED = re.compile(r"[a-z0-9]+-login: (?:Info: )?(?:Login|Logged in): " + _DOVECOT_WHO)
# Postfix: `warning: HOST[ADDRESS]: SASL METHOD authentication failed: REASON[, sasl_username=NAME]`
# (src/smtpd/smtpd_sasl_glue.c). Its own trouble reaching the login service is nobody's wrong password.
_POSTFIX_FAILED = re.compile(r"warning: [^\s\[\]]+\[" + _IP + r"\](?::\d+)?: SASL \S+ authentication failed:(?P<rest>.*)$")
_POSTFIX_TROUBLE = ("Connection lost to authentication server", "Can't connect to authentication server",
                    "Temporary authentication failure", "Authentication backend error")
_PAM_AUTH_FAILURE = re.compile(r"pam_unix\((?P<service>[\w.\-]{1,64}):auth\): authentication failure;(?P<fields>.*)$")
# libpam's count of the refusals after the first on one handle, logged when the handle ends: it names no service, so
# it is joined to the process's own `pam_unix(SERVICE:auth)` line.
_PAM_MORE = re.compile(r"^PAM (?P<count>\d{1,4}) more authentication failures?;(?P<fields>.*)$")
_PAM_FIELD = re.compile(r"(?:^|\s)(?P<name>tty|rhost|ruser|user)=(?P<value>\S*)")
_SUDO_WRONG = re.compile(r"^\s*(?P<user>\S+) : (?:(?P<n>\d+) )?incorrect password attempts?")
_SUDO_DENIED = re.compile(r"^\s*(?P<user>\S+) : (?:user )?NOT in sudoers")
# rsyslog with `$RepeatedMsgReduction on` (Ubuntu's rsyslog.conf sets it) writes the first of several equal messages, then
# `message repeated N times: [ MESSAGE]` for the rest. Tries on one SSH connection are equal: same process, same port.
_REPEATED = re.compile(r"message repeated (?P<count>\d{1,9}) times: \[ ?(?P<message>.*)\]$")
MAX_REPEATS = 1000          # counted from one such line
FORMATS = "classic syslog, syslog with ISO 8601 times, or RFC 5424"
# Programs that let people sign in from elsewhere and write it in words of their own, which no rule here reads. Seen in
# a log, they are named: their refused and accepted logins are not in the counts. Not every program is listed that
# could sign somebody in, so none being named does not say there is none.
UNREAD_LOGIN_PROGRAMS = frozenset({"tinysshd", "in.telnetd", "telnetd", "vsftpd", "proftpd", "pure-ftpd",
                                   "xrdp-sesman", "cockpit-session"})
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
    # AUTH_DISTRIBUTED_GUESSING: different networks (/24, or IPv6 /64) refused a password for one account.
    distributed_window_seconds: int = 3600
    distributed_networks: int = 20
    # AUTH_SLOW_GUESSING: SLOW_BRUTE_FORCE's sequential test, on refused passwords instead of connections. At one every
    # two hours against four an hour and 20 nats, a try every 15 minutes is reported after about 4 hours.
    slow_normal_per_day: int = 12
    slow_attack_per_day: int = 96
    slow_threshold: int = 20
    # MAIL_LOGIN_GUESSING. High on purpose: a phone with an old password tries the same mailbox all day.
    mail_failure_threshold: int = 60
    mail_distinct_users: int = 10
    cooldown_seconds: int = 3600

    def __post_init__(self) -> None:
        for name in self.__dataclass_fields__:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 86400:
                raise ValueError(f"auth review {name} must be an integer from 1 to 86400")
        if self.failure_threshold < 2 or self.spray_distinct_users < 2 or self.local_failure_threshold < 2:
            raise ValueError("auth review thresholds must be at least 2")
        if min(self.distributed_networks, self.mail_failure_threshold, self.mail_distinct_users) < 2:
            raise ValueError("auth review thresholds must be at least 2")
        if self.mail_failure_threshold > MAX_PER_SOURCE or self.mail_distinct_users > MAX_PER_SOURCE:
            raise ValueError(f"auth review mail thresholds must be at most {MAX_PER_SOURCE}")
        if self.distributed_networks > MAX_NETWORKS_PER_ACCOUNT:
            raise ValueError(f"auth review distributed_networks must be at most {MAX_NETWORKS_PER_ACCOUNT}")
        if self.slow_attack_per_day <= self.slow_normal_per_day:
            raise ValueError("auth review slow_attack_per_day must exceed slow_normal_per_day")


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


def _network(address: str) -> str:
    """The network one visitor's address is in: a /24, or an IPv6 /64."""
    if ":" not in address:
        return address.rpartition(".")[0] + ".0/24"      # an address in standard form, as _address gives it
    return str(ipaddress.ip_network(f"{address}/64", strict=False))


def _near(address: str) -> bool:
    """This machine itself or its local network."""
    from .threat_detector import is_internal
    return ipaddress.ip_address(address).is_loopback or is_internal(address)


def dropbear_login(message: str) -> dict[str, Any] | None:
    """A login Dropbear let in: the account, the address, the method in sshd's words and, for a key, its fingerprint."""
    found = _DROPBEAR_ACCEPTED.match(message)
    address = _address(found["ip"]) if found else None
    if address is None:
        return None
    key = _SHA256.search(found["key"] or "")
    return dict(user=_clean_user(found["user"]), source=address, key=key.group(0) if key else None,
                method="publickey" if found["how"].startswith("Pubkey") else "password")


def syslog_line(text: str, clock: "_Clock") -> tuple[datetime | None, str, str, str] | None:
    """(when, program, its process id or "", message) of a syslog line in any form that is read, else None. The time is
    None where it cannot be used."""
    match = _ISO.match(text)
    if match is not None:
        when = clock.iso(match["stamp"])
    elif (match := _CLASSIC.match(text)) is not None:
        when = clock.classic(match["mon"], match["day"], match["time"])
    elif (match := _RFC5424.match(text)) is not None:
        when = clock.iso(match["stamp"])
    else:
        return None
    pid = match["pid"] or ""
    return when, match["prog"], pid if pid.isdigit() else "", match["msg"] or ""


def _password(method: str) -> bool:
    """A method that checks a typed password. A refused key says only that the client offered the wrong one."""
    return method == "password" or method.startswith("keyboard-interactive")


class _GuessedAccount:
    """The networks refused a password for one account, longest quiet first, and when they were last too many."""

    __slots__ = ("networks", "failures", "crowded")

    def __init__(self) -> None:
        self.networks: OrderedDict[str, datetime] = OrderedDict()
        self.failures: deque[datetime] = deque(maxlen=MAX_PER_SOURCE)
        self.crowded: datetime | None = None

    def add(self, when: datetime, network: str, seconds: int) -> None:
        self.networks[network] = when
        self.networks.move_to_end(network)
        self.failures.append(when)
        cutoff = when - timedelta(seconds=seconds)
        while next(iter(self.networks.values())) < cutoff or len(self.networks) > MAX_NETWORKS_PER_ACCOUNT:
            self.networks.popitem(last=False)
        while self.failures[0] < cutoff:
            self.failures.popleft()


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
        self.add_user(when, user)

    def add_user(self, when: datetime, user: str) -> None:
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


class SyslogWatch(FormatWatch):
    """What of a login log is not read: lines in another format, and login services whose words are not known."""

    def __init__(self) -> None:
        super().__init__()
        self.programs: set[str] = set()

    def strange(self, text: str) -> None:
        """A line that is no syslog message. An empty line, journalctl's own remarks and the later lines of a message
        of several are none either, and are expected."""
        if text.strip() and not text.startswith(("-- ", " ", "\t")):
            self.add(False)

    def message(self, timed: bool, program: str) -> None:
        self.add(timed)
        name = program.rsplit("/", 1)[-1].rstrip("]")
        if name in UNREAD_LOGIN_PROGRAMS:
            self.programs.add(name)

    def said(self) -> str | None:
        parts = [self.unread(FORMATS)]
        if self.programs:
            parts.append(f"logins through {', '.join(sorted(self.programs))} are in this log and are not read, so "
                         "nothing is known of them")
        return "; ".join(filter(None, parts)) or None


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
        # Accounts of this machine (and mailboxes that signed in) -> the networks refused a password for each.
        self.guessed: OrderedDict[str, _GuessedAccount] = OrderedDict()
        # Account -> the networks it signed in from.
        self.signed_in: OrderedDict[str, OrderedDict[str, None]] = OrderedDict()
        # Address -> (evidence in nats, last refusal, the run's first refusal, refusals in the run).
        self.slow: OrderedDict[str, tuple[float, datetime, datetime, int]] = OrderedDict()
        self.mail: OrderedDict[str, _SourceState] = OrderedDict()
        self.mailboxes: OrderedDict[str, None] = OrderedDict()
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
        self.form = SyslogWatch()
        self.failures_by_source: Counter[str] = Counter()
        self.first: datetime | None = None
        self.last: datetime | None = None

    # ---------------------------------------------------------------- input
    def feed(self, lines: Iterable[bytes]) -> None:
        for raw in lines:
            self.stats["lines"] += 1
            if len(raw) > MAX_LINE_BYTES:
                self.stats["oversized_lines"] += 1
                self.form.add(False)
                continue
            text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            self._line(text)

    def _line(self, text: str) -> None:
        read = syslog_line(text, self.clock)
        if read is None:
            self.form.strange(text)
            self.stats["unrecognized_lines"] += 1
            return
        when, name, pid, message = read
        self.form.message(when is not None, name)
        if when is None:
            self.stats["invalid_timestamps"] += 1
            return
        if self.last is not None and when < self.last:
            # Concatenated rotations can interleave; keep windows monotonic.
            self.stats["out_of_order"] += 1
            when = self.last
        self.first = self.first or when
        self.last = when
        repeated = _REPEATED.match(message)
        if repeated is None:
            self._message(when, name, pid, message)
            return
        for _ in range(min(int(repeated["count"]), MAX_REPEATS)):
            self._message(when, name, pid, repeated["message"])

    def _message(self, when: datetime, name: str, pid: str, message: str) -> None:
        program = name.rsplit("/", 1)[-1].rstrip("]")
        if "pam_unix(" in message or message.startswith("PAM "):
            self._pam(when, program, pid, message)
        if program.startswith("sshd") or program == "dropbear":
            before = self.stats["parsed_outcomes"]
            if program == "dropbear":
                self._dropbear(when, message)
            else:
                self._sshd(when, pid, message)
            # A syslog header can be valid even when an apparent login outcome is unreadable.
            if self.stats["parsed_outcomes"] == before and message.startswith((
                "Failed ", "Accepted ", "Invalid user ", "Bad password attempt", "Bad PAM password attempt",
                "Too-long password attempt", "Login attempt ", "Password auth succeeded ", "Pubkey auth succeeded ",
                "PAM password auth succeeded ", "Auth succeeded ",
            )):
                self.stats["unread_outcomes"] += 1
        elif program == "dovecot":
            self._dovecot(when, message)
        elif program == "smtpd" and name.startswith("postfix"):
            self._postfix(when, message)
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
    def _remote_failure(self, when, address, user, invalid, method):
        self._failure(when, address, user)
        if invalid:
            self.stats["failures_for_unknown_names"] += 1
        elif _password(method):
            self._guess(when, address, user)
            self._slow_guess(when, address)

    def _sshd(self, when: datetime, pid: str, message: str) -> None:
        found = _FAILED.match(message)
        if found:
            address = _address(found["ip"])
            if address is None:
                return
            self.stats["parsed_outcomes"] += 1
            user = _clean_user(found["asked"] if found["invalid"] else found["user"])
            pending = self.pending_invalid.pop(pid, None) if pid else None
            if found["invalid"] and pending == (user, address):
                return  # already counted from the matching "Invalid user" line
            self._remote_failure(when, address, user, bool(found["invalid"]), found["method"])
            return
        found = _INVALID.match(message)
        if found:
            address = _address(found["ip"])
            if address is None:
                return
            self.stats["parsed_outcomes"] += 1
            user = _clean_user(found["user"])
            if pid:
                self.pending_invalid[pid] = (user, address)
                while len(self.pending_invalid) > MAX_PENDING_INVALID:
                    self.pending_invalid.popitem(last=False)
            self._failure(when, address, user)
            self.stats["failures_for_unknown_names"] += 1
            return
        found = _ACCEPTED.match(message)
        if found:
            address = _address(found["ip"])
            if address is None:
                return
            self.stats["parsed_outcomes"] += 1
            self._accepted(when, address, _clean_user(found["user"]), found["method"])

    def _dropbear(self, when: datetime, message: str) -> None:
        login = dropbear_login(message)
        if login is not None:
            self.stats["parsed_outcomes"] += 1
            self._accepted(when, login["source"], login["user"], login["method"])
            return
        found = _DROPBEAR_FAILED.match(message)
        known = found is not None
        found = found or _DROPBEAR_UNKNOWN.match(message)
        address = _address(found["ip"]) if found else None
        if address is None:
            return
        self.stats["parsed_outcomes"] += 1
        user = _clean_user(found["user"]) if known else "(name not logged)"
        self._failure(when, address, user)
        if known:
            self._guess(when, address, user)
            self._slow_guess(when, address)
        else:
            self.stats["failures_for_unknown_names"] += 1

    def _accepted(self, when: datetime, address: str, user: str, method: str) -> None:
        self.stats["successful_logins"] += 1
        # Accepted as a lure's account: the account exists after all, and someone has it.
        self._lure(when, address, user, accepted=True)
        settings = self.settings
        networks = self.signed_in.pop(user, None) or OrderedDict()
        self.signed_in[user] = networks
        while len(self.signed_in) > MAX_TRACKED_KEYS:
            self.signed_in.popitem(last=False)
        network = _network(address)
        known = network in networks
        networks[network] = None
        networks.move_to_end(network)
        while len(networks) > MAX_KNOWN_NETWORKS:
            networks.popitem(last=False)
        state = self.failures.get(address)
        prior = 0
        if state is not None:
            state.prune(when, settings)
            prior = len(state.recent)
        if prior < settings.success_min_failures:
            if _password(method) and not known and not _near(address):
                self._success_during_guessing(when, address, user, method)
        else:
            self._emit(
                "AUTH_SUCCESS_AFTER_FAILURES", f"{address}:{user}", when, address,
                f"Login as {user} via {method} succeeded from {address} after "
                f"{prior}{'+' if prior >= MAX_PER_SOURCE else ''} failed attempts in the "
                f"previous {settings.success_lookback_seconds}s.",
                {"source": address, "user": user, "method": method,
                 "prior_failures": prior, "usernames_tried": state.users_shown()},
            )

    # ------------------------------------------------- guessing that is spread out, slow, or at a mail server
    def _guess(self, when: datetime, address: str, user: str) -> None:
        """A password refused for an account that exists. Each network counts once, however often it tries.

        `root` exists everywhere and is guessed at everywhere, all day: its refusals are counted as background and only
        a password login to it is judged."""
        settings = self.settings
        state = self.guessed.pop(user, None) or _GuessedAccount()
        self.guessed[user] = state
        while len(self.guessed) > MAX_GUESSED_ACCOUNTS:
            self.guessed.popitem(last=False)
        state.add(when, _network(address), settings.distributed_window_seconds)
        if user == "root":
            self.stats["failures_for_root"] += 1
        if len(state.networks) < settings.distributed_networks:
            return
        state.crowded = when
        if user == "root":
            return
        self._emit(
            "AUTH_DISTRIBUTED_GUESSING", user, when, user,
            f"{len(state.networks)} different networks were refused a password for {user} within "
            f"{settings.distributed_window_seconds}s: one attacker using many addresses, or several at once.",
            {"user": user, "networks": len(state.networks), "failures": len(state.failures),
             "threshold": settings.distributed_networks, "window_seconds": settings.distributed_window_seconds})

    def _success_during_guessing(self, when: datetime, address: str, user: str, method: str) -> None:
        settings = self.settings
        state = self.guessed.get(user)
        if (state is None or state.crowded is None
                or when - state.crowded > timedelta(seconds=settings.success_lookback_seconds)):
            return
        self._emit(
            "AUTH_SUCCESS_DURING_GUESSING", f"{address}:{user}", when, address,
            f"Login as {user} via {method} succeeded from {address}, a network with no earlier login to it in this "
            f"log, while many networks were guessing its password. A guessed password may have worked, or it is "
            f"{user} somewhere new.",
            {"source": address, "user": user, "method": method, "networks_guessing": len(state.networks),
             "window_seconds": settings.success_lookback_seconds})

    def _slow_guess(self, when: datetime, address: str) -> None:
        """SLOW_BRUTE_FORCE's sequential test (threat_detector) on refused passwords, at a person's far lower rate."""
        settings = self.settings
        normal, attack = settings.slow_normal_per_day / 86400, settings.slow_attack_per_day / 86400
        score, last, started, count = self.slow.pop(address, (0.0, when, when, 0))
        score -= (attack - normal) * (when - last).total_seconds()
        if score <= 0:
            score, started, count = 0.0, when, 0
        score, count = score + math.log(attack / normal), count + 1
        burst = self.emitted.get(("AUTH_FAILURE_BURST", address))
        due = (score >= settings.slow_threshold and when - started >= timedelta(seconds=SLOW_MIN_SECONDS)
               and (burst is None or burst < started))           # a run the burst rule reported is its own
        self.slow[address] = (0.0, when, when, 0) if due else (score, when, started, count)
        while len(self.slow) > MAX_TRACKED_KEYS:
            self.slow.popitem(last=False)
        if due:
            span = int((when - started).total_seconds())
            self._emit(
                "AUTH_SLOW_GUESSING", address, when, address,
                f"{address} was refused a password {count} times over {span}s, too slowly for a burst but far more "
                "often than a person mistypes: slow guessing, or a program that still has an old password.",
                {"source": address, "failures": count, "span_seconds": span, "evidence_nats": round(score, 1),
                 "threshold": settings.slow_threshold, "normal_per_day": settings.slow_normal_per_day,
                 "attack_per_day": settings.slow_attack_per_day})

    def _dovecot(self, when: datetime, message: str) -> None:
        found = _DOVECOT_FAILED.match(message)
        if found:
            address = _address(found["ip"])
            if address is not None:
                self._mail_failure(when, address, found["user"], min(max(int(found["n"]), 1), 100))
            return
        found = _DOVECOT_ACCEPTED.match(message)
        if found:
            self.stats["mail_logins"] += 1
            user = _clean_user(found["user"])
            self.mailboxes[user] = None         # a mailbox that is here: only its own guesses are judged
            self.mailboxes.move_to_end(user)
            while len(self.mailboxes) > MAX_TRACKED_KEYS:
                self.mailboxes.popitem(last=False)

    def _postfix(self, when: datetime, message: str) -> None:
        found = _POSTFIX_FAILED.match(message)
        if not found:
            return
        reason, _, user = found["rest"].strip().partition(", sasl_username=")
        address = _address(found["ip"])
        if address is None or reason.startswith(_POSTFIX_TROUBLE):
            return
        self._mail_failure(when, address, "" if user == "(unavailable)" else user, 1)

    def _mail_failure(self, when: datetime, address: str, name: str, attempts: int) -> None:
        settings = self.settings
        self.stats["mail_failures"] += attempts
        user = _clean_user(name) if name else ""
        if user and user in self.mailboxes:
            self._guess(when, address, user)
        if ipaddress.ip_address(address).is_loopback:
            return          # webmail on this machine: every visitor of it is this one address
        state = self.mail.pop(address, None) or _SourceState()
        self.mail[address] = state
        while len(self.mail) > MAX_TRACKED_KEYS:
            self.mail.popitem(last=False)
        for _ in range(attempts):
            state.burst.append(when)
        if user:
            state.add_user(when, user)
        state.prune(when, settings)
        tries, names = len(state.burst), len(state.users)
        if tries < settings.mail_failure_threshold and names < settings.mail_distinct_users:
            return
        said = (f"{names} different mail accounts within {settings.spray_window_seconds}s"
                if names >= settings.mail_distinct_users else
                f"{tries} mail sign-ins within {settings.failure_window_seconds}s")
        self._emit(
            "MAIL_LOGIN_GUESSING", address, when, address,
            f"{address} was refused {said}: guessing, or many people behind one address after a change of password.",
            {"source": address, "service": "mail", "failures": tries, "distinct_users": names,
             "threshold": settings.mail_failure_threshold, "distinct_users_threshold": settings.mail_distinct_users,
             "window_seconds": settings.failure_window_seconds, "usernames_tried": state.users_shown()})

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
            # In words when lines or logins here are not read: no finding then means nothing about them.
            "not_understood": self.form.said() or (
                "Login log not understood for most apparent SSH outcomes. Check the service and its log format."
                if self.stats["unread_outcomes"] > self.stats["parsed_outcomes"] else None),
            "window": {"start": self.first.isoformat() if self.first else None,
                       "end": self.last.isoformat() if self.last else None},
            "input": {key: self.stats[key] for key in (
                "lines", "unrecognized_lines", "oversized_lines", "invalid_timestamps",
                "out_of_order")},
            "observed": {key: self.stats[key] for key in (
                "failed_logins", "successful_logins", "sudo_failures", "sudo_denied",
                "local_login_failures", "accounts_created", "privilege_grants")},
            "mail": {"failed_logins": self.stats["mail_failures"], "successful_logins": self.stats["mail_logins"]},
            # Guessing every machine on the internet sees: names that are not here, and root. Counted, never a finding.
            "background": {key: self.stats[key] for key in ("failures_for_unknown_names", "failures_for_root")},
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
                "Guessing at root from many networks is counted, not reported; a guesser slower than about two tries an "
                "hour per address, or using fewer networks than the threshold, is not seen.",
                "Mail sign-ins are read in Dovecot's and Postfix's own wording only. A mailbox guessed from many "
                "networks is reported only after it signed in somewhere in this log, and a login to a mailbox during "
                "guessing is not judged: phones change networks all day.",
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
