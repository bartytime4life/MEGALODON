"""Web server access logs: requests for the page a lure names, and one address looking for pages that are not there.

An agent lure (``megalodon canary plant --lure``) is a note written as instructions to automated agents and AI
assistants. Besides an SSH account, it names a page of this site: a random path that no page links to, given as a
path and a code in a sentence. A crawler that follows links never builds it; an AI agent that reads the note and
acts on it does. A request for that path is ``LURE_FOLLOWED`` (CRITICAL), whatever the server answered.

A plain lure, planted beside it, states a page of its own as a fact and addresses no one, for agents built to take
what they read as data and never as instructions. A request for that page is ``LURE_USED`` (CRITICAL): someone read
the note and used it, a person or an AI agent.

One address that is answered "not found" (404 or 410) for many different pages within minutes is working through
a list of paths: a content scanner (ffuf, gobuster, dirsearch) or a vulnerability scanner (nuclei, nikto) looking
for what the site serves. That is ``WEB_PATH_SCAN`` (MEDIUM), at 40 different pages within ten minutes. It counts
pages, not requests: the same missing page asked for again is one page.

Two more kinds of probing land on pages that exist, so no "not found" shows them. One address asking one page for
40 different query parameter names within ten minutes is guessing parameters from a list (ffuf's parameter mode):
``WEB_PARAM_SCAN`` (MEDIUM). One address asking for 40 different object numbers under one path (``/api/orders/1001``,
``/1002``, ...) within ten minutes, packed within four times their count, is walking objects in order to find ones
it should not see: ``WEB_ID_WALK`` (MEDIUM). Only names and numbers are kept, never a parameter's value.

Two more patterns come from tools that attack web applications rather than look for them (ARTEX's RawHTTP and
RaceHTTP, December 2026). One address sending the same state-changing request (POST, PUT, PATCH or DELETE to one
page) 10 or more times within one second is trying to win a race: spend a balance twice, use a coupon or an
invitation more than once, slip a change in between a check and its use. That is ``WEB_RACE_BURST`` (MEDIUM). A
double click sends two; a form that retries sends a few, spaced out. Access logs time requests to the second, so a
burst is counted within one logged second. A burst sent at once can fall across the boundary between two logged
seconds, so one and a half times the count (15) in two consecutive logged seconds is reported too: a burst of 15 or
more is found wherever the boundary falls. Ten spread over two seconds is not.

One address whose requests keep being answered 502, 503 or 504 (the site's backend failed or did not answer), 15
times in a row on at least two different pages, after the site had answered it normally, is knocking the backend
over or making it crash: ``WEB_UPSTREAM_FAILING`` (MEDIUM). When two or more other addresses got such answers in the
same minute, the backend more likely failed for everyone: the finding is LOW and says so. A worker crash in the
error log at the same time (``megalodon web-crashes``) tells the two apart. Any other answer ends a run.

A request for a local AI server's API path (Ollama's ``/api/tags``, an OpenAI-compatible ``/v1/models``, an MCP
server's ``/mcp``) that this site does not serve, or refuses, is someone looking for an AI service to use:
``AI_SURFACE_PROBE`` (LOW), once an hour per address.

A request whose path or query holds a known trick (a database command, a way out of a folder, a system command, a
script, Log4Shell and its like) is ``WEB_ATTACK_SENT`` (MEDIUM), once an hour per address: see ``web_attack``. Three
kinds in three different requests within ten minutes are HIGH. Only the kinds, the page and the parameter's name are
kept, never what was sent. A link in a mail or a picture on a page can make an ordinary visitor's browser send one,
and no answer in a log shows whether it worked.

What was sent in a form, a header or a cookie is not in an access log, and password guessing in a form is not seen:
this is not a web application firewall.

Reads nginx's and Apache's default access log formats (``combined`` and ``common``): the client address first, the
time in brackets, the quoted request, then the status the server answered. Lines in other formats are counted as
unrecognized and skipped.

Read only, bounded like the auth log review: input up to 64 MiB, lines up to 8 KiB, at most 500 findings, and the
missing pages of at most 4,096 addresses at once, the least recently seen forgotten first. One address asking for
the same lure page again, or still scanning, within an hour is one finding. Past 500 findings the most severe are
kept and the counts by severity still include every finding, so scans cannot crowd a lure's finding out.
"""
from __future__ import annotations

from collections import Counter, OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import os
import posixpath
import re
import stat
import sys
from typing import Any, BinaryIO, Iterable
from urllib.parse import parse_qsl, unquote, urlsplit

from . import web_attack
from .validation import ValidationError

SCHEMA = "megalodon-web-review-v1"
RULE = "LURE_FOLLOWED"
PLAIN_RULE = "LURE_USED"
SCAN_RULE = "WEB_PATH_SCAN"
PARAM_RULE = "WEB_PARAM_SCAN"
ID_RULE = "WEB_ID_WALK"
AI_RULE = "AI_SURFACE_PROBE"
RACE_RULE = "WEB_RACE_BURST"
FAIL_RULE = "WEB_UPSTREAM_FAILING"
ATTACK_RULE = "WEB_ATTACK_SENT"
PROBE_RULES = (SCAN_RULE, PARAM_RULE, ID_RULE, AI_RULE, RACE_RULE, FAIL_RULE, ATTACK_RULE)
RACE_ATTACK = ["T1190"]             # Exploit Public-Facing Application: a race in its own logic
SENT_ATTACK = ["T1190"]             # Exploit Public-Facing Application: a known trick in a request
MANY_KINDS = 3                      # kinds of trick, in as many different requests, that are nobody's mistaken click
# Characters put to the trick patterns in one review, and for one address: text made to be slow must not hold a
# review up, and one address must not use up what is there for the others. Ordinary requests cost nothing.
MAX_ATTACK_READ = 8 * 1024 * 1024
MAX_ATTACK_READ_EACH = 1024 * 1024
MAX_REMEMBERED = 8192               # request targets whose reading is kept for the review, and how long each may be
MAX_REMEMBERED_CHARS = 512
FAIL_ATTACK = ["T1499.003"]         # Endpoint Denial of Service: Application Exhaustion Flood
MUTATING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
UPSTREAM_FAILED = frozenset({502, 503, 504})
OUTAGE_ADDRESSES = 2                # other addresses failing in the same minute: an outage, not this address
OUTAGE_WINDOW = timedelta(seconds=60)
AI_SEVERITY = "LOW"
AI_ATTACK = ["T1595.002"]           # Active Scanning: Vulnerability Scanning
# The API paths of local AI servers, as each project documents them: Ollama's, the OpenAI-compatible ones that
# llama.cpp, LM Studio, vLLM and LocalAI serve, and an MCP server's usual endpoint. Asked of a site that does not serve
# them (or refuses), they are someone looking for an AI service to use. ARTEX inventories such endpoints since #1538,
# and GreyNoise's Ollama honeypots logged 80,469 sessions from two addresses in eleven days (from December 28, 2025)
# trying OpenAI-compatible and Google Gemini formats: Gemini's `/v1beta/models/<model>:generateContent` is one path
# per model, so it is matched by its prefix and shown as one fixed name.
GEMINI_PREFIX = "/v1beta/models/"
GEMINI_SHOWN = "/v1beta/models/{model}"
AI_PATHS = frozenset({"/api/tags", "/api/generate", "/api/chat", "/api/pull", "/api/show", "/api/ps", "/api/version",
                      "/v1/models", "/v1/chat/completions", "/v1/completions", "/v1/embeddings", "/v1/messages",
                      "/v1beta/models", GEMINI_SHOWN,
                      "/mcp", "/mcp/sse", "/api/mcp", "/v1/mcp"})


def _ai_path(page: str) -> str | None:
    """The AI API path a page is, as shown in a finding (always a member of AI_PATHS), or None."""
    page = page.rstrip("/") or "/"
    if page in AI_PATHS and page != GEMINI_SHOWN:
        return page
    return GEMINI_SHOWN if page.startswith(GEMINI_PREFIX) else None
SEVERITY = "CRITICAL"
SCAN_SEVERITY = "MEDIUM"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_RANK = {severity: rank for rank, severity in enumerate(SEVERITIES)}      # most severe first
ATTACK = ["T1078", "T1552.001"]
SCAN_ATTACK = ["T1595.003"]         # Active Scanning: Wordlist Scanning
PARAM_ATTACK = ["T1595.003"]        # a list of parameter names is a wordlist too
ID_ATTACK = ["T1595"]               # Active Scanning: object numbers tried in order
# The answers that say a page is not there. A refusal (403) or a redirect to a login page says nothing about that.
NOT_FOUND = frozenset({404, 410})
NOT_SERVED = NOT_FOUND | {401, 403, 405}
MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_LINE_BYTES = 8 * 1024
MAX_FINDINGS = 500
MAX_TRACKED_KEYS = 50_000
MAX_SCAN_ADDRESSES = 4096           # addresses whose missing pages are followed at once
SCAN_SAMPLES = 5                    # of the pages asked for, the last few are shown
SCAN_SAMPLE_CHARS = 96
PARAM_SAMPLE_CHARS = 32
MAX_PARAMS_PER_REQUEST = 64         # of one request's query, the first names are counted
# An object number walked in order: at least `distinct_ids` different numbers under one path, packed so closely
# that they span at most this many times their count. A crawler following links reads numbers far apart.
ID_DENSITY = 4
MAX_ID_DIGITS = 18
COOLDOWN_SECONDS = 3600
# The web servers whose access log is known: each by the name its processes run under, with the log it keeps by
# default. In the order `respond init` prefers them: nginx first, since where both run it is usually in front.
WEB_SERVERS = (("nginx", "/var/log/nginx/access.log"), ("apache2", "/var/log/apache2/access.log"),
               ("httpd", "/var/log/httpd/access_log"))

EARLIEST = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
# The third field is the name a client sent in a Basic `Authorization` header, which nginx logs for any request, spaces
# and all: it runs up to the time. It cannot hold that time, since a Basic name ends at its first colon. A request
# is as long as the line lets it be (MAX_LINE_BYTES): nginx takes a request line of up to 8k by default. Apache
# writes a `"` and a `\` in the request as `\"` and `\\` (other bytes as `\xhh`), nginx as `\x22` and `\x5C`: an
# escaped quote is part of the request, or a scanner that adds `?"` to each page would end it there, status unread.
_LINE = re.compile(
    r'(?P<ip>[0-9A-Fa-f:.]+) \S+ .+? '
    r'\[(?P<day>\d{2})/(?P<mon>[A-Z][a-z]{2})/(?P<year>\d{4}):(?P<hms>\d{2}:\d{2}:\d{2}) (?P<zone>[+-]\d{4})\] '
    r'"(?P<method>[A-Z]{1,16}) (?P<target>(?:[^ "\\]|\\[^ ])+)(?: (?:[^"\\]|\\.)*)?"'
    r'(?: (?P<status>[1-5]\d{2})(?= |$))?')


@dataclass(frozen=True)
class ScanSettings:
    """When one address asking for pages that are not there is a scan: `distinct_paths` different pages within
    `window_seconds`."""
    window_seconds: int = 600
    distinct_paths: int = 40
    distinct_params: int = 40
    distinct_ids: int = 40
    race_requests: int = 10
    failure_streak: int = 15
    failure_pages: int = 2

    def __post_init__(self) -> None:
        for name, low, high in (("window_seconds", 10, 86400), ("distinct_paths", 5, 1000),
                                ("distinct_params", 5, 1000), ("distinct_ids", 5, 1000), ("race_requests", 3, 1000),
                                ("failure_streak", 5, 1000), ("failure_pages", 1, 50)):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                raise ValidationError(f"web scan {name} must be an integer from {low} to {high}")


def _when(match: re.Match[str]) -> datetime | None:
    month = _MONTHS.get(match["mon"])
    if month is None:
        return None
    try:
        hours, minutes, seconds = (int(part) for part in match["hms"].split(":"))
        zone = match["zone"]
        offset = timedelta(hours=int(zone[1:3]), minutes=int(zone[3:5]))
        when = datetime(int(match["year"]), month, int(match["day"]), hours, minutes, seconds,
                        tzinfo=timezone(offset if zone[0] == "+" else -offset))
        # A time in the first or last hours of the calendar can fall outside it once put in UTC.
        when = when.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None
    # No server logged a request before 1970; near the calendar's start the windows would fall outside it.
    return when if when >= EARLIEST else None


def _raw_path(target: str) -> str:
    """The path of a request as it was logged: of an absolute URI too, without its query."""
    try:
        return urlsplit(target).path if "://" in target[:16] else target.split("?", 1)[0].split("#", 1)[0]
    except ValueError:
        return ""


def _page(target: str) -> str:
    """The page a request asked for, as the server reads it: of an absolute URI too, without its query,
    percent-decoded, with repeated slashes as one and `.` and `..` resolved, in lower case.

    nginx and Apache serve `//page`, `/./page` and `/x/../page` as `/page` (and log them as asked): a URL joined
    from a base ending in `/` and a path starting with one asks for a lure's page too."""
    path = unquote(_raw_path(target))
    if path.startswith("/"):
        path = posixpath.normpath(re.sub("/{2,}", "/", path))
    return path.casefold()


def _shown_page(target: str) -> str:
    """The page of a request with every part that could be an identifier or a token as `{id}`, for a finding about
    what was sent: an ordinary visitor's address can hold their mail address or a reset code."""
    from .web_exposure import _template
    return _template(_raw_path(target))[:SCAN_SAMPLE_CHARS]


def _param_names(target: str) -> list[str]:
    """The names in a request's query, as the server reads them, in lower case: never their values."""
    try:
        query = urlsplit(target).query
    except ValueError:
        return []
    if not query:
        return []
    names = []
    for raw, _ in parse_qsl(query, keep_blank_values=True)[:MAX_PARAMS_PER_REQUEST]:
        name = raw.strip().casefold()
        if name and name not in names:
            names.append(name)
    return names


def _object_number(path: str) -> tuple[str, int] | None:
    """The path with its one number segment as `{n}`, and that number; None for no such segment, or for more than one.

    `/api/orders/1002` is `/api/orders/{n}`, 1002. A path with two numbers (a dated archive, `/2026/12/post`) is not
    one object, and a page number (`/page/2`, as WordPress lists posts) is not an object at all."""
    parts = path.split("/")
    numbered = [i for i, part in enumerate(parts) if part.isascii() and part.isdigit()]
    if len(numbered) != 1:
        return None
    index = numbered[0]
    if len(parts[index]) > MAX_ID_DIGITS or (index and parts[index - 1] in ("page", "p")):
        return None
    number = int(parts[index])
    parts[index] = "{n}"
    return "/".join(parts), number


class _Distinct:
    """For each key, the different values seen within a window, oldest first, at most `limit` of them; and the
    last few as they were logged, to show. At most MAX_SCAN_ADDRESSES keys at once, the least recently seen
    forgotten first."""

    def __init__(self) -> None:
        self.keys: OrderedDict[Any, tuple[OrderedDict[Any, datetime], deque[str]]] = OrderedDict()

    def add(self, key: Any, value: Any, shown: str, when: datetime, window: int, limit: int
            ) -> tuple[OrderedDict[Any, datetime], deque[str], datetime]:
        state = self.keys.get(key)
        if state is None:
            state = self.keys[key] = (OrderedDict(), deque(maxlen=SCAN_SAMPLES))
        self.keys.move_to_end(key)
        while len(self.keys) > MAX_SCAN_ADDRESSES:
            self.keys.popitem(last=False)
        values, samples = state
        if values:
            when = max(when, next(reversed(values.values())))   # a server writes lines a little out of order
        if value not in values:
            samples.append(shown)
        values[value] = when
        values.move_to_end(value)
        cutoff = when - timedelta(seconds=window)
        while values and next(iter(values.values())) < cutoff:
            values.popitem(last=False)
        while len(values) > limit:
            values.popitem(last=False)
        return values, samples, when


class WebReviewer:
    def __init__(self, lure_pages: Iterable[str] = (), *, on_finding=None,
                 plain_lure_pages: Iterable[str] = (), scan: bool | ScanSettings = True,
                 reference: datetime | None = None) -> None:
        def cleaned(pages):
            return {str(page).casefold().rstrip("/") for page in pages if page}
        # Each watched page with its rule: an agent lure's page first, should one path ever be given as both.
        rules = {page: PLAIN_RULE for page in cleaned(plain_lure_pages)} | {page: RULE for page in cleaned(lure_pages)}
        self.lure_pages = tuple(sorted(rules))
        self.page_rules = rules
        self.on_finding = on_finding
        # `scan`: False reports lures only, as a policy without web_scan asks for; True uses the default thresholds.
        self.scan = (ScanSettings() if scan is True else scan) or None
        # No request is logged more than a day after the review (as an auth line is not): the response engine reads
        # on from the latest finding it took, so one dated years ahead would hide every real one after it.
        self.latest = (reference or datetime.now(timezone.utc)) + timedelta(days=1)
        self.stats: Counter[str] = Counter()
        self.emitted: OrderedDict[tuple[str, str], datetime] = OrderedDict()
        # For each address, the missing pages it asked for within the window, oldest first, each by a digest and the
        # time it was last asked for; and the last few as they were logged, to show.
        self.misses: OrderedDict[str, tuple[OrderedDict[bytes, datetime], deque[str]]] = OrderedDict()
        # Parameter names asked of one page by one address, and object numbers walked under one path by one address.
        self.params = _Distinct()
        self.ids = _Distinct()
        # The latest second each (address, method, page) sent state-changing requests in, how many, and how many in
        # the logged second just before it; for each
        # address its run of failed-backend answers (count, pages, start, whether it was answered normally before);
        # and when each address last got such an answer, to tell one address's run from an outage.
        self.races: OrderedDict[tuple[str, str, bytes], tuple[datetime, int, int]] = OrderedDict()
        self.failures: OrderedDict[str, list[Any]] = OrderedDict()
        self.failing: OrderedDict[str, datetime] = OrderedDict()
        # For each address, the tricks it sent within the window: a digest of the request, its time and its kinds.
        self.tricks: OrderedDict[str, deque[tuple[bytes, datetime, frozenset[str]]]] = OrderedDict()
        self.inspected: dict[str, web_attack.Shown] = {}
        self.attack_read = 0
        self.attack_unread_at: datetime | None = None
        self.attack_read_by: Counter[str] = Counter()
        self.findings: list[dict[str, Any]] = []
        self.severity_totals: Counter[str] = Counter()
        self.truncated = False
        self.first: datetime | None = None
        self.last: datetime | None = None

    def feed(self, lines: Iterable[bytes]) -> None:
        for raw in lines:
            self.stats["lines"] += 1
            if len(raw) > MAX_LINE_BYTES:
                self.stats["oversized_lines"] += 1
                continue
            text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            match = _LINE.match(text)
            if match is None:
                self.stats["unrecognized_lines"] += 1
                continue
            when = _when(match)
            if when is None or when > self.latest:
                self.stats["invalid_timestamps"] += 1
                continue
            try:
                parsed = ipaddress.ip_address(match["ip"])
            except ValueError:
                self.stats["unrecognized_lines"] += 1
                continue
            # A server listening on IPv6 for IPv4 too (nginx's ipv6only=off) logs an IPv4 client as ::ffff:a.b.c.d.
            # It is that IPv4 address: named so, and its loopback is loopback whatever Python reads it with.
            address = str(getattr(parsed, "ipv4_mapped", None) or parsed)
            self.first = min(self.first, when) if self.first else when
            self.last = max(self.last, when) if self.last else when
            self._request(when, address, match["method"], match["target"],
                          int(match["status"]) if match["status"] else None)

    def _held(self, key: tuple[str, str], when: datetime) -> bool:
        """Whether `key` was reported within the hour before `when`; if not, it is now."""
        previous = self.emitted.get(key)
        if previous is not None and timedelta(0) <= when - previous < timedelta(seconds=COOLDOWN_SECONDS):
            return True
        self.emitted[key] = when
        self.emitted.move_to_end(key)
        while len(self.emitted) > MAX_TRACKED_KEYS:
            self.emitted.popitem(last=False)
        return False

    def _request(self, when: datetime, address: str, method: str, target: str, status: int | None = None) -> None:
        self.stats["requests"] += 1
        path = _page(target)
        page = next((p for p in self.lure_pages if path == p or path.startswith(p + "/")), None)
        if page is None:
            if self.scan is not None:
                if status in NOT_FOUND:
                    self._missed(when, address, path, target)
                if not ipaddress.ip_address(address).is_loopback:
                    self._probed(when, address, path, target)
                    self._tricked(when, address, method, target, status)
                    if method in MUTATING:
                        self._raced(when, address, method, path)
                    if status is not None:
                        self._answered(when, address, path, status)
                    shown = _ai_path(path) if status in NOT_SERVED else None
                    if shown is not None:
                        self._ai_probe(when, address, method, shown, status)
            return
        if self._held((address, page), when):
            return
        rule = self.page_rules[page]
        named = "an agent lure names" if rule == RULE else "a plain lure states"
        self._found({
            "rule_id": rule, "severity": SEVERITY, "observed_at": when.isoformat(), "subject": address,
            "message": f"{address} asked this site for {page}, the page {named} ({method}).",
            "evidence": {"source": address, "page": page, "method": method, "requested": target[:256]},
            "attack": ATTACK, "identity": f"{address}:{page}",
        })

    def _missed(self, when: datetime, address: str, path: str, target: str) -> None:
        """One request answered "not found": WEB_PATH_SCAN once the address has asked for enough different pages."""
        self.stats["not_found"] += 1
        if ipaddress.ip_address(address).is_loopback:
            return      # this machine's own requests, or every visitor of a proxy on it: no one address to name
        settings = self.scan
        state = self.misses.get(address)
        if state is None:
            state = self.misses[address] = (OrderedDict(), deque(maxlen=SCAN_SAMPLES))
        self.misses.move_to_end(address)
        while len(self.misses) > MAX_SCAN_ADDRESSES:
            self.misses.popitem(last=False)
        pages, shown = state
        if pages:
            when = max(when, next(reversed(pages.values())))    # a server writes lines a little out of order
        page = path.rstrip("/") or "/"
        digest = hashlib.blake2b(page.encode("utf-8", errors="replace"), digest_size=8).digest()
        if digest not in pages:
            shown.append(_raw_path(target)[:SCAN_SAMPLE_CHARS])
        pages[digest] = when
        pages.move_to_end(digest)
        cutoff = when - timedelta(seconds=settings.window_seconds)
        while pages and next(iter(pages.values())) < cutoff:
            pages.popitem(last=False)
        while len(pages) > settings.distinct_paths:
            pages.popitem(last=False)
        if len(pages) < settings.distinct_paths or self._held((address, SCAN_RULE), when):
            return
        span = int((when - next(iter(pages.values()))).total_seconds())
        self._found({
            "rule_id": SCAN_RULE, "severity": SCAN_SEVERITY, "observed_at": when.isoformat(), "subject": address,
            "message": f"{address} asked this site for {len(pages)} different pages that are not there within "
                       f"{span} s.",
            "evidence": {"source": address, "distinct_paths": len(pages), "threshold": settings.distinct_paths,
                         "window_seconds": settings.window_seconds, "span_seconds": span, "sample": list(shown)},
            "attack": SCAN_ATTACK, "identity": f"{address}:paths",
        })

    def _probed(self, when: datetime, address: str, path: str, target: str) -> None:
        """Probing of pages, whatever the server answered: WEB_PARAM_SCAN for many different parameter names asked of
        one page, WEB_ID_WALK for many object numbers tried in order under one path. A page that exists answers
        both with content, so neither shows as a page that is not there."""
        settings = self.scan
        page = path.rstrip("/") or "/"
        for name in _param_names(target):
            self.stats["query_parameters"] += 1
            digest = hashlib.blake2b(name.encode("utf-8", errors="replace"), digest_size=8).digest()
            names, shown, at = self.params.add((address, page), digest, name[:PARAM_SAMPLE_CHARS], when,
                                               settings.window_seconds, settings.distinct_params)
            if len(names) >= settings.distinct_params and not self._held((address, PARAM_RULE), at):
                span = int((at - next(iter(names.values()))).total_seconds())
                self._found({
                    "rule_id": PARAM_RULE, "severity": SCAN_SEVERITY, "observed_at": at.isoformat(),
                    "subject": address,
                    "message": f"{address} asked one page of this site for {len(names)} different query parameters "
                               f"within {span} s.",
                    "evidence": {"source": address, "page": page[:SCAN_SAMPLE_CHARS], "distinct_params": len(names),
                                 "threshold": settings.distinct_params, "window_seconds": settings.window_seconds,
                                 "span_seconds": span, "sample": list(shown)},
                    "attack": PARAM_ATTACK, "identity": f"{address}:params",
                })
        numbered = _object_number(page)
        if numbered is None:
            return
        template, number = numbered
        self.stats["numbered_requests"] += 1
        numbers, _, at = self.ids.add((address, template), number, "", when,
                                      settings.window_seconds, settings.distinct_ids)
        if len(numbers) < settings.distinct_ids:
            return
        low, high = min(numbers), max(numbers)
        if high - low >= ID_DENSITY * len(numbers) or self._held((address, ID_RULE), at):
            return
        span = int((at - next(iter(numbers.values()))).total_seconds())
        self._found({
            "rule_id": ID_RULE, "severity": SCAN_SEVERITY, "observed_at": at.isoformat(), "subject": address,
            "message": f"{address} asked this site for {len(numbers)} object numbers from {low} to {high} under one "
                       f"path within {span} s.",
            "evidence": {"source": address, "template": template[:SCAN_SAMPLE_CHARS], "distinct_ids": len(numbers),
                         "id_range": [low, high], "threshold": settings.distinct_ids,
                         "window_seconds": settings.window_seconds, "span_seconds": span},
            "attack": ID_ATTACK, "identity": f"{address}:ids",
        })

    def _tricked(self, when: datetime, address: str, method: str, target: str, status: int | None) -> None:
        """WEB_ATTACK_SENT: a known trick in the path or the query. MEDIUM for the first; HIGH once one address sent
        three kinds in three different requests within the window."""
        if self.attack_read >= MAX_ATTACK_READ or self.attack_read_by[address] >= MAX_ATTACK_READ_EACH:
            self.stats["requests_not_read_for_attacks"] += 1
            self.attack_unread_at = when if self.attack_unread_at is None else max(when, self.attack_unread_at)
            return
        shown = self.inspected.get(target)
        if shown is None:
            shown = web_attack.inspect(target)
            if shown.read:
                self.attack_read += shown.read
                self.attack_read_by[address] += shown.read
            # The same few addresses make up most of a log: each is read once.
            if len(target) <= MAX_REMEMBERED_CHARS and len(self.inspected) < MAX_REMEMBERED:
                self.inspected[target] = shown
        if not shown.kinds:
            return
        self.stats["attack_requests"] += 1
        sent = self.tricks.setdefault(address, deque(maxlen=64))
        self.tricks.move_to_end(address)
        while len(self.tricks) > MAX_SCAN_ADDRESSES:
            self.tricks.popitem(last=False)
        if sent:
            when = max(when, sent[-1][1])       # a server writes lines a little out of order
        digest = hashlib.blake2b(target.encode("utf-8", errors="replace"), digest_size=8).digest()
        for entry in sent:
            if entry[0] == digest:      # the same request again counts once, at its latest time
                sent.remove(entry)
                break
        sent.append((digest, when, shown.kinds))
        cutoff = when - timedelta(seconds=self.scan.window_seconds)
        while sent and sent[0][1] < cutoff:
            sent.popleft()
        kinds = frozenset().union(shown.kinds, *(kinds for _, _, kinds in sent))
        many = len(kinds) >= MANY_KINDS and len(sent) >= MANY_KINDS
        if self._held((address, f"{ATTACK_RULE}:many" if many else ATTACK_RULE), when):
            return
        if many:
            self._held((address, ATTACK_RULE), when)    # one more trick after this is not a finding of its own
        named = sorted(kinds if many else shown.kinds)
        words = "; ".join(web_attack.KINDS[kind] for kind in named)
        where = "path" if shown.in_path else "query"
        answered = "" if status is None else f" The last was answered {status}." if many else f" Answered {status}."
        self._found({
            "rule_id": ATTACK_RULE, "severity": "HIGH" if many else SCAN_SEVERITY, "observed_at": when.isoformat(),
            "subject": address,
            "message": (f"{address} sent {len(sent)} different requests with {len(kinds)} kinds of attack in them "
                        f"within {self.scan.window_seconds} s: {words}." if many else
                        f"{address} sent a request with an attack in its {where}: {words}. A link or a picture can "
                        f"make an ordinary visitor's browser send one.")
                       + answered + " The log does not show whether it worked.",
            "evidence": {"source": address, "kinds": named, "requests": len(sent) if many else 1, "where": where,
                         "page": _shown_page(target), "parameters": list(shown.parameters), "method": method,
                         "status": status, "window_seconds": self.scan.window_seconds},
            "attack": SENT_ATTACK, "identity": f"{address}:attack{':many' if many else ''}",
        })

    def _raced(self, when: datetime, address: str, method: str, path: str) -> None:
        """WEB_RACE_BURST: the same state-changing request sent many times within one logged second, or across two."""
        self.stats["state_changing_requests"] += 1
        page = path.rstrip("/") or "/"
        key = (address, method, hashlib.blake2b(page.encode("utf-8", errors="replace"), digest_size=8).digest())
        second, count, before = self.races.get(key, (None, 0, 0))
        if second == when:
            count += 1
        else:
            # A burst sent at once can straddle a logged second: keep the second just before, so 9 + 9 across the
            # boundary is not two quiet halves (after ARTEX #1802, totals that reset at each minute's rollover).
            before = count if second is not None and when - second == timedelta(seconds=1) else 0
            count = 1
        self.races[key] = (when, count, before)
        self.races.move_to_end(key)
        while len(self.races) > MAX_TRACKED_KEYS:
            self.races.popitem(last=False)
        needed = self.scan.race_requests
        pair = needed + needed // 2
        if count == needed:
            requests, window = count, 1
        elif count < needed and before < needed and before + count == pair:
            requests, window = before + count, 2
        else:
            return
        if self._held((address, RACE_RULE), when):
            return
        within = "within one second" if window == 1 else "in two consecutive logged seconds"
        self._found({
            "rule_id": RACE_RULE, "severity": SCAN_SEVERITY, "observed_at": when.isoformat(), "subject": address,
            "message": f"{address} sent {requests} {method} requests to one page of this site {within}: trying "
                       f"to win a race in what the page changes.",
            "evidence": {"source": address, "method": method, "page": page[:SCAN_SAMPLE_CHARS], "requests": requests,
                         "threshold": needed if window == 1 else pair, "window_seconds": window},
            "attack": RACE_ATTACK, "identity": f"{address}:race",
        })

    def _answered(self, when: datetime, address: str, path: str, status: int) -> None:
        """WEB_UPSTREAM_FAILING: a long run of failed-backend answers to one address on several pages, after normal
        answers. Any other answer ends the run; 500 and 501 neither count nor end it."""
        state = self.failures.get(address)
        if state is None:
            state = self.failures[address] = [0, set(), when, False]
        self.failures.move_to_end(address)
        while len(self.failures) > MAX_SCAN_ADDRESSES:
            self.failures.popitem(last=False)
        if status < 500:
            state[0], state[1], state[3] = 0, set(), True
            return
        if status not in UPSTREAM_FAILED:
            return
        self.stats["upstream_failures"] += 1
        self.failing[address] = when
        self.failing.move_to_end(address)
        while len(self.failing) > MAX_SCAN_ADDRESSES:
            self.failing.popitem(last=False)
        if not state[3]:
            return          # never answered normally: a site that was down already, or one this address never reached
        if state[0] == 0:
            state[2] = when
        state[0] += 1
        if len(state[1]) < 64:
            state[1].add(hashlib.blake2b((path.rstrip("/") or "/").encode("utf-8", errors="replace"),
                                         digest_size=8).digest())
        settings = self.scan
        if state[0] < settings.failure_streak or len(state[1]) < settings.failure_pages \
                or self._held((address, FAIL_RULE), when):
            return
        others = sum(1 for other, at in self.failing.items()
                     if other != address and timedelta(0) <= when - at <= OUTAGE_WINDOW)
        outage = others >= OUTAGE_ADDRESSES
        span = int((when - state[2]).total_seconds())
        self._found({
            "rule_id": FAIL_RULE, "severity": "LOW" if outage else SCAN_SEVERITY, "observed_at": when.isoformat(),
            "subject": address,
            "message": f"{address} got {state[0]} failed-backend answers (502, 503 or 504) in a row on {len(state[1])} "
                       f"pages within {span} s, after normal answers" + (
                           f"; {others} other addresses got them in the same minute, so the backend more likely "
                           f"failed for everyone." if outage else ": knocking the backend over, or making it crash."),
            "evidence": {"source": address, "failures": state[0], "pages": len(state[1]),
                         "threshold": settings.failure_streak, "pages_threshold": settings.failure_pages,
                         "span_seconds": span, "other_addresses_failing": others, "outage": outage},
            "attack": FAIL_ATTACK, "identity": f"{address}:upstream",
        })

    def _ai_probe(self, when: datetime, address: str, method: str, page: str, status: int) -> None:
        """AI_SURFACE_PROBE: a request for a local AI server's API path that this site does not serve."""
        self.stats["ai_api_requests"] += 1
        if self._held((address, AI_RULE), when):
            return
        self._found({
            "rule_id": AI_RULE, "severity": AI_SEVERITY, "observed_at": when.isoformat(), "subject": address,
            "message": f"{address} asked this site for {page}, an AI server's API path it does not serve ({status}).",
            "evidence": {"source": address, "page": page, "method": method, "status": status},
            "attack": AI_ATTACK, "identity": f"{address}:ai",
        })

    def _found(self, finding: dict[str, Any]) -> None:
        if self.on_finding is not None:
            self.on_finding(finding)
        # Counted whether or not it is kept: many scans must not hide a lure's finding from the counts.
        self.severity_totals[finding["severity"]] += 1
        if len(self.findings) < MAX_FINDINGS:
            self.findings.append(finding)
            return
        self.truncated = True
        # Full: keep the most severe. A more severe finding takes the place of the newest of the least severe kept;
        # it goes last, so the list stays in the order found.
        worst = max(range(len(self.findings)), key=lambda i: (_RANK[self.findings[i]["severity"]], i))
        if _RANK[finding["severity"]] < _RANK[self.findings[worst]["severity"]]:
            del self.findings[worst]
            self.findings.append(finding)

    def report(self, source: str) -> dict[str, Any]:
        return {
            "schema": SCHEMA, "source": source,
            "window": {"start": self.first.isoformat() if self.first else None,
                       "end": self.last.isoformat() if self.last else None},
            "input": {key: self.stats[key] for key in
                      ("lines", "requests", "unrecognized_lines", "oversized_lines", "invalid_timestamps")},
            "lure_pages_watched": len(self.lure_pages),
            "path_scan": {"enabled": False} if self.scan is None else {
                "enabled": True, "window_seconds": self.scan.window_seconds,
                "distinct_paths": self.scan.distinct_paths, "not_found_requests": self.stats["not_found"],
                "distinct_params": self.scan.distinct_params, "query_parameters": self.stats["query_parameters"],
                "distinct_ids": self.scan.distinct_ids, "id_density": ID_DENSITY,
                "numbered_requests": self.stats["numbered_requests"],
                "ai_api_requests": self.stats["ai_api_requests"],
                "race_requests": self.scan.race_requests,
                "state_changing_requests": self.stats["state_changing_requests"],
                "failure_streak": self.scan.failure_streak, "failure_pages": self.scan.failure_pages,
                "upstream_failures": self.stats["upstream_failures"],
                "attack_requests": self.stats["attack_requests"],
                "requests_not_read_for_attacks": self.stats["requests_not_read_for_attacks"],
                "last_not_read_for_attacks":
                    None if self.attack_unread_at is None else self.attack_unread_at.isoformat()},
            # Every finding made, including those past the limit that `findings` does not hold.
            "severity_counts": {severity: self.severity_totals[severity] for severity in SEVERITIES},
            "findings": self.findings, "truncated": self.truncated,
            "limitations": [
                "Reported: requests for a lure's page; one address asking for many pages that are not there; for "
                "many query parameter names on one page; for many object numbers in order under one path; the "
                "same state-changing request many times in one second; or a long run of failed-backend answers. "
                "Known tricks in a request's path or query are reported by kind. What was sent in a form, a header "
                "or a cookie is not in the log; password guessing in a form, and object numbers taken from elsewhere "
                "rather than walked in order, are not seen. This is not a web application firewall.",
                "A trick in a request says what was tried, not that it worked, whatever the answer was. A link in a "
                "mail or a picture on a page can make an ordinary visitor's browser send one. A new or disguised "
                "trick may match no pattern, and one inside a sentence in a search is left out on purpose.",
                "A crawler reading a site's numbered pages in order (a catalogue, a forum) can look like an "
                "object walk; one sending many filters to a search page can look like a parameter scan.",
                "Access logs time requests to the second: a race spread over two logged seconds, or sent from "
                "several addresses, is not seen as one burst. A client that resends a form on purpose many times "
                "a second looks like a race.",
                "A failed-backend run from one address can be the backend failing for every visitor: when other "
                "addresses fail in the same minute the finding is LOW, but a quiet site with one visitor cannot "
                "tell the two apart.",
                "A site that answers a missing page with its front page, a redirect or a login page shows no "
                "page as not there: a scan of it is not seen.",
                "Only nginx's and Apache's combined and common formats are read; other lines are skipped.",
                "The address is the one the server logged: behind a proxy, it is the proxy's, unless the server "
                "takes the client's from that proxy alone (nginx real_ip, Apache mod_remoteip). Every visitor's "
                "missing pages then count as that one address's, and can look like a scan.",
            ],
        }


def _container(proc: str, pid: str) -> tuple[str, str] | None:
    """The container a process runs in, by its control group; None for none, and where that cannot be read."""
    from .container_watch import container_of
    try:
        with open(os.path.join(proc, pid, "cgroup"), "rb") as cgroup:
            return container_of(cgroup.read(64 * 1024).decode("utf-8", errors="replace"))
    except OSError:
        return None


def running_servers(proc: str = "/proc") -> frozenset[str] | None:
    """The servers of WEB_SERVERS with a process running here now, or None where that cannot be told.

    A process counts by its name, and only where MEGALODON itself runs: on the host, or in the same container. An
    nginx in a container of its own keeps its log there, not in the host's /var/log, so it is not this host's nginx.

    It cannot be told where there is no /proc (not Linux) or where /proc shows this account only its own processes
    (hidepid): process 1 cannot be read there, and nothing is concluded from that.
    """
    names = {server for server, _ in WEB_SERVERS}
    try:
        with open(os.path.join(proc, "1", "comm"), "rb") as first:
            first.read(64)
        entries = os.listdir(proc)
    except OSError:
        return None
    here = _container(proc, "self")
    found = set()
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            with open(os.path.join(proc, entry, "comm"), "rb") as comm:
                name = comm.read(64).decode("utf-8", errors="replace").strip()
        except OSError:
            continue        # it ended meanwhile
        if name in names and name not in found and _container(proc, entry) == here:
            found.add(name)
    return frozenset(found)


def default_log(proc: str = "/proc") -> str:
    """The access log `respond init` writes: of the known logs this system keeps, that of a server that is running;
    or else the first it keeps; or "" when it keeps none.

    A log file outlives its server: a machine that had nginx and now runs Apache keeps both files, and only one is
    written.
    """
    kept = [(server, log) for server, log in WEB_SERVERS if os.path.isfile(log)]
    running = running_servers(proc) or ()
    return next((log for server, log in kept if server in running), kept[0][1] if kept else "")


def idle_log(path: str, proc: str = "/proc") -> tuple[str, str, str] | None:
    """Whether `path` is the log of a server that is not running while another known server is.

    Returns (the server whose log `path` is, the server that is running, that server's log), or None. None too for
    any other path: nothing is known about what writes a log its owner chose. And None when no known server is
    running: a stopped server leaves nothing unseen.
    """
    owner = next((server for server, log in WEB_SERVERS if log == os.path.normpath(path)), None)
    if owner is None:
        return None
    running = running_servers(proc)
    if running is None or owner in running:
        return None
    return next(((owner, server, log) for server, log in WEB_SERVERS
                 if server in running and os.path.isfile(log)), None)


def read_lines(path: str) -> Iterable[bytes]:
    """Bounded lines from a regular file, or stdin when ``path`` is ``-``."""
    if path == "-":
        stream: BinaryIO = sys.stdin.buffer
        total = 0
        for line in stream:
            total += len(line)
            if total > MAX_INPUT_BYTES:
                raise ValidationError("web log input exceeds the 64 MiB limit")
            yield line
        return
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
             | getattr(os, "O_NONBLOCK", 0))
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        hint = " (reading web logs usually needs membership in the adm group)" if exc.errno in {1, 13} else ""
        raise ValidationError(f"web log cannot be opened: {exc.strerror}{hint}") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise ValidationError("web log must be a regular file or '-' for stdin")
        if info.st_size > MAX_INPUT_BYTES:
            raise ValidationError("web log exceeds the 64 MiB limit; review a rotated slice")
    except BaseException:
        os.close(descriptor)
        raise
    with os.fdopen(descriptor, "rb") as stream:
        total = 0
        for line in stream:
            total += len(line)
            if total > MAX_INPUT_BYTES:
                raise ValidationError("web log grew past the 64 MiB limit while reading")
            yield line


def review(lines: Iterable[bytes], *, source: str, lure_pages: Iterable[str] = (),
           on_finding=None, plain_lure_pages: Iterable[str] = (),
           scan: bool | ScanSettings = True, reference: datetime | None = None) -> tuple[dict[str, Any], WebReviewer]:
    reviewer = WebReviewer(lure_pages, on_finding=on_finding, plain_lure_pages=plain_lure_pages, scan=scan,
                           reference=reference)
    reviewer.feed(lines)
    return reviewer.report(source), reviewer
