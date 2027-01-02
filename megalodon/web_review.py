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

An address refused (401 or 403) at 25 different pages within ten minutes is trying doors that are shut:
``WEB_REFUSAL_RUN`` (MEDIUM). Both are about somebody who is looking, so a visitor of a site with dead links is left
out: the pages must be three times those the address was served, and a page that visitors of three other networks were
turned away at within a day counts against nobody. At four times the count (160 and 100 pages) neither is asked. An
address on one of the owner's own lists (a search engine's, a scanner's) is LOW, for these two and for ``WEB_ID_WALK``.

An address refused (401, 403, 422 or 429) at 25 sign-ins within ten minutes, and let in at under a third as many, is
guessing passwords: ``WEB_LOGIN_GUESSING`` (MEDIUM), and HIGH when a sign-in after that is answered 2xx or 3xx.

Two more kinds of probing land on pages that exist, so no "not found" shows them. One address asking one page for
40 different query parameter names within ten minutes is guessing parameters from a list (ffuf's parameter mode):
``WEB_PARAM_SCAN`` (MEDIUM). One address asking for 40 different object numbers under one path (``/api/orders/1001``,
``/1002``, ...) within ten minutes, packed within four times their count, is walking objects in order to find ones
it should not see: ``WEB_ID_WALK`` (MEDIUM). So is the same in one query parameter (``?id=1001``) that is not a place
in a list, a size or a time. Only names and numbers are kept, never a parameter's value.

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
and no answer in a log shows whether it worked. An address of the form ARTEX waits at to be called back, in the
request's address, referrer or browser label, is a MEDIUM finding of its own. Its code is never kept.

How much is asked of the site at once, and what many networks do together (floods, unfinished requests, shared scans
and shared password guessing, bulk downloads, a script answering from an upload folder), is in ``web_load``.

The owner can name trap addresses that nothing on the site leads to any more (``/old-admin/``, ``/export.csv``). Any
request for one is ``WEB_TRIPWIRE`` (MEDIUM), once an hour per address and trap, whatever the answer. Unlike a lure's
random page, a scanner can guess one, so it says nothing of who asked.

A trail (``megalodon trap new``) is a hidden link to a page that refuses, whose text gives away a second address and a
token. Opening the first page is only counted. Asking for the second, or sending the token changed and signed again,
is ``TRAP_TRAIL_FOLLOWED`` (HIGH), once an hour per address and trail: see ``trap_trail``.

What was sent in a form, another header or a cookie is not in an access log, and guessing at a sign-in that answers a wrong
password with 200 or a redirect is not seen: this is not a web application firewall.

Reads nginx's and Apache's default access log formats (``combined`` and ``common``): the client address first, the
time in brackets, the quoted request, then the status the server answered. ``web_formats`` reads the others: each line
is taken as what it is, and the report counts the requests read in each format. Lines in a format neither knows are
counted as unrecognized and skipped.

Read only, bounded like the auth log review: input up to 64 MiB, lines up to 8 KiB (64 KiB for JSON), at most 500 findings,
and the missing pages of at most 4,096 addresses at once, the least recently seen forgotten first. One address asking for
the same lure page again, or still scanning, within an hour is one finding. Past 500 findings the most severe are
kept and the counts by severity still include every finding, so scans cannot crowd a lure's finding out.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import posixpath
import re
import stat
import sys
from typing import Any, BinaryIO, Iterable
from urllib.parse import parse_qsl, unquote, urlsplit

from . import trap_trail, web_attack, web_formats, web_load
from .log_format import FormatWatch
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
REFUSAL_RULE = "WEB_REFUSAL_RUN"
LOGIN_RULE = "WEB_LOGIN_GUESSING"
TRIPWIRE_RULE = "WEB_TRIPWIRE"
SESSION_RULE = "WEB_SESSION_TRAVELED"
TRAIL_RULE = "TRAP_TRAIL_FOLLOWED"
TRAIL_SEVERITY = "HIGH"
SESSION_SEVERITY = "MEDIUM"
SESSION_ATTACK = ["T1550.004"]      # Use Alternate Authentication Material: Web Session Cookie
# One session label (see docs/web-session-label.md) seen from two networks far enough apart to be two places at once,
# and back again within this window: concurrent use the owner should look at, not a one-way move between networks.
SESSION_WINDOW_SECONDS = 180
MAX_SESSION_LABELS = 20_000         # session labels tracked at once, the most recently seen kept
MAX_SESSION_SIGHTINGS = 16          # sightings kept for one label, the most recent
# An opaque session label as the log carries it: a short run of hex (a salted hash of the cookie; never the cookie
# itself). Strict so an ordinary last field of the line (a dash, a quoted user agent's last word) is not taken for one.
_SESSION_LABEL = re.compile(r"[0-9a-f]{16,64}")
MAX_TRIPWIRES = 64
MAX_TRIPWIRE_CHARS = 256
IN_USE_NETWORKS = 3                 # visitors of so many networks were served a trap address: it may still be in use
TRIPWIRE_ATTACK = ["T1595"]         # Active Scanning
PROBE_RULES = (SCAN_RULE, PARAM_RULE, ID_RULE, AI_RULE, RACE_RULE, FAIL_RULE, ATTACK_RULE, REFUSAL_RULE, LOGIN_RULE,
               TRIPWIRE_RULE, SESSION_RULE, TRAIL_RULE, *web_load.RULES)
# Who is looking for something, and who is a visitor of a site with dead links: somebody served widely is a visitor.
# Pages an address is turned away at count only once they are this many times the pages it was served.
TIMES_SERVED = 3
# At this many times a threshold it is reported however much it was served, and whatever is ordinary for the site.
ANYWAY = 4
# A page that visitors of this many other networks are turned away at is how the site treats everybody. A network
# counts for that only if it was served at least so many pages itself, and no fewer than it was turned away at: every
# server on the internet is asked for the same missing pages by hundreds of scanners, which are served next to none.
ORDINARY_NETWORKS = 3
ORDINARY_SERVED = 3
ORDINARY_FOR = timedelta(days=1)
MAX_NETWORK_PAGES = 64              # pages kept for a network; one turned away at more never counts
MAX_PAGE_NETWORKS = 16              # networks kept for a page, the latest
MAX_NETWORKS = 8192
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
MAX_KNOWN_FILES = 32                # lists of known addresses, how large each may be, and networks in all of them
MAX_KNOWN_BYTES = 4 * 1024 * 1024
MAX_KNOWN_RANGES = 100_000
MAX_SCAN_ADDRESSES = 4096           # addresses whose missing pages are followed at once
SCAN_SAMPLES = 5                    # of the pages asked for, the last few are shown
SCAN_SAMPLE_CHARS = 96
PARAM_SAMPLE_CHARS = 32
MAX_PARAMS_PER_REQUEST = 64         # of one request's query, the first names are counted
# An object number walked in order: at least `distinct_ids` different numbers under one path, packed so closely
# that they span at most this many times their count. A crawler following links reads numbers far apart.
ID_DENSITY = 4
MAX_ID_DIGITS = 18
# Numbers in a query that name no object: where in a list, how many, how large, when, or which search. A number of ten
# or thirteen digits that starts with 1 is taken for a time.
NOT_AN_OBJECT = frozenset("""
    _ amount at build cb columns count cursor d date day days from h height hour index lat length level limit lng lon m
    max max_price maxprice min min_price minprice minute month n num number offset p pag page page_no page_num
    page_number page_size pageindex pageno pagenum pagenumber pages pagesize paged per_page perpage pg position price q
    qty quality quantity query r rand random rating rev revision row rows s scale score search seq since size skip sort
    start step t take time timestamp to total ts until v ver version w week width x y year z zoom
""".split())
_A_NUMBER = re.compile(r"=\d+(?:[&#]|$)", re.ASCII)
_A_TIME = re.compile(r"1\d{9}(?:\d{3})?", re.ASCII)
# Files a browser fetches for a page by itself: being served them says nothing about who asks.
_A_PART = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot)$")
# What scanners ask every server for. It never becomes ordinary, however many networks ask.
_A_KNOWN_PROBE = re.compile(
    r"/\.(?!well-known(?:/|$))|/(?:wp-|wordpress|xmlrpc|phpmyadmin|pma(?:/|$)|adminer|phpinfo|cgi-bin|actuator|telescope"
    r"|vendor/|server-status|manager/html|solr|hnap1|boaform|owa(?:/|$)|autodiscover|remote/)"
    r"|(?:\.(?:sql|bak|old|orig|save|swp|env|ini|conf|log|pem|key)|~)$")
# An address for signing in. Not one for a token or a session: an app whose sign-in ran out asks there by itself.
_SIGN_IN = re.compile(
    r"/(?:[a-z]{2,12}[-_]?)?(?:log[-_]?[io]n|sign[-_]?in|authenticate)(?:[-_]?(?:check|post|submit|action|process|form|user))?"
    r"(?:\.[a-z]{2,5}\d?)?(?:/|$)|/callback/credentials$|/auth/local$")
SIGN_IN_REFUSED = frozenset({401, 403, 422, 429})
LOGIN_ATTACK = ["T1110"]            # Brute Force
REFUSAL_ATTACK = ["T1595.003"]      # a list of paths, tried on what the site keeps shut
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
    r'(?: (?P<status>[1-5]\d{2})(?= |$)(?: (?P<size>\d{1,15})(?= |$))?)?')

# What `combined` holds after the size: the referrer and the browser label, each in quotes.
_HEADERS = re.compile(r'(?: -)? "(?P<referrer>(?:[^"\\]|\\.)*)" "(?P<agent>(?:[^"\\]|\\.)*)"')

# A line in the known formats whose request is none: what a client that speaks TLS to the plain port, or hangs up,
# leaves behind (`"\x16\x03\x01" 400`, `"-" 408`). Its form is known, so it says nothing about the log's format.
_FORM = re.compile(r'[0-9A-Fa-f:.]+ \S+ .+? \[\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}\] "')
FORMATS = web_formats.FORMATS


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
    refused_pages: int = 25
    refused_sign_ins: int = 25
    # Of `web_load`: requests for pages within ten seconds from one address, and from all, that can be a flood; and
    # within the window, requests one address never finished, and networks that share a scan or guess passwords.
    flood_requests: int = 300
    shared_flood_requests: int = 1000
    unfinished_requests: int = 60
    shared_networks: int = 60

    def __post_init__(self) -> None:
        for name, low, high in (("window_seconds", 10, 86400), ("distinct_paths", 5, 1000),
                                ("distinct_params", 5, 1000), ("distinct_ids", 5, 1000), ("race_requests", 3, 1000),
                                ("failure_streak", 5, 1000), ("failure_pages", 1, 50),
                                ("refused_pages", 5, 1000), ("refused_sign_ins", 5, 1000),
                                ("flood_requests", 50, 100_000), ("shared_flood_requests", 100, 1_000_000),
                                ("unfinished_requests", 5, 1000), ("shared_networks", 10, 4096)):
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


def _trap_name(shown: str) -> str:
    """A trap address in a finding's identity. The response engine keeps 192 characters of one, so a long address is cut
    and told apart by a digest of the owner's own setting."""
    if len(shown) <= 128:
        return shown
    return f"{shown[:111]}:{hashlib.sha256(shown.encode('utf-8', 'surrogatepass')).hexdigest()[:16]}"


def tripwires(paths: Iterable[Any]) -> dict[str, bool]:
    """The owner's trap addresses as the review compares them, each with whether everything below it is one too (it
    was given with a slash at its end). Refuses what could never match, or would match every request."""
    traps: dict[str, bool] = {}
    for given in paths:
        if not isinstance(given, str) or not given.startswith("/") or len(given) > MAX_TRIPWIRE_CHARS \
                or not given.isprintable() or any(letter in given for letter in "?# "):
            raise ValidationError("a trap address must be a path on the site, such as /old-admin/ or /export.csv, "
                                  "without a query")
        page = _page(given).rstrip("/")
        if not page:
            raise ValidationError("a trap address cannot be the whole site")
        traps[page] = traps.get(page, False) or given.endswith("/")
    if len(traps) > MAX_TRIPWIRES:
        raise ValidationError(f"more than {MAX_TRIPWIRES} trap addresses")
    return traps


def _shown_page(target: str) -> str:
    """The page of a request with every part that could be an identifier or a token as `{id}`, for a finding about
    what was sent: an ordinary visitor's address can hold their mail address or a reset code."""
    from .web_exposure import _template
    if web_attack.calls_home(target.partition("?")[0]):      # the template would leave the attacker's server in it
        return web_attack.WITH_A_CODE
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


def _query_number(target: str, page: str) -> tuple[str, int] | None:
    """The page with the one parameter that could number an object as `name={n}`, and that number; None for no such
    parameter, or for more than one. Where in a list, a size or a time (NOT_AN_OBJECT) is no object."""
    if _A_NUMBER.search(target) is None:
        return None
    try:
        query = urlsplit(target).query
    except ValueError:
        return None
    found = None
    for raw, value in parse_qsl(query)[:MAX_PARAMS_PER_REQUEST]:
        name = raw.strip().casefold()
        if not (value.isascii() and value.isdigit()) or len(value) > MAX_ID_DIGITS or name in NOT_AN_OBJECT \
                or _A_TIME.fullmatch(value):
            continue
        if found is not None:
            return None
        found = f"{page}?{name[:PARAM_SAMPLE_CHARS]}={{n}}", int(value)
    return found


@lru_cache(maxsize=65536)
def _address(logged: str) -> tuple[str, bool] | None:
    """An address as it is named in findings, and whether it is loopback; None for no address.

    A server listening on IPv6 for IPv4 too (nginx's ipv6only=off) logs an IPv4 client as ::ffff:a.b.c.d. It is that
    IPv4 address: named so, and its loopback is loopback whatever Python reads it with."""
    try:
        parsed = ipaddress.ip_address(logged)
    except ValueError:
        return None
    parsed = getattr(parsed, "ipv4_mapped", None) or parsed
    return str(parsed), parsed.is_loopback


@lru_cache(maxsize=65536)
def _network(address: str) -> bytes:
    """The network an address is in, as one visitor's: the first bytes of a /24, or for IPv6 of a /64."""
    packed = ipaddress.ip_address(address).packed
    return packed[:3] if len(packed) == 4 else packed[:8]


@lru_cache(maxsize=65536)
def _far(address: str) -> bytes:
    """A wider block the address is in, a weak stand-in for where it is with no map here: a /16 of IPv4, a /32 of
    IPv6. Two addresses in different blocks are treated as far enough apart to be two places, not one visitor's two
    egresses in the same block. It cannot measure real distance."""
    packed = ipaddress.ip_address(address).packed
    return packed[:2] if len(packed) == 4 else packed[:4]


def _shown_net(prefix: bytes) -> str:
    """A network as a finding names it, from the prefix bytes `_network` keeps: a /24 of IPv4, a /64 of IPv6."""
    if len(prefix) == 3:
        return f"{ipaddress.IPv4Address(prefix + bytes(1))}/24"
    return f"{ipaddress.IPv6Address(prefix + bytes(8))}/64"


class KnownAddresses:
    """The owner's lists of addresses that ask for many pages and are welcome: search engines, a scanner they ordered.

    Each list is a file the owner downloaded: JSON as Google and Bing publish theirs (`prefixes`, each with an
    `ipv4Prefix` or `ipv6Prefix`), or text with one address or network a line and `#` for a comment. Only the address
    a request came from is looked up. The name a client gives itself proves nothing."""

    def __init__(self, paths: Iterable[str | Path] = ()) -> None:
        ranges: dict[int, list[tuple[int, int, str]]] = {4: [], 6: []}
        for path in self._files(paths):
            for network in self._networks(path):
                ranges[network.version].append((int(network.network_address), int(network.broadcast_address), path.name))
                if len(ranges[4]) + len(ranges[6]) > MAX_KNOWN_RANGES:
                    raise ValidationError(f"the lists of known addresses hold more than {MAX_KNOWN_RANGES} networks")
        self.ranges = {}
        for version, kept in ranges.items():
            kept.sort()
            # The furthest end of the ranges up to each one, so that a range inside a wider one hides nothing.
            ends: list[tuple[int, str]] = []
            for _, end, name in kept:
                ends.append(max(ends[-1], (end, name), key=lambda e: e[0]) if ends else (end, name))
            self.ranges[version] = ([start for start, _, _ in kept], ends)

    @staticmethod
    def _files(paths: Iterable[str | Path]) -> list[Path]:
        files: list[Path] = []
        for given in paths:
            path = Path(given).expanduser()
            files += sorted(p for p in path.iterdir() if p.is_file() and not p.name.startswith(".")) \
                if path.is_dir() else [path]
        if len(files) > MAX_KNOWN_FILES:
            raise ValidationError(f"more than {MAX_KNOWN_FILES} lists of known addresses")
        return files

    @staticmethod
    def _networks(path: Path) -> list[Any]:
        if not path.is_file():
            raise ValidationError(f"the list of known addresses {path} is not a file")
        with path.open("rb") as handle:
            data = handle.read(MAX_KNOWN_BYTES + 1)
        if len(data) > MAX_KNOWN_BYTES:
            raise ValidationError(f"the list of known addresses {path} is over {MAX_KNOWN_BYTES} bytes")
        return KnownAddresses.parse(data, path)

    @staticmethod
    def parse(data: bytes, path: Any) -> list[Any]:
        """The networks one list holds; `path` names it when it cannot be read."""
        try:
            text = data.decode("utf-8-sig")
            if text.lstrip().startswith("{"):
                entries = [entry.get("ipv4Prefix") or entry.get("ipv6Prefix") for entry in json.loads(text)["prefixes"]]
            else:
                entries = [line.split("#", 1)[0].strip() for line in text.splitlines()]
                entries = [entry for entry in entries if entry]
            if not all(isinstance(entry, str) for entry in entries):
                raise ValueError
            networks = [ipaddress.ip_network(entry) for entry in entries]
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise ValidationError(f"the list of known addresses {path} is neither JSON with prefixes nor one address "
                                  f"or network a line") from None
        if not networks:
            raise ValidationError(f"the list of known addresses {path} is empty")
        # No search engine or scanner has so much: such a line is a mistake that would make everybody known.
        if any(network.prefixlen < (8 if network.version == 4 else 16) for network in networks):
            raise ValidationError(f"the list of known addresses {path} holds a network too wide to be one company's")
        return networks

    def name(self, address: str) -> str | None:
        """The name of the list an address is on, or None."""
        parsed = ipaddress.ip_address(address)
        starts, ends = self.ranges[parsed.version]
        at = bisect_right(starts, int(parsed)) - 1
        return ends[at][1] if at >= 0 and ends[at][0] >= int(parsed) else None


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


    def count(self, key: Any, when: datetime, window: int) -> int:
        """How many different values `key` has within the window before `when`."""
        state = self.keys.get(key)
        cutoff = when - timedelta(seconds=window)
        return 0 if state is None else sum(at >= cutoff for at in state[0].values())


class WebReviewer:
    def __init__(self, lure_pages: Iterable[str] = (), *, on_finding=None,
                 plain_lure_pages: Iterable[str] = (), scan: bool | ScanSettings = True,
                 reference: datetime | None = None, known: KnownAddresses | None = None,
                 traps: Iterable[str] = (), session_label: bool = False,
                 trails: Iterable[trap_trail.Trail] = ()) -> None:
        def cleaned(pages):
            return {str(page).casefold().rstrip("/") for page in pages if page}
        # Each watched page with its rule: an agent lure's page first, should one path ever be given as both.
        rules = {page: PLAIN_RULE for page in cleaned(plain_lure_pages)} | {page: RULE for page in cleaned(lure_pages)}
        self.lure_pages = tuple(sorted(rules))
        self.page_rules = rules
        self.on_finding = on_finding
        # The owner's trap addresses, and for each the networks whose visitors were served it.
        self.traps = tripwires(traps)
        self.trap_folders = tuple(page + "/" for page, below in self.traps.items() if below)
        self.trap_served: dict[str, set[bytes]] = {}
        # `scan`: False reports lures only, as a policy without web_scan asks for; True uses the default thresholds.
        self.scan = (ScanSettings() if scan is True else scan) or None
        # No request is logged more than a day after the review (as an auth line is not): the response engine reads
        # on from the latest finding it took, so one dated years ahead would hide every real one after it.
        self.latest = (reference or datetime.now(timezone.utc)) + timedelta(days=1)
        self.stats: Counter[str] = Counter()
        self.iis_fields = ()
        self.emitted: OrderedDict[tuple[str, str], datetime] = OrderedDict()
        self.known = known or KnownAddresses()
        # For each address, the pages it asked for that are missing, those it was refused, and those it was served.
        self.misses = _Distinct()
        self.refusals = _Distinct()
        self.served = _Distinct()
        # For each page somebody was turned away at, the networks that were and when; and for each network, since
        # when it is counted, the pages it was served and those it was turned away at.
        self.turned: OrderedDict[bytes, OrderedDict[bytes, datetime]] = OrderedDict()
        self.networks: OrderedDict[bytes, tuple[datetime, set[Any], set[Any]]] = OrderedDict()
        # For each address, when its sign-ins were refused, and when they were let through.
        self.sign_ins: OrderedDict[str, tuple[deque[datetime], deque[datetime]]] = OrderedDict()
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
        self.load = None if self.scan is None else web_load.Load(
            self.scan, held=self._held, known=self._known, found=self._found, ordinary=self._reads)
        self.first: datetime | None = None
        self.last: datetime | None = None
        self.form = FormatWatch()
        self.others = web_formats.FormatReader()
        # Requests read, by the format they were in.
        self.formats: Counter[str] = Counter()
        # Opt-in: whether the log carries an opaque session label as its last field, to be read (docs/web-session-label
        # .md). When off, sessions are not checked at all, and the report says so rather than that none travelled.
        self.session_label = bool(session_label)
        # For each session label, its recent sightings within the window: the /24-or-/64 network, the wider block
        # (for "far apart"), and when. Keyed by the opaque label; the label never leaves this map or reaches a finding.
        self.sessions: OrderedDict[str, deque[tuple[bytes, bytes, datetime]]] = OrderedDict()
        self.session_window = SESSION_WINDOW_SECONDS
        # The owner's trails: by each page of one, and by the private id its site writes in a record. For each address
        # and trail, when it last opened the first page, and the finding made of it within the hour, to add to.
        self.trails = {trail.id: trail for trail in trails}
        self.trail_pages = {page: (trail, stage) for trail in self.trails.values() for page, stage in trail.pages}
        self.trail_opened: OrderedDict[tuple[str, str], datetime] = OrderedDict()
        self.trail_found: OrderedDict[tuple[str, str], tuple[datetime, dict[str, Any]]] = OrderedDict()

    def feed(self, lines: Iterable[bytes]) -> None:
        for raw in lines:
            self.stats["lines"] += 1
            json_line = raw.startswith(b"{")
            if len(raw) > (web_formats.MAX_JSON_LINE_BYTES if json_line else MAX_LINE_BYTES):
                self.stats["oversized_lines"] += 1
                if json_line:                   # a visitor's own headers can make it so long: its request is unread
                    self.form.add(False)
                continue
            text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if not text.strip():
                self.stats["blank_lines"] += 1
            if self.trails and text.startswith(trap_trail.MARKER):
                self._record(text)
                continue
            if not text.strip():
                continue
            label = self._label(text) if self.session_label else None
            form, match = "combined or common", _LINE.match(text)
            if match is None or _address(match["ip"]) is None:
                bare = web_formats.without_site(text)
                if bare is not None and _FORM.match(bare):
                    form, match = "vhost_combined", _LINE.match(bare)
                elif match is None and _FORM.match(text) is None:
                    self._other(text)
                    continue
            if match is None:
                self.form.add(True)
                self.stats["unrecognized_lines"] += 1
                continue
            when = _when(match)
            # A time that cannot be used leaves the request as unread as an unknown format does.
            self.form.add(when is not None and when <= self.latest)
            if when is None or when > self.latest:
                self.stats["invalid_timestamps"] += 1
                continue
            named = _address(match["ip"])
            if named is None:
                self.stats["unrecognized_lines"] += 1
                continue
            if label is not None:
                self._session(when, named[0], label)
            said = _HEADERS.match(match.string, match.end())
            self._take(form, when, named[0], match["method"], match["target"],
                       int(match["status"]) if match["status"] else None,
                       int(match["size"]) if match["size"] else None, *(said.groups() if said else ()))

    def _take(self, form: str, when: datetime, address: str, method: str, target: str, status: int | None,
              size: int | None, referrer: str = "", agent: str = "") -> None:
        self.formats[form] += 1
        self.first = min(self.first, when) if self.first else when
        self.last = max(self.last, when) if self.last else when
        self._request(when, address, method, target, status, size)
        self._called_back(when, address, method, target, status, referrer, agent)

    def _other(self, text: str) -> None:
        """A line that is in neither of the default formats."""
        read = self.others.read(text)
        if read is None:
            self.form.add(False)
            self.stats["unrecognized_lines"] += 1
            return
        if not read.access:
            self.stats["server_messages"] += 1
            return
        line = read.line
        if line is None:
            if not text.startswith("#"):        # a W3C log's own headings say nothing of the lines under them
                self.form.add(True)        # the form was read; the request in it is a scanner's, not one
                self.stats["unrecognized_lines"] += 1
            return
        usable = line.when is not None and EARLIEST <= line.when <= self.latest
        named = _address(line.address)
        self.form.add(usable and named is not None)
        if not usable:
            self.stats["invalid_timestamps"] += 1
        elif named is None:
            self.stats["unrecognized_lines"] += 1
        else:
            self._take(read.form, line.when, named[0], line.method, line.target, line.status, line.size,
                       line.referrer, line.agent)

    def _record(self, text: str) -> None:
        """One line the site itself wrote when a trail was touched. Only a record in the exact form counts, and only
        for a trail given here: its id is private, so a visitor whose words reach the log cannot write one."""
        record = trap_trail.parse_record(text)
        named = None if record is None else _address(record.address)
        if record is None or named is None or record.at > self.latest or record.at < EARLIEST:
            self.stats["trail_records_rejected"] += 1
            return
        trail = self.trails.get(record.trail)
        if trail is None:
            self.stats["trail_records_unknown"] += 1
            return
        self.stats["trail_records"] += 1
        self.first = min(self.first, record.at) if self.first else record.at
        self.last = max(self.last, record.at) if self.last else record.at
        self._trail(record.at, named[0], trail, record.stage)

    def _trail(self, when: datetime, address: str, trail: trap_trail.Trail, stage: str) -> None:
        """TRAP_TRAIL_FOLLOWED: the address only the error page gave was asked for, or its token came back forged."""
        self.stats[f"trail_{stage}"] += 1
        key = (address, trail.id)
        if stage == "opened":
            # The first opening within the hour: how fast somebody went on is counted from there.
            before = self.trail_opened.get(key)
            if before is None or abs(when - before) >= timedelta(seconds=COOLDOWN_SECONDS):
                self.trail_opened[key] = when
            self.trail_opened.move_to_end(key)
            while len(self.trail_opened) > MAX_TRACKED_KEYS:
                self.trail_opened.popitem(last=False)
        if stage not in trap_trail.FOLLOWED_STAGES:
            return
        made, finding = self.trail_found.get(key, (None, None))
        if made is None or abs(when - made) >= timedelta(seconds=COOLDOWN_SECONDS):
            _, known, evidence = self._known(address)
            opened = self.trail_opened.get(key)
            after = int((when - opened).total_seconds()) if opened is not None else -1
            finding = {
                "rule_id": TRAIL_RULE, "severity": "LOW" if known else TRAIL_SEVERITY, "observed_at": when.isoformat(),
                "subject": address, "message": "",
                "evidence": {"source": address, "site": trail.site, "stages": [],
                             "seconds_after_opening": after if 0 <= after < COOLDOWN_SECONDS else None, **evidence},
                "attack": [], "identity": f"{address}:trail:{trail.first}",
            }
            self.trail_found[key] = (when, finding)
            self.trail_found.move_to_end(key)
            while len(self.trail_found) > MAX_TRACKED_KEYS:
                self.trail_found.popitem(last=False)
            new = True
        else:
            new = False
        # Going further within the hour is the same finding, which then says so.
        stages = finding["evidence"]["stages"]
        if stage not in stages:
            stages.append(stage)
            stages.sort(key=trap_trail.STAGES.index)
            finding["attack"] = TRIPWIRE_ATTACK + (["T1606"] if "forged" in stages else [])
            known = finding["evidence"].get("known_as")
            finding["message"] = trap_trail.told(address, trail.site, stages, finding["evidence"]["seconds_after_opening"]
                                                 ) + (f" It is on your list of known addresses {known}." if known else "")
        if new:
            self._found(finding)

    def _label(self, text: str) -> str | None:
        """The opaque session label appended as the line's last field, or None where there is none to read. A whole
        match is required so an ordinary trailing field (a `-`, a quoted user agent's last word) is not taken for one."""
        _head, sep, token = text.rpartition(" ")
        if not sep:
            return None
        if _SESSION_LABEL.fullmatch(token):
            self.stats["session_labels"] += 1
            return token
        self.stats["session_requests_unlabelled"] += 1
        return None

    def _session(self, when: datetime, address: str, label: str) -> None:
        """WEB_SESSION_TRAVELED: one session label used from two networks far enough apart to be two places, and back
        again within the window. A one-way move (wifi to cellular, a VPN that dropped) never fires: only a return, which
        says the session was in use from both at once. Privacy-rotated IPv6 within one /64 is one network, so it does
        not fire either. The label is used to group sightings and is never kept in a finding."""
        try:
            net, far = _network(address), _far(address)
        except ValueError:
            return
        sightings = self.sessions.get(label)
        if sightings is None:
            sightings = self.sessions[label] = deque()
        else:
            self.sessions.move_to_end(label)
        cutoff = when - timedelta(seconds=self.session_window)
        while sightings and sightings[0][2] < cutoff:
            sightings.popleft()
        # A return: this network must have an earlier sighting within the window, and between it and now a sighting
        # from a block far enough apart. Walk back from newest; the far-apart one before the earlier same-network
        # sighting is the "there". A one-way move never returns, so it has no earlier same-network sighting and does
        # not fire.
        other: bytes | None = None
        returned = False
        for seen_net, seen_far, _ in reversed(sightings):
            if seen_net == net:
                returned = True
                break
            if seen_far != far:
                other = seen_net
        sightings.append((net, far, when))
        while len(sightings) > MAX_SESSION_SIGHTINGS:
            sightings.popleft()
        while len(self.sessions) > MAX_SESSION_LABELS:
            self.sessions.popitem(last=False)
        if returned and other is not None:
            self._traveled(when, address, net, other)

    def _traveled(self, when: datetime, address: str, net: bytes, other: bytes) -> None:
        here, there = sorted((_shown_net(net), _shown_net(other)))
        if self._held((f"{here}|{there}", SESSION_RULE), when):
            return
        self._found({
            "rule_id": SESSION_RULE, "severity": SESSION_SEVERITY, "observed_at": when.isoformat(), "subject": here,
            "message": (f"One signed-in session on this site was used from {here} and {there}, two networks far enough "
                        "apart to be two places, and back again within "
                        f"{self.session_window} s: it may be in use from both at once. The log cannot rule out one "
                        "device on two networks at once, a load balancer's own two egresses, or a shared session, so "
                        "look before you act."),
            "evidence": {"source": address, "networks": [here, there], "window_seconds": self.session_window},
            "attack": SESSION_ATTACK, "identity": f"session:{here}:{there}",
        })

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

    def _reported(self, key: tuple[str, str], when: datetime) -> bool:
        """Whether `key` was reported within the hour before `when`."""
        previous = self.emitted.get(key)
        return previous is not None and timedelta(0) <= when - previous < timedelta(seconds=COOLDOWN_SECONDS)

    def _known(self, address: str) -> tuple[str, str, dict[str, str]]:
        """The severity of a finding about how much an address asks for, words for its message, and its evidence:
        LOW for an address on one of the owner's lists."""
        name = self.known.name(address)
        if name is None:
            return SCAN_SEVERITY, "", {}
        return "LOW", f" It is on your list of known addresses {name}.", {"known_as": name}

    def _request(self, when: datetime, address: str, method: str, target: str, status: int | None = None,
                 size: int | None = None) -> None:
        self.stats["requests"] += 1
        path = _page(target)
        page = next((p for p in self.lure_pages if path == p or path.startswith(p + "/")), None)
        if page is None:
            if self.trail_pages:
                # Only the page itself: an address near it, or below it, is somebody guessing.
                on = self.trail_pages.get(path.rstrip("/"))
                if on is not None:
                    self._trail(when, address, *on)
            if self.traps:
                self._trapped(when, address, method, path, status)
            if self.scan is not None:
                if status in NOT_FOUND:
                    self.stats["not_found"] += 1
                loopback, network = (_address(address) or ("", False))[1], _network(address)
                part = _A_PART.search(path) is not None
                self.load.count(when, address, network, part, loopback)
                if not loopback:
                    # This machine's own requests, or every visitor of a proxy on it, are no one address to name.
                    if status is not None:
                        self._judged(when, address, method, path, target, status)
                        page_asked = path.rstrip("/") or "/"
                        self.load.answered(when, address, network, page_asked, status, size, part, hash(page_asked))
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
            "evidence": {"source": address, "page": page, "method": method, "requested": web_attack.without_code(target.partition("?")[0])[:256]},
            "attack": ATTACK, "identity": f"{address}:{page}",
        })

    def _trapped(self, when: datetime, address: str, method: str, path: str, status: int | None) -> None:
        """WEB_TRIPWIRE: a request for one of the owner's trap addresses, or for something below one."""
        page = path.rstrip("/")
        # The trap itself first, then every trap folder it is below.
        covering = [page] if page in self.traps else []
        covering += [kept[:-1] for kept in self.trap_folders if path.startswith(kept) and kept[:-1] != page]
        if not covering:
            return
        page = covering[0]
        self.stats["trap_requests"] += 1
        if status is not None and (200 <= status < 300 or status == 304):
            for trap in covering:
                served = self.trap_served.setdefault(trap, set())
                if len(served) < IN_USE_NETWORKS:
                    served.add(_network(address))
        shown = page + ("/" if self.traps[page] else "")
        if self._held((address, f"{TRIPWIRE_RULE}:{shown}"), when):
            return
        severity, known, evidence = self._known(address)
        self._found({
            "rule_id": TRIPWIRE_RULE, "severity": severity, "observed_at": when.isoformat(), "subject": address,
            "message": f"{address} asked this site for {shown}, a trap address nothing on the site should lead to"
                       + ("." if status is None else f" ({status}).") + known,
            "evidence": {"source": address, "tripwire": shown, "method": method, "status": status, **evidence},
            "attack": TRIPWIRE_ATTACK, "identity": f"{address}:trap:{_trap_name(shown)}",
        })

    def _judged(self, when: datetime, address: str, method: str, path: str, target: str, status: int) -> None:
        """How the site answered one request: served, turned away, or a sign-in refused or let through."""
        page = path.rstrip("/") or "/"
        served = 200 <= status < 300 or status == 304
        if method == "POST" and _SIGN_IN.search(page):
            if served or 300 <= status < 400 or status in SIGN_IN_REFUSED:
                self._signed_in(when, address, status)
                self.load.signed_in(when, _network(address), status in SIGN_IN_REFUSED)
            return
        if served:
            if not _A_PART.search(page):
                mark = hash(page)
                self.served.add(address, mark, "", when, self.scan.window_seconds,
                                ANYWAY * max(self.scan.distinct_paths, self.scan.refused_pages) // TIMES_SERVED + 1)
                self._stands(when, address, mark, 1)
        elif status in NOT_FOUND:
            self._missed(when, address, page, target)
        elif status in (401, 403):
            self._refused(when, address, page, target)

    def _stands(self, when: datetime, address: str, mark: Any, which: int) -> None:
        """Keeps a page a network was served (1) or turned away at (2)."""
        network = _network(address)
        state = self.networks.get(network)
        if state is None or when - state[0] > ORDINARY_FOR:
            state = self.networks[network] = (when, set(), set())
        self.networks.move_to_end(network)
        while len(self.networks) > MAX_NETWORKS:
            self.networks.popitem(last=False)
        if len(state[which]) <= MAX_NETWORK_PAGES:
            state[which].add(mark)

    def _reads(self, network: bytes) -> bool:
        """Whether a network's visitors read this site: served a few pages, and no fewer than they were refused."""
        state = self.networks.get(network)
        return state is not None and len(state[1]) >= ORDINARY_SERVED and len(state[1]) >= len(state[2]) \
            and len(state[2]) <= MAX_NETWORK_PAGES

    def _ordinary(self, digest: bytes, own: bytes, when: datetime) -> bool:
        """Whether the site turns everybody away at a page: visitors of enough other networks were, too."""
        count = 0
        for network, at in self.turned.get(digest, {}).items():
            count += network != own and abs(when - at) <= ORDINARY_FOR and self._reads(network)
        return count >= ORDINARY_NETWORKS

    def _turned_away(self, table: _Distinct, when: datetime, address: str, page: str, shown: str, least: int,
                     rule: str) -> tuple[int, int, deque[str], int, datetime] | None:
        """Keeps one page an address was turned away at. Once it is looking for something: how many such pages, within
        how many seconds, the last few, how many it was served, and when."""
        digest = hashlib.blake2b(page.encode("utf-8", errors="replace"), digest_size=8).digest()
        own = _network(address)
        self._stands(when, address, digest, 2)
        if not _A_KNOWN_PROBE.search(page) and _ai_path(page) is None:
            networks = self.turned.setdefault(digest, OrderedDict())
            self.turned.move_to_end(digest)
            networks[own] = when
            networks.move_to_end(own)
            if len(networks) > MAX_PAGE_NETWORKS:
                networks.popitem(last=False)
            while len(self.turned) > MAX_TRACKED_KEYS:
                self.turned.popitem(last=False)
        window = self.scan.window_seconds
        pages, samples, when = table.add(address, digest, shown[:SCAN_SAMPLE_CHARS], when, window, ANYWAY * least)
        if len(pages) < least or self._reported((address, rule), when):
            return None
        served = self.served.count(address, when, window)
        count = len(pages)
        if count < ANYWAY * least:
            if count < TIMES_SERVED * served:
                return None
            count = sum(not self._ordinary(kept, own, when) for kept in pages)
            if count < max(least, TIMES_SERVED * served):
                return None
        self._held((address, rule), when)
        return count, int((when - next(iter(pages.values()))).total_seconds()), samples, served, when

    def _missed(self, when: datetime, address: str, page: str, target: str) -> None:
        """One request answered "not found": WEB_PATH_SCAN once the address has asked for enough different pages."""
        settings = self.scan
        found = self._turned_away(self.misses, when, address, page, web_attack.without_code(_raw_path(target)),
                                  settings.distinct_paths, SCAN_RULE)
        if found is None:
            return
        count, span, samples, served, when = found
        severity, known, evidence = self._known(address)
        self._found({
            "rule_id": SCAN_RULE, "severity": severity, "observed_at": when.isoformat(), "subject": address,
            "message": f"{address} asked this site for {count} different pages that are not there within "
                       f"{span} s.{known}",
            "evidence": {"source": address, "distinct_paths": count, "threshold": settings.distinct_paths,
                         "window_seconds": settings.window_seconds, "span_seconds": span, "served_pages": served,
                         "sample": list(samples), **evidence},
            "attack": SCAN_ATTACK, "identity": f"{address}:paths",
        })

    def _refused(self, when: datetime, address: str, page: str, target: str) -> None:
        """One request answered 401 or 403: WEB_REFUSAL_RUN once the address was refused at enough different pages.
        Object numbers under one path are one page here: walking them is WEB_ID_WALK."""
        settings = self.scan
        self.stats["refused"] += 1
        numbered = _object_number(page)
        found = self._turned_away(self.refusals, when, address, numbered[0] if numbered else page, _shown_page(target),
                                  settings.refused_pages, REFUSAL_RULE)
        if found is None:
            return
        count, span, samples, served, when = found
        severity, known, evidence = self._known(address)
        self._found({
            "rule_id": REFUSAL_RULE, "severity": severity, "observed_at": when.isoformat(), "subject": address,
            "message": f"{address} was refused at {count} different pages of this site within {span} s, and served "
                       f"{served}: trying doors that are shut. Many people can share one address.{known}",
            "evidence": {"source": address, "refused_pages": count, "threshold": settings.refused_pages,
                         "window_seconds": settings.window_seconds, "span_seconds": span, "served_pages": served,
                         "sample": list(samples), **evidence},
            "attack": REFUSAL_ATTACK, "identity": f"{address}:refused",
        })

    def _signed_in(self, when: datetime, address: str, status: int) -> None:
        """One sign-in sent: WEB_LOGIN_GUESSING once enough were refused, and few let through. MEDIUM; HIGH when one is
        let through after that."""
        settings = self.scan
        refused = status in SIGN_IN_REFUSED
        self.stats["refused_sign_ins"] += refused
        state = self.sign_ins.get(address)
        if state is None:
            if not refused and len(self.sign_ins) >= MAX_SCAN_ADDRESSES:
                return
            most = ANYWAY * settings.refused_sign_ins
            state = self.sign_ins[address] = (deque(maxlen=most), deque(maxlen=most))
        self.sign_ins.move_to_end(address)
        while len(self.sign_ins) > MAX_SCAN_ADDRESSES:
            self.sign_ins.popitem(last=False)
        latest = max((kept[-1] for kept in state if kept), default=when)
        when = max(when, latest)        # a server writes lines a little out of order
        state[0 if refused else 1].append(when)
        cutoff = when - timedelta(seconds=settings.window_seconds)
        for kept in state:
            while kept and kept[0] < cutoff:
                kept.popleft()
        turned, let = len(state[0]), len(state[1])
        # In an office where many sign in at once, most get in. Somebody who guesses hardly ever does.
        if turned < settings.refused_sign_ins or \
                (turned < TIMES_SERVED * let and turned < ANYWAY * settings.refused_sign_ins):
            return
        if self._held((address, LOGIN_RULE if refused else f"{LOGIN_RULE}:in"), when):
            return
        span = int((when - state[0][0]).total_seconds())
        self._found({
            "rule_id": LOGIN_RULE, "severity": SCAN_SEVERITY if refused else "HIGH", "observed_at": when.isoformat(),
            "subject": address,
            "message": f"{address} was refused {turned} sign-ins within {span} s"
                       + (": guessing passwords, or trying stolen ones." if refused else
                          f", and then one was answered {status}: a sign-in may have worked.")
                       + " Many people can share one address.",
            "evidence": {"source": address, "refused_sign_ins": turned, "threshold": settings.refused_sign_ins,
                         "answered_sign_ins": let, "window_seconds": settings.window_seconds, "span_seconds": span,
                         "status": status},
            "attack": LOGIN_ATTACK, "identity": f"{address}:sign-ins{'' if refused else ':in'}",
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
                    "evidence": {"source": address, "page": web_attack.without_code(page)[:SCAN_SAMPLE_CHARS],
                                 "distinct_params": len(names),
                                 "threshold": settings.distinct_params, "window_seconds": settings.window_seconds,
                                 "span_seconds": span, "sample": list(shown)},
                    "attack": PARAM_ATTACK, "identity": f"{address}:params",
                })
        numbered = _object_number(page) or _query_number(target, page)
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
        severity, known, evidence = self._known(address)
        self._found({
            "rule_id": ID_RULE, "severity": severity, "observed_at": at.isoformat(), "subject": address,
            "message": f"{address} asked this site for {len(numbers)} object numbers from {low} to {high} under one "
                       f"path within {span} s.{known}",
            "evidence": {"source": address, "template": web_attack.without_code(template)[:SCAN_SAMPLE_CHARS],
                         "distinct_ids": len(numbers),
                         "id_range": [low, high], "threshold": settings.distinct_ids,
                         "window_seconds": settings.window_seconds, "span_seconds": span, **evidence},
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

    def _called_back(self, when: datetime, address: str, method: str, target: str, status: int | None,
                     referrer: str, agent: str) -> None:
        """WEB_ATTACK_SENT of its own kind: an address an attack tool waits at stood in the address asked for, the
        referrer or the browser label. Never HIGH and never counted with the other kinds: it proves only the asking."""
        if self.scan is None or (_address(address) or ("", False))[1]:
            return
        path, _, query = target.partition("?")
        places = [name for name, text in (("path", path), ("query", query), ("referrer", referrer),
                                          ("browser label", agent)) if text and web_attack.calls_home(text)]
        if not places:
            return
        if self._held((address, f"{ATTACK_RULE}:{web_attack.CALL_HOME}"), when):
            return
        answered = "" if status is None else f" Answered {status}."
        self._found({
            "rule_id": ATTACK_RULE, "severity": SCAN_SEVERITY, "observed_at": when.isoformat(), "subject": address,
            "message": f"{address} sent a request with {web_attack.KINDS[web_attack.CALL_HOME]} in its "
                       f"{' and '.join(places)}, in the form ARTEX uses.{answered} The log does not show whether it "
                       "worked: a lookup of such a name from this network would (OAST_CALLBACK). A test of your own "
                       "looks the same.",
            "evidence": {"source": address, "kinds": [web_attack.CALL_HOME], "requests": 1, "where": ", ".join(places),
                         "page": _shown_page(target), "parameters": [], "method": method, "status": status},
            "attack": SENT_ATTACK, "identity": f"{address}:attack:{web_attack.CALL_HOME}",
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
            "evidence": {"source": address, "method": method, "page": web_attack.without_code(page)[:SCAN_SAMPLE_CHARS],
                         "requests": requests,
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

    def not_understood(self) -> str | None:
        """That this log was not read, in words, or None. A site's own log, given for a trail's records alone, holds
        its other messages too: once a record of the trail was read from it, those are expected."""
        if self.stats["trail_records"] and not self.stats["requests"] and self.scan is None and not (
                self.lure_pages or self.traps or self.session_label):
            return None
        if self.stats["server_messages"] and not self.form.known and not self.form.unknown:
            return (f"this log was not understood: its {self.stats['server_messages']} lines are the server's own "
                    "messages and none is a request, so no visit was reviewed")
        warning = self.form.unread(FORMATS)
        if not warning and self.form.unknown > self.form.known:
            return "this log was not understood for most request lines. Check the format and timestamps"
        return warning

    def report(self, source: str) -> dict[str, Any]:
        return {
            "schema": SCHEMA, "source": source,
            # In words when the log's lines are not in a form that is read: no finding then means nothing.
            "not_understood": self.not_understood(),
            "formats": dict(sorted(self.formats.items())),
            "window": {"start": self.first.isoformat() if self.first else None,
                       "end": self.last.isoformat() if self.last else None},
            "input": {key: self.stats[key] for key in
                      ("lines", "requests", "unrecognized_lines", "oversized_lines", "invalid_timestamps")},
            "lure_pages_watched": len(self.lure_pages),
            "tripwires": {"watched": len(self.traps), "requests": self.stats["trap_requests"],
                          # Served to visitors of several networks: perhaps a page in use, and no trap.
                          "may_be_in_use": sorted(page + ("/" if self.traps[page] else "") for page, networks
                                                  in self.trap_served.items() if len(networks) >= IN_USE_NETWORKS)},
            "trails": {"watched": len(self.trails),
                       **{stage: self.stats[f"trail_{stage}"] for stage in trap_trail.STAGES},
                       "records": self.stats["trail_records"],
                       "records_rejected": self.stats["trail_records_rejected"],
                       "records_of_other_trails": self.stats["trail_records_unknown"]},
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
                "refused_pages": self.scan.refused_pages, "refused_requests": self.stats["refused"],
                "refused_sign_ins": self.scan.refused_sign_ins, "sign_ins_refused": self.stats["refused_sign_ins"],
                "attack_requests": self.stats["attack_requests"],
                "requests_not_read_for_attacks": self.stats["requests_not_read_for_attacks"],
                "last_not_read_for_attacks":
                    None if self.attack_unread_at is None else self.attack_unread_at.isoformat()},
            "load": {"enabled": False} if self.load is None else {"enabled": True, **self.load.report()},
            "sessions": {"enabled": False} if not self.session_label else {
                "enabled": True, "window_seconds": self.session_window,
                "labels_seen": self.stats["session_labels"],
                "requests_unlabelled": self.stats["session_requests_unlabelled"]},
            # Every finding made, including those past the limit that `findings` does not hold.
            "severity_counts": {severity: self.severity_totals[severity] for severity in SEVERITIES},
            "findings": self.findings, "truncated": self.truncated,
            "limitations": [
                "Reported: requests for a lure's page; one address asking for many pages that are not there; for "
                "many query parameter names on one page; for many object numbers in order under one path; the "
                "same state-changing request many times in one second; a long run of failed-backend answers; for being "
                "refused at many pages; or for many refused sign-ins. "
                "Known tricks in a request's path or query are reported by kind, and an address in the form ARTEX is "
                "called back at also in the referrer and browser label, where the log has them. What was sent in a "
                "form, another header or a cookie is not in the log, and object numbers taken from elsewhere rather than walked in order are "
                "not seen. This is not a web application firewall.",
                "A trick in a request says what was tried, not that it worked, whatever the answer was. A link in a "
                "mail or a picture on a page can make an ordinary visitor's browser send one. A new or disguised "
                "trick may match no pattern, and one inside a sentence in a search is left out on purpose.",
                "A trap address says that somebody asked for it, not who or why: an old bookmark, a link on another "
                "site or a search engine that remembers the page can lead there, and scanners guess common names.",
                "A followed trail says that somebody read the trap's error page and used what it says. A "
                "curious person can do that too. The token's stages come only from the records the site writes, never "
                "from an access log, and no trail touched does not mean that nobody attacked.",
                "Guessing passwords is seen only where the site answers a wrong one with 401, 403, 422 or 429 and the "
                "address names a sign-in. Many sites answer 200 or a redirect instead. A sign-in answered 2xx or 3xx "
                "after many refused ones may have worked, or may be a colleague's behind the same address.",
                "Being turned away counts only for an address that was served few pages, and not at a page where "
                "visitors of several other networks were turned away too. So a scanner that also reads many of the "
                "site's pages is reported later, at four times the count. Many people behind one address who each "
                "follow a different dead link and read nothing else look like one scanner.",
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
                "A flood and a page that became popular can look alike in a log, as can a shared scan and visitors "
                "following old links, shared password guessing and a sign-in that is broken for everybody, and a bulk "
                "download and a new device fetching its files. A flood is judged against the hour of log before it, "
                "and not at all with less than five minutes (load.last_flood_not_judged). Requests a client never "
                "finished are counted only once the server gave up on them (408).",
                "A session is read only where the log carries an opaque session label as its last field "
                "(docs/web-session-label.md); without it, sessions are not checked at all, which is never a sign that "
                "none travelled. A travelled session is one label used from two networks far enough apart to be two "
                "places (a different /16 of IPv4 or /32 of IPv6) and back within the window: a lead to look at, not "
                "proof. A one-way move (home wifi to cellular, a VPN that dropped) does not count, since it never "
                "returns; one device on two networks at once, a load balancer's own egresses, or a session shared on "
                "purpose look the same. A label grouping two people's requests would tie them together wrongly: the "
                "label must be unguessable and per session, never a user id.",
                f"Only these are read: {FORMATS}. Other lines are skipped.",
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
           scan: bool | ScanSettings = True, reference: datetime | None = None,
           known: KnownAddresses | None = None,
           traps: Iterable[str] = (), session_label: bool = False,
           trails: Iterable[trap_trail.Trail] = ()) -> tuple[dict[str, Any], WebReviewer]:
    reviewer = WebReviewer(lure_pages, on_finding=on_finding, plain_lure_pages=plain_lure_pages, scan=scan,
                           reference=reference, known=known, traps=traps, session_label=session_label, trails=trails)
    reviewer.feed(lines)
    return reviewer.report(source), reviewer
