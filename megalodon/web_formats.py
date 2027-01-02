"""Web server access logs other than `combined` and `common`, as the same request record `web_review` judges.

One small reader for each format turns a line into a WebLine: when, from which address, what was asked, and what was
answered. The rules stay in one place and never learn which server wrote the line.

* `vhost_combined`: Apache's combined format after the site's name and port.
* Caddy's JSON access log.
* nginx writing JSON, where each name is the nginx variable it holds: `remote_addr`; one of `time_iso8601`,
  `time_local` and `msec`; `request`, or `request_method` with `request_uri`; and `status` and `body_bytes_sent`.
  nginx has no JSON format of its own, so a log with other names is not guessed at. It is reported as not understood.
* Traefik's JSON access log.
* HAProxy's `option httplog`, with or without the syslog text before it.
* IIS's W3C extended format, whose `#Fields:` line names the columns.

The address is the one the server itself took the request from, never one a visitor can write. Caddy's `remote_ip` is
its direct peer. Traefik copies a forwarded-for header into `ClientHost`
when its entry point is set to accept one from anybody, so `ClientAddr`, its peer, is read instead. The others log
their peer. Behind another proxy that peer is the proxy.

JSON logs can hold cookies, authorization headers and more. Only the fields above are looked up, and the referrer and
browser label where the log has them, which are searched and never kept. Nothing else of a line is kept, counted or
shown. Caddy 2.11, nginx 1.31, Traefik 3.8 and HAProxy 3.4 were run to see what they write. IIS is
read from Microsoft's description of its format; no IIS server was run.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import re
from typing import Any, NamedTuple

# A JSON line repeats the request's headers, so it is far longer than the same request in `combined`.
MAX_JSON_LINE_BYTES = 64 * 1024
FORMATS = ("nginx's and Apache's combined, common and vhost_combined formats, nginx JSON with nginx's own names, Caddy "
           "and Traefik JSON, HAProxy's httplog and IIS W3C")

_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
_METHOD = re.compile(r"[A-Z]{1,16}")
_VHOST = re.compile(r"[^\s\"]{1,255}:\d{1,5} (?=[0-9A-Fa-f:.]+ )")
_LOCAL = re.compile(r"(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?: ([+-])(\d{2})(\d{2}))?")
# HAProxy: `ADDRESS:PORT [TIME] FRONTEND BACKEND/SERVER TIMERS STATUS BYTES ... {captured headers} "REQUEST"`. It writes
# a quote in a header or a request as `#22`, so the first quote opens the request. A long line is cut, quote and all.
_HAPROXY = re.compile(
    r"(?:.{0,200}?\bhaproxy(?:\[\d+\]:| \S+ \S+ (?:-|\[[^\]]*\])) )?(?P<peer>[0-9A-Fa-f:.]+):\d{1,5} \[(?P<time>[^\]]{20,32})\] "
    r"(?P<frontend>\S{1,256}) (?P<rest>.*)")
_HAPROXY_ANSWER = re.compile(r'\S{1,256} [-+\d/]{1,128} (?P<status>-1|\d{3}) \+?(?P<size>\d{1,15}) [^"]*"(?P<request>[^"]*)')
_HASHED = re.compile(r"#([0-9A-Fa-f]{2})")
_W3C = re.compile(r"#(Software|Version|Date|Start-Date|End-Date|Fields|Remark):")
_NOT_IN_A_TARGET = re.compile(r"[\x00-\x20\x7f]")
_NGINX_NAMES = frozenset({"request", "request_uri", "request_method", "time_iso8601", "time_local", "msec"})


class WebLine(NamedTuple):
    when: datetime | None
    address: str
    method: str
    target: str
    status: int | None
    size: int | None
    referrer: str = ""
    agent: str = ""


class Read(NamedTuple):
    """What a line is. `line` is None where the form is known and holds no request, as a broken client leaves behind;
    `access` is False for a server's other messages in the same log."""
    form: str
    line: WebLine | None = None
    access: bool = True


def _count(value: Any, low: int, high: int) -> int | None:
    if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 15:
        value = int(value)
    return value if type(value) is int and low <= value <= high else None


def _iso(text: Any) -> datetime | None:
    if not isinstance(text, str) or not 19 <= len(text) <= 40:
        return None
    try:
        when = datetime.fromisoformat(text)
        return when.astimezone(timezone.utc) if when.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def _local(text: Any) -> datetime | None:
    """`28/Dec/2026:12:00:00 +0000`. Without its zone, as HAProxy writes it, it is this machine's own time."""
    match = _LOCAL.fullmatch(text) if isinstance(text, str) else None
    if match is None or match[2] not in _MONTHS:
        return None
    try:
        when = datetime(int(match[3]), _MONTHS[match[2]], int(match[1]), int(match[4]), int(match[5]), int(match[6]))
        if match[7] is None:
            return when.astimezone(timezone.utc)
        offset = timedelta(hours=int(match[8]), minutes=int(match[9]))
        return when.replace(tzinfo=timezone(offset if match[7] == "+" else -offset)).astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def _epoch(value: Any) -> datetime | None:
    """Seconds since 1970, or the milliseconds or nanoseconds Caddy can be set to write."""
    if isinstance(value, str) and re.fullmatch(r"\d{1,19}(?:\.\d{1,9})?", value, re.ASCII):
        value = float(value)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        for unit in (1, 1e3, 1e9):
            if 0 <= value / unit < 1e11:
                return datetime.fromtimestamp(value / unit, timezone.utc)
    except (ValueError, OverflowError, OSError):
        pass
    return None


def _peer(value: Any) -> str:
    """The address of `ADDRESS:PORT`, or of `[ADDRESS]:PORT`."""
    head, _, port = value.rpartition(":") if isinstance(value, str) else ("", "", "")
    return head.strip("[]") if port.isdigit() else ""


def _target(value: str) -> str:
    """A request's address as one word, as `combined` would hold it: a control character, or half of a character that
    is none, is written so that it can be shown."""
    return _NOT_IN_A_TARGET.sub(lambda m: f"%{ord(m[0]):02X}", value.encode("utf-8", "replace").decode("utf-8"))


def _said(value: Any) -> str:
    """A header's text: Caddy writes each header as a list."""
    if isinstance(value, list):
        value = " ".join(one for one in value if isinstance(one, str))
    return value if isinstance(value, str) else ""


def _line(form: str, when: datetime | None, address: Any, method: Any, target: Any, status: Any, size: Any,
          referrer: Any = "", agent: Any = "") -> Read | None:
    # A log set up to leave the method or the page out holds requests nobody can review, unlike a scanner's broken one.
    if not isinstance(method, str) or not isinstance(target, str):
        return None
    target = _target(target)
    if not _METHOD.fullmatch(method) or not target:
        return Read(form)
    # A request without the server's own peer is one nobody can be named for, and that is a gap in the log.
    address = address if isinstance(address, str) else ""
    return Read(form, WebLine(when, address, method, target, _count(status, 100, 599), _count(size, 0, 10 ** 15 - 1),
                              _said(referrer), _said(agent)))


def _request(value: Any) -> tuple[str, str]:
    """The method and address of `GET /page HTTP/1.1`."""
    words = value.split(" ") if isinstance(value, str) else []
    if len(words) > 2 and words[-1].startswith("HTTP/"):
        words.pop()
    return (words[0], " ".join(words[1:])) if len(words) > 1 else ("", "")


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """A name written twice could be a visitor's second answer to the server's own, so such a line is not read."""
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("a name twice")
    return found


def _object(text: str) -> dict[str, Any] | None:
    for attempt in range(2):
        try:
            value = json.loads(text, object_pairs_hook=_once)
        except RecursionError:
            return None
        except ValueError:
            # nginx without `escape=json` writes a quote as \x22, which is not JSON. A scanner sends quotes.
            if attempt or "\\x" not in text:
                return None
            text = re.sub(r"\\x([0-9A-Fa-f]{2})", r"\\u00\1", text)
            continue
        return value if isinstance(value, dict) else None
    return None


class FormatReader:
    """Reads one log's lines; IIS names its columns in a line of their own, so what came before counts."""

    def __init__(self) -> None:
        self.columns: list[str] = []

    def read(self, text: str) -> Read | None:
        """What the line is, or None for a form that is not known here."""
        if text.startswith("{"):
            return self._json(text)
        if text.startswith("#"):
            return self._directive(text)
        if self.columns:
            found = self._w3c(text)
            if found is not None:
                return found
        return self._haproxy(text)

    # ------------------------------------------------------------------ JSON
    def _json(self, text: str) -> Read | None:
        value = _object(text)
        if value is None:
            return None
        request = value.get("request")
        if isinstance(request, dict) and "uri" in request:
            stamp = value.get("ts")
            when = _epoch(stamp) or _iso(stamp) or _local(stamp)
            headers = request.get("headers") if isinstance(request.get("headers"), dict) else {}
            return _line("Caddy JSON", when, request.get("remote_ip"),
                         request.get("method"), request.get("uri"), value.get("status"), value.get("size"),
                         headers.get("Referer"), headers.get("User-Agent"))
        if "RequestPath" in value and "ClientAddr" in value:
            return _line("Traefik JSON", _iso(value.get("StartUTC")) or _iso(value.get("time")),
                         _peer(value["ClientAddr"]), value.get("RequestMethod"), value["RequestPath"],
                         value.get("DownstreamStatus"), value.get("DownstreamContentSize"),
                         value.get("request_Referer"), value.get("request_User-Agent"))
        if "remote_addr" in value and ("request" in value or {"request_method", "request_uri"} <= value.keys()):
            method, target = (value["request_method"], value["request_uri"]) \
                if {"request_method", "request_uri"} <= value.keys() else _request(value["request"])
            when = _iso(value.get("time_iso8601")) or _local(value.get("time_local")) or _epoch(value.get("msec"))
            return _line("nginx JSON", when, value["remote_addr"], method, target, value.get("status"),
                         value.get("body_bytes_sent"), value.get("http_referer"), value.get("http_user_agent"))
        if {"level", "msg", "ts"} <= value.keys() and not _NGINX_NAMES & value.keys():
            return Read("Caddy JSON", access=False)         # what Caddy says of itself, in the same file by default
        return None

    # ------------------------------------------------------------------ IIS
    def _directive(self, text: str) -> Read | None:
        match = _W3C.match(text)
        if match is None:
            return None
        if match[1] == "Fields":
            columns = text[match.end():].split()
            needed = {"date", "time", "c-ip", "cs-method", "cs-uri-stem"}
            self.columns = columns if needed <= set(columns) and len(set(columns)) == len(columns) else []
            if not self.columns:
                return None                                 # a log of requests with a column missing is not read
        return Read("IIS W3C")

    def _w3c(self, text: str) -> Read | None:
        words = text.split(" ")
        if len(words) != len(self.columns):
            return None
        row = dict(zip(self.columns, words, strict=True))
        when = _iso(f"{row['date']}T{row['time']}+00:00")           # W3C times are UTC
        query = row.get("cs-uri-query", "-")
        return _line("IIS W3C", when, row["c-ip"], row["cs-method"],
                     row["cs-uri-stem"] + ("" if query == "-" else "?" + query), row.get("sc-status"),
                     row.get("sc-bytes"), row.get("cs(Referer)"), row.get("cs(User-Agent)"))

    # ------------------------------------------------------------------ HAProxy
    def _haproxy(self, text: str) -> Read | None:
        match = _HAPROXY.match(text)
        when = _local(match["time"]) if match else None
        if match is None or _LOCAL.fullmatch(match["time"]) is None:
            return None
        answer = _HAPROXY_ANSWER.match(match["rest"])
        if answer is None:
            # A handshake that failed is one line of its own. A log without httplog's fields is another format.
            return Read("HAProxy httplog") if match["frontend"].endswith(":") else None
        method, target = _request(answer["request"])
        return _line("HAProxy httplog", when, match["peer"], method, _HASHED.sub(r"%\1", target), answer["status"],
                     answer["size"])


def without_site(text: str) -> str | None:
    """A `vhost_combined` line without the site's name and port, or None where it does not start with them."""
    match = _VHOST.match(text)
    return text[match.end():] if match else None
