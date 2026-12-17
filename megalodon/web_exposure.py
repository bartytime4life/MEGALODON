"""What an attacker's passive analysis would see first on your own site, from a HAR file you recorded.

ARTEX (BaaRai/ARTEX, December 2026) reads the web traffic it has already recorded before it sends a single
probe, and turns it into leads for its planner: unsigned tokens, loose CORS, cookie flags, published source maps,
secrets in responses, error pages that show internals and reflected parameters. This module looks for the same
seven classes in a HAR file that the owner records in their own browser, on their own site, so they can close
them before someone else's tool finds them. It is written from that published behaviour, not from ARTEX's code.

It reads one file and sends nothing. Only entries for the hosts named with ``sites`` are read; a recording also
holds requests to other people's servers (fonts, analytics), and those are not the owner's to review.

What is kept: the kind of lead, a host, a method, a route with identifiers collapsed to ``{id}``, the name of a
header, cookie or parameter, and a short fixed description. Never a cookie, token, parameter or secret value, nor
a hash of one: a hash of a short secret can be reversed by trying values.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import stat
from typing import Any
from urllib.parse import parse_qsl, urlsplit

SCHEMA = "megalodon.web-exposure/v1"
MAX_HAR_BYTES = 64 << 20
MAX_ENTRIES = 5000
MAX_BODY = 128 << 10
MAX_LEADS = 200
MIN_REFLECTED = 6
SEVERITIES = ("high", "medium", "low", "info")

SESSION_NAME = re.compile(r"sess|sid|auth|token|jwt|login|remember|wordpress_logged_in|wp-settings|connect\.sid",
                          re.I)
# A segment shown as written: lower-case words with hyphens or underscores, at most 32 characters. Anything with a
# digit, a capital or more length may be an identifier or a token (a reset code, a signed link) and is shown as {id}.
PLAIN_SEGMENT = re.compile(r"^[a-z][a-z_-]{0,31}$")
VERSION_SEGMENT = re.compile(r"^v\d{1,2}$")
TOKEN_PARENTS = frozenset({"reset", "reset-password", "password-reset", "token", "tokens", "verify", "confirm",
                           "activate", "activation", "invite", "invitation", "magic", "magic-link", "unsubscribe",
                           "share", "shared", "s", "download", "key", "auth", "callback", "sso", "login"})
# Short letter runs (js, json, woff2, mp4); a longer or digit-led part, such as a content hash, is not kept.
PLAIN_EXTENSION = re.compile(r"^[a-z]{1,5}[0-9]?$")
SOURCE_MAP_COMMENT = re.compile(rb"//[#@]\s*sourceMappingURL\s*=\s*(?!data:)\S+")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*")
# Fixed formats whose shape alone says what they are; a value is never kept, only the format's name.
SECRETS = (
    ("private key", re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")),
    ("AWS access key ID", re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(rb"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("GitHub token", re.compile(rb"\b(?:ghp|gho|ghs|ghu|github_pat)_[0-9A-Za-z_]{30,}\b")),
    ("Slack token", re.compile(rb"\bxox[abprs]-[0-9A-Za-z-]{10,}\b")),
    ("Stripe secret key", re.compile(rb"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("OpenAI or Anthropic API key", re.compile(rb"\bsk-(?:ant-|proj-)?[0-9A-Za-z_-]{32,}\b")),
)
ERRORS = (
    ("Python traceback", re.compile(rb"Traceback \(most recent call last\)")),
    ("Java stack trace", re.compile(rb"\n\s+at [a-z][\w$]*(?:\.[\w$]+){2,}\(")),
    ("PHP error", re.compile(rb"<b>(?:Fatal error|Warning|Parse error|Notice)</b>:.{0,300}? on line <b>\d+</b>", re.S)),
    ("Node.js stack trace", re.compile(rb"\n\s+at [^\n]{1,200}\((?:/|node:)[^\n]{1,200}:\d+:\d+\)")),
    ("SQL error", re.compile(rb"SQLSTATE\[|ORA-\d{5}|You have an error in your SQL syntax|PG::\w+Error")),
    ("debug page", re.compile(rb"Exception Value:|Whoops! There was an error|DEBUG = True|Werkzeug Debugger")),
)
VERSION = re.compile(r"\d+\.\d+")


class ExposureError(ValueError):
    """The HAR file cannot be reviewed; the message says why."""


def _lower_headers(items: Any) -> list[tuple[str, str]]:
    if items is None:
        return []
    if not isinstance(items, list):
        raise ExposureError("not a HAR file: an entry's headers are not a list")
    return [(str(h.get("name", "")).lower(), str(h.get("value", ""))) for h in items if isinstance(h, dict)]


def _segment(part: str) -> str:
    """A path segment as shown: kept only when it reads as a plain name, so a token in a path is never copied."""
    if not part:
        return part
    stem, dot, extension = part.partition(".")
    if PLAIN_SEGMENT.match(stem) or VERSION_SEGMENT.match(stem):
        shown = stem
    else:
        shown = "{id}"
    if dot and all(PLAIN_EXTENSION.match(e) for e in extension.split(".")):
        return f"{shown}.{extension}"
    return shown if not dot else "{id}"


def _template(path: str) -> str:
    shown, after_secret = [], False
    for part in path.split("/"):
        # What follows a reset, invite or signed-link segment is a credential, however plain it looks.
        shown.append("{id}" if after_secret and part else _segment(part))
        after_secret = part.lower() in TOKEN_PARENTS
    return ("/".join(shown) or "/")[:200]


def _body(content: Any) -> tuple[bytes, bool]:
    """(the first MAX_BODY bytes of the response body, whether more was cut off)."""
    if not isinstance(content, dict) or not isinstance(content.get("text"), str):
        return b"", False
    text = content["text"]
    if content.get("encoding") == "base64":
        compact = "".join(text[: (MAX_BODY * 4) // 3 + 64].split())
        try:
            # Decode a whole number of 4-character groups, so a cut never breaks the padding.
            data = base64.b64decode(compact[: (MAX_BODY // 3 + 2) * 4], validate=False)
        except (binascii.Error, ValueError):
            return b"", False
        decoded = len("".join(text.split()).rstrip("=")) * 3 // 4
        return data[:MAX_BODY], decoded > MAX_BODY or len(data) > MAX_BODY
    data = text[: MAX_BODY + 1].encode("utf-8", "replace")
    return data[:MAX_BODY], len(data) > MAX_BODY or len(text) > MAX_BODY


def _jwt_alg(token: str) -> str | None:
    head = token.split(".", 1)[0]
    try:
        value = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
    except (binascii.Error, ValueError, UnicodeDecodeError, RecursionError):
        return None
    alg = value.get("alg") if isinstance(value, dict) else None
    return alg if isinstance(alg, str) and len(alg) <= 16 else None


def read_har(path: str | os.PathLike[str]) -> dict[str, Any]:
    """The HAR document at `path`, read as a regular file of at most MAX_HAR_BYTES."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ExposureError("the HAR file is not a regular file")
        if info.st_size > MAX_HAR_BYTES:
            raise ExposureError(f"the HAR file is larger than {MAX_HAR_BYTES >> 20} MiB")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(MAX_HAR_BYTES + 1)
    finally:
        os.close(fd)
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise ExposureError("the HAR file is not valid JSON") from None
    if not isinstance(value, dict) or not isinstance(value.get("log"), dict) or \
            not isinstance(value["log"].get("entries"), list):
        raise ExposureError("not a HAR file: there is no log.entries list")
    return value


def review(har: dict[str, Any], sites: list[str] | tuple[str, ...]) -> dict[str, Any]:
    """Leads in the HAR's entries for `sites` (host names, matched exactly, case ignored)."""
    wanted = {s.strip().lower().rstrip(".") for s in sites if s and s.strip()}
    if not wanted:
        raise ExposureError("name your own site with --site; other hosts in the recording are not reviewed")
    entries = har["log"]["entries"]
    leads: dict[tuple, dict[str, Any]] = {}
    refused: set[tuple[str, str, str]] = set()     # (host, method, exact path) that answered 401 or 403
    unsigned: list[tuple[tuple, str, str, str, str, int]] = []
    read = in_scope = with_body = cut = 0
    others: set[str] = set()

    def lead(kind: str, severity: str, host: str, method: str, template: str, name: str, detail: str) -> None:
        key = (kind, host, method, template, name, detail)
        if key in leads:
            leads[key]["count"] += 1
        else:
            leads[key] = dict(kind=kind, severity=severity, host=host, method=method, template=template,
                              name=name, detail=detail, count=1)

    for entry in entries[:MAX_ENTRIES]:
        read += 1
        if not isinstance(entry, dict):
            continue
        request, response = entry.get("request"), entry.get("response")
        if not isinstance(request, dict) or not isinstance(response, dict) or not isinstance(request.get("url"), str):
            continue
        try:
            parts = urlsplit(request["url"])
        except ValueError:                  # an unbalanced IPv6 bracket ("https://[x/"): not a URL to review
            continue
        host = (parts.hostname or "").lower()
        if host not in wanted:
            if host:
                others.add(host)
            continue
        in_scope += 1
        method = str(request.get("method", "GET")).upper()[:10]
        template = _template(parts.path)
        status = response.get("status") if type(response.get("status")) is int else 0
        exact = (host, method, parts.path)            # correlation uses the exact path, never the collapsed one
        if status in (401, 403):
            refused.add(exact)
        req_headers, resp_headers = _lower_headers(request.get("headers")), _lower_headers(response.get("headers"))
        body, truncated = _body(response.get("content"))
        with_body += bool(body)
        cut += truncated
        content = response.get("content")
        mime = content.get("mimeType") if isinstance(content, dict) and isinstance(content.get("mimeType"), str) else ""
        content_type = next((v.lower() for k, v in resp_headers if k == "content-type"), "") or mime.lower()

        # Cookie flags: a session-like cookie set without the attributes that keep it from scripts and plain HTTP.
        for name, value in resp_headers:
            if name != "set-cookie":
                continue
            cookie, _, attributes = value.partition(";")
            cookie_name = cookie.split("=", 1)[0].strip()[:64]
            flags = {a.strip().split("=", 1)[0].lower() for a in attributes.split(";")}
            if "max-age" in flags and re.search(r"max-age\s*=\s*0\b", attributes, re.I):
                continue                                  # a cookie being cleared
            missing = [label for flag, label in (("secure", "Secure"), ("httponly", "HttpOnly"),
                                                 ("samesite", "SameSite"))
                       if flag not in flags and (flag != "secure" or parts.scheme == "https")]
            if missing:
                session = bool(SESSION_NAME.search(cookie_name))
                severity = "medium" if session and ("Secure" in missing or "HttpOnly" in missing) else "low"
                lead("cookie_flags", severity, host, method, template, cookie_name,
                     "set without " + ", ".join(missing))

        # CORS: an origin echoed back, or `null` allowed, together with credentials is readable by any site.
        origin = next((v for k, v in req_headers if k == "origin"), None)
        allow = next((v.strip() for k, v in resp_headers if k == "access-control-allow-origin"), None)
        credentials = any(k == "access-control-allow-credentials" and v.strip().lower() == "true"
                          for k, v in resp_headers)
        if allow:
            echoed = origin is not None and allow == origin and (urlsplit(origin).hostname or "").lower() not in wanted
            if allow == "null" or echoed:
                lead("cors_misconfig", "high" if credentials else "low", host, method, template,
                     "Access-Control-Allow-Origin",
                     ("allows the null origin" if allow == "null" else "echoes another site's Origin")
                     + (" with credentials" if credentials else ""))
            elif allow == "*" and credentials:
                lead("cors_misconfig", "low", host, method, template, "Access-Control-Allow-Origin",
                     "* with credentials (browsers refuse it, but it shows intent)")

        # Source maps: the original source of the site's scripts, published.
        if parts.path.endswith(".map") and 200 <= status < 300:
            lead("sourcemap_exposed", "medium", host, method, template, "", "a source map is served")
        elif ("javascript" in content_type or parts.path.endswith(".js")) and 200 <= status < 300 and (
                any(k in ("sourcemap", "x-sourcemap") for k, _ in resp_headers) or SOURCE_MAP_COMMENT.search(body)):
            lead("sourcemap_exposed", "low", host, method, template, "", "a script names its source map")

        # Secrets in what the site sends out.
        for label, pattern in SECRETS:
            if pattern.search(body):
                lead("secret_leak", "high", host, method, template, "", f"response holds a {label}")

        # Error pages that show internals, and version-revealing headers.
        for label, pattern in ERRORS:
            if pattern.search(body):
                lead("error_disclosure", "medium", host, method, template, "", f"response shows a {label}")
                break
        for name, value in resp_headers:
            if name in ("x-powered-by", "server", "x-aspnet-version", "x-generator") and VERSION.search(value):
                lead("error_disclosure", "info", host, method, template, name, "header names a software version")

        # Reflected parameters: a query value that comes back verbatim in an HTML page.
        if "html" in content_type and body:
            for name, value in parse_qsl(parts.query, keep_blank_values=False):
                if len(value) >= MIN_REFLECTED and value.encode("utf-8", "replace") in body:
                    markup = any(c in value for c in "<>\"'")
                    lead("reflected_param", "medium" if markup else "low", host, method, template, name[:64],
                         "value returned unescaped, markup included" if markup else "value returned in the page")

        # Tokens: alg=none is only suspicious where the route also refuses someone (see below).
        for name, value in req_headers:
            if name not in ("authorization", "cookie"):
                continue
            for token in JWT.findall(value):
                alg = _jwt_alg(token)
                if alg and alg.lower() == "none":
                    where = "Authorization" if name == "authorization" else "Cookie"
                    unsigned.append((exact, host, method, template, where, status))
        for name, value in resp_headers:
            if name == "set-cookie":
                for token in JWT.findall(value):
                    alg = _jwt_alg(token)
                    if alg and alg.lower() == "none":
                        lead("weak_jwt", "high", host, method, template, value.split("=", 1)[0].strip()[:64],
                             "the site itself issues an unsigned (alg=none) token")

    # An unsigned token that gets an answer on a public route proves nothing: anyone gets that answer. It is
    # raised only when the same route is also seen refusing a request.
    # A redirect is not acceptance: a login redirect is how many sites refuse.
    for route, host, method, template, where, status in unsigned:
        if 200 <= status < 300 and route in refused:
            lead("weak_jwt", "high", host, method, template, where,
                 "an unsigned (alg=none) token was accepted on a route that refuses other requests")
        elif 200 <= status < 400:
            lead("weak_jwt", "low", host, method, template, where,
                 "an unsigned (alg=none) token was sent and answered; unverified: the route may be public "
                 "or the answer a redirect")

    ordered = sorted(leads.values(), key=lambda x: (SEVERITIES.index(x["severity"]), x["kind"], x["host"],
                                                     x["template"], x["name"]))
    counts = {s: sum(1 for x in ordered if x["severity"] == s) for s in SEVERITIES}
    gaps = []
    if len(entries) > MAX_ENTRIES:
        gaps.append(f"only the first {MAX_ENTRIES} of {len(entries)} entries were read")
    if in_scope == 0:
        gaps.append("no entry in the recording is for the named site")
    if in_scope and not with_body:
        gaps.append("the recording holds no response bodies: secrets, errors, reflections and source map comments "
                    "were not checked (export the HAR with content)")
    elif in_scope > with_body:
        gaps.append(f"{in_scope - with_body} of {in_scope} responses have no body in the recording: those were "
                    "checked for headers and cookies only")
    if cut:
        gaps.append(f"{cut} response bodies were longer than {MAX_BODY >> 10} KiB: only their first "
                    f"{MAX_BODY >> 10} KiB were checked")
    return dict(schema=SCHEMA, sites=sorted(wanted), entries_read=read, entries_in_scope=in_scope,
                other_hosts_skipped=len(others), severity_counts=counts, leads=ordered[:MAX_LEADS],
                leads_truncated=len(ordered) > MAX_LEADS, gaps=gaps,
                note="Leads are what passive analysis of this recording shows, not confirmed vulnerabilities. "
                     "No request was sent. Values of cookies, tokens, parameters and secrets are never kept.")
