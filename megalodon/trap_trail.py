"""A trail for one web site: a hidden link, a page that refuses, and what that page seems to give away.

A link people cannot see leads to a first page that answers "not allowed". Its text names a second address and holds a
token, as a careless error page would. Nothing links to the second address, and it stands in no `robots.txt`. So:

- ``opened``    the first page was asked for. A stray link, a browser or a scanner can do that: it is only counted.
- ``replayed``  the token came back as it was given. Counted, and no finding either.
- ``followed``  the second address was asked for: somebody read the error page and used what it says.
- ``forged``    the token came back changed and signed again, or with its signature taken off.

The last two are ``TRAP_TRAIL_FOLLOWED`` in ``megalodon web-review`` (HIGH). They do not say who followed it: a
curious person can. The trail blocks nobody and does nothing to whoever follows it.

``create`` writes two things and contacts nothing: a private manifest, by which MEGALODON knows the trail, and a folder
with what the site needs. The token opens nothing. The key that signs it is weak on purpose, taken from the first lines
of any wordlist, so that whoever tries to forge it can.

An access log holds no tokens. The site checks one with ``classify_token``'s rules and writes one line, a record
(``format_record``), with the time, the address, the trail and the stage, and nothing that was sent. A trail's id
stands in the records alone and is never shown to a visitor, so words of a visitor that end up in the same log cannot
pass for a record.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import html
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
from typing import Any

from .canary import read_private_json
from .validation import ValidationError

SCHEMA = "megalodon-trap-trail-v1"
SITE_SCHEMA = "megalodon-trap-site-v1"
RECORD_FORMAT = "megalodon-trap-v1"
MARKER = "MEGALODON-TRAP "
STAGES = ("opened", "replayed", "followed", "forged")       # in the order a finding tells them
FOLLOWED_STAGES = frozenset({"followed", "forged"})
MAX_RECORD_CHARS = 256
MAX_TOKEN_CHARS = 4096
MAX_TRAILS = 16

_LETTERS = "abcdefghijkmnpqrstuvwxyz23456789"
_FIRST_WORDS = ("staff", "internal", "manage", "backoffice", "portal-admin")
_SECOND_WORDS = ("console", "reports-api", "maintenance", "deploy-status", "ops-panel")
_WEAK_KEYS = ("secret", "changeme", "password", "admin123", "letmein")
_SITE = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?")
_PAGE = re.compile(r"/[a-z-]{2,24}-[a-z0-9]{10}")
_ID = re.compile(r"[a-z0-9]{20}")
_AT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z", re.ASCII)
_HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
FILES = ("link.html", "robots.txt", "first-page.html", "second-page.html", "site.json", "README.md")


@dataclass(frozen=True)
class Trail:
    """What a review needs of a trail: never its token or key."""
    site: str
    id: str
    first: str
    second: str

    @property
    def pages(self) -> tuple[tuple[str, str], ...]:
        return (self.first, "opened"), (self.second, "followed")


@dataclass(frozen=True)
class Record:
    at: datetime
    address: str
    trail: str
    stage: str


# ---------------------------------------------------------------- the token

def _encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _decode(part: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", part):
        raise ValueError("not base64url")
    return base64.b64decode(part + "=" * (-len(part) % 4), altchars=b"-_", validate=True)


def sign_token(claims: dict[str, Any], key: str) -> str:
    """A token over `claims` (a JWT, HS256), for the trail's own made-up one and for tests."""
    body = ".".join(_encode(json.dumps(part, separators=(",", ":")).encode())
                    for part in ({"alg": "HS256", "typ": "JWT"}, claims))
    return f"{body}.{_encode(hmac.digest(key.encode(), body.encode(), 'sha256'))}"


def classify_token(sent: Any, given: str, key: str) -> str | None:
    """What a token sent to the site is to this trail: "replayed" (the one the error page gave), "forged" (that one
    changed, and signed again with the weak key or with its signature taken off), or None for any other text.

    Another service's token can be signed with the same weak word, so a forged one must still carry the trail's own
    `jti`. A changed token with a wrong signature is None: it says a guess was made, not that it could work."""
    if not isinstance(sent, str) or not sent or len(sent) > MAX_TOKEN_CHARS or not sent.isascii():
        return None
    if hmac.compare_digest(sent, given):
        return "replayed"
    parts = sent.split(".")
    if len(parts) != 3:
        return None
    try:
        header, claims = (json.loads(_decode(part)) for part in parts[:2])
        signature = _decode(parts[2])
        own = json.loads(_decode(given.split(".")[1]))
    except (ValueError, RecursionError):
        return None
    if not isinstance(header, dict) or not isinstance(claims, dict) or claims.get("jti") != own["jti"]:
        return None
    algorithm = header.get("alg")
    if not isinstance(algorithm, str):
        return None
    if algorithm.lower() == "none":
        return "forged" if not signature else None
    if algorithm not in _HASHES:
        return None
    signed = hmac.new(key.encode(), f"{parts[0]}.{parts[1]}".encode(), _HASHES[algorithm]).digest()
    if not hmac.compare_digest(signed, signature):
        return None
    return "replayed" if claims == own else "forged"


# ---------------------------------------------------------------- the record

def format_record(at: datetime, address: str, trail: str, stage: str, *, timespec: str = "seconds") -> str:
    """The one line a site writes when its trail is touched. Refuses anything not in the form `parse_record` takes."""
    when = at.astimezone(timezone.utc).replace(tzinfo=None).isoformat(timespec=timespec) + "Z"
    line = MARKER + json.dumps({"v": RECORD_FORMAT, "at": when,
                                "ip": address, "trail": trail, "stage": stage}, separators=(",", ":"))
    if parse_record(line) is None:
        raise ValidationError("this cannot be written as a trap record")
    return line


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("a field stands twice")
    return found


def parse_record(line: str) -> Record | None:
    """The record a line holds, or None for one in any other form: a missing, unknown or doubled field, an unknown
    stage, a value that is not text, or anything too long."""
    if len(line) > MAX_RECORD_CHARS or not line.startswith(MARKER):
        return None
    try:
        given = json.loads(line[len(MARKER):], object_pairs_hook=_once)
        if not isinstance(given, dict) or set(given) != {"v", "at", "ip", "trail", "stage"} \
                or not all(isinstance(value, str) for value in given.values()):
            return None
        if given["v"] != RECORD_FORMAT or given["stage"] not in STAGES or not _ID.fullmatch(given["trail"]) \
                or not _AT.fullmatch(given["at"]) or "%" in given["ip"]:
            return None
        ipaddress.ip_address(given["ip"])
        at = datetime.fromisoformat(given["at"].replace("Z", "+00:00"))
    except (ValueError, RecursionError):
        return None
    return Record(at, given["ip"], given["trail"], given["stage"])


def told(address: str, site: str, stages: list[str], seconds: int | None) -> str:
    """A finding's words: how far somebody went, how fast, and what that does not say."""
    did = {"followed": "asked for an address only the trap's error page gives",
           "forged": "sent back the trap's token, changed"}
    steps = " and ".join(did[stage] for stage in STAGES if stage in stages and stage in did)
    fast = "" if seconds is None else f", {seconds} s after opening the first page"
    return (f"{address} followed the trap trail on {site}: it {steps}{fast}. Somebody read the trap's error page "
            "and used what it says: a tool, or a curious person.")


# ---------------------------------------------------------------- making and reading one

def _random(length: int) -> str:
    return "".join(secrets.choice(_LETTERS) for _ in range(length))


def _write(path: Path, text: str) -> None:
    """Private from the start, and whole or not at all."""
    handle, temporary = tempfile.mkstemp(prefix=".trap-", dir=path.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def _page(title: str, lines: list[str]) -> str:
    return ("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
            "<meta name=\"robots\" content=\"noindex, nofollow\">\n<meta name=\"referrer\" content=\"no-referrer\">\n"
            f"<title>{html.escape(title)}</title>\n</head>\n<body>\n<h1>{html.escape(title)}</h1>\n"
            + "".join(f"<p>{html.escape(line)}</p>\n" for line in lines) + "</body>\n</html>\n")


def _guide(site: str, first: str, second: str) -> str:
    return f"""# Trap trail for {site}

Made by `megalodon trap new`. Keep this folder private: do not serve it, and do not commit it to a public repository.
Whoever reads it can walk around the trail. MEGALODON did not put anything on your site.

| File | What to do with it |
| --- | --- |
| `link.html` | Paste it once near the end of a page. People do not see it, and a screen reader or the Tab key skips it. Look at the page afterwards to be sure. |
| `robots.txt` | Add these lines to the site's own `robots.txt`, so search engines stay out. |
| `first-page.html` | Answer `{first}/` with this page and status 403. |
| `second-page.html` | Answer `{second}/` with this page and status 403. |
| `site.json` | For the site's own code: the addresses, the made-up token, its weak key, and the trail's private id. |

Rules:

- Never add `{second}/` to `robots.txt`, a link or a sitemap. Only the first page may give it.
- Never show the `trail` id from `site.json` to a visitor. It tells a real record from a made-up one.
- Send both pages with the same headers as your other pages, and with `Cache-Control: no-store`.
- Send no `WWW-Authenticate` header: it makes a browser ask people for a password.
- To see the token used, the site's code has to look at the `Authorization: Bearer` header on these two addresses
  only, and print one record line. Never print or keep the token, or anything else that was sent.

A record is one line, with these five fields and no others. `stage` is `opened`, `followed`, `replayed` or `forged`:

    {MARKER}{{"v":"{RECORD_FORMAT}","at":"2026-01-31T12:00:00Z","ip":"203.0.113.9","trail":"...","stage":"opened"}}

To take the trail off, remove the link, the two pages and the `robots.txt` lines. Remove the pages last.
"""


def create(site: str, out: str | os.PathLike[str], manifest: str | os.PathLike[str], *,
           replace: bool = False) -> dict[str, Any]:
    """Write a new trail for `site`: what the site needs into the folder `out`, and the private `manifest`."""
    if not isinstance(site, str) or not _SITE.fullmatch(site):
        raise ValidationError("name the site as in its address, such as example.com: small letters, digits, dots "
                              "and dashes")
    folder, private = Path(os.path.abspath(out)), Path(os.path.abspath(manifest))
    if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        raise ValidationError("the output folder must be a folder, and not a link to one")
    for parent, what in ((folder.parent, "output folder"), (private.parent, "manifest")):
        if not parent.is_dir() and not (what == "manifest" and parent == folder):
            raise ValidationError(f"the folder for the {what} does not exist: {parent}")
    # The site's folder may be copied to a server; the manifest must not go with it, wherever a link leads.
    if folder.resolve() in private.resolve().parents:
        raise ValidationError("keep the trail's manifest outside the output folder")
    taken = [str(path) for path in (private, *(folder / name for name in FILES)) if os.path.lexists(path)]
    if taken and not replace:
        raise ValidationError(f"a trail is already there ({taken[0]}); pass --replace to make a new one in its place")
    if private.is_dir():
        raise ValidationError("the manifest must be a file")
    first, second = (f"/{secrets.choice(words)}-{_random(10)}" for words in (_FIRST_WORDS, _SECOND_WORDS))
    trail, key = _random(20), secrets.choice(_WEAK_KEYS)
    token = sign_token({"sub": "svc-reports", "role": "viewer", "jti": _random(16)}, key)
    kit = {
        # Both ways to hide it: a site whose Content-Security-Policy refuses inline styles ignores the style and would
        # show the link to everybody, and a site's own style for links can undo `hidden`.
        "link.html": f'<a href="{first}/" rel="nofollow" aria-hidden="true" tabindex="-1" hidden '
                     'style="display:none">'
                     "Staff</a>\n",
        "robots.txt": f"User-agent: *\nDisallow: {first}/\n",
        "first-page.html": _page("403 Forbidden", [
            "This area is for staff.", f"debug: moved to {second}/ (session accepted as Authorization: Bearer)",
            f"debug: session={token}"]),
        "second-page.html": _page("403 Forbidden", [
            "This session cannot open the console.", "debug: role=viewer, need role=admin"]),
        "site.json": json.dumps({"schema": SITE_SCHEMA, "site": site, "trail": trail, "first": f"{first}/",
                                 "second": f"{second}/", "status": 403, "token": token, "key": key},
                                indent=2, sort_keys=True) + "\n",
        "README.md": _guide(site, first, second),
    }
    folder.mkdir(mode=0o700, exist_ok=True)
    for name in FILES:
        _write(folder / name, kit[name])
    # Last: a manifest that is there names a trail that is whole.
    _write(private, json.dumps({"schema": SCHEMA, "site": site, "trail": trail, "first": first, "second": second,
                                "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
                               indent=2, sort_keys=True) + "\n")
    return {"schema": "megalodon-trap-new-v1", "site": site, "manifest": str(private), "folder": str(folder),
            "files": list(FILES), "first": f"{first}/", "second": f"{second}/", "network_access_performed": False,
            "next": f"Nothing is on your site yet. Read {folder / 'README.md'} first."}


def load(path: str | os.PathLike[str]) -> Trail:
    """The trail a private manifest names."""
    given = read_private_json(str(path), "trap manifest")
    wanted = {"site": _SITE, "trail": _ID, "first": _PAGE, "second": _PAGE}
    if not isinstance(given, dict) or given.get("schema") != SCHEMA \
            or not all(isinstance(given.get(name), str) and shape.fullmatch(given[name])
                       for name, shape in wanted.items()) or given["first"] == given["second"]:
        raise ValidationError("trap manifest has an unsupported shape")
    return Trail(given["site"], given["trail"], given["first"], given["second"])


def load_all(paths: Any) -> list[Trail]:
    paths = list(paths)
    if len(paths) > MAX_TRAILS:
        raise ValidationError(f"more than {MAX_TRAILS} trap trails")
    return [load(path) for path in paths]
