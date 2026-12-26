"""Whether an answer a web site gave a stranger holds what is for nobody who is not signed in.

Cantic Maze (vzdr/cantic-maze, Apache-2.0, December 2026) starts from a plain observation: most of what is stolen from web
sites is not broken out of them, it is handed to whoever asks, by an address that forgot to ask who is asking. It looks
at what a site answers before the answer goes out. This module asks the same question of a recording the owner made
while signed out, for ``megalodon web-exposure --signed-out``. It is written from that idea, not from Cantic's code.

Three things count:

* a copy of a database: the text of an SQL dump that holds rows, an SQLite file, or an archive named as a backup;
* records of several people in one answer (JSON, JSON lines or CSV): a mail address together with a name, an address,
  an order or the like, or a telephone number together with a name;
* a list of several people's mail addresses with nothing beside them.

What is there for everybody does not: the site's own mail addresses, shared ones (``info@``), placeholders, shops,
offices and other places, translation files, and package names such as ``vue@3.4.21``.

Nothing read here is returned: only which kind of thing it was, which kinds of detail were in it, and a rounded count.
"""

from __future__ import annotations

import csv
from functools import lru_cache
import io
import json
import re
from typing import Any, Iterable, Iterator

SEVERAL = 3                         # so many different people in one answer: fewer may be who asked, and who sold
MAX_VALUES = 5_000_000              # so many values of one answer are read

DUMP, PEOPLE, MAILS = "dump", "people", "mails"

_LANGUAGES = re.compile(r"/(?:locales?|i18n|lang(?:uage)?s?|translations?)(?:/|$)", re.I)

# ---- a copy of a database

_DUMP_NAME = re.compile(r"\.(?:sql|dump|bak|sqlite3?|db|mdb)(?:\.(?:gz|bz2|xz|zst|zip))?$", re.I)
_BACKUP_NAME = re.compile(r"(?:^|[._-])(?:backups?|dumps?|db|database|mysql|postgres|full-?site)(?:[._-][\w.-]*)?"
                          r"\.(?:zip|tar|tgz|tar\.gz|gz|7z|rar|tar\.bz2|tar\.xz)$", re.I)
_ARCHIVES = (b"PK\x03\x04", b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"BZh", b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd")
_SQL_START = re.compile(rb"\s*(?:--|/\*|SET\s|CREATE\s|DROP\s|INSERT\s|BEGIN\b|PRAGMA\s|USE\s|LOCK\s|START\s)", re.I)
_SQL_TABLE = re.compile(rb"^[ \t]*CREATE\s+(?:UNLOGGED\s+)?TABLE\s", re.I | re.M)
_SQL_ROWS = re.compile(rb"^[ \t]*(?:INSERT\s+(?:IGNORE\s+)?INTO\s|COPY\s[^\n;]{1,2000}\sFROM\s+stdin)", re.I | re.M)

# ---- people

_MAIL = re.compile(r"([a-z0-9][a-z0-9._%+'-]{0,63})@((?:[a-z0-9-]{1,63}\.){1,6}[a-z]{2,24})", re.I)
# A program and its version ("vue@3.4.21-beta.next"), or a picture for a fine screen ("gloves@2x.avif").
# One number alone may begin a mail provider's name, as in "163.com".
_VERSION = re.compile(r"\d+(?:\.\d+)+[.-]|\d+-(?:alpha|beta|rc|next|canary|dev)\b", re.I)
_FILE = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|avif|css|m?js|cjs|ts|map|json|html?|woff2?|mp4|webm|pdf)$", re.I)
_NOBODY = re.compile(r"(?:^|\.)(?:example\.(?:com|org|net)|example|test|invalid|localhost|sentry\.io|schema\.org|w3\.org)$",
                     re.I)
_SHARED = frozenset({"info", "contact", "hello", "hi", "support", "help", "sales", "office", "admin", "mail", "service",
                     "press", "media", "jobs", "careers", "billing", "privacy", "security", "abuse", "webmaster",
                     "postmaster", "noreply", "no-reply", "donotreply", "team", "enquiries", "inquiries", "reception",
                     "booking", "bookings", "reservations", "orders", "shop", "store", "git"})
# The days of a calendar and messages have names that look like mail addresses.
_THINGS = frozenset({"uid", "icaluid", "guid", "messageid", "eventid"})

_NAME, _FULL, _PLACE, _PHONE, _BORN, _ORDER, _PAYS, _PASS = (
    "name", "a person's name", "address", "telephone number", "date of birth", "order", "payment detail", "password field")
_KINDS = {key: kind for kind, keys in {
    _NAME: "name username login displayname nickname contactname customername",
    _FULL: "firstname lastname surname fullname givenname familyname middlename maidenname",
    _PLACE: "address address1 address2 addressline1 street streetaddress street1 line1 city town postcode postalcode "
            "postal zip zipcode homeaddress shippingaddress billingaddress deliveryaddress",
    _PHONE: "phone phonenumber mobile mobilenumber mobilephone cell cellphone tel telephone telephonenumber homephone",
    _BORN: "dob dateofbirth birthdate birthday birthyear",
    _ORDER: "orderid ordernumber orderno orders ordertotal lastorder invoiceid invoicenumber totalprice amountpaid "
            "purchases bookingid reservationid",
    _PAYS: "iban cardnumber cardlast4 last4 accountnumber sortcode",
    _PASS: "password passwordhash passwd hashedpassword encryptedpassword passwordsalt",
}.items() for key in keys.split()}
_PERSONAL = frozenset({_FULL, _BORN, _PAYS, _PASS})     # what no shop has

_PLACES = re.compile(r"(?:stores?|shops?|offices?|branch(?:es)?|locations?|venues?|outlets?|dealers?|dealerships?|resellers?|"
                     r"distributors?|partners?|restaurants?|hotels?|clinics?|hospitals?|pharmac(?:y|ies)|showrooms?|"
                     r"warehouses?|stations?|agenc(?:y|ies)|compan(?:y|ies)|organi[sz]ations?|vendors?|suppliers?|brands?|"
                     r"departments?|schools?|librar(?:y|ies)|museums?)$")
# What is said of a business, and hardly of a person.
_BUSINESS = frozenset({"openinghours", "openhours", "hours", "openingtimes", "businesshours", "website", "rating", "cuisine",
                       "vatnumber"})
# Names that say nothing of what is in a list: it is what the address, or the list around it, says.
_PLAIN = frozenset({"", "data", "items", "results", "result", "rows", "records", "list", "content", "nodes", "node", "edges",
                    "hits", "docs", "values", "response", "entries", "embedded", "attributes", "payload", "all", "value"})


@lru_cache(maxsize=4096)
def _plain(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name[:80].lower())


def about(count: int) -> str:
    """`count` in words, rounded to its first digit: a report need not say how many exactly."""
    if count < 10:
        return "fewer than 10"
    step = 10 ** (len(str(count)) - 1)
    return f"about {(count + step // 2) // step * step:,}"


def _whose(value: Any, sites: Iterable[str]) -> str | None:
    """The mail address `value` is, where it is somebody's: not the site's own, a shared one or a placeholder."""
    if not isinstance(value, str) or "@" not in value or len(value) > 400:
        return None
    found = _MAIL.fullmatch(value.strip())
    if found is None:
        return None
    name, host = found[1].lower(), found[2].lower()
    if name in _SHARED or _VERSION.match(host) or _FILE.search(host) or _NOBODY.search(host):
        return None
    for site in sites:
        own = site.removeprefix("www.")
        if host == own or host.endswith("." + own) or own.endswith("." + host):
            return None
    return f"{name}@{host}"


def _phone(value: Any) -> str | None:
    digits = re.sub(r"\D", "", str(value)[:40]) if isinstance(value, (str, int)) and not isinstance(value, bool) else ""
    return digits if 7 <= len(digits) <= 15 else None


def _details(record: dict[str, Any]) -> set[str]:
    """The kinds of detail that `record` itself says something of."""
    return {kind for key, value in record.items()
            if value and value is not True and (kind := _KINDS.get(_plain(key))) is not None}


class _People:
    """The different people an answer tells of, and what it says of them. Kept while one answer is read, no longer."""

    def __init__(self, sites: Iterable[str]) -> None:
        self.sites = tuple(sites)
        self.records: set[str] = set()
        self.mails: set[str] = set()
        self.kinds: set[str] = set()
        self.left = MAX_VALUES

    def read(self, value: Any, name: str) -> None:
        """Everything in `value`, where `name` is what the address calls it."""
        # Each with what it is called, whether it is a place, and the kinds of detail said right around it.
        waiting: list[tuple[Any, str, bool, frozenset[str]]] = [(value, name, bool(_PLACES.search(name)), frozenset())]
        while waiting and self.left > 0:
            at, called, place, around = waiting.pop()
            self.left -= 1
            if isinstance(at, list):
                self.left -= len(at)
                # Who works in a shop is no shop: a list in a place is judged by its own name.
                here = place if called in _PLAIN else bool(_PLACES.search(called))
                for one in at:
                    if isinstance(one, (dict, list)):
                        waiting.append((one, called, here, frozenset()))
                    elif not here and (mail := _whose(one, self.sites)):
                        self.mails.add(mail)
            elif isinstance(at, dict):
                self.left -= len(at)
                said = _details(at)
                place = (place or any(_plain(key) in _BUSINESS for key in at)) and not said & _PERSONAL
                if not place:
                    self._record(at, said | around)
                for key, inner in at.items():
                    if not place and "@" in key and isinstance(inner, dict) and (mail := _whose(key, self.sites)):
                        self.mails.add(mail)            # people kept under their mail addresses
                        if kinds := _details(inner):
                            self.records.add(mail)
                            self.kinds |= kinds | {"mail address"}
                    if isinstance(inner, (dict, list)):
                        inside = _plain(key)
                        own = place if isinstance(inner, list) else place or bool(_PLACES.search(inside))
                        waiting.append((inner, called if inside in _PLAIN else inside, own,
                                        frozenset(said) if isinstance(inner, dict) else frozenset()))

    def _record(self, record: dict[str, Any], said: set[str]) -> None:
        mails, phones = [], []
        for key, value in record.items():
            if isinstance(value, dict):
                said |= _details(value)
            elif (mail := _whose(value, self.sites)) and _plain(key) not in _THINGS:
                mails.append(mail)
            elif _KINDS.get(_plain(key)) == _PHONE and (phone := _phone(value)):
                phones.append(phone)
        self.mails.update(mails)
        if mails and said:
            # One of them: a second address in a record is mostly the same person's.
            self.records.add(mails[0])
            self.kinds |= said | {"mail address"}
        elif phones and not mails and said & {_NAME, _FULL, _BORN}:
            self.records.add(phones[0])
            self.kinds |= said


def _rows(text: str) -> Iterator[dict[str, Any]]:
    head = text[:4096].split("\n", 1)[0]
    reader = csv.DictReader(io.StringIO(text, newline=""), delimiter=max(",;\t|", key=head.count))
    for row in reader:
        yield {key: value for key, value in row.items() if isinstance(key, str) and isinstance(value, str)}


def _json(text: str) -> Any:
    """What JSON or JSON lines hold; ValueError where it is neither."""
    text = re.sub(r"\A\)\]\}',?\s*\n", "", text)
    try:
        return json.loads(text)
    except RecursionError:
        raise ValueError("nested too deeply") from None
    except ValueError:
        lines = [line for line in text.splitlines() if line.strip()]
        if len(lines) < 2:
            raise
        try:
            return [json.loads(line) for line in lines]
        except RecursionError:
            raise ValueError("nested too deeply") from None


def _dump(path: str, body: bytes) -> bool:
    if body.startswith(b"SQLite format 3\x00"):
        return True
    if body.startswith(_ARCHIVES) or body[257:262] == b"ustar":
        return named_as_dump(path)
    return bool(_SQL_START.match(body[:4096]) and _SQL_TABLE.search(body) and _SQL_ROWS.search(body))


def named_as_dump(path: str) -> bool:
    """Whether the last part of `path` is called as a copy of a database is."""
    last = path.rsplit("/", 1)[-1][-200:]
    return bool(_DUMP_NAME.search(last) or _BACKUP_NAME.search(last))


def look(path: str, content_type: str, body: bytes, sites: Iterable[str]) -> tuple[tuple[str, int, tuple[str, ...]] | None, bool]:
    """((what the answer gives away, of how many people, which kinds of detail) or None, whether all of it was read)."""
    if not body.strip() or "html" in content_type or "javascript" in content_type or re.match(rb"\s*<(?:!doctype|html)", body[:200], re.I):
        return None, True                           # a page is for reading, and so is one about databases
    if _dump(path, body):
        return (DUMP, 0, ()), True
    table = "csv" in content_type or path.lower().endswith(".csv")
    if _LANGUAGES.search(path) or not (table or "json" in content_type or body.lstrip()[:1] in (b"{", b"[", b")")):
        return None, True
    text = body.decode("utf-8-sig", "replace")
    parts = [re.sub(r"\.\w{1,5}$", "", part) for part in path.split("/") if part]
    called = next((_plain(part) for part in reversed(parts) if not re.search(r"\d", part)), "")
    people = _People(sites)
    try:
        people.read(list(_rows(text)) if table else _json(text), called)
    except (ValueError, csv.Error):
        return None, False
    whole = people.left > 0
    if len(people.records) >= SEVERAL:
        return (PEOPLE, len(people.records), tuple(sorted(people.kinds))), whole
    if len(people.mails) >= SEVERAL:
        return (MAILS, len(people.mails), ()), whole
    return None, whole
