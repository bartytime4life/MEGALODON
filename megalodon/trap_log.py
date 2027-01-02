"""The trap records in a saved application log, such as GoDaddy Node.js Hosting's.

That hosting keeps no list of visits, only what the site's program printed. A site with a trail (``trap_trail``) prints
one record when a trap is touched, and the host puts its own time and level in front. This finds the records again and
hands them to ``web_review``, which judges them as it does those of an access log.

Two shapes are read: the JSON of GoDaddy's logs API (``items``, each with ``timestamp``, ``level``, ``source`` and
``message``), and lines of text with a time, a level and a source in front, or none. The first is as GoDaddy documents
it. The second is a guess at what its log page and command line tool show, and no real log has been read yet.

An application log can hold private text. Nothing but the records and the entries' times is kept, and no other text is
ever repeated. A record counts only where it begins a message: a visitor's words can reach the log inside one. They
would need the trail's private id besides.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from itertools import pairwise
import json
import re
from typing import Any

from . import trap_trail, web_review
from .validation import ValidationError

SCHEMA = "megalodon-trap-log-v1"
MAX_FILES = 64
FAR_APART = timedelta(minutes=5)
HOLE = timedelta(days=1)
MAX_HOLES = 10
_TIME = r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?"
_BETWEEN = r"[\s|\u2502\[\]:-]"
_ENTRY = re.compile(rf"{_BETWEEN}*(?P<at>{_TIME})(?!\d){_BETWEEN}*(?:(?:INFO|WARN|WARNING|ERROR|DEBUG|LOG|STDOUT|STDERR)"
                    rf"{_BETWEEN}+){{0,2}}", re.IGNORECASE | re.ASCII)


def _when(value: Any) -> datetime | None:
    """An entry's time, in UTC where it names no zone, or None."""
    if not isinstance(value, str) or not re.fullmatch(_TIME, value, re.ASCII):
        return None
    value = re.sub(r"[.,](\d+)", lambda part: "." + part[1][:6].ljust(6, "0"), value).replace("Z", "+00:00")
    try:
        at = datetime.fromisoformat(value)
        return (at if at.tzinfo else at.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


class _Part:
    """One page of JSON, or one file of text."""

    def __init__(self) -> None:
        self.entries = self.refused = self.far = 0
        self.records: Counter[trap_trail.Record] = Counter()
        self.first: datetime | None = None
        self.last: datetime | None = None
        self.hours: dict[datetime, tuple[datetime, datetime]] = {}
        self.pages: tuple[int, int] | None = None
        self.same: int | None = None

    def entry(self, at: datetime | None, message: str) -> None:
        self.entries += 1
        if at is not None:
            self.first = min(self.first or at, at)
            self.last = max(self.last or at, at)
            # The first and last entry of each hour: enough to see a day without one, however long the log is.
            hour = at.replace(minute=0, second=0, microsecond=0)
            first, last = self.hours.get(hour, (at, at))
            self.hours[hour] = min(first, at), max(last, at)
        for line in message.splitlines():
            if not line.startswith(trap_trail.MARKER):
                self.refused += trap_trail.MARKER in line
                continue
            record = trap_trail.parse_record(line.rstrip(" \t|\u2502"))
            if record is None:
                self.refused += 1
                continue
            self.records[record] += 1
            self.far += at is not None and abs(record.at - at) > FAR_APART


def _documents(text: str) -> list[Any] | None:
    """Every JSON value of a file that holds nothing else, or None."""
    decoder, found, at = json.JSONDecoder(), [], 0
    try:
        while at < len(text):
            value, at = decoder.raw_decode(text, at)
            found.append(value)
            while at < len(text) and text[at] in " \t\r\n":
                at += 1
    except (ValueError, RecursionError):
        return None
    return found


def _is_entry(value: Any) -> bool:
    return isinstance(value, dict) and isinstance(value.get("message"), str) and "timestamp" in value


def _json_parts(documents: list[Any]) -> list[_Part]:
    parts = []
    loose = _Part()
    for document in documents:
        if _is_entry(document):
            loose.entry(_when(document["timestamp"]), document["message"])
            continue
        items = document.get("items") if isinstance(document, dict) else document
        if not isinstance(items, list) or not all(_is_entry(item) for item in items):
            raise ValidationError("this JSON is not a saved application log: it needs `items`, each with a `timestamp` "
                                  "and a `message`")
        part = _Part()
        for item in items:
            part.entry(_when(item["timestamp"]), item["message"])
        if isinstance(document, dict):
            pages, total = document.get("totalPages"), document.get("totalItems")
            if type(pages) is int and type(total) is int:
                part.pages = pages, total
                # Only to know a page that is given twice. It leaves this run nowhere.
                part.same = hash(tuple((item["timestamp"], item["message"]) for item in items
                                       if isinstance(item["timestamp"], str)))
        parts.append(part)
    return parts + ([loose] if loose.entries else [])


def _text_part(text: str) -> _Part:
    part, known = _Part(), False
    for raw in text.splitlines():
        line = raw.replace("\u00a0", " ").strip()
        if not line:
            continue
        head = _ENTRY.match(line)
        known |= head is not None or line.startswith(trap_trail.MARKER)
        part.entry(_when(head["at"]) if head else None, line[head.end():] if head else line)
    if part.entries and not known:
        raise ValidationError("no line of this file begins with a time or a trap record, so it was not read as an "
                              "application log")
    return part


def _read(data: bytes) -> tuple[str, list[_Part]]:
    text = data.decode("utf-8", errors="replace").lstrip("\ufeff \t\r\n")
    if text.startswith(("{", "[")):
        documents = _documents(text)
        if documents is not None:
            return "json", _json_parts(documents)
        if '"items"' in text[:4096]:
            raise ValidationError("this JSON is cut short or damaged: save the log again")
    return "text", [_text_part(text)]


def _shown(at: datetime | None) -> str | None:
    return None if at is None else at.isoformat(timespec="seconds")


def review(logs: Iterable[tuple[str, bytes]], trails: Iterable[trap_trail.Trail], *,
           reference: datetime | None = None, known: web_review.KnownAddresses | None = None) -> dict[str, Any]:
    """What the trap records of some saved logs (name, content) say."""
    files, gaps = [], []
    records: Counter[trap_trail.Record] = Counter()
    pages: dict[tuple[int, int], dict[int | None, int]] = {}
    hours: dict[datetime, tuple[datetime, datetime]] = {}
    refused = far = entries = 0
    for name, data in logs:
        if len(files) >= MAX_FILES:
            raise ValidationError(f"more than {MAX_FILES} saved logs")
        try:
            kind, parts = _read(data)
        except ValidationError as exc:
            raise ValidationError(f"{name}: {exc}") from None
        for part in parts:
            # Logs saved one after the other overlap. What stands in two of them happened once.
            records |= part.records
            refused, far, entries = refused + part.refused, far + part.far, entries + part.entries
            if part.pages is not None:
                pages.setdefault(part.pages, {})[part.same] = part.entries
            for hour, (first, last) in part.hours.items():
                known_first, known_last = hours.get(hour, (first, last))
                hours[hour] = min(known_first, first), max(known_last, last)
        first = min((part.first for part in parts if part.first), default=None)
        last = max((part.last for part in parts if part.last), default=None)
        count = sum(part.entries for part in parts)
        files.append({"source": name, "format": kind, "entries": count, "first": _shown(first), "last": _shown(last)})
        if not count:
            gaps.append(f"{name} holds no entry")

    for (wanted, total), saved in pages.items():
        # Two logs with the same totals share a place here, so there can be more pages than one log has.
        logs_given = max(1, -(-len(saved) // max(wanted, 1)))
        held = sum(saved.values())
        if len(saved) < wanted * logs_given:
            gaps.append(f"{len(saved)} of {wanted * logs_given} pages of a saved log were given: the rest was not read")
        elif held != total * logs_given:
            gaps.append(f"the pages given hold {held} entries where the log names {total * logs_given}: some may be "
                        "missing")
    spans = [hours[hour] for hour in sorted(hours)]
    holes = [(end, first) for (_, end), (first, _) in pairwise(spans) if first - end > HOLE]
    for end, first in holes[:MAX_HOLES]:
        gaps.append(f"no entry between {_shown(end)} and {_shown(first)}: a quiet site and a log that was not saved "
                    "look the same")
    if len(holes) > MAX_HOLES:
        gaps.append(f"{len(holes) - MAX_HOLES} more times without an entry for over a day")
    if refused:
        gaps.append(f"{refused} lines name a trap record but hold none in its exact form: a visitor's own words, or a "
                    "record that was cut, wrapped or changed on its way here")
    if far:
        gaps.append(f"{far} records differ by more than {FAR_APART.seconds // 60} minutes from the time the host gave "
                    "them, so how fast somebody went on may be wrong")

    reviewer = web_review.WebReviewer(scan=False, trails=trails, reference=reference,
                                      **({"known": known} if known is not None else {}))
    # In the order they happened, and a page before the token sent with it.
    for record in sorted(records.elements(), key=lambda r: (r.at, trap_trail.STAGES.index(r.stage))):
        reviewer.feed([trap_trail.format_record(record.at, record.address, record.trail, record.stage,
                                                 timespec="milliseconds").encode()])
    found = reviewer.report("")
    if found["trails"]["records_rejected"]:
        gaps.append(f"{found['trails']['records_rejected']} records carry a time or an address that cannot be right")
    return {
        "schema": SCHEMA, "files": files, "entries": entries, "trails": found["trails"],
        "lines_refused": refused, "gaps": gaps, "severity_counts": found["severity_counts"],
        "findings": found["findings"], "truncated": found["truncated"],
        "limitations": [
            "No record means that nobody was seen touching the trap, not that the site is safe.",
            "The log does not say whether it came from the preview or the live site.",
            "A followed trail says that somebody read the trap's error page and used what it says. A curious person can "
            "do that too.",
            "The address is the one the site's program wrote. Many people can share it, and behind a proxy it can be "
            "the proxy's, or one the visitor chose.",
            "Two logs with the same number of pages and entries cannot be told apart, so a page of one can hide that the "
            "other lacks one.",
            "Touches by one address in the same second and the same stage, in two saved logs, count once.",
        ],
    }
