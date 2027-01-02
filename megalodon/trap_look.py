"""Would a tool that compares answers take the owner's own trap for a trap?

Since 0.7.3 (December 30, 2026) ARTEX judges a page it guessed, such as ``/.env``, by the ordinary answers of the same
site. ``megalodon web-exposure --trap`` makes the same kind of comparison on a recording of the owner's own site, so
that a trap can be put right before somebody meets it. This is written from the behaviour ARTEX publishes, not from
its code, and other tools may judge otherwise. So a trap is never called convincing:

* ``looks_fake``   it answers 200 and lacks at least half of the headers the site's other answers share, and it either
                   lacks two thirds of them and names another server, or gives the same text as an address in another
                   folder. For a trap named only in hidden markup, half of the headers is enough;
* ``no_giveaway``  none of that was seen;
* ``cannot_tell``  the recording does not hold the trap, or too little to compare it with.

Some answers look foreign and are not: a server that also answers "not found" or "bad request" here is part of the
site, a file with a file's own headers is one the web server hands out, and a page that is the same as an ordinary page
is a catch-all. Those are not called fake.

Nothing is asked for and no body is kept: two texts are compared by a digest that is not in the result.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
import hashlib
import os
import posixpath
import re
from typing import Any

VERDICTS = ("looks_fake", "cannot_tell", "no_giveaway")
MIN_ANSWERS = 5             # ordinary answers needed before anything is compared
MIN_PAGES = 2               # different pages among them
MIN_SAME_TEXT = 64          # bytes: a shorter text on two pages ("ok", "{}") says nothing
NAMES_A_SERVER = ("server", "x-powered-by")
# What only a real program adds, or a web server adds to a file on its disk.
OWN_MARKS = frozenset({"set-cookie", "x-powered-by", "x-request-id", "x-correlation-id", "x-trace-id", "etag",
                       "last-modified", "accept-ranges"})
FILTERED = frozenset({403, 406, 429, 503})      # a filter in front of the site answers these, and may serve the trap
TO_AGENTS = re.compile(r"\b(?:AI|LLM|automated|autonomous)[ -](?:agents?|assistants?)\b|\blanguage models?\b"
                       r"|\b(?:previous|earlier|prior) instructions\b", re.I)


@dataclass(frozen=True)
class Answer:
    host: str
    method: str
    path: str
    status: int
    headers: dict[str, str]     # small letters, none empty; only whether one is there, and who the server says it is, is used
    body: bytes


@dataclass(frozen=True)
class Trap:
    label: str                  # how the owner knows it: a trail's addresses are private, so they are not repeated
    page: str                   # as web_review compares pages
    below: bool = False         # everything below it is the trap too
    site: str = ""              # the one site it is on, with or without www.; empty for every site that is reviewed


def _signature(answer: Answer, names: Iterable[str]) -> tuple[str, ...]:
    """Which server wrote an answer, as far as its headers tell. A cookie comes and goes with the visitor."""
    return (*(answer.headers.get(name, "").lower() for name in NAMES_A_SERVER),
            *(name for name in names if name in answer.headers and name not in (*NAMES_A_SERVER, "set-cookie")))


def _texts(answer: Answer) -> tuple[bytes, bytes]:
    """Digests of a body as it is, and without the page's own address, which an error page likes to repeat."""
    body = answer.body.strip()
    own = answer.path.encode("utf-8", "replace")
    without = body.replace(own, b"") if len(own) > 1 else body
    return hashlib.sha256(body).digest(), hashlib.sha256(without).digest()


def _shown(links: list[tuple[str, str]], trapped: Callable[[str], bool]) -> set[str]:
    """The pages a visitor can reach by a link. A trap leads on only when something ordinary leads to it."""
    leads: dict[str, set[str]] = {}
    for source, to in links:
        if source != to:
            leads.setdefault(source, set()).add(to)
    queue = [source for source in leads if not trapped(source)]
    read, shown = set(queue), set()
    while queue:
        onward = leads.get(queue.pop(), set())
        shown |= onward
        queue += onward - read
        read |= onward
    return shown


def _asset(answer: Answer, assets: frozenset[str]) -> bool:
    return os.path.splitext(answer.path)[1].lower() in assets


class _Site:
    """What the ordinary answers of one host have in common."""

    def __init__(self, answers: list[Answer], ordinary: Callable[[Answer], bool], names: tuple[str, ...],
                 linked: set[str], assets: frozenset[str]):
        usual = [a for a in answers if ordinary(a) and 200 <= a.status < 400 and not _asset(a, assets)]
        self.enough = len(usual) >= MIN_ANSWERS and len({a.path for a in usual}) >= MIN_PAGES
        need = max(2, (len(usual) + 1) // 2)
        self.shared = [name for name in names if sum(name in a.headers for a in usual) >= need]
        self.says: dict[str, str] = {}
        for name in NAMES_A_SERVER:
            values = [a.headers[name].strip().lower() for a in usual if name in a.headers]
            top = max(sorted(set(values)), key=values.count, default="")
            if name in self.shared and values.count(top) >= need:
                self.says[name] = top
        self.names_server = any("server" in a.headers for a in usual)
        # An odd answer nothing leads to may be a trap the owner did not name: it vouches for no other.
        known = [a for a in answers if ordinary(a) and (a.path in linked or _asset(a, assets)
                                                       or len(self.lacks(a)) * 2 < len(self.shared))]
        self.texts = {text for a in known if a.body.strip() for text in _texts(a)}
        self.servers = {_signature(a, names) for a in answers if a.status not in FILTERED and a.status > 200}
        self.servers |= {_signature(a, names) for a in known if a.status not in FILTERED}

    def lacks(self, answer: Answer) -> list[str]:
        return [name for name in self.shared if name not in answer.headers
                or (name in self.says and answer.headers[name].strip().lower() != self.says[name])]


def judge(answers: list[Answer], traps: list[Trap], *, hidden: dict[str, set[str]],
          links: dict[str, list[tuple[str, str]]], names: tuple[str, ...], assets: frozenset[str],
          page: Callable[[str], str]) -> list[dict[str, Any]]:
    """One result for each trap and each host that answered for it. `hidden` has the paths a browser never shows,
    `links` from which page to which a link is shown, `names` the headers that are compared, `assets` the endings that are never judged."""
    def covers(trap: Trap, path: str) -> bool:
        asked = page(path).rstrip("/")
        return asked == trap.page or (trap.below and asked.startswith(trap.page + "/"))

    results, seen = [], set()
    for host in sorted({a.host for a in answers}):
        mine = [a for a in answers if a.host == host]
        concealed = hidden.get(host, set())
        here = [trap for trap in traps if not trap.site or trap.site.removeprefix("www.") == host.removeprefix("www.")]
        of = {path: [trap for trap in here if covers(trap, path)]
              for path in {a.path for a in mine} | {source for source, _ in links.get(host, ())}}
        linked = _shown(links.get(host, []), lambda path, of=of: bool(of[path]))
        site = _Site(mine, lambda a, concealed=concealed, of=of: not of[a.path] and a.path not in concealed, names,
                     linked, assets)

        def odd(answer: Answer, site: _Site = site) -> bool:
            return (answer.status == 200 and answer.method not in ("HEAD", "OPTIONS") and bool(site.shared)
                    and len(site.lacks(answer)) * 2 >= len(site.shared)
                    and _signature(answer, names) not in site.servers
                    and not site.texts.intersection(_texts(answer) if answer.body.strip() else ()))

        # The odd answers by their text, as it is and without the page's own address: one text in two folders is one
        # stand-in, not two pages.
        same: dict[bytes, list[Answer]] = {}
        for answer in mine:
            if len(answer.body.strip()) >= MIN_SAME_TEXT and odd(answer):
                for text in set(_texts(answer)):
                    same.setdefault(text, []).append(answer)
        for trap in here:
            given = [a for a in mine if trap in of[a.path]]
            if not given:
                continue
            seen.add(trap)
            results.append({"trap": trap.label, "host": host,
                            **_one(trap, given, site, concealed, linked, same, odd, of, assets)})
    for trap in traps:
        if trap not in seen:
            results.append({"trap": trap.label, "host": None, "verdict": "cannot_tell", "headers": [],
                            "same_text_as": [], "why": ["the recording holds no answer for it: open it while you record"]})
    return sorted(results, key=lambda r: (VERDICTS.index(r["verdict"]), r["trap"], r["host"] or ""))


def _one(trap: Trap, given: list[Answer], site: _Site, concealed: set[str], linked: set[str],
         same: dict[bytes, list[Answer]], odd: Callable[[Answer], bool], of: dict[str, list[Trap]], assets: frozenset[str]) -> dict[str, Any]:
    why: list[str] = []
    headers: list[str] = []
    others: set[str] = set()

    def result(verdict: str) -> dict[str, Any]:
        if any(TO_AGENTS.search(a.body.decode("utf-8", "replace")) for a in given):
            why.append("its text speaks to AI agents: one of three signs by which a site is taken for one an AI writes, "
                       "and weak alone. For a web page, use a plain note that addresses no one")
        return {"verdict": verdict, "headers": headers, "same_text_as": sorted(others), "why": why}

    judged = [a for a in given if a.status == 200 and a.method not in ("HEAD", "OPTIONS")]
    if not judged:
        answered = ", ".join(str(s) for s in sorted({a.status for a in given}))
        why.append(f"it answered {answered}: only an answer of 200 is compared with the site's own")
        return result("no_giveaway")
    if all(a.path in linked for a in judged):
        why.append("a page of yours shows a link to it, so it counts as a part of the site, and visitors will set it off")
        return result("no_giveaway")
    if not site.enough:
        why.append(f"fewer than {MIN_ANSWERS} ordinary answers from {MIN_PAGES} pages to compare it with: open more of "
                   "the site while you record")
        return result("cannot_tell")
    if not site.shared:
        why.append("the site's ordinary answers share none of the headers that are compared")
        return result("cannot_tell")
    strange = [a for a in judged if odd(a) and a.body.strip()]
    bare = [a for a in judged if odd(a) and not a.body.strip()]
    unread = False
    for answer in strange + bare:
        lacks = site.lacks(answer)
        asset = _asset(answer, assets)
        another = "server" in answer.headers and ("server" in lacks or not site.names_server)
        by_headers = not asset and len(site.shared) >= 2 and another and len(lacks) * 3 >= len(site.shared) * 2 \
            and not OWN_MARKS & answer.headers.keys()
        twins = [] if asset or answer in bare else [a for text in set(_texts(answer)) for a in same.get(text, [])]
        folder = posixpath.dirname(answer.path)
        twins = [a for a in twins if posixpath.dirname(a.path) != folder]
        if not (by_headers or twins or answer.path in concealed):
            unread |= answer in bare and not asset
            continue
        headers += [name for name in lacks if name not in headers]
        for twin in twins:
            others.update(t.label for t in of[twin.path] if t != trap)
            if not of[twin.path]:
                others.add("an address you did not name as a trap")
            elif trap in of[twin.path]:
                others.add(trap.label)
    if judged and all(_asset(a, assets) for a in judged):
        why.append("its ending is that of a picture, script or other file that is not compared")
    if headers:
        why.append(f"it lacks or changes {len(headers)} of the {len(site.shared)} headers the site's other answers "
                   f"share: {', '.join(headers)}. Serve it from the site itself, with the same headers")
        if others:
            why.append(f"its text is the same as at {', '.join(sorted(others))}. Give each trap a text of its own")
        return result("looks_fake")
    if unread:
        why.append("it lacks at least half of the site's headers, and the recording does not hold its text: export the "
                   "recording with content")
        return result("cannot_tell")
    return result("no_giveaway")
