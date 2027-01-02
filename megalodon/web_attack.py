"""Which kinds of attack the address of one web request shows: injection, traversal, a command, a script and so on.

A web server's access log holds the request line: the method, the path and the query. Many attacks on a site stand
there in full, and this module names their kind. It does not see what was sent in a form, a header or a cookie, and
it cannot tell whether an attack worked.

The patterns, and the way a text is read before they are tried, are adapted from Cantic Maze (Copyright 2026 Cantic
Ltd, Apache-2.0, commit b6e4d88: ``rules.json`` and ``src/hunt.ts``), rewritten in Python for a log. The patterns are
in ``reference/web-attack-v1``, with their source, license and checksum. They change only with a release.

What was changed from there:

* A log does not say whether a visitor was signed in or is a program. So everybody is read as a signed-in person in a
  browser, the reading that blames least: patterns kept there for strangers alone are left out, and a search box or a
  text field counts only when an injection or an exploit is all that stands in it.
* `/a/../b` that stays inside the site is none: a program that joins addresses badly asks for that, and a server
  reads it as `/b`.
* The escapes nginx and Apache write into a log (``\\x22``, ``\\"``) are undone first.

The answer is only ever kinds, whether they stood in the path, and the names of query parameters. A value is never
returned: the query of an ordinary visitor can hold their mail address or a code that opens an account.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from functools import lru_cache
from hashlib import sha256
from importlib import resources
import json
import re
from urllib.parse import unquote

from .validation import ValidationError

# The kinds, as `reference/web-attack-v1` names them, each in words for a person.
KINDS = {
    "injection": "a database command",
    "traversal": "a way out of a folder, or a system file",
    "command": "a system command",
    "script": "a script for a visitor's browser",
    "template": "a template expression",
    "exploit": "a lookup that loads code (such as Log4Shell)",
    "cloud-keys": "the address a cloud server keeps its keys at",
    "header-split": "a forged header line",
    "pollution": "a change to a program's own objects",
    "call-home": "an address an attack tool waits to be called back at",
}
MAX_PATTERNS_BYTES = 256 * 1024
MAX_FIELDS = 240            # read one by one; what comes after them is read as one text, so nothing hides behind them
MAX_NESTED = 8              # addresses that stand in each other, taken apart; what is further in is read as one text
LONGEST_TRICK = 1000
A_SENTENCE = 2              # so many everyday words make a sentence
MOST_BEFORE = 2             # so many words may stand before a trick in a text
WORDS_AFTER = 3             # so many words after it are somebody's own


class WebAttackError(ValidationError):
    """The bundled patterns cannot be used: a review says so rather than passing over what it did not look for."""


@dataclass(frozen=True)
class Patterns:
    in_text: tuple[tuple[str, re.Pattern[str]], ...]
    climb_in_path: re.Pattern[str]
    climb_in_query: re.Pattern[str]
    line_in_path: re.Pattern[str]
    pollution: re.Pattern[str]
    plain: re.Pattern[str]
    hook: re.Pattern[str]
    free_text: frozenset[str]
    words: frozenset[str]
    in_texts: frozenset[str]
    narrow: frozenset[str]
    places: frozenset[str]
    meter: list[int] = field(default_factory=lambda: [0], compare=False)     # characters put to the patterns


# The form ARTEX gives the addresses it waits at since 0.7.3 (its oob/oob.go, read Jan 2 2027): `oob-` and 32 hex
# characters as the first part of a name, or `/oob/oob_` and 32 on a site, on a server its user chooses.
CALL_HOME = "call-home"
_CALL_HOME = re.compile(r"(?<![a-z0-9_.-])oob-[0-9a-f]{32}\.[a-z0-9]|/oob/oob_[0-9a-f]{32}(?![a-z0-9])", re.I | re.ASCII)
WITH_A_CODE = "(an address with a call-home code)"


@dataclass(frozen=True)
class Shown:
    """What one request showed: the kinds, whether one stood in the path, and the parameters the others stood in.
    `read` is how many characters were put to the patterns: what it cost, for a caller that has to bound that."""
    kinds: frozenset[str]
    in_path: bool
    parameters: tuple[str, ...]
    read: int = 0


NOTHING = Shown(frozenset(), False, ())


@lru_cache(maxsize=1)
def load() -> Patterns:
    """The bundled patterns; refuses a file whose bytes do not match its manifest."""
    root = resources.files("megalodon.reference").joinpath("web-attack-v1")
    try:
        manifest = json.loads(root.joinpath("manifest.json").read_text(encoding="utf-8"))
        raw = root.joinpath("patterns.json").read_bytes()
    except (OSError, ValueError) as error:
        raise WebAttackError("The bundled web attack patterns could not be read") from error
    if (manifest.get("schema") != "megalodon-web-attack-patterns-v1" or len(raw) > MAX_PATTERNS_BYTES
            or len(raw) != manifest.get("bytes") or sha256(raw).hexdigest() != manifest.get("sha256")):
        raise WebAttackError("The bundled web attack patterns do not match their manifest")

    def made(pattern: str) -> re.Pattern[str]:
        return re.compile(pattern, re.ASCII)        # as JavaScript reads \w, \d and \b
    try:
        data = json.loads(raw)
        patterns = Patterns(
            in_text=tuple((kind, made(pattern)) for kind, pattern in data["inText"]),
            climb_in_path=made(data["climbInPath"]), climb_in_query=made(data["climbInQuery"]),
            line_in_path=made(data["lineInPath"]), pollution=made(data["pollution"]), plain=made(data["plain"]),
            hook=made(data["hook"]), free_text=frozenset(data["freeText"]), words=frozenset(data["words"]),
            in_texts=frozenset(data["inTexts"]), narrow=frozenset(data["narrow"]), places=frozenset(data["places"]))
    except (KeyError, TypeError, ValueError, re.error) as error:
        raise WebAttackError("The bundled web attack patterns are malformed") from error
    if not {kind for kind, _ in patterns.in_text} <= set(KINDS):
        raise WebAttackError("The bundled web attack patterns name an unknown kind")
    return patterns


# ------------------------------------------------------------------ reading a text

# nginx writes a quote, a backslash and any byte that is not printable ASCII as \xHH; Apache writes \" and \\, some
# control bytes as \n or \t, and other bytes as \xhh.
_LOGGED = re.compile(r'\\(?:x([0-9A-Fa-f]{2})|(["\\bnrtv]))')
_LOGGED_AS = {'"': "%22", "\\": "%5C", "b": "%08", "n": "%0A", "r": "%0D", "t": "%09", "v": "%0B"}


def as_sent(target: str) -> str:
    """The request target with the log's own escapes undone. Each becomes a percent escape: what it stands for."""
    if "\\" not in target:
        return target
    return _LOGGED.sub(lambda m: "%" + m[1] if m[1] else _LOGGED_AS[m[2]], target)


# Other ways to write a dot and a slash that some servers take for one. In Korean, Chinese and Japanese the same bytes
# are ordinary letters, so they show nothing by themselves: only what they spell with what is around them does.
_ODDLY_WRITTEN = re.compile(r"%(?:c[01]%|e0%80|f0%80|f8%80|fc%80|u[0-9a-f])", re.I)
_A_DOT = re.compile(r"%(?:c0(?:%(?:ae|2e|5e|ee|fe)|\.)|e0%80%ae|f0%80%80%ae|f8%80%80%80%ae|fc%80%80%80%80%ae"
                    r"|u(?:002e|ff0e|2024))", re.I)
_A_SLASH = re.compile(r"%(?:c0%(?:af|2f|5c|9v|qf)|c1%(?:9c|1c|8s|af|pc)|e0%80%af|f0%80%80%af|f8%80%80%80%af"
                      r"|fc%80%80%80%80%af|u(?:002f|005c|2215|2216|ff0f|ff3c|efc8|f025))", re.I)
_ESCAPED = re.compile(r"%[0-9a-f]{2}", re.I)
_BROKEN_ESCAPE = re.compile(r"%(?![0-9a-f]{2})", re.I)
_PLAIN_ESCAPE = re.compile(r"%([0-7][0-9a-f]|a0)", re.I)
# Every control character but the two that end a line, and the spaces.
_UNSEEN = re.compile("[" + "".join(chr(code) for code in (*range(33), 127, 133, 160) if code not in (10, 13)) + "]+")
_NEW_LINES = re.compile(r"(?: ?\n){2,}")
_HIDING_QUOTES = re.compile(r"(?:(['\"`])[^'\"`]{0,8}\1[ \n]?){8,}")
_VERSION = re.compile(r"^\d{1,6}", re.ASCII)


def _as_written(raw: str) -> str:
    if not _ODDLY_WRITTEN.search(raw):
        return raw
    return _A_SLASH.sub("/", _A_DOT.sub(".", raw))


def _decoded(text: str) -> str:
    """Text without its percent escapes. One that is not UTF-8, as many an older site's, is read as far as is plain."""
    if not _BROKEN_ESCAPE.search(text):
        try:
            return unquote(text, errors="strict")
        except UnicodeDecodeError:
            pass
    return _PLAIN_ESCAPE.sub(lambda m: " " if m[1].lower() == "a0" else chr(int(m[1], 16)), text)


def _without_comments(text: str) -> str:
    """Text without the comments a database ignores. To some databases one that begins with `!` is none: they do it."""
    read, at = [], 0
    while (opens := text.find("/*", at)) >= 0 and (closes := text.find("*/", opens + 2)) >= 0:
        said = text[opens + 2:closes]
        read += [text[at:opens], f" {_VERSION.sub('', said[1:])} " if said.startswith("!") else "  "]
        at = closes + 2
    return "".join(read) + text[at:]


def _readable(raw: str) -> str:
    """Text as it is compared: decoded, in lower case, without the comments and long gaps a database ignores."""
    text = _as_written(raw).replace("+", " ")
    for _ in range(2):                                  # twice: one encoded a second time is read all the same
        if not _ESCAPED.search(text):
            break
        text = _as_written(_decoded(text))
    text = _UNSEEN.sub(" ", _without_comments(text).lower())
    # Many short words in quotes, one after the other, only stand there to hide what comes after them.
    return _HIDING_QUOTES.sub("", _NEW_LINES.sub("\n", text))


def calls_home(text: str) -> bool:
    """Whether a text, as the log holds it, has an address in it that an attack tool waits to be called back at."""
    text = as_sent(text)
    for _ in range(3):                                  # as it is, and encoded once or twice
        if _CALL_HOME.search(text):
            return True
        if "%" not in text:
            return False
        text = _decoded(text)
    return False


def without_code(page: str) -> str:
    """A page to show: one that holds such an address is not, as its code and its server are the attacker's."""
    return WITH_A_CODE if calls_home(page) else page


# ------------------------------------------------------------------ what a text shows

_LETTERLESS = re.compile(r"[\W\d_]+")
_A_NAME = re.compile(r"[\w.[\]~-]{0,200}", re.ASCII)
_ORDINARY_NAME = re.compile(r"[\w.[\]$:@/-]{0,200}")
_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
_JOINS = re.compile(r"[\s-]+")
_SHOWN_NAME = re.compile(r"[A-Za-z_][A-Za-z_.\[\]-]{0,31}")
_ADDRESS = re.compile(r"(?:https?(?::|%(?:25)?3a)|/|%(?:25)?2f)", re.I)
_ADDRESS_READ = re.compile(r"(?:https?:/)?/", re.I)
_WHOLE_ADDRESS = re.compile(r"https?://[\w.-]{1,253}(?::\d{1,5})?(?:[/?#]|$)", re.I | re.ASCII)
_BEGINS_A_TRICK = re.compile(r"['\"`;|&$(){}<>\\=]|\.\.[/\\]")
_A_SIGN = re.compile(r"['\"`;|&$(){}<>\\=]")
_APOSTROPHE = re.compile(r"(?<=[^\W\d_])['\u2019](?=[^\W\d_])")
_A_PHRASE = re.compile(r'\s*"[^\W\d_][^"]*"\s*')
_AFTER = re.compile(r"--|>")
_ORDINARY_PATH = re.compile(r"[a-z0-9._~/-]*")


def _in_text(text: str, patterns: Patterns) -> set[str]:
    kinds: set[str] = set()
    patterns.meter[0] += len(text)
    for kind, pattern in patterns.in_text:
        if kind not in kinds and pattern.search(text):
            kinds.add(kind)
    return kinds


def _words(text: str) -> list[str]:
    return [word for word in _LETTERLESS.split(text) if len(word) > 1]


def _all_it_says(value: str, patterns: Patterns) -> bool:
    """Whether a text is short, on one line, and has no sentence in it. Whoever asks about a trick says more."""
    text = value.strip()
    lines = [line for line in text.split("\n") if len(line.split()) >= 3]
    sentence = " " in text and sum(w in patterns.words for w in _LETTERLESS.split(text.lower())) >= A_SENTENCE
    return len(text) <= LONGEST_TRICK and len(lines) <= 2 and not sentence


def _tells_of_it(text: str) -> bool:
    """Whether somebody tells of a trick in words of their own, such as "Login: ' OR 1=1 gets in", or looks for a
    phrase in quotes. What is meant to work begins at once, or ends the word that stands before it."""
    plain = _APOSTROPHE.sub("", text)
    before = _A_SIGN.split(plain, maxsplit=1)[0]
    after = _AFTER.split(plain)[-1]
    return bool(_A_PHRASE.fullmatch(text)
                or (len(before) < len(plain) and before[-1:].isspace() and _words(before))
                or (len(after) < len(plain) and not _A_SIGN.search(after) and len(_words(after)) >= WORDS_AFTER))


def _in_words(text: str, patterns: Patterns) -> set[str]:
    """What shows in a text people write as they like, such as a search. People look for "/etc/hosts" and ask "How to
    read /etc/passwd?": it counts only where a trick begins at once and is all there is."""
    if not patterns.hook.search(text) and "%" not in text:
        return set()
    before = _BEGINS_A_TRICK.split(text, maxsplit=1)[0]
    if not (len(before) < len(text) or ".." in text) or len(_words(before)) > MOST_BEFORE \
            or not _all_it_says(text, patterns):
        return set()
    said = _readable(text)
    way_out = ("../" in said or "..\\" in said) and not re.search(r"[\s'\"`]", said.strip())
    return {kind for kind in _in_text(said, patterns)
            if (kind in patterns.in_texts and not (kind == "injection" and _tells_of_it(text)))
            or (kind == "traversal" and way_out)}


def _plain_name(name: str) -> str:
    """The name of one of many, as a form writes it: `filter[price]` is a filter."""
    at = name.find("[", 1)
    return (name if at < 0 else name[:at]).strip()


def _one_of(name: str, names: frozenset[str]) -> bool:
    """Whether a name is one of a list, or ends in one of them as a word of its own."""
    ruled = _JOINS.sub("_", _CAMEL.sub(r"\1_\2", name[:100])).lower()
    return ruled in names or ruled.rsplit("_", 1)[-1] in names


def _parted(text: str) -> tuple[str, str]:
    name, equals, value = text.partition("=")
    if equals:
        return _readable(name), value
    return _readable(text), "" if _A_NAME.fullmatch(text) else text


def _address_in(name: str, raw: str, patterns: Patterns) -> tuple[str, list[str]] | None:
    """An address that stands in a field, taken apart as its own site would: what is none of its fields, and those."""
    if not _ADDRESS.match(raw):
        return None
    text = raw
    for _ in range(2):
        if _ADDRESS_READ.match(text):
            break
        text = _decoded(text)
    asks = text.find("?")
    if asks < 0 or not (_WHOLE_ADDRESS.match(text)
                        or (text.startswith("/") and _one_of(_plain_name(name), patterns.places))):
        return None
    query, *after = text[asks + 1:].split("#")
    fields = query.split("&")
    return " ".join([text[:asks], *after, *fields[MAX_FIELDS:]]), fields[:MAX_FIELDS]


def _in_field(name: str, raw: str, patterns: Patterns, inside: int = 0) -> set[str]:
    if patterns.plain.search(raw):
        return set()
    called = _plain_name(name)
    free = called in patterns.free_text
    address = _address_in(name, raw, patterns) if inside < MAX_NESTED else None
    kinds: set[str] = set()
    if address is not None:
        itself, fields = address
        for one in fields:
            kinds |= _in_field(*_parted(one), patterns, inside + 1)
        kinds |= _in_text(_readable(itself), patterns)
        # Each field of an address goes by its own name. Where a number belongs there is no address: read both ways.
        if not free and not _one_of(called, patterns.narrow):
            return kinds
    value = _readable(raw)
    if free:
        # What stands in a search is somebody's own words, whatever else is in it.
        return _in_words(value, patterns) if _in_text(value, patterns) else set()
    return kinds | _in_text(value, patterns)


def _told(one: str, patterns: Patterns) -> bool:
    """Whether a field is a sentence somebody writes or looks for: it may tell of a file's name."""
    name, value = _parted(one)
    return _plain_name(name) in patterns.free_text and bool(re.search(r"[\s'\"`]", _readable(value).strip()))


def _stays_inside(path: str) -> bool:
    """Whether every `..` in a path, plainly written, still leaves it inside the site: a server reads it as a page."""
    if any(letter in path for letter in "%\\;"):
        return False
    depth = 0
    for part in path.split("/"):
        depth += -1 if part == ".." else part not in ("", ".")
        if depth < 0:
            return False
    return True


def inspect(target: str) -> Shown:
    """What the target of one request, as an access log holds it, shows of an attack."""
    path, _, query = as_sent(target).partition("?")
    path, query = path.split("#", 1)[0], query.split("#", 1)[0]
    lower = path.lower()
    patterns = load()
    if not query and _ORDINARY_PATH.fullmatch(lower) and not patterns.climb_in_path.search(lower):
        return NOTHING
    patterns = replace(patterns, meter=[0])
    in_path: set[str] = set()
    if patterns.climb_in_path.search(lower) and not _stays_inside(lower):
        in_path.add("traversal")
    if not _ORDINARY_PATH.fullmatch(lower):
        if patterns.line_in_path.search(lower):
            in_path.add("header-split")
        # A site reads each part by itself: what stands before one hides nothing in it.
        for part in {path, *path.split("/", MAX_FIELDS)}:
            if len(part) > 2:
                in_path |= _in_text(_readable(part), patterns)
    if not query:
        return Shown(frozenset(in_path), bool(in_path), (), patterns.meter[0])
    fields = list(dict.fromkeys(query.split("&")))
    kinds, parameters = set(in_path), {}
    if patterns.climb_in_query.search(query.lower()) and patterns.climb_in_query.search(
            "&".join(one for one in fields if not _told(one, patterns)).lower()):
        kinds.add("traversal")
    if len(fields) > MAX_FIELDS:
        kinds |= _in_text(_readable(" ".join(fields[MAX_FIELDS:])), patterns)
    for one in fields[:MAX_FIELDS]:
        name, raw = _parted(one)
        found = _in_field(name, raw, patterns)
        if patterns.pollution.search(name):
            found = found | {"pollution"}
        if not _ORDINARY_NAME.fullmatch(name) and _all_it_says(name, patterns):
            found = found | (_in_text(_readable(name), patterns) & patterns.in_texts)
        if found:
            kinds |= found
            # A name can hold anything too, a value included: only a plain word is shown.
            plain = "pollution" not in found and _SHOWN_NAME.fullmatch(name) is not None
            parameters[name if plain else "(other)"] = None
    return Shown(frozenset(kinds), bool(in_path), tuple(parameters)[:5], patterns.meter[0])
