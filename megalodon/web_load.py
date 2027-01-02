"""What a web server's access log shows about load and about work shared between many addresses.

`web_review` judges one address at a time. This part, which it feeds every request, looks at how much is asked of the
site and at how many networks do the same thing at once:

``WEB_REQUEST_FLOOD``          MEDIUM  far more pages in ten seconds than this log's own normal, from one address or many;
                                       LOW from many that also load the pages' images and styles, as visitors do
``WEB_UNFINISHED_REQUESTS``    MEDIUM  many requests that were never finished (408), from one address or many
``WEB_SHARED_SCAN``            MEDIUM  many networks each ask for missing pages, and get nothing else
``WEB_SHARED_LOGIN_GUESSING``  MEDIUM  many networks are each refused a sign-in, and hardly any network is let in
``WEB_BULK_DOWNLOAD``          LOW     one address took 1 GiB of 50 pages within an hour; MEDIUM from 10 GiB of 100
``WEB_UPLOAD_SCRIPT_ANSWERED`` HIGH    a script inside a folder for uploads answered: somebody's upload may be running

Tried with nginx 1.24.0 and Apache 2.4.58 on December 27, 2026: both log 408 for a client that starts a request and
stalls in its headers or its body, once their own timeout has passed, and 400 for one that hangs up in the middle.
A connection on which nothing was sent is logged by neither, and Apache logs one that stalls in the request line as
``"-" 408``, as a browser's spare connection can be, which is not counted here.

An access log cannot tell a flood from a page that became popular. Every finding of many addresses says what else it
can be, none names an address, and nothing is blocked for one.
"""
from __future__ import annotations

from collections import Counter, OrderedDict, deque
from datetime import datetime, timedelta
import hashlib
import os
from statistics import median
from typing import Any, Callable, Hashable

from .web_attack import without_code
from .webroot_watch import UPLOAD_FOLDERS

FLOOD_RULE = "WEB_REQUEST_FLOOD"
UNFINISHED_RULE = "WEB_UNFINISHED_REQUESTS"
SHARED_SCAN_RULE = "WEB_SHARED_SCAN"
SHARED_LOGIN_RULE = "WEB_SHARED_LOGIN_GUESSING"
BULK_RULE = "WEB_BULK_DOWNLOAD"
UPLOAD_RULE = "WEB_UPLOAD_SCRIPT_ANSWERED"
RULES = (FLOOD_RULE, UNFINISHED_RULE, SHARED_SCAN_RULE, SHARED_LOGIN_RULE, BULK_RULE, UPLOAD_RULE)
MANY = "many networks"              # the subject of a finding about no one address
ATTACK = {FLOOD_RULE: ["T1499.002"], UNFINISHED_RULE: ["T1499.002"], SHARED_SCAN_RULE: ["T1595.003"],
          SHARED_LOGIN_RULE: ["T1110"], BULK_RULE: ["T1213"], UPLOAD_RULE: ["T1505.003"]}

SLICE = 10                          # seconds in which requests are counted
KEPT_SLICES = 360                   # an hour of them is this log's normal
LEAST_SLICES = 30                   # less than five minutes of log says nothing about what is normal
TIMES_NORMAL = 10
FLOOD_NETWORKS = 20                 # networks a flood is shared by; from fewer it is a few busy addresses
# Images and styles are cheap to serve. Pages alone are counted, unless there are this many times as many requests.
PARTS = 10
MAX_ADDRESSES = 8192                # addresses, or networks, kept in each table
MAX_VALUES = 8                      # pages kept for one network
MANY_PAGES = 40                     # different missing pages of a shared scan: one dead link many follow is one page
TIMES_LET_IN = 3
DOWNLOAD_SECONDS = 3600
DOWNLOADS = ((10 * 1024 ** 3, 100, "MEDIUM"), (1024 ** 3, 50, "LOW"))
# Folders that hold what people sent and nothing else. The other upload folders of `webroot_watch` (images, media,
# files, cache...) hold programs of the site's own too, such as one that shrinks pictures: LOW.
SENT_FOLDERS = UPLOAD_FOLDERS & {"upload", "uploads", "attachments", "avatars", "tmp", "temp"}
# Scripts a web server runs. Others (.py, .sh, .rb) are as often files that people share.
RUN = frozenset({".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".php8", ".pht", ".phar", ".jsp", ".jspx",
                 ".asp", ".aspx", ".ashx", ".asmx", ".cfm", ".cgi", ".pl"})
IN_USE = 3                          # networks of ordinary visitors served a script: the site's own


def upload_script(page: str) -> tuple[str, bool] | None:
    """The script inside an upload folder a page is, up to the script's name, and whether the folder holds uploads
    alone; None for any other page."""
    parts = page.split("/")
    for index, part in enumerate(parts):
        if os.path.splitext(part)[1] in RUN:
            folders = UPLOAD_FOLDERS.intersection(parts[:index])
            return ("/".join(parts[:index + 1]), bool(folders & SENT_FOLDERS)) if folders else None
    return None


class _Networks:
    """The networks that did one thing within a window, longest ago first, each with the last few values it did it
    with, and how many networks hold each value. Every value ages by itself, however busy its network stays."""

    def __init__(self) -> None:
        self.seen: OrderedDict[bytes, OrderedDict[Hashable, None]] = OrderedDict()
        self.values: Counter[Hashable] = Counter()
        self.times: OrderedDict[tuple[bytes, Hashable], datetime] = OrderedDict()

    def add(self, network: bytes, value: Hashable, when: datetime, window: int) -> None:
        values = self.seen.setdefault(network, OrderedDict())
        if value not in values:
            values[value] = None
            self.values[value] += 1
        values.move_to_end(value)
        self.seen.move_to_end(network)
        self.times[network, value] = when
        self.times.move_to_end((network, value))
        if len(values) > MAX_VALUES:
            self._less(network, next(iter(values)))
        self.within(when, window)
        while len(self.seen) > MAX_ADDRESSES:
            self.drop(next(iter(self.seen)))

    def drop(self, network: bytes) -> None:
        for value in list(self.seen.get(network, ())):
            self._less(network, value)

    def within(self, when: datetime, window: int) -> int:
        cutoff = when - timedelta(seconds=window)
        while self.times:
            (network, value), at = next(iter(self.times.items()))
            if at >= cutoff:
                break
            self._less(network, value)
        return len(self.seen)

    def _less(self, network: bytes, value: Hashable) -> None:
        del self.times[network, value]
        values = self.seen[network]
        del values[value]
        if not values:
            del self.seen[network]
        self.values[value] -= 1
        if self.values[value] <= 0:
            del self.values[value]


class _Rate:
    """How many times each address did one thing within the last window, counted in tenths of it. A tenth that is only
    partly inside counts whole, so the count is never too low and at most a tenth of a window too old."""

    TENTHS = 10

    def __init__(self) -> None:
        self.counts: OrderedDict[str, deque[list[int]]] = OrderedDict()     # [tenth, count], in order

    def add(self, address: str, when: datetime, window: int) -> None:
        now = int(when.timestamp() * self.TENTHS // window)
        tenths = self.counts.get(address)
        if tenths is None:
            tenths = self.counts[address] = deque(maxlen=self.TENTHS + 1)
        if tenths and now < tenths[-1][0] - self.TENTHS:
            tenths.clear()                              # a line with a wrong clock came before, or another file
        if tenths and now <= tenths[-1][0]:             # the same tenth, or a line that comes late
            tenths[-1][1] += 1
        else:
            tenths.append([now, 1])
        self.counts.move_to_end(address)
        if len(self.counts) > MAX_ADDRESSES:
            self.counts.popitem(last=False)

    def count(self, address: str, when: datetime, window: int) -> int:
        first = int((when.timestamp() - window) * self.TENTHS // window)
        return sum(count for tenth, count in self.counts.get(address, ()) if tenth >= first)


class Load:
    """Fed every request of a log, in its order. `held(key, when)` says whether a finding was made within the hour,
    `known(address)` gives the severity, words and evidence for an address on the owner's lists, `found` takes a
    finding, and `ordinary(network)` says whether a network's visitors read this site."""

    def __init__(self, settings: Any, *, held: Callable, known: Callable, found: Callable,
                 ordinary: Callable[[bytes], bool]) -> None:
        self.settings, self.held, self.known, self.found, self.ordinary = settings, held, known, found, ordinary
        # The present slice: its number, its pages, its requests, and those of each address and network in it.
        self.slice: int | None = None
        self.before: deque[int] = deque(maxlen=KEPT_SLICES)     # pages in each slice before it
        self._start()
        self.not_judged_at: datetime | None = None
        self.unfinished: OrderedDict[str, deque[datetime]] = OrderedDict()
        self.unfinished_all: deque[tuple[datetime, bytes]] = deque(maxlen=20 * settings.unfinished_requests)
        self.missing, self.refused, self.let_in = _Networks(), _Networks(), _Networks()
        self.readers = _Networks()                              # networks that were served anything
        self.finished = _Rate()                                 # requests of each address that were served
        # For each address since when it is counted, the bytes it took, and the pages, up to the most needed.
        self.taken: OrderedDict[str, list[Any]] = OrderedDict()
        self.front: deque[int] = deque(maxlen=8)                # how many bytes the front page was, the last times
        self.scripts: OrderedDict[str, set[bytes]] = OrderedDict()
        self.stats: Counter[str] = Counter()

    def _start(self) -> None:
        self.pages = self.requests = self.apart = self.all_apart = 0
        self.by_address: Counter[str] = Counter()
        self.all_by_address: Counter[str] = Counter()
        self.networks: set[bytes] = set()
        self.normal: float | None = None
        self.crowded: set[str] = set()

    # ------------------------------------------------------------------ how much is asked
    def _turn(self, when: datetime) -> None:
        now = int(when.timestamp()) // SLICE
        if self.slice is None:
            self.slice = now
        elif now > self.slice or now < self.slice - 6:
            # A line far back in time follows one with a wrong clock, or another file: what is normal starts anew.
            if now < self.slice:
                self.before.clear()
            else:
                self.before.append(self.pages)
                self.before.extend([0] * min(now - self.slice - 1, KEPT_SLICES))
            self.slice = now
            self._start()

    def _usual(self, when: datetime) -> float | None:
        """The pages this log usually holds in a slice, or None with too little of it before this one."""
        if len(self.before) < LEAST_SLICES:
            self.not_judged_at = when
            return None
        if self.normal is None:
            self.normal = median(self.before)
        return self.normal

    def count(self, when: datetime, address: str, network: bytes, part: bool, loopback: bool) -> None:
        """One request, whatever its answer: WEB_REQUEST_FLOOD. `part` is a file a browser fetches for a page."""
        self._turn(when)
        self.requests += 1
        self.pages += not part
        if len(self.networks) < MAX_ADDRESSES:
            self.networks.add(network)
        settings, alone = self.settings, False
        if not loopback and address not in self.crowded and (
                address in self.all_by_address or len(self.all_by_address) < MAX_ADDRESSES):
            self.all_by_address[address] += 1
            self.by_address[address] += not part
            pages, every = self.by_address[address], self.all_by_address[address]
            least = settings.flood_requests
            if pages >= least or every >= PARTS * least:
                usual = self._usual(when)
                least = max(least, TIMES_NORMAL * (usual or 0))
                alone = pages >= least or every >= PARTS * least
            if alone:
                # One very busy address is a finding of its own, and no part of what many do.
                self.crowded.add(address)
                self.apart += pages
                self.all_apart += every
        elif address in self.crowded:
            self.apart += not part
            self.all_apart += 1
        if alone:
            self._flood_of_one(when, address, pages, every)
        pages, every = self.pages - self.apart, self.requests - self.all_apart
        if (pages >= settings.shared_flood_requests or every >= PARTS * settings.shared_flood_requests) \
                and len(self.networks) >= FLOOD_NETWORKS:
            self._flood_of_many(when, pages, every)

    def _flood_of_one(self, when: datetime, address: str, pages: int, every: int) -> None:
        usual = self._usual(when)
        if usual is None or self.held((address, FLOOD_RULE), when):
            return
        severity, words, evidence = self.known(address)
        self._report(FLOOD_RULE, severity, when, address,
                     f"{address} sent {every} requests within {SLICE} s, {pages} of them for pages, where this log "
                     f"usually holds {usual:g} pages in all: a flood, or a program that asks far too often.{words}",
                     {"source": address, "requests": every, "pages": pages, "usual_pages": usual,
                      "threshold": self.settings.flood_requests, "window_seconds": SLICE, **evidence}, "flood")

    def _flood_of_many(self, when: datetime, pages: int, every: int) -> None:
        usual = self._usual(when)
        parts = every - pages
        if usual is None or max(pages, every / PARTS) < TIMES_NORMAL * usual:
            return
        # Browsers load a page's images and styles; most tools that flood ask for the page alone.
        visitors = 2 * parts >= pages
        if self.held((MANY, f"{FLOOD_RULE}:{'visitors' if visitors else 'pages'}"), when):
            return
        self._report(FLOOD_RULE, "LOW" if visitors else "MEDIUM", when, MANY,
                     f"{len(self.networks)} networks sent {every} requests within {SLICE} s, {pages} of them "
                     f"for pages, where this log usually holds {usual:g}: " +
                     ("they load images and styles too, as visitors do, so a page that became popular is likely."
                      if visitors else "a flood shared between many addresses, or a page that became popular on a site "
                                       "that keeps its images elsewhere."),
                     {"networks": len(self.networks), "requests": every, "pages": pages, "parts": parts,
                      "usual_pages": usual, "threshold": self.settings.shared_flood_requests, "window_seconds": SLICE,
                      "like_visitors": visitors}, f"flood{':visitors' if visitors else ''}")

    # ------------------------------------------------------------------ how it was answered
    def answered(self, when: datetime, address: str, network: bytes, page: str, status: int, size: int | None,
                 part: bool, digest: int) -> None:
        """One answered request of an address that is not this machine's own."""
        served = 200 <= status < 300 or status == 304
        if served:
            # It reads the site: a visitor, whatever else it asked for or will ask for within the window.
            self.missing.drop(network)
            self.readers.add(network, None, when, self.settings.window_seconds)
            self.finished.add(address, when, self.settings.window_seconds)
            if page == "/" and size:
                self.front.append(size)
            if not part:
                script = upload_script(page)
                if script is not None:
                    self._upload_script(when, address, network, *script, status, size)
            if size:
                self._took(when, address, digest, size)
        elif status == 408:
            self._unfinished(when, address, network)
        elif status in (404, 410) and self.known(address)[0] != "LOW":
            self._shared_scan(when, network, digest)

    def _unfinished(self, when: datetime, address: str, network: bytes) -> None:
        settings = self.settings
        self.stats["unfinished"] += 1
        cutoff = when - timedelta(seconds=settings.window_seconds)
        times = self.unfinished.setdefault(address, deque(maxlen=4 * settings.unfinished_requests))
        self.unfinished.move_to_end(address)
        if len(self.unfinished) > MAX_ADDRESSES:
            self.unfinished.popitem(last=False)
        times.append(when)
        while times[0] < cutoff:
            times.popleft()
        if len(times) >= settings.unfinished_requests \
                and len(times) >= TIMES_LET_IN * self.finished.count(address, when, settings.window_seconds):
            if not self.held((address, UNFINISHED_RULE), when):
                self._report(UNFINISHED_RULE, "MEDIUM", when, address,
                             f"{address} began {len(times)} requests within {settings.window_seconds} s that it "
                             f"never finished: holding connections open to use the server up, or a very bad line.",
                             {"source": address, "unfinished": len(times), "threshold": settings.unfinished_requests,
                              "window_seconds": settings.window_seconds}, "unfinished")
            return
        everyone = self.unfinished_all
        everyone.append((when, network))
        while everyone[0][0] < cutoff:
            everyone.popleft()
        # Phones on a bad line leave a few requests unfinished. Only a good share of all that is asked counts.
        asked = self.pages + sum(list(self.before)[-(settings.window_seconds // SLICE):])
        if len(everyone) < 4 * settings.unfinished_requests or 4 * len(everyone) < asked \
                or len(everyone) % 10:      # the networks are counted again at every tenth
            return
        networks = len({who for _, who in everyone})
        if networks < FLOOD_NETWORKS or self.held((MANY, UNFINISHED_RULE), when):
            return
        self._report(UNFINISHED_RULE, "MEDIUM", when, MANY,
                     f"{networks} networks left {len(everyone)} requests unfinished within {settings.window_seconds} s: "
                     f"many addresses holding connections open together, or trouble on the way to this site.",
                     {"networks": networks, "unfinished": len(everyone),
                      "threshold": 4 * settings.unfinished_requests, "window_seconds": settings.window_seconds},
                     "unfinished")

    def _shared_scan(self, when: datetime, network: bytes, digest: int) -> None:
        settings = self.settings
        self.readers.within(when, settings.window_seconds)
        if network in self.readers.seen:
            return
        self.missing.add(network, digest, when, settings.window_seconds)
        networks, pages = len(self.missing.seen), len(self.missing.values)
        if networks < settings.shared_networks or pages < MANY_PAGES or self.held((MANY, SHARED_SCAN_RULE), when):
            return
        self._report(SHARED_SCAN_RULE, "MEDIUM", when, MANY,
                     f"{networks} networks asked for {pages} different pages that are not there within "
                     f"{settings.window_seconds} s, and were served nothing: one scan shared between many addresses, or "
                     f"visitors following old links after the site was changed.",
                     {"networks": networks, "distinct_paths": pages, "threshold": settings.shared_networks,
                      "pages_threshold": MANY_PAGES, "window_seconds": settings.window_seconds}, "scan")

    def signed_in(self, when: datetime, network: bytes, refused: bool) -> None:
        """One sign-in, refused or let through: WEB_SHARED_LOGIN_GUESSING."""
        settings = self.settings
        if not refused:
            self.refused.drop(network)          # a person who mistyped, and then got in
            self.let_in.add(network, None, when, settings.window_seconds)
            return
        let_in = self.let_in.within(when, settings.window_seconds)
        if network in self.let_in.seen:
            return
        self.refused.add(network, None, when, settings.window_seconds)
        networks = len(self.refused.seen)
        if networks < max(settings.shared_networks, TIMES_LET_IN * let_in) or self.held((MANY, SHARED_LOGIN_RULE), when):
            return
        self._report(SHARED_LOGIN_RULE, "MEDIUM", when, MANY,
                     f"{networks} networks were refused a sign-in within {settings.window_seconds} s and {let_in} were "
                     f"let in: passwords guessed from many addresses, or signing in is broken for everybody.",
                     {"networks": networks, "networks_let_in": let_in, "threshold": settings.shared_networks,
                      "window_seconds": settings.window_seconds}, "sign-ins")

    def _took(self, when: datetime, address: str, digest: int, size: int) -> None:
        """WEB_BULK_DOWNLOAD: an hour of what one address took, from the first request in it."""
        state = self.taken.get(address)
        if state is None or when - state[0] > timedelta(seconds=DOWNLOAD_SECONDS):
            state = self.taken[address] = [when, 0, set(), None]
        self.taken.move_to_end(address)
        if len(self.taken) > MAX_ADDRESSES:
            self.taken.popitem(last=False)
        state[1] += size
        if len(state[2]) < DOWNLOADS[0][1]:
            state[2].add(digest)
        if state[1] < DOWNLOADS[-1][0]:
            return
        reached = [(least, severity) for least, pages, severity in DOWNLOADS
                   if state[1] >= least and len(state[2]) >= pages]
        if not reached:
            return
        least, severity = reached[0]
        if state[3] in (severity, "MEDIUM") or self.held((address, f"{BULK_RULE}:{severity}"), when):
            return
        state[3] = severity
        from .threat_detector import is_internal
        listed, words, evidence = self.known(address)
        near = is_internal(address)
        self._report(BULK_RULE, "LOW" if near or listed == "LOW" else severity, when, address,
                     f"{address} took {state[1] / 1024 ** 3:.1f} GiB of this site within an hour, from {len(state[2])} "
                     f"or more pages: a copy of what it holds, or a new device of yours fetching its files.{words}",
                     {"source": address, "bytes": state[1], "pages_at_least": len(state[2]), "threshold": least,
                      "window_seconds": DOWNLOAD_SECONDS, "internal": near, **evidence},
                     f"download:{severity.lower()}")

    def _upload_script(self, when: datetime, address: str, network: bytes, script: str, sent: bool, status: int,
                       size: int | None) -> None:
        """WEB_UPLOAD_SCRIPT_ANSWERED. The log holds what was asked for, not whether such a file is there."""
        self.stats["upload_scripts"] += 1
        networks = self.scripts.setdefault(script, set())
        self.scripts.move_to_end(script)
        if len(self.scripts) > MAX_ADDRESSES:
            self.scripts.popitem(last=False)
        if len(networks) < 64:
            networks.add(network)
        # A site that answers every address with its front page answers a scanner's guesses with it too.
        front = size is not None and size in self.front
        in_use = sum(self.ordinary(other) for other in networks) >= IN_USE
        severity = "HIGH" if sent and not front and not in_use else "LOW"
        if self.held((script, f"{UPLOAD_RULE}:{severity}"), when):
            return
        why = ("; the answer is as long as the front page, so the site may answer every address alike" if front else
               "; ordinary visitors are served it too" if in_use else
               "" if sent else "; such a folder can hold a program of the site's own")
        shown = without_code(script)[:96]
        self._report(UPLOAD_RULE, severity, when, address,
                     f"{address} asked for {shown}, a script in a folder for uploads, and was answered {status}{why}. "
                     f"If you did not put it there, somebody's upload may be running: megalodon webroot check.",
                     {"source": address, "page": shown, "status": status, "like_front_page": front, "in_use": in_use},
                     f"upload-script:{severity.lower()}:{_digest(script)}")

    def _report(self, rule: str, severity: str, when: datetime, subject: str, message: str, evidence: dict[str, Any],
                identity: str) -> None:
        self.found({"rule_id": rule, "severity": severity, "observed_at": when.isoformat(),
                    "subject": subject, "message": message, "evidence": evidence, "attack": ATTACK[rule],
                    "identity": f"{subject}:{identity}"})

    def report(self) -> dict[str, Any]:
        settings = self.settings
        return {"flood_requests": settings.flood_requests, "shared_flood_requests": settings.shared_flood_requests,
                "unfinished_requests": settings.unfinished_requests, "shared_networks": settings.shared_networks,
                "requests_never_finished": self.stats["unfinished"],
                "upload_script_answers": self.stats["upload_scripts"],
                # Enough requests for a flood, with too little of the log before them to say what is normal.
                "last_flood_not_judged": None if self.not_judged_at is None else self.not_judged_at.isoformat()}


def _digest(script: str) -> str:
    """A script in a finding's identity: its name is the sender's words, and can be long."""
    return hashlib.sha256(script.encode("utf-8", "surrogatepass")).hexdigest()[:16]
