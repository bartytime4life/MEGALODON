"""Public security lists for INTEL: the Linux incident atlas and its news. Off until chosen.

The addresses, parsers and refusals are the reviewed ones the Linux HUD uses. Only fixed
publisher pages are read. Nothing about this PC is sent, beyond the ordinary web request.
"""
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
from threading import Event, Lock, Thread
import time
import urllib.error

from megalodon import news
from megalodon.dashboard_intelligence import INTEL_SOURCES
from megalodon.execution_boundary import require_effects_allowed
from megalodon.incident_atlas import IncidentAtlas
from megalodon.knowledge_sources import _fetch, license_identity

from .protection import POWERSHELL
from .startup import QUIET

EVERY = 6 * 3600
RETRY = 3600
ORDER = ("kev", *news.FEEDS)
NAMES = dict(kev="CISA KEV", **{key: feed["publisher"] for key, feed in news.FEEDS.items()})
SAVED = "megalodon-windows-news-v1"
# OpenSSL: a self-signed certificate in the chain, and an issuer that was not found.
UNKNOWN_ROOT = (19, 20)
# Windows adds a trusted root the first time its own connection needs one. Python only reads
# the roots that are already there. This asks for the page's headers and keeps nothing.
MEET_PUBLISHER = """
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ask = [Net.HttpWebRequest]::Create($env:MEGALODON_PUBLISHER)
$ask.Method = 'HEAD'
$ask.Proxy = $null
$ask.AllowAutoRedirect = $false
$ask.UserAgent = 'MEGALODON-public-reference/1'
$ask.Timeout = 15000
$ask.GetResponse().Close()
"""


def meet(url):
    """Let Windows check a publisher's certificate, so it can add a root that it trusts."""
    subprocess.run([str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command", MEET_PUBLISHER],
                   env=dict(os.environ, MEGALODON_PUBLISHER=url), timeout=30, check=False, **QUIET)


def download(url, limit, etag=None, *, stop=None):
    """The reviewed download, in this process: its Linux worker sets limits Windows lacks."""
    require_effects_allowed()
    try:
        return _fetch(url, limit, etag, stop=stop)
    except urllib.error.URLError as error:
        reason = error.reason
        if (sys.platform != "win32" or not isinstance(reason, ssl.SSLCertVerificationError)
                or reason.verify_code not in UNKNOWN_ROOT or (stop and stop.is_set())):
            raise
    # Once more, with the same full check. A certificate Windows refuses is refused here too.
    try:
        meet(url)
    except (OSError, subprocess.SubprocessError):
        pass
    return _fetch(url, limit, etag, stop=stop)


def read(path, maximum):
    with Path(path).open("rb") as stream:
        raw = stream.read(maximum + 1)
    if len(raw) > maximum:
        raise ValueError("Saved list is too large")
    return raw


def write(path, raw):
    path = Path(path)
    part = path.with_name(f"{path.name}.{secrets.token_hex(4)}.part")
    try:
        part.write_bytes(raw)
        os.replace(part, path)
    finally:
        part.unlink(missing_ok=True)


class Incidents(IncidentAtlas):
    """The Linux atlas. Only where its files live differs."""

    @staticmethod
    def _folder(home):
        home.mkdir(exist_ok=True)
        return home

    _read = staticmethod(read)
    _write = staticmethod(write)

    def __init__(self, folder, **options):
        folder = Path(folder)
        try:
            super().__init__(folder, **options)
        except (OSError, ValueError, AttributeError, TypeError, KeyError):
            # A damaged settings file means off, never a window that cannot open.
            (folder / "state.json").unlink(missing_ok=True)
            super().__init__(folder, **options)

    def _due(self, manual):
        due = super()._due(manual)
        if manual:    # A failed download may be tried again by hand after a minute.
            now = self.clock()
            due += [key for key, item in self.state["sources"].items()
                    if key not in due and item["error"] and now - item["checked_at"] >= 60]
        return due

    def close(self):
        self.stop.set()
        for thread in (self.thread, self.worker):
            if thread:
                thread.join(2)


class News:
    """Headlines from CISA KEV, NCSC UK and CERT-EU. Each publisher succeeds or fails alone."""

    def __init__(self, folder, *, clock=time.time, downloader=download):
        self.path = Path(folder) / "news.json"
        self.clock, self.downloader = clock, downloader
        self.lock, self.stop = Lock(), Event()
        self.enabled, self.attempt, self.worker, self.busy = False, 0, None, False
        self.sources = {key: self.empty() for key in ORDER}
        self.version = 0
        try:
            self.restore(json.loads(read(self.path, 1024 ** 2)))
        except (OSError, ValueError, AttributeError, KeyError, TypeError, RecursionError):
            pass    # Missing or damaged. The next check rebuilds it.

    @staticmethod
    def empty():
        return dict(fetched=0, failed=False, total=0, edition="", rows=[])

    def restore(self, saved):
        if saved["schema"] != SAVED or type(saved["enabled"]) is not bool or type(saved["attempt"]) is not int:
            raise ValueError("Unknown news file")
        sources = {}
        for key in ORDER:
            item = saved["sources"][key]
            if (type(item["fetched"]) is not int or type(item["failed"]) is not bool or type(item["total"]) is not int
                    or type(item["edition"]) is not str or len(item["edition"]) > 64 or len(item["rows"]) > news.MAX_ITEMS):
                raise ValueError("Unknown news file")
            # Rebuild every row, so a changed file cannot choose a link.
            rows = [news._headline(r["id"], r["day"], r["title"], r["vendors"][0], r["products"][0]) if key == "kev"
                    else news._feed_row(key, r["title"], r["url"], r["day"], r["cves"]) for r in item["rows"]]
            sources[key] = dict(fetched=item["fetched"], failed=item["failed"], total=item["total"],
                                edition=item["edition"], rows=rows)
        self.enabled, self.attempt, self.sources = saved["enabled"], saved["attempt"], sources

    def save(self):
        write(self.path, json.dumps(dict(schema=SAVED, enabled=self.enabled, attempt=self.attempt,
                                         sources=self.sources)).encode())

    def turn(self, on):
        with self.lock:
            self.enabled = on
            self.version += 1
            self.save()

    def check(self, manual=False):
        """Start one check, unless one is running or the last was too recent."""
        with self.lock:
            now = int(self.clock())
            failed = any(item["failed"] or not item["fetched"] for item in self.sources.values())
            wait = 60 if manual and failed else news.MINIMUM if manual else RETRY if failed else EVERY
            if self.busy or self.stop.is_set() or 0 <= now - self.attempt < wait:
                return False
            # Written down first, so a crash or restart cannot hammer a publisher.
            self.attempt, self.busy = now, True
            self.version += 1
            try:
                self.save()
                self.worker = Thread(target=self.update, name="megalodon-news", daemon=True)
                self.worker.start()
            except (OSError, RuntimeError):
                self.busy = False
                raise ValueError("The news check could not start.") from None
            return True

    def fetch(self, key):
        policy = news.CATALOG[key]
        if key != "kev":
            raw, _ = self.downloader(policy["url"], policy["cap"], None, stop=self.stop)
            rows = news.parse_feed(key, raw)["rows"]
            return dict(total=len(rows), edition="", rows=rows)
        terms, _ = self.downloader(policy["terms"], 256 * 1024, None, stop=self.stop)
        if license_identity("kev", terms) != kev_license():
            raise ValueError("The license changed and needs a review")
        raw, _ = self.downloader(policy["url"], policy["cap"], None, stop=self.stop)
        return news.parse_kev(raw)

    def update(self):
        try:
            for key in ORDER:
                try:
                    found = self.fetch(key)
                except Exception:
                    found = None    # Never keep or show a publisher's own error text.
                if self.stop.is_set():
                    return
                with self.lock:
                    if found is None:
                        self.sources[key] = dict(self.sources[key], failed=True)
                    else:
                        self.sources[key] = dict(found, fetched=int(self.clock()), failed=False)
                    self.version += 1
        finally:
            with self.lock:
                self.busy = False
                self.version += 1
                try:
                    if not self.stop.is_set():
                        self.save()
                except OSError:
                    pass

    def snapshot(self):
        with self.lock:
            rows = [dict(day=r["day"], title=r["title"], url=r["url"], cves=r["cves"], source=key,
                         about=" · ".join(r["vendors"] + r["products"]) if key == "kev" else "")
                    for key in ORDER for r in self.sources[key]["rows"]]
            rows.sort(key=lambda r: r["day"], reverse=True)
            return dict(rows=rows, sources=[
                dict(id=key, name=NAMES[key], fetched=item["fetched"], failed=item["failed"], count=len(item["rows"]),
                     total=item["total"], edition=item["edition"], terms=news.CATALOG[key]["terms"],
                     notice="CISA Known Exploited Vulnerabilities, CC0 1.0." if key == "kev" else news.FEEDS[key]["notice"])
                for key, item in self.sources.items()])

    def close(self):
        self.stop.set()
        if self.worker:
            self.worker.join(2)


def kev_license():
    from importlib.resources import files
    pack = files("megalodon.reference").joinpath("security-v1/starter.json").read_bytes()
    return json.loads(pack)["sources"]["kev"]["license_sha256"]


class Feeds:
    """One switch for the map and the news."""

    def __init__(self, folder, *, clock=time.time, downloader=download):
        folder = Path(folder)
        folder.mkdir(exist_ok=True)
        self.incidents = Incidents(folder / "incidents", clock=clock, downloader=downloader)
        self.news = News(folder, clock=clock, downloader=downloader)

    def start(self):
        self.incidents.start()

    def poll(self):
        if self.news.enabled:
            self.news.check()

    def on(self):
        require_effects_allowed()
        self.news.turn(True)
        self.incidents.action({"action": "configure", "enabled": True})
        self.news.check(manual=True)
        self.incidents.action({"action": "update"})
        return "Getting the world map and security news. This usually takes under a minute."

    def off(self):
        self.news.turn(False)
        self.incidents.action({"action": "configure", "enabled": False})
        return "Automatic updates are off. What was already saved stays on this PC."

    def check(self):
        require_effects_allowed()
        started = self.news.check(manual=True)
        before = self.incidents.busy
        self.incidents.action({"action": "update"})
        if started or before or self.incidents.busy:
            return "Checking the publishers now."
        return "Everything was checked a short while ago. Publishers ask apps to wait about 30 minutes."

    def summary(self):
        """Small enough to travel with every reading. The page asks for the rows when this changes."""
        with self.incidents.lock:
            rows = {key: len(value) for key, value in self.incidents.rows.items()}
            errors = [key for key, item in self.incidents.state["sources"].items() if item["error"]]
            on = self.incidents.state["enabled"] or self.news.enabled
            busy = self.incidents.busy or self.news.busy
        return dict(on=on, busy=busy, version=self.news.version, incidents=sum(rows.values()),
                    failed=errors + [key for key, item in self.news.sources.items() if item["failed"]])

    def close(self):
        self.news.stop.set()
        self.incidents.close()
        self.news.close()


def sites():
    """The same list of security websites as INTEL on Linux."""
    return [dict(topic=topic, name=name, url=url) for topic, name, url in INTEL_SOURCES]
