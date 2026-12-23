"""Optional approximate locations for the globe. Off until the operator turns it on.

Turning it on downloads the free monthly DB-IP City Lite file and asks one service
for this PC's public address. Addresses this PC talks to are looked up in the
downloaded file. They are never sent anywhere.
"""
from datetime import datetime, timezone
import gzip
from hashlib import sha256
from http.client import HTTPSConnection
from ipaddress import ip_address
import json
import mmap
import os
from pathlib import Path
import struct
import tempfile
from threading import Lock, Thread
import time

from megalodon.execution_boundary import require_effects_allowed
from megalodon.offline_locations import MAX_DATABASE_BYTES, OfflineLocations

MARKER = b"\xab\xcd\xefMaxMind.com"
AGENT = {"User-Agent": "MEGALODON-local-geography/1"}


class Metadata:
    def __init__(self, fields):
        self.database_type = fields["database_type"]
        self.build_epoch = fields["build_epoch"]
        self.node_count = fields["node_count"]
        self.record_size = fields["record_size"]
        self.ip_version = fields["ip_version"]
        if (type(self.database_type) is not str or type(self.build_epoch) is not int
                or type(self.node_count) is not int or not 0 < self.node_count < 2 ** 32
                or self.record_size not in (24, 28, 32) or self.ip_version not in (4, 6)):
            raise ValueError("Unexpected location database")


class Database:
    """Read-only MaxMind DB 2.0 reader. The desktop installs without dependencies."""

    def __init__(self, path):
        with Path(path).open("rb") as stream:
            self.data = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            found = self.data.rfind(MARKER, max(0, len(self.data) - 131072))
            if found < 0:
                raise ValueError("Not a location database")
            start = found + len(MARKER)
            fields, _ = self.decode(start, start)
            self.meta = Metadata(fields)
            self.node = self.meta.record_size // 4
            self.tree = self.meta.node_count * self.node
            self.base = self.tree + 16
            if self.base > found:
                raise ValueError("Incomplete location database")
            # IPv4 addresses live under ::/96 in an IPv6 tree.
            self.v4 = 0
            if self.meta.ip_version == 6:
                for _ in range(96):
                    if self.v4 < self.meta.node_count:
                        self.v4 = self.child(self.v4, 0)
        except (KeyError, IndexError, TypeError, ValueError, UnicodeError, RecursionError):
            self.data.close()
            raise ValueError("Location database could not be read") from None

    def metadata(self):
        return self.meta

    def close(self):
        self.data.close()

    def child(self, node, bit):
        raw = self.data[node * self.node:(node + 1) * self.node]
        if self.meta.record_size == 28:
            high = raw[3] >> 4 if bit == 0 else raw[3] & 15
            return high << 24 | int.from_bytes(raw[4 * bit:4 * bit + 3], "big")
        half = self.node // 2
        return int.from_bytes(raw[half * bit:half * (bit + 1)], "big")

    def get(self, text):
        address = ip_address(text)
        if address.version == 6 and self.meta.ip_version == 4:
            return None
        node = self.v4 if address.version == 4 else 0
        value = int(address)
        for shift in range(address.max_prefixlen - 1, -1, -1):
            if node >= self.meta.node_count:
                break
            node = self.child(node, value >> shift & 1)
        if node <= self.meta.node_count:
            return None
        try:
            return self.decode(self.tree + node - self.meta.node_count, self.base)[0]
        except (IndexError, TypeError, UnicodeError, RecursionError):
            raise ValueError("Damaged location record") from None

    def decode(self, at, base, depth=0):
        if depth > 32:
            raise ValueError("Location record too deep")
        data = self.data
        control = data[at]
        at += 1
        kind = control >> 5
        if kind == 1:
            width = (control >> 3 & 3) + 1
            low = control & 7
            target = int.from_bytes(data[at:at + width], "big")
            if width < 4:
                target += (low << 8 * width) + (0, 2048, 526336)[width - 1]
            return self.decode(base + target, base, depth + 1)[0], at + width
        if kind == 0:
            kind = data[at] + 7
            at += 1
        size = control & 31
        if size >= 29:
            extra = size - 28
            size = int.from_bytes(data[at:at + extra], "big") + (29, 285, 65821)[extra - 1]
            at += extra
        if kind == 7:
            result = {}
            for _ in range(size):
                key, at = self.decode(at, base, depth + 1)
                result[key], at = self.decode(at, base, depth + 1)
            return result, at
        if kind == 11:
            items = []
            for _ in range(size):
                item, at = self.decode(at, base, depth + 1)
                items.append(item)
            return items, at
        if kind == 14:
            return bool(size), at
        raw = data[at:at + size]
        if len(raw) != size:
            raise ValueError("Truncated location record")
        at += size
        if kind == 2:
            return raw.decode("utf-8"), at
        if kind in (5, 6, 9, 10):
            return int.from_bytes(raw, "big"), at
        if kind == 8:
            return int.from_bytes(raw, "big", signed=size == 4), at
        if kind in (3, 15):
            return struct.unpack(">d" if kind == 3 else ">f", raw)[0], at
        return raw, at


def fetch(host, path, limit, timeout=20):
    connection = HTTPSConnection(host, timeout=timeout)
    try:
        connection.request("GET", path, headers=AGENT)
        response = connection.getresponse()
        size = response.getheader("Content-Length")
        if response.status != 200 or (size and int(size) > limit):
            raise ValueError("Unexpected download response")
        yield response
    finally:
        connection.close()


class MapLocations:
    """Own the saved file, the public exit marker and one background refresh."""

    def __init__(self, folder):
        self.folder = Path(folder)
        self.path = self.folder / "dbip-city-lite.mmdb"
        self.choice = self.folder / "enabled.json"
        self.lock = Lock()
        self.reader = None
        self.month = ""
        self.cache = {}
        self.anchor = None
        self.job = None
        self.closed = False
        self.status, self.message = "off", ""
        if self.choice.is_file() and self.path.is_file():
            try:
                self.load(self.path)
                self.status = "ready"
            except (OSError, ValueError):
                self.status, self.message = "failed", "The saved location file could not be read. Try again."

    def load(self, path):
        database = Database(path)
        try:
            if database.meta.database_type != "DBIP-City-Lite":
                raise ValueError("Unexpected location database")
            month = datetime.fromtimestamp(database.meta.build_epoch, timezone.utc).strftime("%Y-%m")
        except (ValueError, OverflowError, OSError):
            database.close()
            raise ValueError("Unexpected location database") from None
        with self.lock:
            if self.reader:
                self.reader.close()
            self.reader, self.month = OfflineLocations(database), month
            self.cache.clear()

    def detail(self, text):
        with self.lock:
            if self.reader is None:
                return None
            if text not in self.cache:
                if len(self.cache) >= 4096:
                    self.cache.clear()
                self.cache[text] = self.reader.detail(text)
            return self.cache[text]

    def snapshot(self):
        return dict(status=self.status, message=self.message, month=self.month, anchor=self.anchor)

    def enable(self):
        require_effects_allowed()
        if self.job is not None and self.job.is_alive():
            return
        self.status, self.message = "working", "Getting the free location file. This can take a minute…"
        self.job = Thread(target=self.refresh, name="megalodon-map", daemon=True)
        self.job.start()

    def resume(self):
        """Refresh the exit marker, and a file from an older month, on a later launch."""
        if self.choice.is_file():
            self.enable()

    def disable(self):
        self.choice.unlink(missing_ok=True)
        with self.lock:
            if self.reader:
                self.reader.close()
            self.reader = None
            self.cache.clear()
        self.path.unlink(missing_ok=True)
        self.anchor, self.month = None, ""
        self.status, self.message = "off", "Map locations are off and the file is deleted."

    def refresh(self):
        month = datetime.now(timezone.utc).strftime("%Y-%m")
        try:
            if self.month != month:
                try:
                    self.download(month)
                except (OSError, ValueError, EOFError):
                    if self.reader is None:
                        raise
            self.choice.write_text(json.dumps(dict(enabled=True)), encoding="ascii")
        except Exception:
            self.status, self.message = "failed", "The location file could not be downloaded. Check the connection and try again."
            return
        try:
            for response in fetch("api64.ipify.org", "/?format=json", 512, timeout=8):
                address = str(ip_address(json.loads(response.read(513))["ip"]))
            self.anchor = self.detail(address)
        except Exception:
            self.anchor = None
        self.status = "ready"
        self.message = ("" if self.anchor else
                        "Your internet exit could not be placed, so the globe has no starting point. Links still works.")

    def download(self, month):
        self.folder.mkdir(exist_ok=True)
        handle, name = tempfile.mkstemp(prefix="dbip-", suffix=".part", dir=self.folder)
        try:
            deadline, total = time.monotonic() + 300, 0
            with os.fdopen(handle, "wb") as output:
                for response in fetch("download.db-ip.com", f"/free/dbip-city-lite-{month}.mmdb.gz", MAX_DATABASE_BYTES):
                    with gzip.GzipFile(fileobj=response) as archive:
                        while chunk := archive.read(262144):
                            total += len(chunk)
                            if total > MAX_DATABASE_BYTES or time.monotonic() > deadline or self.closed:
                                raise ValueError("Location download limit")
                            output.write(chunk)
            check = Database(name)
            build = datetime.fromtimestamp(check.meta.build_epoch, timezone.utc).strftime("%Y-%m")
            kind = check.meta.database_type
            check.close()
            if kind != "DBIP-City-Lite" or build != month:
                raise ValueError("Unexpected location release")
            # Windows cannot replace a mapped file. Release the old one first.
            with self.lock:
                if self.reader:
                    self.reader.close()
                self.reader = None
            os.replace(name, self.path)
            with self.path.open("rb") as stream:
                digest = sha256(stream.read()).hexdigest()
            (self.folder / "source.json").write_text(json.dumps(dict(
                source="DB-IP City Lite", month=month, bytes=total, sha256=digest,
                license="CC BY 4.0", attribution="https://db-ip.com")), encoding="ascii")
            self.load(self.path)
        finally:
            Path(name).unlink(missing_ok=True)

    def close(self):
        self.closed = True
        with self.lock:
            if self.reader:
                self.reader.close()
            self.reader = None
