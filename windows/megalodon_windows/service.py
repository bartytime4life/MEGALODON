"""The desktop's state. One worker thread samples Windows and runs every button."""
from concurrent.futures import Future
import ipaddress
import json
import os
from pathlib import Path
import queue
import sqlite3
from threading import Condition, Thread
import time

from megalodon.execution_boundary import require_effects_allowed
from megalodon.rule_catalog import PLAIN_WORDS

from . import __version__
from .apps import WINDOWS_TOOLS, Apps
from .engine import INTERVAL, Demo, Live, Totals, address_scope, peer_ip, scope, shown
from .feeds import Feeds
from .guardian import Guardian
from .inspection import Events, Inspector
from .leftovers import Leftovers
from .maps import MapLocations
from .protection import REFRESH_SCRIPT, Protection, alert_title, listener_context, recurrence
from .resources import ProcessProfile, Resources, firewall_profiles
from .startup import Startup
from .theft_logs import TheftLogs
from .updates import DesktopUpdates

MAX_ROWS = 4000
START_LINK = Path(os.environ.get("APPDATA", "")) / "Microsoft/Windows/Start Menu/Programs/MEGALODON.lnk"
TABS = {"Listening": "listeners", "Bound": "udp"}


def endpoint_rows(snap, locate):
    """One list per tab. Raw host and port are kept so the page never parses text."""
    result = dict(connections=[], listeners=[], udp=[])
    # Share only immutable display values within this reading. Never cache a
    # device, owner, connection state or location across samples.
    peers = {}
    local_scopes = {}
    for ep in snap.endpoints[:MAX_ROWS]:
        app = snap.programs.get(ep.pid) or ("Unknown" if ep.pid else "Unassigned")
        remote = shown(ep.remote, ep.peer_port)
        if ep.remote:
            peer = peers.get(ep.remote)
            if peer is None:
                addr = peer_ip(ep.remote)
                peer = (str(addr), address_scope(addr))
                if len(peers) < 256:
                    peers[ep.remote] = peer
            host, reach = peer
        else:
            # Many listeners and UDP bindings share a wildcard or loopback host.
            # Only reuse its label, never the endpoint, owner or port.
            reach = local_scopes.get(ep.host)
            if reach is None:
                reach = scope(ep.host)
                if len(local_scopes) < 64:
                    local_scopes[ep.host] = reach
        row = dict(app=app, pid=ep.pid, type=ep.proto, local=shown(ep.host, ep.port), port=ep.port,
                   remote=remote, state=ep.state, scope=reach)
        if ep.remote:
            row.update(host=host, peer_port=ep.peer_port)
            if ep.state == "Established" and reach == "Public":
                row["place"] = locate(row["host"])
        result[TABS.get(ep.state, "connections")].append(row)
    del peers, local_scopes
    for rows in result.values():
        rows.sort(key=lambda r: (r["state"] != "Established", r["scope"] == "Loopback",
                                 r["app"].casefold(), r["remote"], r["local"]))
    return result


class Desktop:
    """Owns the same engine as the classic window. Other threads only read published text."""

    def __init__(self, folder, *, live=False, factory=Live, sensor=Inspector, defender=Protection,
                 apps=None, maps=None, updates=None, startup=None, feeds=None, guardian=None, leftovers=None,
                 theft_logs=None):
        require_effects_allowed()
        self.folder, self.factory = folder, factory
        self.new_sensor, self.new_defender = sensor, defender
        self.sensor, self.defender = sensor(), defender()
        self.updates = updates or DesktopUpdates()
        self.apps = apps or Apps()
        self.maps = maps or MapLocations(folder / "map")
        self.feeds = feeds or Feeds(folder / "feeds")
        self.guardian = guardian or Guardian(folder)
        self.leftovers = leftovers or Leftovers(folder)
        self.theft_logs = theft_logs or TheftLogs(folder)
        self.startup = startup or Startup(folder, self.apps, self.updates)
        self.resources, self.usage = Resources(), dict(cpu=None, memory_used=None, memory_total=None)
        self.model = self.db = None
        self.live = self.paused = False
        self.error = self.storage_note = ""
        self.started = int(time.time())
        self.firewall, self.firewall_next = {}, 0
        self.history, self.saved_at = [], None
        self.updating = False
        self.actions = queue.Queue()
        self.ready = Condition()
        self.version, self.text = 0, "{}"
        self.stopping = False
        self.switch(live)
        self.thread = Thread(target=self.run, name="megalodon-desktop", daemon=True)

    # --- worker -------------------------------------------------------------
    def start(self):
        self.maps.resume()
        self.feeds.start()
        self.guardian.start()
        self.thread.start()

    def run(self):
        due = 0
        while not self.stopping:
            try:
                name, value, future = self.actions.get(timeout=max(0.02, min(0.5, due - time.monotonic())))
            except queue.Empty:
                pass
            else:
                result = problem = None
                try:
                    result = self.act(name, value)
                except (ValueError, OSError) as exc:
                    problem = ValueError(str(exc) if isinstance(exc, ValueError) else
                                         "Windows refused that action. Try again.")
                except Exception as exc:
                    problem = ValueError(f"That did not work ({type(exc).__name__}).")
                self.publish()    # Before the answer, so the window never shows the old state after it.
                if problem:
                    future.set_exception(problem)
                else:
                    future.set_result(result)
            self.apps.poll()
            self.poll_feeds()
            self.follow_update()
            if self.startup.poll():
                self.publish()
            if time.monotonic() >= due:
                due = time.monotonic() + INTERVAL
                self.tick()
                self.publish()
        self.release()

    def poll_feeds(self):
        try:
            self.feeds.poll()
        except (ValueError, OSError):
            pass    # A full disk must not stop the readings.

    def call(self, name, value=None, timeout=30):
        future = Future()
        self.actions.put((name, value, future))
        return future.result(timeout)

    def stop(self):
        self.stopping = True
        if self.thread.is_alive():
            self.thread.join(15)

    def release(self):
        self.sensor.stop()
        self.defender.close()
        self.maps.close()
        self.feeds.close()
        self.guardian.close()
        self.theft_logs.close()
        self.close_db()

    def tick(self):
        now = time.monotonic()
        if now >= self.firewall_next:
            self.firewall, self.firewall_next = firewall_profiles(), now + 30
        if not self.live or self.paused:
            return
        self.startup.begin()
        try:
            self.usage = self.resources.sample()
            self.model.sample()
            self.sensor.poll(self.model.chosen)
            self.defender.poll()
            self.leftovers.poll()
            self.theft_logs.poll()
        except Exception as exc:
            self.sensor.stop()
            self.defender.close()
            self.paused = True
            self.error = f"Readings stopped ({type(exc).__name__}). What you see may be old. Press Resume to retry."
            return
        self.process_usage = self.profile.sample(self.sensor.process)
        if self.db:
            try:
                self.db.record(self.model.timestamp, self.model.counts)
                if self.db.last != self.saved_at:
                    self.history, self.saved_at = self.db.rows(), self.db.last
            except (sqlite3.Error, ValueError, OSError, OverflowError, TypeError):
                self.storage_failed()

    def follow_update(self):
        # Pausing or changing rooms must not cancel a requested update.
        if self.updates.process is None:
            return
        self.updates.poll()
        if self.updates.process is None and self.live:
            self.defender.read_boot()
            self.publish()

    # --- buttons ------------------------------------------------------------
    def act(self, name, value):
        action = {"live": self.go_live, "demo": self.go_demo, "pause": self.pause, "resume": self.resume,
                  "adapter": self.choose, "inspect": self.inspect, "stop-inspect": self.stop_inspect,
                  "save": self.save, "update": self.update, "map-on": self.map_on, "map-off": self.map_off,
                  "reopen": self.reopen, "startup": self.startup.toggle, "icon": self.startup.icon,
                  "feeds-on": self.feeds.on, "feeds-off": self.feeds.off, "feeds-check": self.feeds.check,
                  "start-protection": self.start_protection, "leftovers-on": self.leftovers_on,
                  "leftovers-off": self.leftovers.turn_off, "leftovers-check": self.leftovers_check,
                  "theft-logs-on": self.theft_logs_on, "theft-logs-off": self.theft_logs.turn_off, "open": self.apps.open, "install": self.apps.install, "site": self.apps.site}.get(name)
        if action is None:
            return self.guardian.act(name, value) or ""
        return (action() if value is None else action(value)) or ""

    def go_live(self):
        if self.live and self.paused:
            return self.resume()    # Keep this session's findings.
        self.switch(True)

    def go_demo(self):
        self.switch(False)

    def switch(self, live):
        if self.model is not None and self.live == live and not self.paused:
            return
        self.sensor.stop()
        self.defender.close()
        self.sensor, self.defender = self.new_sensor(), self.new_defender()
        self.close_db()
        self.history, self.error, self.storage_note = [], "", ""
        self.profile, self.process_usage = ProcessProfile(), {}
        self.live, self.paused = live, False
        self.model = self.factory() if live else Demo()

    def pause(self):
        self.need_live()
        self.paused = True
        self.sensor.stop("Inspection off")
        self.defender.close()

    def resume(self):
        if not self.live:
            raise ValueError("Switch to Live first.")
        self.error = ""
        self.model.last = None
        self.profile, self.process_usage = ProcessProfile(), {}
        self.paused = False

    def need_live(self):
        if not self.live or self.paused or not self.model.snap:
            raise ValueError("Switch to Live and wait for the first reading.")

    def choose(self, key):
        self.need_live()
        if self.sensor.process:
            raise ValueError("Stop packet inspection before changing the adapter.")
        match = [a.key for a in self.model.snap.adapters if str(a.key) == key]
        if not match:
            raise ValueError("That adapter is no longer connected.")
        self.model.chosen = match[0]

    def inspect(self):
        if self.live and not self.paused and not self.model.snap:
            self.tick()    # A shortcut can ask before the first scheduled reading.
        self.need_live()
        if self.model.chosen is None:
            raise ValueError("No active network adapter was found.")
        if self.sensor.process:
            return "Packet inspection is already running."
        try:
            self.process_usage.pop("inspection", None)
            self.profile.previous.pop("inspection", None)
            self.sensor.start(self.model.chosen)
        except (OSError, ValueError, KeyError, IndexError, RuntimeError):
            self.sensor.stop("Unavailable • check Npcap, Suricata and rules")
            raise ValueError("Packet inspection could not start. It needs Npcap, Suricata and rules from "
                             "protection setup. See Setup.") from None
        return "Starting packet inspection. Approve the Npcap prompt if Windows shows one."

    def stop_inspect(self):
        self.sensor.stop()
        return "Packet inspection stopped."

    def save(self, on):
        if on is False:
            self.close_db()
            self.history = []
            return "Saving is off. Counts already saved stay on this PC."
        self.need_live()
        if on is not True:
            raise ValueError("Choose on or off.")
        self.storage_note = ""
        try:
            self.db = self.db or Totals(self.folder / "counts.sqlite3")
            self.db.record(self.model.timestamp, self.model.counts)
            self.history, self.saved_at = self.db.rows(), self.db.last
        except (OSError, ValueError, sqlite3.Error, OverflowError, TypeError):
            self.storage_failed()
            raise ValueError(self.storage_note) from None
        return "Saving counts every 30 seconds, for 24 hours."

    def close_db(self):
        if self.db:
            self.db.close()
        self.db = self.saved_at = None

    def storage_failed(self):
        self.close_db()
        self.history = []
        self.storage_note = "The local counts file could not be used. Saving is off."

    def update(self):
        if self.updates.process is not None:
            return "An update is already running."
        self.updates.start()

    def updated(self):
        return self.updates.process is None and str(self.updates.result).startswith("App updated")

    def reopen(self):
        """Start the copy the updater just put in the Start menu. It closes this one."""
        if not self.updated():
            raise ValueError("There is no new version waiting.")
        os.startfile(START_LINK)
        return "Opening the new version."

    def start_protection(self):
        if not REFRESH_SCRIPT.is_file():
            raise ValueError("Protection is not installed. Run the setup file and choose 1.")
        return self.startup.start_monitor()

    def leftovers_on(self):
        self.need_live()
        return self.leftovers.turn_on()

    def leftovers_check(self):
        self.need_live()
        return self.leftovers.check()

    def theft_logs_on(self):
        self.need_live()
        return self.theft_logs.turn_on()

    def map_on(self):
        self.maps.enable()

    def map_off(self):
        self.maps.disable()

    # --- what the page sees -------------------------------------------------
    def groups(self):
        snap = self.model.snap if self.live else None
        result = []
        for sid, events in self.defender.alert_details.values():
            result.append(dict(sid=sid, title=alert_title(sid), events=[list(e) for e in events],
                               bins=list(recurrence(events)),
                               listener=listener_context(snap) if sid == 2001219 else ""))
        return result

    def look(self):
        """Hand the guardian what this window shows. It keeps rule names and counts, never apps or addresses."""
        if not self.live:
            self.guardian.look(demo=True, sample=[(row[2], row[1]) for row in self.model.findings])
        else:
            defender = self.defender.defender or {}
            self.guardian.look(demo=False, review=list(self.model.review.items),
                               groups=list(self.defender.alert_details.values()), alerts=self.sensor.events.alerts or 0,
                               blocked=defender.get("blocked", 0), leftovers=self.leftovers.snapshot(), theft=self.theft_logs.snapshot())

    def state(self):
        self.look()
        update = self.updates
        data = dict(
            version=__version__, build=update.running[:8], startup_revision=update.running,
            mode="live" if self.live else "demo",
            paused=self.paused, error=self.error, started=self.started, interval=INTERVAL,
            update=dict(running=update.process is not None, message=update.message, ok=update.succeeded,
                        reopen=self.updated(), offer=update.offer[:8]),
            startup=self.startup.snapshot(),
            setup=REFRESH_SCRIPT.is_file(), firewall=self.firewall, usage=self.usage,
            apps=self.apps.rows, apps_checked=self.apps.checked, map=self.maps.snapshot(),
            feeds=self.feeds.summary(), guardian=self.guardian.snapshot(),
            tools=[dict(id=key, name=name, what=what) for key, (name, what, _) in WINDOWS_TOOLS.items()])
        if not self.live:
            data["demo"] = dict(events=self.model.events, findings=self.model.findings, words=PLAIN_WORDS,
                                series=[row[0] for row in self.model.series])
            return data
        m, d, s = self.model, self.defender, self.sensor
        data["leftovers"], data["theft_logs"] = self.leftovers.snapshot(), self.theft_logs.snapshot()
        data["saving"], data["storage_note"] = self.db is not None, self.storage_note
        data["history"] = self.history[:2881]
        if not self.paused:
            data["processes"] = self.process_usage
        data["inspect"] = dict(active=s.process is not None, status=s.status, packets=s.events.packets,
                               alerts=s.events.alerts, drops=s.events.drops)
        if isinstance(s.events, Events):
            data["inspect"]["ssh"] = s.events.ssh_review(s.process is not None and not self.paused)
            data["inspect"]["offset"] = len(d.boot_rows) + len(d.rows[:1])
        data["protection"] = dict(
            receipt_issue=getattr(d, "receipt_issue", False),
            boot=d.boot, rules=d.update, defender=d.defender, defender_text=d.status, groups=self.groups(),
            rows=d.boot_rows + d.rows[:1] + list(s.events.rows) + d.rows[1:])
        data["review"] = list(m.review.items)
        if m.snap:
            rates = list(m.history.get(m.chosen, ()))
            data.update(at=m.timestamp, gaps=list(m.snap.gaps), rates=rates,
                        truncated=len(m.snap.endpoints) > MAX_ROWS,
                        counts=dict(zip(("established", "listening", "udp"), m.counts, strict=True)),
                        chosen=str(m.chosen) if m.chosen is not None else None,
                        adapters=[dict(id=str(a.key), name=a.name) for a in m.snap.adapters],
                        rows=endpoint_rows(m.snap, self.maps.detail))
        return data

    def publish(self):
        text = json.dumps(self.state(), separators=(",", ":"), allow_nan=False)
        with self.ready:
            self.version += 1
            self.text = text
            self.ready.notify_all()

    def wait(self, seen, timeout):
        with self.ready:
            self.ready.wait_for(lambda: self.version != seen, timeout)
            return self.version, self.text


def lookup(text):
    """Explain a port, protocol number or address from data already on this PC."""
    from megalodon.dashboard import default_reference_library
    text = text.strip().casefold()
    try:
        address = ipaddress.ip_address(text.partition("%")[0])
    except ValueError:
        pass
    else:
        return dict(kind="address", value=str(address), scope=scope(str(address)))
    word, _, number = text.rpartition(" ")
    if not number.isascii() or not number.isdecimal() or len(number) > 5 or word not in ("", "tcp", "udp", "protocol"):
        raise ValueError("Try an address, a port such as 443, or tcp 443.")
    library, value = default_reference_library(), int(number)
    if value > (255 if word == "protocol" else 65535):
        raise ValueError("That number is out of range.")
    answers = []
    if word == "protocol":
        answers.append(library.lookup_protocol(value))
    else:
        answers += [library.lookup_port(kind, value) for kind in ("tcp", "udp") if word in ("", kind)]
    if not all(a.get("available") for a in answers):
        raise ValueError("The bundled port list could not be read.")
    return dict(kind="protocol" if word == "protocol" else "port", value=value,
                answers=[dict(query=a["query"], matches=a["matches"], count=a["match_count"]) for a in answers])


