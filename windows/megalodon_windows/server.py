"""Loopback-only web server for the desktop window.

Every request needs this launch's private key, sent as a cookie that the window
receives when it opens. Buttons also need a same-origin header.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
from pathlib import Path
import secrets
import socket
import sys
from threading import Lock
import time
from urllib.parse import parse_qs, urlsplit

from megalodon.dashboard_address_map import asset
from megalodon.dashboard_assets import DASHBOARD_CSS
from megalodon.dashboard_globe_land import LAND_MASK_BASE64
from megalodon.dashboard_horizon import HORIZON_FACTORY, HORIZON_HTML, night_map
from megalodon.dashboard_incident_atlas import ATLAS_HTML, ATLAS_JS, MAP_PAGE

from .feeds import sites
from .service import lookup

WEB = Path(__file__).with_name("web")
POLICY = ("default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self'; "
          "frame-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
# The world map is its own small document inside INTEL. Only this window may frame it.
MAP_POLICY = ("default-src 'none'; style-src 'self'; script-src 'self'; worker-src 'self'; connect-src 'self'; "
              "base-uri 'none'; frame-ancestors 'self'; form-action 'none'")
MAP_FILES = "/assets/address-map/"
# The shared globe talks about internet locations and TLS names. This window groups
# by app and has neither, so its own words take over. An edit that no longer matches
# leaves the shared wording in place; the tests report it.
WORDS = (
    ("model.flow=p.recording_mode==='connection_summaries';",
     "model.flow=p.recording_mode==='connection_summaries';model.words=p.words||null;"),
    ("if(home)e.append(tag('span','Your exit'));", "if(home)e.append(tag('span',model?.words?.home||'Your exit'));"),
    ("home?'Your approximate internet exit':e.title", "home?(model?.words?.home||'Your approximate internet exit'):e.title"),
    ("return p.label+' · '+num(p.count)+", "if(model?.words)return p.label+' · '+num(p.count)+' open';\n    return p.label+' · '+num(p.count)+"),
    ("action='View connections';target='#live-connection-table';\n      if(",
     "if(model.words)text=model.words.place(g);action='View connections';target='#live-connection-table';\n      if("),
    ("target='#live-globe-title';action='See location details';",
     "target='#live-globe-title';action='See location details';if(model.words){title=model.words.home;text=model.words.homeText;}"),
    ("target='#live-connection-table';action='Review connections';\n    }else if(focus==='info'){",
     "target='#live-connection-table';action='Review connections';if(model.words){title=model.words.missingTitle;text=model.words.missing;}\n    }else if(focus==='info'){"),
    ("target='#live-globe-title';action='Map details';",
     "target='#live-globe-title';action='Map details';if(model?.words)text=model.words.info;"),
    ("action='Review connections';target='#ops-lens-title';",
     "action='Review connections';target='#ops-lens-title';if(model.words){title=model.words.overviewTitle;text=model.words.overview;}"),
    ("write('listTitle',showAll?'Locations':'Top locations');",
     "write('listTitle',model?.words?model.words.list:showAll?'Locations':'Top locations');"),
    ("'No mapped connections in this snapshot.'", "(model?.words?.none||'No mapped connections in this snapshot.')"),
    ("write('mapped',num(model.placed)+' mapped');write('unmapped',num(model.missing)+' unplaced');",
     "write('mapped',model.words?model.words.mapped:num(model.placed)+' mapped');"
     "write('unmapped',model.words?model.words.unmapped:num(model.missing)+' unplaced');"),
    ("write('origin',model.origin?'Exit near '+model.origin.label:'Exit location unavailable');",
     "write('origin',model.words?model.words.origin:model.origin?'Exit near '+model.origin.label:'Exit location unavailable');"),
    ("'Mixed traffic'", "(p.words?'Several ports':'Mixed traffic')"),
    ("write('status',(live?'Snapshot':'Retained')+' · '+stamp+' UTC');",
     "write('status',model.words?model.words.status:(live?'Snapshot':'Retained')+' · '+stamp+' UTC');"),
    ("if(model)write('note',", "if(model?.words)write('note',model.words.note);else if(model)write('note',"),
)


def globe_script():
    script = HORIZON_FACTORY
    for old, new in WORDS:
        if script.count(old) == 1:
            script = script.replace(old, new)
    return script


def atlas():
    """The shared atlas with its map moved up, so it shows without scrolling."""
    start, end = ATLAS_HTML.index(' <iframe id="ki-atlas-frame"'), ATLAS_HTML.index(' <div class="ki-atlas-replay"')
    rest = ATLAS_HTML[:start] + ATLAS_HTML[end:]
    return rest.replace(' <div id="ki-atlas-mix"', ATLAS_HTML[start:end] + ' <div id="ki-atlas-mix"')


def page():
    return (WEB / "index.html").read_text(encoding="utf-8").replace(
        "<!--HORIZON-->", HORIZON_HTML).replace("<!--ATLAS-->", atlas()).encode()


def script():
    return (f"const LAND_MASK='{LAND_MASK_BASE64}';\n" + globe_script() + "\n" + ATLAS_JS + "\n"
            + (WEB / "app.js").read_text(encoding="utf-8")).encode()


def styles():
    return (DASHBOARD_CSS + "\n" + (WEB / "app.css").read_text(encoding="utf-8")).encode()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60

    def version_string(self):
        return "MEGALODON"

    def log_message(self, *_):
        pass

    def reply(self, status, kind, body=b"", headers=(), policy=POLICY):
        self.send_response(status)
        for name, value in (("Content-Type", kind), ("Content-Length", str(len(body))),
                            ("Cache-Control", "no-store"), ("Content-Security-Policy", policy),
                            ("Cross-Origin-Opener-Policy", "same-origin"),
                            ("Cross-Origin-Resource-Policy", "same-origin"), ("Referrer-Policy", "no-referrer"),
                            ("X-Content-Type-Options", "nosniff"),
                            ("X-Frame-Options", "DENY" if policy == POLICY else "SAMEORIGIN"), *headers):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def json(self, value, status=200):
        self.reply(status, "application/json; charset=utf-8", json.dumps(value).encode())

    def refuse(self, status):
        self.close_connection = True
        self.reply(status, "text/plain; charset=utf-8",
                   b"Open MEGALODON from the Start menu." if status == 403 else b"Not available.",
                   (("Connection", "close"),))

    def known(self):
        """Exact host, then this launch's key. The host check stops DNS rebinding."""
        if self.headers.get_all("Host") != [self.server.host]:
            return False
        for part in "; ".join(self.headers.get_all("Cookie", [])).split(";"):
            name, _, value = part.strip().partition("=")
            if name == self.server.cookie and hmac.compare_digest(value.encode(), self.server.key.encode()):
                return True
        return False

    def do_GET(self):
        route = urlsplit(self.path)
        if route.path == "/open" and self.headers.get_all("Host") == [self.server.host]:
            supplied = parse_qs(route.query).get("key", [""])[0]
            if hmac.compare_digest(supplied.encode(), self.server.key.encode()):
                self.reply(303, "text/plain", headers=(
                    ("Location", "/"),
                    ("Set-Cookie", f"{self.server.cookie}={self.server.key}; Path=/; HttpOnly; SameSite=Strict")))
                return
        if not self.known():
            self.refuse(403)
        elif route.path == "/":
            self.reply(200, "text/html; charset=utf-8", page())
        elif route.path == "/app.css":
            self.reply(200, "text/css; charset=utf-8", styles())
        elif route.path == "/app.js":
            self.reply(200, "text/javascript; charset=utf-8", script())
        elif route.path == "/earth.jpg":
            self.reply(200, "image/jpeg", night_map())
        elif route.path == "/favicon.ico" and self.server.icon.is_file():
            self.reply(200, "image/x-icon", self.server.icon.read_bytes())
        elif route.path == "/alive":
            self.json(dict(build=self.server.build, windows=self.server.windows))
        elif route.path == "/lookup":
            try:
                self.json(lookup(parse_qs(route.query).get("q", [""])[0][:64]))
            except ValueError as exc:
                self.json(dict(error=str(exc)), 400)
        elif route.path == "/feeds":
            self.json(dict(self.server.desktop.feeds.news.snapshot(), sites=sites()))
        elif route.path == "/api/incidents" and self.headers.get_all("X-Megalodon-Check") == ["1"]:
            self.json(self.server.desktop.feeds.incidents.snapshot(include_token=True))
        elif route.path == "/incident-map":
            self.reply(200, "text/html; charset=utf-8", MAP_PAGE, policy=MAP_POLICY)
        elif route.path.startswith(MAP_FILES):
            try:
                self.reply(200, *asset(route.path.removeprefix(MAP_FILES)), policy=MAP_POLICY)
            except ValueError:
                self.refuse(404)
        elif route.path == "/stream":
            self.stream()
        else:
            self.refuse(404)

    def stream(self):
        """Push each reading. The open connection is also how the app knows a window exists."""
        self.close_connection = True
        self.send_response(200)
        for name, value in (("Content-Type", "text/event-stream"), ("Cache-Control", "no-store"),
                            ("Connection", "close"), ("X-Content-Type-Options", "nosniff")):
            self.send_header(name, value)
        self.end_headers()
        # A window that stops reading must not hold this thread for good.
        self.connection.settimeout(20)
        self.server.window_opened()
        seen = 0    # Nothing is published before version 1.
        try:
            while not self.server.desktop.stopping:
                version, text = self.server.desktop.wait(seen, 2)
                self.wfile.write(b": still here\n\n" if version == seen else b"data: " + text.encode() + b"\n\n")
                self.wfile.flush()
                seen = version
        except OSError:
            pass
        finally:
            self.server.window_closed()

    def pressed(self):
        """A header only this page can send. The shared world map has its own."""
        if self.path == "/api/incidents":
            token = self.headers.get_all("X-Megalodon-Intelligence-Token", [])
            return len(token) == 1 and hmac.compare_digest(token[0].encode(), self.server.desktop.feeds.incidents.token.encode())
        return self.path in ("/act", "/quit") and self.headers.get_all("X-Megalodon-Action") == ["1"]

    def do_POST(self):
        size = self.headers.get("Content-Length", "")
        if (not self.known() or not self.pressed()
                or self.headers.get("Origin", self.server.origin) != self.server.origin
                or not size.isascii() or not size.isdecimal() or int(size) > 1024):
            self.refuse(403)
            return
        try:
            data = json.loads(self.rfile.read(int(size)))
            if self.path == "/api/incidents":
                self.incidents(data)
                return
            name, value = data["do"], data.get("with")
            if type(name) is not str or not (value is None or type(value) in (str, bool)) or len(str(value)) > 64:
                raise ValueError
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            self.json(dict(error="That request was not understood."), 400)
            return
        if self.path == "/quit":
            self.server.quit = True
            self.json(dict(message="Closing."))
            return
        try:
            self.json(dict(message=self.server.desktop.call(name, value)))
        except TimeoutError:
            self.json(dict(error="Windows is taking longer than expected. Check again in a moment."), 503)
        except (ValueError, TypeError) as exc:
            self.json(dict(error=str(exc) if isinstance(exc, ValueError) else "That request was not understood."), 409)


    def incidents(self, body):
        try:
            if type(body) is not dict:
                raise ValueError
            self.json(self.server.desktop.feeds.incidents.action(body))
        except (ValueError, OSError, TypeError):
            self.json(dict(error="That change could not be saved."), 422)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, desktop, icon, build=""):
        super().__init__(("127.0.0.1", 0), Handler)
        self.desktop, self.icon, self.build = desktop, icon, build
        self.host = f"127.0.0.1:{self.server_port}"
        self.origin = "http://" + self.host
        self.key = secrets.token_urlsafe(32)
        self.cookie = f"megalodon_{self.server_port}"
        self.lock, self.windows = Lock(), 0
        self.last_window, self.quit = None, False

    def server_bind(self):
        if sys.platform == "win32":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, *_):
        pass    # A closed window is ordinary. pythonw has no console to write to.

    def window_opened(self):
        with self.lock:
            self.windows += 1
            self.last_window = time.monotonic()

    def window_closed(self):
        with self.lock:
            self.windows -= 1
            self.last_window = time.monotonic()

    def abandoned(self, grace):
        with self.lock:
            return self.windows == 0 and self.last_window is not None and time.monotonic() - self.last_window > grace

    @property
    def address(self):
        return f"{self.origin}/open?key={self.key}"
