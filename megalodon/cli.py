"""Command-line entry point."""

from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import errno
import json
import math
import logging
import os
from pathlib import Path
import re
import signal
import sqlite3
import stat
import sys
import time

from . import __version__, execution_boundary
from .capabilities import catalog
from .capture import CaptureError, iter_jsonl, iter_sample, iter_scapy
from .firewall import FirewallError, LIVE_APPLY_UNSUPPORTED, NftablesFirewall
from .models import ActionRecord
from .validation import parse_timestamp, safe_text, ValidationError


MAX_RUN_EVENTS = 10_000_000
MAX_RUN_SECONDS = 86_400
_LIMITED_RUN_SOURCES = frozenset({"jsonl", "scapy"})
_AI_SUCCESS_STATES = frozenset({"observed", "applied", "awaiting_confirmation"})
_STORAGE_CAPACITY_CODE = re.compile(r"STORAGE_CAPACITY:[A-Z_]{1,64}")


def _ai_receipt_path(db_path: Path) -> Path:
    """Keep telemetry outside the AI ledger's main and SQLite sidecar namespace."""
    candidate = db_path.with_name("megalodon-ai-receipts.db")
    reserved_names = {
        candidate.name.casefold(),
        (candidate.name + "-wal").casefold(),
        (candidate.name + "-shm").casefold(),
        (candidate.name + "-journal").casefold(),
    }
    if db_path.name.casefold() in reserved_names:
        return db_path.with_name("megalodon-ai-receipts-ledger.db")
    return candidate


def _ai_result_succeeded(result: object) -> bool:
    """Treat a validated proposal as CLI success without implying application."""
    return type(result) is dict and result.get("state", result.get("execution_state")) in _AI_SUCCESS_STATES


# Far enough back for any store (a century), and still a date: a larger window would reach before year 1.
MAX_HOURS = 1_000_000
# A year without a heartbeat.
MAX_GAP = 366 * 24 * 3600


def _count(number: int, noun: str) -> str:
    """'1 finding', '2 findings': an alert's summary counts what it lists."""
    return f"{number} {noun}" + ("" if number == 1 else "s")


def _bounded_cli_integer(name: str, minimum: int, maximum: int):
    def parse(value: str) -> int:
        candidate = value.strip()
        if not candidate.isascii() or not candidate.isdecimal():
            raise argparse.ArgumentTypeError(f"{name} must be a decimal integer")
        # Bound conversion independently of Python's configurable integer digit
        # limit, while retaining the existing acceptance of leading zeroes.
        digits = candidate.lstrip("0") or "0"
        if len(digits) > len(str(maximum)):
            raise argparse.ArgumentTypeError(
                f"{name} must be between {minimum} and {maximum}"
            )
        parsed = int(digits)
        if not minimum <= parsed <= maximum:
            raise argparse.ArgumentTypeError(
                f"{name} must be between {minimum} and {maximum}"
            )
        return parsed

    return parse


def _bounded_cli_seconds(name: str, minimum: float, maximum: float):
    """A finite number within [minimum, maximum]: `float` alone takes nan, inf and negatives, which a watch then
    sleeps on (a traceback, or a loop that never waits)."""
    def parse(value: str) -> float:
        try:
            parsed = float(value)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{name} must be a number") from None
        if not math.isfinite(parsed) or not minimum <= parsed <= maximum:
            raise argparse.ArgumentTypeError(f"{name} must be between {minimum:g} and {maximum:g}")
        return parsed

    return parse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="megalodon", description="Local-first defensive network telemetry")
    parser.add_argument("--stage0-offline", action="store_true",
                        help="one-way offline fence; only stage0-status is available in this initial slice")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("stage0-status", help="print the in-memory application boundary, not acceptance")

    ai = sub.add_parser("ai", help="bounded local AI doctor, question and tool broker")
    ai.add_argument("operation", choices=("doctor", "ask", "tool", "use"))
    ai.add_argument("--config", help="explicit TOML settings file")
    ai.add_argument("--question", choices=("seeing", "changed", "alerts", "integrations", "model", "safe", "plan", "report"))
    ai.add_argument("--request", help="one closed JSON tool request; no commands or paths")
    ai.add_argument("--use", choices=("technique", "label", "manual", "report"),
                    help="with `use`: answer from code alone; no model is asked in this release")
    ai.add_argument("--subject", help="with `use`: a rule or technique ID, a status label, search words, "
                                      "or one JSON object of report counts")

    capabilities = sub.add_parser("capabilities", help="print the static platform and free-software catalog")
    capabilities.add_argument(
        "--platform",
        choices=("linux", "windows", "other"),
        help="show one documented profile; defaults to the current runtime family",
    )

    sub.add_parser(
        "readiness",
        help="print a bounded local executable-presence receipt without running tools",
    )

    posture = sub.add_parser(
        "posture",
        help="print a bounded package-level posture receipt without probing the host",
    )
    posture.add_argument(
        "--platform",
        choices=("linux", "windows", "other"),
        help="select a documented static profile; defaults to the runtime platform family",
    )

    hub = sub.add_parser("hub-plan", help="print the static, non-executing integration workflow plan")
    hub.add_argument(
        "--platform",
        choices=("linux", "windows", "other"),
        help="show one documented profile; defaults to the current runtime family",
    )
    from .hub import WORKFLOW_IDS
    hub.add_argument("--workflow", choices=WORKFLOW_IDS, help="show one closed workflow")

    automation_preview = sub.add_parser(
        "automation-preview", help="preview a bounded recurrence without scheduling a job",
    )
    automation_preview.add_argument("--dtstart", required=True, help="local start time, YYYY-MM-DDTHH:MM:SS")
    automation_preview.add_argument("--timezone", required=True, help="IANA time zone for the local start time")
    automation_preview.add_argument("--rrule", required=True, help="bounded recurrence rule")
    automation_preview.add_argument(
        "--dst-policy", choices=("reject", "skip", "shift_forward", "fold_earlier", "fold_later"),
        default="reject", help="how to handle ambiguous or nonexistent local times",
    )
    automation_preview.add_argument(
        "--limit", type=_bounded_cli_integer("limit", 1, 366), default=10,
        help="maximum number of preview occurrences (1-366; default 10)",
    )

    sub.add_parser(
        "detectors",
        help="print the core specification and threat-signal detector registries",
    )
    watchlist = sub.add_parser(
        "watchlist", help="check, query or import a local IP/CIDR and domain indicator watchlist"
    )
    watch_sub = watchlist.add_subparsers(dest="watchlist_command", required=True)
    watch_check = watch_sub.add_parser("check", help="validate a watchlist file and summarize it")
    watch_check.add_argument("--path", type=Path, required=True)
    watch_match = watch_sub.add_parser("match", help="look up one address in a watchlist")
    watch_match.add_argument("--path", type=Path, required=True)
    watch_match.add_argument("--address", required=True)
    watch_import = watch_sub.add_parser(
        "import-stix",
        help="convert IP/CIDR and domain-name equality indicators from a digest-pinned STIX 2.1 bundle",
    )
    watch_import.add_argument("--bundle", type=Path, required=True)
    watch_import.add_argument("--digest", required=True, help="sha256:<hex> of the bundle bytes")
    watch_import.add_argument("--output", type=Path, required=True)
    watch_import.add_argument("--replace", action="store_true", help="overwrite an existing output")

    sigma = sub.add_parser(
        "sigma", help="check Sigma DNS and network-connection rules, and match them against saved packet events"
    )
    sigma_sub = sigma.add_subparsers(dest="sigma_command", required=True)
    sigma_check = sigma_sub.add_parser(
        "check", help="report which rules fit the supported subset, and why the others do not")
    sigma_check.add_argument("rules", type=Path, nargs="+", help="Sigma rule files (.yml), one rule each")
    sigma_match = sigma_sub.add_parser(
        "match", help="list saved packet events a rule matches; review only, no finding or action")
    sigma_match.add_argument("--rule", type=Path, required=True, help="one Sigma rule file")
    sigma_match.add_argument(
        "--events", required=True,
        help="packet-event JSONL, e.g. from python -m megalodon.offline.events, or - for standard input")

    canary = sub.add_parser(
        "canary", help="plant and check bait files that reveal reading, change or deletion"
    )
    canary_sub = canary.add_subparsers(dest="canary_command", required=True)
    canary_plant = canary_sub.add_parser("plant", help="create bait files and an owner-private manifest")
    canary_plant.add_argument("--dir", type=Path, required=True, help="existing directory for the bait")
    canary_plant.add_argument("--manifest", type=Path, required=True,
                              help="manifest path outside the bait directory")
    canary_plant.add_argument("--count", type=_bounded_cli_integer("count", 1, 5), default=3)
    canary_plant.add_argument("--replace", action="store_true", help="overwrite an existing manifest")
    canary_plant.add_argument("--lure", action="store_true",
                              help="also plant an agent lure: a note to AI agents naming an account that does not "
                                   "exist; a login tried as it is LURE_FOLLOWED. Not in folders your own AI tools use")
    canary_plant.add_argument("--plain-lure", action="store_true",
                              help="also plant a plain lure: a handover note that states an account that does not "
                                   "exist as a fact, for AI agents that refuse instructions found in files; a "
                                   "login tried as it is LURE_USED. Not in folders your own AI tools use")
    canary_plant.add_argument("--decoy-address", metavar="ADDRESS",
                              help="with --plain-lure: the note also names a made-up server at this address, one of "
                                   "your decoy_addresses; a touch after the note was read is told as one incident")
    canary_plant.add_argument("--config", type=Path,
                              help="settings file that lists decoy_addresses (default "
                                   "~/.config/megalodon/settings.toml)")
    canary_plant.add_argument("--web-readable", action="store_true",
                              help="with --lure or --plain-lure: make a lure's note readable by others (mode "
                                   "644), so a web server running as another user can serve it from a folder it "
                                   "serves")
    for name, text in (("check", "report removed, changed or read canaries (exit 1 when tripped)"),
                       ("rearm", "after review, reset canaries so new reads are detected")):
        command = canary_sub.add_parser(name, help=text)
        command.add_argument("--manifest", type=Path, required=True)

    trap = sub.add_parser(
        "trap", help="make a trail of traps for a web site of yours: a hidden link, an error page and a made-up token")
    trap_sub = trap.add_subparsers(dest="trap_command", required=True)
    trap_new = trap_sub.add_parser(
        "new", help="write the trail's files and its private manifest; contacts nothing and changes no site")
    trap_new.add_argument("--site", required=True, help="the site's name, such as example.com")
    trap_new.add_argument("--out", type=Path, required=True, help="folder for what the site needs (created if missing)")
    trap_new.add_argument("--manifest", type=Path, required=True,
                          help="private manifest path outside that folder, for `megalodon web-review --trail`")
    trap_new.add_argument("--replace", action="store_true", help="make a new trail in place of the one there")
    trap_read = trap_sub.add_parser(
        "read", help="find the trap records in a saved application log, such as GoDaddy Node.js Hosting's "
                     "(exit 1 on HIGH)")
    trap_read.add_argument("logs", nargs="+", metavar="LOG",
                           help="a saved log: GoDaddy's JSON, or text with a time in front of each line; give every "
                                "page and older logs together, what stands in two of them counts once")
    trap_read.add_argument("--trail", type=Path, action="append", required=True, metavar="MANIFEST",
                           help="the trail's private manifest (repeatable)")
    trap_read.add_argument("--known", type=Path, action="append", default=[], metavar="FILE",
                           help="a file, or a folder of files, with addresses you know, as in `web-review` (repeatable)")

    yara = sub.add_parser(
        "yara", help="your own YARA rules for the optional file inspector"
    )
    yara_sub = yara.add_subparsers(dest="yara_command", required=True)
    yara_check = yara_sub.add_parser(
        "check", help="check the rules folder and, when the YARA runtime is ready, compile it in the sandbox")
    yara_check.add_argument("--dir", type=Path,
                            help="rules folder (default ~/.config/megalodon/yara-rules)")
    yara_sub.add_parser("install", help="download and verify the pinned YARA runtime (non-root Linux)")
    feeds = sub.add_parser("feeds", help="refresh threat feeds into one local watchlist (run from a timer)")
    feeds_sub = feeds.add_subparsers(dest="feeds_command", required=True)
    feeds_refresh = feeds_sub.add_parser(
        "refresh", help="download each [[feeds.source]] and rebuild the feeds watchlist (exit 1 if any failed)")
    feeds_refresh.add_argument("--if-older", type=_bounded_cli_integer("minutes", 1, 525600), metavar="MINUTES",
                               help="skip sources checked within this many minutes")
    feeds_status = feeds_sub.add_parser("status", help="show each source's indicator count and age (exit 1 if stale)")
    feeds_lists = feeds_sub.add_parser(
        "warninglists", help="MISP warninglists that keep common values (public resolvers, private ranges, popular "
                             "sites) out of the feeds watchlist: status, or --update to fetch them (exit 1 if any "
                             "failed or is missing)")
    feeds_lists.add_argument("--update", action="store_true",
                             help="fetch every list in feeds.warninglists through the fixed download worker")
    feeds_lifetimes = feeds_sub.add_parser(
        "lifetimes", help="how long each feed keeps an indicator listed (Kaplan-Meier, from past refreshes) and a "
                          "suggested lifetime_days for decay (exit 0; nothing is downloaded)")
    for command in (feeds_refresh, feeds_status, feeds_lists, feeds_lifetimes):
        command.add_argument("--config", type=Path,
                             help="settings file (default ~/.config/megalodon/settings.toml)")

    drill = sub.add_parser(
        "drill", help="self-test selected detection layers in temporary folders (exit 1 if one failed)")
    drill_profile = drill.add_mutually_exclusive_group()
    drill_profile.add_argument("--alerts", action="store_true",
                               help="also send one labeled test notice to each configured alert destination")
    drill_profile.add_argument("--fixtures-only", action="store_true",
                               help="run only the four synthetic fixture checks with no listener, worker or alerts")
    drill_profile.add_argument("--stories", action="store_true",
                               help="play six made-up break-ins end to end through the detectors, the response "
                                    "engine and the timeline (needs no lab; exit 1 if one is not read as expected)")
    drill.add_argument("--config", type=Path,
                       help="settings file for --alerts (default ~/.config/megalodon/settings.toml)")

    logwatch = sub.add_parser(
        "logwatch", help="baseline and check system logs for wiping, truncation or rewriting (exit 1 on findings)")
    logwatch_sub = logwatch.add_subparsers(dest="logwatch_command", required=True)
    for name, text in (("baseline", "record each log file's identity"),
                       ("check", "report logs deleted, truncated, rewritten or replaced since the baseline"),
                       ("accept", "after review or rotation, record the current logs as the new baseline")):
        command = logwatch_sub.add_parser(name, help=text)
        command.add_argument("--manifest", type=Path,
                             help="baseline file (default ~/.config/megalodon/log-integrity.json)")
        if name == "baseline":
            command.add_argument("--replace", action="store_true", help="overwrite an existing baseline")
        if name == "check":
            command.add_argument("--alert", action="store_true",
                                 help="also send a summary to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")
            command.add_argument("--advance", action="store_true",
                                 help="afterwards record every log without a finding as it is now, so the next "
                                      "check covers what was written since and rotation needs no accept")

    persist = sub.add_parser(
        "persistence", help="baseline and check where attackers hide to survive reboots (exit 1 on changes)")
    persist_sub = persist.add_subparsers(dest="persistence_command", required=True)
    for name, text in (("baseline", "record the current state of every persistence location (exit 1 if an entry "
                                    "has signs of an intruder's)"),
                       ("check", "report what was added, changed or removed since the baseline"),
                       ("accept", "after review, record the current state as the new baseline"),
                       ("scan", "report entries with signs of an intruder's now, recording nothing (exit 1 if any)")):
        command = persist_sub.add_parser(name, help=text)
        if name == "scan":
            continue
        command.add_argument("--manifest", type=Path, help="baseline file (default ~/.config/megalodon/persistence.json)")
        if name == "baseline":
            command.add_argument("--replace", action="store_true", help="overwrite an existing baseline")
        if name == "check":
            command.add_argument("--alert", action="store_true",
                                 help="also send a summary to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    extensions = sub.add_parser(
        "extensions", help="baseline and check installed browser and editor extensions (exit 1 on changes)")
    extensions_sub = extensions.add_subparsers(dest="extensions_command", required=True)
    for name, text in (("baseline", "record every browser and editor extension installed now"),
                       ("check", "report extensions added, those that gained permissions, and those removed"),
                       ("accept", "after review, record the current extensions as the new baseline")):
        command = extensions_sub.add_parser(name, help=text)
        command.add_argument("--manifest", type=Path,
                             help="baseline file (default ~/.config/megalodon/extensions.json)")
        if name == "baseline":
            command.add_argument("--replace", action="store_true", help="overwrite an existing baseline")
        if name == "check":
            command.add_argument("--alert", action="store_true",
                                 help="also send a summary to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    exposure = sub.add_parser(
        "exposure", help="rank which internet-facing service to close first, as context (changes nothing)")
    exposure_sub = exposure.add_subparsers(dest="exposure_command", required=True)
    command = exposure_sub.add_parser(
        "rank", help="rank exposed services from the last doors and vulns checks and recent attacks (exit 1 if any)")
    command.add_argument("--hours", type=_bounded_cli_integer("hours", 1, MAX_HOURS), default=168,
                         help="how far back to count attacks on a service (default 168)")
    command.add_argument("--results-dir", type=Path,
                         help="where kept check results are (default ~/.local/state/megalodon/results)")

    listeners = sub.add_parser(
        "listeners", help="baseline and check which programs listen for connections (exit 1 on changes, Linux)")
    listeners_sub = listeners.add_subparsers(dest="listeners_command", required=True)
    for name, text in (("baseline", "record every listening port, where it is reachable and which program owns it"),
                       ("check", "report new listeners, ports taken over by another program and wider exposure"),
                       ("watch", "check every few seconds and report each change once, and, as root, listeners that "
                                 "opened and closed in between, as JSON lines"),
                       ("accept", "after review, record the current listeners as the new baseline")):
        command = listeners_sub.add_parser(name, help=text)
        command.add_argument("--manifest", type=Path, help="baseline file (default ~/.config/megalodon/listeners.json)")
        if name == "baseline":
            command.add_argument("--replace", action="store_true", help="overwrite an existing baseline")
        if name == "watch":
            command.add_argument("--interval", type=_bounded_cli_seconds("interval", 0.05, 3600), default=10.0, help="seconds between checks (default 10)")
        if name in ("check", "watch"):
            command.add_argument("--alert", action="store_true",
                                 help="also send findings to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    ancestry = sub.add_parser(
        "ancestry", help="catch web, database, mail and local AI servers starting shells or attack tools (Linux)")
    ancestry_sub = ancestry.add_subparsers(dest="ancestry_command", required=True)
    for name, text in (("check", "review the processes running now (exit 1 on findings)"),
                       ("watch", "report each program a service starts, as it starts, as JSON lines"),
                       ("allow", "after review, allow one service program to start one program")):
        command = ancestry_sub.add_parser(name, help=text)
        command.add_argument("--allow-file", type=Path,
                             help="allowed pairs (default ~/.config/megalodon/ancestry-allow.json)")
        if name == "allow":
            command.add_argument("service", help="the service's executable path, e.g. /usr/lib/postgresql/16/bin/postgres")
            command.add_argument("program", help="the program it may start, e.g. /usr/bin/dash")
            continue
        if name == "watch":
            command.add_argument("--interval", type=_bounded_cli_seconds("interval", 0.05, 3600), default=0.25,
                                 help="seconds between /proc scans when not root (default 0.25)")
            command.add_argument("--respond", action="store_true", help=RESPOND_HELP)
            command.add_argument("--trace-execs", action="store_true",
                                 help="as root, load a small eBPF program and judge each program from the kernel's "
                                      "own record of its start, so one gone before the watch reads it is still "
                                      "judged; it is removed when the watch stops")
        command.add_argument("--alert", action="store_true",
                             help="also send findings to the [alerts] destinations in the settings file")
        command.add_argument("--config", type=Path,
                             help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    devices = sub.add_parser(
        "devices", help="baseline and check USB devices, keyboards, network adapters and removable disks (Linux)")
    devices_sub = devices.add_subparsers(dest="devices_command", required=True)
    for name, text in (("baseline", "record the devices attached now"),
                       ("check", "report new keyboards, network adapters, storage and Thunderbolt devices "
                                 "(exit 1 on findings)"),
                       ("watch", "check every few seconds and print each new device once, as JSON lines"),
                       ("accept", "after review, record the current devices as the new baseline")):
        command = devices_sub.add_parser(name, help=text)
        command.add_argument("--manifest", type=Path, help="baseline file (default ~/.config/megalodon/devices.json)")
        if name == "baseline":
            command.add_argument("--replace", action="store_true", help="overwrite an existing baseline")
        if name == "watch":
            command.add_argument("--interval", type=_bounded_cli_seconds("interval", 0.05, 3600), default=2.0,
                                 help="seconds between checks when no device event arrives (default 2)")
            command.add_argument("--poll", action="store_true",
                                 help="check every interval only, without listening for the kernel's device events")
            command.add_argument("--respond", action="store_true",
                                 help="decide each new device at once with the response engine, and carry out what "
                                      "the enforcement policy allows (such as block_device)")
        if name in ("check", "watch"):
            command.add_argument("--alert", action="store_true",
                                 help="also send findings to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    webroot = sub.add_parser(
        "webroot", help="baseline and check web roots for dropped scripts, hidden code and web shells")
    webroot_sub = webroot.add_subparsers(dest="webroot_command", required=True)
    for name, text in (("baseline", "record the server-side scripts under the web roots, reporting any web shell "
                                    "already there"),
                       ("check", "report new and changed scripts, hidden code and web-shell shapes (exit 1 on "
                                 "findings)"),
                       ("watch", "look at each file as it is written, and report scripts dropped and soon deleted, "
                                 "as JSON lines (Linux)"),
                       ("accept", "after review, record the current scripts as the new baseline")):
        command = webroot_sub.add_parser(name, help=text)
        command.add_argument("--manifest", type=Path, help="baseline file (default ~/.config/megalodon/webroot.json)")
        command.add_argument("--root", action="append", dest="roots",
                             help="a web document root (repeatable; default /var/www, /srv/www, /srv/http, ... "
                                  "or the baseline's roots)")
        if name == "baseline":
            command.add_argument("--replace", action="store_true", help="overwrite an existing baseline")
        if name in ("check", "watch"):
            command.add_argument("--alert", action="store_true",
                                 help="also send a summary to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    egress = sub.add_parser(
        "egress", help="learn which programs connect out, and report new ones and dropped tools phoning home")
    egress_sub = egress.add_subparsers(dest="egress_command", required=True)
    for name, text in (("learn", "record the programs connecting out now, and for --minutes more"),
                       ("check", "report programs connecting out that are not in the baseline (exit 1 on findings)"),
                       ("watch", "report each new outgoing program as it connects, as JSON lines"),
                       ("allow", "after review, record a program (and optionally a port) as normal")):
        command = egress_sub.add_parser(name, help=text)
        command.add_argument("--manifest", type=Path, help="baseline file (default ~/.config/megalodon/egress.json)")
        if name == "learn":
            command.add_argument("--minutes", type=_bounded_cli_seconds("minutes", 0, 7 * 24 * 60), default=0, help="keep learning this long (default 0)")
            command.add_argument("--include-private", action="store_true",
                                 help="also learn and watch connections to private (LAN) addresses")
        if name == "allow":
            command.add_argument("program", nargs="?", help="the program as reported, e.g. /opt/vendor/agent")
            command.add_argument("--port", help="also allow this port, written tcp/443 or udp/53")
            command.add_argument("--destination",
                                 help="instead, allow a port and network for connections too short to name their "
                                      "program, written tcp/443@203.0.113.0/24")
        if name == "watch":
            command.add_argument("--interval", type=_bounded_cli_seconds("interval", 0.05, 3600), default=1.0, help="seconds between scans (default 1)")
            command.add_argument("--no-names", action="store_true",
                                 help="do not read DNS answers and TLS server names to name destinations")
            command.add_argument("--watchlist", type=Path,
                                 help="domain watchlist (default [threat_detection] watchlist_path in the settings)")
            command.add_argument("--respond", action="store_true", help=RESPOND_HELP)
            command.add_argument("--trace-connects", action="store_true",
                                 help="as root, load a small eBPF program that names the program behind every TCP "
                                      "connection, so ones too short for a scan are named too; it is removed when "
                                      "the watch stops")
        if name in ("check", "watch"):
            command.add_argument("--alert", action="store_true",
                                 help="also send findings to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    ebpf = sub.add_parser(
        "ebpf", help="baseline and check loaded eBPF programs, the kernel code modern rootkits use (root)")
    ebpf_sub = ebpf.add_subparsers(dest="ebpf_command", required=True)
    for name, text in (("baseline", "record the loaded eBPF programs, pinned objects and the unprivileged setting"),
                       ("check", "report new, changed and hidden programs (exit 1 on findings)"),
                       ("accept", "after review, record the current programs")):
        command = ebpf_sub.add_parser(name, help=text)
        command.add_argument("--manifest", type=Path, help="baseline file (default ~/.config/megalodon/ebpf.json)")
        if name == "baseline":
            command.add_argument("--replace", action="store_true", help="overwrite an existing baseline")
        if name == "check":
            command.add_argument("--alert", action="store_true",
                                 help="also send findings to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    memory = sub.add_parser(
        "memory", help="find code that lives only in process memory, and save it before the process is gone (root)")
    memory_sub = memory.add_subparsers(dest="memory_command", required=True)
    inspect_cmd = memory_sub.add_parser("inspect", help="list a process's executable memory and flag what is suspicious")
    inspect_cmd.add_argument("pid", type=int)
    memory_sub.add_parser("sweep", help="inspect every process (exit 1 on findings)")
    capture_cmd = memory_sub.add_parser("capture", help="save a process's suspicious memory into a sealed bundle")
    capture_cmd.add_argument("pid", type=int)
    capture_cmd.add_argument("--start", type=int,
                             help="the process's start time as reported; refuses if the PID now names another process")
    capture_cmd.add_argument("--output", type=Path, help="bundle folder (default under ~/.local/share/megalodon/evidence)")
    capture_cmd.add_argument("--all", action="store_true", help="save every readable region, not only suspicious ones")
    capture_cmd.add_argument("--limit-mb", type=int, default=256, help="stop saving after this much (default 256)")
    capture_cmd.add_argument("--with-command-line", action="store_true",
                             help="also save the command line, which can hold passwords and tokens")

    hardening = sub.add_parser(
        "hardening", help="baseline and check protections that get weaker, file capabilities and root's search path")
    hardening_sub = hardening.add_subparsers(dest="hardening_command", required=True)
    for name, text in (("baseline", "record the hardening review, file capabilities and root's search path"),
                       ("check", "report what got weaker or became a way to root (exit 1 on findings)"),
                       ("accept", "after review, record the current state")):
        command = hardening_sub.add_parser(name, help=text)
        command.add_argument("--manifest", type=Path,
                             help="baseline file (default ~/.config/megalodon/hardening.json)")
        if name == "baseline":
            command.add_argument("--replace", action="store_true", help="overwrite an existing baseline")
        if name == "check":
            command.add_argument("--alert", action="store_true",
                                 help="also send findings to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    graph = sub.add_parser(
        "exec-graph", help="learn which programs each program starts and report a new one where what it starts had "
                           "settled (Good-Turing missing mass; Linux)")
    graph_sub = graph.add_subparsers(dest="graph_command", required=True)
    for name, text in (("check", "read the running processes, report new parent-child pairs whose parent's children "
                                 "had settled, then learn them (exit 1 on findings)"),
                       ("show", "list each learned parent with its counted starts, children and missing mass")):
        command = graph_sub.add_parser(name, help=text)
        command.add_argument("--model", type=Path,
                             help="learned graph (default ~/.config/megalodon/exec-graph.json)")
        if name == "check":
            command.add_argument("--no-record", action="store_true", help="report only; do not learn this run")
            command.add_argument("--from-log", nargs="?", type=Path, const=Path("~/.local/state/megalodon/commands.jsonl"),
                                 metavar="LOG", help="read the starts the command log wrote since the last run "
                                                     "instead of the running processes (default log "
                                                     "~/.local/state/megalodon/commands.jsonl)")
            command.add_argument("--root", type=Path, default=Path("/"), help=argparse.SUPPRESS)

    pressure = sub.add_parser(
        "pressure", help="whether this machine is asked for more connections or packets than it can take, from Linux's "
                         "own counters")
    pressure_check = pressure.add_subparsers(dest="pressure_command", required=True).add_parser(
        "check", help="name what rose since the last run (exit 1 on findings); no packet capture and no root needed")
    pressure_check.add_argument("--state", type=Path,
                                help="where the last run is kept (default ~/.local/state/megalodon/pressure.json)")
    pressure_check.add_argument("--no-record", action="store_true",
                                help="compare only; the next run compares with the same earlier one")
    pressure_check.add_argument("--alert", action="store_true",
                                help="also send findings to the [alerts] destinations in the settings file")
    pressure_check.add_argument("--config", type=Path,
                                help="settings file for --alert (default ~/.config/megalodon/settings.toml)")
    defense_status = sub.add_parser(
        "defense", help="which stages of an attack are being watched for here, and what is off"
    ).add_subparsers(dest="defense_command", required=True).add_parser(
        "status", help="for each stage: what watches for it, what is off, what turning it on would record, and the "
                       "exact setting; changes nothing")
    defense_status.add_argument("--config", default="~/.config/megalodon/settings.toml",
                                help="the settings file network recording uses (default "
                                     "~/.config/megalodon/settings.toml)")
    defense_status.add_argument("--policy", type=Path, help="response policy (default "
                                                            "~/.config/megalodon/response-policy.toml)")
    defense_status.add_argument("--json", action="store_true", help="print the whole result as JSON")
    trust = sub.add_parser(
        "trust", help="baseline and check trusted root certificates, browser certificate databases and certificate "
                      "overrides")
    trust_sub = trust.add_subparsers(dest="trust_command", required=True)
    for name, text in (("baseline", "record the trusted roots and certificate settings; report local roots and "
                                    "checks already off"),
                       ("check", "report roots added, programs pointed at other bundles and certificate checks "
                                 "turned off (exit 1 on findings)"),
                       ("accept", "after review, record the current state")):
        command = trust_sub.add_parser(name, help=text)
        command.add_argument("--manifest", type=Path, help="baseline file (default ~/.config/megalodon/trust.json)")
        if name == "baseline":
            command.add_argument("--replace", action="store_true", help="overwrite an existing baseline")
        if name == "check":
            command.add_argument("--alert", action="store_true",
                                 help="also send findings to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")
    packages = sub.add_parser(
        "packages", help="baseline and check package sources, signing keys and package manager hooks")
    packages_sub = packages.add_subparsers(dest="packages_command", required=True)
    for name, text in (("baseline", "record the package sources, signing keys and hooks; report checks already off"),
                       ("check", "report keys, sources and hooks added and signature checks weakened (exit 1 on "
                                 "findings)"),
                       ("accept", "after review, record the current state")):
        command = packages_sub.add_parser(name, help=text)
        command.add_argument("--manifest", type=Path,
                             help="baseline file (default ~/.config/megalodon/packages.json)")
        if name == "baseline":
            command.add_argument("--replace", action="store_true", help="overwrite an existing baseline")
        if name == "check":
            command.add_argument("--alert", action="store_true",
                                 help="also send findings to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")
    command = packages_sub.add_parser(
        "inventory", help="write the installed packages as a CycloneDX 1.7 file (a new file; nothing is sent; "
                          "exit 1 when part of a package list could not be read)")
    command.add_argument("output", type=Path, help="new file to write; an existing file is never replaced")

    secrets = sub.add_parser(
        "secrets", help="find private keys, tokens and passwords other people can read, on command lines, or under "
                        "web roots")
    secrets_sub = secrets.add_subparsers(dest="secrets_command", required=True)
    for name, text in (("scan", "report every exposed secret now (exit 1 on findings); records nothing"),
                       ("baseline", "scan, report everything found, and record it as reviewed"),
                       ("check", "report exposed secrets not in the baseline (exit 1 on findings)"),
                       ("accept", "after review, record the current findings")):
        command = secrets_sub.add_parser(name, help=text)
        if name != "scan":
            command.add_argument("--manifest", type=Path,
                                 help="baseline file (default ~/.config/megalodon/secrets.json)")
        if name in ("scan", "baseline"):
            command.add_argument("--path", action="append", default=None,
                                 help="search this folder instead of the default ones (repeatable)")
        if name == "baseline":
            command.add_argument("--replace", action="store_true", help="overwrite an existing baseline")
        if name == "check":
            command.add_argument("--alert", action="store_true",
                                 help="also send findings to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    command = secrets_sub.add_parser("reach", help="after a break-in, list the secrets an account, a service or an "
                                                   "incident's account could read, in the order to replace them")
    chosen = command.add_mutually_exclusive_group(required=True)
    chosen.add_argument("--account", help="the account, such as www-data, or its number")
    chosen.add_argument("--service", help="a systemd service, such as myapp.service: its account and the files it is given")
    chosen.add_argument("--incident", help="an incident ID from `megalodon timeline list`")
    command.add_argument("--path", action="append", default=None,
                         help="search this folder instead of the default ones (repeatable)")
    command.add_argument("--ledger", type=Path, help="the response engine's shadow ledger, for --incident")
    command.add_argument("--format", choices=("text", "json"), default="text")

    report = sub.add_parser(
        "report", help="one security report for this machine in plain language: every check's latest result, "
                       "incidents, how the protection is set up, and your choices for each finding")
    report.add_argument("--format", choices=("text", "html", "json"), default="text",
                        help="text for the terminal (default), html for a page to open, json for programs")
    report.add_argument("--output", type=Path,
                        help="write the report to this file, mode 600, instead of printing it")
    report.add_argument("--hours", type=_bounded_cli_integer("hours", 1, 8784), default=168, help="incidents of the last HOURS (default a week)")
    report.add_argument("--all", action="store_true",
                        help="list every kept finding of each check, not only the first 25")
    report.add_argument("--looked", action="store_true",
                        help="you have looked: once this report is shown, the next one says what is new since now")
    review = sub.add_parser(
        "review", help="go through the report's findings one at a time and choose what to do; a command runs only "
                       "after you confirm it")
    review.add_argument("--hours", type=_bounded_cli_integer("hours", 1, 8784), default=168, help="incidents of the last HOURS (default a week)")
    timeline = sub.add_parser(
        "timeline", help="each incident's findings, decisions and actions in order, from every check")
    timeline_sub = timeline.add_subparsers(dest="timeline_command", required=True)
    command = timeline_sub.add_parser("push", help="send events not yet sent to the fleet collector, signed with this "
                                                   "machine's heartbeat key")
    command.add_argument("--config", type=Path, help="heartbeat configuration (default "
                                                     "~/.config/megalodon/heartbeat.json)")
    command.add_argument("--url", help="the collector's /events address (default: the heartbeat address with "
                                       "/events in place of /heartbeat)")
    command.add_argument("--dry-run", action="store_true", help="count what would be sent; send nothing")
    command.add_argument("--ledger", type=Path, help="the response engine's shadow ledger")
    command.add_argument("--journal", type=Path, help="the enforcement journal")
    for name, text in (("list", "incidents with activity in the last --hours, worst first"),
                       ("show", "one incident in order, or every incident that involved --entity")):
        command = timeline_sub.add_parser(name, help=text)
        if name == "list":
            command.add_argument("--hours", type=_bounded_cli_integer("hours", 1, MAX_HOURS), default=168,
                                 help="how far back (default 168)")
        else:
            command.add_argument("incident", nargs="?", help="incident ID, or the start of one")
            command.add_argument("--entity", help="KIND:VALUE, such as address:203.0.113.7, file:/tmp/x, "
                                                  "process:/usr/bin/curl or account:svc")
            command.add_argument("--output", type=Path, help="write the result to this file (mode 600)")
        command.add_argument("--format", choices=("json", "text") + (("html",) if name == "show" else ()),
                             default="text", help="output format (default text)")
        command.add_argument("--ledger", type=Path, help="the response engine's shadow ledger (the observation "
                                                         "log is read beside it)")
        command.add_argument("--journal", type=Path, help="the enforcement journal")

    command = timeline_sub.add_parser("names", help="look for names published from real break-ins, such as zz4470, in "
                                                    "the order of their number: a clue, never proof")
    command.add_argument("--days", type=_bounded_cli_integer("days", 1, 3650), default=30,
                         help="how far back (default 30)")
    command.add_argument("--path", action="append", default=None,
                         help="search this folder instead of the default ones (repeatable)")
    command.add_argument("--web-log", action="append", default=None, type=Path,
                         help="read this web log instead of the usual ones (repeatable)")
    command.add_argument("--command-log", type=Path, help="the command log, if it is not in the usual place")
    command.add_argument("--format", choices=("json", "text"), default="text")
    command.add_argument("--ledger", type=Path, help="the response engine's shadow ledger")
    command.add_argument("--journal", type=Path, help="the enforcement journal")

    commands = sub.add_parser(
        "commands", help="a signed log of every program started on this machine, that cannot be quietly rewritten")
    commands_sub = commands.add_subparsers(dest="commands_command", required=True)
    command = commands_sub.add_parser("init", help="start a log and print its first key once; keep the key off "
                                                   "this machine")
    command.add_argument("--key-file", type=Path, help="write the key to this file (mode 600) instead of printing "
                                                       "it, to move it off this machine")
    command.add_argument("--replace", action="store_true",
                         help="start a new log with a new key; the old log is kept under another name")
    command = commands_sub.add_parser("record", help="record every started program until stopped (root sees all)")
    command.add_argument("--keep-secrets", action="store_true",
                         help="do not blank passwords and tokens on command lines")
    command.add_argument("--trace-execs", action="store_true",
                         help="as root, load a small eBPF program and record each program from the kernel's own "
                              "record of its start, so one gone at once keeps its arguments and folder; it is "
                              "removed when recording stops")
    command = commands_sub.add_parser("verify", help="check every line against the first key (exit 1 on findings)")
    command.add_argument("--key-file", type=Path, required=True,
                         help="mode-600 file holding the key `commands init` printed; never pass the key on a "
                              "command line, where it would be recorded")
    command.add_argument("--expect-sequence", type=int,
                         help="the last line the heartbeat carried off the machine; a log ending earlier was cut")
    command.add_argument("--from-sequence", type=int, default=1,
                         help="start here: rotated files before this line were moved off the machine on purpose")
    command = commands_sub.add_parser("show", help="list recorded programs (does not verify: use verify)")
    command.add_argument("--since", help="only from this time on, such as 2026-11-19T12:00 (UTC unless it names a zone)")
    command.add_argument("--uid", type=int, help="only this account, as it ran or as it logged in")
    command.add_argument("--contains", help="only commands containing this text")
    command.add_argument("--limit", type=_bounded_cli_integer("limit", 1, 10_000_000), default=500, help="the newest N (default 500)")
    command.add_argument("--format", choices=("text", "json"), default="text")
    commands_sub.add_parser("status", help="the last line written and the key's fingerprint")
    for command in commands_sub.choices.values():
        command.add_argument("--log", type=Path, help="the log (default ~/.local/state/megalodon/commands.jsonl)")
        command.add_argument("--state", type=Path,
                             help="the recorder's state (default ~/.local/state/megalodon/commands-state.json)")

    containers = sub.add_parser(
        "containers", help="baseline and check containers for escapes and for ways out to the host (root)")
    containers_sub = containers.add_subparsers(dest="containers_command", required=True)
    for name, text in (("baseline", "record the running containers, the escape hooks and the container exposures"),
                       ("check", "report escapes and containers that became riskier (exit 1 on findings)"),
                       ("accept", "after review, record the current containers"),
                       ("watch", "as root, load a small eBPF program and report each program started in the "
                                 "host's mount namespace from a container, as it starts, as JSON lines")):
        command = containers_sub.add_parser(name, help=text)
        if name != "watch":
            command.add_argument("--manifest", type=Path,
                                 help="baseline file (default ~/.config/megalodon/containers.json)")
        if name == "baseline":
            command.add_argument("--replace", action="store_true", help="overwrite an existing baseline")
        if name == "watch":
            command.add_argument("--respond", action="store_true", help=RESPOND_HELP)
        if name in ("check", "watch"):
            command.add_argument("--alert", action="store_true",
                                 help="also send findings to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    apk = sub.add_parser("apk", help="check Android app files offline for debug signing, backup, and open "
                                      "components (nothing is installed or run)")
    apk_sub = apk.add_subparsers(dest="apk_command", required=True)
    command = apk_sub.add_parser("check", help="report risky settings in each APK (exit 1 on findings)")
    command.add_argument("files", nargs="+", type=Path, metavar="FILE.apk")

    mail = sub.add_parser("mail", help="check a saved email offline for phishing and malware marks "
                                       "(no link is opened, no attachment is run)")
    mail_sub = mail.add_subparsers(dest="mail_command", required=True)
    mail_check = mail_sub.add_parser("check", help="report suspicious signs in one .eml file (exit 1 on findings)")
    mail_check.add_argument("file", type=Path, metavar="FILE.eml")
    mail_check.add_argument("--trusted-results", action="append", default=[], metavar="AUTHSERV-ID",
                            help="an Authentication-Results authserv-id your mail provider stamps (e.g. "
                                 "mx.google.com); repeat for several. Only results from these are believed, "
                                 "because a sender can write their own.")
    mail_check.add_argument("--config", help="config file whose threat_detection.lookalike_domains names the "
                                             "domains to check senders and links against")

    firmware = sub.add_parser("firmware", help="look inside firmware images and update packages offline for "
                                                "private keys, and keys shared between files (nothing is run)")
    firmware_sub = firmware.add_subparsers(dest="firmware_command", required=True)
    command = firmware_sub.add_parser("keys", help="report private, shared and weak keys (exit 1 on findings)")
    command.add_argument("paths", nargs="+", type=Path, metavar="FILE_OR_FOLDER")

    rhythm = sub.add_parser("rhythm", help="fit a Dirac comb to outbound contacts: beacons the interval rule "
                                            "misses, and expected rhythms that went silent (read-only)")
    rhythm_sub = rhythm.add_subparsers(dest="rhythm_command", required=True)
    command = rhythm_sub.add_parser("check", help="report BEACON_COMB and RHYTHM_SILENT (exit 1 on findings)")
    command.add_argument("--input", type=Path, action="append", metavar="FILE",
                         help="JSON lines (time, src, dst, port, protocol, flags) or a Zeek conn.log; "
                              "repeatable. Without it, the audit store's events are read")
    command.add_argument("--hours", type=float, default=72.0,
                         help="how far back to read the audit store (default 72; ignored with --input)")
    command.add_argument("--expected", type=Path, metavar="FILE",
                         help="expected rhythms, one per line: ADDRESS[/PREFIX][:PORT] [label]")
    command.add_argument("--as-of", metavar="TIME",
                         help="UTC time to judge overdue callbacks at (default: now for the store, the newest "
                              "record for --input)")
    command.add_argument("--max-jitter", type=float, default=0.5,
                         help="widest sleep jitter a tooth tolerates, 0-0.9 (default 0.5)")
    command.add_argument("--min-teeth", type=int, default=8, help="gaps that must sit on the comb (default 8)")
    command.add_argument("--silent-teeth", type=int, default=3,
                         help="overdue callbacks before a rhythm is reported silent (default 3)")
    command.add_argument("--html", type=Path, metavar="FILE",
                         help="also write the comb strip view, a static HTML file with no script")
    command.add_argument("--alert", action="store_true",
                         help="also send findings the previous kept check did not have to the [alerts] destinations")
    command.add_argument("--config", help="explicit TOML settings file (for the audit store path and --alert)")

    boot = sub.add_parser(
        "boot", help="baseline and check the kernel, initramfs, bootloader and boot-time protections")
    boot_sub = boot.add_subparsers(dest="boot_command", required=True)
    for name, text in (("baseline", "record the boot files and the kernel's boot-time protections"),
                       ("check", "report boot changes no package update explains, and weakened protections "
                                 "(exit 1 on findings)"),
                       ("accept", "after a reviewed kernel or bootloader update, record the current state")):
        command = boot_sub.add_parser(name, help=text)
        command.add_argument("--manifest", type=Path, help="baseline file (default ~/.config/megalodon/boot.json)")
        if name == "baseline":
            command.add_argument("--replace", action="store_true", help="overwrite an existing baseline")
        if name == "check":
            command.add_argument("--alert", action="store_true",
                                 help="also send findings to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    clock = sub.add_parser(
        "clock", help="report whether the clock is synchronized and whether it stepped, and label uncertain times")
    clock_sub = clock.add_subparsers(dest="clock_command", required=True)
    command = clock_sub.add_parser("check", help="read the synchronization state and source, measure any step since "
                                                 "the previous check, and label the interval (exit 1 on findings)")
    command.add_argument("--state", type=Path, help="previous reading (default ~/.local/state/megalodon/clock.json)")
    command.add_argument("--log", type=Path,
                         help="interval log (default ~/.local/state/megalodon/clock-quality.jsonl)")
    command.add_argument("--alert", action="store_true",
                         help="also send findings to the [alerts] destinations in the settings file")
    command.add_argument("--config", type=Path,
                         help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    tpm = sub.add_parser(
        "tpm", help="replay the firmware's measured-boot event log against the TPM's PCRs (read-only)")
    tpm_sub = tpm.add_subparsers(dest="tpm_command", required=True)
    for name, text in (("baseline", "record the replayed PCR values"),
                       ("check", "replay the event log, compare it with the PCRs and the baseline (exit 1 on "
                                 "findings)"),
                       ("accept", "after a reviewed firmware or bootloader update, record the current replay")):
        command = tpm_sub.add_parser(name, help=text)
        command.add_argument("--manifest", type=Path, help="baseline file (default ~/.config/megalodon/tpm.json)")
        if name == "baseline":
            command.add_argument("--replace", action="store_true", help="overwrite an existing baseline")
        if name == "check":
            command.add_argument("--alert", action="store_true",
                                 help="also send findings to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    crypto = sub.add_parser(
        "crypto", help="inventory host cryptography and label each item's NIST IR 8547 transition era (read-only)")
    crypto_sub = crypto.add_subparsers(dest="crypto_command", required=True)
    command = crypto_sub.add_parser("inventory", help="list SSH host keys and algorithms, the crypto policy, package "
                                                      "signing keys and service certificates")
    command.add_argument("--cert", action="append", type=Path, default=[],
                         help="also read this PEM or DER certificate (repeatable); its use is recorded as unknown")
    command.add_argument("--root", type=Path, default=Path("/"), help=argparse.SUPPRESS)
    command = crypto_sub.add_parser(
        "keys", help="test RSA public keys, certificates and keyrings for shared primes, close primes, small factors "
                     "and the ROCA fingerprint (read-only; no private key is opened)")
    command.add_argument("paths", nargs="+", type=Path, metavar="PATH",
                         help="public key, authorized_keys, known_hosts, certificate or keyring file, or a folder")

    logins = sub.add_parser(
        "logins", help="learn who logs in from where, how and when, and report successful logins that do not fit")
    logins_sub = logins.add_subparsers(dest="logins_command", required=True)
    for name, text in (("learn", "build or extend the baseline from past logs (also how to accept reviewed logins)"),
                       ("check", "report new logins, sudo and su that do not fit the baseline (exit 1 on findings)")):
        command = logins_sub.add_parser(name, help=text)
        command.add_argument("--manifest", type=Path, help="baseline file (default ~/.config/megalodon/logins.json)")
        command.add_argument("--log", action="append", dest="logs",
                             help="auth log, wtmp file, or - for journal output on standard input (repeatable; "
                                  "default /var/log/auth.log, /var/log/secure, then /var/log/wtmp)")
        if name == "check":
            command.add_argument("--all", action="store_true", help="judge every event, not only those since the "
                                                                    "last check")
            command.add_argument("--alert", action="store_true",
                                 help="also send findings to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    lookup = sub.add_parser(
        "lookup", help="every record kept on this machine of one address, program, package or CVE")
    lookup.add_argument("value", help="such as 203.0.113.7, /usr/sbin/sshd, openssl or CVE-2024-3094")
    lookup.add_argument("--format", choices=("text", "json"), default="text", help="output format (default text)")
    lookup.add_argument("--config", type=Path, help="settings file that names the traffic store and the watchlist "
                                                    "(default ~/.config/megalodon/settings.toml)")

    epss = sub.add_parser(
        "epss", help="keep FIRST's daily EPSS exploitation-likelihood scores locally and look CVEs up in them")
    epss_sub = epss.add_subparsers(dest="epss_command", required=True)
    command = epss_sub.add_parser("import", help="check a saved daily scores file (.csv or .csv.gz) and keep it")
    command.add_argument("file", type=Path)
    epss_sub.add_parser("update", help="fetch FIRST's current scores through the fixed download worker and keep "
                                       "them (the only command here that connects anywhere)")
    command = epss_sub.add_parser("lookup", help="each CVE's score and percentile in the kept edition, highest first")
    command.add_argument("cves", nargs="*", metavar="CVE")
    command.add_argument("--from", dest="source", type=Path,
                         help="also look up every CVE ID named in this local text or JSON file")

    cve = sub.add_parser(
        "cve", help="keep CVE Program records (with CISA's SSVC exploitation decision points) for the CVEs you name")
    cve_sub = cve.add_subparsers(dest="cve_command", required=True)
    command = cve_sub.add_parser("lookup", help="each CVE's record summary: SSVC, CVSS, weakness and affected "
                                                "versions; fetches records not kept yet unless --offline")
    command.add_argument("cves", nargs="*", metavar="CVE")
    command.add_argument("--from", dest="source", type=Path,
                         help="also look up every CVE ID named in this local text or JSON file")
    command.add_argument("--offline", action="store_true", help="read kept records only; connect nowhere")
    cve_sub.add_parser("refresh", help="fetch again the kept records that the CVE list's 30-day change log shows "
                                       "changed (exit 1 if any failed)")

    attack = sub.add_parser("attack", help="look up MITRE ATT&CK technique IDs offline (names, tactics, status)")
    attack_sub = attack.add_subparsers(dest="attack_command", required=True)
    command = attack_sub.add_parser("lookup", help="name, tactics and status of each technique ID "
                                                   "(exit 1 if any ID is unknown)")
    command.add_argument("ids", nargs="+", metavar="ID", help="technique IDs such as T1190 or T1505.003")
    misp = sub.add_parser("misp", help="export stored findings as one MISP event file for your own MISP")
    misp_sub = misp.add_subparsers(dest="misp_command", required=True)
    command = misp_sub.add_parser(
        "export", help="write the newest stored findings' public addresses and domains as a MISP event JSON file "
                       "(a new file; nothing is sent; to_ids is always false)")
    command.add_argument("output", type=Path, help="new file to write; an existing file is never replaced")
    command.add_argument("--limit", type=_bounded_cli_integer("--limit", 1, 2000), default=200,
                         help="newest findings to read (1-2000, default 200)")
    command.add_argument("--tlp", choices=("clear", "green", "amber", "amber+strict", "red"), default="amber",
                         help="TLP tag for the event (default amber)")
    command.add_argument("--exercise", action="store_true",
                         help="tag the event exercise:generic (lab or replayed data); sample findings always are")
    command.add_argument("--include-internal", action="store_true",
                         help="also export private, loopback and other non-public addresses")
    command.add_argument("--info", help="event title (default 'MEGALODON findings export')")
    command.add_argument("--config", type=Path, help="explicit TOML settings file")
    command = misp_sub.add_parser(
        "sightings", help="write threat-feed indicator matches as a MISP sightings file for your own MISP "
                          "(a new file; nothing is sent)")
    command.add_argument("output", type=Path, help="new file to write; an existing file is never replaced")
    command.add_argument("--limit", type=_bounded_cli_integer("--limit", 1, 2000), default=500,
                         help="newest IOC_MATCH findings to read (1-2000, default 500)")
    command.add_argument("--include-watchlist", action="store_true",
                         help="also report matches on your own watchlist, not only on feed indicators")
    command.add_argument("--source", default="MEGALODON", help="sighting source name (default MEGALODON)")
    command.add_argument("--config", type=Path, help="explicit TOML settings file")
    command = misp_sub.add_parser(
        "share-check", help="check a MISP event file before sharing it with another organisation: TLP, exercise "
                            "tags, non-public addresses and blocked tags or types (exit 1 if it should not go)")
    command.add_argument("event", type=Path, help="MISP event JSON file, such as one `misp export` wrote")
    command.add_argument("--rules", type=Path,
                         help="JSON rules: allowed_tlp, blocked_tags, blocked_attribute_types, "
                              "blocked_attribute_categories, blocked_distribution_levels")
    command.add_argument("--allow-exercise", action="store_true",
                         help="allow an event tagged exercise:* (sharing with exercise partners)")

    siem = sub.add_parser("siem", help="export stored findings as ECS or OCSF records for your own SIEM")
    siem_sub = siem.add_subparsers(dest="siem_command", required=True)
    command = siem_sub.add_parser(
        "export", help="write the findings stored last as one JSON record a line, in ECS 9.5.0 or OCSF 1.9.0 "
                       "(a new file; nothing is sent), and count what was left out")
    command.add_argument("output", type=Path, help="new file to write; an existing file is never replaced")
    command.add_argument("--format", choices=("ecs", "ocsf"), required=True, help="the names your SIEM expects")
    command.add_argument("--limit", type=_bounded_cli_integer("--limit", 1, 10000), default=1000,
                         help="findings to read, last stored first (1-10000, default 1000)")
    command.add_argument("--include-sample", action="store_true",
                         help="also write findings from the bundled sample, which are synthetic")
    command.add_argument("--config", type=Path, help="explicit TOML settings file")

    credentials = sub.add_parser(
        "credentials", help="report programs opening SSH keys, browser password stores, app logins, cloud tokens and wallets")
    credentials_sub = credentials.add_subparsers(dest="credentials_command", required=True)
    for name, text in (("watch", "report each unexpected open of a credential file as it happens, as JSON lines"),
                       ("check", "report unexpected programs holding credential files open now (exit 1 on findings)"),
                       ("allow", "after review, allow one program to read one kind of credential")):
        command = credentials_sub.add_parser(name, help=text)
        command.add_argument("--allow-file", type=Path,
                             help="reviewed readers (default ~/.config/megalodon/credential-allow.json)")
        if name == "watch":
            command.add_argument("--respond", action="store_true", help=RESPOND_HELP)
            command.add_argument("--trace-execs", action="store_true",
                                 help="as root, load a small eBPF program that remembers every program as it "
                                      "starts, so a reader gone within microseconds is still named; it is "
                                      "removed when the watch stops")
        if name == "allow":
            command.add_argument("program", help="the program as reported, e.g. /usr/bin/rsync")
            command.add_argument("--category", default="any",
                                 help="ssh, browser, cloud, ai, passwords, keyring, wallet, ftp, discord, telegram, slack, "
                                      "signal, mail, system or any (default any)")
            continue
        command.add_argument("--alert", action="store_true",
                             help="also send findings to the [alerts] destinations in the settings file")
        command.add_argument("--config", type=Path,
                             help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    tamper = sub.add_parser(
        "tamper", help="notice when MEGALODON's code, schedule or configuration is changed or switched off")
    tamper_sub = tamper.add_subparsers(dest="tamper_command", required=True)
    for name, text in (("baseline", "record MEGALODON's code, scheduled units and configuration"),
                       ("check", "report changed code, removed, stopped or overdue watches and changed "
                                 "configuration (exit 1 on findings)"),
                       ("accept", "after an upgrade or a reviewed change, record the current state")):
        command = tamper_sub.add_parser(name, help=text)
        command.add_argument("--manifest", type=Path, help="baseline file (default ~/.config/megalodon/tamper.json)")
        if name == "baseline":
            command.add_argument("--replace", action="store_true", help="overwrite an existing baseline")
        if name == "check":
            command.add_argument("--alert", action="store_true",
                                 help="also send findings to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    heartbeat = sub.add_parser(
        "heartbeat", help="send a signed heartbeat off the machine, and check received ones for silence or forgery")
    heartbeat_sub = heartbeat.add_subparsers(dest="heartbeat_command", required=True)
    command = heartbeat_sub.add_parser("init", help="record the heartbeat destination and a new signing key")
    command.add_argument("--url", required=True, action="append",
                         help="where heartbeats are posted (https, or http to a private address); give it again for "
                              "a second collector, which gets the same heartbeats, timelines and evidence")
    command.add_argument("--replace", action="store_true", help="set a new destination and key")
    for name, text in (("add-url", "add a heartbeat destination, keeping the key (e.g. a second collector)"),
                       ("remove-url", "remove a heartbeat destination other than the first")):
        command = heartbeat_sub.add_parser(name, help=text)
        command.add_argument("url", help="the destination, as given to `heartbeat init`")
    command = heartbeat_sub.add_parser("send", help="post one signed heartbeat (exit 2 if it could not be delivered)")
    command.add_argument("--print", action="store_true", dest="print_only",
                         help="print the heartbeat instead of posting it")
    command = heartbeat_sub.add_parser("monitor", help="on another machine: report heartbeats that went silent, "
                                                       "were replayed or forged, or changed state (exit 1 on findings)")
    command.add_argument("--input", type=Path, help="received heartbeats as JSON lines (default: standard input)")
    command.add_argument("--key-file", type=Path, required=True,
                         help="mode-600 file holding the key that `heartbeat init` printed")
    command.add_argument("--max-gap", type=_bounded_cli_integer("max-gap", 0, MAX_GAP), default=900, help="seconds without a heartbeat before it is silent "
                                                                  "(default 900)")
    command.add_argument("--sensor", help="only heartbeats from this sensor name")
    command.add_argument("--alert", action="store_true", help="also send findings to this machine's alerts")
    command.add_argument("--config", type=Path, help="settings file for --alert")

    vulns = sub.add_parser(
        "vulns", help="security fixes waiting, kernels not booted and old code still running, exposed services first")
    vulns_sub = vulns.add_subparsers(dest="vulns_command", required=True)
    command = vulns_sub.add_parser("check", help="read the package manager's local lists (exit 1 on findings)")
    command.add_argument("--alert", action="store_true",
                         help="also send findings to the [alerts] destinations in the settings file")
    command.add_argument("--config", type=Path,
                         help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    vulns_sub.add_parser("mac", help="on a Mac: are Apple's fixes for the known Safari flaws installed? Reads the "
                                     "macOS and Safari versions only (exit 0 installed, 1 missing, 3 not known)")

    notices = vulns_sub.add_parser(
        "notices", help="keep Ubuntu's security notices, so `vulns check` can name the exact CVEs installed here")
    notices_sub = notices.add_subparsers(dest="notices_command", required=True)
    notices_sub.add_parser("update", help="fetch Canonical's archive (about 70 MB) through the fixed download worker "
                                          "and keep this release's notices")
    command = notices_sub.add_parser("import", help="keep them from a saved osv-all.tar.xz, or from the osv/usn "
                                                    "folder of Canonical's repository; connects nowhere")
    command.add_argument("path", type=Path)
    notices_sub.add_parser("evidence", help="fetch the CVE records of the CVEs found here (up to 200 a run), so "
                                            "exploited ones and public proofs of concept come first")
    notices_sub.add_parser("status", help="which notices are kept")

    doors = sub.add_parser(
        "doors", help="network services that let anyone in with no password: notebook servers, container APIs, "
                      "debuggers, databases, remote desktops")
    doors_sub = doors.add_subparsers(dest="doors_command", required=True)
    command = doors_sub.add_parser("check", help="ask each recognised service, with one harmless request, whether it "
                                                 "needs a login (exit 1 on findings)")
    command.add_argument("--alert", action="store_true",
                         help="also send findings to the [alerts] destinations in the settings file")
    command.add_argument("--config", type=Path,
                         help="settings file for --alert (default ~/.config/megalodon/settings.toml)")
    command = doors_sub.add_parser("allow", help="record a door you keep open on purpose, as SERVICE:PORT "
                                                 "(for example ollama:11434)")
    command.add_argument("door", help="SERVICE:PORT, as `doors check` names it")

    assistants = sub.add_parser(
        "assistants", help="AI assistants here (ChatGPT's Codex, Claude, Gemini, Grok) that another device can steer "
                           "(Linux)")
    assistants_sub = assistants.add_subparsers(dest="assistants_command", required=True)
    command = assistants_sub.add_parser("check", help="say which assistants run here, which have a remote mode on, and "
                                                      "how to turn it off (exit 1 on findings; changes nothing)")
    command.add_argument("--alert", action="store_true",
                         help="also send findings of MEDIUM and above to the [alerts] destinations in the settings file")
    command.add_argument("--config", type=Path,
                         help="settings file for --alert (default ~/.config/megalodon/settings.toml)")
    command = assistants_sub.add_parser("allow", help="record a remote mode you use on purpose, as `assistants check` "
                                                      "names it (for example claude:andy)")
    command.add_argument("assistant", help="the finding's allow_as: ASSISTANT:ACCOUNT, with :no-approvals or :port "
                                           "where that is what you accept")

    command = sub.add_parser(
        "checkup", help="run the read-only checks once and write one page that is safe to send: no names, addresses or "
                        "folders (Linux)")
    command.add_argument("--with-administrator", action="store_true",
                         help="also ask sudo to run root's own copy in /usr/local/bin for the checks that need root")
    command.add_argument("--administrator-part", action="store_true",
                         help="print only what may be sent, for the command above to read (run by sudo)")
    command.add_argument("--app-folders", action="store_true",
                         help="only list the folders where Discord, Telegram and Thunderbird keep sign-ins, as JSON")
    access = sub.add_parser(
        "access", help="who can become root here: sudo rules, groups that are as good as root, and empty passwords "
                       "(Linux)")
    access_sub = access.add_subparsers(dest="access_command", required=True)
    command = access_sub.add_parser("check", help="list every way to root with the line that grants it, and raise empty "
                                                  "passwords and narrow rules that give all of root (exit 1 on "
                                                  "findings; changes nothing)")
    command.add_argument("--alert", action="store_true",
                         help="also send the findings to the [alerts] destinations in the settings file")
    command.add_argument("--config", type=Path,
                         help="settings file for --alert (default ~/.config/megalodon/settings.toml)")
    command = access_sub.add_parser("allow", help="mark one way to root as intended; it is raised again only if it "
                                                  "changes")
    command.add_argument("way", help="its id, as `access check` lists it (for example group:andy:docker)")

    keys = sub.add_parser(
        "keys", help="which SSH keys can sign in here, as whom, with what limits and when each was last used (Linux)")
    keys_sub = keys.add_subparsers(dest="keys_command", required=True)
    command = keys_sub.add_parser("check", help="list every key with its last sign-in in the logs, and raise keys that "
                                                "open root or several accounts and private keys with no passphrase "
                                                "(exit 1 on findings; changes nothing)")
    command.add_argument("--alert", action="store_true",
                         help="also send the findings to the [alerts] destinations in the settings file")
    command.add_argument("--config", type=Path,
                         help="settings file for --alert (default ~/.config/megalodon/settings.toml)")
    command = keys_sub.add_parser("allow", help="mark one finding as intended; it is raised again only if it changes")
    command.add_argument("finding", help="its allow_as, as `keys check` lists it (for example root:SHA256:...)")

    enforce = sub.add_parser(
        "enforce", help="carry out the response engine's decisions you allowed, with a way to undo each (off by "
                        "default)")
    enforce_sub = enforce.add_subparsers(dest="enforce_command", required=True)
    command = enforce_sub.add_parser("init", help="write an enforcement policy that is off, pinned to the current "
                                                  "response policy")
    command.add_argument("--replace", action="store_true", help="pin the current response policy again")
    command = enforce_sub.add_parser("run", help="carry out the allowed decisions recorded since the last run")
    command.add_argument("--dry-run", action="store_true", help="show what would be carried out, and change nothing")
    enforce_sub.add_parser("list", help="applied actions that have not been undone")
    command = enforce_sub.add_parser("undo", help="undo one applied action")
    command.add_argument("id", help="the ID that run or list printed")
    for command in enforce_sub.choices.values():
        command.add_argument("--policy", type=Path, help="enforcement policy (default ~/.config/megalodon/enforce.toml)")

    guardian = sub.add_parser(
        "guardian", help="let an outside assistant ask for a response, one request at a time, each approved by you "
                         "(off by default)")
    guardian_sub = guardian.add_subparsers(dest="guardian_command", required=True)
    for name, text in (
            ("playbook", "print the response-policy playbook that requests need, to review and append"),
            ("enable", "let an assistant ask; nothing is carried out without your approval (needs a terminal)"),
            ("disable", "stop at once, and withdraw every request not yet carried out"),
            ("status", "whether it is on, and the requests waiting for you"),
            ("notify", "tell your alert destinations about requests they were not told of (a scheduled job)"),
            ("rehearse", "check the rules with a scripted stand-in in a throwaway folder; no model, no real files"),
            ("incidents", "for the assistant: open incidents as fixed fields"),
            ("request", "for the assistant: ask for one action, as one JSON object on standard input"),
            ("intake", "for an assistant on another machine: answer one of the four assistant calls, read as one "
                       "JSON object from standard input, and nothing else")):
        command = guardian_sub.add_parser(name, help=text)
        if name == "notify":
            command.add_argument("--config", type=Path, help="settings file with the alerts (default: the usual one)")
    command = guardian_sub.add_parser(
        "advise", help="advice for you on what was found: what it means, what to do first and which traps to set; "
                       "changes nothing")
    command.add_argument("id", nargs="?", help="one incident (default: everything found in the last day)")
    command.add_argument("--model", help="a model in Ollama on this machine that may add to the advice; it is sent "
                                         "rule names, severities, counts and ages, and nothing else")
    command.add_argument("--check", action="store_true", help="try --model on made-up attacks instead")
    command.add_argument("--list-models", action="store_true", help="the models that Ollama has on this machine")
    command.add_argument("--json", action="store_true", help="print JSON")
    command = guardian_sub.add_parser(
        "briefing", help="print the security analyst instructions, to give to any AI you talk to; changes nothing")
    command.add_argument("--modelfile", metavar="MODEL", help="print them as an Ollama Modelfile built on MODEL")
    command = guardian_sub.add_parser(
        "screen", help="let one account's HUD show and answer the requests kept by root (needs root and a terminal)")
    command.add_argument("screen_action", choices=("on", "off", "answer"),
                         help="on: choose the account and an approval passphrase; off: close it again; answer: what "
                              "systemd runs for each question")
    command.add_argument("--user", help="the account you sign in with (default: the one that ran sudo)")
    command = guardian_sub.add_parser("case", help="for the assistant: one incident as fixed fields and numbered "
                                                   "targets")
    command.add_argument("id", help="the incident, as `guardian incidents` names it")
    for name, text in (("outcome", "for the assistant: what became of a request"),
                       ("show", "the exact action and target of a request, and the command that approves it"),
                       ("approve", "approve one exact request (needs a terminal)"),
                       ("deny", "refuse a request; the same one is refused for a day")):
        command = guardian_sub.add_parser(name, help=text)
        command.add_argument("id", help="the request's ID (req-...)")
        if name == "approve":
            command.add_argument("--code", required=True, help="the code `guardian show` printed for this request")

    malware = sub.add_parser(
        "malware", help="check folders with ClamAV and your YARA rules, and name each confirmed match")
    malware_sub = malware.add_subparsers(dest="malware_command", required=True)
    command = malware_sub.add_parser("check", help="scan the named folders or files; changes none")
    command.add_argument("paths", nargs="*", help="up to 8 folders or files (default: the ones `malware set` saved, "
                                                  "with the result kept for `megalodon report`)")
    choice = command.add_mutually_exclusive_group()
    choice.add_argument("--alert", action="store_true",
                        help="send matches not sent before to the [alerts] destinations, and do nothing else with "
                             "them (saved folders only)")
    choice.add_argument("--respond", action="store_true",
                        help="also hand the findings to the response engine, which decides under your policy; "
                             "enforcement acts only when it is on")
    command.add_argument("--config", type=Path, help="explicit TOML settings file (for --alert)")
    command = malware_sub.add_parser(
        "set", help="save the folders or files for the scheduled check, which stays off until you do")
    command.add_argument("paths", nargs="+", help="up to 8 folders or files, replacing those saved before")

    fleet = sub.add_parser(
        "fleet", help="collect every machine's heartbeats and alerts in one place, and show them together")
    fleet_sub = fleet.add_subparsers(dest="fleet_command", required=True)
    command = fleet_sub.add_parser("enroll", help="record a machine and its heartbeat key; prints its alert token")
    command.add_argument("machine", help="a name for the machine")
    command.add_argument("--key-file", type=Path, required=True,
                         help="mode-600 file holding the key that machine's `heartbeat init` printed")
    command.add_argument("--sensor", help="the sensor name its heartbeats carry (default: the machine name)")
    command.add_argument("--replace", action="store_true", help="give an enrolled machine a new key and token")
    command = fleet_sub.add_parser("remove", help="stop accepting a machine (what it sent is kept)")
    command.add_argument("machine")
    command = fleet_sub.add_parser("serve", help="receive heartbeats at /heartbeat and alerts at /alert")
    command.add_argument("--listen", default="127.0.0.1:8650", help="address:port (default 127.0.0.1:8650)")
    command.add_argument("--certificate", type=Path, help="TLS certificate (needed off loopback)")
    command.add_argument("--private-key", type=Path, help="TLS private key")
    command.add_argument("--plain-http", action="store_true",
                         help="listen off loopback without TLS (only behind a TLS proxy on the same network)")
    command.add_argument("--max-gap", type=_bounded_cli_integer("max-gap", 0, MAX_GAP), default=900, help="seconds without a heartbeat before a machine "
                                                                  "is silent (default 900)")
    command.add_argument("--view", default="127.0.0.1:8651",
                         help="loopback address:port for the view, / and /status (default 127.0.0.1:8651; "
                              "'off' for none)")
    command = fleet_sub.add_parser("status", help="every machine's heartbeats and recent alerts (exit 1 if any "
                                                  "needs attention)")
    command.add_argument("--max-gap", type=_bounded_cli_integer("max-gap", 0, MAX_GAP), default=900, help="seconds without a heartbeat before a machine "
                                                                  "is silent (default 900)")
    command.add_argument("--hours", type=_bounded_cli_integer("hours", 1, MAX_HOURS), default=24,
                         help="alerts from this many hours (default 24)")
    command.add_argument("--alert", action="store_true", help="also send heartbeat findings to this machine's alerts")
    command.add_argument("--config", type=Path, help="settings file for --alert")
    command = fleet_sub.add_parser("timeline", help="incidents across every machine, joined by shared addresses; "
                                                    "give an ID or --entity to tell one")
    command.add_argument("incident", nargs="?", help="a fleet incident ID, or the start of one")
    command.add_argument("--entity", help="KIND:VALUE, such as address:203.0.113.7")
    command.add_argument("--hours", type=_bounded_cli_integer("hours", 1, MAX_HOURS), default=168,
                         help="for the list: how far back (default 168)")
    command.add_argument("--format", choices=("text", "json", "html"), default="text")
    command.add_argument("--output", type=Path, help="write the result to this file (mode 600)")
    command = fleet_sub.add_parser("evidence", help="what each machine's evidence push delivered; with --verify, "
                                                    "check the collector's copies (exit 1 on findings)")
    command.add_argument("machine", nargs="?", help="one machine (default: every machine)")
    command.add_argument("--verify", action="store_true",
                         help="check the copies: the command log with --key-file, every complete bundle against "
                              "the manifest digest recorded when it arrived")
    command.add_argument("--key-file", type=Path,
                         help="the command log key from `commands init`, to check the copy of the log with")
    command.add_argument("--from-sequence", type=_bounded_cli_integer("from-sequence", 1, 2**62), default=1,
                         help="check the log from this line: only for lines you let go of on purpose (default 1)")
    command = fleet_sub.add_parser("advise", help="suggest, for the owner, which attacker one machine saw that the "
                                                  "others have no sign of yet (changes nothing; exit 1 if any)")
    command.add_argument("--hours", type=_bounded_cli_integer("hours", 1, MAX_HOURS), default=168,
                         help="consider sightings from this many hours (default 168)")
    command = fleet_sub.add_parser("assets", help="compare your asset register (owners, addresses, expected "
                                                  "sensors) with enrolled machines and stored traffic (exit 1 on "
                                                  "medium or high findings)")
    command.add_argument("register", type=Path, nargs="?",
                         help="asset register JSON (megalodon-asset-register-v1); see docs/fleet.md")
    command.add_argument("--hours", type=_bounded_cli_integer("hours", 1, MAX_HOURS), default=168,
                         help="stored traffic from this many hours (default 168)")
    command.add_argument("--no-store", action="store_true", help="do not read this machine's traffic store")
    command.add_argument("--draft", action="store_true",
                         help="print a starting register built from what is observed, owners left empty, instead")
    command.add_argument("--config", type=Path, help="settings file naming the traffic store")
    for command in fleet_sub.choices.values():
        command.add_argument("--data", type=Path, help="collector folder (default ~/.local/share/megalodon/fleet)")

    recovery = sub.add_parser(
        "recovery", help="check recovery targets against verified backup evidence, and restore named files to a new "
                         "folder")
    recovery_sub = recovery.add_subparsers(dest="recovery_command", required=True)
    command = recovery_sub.add_parser(
        "objectives", help="compare the verified backup's age and restore-test time with your targets (exit 1 "
                           "when one is missed or cannot be shown)")
    command.add_argument("--rpo-hours", type=float, required=True,
                         help="most hours of recent work you accept losing (recovery point objective)")
    command.add_argument("--rto-minutes", type=float, required=True,
                         help="most minutes a restore may take (recovery time objective)")
    command = recovery_sub.add_parser("set", help="save your two targets for the scheduled check")
    command.add_argument("--rpo-hours", type=float, required=True,
                         help="most hours of recent work you accept losing (recovery point objective)")
    command.add_argument("--rto-minutes", type=float, required=True,
                         help="most minutes a restore may take (recovery time objective)")
    command = recovery_sub.add_parser(
        "check", help="the same comparison with your saved targets, kept for `megalodon report` (exit 1 on findings)")
    command.add_argument("--alert", action="store_true",
                         help="also send findings the previous kept check did not have to the [alerts] destinations")
    command.add_argument("--config", help="explicit TOML settings file (for --alert)")

    files = recovery_sub.add_parser(
        "files", help="restore files you name from a verified backup into a new private folder, and check them "
                      "(never replaces a live file)")
    files_sub = files.add_subparsers(dest="files_command", required=True)
    command = files_sub.add_parser(
        "plan", help="list exactly what would come back and print the plan's SHA-256; restores nothing")
    command.add_argument("archive", type=Path, help="the tar backup named in the verified evidence")
    command.add_argument("--file", action="append", required=True, metavar="PATH", dest="names",
                         help="a file to bring back, such as /etc/ssh/sshd_config (repeat for more)")
    command.add_argument("--plan", type=Path, required=True, help="new file for the plan, in a private folder")
    command = files_sub.add_parser(
        "restore", help="write an approved plan's files to a new folder and read them back")
    command.add_argument("archive", type=Path, help="the same tar backup")
    command.add_argument("--plan", type=Path, required=True, help="the plan you reviewed")
    command.add_argument("--approve", required=True, metavar="PLAN_SHA256",
                         help="the SHA-256 `plan` printed: your approval of exactly that plan")
    command.add_argument("--to", type=Path, required=True, metavar="NEW_FOLDER",
                         help="folder to create, inside a private folder")
    command = files_sub.add_parser(
        "verify", help="compare files with an approved plan, read-only (exit 1 when any differs)")
    command.add_argument("--plan", type=Path, required=True, help="the approved plan")
    command.add_argument("--plan-sha256", required=True, help="the SHA-256 `plan` printed")
    command.add_argument("--root", type=Path, required=True,
                         help="folder the files sit below: the restored copy, or / for the running system")

    assets = sub.add_parser(
        "assets", help="check the asset register at ~/.config/megalodon/assets.json against enrolled machines and "
                       "stored traffic (see `fleet assets` to try or draft one)")
    assets_sub = assets.add_subparsers(dest="assets_command", required=True)
    command = assets_sub.add_parser(
        "check", help="compare the register with what is observed, kept for `megalodon report` (exit 1 on medium or "
                      "high findings)")
    command.add_argument("--hours", type=_bounded_cli_integer("hours", 1, MAX_HOURS), default=168,
                         help="stored traffic from this many hours (default 168)")
    command.add_argument("--data", type=Path, help="collector folder (default ~/.local/share/megalodon/fleet)")
    command.add_argument("--alert", action="store_true",
                         help="also send medium and high findings the previous kept check did not have to the "
                              "[alerts] destinations")
    command.add_argument("--config", type=Path, help="settings file naming the traffic store (and, for --alert, the "
                                                     "destinations)")

    schedule = sub.add_parser(
        "schedule", help="run every host watch on a schedule with alerts (systemd timers; plan first)")
    schedule_sub = schedule.add_subparsers(dest="schedule_command", required=True)
    for name, text in (("plan", "show the timers and services that install would add, and missing baselines"),
                       ("install", "write and enable the timers and services (needs --yes)"),
                       ("remove", "disable and delete MEGALODON's timers and services (needs --yes)")):
        command = schedule_sub.add_parser(name, help=text)
        scope = command.add_mutually_exclusive_group()
        scope.add_argument("--system", action="store_true", default=None,
                           help="system units in /etc/systemd/system (the default as root)")
        scope.add_argument("--user", action="store_false", dest="system",
                           help="user units in ~/.config/systemd/user (the default otherwise)")
        command.add_argument("--unit-dir", type=Path, help="unit folder to use instead of the systemd default")
        if name != "remove":
            command.add_argument("--only", action="append", help="limit to these jobs (repeatable)")
        if name in ("install", "remove"):
            command.add_argument("--yes", action="store_true", help="confirm the change")
        if name == "install":
            command.add_argument("--take-baselines", action="store_true",
                                 help="take missing baselines first; do this only on a system you trust")

    rootkit = sub.add_parser(
        "rootkit", help="cross-check processes, kernel modules, ports and folders for hidden ones (Linux)")
    rootkit_sub = rootkit.add_subparsers(dest="rootkit_command", required=True)
    command = rootkit_sub.add_parser("check", help="report what one view of the system hides from another "
                                                   "(exit 1 on findings)")
    command.add_argument("--skip-ports", action="store_true",
                         help="do not test ports (the port test briefly binds every free port)")
    command.add_argument("--max-pid", type=_bounded_cli_integer("max-pid", 1, 4_194_304), help="highest process ID to probe (default: the kernel's pid_max)")
    command.add_argument("--alert", action="store_true",
                         help="also send findings to the [alerts] destinations in the settings file")
    command.add_argument("--config", type=Path,
                         help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    binaries = sub.add_parser(
        "binaries", help="detect trojaned system programs and libraries (exit 1 on findings)")
    binaries_sub = binaries.add_subparsers(dest="binaries_command", required=True)
    for name, text in (("verify", "compare installed programs with their package checksums now; no baseline needed"),
                       ("baseline", "record a SHA-256 of every program, packaged or not"),
                       ("check", "verify packages and report programs added or changed since the baseline"),
                       ("accept", "after review, record the current programs as the new baseline")):
        command = binaries_sub.add_parser(name, help=text)
        command.add_argument("--all-libraries", action="store_true",
                             help="verify every packaged shared library, not only the commonly backdoored ones")
        if name != "verify":
            command.add_argument("--manifest", type=Path,
                                 help="baseline file (default ~/.config/megalodon/binaries.json)")
        if name == "baseline":
            command.add_argument("--replace", action="store_true", help="overwrite an existing baseline")
        if name in ("verify", "check"):
            command.add_argument("--alert", action="store_true",
                                 help="also send a summary to the [alerts] destinations in the settings file")
            command.add_argument("--config", type=Path,
                                 help="settings file for --alert (default ~/.config/megalodon/settings.toml)")

    respond = sub.add_parser(
        "respond", help="automated response engine in shadow mode: decide and record, never carry out")
    respond_sub = respond.add_subparsers(dest="respond_command", required=True)
    for name, text in (("init", "write the default response policy (owner-only) to edit and review"),
                       ("run", "collect findings once, decide under the policy, and record the decisions"),
                       ("watch", "repeat run every --interval seconds until stopped"),
                       ("ingest", "decide on findings read as JSON lines from standard input"),
                       ("report", "summarize what would have been done"),
                       ("missing", "list the default playbooks this policy lacks, to review and add by hand")):
        command = respond_sub.add_parser(name, help=text)
        if name != "report":
            command.add_argument("--policy", type=Path,
                                 help="policy file (default ~/.config/megalodon/response-policy.toml)")
        if name == "init":
            command.add_argument("--replace", action="store_true", help="overwrite an existing policy")
            continue
        if name == "missing":
            command.add_argument("--toml", action="store_true",
                                 help="print only the missing playbooks' TOML, as the default policy writes them")
            continue
        command.add_argument("--ledger", type=Path,
                             help="decision ledger (default ~/.local/state/megalodon/response-shadow.jsonl)")
        if name == "report":
            command.add_argument("--hours", type=_bounded_cli_integer("hours", 1, 8784), default=168,
                                 help="how far back to look (default 168, one week)")
            continue
        command.add_argument("--state", type=Path,
                             help="engine state (default ~/.local/state/megalodon/response-state.json)")
        if name == "watch":
            command.add_argument("--interval", type=_bounded_cli_integer("interval", 30, 86400), default=300,
                                 help="seconds between passes (default 300)")
    command = respond_sub.add_parser(
        "allow", help="after review, leave one process-review flag out for one program, while its file is unchanged")
    command.add_argument("program", help="the program's absolute path, as the finding names it")
    command.add_argument("--flag", required=True, help="the flag to leave out, such as PIPED_TO_SHELL")
    command.add_argument("--file", type=Path,
                         help="allow list (default ~/.config/megalodon/process-allow.json)")

    evidence = sub.add_parser(
        "evidence", help="collect a read-only, hashed evidence snapshot of this machine, or verify one")
    evidence_sub = evidence.add_subparsers(dest="evidence_command", required=True)
    collect = evidence_sub.add_parser(
        "collect", help="save processes, sockets, sessions, recent files and watch reports into a sealed bundle")
    collect.add_argument("--output", type=Path,
                         help="new bundle folder (default ~/.local/share/megalodon/evidence/<time>)")
    collect.add_argument("--hours", type=_bounded_cli_integer("hours", 1, 720), default=24,
                         help="list files changed in the last N hours (default 24)")
    collect.add_argument("--with-command-lines", action="store_true",
                         help="also record process command lines (they can contain passwords and tokens)")
    collect.add_argument("--skip-program-verification", action="store_true",
                         help="skip the package check of installed programs (faster)")
    collect.add_argument("--no-program-copies", action="store_true",
                         help="do not copy deleted, in-memory or temporary-folder programs into the bundle")
    collect.add_argument("--alert", action="store_true",
                         help="also send the bundle's manifest digest to the [alerts] destinations")
    collect.add_argument("--config", type=Path,
                         help="settings file for --alert (default ~/.config/megalodon/settings.toml)")
    verify_bundle = evidence_sub.add_parser("verify", help="re-check every file of a bundle against its manifest")
    verify_bundle.add_argument("bundle", type=Path)
    verify_bundle.add_argument("--expected", help="the manifest SHA-256 recorded when the bundle was collected")
    push = evidence_sub.add_parser(
        "push", help="send command log lines and evidence bundles not yet sent to the fleet collector, signed "
                     "with the heartbeat key")
    push.add_argument("--config", type=Path, help="heartbeat configuration (default ~/.config/megalodon/heartbeat.json)")
    push.add_argument("--url", help="where to send (default: the heartbeat URL with /evidence for /heartbeat)")
    push.add_argument("--log", type=Path, help="the command log (default ~/.local/state/megalodon/commands.jsonl)")
    push.add_argument("--evidence-root", type=Path,
                      help="the folder of evidence bundles (default ~/.local/share/megalodon/evidence)")
    push.add_argument("--max-mib", type=_bounded_cli_integer("max-mib", 1, 4096), default=64,
                      help="file bytes to send in this run, in MiB; the rest goes next time (default 64)")
    push.add_argument("--cursor", type=Path,
                      help="the record of what was sent (default ~/.local/state/megalodon/evidence-push.json)")
    push.add_argument("--dry-run", action="store_true", help="count what would be sent; send nothing")

    ransom = sub.add_parser("ransomware", help="watch folders for ransomware-style file encryption (Linux)")
    ransom_sub = ransom.add_subparsers(dest="ransomware_command", required=True)
    ransom_watch = ransom_sub.add_parser(
        "watch", help="watch folders until stopped; print each finding as JSON and send it to configured alerts")
    ransom_watch.add_argument("--dir", type=Path, action="append",
                              help="folder to watch, recursively (repeat for more; default: the folders saved "
                                   "by `ransomware init`)")
    ransom_watch.add_argument("--min-files", type=_bounded_cli_integer("min-files", 2, 10000),
                              help="encrypted files within the window that raise the alarm (default 10)")
    ransom_watch.add_argument("--window", type=_bounded_cli_integer("window", 5, 3600),
                              help="seconds (default 60)")
    ransom_watch.add_argument("--folders-file", type=Path,
                              help="saved folders to watch when no --dir is given "
                                   "(default ~/.config/megalodon/ransomware.json)")
    ransom_watch.add_argument("--config", type=Path,
                              help="settings file whose [alerts] receive findings "
                                   "(default ~/.config/megalodon/settings.toml when present)")
    ransom_watch.add_argument("--respond", action="store_true",
                              help="decide each finding at once with the response engine, and carry out what "
                                   "the enforcement policy allows")
    ransom_init = ransom_sub.add_parser("init", help="save the folders for a scheduled watch")
    ransom_init.add_argument("--dir", type=Path, action="append", required=True,
                             help="folder to watch, recursively (repeat for more)")
    ransom_init.add_argument("--min-files", type=_bounded_cli_integer("min-files", 2, 10000), default=10,
                             help="encrypted files within the window that raise the alarm (default 10)")
    ransom_init.add_argument("--window", type=_bounded_cli_integer("window", 5, 3600), default=60,
                             help="seconds (default 60)")
    ransom_init.add_argument("--folders-file", type=Path,
                             help="where to save them (default ~/.config/megalodon/ransomware.json)")
    ransom_init.add_argument("--replace", action="store_true", help="replace folders saved before")
    ransom_sub.add_parser("selftest", help="encrypt throwaway files in a temporary folder and confirm the alarm")

    alerts = sub.add_parser("alerts", help="alerts: webhooks (JSON, Slack, Discord, ntfy), syslog and desktop pop-ups")
    alerts_sub = alerts.add_subparsers(dest="alerts_command", required=True)
    alerts_test = alerts_sub.add_parser(
        "test", help="send one labeled test alert to every configured destination (exit 1 if any fails)")
    alerts_test.add_argument("--config", type=Path,
                             help="settings file (default ~/.config/megalodon/settings.toml)")

    auth = sub.add_parser(
        "auth-review",
        help="review an auth log for brute force, spraying and suspicious logins (exit 1 on HIGH+)",
    )
    auth_input = auth.add_mutually_exclusive_group(required=True)
    auth_input.add_argument("--input",
                            help="auth log path (e.g. /var/log/auth.log), or - for journalctl -o short-iso on stdin")
    auth_input.add_argument("--journal", action="store_true",
                            help="read the systemd journal's auth and authpriv messages (with journalctl)")
    auth.add_argument("--hours", type=_bounded_cli_integer("hours", 1, 720), default=24,
                      help="with --journal: how far back to read (default 24)")
    auth.add_argument("--utc", action="store_true",
                      help="classic syslog stamps are UTC rather than this computer's local time")
    auth.add_argument("--emit-watchlist", type=Path,
                      help="write attacking addresses to an owner-private IOC watchlist file")
    auth.add_argument("--replace", action="store_true", help="overwrite an existing watchlist output")
    auth.add_argument("--lures", type=Path,
                      help="canary manifest whose lures' accounts are watched (LURE_FOLLOWED, LURE_USED)")

    web = sub.add_parser(
        "web-review",
        help="review a web server access log for requests for a lure's page, scans and known attacks in the address "
             "(exit 1 on HIGH+)",
    )
    web.add_argument("--input", required=True,
                     help="access log path (e.g. /var/log/nginx/access.log), or - for stdin")
    web.add_argument("--lures", type=Path,
                     help="canary manifest whose lures' pages are watched (LURE_FOLLOWED, LURE_USED); without it, "
                          "only scans and attacks (WEB_PATH_SCAN, WEB_ATTACK_SENT and their like) are reported")
    web.add_argument("--tripwire", action="append", default=[], metavar="PATH",
                     help="a trap address: a path nothing on your site leads to any more, such as /export.csv, or "
                          "/old-admin/ for everything below it; any request for it is WEB_TRIPWIRE (repeatable)")
    web.add_argument("--trail", type=Path, action="append", default=[], metavar="MANIFEST",
                     help="a trap trail's private manifest (`megalodon trap new`): whoever uses what its error page "
                          "says is TRAP_TRAIL_FOLLOWED (repeatable)")
    web.add_argument("--known", type=Path, action="append", default=[], metavar="FILE",
                     help="a file, or a folder of files, with a search engine's or your own scanner's addresses "
                          "(JSON with prefixes, or one network a line); their scans are LOW (repeatable)")

    crashes = sub.add_parser(
        "web-crashes",
        help="review a web server error log or kernel log for workers that crashed on fault signals, one at a time "
             "(WEB_WORKER_CRASH) and in bursts (WEB_CRASH_REPEAT) (exit 1 on HIGH+)",
    )
    crashes.add_argument("--input",
                         help="error or kernel log path (e.g. /var/log/nginx/error.log, /var/log/kern.log), "
                              "or - for stdin")
    crashes_sub = crashes.add_subparsers(dest="web_crashes_command")
    command = crashes_sub.add_parser(
        "check", help="this machine's web server error logs and kernel log, last 24 hours, kept for "
                      "`megalodon report` (exit 1 on findings)")
    command.add_argument("--log", action="append", metavar="PATH", dest="crash_logs",
                         help="a log to read instead of the usual places (repeatable)")
    command.add_argument("--hours", type=float, default=24.0,
                         help="report crashes from the last this many hours (default 24)")
    command.add_argument("--alert", action="store_true",
                         help="also send findings the previous kept check did not have to the [alerts] destinations")
    command.add_argument("--config", help="explicit TOML settings file (for --alert)")

    exposure = sub.add_parser(
        "web-exposure",
        help="review a HAR file you recorded on your own site for what passive attack tools flag first, offline "
             "(exit 1 on high)",
    )
    exposure.add_argument("har", type=Path, help="a HAR file exported from your browser's developer tools")
    exposure.add_argument("--site", action="append", required=True,
                          help="a host name of your own site; repeat for each (other hosts are not reviewed)")
    exposure.add_argument("--signed-out", action="store_true",
                          help="you recorded it in a private window without signing in: also report people's records "
                               "and database copies the site gave you (open_door)")
    exposure.add_argument("--trap", action="append", default=[], metavar="PATH",
                          help="a trap address of yours that you also opened while recording, such as /old-admin/ or "
                               "/.env: says whether a tool that compares answers would take it for a trap (repeatable)")
    exposure.add_argument("--trail", action="append", default=[], type=Path, metavar="MANIFEST",
                          help="the private manifest of a trap trail (trap new), to judge its two pages the same way "
                               "(repeatable)")

    run = sub.add_parser("run", help="process metadata events")
    run.add_argument("--config", help="explicit TOML settings file; safe built-in defaults are used when omitted")
    run.add_argument("--source", choices=("sample", "jsonl", "scapy"), default=None)
    run.add_argument("--input", type=Path, help="JSONL input file; stdin is used when omitted")
    run.add_argument("--interface", help="capture interface for --source scapy")
    run.add_argument("--demo-threat", action="store_true", help="add synthetic detections to sample data")
    run.add_argument(
        "--max-events",
        type=_bounded_cli_integer("max-events", 1, MAX_RUN_EVENTS),
        default=None,
        help=(
            "stop after N events; required for jsonl and scapy sources "
            f"(maximum {MAX_RUN_EVENTS})"
        ),
    )
    run.add_argument(
        "--max-seconds",
        type=_bounded_cli_integer("max-seconds", 1, MAX_RUN_SECONDS),
        default=None,
        help=(
            "fail closed after N seconds while acquiring, consuming, processing, "
            "or closing the event source on supported Linux runtimes "
            f"(maximum {MAX_RUN_SECONDS})"
        ),
    )

    migrate = sub.add_parser(
        "database-migrate",
        help="explicitly back up and migrate the configured audit database",
    )
    migrate.add_argument(
        "--config",
        help="explicit TOML settings file; safe built-in defaults are used when omitted",
    )

    intel = sub.add_parser("intel", help="build or read a private local metadata snapshot")
    intel_commands = intel.add_subparsers(dest="intel_command", required=True)
    index = intel_commands.add_parser("index", help="rebuild a seven-day snapshot from sealed evidence")
    index.add_argument("--packages", type=Path, help="private JSON array of name/version objects")
    index.add_argument("--locations", type=Path, help="private local MMDB for approximate country context")
    for name in ("query", "export"):
        page = intel_commands.add_parser(name, help="print a bounded page of sensitive local metadata as JSON")
        page.add_argument("--cursor", help="next_cursor from the same snapshot")
    for name in ("backup", "restore"):
        copy = intel_commands.add_parser(name, help="copy metadata to a new private destination")
        if name == "restore":
            copy.add_argument("source", type=Path)
            copy.add_argument("--artifact-sha256", required=True)
        copy.add_argument("destination", type=Path)
        copy.add_argument("--manifest", type=Path, required=True)
        copy.add_argument("--operation-id", required=True)

    backup = sub.add_parser(
        "database-backup",
        help="back up the configured audit database to a new local artifact",
    )
    backup.add_argument("destination", type=Path)
    backup.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="new path for the bounded recovery manifest",
    )
    backup.add_argument("--operation-id", required=True)
    backup.add_argument(
        "--config",
        help="explicit TOML settings file; safe built-in defaults are used when omitted",
    )

    restore = sub.add_parser(
        "database-restore",
        help="restore a reviewed backup into a new, inactive database",
    )
    restore.add_argument("source", type=Path)
    restore.add_argument("destination", type=Path)
    restore.add_argument("--manifest", type=Path, required=True)
    restore.add_argument("--artifact-sha256", required=True)
    restore.add_argument("--operation-id", required=True)

    reconciliation_status = sub.add_parser(
        "database-reconciliation-status",
        help="list bounded run receipts that require operator reconciliation",
    )
    reconciliation_status.add_argument("--config", help="explicit TOML settings file; safe built-in defaults are used when omitted")

    reconcile = sub.add_parser(
        "database-reconcile",
        help="mark one pinned orphaned run as requiring reconciliation",
    )
    reconcile.add_argument("run_id", type=_bounded_cli_integer("run-id", 1, 2**63 - 1))
    reconcile.add_argument(
        "--started-at",
        required=True,
        help="exact started_at value shown by database-reconciliation-status",
    )
    reconcile.add_argument("--config", help="explicit TOML settings file; safe built-in defaults are used when omitted")

    dashboard = sub.add_parser("dashboard", aliases=["hud"], help="serve the local dashboard; hud also checks tool presence and supports first launch")
    dashboard.add_argument("--config", help="explicit TOML settings file; safe built-in defaults are used when omitted")
    dashboard.add_argument("--companion-config", type=Path,
                           help="override automatic local companion scope and report-watch settings")
    dashboard.add_argument("--no-auto-companions", action="store_true",
                           help="disable automatic local companion collection and report watching")
    dashboard.add_argument("--host")
    dashboard.add_argument("--port", type=_bounded_cli_integer("port", 1, 65535))
    dashboard.add_argument("--allow-remote", action="store_true", help="removed unsafe option; supplying it refuses startup")
    dashboard.add_argument("--require-sign-in", action="store_true", help="require a local HUD password; off by default")
    dashboard.add_argument(
        "--enable-tool-management", action="store_true",
        help="hud only: enable token-gated fixed Install/Start/Open actions for a non-root Linux launch",
    )
    dashboard.add_argument(
        "--refresh-seconds",
        type=_bounded_cli_integer("refresh-seconds", 2, 300),
        help="live refresh interval from 2 to 300 seconds; overrides configuration",
    )
    dashboard.add_argument(
        "--event-limit",
        type=_bounded_cli_integer("event-limit", 1, 200),
        help="newest detections loaded per refresh, from 1 to 200; overrides configuration",
    )
    dashboard.add_argument(
        "--offline-run",
        type=Path,
        help="absolute path to one complete private offline run; loaded read-only at startup",
    )
    dashboard.add_argument(
        "--suricata-db",
        type=Path,
        help="existing private Suricata store; bounded read-only startup snapshot",
    )
    dashboard.add_argument(
        "--geoip-db",
        type=Path,
        help="optional owner-private offline MMDB region database; no IPs leave this PC",
    )
    dashboard.add_argument(
        "--open-browser",
        action="store_true",
        help="open the loopback HUD in the default browser after the server binds",
    )

    plan = sub.add_parser("firewall-plan", help="print a non-mutating nftables plan")
    plan.add_argument("ip")
    plan.add_argument("--reason", default="manual review")
    plan.add_argument("--config", help="explicit TOML settings file; safe built-in defaults are used when omitted")

    install = sub.add_parser("firewall-install", help="print MEGALODON's isolated nftables table plan")
    install.add_argument("--config", help="explicit TOML settings file; safe built-in defaults are used when omitted")
    install.add_argument(
        "--apply",
        action="store_true",
        help="unsupported compatibility flag; always fails closed without changing the host",
    )
    install.add_argument("--confirm", help="retained for compatibility; live application is unsupported")

    block = sub.add_parser("block", help="print one non-mutating, time-limited block plan")
    block.add_argument("ip")
    block.add_argument("--reason", required=True)
    block.add_argument("--config", help="explicit TOML settings file; safe built-in defaults are used when omitted")
    block.add_argument(
        "--apply",
        action="store_true",
        help="unsupported compatibility flag; always fails closed without changing the host",
    )
    block.add_argument("--confirm", help="retained for compatibility; live application is unsupported")

    return parser


def _configure_logging(level: str) -> None:
    logging.basicConfig(level=getattr(logging, level.upper(), logging.INFO), format="%(levelname)s %(message)s")


def _capabilities(args: argparse.Namespace) -> int:
    print(json.dumps(catalog(args.platform), sort_keys=True))
    return 0


def _readiness(args: argparse.Namespace) -> int:
    from .readiness import readiness_json

    print(readiness_json())
    return 0


def _posture(args: argparse.Namespace) -> int:
    from .posture import local_posture

    print(json.dumps(local_posture(args.platform), sort_keys=True))
    return 0


def _hub_plan(args: argparse.Namespace) -> int:
    from .hub import integration_plan

    print(json.dumps(integration_plan(args.platform, args.workflow), sort_keys=True))
    return 0


def _automation_preview(args: argparse.Namespace) -> int:
    from .automation_schedule import AutomationScheduleError, next_occurrences

    try:
        occurrences = next_occurrences(
            dtstart=args.dtstart, schedule_timezone=args.timezone,
            rrule=args.rrule, dst_policy=args.dst_policy, limit=args.limit,
        )
    except (AutomationScheduleError, ValueError, OverflowError) as exc:
        print(f"megalodon automation-preview: {getattr(exc, 'code', 'PREVIEW_UNAVAILABLE')}", file=sys.stderr)
        return 2
    print(json.dumps({
        "schema_version": "megalodon-automation-preview-v1",
        "status": "preview_only",
        "occurrences": [dict(item) for item in occurrences],
    }, sort_keys=True, allow_nan=False))
    return 0


def _load(config: str | None):
    from .config import load_settings

    try:
        settings = load_settings(config)
    except OSError as exc:
        raise ValueError("configuration file could not be read") from exc
    _configure_logging(settings.log_level)
    return settings


@contextmanager
def _owned_source(source):
    """Close a CLI-owned iterator/stream without hiding a primary failure."""

    primary_error: BaseException | None = None
    try:
        yield source
    except BaseException as exc:
        primary_error = exc
        raise
    finally:
        try:
            close = getattr(source, "close", None)
            if close is not None:
                close()
        except BaseException as exc:
            if primary_error is not None and not isinstance(primary_error, GeneratorExit):
                BaseException.add_note(
                    primary_error,
                    "event source cleanup failed; shutdown is unverified",
                )
            elif isinstance(exc, Exception):
                raise CaptureError(
                    "event source cleanup failed; shutdown is unverified"
                ) from None
            else:
                raise


def _jsonl_file_events(path: Path):
    # Lazy open: closing an unstarted iterator must not acquire a file.
    # Preserve terminators so CRLF bytes count toward both JSONL byte budgets.
    with _owned_source(path.open("r", encoding="utf-8", newline="")) as stream:
        yield from iter_jsonl(stream)


def _events_for(args: argparse.Namespace, settings):
    source = _source_for(args, settings)
    if source == "sample":
        return iter_sample(include_demo_threat=args.demo_threat)
    if source == "jsonl":
        if args.input:
            return _jsonl_file_events(args.input)
        return iter_jsonl(sys.stdin)
    if source == "scapy":
        return iter_scapy(args.interface or settings.interface, dns_names=settings.threat.dns_names)
    raise CaptureError(f"unsupported source: {source}")


def _source_for(args: argparse.Namespace, settings) -> str:
    return args.source or settings.capture_source


def _require_finite_run_limit(source: str | None, max_events: int | None) -> None:
    if source in _LIMITED_RUN_SOURCES and max_events is None:
        raise ValueError(
            "jsonl and scapy sources require --max-events between "
            f"1 and {MAX_RUN_EVENTS}"
        )


_SOURCE_ONLY_OPTIONS = (
    ("input", "jsonl", "--input is only valid with the jsonl source"),
    ("interface", "scapy", "--interface is only valid with the scapy source"),
    ("demo_threat", "sample", "--demo-threat is only valid with the sample source"),
)


def _require_source_options(source: str | None, args: argparse.Namespace) -> None:
    """Refuse a source-specific option the selected source would ignore."""
    for name, owner, message in _SOURCE_ONLY_OPTIONS:
        value = getattr(args, name, None)
        if value is not None and value is not False and source != owner:
            raise ValueError(message)


def _require_run_deadline_source(
    source: str | None, max_seconds: int | None
) -> None:
    if source == "scapy" and max_seconds is not None:
        raise ValueError(
            "max-seconds is unavailable for threaded scapy capture"
        )


def _run_deadline_supported() -> bool:
    return (
        sys.platform.startswith("linux")
        and hasattr(signal, "SIGALRM")
        and hasattr(signal, "ITIMER_REAL")
        and hasattr(signal, "SIG_BLOCK")
        and hasattr(signal, "SIG_SETMASK")
        and callable(getattr(signal, "getitimer", None))
        and callable(getattr(signal, "setitimer", None))
        and callable(getattr(signal, "pthread_sigmask", None))
        and callable(getattr(signal, "sigpending", None))
        and callable(getattr(os, "scandir", None))
    )


def _require_single_threaded_run_deadline() -> None:
    try:
        with os.scandir("/proc/self/task") as tasks:
            task_count = 0
            for _task in tasks:
                task_count += 1
                if task_count > 1:
                    raise ValueError(
                        "max-seconds requires a single-threaded process"
                    )
    except OSError:
        raise ValueError(
            "max-seconds could not inspect the OS thread set"
        ) from None
    if task_count != 1:
        raise ValueError("max-seconds could not inspect the OS thread set")


def _require_run_deadline_support(max_seconds: int | None) -> None:
    if max_seconds is None:
        return
    if not _run_deadline_supported():
        raise ValueError(
            "max-seconds requires a Linux runtime with SIGALRM, ITIMER_REAL, "
            "pthread_sigmask, sigpending, and procfs thread inspection"
        )
    _require_single_threaded_run_deadline()
    try:
        blocked_signals = signal.pthread_sigmask(signal.SIG_BLOCK, ())
    except (OSError, ValueError):
        raise ValueError(
            "max-seconds could not inspect the POSIX signal mask"
        ) from None
    if signal.SIGALRM in blocked_signals:
        raise ValueError("max-seconds requires SIGALRM to be unblocked")
    try:
        pending_signals = signal.sigpending()
    except (OSError, ValueError):
        raise ValueError(
            "max-seconds could not inspect pending POSIX signals"
        ) from None
    if signal.SIGALRM in pending_signals:
        raise ValueError("max-seconds cannot start with a pending SIGALRM")
    try:
        active_timer = signal.getitimer(signal.ITIMER_REAL)
    except (OSError, ValueError):
        raise ValueError("max-seconds could not inspect the POSIX run timer") from None
    if active_timer != (0.0, 0.0):
        raise ValueError("max-seconds cannot replace an active POSIX process timer")


def _storage_limit(settings) -> int:
    from .storage import DEFAULT_MAX_DATABASE_BYTES

    storage = getattr(settings, "storage", None)
    return getattr(storage, "max_database_bytes", DEFAULT_MAX_DATABASE_BYTES)


def _storage_failure_message(exc: BaseException) -> str:
    """Return a fixed, path-free diagnostic for a storage or I/O failure."""
    from .storage import StorageCapacityError

    code = str(exc)
    if isinstance(exc, StorageCapacityError) and _STORAGE_CAPACITY_CODE.fullmatch(code):
        return f"megalodon: {code}"
    if isinstance(exc, sqlite3.Error):
        return "megalodon: storage operation failed"
    return "megalodon: I/O operation failed"


def _run_failure_code(exc: Exception) -> str:
    if isinstance(exc, CaptureError):
        return "CAPTURE_ERROR"
    if isinstance(exc, sqlite3.Error):
        return "STORAGE_ERROR"
    if isinstance(exc, OSError):
        return "IO_ERROR"
    return "VALIDATION_ERROR"


class _RunInterrupted(KeyboardInterrupt):
    def __init__(self, signum: int):
        super().__init__()
        self.signum = signum


@contextmanager
def _scoped_run_deadline(max_seconds: int | None):
    """Bound single-threaded Linux source ownership with a process alarm."""

    if max_seconds is None:
        yield
        return
    _require_run_deadline_support(max_seconds)

    alarm_signal = signal.SIGALRM
    timer_kind = signal.ITIMER_REAL
    previous_handler = signal.getsignal(alarm_signal)

    def deadline_exceeded(_signum, _frame):
        raise CaptureError("ingestion deadline exceeded")

    try:
        setup_previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, ())
    except (OSError, ValueError):
        raise ValueError(
            "max-seconds could not inspect POSIX run deadline setup"
        ) from None
    try:
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {alarm_signal})
    except (OSError, ValueError):
        raise ValueError(
            "max-seconds could not protect POSIX run deadline setup"
        ) from None
    except BaseException:
        signal.pthread_sigmask(signal.SIG_SETMASK, setup_previous_mask)
        raise
    if alarm_signal in previous_mask:
        raise ValueError("max-seconds requires SIGALRM to be unblocked")
    try:
        pending_signals = signal.sigpending()
    except (OSError, ValueError):
        signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        raise ValueError(
            "max-seconds could not inspect pending POSIX signals"
        ) from None
    except BaseException:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        raise
    if alarm_signal in pending_signals:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        raise ValueError("max-seconds cannot start with a pending SIGALRM")

    handler_installed = False
    timer_started = False
    mask_restored = False
    competing_timer = None
    try:
        _require_single_threaded_run_deadline()
        try:
            signal.signal(alarm_signal, deadline_exceeded)
        except ValueError:
            raise ValueError(
                "max-seconds requires the interpreter main thread"
            ) from None
        except BaseException:
            # Python signal dispatch occurs after the handler swap returns from
            # the OS. Restore conservatively during cleanup before re-raising.
            handler_installed = True
            raise
        else:
            handler_installed = True
        # Treat an interrupted arming call as live until cleanup proves
        # otherwise; setitimer may have succeeded before Python dispatch.
        timer_started = True
        try:
            previous_timer = signal.setitimer(timer_kind, max_seconds)
        except (OSError, ValueError):
            raise ValueError(
                "max-seconds could not arm the POSIX run deadline"
            ) from None
        if previous_timer != (0.0, 0.0):
            competing_timer = previous_timer
            restore_started = time.monotonic()
            try:
                signal.setitimer(timer_kind, *previous_timer)
            except (OSError, ValueError):
                raise ValueError(
                    "max-seconds could not restore a competing POSIX process timer"
                ) from None
            except BaseException:
                # Dispatch can occur immediately before or after the timer
                # syscall. Read back the process timer instead of assuming
                # that the competing timer was restored. Cleanup will cancel
                # our timer and restore the displaced timer when it was not.
                try:
                    active_timer = signal.getitimer(timer_kind)
                except BaseException:
                    pass
                else:
                    elapsed = max(0.0, time.monotonic() - restore_started)
                    expected_delay, expected_interval = previous_timer
                    active_delay, active_interval = active_timer
                    tolerance = elapsed + 0.01
                    if (
                        active_interval == expected_interval
                        and max(0.0, expected_delay - tolerance)
                        <= active_delay
                        <= expected_delay + tolerance
                    ):
                        timer_started = False
                        competing_timer = None
                raise
            else:
                timer_started = False
                competing_timer = None
            raise ValueError(
                "max-seconds cannot replace an active POSIX process timer"
            )
        try:
            pending_signals = signal.sigpending()
        except (OSError, ValueError):
            raise ValueError(
                "max-seconds could not inspect pending POSIX signals"
            ) from None
        if alarm_signal in pending_signals:
            # The protected boundary was clear immediately before arming. Keep
            # our handler installed while releasing a post-arm pending alarm so
            # an already-expired deadline remains a CaptureError.
            try:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
            except (OSError, ValueError):
                raise ValueError(
                    "max-seconds could not restore the POSIX signal mask"
                ) from None
            except BaseException:
                mask_restored = True
                raise
            else:
                mask_restored = True
            raise CaptureError("ingestion deadline exceeded")
        try:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        except (OSError, ValueError):
            raise ValueError(
                "max-seconds could not restore the POSIX signal mask"
            ) from None
        except BaseException:
            # Python dispatch occurs after the mask syscall returns. Record
            # the unblocked state so teardown first blocks the alarm again.
            mask_restored = True
            raise
        else:
            mask_restored = True
        yield
    finally:
        try:
            if handler_installed:
                cleanup_mask = None
                cleanup_mask_error = None
                cleanup_entry_error = None
                if mask_restored:
                    try:
                        cleanup_mask = signal.pthread_sigmask(
                            signal.SIG_BLOCK, {alarm_signal}
                        )
                    except (OSError, ValueError):
                        cleanup_mask_error = ValueError(
                            "max-seconds could not protect POSIX run deadline cleanup"
                        )
                    except BaseException as exc:
                        # Python signal dispatch occurs after the masking syscall
                        # completes. Preserve that interruption, finish teardown
                        # under the now-blocked mask, then re-raise it.
                        cleanup_mask = previous_mask
                        cleanup_entry_error = exc
                timer_inactive = not timer_started
                cancellation_error = None
                timer_inspection_error = None
                competing_restore_error = None
                try:
                    if timer_started:
                        signal.setitimer(timer_kind, 0.0)
                        timer_inactive = True
                except BaseException as exc:
                    cancellation_error = exc
                    try:
                        timer_inactive = (
                            signal.getitimer(timer_kind) == (0.0, 0.0)
                        )
                    except (OSError, ValueError):
                        timer_inactive = False
                    except BaseException as exc:
                        # Preserve signal dispatch from the inspection, but do
                        # not skip mask/handler restoration decisions.
                        timer_inactive = False
                        timer_inspection_error = exc
                if competing_timer is not None and timer_inactive:
                    try:
                        signal.setitimer(timer_kind, *competing_timer)
                    except BaseException as exc:
                        competing_restore_error = exc
                    else:
                        competing_timer = None
                try:
                    if cleanup_mask is not None:
                        # Keep the deadline handler installed while unblocking so
                        # a just-pending MEGALODON alarm cannot reach the prior
                        # handler. Python dispatches it here as CaptureError.
                        signal.pthread_sigmask(signal.SIG_SETMASK, cleanup_mask)
                finally:
                    if timer_inactive and competing_timer is None and (
                        not mask_restored or cleanup_mask is not None
                    ):
                        signal.signal(alarm_signal, previous_handler)
                if cleanup_entry_error is not None:
                    raise cleanup_entry_error
                if timer_inspection_error is not None:
                    raise timer_inspection_error
                if cancellation_error is not None:
                    raise cancellation_error
                if competing_restore_error is not None:
                    raise competing_restore_error
                if cleanup_mask_error is not None:
                    raise cleanup_mask_error
        finally:
            if not mask_restored:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)


@contextmanager
def _scoped_sigterm_interrupt():
    """Turn SIGTERM into a bounded run receipt while this command is active."""

    previous = signal.getsignal(signal.SIGTERM)

    def interrupt(signum, _frame):
        raise _RunInterrupted(signum)

    try:
        signal.signal(signal.SIGTERM, interrupt)
    except ValueError:
        # Signal handlers can only be installed by the interpreter's main thread.
        yield
        return
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


_TERMINAL_SIGNALS = tuple(
    signum
    for signum in (getattr(signal, "SIGINT", None), getattr(signal, "SIGTERM", None))
    if signum is not None
)


def _interruption_signal(exc: KeyboardInterrupt) -> int:
    return exc.signum if isinstance(exc, _RunInterrupted) else signal.SIGINT


def _signal_exit_code(signum: int) -> int:
    return 143 if signum == getattr(signal, "SIGTERM", None) else 130


def _terminal_signals_deferrable() -> bool:
    return (
        hasattr(signal, "SIG_BLOCK")
        and hasattr(signal, "SIG_SETMASK")
        and callable(getattr(signal, "pthread_sigmask", None))
        and callable(getattr(signal, "sigpending", None))
        and callable(getattr(signal, "sigwait", None))
    )


def _release_terminal_signals(previous_mask) -> int | None:
    """Consume SIGINT/SIGTERM held during a terminal write, then unblock."""
    received = None
    try:
        pending = signal.sigpending()
    except (OSError, ValueError):
        pending = set()
    for signum in _TERMINAL_SIGNALS:
        if signum in pending and signum not in previous_mask:
            # Consume it while still blocked so neither its handler nor
            # SIGTERM's default action runs once the receipt is final. A
            # signal this process ignores is consumed but not reported.
            signal.sigwait({signum})
            if received is None and signal.getsignal(signum) != signal.SIG_IGN:
                received = signum
    try:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
    except KeyboardInterrupt as exc:
        # A signal arriving after the pending check is dispatched as the mask
        # is restored; the receipt is already final.
        if received is None:
            received = _interruption_signal(exc)
    return received


_NO_PREVIOUS_HANDLER = object()


def _record_sigterm(deferred: list[int]):
    """Install a SIGTERM handler that only records; return the previous one.

    Returns _NO_PREVIOUS_HANDLER when nothing was installed: SIGTERM is
    ignored (an ignored signal is not reported) or this is not the main thread.
    """
    previous = signal.getsignal(signal.SIGTERM)
    if previous == signal.SIG_IGN:
        return _NO_PREVIOUS_HANDLER
    try:
        signal.signal(signal.SIGTERM, lambda signum, _frame: deferred.append(signum))
    except (ValueError, OSError):
        return _NO_PREVIOUS_HANDLER
    return previous


def _finish_run_receipt(store, run_id: int, reason: str, **kwargs):
    """Write a terminal run receipt that SIGINT/SIGTERM cannot abandon.

    On POSIX both signals are blocked for the write, so a second Ctrl-C or a
    SIGTERM cannot roll it back and leave a ``running`` receipt; only a hard
    kill can. Without masking, SIGTERM is recorded for the write and reported
    afterwards. If a signal still interrupts the write (SIGINT without
    masking, or a signal reaching another thread), the write has rolled back
    and is retried as ``interrupted``. Returns the receipt and the first terminating
    signal that arrived during the write, if any; the caller exits with that
    signal's code and never rewrites the recorded receipt.
    """
    received = None
    previous_mask = None
    if _terminal_signals_deferrable():
        try:
            previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, _TERMINAL_SIGNALS)
        except (OSError, ValueError):
            previous_mask = None
    # Without masking, the run's SIGTERM handler has already been restored by
    # the time a terminal write runs. Record SIGTERM for the write instead, as
    # masking would defer it: the handler never raises, so no signal can
    # escape between the write and the handler's removal, and the caller
    # still exits 143.
    deferred_terms: list[int] = []
    previous_term = _NO_PREVIOUS_HANDLER
    if previous_mask is None:
        previous_term = _record_sigterm(deferred_terms)
    try:
        while True:
            try:
                receipt = store.finish_ingestion_run(run_id, reason, **kwargs)
                break
            except KeyboardInterrupt as exc:
                if received is None:
                    received = _interruption_signal(exc)
                reason, kwargs = "interrupted", {}
    finally:
        if previous_term is not _NO_PREVIOUS_HANDLER:
            signal.signal(
                signal.SIGTERM,
                signal.SIG_DFL if previous_term is None else previous_term,
            )
            if deferred_terms and received is None:
                received = signal.SIGTERM
        if previous_mask is not None:
            deferred = _release_terminal_signals(previous_mask)
            if received is None:
                received = deferred
    return receipt, received


def _reconciliation_message() -> str:
    return (
        "megalodon: ingestion reconciliation required; stop all ingestion, "
        "then inspect database-reconciliation-status"
    )


def _canary(args: argparse.Namespace) -> int:
    from . import canary
    from .validation import ValidationError

    try:
        if args.canary_command == "plant":
            decoy = {}
            if args.decoy_address is not None:
                from .config import load_settings
                from .response_engine import _protected_addresses
                threat = load_settings(args.config or Path.home() / ".config/megalodon/settings.toml").threat
                if not threat.enabled:
                    raise ValidationError("[threat_detection] is off in your settings, so a decoy address is not watched")
                decoy = dict(decoy_address=args.decoy_address, decoy_addresses=threat.decoy_addresses,
                             own_addresses=_protected_addresses())
            result = canary.plant(str(args.dir), str(args.manifest), count=args.count,
                                  replace=args.replace, lure=args.lure, web_readable=args.web_readable,
                                  plain_lure=args.plain_lure, **decoy)
        elif args.canary_command == "check":
            result = canary.check(str(args.manifest))
        else:
            result = canary.rearm(str(args.manifest))
    except (ValidationError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result.get("tripped") else 0


def _trap(args: argparse.Namespace) -> int:
    from . import trap_trail
    from .validation import ValidationError

    if args.trap_command == "read":
        return _trap_read(args)
    try:
        result = trap_trail.create(args.site, args.out, args.manifest, replace=args.replace)
    except (ValidationError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def _trap_read(args: argparse.Namespace) -> int:
    from .trap_log import review
    from .trap_trail import load_all
    from .validation import ValidationError
    from .web_review import KnownAddresses, read_lines

    try:
        report = review(((name, b"".join(read_lines(name))) for name in args.logs), load_all(args.trail),
                        known=KnownAddresses(args.known) if args.known else None)
    except (ValidationError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    for gap in report["gaps"]:
        print(f"megalodon: {gap}", file=sys.stderr)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if report["severity_counts"]["HIGH"] else 0


def _yara(args: argparse.Namespace) -> int:
    if args.yara_command == "install":
        from .yara_runtime import main
        return main()
    from . import yara_rules

    try:
        result = yara_rules.check(args.dir)
    except (ValueError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    # Exit 1 when configured rules cannot be used; an unconfigured folder is not an error.
    return 0 if result["compile"] in ("completed", "not_configured") or result["runtime"] != "ready" else 1


def _feeds(args: argparse.Namespace) -> int:
    from . import threat_feeds
    from .config import load_settings
    from .validation import ValidationError

    path = args.config or Path.home() / ".config/megalodon/settings.toml"
    try:
        settings = load_settings(path).feeds
        if args.feeds_command == "warninglists":
            from . import warninglists
            if args.update:
                result = warninglists.update(settings.warninglists, settings.state_dir)
                bad = any(item["status"] == "failed" for item in result["lists"].values())
            else:
                result = warninglists.status(settings.warninglists, settings.state_dir)
                bad = any(item.get("kept") is False for item in result["lists"].values())
            result.update(action=settings.warninglist_action, schema="megalodon-feed-warninglists-v1")
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1 if bad else 0
        if args.feeds_command == "lifetimes":
            from . import feed_lifetimes
            print(json.dumps(feed_lifetimes.report(settings), indent=2, sort_keys=True))
            return 0
        if args.feeds_command == "status":
            result = threat_feeds.status(settings)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1 if any(item["stale"] for item in result["sources"].values()) else 0
        result = threat_feeds.refresh(settings, only_if_older_minutes=args.if_older)
    except (ValidationError, ValueError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if any(item["status"] == "failed" for item in result["sources"].values()) else 0


_ALERTS_UNAVAILABLE = object()


def _alert_dispatcher(args: argparse.Namespace):
    """The dispatcher `--alert` sends through (None when alerts are off), read from `--config` or the default settings
    file. When the settings cannot be read or a destination's secret file is refused, say why and return
    _ALERTS_UNAVAILABLE: every command treats that as an error (exit 2), so a scheduled run that cannot alert is not
    taken for a healthy one."""
    from .alerts import AlertConfigError, dispatcher_for
    from .config import load_settings
    from .validation import ValidationError
    try:
        return dispatcher_for(load_settings(args.config or Path.home() / ".config/megalodon/settings.toml").alerts)
    except (ValidationError, AlertConfigError, OSError) as exc:
        print(f"megalodon: alerts unavailable: {exc}", file=sys.stderr)
        return _ALERTS_UNAVAILABLE


def _alert_untold(args: argparse.Namespace) -> bool:
    """Whether this `check --alert` sent something that no destination accepted, waiting for the attempts to end.
    Queued is not told: a check that took it for told would never send that finding again."""
    if not getattr(args, "alert", False) or getattr(args, f"{args.command.replace('-', '_')}_command", None) != "check":
        return False
    if not hasattr(args, "alert_untold"):
        # Asked once a run: an alert accepted just after the wait must not count as told for the exit code when what
        # the check remembers already took it for untold.
        from .alerts import untold
        args.alert_untold = bool(untold())
    return args.alert_untold


def _told_or_error(args: argparse.Namespace, code: int) -> int:
    """The check's exit code, or 2 when nobody was told what it found: its findings are then still new to the next
    run, which sends them again."""
    if code == 1 and _alert_untold(args):
        print("megalodon: alert not delivered: no destination accepted it", file=sys.stderr)
        return 2
    return code


def _logwatch(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import log_integrity

    manifest = args.manifest or Path(log_integrity.DEFAULT_MANIFEST).expanduser()
    try:
        if args.logwatch_command == "baseline":
            result = log_integrity.baseline(manifest, replace=args.replace)
        elif args.logwatch_command == "accept":
            result = log_integrity.accept(manifest)
        else:
            result = log_integrity.check(manifest, advance=args.advance)
    except (log_integrity.LogIntegrityError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result.get("findings", [])
    if args.logwatch_command == "check" and args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            listed = "; ".join(f"{f['rule_id']} {f['log']}" for f in findings[:5])
            dispatcher.submit([HostNotice(
                findings[0]["rule_id"], findings[0]["severity"], datetime.now(timezone.utc),
                f"{_count(len(findings), 'log integrity finding')}: {listed}", (log_integrity.TECHNIQUE,),
                "A system log was deleted, cut short, replaced or rewritten since the baseline.")])
    return 1 if findings else 0


def _drill(args: argparse.Namespace) -> int:
    from . import drill
    from .validation import ValidationError

    if args.stories:
        from . import drill_stories
        report = drill_stories.run()
        for story in report["stories"]:
            miss = ""
            if story["status"] == "failed":
                parts = story["missing"] + story["on_the_wrong_stage"] + [
                    f"not so: {check['what']}" for check in story["checks"] if not check["ok"]]
                miss = f" ({'; '.join(parts)})" if parts else ""
            would = f"  would: {', '.join(story['would_do'])}" if story["would_do"] else "  would: notify only"
            print(f"{story['status'].upper():8} {story['name']:20} {story['headline']}{miss}", file=sys.stderr)
            print(f"         {would}", file=sys.stderr)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 1 if report["failed"] else 0
    alert_settings = None
    if args.alerts:
        from .config import load_settings
        try:
            alert_settings = load_settings(args.config or Path.home() / ".config/megalodon/settings.toml").alerts
        except (ValidationError, OSError) as exc:
            print(f"megalodon: {exc}", file=sys.stderr)
            return 2
    report = drill.run(alert_settings=alert_settings, fixtures_only=args.fixtures_only)
    for check in report["checks"]:
        missing = f" (missing: {', '.join(check['missing'])})" if check["missing"] and check["status"] == "failed" else ""
        print(f"{check['status'].upper():8} {check['name']:12} {check['detail']}{missing}", file=sys.stderr)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if report["failed"] else 0


def _persistence(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import persistence_watch as watch

    manifest = getattr(args, "manifest", None) or Path(watch.DEFAULT_MANIFEST).expanduser()
    try:
        if args.persistence_command == "baseline":
            result = watch.baseline(manifest, replace=args.replace)
        elif args.persistence_command == "accept":
            result = watch.accept(manifest)
        elif args.persistence_command == "scan":
            result = watch.scan()
        else:
            result = watch.check(manifest)
    except (watch.PersistenceError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result.get("findings", [])
    if args.persistence_command == "check" and args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            top = findings[0]
            listed = "; ".join(f"{f['change']} {f['category']} {f['location']}" for f in findings[:5])
            dispatcher.submit([HostNotice(
                "PERSISTENCE_CHANGE", top["severity"], datetime.now(timezone.utc),
                f"{_count(len(findings), 'persistence change')} since the baseline: {listed}",
                tuple(sorted({f['technique'] for f in findings}))[:8],
                "A place attackers use to survive reboots changed since the reviewed baseline.")])
    return 1 if findings or result.get("suspicious") else 0


def _extensions(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import extension_watch as watch

    manifest = getattr(args, "manifest", None) or Path(watch.DEFAULT_MANIFEST).expanduser()
    try:
        if args.extensions_command == "baseline":
            result = watch.baseline(manifest, replace=args.replace)
        elif args.extensions_command == "accept":
            result = watch.accept(manifest)
        else:
            result = watch.check(manifest)
    except (watch.ExtensionError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result.get("findings", [])
    if args.extensions_command == "check" and args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            top = findings[0]
            listed = "; ".join(f"{f['rule_id']} {f['source']} {f['name']}" for f in findings[:5])
            dispatcher.submit([HostNotice(
                "EXTENSION_CHANGE", top["severity"], datetime.now(timezone.utc),
                f"{_count(len(findings), 'extension change')} since the baseline: {listed}",
                tuple(sorted({f['technique'] for f in findings}))[:8],
                "A browser or editor extension was added or gained permissions since the reviewed baseline.")])
    return 1 if findings else 0


def _exposure(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import exposure, results

    folder = getattr(args, "results_dir", None)
    try:
        now = datetime.now(timezone.utc)
        doors_record = results.last("doors", folder=folder)
        vulns_record = results.last("vulns", folder=folder)
        targeted = exposure.recent_targets(now, hours=args.hours)
        report = exposure.rank(doors_record, vulns_record, targeted_ports=targeted, now=now, hours=args.hours)
    except (results.ResultError, OSError, ValueError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    _keep(args, report)
    return 1 if report["services"] else 0


def _listeners(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import listener_watch as watch

    manifest = args.manifest or Path(watch.DEFAULT_MANIFEST).expanduser()
    if args.listeners_command == "watch":
        return _listeners_watch(args, manifest)
    try:
        if args.listeners_command == "baseline":
            result = watch.baseline(manifest, replace=args.replace)
        elif args.listeners_command == "accept":
            result = watch.accept(manifest)
        else:
            result = watch.check(manifest)
    except (watch.ListenerError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result.get("findings", [])
    if args.listeners_command == "check" and args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            top = findings[0]
            listed = "; ".join(
                f"{f['rule_id']} {f['listener']} ({', '.join(p['path'] for p in f['programs'][:2]) or 'owner unknown'})"
                for f in findings[:5])
            dispatcher.submit([HostNotice(
                top["rule_id"], top["severity"], datetime.now(timezone.utc),
                f"{_count(len(findings), 'listener change')} since the baseline: {listed}",
                tuple(sorted({t for f in findings for t in f['techniques']}))[:8],
                "A program started listening for connections, took over a port, or became reachable more widely.")])
    return 1 if findings else 0


def _listeners_watch(args: argparse.Namespace, manifest: Path) -> int:
    from datetime import datetime, timezone
    from threading import Event

    from . import listener_watch as watch

    dispatcher = None
    if args.alert:
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2

    kept = _watch_keeper(args, "listeners")

    def emit(found):
        print(json.dumps(found, sort_keys=True), flush=True)
        kept(found)
        if dispatcher is not None:
            from .alerts import HostNotice
            programs = ", ".join(p["path"] for p in found["programs"][:2]) or "program unknown"
            dispatcher.submit([HostNotice(
                found["rule_id"], found["severity"], datetime.now(timezone.utc),
                f"{found['rule_id']} {found['listener']} ({programs})", tuple(found["techniques"])[:8],
                "A program started listening for connections, took over a port, or became reachable more widely.")])
    try:
        watcher = watch.Watcher(manifest, emit, interval=args.interval)
    except (watch.ListenerError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    try:
        watcher.run(Event())
    except KeyboardInterrupt:
        pass
    return 0


RESPOND_HELP = ("decide each finding at once with the response engine, and carry out what the enforcement policy "
                "allows (such as pausing the process)")


def _answer_at_once(args, source):
    """With --respond, a function that decides one live finding at once and says so on standard error."""
    if not getattr(args, "respond", False):
        return lambda found: None
    from . import respond_now
    responder = respond_now.Responder()

    def answer(found):
        # Before the alert and before the next event: the process the finding names is still running.
        print("megalodon: response " + json.dumps(respond_now.answer(responder, source, found), sort_keys=True),
              file=sys.stderr, flush=True)
    return answer


def _ancestry(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone
    from threading import Event

    from . import process_ancestry as ancestry
    from .alerts import HostNotice

    allow_file = args.allow_file or Path.home() / ".config/megalodon/ancestry-allow.json"
    if args.ancestry_command == "allow":
        try:
            count = ancestry.allow(allow_file, args.service, args.program)
        except (ancestry.AncestryError, OSError) as exc:
            print(f"megalodon: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(dict(allow_file=str(allow_file), allowed=count), indent=2))
        return 0
    dispatcher = None
    if args.alert:
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2

    def notify(found):
        if dispatcher is not None:
            dispatcher.submit([HostNotice(found["rule_id"], found["severity"], datetime.now(timezone.utc),
                                          found["message"], tuple(found["attack"]), found["summary"])])
    if args.ancestry_command == "check":
        try:
            report = ancestry.check(allow_path=allow_file)
        except (ancestry.AncestryError, OSError) as exc:
            print(f"megalodon: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(report, indent=2, sort_keys=True))
        _keep(args, report)
        for found in report["findings"][:10]:
            notify(found)
        return 1 if report["findings"] else 0

    respond = _answer_at_once(args, "ancestry")

    def emit(found):
        print(json.dumps(found, sort_keys=True), flush=True)
        respond(found)
        notify(found)
    trace = None
    if args.trace_execs:
        from .connect_trace import TraceError
        from .exec_trace import ExecTrace
        try:
            trace = ExecTrace()
        except TraceError as exc:
            print(f"megalodon: exec tracing unavailable: {exc.strerror or exc}; using the kernel's process events, "
                  "where a program gone before it is read is not judged", file=sys.stderr)
    try:
        watcher = ancestry.Watcher(emit, allow_path=allow_file, interval=args.interval, trace=trace)
    except (ancestry.AncestryError, OSError) as exc:
        if trace is not None:
            trace.close()
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(f"megalodon: watching programs that services start ({watcher.mode})"
          + (f"; alerts to {len(dispatcher.channels)} destinations" if dispatcher else "")
          + ("; findings are decided at once" if args.respond else ""), file=sys.stderr, flush=True)
    stop = Event()
    try:
        watcher.run(stop)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        watcher.close()
        print(f"megalodon: {json.dumps(watcher.stats, sort_keys=True)}", file=sys.stderr)
    return 0


def _devices(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import device_watch as watch

    manifest = args.manifest or Path(watch.DEFAULT_MANIFEST).expanduser()
    dispatcher = None
    if getattr(args, "alert", False):
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2

    def notify(found):
        if dispatcher is not None:
            from .alerts import HostNotice
            dispatcher.submit([HostNotice(found["rule_id"], found["severity"], datetime.now(timezone.utc),
                                          found["detail"], tuple(found["techniques"]), found["summary"])])
    try:
        if args.devices_command == "baseline":
            result = watch.baseline(manifest, replace=args.replace)
        elif args.devices_command == "accept":
            result = watch.accept(manifest)
        elif args.devices_command == "watch":
            responder = None
            if args.respond:
                from .respond_now import Responder
                responder = Responder()

            def emit(found):
                print(json.dumps(found, sort_keys=True), flush=True)
                if responder is not None:
                    # Decided and carried out before anything else: a keystroke-injection device types at once.
                    print("megalodon: response " + json.dumps(watch.respond(found, responder), sort_keys=True),
                          file=sys.stderr, flush=True)
                notify(found)
            events = None if args.poll else watch.uevents()
            watch.check(manifest)        # refuses a missing or unsafe baseline before anything starts
            print("megalodon: watching devices: " + (
                "the kernel's device events, and a check every " + f"{args.interval:g}s" if events is not None else
                f"a check every {args.interval:g}s" + ("" if args.poll else " (the kernel's device events are not "
                                                                         "available here)"))
                  + ("; new devices are decided at once" if responder else ""), file=sys.stderr, flush=True)
            try:
                watch.watch(manifest, emit, interval=args.interval, events=events)
            except KeyboardInterrupt:
                pass
            finally:
                if events is not None:
                    events.close()
            return 0
        else:
            result = watch.check(manifest)
    except (watch.DeviceError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result.get("findings", [])
    for found in findings[:10]:
        notify(found)
    return 1 if findings else 0


def _webroot(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import webroot_watch as watch

    manifest = args.manifest or Path(watch.DEFAULT_MANIFEST).expanduser()
    for root in args.roots or ():
        if not watch.roots([root]):
            print(f"megalodon: --root {root} is not a folder here", file=sys.stderr)
            return 2
    if args.webroot_command == "watch":
        return _webroot_watch(args, manifest)
    try:
        if args.webroot_command == "baseline":
            result = watch.baseline(manifest, replace=args.replace, web_roots=args.roots)
        elif args.webroot_command == "accept":
            result = watch.accept(manifest, web_roots=args.roots)
        else:
            result = watch.check(manifest, web_roots=args.roots)
    except (watch.WebrootError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result.get("findings", [])
    if args.webroot_command == "check" and args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            listed = "; ".join(f["detail"] for f in findings[:5])
            dispatcher.submit([HostNotice(findings[0]["rule_id"], findings[0]["severity"], datetime.now(timezone.utc),
                                          f"{_count(len(findings), 'web-root finding')}: {listed}", ("T1505.003",),
                                          "A server-side script was added, changed or hidden under a web root.")])
    # A baseline that finds a web shell already in place still records it, and says so with exit 1.
    return 1 if findings else 0


def _webroot_watch(args: argparse.Namespace, manifest: Path) -> int:
    from datetime import datetime, timezone
    from threading import Event

    from . import webroot_watch as watch
    from .ransomware_watch import WatchError

    dispatcher = None
    if args.alert:
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2

    kept = _watch_keeper(args, "webroot")

    def emit(found):
        print(json.dumps(found, sort_keys=True), flush=True)
        kept(found)
        if dispatcher is not None:
            from .alerts import HostNotice
            dispatcher.submit([HostNotice(found["rule_id"], found["severity"], datetime.now(timezone.utc),
                                          found["detail"], tuple(found["techniques"]), found["summary"])])
    try:
        watcher = watch.Watcher(manifest, emit, web_roots=args.roots)
    except (watch.WebrootError, WatchError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    try:
        watcher.run(Event())
    except KeyboardInterrupt:
        pass
    return 0


def _egress(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone
    from threading import Event

    from . import egress_watch as egress
    from .validation import ValidationError

    manifest = args.manifest or Path(egress.DEFAULT_MANIFEST).expanduser()
    dispatcher = None
    if getattr(args, "alert", False):
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2

    def notify(found):
        if dispatcher is not None:
            from .alerts import HostNotice
            dispatcher.submit([HostNotice(found["rule_id"], found["severity"], datetime.now(timezone.utc),
                                          found["detail"], tuple(found["techniques"]), found["summary"])])
    try:
        if args.egress_command == "learn":
            result = egress.learn(manifest, seconds=args.minutes * 60, include_private=args.include_private)
        elif args.egress_command == "allow":
            if (args.program is None) == (args.destination is None):
                print("megalodon: name a program, or a destination with --destination", file=sys.stderr)
                return 2
            result = egress.allow(manifest, args.program, args.port, args.destination)
        elif args.egress_command == "watch":
            respond = _answer_at_once(args, "egress")

            def emit(found):
                print(json.dumps(found, sort_keys=True), flush=True)
                respond(found)
                notify(found)
            names = watchlist = None
            if not args.no_names:
                from . import connection_names
                names, _, error = connection_names.start()
                if error:
                    print(f"megalodon: {error}; destinations are shown by address only", file=sys.stderr)
                    names = None
            listed = args.watchlist
            if listed is None:
                from .config import load_settings
                try:
                    configured = load_settings(args.config or Path.home() / ".config/megalodon/settings.toml")
                    listed = Path(configured.threat.watchlist_path).expanduser() \
                        if configured.threat.watchlist_path else None
                except (ValidationError, OSError):
                    listed = None
            if listed is not None:
                from .watchlist import load_watchlist
                try:
                    watchlist = load_watchlist(listed)
                except (ValueError, OSError) as exc:
                    print(f"megalodon: watchlist unavailable: {exc}", file=sys.stderr)
                    return 2
            naming = None
            if args.trace_connects:
                from .connect_trace import TraceError
                try:
                    naming = egress.Naming()
                except TraceError as exc:
                    print(f"megalodon: connect tracing unavailable: {exc.strerror or exc}; short connections are "
                          "reported by destination only", file=sys.stderr)
                else:
                    print("megalodon: connect tracing on: short connections are named by their program",
                          file=sys.stderr)
            from .credential_upload import Notes, Seen
            watcher = egress.Watcher(manifest, emit, interval=args.interval, names=names, watchlist=watchlist,
                                     naming=naming, reads=Seen())
            Notes("egress")
            stop = Event()
            try:
                watcher.run(stop)
            except KeyboardInterrupt:
                pass
            return 0
        else:
            result = egress.check(manifest)
    except (egress.EgressError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result.get("findings", [])
    for found in findings[:10]:
        notify(found)
    return 1 if findings else 0


def _ebpf(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import ebpf_watch as ebpf

    manifest = args.manifest or Path(ebpf.DEFAULT_MANIFEST).expanduser()
    try:
        if args.ebpf_command == "baseline":
            result = ebpf.baseline(manifest, replace=args.replace)
        elif args.ebpf_command == "accept":
            result = ebpf.accept(manifest)
        else:
            result = ebpf.check(manifest)
    except (ebpf.EbpfError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result.get("findings", [])
    if args.ebpf_command == "check" and args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            listed = "; ".join(f["detail"] for f in findings[:5])
            dispatcher.submit([HostNotice(findings[0]["rule_id"], findings[0]["severity"], datetime.now(timezone.utc),
                                          f"{_count(len(findings), 'eBPF finding')}: {listed}",
                                          tuple(sorted({t for f in findings for t in f["techniques"]})),
                                          "New, changed or hidden eBPF programs are loaded in the kernel.")])
    return 1 if findings else 0


def _memory(args: argparse.Namespace) -> int:
    from . import memory_capture as mc

    try:
        if args.memory_command == "inspect":
            result = mc.inspect(args.pid)
        elif args.memory_command == "sweep":
            result = mc.sweep()
        else:
            result = mc.capture(args.pid, start=args.start, output=args.output, everything=args.all,
                                command_line=args.with_command_line, limit=max(1, args.limit_mb) * 1024 * 1024)
    except (mc.MemoryCaptureError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result.get("findings") else 0


def _hardening(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import hardening_drift as hd

    manifest = args.manifest or Path(hd.DEFAULT_MANIFEST).expanduser()
    try:
        if args.hardening_command == "baseline":
            result = hd.baseline(manifest, replace=args.replace)
        elif args.hardening_command == "accept":
            result = hd.accept(manifest)
        else:
            result = hd.check(manifest)
    except (hd.HardeningError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result.get("findings", [])
    if args.hardening_command == "check" and args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            listed = "; ".join(f["detail"] for f in findings[:5])
            dispatcher.submit([HostNotice(findings[0]["rule_id"], findings[0]["severity"], datetime.now(timezone.utc),
                                          f"{_count(len(findings), 'hardening finding')}: {listed}",
                                          tuple(sorted({t for f in findings for t in f["techniques"]})),
                                          "A protection got weaker, or a new way to root appeared.")])
    return 1 if findings else 0


def _exec_graph(args: argparse.Namespace) -> int:
    from . import exec_graph

    model = args.model or Path(exec_graph.DEFAULT_MODEL).expanduser()
    try:
        if args.graph_command == "show":
            result = exec_graph.show(model)
        else:
            result = exec_graph.check(model, root=str(args.root), record=not args.no_record,
                                      log=args.from_log and args.from_log.expanduser())
    except (exec_graph.GraphError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result.get("findings") else 0


def _trust(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import trust_store

    manifest = args.manifest or Path(trust_store.DEFAULT_MANIFEST).expanduser()
    try:
        if args.trust_command == "baseline":
            result = trust_store.baseline(manifest, replace=args.replace)
        elif args.trust_command == "accept":
            result = trust_store.accept(manifest)
        else:
            result = trust_store.check(manifest)
    except (trust_store.TrustStoreError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result.get("findings", [])
    if args.trust_command == "check" and args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            listed = "; ".join(f["detail"] for f in findings[:5])
            dispatcher.submit([HostNotice(findings[0]["rule_id"], findings[0]["severity"], datetime.now(timezone.utc),
                                          f"{_count(len(findings), 'trusted certificate finding')}: {listed}",
                                          tuple(sorted({t for f in findings for t in f["techniques"]})),
                                          "A trusted root certificate was added, or a program was pointed at another "
                                          "certificate bundle or told not to check certificates.")])
    return 1 if findings else 0


def _packages(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    if args.packages_command == "inventory":
        from . import package_inventory
        from .siem_export import SiemExportError

        try:
            result = package_inventory.export(args.output)
        except SiemExportError as exc:
            return _not_written(args.output, exc)
        except (package_inventory.InventoryError, OSError) as exc:
            print(f"megalodon: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2, sort_keys=True))
        return 1 if result["gaps"] else 0
    from . import package_sources as ps

    manifest = args.manifest or Path(ps.DEFAULT_MANIFEST).expanduser()
    try:
        if args.packages_command == "baseline":
            result = ps.baseline(manifest, replace=args.replace)
        elif args.packages_command == "accept":
            result = ps.accept(manifest)
        else:
            result = ps.check(manifest)
    except (ps.PackageSourcesError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result.get("findings", [])
    if args.packages_command == "check" and args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            listed = "; ".join(f["detail"] for f in findings[:5])
            dispatcher.submit([HostNotice(findings[0]["rule_id"], findings[0]["severity"], datetime.now(timezone.utc),
                                          f"{_count(len(findings), 'package source finding')}: {listed}",
                                          tuple(sorted({t for f in findings for t in f["techniques"]})),
                                          "A signing key, package source or package manager hook changed, or "
                                          "signature checks were weakened.")])
    return 1 if findings else 0


def _secrets(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import exposed_secrets as sc

    search = tuple(os.path.abspath(p) for p in args.path) if getattr(args, "path", None) else sc.SEARCH
    for folder in search if getattr(args, "path", None) else ():
        if not os.path.isdir(folder) or os.path.islink(folder):
            print(f"megalodon: --path {folder} is not a folder (a link is not followed: name the folder it "
                  "points to)", file=sys.stderr)
            return 2
    if args.secrets_command == "reach":
        from . import response_engine, secret_reach, timeline
        try:
            result = secret_reach.reach(account=args.account, service=args.service, incident=args.incident, search=search,
                                        **(dict(ledger=args.ledger) if args.ledger else {}))
        except (secret_reach.ReachError, timeline.TimelineError, response_engine.ResponseError, OSError) as exc:
            print(f"megalodon: {exc}", file=sys.stderr)
            return 2
        sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n" if args.format == "json"
                         else secret_reach.text(result))
        return 0
    try:
        if args.secrets_command == "scan":
            findings, gaps = sc.scan(search=search)
            result = sc.report(findings, gaps, "scan")
        else:
            manifest = args.manifest or Path(sc.DEFAULT_MANIFEST).expanduser()
            if args.secrets_command == "baseline":
                result = sc.baseline(manifest, replace=args.replace, search=search)
            elif args.secrets_command == "accept":
                result = sc.accept(manifest)
            else:
                result = sc.check(manifest)
    except (sc.SecretsError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result.get("findings", [])
    if args.secrets_command == "check" and args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            # The details name places and kinds of secrets, never their values.
            listed = "; ".join(f["detail"] for f in findings[:5])
            dispatcher.submit([HostNotice(findings[0]["rule_id"], findings[0]["severity"], datetime.now(timezone.utc),
                                          f"{_count(len(findings), 'exposed secret')}: {listed}",
                                          tuple(sorted({t for f in findings for t in f["techniques"]})),
                                          "A key, token or password can be read by people it was not meant for.")])
    return 1 if findings else 0


def _lookup(args: argparse.Namespace) -> int:
    from . import lookup

    usual = Path.home() / ".config/megalodon/settings.toml"
    try:
        settings = _load(args.config or (usual if usual.is_file() else None))
        result = lookup.lookup(args.value, db_path=settings.db_path, watchlist=settings.threat.watchlist_path)
    except (ValueError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n" if args.format == "json"
                     else lookup.render(result))
    return 0


def _timeline(args: argparse.Namespace) -> int:
    from . import response_engine as engine
    from . import timeline as tl

    paths = dict(ledger=args.ledger or engine.DEFAULT_LEDGER, journal=args.journal)
    if args.timeline_command == "push":
        import http.client
        import urllib.error
        from .tamper import TamperError, delivery_error
        try:
            result = tl.push(config=args.config, url=args.url, dry_run=args.dry_run, **paths)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                # A heartbeat monitor that is not a fleet collector takes no timelines: nothing to send it.
                print(json.dumps(dict(sent=0, note="the heartbeat destination takes no timelines (404); run a "
                                                   "fleet collector, or give --url"), sort_keys=True))
                return 0
            print(f"megalodon: the collector refused the timeline: HTTP {exc.code}", file=sys.stderr)
            return 2
        except (tl.TimelineError, engine.ResponseError, TamperError, OSError, http.client.HTTPException) as exc:
            print(f"megalodon: {delivery_error(exc) if isinstance(exc, http.client.HTTPException) else exc}",
                  file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2, sort_keys=True))
        return 2 if any("error" in r for r in result.get("collectors", ())) else 0
    try:
        if args.timeline_command == "list":
            result = tl.incidents(hours=args.hours, **paths)
        elif args.timeline_command == "names":
            from . import leftover_names
            result = leftover_names.look(days=args.days, search=args.path or leftover_names.SEARCH,
                                         web_logs=args.web_log and [str(path) for path in args.web_log],
                                         command_log=args.command_log, **paths)
            sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n" if args.format == "json"
                             else leftover_names.text(result))
            return 0
        else:
            from . import break_in_steps, command_pace
            result = command_pace.add(tl.label_clock(tl.show(args.incident, entity=args.entity, **paths)))
            # With sudo the default ledger is root's: name this one where it is another.
            other = args.ledger or (None if os.geteuid() == 0 else engine.DEFAULT_LEDGER)
            break_in_steps.add(result, ledger=other and Path(other).expanduser().resolve())
    except (tl.TimelineError, engine.ResponseError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    elif args.format == "html":
        rendered = tl.page(result)
    else:
        rendered = tl.text(result)
    if getattr(args, "output", None):
        try:
            print(f"wrote {tl.write_private(args.output, rendered)}")
        except (tl.TimelineError, OSError) as exc:
            print(f"megalodon: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(rendered)
    return 0


def _commands(args: argparse.Namespace) -> int:
    import threading

    from . import command_log as cl
    from .alerts import AlertConfigError, read_secret

    paths = dict(log=args.log or cl.DEFAULT_LOG, state=args.state or cl.DEFAULT_STATE)
    try:
        if args.commands_command == "init":
            result = cl.init(state=paths["state"], log=paths["log"], replace=args.replace, key_file=args.key_file)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        if args.commands_command == "record":
            import signal as signals
            stop = threading.Event()
            for number in (signals.SIGTERM, signals.SIGINT):
                signals.signal(number, lambda *_: stop.set())
            trace = None
            if args.trace_execs:
                from .connect_trace import TraceError
                from .exec_trace import ExecTrace
                try:
                    trace = ExecTrace()
                except TraceError as exc:
                    print(f"megalodon: exec tracing unavailable: {exc.strerror or exc}; recording from the "
                          "kernel's process events, where a program gone at once loses its arguments",
                          file=sys.stderr)
            count = cl.record(stop, state=paths["state"], log=paths["log"], redact=not args.keep_secrets,
                              trace=trace)
            print(json.dumps(dict(recorded=count), sort_keys=True))
            return 0
        if args.commands_command == "verify":
            result = cl.verify(read_secret(str(args.key_file), "key file"), log=paths["log"],
                               expect_sequence=args.expect_sequence,
                               from_sequence=args.from_sequence, state=paths["state"])
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1 if result["findings"] else 0
        unset = ("megalodon: no command log is set up here; start one with `megalodon commands init --key-file FILE`, "
                 "and keep that file off this machine")
        if args.commands_command == "status":
            found = cl.head(paths["state"])
            if found is None:
                print(unset, file=sys.stderr)
                return 2
            print(json.dumps(found, indent=2, sort_keys=True))
            return 0
        if cl.head(paths["state"]) is None and not cl.log_files(paths["log"]):
            print(unset, file=sys.stderr)
            return 2
        rows = cl.show(log=paths["log"], since=args.since, uid=args.uid, contains=args.contains, limit=args.limit)
    except (cl.CommandLogError, AlertConfigError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(rows, indent=2, sort_keys=True))
    else:
        if not rows:
            print("No recorded program matches." if args.since or args.uid is not None or args.contains else
                  "No program is recorded yet: `megalodon commands record` records them.")
        for row in rows:
            who = f"uid {row['uid']}" + (f" (login {row['login_uid']})" if row["login_uid"] not in (None, row["uid"])
                                          else "")
            print(f"{row['at']}  #{row['seq']}  {who}  {row['cwd'] or '?'}$ {row['command']}")
    return 0


def _containers(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import container_watch as cw

    if args.containers_command == "watch":
        return _containers_watch(args, cw)
    manifest = args.manifest or Path(cw.DEFAULT_MANIFEST).expanduser()
    try:
        if args.containers_command == "baseline":
            result = cw.baseline(manifest, replace=args.replace)
        elif args.containers_command == "accept":
            result = cw.accept(manifest)
        else:
            result = cw.check(manifest)
    except (cw.ContainerError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result.get("findings", [])
    if args.containers_command == "check" and args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            listed = "; ".join(f["detail"] for f in findings[:5])
            dispatcher.submit([HostNotice(findings[0]["rule_id"], findings[0]["severity"], datetime.now(timezone.utc),
                                          f"{_count(len(findings), 'container finding')}: {listed}",
                                          tuple(sorted({t for f in findings for t in f["techniques"]})),
                                          "A container escaped or gained a way out to the host.")])
    return 1 if findings else 0


def _containers_watch(args, cw) -> int:
    from datetime import datetime, timezone
    from threading import Event

    from .connect_trace import TraceError
    from .exec_trace import ExecTrace

    dispatcher = None
    if args.alert:
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
    respond = _answer_at_once(args, "containers")

    def emit(found):
        print(json.dumps(found, sort_keys=True), flush=True)
        respond(found)
        if dispatcher is not None:
            from .alerts import HostNotice
            dispatcher.submit([HostNotice(found["rule_id"], found["severity"], datetime.now(timezone.utc),
                                          found["detail"], tuple(found["techniques"]), found["summary"])])
    try:
        trace = ExecTrace()
    except TraceError as exc:
        print(f"megalodon: exec tracing unavailable: {exc.strerror or exc}; `megalodon containers check` still "
              "reports escapes that last more than a second", file=sys.stderr)
        return 2
    try:
        watcher = cw.EscapeWatch(emit, trace, notice=lambda dropped: print(
            f"megalodon: the exec trace had no room for {dropped} execs and forks so far; an escape among them is "
            "not reported", file=sys.stderr, flush=True))
    except (cw.ContainerError, OSError) as exc:
        trace.close()
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(f"megalodon: watching for container escapes as programs start (the host's mount namespace is "
          f"{watcher.host_from}'s)" + ("; findings are decided at once" if args.respond else ""),
          file=sys.stderr, flush=True)
    stop = Event()
    try:
        watcher.run(stop)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        watcher.close()
        print(f"megalodon: {json.dumps(watcher.stats, sort_keys=True)}", file=sys.stderr)
    return 0


def _apk(args: argparse.Namespace) -> int:
    from . import apk_review

    results, failed = [], False
    for path in args.files:
        try:
            results.append(apk_review.check(path))
        except (apk_review.ApkError, OSError) as exc:
            print(f"megalodon: {path}: {exc}", file=sys.stderr)
            failed = True
    print(json.dumps(results[0] if len(results) == 1 and len(args.files) == 1 else results, indent=2,
                     sort_keys=True))
    if failed:
        return 2
    return 1 if any(r["findings"] for r in results) else 0


def _mail(args: argparse.Namespace) -> int:
    from . import mail_review

    try:
        protected = _load(args.config).threat.lookalike_domains
    except ValueError as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    try:
        report = mail_review.check(args.file, protected=protected, trusted_authserv=args.trusted_results)
    except (mail_review.MailError, OSError) as exc:
        print(f"megalodon: {args.file}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if report["findings"] else (2 if report["gaps"] else 0)


def _firmware(args: argparse.Namespace) -> int:
    from . import firmware_keys

    try:
        report = firmware_keys.scan(args.paths)
    except firmware_keys.FirmwareKeyError as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if report["findings"] else 0


def _rhythm(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import rhythm_check as rc
    from .storage import StorageSchemaError

    try:
        config = _load(args.config)
        # The owner's own networks outside private space come from the same [threat_detection] table the live
        # rules read, so the scheduled check and the interval rule agree on which hosts are inside.
        settings = rc.Settings(max_jitter=args.max_jitter, min_teeth=args.min_teeth,
                               silent_teeth=args.silent_teeth, internal_networks=config.threat.internal_networks)
        if args.expected:
            expected = rc.read_expected(args.expected)
        else:
            default = Path(rc.DEFAULT_EXPECTED).expanduser()
            expected = rc.read_expected(default) if default.is_file() else []
        as_of = rc._epoch(args.as_of) if args.as_of else None
        if args.input:
            records, skipped, newest = [], 0, None
            for path in args.input:
                found, missed, reached = rc.read_file(path)
                records.extend(found)
                skipped += missed
                if reached is not None:
                    newest = reached if newest is None else max(newest, reached)
            source = "file"
            as_of = newest if as_of is None else as_of
        else:
            if not 0 < args.hours <= 24 * 90:
                raise rc.RhythmError("--hours must be between 0 and 2160")
            now = datetime.now(timezone.utc).timestamp()
            with _dashboard_reader(config.db_path) as reader:
                records, truncated = rc.read_store(reader, args.hours, now=now)
            skipped, source = 0, "store-truncated" if truncated else "store"
            as_of = now if as_of is None else as_of
        result = rc.check(records, expected=expected, as_of=as_of, settings=settings, skipped=skipped,
                          source=source)
        if args.html:
            args.html.write_text(rc.render_html(result, settings), encoding="utf-8")
    except (rc.RhythmError, StorageSchemaError, OSError, UnicodeError, ValueError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    if _kept(args) is None:
        fresh = result["findings"]
    else:
        fresh = _new_rhythm_findings(result["findings"])
        _keep(args, result)
    if args.alert and fresh and _host_alert(
            args, [dict(f, detail=f["summary"]) for f in fresh], "rhythm finding",
            "Outbound contacts keep a steady rhythm the interval rule misses, or an expected rhythm went silent."
    ) is _ALERTS_UNAVAILABLE:
        return 2
    return 1 if result["findings"] else 0


def _new_rhythm_findings(findings):
    """Findings the previous kept rhythm check did not report: a beacon seen every hour is alerted once, while
    `megalodon report` lists it every time."""
    from . import results
    try:
        record = results.latest().get("rhythm") or {}
    except (results.ResultError, OSError):
        record = {}
    # A run whose alert could not be sent (exit 2) did not tell anyone: its findings are still new.
    previous = record.get("result") if record.get("exit_code") in (0, 1) else None
    previous = previous if isinstance(previous, dict) else {}
    known = {(f.get("rule_id"), f.get("src"), f.get("dst"), f.get("port"))
             for f in previous.get("findings", []) if isinstance(f, dict)}
    return [f for f in findings if (f["rule_id"], f["src"], f["dst"], f["port"]) not in known]


def _boot(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import boot_integrity as boot

    manifest = args.manifest or Path(boot.DEFAULT_MANIFEST).expanduser()
    try:
        if args.boot_command == "baseline":
            result = boot.baseline(manifest, replace=args.replace)
        elif args.boot_command == "accept":
            result = boot.accept(manifest)
        else:
            result = boot.check(manifest)
    except (boot.BootError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result.get("findings", [])
    if args.boot_command == "check" and args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            listed = "; ".join(f["detail"] for f in findings[:5])
            dispatcher.submit([HostNotice(findings[0]["rule_id"], findings[0]["severity"], datetime.now(timezone.utc),
                                          f"{_count(len(findings), 'boot integrity finding')}: {listed}",
                                          tuple(sorted({t for f in findings for t in f["techniques"]})),
                                          "The kernel, initramfs, bootloader or a boot-time protection changed.")])
    return 1 if findings else 0


def _host_alert(args, findings, title, why):
    """Send up to five findings as one host notice; _ALERTS_UNAVAILABLE when the settings cannot send."""
    from datetime import datetime, timezone
    from .alerts import HostNotice
    dispatcher = _alert_dispatcher(args)
    if dispatcher is _ALERTS_UNAVAILABLE:
        return dispatcher
    if dispatcher is not None:
        listed = "; ".join(f["detail"] for f in findings[:5])
        dispatcher.submit([HostNotice(findings[0]["rule_id"], findings[0]["severity"], datetime.now(timezone.utc),
                                      f"{_count(len(findings), title)}: {listed}",
                                      tuple(sorted({t for f in findings for t in f["techniques"]})), why)])
    return None


def _clock(args: argparse.Namespace) -> int:
    from . import clock_quality as clock

    try:
        result = clock.check(args.state or Path(clock.DEFAULT_STATE).expanduser(),
                             args.log or Path(clock.DEFAULT_LOG).expanduser())
    except (clock.ClockError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.state is None and args.log is None:
        _keep(args, result)
    findings = result.get("findings", [])
    if args.alert and findings and _host_alert(args, findings, "clock finding",
                                               "The clock stepped or lost synchronization: recorded times around "
                                               "it are uncertain.") is _ALERTS_UNAVAILABLE:
        return 2
    return 1 if findings else 0


def _defense(args: argparse.Namespace) -> int:
    from . import defense_status
    result = defense_status.build(config=args.config, policy=args.policy)
    print(json.dumps(result, indent=2, sort_keys=True) if args.json else defense_status.text(result),
          end="\n" if args.json else "")
    return 0


def _pressure(args: argparse.Namespace) -> int:
    from . import pressure

    try:
        result = pressure.check(args.state or pressure.DEFAULT_STATE, record=not args.no_record)
    except (pressure.PressureError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    findings = result["findings"]
    if args.alert and findings and _host_alert(args, findings, "pressure finding",
                                               "This machine was asked for more than it could take: a flood, a very "
                                               "busy time, or a program that hangs.") is _ALERTS_UNAVAILABLE:
        return 2
    return 1 if findings else 0


def _tpm(args: argparse.Namespace) -> int:
    from . import measured_boot as mb

    manifest = args.manifest or Path(mb.DEFAULT_MANIFEST).expanduser()
    try:
        if args.tpm_command == "baseline":
            result = mb.baseline(manifest, replace=args.replace)
        elif args.tpm_command == "accept":
            result = mb.accept(manifest)
        else:
            result = mb.check(manifest)
    except (mb.MeasuredBootError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result.get("findings", [])
    if args.tpm_command == "check" and args.alert and findings and _host_alert(
            args, findings, "measured boot finding",
            "The firmware's event log no longer explains the TPM's PCRs, or what was measured at boot changed."
    ) is _ALERTS_UNAVAILABLE:
        return 2
    return 1 if findings else 0


def _crypto(args: argparse.Namespace) -> int:
    from . import crypto_inventory as ci

    try:
        if args.crypto_command == "keys":
            result = ci.key_scan(args.paths)
        else:
            result = ci.inventory(root=str(args.root), certificates=[str(p) for p in args.cert])
    except (ci.InventoryError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result["findings"] else 0


def _logins(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import login_watch as logins
    from .validation import ValidationError

    manifest = args.manifest or Path(logins.DEFAULT_MANIFEST).expanduser()
    try:
        if args.logins_command == "learn":
            result = logins.learn(manifest, logs=args.logs)
        else:
            # With --alert the cursor waits until someone was told: a login is judged once, so one whose alert was
            # lost would never be reported again.
            result = logins.check(manifest, logs=args.logs, every=args.all, advance=not args.alert)
    except (logins.LoginError, ValidationError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result.get("findings", [])
    if args.logins_command == "check" and args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            dispatcher.submit([HostNotice(f["rule_id"], f["severity"], datetime.now(timezone.utc), f["detail"],
                                          tuple(f["techniques"]), f["summary"]) for f in findings[:10]])
    if args.logins_command == "check" and args.alert and not _alert_untold(args):
        try:
            logins.move_cursor(result)
        except OSError as exc:
            print(f"megalodon: {exc}", file=sys.stderr)
            return 2
    return 1 if findings else 0


def _epss(args: argparse.Namespace) -> int:
    from . import epss

    try:
        if args.epss_command == "import":
            result = epss.import_file(args.file)
        elif args.epss_command == "update":
            result = epss.update()
        else:
            cves = list(args.cves) + (epss.cves_in(args.source) if args.source else [])
            result = epss.lookup(cves)
    except (epss.EpssError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def _cve(args: argparse.Namespace) -> int:
    from . import cve_records

    try:
        if args.cve_command == "refresh":
            result = cve_records.refresh()
        else:
            cves = list(args.cves) + (cve_records.cves_in(args.source) if args.source else [])
            result = cve_records.lookup(cves, offline=args.offline)
    except (cve_records.CveError, ValueError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result.get("failed") or result.get("missing") else 0


def _not_written(path: Path, exc) -> int:
    reason = {"DESTINATION_EXISTS": "already exists; choose a new file name",
              "DESTINATION_UNSAFE": "is not in a private directory you own",
              "OUTPUT_BYTES_LIMIT_EXCEEDED": "was not written: the findings are over 16 MiB; use a smaller --limit",
              }.get(exc.code, "could not be written")
    print(f"megalodon: {path} {reason}", file=sys.stderr)
    return 2


def _siem(args: argparse.Namespace) -> int:
    from . import findings_export
    from .siem_export import SiemExportError, write_export
    from .storage import StorageSchemaError

    try:
        with findings_export.FindingsStore(_load(args.config).db_path) as reader:
            rows, stored = reader.findings(args.limit)
        records, summary = findings_export.build(rows, stored, form=args.format, include_sample=args.include_sample)
        receipt = write_export(records, args.output, profile=summary["profile"])
    except SiemExportError as exc:
        return _not_written(args.output, exc)
    except (StorageSchemaError, OSError, ValueError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    summary.update(output=str(args.output), output_bytes=receipt["output_bytes"])
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _misp(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import misp_export

    if args.misp_command == "sightings":
        from . import misp_sightings
        from .siem_export import SiemExportError as _WriteError
        from .storage import StorageSchemaError as _StoreError

        try:
            with _dashboard_reader(_load(args.config).db_path) as reader:
                rows = reader.detections_for_export(args.limit, rule_id="IOC_MATCH")
            document, summary = misp_sightings.build_sightings(
                rows, source=args.source, include_watchlist=args.include_watchlist)
            summary["output_bytes"] = misp_sightings.write_sightings(document, args.output)
        except _WriteError as exc:
            reason = {"SIEM_EXPORT_V1:DESTINATION_EXISTS": "already exists; choose a new file name",
                      "SIEM_EXPORT_V1:DESTINATION_UNSAFE": "is not in a private directory you own"}.get(
                str(exc), "could not be written")
            print(f"megalodon: {args.output} {reason}", file=sys.stderr)
            return 2
        except (misp_sightings.MispSightingsError, _StoreError, OSError, ValueError) as exc:
            print(f"megalodon: {exc}", file=sys.stderr)
            return 2
        summary["output"] = str(args.output)
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    if args.misp_command == "share-check":
        from . import misp_share_guard

        try:
            result = misp_share_guard.check_file(args.event, misp_share_guard.load_rules(args.rules),
                                                 allow_exercise=args.allow_exercise)
        except (misp_share_guard.ShareGuardError, OSError) as exc:
            print(f"megalodon: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["share"] else 1
    from .siem_export import SiemExportError
    from .storage import StorageSchemaError

    try:
        with _dashboard_reader(_load(args.config).db_path) as reader:
            rows = reader.detections_for_export(args.limit)
        event, summary = misp_export.build_event(
            rows, now=datetime.now(timezone.utc), info=args.info, tlp=args.tlp, exercise=args.exercise,
            include_internal=args.include_internal)
        summary["output_bytes"] = misp_export.write_event(event, args.output)
    except SiemExportError as exc:
        reason = {"SIEM_EXPORT_V1:DESTINATION_EXISTS": "already exists; choose a new file name",
                  "SIEM_EXPORT_V1:DESTINATION_UNSAFE": "is not in a private directory you own"}.get(
            str(exc), "could not be written")
        print(f"megalodon: {args.output} {reason}", file=sys.stderr)
        return 2
    except (misp_export.MispExportError, StorageSchemaError, OSError, ValueError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    summary["output"] = str(args.output)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _credentials(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone
    from threading import Event

    from . import credential_watch as credentials

    allow_file = args.allow_file or Path(credentials.DEFAULT_ALLOW).expanduser()
    if args.credentials_command == "allow":
        try:
            count = credentials.allow(allow_file, args.program, args.category)
        except (credentials.CredentialError, OSError) as exc:
            print(f"megalodon: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(dict(allow_file=str(allow_file), allowed=count), indent=2))
        return 0
    dispatcher = None
    if args.alert:
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2

    def notify(found):
        if dispatcher is not None:
            from .alerts import HostNotice
            dispatcher.submit([HostNotice(found["rule_id"], found["severity"], datetime.now(timezone.utc),
                                          found["detail"], tuple(found["techniques"]), found["summary"])])
    try:
        if args.credentials_command == "check":
            report = credentials.check(allow_path=allow_file)
            print(json.dumps(report, indent=2, sort_keys=True))
            _keep(args, report)
            for found in report["findings"][:10]:
                notify(found)
            return 1 if report["findings"] else 0

        respond = _answer_at_once(args, "credentials")

        def emit(found):
            print(json.dumps(found, sort_keys=True), flush=True)
            respond(found)
            notify(found)
        trace = None
        if args.trace_execs:
            from .connect_trace import TraceError
            from .exec_trace import ExecTrace
            try:
                trace = ExecTrace()
            except TraceError as exc:
                print(f"megalodon: exec tracing unavailable: {exc.strerror or exc}; a reader that exits at "
                      "once may go unnamed", file=sys.stderr)
        from .credential_upload import Notes, Seen
        notes = Notes("credentials")
        if notes.error:
            print(f"megalodon: the egress watch cannot be told what is seen here ({notes.error}): a program that reads "
                  "passwords and then connects out is reported for the read only", file=sys.stderr)
        watcher = credentials.Watcher(emit, allow_path=allow_file, trace=trace, notes=notes)
        other = Seen()
        other.read()
        if other.missing("egress"):
            print("megalodon: until the egress watch runs, a program that reads passwords and then connects out is "
                  f"reported for the read only: {other.missing('egress')}", file=sys.stderr)
        if trace is not None:
            print("megalodon: exec tracing " + ("on: readers that exit at once are named" if watcher.trace else
                                                "off: it needs file-access notifications"), file=sys.stderr)
    except (credentials.CredentialError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(f"megalodon: watching {len(watcher.files)} credential files and {len(watcher.folders)} folders "
          f"({watcher.mode})" + ("; findings are decided at once" if args.respond else ""),
          file=sys.stderr, flush=True)
    stop = Event()
    try:
        watcher.run(stop)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        watcher.close()
        print(f"megalodon: {json.dumps(watcher.stats, sort_keys=True)}", file=sys.stderr)
    return 0


def _tamper_alert(args, findings, summary):
    from datetime import datetime, timezone

    from .alerts import HostNotice
    dispatcher = _alert_dispatcher(args)
    if dispatcher is _ALERTS_UNAVAILABLE:
        return False
    if dispatcher is not None:
        listed = "; ".join(f["detail"] for f in findings[:5])
        dispatcher.submit([HostNotice(findings[0]["rule_id"], findings[0]["severity"], datetime.now(timezone.utc),
                                      f"{_count(len(findings), 'finding')}: {listed}", ("T1685",), summary)],
                          any_severity=True)
    return True


def _sanitize_tamper_output(value: object) -> object:
    sensitive_keys = {
        "configs",
        "secrets",
        "secret",
        "password",
        "token",
        "api_key",
        "key",
    }
    if isinstance(value, dict):
        sanitized = {}
        for key, item in value.items():
            lowered = str(key).casefold()
            if lowered in sensitive_keys or any(marker in lowered for marker in ("secret", "password", "token", "key")):
                sanitized[key] = "[REDACTED]"
            elif lowered == "detail" and isinstance(item, str):
                sanitized[key] = "[REDACTED]"
            else:
                sanitized[key] = _sanitize_tamper_output(item)
        return sanitized
    if isinstance(value, list):
        return [_sanitize_tamper_output(item) for item in value]
    return value


def _tamper_findings_shown(findings: list) -> list[dict]:
    """Each finding as `tamper check` prints it: its rule, severity and summary, and the file or unit it is
    about. Its detail is left out, as it is in the kept result; `megalodon report` lists the same findings."""
    from . import tamper

    shown = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        rule = str(finding.get("rule_id") or "")
        severity, summary = tamper.RULES.get(rule, (str(finding.get("severity") or ""), ""))
        shown.append({"rule_id": rule, "severity": severity, "subject": str(finding.get("subject") or ""),
                      "summary": summary})
    return shown


def _tamper(args: argparse.Namespace) -> int:
    from . import tamper

    manifest = args.manifest or Path(tamper.DEFAULT_MANIFEST).expanduser()
    try:
        if args.tamper_command == "baseline":
            result = tamper.baseline(manifest, replace=args.replace)
        elif args.tamper_command == "accept":
            result = tamper.accept(manifest)
        else:
            result = tamper.check(manifest)
    except (tamper.TamperError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    sanitized_result = _sanitize_tamper_output(result)
    # A baseline lists its unit files; a check lists them too, and maps the ones systemd runs to their states.
    unit_files = result.get("unit_files", result.get("units"))
    output = {
        "schema": sanitized_result.get("schema"),
        "action": sanitized_result.get("action"),
        "manifest": sanitized_result.get("manifest"),
        "state_digest": sanitized_result.get("state_digest"),
        "code_files": sanitized_result.get("code_files"),
        "findings_count": len(result.get("findings", [])),
        "units_count": len(unit_files) if isinstance(unit_files, (list, dict)) else None,
        "configs_count": len(result.get("configs", [])) if isinstance(result.get("configs"), list) else None,
    }
    if isinstance(result.get("findings"), list):
        output["findings"] = _tamper_findings_shown(result["findings"])
    # What a check could not look at, and when: a check that could not ask systemd is not a clean one.
    for name in ("baseline_recorded_at", "checked_at", "gaps", "note"):
        if name in sanitized_result:
            output[name] = sanitized_result[name]
    print(json.dumps(output, indent=2, sort_keys=True))
    _keep(args, sanitized_result)
    findings = result.get("findings", [])
    if args.tamper_command == "check" and args.alert and findings:
        if not _tamper_alert(args, findings, "MEGALODON's own code, schedule or configuration changed."):
            return 2
    return 1 if findings else 0


def _heartbeat(args: argparse.Namespace) -> int:
    import http.client
    import urllib.error

    from . import tamper
    from .alerts import AlertConfigError, read_secret

    try:
        if args.heartbeat_command == "init":
            result = tamper.init_heartbeat(args.url, replace=args.replace)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        if args.heartbeat_command in ("add-url", "remove-url"):
            result = tamper.change_destinations(**{"add" if args.heartbeat_command == "add-url" else "remove": args.url})
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        if args.heartbeat_command == "send":
            settings, body = tamper.heartbeat()
            if args.print_only:
                print(json.dumps(body, sort_keys=True))
                return 0
            # The same signed heartbeat goes to every destination; one that cannot be reached does not stop the rest.
            delivered = []
            for url in tamper.destinations(settings):
                try:
                    delivered.append(dict(destination=url, status=tamper.send(dict(settings, url=url), body)))
                except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
                    # A reply that is not HTTP is an HTTPException, not an OSError: one such destination must not
                    # stop the rest either.
                    why = tamper.delivery_error(exc)
                    print(f"megalodon: heartbeat {body['sequence']} was not delivered to {url}: {why}",
                          file=sys.stderr)
                    delivered.append(dict(destination=url, error=why))
            result = dict(sequence=body["sequence"], findings=len(body["findings"]))
            if len(delivered) == 1:
                if "error" in delivered[0]:
                    return 2
                result["status"] = delivered[0]["status"]
            else:
                result["destinations"] = delivered
            print(json.dumps(result, sort_keys=True))
            return 0 if all(200 <= d.get("status", 0) < 300 for d in delivered) else 2
        key = read_secret(str(args.key_file), "key file")
        if args.input:
            with open(args.input, encoding="utf-8", errors="replace") as stream:
                lines = stream.read().splitlines()
        else:
            lines = sys.stdin.read().splitlines()
        result = tamper.monitor(lines, key, max_gap=args.max_gap, sensor=args.sensor)
    except (tamper.TamperError, AlertConfigError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    findings = result["findings"]
    if args.alert and findings:
        _tamper_alert(args, findings, "A monitored machine's heartbeat went silent, was forged or replayed, or "
                                      "reported tampering.")
    return 1 if findings else 0


def _vuln_notices(args: argparse.Namespace) -> int:
    from . import ubuntu_notices

    try:
        if args.notices_command == "update":
            result = ubuntu_notices.update()
        elif args.notices_command == "import":
            result = ubuntu_notices.import_path(args.path)
        elif args.notices_command == "evidence":
            result = ubuntu_notices.fetch_evidence()
        else:
            result = ubuntu_notices.status()
    except (ValueError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def _vulns(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    if args.vulns_command == "mac":
        from . import macos_fixes
        if sys.platform != "darwin":
            print("megalodon: `vulns mac` only runs on a Mac; nothing was checked. Here, use `megalodon vulns check`.",
                  file=sys.stderr)
            return 2
        try:
            result = macos_fixes.report()
        except (OSError, ValueError) as exc:
            print(f"megalodon: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2, sort_keys=True))
        return {"fix_installed": 0, "fix_missing": 1}.get(result["answer"], 3)
    if sys.platform == "darwin" and args.vulns_command == "check":
        # Without a Linux package manager this check finds nothing, which would read as a pass.
        print("megalodon: `vulns check` reads Linux package managers and does not run on a Mac; nothing was checked. "
              "Use `megalodon vulns mac` for the Safari flaws it knows.", file=sys.stderr)
        return 2

    from . import fix_proof, vuln_check

    if args.vulns_command == "notices":
        return _vuln_notices(args)
    problem = None
    try:
        followed = fix_proof.load()
    except (OSError, ValueError) as exc:
        # What cannot be trusted is not built on: the fixes waiting now are followed from here.
        followed, problem = [], f"earlier fixes are not known: {exc}"
    try:
        result = vuln_check.check(followed=followed)
    except OSError as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    fixes, untracked = result.pop("fixes")
    try:
        fix_proof.save(fixes)
    except OSError as exc:
        problem = f"what became of these fixes could not be kept for the next check: {exc}"
        print(f"megalodon: {problem}", file=sys.stderr)
    result["fixes"] = fix_proof.view(fixes, untracked, problem)
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result["findings"]
    if args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            listed = "; ".join(f["detail"] for f in findings[:5])
            dispatcher.submit([HostNotice(findings[0]["rule_id"], findings[0]["severity"], datetime.now(timezone.utc),
                                          f"{_count(len(findings), 'finding')}: {listed}",
                                          tuple(sorted({t for f in findings for t in f["techniques"]})),
                                          "Security fixes are waiting, or not in effect yet.")])
    return 1 if findings else 0


def _doors(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import open_doors

    if args.doors_command == "allow":
        try:
            result = open_doors.allow(args.door)
        except (open_doors.DoorsError, OSError) as exc:
            print(f"megalodon: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    try:
        result = open_doors.check()
    except OSError as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result["findings"]
    if args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            listed = "; ".join(f["detail"] for f in findings[:5])
            dispatcher.submit([HostNotice(findings[0]["rule_id"], findings[0]["severity"], datetime.now(timezone.utc),
                                          f"{_count(len(findings), 'open door')}: {listed}",
                                          tuple(sorted({t for f in findings for t in f["techniques"]})),
                                          "A network service lets anyone in with no password.")])
    return 1 if findings else 0


def _redact_access_result_for_output(result: object) -> object:
    """Redact sensitive fields from root access check output before printing."""
    if not isinstance(result, dict):
        return result
    redacted = dict(result)
    findings = redacted.get("findings")
    if isinstance(findings, list):
        sanitized = []
        for finding in findings:
            if isinstance(finding, dict):
                item = dict(finding)
                if "account" in item:
                    item["account"] = "[REDACTED]"
                if "detail" in item:
                    item["detail"] = "[REDACTED]"
                sanitized.append(item)
            else:
                sanitized.append(finding)
        redacted["findings"] = sanitized
    return redacted


def _checkup(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import checkup, schedule

    if args.app_folders:
        print(json.dumps(checkup.app_folders(), indent=2, sort_keys=True))
        return 0
    root = os.geteuid() == 0
    if args.administrator_part and not root:
        print("megalodon: --administrator-part is for root; use `megalodon checkup --with-administrator`",
              file=sys.stderr)
        return 2
    if root:
        foreign = schedule.untrusted(schedule._launcher(True))
        if foreign:
            print("megalodon: this copy can be changed by an account other than root, so root must not run it. Run "
                  "`megalodon checkup --with-administrator` as yourself. Nothing was checked.", file=sys.stderr)
            return 2

    def say(text):
        print(text, file=sys.stderr, flush=True)
    records, everything = checkup.checkup(
        administrator=args.administrator_part or (args.with_administrator and not root), say=say)
    try:
        folder, text = checkup.save(records, everything, now=datetime.now(timezone.utc))
    except OSError as exc:
        print(f"megalodon: the checkup could not be saved: {exc}", file=sys.stderr)
        return 2
    if args.administrator_part:
        print(json.dumps(dict(schema=checkup.SCHEMA, records=records)))
        say(f"Root's full answers, for you only: {folder / 'full.json'}")
        return 0
    say("")
    print(text, end="", flush=True)
    say(f"\nRead it, then send only the text above. It is also in {folder / 'to-send.txt'}\n"
        f"Keep this one to yourself, it has the names: {folder / 'full.json'}")
    return 0


def _access(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import root_access

    try:
        result = root_access.intend(args.way) if args.access_command == "allow" else root_access.check()
    except (root_access.AccessError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    output = result if args.access_command == "allow" else _redact_access_result_for_output(result)
    print(json.dumps(output, indent=2, sort_keys=True))
    if args.access_command == "allow":
        return 0
    _keep(args, result)
    findings = result["findings"]
    if args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            listed = "; ".join(f["detail"] for f in findings[:5])
            dispatcher.submit([HostNotice(findings[0]["rule_id"], findings[0]["severity"], datetime.now(timezone.utc),
                                          f"{_count(len(findings), 'way')} to root to look at: {listed}",
                                          tuple(sorted({t for f in findings for t in f["techniques"]})),
                                          "An account can become root in a way that is easy to miss.")])
    return 1 if findings else 0


def _login_keys(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import login_keys

    try:
        result = login_keys.allow(args.finding) if args.keys_command == "allow" else login_keys.check()
    except (ValueError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.keys_command == "allow":
        return 0
    _keep(args, result)
    findings = result["findings"]
    if args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            listed = "; ".join(f["detail"] for f in findings[:5])
            dispatcher.submit([HostNotice(findings[0]["rule_id"], findings[0]["severity"], datetime.now(timezone.utc),
                                          f"{_count(len(findings), 'SSH key')} to look at: {listed}",
                                          tuple(sorted({t for f in findings for t in f["techniques"]})),
                                          "An SSH key opens more than it may need to.")])
    return 1 if findings else 0


def _assistants(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import ai_assistants

    try:
        result = (ai_assistants.allow(args.assistant) if args.assistants_command == "allow" else ai_assistants.check())
    except (ai_assistants.AssistantError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.assistants_command == "allow":
        return 0
    _keep(args, result)
    # A remote mode in a terminal you can see is ordinary use: listed and kept for the report, never an alarm.
    told = [f for f in result["findings"] if f["severity"] != "LOW"]
    if args.alert and told:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            listed = "; ".join(f["detail"] for f in told[:5])
            dispatcher.submit([HostNotice(told[0]["rule_id"], told[0]["severity"], datetime.now(timezone.utc),
                                          f"{_count(len(told), 'AI assistant')} to look at: {listed}",
                                          tuple(sorted({t for f in told for t in f["techniques"]})),
                                          "This may be your own use. Check that you turned it on.")])
    return 1 if result["findings"] else 0


def _enforce(args: argparse.Namespace) -> int:
    from . import enforcement
    from . import response_engine

    policy = args.policy or Path(enforcement.DEFAULT_POLICY).expanduser()
    try:
        if args.enforce_command == "init":
            result = enforcement.init(policy, replace=args.replace)
        elif args.enforce_command == "run":
            result = enforcement.run(policy_path=policy, dry_run=args.dry_run)
        elif args.enforce_command == "list":
            result = dict(active=enforcement.active())
        else:
            result = enforcement.undo(args.id)
    except (enforcement.EnforcementError, response_engine.ResponseError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.enforce_command == "run" and result.get("policy_error") is not None:
        return 2
    failed = [r for r in result.get("refused", []) + result.get("expired", []) if r.get("status") == "failed"]
    return 1 if args.enforce_command == "run" and failed else 0


def _guardian(args: argparse.Namespace) -> int:
    from . import enforcement, guardian, response_engine

    choice = args.guardian_command
    if choice == "playbook":
        sys.stdout.write(guardian.PLAYBOOK_TOML)
        return 0
    if choice == "screen":
        return _guardian_screen(args)
    if choice == "advise":
        return _guardian_advise(args)
    if choice == "briefing":
        return _guardian_briefing(args)
    if choice == "intake":
        reply = guardian.intake(guardian.Guardian(), sys.stdin.fileno())
        print(json.dumps(reply, sort_keys=True))
        return 1 if reply["status"] == "refused" else 0
    assistant = choice in ("incidents", "case", "request", "outcome")
    try:
        if choice in ("enable", "approve") and not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise guardian.GuardianError(f"`guardian {choice}` is typed by the owner at a terminal, not by a script")
        desk = guardian.Guardian()
        if choice == "rehearse":
            from .guardian_rehearsal import rehearse
            result = rehearse()
        elif choice == "notify":
            from .guardian_notify import run
            dispatcher = _alert_dispatcher(args)
            if dispatcher is _ALERTS_UNAVAILABLE:
                return 2
            result = run(desk, dispatcher)
            if result["failed"]:             # exit 2, so the job shows as failed; the next run tries again
                print(json.dumps(result, indent=2, sort_keys=True))
                return 2
        elif choice == "request":
            result = desk.request(sys.stdin.buffer.read(guardian.MAX_REQUEST_BYTES + 1))
        elif choice == "approve":
            result = desk.approve(args.id, args.code)
        elif choice in ("case", "outcome", "show", "deny"):
            result = getattr(desk, choice)(args.id)
        else:
            result = getattr(desk, choice)()
    except guardian.Refused as exc:
        result = dict(schema=guardian.REPLY_SCHEMA, status="refused", code=exc.code)
    except (guardian.GuardianError, response_engine.ResponseError, enforcement.EnforcementError, OSError) as exc:
        if assistant:            # the reason can name local files: the assistant gets a fixed code, the owner `status`
            print(json.dumps(dict(schema=guardian.REPLY_SCHEMA, status="refused", code="UNAVAILABLE"), indent=2,
                             sort_keys=True))
            return 2
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result.get("status") == "refused" or result.get("passed") is False else 0


def _guardian_advise(args: argparse.Namespace) -> int:
    from . import advisor, guardian_advice

    if args.check and not args.model:
        print("megalodon: --check needs --model NAME; `guardian advise --list-models` names them", file=sys.stderr)
        return 2
    try:
        if args.list_models:
            found = advisor.models()
            print(json.dumps(found, indent=2) if args.json else
                  "\n".join(f"{m['name']}  {m['size'] / 1e9:.1f} GB" for m in found) or "Ollama has no local model yet.")
            return 0
        if args.check:
            result = advisor.practice("linux", args.model, progress=lambda done, total: print(
                f"Case {done + 1} of {total}...", file=sys.stderr))
            print(json.dumps(result, indent=2) if args.json else guardian_advice.practice_words(result))
            return 0 if result["fits"] == result["total"] else 1
        result = guardian_advice.advise(args.id, model=args.model)
    except (ValueError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2) if args.json else guardian_advice.words(result))
    return 2 if result["model_problem"] else 0


def _guardian_briefing(args: argparse.Namespace) -> int:
    from . import analyst

    try:
        print(analyst.modelfile(args.modelfile) if args.modelfile else analyst.briefing())
    except ValueError as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    return 0


def _guardian_screen(args: argparse.Namespace) -> int:
    import getpass

    from . import guardian_root

    try:
        if os.geteuid() != 0:
            raise guardian_root.ScreenError("this is for requests kept by root: run it with sudo")
        if args.screen_action == "answer":
            guardian_root.serve()
            return 0
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise guardian_root.ScreenError(f"`guardian screen {args.screen_action}` is typed by the owner at a "
                                            "terminal, not by a script")
        if args.screen_action == "off":
            result = guardian_root.off()
        else:
            user = args.user or os.environ.get("SUDO_USER")
            print(f"Programs run by {user} will be able to read root's waiting requests, deny them and turn requests "
                  "off.\nApproving one will also need the passphrase you choose now: 8 to 64 characters, and not your "
                  "sign-in password.")
            passphrase = getpass.getpass("Approval passphrase: ")
            if getpass.getpass("The same again: ") != passphrase:
                raise guardian_root.ScreenError("the two were not the same; nothing was changed")
            result = guardian_root.on(user, passphrase)
    except (ValueError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result.get("errors") else 0


def _malware(args: argparse.Namespace) -> int:
    from . import malware_check

    saved = Path(malware_check.DEFAULT_FOLDERS).expanduser()
    try:
        if args.malware_command == "set":
            print(json.dumps(malware_check.save_folders(saved, args.paths), indent=2, sort_keys=True))
            return 0
        if not args.paths:
            return _malware_saved(args, malware_check.read_folders(saved))
        if args.alert:
            raise malware_check.MalwareCheckError("--alert is for the saved folders: name none here, and save them "
                                                  "with megalodon malware set")
        result = malware_check.check(args.paths)
    except (ValueError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    if args.respond:
        _malware_respond(result, result)
    print(json.dumps(result, indent=2, sort_keys=True))
    # Exit 2 when something was not looked at: an unfinished check is not a clean one.
    return 1 if result["findings"] else 2 if result["gaps"] else 0


def _malware_respond(report, shown):
    """Hand what a check confirmed to the response engine, and show its answers."""
    from . import response_engine
    from .respond_now import Responder
    if report and report["findings"]:
        responder = Responder()
        shown["response"] = [responder.answer(signal.rule_id, [signal])
                             for signal in response_engine.malware_signals(report)]


def _malware_saved(args, paths) -> int:
    """Check the saved folders, as the scheduler does with --alert: keep the result, and send each match once."""
    from . import malware_check, results
    try:
        record = results.latest().get("malware") or {}
    except (results.ResultError, OSError):
        record = {}
    result, report = malware_check.check_saved(paths, record)
    before = record.get("result") if isinstance(record.get("result"), dict) else {}
    # Only what a run sent counts as sent: not what a run without --alert, or with alerts off, found.
    listed = [malware_check.finding_id(f) for f in result["findings"]]
    result["alerted"] = [item for item in before.get("alerted") or [] if item in listed]
    _keep(args, result)
    unsent = False
    fresh = [f for f in result["findings"] if malware_check.finding_id(f) not in result["alerted"]]
    if args.alert and fresh:
        dispatcher = _alert_dispatcher(args)
        unsent = dispatcher is _ALERTS_UNAVAILABLE
        if dispatcher is not None and not unsent:
            fresh.sort(key=lambda f: f["severity"] != "HIGH")        # the notice takes the first one's severity
            _host_alert(args, [dict(f, detail=f"{f['path']} {f['detail']}", techniques=[]) for f in fresh],
                        "malware match", "A file in a folder you chose matched ClamAV or one of your YARA rules. "
                                         "Nothing was moved or deleted.")
            if not _alert_untold(args):
                result["alerted"] += [malware_check.finding_id(f) for f in fresh]
    shown = dict(result)
    if args.respond:
        _malware_respond(report, shown)
    print(json.dumps(shown, indent=2, sort_keys=True))
    if unsent:
        return 2
    if result["findings"]:
        return 1
    if malware_check.nothing_scanned(result):
        print("megalodon: ClamAV finished none of the saved folders: it is not installed, has no signatures, or could "
              "not read something in each; see gaps", file=sys.stderr)
        return 2
    return 0


def _recovery_files(args: argparse.Namespace) -> int:
    from . import file_restore

    try:
        if args.files_command == "plan":
            plan = file_restore.make_plan(args.archive.absolute(), args.names, home=Path.home())
            digest = file_restore.save_plan(plan, args.plan.absolute())
            print(json.dumps(dict(
                schema=plan["schema"], plan=str(args.plan.absolute()), plan_sha256=digest,
                backup_id=plan["backup_id"],
                files=[{key: row[key] for key in ("name", "size", "mode", "uid", "gid")} for row in plan["files"]],
                note="Nothing was restored. To approve exactly this plan, give plan_sha256 to "
                     "`megalodon recovery files restore --approve`."), indent=2, sort_keys=True))
            return 0
        if args.files_command == "restore":
            receipt = file_restore.restore(args.archive.absolute(), args.plan.absolute(), args.approve,
                                           args.to.absolute(), home=Path.home())
            print(json.dumps(receipt, indent=2, sort_keys=True))
            return 0 if receipt["status"] == "completed" else 2
        report = file_restore.verify(args.plan.absolute(), args.plan_sha256, args.root.absolute())
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["all_match"] else 1
    except (ValueError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2


def _recovery(args: argparse.Namespace) -> int:
    if args.recovery_command == "files":
        return _recovery_files(args)
    from . import backup_evidence, recovery_objectives

    saved = Path(recovery_objectives.DEFAULT_TARGETS).expanduser()
    checking = args.recovery_command == "check"
    try:
        if args.recovery_command == "set":
            print(json.dumps(recovery_objectives.save_targets(saved, rpo_hours=args.rpo_hours,
                                                              rto_minutes=args.rto_minutes), sort_keys=True))
            return 0
        targets = (recovery_objectives.read_targets(saved) if checking
                   else dict(rpo_hours=args.rpo_hours, rto_minutes=args.rto_minutes))
        evidence, started = backup_evidence.snapshot_with_restore_start(Path.home())
        report = recovery_objectives.evaluate(evidence, started, rpo_hours=targets["rpo_hours"],
                                              rto_minutes=targets["rto_minutes"])
    except (ValueError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    if checking:
        return _keep_and_alert(args, report, report["findings"], "recovery target finding",
                               "The last verified backup or restore test no longer meets the targets you set.",
                               found=bool(report["findings"]))
    return 0 if report["met"] else 1


def _keep_and_alert(args, report, worth_sending, title, why, *, found):
    """Keep a scheduled check's report and send the findings its previous kept run did not have; its exit code."""
    from . import results
    try:
        record = results.latest().get(args.command) or {}
    except (results.ResultError, OSError):
        record = {}
    # A run whose alert could not be sent (exit 2) did not tell anyone: its findings are still new.
    previous = record.get("result") if record.get("exit_code") in (0, 1) else None
    previous = previous if isinstance(previous, dict) else {}
    known = {(f.get("rule_id"), f.get("subject")) for f in previous.get("findings", []) if isinstance(f, dict)}
    fresh = [dict(f, techniques=[]) for f in worth_sending if (f["rule_id"], f["subject"]) not in known]
    _keep(args, report)
    if args.alert and fresh and _host_alert(args, fresh, title, why) is _ALERTS_UNAVAILABLE:
        return 2
    return 1 if found else 0


def _observed_assets(args: argparse.Namespace, data: Path, *, read_store: bool = True):
    """What the register is compared with: (fleet rows or None, addresses or None, cut short, why no addresses)."""
    from datetime import datetime, timedelta, timezone

    from . import fleet
    from .storage import StorageSchemaError

    rows = fleet.status(data=data)["machines"] if (data / "machines.json").exists() else None
    if not read_store:
        return rows, None, False, None
    since = (datetime.now(timezone.utc) - timedelta(hours=args.hours)).isoformat()
    try:
        with _dashboard_reader(_load(args.config).db_path, allow_missing=True) as reader:
            if hasattr(reader, "address_counts"):
                return (rows, *reader.address_counts(since), None)
            return rows, None, False, "no traffic store has been created yet"
    except (StorageSchemaError, OSError, ValueError) as exc:
        return rows, None, False, f"the traffic store could not be read ({exc})"


def _owner_networks(args) -> tuple:
    """threat_detection.internal_networks, parsed: the owner's networks numbered outside private space."""
    from .threat_detector import internal_networks

    return internal_networks(_load(args.config).threat.internal_networks)


def _reconciled(args, register, seen, networks=()):
    from . import asset_register

    rows, observed, truncated, problem = seen
    report = asset_register.reconcile(register, rows, observed, observed_truncated=truncated,
                                      window_hours=None if observed is None else args.hours,
                                      internal_networks=networks)
    if problem:
        report["gaps"].insert(0, problem)
    return report


def _fleet_assets(args: argparse.Namespace, data: Path) -> int:
    from . import asset_register, fleet

    if not args.draft and args.register is None:
        print("megalodon: name the asset register, or use --draft to start one", file=sys.stderr)
        return 2
    try:
        register = None if args.draft else asset_register.read_register(args.register)
        seen = _observed_assets(args, data, read_store=not args.no_store)
        networks = _owner_networks(args)
    except (asset_register.RegisterError, fleet.FleetError, ValueError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    if args.draft:
        document, left_out = asset_register.draft(seen[0], seen[1], networks)
        print(json.dumps(document, indent=2, sort_keys=True))
        if left_out or seen[2]:
            print(f"megalodon: this draft is incomplete: {left_out} more machines or addresses did not fit a register "
                  f"of {asset_register.MAX_ASSETS}" + ("; some stored addresses were not read" if seen[2] else ""),
                  file=sys.stderr)
        return 0
    report = _reconciled(args, register, seen, networks)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if report["severity_counts"]["HIGH"] or report["severity_counts"]["MEDIUM"] else 0


def _assets(args: argparse.Namespace) -> int:
    from . import asset_register, fleet

    path = Path(asset_register.DEFAULT_REGISTER).expanduser()
    if not os.path.lexists(path):
        print(f"megalodon: no asset register at {path}; start one with megalodon fleet assets --draft",
              file=sys.stderr)
        return 2
    try:
        register = asset_register.read_register(path)
        seen = _observed_assets(args, (args.data or Path(fleet.DEFAULT_DATA)).expanduser())
        networks = _owner_networks(args)
    except (asset_register.RegisterError, fleet.FleetError, ValueError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    report = asset_register.standing(_reconciled(args, register, seen, networks))
    print(json.dumps(report, indent=2, sort_keys=True))
    # The report lists low findings; only what needs an answer is sent.
    serious = [f for f in report["findings"] if f["severity"] in ("HIGH", "MEDIUM")]
    return _keep_and_alert(args, report, serious, "asset register finding",
                           "What is observed no longer matches your list of machines.", found=bool(serious))


def _fleet(args: argparse.Namespace) -> int:
    from . import fleet
    from .alerts import AlertConfigError, read_secret

    data = args.data or Path(fleet.DEFAULT_DATA).expanduser()
    try:
        if args.fleet_command == "enroll":
            result = fleet.enroll(args.machine, read_secret(str(args.key_file), "key file"), sensor=args.sensor,
                                  data=data,
                                  replace=args.replace)
        elif args.fleet_command == "remove":
            result = fleet.remove(args.machine, data=data)
        elif args.fleet_command == "serve":
            host, _, port = args.listen.rpartition(":")
            # str.isdigit() takes "²", which int() refuses; and a port past 65535 stopped bind() with OverflowError.
            if not host or not (port.isascii() and port.isdigit()) or not 0 < int(port) < 65536:
                raise fleet.FleetError("--listen is address:port, such as 0.0.0.0:8650")
            httpd = fleet.server(host.strip("[]"), int(port), data=data, certificate=args.certificate,
                                 private_key=args.private_key, max_gap=args.max_gap, plain_http=args.plain_http)
            view = None
            if args.view != "off":
                view_host, _, view_port = args.view.rpartition(":")
                if not view_host or not (view_port.isascii() and view_port.isdigit()) or not 0 < int(view_port) < 65536:
                    raise fleet.FleetError("--view is a loopback address:port, such as 127.0.0.1:8651, or off")
                view = fleet.view_server(view_host.strip("[]"), int(view_port), data=data, max_gap=args.max_gap)
                fleet.serve_in_background(view)
            print(json.dumps(dict(listening=args.listen, tls=bool(args.certificate), view=args.view, data=str(data)),
                             sort_keys=True), flush=True)
            try:
                httpd.serve_forever()
            except KeyboardInterrupt:
                pass
            return 0
        elif args.fleet_command == "assets":
            return _fleet_assets(args, data)
        elif args.fleet_command == "advise":
            result = fleet.advise(data=data, hours=args.hours)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1 if result["findings"] else 0
        elif args.fleet_command == "evidence":
            from . import evidence_shipping as shipping
            names = [args.machine] if args.machine else sorted(fleet.machines(data))
            if args.machine and args.machine not in fleet.machines(data):
                raise fleet.FleetError(f"{args.machine} is not enrolled")
            if args.key_file and not args.verify:
                raise fleet.FleetError("--key-file is for --verify")
            try:
                if args.verify:
                    key = read_secret(str(args.key_file), "key file") if args.key_file else None
                    if key is not None and not args.machine:
                        raise fleet.FleetError("a command log key belongs to one machine: name it")
                    checked = [shipping.verify(data, n, key_hex=key, from_sequence=args.from_sequence)
                               for n in names]
                    result = dict(schema=shipping.SCHEMA, action="verify", machines=checked, gaps=fleet.unwatched(data))
                    print(json.dumps(result, indent=2, sort_keys=True))
                    return 1 if any(c["findings"] for c in checked) else 0
            except (shipping.ShippingError, ValueError) as exc:
                print(f"megalodon: {exc}", file=sys.stderr)
                return 2
            result = dict(schema=shipping.SCHEMA, action="list", machines=[shipping.held(data, n) for n in names],
                          gaps=fleet.unwatched(data))
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1 if any(m["findings"] for m in result["machines"]) else 0
        elif args.fleet_command == "timeline":
            from . import timeline as tl
            if args.incident or args.entity:
                result = fleet.fleet_show(args.incident, entity=args.entity, data=data)
                rendered = tl.page(result) if args.format == "html" else None
            else:
                result = fleet.fleet_timeline(data=data, hours=args.hours)
                rendered = tl.list_page(result) if args.format == "html" else None
            if args.format == "json":
                rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
            elif rendered is None:
                rendered = tl.text(result)
            if args.output:
                print(f"wrote {tl.write_private(args.output, rendered)}")
            else:
                sys.stdout.write(rendered)
            return 0
        else:
            result = fleet.status(data=data, max_gap=args.max_gap, hours=args.hours)
    except (fleet.FleetError, AlertConfigError, OSError, ValueError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.fleet_command != "status":
        return 0
    if args.alert and result["findings"]:
        _tamper_alert(args, result["findings"], "A machine in the fleet went silent, or its heartbeats were forged, "
                                                "replayed or reported tampering.")
    return 1 if any(row["state"] != "ok" for row in result["machines"]) else 0


def _schedule(args: argparse.Namespace) -> int:
    import subprocess

    from . import schedule

    try:
        if args.schedule_command == "plan":
            result = schedule.plan(system=args.system, only=args.only, directory=args.unit_dir)
        elif not args.yes:
            print("megalodon: this changes the machine's services; review `megalodon schedule plan`, then add --yes",
                  file=sys.stderr)
            return 2
        elif args.schedule_command == "install":
            result = schedule.install(system=args.system, only=args.only, directory=args.unit_dir,
                                      take_baselines=args.take_baselines)
        else:
            result = schedule.remove(system=args.system, directory=args.unit_dir)
    except (schedule.ScheduleError, OSError, subprocess.SubprocessError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("ok", True) else 1


def _rootkit(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import rootkit_check

    try:
        report = rootkit_check.check(ports=not args.skip_ports, max_pid=args.max_pid)
    except (rootkit_check.RootkitError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    _keep(args, report)
    findings = report["findings"]
    if args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            listed = "; ".join(f["detail"] for f in findings[:5])
            dispatcher.submit([HostNotice(
                findings[0]["rule_id"], findings[0]["severity"], datetime.now(timezone.utc),
                f"{_count(len(findings), 'rootkit cross-check finding')}: {listed}",
                tuple(sorted({t for f in findings for t in f["techniques"]})),
                "One view of the system hides something another view still sees, as rootkits do.")])
    return 1 if findings else 0


def _binaries(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import binary_integrity as integrity

    options = dict(all_libraries=args.all_libraries)
    try:
        if args.binaries_command == "verify":
            result = integrity.verify(**options)
        else:
            manifest = args.manifest or Path(integrity.DEFAULT_MANIFEST).expanduser()
            if args.binaries_command == "baseline":
                result = integrity.baseline(manifest, replace=args.replace, **options)
            elif args.binaries_command == "accept":
                result = integrity.accept(manifest, **options)
            else:
                result = integrity.check(manifest, **options)
    except (integrity.BinaryIntegrityError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    _keep(args, result)
    findings = result.get("findings", [])
    if args.binaries_command in ("verify", "check") and args.alert and findings:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is not None:
            top = findings[0]
            listed = "; ".join(f"{f['rule_id']} {f['path']}" for f in findings[:5])
            dispatcher.submit([HostNotice(
                top["rule_id"], top["severity"], datetime.now(timezone.utc),
                f"{_count(len(findings), 'program integrity finding')}: {listed}",
                tuple(sorted({t for f in findings for t in f['techniques']}))[:8],
                "A system program or library no longer matches its package or the reviewed baseline.")])
    return 1 if findings else 0


def _respond(args: argparse.Namespace) -> int:
    from . import response_engine as engine

    def paths():
        return dict(policy_path=args.policy or Path(engine.DEFAULT_POLICY).expanduser(),
                    ledger=args.ledger or Path(engine.DEFAULT_LEDGER).expanduser(),
                    state_path=args.state or Path(engine.DEFAULT_STATE).expanduser())
    try:
        if args.respond_command == "allow":
            result = engine.allow_process(args.program, args.flag, path=args.file or engine.PROCESS_ALLOW)
        elif args.respond_command == "init":
            result = engine.write_default_policy(args.policy or Path(engine.DEFAULT_POLICY).expanduser(),
                                                 replace=args.replace)
        elif args.respond_command == "report":
            result = engine.report(ledger=args.ledger or Path(engine.DEFAULT_LEDGER).expanduser(), hours=args.hours)
        elif args.respond_command == "missing":
            result = engine.missing_playbooks(args.policy or Path(engine.DEFAULT_POLICY).expanduser())
            if args.toml:
                if not result["appendable"]:
                    # Appended, they would make the policy fail to load: print none, and say why where `>>` misses it.
                    print(f"megalodon: the {len(result['missing'])} missing default playbooks, appended, would make "
                          f"this policy fail to load ({result['refused']}). Nothing printed: choose from "
                          "`megalodon respond missing` and add those by hand.", file=sys.stderr)
                    return 2
                sys.stdout.write(result["toml"])
                return 0
        elif args.respond_command == "ingest":
            # One decision pass per line, so a live pipe (the ransomware watch) is decided as it arrives.
            for line in sys.stdin:
                if line.strip():
                    print(json.dumps(engine.ingest([line], **paths()), sort_keys=True), flush=True)
            return 0
        elif args.respond_command == "run":
            result = engine.run(**paths())
        else:
            import time
            try:
                while True:
                    result = engine.run(**paths(), every=args.interval)
                    print(f"{result['decisions']} decisions, {result['would_apply']} actions would apply, "
                          f"{result['refused']} refused, {len(result['gaps'])} gaps (shadow mode: none carried out)",
                          file=sys.stderr, flush=True)
                    time.sleep(args.interval)
            except KeyboardInterrupt:
                return 0
    except (engine.ResponseError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def _evidence(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from . import evidence

    if args.evidence_command == "push":
        import http.client
        import urllib.error

        from . import evidence_shipping as shipping
        from .tamper import TamperError, delivery_error
        try:
            result = shipping.push(config=args.config, url=args.url, dry_run=args.dry_run,
                                   log=args.log or shipping.command_log.DEFAULT_LOG,
                                   evidence_root=args.evidence_root or evidence.DEFAULT_ROOT,
                                   budget=args.max_mib * 1024 * 1024,
                                   cursor_path=args.cursor or shipping.DEFAULT_CURSOR)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                # A heartbeat monitor that is not a fleet collector keeps no evidence: nothing to send it.
                print(json.dumps(dict(sent=0, note="the heartbeat destination keeps no evidence (404); run a fleet "
                                                   "collector, or give --url"), sort_keys=True))
                return 0
            print(f"megalodon: the collector refused the evidence: HTTP {exc.code}", file=sys.stderr)
            return 2
        except (shipping.ShippingError, TamperError, OSError, ValueError, http.client.HTTPException) as exc:
            print(f"megalodon: {delivery_error(exc) if isinstance(exc, http.client.HTTPException) else exc}",
                  file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2, sort_keys=True))
        return 2 if any("error" in r for r in result.get("collectors", ())) else 0
    try:
        if args.evidence_command == "verify":
            result = evidence.verify(args.bundle, expected=args.expected)
            print(json.dumps(result, indent=2, sort_keys=True))
            if result["intact"] and result["origin"] == "absent":
                print("megalodon: the files match this bundle's own manifest; that it is the bundle collected "
                      "is not checked without --expected and the digest you kept", file=sys.stderr)
            return 0 if result["intact"] else 1
        result = evidence.collect(output=args.output, hours=args.hours, command_lines=args.with_command_lines,
                                  verify_programs=not args.skip_program_verification,
                                  copy_suspicious=not args.no_program_copies)
    except (evidence.EvidenceError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.alert:
        from .alerts import HostNotice
        dispatcher = _alert_dispatcher(args)
        if dispatcher is _ALERTS_UNAVAILABLE:
            return 2
        if dispatcher is None:
            print("megalodon: alerts are off in the settings; the digest was not sent", file=sys.stderr)
            return 1
        # An off-machine copy of the digest is what lets a later verify prove the bundle unchanged. It was
        # asked for by name, so it goes out whatever the alert minimum severity is.
        dispatcher.submit([HostNotice(
            "EVIDENCE_COLLECTED", "LOW", datetime.now(timezone.utc),
            f"Evidence bundle {result['bundle']} collected; manifest SHA-256 {result['manifest_sha256']}",
            # The digest field is rendered by every transport at every detail level; the message is not.
            (), "A read-only evidence snapshot was taken. Keep this digest to verify the bundle later.",
            digest=result["manifest_sha256"])], any_severity=True)
    return 0


def _ransomware(args: argparse.Namespace) -> int:
    from threading import Event
    import tempfile

    from . import ransomware_watch as watch
    from .alerts import HostNotice
    from .validation import ValidationError

    if args.ransomware_command == "selftest":
        with tempfile.TemporaryDirectory(prefix="megalodon-ransomware-selftest-") as base:
            try:
                found = watch.selftest(os.path.join(base, "files"))
            except watch.WatchError as exc:
                print(f"megalodon: {exc}", file=sys.stderr)
                return 2
        rules = sorted({item.rule_id for item in found})
        ok = {"RANSOMWARE_ENCRYPTION", "RANSOM_NOTE"} <= set(rules)
        print(json.dumps(dict(schema="megalodon-ransomware-selftest-v1", detected=rules, ok=ok), indent=2))
        return 0 if ok else 1
    folders_file = args.folders_file or watch.DEFAULT_FOLDERS_FILE
    if args.ransomware_command == "init":
        try:
            result = watch.save_folders(args.dir, path=folders_file, min_files=args.min_files,
                                        window_seconds=args.window, replace=args.replace)
        except (watch.WatchError, OSError, ValueError) as exc:
            print(f"megalodon: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    path = args.config or Path.home() / ".config/megalodon/settings.toml"
    dispatcher = None
    responder = None
    try:
        saved = dict(folders=[str(item) for item in args.dir], min_files=10, window_seconds=60) if args.dir \
            else watch.load_folders(folders_file)
        if args.config or path.exists():
            # No --alert flag here: alerts follow the settings file, read like every other command's.
            dispatcher = _alert_dispatcher(args)
            if dispatcher is _ALERTS_UNAVAILABLE:
                return 2
        detector = watch.RansomwareDetector(min_files=args.min_files or saved["min_files"],
                                            window_seconds=args.window or saved["window_seconds"])
        roots = saved["folders"]
        if args.respond:
            responder = watch.Responder()
        seeded = 0
        for root in roots:
            seeded += detector.seed([root])
        watcher = watch.Watcher(roots, detector, lambda finding: None)
    except (ValidationError, watch.WatchError, OSError, ValueError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2

    def emit(finding):
        print(json.dumps(finding.to_dict(), sort_keys=True), flush=True)
        if dispatcher is not None:
            dispatcher.submit([HostNotice(finding.rule_id, finding.severity, finding.detected_at,
                                          finding.message, watch.ATTACK,
                                          "Files are being rewritten as encrypted data, as ransomware does.")])
        if responder is not None:
            # Decided and carried out before the next event is read; said on standard error, beside the
            # start message, so standard output stays one finding per line.
            print("megalodon: response " + json.dumps(responder(finding), sort_keys=True), file=sys.stderr,
                  flush=True)

    def recover():
        result = responder.recover()
        if result['expired'] or result.get('error'):
            print("megalodon: recovery " + json.dumps(result, sort_keys=True), file=sys.stderr, flush=True)

    watcher.emit = emit
    print(f"megalodon: watching {watcher.watched} folders ({seeded} files recorded)"
          + ("; folder limit reached, some subfolders are not watched" if watcher.truncated else "")
          + (f"; alerts to {len(dispatcher.channels)} destinations" if dispatcher else "; no alerts configured")
          + ("; findings are decided at once" if responder else ""),
          file=sys.stderr, flush=True)
    stop = Event()
    try:
        watcher.run(stop, maintenance=recover if responder is not None else None)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        watcher.close()
    return 0


def _alerts(args: argparse.Namespace) -> int:
    from .alerts import test_destinations
    from .config import load_settings
    from .validation import ValidationError

    path = args.config or Path.home() / ".config/megalodon/settings.toml"
    try:
        settings = load_settings(path)
    except (ValidationError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    if not settings.alerts.destinations:
        print("megalodon: no [[alerts.destination]] is configured in " + str(path), file=sys.stderr)
        return 2
    results = test_destinations(settings.alerts)
    print(json.dumps(dict(enabled=settings.alerts.enabled, destinations=results), indent=2, sort_keys=True))
    return 0 if all(item["ok"] for item in results.values()) else 1


def _auth_review(args: argparse.Namespace) -> int:
    from datetime import timezone

    from datetime import datetime, timedelta

    from .auth_review import read_journal, read_lines, review
    from .validation import ValidationError
    from .watchlist import parse_indicator, render, write_private

    try:
        from .canary import lures
        accounts = lures(str(args.lures)) if args.lures else {}
        plain_accounts = lures(str(args.lures), "plain") if args.lures else {}
        notes: list[str] = []
        if args.journal:
            lines = read_journal(datetime.now(timezone.utc) - timedelta(hours=args.hours), notes)
        else:
            lines = read_lines(args.input)
        report, reviewer = review(lines, source="journal" if args.journal else args.input,
                                  zone=timezone.utc if args.utc else None, lure_users=accounts,
                                  **(dict(plain_lure_users=plain_accounts) if plain_accounts else {}))
        if args.journal:
            report.setdefault("gaps", []).extend(notes)
        if args.emit_watchlist is not None:
            entries = [(parse_indicator(address), label)
                       for address, label in reviewer.attacker_sources()]
            write_private(args.emit_watchlist,
                          render(entries, "attacking addresses from megalodon auth-review"),
                          replace=args.replace)
            report["watchlist_written"] = {"path": str(args.emit_watchlist),
                                           "indicators": len(entries)}
    except (ValidationError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    if report["not_understood"]:
        print(f"megalodon: {report['source']}: {report['not_understood']}", file=sys.stderr)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if report["severity_counts"]["CRITICAL"] or report["severity_counts"]["HIGH"] else 0


def _web_review(args: argparse.Namespace) -> int:
    from .canary import web_lures
    from .validation import ValidationError
    from .trap_trail import load_all
    from .web_review import KnownAddresses, read_lines, review

    try:
        pages, plain_pages = {}, {}
        if args.lures is not None:
            pages, plain_pages = web_lures(str(args.lures)), web_lures(str(args.lures), "plain")
            if not (pages or plain_pages):
                raise ValidationError("the canary manifest's lures name no page: plant one with "
                                      "`megalodon canary plant --lure`")
        report, _ = review(read_lines(args.input), source=args.input, lure_pages=pages,
                           **(dict(known=KnownAddresses(args.known)) if args.known else {}),
                           **(dict(traps=args.tripwire) if args.tripwire else {}),
                           **(dict(trails=load_all(args.trail)) if args.trail else {}),
                           **(dict(plain_lure_pages=plain_pages) if plain_pages else {}))
    except (ValidationError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    if report["not_understood"]:
        print(f"megalodon: {report['source']}: {report['not_understood']}", file=sys.stderr)
    for page in report.get("tripwires", {}).get("may_be_in_use", ()):
        print(f"megalodon: {page} was served to visitors of several networks, so it may still be in use: check it "
              "before you keep it as a trap", file=sys.stderr)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if report["severity_counts"]["CRITICAL"] or report["severity_counts"]["HIGH"] else 0


def _web_crashes(args: argparse.Namespace) -> int:
    from .validation import ValidationError
    from .web_crash_review import read_lines, review

    if getattr(args, "web_crashes_command", None) == "check":
        return _web_crashes_check(args)
    if not args.input:
        print("megalodon: give --input LOG, or run `megalodon web-crashes check` for this machine's logs",
              file=sys.stderr)
        return 2
    try:
        report = review(read_lines(args.input), source=args.input)
    except (ValidationError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    if report["not_understood"]:
        print(f"megalodon: {args.input}: {report['not_understood']}", file=sys.stderr)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if report["severity_counts"]["CRITICAL"] or report["severity_counts"]["HIGH"] else 0


def _web_crashes_check(args: argparse.Namespace) -> int:
    from . import web_crash_review as wcr

    if not 0 < args.hours <= 24 * 90:
        print("megalodon: --hours must be between 0 and 2160", file=sys.stderr)
        return 2
    paths = args.crash_logs or wcr.default_logs(args.hours)
    result = wcr.check(paths, hours=args.hours, named=bool(args.crash_logs))
    print(json.dumps(result, indent=2, sort_keys=True))
    fresh = _new_crash_findings(result["findings"])
    _keep(args, result)
    if args.alert and fresh and _host_alert(
            args, [dict(f, detail=f["summary"], techniques=f["attack"]) for f in fresh], "web server crash finding",
            "Web server workers ended on fault signals, as failed exploit attempts against a memory bug do."
    ) is _ALERTS_UNAVAILABLE:
        return 2
    return 1 if result["findings"] else 0


def _new_crash_findings(findings):
    """Findings the previous kept crash check did not report: an hourly check reads the same day of log again, and a
    crash it already alerted on is listed by `megalodon report` but not sent again."""
    from . import results
    try:
        record = results.latest().get("web-crashes") or {}
    except (results.ResultError, OSError):
        record = {}
    previous = record.get("result") if record.get("exit_code") in (0, 1) else None
    previous = previous if isinstance(previous, dict) else {}
    known = {(f.get("rule_id"), f.get("server"), f.get("first_seen"))
             for f in previous.get("findings", []) if isinstance(f, dict)}
    return [f for f in findings if (f["rule_id"], f["server"], f["first_seen"]) not in known]


def _web_exposure(args: argparse.Namespace) -> int:
    from .trap_look import Trap
    from .trap_trail import load_all
    from .validation import ValidationError
    from .web_exposure import ExposureError, read_har, review
    from .web_review import tripwires

    try:
        traps = [Trap(page + ("/" if below else ""), page, below) for page, below in tripwires(args.trap).items()]
        traps += [Trap(f"the {which} page of the trail for {trail.site}", page, site=trail.site)
                  for trail in load_all(args.trail) for which, page in (("first", trail.first), ("second", trail.second))]
        report = review(read_har(args.har), args.site, signed_out=args.signed_out, traps=traps)
    except (ExposureError, ValidationError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    if not args.signed_out:
        print(f"megalodon: {report['open_doors']}", file=sys.stderr)
    for trap in report.get("traps", ()):
        words = {"looks_fake": "looks fake", "cannot_tell": "cannot tell", "no_giveaway": "no giveaway found"}
        print(f"megalodon: {trap['trap']}{' on ' + trap['host'] if trap['host'] else ''}: {words[trap['verdict']]}"
              + "".join(f"; {reason}" for reason in trap["why"]), file=sys.stderr)
    return 1 if report["severity_counts"]["high"] else 0


def _detectors() -> int:
    from .detector_registry import registry_document as core_registry
    from .threat_detector import registry_document as threat_registry

    print(json.dumps(
        {"core": core_registry(), "threat_signals": threat_registry()},
        indent=2, sort_keys=True,
    ))
    return 0


def _sigma(args: argparse.Namespace) -> int:
    from .sigma_rules import SigmaRefused, compile_rule, read_rule, scan

    def compiled(path: Path) -> dict:
        try:
            return compile_rule(read_rule(path))
        except OSError as exc:
            raise SigmaRefused("SOURCE_UNSUPPORTED", f"the rule file could not be read ({exc.strerror or 'error'})") from None

    if args.sigma_command == "check":
        if len(args.rules) > 64:
            print("megalodon: check at most 64 rules at a time", file=sys.stderr)
            return 2
        results = []
        for path in args.rules:
            try:
                rule = compiled(path)
                results.append({"path": str(path), "status": "supported", "title": rule["title"],
                                "category": rule["category"], "rule": rule})
            except SigmaRefused as exc:
                results.append({"path": str(path), "status": "refused", "code": exc.code, "reason": exc.reason})
        print(json.dumps({"schema": "megalodon-sigma-check-v1", "rules": results,
                          "supported": sum(r["status"] == "supported" for r in results),
                          "refused": sum(r["status"] == "refused" for r in results),
                          "action_authority": "none"}, indent=2, sort_keys=True))
        return 0 if all(r["status"] == "supported" for r in results) else 1
    try:
        rule = compiled(args.rule)
        if args.events == "-":
            result = scan(rule, iter_jsonl(sys.stdin))
        else:
            fd = os.open(args.events, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
            with os.fdopen(fd, "r", encoding="utf-8", errors="strict") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise CaptureError("the events file must be a regular file")
                result = scan(rule, iter_jsonl(stream))
    except SigmaRefused as exc:
        print(f"megalodon: Sigma rule refused ({exc.code}): {exc.reason}", file=sys.stderr)
        return 2
    except (CaptureError, OSError, ValueError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def _watchlist(args: argparse.Namespace) -> int:
    from .offline.common import OfflineError
    from .threat_context import ThreatContextError, read_completed_bundle
    from .validation import ValidationError
    from .watchlist import Watchlist, load_watchlist, render, stix_indicators, write_private

    try:
        if args.watchlist_command == "check":
            result = load_watchlist(args.path).summary()
        elif args.watchlist_command == "match":
            from .validation import parse_ip

            address = parse_ip(args.address)
            hit = load_watchlist(args.path).match(address)
            result = {
                "schema": "megalodon-watchlist-match-v1",
                "address": address,
                "matched": hit is not None,
                "indicator": hit[0] if hit else None,
                "label": hit[1] if hit else None,
            }
        else:
            objects, receipt = read_completed_bundle(args.bundle, args.digest)
            entries, counts = stix_indicators(objects)
            Watchlist(entries)  # enforce indicator bounds before writing anything
            write_private(
                args.output,
                render(entries, f"imported from STIX bundle {receipt['bundle_id']}"),
                replace=args.replace,
            )
            result = {
                "schema": "megalodon-watchlist-import-v1",
                "bundle_id": receipt["bundle_id"],
                "artifact_digest": receipt["artifact_digest"],
                "indicators_written": len({str(network) for network, _ in entries}),
                **counts,
                # Legacy name, kept for receipt consumers: it also covers
                # domain-name equality (see docs/threat-detection.md).
                "pattern_handling": "ip_equality_only_never_execute",
                "network_access_performed": False,
            }
    except ThreatContextError as exc:
        print(f"megalodon: STIX bundle refused: {exc}", file=sys.stderr)
        return 2
    except (ValidationError, OfflineError, OSError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def _run(args: argparse.Namespace) -> int:
    from .service import MegalodonService
    from .storage import IngestionRunError, RECONCILIATION_REQUIRED, Store

    try:
        # Refuse an explicit unbounded source before configuration, store, or
        # source acquisition. A configuration-selected source is checked again
        # immediately after the one necessary configuration read.
        _require_finite_run_limit(args.source, args.max_events)
        _require_run_deadline_source(args.source, args.max_seconds)
        _require_run_deadline_support(args.max_seconds)
        if args.source is not None:
            _require_source_options(args.source, args)
        settings = _load(args.config)
        source = _source_for(args, settings)
        _require_finite_run_limit(source, args.max_events)
        _require_run_deadline_source(source, args.max_seconds)
        # A source-specific option the resolved source would ignore (for
        # example --input with the sample source) refuses before the store
        # opens, so no synthetic rows reach the audit database by mistake.
        _require_source_options(source, args)
        try:
            store = Store(
                settings.db_path,
                max_database_bytes=_storage_limit(settings),
            )
        except KeyboardInterrupt:
            # Opening can wait out another writer's lock; no run exists yet.
            print("megalodon: interrupted before ingestion started", file=sys.stderr)
            return 130
        with store:
            service = MegalodonService(settings, store)
            run_id = store.start_ingestion_run(source)
            processed = 0
            termination_reason = "source_exhausted"
            try:
                with (
                    _scoped_sigterm_interrupt(),
                    _scoped_run_deadline(args.max_seconds),
                    _owned_source(_events_for(args, settings)) as events,
                ):
                    for event in events:
                        service.process(event, run_id=run_id)
                        processed += 1
                        if (
                            args.max_events is not None
                            and processed >= args.max_events
                        ):
                            termination_reason = "event_limit_reached"
                            break
            except KeyboardInterrupt as exc:
                try:
                    receipt, _ = _finish_run_receipt(store, run_id, "interrupted")
                except IngestionRunError as finish_error:
                    if str(finish_error) == RECONCILIATION_REQUIRED:
                        print(_reconciliation_message(), file=sys.stderr)
                        return 2
                    raise
                if receipt["status"] == "reconciliation_required":
                    print(_reconciliation_message(), file=sys.stderr)
                    return 2
                print("megalodon: ingestion interrupted", file=sys.stderr)
                return 143 if isinstance(exc, _RunInterrupted) else 130
            except (CaptureError, OSError, ValueError, sqlite3.Error) as exc:
                if isinstance(exc, IngestionRunError) and str(exc) == RECONCILIATION_REQUIRED:
                    print(_reconciliation_message(), file=sys.stderr)
                    return 2
                failure_code = _run_failure_code(exc)
                try:
                    receipt, received = _finish_run_receipt(
                        store, run_id, "failed", failure_code=failure_code
                    )
                except IngestionRunError as finish_error:
                    if str(finish_error) == RECONCILIATION_REQUIRED:
                        print(_reconciliation_message(), file=sys.stderr)
                        return 2
                    raise
                if receipt["status"] == "reconciliation_required":
                    print(_reconciliation_message(), file=sys.stderr)
                    return 2
                if receipt["termination_reason"] == "interrupted":
                    print("megalodon: ingestion interrupted", file=sys.stderr)
                else:
                    print(
                        f"megalodon: ingestion failed ({failure_code})",
                        file=sys.stderr,
                    )
                return 2 if received is None else _signal_exit_code(received)
            # A signal during this write keeps the receipt being written (the
            # source really ended), prints no success JSON, and exits 130/143.
            receipt, received = _finish_run_receipt(store, run_id, termination_reason)
            if receipt["status"] == "reconciliation_required":
                print(_reconciliation_message(), file=sys.stderr)
                return 2
            if received is None:
                try:
                    totals = store.summary()
                except KeyboardInterrupt:
                    received = signal.SIGINT
            if received is not None:
                print(
                    "megalodon: ingestion interrupted after its receipt was recorded",
                    file=sys.stderr,
                )
                return _signal_exit_code(received)
            print(json.dumps({**receipt, "totals": totals}, sort_keys=True))
    except sqlite3.Error:
        print("megalodon: storage operation failed", file=sys.stderr)
        return 2
    except OSError:
        print("megalodon: I/O operation failed", file=sys.stderr)
        return 2
    except IngestionRunError as exc:
        if str(exc) == RECONCILIATION_REQUIRED:
            print(_reconciliation_message(), file=sys.stderr)
        else:
            print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    except (CaptureError, ValueError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    return 0


def _dashboard(args: argparse.Namespace) -> int:
    # macOS has only the explicitly scoped read-only core evaluation.
    if getattr(args, "command", "dashboard") == "hud" and sys.platform == "darwin":
        print("megalodon: full HUD is not accepted on macOS; use the reviewed Mac core evaluation guide.",
              file=sys.stderr)
        return 2
    from .dashboard import loopback_host, serve, UnconfiguredDashboardReader, validate_tool_management_mode
    from .local_install import InstallError, install_paths, load_hud_password_verifier
    from .offline_projection import load_offline_projection
    from .offline_locations import OfflineLocations
    from .config import AISettings, BlockingSettings
    from .companion_automation import load_config as load_companion_config, local_default_config

    try:
        with _named_file("the settings file", args.config):
            settings = _load(args.config)
        host = args.host if args.host is not None else settings.dashboard.host
        port = args.port if args.port is not None else settings.dashboard.port
        host = loopback_host(host, allow_remote=args.allow_remote)
        enabled = getattr(settings.dashboard, "enabled", True)
        if not enabled:
            raise ValueError("dashboard is disabled by configuration")
        first_launch = getattr(args, "command", "dashboard") == "hud"
        if first_launch:
            from .process_privileges import drop_inherited_capabilities
            drop_inherited_capabilities()
        enable_tool_management = (getattr(args, "enable_tool_management", False)
                                  or (first_launch and settings.dashboard.tool_management))
        validate_tool_management_mode(enable_tool_management, inspect_tools=first_launch)
        http_password_verifier = None
        if getattr(args, "require_sign_in", False) and args.config is not None and Path(args.config) == install_paths().settings:
            try:
                http_password_verifier = load_hud_password_verifier()
            except InstallError as exc:
                raise ValueError(str(exc)) from exc
        with _named_file("the offline run", args.offline_run):
            offline_summary = load_offline_projection(args.offline_run) if args.offline_run else None
        companion_path = getattr(args, "companion_config", None)
        if companion_path and getattr(args, "no_auto_companions", False):
            raise ValueError("--companion-config and --no-auto-companions cannot be combined")
        with _named_file("the companion settings file", companion_path):
            companion_config = (load_companion_config(companion_path) if companion_path else
                                None if getattr(args, "no_auto_companions", False) or not first_launch else
                                local_default_config())
        with ExitStack() as opened:
            # Only opening the database is named: an error while the HUD runs keeps its own words.
            with _named_file("the findings database", settings.db_path):
                store = opened.enter_context(_dashboard_reader(settings.db_path, allow_missing=first_launch))
            geoip_db = getattr(args, "geoip_db", None)
            with _named_file("the location database", geoip_db):
                locations = OfflineLocations.open(geoip_db) if geoip_db else None
            try:
                serve(
                    store,
                    host,
                    port,
                    enabled=enabled,
                    allow_remote=args.allow_remote,
                    offline_summary=offline_summary,
                    suricata_db=getattr(args, "suricata_db", None),
                    inspect_tools=first_launch,
                    enable_tool_management=enable_tool_management,
                    source_available=not isinstance(store, UnconfiguredDashboardReader),
                    refresh_seconds=(
                        args.refresh_seconds if args.refresh_seconds is not None else settings.dashboard.refresh_seconds
                    ),
                    event_limit=args.event_limit if args.event_limit is not None else settings.dashboard.event_limit,
                    open_browser=getattr(args, "open_browser", False),
                    ai_settings=getattr(settings, "ai", AISettings()),
                    ai_receipt_path=_ai_receipt_path(settings.db_path),
                    ai_blocking=getattr(settings, "blocking", BlockingSettings()),
                    ai_internal_networks=settings.threat.internal_networks if hasattr(settings, "threat") else (),
                    offline_locations=locations,
                    http_password_verifier=http_password_verifier,
                    require_sign_in=getattr(args, "require_sign_in", False),
                    companion_config=companion_config,
                    runtime_settings=settings if first_launch else None,
                    macos_sample_since=getattr(args, "macos_sample_since", None),
                )
            finally:
                if locations is not None:
                    locations.close()
    except KeyboardInterrupt:
        print("\nMEGALODON dashboard stopped.")
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            print(
                "megalodon: dashboard address is already in use by another program or "
                "HUD; this launch did not apply the requested settings or start companion "
                "collection. Existing sessions keep their settings. Choose an unused port "
                "once with --port 8798 (or another free port), or for every launch with "
                "port under [dashboard] in settings.toml. Stop a foreground HUD with "
                "Ctrl+C in its terminal.",
                file=sys.stderr,
            )
        else:
            print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    return 0


# Why the findings database is refused, for a person who only sees that the HUD did not start.
_STORE_REFUSED = {
    "INCOMPATIBLE_SCHEMA": "it is damaged, or another version of MEGALODON wrote it",
    "OPEN_FAILED": "it is damaged, or this account may not read it",
    "UNSAFE_DATABASE": "it must be an ordinary file that you own and only you can read (mode 600)",
    "UNSAFE_DIRECTORY": "its folder is one that another account can change, or this account may not read",
    "UNSAFE_ANCESTOR": "a folder above it is one that another account can change",
}


@contextmanager
def _named_file(what: str, path: object):
    """Say which file kept the dashboard from starting. The readers inside give a reason and no file name."""
    try:
        yield
    except (OSError, ValueError) as exc:
        if path is None or str(path) in str(exc):
            raise
        prefix, _, code = str(exc).partition(":")
        if code in ("NO_DIRECTORY", "NO_DATABASE"):
            raise  # Nothing is there to be damaged.
        reason = _STORE_REFUSED.get(code) if prefix == "DASHBOARD_STORE" else None
        said = f"{reason} ({exc})" if reason else str(exc).strip()
        raise ValueError(f"{what} {os.path.abspath(path)} cannot be used: {said}. The file was not changed.") from exc


@contextmanager
def _dashboard_reader(path: Path, *, allow_missing: bool = False):
    """First launch may lack a store; an unsafe or invalid store still refuses."""
    from .dashboard import UnconfiguredDashboardReader
    from .dashboard_traffic import TrafficDashboardStore
    from .storage import StorageSchemaError

    try:
        store = TrafficDashboardStore(path)
    except StorageSchemaError as exc:
        if not allow_missing or str(exc) not in {
            "DASHBOARD_STORE:NO_DIRECTORY", "DASHBOARD_STORE:NO_DATABASE",
        }:
            raise
        yield UnconfiguredDashboardReader(path)
        return
    with store:
        yield store


def _ai(args: argparse.Namespace) -> int:
    if args.operation == "use":
        from . import role_uses
        return role_uses.run(args.use, args.subject)
    from uuid import uuid4
    from .ai_broker import Broker, BrokerError, ReceiptStore
    from .ai_interface import ask
    from .ai_provider import AIProviderError, inventory, release_hold_message, status, _require_enabled
    from .provider_containment import qwen_provider_posture
    import shutil
    import subprocess

    try:
        settings = _load(args.config)
        receipt_path = _ai_receipt_path(settings.db_path)
        if args.operation == "doctor":
            posture = qwen_provider_posture()
            bound_uids = [binding["uid"] for binding in posture["bindings"]]
            model_status = status(settings.ai, probe=True)
            model_inventory = inventory(settings.ai)
            try:
                gpu = subprocess.run(["/usr/bin/nvidia-smi", "--query-gpu=name,driver_version,compute_cap",
                                      "--format=csv,noheader"], capture_output=True, text=True,
                                     timeout=3, check=False)
                driver_usable = gpu.returncode == 0 and bool(gpu.stdout.strip())
            except (OSError, subprocess.TimeoutExpired):
                driver_usable = False
            try:
                unit = subprocess.run(["/usr/bin/systemctl", "show", "ollama",
                                       "-p", "IPAddressDeny", "-p", "IPAddressAllow",
                                       "--no-pager"], capture_output=True, text=True,
                                      timeout=3, check=False)
                unit_fields = dict(line.split("=", 1) for line in unit.stdout.splitlines() if "=" in line) if unit.returncode == 0 else {}
                deny = unit_fields.get("IPAddressDeny", "")
                allow = unit_fields.get("IPAddressAllow", "")
                egress_restricted = ("any" in deny or ("0.0.0.0/0" in deny and "::/0" in deny)) and "127.0.0.0/8" in allow
            except (OSError, subprocess.TimeoutExpired):
                egress_restricted = False
            checks = {
                "ollama_installed": shutil.which("ollama") is not None,
                "ollama_loopback_only": posture["loopback_only"] is True,
                "ollama_egress_restricted": egress_restricted,
                "ollama_service_non_root": bool(bound_uids) and all(uid != 0 for uid in bound_uids),
                "nvidia_gpu_detected": Path("/proc/driver/nvidia/version").exists() and Path("/dev/nvidia0").exists(),
                "nvidia_driver_usable": driver_usable,
                "qwen_model_installed": model_inventory["model_present"] is True and model_inventory["digest_matches"] is True,
                "qwen_inference_healthy": model_status["state"] == "model_ready",
                "adapter_connected": model_status["state"] == "model_ready",
                "tool_broker_available": True,
                "audit_database_writable": False,
                "firewall_authority_disabled": True,
            }
            try:
                with ReceiptStore(receipt_path) as receipts:
                    receipts.append(str(uuid4()), {"state": "observed", "tool": "megalodon.ai.doctor",
                                                  "authority_level": 0, "authorization_source": "operator_cli",
                                                  "model": settings.ai.model, "model_request": "none",
                                                  "validated_arguments": {}, "result": {"checked": True},
                                                  "error_code": None, "duration_ms": 0,
                                                  "evidence_references": []})
                checks["audit_database_writable"] = True
            except (OSError, ValueError, sqlite3.Error):
                pass
            hold = release_hold_message()
            if hold:
                operator_action = hold + " No host change was applied."
            elif posture["loopback_only"] is not True or not egress_restricted:
                operator_action = "Review the operator setup gates in docs/ai-control-plane.md; no host change was applied"
            else:
                operator_action = None
            print(json.dumps({"schema": "megalodon-ai-doctor-v1", "checks": checks,
                              "model_status": model_status, "model_inventory": model_inventory,
                              "release_hold": hold, "operator_action": operator_action},
                             sort_keys=True))
            return 0 if all(checks.values()) else 1
        if args.operation != "tool":
            _require_enabled(settings.ai)
        with ReceiptStore(receipt_path) as receipts, _dashboard_reader(settings.db_path, allow_missing=True) as reader:
            broker = Broker(reader, receipts, settings.ai, settings.blocking,
                            internal_networks=settings.threat.internal_networks)
            if args.operation == "tool":
                if args.request is None or len(args.request.encode()) > 2048:
                    raise BrokerError("INVALID_REQUEST")
                try:
                    from .ai_provider import _strict_pairs
                    request = json.loads(args.request, object_pairs_hook=_strict_pairs)
                except (ValueError, RecursionError):
                    # Deep nesting within the byte bound is malformed input,
                    # not a crash: it takes the normal INVALID_REQUEST receipt.
                    request = None
                result = broker.dispatch(request, authorization_source="operator_cli")
            else:
                if args.question is None:
                    raise BrokerError("UNKNOWN_QUESTION")
                result = ask(args.question, broker)
            print(json.dumps(result, sort_keys=True, allow_nan=False))
            return 0 if _ai_result_succeeded(result) else 1
    except (AIProviderError, BrokerError, OSError, ValueError, sqlite3.Error) as exc:
        code = getattr(exc, "code", None)
        hold = release_hold_message() if code in {"DISABLED", "OWNER_MODEL_BINDING_NOT_RECORDED"} else None
        # An error without a code (running as root, an unreadable settings file) still says what went wrong.
        print(f"megalodon ai: {hold or code or str(exc)[:200] or 'UNAVAILABLE'}", file=sys.stderr)
        return 2


def _database_migrate(args: argparse.Namespace) -> int:
    from .storage import migrate_database

    try:
        settings = _load(args.config)
        print(json.dumps(migrate_database(settings.db_path), sort_keys=True))
    except (OSError, ValueError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    return 0


def _database_backup(args: argparse.Namespace) -> int:
    from .sqlite_recovery_workflow import backup_database

    try:
        settings = _load(args.config)
    except (OSError, ValueError):
        source: object = object()
    else:
        source = settings.db_path
    receipt = backup_database(
        source,
        args.destination,
        args.manifest,
        operation_id=args.operation_id,
    )
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["status"] == "completed" else 2


def _database_restore(args: argparse.Namespace) -> int:
    from .sqlite_recovery_workflow import restore_database

    receipt = restore_database(
        args.source,
        args.manifest,
        args.destination,
        artifact_sha256=args.artifact_sha256,
        operation_id=args.operation_id,
    )
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["status"] == "completed" else 2


def _database_reconciliation_status(args: argparse.Namespace) -> int:
    from .storage import Store

    try:
        settings = _load(args.config)
        with Store(
            settings.db_path,
            create=False,
            max_database_bytes=_storage_limit(settings),
        ) as store:
            pending = store.pending_ingestion_reconciliation()
        print(json.dumps({"pending": pending}, sort_keys=True))
    except (OSError, sqlite3.Error) as exc:
        print(_storage_failure_message(exc), file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    return 0


def _database_reconcile(args: argparse.Namespace) -> int:
    from .storage import Store

    try:
        settings = _load(args.config)
        started_at = parse_timestamp(args.started_at)
        with Store(
            settings.db_path,
            create=False,
            max_database_bytes=_storage_limit(settings),
        ) as store:
            receipt = store.mark_ingestion_run_reconciliation_required(
                args.run_id, expected_started_at=started_at
            )
        print(json.dumps(receipt, sort_keys=True))
    except (OSError, sqlite3.Error) as exc:
        print(_storage_failure_message(exc), file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    return 0


def _record_firewall_action(settings, mode: str, operation) -> None:
    from .storage import Store

    action = "firewall_install" if mode == "install" else "block"
    details = operation.to_dict()
    try:
        safe_text(details["message"], "operation message", 256)
    except ValidationError:
        details["message"] = "multiline or oversized operation plan omitted from audit details"
    with Store(
        settings.db_path,
        max_database_bytes=_storage_limit(settings),
    ) as store:
        store.record_action(
            ActionRecord(
                created_at=datetime.now(timezone.utc),
                action=action,
                target=operation.target,
                status=operation.status,
                reason=operation.reason,
                expires_at=operation.expires_at,
                details=details,
            )
        )


def _firewall(args: argparse.Namespace, mode: str) -> int:
    if getattr(args, "apply", False):
        print(f"megalodon: {LIVE_APPLY_UNSUPPORTED}", file=sys.stderr)
        return 2
    try:
        settings = _load(args.config)
        firewall = NftablesFirewall(
            allowlist=settings.blocking.allowlist,
            public_only=settings.blocking.public_only,
            timeout_seconds=settings.blocking.timeout_seconds,
            dry_run=True,
            internal_networks=settings.threat.internal_networks,
        )
        if mode == "plan":
            operation = firewall.plan_block(args.ip, args.reason)
        elif mode == "install":
            operation = firewall.install(apply=args.apply, confirm=args.confirm)
        else:
            operation = firewall.block(args.ip, args.reason, apply=args.apply, confirm=args.confirm)
        _record_firewall_action(settings, mode, operation)
        print(json.dumps(operation.to_dict(), indent=2, sort_keys=True))
    except (FirewallError, ValueError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error) as exc:
        # The plan is printed only after its audit row commits; a refused or
        # failed audit write prints no plan.
        print(_storage_failure_message(exc), file=sys.stderr)
        return 2
    return 0


def _live_apply_requested(argv: list[str]) -> bool:
    """Detect the retained apply flag before argparse validates route arguments."""
    if not argv:
        return False
    command_index = 1 if argv[0] == "--" else 0
    if (
        command_index >= len(argv)
        or argv[command_index] not in {"block", "firewall-install"}
    ):
        return False
    for argument in argv[command_index + 1 :]:
        if argument == "--":
            break
        if argument.startswith("--a") and "--apply".startswith(argument):
            return True
    return False


_PRINTED: dict = {}


def _kept(args):
    """The check whose result `megalodon report` keeps for this run, or None: a `check` of the machine's own
    baseline, as the scheduler runs it (a check of another baseline, given with --manifest, is not this machine's
    state)."""
    from . import results
    if args.command not in results.NAMES or getattr(args, f"{args.command.replace('-', '_')}_command", None) != "check":
        return None
    if getattr(args, "manifest", None) is not None:
        return None
    if args.command == "clock" and (args.state is not None or args.log is not None):
        return None                     # a clock check with its own state or log is not this machine's record
    if args.command == "rhythm" and (args.input or args.as_of):
        return None                     # files, or a judgement at another time, are not this machine's state now
    if args.command == "malware" and args.paths:
        return None                     # folders named once are not the ones the scheduled check keeps watch over
    return args.command


def _keep(args, result):
    if _kept(args):
        _PRINTED[args.command] = result


def _record(args, code, reason=None):
    name = _kept(args)
    if name is None:
        return
    from . import results
    try:
        results.keep(name, _PRINTED.pop(name, None), code, reason=reason)
    except OSError as exc:
        print(f"megalodon: this check's result was not kept for `megalodon report`: {exc}", file=sys.stderr)


# The live watches whose findings reach neither a check's kept result nor the response engine: what they see is kept
# for `megalodon report` as they see it, until the next check, accept or baseline.
WATCHES_KEPT = ("listeners", "webroot")      # results.SEEN_CHECKS: the one list, checked by a test


def _watch_keeper(args, check):
    if getattr(args, "manifest", None) is not None:
        return lambda found: None
    from . import results

    def keep(found):
        try:
            results.add_seen(check, found)
        except OSError as exc:
            print(f"megalodon: what the watch saw was not kept for `megalodon report`: {exc}", file=sys.stderr)
    return keep


class _Said:
    """sys.stderr, also keeping the last `megalodon: ...` line: why a check could not run, for the report."""

    def __init__(self, stream):
        self._stream = stream
        self._line = ""
        self.reason = None

    def write(self, text):
        self._line += text
        *done, self._line = self._line.split("\n")
        for line in done:
            if line.startswith("megalodon: "):
                self.reason = line[len("megalodon: "):][:500]
        self._line = self._line[-2000:]
        return self._stream.write(text)

    def __getattr__(self, name):
        return getattr(self._stream, name)


def _carried_ends(args):
    from . import results
    if args.command not in results.NAMES or getattr(args, "manifest", None) is not None:
        return False
    return getattr(args, f"{args.command.replace('-', '_')}_command", None) in ("accept", "baseline", "learn")


def _run_and_keep(args) -> int:
    """Run the command. A check whose result is kept is kept however it ends: with what it found, with why it
    could not run, or with the error it stopped on, so the report never shows an older result as current."""
    if _kept(args) is None:
        code = _told_or_error(args, _dispatch(args))
        if (code == 0 and args.command in WATCHES_KEPT and getattr(args, "manifest", None) is None
                and getattr(args, f"{args.command}_command", None) in ("accept", "baseline")):
            from . import results
            try:
                results.forget(args.command)
            except OSError as exc:
                print(f"megalodon: what the watch saw before is still in `megalodon report`: {exc}", file=sys.stderr)
        elif code in (0, 1) and _carried_ends(args):
            # Earlier findings kept open across incomplete runs are what was just accepted or learnt. An accept
            # that records the baseline and prints what it accepted exits 1, and has still accepted.
            from . import results
            try:
                results.drop_carried(args.command)
            except OSError as exc:
                print(f"megalodon: earlier findings are still open in `megalodon report`: {exc}", file=sys.stderr)
        return code
    said = _Said(sys.stderr)
    sys.stderr = said
    try:
        code = _told_or_error(args, _dispatch(args))
    except (Exception, KeyboardInterrupt) as exc:
        sys.stderr = said._stream
        _record(args, 2, reason=f"it stopped with an error: {type(exc).__name__}: {exc}"[:500])
        raise
    finally:
        sys.stderr = said._stream
    _record(args, code, reason=said.reason if code not in (0, 1) else None)
    return code


def _report(args: argparse.Namespace) -> int:
    from . import security_report as sr, since_looked
    from .timeline import TimelineError
    try:
        # Taken first: what a check finds while the report is built is new next time, never lost.
        taken = since_looked.snapshot(datetime.now(timezone.utc)) if args.looked else None
        report = sr.build(hours=args.hours, every=args.all)
        if args.looked and report["root_schedule"]:
            print("megalodon: nothing was marked: root runs the checks here, so mark root's report: "
                  "sudo megalodon report --looked", file=sys.stderr)
            return 2
        content = (sr.page(report) if args.format == "html" else
                   json.dumps(report, indent=2, sort_keys=True) + "\n" if args.format == "json" else sr.text(report))
        if args.output:
            sr.write(args.output, content)
            print(json.dumps(dict(report=str(args.output.expanduser()), verdict=report["verdict"],
                                  headline=report["headline"]), sort_keys=True))
        else:
            sys.stdout.write(content)
            sys.stdout.flush()
        if taken is not None:
            since_looked.mark(taken)
            print("megalodon: marked as looked at; the next report says what is new since now", file=sys.stderr)
    except (OSError, TimelineError) as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    return 0


def _review(args: argparse.Namespace) -> int:
    from . import guided_review, security_report as sr
    if not sys.stdin.isatty():
        print("megalodon: review asks you what to do about each finding: run it in a terminal. "
              "`megalodon report` prints the same choices.", file=sys.stderr)
        return 2
    try:
        guided_review.review(sr.build(hours=args.hours))
    except (EOFError, KeyboardInterrupt):
        print("\nmegalodon: review stopped; nothing more was run.", file=sys.stderr)
        return 0
    except OSError as exc:
        print(f"megalodon: {exc}", file=sys.stderr)
        return 2
    return 0


def entry(argv: list[str] | None = None) -> None:
    """The `megalodon` command and `python -m megalodon`. Exit 1 means findings, 2 an error: the scheduler counts
    exit 1 as a successful run that found something (SuccessExitStatus=1), so an unexpected error, which Python
    would end with 1, exits 2. `main` still raises, for callers that run a command in-process."""
    try:
        main(argv, confine=True)
    except Exception:
        import traceback
        traceback.print_exc()
        raise SystemExit(2) from None


def main(argv: list[str] | None = None, *, confine: bool = False, macos_sample_since: datetime | None = None) -> None:
    """``confine``: the `megalodon` process itself (``entry``), which confines itself in Stage 0 with a filter it
    cannot remove. Callers running ``main`` inside another process are fenced, never confined."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if "--stage0-offline" in raw_argv:
        try:
            execution_boundary.select_stage0()
        except execution_boundary.Stage0Denied:
            print(execution_boundary.DENIAL, file=sys.stderr)
            raise SystemExit(2) from None
        # No abbreviations, repeated selectors, late selectors or extra inputs.
        if raw_argv != ["--stage0-offline", "stage0-status"]:
            print(execution_boundary.DENIAL, file=sys.stderr)
            raise SystemExit(2)
        raw_argv = ["stage0-status"]
    if execution_boundary.effects_denied():
        if raw_argv == ["stage0-status"]:
            if confine:
                try:
                    execution_boundary.confine()
                except execution_boundary.Stage0Denied:
                    print(execution_boundary.DENIAL, file=sys.stderr)
                    raise SystemExit(2) from None
            print(json.dumps(execution_boundary.status(), sort_keys=True))
            raise SystemExit(0)
        print(execution_boundary.DENIAL, file=sys.stderr)
        raise SystemExit(2)
    if raw_argv != ["stage0-status"]:
        try:
            execution_boundary.require_effects_allowed()
        except execution_boundary.Stage0Denied:
            print(execution_boundary.DENIAL, file=sys.stderr)
            raise SystemExit(2) from None
    if _live_apply_requested(raw_argv):
        print(f"megalodon: {LIVE_APPLY_UNSUPPORTED}", file=sys.stderr)
        raise SystemExit(2)
    args = build_parser().parse_args(raw_argv)
    if args.stage0_offline:
        # argparse may recognize an abbreviated selector. It cannot dispatch.
        try:
            execution_boundary.select_stage0()
        except execution_boundary.Stage0Denied:
            pass  # The fixed refusal below also covers a poisoned/late mode.
        print(execution_boundary.DENIAL, file=sys.stderr)
        raise SystemExit(2)
    if macos_sample_since is not None:
        # Internal launcher context, never a user-selectable CLI flag.
        if args.command != "dashboard":
            raise SystemExit(2)
        args.macos_sample_since = macos_sample_since
    _require_known_homes(args)
    raise SystemExit(_run_and_keep(args))


def _require_known_homes(args: argparse.Namespace) -> None:
    """A path given as ~account/... for an account that does not exist has no home to expand to. Every command
    expands its paths, and Python's own error for this is not one any of them expects."""
    for _, value in sorted(vars(args).items()):
        for path in value if isinstance(value, (list, tuple)) else (value,):
            if isinstance(path, Path):
                try:
                    path.expanduser()
                except RuntimeError:
                    print(f"megalodon: {path}: no home folder is known for that account", file=sys.stderr)
                    raise SystemExit(2) from None


# Host watches built on Linux kernel interfaces (/proc, netlink, eBPF, fanotify,
# pidfd, xattrs, file capabilities, systemd). Elsewhere they would end in a
# traceback or record an empty baseline that looks like a clean result, so they
# refuse before running. The macOS and Windows core evaluations do not use them.
LINUX_ONLY_COMMANDS = frozenset({
    "access", "ancestry", "assistants", "checkup", "commands", "credentials", "ebpf", "egress", "enforce",
    "exec-graph", "guardian", "hardening", "keys", "listeners", "schedule",
})


def _dispatch(args: argparse.Namespace) -> int:
    """Run the chosen command; its exit code."""
    if args.command in LINUX_ONLY_COMMANDS and not sys.platform.startswith("linux"):
        print("megalodon: PLATFORM:LINUX_REQUIRED", file=sys.stderr)
        print(f"megalodon: `{args.command}` reads Linux kernel interfaces and does not run on {sys.platform}; "
              "nothing was checked or saved.", file=sys.stderr)
        return 2
    if args.command == "stage0-status":
        print(json.dumps(execution_boundary.status(), sort_keys=True))
        code = 0
    elif args.command == "capabilities":
        code = _capabilities(args)
    elif args.command == "ai":
        code = _ai(args)
    elif args.command == "readiness":
        code = _readiness(args)
    elif args.command == "posture":
        code = _posture(args)
    elif args.command == "hub-plan":
        code = _hub_plan(args)
    elif args.command == "automation-preview":
        code = _automation_preview(args)
    elif args.command == "run":
        code = _run(args)
    elif args.command == "canary":
        code = _canary(args)
    elif args.command == "trap":
        code = _trap(args)
    elif args.command == "auth-review":
        code = _auth_review(args)
    elif args.command == "web-review":
        code = _web_review(args)
    elif args.command == "web-crashes":
        code = _web_crashes(args)
    elif args.command == "web-exposure":
        code = _web_exposure(args)
    elif args.command == "yara":
        code = _yara(args)
    elif args.command == "alerts":
        code = _alerts(args)
    elif args.command == "ransomware":
        code = _ransomware(args)
    elif args.command == "persistence":
        code = _persistence(args)
    elif args.command == "extensions":
        code = _extensions(args)
    elif args.command == "exposure":
        code = _exposure(args)
    elif args.command == "listeners":
        code = _listeners(args)
    elif args.command == "respond":
        code = _respond(args)
    elif args.command == "evidence":
        code = _evidence(args)
    elif args.command == "binaries":
        code = _binaries(args)
    elif args.command == "ancestry":
        code = _ancestry(args)
    elif args.command == "rootkit":
        code = _rootkit(args)
    elif args.command == "apk":
        code = _apk(args)
    elif args.command == "mail":
        code = _mail(args)
    elif args.command == "firmware":
        code = _firmware(args)
    elif args.command == "rhythm":
        code = _rhythm(args)
    elif args.command == "devices":
        code = _devices(args)
    elif args.command == "webroot":
        code = _webroot(args)
    elif args.command == "schedule":
        code = _schedule(args)
    elif args.command == "tamper":
        code = _tamper(args)
    elif args.command == "egress":
        code = _egress(args)
    elif args.command == "credentials":
        code = _credentials(args)
    elif args.command == "logins":
        code = _logins(args)
    elif args.command == "lookup":
        code = _lookup(args)
    elif args.command == "epss":
        code = _epss(args)
    elif args.command == "cve":
        code = _cve(args)
    elif args.command == "attack":
        from . import attack_table

        result = attack_table.report(args.ids[:200])
        print(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False))
        code = 1 if result["unknown"] else 0
    elif args.command == "siem":
        code = _siem(args)
    elif args.command == "misp":
        code = _misp(args)
    elif args.command == "boot":
        code = _boot(args)
    elif args.command == "clock":
        code = _clock(args)
    elif args.command == "tpm":
        code = _tpm(args)
    elif args.command == "crypto":
        code = _crypto(args)
    elif args.command == "ebpf":
        code = _ebpf(args)
    elif args.command == "containers":
        code = _containers(args)
    elif args.command == "hardening":
        code = _hardening(args)
    elif args.command == "packages":
        code = _packages(args)
    elif args.command == "defense":
        code = _defense(args)
    elif args.command == "pressure":
        code = _pressure(args)
    elif args.command == "trust":
        code = _trust(args)
    elif args.command == "exec-graph":
        code = _exec_graph(args)
    elif args.command == "secrets":
        code = _secrets(args)
    elif args.command == "report":
        code = _report(args)
    elif args.command == "review":
        code = _review(args)
    elif args.command == "timeline":
        code = _timeline(args)
    elif args.command == "commands":
        code = _commands(args)
    elif args.command == "memory":
        code = _memory(args)
    elif args.command == "fleet":
        code = _fleet(args)
    elif args.command == "recovery":
        code = _recovery(args)
    elif args.command == "assets":
        code = _assets(args)
    elif args.command == "enforce":
        code = _enforce(args)
    elif args.command == "guardian":
        code = _guardian(args)
    elif args.command == "malware":
        code = _malware(args)
    elif args.command == "vulns":
        code = _vulns(args)
    elif args.command == "checkup":
        code = _checkup(args)
    elif args.command == "access":
        code = _access(args)
    elif args.command == "keys":
        code = _login_keys(args)
    elif args.command == "assistants":
        code = _assistants(args)
    elif args.command == "doors":
        code = _doors(args)
    elif args.command == "heartbeat":
        code = _heartbeat(args)
    elif args.command == "drill":
        code = _drill(args)
    elif args.command == "logwatch":
        code = _logwatch(args)
    elif args.command == "feeds":
        code = _feeds(args)
    elif args.command == "detectors":
        code = _detectors()
    elif args.command == "watchlist":
        code = _watchlist(args)
    elif args.command == "sigma":
        code = _sigma(args)
    elif args.command in {"dashboard", "hud"}:
        code = _dashboard(args)
    elif args.command == "database-migrate":
        code = _database_migrate(args)
    elif args.command == "intel":
        from .intel_index import run_cli
        code = run_cli(args)
    elif args.command == "database-backup":
        code = _database_backup(args)
    elif args.command == "database-restore":
        code = _database_restore(args)
    elif args.command == "database-reconciliation-status":
        code = _database_reconciliation_status(args)
    elif args.command == "database-reconcile":
        code = _database_reconcile(args)
    elif args.command == "firewall-plan":
        args.reason = args.reason
        code = _firewall(args, "plan")
    elif args.command == "firewall-install":
        args.reason = "install isolated table"
        code = _firewall(args, "install")
    elif args.command == "block":
        code = _firewall(args, "block")
    else:
        code = 2
    return code
