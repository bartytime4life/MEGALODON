"""Draw the client-facing diagrams in assets/docs/client/ from the source tree.

    PYTHONPATH=. python tools/render_client_guide.py          # write
    PYTHONPATH=. python tools/render_client_guide.py --check  # compare

Every diagram comes in two widths: 1200 for a desktop page and 600 for a phone.
Counts are read from the code (rules, checks, schedule and commands). The
accuracy counts are copied from the two receipts named in ACCURACY_SOURCE.
"""
from __future__ import annotations

import argparse
from html import escape
import math
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "assets" / "docs" / "client"
FONT = "Inter, 'Segoe UI', system-ui, -apple-system, Roboto, Helvetica, Arial, sans-serif"

INK, SOFT, FAINT = "#f0faf9", "#b5cdda", "#7fa0ad"
LINE, PANEL, PANEL2 = "#1d4a5a", "#0b2734", "#0f3240"
# Marks, in fixed order. Checked for color-blind separation against #071922.
TEAL, AMBER, PURPLE, CORAL, BLUE = "#1fae97", "#c98500", "#8f7bea", "#e0654f", "#3f8fe0"
MINT = "#79efdc"

ICONS = {
    "network": "M12 4v5M12 9L5 15M12 9l7 6M9.8 3h4.4v4H9.8zM2.8 15h4.4v4H2.8zM16.8 15h4.4v4h-4.4z",
    "computer": "M3 4h18v12H3zM8 20h8M12 16v4",
    "filter": "M3 5h18l-7 8v6l-4 2v-8z",
    "search": "M10.5 4a6.5 6.5 0 1 0 .01 0M15.4 15.4L21 21",
    "store": "M4 6c0-3 16-3 16 0s-16 3-16 0v12c0 3 16 3 16 0V6M4 12c0 3 16 3 16 0",
    "screen": "M3 4h18v14H3zM7 14l3-4 3 2 4-5M8 21h8",
    "person": "M12 4a4 4 0 1 0 .01 0M4 21c0-9 16-9 16 0",
    "check": "M4 12l5 6L20 6",
    "bell": "M6 17V10a6 6 0 0 1 12 0v7l2 2H4zM10 21h4",
    "down": "M12 3v12M7 10l5 5 5-5M4 20h16",
    "up": "M12 16V4M7 9l5-5 5 5M4 20h16",
    "key": "M8 11a4 4 0 1 0 .01 0M11 13L20 4M16 8l3 3",
    "file": "M6 3h8l5 5v13H6zM14 3v5h5",
    "book": "M4 4h7l1 2 1-2h7v15h-7l-1 2-1-2H4zM12 6v15",
    "spark": "M12 3l2 7 7 2-7 2-2 7-2-7-7-2 7-2z",
    "clock": "M12 3a9 9 0 1 0 .01 0M12 7v5l4 2",
    "undo": "M9 5L4 10l5 5M4 10h10a5 5 0 0 1 0 10h-3",
    "trash": "M4 7h16M9 7V4h6v3M6 7l1 14h10l1-14",
}


class Art:
    def __init__(self, name, title, desc, width, height):
        self.width, self.height = width, height
        self.narrow = width == 600
        self.body = []
        self.head = (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
            f'role="img" aria-labelledby="{name}-t {name}-d" font-family="{FONT}">'
            f'<title id="{name}-t">{escape(title)}</title><desc id="{name}-d">{escape(desc)}</desc>'
            '<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#0a2a38"/>'
            '<stop offset=".5" stop-color="#071922"/><stop offset="1" stop-color="#041420"/></linearGradient>'
            f'<radialGradient id="glow"><stop offset="0" stop-color="{MINT}" stop-opacity=".16"/>'
            f'<stop offset="1" stop-color="{MINT}" stop-opacity="0"/></radialGradient>'
            '<pattern id="dots" width="24" height="24" patternUnits="userSpaceOnUse">'
            '<circle cx="2" cy="2" r="1" fill="#9fd8dd" opacity=".10"/></pattern></defs>')
        self.add(f'<rect width="{width}" height="{height}" rx="26" fill="url(#bg)"/>'
                 f'<circle cx="{width * .9:.0f}" cy="0" r="{width * .42:.0f}" fill="url(#glow)" clip-path="inset(0)"/>'
                 f'<rect width="{width}" height="{height}" rx="26" fill="url(#dots)"/>'
                 f'<rect x="1" y="1" width="{width - 2}" height="{height - 2}" rx="25" fill="none" stroke="{LINE}" stroke-width="2"/>')

    def add(self, text):
        self.body.append(text)

    def text(self, x, y, words, size=18, fill=INK, weight=400, anchor="start", spacing=None):
        extra = f' letter-spacing="{spacing}"' if spacing else ""
        self.add(f'<text x="{x:g}" y="{y:g}" font-size="{size}" fill="{fill}" font-weight="{weight}" '
                 f'text-anchor="{anchor}"{extra}>{escape(str(words))}</text>')

    def lines(self, words, size, width, factor=.53):
        out, row = [], ""
        for word in words.split():
            if row and (len(row) + 1 + len(word)) * size * factor > width:
                out.append(row)
                row = word
            else:
                row = f"{row} {word}".strip()
        return out + [row]

    def para(self, x, y, words, size, width, fill=SOFT, weight=400, lead=1.36, anchor="start"):
        for row in self.lines(words, size, width):
            self.text(x, y, row, size, fill, weight, anchor)
            y += size * lead
        return y

    def box(self, x, y, w, h, fill=PANEL, stroke=LINE, r=18, dash=None, sw=1.5):
        extra = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<rect x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}" rx="{r}" fill="{fill}" stroke="{stroke}" '
                 f'stroke-width="{sw}"{extra}/>')

    def icon(self, name, x, y, size, color):
        self.add(f'<circle cx="{x:g}" cy="{y:g}" r="{size:g}" fill="{color}" fill-opacity=".18" stroke="{color}" stroke-width="1.5"/>'
                 f'<path transform="translate({x - size * .56:g} {y - size * .56:g}) scale({size * 1.12 / 24:.3f})" d="{ICONS[name]}" '
                 'fill="none" stroke="#f0faf9" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>')

    def arrow(self, x1, y1, x2, y2, color=MINT):
        angle = math.atan2(y2 - y1, x2 - x1)
        a, b = (angle + math.pi * .82, angle - math.pi * .82)
        self.add(f'<path d="M{x1:g} {y1:g}L{x2:g} {y2:g}M{x2 + 11 * math.cos(a):.1f} {y2 + 11 * math.sin(a):.1f}L{x2:g} {y2:g}'
                 f'L{x2 + 11 * math.cos(b):.1f} {y2 + 11 * math.sin(b):.1f}" fill="none" stroke="{color}" stroke-width="2.5" '
                 'stroke-linecap="round" stroke-linejoin="round"/>')

    def heading(self, title, sub):
        x = 28 if self.narrow else 48
        size = 32 if self.narrow else 36
        y = self.para(x, 58 if self.narrow else 68, title, size, self.width - 2 * x, INK, 750, 1.18)
        return self.para(x, y + (2 if self.narrow else 0), sub, 21 if self.narrow else 19, self.width - (2 * x if self.narrow else 40)) + 8

    def done(self):
        return self.head + "\n".join(self.body) + "</svg>\n"


def measured(name, title, desc, width, draw):
    """Draw twice: once to learn the height, once at that height."""
    height = 100
    for _ in range(2):
        art = Art(name, title, desc, width, math.ceil(height))
        height = draw(art)
    return art.done()


def facts():
    from megalodon import results, rule_catalog, schedule
    sys.path.insert(0, str(ROOT / "tools"))
    import render_command_reference as commands
    return {"rules": rule_catalog.ALL_RULE_IDS, "words": rule_catalog.PLAIN_WORDS, "checks": results.NAMES,
            "jobs": schedule.JOBS, "families": commands.FAMILIES, "commands": commands.commands()}


# ---- How it works -------------------------------------------------------------------------------

def how(f):
    stages = [
        ("network", TEAL, "Watch", "Network records from Zeek, TShark, Suricata or Scapy, and this computer's own startup, sign-ins, logs and programs."),
        ("filter", BLUE, "Trim", "Keep addresses, ports, names, sizes and times. Packet contents stay out of the audit record."),
        ("search", PURPLE, "Check", f"{len(f['rules'])} network rules and {len(f['checks'])} computer checks, each with a stated reason."),
        ("store", AMBER, "Keep", "A private database that only your account can read, with receipts and known gaps."),
        ("screen", TEAL, "Show", "The HUD, findings, reports and timeline, all served from this computer."),
    ]
    title = "How MEGALODON works"
    desc = "Five steps on this computer: watch, trim, check, keep and show. Then a person decides. " + " ".join(
        f"{a}: {b}" for _, _, a, b in stages) + " Reference data comes in only when asked. Alerts go out only if you set them up."

    def draw(a):
        y = a.heading(title, "Everything inside the dashed line stays on your computer.")
        if a.narrow:
            top = y
            y += 24
            for i, (icon, color, name, words) in enumerate(stages):
                a.icon(icon, 74, y + 34, 30, color)
                a.text(124, y + 28, f"{i + 1}  {name}", 26, INK, 700)
                end = a.para(124, y + 60, words, 20, 420)
                y = max(end, y + 88) + 14
                if i < 4:
                    a.add(f'<path d="M74 {y - 14:g}v14" stroke="{MINT}" stroke-width="2.5" stroke-dasharray="3 5"/>')
            a.box(24, top, 552, y - top, "none", MINT, 22, "8 8")
            y += 24
            rows = [("person", MINT, "You decide", "Approve one exact action, or none. Address blocks expire, and most actions can be undone."),
                    ("down", BLUE, "Comes in when you ask", "Rule updates, known flaws, news and map data."),
                    ("up", AMBER, "Goes out only if you set it up", "Alerts, a heartbeat or reports to your own collector.")]
            for icon, color, name, words in rows:
                h = 74 + 28 * len(a.lines(words, 20, 420))
                a.box(24, y, 552, h, PANEL2, color)
                a.icon(icon, 74, y + 46, 26, color)
                a.text(124, y + 40, name, 24, INK, 700)
                a.para(124, y + 70, words, 20, 420)
                y += h + 16
            return y + 10
        top, w, gap = y + 8, 200, 20
        h = 322
        a.box(36, top, 1128, h, "none", MINT, 24, "8 8")
        a.add(f'<rect x="60" y="{top - 14}" width="184" height="28" rx="14" fill="#0c3645" stroke="{MINT}"/>')
        a.text(152, top + 6, "This computer", 17, MINT, 650, "middle")
        for i, (icon, color, name, words) in enumerate(stages):
            x = 60 + i * (w + gap)
            a.box(x, top + 34, w, h - 58)
            a.icon(icon, x + 38, top + 74, 24, color)
            a.text(x + 74, top + 82, name, 25, INK, 700)
            a.para(x + 16, top + 130, words, 17, w - 24)
            if i < 4:
                a.arrow(x + w + 3, top + 74, x + w + gap - 3, top + 74)
        y = top + h + 26
        rows = [("person", MINT, "You decide", "Approve one exact action, or none. Address blocks expire, and most actions can be undone."),
                ("down", BLUE, "Comes in when you ask", "Rule updates, known flaws, news and map data."),
                ("up", AMBER, "Goes out only if you set it up", "Alerts, a heartbeat or reports to your own collector.")]
        for i, (icon, color, name, words) in enumerate(rows):
            x = 36 + i * 382
            a.box(x, y, 364, 152, PANEL2, color)
            a.icon(icon, x + 38, y + 40, 22, color)
            a.text(x + 72, y + 47, name, 19, INK, 700)
            a.para(x + 20, y + 84, words, 17, 332)
        return y + 186
    return title, desc, draw


# ---- What the network rules look for ------------------------------------------------------------

RULE_FAMILIES = [
    ("Looking around", "search", TEAL, [("PORT_SCAN", "Many doors, one device"), ("SLOW_SCAN", "The same, slowly"),
                                        ("HOST_SWEEP", "Many devices contacted"), ("SEQUENTIAL_SCAN", "A string of dead ends"),
                                        ("DECOY_TOUCH", "A decoy was touched"), ("SHARED_PORT_SCAN", "Many share one scan")]),
    ("Getting in", "key", AMBER, [("BRUTE_FORCE", "Rapid sign-in attempts"), ("SLOW_BRUTE_FORCE", "Patient sign-in attempts"),
                                  ("LATERAL_NEW_EDGE", "A first remote link inside"), ("DISTRIBUTED_BRUTE_FORCE", "Tries from all over"),
                                  ("SYN_FLOOD", "A flood of requests"), ("DISTRIBUTED_SYN_FLOOD", "The same, from many"),
                                  ("UDP_REFLECTION", "Answers never asked for"), ("UDP_FLOOD", "Packets with no reply")]),
    ("Pretending", "person", PURPLE, [("ARP_SPOOFING", "Two share one address"), ("NDP_SPOOFING", "The same, on IPv6"),
                                      ("ROGUE_DHCP", "Unknown address giver"), ("ROGUE_IPV6_ROUTER", "An unknown router"),
                                      ("LOOKALIKE_DOMAIN", "A name copying yours")]),
    ("Calling out", "bell", CORAL, [("BEACONING", "A steady check-in"), ("IOC_MATCH", "A known bad place"),
                                    ("DGA_DOMAIN", "A random-looking name"), ("OAST_CALLBACK", "A security-test callback"),
                                    ("DIRECT_IP_CONNECT", "No name looked up first"), ("TLS_WITHOUT_SNI", "A hidden site name"),
                                    ("DNS_BYPASS", "Name service skipped")]),
    ("Taking data", "up", BLUE, [("DATA_EXFILTRATION", "A large, fast upload"), ("SLOW_EXFILTRATION", "A long, steady upload"),
                                 ("DNS_TUNNELING", "Data in one long name"), ("DNS_TUNNEL_CHURN", "Many odd names, fast"),
                                 ("DNS_TUNNEL_VOLUME", "Too much in lookups"), ("ICMP_TUNNEL", "Data hidden in pings")]),
]


def rules(f):
    named = [rule for _, _, _, group in RULE_FAMILIES for rule, _ in group]
    if sorted(named) != sorted(f["rules"]):
        raise SystemExit(f"Update RULE_FAMILIES: {set(named) ^ set(f['rules'])}")
    title = f"{len(named)} network patterns, in plain words"
    desc = " ".join(f"{name}: " + "; ".join(words for _, words in group) + "." for name, _, _, group in RULE_FAMILIES)

    def draw(a):
        y = a.heading(title, "Each one is a reason to look, not proof of an attack. Backups, updaters and scanners can match too.")
        if a.narrow:
            for name, icon, color, group in RULE_FAMILIES:
                h = 76 + 33 * len(group)
                a.box(24, y, 552, h)
                a.icon(icon, 64, y + 38, 22, color)
                a.text(100, y + 46, name, 25, INK, 700)
                a.text(548, y + 46, len(group), 25, SOFT, 700, "end")
                for i, (_, words) in enumerate(group):
                    a.add(f'<rect x="46" y="{y + 76 + 33 * i}" width="12" height="12" rx="4" fill="{color}"/>')
                    a.text(74, y + 89 + 33 * i, words, 21, SOFT)
                y += h + 14
            return y + 14
        w, gap = 212, 13
        h = 82 + max(len(group) for *_, group in RULE_FAMILIES) * 47
        for c, (name, icon, color, group) in enumerate(RULE_FAMILIES):
            x = 48 + c * (w + gap)
            a.box(x, y, w, h)
            a.icon(icon, x + 32, y + 38, 19, color)
            a.text(x + 60, y + 45, name, 18.5, INK, 700)
            for i, (_, words) in enumerate(group):
                cy = y + 74 + 47 * i
                a.box(x + 10, cy, w - 20, 40, PANEL2, "none", 10)
                a.add(f'<rect x="{x + 10}" y="{cy}" width="5" height="40" rx="2.5" fill="{color}"/>')
                a.text(x + 24, cy + 25, words, 15, INK)
        return y + h + 34
    return title, desc, draw


# ---- The app suite ------------------------------------------------------------------------------

SUITE = [
    ("Read the network", "network", TEAL, [("Zeek", "Who talked to whom", "In Setup"), ("Suricata", "Known attack signatures", "In Setup"),
                                          ("TShark", "Live packet fields", "In Setup"), ("Wireshark", "Open a capture by hand", "Optional"),
                                          ("Scapy", "A Python packet reader", "In Setup")]),
    ("Check this PC", "computer", BLUE, [("ClamAV", "Scan files for malware", "In Setup"), ("Lynis", "A hardening audit", "In Setup"),
                                            ("AIDE", "Spot changed files", "In Setup"), ("osquery", "Ask the system questions", "Guided"),
                                            ("Nmap", "Scan what you own", "In Setup")]),
    ("Act, with approval", "person", CORAL, [("nftables", "Time-limited address blocks", "In Setup")]),
    ("Explain, on hold", "spark", PURPLE, [("Ollama + Qwen", "Local model tests only", "Optional")]),
    ("Look things up", "book", AMBER, [("MITRE ATT&CK", "Names for techniques", "Reference"), ("CISA KEV", "Flaws attacked in the wild", "Reference"),
                                      ("CVE and EPSS", "Flaw records and odds", "Reference")]),
    ("Pass it on", "bell", TEAL, [("Alerts", "Slack, Discord, ntfy, syslog", "Opt-in"), ("MISP", "Export for sharing", "Export"),
                                      ("Your own SIEM", "ECS or OCSF file", "Export")]),
]


def suite(f):
    title = "One workspace, the tools you already trust"
    desc = "Companion programs grouped by job. " + " ".join(
        f"{name}: " + "; ".join(f"{app}, {what.lower()} ({how})" for app, what, how in apps) + "." for name, _, _, apps in SUITE)

    def draw(a):
        y = a.heading(title, "MEGALODON works on its own. Each app below is optional, separately licensed and yours to add or remove.")

        def card(x, y, w, name, icon, color, apps, size):
            row = 68 if a.narrow else 58
            h = 74 + row * len(apps)
            a.box(x, y, w, h)
            a.icon(icon, x + 36, y + 37, 21, color)
            a.text(x + 68, y + 45, name, size + 5, INK, 700)
            for i, (app, what, how_) in enumerate(apps):
                ry = y + 70 + row * i
                a.box(x + 12, ry, w - 24, row - 8, PANEL2, "none", 11)
                a.add(f'<rect x="{x + 12}" y="{ry}" width="5" height="{row - 8}" rx="2.5" fill="{color}"/>')
                a.text(x + 30, ry + (26 if a.narrow else 22), app, size + 1, INK, 650)
                a.text(x + 30, ry + (50 if a.narrow else 42), what, size - 1, SOFT)
                a.text(x + w - 24, ry + (26 if a.narrow else 22), how_, size - 2, FAINT if how_ not in ("In Setup",) else MINT, 600, "end")
            return h
        if a.narrow:
            for name, icon, color, apps in SUITE:
                y += card(24, y, 552, name, icon, color, apps, 20) + 14
            return y + 14
        columns = [[0], [1], [2, 3], [4, 5]]
        w, gap, bottom = 267, 12, y
        for c, members in enumerate(columns):
            cy = y
            for m in members:
                name, icon, color, apps = SUITE[m]
                cy += card(48 + c * (w + gap), cy, w, name, icon, color, apps, 16) + 14
            bottom = max(bottom, cy)
        return bottom + 20
    return title, desc, draw


# ---- Install, update, uninstall -----------------------------------------------------------------

LIFE = [
    ("down", TEAL, "Install adds", [
        ("The app", "~/.local/share/megalodon"), ("A menu entry and icon", "~/.local/share/applications"),
        ("Three commands", "~/.local/bin/megalodon*"), ("Your settings", "~/.config/megalodon"),
        ("An empty private database", "…/megalodon/data")]),
    ("undo", BLUE, "Update swaps", [
        ("A new release beside the old", "Ready before it takes over"), ("Your settings stay", "Not rewritten"),
        ("Your saved evidence stays", "Not touched"), ("Roll back if you need to", "The last release is kept")]),
    ("trash", CORAL, "Uninstall removes", [
        ("Every release", "App files and environment"), ("The menu entry and icon", "Gone from your desktop"),
        ("The three commands", "Gone from ~/.local/bin"), ("The HUD login service", "If you turned it on")]),
    ("check", AMBER, "Uninstall keeps", [
        ("Your settings", "~/.config/megalodon"), ("Your saved evidence", "…/megalodon/data"),
        ("Apps you added", "Wireshark, Zeek and others"), ("Schedules you installed", "Remove these first")]),
]


def lifecycle(f):
    title = "What it adds, what it takes away"
    desc = "Linux desktop. " + " ".join(f"{name}: " + "; ".join(f"{x} ({z})" for x, z in rows) + "." for _, _, name, rows in LIFE)

    def draw(a):
        y = a.heading(title, "Linux desktop, for one ordinary user. No root password, no background service, no port open to your network.")
        row = 66 if a.narrow else 62

        def card(x, y, w, spec, size, tall):
            icon, color, name, rows = spec
            h = 78 + row * tall
            a.box(x, y, w, h, PANEL, color)
            a.icon(icon, x + 38, y + 40, 22, color)
            a.text(x + 70, y + 48, name, size + 4.5, INK, 700)
            for i, (what, where) in enumerate(rows):
                ry = y + 78 + row * i
                a.text(x + 22, ry + 18, what, size + 1, INK, 600)
                a.text(x + 22, ry + 41, where, size - 1, SOFT)
            return h
        if a.narrow:
            for spec in LIFE:
                y += card(24, y, 552, spec, 20, len(spec[3])) + 14
            return y + 14
        for c, spec in enumerate(LIFE):
            card(48 + c * 279, y, 267, spec, 16, 5)
        return y + 78 + row * 5 + 34
    return title, desc, draw


# ---- A day of checks ----------------------------------------------------------------------------

DAILY = {"binaries": "Programs", "secrets": "Exposed secrets", "malware": "Malware", "vulns": "Known flaws",
         "report": "Daily report", "tpm": "Measured boot"}


def day(f):
    by = {}
    for job in f["jobs"]:
        by.setdefault(job.interval, []).append(job)
    live, minute, five, quarter, hourly, daily = (by[key] for key in (None, 60, 300, 900, 3600, 86400))
    if set(DAILY) != {job.name for job in daily}:
        raise SystemExit("Update DAILY")
    runs = sum(86400 // key * len(jobs) for key, jobs in by.items() if key)
    title = "A day of checks, once you turn them on"
    desc = (f"A 24-hour clock of {len(f['jobs'])} jobs: {len(live)} live watches, {len(minute)} every minute, {len(five)} every 5 minutes, "
            f"{len(quarter)} every 15 minutes, {len(hourly)} every hour and {len(daily)} once a day. With every job on, {runs:,} timed runs a day.")

    def draw(a):
        y = a.heading(title, f"{len(f['jobs'])} jobs are ready. None runs until you schedule it, and some need root or their own setup.")
        cx, cy = 300 if a.narrow else 310, y + 268

        def ring(radius, count, length, width, color, opacity=1):
            step = 2 * math.pi / count
            path = "".join(f"M{cx + radius * math.sin(i * step):.1f} {cy - radius * math.cos(i * step):.1f}"
                           f"L{cx + (radius + length) * math.sin(i * step):.1f} {cy - (radius + length) * math.cos(i * step):.1f}"
                           for i in range(count))
            a.add(f'<path d="{path}" stroke="{color}" stroke-width="{width}" stroke-linecap="round" opacity="{opacity}"/>')
        a.add(f'<circle cx="{cx}" cy="{cy}" r="236" fill="#04131c" stroke="{LINE}"/>')
        a.add(f'<circle cx="{cx}" cy="{cy}" r="92" fill="none" stroke="{TEAL}" stroke-width="12"/>')
        ring(108, 288, 14, 1.3, BLUE)
        ring(130, 96, 18, 2.4, PURPLE)
        ring(156, 24, 24, 6, AMBER)
        a.add(f'<circle cx="{cx}" cy="{cy}" r="203" fill="none" stroke="{LINE}" stroke-width="1.5"/>')
        for hour in range(0, 24, 3):
            t = hour / 24 * 2 * math.pi
            a.text(cx + 254 * math.sin(t), cy - 254 * math.cos(t) + 7, f"{hour:02}", 18 if not a.narrow else 20, FAINT, 600, "middle")
        dots = []
        for job in daily:
            clock = job.calendar.split()[-1] if " " in job.calendar else "00:00:00"
            h, m = int(clock[:2]), int(clock[3:5])
            t = (h * 60 + m) / 1440 * 2 * math.pi
            dots.append((h * 60 + m, job.name))
            a.add(f'<circle cx="{cx + 203 * math.sin(t):.1f}" cy="{cy - 203 * math.cos(t):.1f}" r="9" fill="{CORAL}" stroke="#04131c" stroke-width="2.5"/>')
        a.text(cx, cy + 6, len(f["jobs"]), 58, INK, 800, "middle")
        a.text(cx, cy + 34, "jobs ready", 19, SOFT, 500, "middle")
        key = [(TEAL, len(live), "watch live", "New listeners, devices, web files, programs, sign-in secrets and more"),
               (BLUE, len(five) + len(minute), "every 1 to 5 minutes", "Sign-ins, the response engine and a heartbeat"),
               (PURPLE, len(quarter), "every 15 minutes", "Startup entries, logs, containers and the clock"),
               (AMBER, len(hourly), "every hour", "Open doors, hardening, packages, boot and certificates"),
               (CORAL, len(daily), "once a day", ", ".join(DAILY[name].lower() if i else DAILY[name] for i, (_, name) in enumerate(sorted(dots))))]
        x, ky, w = (24, cy + 296, 552) if a.narrow else (612, y + 14, 540)
        for color, count, when, what in key:
            rows = a.lines(what, 20 if a.narrow else 17, w - 122)
            h = 62 + (27 if a.narrow else 23) * len(rows)
            h = max(h, 92)
            a.box(x, ky, w, h)
            a.add(f'<rect x="{x}" y="{ky + 14}" width="6" height="{h - 28}" rx="3" fill="{color}"/>')
            a.text(x + 58, ky + h / 2 + 14, count, 40, INK, 800, "middle")
            a.text(x + 104, ky + 34, when, 23 if a.narrow else 21, INK, 700)
            a.para(x + 104, ky + 63, what, 20 if a.narrow else 17, w - 122)
            ky += h + 11
        return max(ky + 18, cy + 290)
    return title, desc, draw


# ---- Accuracy on hard cases ---------------------------------------------------------------------

ACCURACY_SOURCE = "labelled-v1 (18 cases) and labelled-slow-v1 (26 cases), replayed at main 59b5952 on 2026-12-23"
# rule: caught, missed, false alarms, correctly quiet; the two corpora added together.
ACCURACY = [
    ("PORT_SCAN", "Port scan", 3, 5, 1, 14), ("SEQUENTIAL_SCAN", "Run of dead ends", 3, 1, 0, 2),
    ("BEACON_COMB", "Beacon rhythm", 3, 1, 0, 1), ("LATERAL_NEW_EDGE", "New remote link", 2, 0, 0, 2),
    ("DNS_TUNNELING", "Long DNS name", 2, 2, 1, 16), ("DIRECT_IP_CONNECT", "No name lookup", 1, 0, 0, 1),
    ("DNS_TUNNEL_CHURN", "Many odd names", 1, 1, 0, 2), ("DNS_TUNNEL_VOLUME", "Too much in lookups", 1, 1, 0, 2),
    ("SLOW_EXFILTRATION", "Steady upload", 1, 1, 0, 3), ("SLOW_SCAN", "Slow scan", 1, 2, 0, 3),
    ("DATA_EXFILTRATION", "Large upload", 1, 2, 0, 2), ("SYN_FLOOD", "Request flood", 1, 2, 1, 13),
    ("BEACONING", "Steady check-in", 1, 3, 0, 1),
]


def accuracy(f):
    totals = [sum(row[i] for row in ACCURACY) for i in range(2, 6)]
    title = "Tested where detectors get it wrong"
    desc = (f"Results on synthetic edge cases, not a real-world accuracy rate. Across {len(ACCURACY)} rules: {totals[0]} caught, "
            f"{totals[1]} missed, {totals[2]} false alarms and {totals[3]} correctly quiet. " + " ".join(
                f"{name}: {c} caught, {m} missed, {w} false, {q} quiet." for _, name, c, m, w, q in ACCURACY))

    def draw(a):
        y = a.heading(title, "44 made-up traffic samples, chosen to sit at each rule's edge. This shows where a rule stops, not how often it is right on a real network.")
        kinds = [("caught", "Caught"), ("missed", "Missed"), ("false", "False alarm"), ("quiet", "Rightly quiet")]
        size = 20 if a.narrow else 17

        def mark(kind, x, y):
            if kind == "caught":
                a.add(f'<rect x="{x}" y="{y}" width="18" height="18" rx="5" fill="{TEAL}"/>')
            elif kind == "missed":
                a.add(f'<rect x="{x + 1.5}" y="{y + 1.5}" width="15" height="15" rx="4" fill="none" stroke="#e5a52e" stroke-width="3"/>')
            elif kind == "false":
                a.add(f'<path d="M{x + 9} {y}l9 18h-18z" fill="{CORAL}"/>')
            else:
                a.add(f'<circle cx="{x + 9}" cy="{y + 9}" r="4" fill="#5b8291"/>')
        x = 28 if a.narrow else 48
        for i, (kind, label) in enumerate(kinds):
            lx, ly = (x + (i % 2) * 270, y + (i // 2) * 36) if a.narrow else (x + i * 190, y)
            mark(kind, lx, ly)
            a.text(lx + 28, ly + 16, f"{label}  {totals[i]}", size, INK, 600)
        y += 88 if a.narrow else 46
        for _, name, *counts in ACCURACY:
            a.add(f'<path d="M{x} {y - 6}H{a.width - x}" stroke="{LINE}" stroke-width="1"/>')
            if a.narrow:
                a.text(x, y + 20, name, 20, INK, 600)
                px, py, step = x, y + 32, 22.4
            else:
                a.text(x, y + 19, name, 18, INK, 600)
                px, py, step = 260, y + 4, 27
            for (kind, _), count in zip(kinds, counts, strict=True):
                for _ in range(count):
                    mark(kind, round(px, 1), py)
                    px += step
                px += step * .4 if count else 0
            y += 66 if a.narrow else 34
        return y + 20
    return title, desc, draw


# ---- Commands -----------------------------------------------------------------------------------

def command_map(f):
    title = f"{len(f['commands'])} commands, ten jobs"
    desc = " ".join(f"{name}: " + ", ".join(group) + "." for name, (_, group) in f["families"].items())
    colors = [TEAL, BLUE, PURPLE, AMBER, CORAL]

    def draw(a):
        y = a.heading(title, "You need none of them to use the HUD. Add --help to any command to read about it first.")

        def card(x, y, w, name, group, color, size, paint):
            cx, cy = x + 16, y + 62
            high = size + 17
            for item in group:
                pill = len(item) * size * .60 + 20
                if cx + pill > x + w - 12:
                    cx, cy = x + 16, cy + high + 7
                if paint:
                    a.box(cx, cy, pill, high, PANEL2, LINE, 9, sw=1)
                    a.add(f'<text x="{cx + pill / 2:g}" y="{cy + size + 5:g}" font-size="{size}" fill="{INK}" text-anchor="middle" '
                          f'font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" textLength="{len(item) * size * .60:.1f}">{item}</text>')
                cx += pill + 7
            return cy + high + 16 - y
        families = list(f["families"].items())
        columns, w, size, x0, gap = (1, 552, 20, 24, 14) if a.narrow else (3, 360, 16, 48, 12)
        feet = [y] * columns
        for i, (name, (_, group)) in enumerate(families):
            c = feet.index(min(feet))
            x, cy, color = x0 + c * (w + gap), feet[c], colors[i % 5]
            h = card(x, cy, w, name, group, color, size, False)
            a.box(x, cy, w, h)
            a.add(f'<rect x="{x}" y="{cy + 16}" width="6" height="30" rx="3" fill="{color}"/>')
            a.text(x + 20, cy + 39, name, 24 if a.narrow else 20, INK, 700)
            a.text(x + w - 18, cy + 39, len(group), 22 if a.narrow else 19, SOFT, 700, "end")
            card(x, cy, w, name, group, color, size, True)
            feet[c] += h + 14
        return max(feet) + 20
    return title, desc, draw


ART = {"how-it-works": how, "network-rules": rules, "app-suite": suite, "install-footprint": lifecycle,
       "day-of-checks": day, "hard-cases": accuracy, "commands": command_map}


def render():
    known = facts()
    for name, make in ART.items():
        title, desc, draw = make(known)
        yield f"{name}.svg", measured(name, title, desc, 1200, draw)
        yield f"{name}-narrow.svg", measured(f"{name}-n", title, desc, 600, draw)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    stale = []
    OUT.mkdir(parents=True, exist_ok=True)
    for name, text in render():
        path = OUT / name
        if args.check:
            if not path.is_file() or path.read_text(encoding="utf-8") != text:
                stale.append(name)
        else:
            path.write_text(text, encoding="utf-8", newline="\n")
    if stale:
        print("out of date: " + ", ".join(stale))
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
