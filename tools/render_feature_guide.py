"""Draw the pictures of newer features in assets/docs/features/.

    PYTHONPATH=. python tools/render_feature_guide.py          # write
    PYTHONPATH=. python tools/render_feature_guide.py --check  # compare

Each picture comes in two widths: 1200 for a desktop page and 600 for a phone.
What can be counted is read from its source: changes from CHANGELOG.md, systems
and log formats from docs/supported-systems.md, attack stages and limits from
the package. Anything made up to show a feature says so inside the picture.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from render_client_guide import (AMBER, BLUE, CORAL, FAINT, INK, LINE, MINT, PANEL2, PURPLE, ROOT, SOFT, TEAL,  # noqa: E402
                                 measured)

OUT = ROOT / "assets" / "docs" / "features"
GREY = "#7f97a3"
MADE_UP = "MADE-UP EXAMPLE"


def tag(a, y, words=MADE_UP):
    """A label no reader can miss: this picture shows an example, not a result."""
    x, size = (28, 18) if a.narrow else (48, 15)
    w = len(words) * size * .68 + 24
    a.box(x, y, w, size + 15, "#3a2a06", AMBER, 8)
    a.text(x + 12, y + size + 5, words, size, "#ffd98a", 750, spacing=".6")
    return y + size + 33


def mark(a, kind, x, y, size=26):
    """One state, told by shape as well as color."""
    c = size / 2
    color = {"works": TEAL, "partly": BLUE, "gap": AMBER, "silent": CORAL, "unknown": GREY, "off": GREY}[kind]
    filled = kind in ("works", "gap", "silent")
    a.add(f'<rect x="{x:g}" y="{y:g}" width="{size}" height="{size}" rx="7" fill="{color if filled else "#071922"}" '
          f'stroke="{color}" stroke-width="2.5"' + (' stroke-dasharray="4 3"' if kind == "unknown" else "") + "/>")
    if kind in ("works", "partly"):
        a.add(f'<path d="M{x + c * .5:g} {y + c * 1.05:g}l{c * .38:g} {c * .42:g}L{x + c * 1.5:g} {y + c * .6:g}" fill="none" '
              f'stroke="{"#04131c" if filled else color}" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>')
    elif kind == "off":
        a.add(f'<path d="M{x + c * .55:g} {y + c:g}h{c * .9:g}" stroke="{color}" stroke-width="3" stroke-linecap="round"/>')
    else:
        a.text(x + c, y + size * .77, {"gap": "!", "silent": "×", "unknown": "?"}[kind], round(size * .76),
               "#04131c" if filled else INK, 800, "middle")


def key(a, y, kinds):
    size, x = (20, 28) if a.narrow else (16, 48)
    left = x
    for kind, words in kinds:
        w = 38 + len(words) * size * .56 + 22
        if left + w > a.width - 20 and left > x:
            left, y = x, y + 38
        mark(a, kind, left, y, 24)
        a.text(left + 33, y + 18, words, size, SOFT, 600)
        left += w
    return y + 44


# ---- What changed, by day -----------------------------------------------------------------------

KINDS = (("Added", TEAL), ("Changed", BLUE), ("Fixed", AMBER), ("Security", CORAL), ("Docs and tests", PURPLE))


def changed_days(text):
    """[(day with its year, merges, {kind: entries}, first thing added)] as the changelog lists them, newest first."""
    out, kind = [], None
    for line in text.split("## Earlier work")[0].splitlines():
        if found := re.match(r"## (\w+ \d+, \d{4}) · .* · (\d+) merges$", line):
            out.append((found[1], int(found[2]), {name: 0 for name, _ in KINDS}, []))
            kind = None
        elif line.startswith("### "):
            kind = line[4:]
        elif line.startswith("<details>"):
            kind = None
        elif kind and line.startswith("- **"):
            out[-1][2][kind] += 1
            if kind == "Added":
                out[-1][3].append(re.match(r"- \*\*(.+?)\*\*", line)[1].strip(" ,.").replace("`", ""))
    return out


def headline(firsts):
    """The first two things added that day, as one line. A day can add nothing."""
    if not firsts:
        return "Nothing new to use, only improvements."
    return firsts[0] + "".join("; " + words[0].lower() + words[1:] for words in firsts[1:2])


def changes(_):
    days = changed_days((ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
    merges, total = sum(day[1] for day in days), sum(sum(day[2].values()) for day in days)
    title = f"{merges} changes in {len(days)} days"
    desc = (f"From the changelog, December 22, 2026 to {days[0][0]}: {merges} merged changes, told as {total} entries. " + " ".join(
        f"{name}: {count} merged; " + ", ".join(f"{n} {kind.lower()}" for kind, n in kinds.items() if n) + "." for name, count, kinds, _ in days))

    def draw(a):
        y = a.heading(title, f"December 22, 2026 to {days[0][0]}. One square is one changelog entry. An entry can cover several merged changes.")
        size, x = (20, 28) if a.narrow else (16, 48)
        left = x
        for name, color in KINDS:
            words = f"{name} {sum(day[2][name] for day in days)}"
            w = 26 + len(words) * size * .57 + 22
            if left + w > a.width - 20:
                left, y = x, y + 34
            a.add(f'<rect x="{left:g}" y="{y}" width="18" height="18" rx="5" fill="{color}"/>')
            a.text(left + 26, y + 15, words, size, INK, 600)
            left += w
        y += 48
        for name, count, kinds, firsts in days:
            a.add(f'<path d="M{x} {y - 8:g}H{a.width - x}" stroke="{LINE}" stroke-width="1"/>')
            a.text(x, y + 20, name.split(",")[0], 22 if a.narrow else 18, INK, 700)
            if a.narrow:
                a.text(a.width - x, y + 20, f"{count} merged", 20, SOFT, 600, "end")
                px, py = x, y + 34
            else:
                a.text(x + 128, y + 20, f"{count} merged", 16, SOFT, 600)
                px, py = 290, y + 4
            left, right = px, a.width - x if a.narrow else 760
            for kind, color in KINDS:
                for _ in range(kinds[kind]):
                    if px + 17 > right:
                        px, py = left, py + 21
                    a.add(f'<rect x="{px:g}" y="{py:g}" width="17" height="17" rx="4.5" fill="{color}"/>')
                    px += 21
                px += 6 if kinds[kind] else 0
            if a.narrow:
                end = a.para(x, py + 44, headline(firsts), 19, 540)
                y = end + 2
            else:
                end = a.para(780, y + 18, headline(firsts), 15.5, 385)
                y = max(end + 4, py + 44)
        return y + 14
    return title, desc, draw


# ---- Which systems and logs can be read ---------------------------------------------------------

STATES = (("works", "Works"), ("partly", "Works, with a limit"), ("gap", "Not read, and says so"),
          ("silent", "Not read, and does not say so"), ("unknown", "Not known"))
LOGS = {"nginx and Apache": "nginx and Apache, usual formats", "Apache": "Apache vhost_combined", "Caddy JSON": "Caddy JSON",
        "nginx as JSON, with": "nginx JSON, standard names", "nginx as JSON with": "nginx JSON, your own names",
        "Traefik JSON": "Traefik JSON", "Traefik in": "Traefik in its CLF format", "HAProxy with": "HAProxy, HTTP log",
        "HAProxy's": "HAProxy, default and TCP logs", "IIS W3C without": "IIS without its field list", "IIS W3C": "IIS W3C",
        "Caddy or Traefik": "Caddy or Traefik JSON, no method", "Any other": "Any other web log",
        "Classic syslog": "Syslog and the systemd journal", "RFC 5424": "RFC 5424 and BusyBox syslog", "Dropbear": "Dropbear SSH",
        "OpenWrt": "OpenWrt logread", "TinySSH": "FTP, telnet, xrdp and others", "Another login": "A login service not listed"}
CHECKS = {"packages": "Package sources", "trust": "Trusted certificates", "vulns check": "Waiting updates",
          "binaries": "Packaged programs", "ancestry": "Shells from services", "packages inventory": "Package list as a file"}


def state(cell):
    """One table cell of docs/supported-systems.md as a state."""
    words = re.sub(r"\s*\((?:\[[^\]]*\]\([^)]*\)(?:, )?)+\)", "", cell).replace("**", "").strip()
    if words.startswith("Works"):
        return "partly" if re.search(r"except|; |, but |No \w+ server was run", words) else "works"
    for start, kind in (("Lists what waits, cannot tell", "partly"), ("Reports a gap", "gap"), ("Not named.", "silent"),
                        ("Not tested", "unknown"), ("Passed in a container, no kept test", "unknown"),
                        ("A stock image gives no finding", "unknown")):
        if words.startswith(start):
            return kind
    raise SystemExit(f"Cannot place this cell of docs/supported-systems.md: {cell}")


def tables():
    text = (ROOT / "docs/supported-systems.md").read_text(encoding="utf-8")

    def rows(heading):
        body = text.split(f"\n## {heading}\n")[1].split("\n## ")[0]
        found = [[cell.strip() for cell in re.split(r"(?<!\\)\|", line)[1:-1]] for line in body.splitlines() if line.startswith("|")]
        return found[0], found[2:]

    def named(row):
        plain = row[0].replace("`", "")
        for start, words in LOGS.items():
            if plain.startswith(start):
                return words, state(row[1])
        raise SystemExit(f"Add a short name for: {row[0]}")
    web, login = ([named(row) for row in rows(name)[1]] for name in ("Web server logs", "Login logs"))
    head, body = rows("Linux distributions")
    grid = []
    for row in body:
        name = re.findall(r"`([^`]+)`", row[0])[0]
        grid.append((CHECKS[name], name, [state(cell) for cell in row[1:]]))
    return web, login, [cell.replace("Debian, Ubuntu", "Debian Ubuntu") for cell in head[1:]], grid


def systems(_):
    web, login, families, grid = tables()
    names = dict(STATES)
    title = "What can be read, and what cannot"
    desc = ("From docs/supported-systems.md. Web server logs: " + "; ".join(f"{n}, {names[s].lower()}" for n, s in web)
            + ". Login logs: " + "; ".join(f"{n}, {names[s].lower()}" for n, s in login) + ". Linux checks: " + " ".join(
                f"{n}: " + ", ".join(f"{f} {names[s].lower()}" for f, s in zip(families, cells, strict=True)) + "." for n, _, cells in grid))

    def draw(a):
        y = a.heading(title, "Tested with made-up logs and in containers, not on a person's own machine.")
        y = key(a, y, STATES) + 8

        def listing(x, y, w, name, items, size):
            row = 42 if a.narrow else 35
            h = 62 + row * len(items)
            a.box(x, y, w, h)
            a.text(x + 20, y + 38, name, size + 5, INK, 700)
            for i, (words, kind) in enumerate(items):
                mark(a, kind, x + 18, y + 56 + row * i, 26 if a.narrow else 23)
                a.text(x + 58, y + 56 + row * i + (20 if a.narrow else 17), words, size, SOFT)
            return h
        if a.narrow:
            y += listing(24, y, 552, "Web server logs", web, 20) + 14
            y += listing(24, y, 552, "Login logs", login, 20) + 14
            h = 118 + 92 * len(grid)
            a.box(24, y, 552, h)
            a.text(44, y + 40, "Linux checks", 25, INK, 700)
            for c, family in enumerate(families):
                for i, word in enumerate(a.lines(family.replace(" Leap 15.6", ""), 18, 92)):
                    a.text(90 + c * 104, y + 72 + 21 * i, word, 18, FAINT, 600, "middle")
            for r, (words, _, cells) in enumerate(grid):
                ry = y + 116 + 92 * r
                a.add(f'<path d="M44 {ry - 4}H556" stroke="{LINE}"/>')
                a.text(44, ry + 24, words, 20, INK, 600)
                for c, kind in enumerate(cells):
                    mark(a, kind, 75 + c * 104, ry + 40, 30)
            return y + h + 26
        left = 48 + 358
        h1 = listing(48, y, 340, "Web server logs", web, 16)
        listing(left, y, 340, "Login logs", login, 16)
        h2 = 62 + 35 * len(login)
        note = y + h2 + 14
        a.box(left, note, 340, h1 - h2 - 14, PANEL2, AMBER)
        a.para(left + 20, note + 34, "A quiet result is only good news if the log was read. That is why a log that cannot be read is reported, "
               "and why the one case that is not reported is marked with a cross.", 18, 306)
        gx, gw = 764, 388
        a.box(gx, y, gw, h1)
        a.text(gx + 20, y + 38, "Linux checks", 21, INK, 700)
        for c, family in enumerate(families):
            for i, word in enumerate(family.replace(" Leap 15.6", "").split()):
                a.text(gx + 47 + c * 73, y + 68 + 18 * i, word, 14.5, FAINT, 600, "middle")
        step = (h1 - 108) / len(grid)
        for r, (words, _, cells) in enumerate(grid):
            ry = y + 104 + step * r
            a.add(f'<path d="M{gx + 20} {ry - 4:g}H{gx + gw - 20}" stroke="{LINE}"/>')
            a.text(gx + 20, ry + 17, words, 16, INK, 600)
            for c, kind in enumerate(cells):
                mark(a, kind, gx + 35 + c * 73, ry + 26, 25)
        return y + h1 + 34
    return title, desc, draw


# ---- One attacker, many addresses ---------------------------------------------------------------

SENDERS, DOORS = 30, 120          # the example in the picture; tests/test_feature_guide.py runs it through the detector


def limits():
    from megalodon import threat_detector as detector
    from megalodon.config import DetectionSettings
    core, more = DetectionSettings(), detector.ThreatDetectionSettings()
    return dict(scan=core.port_scan_distinct_ports, scan_s=core.port_scan_window_seconds, syn=core.syn_flood_threshold,
                syn_s=core.syn_flood_window_seconds, tries=more.brute_force_attempts, tries_s=more.brute_force_window_seconds,
                doors=more.shared_scan_distinct_ports, senders=detector.SHARED_SCAN_SOURCES,
                doors_s=detector.SHARED_SCAN_US // 1_000_000, networks=more.distributed_brute_force_networks,
                flood=more.distributed_syn_flood_requests, flooders=detector.FLOOD_SOURCES, flood_s=detector.FLOOD_SECONDS)


def shared(_):
    n = limits()
    each = DOORS // SENDERS
    if not (each < n["scan"] <= DOORS and SENDERS >= n["senders"] and DOORS > n["doors"]):
        raise SystemExit("The example no longer fits the limits.")
    title = "When one attacker uses many addresses"
    rows = (("Trying doors", "PORT_SCAN", f"{n['scan']} doors in {n['scan_s']} seconds",
             "SHARED_PORT_SCAN", f"{n['doors']} closed doors in {n['doors_s'] // 60} minutes, from {n['senders']} addresses or more"),
            ("Guessing passwords", "BRUTE_FORCE", f"{n['tries']} tries in {n['tries_s']} seconds",
             "DISTRIBUTED_BRUTE_FORCE", f"{n['networks']} networks at one sign-in in 10 minutes"),
            ("Flooding", "SYN_FLOOD", f"{n['syn']} requests in {n['syn_s']} seconds",
             "DISTRIBUTED_SYN_FLOOD", f"{n['flood']:,} mostly unfinished requests in {n['flood_s']} seconds, from {n['flooders']} addresses or more"))
    desc = (f"A made-up example. One address that tries {DOORS} doors on a computer is reported by PORT_SCAN. When {SENDERS} addresses try "
            f"{each} doors each, PORT_SCAN sees too little from any of them and stays quiet. SHARED_PORT_SCAN counts at the computer under attack, "
            f"sees {DOORS} doors, and reports it. " + " ".join(f"{a}: {b} at {c}; {d} at {e}." for a, b, c, d, e in rows))

    def scene(a, x, y, w, many):
        size = 20 if a.narrow else 17
        h = 462 if a.narrow else 402
        a.box(x, y, w, h)
        a.text(x + 24, y + 40, f"{SENDERS} addresses, {each} doors each" if many else f"One address, {DOORS} doors in seconds", size + 5, INK, 700)
        top = y + 68
        if many:
            for i in range(SENDERS):
                a.add(f'<circle cx="{x + 40 + i % 6 * 24}" cy="{top + 32 + i // 6 * 24}" r="8" fill="{CORAL}"/>')
        else:
            a.add(f'<circle cx="{x + 94}" cy="{top + 80}" r="26" fill="{CORAL}"/>')
        a.arrow(x + 190, top + 80, x + 262, top + 80, SOFT)
        gx = x + 290
        for i in range(DOORS):
            a.add(f'<rect x="{gx + i % 12 * 17}" y="{top + i // 12 * 17}" width="12" height="12" rx="2.5" fill="#25586a"/>')
        a.text(gx + 99, top + 192, "one computer's doors", size - 2, FAINT, 500, "middle")
        cy = top + 212
        single = (("works" if not many else "off"), "Counts each sender", f"PORT_SCAN: {each if many else DOORS} doors from {'each' if many else 'one'}, limit {n['scan']}. "
                  + ("Quiet." if many else "Reports it."))
        host = (("works" if many else "off"), "Counts at the computer attacked", (f"SHARED_PORT_SCAN: {DOORS} doors, {SENDERS} senders. Reports it."
                if many else f"SHARED_PORT_SCAN needs {n['senders']} senders. Quiet."))
        for kind, name, words in (single, host):
            mark(a, kind, x + 24, cy, 26)
            a.text(x + 62, cy + 14, name, size, INK, 650)
            end = a.para(x + 62, cy + 14 + size * 1.35, words, size - 1, w - 80)
            cy = max(cy + 58, end + 4)
        return h

    def draw(a):
        y = tag(a, a.heading(title, "A rule that counts one sender at a time can be fooled by sharing the work. So some rules count at the computer under attack."))
        if a.narrow:
            y += scene(a, 24, y, 552, False) + 14
            y += scene(a, 24, y, 552, True) + 22
            a.text(28, y + 24, "Reported from these limits up", 25, INK, 700)
            y += 48
            for name, _one, first, _many, second in rows:
                a.text(28, y + 22, name, 22, MINT, 700)
                y = a.para(28, y + 52, f"One sender: {first}.", 20, 540)
                y = a.para(28, y + 2, f"Together: {second}.", 20, 540) + 12
        else:
            h = scene(a, 48, y, 545, False)
            scene(a, 607, y, 545, True)
            y += h + 40
            a.text(48, y, "Reported from these limits up", 20, INK, 700)
            a.text(300 + 48, y, "One sender", 16, FAINT, 650)
            a.text(690, y, "Many senders together", 16, FAINT, 650)
            y += 14
            for name, one, first, many, second in rows:
                a.add(f'<path d="M48 {y}H1152" stroke="{LINE}"/>')
                a.text(48, y + 28, name, 17, INK, 600)
                a.text(348, y + 25, one, 14.5, MINT, 650)
                a.text(348, y + 47, first, 16, SOFT)
                a.text(690, y + 25, many, 14.5, MINT, 650)
                end = a.para(690, y + 47, second, 16, 470)
                y = end + 4
            y += 20
        size = 20 if a.narrow else 16
        return a.para(28 if a.narrow else 48, y + 10, "Work spread more thinly than this is not seen by these rules. A shared finding names no sender, because "
                      "senders can be forged, so nobody is blocked by it.", size, a.width - 80) + 14
    return title, desc, draw


# ---- Attack stages ------------------------------------------------------------------------------

EXAMPLE_ON = {"network", "auth", "logins", "process_review", "ancestry", "persistence", "binaries", "credentials", "rootkit"}
EXAMPLE_UNKNOWN = {"web", "listeners", "logwatch"}


def stages(_):
    from megalodon import attack_stage, defense_status
    rows = []
    for stage in attack_stage.STAGES:
        seen = [("works" if name in EXAMPLE_ON else "unknown" if name in EXAMPLE_UNKNOWN else "off", re.sub(r"^the ", "", words))
                for name, _, _, words, shows, _ in attack_stage.WATCHERS if stage in shows]
        seen += [("off", re.sub(r" \(.*\)$", "", words)) for _, words, shows, _, _ in defense_status.OPTIONS if stage in shows]
        rows.append((stage.capitalize(), attack_stage.WORDS[stage], len(attack_stage.PLACED[stage].split()), seen))
    names = {"works": "watched", "off": "not watched", "unknown": "not known"}
    title = "Seven stages, and who is watching"
    desc = ("A made-up computer, as megalodon defense status would describe it. " + " ".join(
        f"{name}, {count} kinds of finding: " + "; ".join(f"{words} {names[kind]}" for kind, words in seen) + "." for name, _, count, seen in rows))

    def draw(a):
        y = tag(a, a.heading(title, "An attack often moves down this list. No finding at a stage means little if nothing was watching it."))
        y = key(a, y, (("works", "Watched"), ("off", "Not watched"), ("unknown", "Not known"))) + 4
        size, x = (20, 24) if a.narrow else (16, 48)
        for i, (name, _, count, seen) in enumerate(rows):
            left, start = (x + 20, 74) if a.narrow else (330, 20)
            right = a.width - x - 14
            spots, cx, cy = [], left, start
            for kind, words in seen:
                w = 40 + len(words) * size * .53 + 12
                if cx + w > right and cx > left:
                    cx, cy = left, cy + size + 22
                spots.append((kind, words, cx, cy))
                cx += w + 6
            h = max(cy + size + 28, 78)
            a.box(x, y, a.width - 2 * x, h)
            a.add(f'<circle cx="{x + 38}" cy="{y + 39}" r="19" fill="{TEAL}" fill-opacity=".18" stroke="{TEAL}" stroke-width="1.5"/>')
            a.text(x + 38, y + 46, i + 1, 20, INK, 700, "middle")
            a.text(x + 72, y + (46 if a.narrow else 36), name, size + 5, INK, 700)
            if a.narrow:
                a.text(right, y + 46, f"{count} findings", 19, FAINT, 600, "end")
            else:
                a.text(x + 72, y + 59, f"{count} kinds of finding", 15, FAINT, 500)
            for kind, words, cx, cy in spots:
                mark(a, kind, cx, y + cy, 24)
                a.text(cx + 33, y + cy + 18, words, size, INK if kind == "works" else SOFT)
            y += h + 10
        return a.para(x + 4, y + 26, "See your own computer with megalodon defense status. It changes nothing.", size, a.width - 2 * x) + 12
    return title, desc, draw


# ---- Three step-by-step pictures ----------------------------------------------------------------

def steps(a, y, cards, ordered=True):
    """Numbered cards in reading order: (color, name, words, badge, badge color)."""
    if a.narrow:
        for i, (color, name, words, badge, paint) in enumerate(cards):
            rows = a.lines(words, 20, 440)
            h = 62 + 27.2 * len(rows) + (46 if badge else 8)
            a.box(24, y, 552, h, stroke=color)
            a.add(f'<circle cx="64" cy="{y + 40:g}" r="22" fill="{color}" fill-opacity=".2" stroke="{color}" stroke-width="1.5"/>')
            a.text(64, y + 48, i + 1, 23, INK, 700, "middle")
            a.text(104, y + 42, name, 24, INK, 700)
            end = a.para(104, y + 74, words, 20, 440)
            if badge:
                a.text(104, end + 8, badge, 20, paint, 700)
            y += h
            if i < len(cards) - 1 and ordered:
                a.arrow(300, y + 4, 300, y + 24)
                y += 30
            elif not ordered:
                y += 14
        return y + 20
    gap = 34
    w = (1104 - gap * (len(cards) - 1)) / len(cards)
    h = max(92 + 23.2 * len(a.lines(words, 17, w - 36)) + 40 for _, _, words, _, _ in cards)
    for i, (color, name, words, badge, paint) in enumerate(cards):
        x = 48 + i * (w + gap)
        a.box(x, y, w, h, stroke=color)
        a.add(f'<circle cx="{x + 36:g}" cy="{y + 38:g}" r="19" fill="{color}" fill-opacity=".2" stroke="{color}" stroke-width="1.5"/>')
        a.text(x + 36, y + 45, i + 1, 20, INK, 700, "middle")
        a.text(x + 66, y + 45, name, 20, INK, 700)
        a.para(x + 18, y + 88, words, 17, w - 36)
        if badge:
            a.text(x + 18, y + h - 18, badge, 16, paint, 700)
        if i < len(cards) - 1 and ordered:
            a.arrow(x + w + 5, y + 38, x + w + gap - 5, y + 38)
    return y + h + 26


def notes(a, y, cards):
    if a.narrow:
        for color, name, words in cards:
            h = 62 + 27.2 * len(a.lines(words, 20, 510))
            a.box(24, y, 552, h, PANEL2, color)
            a.text(46, y + 38, name, 22, INK, 700)
            a.para(46, y + 68, words, 20, 510)
            y += h + 14
        return y + 14
    w = (1104 - 18 * (len(cards) - 1)) / len(cards)
    h = max(62 + 23.2 * len(a.lines(words, 17, w - 40)) for _, _, words in cards)
    for i, (color, name, words) in enumerate(cards):
        x = 48 + i * (w + 18)
        a.box(x, y, w, h, PANEL2, color)
        a.text(x + 20, y + 35, name, 18, INK, 700)
        a.para(x + 20, y + 63, words, 17, w - 40)
    return y + h + 34


def flow(title, sub, cards, after, ordered=True):
    desc = " ".join(f"{i}. {name}: {words}" + (f" ({badge})" if badge else "") for i, (_, name, words, badge, _) in enumerate(cards, 1))
    desc += " " + " ".join(f"{name}: {words}" for _, name, words in after)

    def draw(a):
        y = a.heading(title, sub)
        return notes(a, steps(a, y, cards, ordered), after)
    return title, desc, draw


def trail(_):
    from megalodon import trap_trail
    if tuple(trap_trail.STAGES) != ("opened", "replayed", "followed", "forged"):
        raise SystemExit("Update the trap trail picture.")
    quiet, loud = "Counted, no alert", "HIGH finding"
    return flow("A trail that shows the page was read",
                "Four things can happen on the made-up pages you add to your site. Opening the first page is not enough for an alert.", [
        (BLUE, "Opened", "The first page was asked for. A stray link or an ordinary scanner can do that.", quiet, SOFT),
        (BLUE, "Replayed", "The made-up token came back exactly as the page gave it.", quiet, SOFT),
        (CORAL, "Followed", "The second address was asked for. Only the first page gives it.", loud, "#ff9d8a"),
        (CORAL, "Forged", "The token came back changed, signed again or with its signature removed.", loud, "#ff9d8a")], [
        (TEAL, "Your web log shows", "Opened and followed. Replayed and forged need your site's own code to print a record."),
        (AMBER, "It does not say who", "A tool or a curious person can follow it. Many people can share one address."),
        (PURPLE, "It only tells you", "Nobody is blocked and nothing is sent back. No real site has carried a trail yet.")], ordered=False)


def restore(_):
    return flow("Getting a file back from a backup",
                "MEGALODON writes to a new folder. The file your computer is using is never replaced for you.", [
        (TEAL, "Plan", "Name the files you want. It lists each one in the backup and gives the plan a fingerprint.", "Nothing is copied", SOFT),
        (AMBER, "Approve", "Read the list, then give that exact fingerprint back. A changed plan or backup is refused.", "You decide", "#ffd98a"),
        (TEAL, "Restore", "The files are copied to a new private folder, and each copy is read back and checked.", "New folder only", SOFT),
        (AMBER, "Put back", "Compare with the file in use. The backup is older. Copy it into place yourself if it is right.", "You decide", "#ffd98a"),
        (TEAL, "Verify", "It compares the files on the computer with the plan and says which match.", "Reads only", SOFT)], [
        (BLUE, "Needed first", "Backup records that verify now: the receipt, a separate restore test and your own approval. They last seven days at most."),
        (CORAL, "Held on purpose", "Restoring over files in use. A backup that works is not advice to go back to it."),
        (PURPLE, "Not proven yet", "Tested with made-up files. No restore from a real person's backup has been recorded.")])


def siem(_):
    return flow("Taking findings to another tool",
                "A SIEM is a program that collects security records from many computers. MEGALODON writes a file. You load it.", [
        (TEAL, "Findings", "Already stored in the private database on this computer.", None, SOFT),
        (TEAL, "Export", "megalodon siem export writes one new file, in the ECS or the OCSF format.", "Nothing is sent", MINT),
        (AMBER, "Your file", "Only you can read it. It holds addresses, inside ones too. Packet contents are never in it.", "Keep it private", "#ffd98a"),
        (BLUE, "Your SIEM", "You load the file with that program's own import.", "Your step", SOFT)], [
        (BLUE, "What was left out is counted", "Older than the limit, bundled sample records, no record of the import, or damaged."),
        (TEAL, "ECS was read by another program", "20 made-up findings loaded into Elasticsearch 9.2.3 in a container. All were accepted."),
        (AMBER, "OCSF was only checked on paper", "Each record matches the published definitions. No other program has read one yet.")])


def theft(_):
    from megalodon import credential_upload as upload
    minutes = upload.WINDOW_SECONDS // 60
    return flow("When a program reads your passwords, then sends data out",
                "Two watches each see half. Together they raise one alert, named CREDENTIAL_THEN_UPLOAD.", [
        (BLUE, "Reads", "A program opens a file where passwords or sign-ins are kept, and it is not one that normally does.", "Seen by the credential watch", SOFT),
        (BLUE, "Connects", f"The same program has a connection to a public address then, or within {minutes} minutes.", "Seen by the egress watch", SOFT),
        (CORAL, "One alert", "It names the program, the file it read and the address it reached. What was sent is not known.", "HIGH or CRITICAL", "#ff9d8a"),
        (AMBER, "You decide", "Nothing is paused or blocked. Change the passwords from another computer if it was not you.", "It only tells you", "#ffd98a")], [
        (TEAL, "Both watches must run", "If one is off, nothing can be joined, and that is said. It is never shown as nothing found."),
        (AMBER, "What it misses", "One program that reads while another sends, and hostile code inside your browser."),
        (PURPLE, "Not proven yet", "Tested on 25 made-up cases, three of them thefts it is known to miss. No real theft has been recorded.")])


def fronts(_):
    from megalodon import ways_in
    if set(ways_in.FRONT) != {"blocked", "allowed", "some", "no_firewall", "not_known"}:
        raise SystemExit("Update the firewall picture.")
    return flow("Is a firewall in front of an open port?",
                "The check reads this computer's own rules and gives one of five answers. It changes none of them.", [
        (TEAL, "Blocked", "Every way through the rules ends in a refusal.", "blocked", MINT),
        (BLUE, "Some", "Only some addresses get in, or only one network card. It lists them.", "some", SOFT),
        (CORAL, "Allowed", "The firewall lets your network reach it.", "allowed", "#ff9d8a"),
        (CORAL, "No firewall", "No rule here could stop anything on the way in.", "no_firewall", "#ff9d8a"),
        (AMBER, "Not known", "The rules could not be read, or were too complicated. It says why.", "not_known", "#ffd98a")], [
        (CORAL, "Docker goes around ufw", "ufw status can say deny while a published port is open. The check follows Docker's own path and answers allowed."),
        (BLUE, "Your network, not the internet", "Your home router has rules of its own. They cannot be seen from this computer."),
        (PURPLE, "How it was tested", "25 set-ups on real firewalls in a small virtual machine. That is not a measure of your computer.")], ordered=False)


ART = {"what-changed": changes, "systems-and-logs": systems, "shared-attack": shared, "attack-stages": stages,
       "trap-trail": trail, "file-restore": restore, "siem-export": siem, "password-theft": theft,
       "firewall-answers": fronts}


def render():
    for name, make in ART.items():
        title, desc, draw = make(None)
        yield f"{name}.svg", measured(f"f-{name}", title, desc, 1200, draw)
        yield f"{name}-narrow.svg", measured(f"f-{name}-n", title, desc, 600, draw)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare, and write nothing")
    args = parser.parse_args(argv)
    stale = []
    if not args.check:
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
