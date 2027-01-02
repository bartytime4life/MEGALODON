"""Capture the current workspace pages for the public guides from synthetic records.

Run every step as an ordinary Linux user, from inside a new, empty HOME. The
default database path is relative to the working directory, so running from a
checkout could open a real store. ``seed`` refuses to start anywhere else:

    export PYTHONPATH=$PWD HOME=$(mktemp -d) && cd "$HOME"
    python "$PYTHONPATH/tools/capture_workspace.py" seed
    python -m megalodon hud --port 18797 --no-auto-companions
    python "$PYTHONPATH/tools/capture_workspace.py" shoot OUTPUT
    python "$PYTHONPATH/tools/capture_workspace.py" panels OUTPUT

``seed`` writes one day of synthetic metadata through the real detector and
managed store, then builds a report with the real report service. ``shoot``
opens the running dashboard on loopback and refuses every write and every
request that leaves it. Two replies are synthetic, because a real one would need
a packet capture: the live connection map, and the capture, background, timeline
and summary fields of the operations status. Addresses are documentation or
private ranges. ``panels`` saves four single panels at two widths, each with a
"made-up data" strip added to the picture: a guardian request, the exposure
rank and the map from the network to root, whose replies are synthetic, and a
lookup, which the dashboard really answers from the seeded store. This is
documentation tooling. It is not an acceptance test.
"""
import argparse
import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import pwd
import random
import sys
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

PORT = 18797
ORIGIN = f"http://127.0.0.1:{PORT}"
SEED = 20261222
# Workspace tab, and the panel to bring to the top of the page (None: the page's own top).
GALLERY = (("findings", "#fw-queue-title"), ("reports", "#reports-document"), ("intel", None))
LAPTOP, DESKTOP, PRINTER = "192.168.1.20", "192.168.1.31", "192.168.1.44"
# (peer, port, protocol, sensor label): documentation ranges only.
PEERS = (("203.0.113.8", 443, "TCP", "tls"), ("203.0.113.40", 443, "TCP", "tls"),
         ("198.51.100.20", 443, "TCP", "tls"), ("198.51.100.77", 80, "TCP", "http"),
         ("192.0.2.53", 53, "UDP", "dns"), ("203.0.113.90", 443, "UDP", "quic"))
# Places are invented for these documentation addresses; no database names them.
PLACES = (("203.0.113.8", 443, "TCP", "London", "GB", 51.5, -0.1, 412, 388_120),
          ("203.0.113.40", 443, "TCP", "São Paulo", "BR", -23.5, -46.6, 96, 71_400),
          ("198.51.100.20", 443, "TCP", "Seattle", "US", 47.6, -122.3, 655, 702_330),
          ("198.51.100.77", 80, "TCP", "Toronto", "CA", 43.7, -79.4, 48, 21_090),
          ("203.0.113.90", 443, "UDP", "Frankfurt", "DE", 50.1, 8.7, 301, 268_800),
          ("192.0.2.53", 53, "UDP", "Ashburn", "US", 39.0, -77.5, 64, 9_216))


def stamp(value):
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def private_home():
    home = Path(os.environ.get("HOME", ""))
    if os.geteuid() == 0 or not home.is_absolute():
        raise SystemExit("Run as an ordinary user with a disposable HOME.")
    home = home.resolve()
    if home == Path(pwd.getpwuid(os.geteuid()).pw_dir).resolve():
        raise SystemExit("HOME is this account's real home. Use a new, disposable one.")
    if Path.cwd().resolve() != home:
        raise SystemExit("Change into the disposable HOME first: the default database path is relative.")
    return home


def seed():
    from megalodon.config import Settings
    from megalodon.evidence_storage import EvidenceStorage, GIB
    from megalodon.models import PacketEvent
    from megalodon.reporting import ReportService
    from megalodon.service import MegalodonService

    home = private_home()
    if any(home.iterdir()):
        raise SystemExit("This HOME is not empty. Use a new, disposable one.")
    chance = random.Random(SEED)
    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=23, minutes=30)
    settings = Settings(db_path=home / "data/megalodon.db")
    evidence = EvidenceStorage(settings, home=home)
    evidence.apply(evidence.preview(dict(profile="home", retention_days=14, cap_bytes=20 * GIB))["preview_id"])

    events = []
    for minute in range(0, 23 * 60 + 20, 4):
        at = start + timedelta(minutes=minute, seconds=chance.randrange(200))
        busy = 3 if 9 <= at.hour <= 23 else 1
        for _ in range(busy):
            peer, port, protocol, _label = chance.choice(PEERS)
            source, local = chance.choice((LAPTOP, DESKTOP)), chance.randrange(40000, 60000)
            flags = {"ACK", "PSH"} if protocol == "TCP" else ()
            events.append(PacketEvent(at, source, peer, protocol, local, port, flags,
                                      byte_count=chance.randrange(80, 900)))
            events.append(PacketEvent(at + timedelta(milliseconds=40), peer, source, protocol, port, local, flags,
                                      byte_count=chance.randrange(400, 1400)))
    # One host tries thirty ports on another in six seconds: the reviewed finding.
    scan = now - timedelta(minutes=18)
    events += [PacketEvent(scan + timedelta(milliseconds=200 * n), PRINTER, DESKTOP, "TCP", 41000 + n, 20 + n,
                           {"SYN"}, byte_count=60) for n in range(30)]
    events.sort(key=lambda event: event.observed_at)
    writer = evidence.packet_writer()
    run = writer.start_ingestion_run("jsonl")
    service = MegalodonService(settings, writer)
    found = [item.rule_id for event in events for item in service.process(event, run_id=run)]
    writer.finish_ingestion_run(run, "source_exhausted")
    writer.close()

    flows = []
    for index in range(180):
        peer, port, protocol, label = chance.choice(PEERS)
        # Zeek stops six hours early, so the report has one real gap to show.
        zeek = index % 2
        first = start + timedelta(minutes=chance.randrange(17 * 60 if zeek else 23 * 60))
        last = first + timedelta(seconds=chance.randrange(5, 240))
        flows.append(dict(observed_at=stamp(last), source="zeek-conn" if zeek else "suricata-eve", data=dict(
            source_id=f"synthetic{index}", first_seen=stamp(first), last_seen=stamp(last),
            src_ip=chance.choice((LAPTOP, DESKTOP)), dst_ip=peer, src_port=chance.randrange(40000, 60000),
            dst_port=port, protocol=protocol, app_proto=label, interface="synthetic0", byte_basis="ip_bytes",
            completed=True, sent_packets=chance.randrange(4, 60), received_packets=chance.randrange(4, 90),
            sent_bytes=chance.randrange(600, 40_000), received_bytes=chance.randrange(2_000, 900_000))))
    flows.sort(key=lambda row: row["observed_at"])
    evidence.append_records("flows", flows)
    evidence.append_records("findings", [dict(observed_at=stamp(now - timedelta(minutes=minutes)), source="suricata-eve",
        data=dict(signature=name, severity=level, src_ip=source, dst_ip=peer, protocol="TCP", dst_port=port))
        for minutes, name, level, source, peer, port in (
            (52, "Synthetic: outdated TLS version offered", "low", LAPTOP, "198.51.100.77", 443),
            (171, "Synthetic: plain HTTP file download", "medium", DESKTOP, "198.51.100.77", 80))])
    evidence.append_records("resources", [dict(observed_at=stamp(start + timedelta(minutes=10 * n)),
        source="synthetic-host", data=dict(system=dict(cpu_percent=round(12 + 9 * chance.random(), 1)),
        suite=dict(cpu_percent=round(1 + chance.random(), 1), memory_percent=2.1))) for n in range(140)])

    reports = ReportService(evidence)
    reports.configure(dict(enabled=False, time="09:00", frequency="daily", weekday=0))
    reports.create(dict(start=stamp(now - timedelta(days=1)), end=stamp(datetime.now(timezone.utc))))
    reports.worker.join(60)
    state = reports.job["state"]
    reports.close()
    evidence.close()
    if state != "ready":
        raise SystemExit("The synthetic report did not finish.")
    print(json.dumps(dict(status="SYNTHETIC_WORKSPACE_READY", events=len(events), flows=len(flows),
                          rules=sorted(set(found)))))


def live_map():
    """A reply in the live-connections schema, so the map can be drawn without a capture."""
    now = datetime.now(timezone.utc)
    at = stamp(now)

    def place(label, country, latitude, longitude):
        return dict(latitude=latitude, longitude=longitude, label=label, country=country,
                    accuracy_radius_km=None, source="Synthetic location", approximate=True)

    anchor = place("Denver", "US", 39.7, -105.0)
    rows = []
    for index, (ip, port, protocol, label, country, lat, lon, packets, size) in enumerate(PLACES):
        rows.append(dict(id=f"{index + 1:020x}", protocol=protocol,
            a=dict(ip=LAPTOP if index % 2 else DESKTOP, port=49152 + index, local=True, location=anchor,
                   location_role="local_exit_anchor"),
            b=dict(ip=ip, port=port, local=False, location=place(label, country, lat, lon),
                   location_role="observed_network_endpoint"),
            a_to_b=dict(packets=packets // 3, bytes=size // 6, last_seen=at),
            b_to_a=dict(packets=packets - packets // 3, bytes=size - size // 6, last_seen=at),
            first_seen=stamp(now - timedelta(seconds=40)), last_seen=at, active=True, state="recent"))
    base = int(now.timestamp()) // 5 * 5
    wave = (31, 44, 52, 39, 61, 88, 73, 57, 66, 94, 70, 58)
    timeline = [dict(at=stamp(datetime.fromtimestamp(base - 5 * (len(wave) - 1 - n), timezone.utc)),
                     sent_bytes=value * 420, received_bytes=value * 1900, unattributed_bytes=0, packets=value)
                for n, value in enumerate(wave)]
    started = stamp(now - timedelta(minutes=6))
    packets, size = sum(row[7] for row in PLACES), sum(row[8] for row in PLACES)
    return dict(schema="megalodon-live-connections-v1", generated_at=at, recording_mode="packet_metadata",
        capture=dict(state="running", interface="synthetic0", accepted=packets, received=packets, skipped=0,
                     started_at=started, finished_at=None, message="Synthetic documentation capture.",
                     dissection=None, dropped=None, failure_reason=None, interface_received=None, timestamp_rejected=0),
        background=dict(enabled=False, state="stopped", message="Background monitoring is stopped.", session_count=0),
        geography=dict(status="ready", source="DB-IP City Lite", build_date=None, updated_at=None, anchor=anchor,
                       anchor_checked_at=at, message="Synthetic locations.", attribution_url="https://db-ip.com"),
        connections=rows, timeline=timeline,
        totals=dict(active=len(rows), returned=len(rows), unmapped=0, truncated=False, evicted=0,
                    packets=packets, bytes=size),
        limits=dict(idle_seconds=15, retention_seconds=60, max_connections=128, tracked_connections=512))


async def shoot(output, executable):
    from playwright.async_api import async_playwright

    private_home()
    output.mkdir(parents=True, exist_ok=True)
    errors, refused = [], []

    async def local_only(route):
        target, method = urlsplit(route.request.url), route.request.method
        if f"{target.scheme}://{target.netloc}" != ORIGIN or method not in ("GET", "HEAD"):
            refused.append(method + " " + target.path)
            await route.abort()
        elif target.path == "/api/live-connections":
            await route.fulfill(status=200, content_type="application/json", body=json.dumps(live_map()))
        elif target.path == "/api/operations":
            # Same synthetic session as the map: the header and chart must agree with it.
            reply = await route.fetch()
            value, live = await reply.json(), live_map()
            totals = live["totals"]
            sent = sum(point["sent_bytes"] for point in live["timeline"])
            received = sum(point["received_bytes"] for point in live["timeline"])
            value.update({key: live[key] for key in ("capture", "background", "timeline")}, observed_at=live["generated_at"])
            value["summary"].update(active_connections=totals["active"], packets=totals["packets"],
                                    bytes=sent + received, sent_bytes=sent, received_bytes=received)
            await route.fulfill(status=200, content_type="application/json", body=json.dumps(value))
        else:
            await route.continue_()

    async with async_playwright() as driver:
        browser = await driver.chromium.launch(executable_path=executable, args=["--no-proxy-server"])
        for name, size in (("desktop", (1440, 960)), ("mobile", (390, 844))):
            context = await browser.new_context(viewport=dict(width=size[0], height=size[1]), device_scale_factor=1.25 if name == "desktop" else 2,
                                                reduced_motion="reduce", locale="en-US", timezone_id="UTC",
                                                service_workers="block")
            await context.route("**/*", local_only)
            page = await context.new_page()
            page.on("pageerror", lambda error: errors.append(str(error)))
            await page.goto(ORIGIN + "/")
            await page.locator("#workspace-tab-live").click()
            await page.wait_for_timeout(6000)
            await page.screenshot(path=str(output / f"workspace-hud-{name}.png"))
            if name == "desktop":
                await gallery(page, output)
            await context.close()
        await browser.close()
    if errors or refused:
        raise SystemExit(json.dumps(dict(page_errors=errors, refused=refused)))
    print(json.dumps({path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                      for path in sorted(output.glob("workspace-*.png"))}, indent=2))


def guardian_board():
    """One waiting request in the HUD's own shape. Nothing here can be approved: the capture refuses every write."""
    from megalodon.guardian_contract import BOARD_SCHEMA

    now = datetime.now(timezone.utc)

    def at(minutes):
        return (now + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return dict(schema=BOARD_SCHEMA, state="ready", token="0" * 32, command="megalodon guardian", problem=None, passphrase=False,
        recent=[], waiting=[dict(request="req-" + "0" * 16, action="block_address", kind="address", target="203.0.113.77",
            spelled_out=False, minutes=60, reason="ACTIVE_INTRUSION", asked_at=at(-2), incident="3f9c2a10b7d4", expires_at=at(8),
            stops=None, code="0" * 12, carry="ready", finding=dict(rule_id="AUTH_SUCCESS_AFTER_FAILURES", severity="HIGH",
            source="auth", summary="Synthetic: a sign-in worked after 41 wrong passwords from the same address",
            last_seen=at(-3)))])


def exposure_view():
    """The exposure rank as MEGALODON works it out from made-up check results, over an otherwise empty report."""
    from megalodon import exposure, host_checks_view, open_doors

    def door(rule, service, port):
        return dict(rule_id=rule, severity=open_doors.RULES[rule][0], service=service, port=port)

    def kept(*findings):
        return dict(ran=True, error=None, result=dict(findings=list(findings)))
    rank = exposure.rank(
        kept(door("OPEN_CODE_RUNNER", "Jupyter", 8888),
             door("OPEN_DATA_STORE", "Redis", 6379)),
        kept(dict(rule_id="VULNERABLE_EXPOSED_SERVICE", severity="HIGH", subject="nginx", listening=["0.0.0.0:443"])),
        targeted_ports=(443,))
    report = dict(verdict="review", headline="Three made-up services to look at.", checks=[], incidents=[],
                  coverage=dict(checks=2, ran=2),
                  counts={level: sum(row["severity"] == level for row in rank["services"]) for level in host_checks_view.RANK})
    return host_checks_view.project(report, generated_at=rank["ranked_at"], exposure=rank)


def ways_in_map():
    """The map MEGALODON draws from made-up check results: one way to close first, two to look at, two that stop."""
    from megalodon import ways_in

    def front(answer, words):
        return dict(answer=answer, text=words, families={})

    def key(account, uid, name):
        return dict(account=account, uid=uid, name=name, opens=True, last_used=None, not_seen_since="2026-12-01", limits={},
                    signs_others=False, fingerprint="SHA256:" + name, file="/made-up", line=1)

    def way(account, by, allows):
        return dict(account=account, by=by, allows=allows, judgement="full", intended=False, id=f"{by}:{account}", place="/etc",
                    **(dict(password="own") if by == "sudo" else {}))
    door = "the firewall here lets your network reach it"
    results = dict(
        doors=dict(listening=[dict(port=22, program="/usr/sbin/sshd", accounts=["root"]),
                              dict(port=6379, program="/usr/bin/redis-server", accounts=["redis"]),
                              dict(port=8888, program="/opt/notebook/bin/jupyter-lab", accounts=["lab"])],
                   firewall=dict(ports={"tcp:22": front("allowed", door), "tcp:6379": front("blocked", "the firewall here refuses it"),
                                        "tcp:8888": front("allowed", door)}, published=[], gap=None),
                   findings=[dict(rule_id=rule, severity="HIGH", service=service, port=port)
                             for rule, service, port in (("OPEN_CODE_RUNNER", "Jupyter", 8888), ("OPEN_DATA_STORE", "Redis", 6379))],
                   allowed=[], closed=[], gaps=[]),
        access=dict(ways=[way("lab", "group", "docker"), way("sam", "group", "docker"), way("bob", "sudo", "ALL")], findings=[], gaps=[]),
        keys=dict(keys=[key("sam", 1001, "laptop"), key("bob", 1000, "desktop")], gaps=[]))
    now = datetime.now(timezone.utc)
    at = (now - timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return ways_in.build(records={name: dict(at=at, result=result) for name, result in results.items()}, now=now)


async def panels(output, executable):
    from playwright.async_api import async_playwright

    private_home()
    output.mkdir(parents=True, exist_ok=True)
    errors, refused = [], []
    made = {"/api/guardian": guardian_board, "/api/host-checks": exposure_view, "/api/ways-in": ways_in_map}

    async def local_only(route):
        target, method = urlsplit(route.request.url), route.request.method
        if f"{target.scheme}://{target.netloc}" != ORIGIN or method not in ("GET", "HEAD"):
            refused.append(method + " " + target.path)
            await route.abort()
        elif target.path in made:
            await route.fulfill(status=200, content_type="application/json", body=json.dumps(made[target.path]()))
        else:
            await route.continue_()

    async with async_playwright() as driver:
        browser = await driver.chromium.launch(executable_path=executable, args=["--no-proxy-server"])
        for suffix, width in (("", 1240), ("-narrow", 430)):
            context = await browser.new_context(viewport=dict(width=width, height=2600), device_scale_factor=2 if suffix else 1.5,
                                                reduced_motion="reduce", locale="en-US", timezone_id="UTC", service_workers="block")
            await context.route("**/*", local_only)
            page = await context.new_page()
            page.on("pageerror", lambda error: errors.append(str(error)))
            await page.goto(ORIGIN + "/")
            await page.locator("#workspace-tab-findings").click()
            await page.wait_for_timeout(6000)
            for name, selector in (("guardian-approval", "#fw-guardian"), ("exposure-rank", "#fw-host-checks"), ("ways-in", "#fw-ways-in")):
                await panel(page, selector, output / f"panel-{name}{suffix}.png")
            await page.locator("#workspace-tab-analysis").click()
            await page.locator("#lookup-value").fill(PEERS[0][0])
            await page.locator("#lookup-go").click()
            await page.locator("#lookup-result details").first.wait_for()
            await panel(page, "#lookup", output / f"panel-lookup{suffix}.png")
            await context.close()
        await browser.close()
    if errors or refused:
        raise SystemExit(json.dumps(dict(page_errors=errors, refused=refused)))
    print(json.dumps({path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                      for path in sorted(output.glob("panel-*.png"))}, indent=2))


async def panel(page, selector, path):
    """One panel, with a strip that is not part of the HUD and says the data is made up."""
    node = page.locator(selector)
    # The notice for a waiting request floats over the panel's corner.
    await page.evaluate("document.getElementById('guardian-notice')?.style.setProperty('display', 'none', 'important')")
    await node.evaluate("""node => {
        const strip = document.createElement('p');
        strip.textContent = 'MADE-UP DATA for the guide. Not a result from a real computer.';
        strip.style.cssText = 'margin:0 0 12px;padding:8px 12px;border:1px solid #c98500;border-radius:6px;background:#3a2a06;color:#ffd98a;font-weight:700';
        node.prepend(strip);
    }""")
    await node.screenshot(path=str(path), animations="disabled")


async def gallery(page, output):
    for name, target in GALLERY:
        await page.locator("#workspace-tab-" + name).click()
        await page.wait_for_timeout(3500)
        if target:
            await page.evaluate("""selector => {
                const surface = document.getElementById('workspace-content');
                const node = document.querySelector(selector);
                surface.scrollTop += node.getBoundingClientRect().top - surface.getBoundingClientRect().top - 10;
            }""", target)
            await page.wait_for_timeout(800)
        await page.screenshot(path=str(output / f"workspace-{name}.png"))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("step", choices=("seed", "shoot", "panels"))
    parser.add_argument("output", type=Path, nargs="?")
    parser.add_argument("--browser", help="Chromium executable; Playwright's own by default")
    args = parser.parse_args()
    if args.step == "seed":
        seed()
    elif args.output is None:
        parser.error(f"{args.step} needs an output folder")
    else:
        asyncio.run((shoot if args.step == "shoot" else panels)(args.output, args.browser))


if __name__ == "__main__":
    main()
