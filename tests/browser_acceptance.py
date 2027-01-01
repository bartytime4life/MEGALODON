"""Opt-in real-browser acceptance; synthetic data, real CLI/SQLite/HTTP, no sensor.

Run from an installed checkout with preinstalled Chrome, Playwright, and Xvfb:
    xvfb-run -a python tests/browser_acceptance.py
Missing prerequisites or failed assertions exit nonzero; no skip/fallback mode.
"""
from __future__ import annotations

import asyncio
import base64
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import re
import select
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import traceback
from urllib.parse import urlsplit

REPORT = {"schema": "dashboard-browser-acceptance-v1", "status": "failed",
          "fixture": "synthetic-documentation-addresses-v1", "passed": [],
          "concurrent_writer_acceptance": "not_attempted; vendor patch status unverified",
          "limits": ["Not independent review or release approval", "No screen-reader acceptance",
                     "No installed-analyzer or native Windows acceptance",
                     "Page-request monitoring is not OS-level egress containment",
                     "Zoom reflow uses CSS viewport equivalence; native browser zoom input is not proven"]}


def passed(name: str, condition: bool = True) -> None:
    if not condition:
        raise AssertionError(name)
    REPORT["passed"].append(name)
    print("PASS " + name, flush=True)


def cli(*args: str, stdin: str | None = None) -> dict:
    result = subprocess.run([sys.executable, "-m", "megalodon", *args], input=stdin,
                            text=True, capture_output=True, timeout=20, check=False)
    if result.returncode or len(result.stdout) > 65536:
        raise AssertionError("fixture CLI failed")
    return json.loads(result.stdout)


def request(port: int, path: str, hosts: list[str] | None = None, password: str | None = None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        connection.putrequest("GET", path, skip_host=True)
        for host in ([f"127.0.0.1:{port}"] if hosts is None else hosts):
            connection.putheader("Host", host)
        if password is not None:
            credentials = base64.b64encode(f"megalodon:{password}".encode("ascii")).decode("ascii")
            connection.putheader("Authorization", f"Basic {credentials}")
        connection.endheaders()
        response = connection.getresponse()
        body = response.read(131073)
        if len(body) > 131072:
            raise AssertionError("HTTP response bound exceeded")
        return response.status, dict(response.getheaders()), body
    finally:
        connection.close()


def config(root: Path, name: str) -> tuple[Path, Path]:
    db = root / name / "audit.db"  # Writer alone creates this dedicated leaf.
    settings = root / (name + ".toml")
    settings.write_text('[app]\ndb_path = ' + json.dumps(str(db)) +
                        '\n[blocking]\nenabled = false\nauto_block = false\ndry_run = true\n'
                        '[dashboard]\nhost = "127.0.0.1"\nrefresh_seconds = 2\nevent_limit = 5\n',
                        encoding="utf-8")
    return settings, db


@contextmanager
def dashboard(settings: Path, offline: Path | None = None):
    # Reserve an ephemeral candidate port; a competing bind fails closed below.
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    args = [sys.executable, "-m", "megalodon", "dashboard", "--require-sign-in", "--config", str(settings),
            "--host", "127.0.0.1", "--port", str(port)]
    if offline is not None:
        args += ["--offline-run", str(offline)]
    # Give the child a terminal for its launch password without copying that
    # password into Actions logs or a redirected stdout pipe.
    terminal_master, terminal_slave = os.openpty()
    try:
        process = subprocess.Popen(args, stdout=terminal_slave, stderr=subprocess.DEVNULL)
    except BaseException:
        os.close(terminal_master)
        raise
    finally:
        os.close(terminal_slave)
    try:
        deadline = time.monotonic() + 10
        output = b""
        password = None
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise AssertionError("dashboard startup refused")
            ready, _, _ = select.select([terminal_master], [], [], 0.05)
            if ready:
                output += os.read(terminal_master, 256)
                if len(output) > 1024:
                    raise AssertionError("dashboard startup output exceeded bound")
                match = re.search(rb"MEGALODON local dashboard sign-in password: ([A-Za-z0-9_-]{12})\r?\n", output)
                if match:
                    password = match.group(1).decode("ascii")
            if password is None:
                continue
            try:
                if request(port, "/api/config", password=password)[0] == 200:
                    break
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.05)
        else:
            raise AssertionError("dashboard startup timeout")
        yield port, password, process.pid
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
                raise AssertionError("dashboard required forced cleanup") from None
        os.close(terminal_master)


def unsafe_startup(settings: Path, db: Path) -> None:
    result = subprocess.run([sys.executable, "-m", "megalodon", "dashboard", "--config", str(settings)],
                            capture_output=True, timeout=5, check=False)
    passed("missing database startup refusal", result.returncode == 2 and not db.exists()
           and not db.parent.exists())


def offline_fixture(root: Path) -> Path:
    source = root / "inputs"
    source.mkdir(mode=0o700)
    row = {"ts": "1788710400.123456", "uid": "synthetic001", "id.orig_h": "203.0.113.10",
           "id.orig_p": 40000, "id.resp_h": "203.0.113.20", "id.resp_p": 443,
           "proto": "tcp", "duration": "0.06685185432434082", "orig_bytes": 0,
           "resp_bytes": 0, "conn_state": "SF", "orig_pkts": 3, "resp_pkts": 2,
           "orig_ip_bytes": 180, "resp_ip_bytes": 120, "ip_proto": 6}
    (source / "synthetic.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
    output = root / "offline-report"
    result = subprocess.run([sys.executable, "-m", "megalodon.offline", "--source", "zeek-json",
                             "--input-root", str(source), "--input", "synthetic.jsonl",
                             "--output", str(output), "--case", "browser-fixture",
                             "--zeek-version", "8.0.0", "--max-records", "10"],
                            capture_output=True, timeout=20, check=False)
    passed("synthetic Zeek report CLI", result.returncode == 0 and (output / "manifest.json").is_file())
    return output


async def wait_native_visibility(page, hidden: bool) -> None:
    # Test-side polling avoids the driver's in-page eval poller under the real CSP.
    # Read native visibility only; do not override document.hidden or relax CSP.
    deadline = asyncio.get_running_loop().time() + 10
    while asyncio.get_running_loop().time() < deadline:
        if await page.evaluate("hidden => document.hidden === hidden", hidden):
            return
        await asyncio.sleep(0.05)
    visibility = "hidden" if hidden else "visible"
    raise AssertionError(f"native visibility deadline exceeded ({visibility})")


async def wait_refresh_idle(page, visibility: str) -> None:
    deadline = asyncio.get_running_loop().time() + 10
    while asyncio.get_running_loop().time() < deadline:
        if await page.evaluate("!state.refreshing"):
            return
        await asyncio.sleep(0.05)
    raise AssertionError(f"refresh idle deadline exceeded ({visibility})")


async def set_native_window_state(page, window_state: str) -> dict:
    cdp = await page.context.new_cdp_session(page)
    try:
        window = await cdp.send("Browser.getWindowForTarget")
        await cdp.send("Browser.setWindowBounds", {
            "windowId": window["windowId"],
            "bounds": {"windowState": window_state},
        })
        observed = await cdp.send("Browser.getWindowForTarget")
        return observed["bounds"]
    finally:
        await cdp.detach()


async def review_local_inventory(page) -> None:
    """Exercise the Reports disclosure without any local release files or installed apps."""
    from playwright.async_api import expect

    def side(digit, count):
        return {
            "source": {"commit": digit * 40, "tree": digit * 40},
            "packet_manifest_sha256": "sha256:" + digit * 64,
            "sbom_sha256": "sha256:" + digit * 64,
            "counts": {"groups": 1, "sources": 1, "files": count},
            "generated_at": "2026-09-20T23:59:59Z", "runtime_entries": 0,
        }

    stable = {"added": [], "removed": [], "changed": {}, "unchanged_count": 1}
    comparison = {
        "schema_version": "megalodon-bundled-comparison-v1", "scope": "bundled-wheel-components-only",
        "authentication": "not_performed", "vex": "not_evaluated", "sbom_changed": True,
        "before": side("a", 2), "after": side("b", 1),
        "changes": {
            "groups": {**stable, "changed": {"bundled:example": ["components"]}, "unchanged_count": 0},
            "files": {**stable, "removed": ["bundled-file:megalodon/assets/example.txt"]},
            "sources": stable,
        },
    }
    root = page.locator("#release-review")
    summary = page.locator("#release-review > summary")
    await summary.press("Enter")
    picker = root.locator("#release-pick")
    file = {"name": "synthetic.json", "mimeType": "application/json",
            "buffer": json.dumps(comparison, sort_keys=True, separators=(",", ":")).encode()}
    await picker.set_input_files(file)
    await expect(root.locator("#release-status")).to_contain_text("Local preview")
    await root.get_by_text("Inspect bundled files", exact=True).press("Enter")
    await expect(root.get_by_text("bundled-file:megalodon/assets/example.txt", exact=True)).to_be_visible()
    await root.get_by_text("Inspect source revisions and evidence dates", exact=True).press("Enter")
    await expect(root.locator("#release-output")).to_contain_text("2026-09-20T23:59:59Z")
    await page.set_viewport_size({"width": 320, "height": 800})
    passed("local release comparison fits narrow Reports view",
           await root.evaluate("e => e.scrollWidth <= e.clientWidth + 1 && e.getBoundingClientRect().right <= 321"))
    await page.set_viewport_size({"width": 1440, "height": 1000})
    await picker.set_input_files({**file, "buffer": b"{}"})
    await expect(root.locator("#release-status")).to_contain_text("Coverage unknown")
    await expect(root.locator("#release-output")).to_be_empty()
    await summary.press("Enter")
    passed("keyboard release review discards stale preview on invalid selection")


async def review_host_check_return(browser) -> None:
    """A pending read must survive a trip to another workspace."""
    from playwright.async_api import expect
    from megalodon.dashboard_host_checks import HOST_CHECKS_HTML, HOST_CHECKS_JS
    from megalodon.dashboard_refresh import REFRESH_JS
    from megalodon.host_checks_view import SCHEMA, project

    page = await browser.new_page(offline=True, service_workers="block")
    try:
        await page.clock.install()
        await page.set_content('<main id="workspace-findings">'
                               '<div id="findings-workbench" data-findings-owned="true">'
                               + HOST_CHECKS_HTML + '</div></main>')
        pending = dict(schema=SCHEMA, state="pending", action_authority="none")
        ready = project(dict(verdict="gaps", headline="Synthetic report with missing checks."))
        await page.evaluate("""responses => {
          window.reads = 0;
          window.fetch = async (url, options) => {
            if (url !== '/api/host-checks' || options.method !== 'GET') throw Error('unexpected read');
            return new Response(JSON.stringify(responses[window.reads++]));
          };
        }""", [pending, ready])
        await page.add_script_tag(content=REFRESH_JS + HOST_CHECKS_JS)
        view = page.locator("#workspace-findings")
        body = page.locator("#fw-host-checks-body")
        await expect(body).to_contain_text("Reading the latest host check results")
        await view.evaluate("view => { view.hidden = true; }")
        await page.clock.fast_forward(4000)
        passed("no hidden host check request", await page.evaluate("window.reads") == 1)
        await view.evaluate("view => { view.hidden = false; }")
        await expect(body).to_contain_text(ready["headline"])
        await expect(page.locator("#fw-host-checks-state")).to_have_text("Gaps")
        passed("overdue host check resumes once and shows missing coverage",
               await page.evaluate("window.reads") == 2)
    finally:
        await page.close()


async def review_platform_receipts(browser) -> None:
    """Render both platform views with synthetic data and no live host requests."""
    from playwright.async_api import Error, expect
    from megalodon.dashboard_installers import WINDOWS, WINDOWS_JS, windows_setup
    from megalodon.dashboard_settings import SETTINGS_CSS
    from megalodon.dashboard_macos import MACOS_CSS, MACOS_JS, macos_setup
    from megalodon.macos_readiness import SCHEMA, TOOL_IDS

    def manual(answer):
        return {"schema": "windows-manual-review-v1", "source": "self_report",
                "installation_status": "unknown",
                "tools": [{"name": tool, "answer": answer if i == 1 else "unreviewed"}
                          for i, (tool, _, _) in enumerate(WINDOWS)]}

    report = {"schema": SCHEMA, "macos_version": "15.1", "process_arch": "arm64",
              "python_version": "3.12.0", "sqlite_version": "3.45.0",
              "tools": [{"id": key, "presence": "unknown"} for key in TOOL_IDS]}
    for name, html, js in (("windows-manual-review", windows_setup(), WINDOWS_JS),
                           ("macos-readiness", macos_setup("darwin"), MACOS_JS)):
        windows = name.startswith("windows")
        expected = manual("seen") if windows else report
        changed = manual("not_seen") if windows else {
            **report, "tools": [{"id": key, "presence": "found" if i == 0 else "unknown"}
                                for i, key in enumerate(TOOL_IDS)]}
        context = await browser.new_context(viewport={"width": 375, "height": 850},
                                            accept_downloads=True, service_workers="block")

        async def open_panel():
            page = await context.new_page()
            await page.set_content(f'<main id="workspace-setup">{html}</main>')
            # The general Setup link rule competes with the receipt styles.
            await page.add_style_tag(content=SETTINGS_CSS + MACOS_CSS)
            await page.evaluate("(r) => { window.fetch = async () => ({ok:true,json:async () => r}); }", report)
            await page.add_script_tag(content=js)
            await expect(page.locator("#platform-save")).to_be_hidden()
            await expect(page.locator("#platform-json")).to_have_value("")
            return page

        try:
            await context.set_offline(True)
            page = await open_panel()
            link = page.locator("#platform-save")
            preview_box = page.locator("#platform-json")
            status = page.locator("#platform-save-status")
            if windows:
                await page.locator("#windows-review-1").select_option("seen")
            else:
                await page.locator("#macos-check").click()
            await expect(link).to_be_visible()
            await expect(link).to_have_css("color", "rgb(5, 32, 41)")
            await expect(link).to_have_css("background-color", "rgb(128, 229, 219)")
            preview = await preview_box.input_value()
            async with page.expect_download() as event:
                await link.click()
            await expect(status).to_contain_text("Save requested, not verified")
            download = await event.value
            path = await download.path()
            passed(name + " download matches local preview",
                   download.suggested_filename == f"megalodon-{name}.json" and
                   path is not None and path.read_bytes() == preview.encode("utf-8") and
                   json.loads(preview) == expected)
            # The test client selects a fresh destination. Browser collision policy varies.
            with tempfile.TemporaryDirectory(prefix="receipt check ") as folder:
                prior = Path(folder) / download.suggested_filename
                prior.write_bytes(b"previous")
                # A regular file cannot be the parent of a download. Exercise a
                # failed client write without depending on filesystem permissions.
                try:
                    await download.save_as(prior / "unavailable.json")
                except (Error, OSError):
                    await expect(page.locator("#platform-json")).to_have_value(preview)
                else:
                    raise AssertionError("unexpected download into a regular file")
                destination = prior.with_name(prior.stem + " (1).json")
                await download.save_as(destination)
                await download.delete()
                with destination.open("rb") as stream:
                    passed(name + " independent file matches preview",
                           stream.read() == preview.encode("utf-8") and prior.read_bytes() == b"previous")
                if windows:
                    await page.locator("#windows-review-1").select_option("not_seen")
                else:
                    await page.evaluate("(r) => { window.fetch = async () => ({ok:true,json:async () => r}); }", changed)
                    await page.locator("#macos-check").click()
                await expect(link).to_be_visible()
                await expect(preview_box).to_be_hidden()
                await expect(status).to_be_empty()
                updated = await preview_box.input_value()
                async with page.expect_download() as retry:
                    await link.press("Enter")
                new_copy = await retry.value
                other = prior.with_name(prior.stem + " (2).json")
                await new_copy.save_as(other)
                await new_copy.delete()
                passed(name + " changed result uses the same suggested name",
                       new_copy.suggested_filename == prior.name and json.loads(updated) == changed)

                # Block the default action separately from the two real downloads.
                await page.locator("#platform-fallback summary").click()
                await link.evaluate("el => el.addEventListener('click', e => e.preventDefault(), {once:true})")
                await link.evaluate("el => el.scrollIntoView({block:'end'})")
                await link.click()
                await expect(status).to_contain_text("not verified")
                await expect(page.locator("#platform-fallback p")).to_be_in_viewport(ratio=1)
                await expect(page.locator("#platform-fallback")).to_contain_text("cannot confirm a save")
                await expect(preview_box).to_be_in_viewport()
                select = page.get_by_role("button", name="Select receipt JSON")
                await select.press("Enter")
                await expect(preview_box).to_be_focused()
                await expect(status).to_contain_text("Receipt text selected")
                passed(name + " keyboard recovery selects the entire current preview",
                       await preview_box.evaluate("e => e.value.slice(e.selectionStart, e.selectionEnd)") == updated)
                await preview_box.evaluate("e => { e.select = () => e.setSelectionRange(0, 2); }")
                await select.press("Enter")
                await expect(status).to_contain_text("select all manually")
                await expect(preview_box).to_have_value(updated)
                if windows:
                    await page.locator("#windows-review-1").select_option("unreviewed")
                else:
                    await page.evaluate("() => { window.fetch = async () => ({ok:false,status:403}); }")
                    await page.locator("#macos-check").click()
                await expect(link).to_be_hidden()
                await expect(preview_box).to_have_value("")
                await expect(status).to_be_empty()

                await page.close()
                page = await open_panel()
                passed(name + " both files survive reopening the panel",
                       prior.read_bytes() == b"previous" and
                       destination.read_bytes() == preview.encode("utf-8") and
                       other.read_bytes() == updated.encode("utf-8"))
                if not windows:
                    # A delayed body ignores cancellation and settles after a manual retry.
                    await page.clock.install()
                    await page.evaluate("""() => {
                      window.fetch = async () => ({ok:true,
                        json:() => new Promise(resolve => {window.releaseBody=resolve;})});
                    }""")
                    check = page.locator("#macos-check")
                    current = page.locator("#platform-json")
                    await check.click()
                    await page.wait_for_function("typeof window.releaseBody === 'function'")
                    await page.clock.fast_forward(5001)
                    await expect(check).to_be_enabled()
                    await expect(page.locator("#macos-check-status")).to_contain_text("timed out")
                    await expect(page.locator("#platform-save")).to_be_hidden()
                    await expect(current).to_have_value("")
                    await page.evaluate("(r) => { window.fetch = async () => ({ok:true,json:async () => r}); }", changed)
                    await check.click()
                    await expect(current).to_have_value(updated)
                    await page.evaluate("r => window.releaseBody(r)", report)
                    passed("late Mac body cannot replace a retried receipt",
                           await current.input_value() == updated and
                           await page.locator("#platform-save").evaluate(
                               "e => decodeURIComponent(e.href.split(',')[1])") == updated)
        finally:
            await context.close()


async def review_health_cards(page) -> None:
    """Exercise the rendered Setup controls without probing the runner."""
    from playwright.async_api import expect
    from megalodon import readiness, runtime_status

    # A signed-in core dashboard must never reach an installed user's managed state.
    check, practice = page.locator("#df-check"), page.locator("#df-run")
    await check.press("Enter")
    await expect(page.locator("#df-review")).to_contain_text("Managed review needs")
    await check.press("Tab")
    await expect(practice).to_be_focused()
    await practice.press("Space")
    await expect(page.locator("#df-status")).to_contain_text("Practice passed")
    receipt = page.locator("#df-practice")
    await receipt.locator("summary").press("Enter")
    await expect(receipt).to_contain_text("practice:canary:1")
    await expect(receipt).to_contain_text("not_attempted")
    for width in (390, 1440):
        await page.set_viewport_size({"width": width, "height": 1000})
        passed(f"Fictional defense review fits {width}px",
               await page.locator("#defenders").evaluate("el => el.scrollWidth <= el.clientWidth + 1"))

    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def observation(module):
        return {"schema": module.SCHEMA, "platform": "linux", "checked_at": stamp,
                "probe_mode": module.PROBE_MODE, "boundaries": list(module.BOUNDARIES),
                "tools": [{"id": key, "status": "not_checked"} for key in readiness.TOOL_IDS]}

    report = {"schema": "dashboard-local-checks-v1", "checked_at": stamp,
              "environment": {"platform": "linux", "python_version": "3.12.0", "sqlite_version": "3.45.0"},
              "source": {"status": "unavailable"}, "readiness": observation(readiness),
              "runtime": observation(runtime_status)}
    for tool in report["readiness"]["tools"]:
        if tool["id"] == "zeek":
            tool["status"] = "not_found"
        elif tool["id"] == "wireshark-tshark":
            tool["status"] = "executable_found"
    pattern = "**/api/local-checks"

    async def respond(route):
        await route.fulfill(json=report)

    await page.route(pattern, respond)
    try:
        grid = page.locator("#setup-check-results")
        await expect(grid).to_be_hidden()
        await page.locator("#setup-check").click()
        await expect(grid.locator(".health-label")).to_have_text(["Ready", "Ready", "Failed", "Unknown"])
        store = grid.locator("details").nth(2)
        await store.locator("summary").press("Enter")
        await expect(store.locator("p")).to_be_visible()
        optional = grid.locator("details").nth(3)
        await optional.locator("summary").press("Enter")
        await expect(optional.locator(".dependency-not_found span")).to_have_text("Zeek")
        await expect(optional.locator(".dependency-executable_found span")).to_have_text("Wireshark / TShark")
        await expect(optional.locator(".dependency-not_checked span")).to_contain_text("Suricata")
        for width in (375, 1440):
            await page.set_viewport_size({"width": width, "height": 1000})
            passed(f"System Health Center expanded store at {width}px",
                   await grid.evaluate("el => el.scrollWidth <= el.clientWidth + 1 && el.getBoundingClientRect().right <= innerWidth + 1"))
        await store.locator("summary").press("Enter")
        await optional.get_by_role("link", name="Review installed tool directories").press("Enter")
        await expect(page.locator("#setup-category-advanced")).to_be_visible()
        await expect(page.locator("#support-config-tool-id")).to_be_visible()
        passed("Dependency guidance opens existing directory controls by keyboard")
    finally:
        await page.unroute(pattern, respond)


async def review_notice_timeline(page, width: int) -> None:
    """Use only in-memory supplier files. Never activate the separate record lookup."""
    from playwright.async_api import expect

    code = "CVE-2026-1234"

    def notice(number, day, version, reference):
        package = {"is_source": True, "name": "example", "version": version}
        return {"type": "USN", "is_hidden": False, "id": f"USN-{number}-1",
                "published": f"2026-12-{day}T00:00:00Z", "cves_ids": [reference],
                "release_packages": {"noble": [package]}}

    picker = page.locator("#ki-usn-file")
    exact = page.locator("#ki-usn-exact")
    timeline = page.locator("#ki-usn-events")
    notices = [notice(2, 17, "2.0", code), notice(1, 12, "1.0-" + "a" * 90, code),
               notice(3, 10, "3.0", code + "5")]
    await picker.set_input_files({"name": "notices.json", "mimeType": "application/json",
                                  "buffer": json.dumps({"notices": notices}).encode()})
    await expect(exact).to_be_enabled()
    await exact.select_option(code)
    entries = timeline.locator(":scope > li")
    await expect(entries).to_have_count(2)
    await expect(entries.first).to_contain_text("USN-1-1")
    await expect(entries.last).to_contain_text("USN-2-1")
    await entries.first.locator("summary").press("Enter")
    await expect(entries.first.locator("ul")).to_be_visible()
    await expect(entries.first.locator("ul")).to_contain_text("noble · example · 1.0-")
    passed(f"exact CVE timeline orders notices and fits expanded versions at {width}px",
           await timeline.evaluate("el => el.scrollWidth <= el.clientWidth + 1 && el.getBoundingClientRect().right <= innerWidth + 1"))
    await page.locator("#ki-patch-names").click()
    names = page.locator("#story-packages")
    await expect(names).to_be_focused()
    await names.fill("example")
    metrics = page.locator("#ki-patch-metrics")
    await expect(metrics.locator("strong").first).to_have_text("3 / 3")
    await page.locator("#ki-patch-summary").press("Enter")
    queue = page.locator("#ki-patch-queue button")
    await expect(queue).to_have_count(3)
    passed(f"patch readiness includes filtered notices and fits at {width}px",
           await page.locator("#ki-patch").evaluate(
               "el => el.scrollWidth <= el.clientWidth + 1 && el.getBoundingClientRect().right <= innerWidth + 1"))
    await page.get_by_role("button", name="Review USN-1-1", exact=True).press("Enter")
    await expect(exact).to_have_value("")
    await expect(page.locator("#ki-usn-list article").nth(1)).to_be_focused()
    await page.locator("#story-clear").click()
    await expect(metrics.locator("strong").first).to_have_text("Unknown")
    await page.locator("#ki-usn-clear").click()
    await expect(metrics).to_be_empty()
    await expect(queue).to_have_count(0)
    passed(f"patch readiness keyboard review and clearing at {width}px")
    await expect(timeline).to_be_empty()
    await expect(exact).to_be_disabled()


def memory_kib(data: bytes) -> dict:
    """Accept only selected Linux counters. Missing private pages are unknown."""
    values = {name: int(n) for name, n in re.findall(
        rb"^(VmRSS|Rss|Pss|Private_Clean|Private_Dirty):[ \t]+([0-9]{1,15}) kB$", data, re.M)}
    private = None
    if b"Private_Clean" in values and b"Private_Dirty" in values:
        private = values[b"Private_Clean"] + values[b"Private_Dirty"]
    return {"rss": values.get(b"Rss", values.get(b"VmRSS")), "pss": values.get(b"Pss"), "private": private}


def process_cost(pid: int) -> dict:
    """Read only the test server or a process reported by the test browser."""
    if type(pid) is not int or pid <= 0:
        raise ValueError("Invalid test process ID")
    folder = Path("/proc") / str(pid)
    cpu = None
    data = b""
    try:
        # Field three begins after the parenthesized name. Fields 14 and 15 are CPU ticks.
        fields = (folder / "stat").read_bytes().rsplit(b") ", 1)[1].split()
        cpu = round((int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"), 4)
        try:
            data = (folder / "smaps_rollup").read_bytes()
        except OSError:
            data = (folder / "status").read_bytes()
    except (OSError, IndexError, ValueError):
        pass  # A renderer may close during a sample.
    return {"cpu_s": cpu, **memory_kib(data)}


def group_cost(rows: list[dict]) -> dict:
    result = {"count": len(rows)}
    for key in ("cpu_s", "rss", "private", "pss"):
        values = [row[key] for row in rows]
        result[key] = round(sum(values), 4) if values and None not in values else None
    return result


async def resource_sample(browser, page, server_pid, counts, stage, start):
    """No forced collection, heap dumps, page content or process IDs in the output."""
    before = time.monotonic()
    monitor = await browser.new_browser_cdp_session()
    try:
        processes = (await monitor.send("SystemInfo.getProcessInfo"))["processInfo"]
    finally:
        await monitor.detach()
    groups = {kind: group_cost([process_cost(p["id"]) for p in processes if p["type"] == kind])
              for kind in ("browser", "renderer", "GPU", "network.mojom.NetworkService")}
    groups["server"] = group_cost([process_cost(server_pid)])
    tab = None
    if not page.is_closed():
        session = await page.context.new_cdp_session(page)
        try:
            heap = await session.send("Runtime.getHeapUsage")
            dom = await session.send("Memory.getDOMCounters")
            tab = {"heap_bytes": heap["usedSize"], "nodes": dom["nodes"],
                   "documents": dom["documents"], "listeners": dom["jsEventListeners"]}
        finally:
            await session.detach()
    sample = {"stage": stage, "seconds": round(before - start, 3), "groups_kib": groups,
              "page": tab, "requests": dict(counts), "probe_ms": round((time.monotonic() - before) * 1000, 2)}
    print("HUD_COST " + json.dumps(sample, separators=(",", ":"), allow_nan=False), flush=True)


async def exercise(browser, port: int, password: str, nonempty: bool, server_pid: int) -> None:
    from playwright.async_api import expect
    origin = f"http://127.0.0.1:{port}"
    context = await browser.new_context(viewport={"width": 1440, "height": 1000},
                                        reduced_motion="reduce", service_workers="block")
    violations: list[str] = []
    errors: list[str] = []
    counts = {"summary": 0, "events": 0, "advisory": 0, "host_telemetry": 0}

    async def allow_local(route):
        parsed = urlsplit(route.request.url)
        if parsed.scheme != "http" or parsed.netloc != f"127.0.0.1:{port}":
            violations.append("nonlocal page request")
            await route.abort()
        else:
            await route.continue_()

    def audit_request(req):
        parsed = urlsplit(req.url)
        if parsed.scheme != "http" or parsed.netloc != f"127.0.0.1:{port}":
            violations.append("nonlocal page request")

    context.on("request", audit_request)
    await context.route("**/*", allow_local)
    page = await context.new_page()
    page.set_default_timeout(10000)
    page.on("pageerror", lambda _: errors.append("page error"))

    def count(req):
        path = urlsplit(req.url).path
        if path == "/api/summary":
            counts["summary"] += 1
        elif path == "/api/events":
            counts["events"] += 1
        elif path == "/api/advisory-receipt":
            counts["advisory"] += 1
        elif path == "/api/host-telemetry":
            counts["host_telemetry"] += 1

    started = time.monotonic()

    async def sample(stage):
        if nonempty:
            await resource_sample(browser, page, server_pid, counts, stage, started)

    async def check_no_pc_collector():
        # The signed-in dashboard has no Live PC collector. Its other reads still ran.
        await expect(page.locator("#pc-status")).to_have_attribute("data-state", "unavailable")
        await expect(page.locator("#pc-freshness")).to_contain_text("local HUD")
        await expect(page.locator("#pc-pause")).to_be_disabled()
        passed("dashboard without Live PC skips collector requests " + str(nonempty),
               counts["host_telemetry"] == 0 and counts["summary"] > 0)

    page.on("request", count)
    try:
        await page.goto(origin + "/")
        await expect(page.locator("#sign-in-form")).to_be_visible()
        await page.locator("#password").fill(password)
        await page.locator("#submit").click()
        await expect(page).to_have_url(origin + "/")
        passed("password-only sign-in page opens the local HUD")
        response = await page.reload()
        if not nonempty:
            await page.goto(origin + "/#reference-title")
        await expect(page.locator("#trust-strip")).to_have_class("trust-strip current")
        await expect(page.locator("#triage-panel")).to_have_attribute("aria-busy", "false")
        if not nonempty:
            await expect(page.locator("#workspace-live")).to_be_hidden()
            await expect(page.locator("#workspace-analysis")).to_be_visible()
            passed("startup fragment selects its owning workspace")
            await page.locator("#workspace-tab-live").click()
        else:
            await expect(page.locator("#workspace-live")).to_be_visible()
            await expect(page.locator("#workspace-analysis")).to_be_hidden()
            await sample("first-render")
            # Wait for two scheduled reads. Do not inject requests or impose a latency threshold.
            for _ in range(2):
                response_event = await page.wait_for_event("response", predicate=lambda r: r.url == origin + "/api/summary")
                if response_event.status != 200:
                    raise AssertionError("Scheduled summary did not succeed")
                await wait_refresh_idle(page, "visible")
                await expect(page.locator("#trust-strip")).to_have_class("trust-strip current")
            passed("populated dashboard keeps refreshing before navigation")
            await sample("visible")
        await page.locator("#workspace-tab-help").click()
        await expect(page).to_have_url(origin + "/#workspace-help")
        await page.locator("#workspace-tab-setup").click()
        await page.go_back()
        await expect(page.locator("#workspace-help")).to_be_visible()
        await expect(page.locator("#workspace-tab-help")).to_be_focused()
        await page.go_forward()
        await expect(page.locator("#workspace-setup")).to_be_visible()
        await expect(page.locator("#workspace-tab-setup")).to_be_focused()
        await expect(page.locator("#workspace-setup #support-config")).to_be_visible()
        await expect(page.locator("#workspace-live #support-config")).to_have_count(0)
        await page.locator("#workspace-tab-live").click()
        await page.locator('#workspace-live a[href="#ops-pulse-title"]').press("Enter")
        await expect(page.locator("#ops-pulse-title")).to_be_focused()
        await page.locator('#workspace-live a[href="#ai-control-title"]').press("Enter")
        await expect(page.locator("#ai-control-title")).to_be_focused()
        await page.go_back()
        await expect(page.locator("#ops-pulse-title")).to_be_focused()
        await page.go_forward()
        await expect(page.locator("#ai-control-title")).to_be_focused()
        await page.locator("#workspace-tab-live").click()
        passed("workspace links restore keyboard focus through Back and Forward")
        await expect(page.locator("#workspace-interfaces")).to_be_hidden()
        await page.locator("#workspace-tab-analysis").click()
        await expect(page.locator("#analysis-window-title")).to_contain_text("unavailable")
        advisory_reads = counts["advisory"]
        passed("display-only Qwen receipt remains unavailable when not supplied",
               advisory_reads >= 1)
        await page.locator("#workspace-tab-analysis").click()
        passed("reopening analysis does not fetch another Qwen receipt",
               counts["advisory"] == advisory_reads)
        await page.locator(".room-audit-history > summary").click()
        await page.locator("#triage-tools > summary").click()
        await page.locator("#pause-button").click()
        await expect(page.locator("#pause-button")).to_have_attribute("aria-pressed", "true")
        passed("real HTTP bootstrap " + ("nonempty" if nonempty else "empty"), response.status == 200)
        stable = dict(counts)
        await asyncio.sleep(2.4)
        passed("pause stops scheduled polling " + str(nonempty), counts == stable)
        await expect(page.locator("#room-updated")).not_to_have_text("Not fetched")
        await page.locator("#workspace-tab-live").click()
        await expect(page.locator("#operations-title")).to_be_visible()
        await expect(page.locator("#ops-pulse-title")).to_be_visible()
        await expect(page.locator("#workspace-analysis #room-traffic-grid")).to_be_hidden()
        # The evidence links sit inside the collapsed recommendation details.
        await page.locator("#guide-details > summary").click()
        await page.get_by_role("link", name="Inspect packets").press("Enter")
        await expect(page.locator("#operations-history")).to_have_attribute("open", "")
        await expect(page.locator("#room-packet-title")).to_be_focused()
        await expect(page.locator("#workspace-analysis #room-traffic-grid")).to_be_visible()
        await expect(page.locator("#workspace-analysis #room-findings-visual .room-visual")).to_have_count(2)
        await expect(page.locator("#workspace-tab-traffic")).to_have_count(0)
        await expect(page.locator("#workspace-analysis #room-activity-table")).to_be_visible()
        search = page.locator("#room-packet-search")
        await expect(page.locator("#room-packet-title")).to_be_visible()
        if nonempty:
            await page.locator("#room-packet-filter").select_option("UDP")
            await search.fill("53")
            packets = page.locator("#room-activity-table tbody button")
            await expect(packets).to_have_count(2)
            await packets.first.press("Enter")
            passed("packet selection produces no uncaught page error", not errors)
            await expect(page.locator("#room-packet-details-title")).to_be_focused()
            await expect(page.locator("#room-packet-fields")).to_contain_text("198.51.100.20:53")
            await expect(page.locator("#room-packet-fields")).to_contain_text("Completed · source exhausted")
            quality = page.locator("#room-packet-fields .packet-quality-summary")
            await expect(quality).to_have_attribute("data-quality", "unknown")
            await expect(quality).to_contain_text("No matched managed receipt · coverage unknown")
            await expect(page.locator("#room-packet-fields")).to_contain_text(
                "Saved packet metadata · native protocol dissection not established in this view")
            for width, height in ((1440, 1000), (375, 812)):
                await page.set_viewport_size({"width": width, "height": height})
                await expect(quality).to_be_visible()
                fits = await quality.evaluate("n => n.scrollWidth <= n.clientWidth + 1")
                passed("native packet evidence quality fits viewport " + str(width), fits)
            await page.set_viewport_size({"width": 1440, "height": 1000})

            await page.locator("#room-packet-details .packet-evidence-guide").press("Enter")
            guide_heading = page.locator("#packet-evidence-glossary")
            await expect(page.locator("#workspace-help")).to_be_visible()
            await expect(guide_heading).to_be_focused()
            guide = guide_heading.locator("..")
            await expect(guide).to_contain_text("Unknown is not zero.")
            await expect(guide).to_contain_text("not proof that all network traffic was visible or retained")
            for width, height in ((1440, 1000), (375, 812)):
                await page.set_viewport_size({"width": width, "height": height})
                await expect(guide_heading).to_be_visible()
                fits = await guide.evaluate("n => n.scrollWidth <= n.clientWidth + 1")
                passed("native packet evidence guide fits viewport " + str(width), fits)
            await page.set_viewport_size({"width": 1440, "height": 1000})
            await page.go_back()
            await expect(page.locator("#workspace-analysis")).to_be_visible()
            await expect(page.locator("#room-packet-title")).to_be_focused()
            await expect(quality).to_be_visible()
            passed("native packet evidence guide opens by keyboard and returns to the packet view")
            await expect(page.locator("#room-packet-related-title")).to_be_visible()
            await expect(page.locator("#room-packet-related-guide")).to_be_hidden()
            await expect(page.locator("#room-packet-related-list code")).to_have_count(0)
            await expect(page.locator("#room-packet-related-list button")).to_have_count(0)
            await page.locator("#room-packet-return").click()
            await expect(packets.first).to_be_focused()
            await packets.first.press("Enter")
            await search.fill("65535")
            await expect(page.locator("#room-packet-status")).to_contain_text("No packets match")
            await expect(page.locator("#room-packet-selection-status")).to_contain_text("hidden by the current search or filter")
            await expect(page.locator("#room-packet-details")).to_be_hidden()
            await expect(page.locator("#room-packet-fields")).to_be_empty()
            await expect(search).to_be_focused()
            await search.fill("")
            await expect(page.locator("#room-packet-selection-status")).to_be_empty()
            await page.locator("#room-packet-filter").select_option("all")
        else:
            await expect(search).to_be_disabled()
            await expect(page.locator("#room-packet-status")).to_contain_text("No saved packet metadata")
        passed("packet inspector respects saved traffic, filters, and keyboard focus " + str(nonempty))
        traffic_views = page.locator("#workspace-analysis #room-traffic-grid .room-visual")
        await expect(traffic_views).to_have_count(8)
        await expect(page.locator("#room-traffic-grid .room-visual-state")).to_have_count(8)
        await expect(page.locator("#room-traffic-grid .room-direction-unknown")).to_have_count(1)
        for index in range(8):
            details = traffic_views.nth(index).locator(":scope > details")
            disclosure = details.locator(":scope > summary")
            await expect(disclosure).to_have_text("Source and coverage details")
            await expect(details.locator(".room-meta")).to_be_hidden()
            await disclosure.focus()
            await page.keyboard.press("Enter")
            await expect(details.locator(".room-meta")).to_be_visible()
            for label in ("source:", "vantage: unknown", "last update:", "unit:", "quality:"):
                await expect(details.locator(".room-meta")).to_contain_text(label)
            await page.keyboard.press("Enter")
            await expect(details.locator(".room-meta")).to_be_hidden()
        passed("eight traffic views expose source and quality through keyboard-operable disclosures")
        for retired in ("inventory-file", "clamav-file", "osquery-file"):
            await expect(page.locator("#" + retired)).to_have_count(0)
        await expect(page.locator("#inventory-automation")).to_be_visible()
        passed("local companion cards no longer require manual file uploads")
        if nonempty:
            await expect(page.locator("#room-home-summary")).to_contain_text("2 stored metadata events")
            await expect(page.locator("#room-traffic-grid")).to_contain_text("200 reported bytes")
            await expect(page.locator("#room-traffic-grid .room-empty-plot")).to_have_count(1)
            await expect(page.locator("#room-traffic-grid .room-empty-plot")).to_contain_text("No TCP flag observations returned")
            await expect(page.locator("#room-traffic-grid svg[role=img]")).to_have_count(1)
            await expect(page.locator("#room-traffic-grid .room-visual-state.is-data")).to_have_count(7)
            await page.locator("#workspace-tab-reports").click()
            await review_local_inventory(page)
            await page.locator("#reports-advanced > summary").click()
            await expect(page.locator("#hud-export-download")).to_have_count(0)
            await expect(page.locator("#reports-json")).to_be_visible()
            await expect(page.locator("#reports-csv")).to_be_visible()
            # Local reports replaced the hosted export UI. Preserve a real
            # HTTP check of the intentionally retained compatibility endpoint.
            summary_status, summary_headers, summary_body = request(
                port, "/api/hud-snapshot", password=password)
            passed("retained summary HTTP boundary", summary_status == 200 and
                   summary_headers.get("Cache-Control") == "no-store" and len(summary_body) <= 16384)
            summary_text = summary_body.decode("utf-8")
            summary = json.loads(summary_text)
            passed("local-only Reports preserves the address-free compatibility endpoint",
                   summary["schema"] == "megalodon-hud-snapshot-v1" and
                   summary["events"] == 2 and summary["findings"] == 2 and
                   summary["reported_bytes"] == "200" and
                   "192.0.2." not in summary_text and "198.51.100." not in summary_text)
            await expect(page.locator("#hud-export-preview")).to_have_count(0)
            await page.locator("#workspace-tab-findings").click()
            # This standalone legacy-store fixture has no managed Findings service.
            # The active workbench must refuse unavailable evidence, rather than
            # rendering the retired compatibility table as a competing feed.
            await expect(page.locator("#findings-workbench")).to_be_visible()
            await expect(page.locator("#fw-status")).to_have_attribute("data-state", "unavailable")
            await expect(page.locator("#fw-analyze")).to_be_disabled()
            passed("unmanaged Findings stays unavailable without inventing a healthy empty feed")
            await sample("findings")
            await page.locator("#workspace-tab-live").click()
            await page.locator(".ops-range > summary").click()
            await page.locator("#room-range").select_option("hour")
            await page.locator("#room-apply").click()
            await expect(page.locator("#room-refresh")).to_be_enabled()
            await expect(page.locator("#room-coverage")).to_have_text("Unavailable")
            await expect(page.locator("#room-count")).to_have_text("Unavailable")
            passed("time filter does not turn missing coverage into zero traffic")
            await page.locator("#room-range").select_option("recorded")
            await page.locator("#room-apply").click()
            await expect(page.locator("#room-refresh")).to_be_enabled()
            await expect(page.locator("#room-home-summary")).to_contain_text("2 stored metadata events")
            await page.locator(".ops-range > summary").click()
        else:
            await expect(page.locator("#room-traffic-grid")).to_contain_text("This chart has no qualified values")
            await expect(page.locator("#room-traffic-grid .room-empty-plot")).to_have_count(6)
            await expect(page.locator("#room-traffic-grid .room-empty-plot[role=img]").first).to_have_attribute("aria-label", re.compile("no synthetic values", re.I))
            passed("empty traffic visuals contain no synthetic series", True)
        await page.locator("#workspace-tab-reports").click()
        # This fixture has no managed recording runtime. A visual report must
        # not silently fall back to the small dashboard snapshot.
        await expect(page.locator("#reports-create")).to_be_disabled()
        await expect(page.locator("#reports-save")).to_be_disabled()
        await expect(page.locator("#reports-print")).to_be_disabled()
        await expect(page.locator("#reports-document")).to_be_hidden()
        await expect(page.locator("#room-report-preview")).to_have_count(0)
        passed("Reports requires managed history and never invents a browser snapshot report")
        await page.locator("#workspace-tab-live").click()
        await expect(page.locator("#workspace-live")).to_be_visible()
        passed("persistent HUD tab returns to the visual workspace")
        await page.locator("#workspace-tab-analysis").click()
        await page.locator('details[aria-labelledby="offline-title"] > summary').click()
        if not nonempty:
            await expect(page.locator("#events")).to_contain_text("No detections recorded.")
            await expect(page.locator("#offline-empty")).to_be_visible()
            passed("empty database and unselected offline states")
            await check_no_pc_collector()
            passed("empty page has no script errors or nonlocal requests", not errors and not violations)
            return

        rows = page.locator("#events tr")
        passed("nonempty five-cell semantic rows", await rows.count() == 2 and
               await rows.evaluate_all("rs => rs.every(r => r.cells.length === 5 && r.cells[0].firstElementChild.tagName === 'TIME')"))
        # Native keyboard activation of the real skip link, not a replacement DOM.
        await page.locator(".skip-link").focus()
        await page.keyboard.press("Enter")
        passed("skip-link keyboard target", await page.evaluate("document.activeElement.id") == "room-findings-title")
        await expect(page.locator("#workspace-findings")).to_be_visible()
        # The corrected skip link opens Findings. Historical search belongs to
        # Evidence, so follow that visible navigation before filling its input.
        await page.locator("#workspace-tab-analysis").click()
        await expect(page.locator("#workspace-analysis")).to_be_visible()
        await page.locator("#filter-query").fill("no-synthetic-match")
        await expect(page.locator("#events")).to_contain_text("No detections match these filters.")
        await page.locator("#clear-filters").click()
        passed("local search and clear", await rows.count() == 2)
        await page.locator("#workspace-tab-analysis").click()
        await expect(page.locator("#workspace-live")).to_be_hidden()
        await expect(page.locator("#workspace-analysis")).to_be_visible()
        await page.locator('#ingestion-runs-panel > summary').click()
        await expect(page.locator('#ingestion-runs-status')).to_contain_text('1 newest receipt')
        await page.locator('#ingestion-source').select_option('sample')
        await expect(page.locator('#ingestion-runs-status')).to_have_text('No recorded sample runs')
        await page.locator('#ingestion-source').select_option('jsonl')
        await expect(page.locator('#ingestion-runs-status')).to_contain_text('1 newest jsonl receipt')
        await expect(page.locator('#ingestion-runs-list')).to_contain_text('jsonl')
        await page.locator('#ingestion-source').select_option('all')
        await expect(page.locator('#ingestion-runs-status')).to_contain_text('1 newest receipt')
        passed('real browser source filter shows qualified stored receipts')
        await expect(page.locator("#offline-content")).to_be_visible()
        offline_text = await page.locator("#offline-content").inner_text()
        passed("real offline projection excludes addresses", "203.0.113." not in offline_text and
               "synthetic.jsonl" not in offline_text and "flow" in offline_text)
        await page.locator('details[aria-labelledby="reference-title"] > summary').click()
        await page.locator("#reference-port").fill("443")
        await page.locator("#reference-port-form button").click()
        await expect(page.locator("#reference-status")).to_contain_text("Reference context loaded for tcp/443")
        await page.locator("#reference-clear").click()
        await expect(page.locator("#reference-status")).to_contain_text("Displayed context cleared")
        passed("real IANA lookup and browser-only clear")

        async def fail(route):
            await route.abort("failed")

        # The read-only dashboard fixture deliberately has no local runtime
        # workflow feed. Static capability profiles still load under Setup.
        await page.route("**/api/integrations?*", fail)
        await page.locator("#workspace-tab-interfaces").click()
        await expect(page.locator("#workspace-analysis")).to_be_hidden()
        await expect(page.locator("#workspace-interfaces")).to_be_visible()
        await expect(page.locator("#integrations-status")).to_contain_text("Unable to read local workflow status")
        await page.locator("#integrations-query").fill("no-synthetic-match")
        await expect(page.locator("#integrations-status")).to_contain_text("Unable to read local workflow status")
        await expect(page.locator("#integrations-cards .workflow-card")).to_have_count(0)
        passed("unavailable live Sensors state survives filtering without invented tool observations")
        await page.locator("#integrations-clear").click()
        await page.locator("#workspace-tab-setup").click()
        await review_health_cards(page)
        await page.locator("#settings-tab-apps").click()
        search = page.locator("#apps-setup-query")
        await search.fill("packets")
        await expect(page.locator(".apps-setup-card:visible")).to_have_count(1)
        card = page.locator("#setup-app-tshark")
        await card.locator("summary").first.click()
        await expect(card.locator(".app-route-label")).to_have_text("Ubuntu package")
        await expect(card.locator(".app-route-purpose")).to_contain_text("TShark only")
        await expect(card.locator(".app-observations dt")).to_have_text(["Presence", "Process", "HUD capture"])
        await expect(card.get_by_role("button", name="Check presence of Wireshark / TShark")).to_be_visible()
        for width in (375, 1440):
            await page.set_viewport_size({"width": width, "height": 1000})
            fits = await card.evaluate("""el => el.scrollWidth <= el.clientWidth + 1
                && el.getBoundingClientRect().right <= innerWidth + 1""")
            passed(f"Linux app route and controls fit at {width}px", fits)
        # Repeating the same fragment does not emit another hashchange.
        apps_toggle = page.locator("#hz-apps-toggle")
        if await apps_toggle.is_visible() and not await page.locator("#app-rail").is_visible():
            await apps_toggle.click()
            await expect(apps_toggle).to_have_attribute("aria-expanded", "true")
        app_link = page.locator('[data-app-rail="tshark"]')
        await app_link.click()
        await expect(page).to_have_url(re.compile(r"#setup-app-tshark$"))
        await expect(search).to_have_value("")
        await search.fill("baseline")
        await page.locator('[data-apps-filter="missing"]').click()
        await expect(card).to_be_hidden()
        await app_link.press("Enter")
        await expect(search).to_have_value("")
        await expect(page.locator('[data-apps-filter="all"]')).to_have_attribute("aria-pressed", "true")
        await expect(card.locator(".app-route-purpose")).to_be_visible()
        await expect(card.locator("summary").first).to_be_focused()
        passed("repeated app link reveals the filtered card and restores keyboard focus")
        await card.locator("summary").first.click()
        await page.locator("#settings-tab-advanced").click()
        await page.locator("#ops-advanced-setup > summary").click()
        await expect(page.locator("#workflow-reference-status")).to_contain_text("Integration map unavailable")
        await page.unroute("**/api/integrations?*", fail)
        async with page.expect_response("**/api/integrations?platform=linux") as map_response:
            await page.locator("#integrations-load").click()
        profile = await (await map_response.value).json()
        await expect(page.locator("#workflow-reference-status")).to_contain_text("loaded linux documentation profile")
        passed("real static capability profile recovers independently in Setup",
               profile["selected_platform"] == "linux" and len(profile["workflows"]) == 12)
        legend = await page.locator("#ops-advanced-setup .app-state-legend").inner_text()
        passed("presence legend explains bounded green red and gray states",
               all(label in legend for label in ("Found candidate", "Not found", "Not checked")))

        async def slow(route):
            await asyncio.sleep(1)
            await route.continue_()

        await page.route("**/api/integrations?*", slow)
        await page.locator("#integrations-platform").select_option("windows")
        await expect(page.locator("#workflow-reference-status")).to_contain_text("Selected profile windows is not loaded")
        await page.locator("#integrations-load").click()
        await expect(page.locator("#integrations-load")).to_be_disabled()
        await expect(page.locator("#integrations-platform")).to_be_disabled()
        # Presence filtering remains in Setup; the query field belongs to Sensors.
        await page.locator("#integrations-presence-filter").select_option("unknown")
        await expect(page.locator("#workflow-reference-status")).to_contain_text("Loading the static windows")
        await expect(page.locator("#workflow-reference-status")).to_contain_text("loaded linux documentation profile")
        await expect(page.locator("#workflow-reference-status")).to_contain_text("loaded windows documentation profile")
        await expect(page.locator("#integrations-load")).to_be_enabled()
        await page.unroute("**/api/integrations?*", slow)
        passed("pending Setup capability profile preserves its prior snapshot during real request delay")

        await page.locator("#workspace-tab-analysis").click()
        await expect(page.locator("#workspace-analysis")).to_be_visible()
        saved_rows = await page.locator("#events").inner_text()
        saved_time = await page.locator("#updated").get_attribute("datetime")
        await page.route("**/api/summary", fail)
        await page.route("**/api/events?*", slow)
        before = dict(counts)
        await page.locator("#refresh-button").click()
        await asyncio.sleep(0.2)
        passed("failed peer retains refresh guard", await page.evaluate("state.refreshing") and
               await page.locator("#refresh-button").is_disabled())
        await expect(page.locator("#trust-strip")).to_have_class("trust-strip stale")
        expected_counts = dict(before)
        expected_counts["summary"] += 1
        expected_counts["events"] += 1
        passed("failed refresh preserves rows time and one request pair",
               await page.locator("#events").inner_text() == saved_rows and
               await page.locator("#updated").get_attribute("datetime") == saved_time and
               counts == expected_counts)
        await page.unroute("**/api/summary", fail)
        await page.unroute("**/api/events?*", slow)
        await page.locator("#refresh-button").click()
        await expect(page.locator("#trust-strip")).to_have_class("trust-strip paused")
        passed("real-backend refresh recovers after fault")

        # The real requestJSON AbortController must expire a held HTTP response.
        from playwright.async_api import Error as BrowserError
        timeout_finished = asyncio.Event()

        async def exceed_timeout(route):
            try:
                await asyncio.sleep(6)
                await route.continue_()
            except BrowserError:
                pass  # The application may already have cancelled this intercepted request.
            finally:
                timeout_finished.set()

        await page.route("**/api/summary", exceed_timeout)
        saved_time = await page.locator("#updated").get_attribute("datetime")
        await page.locator("#refresh-button").click()
        await expect(page.locator("#trust-strip")).to_have_class("trust-strip stale", timeout=8000)
        passed("real request helper timeout preserves prior data",
               await page.locator("#updated").get_attribute("datetime") == saved_time and
               await page.locator("#events").inner_text() == saved_rows)
        await asyncio.wait_for(timeout_finished.wait(), timeout=3)
        await page.unroute("**/api/summary", exceed_timeout)
        await page.locator("#refresh-button").click()
        await expect(page.locator("#trust-strip")).to_have_class("trust-strip paused")
        passed("timeout recovery uses real backend")
        await sample("recovered")

        # Use an actual headed browser-window state transition under Xvfb; do not override document.hidden.
        REPORT["native_stimulus"] = "Browser.setWindowBounds:minimized/normal"
        REPORT["stage"] = "resume-before-native-visibility"
        await page.locator("#pause-button").click()
        await expect(page.locator("#trust-strip")).to_have_class("trust-strip current")
        REPORT["stage"] = "minimize-native-dashboard-window"
        REPORT["native_window_after_minimize"] = await set_native_window_state(page, "minimized")
        try:
            REPORT["stage"] = "wait-native-hidden-and-idle"
            await wait_native_visibility(page, True)
            await wait_refresh_idle(page, "hidden")
            hidden_counts = dict(counts)
            await sample("hidden")
            await asyncio.sleep(2.4)
            passed("native hidden window suspends polling", counts == hidden_counts)
            await sample("hidden-idle")
        finally:
            REPORT["stage"] = "restore-native-dashboard-window"
            REPORT["native_window_after_restore"] = await set_native_window_state(page, "normal")
        REPORT["stage"] = "wait-native-visible-and-idle"
        await wait_native_visibility(page, False)
        await wait_refresh_idle(page, "visible")
        await expect(page.locator("#trust-strip")).to_have_class("trust-strip current")
        await page.locator("#pause-button").click()
        passed("native foreground resumes polling", counts["summary"] > hidden_counts["summary"])
        await sample("restored")
        passed("desktop command center remains viewport-pinned", await page.evaluate("""() => {
            const shell = document.querySelector('.shell').getBoundingClientRect();
            const scroller = document.querySelector('.workspace-scroll');
            return shell.top >= -1 && shell.bottom <= innerHeight + 1
                && getComputedStyle(document.documentElement).overflow === 'hidden'
                && getComputedStyle(document.body).overflow === 'hidden'
                && getComputedStyle(scroller).overflowY === 'auto';
        }"""))
        REPORT["stage"] = "mobile-layout-and-focus"
        await page.set_viewport_size({"width": 375, "height": 812})
        passed("mobile page fits viewport", await page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"))
        passed("mobile workspace uses document scrolling", await page.evaluate("""() => {
            return getComputedStyle(document.documentElement).overflowY === 'auto'
                && getComputedStyle(document.body).overflowY === 'visible'
                && getComputedStyle(document.querySelector('.workspace-scroll')).overflowY === 'visible'
                && document.scrollingElement.scrollHeight > innerHeight;
        }"""))
        await page.locator("#filter-query").focus()
        passed("rendered keyboard focus", await page.locator("#filter-query").evaluate(
            "el => document.activeElement === el && getComputedStyle(el).outlineStyle !== 'none'"))
        passed("mobile header scrolls away to expose focused controls", await page.evaluate("""() => {
            const field = document.querySelector('#filter-query').getBoundingClientRect();
            return document.scrollingElement.scrollTop > 0 && field.top >= 0 && field.bottom <= innerHeight
                && document.querySelector('.topbar').getBoundingClientRect().bottom < 0;
        }"""))
        await page.set_viewport_size({"width": 1440, "height": 1000})
        await page.locator("#workspace-tab-live").click()
        REPORT["zoom_equivalent_viewports"] = {}
        for level, width, height in ((200, 720, 500), (400, 360, 250)):
            await page.set_viewport_size({"width": width, "height": height})
            metrics = await page.evaluate("""() => ({
                width: innerWidth, height: innerHeight,
                root_scroll_width: document.documentElement.scrollWidth,
                workspace_scroll: getComputedStyle(document.querySelector('.workspace-scroll')).overflowY,
                page_scroll: getComputedStyle(document.documentElement).overflowY
            })""")
            REPORT["zoom_equivalent_viewports"][str(level)] = metrics
            passed(f"{level} percent zoom-equivalent viewport preserves HUD navigation and page scroll",
                   await page.locator("#workspace-tab-live").is_visible() and
                   await page.locator("#workspace-tab-live").get_attribute("aria-selected") == "true" and
                   metrics["width"] == width and metrics["height"] == height and
                   metrics["root_scroll_width"] <= metrics["width"] + 1 and
                   metrics["workspace_scroll"] == "visible" and metrics["page_scroll"] == "auto")
        await page.set_viewport_size({"width": 1440, "height": 1000})
        if nonempty:
            # Shared polish must preserve every workspace, including keyboard
            # navigation and long evidence in the narrow-screen layout.
            REPORT["stage"] = "all-workspace-reflow"
            for width, height in ((1440, 1000), (375, 812)):
                await page.set_viewport_size({"width": width, "height": height})
                for workspace in ("live", "findings", "interfaces", "setup", "reports", "analysis", "intel", "help"):
                    tab = page.locator(f"#workspace-tab-{workspace}")
                    await tab.focus()
                    await page.keyboard.press("Enter")
                    await expect(tab).to_have_attribute("aria-selected", "true")
                    await expect(page.locator(f"#workspace-{workspace}")).to_be_visible()
                    passed(f"{workspace} workspace fits {width}px and opens from the keyboard",
                           await page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"))
                    if workspace == "intel":
                        directory = page.locator("#ki-directory")
                        cards = directory.locator("li:visible")
                        search = directory.get_by_role("searchbox")
                        pin = directory.get_by_label("Pin Ubuntu", exact=True)
                        only = directory.get_by_label("Pinned only", exact=True)
                        await expect(cards).to_have_count(19)
                        topics = directory.locator("#ki-categories")
                        patches = topics.get_by_role("button", name="Patch notices")
                        await patches.click()
                        await expect(cards).to_have_count(6)
                        await expect(patches).to_have_attribute("aria-pressed", "true")
                        await expect(patches.locator("progress")).to_have_attribute("max", "19")
                        await search.fill("aPpLe")
                        await expect(patches.locator("progress")).to_have_attribute("max", "2")
                        await expect(patches.locator(".ki-topic-share")).to_have_text("50%")
                        await expect(cards).to_have_count(1)
                        await patches.click()
                        await expect(cards).to_have_count(2)
                        await search.fill("ubuntu")
                        await pin.check()
                        await only.check()
                        await search.fill("incidents")
                        await expect(cards).to_have_count(0)
                        await directory.get_by_role("button", name="Reset filters").click()
                        await expect(cards).to_have_count(19)
                        await expect(pin).to_be_checked()
                        await only.check()
                        await expect(cards).to_have_count(1)
                        await only.uncheck()
                        await pin.uncheck()
                        await review_notice_timeline(page, width)
                # Focusing the final app must reveal it within the scroll rail;
                # keyboard users must not lose it behind clipping or a mask.
                apps_toggle = page.locator("#hz-apps-toggle")
                if await apps_toggle.is_visible() and not await page.locator("#app-rail").is_visible():
                    await apps_toggle.press("Enter")
                    await expect(page.locator("#app-rail")).to_be_visible()
                app = page.locator(".app-rail-items .app-dot-chip").last
                await app.focus()
                passed(f"last app remains visible with keyboard focus at {width}px", await app.evaluate("""el => {
                    const rail = el.closest('.app-rail-items');
                    const r = rail.getBoundingClientRect(), e = el.getBoundingClientRect();
                    const style = getComputedStyle(el), mask = getComputedStyle(rail).maskImage;
                    return document.activeElement === el && style.outlineStyle !== 'none'
                        && parseFloat(style.outlineWidth) > 0 && mask === 'none'
                        && e.left >= r.left - 1 && e.right <= r.right + 1;
                }"""))
            await page.set_viewport_size({"width": 1440, "height": 1000})
            await page.locator("#workspace-tab-live").click()
        passed("no page script errors or nonlocal page requests", not errors and not violations)
        await check_no_pc_collector()
        await sample("all-workspaces")
    finally:
        await context.close()
    await sample("context-closed")


async def exercise_endpoint_facts(browser, port: int, password: str) -> None:
    """Render shipped facts UI with inert API fixtures; HTTP storage tests are separate."""
    from playwright.async_api import expect
    from test_dashboard_operations_ui import operations_fixture, facts_fixture

    origin=f'http://127.0.0.1:{port}'
    context=await browser.new_context(viewport={'width':1440,'height':1000},reduced_motion='reduce',service_workers='block')
    mode=['ready'];seen=asyncio.Event();release=asyncio.Event();answered=asyncio.Event();requests=[];errors=[];violations=[]
    async def local_fixture(route):
        target=urlsplit(route.request.url);requests.append((target.path,route.request.method))
        if target.scheme!='http' or target.netloc!=f'127.0.0.1:{port}':
            violations.append('nonlocal facts journey request');await route.abort();return
        if target.path=='/api/operations':
            value=operations_fixture();value['observed_at']=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
        elif target.path=='/api/defense':
            await route.fulfill(status=503,content_type='application/json',body='{}');return
        elif target.path=='/api/intelligence/context':
            if mode[0]=='hold':seen.set();await release.wait()
            if mode[0]=='unavailable':
                await route.fulfill(status=422,content_type='application/json',body='{}');return
            value=facts_fixture();now=int(time.time());value.update(as_of=now,window={'start':now-3600,'end':now})
            value['dependencies'][0]['expires_at']=now+100
            value['groups'][0].update(first_observed_at=now-10,last_observed_at=now-10)
            value.pop('snapshot_sha256');value['snapshot_sha256']=hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        else:
            await route.continue_();return
        try:
            await route.fulfill(status=200,content_type='application/json',body=json.dumps(value))
        finally:
            if target.path=='/api/intelligence/context' and seen.is_set():answered.set()
    await context.route('**/*',local_fixture)
    page=await context.new_page();page.set_default_timeout(10000);page.on('pageerror',lambda _:errors.append('page error'))
    try:
        await page.goto(origin+'/');await page.locator('#password').fill(password);await page.locator('#submit').click()
        await page.locator('details.task-fold:has(> .ops-investigation) > summary').press('Enter')
        await expect(page.locator('#ops-lens-title')).to_be_visible()
        await expect(page.locator('#ops-endpoint-list .ops-endpoint')).to_have_count(2)
        await page.locator('#ops-endpoint-list .ops-endpoint').nth(1).click()
        await expect(page.locator('#ops-facts-read')).to_be_enabled()
        await page.locator('#ops-facts-read').click();await expect(page.locator('#ops-facts')).to_be_visible()
        await expect(page.locator('#ops-facts')).to_contain_text('updates, not unique connections')
        await expect(page.locator('#ops-facts')).to_contain_text('Sensors disagree')
        await expect(page.locator('#ops-facts')).to_contain_text('attack@2026-08-05:T1046')
        await expect(page.locator('#ops-facts-status')).to_contain_text('No AI request was made')
        passed('native endpoint facts render while response controls are unavailable')
        for width in (1440,390):
            await page.set_viewport_size({'width':width,'height':1000})
            await page.locator('#ops-facts-read').scroll_into_view_if_needed()
            for title, label in (('ops-facts-title', 'endpoint facts'),
                                 ('address-investigation-title', 'address investigation')):
                section=page.locator(f'section[aria-labelledby="{title}"]')
                await expect(section).to_have_count(1)
                await expect(section).to_be_visible()
                fits=await section.evaluate('(n)=>n.scrollWidth<=n.clientWidth+1')
                passed('native '+label+' reflow '+str(width),fits)
        mode[0]='hold';await page.locator('#ops-facts-read').click();await asyncio.wait_for(seen.wait(),timeout=5)
        await page.locator('#ops-endpoint-list .ops-endpoint').nth(0).click()
        await page.locator('#ops-endpoint-list .ops-endpoint').nth(1).click()
        release.set();await asyncio.wait_for(answered.wait(),timeout=5)
        await expect(page.locator('#ops-facts')).to_be_hidden()
        await expect(page.locator('#ops-facts-status')).to_contain_text('Select Read retained facts')
        passed('native A-to-B-to-A selection hides and rejects a late facts request')
        mode[0]='ready';await page.locator('#ops-facts-read').click();await expect(page.locator('#ops-facts')).to_be_visible()
        mode[0]='unavailable';await expect(page.locator('#ops-facts')).to_be_hidden(timeout=10000)
        await expect(page.locator('#ops-facts-status')).to_contain_text('unavailable')
        passed('native failed source refresh hides retained facts')
        passed('native facts journey makes no intelligence or defense POST',not any(method=='POST' and path.startswith(('/api/intelligence','/api/defense')) for path,method in requests))
        passed('native facts journey has no uncaught page error',not errors)
        passed('native facts journey stays on the fixture origin',not violations)
    finally:
        release.set();await context.close()


async def run() -> None:
    from playwright.async_api import async_playwright
    from importlib.metadata import version
    if sys.platform != "linux" or os.geteuid() == 0:
        raise RuntimeError("unprivileged Linux required")
    REPORT.update(python=platform.python_version(), os=platform.freedesktop_os_release().get("PRETTY_NAME"),
                  sqlite=sqlite3.sqlite_version, playwright=version("playwright"),
                  sandbox_requested=True, headed=True, reduced_motion="reduce",
                  viewports=[[1440, 1000], [375, 812]])
    with sqlite3.connect(":memory:") as connection:
        REPORT["sqlite_source_id"] = connection.execute("select sqlite_source_id()").fetchone()[0]
    REPORT["commit"] = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, timeout=5).strip()
    REPORT["tree"] = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True, timeout=5).strip()
    prior_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="megalodon-browser-") as temp:
            root = Path(temp)
            missing, missing_db = config(root, "missing")
            unsafe_startup(missing, missing_db)
            empty, empty_db = config(root, "empty")
            result = cli(
                "run", "--config", str(empty), "--source", "jsonl",
                "--max-events", "100", stdin="",
            )
            passed("empty fixture writer completed", result["status"] == "completed")
            populated, populated_db = config(root, "populated")
            events = [{"observed_at": "2026-01-01T00:00:00+00:00", "src_ip": f"192.0.2.{n}",
                       "dst_ip": "198.51.100.20", "protocol": "UDP", "src_port": 40000,
                       "dst_port": 53, "dns_query_length": 90, "byte_count": 100} for n in (10, 11)]
            result = cli(
                "run", "--config", str(populated), "--source", "jsonl",
                "--max-events", "100",
                stdin="".join(json.dumps(event) + "\n" for event in events),
            )
            passed("real ingestion produced complete synthetic evidence", result["status"] == "completed"
                   and result["processed"] == 2 and result["detections"] == 2 and result["actions"] == 2)
            offline = offline_fixture(root)
            async with async_playwright() as playwright:
                # No download, executable override, sandbox disable, or policy workaround.
                browser = await playwright.chromium.launch(channel="chrome", headless=False,
                                                            chromium_sandbox=True, timeout=20000)
                REPORT["browser"] = browser.version
                try:
                    for settings, db, nonempty in ((empty, empty_db, False), (populated, populated_db, True)):
                        original = hashlib.sha256(db.read_bytes()).hexdigest()
                        with dashboard(settings, offline if nonempty else None) as (port, password, server_pid):
                            passed("unauthenticated telemetry refused " + str(nonempty),
                                   request(port, "/api/events?limit=5")[0] == 401)
                            status, headers, body = request(port, "/api/events?limit=5", password=password)
                            records = json.loads(body)
                            passed("five-field HTTP projection " + str(nonempty), status == 200 and
                                   len(records) == (2 if nonempty else 0) and all(set(row) ==
                                   {"detected_at", "rule_id", "severity", "src_ip", "message"} for row in records))
                            passed("HTTP security headers " + str(nonempty), headers.get("Cache-Control") == "no-store" and
                                   "unsafe-inline" not in headers.get("Content-Security-Policy", "unsafe-inline") and
                                   headers.get("X-Content-Type-Options") == "nosniff")
                            for query in ("limit=0", "limit=201", "limit=1&limit=2", "extra=1", "limit=x"):
                                passed("query refusal " + query + " " + str(nonempty),
                                       request(port, "/api/events?" + query, password=password)[0] == 400)
                            for label, hosts in (("missing", []), ("foreign", ["foreign.invalid"]),
                                                 ("wrong-port", ["127.0.0.1:1"]),
                                                 ("duplicate", [f"127.0.0.1:{port}", f"127.0.0.1:{port}"])):
                                passed("Host refusal " + label + " " + str(nonempty),
                                       request(port, "/api/summary", hosts, password=password)[0] == 400)
                            await exercise(browser, port, password, nonempty, server_pid)
                            if nonempty:
                                await review_host_check_return(browser)
                                await review_platform_receipts(browser)
                                await exercise_endpoint_facts(browser,port,password)
                                from browser_startup_ux import exercise_startup_ux
                                await exercise_startup_ux(browser,port,password,passed)
                                from browser_model_library import exercise_model_library
                                await exercise_model_library(browser,port,password,passed)
                                from browser_connection_lens import exercise_connection_lens
                                await exercise_connection_lens(browser,port,password,passed)
                                from browser_address_map import exercise_address_map
                                await exercise_address_map(browser,port,password,passed)
                                from browser_workflow_overview import exercise_workflow_overview
                                await exercise_workflow_overview(browser,port,password,passed)
                                from browser_host_findings import exercise_host_findings
                                await exercise_host_findings(browser,port,password,passed)
                                from browser_findings_workbench import exercise_findings_workbench
                                await exercise_findings_workbench(browser,port,password,passed)
                        passed("main database bytes unchanged " + str(nonempty),
                               hashlib.sha256(db.read_bytes()).hexdigest() == original)
                finally:
                    await browser.close()
    finally:
        os.umask(prior_umask)
    REPORT.pop("stage", None)
    REPORT["status"] = "passed"


if __name__ == "__main__":
    try:
        asyncio.run(asyncio.wait_for(run(), timeout=180))
    except Exception as error:
        # Synthetic test stage names aid diagnosis without dumping app rows/paths.
        REPORT["failure"] = type(error).__name__
        sites = [frame.lineno for frame in traceback.extract_tb(error.__traceback__)
                 if frame.filename == __file__]
        REPORT["failure_line"] = sites[-1] if sites else None
        for needle, code in (("unsafe-eval", "CSP_EVAL_REFUSED"),
                             ("state is not defined", "STATE_SCOPE_UNAVAILABLE"),
                             ("Execution context was destroyed", "CONTEXT_DESTROYED"),
                             ("Target page, context or browser has been closed", "TARGET_CLOSED")):
            if needle in str(error):
                REPORT["driver_error_code"] = code
                break
        if isinstance(error, AssertionError):
            REPORT["failure_check"] = str(error)[:160]
    finally:
        print("MEGALODON_BROWSER_ACCEPTANCE " + json.dumps(REPORT, sort_keys=True), flush=True)
    raise SystemExit(0 if REPORT["status"] == "passed" else 1)
