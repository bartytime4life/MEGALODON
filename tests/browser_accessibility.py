"""Scan the assembled HUD and sign-in page with a pinned, hash-locked axe-core.

Every reply is synthetic and intercepted locally: no live service, host action
or network request leaves the page. The scan runs WCAG 2.0, 2.1 and 2.2 level
A and AA rules and fails on any serious or critical violation.

Automated rules do not complete a WCAG audit. A screen-reader walkthrough
remains a separate, recorded human check; this scan does not claim it.

Usage: python tests/browser_accessibility.py ENGINE.tgz DESTINATION
"""
import asyncio
import base64
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from megalodon.dashboard_assets import DASHBOARD_CSS, DASHBOARD_JS, INDEX_HTML  # noqa: E402
from megalodon.dashboard_signin import SIGNIN_CSS, SIGNIN_HTML, SIGNIN_JS  # noqa: E402

AXE_VERSION = "4.14.1"
AXE_TARBALL = f"axe-core-{AXE_VERSION}.tgz"
AXE_URL = f"https://registry.npmjs.org/axe-core/-/{AXE_TARBALL}"
# npm's recorded integrity for the published tarball (SHA-512 of its bytes).
AXE_INTEGRITY = "sha512-FHfa+lmNjQZfJz1q8wKqIDwC6DExcHt/pkjNQb09a3NPjCKg2rhu5qb2S4r76ASyFNNtuFooJpZe37OgudVGtQ=="
AXE_MAX_BYTES = 4 * 1024 * 1024
AXE_SCRIPT = "package/axe.min.js"
WCAG_TAGS = ("wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa")
BLOCKING = ("critical", "serious")
CONTRASTS = ("no-preference", "more")
WIDTHS = (1440, 390)
WORKSPACES = ("live", "findings", "analysis", "interfaces", "reports", "setup", "intel", "help")
SETUP_CATEGORIES = ("overview", "traffic", "storage", "ai", "apps", "advanced")
# Messages that report the outcome of an operator action or a requested check.
# Each must be inside a live region so assistive technology announces changes.
ANNOUNCED_STATUSES = (
    "ai-status", "fw-evidence-context-status", "live-background-status", "network-counterpart-status",
    "network-discovery-status", "ops-block-status", "room-packet-related-status", "security-lab-status",
)
# Not listed: support-wireshark-status sits in a file pinned to a documented model-library source
# checkpoint (tools/check_model_library_install.py); Wireshark action results are already announced
# by the separate support-wireshark-result status region.
ORIGIN = "http://127.0.0.1:18797"


def integrity(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")


def load_engine(path: Path) -> str:
    """Return axe.min.js from the pinned tarball, or refuse with AXE_ENGINE_*."""
    with path.open("rb") as handle:
        data = handle.read(AXE_MAX_BYTES + 1)
    if len(data) > AXE_MAX_BYTES:
        raise SystemExit("AXE_ENGINE_TOO_LARGE")
    if integrity(data) != AXE_INTEGRITY:
        raise SystemExit("AXE_ENGINE_MISMATCH")
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            members = {member.name: member for member in archive.getmembers()}
            manifest, script = members.get("package/package.json"), members.get(AXE_SCRIPT)
            if manifest is None or script is None or not (manifest.isreg() and script.isreg()):
                raise SystemExit("AXE_ENGINE_INVALID")
            version = json.loads(archive.extractfile(manifest).read()).get("version")
            source = archive.extractfile(script).read().decode("utf-8")
    except (tarfile.TarError, OSError, UnicodeDecodeError, ValueError, AttributeError) as error:
        raise SystemExit("AXE_ENGINE_INVALID") from error
    if version != AXE_VERSION:
        raise SystemExit("AXE_ENGINE_INVALID")
    return source


def blocking(violations: list[dict]) -> list[dict]:
    return [violation for violation in violations if violation.get("impact") in BLOCKING]


async def scan(page, label: str, results: list[dict]) -> None:
    value = await page.evaluate(
        "tags => axe.run(document, {runOnly: {type: 'tag', values: tags},"
        " resultTypes: ['violations', 'incomplete']})", list(WCAG_TAGS))
    results.append(dict(view=label, violations=[
        dict(id=item["id"], impact=item["impact"], help=item["help"],
             targets=[node["target"] for node in item["nodes"]],
             summary=[node.get("failureSummary", "") for node in item["nodes"]])
        for item in value["violations"]],
        needs_review=sorted({item["id"] for item in value["incomplete"]}),
        rules=len(value["passes"]) + len(value["violations"]) + len(value["incomplete"])
        + len(value["inapplicable"])))


async def main(engine: Path, destination: Path) -> int:
    from playwright.async_api import async_playwright, expect
    axe = load_engine(engine)
    destination.mkdir(parents=True, exist_ok=True)
    results, checks, errors, requests, silent = [], [], [], [], []

    async def route(request):
        url = request.request.url
        requests.append(url)
        assert url.startswith(ORIGIN + "/"), "unexpected egress"
        assert request.request.method == "GET", "the scan must never start an action"
        bodies = {
            "/assets/dashboard.js": ("application/javascript; charset=utf-8", DASHBOARD_JS),
            "/assets/dashboard.css": ("text/css; charset=utf-8", DASHBOARD_CSS),
            "/assets/sign-in.js": ("application/javascript; charset=utf-8", SIGNIN_JS),
            "/assets/sign-in.css": ("text/css; charset=utf-8", SIGNIN_CSS),
            "/sign-in": ("text/html; charset=utf-8", SIGNIN_HTML),
        }
        path = url[len(ORIGIN):].split("#", 1)[0].split("?", 1)[0]
        if "/api/" in url:
            await request.fulfill(status=503, json={"error": "Synthetic unavailable API"})
        elif path in bodies:
            content_type, body = bodies[path]
            await request.fulfill(content_type=content_type, body=body)
        else:
            await request.fulfill(content_type="text/html; charset=utf-8", body=INDEX_HTML)

    async with async_playwright() as driver:
        browser = await driver.chromium.launch(executable_path="/usr/bin/google-chrome", headless=True,
                                               args=["--disable-background-networking"])
        for contrast in CONTRASTS:
            for width in WIDTHS:
                context = await browser.new_context(viewport={"width": width, "height": 1000}, locale="en-US",
                                                    reduced_motion="reduce", contrast=contrast,
                                                    service_workers="block")
                await context.route("**/*", route)
                page = await context.new_page()
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.set_default_timeout(10000)
                where = f"{contrast} contrast at {width}px"
                await page.goto(ORIGIN + "/sign-in")
                await page.add_script_tag(content=axe)
                await scan(page, f"sign-in · {where}", results)
                await page.goto(ORIGIN + "/")
                await expect(page.locator("#workspace-tab-live")).to_have_attribute("aria-selected", "true")
                await page.add_script_tag(content=axe)
                views = [("workspace", name) for name in WORKSPACES]
                views[6:6] = [("setup", name) for name in SETUP_CATEGORIES]
                for kind, name in views:
                    if kind == "setup" and await page.locator(
                            "#workspace-tab-setup").get_attribute("aria-selected") != "true":
                        await page.locator("#workspace-tab-setup").click()
                    tab = page.locator(f"#{'workspace' if kind == 'workspace' else 'settings'}-tab-{name}")
                    await tab.scroll_into_view_if_needed()
                    await tab.click()
                    await expect(tab).to_have_attribute("aria-selected", "true")
                    # Collapsed sections are hidden from the rules; open every one.
                    await page.evaluate("document.querySelectorAll('details').forEach(d => { d.open = true; })")
                    await scan(page, f"{kind} {name} · {where}", results)
                if contrast == CONTRASTS[0] and width == WIDTHS[0]:
                    silent = await page.evaluate(
                        "ids => ids.filter(id => { const n = document.getElementById(id);"
                        " return !n || !n.closest('[aria-live]:not([aria-live=off]),[role=status],"
                        "[role=alert],[role=log]'); })", list(ANNOUNCED_STATUSES))
                    if not silent:
                        checks.append(f"{len(ANNOUNCED_STATUSES)} action-result messages are inside live regions")
                await context.close()
        version = browser.version
        await browser.close()

    failures = [(item["view"], violation) for item in results for violation in blocking(item["violations"])]
    minor = sorted({violation["id"] for item in results for violation in item["violations"]
                    if violation["impact"] not in BLOCKING})
    review = sorted({rule for item in results for rule in item["needs_review"]})
    if not failures:
        checks.append(f"zero serious or critical WCAG 2.2 A/AA violations across {len(results)} views")
    if silent:
        failures.append(("live regions", dict(id="status-not-announced", impact="serious", targets=silent,
                                              help="Action results must be inside a live region")))
    if errors:
        failures.append(("page", dict(id="javascript-error", impact="serious", help="; ".join(errors), targets=[])))
    assert all(url.startswith(ORIGIN + "/") for url in requests)
    checks.append("no request left the synthetic origin and no action was requested")
    report = dict(
        engine=dict(name="axe-core", version=AXE_VERSION, integrity=AXE_INTEGRITY, source=AXE_URL),
        browser=version, tags=list(WCAG_TAGS), blocking_impacts=list(BLOCKING), views=len(results),
        blocking_violations=[dict(view=view, **violation) for view, violation in failures],
        minor_violation_rules=minor, needs_human_review_rules=review, checks=checks,
        scope=("Assembled HUD with synthetic unavailable APIs, every workspace and Setup category with all "
               "sections open, plus the sign-in page; default and more contrast; 1440px and 390px wide. "
               "Not a screen-reader walkthrough and not a WCAG conformance claim."))
    (destination / "accessibility-scan.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(dict(report, blocking_violations=[
        dict(view=item["view"], id=item["id"], impact=item["impact"], targets=item["targets"][:3])
        for item in report["blocking_violations"]]), indent=2))
    return 1 if failures else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__.rsplit("Usage: ", 1)[1].strip())
    raise SystemExit(asyncio.run(main(Path(sys.argv[1]), Path(sys.argv[2]))))
