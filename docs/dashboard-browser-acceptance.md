# Linux dashboard browser acceptance

> Historical qualification: merged #779 at `dee4027a8541335f43460d6bef37024606f4bfdf` qualifies Playwright 1.65.2 and the fifteen-wheel closure. See [the current dependency profile](dependency-policy.md#hash-verified-browser-test-profile). The [November 17 candidate](repo-app-review-2026-11-17.md) adds a separate synthetic Help science journey; it does not replace the real CLI/SQLite/HTTP browser lane or rewrite older receipts.

> **Historical source-head observation — October 22, 2026:** main `2cb706039724d9ea0bda09cbd3c17698b15ba55c`, [Linux browser run 39878396547](https://github.com/bartytime4life/MEGALODON/actions/runs/39878396547), succeeded with the merged Playwright 1.64.0 compatibility profile. CI and CodeQL also succeeded at that source pin. This is observed hosted evidence, not a documentation-candidate or installed-host run. The earlier `0acdf72` timeout, #660/#661 macOS failures and older passing receipts retain their own identities; #662 changes fixture qualification without relaxing production ancestry policy.

This opt-in test executes the actual CLI, ingestion/service code, SQLite writer,
separate dashboard reader, HTTP handler, bundled assets, and a real browser.
It does not replace the application with a component fixture. Ordinary pytest
and package installation neither start this browser suite nor require Playwright.
Run results belong to their exact commit and environment; the existence of this
suite is not acceptance, independent review, or a supported-platform promise.

## Installed local check — October 1, 2026

The [installed-browser receipt](audit/browser-local-acceptance.json) records a
separate run through the supported Codex in-app browser against the real local
service. It covers responsive layouts, selected keyboard journeys, report
creation and downloads, chart tables, and truthful empty/failed-feed states.
Feed failure and recovery used a disposable CLI dashboard with synthetic
documentation addresses; the installed capture service continued running.

This run did **not** execute the native-focus driver described below. Native
hidden-window suspension, OS reduced-motion preference, print pagination and
live mapped geographic arcs remain unverified in that run. The receipt records
those limits explicitly. Browserless regression success is separate evidence.
Raw telemetry and screenshots remain local and are excluded from Git.

The subsequent [native Linux CI receipt](audit/browser-ci-acceptance.json)
records 83 passing checks on candidate `6f4187c`, including actual window
minimization/restoration and polling suspension/recovery. Its exact generated
merge commit, browser/runtime versions and driver-profile digests are recorded.
It complements the installed check and does not resolve print pagination.

## Prepared environment and execution

From an installed repository checkout on non-root Linux, with Chrome stable,
Xvfb/Openbox, and the test-only Playwright 1.66.1 package already installed,
use an X display already managed by Openbox:

```bash
python -m compileall -q megalodon tests
python -m pytest -ra
python tests/browser_native_profile.py
```

The companion `.github/workflows/browser-acceptance.yml` creates its own Xvfb
display, verifies Openbox readiness, and runs the last command
on Ubuntu 24.04 with Python 3.11, the runner's existing Chrome, and an isolated
browser profile. Its package-setup steps install the Openbox display manager and test
driver; they do not install a browser, sensor, daemon, or MEGALODON service. The core package gains
no dependency. The driver is pinned and Python inputs use the CI constraints;
the runner image and Chrome are not pinned; the emitted versions describe one execution, not reproducible
build or compatibility proof for every future Chrome release.

Chrome is headed under a virtual X display so native visibility can be
exercised. The test minimizes and restores the actual browser window through
Chromium's browser-level window-state API; it never assigns document.hidden or
dispatches visibility events as proof. The test reads native visibility through
bounded test-side polling, then waits separately for application refresh idle.
The workflow installs Openbox and x11-utils explicitly, then verifies Openbox
owns the X display before launching Chrome; Xvfb alone does not provide a window
manager. The acceptance receipt records Chrome's observed native window bounds
after each state change.
Failure labels identify the predicate that missed its deadline. It does not use
an in-page eval poller or add unsafe-eval to the application CSP. Chromium
sandboxing is explicitly requested. Missing Chrome/Xvfb,
root execution, sandbox failure, a policy-blocked loopback, timeout, or assertion
failure returns nonzero. There is no no-sandbox fallback, skip-as-pass path,
proxy, tunnel, browser download, or policy override. Keep the existing required
`test` check unchanged. This additional check is not automatically required by
branch protection and does not supply an independent approval.

## Native-focus driver profile (issue #97)

The test must remove automation's forced-visible behavior before measuring
native visibility. The reviewed Playwright 1.66.1 driver core bundle sets
`Emulation.setFocusEmulationEnabled` to `true` on its own CDP session.
[Chrome documents](https://developer.chrome.com/docs/devtools/rendering/apply-effects#emulate_a_focused_page)
that focus emulation keeps visibility at `visible` and suppresses visibility
changes. Minimizing the window or replacing its window manager does not undo
that automation setting. A second CDP session setting it to false does not
release the original session's browser-side capturer.

`tests/browser_native_profile.py` verifies the installed Playwright version and
both exact driver-module digests, copies the installed test package to a private
temporary directory, and changes only that initialization call from true to
false in the copy. It runs the unchanged acceptance suite in a subprocess using
that copy. The installed package, Chromium binary/policy, application assets,
CSP, sandbox request, visibility getters, events, and assertion deadlines are
unchanged. The copy is removed on completion. This is an explicitly modified
test-driver profile, not a stock-Playwright compatibility claim or vendored code.

The companion `MEGALODON_BROWSER_DRIVER_PROFILE` records the profile ID,
original/result SHA-256, preparation, and child exit status. A prepared profile
is not a passing test. Require both its terminal passed result and the complete
`MEGALODON_BROWSER_ACCEPTANCE` passed receipt. Unknown driver versions/bytes,
already-patched installations, copy failure, or child failure return nonzero.
The fixed hashes require fresh review when Playwright changes; do not merely
refresh them to accept unknown code. Pure regression tests run without a browser
or Playwright installation and cover mismatch, nonunique edits, preservation,
and child-failure propagation.

The stock-driver failure and the corrected-profile result must remain separate
historical observations. An empty-page A/B probe establishes driver behavior,
not MEGALODON acceptance; only the real-application lane establishes the latter.
The profile still has to observe native hidden and visible states and demonstrate
suspension/recovery through unchanged application logic. It never synthesizes
visibility to make an assertion pass.

## Playwright 1.66.1 browser profile — December 29, 2026

The [Linux wheel on PyPI](https://pypi.org/project/playwright/1.66.1/#files)
has SHA-256 `e7914239af3b60589b8f6c19ee6fb04a9d65ee094d1be30e7e839f5e71440aa7`.
Both wheels were downloaded and compared. In `coreBundle.js` the changes from
1.66.0 are browser version strings and Firefox launch and download settings. The
Chromium focus call is unchanged and still occurs once. The bundled Node.js,
trace viewer, protocol types and browser list also changed. This static review
does not qualify the browser suite. Check the Linux browser result for the
commit being reviewed.

| Driver bytes | SHA-256 |
| --- | --- |
| Stock `coreBundle.js` (3,661,327 bytes) | `25ccfd330316c795011c727fbdf4b1ebef6d63eb1f2fa02759c7e45eff94f873` |
| Temporary copy with one focus call changed | `1c9f29f2db838f5a1ac0c22ac96881324a16b6c254fae605d1a638dc15a8ac2c` |

## Playwright 1.66.0 browser profile — December 15, 2026

The [Linux wheel on PyPI](https://pypi.org/project/playwright/1.66.0/#files)
has SHA-256 `1c761e39d5b665e38d99abf939781ea41d4d23a18c161683816c353d9726a143`.
The [initial comparison](https://github.com/bartytime4life/MEGALODON/actions/runs/49592615279)
rejected the new bundle against the older digest. The
[follow-up comparison](https://github.com/bartytime4life/MEGALODON/actions/runs/49592918518)
records the focus call context. Neither comparison qualifies the browser suite.
Check the Linux browser result for the commit being reviewed.

| Driver bytes | SHA-256 |
| --- | --- |
| Stock `coreBundle.js` (3,661,491 bytes) | `5fff298dfc612b706b890b3a560dea8d6eddf01007fe61f5ff4b90d0ca13b145` |
| Temporary copy with one focus call changed | `4ba72d12aa8663348287300ef55b51984b8ec8ad8d87b37acf3f3cd258e9e93e` |

## Playwright 1.65.3 dependency repair — December 8, 2026

After #1203, the build-input inventory and native-focus profile rejected the
new package. The repair keeps 1.65.3 and the single Linux wheel hash
`e1615b0858acfc20ca2b81bfdb74a0792a5e614889f296300d222446a55a77bf`.
The downloaded 1.65.2 and 1.65.3 Linux wheel driver modules were independently
hash-verified and are byte-identical (3,626,940 bytes). The stock and transformed
module digests below are unchanged; that profile admitted only 1.65.3.
The existing browser assertions and refusal controls remain required. This
static inspection is not a passing hosted browser or installed-host receipt.

## Playwright 1.65.2 dependency repair — November 17, 2026

[PR #779](https://github.com/bartytime4life/MEGALODON/pull/779) originally
broadened the Linux lock to all published platform hashes, leaving the source
inventory and version-pinned native-focus profile inconsistent. Its initial
ordinary-test and wheel jobs refused `BUILD_INPUT_INVENTORY:INVALID_LOCK_ENTRY`;
the browser job refused `DRIVER_VERSION_MISMATCH`.

The repair admits only the exact Linux x86_64 wheel published by
[PyPI](https://pypi.org/project/playwright/1.65.2/#files), independently compares
its downloaded bytes, and updates the profile to
`playwright-1.65.2-native-focus-v1`. The reviewed focus-initialization context is
unchanged and still contains exactly one protected call. Only that call changes
from true to false in the temporary test-driver copy. Unknown versions, bytes,
additional calls, and unexpected transformed output still fail closed.

| Checked bytes | SHA-256 |
| --- | --- |
| `playwright-1.65.2-py3-none-manylinux1_x86_64.whl` | `58932d35f56767ab7ebcdd3d4a733bfb3e62a1a5bc43c08e28b9fa9b3e61cf33` |
| Stock `driver/package/lib/coreBundle.js` (3,626,940 bytes) | `874451b4e7acf90cda4330be42db2259c9e5036c22150f18016f04768434234c` |
| Copy with the single protected focus call changed to false | `a452ef18195782eba06faa6b230f54d9f3c8832cd3f23c6031f007bbf2fd3cbf` |

The wheel metadata declares only `greenlet>=3.1.1,<4.0.0`; the unchanged greenlet
3.5.6 pin satisfies it. The removed pyee dependency is no longer admitted. The
thirteen inherited wheels plus these two additions form a fifteen-wheel browser
profile. Its composition assertions, workflow count and source inventory change
together. The browser version, native focus/visibility observations, sandbox
request and application assertions still require their own hosted receipts;
wheel inspection alone does not establish browser acceptance.

## Playwright 1.64.1 dependency repair — October 27, 2026

[PR #694](https://github.com/bartytime4life/MEGALODON/pull/694) updates the
Linux wheel, closed browser-input assertions and version-pinned native-focus
profile together. The exact PyPI Linux wheel digest, independently checked
against the downloaded bytes, is
`577b8d88778c245cfbd145ae17cf53044f084b1b46c55c69081d4069d56057e2`.
The stock `driver/package/lib/coreBundle.js` is byte-identical to 1.64.0:
its stock and transformed digests in the table below remain unchanged, with
exactly one protected focus-initialization call. The profile is now
`playwright-1.64.1-native-focus-v1`; unknown versions and driver bytes still
fail closed. The lock admits only that Linux wheel and the source inventory
is regenerated. The dated observations below retain their original pins;
wheel inspection alone does not establish browser acceptance.

## Playwright 1.64.0 qualification — October 21, 2026

PR #658 changed the dependency without updating the native-focus profile or
the closed browser-input policy. Its original Linux browser job
[118453184738](https://github.com/bartytime4life/MEGALODON/actions/runs/39369267773/job/118453184738)
refused `DRIVER_VERSION_MISMATCH`; that failure remains historical evidence.

The inspection candidate for [PR #660](https://github.com/bartytime4life/MEGALODON/pull/660),
`d4fe205058875f66f5f2831588572e39e16dd367`, downloaded through the existing
hash-required wheel closure and independently compared the selected wheel
against PyPI's exact-filename published digest in
[job 119465372132](https://github.com/bartytime4life/MEGALODON/actions/runs/39670090565/job/119465372132).
That inspection succeeded; the unchanged 1.63 profile then refused the new
version as expected. Inspection alone is not browser acceptance.

| Checked bytes | SHA-256 |
| --- | --- |
| `playwright-1.64.0-py3-none-manylinux1_x86_64.whl` | `5a59af1b230b234008524a5d42b613b233d4256f73bc1dd25bf3f11db0c81b75` |
| Stock `driver/package/lib/coreBundle.js` (3,585,406 bytes) | `829521b67ed7be90c7d6d6098ff39f2241562d47e4ad7ccab13710924a56001d` |
| Copy with the single protected focus call changed to false | `a08fe18c02c46ef364029a72ee5299529cea7e093b21f9f8ce69c8be64e8a2e6` |

The wheel contains exactly one copy of the protected initialization call.
The upstream Chromium source at
[v1.63.0](https://github.com/microsoft/playwright/blob/v1.63.0/packages/playwright-core/src/server/chromium/crPage.ts)
and [v1.64.0](https://github.com/microsoft/playwright/blob/v1.64.0/packages/playwright-core/src/server/chromium/crPage.ts)
keeps the normal-page main-frame focus condition and true-valued call.
Version 1.64 adds a service-worker bypass branch for storage-state pages before
that normal-page branch; the inspected bundle agrees. The transformation still
changes only the same driver-owned call. No new focus option, broad replacement,
dynamic digest admission, or fallback is introduced.

The lock retains only the checked Linux wheel hash. Dependabot's other-platform
hashes violated the existing single-hash inventory grammar; the grammar and
integrity checks remain unchanged. The source inventory is regenerated with
the reviewed browser pin. PR #657's Pluggy multi-hash lock failure is separate:
[its current CI run](https://github.com/bartytime4life/MEGALODON/actions/runs/39644482194)
reports `BUILD_INPUT_INVENTORY:INVALID_LOCK_ENTRY`, while
[main at 64da4f0](https://github.com/bartytime4life/MEGALODON/actions/runs/39611215270)
passes CI and [native browser acceptance](https://github.com/bartytime4life/MEGALODON/actions/runs/39611215256).
No Pluggy or general parser change belongs to this correction.

The final candidate must pass the unchanged Linux browser workflow with both
terminal receipts, including native hidden/visible polling suspension and
recovery. Read PR #660's checks for the final candidate SHA and results.
Historical 1.63 receipts linked earlier retain their original revision and scope.

## Exercised boundaries

The runner creates two new private temporary fixture stores through the real
JSONL CLI: an empty run and two documentation-address DNS-length detections.
It closes each writer before starting the dashboard. A separate synthetic Zeek
JSON record is processed by the existing offline CLI with an explicitly
operator-declared, unverified producer version. No Zeek binary or sensor runs.
The resulting completed report supplies the startup-only offline projection.

The checks cover missing-database startup refusal; actual five-field HTTP event
responses; invalid/repeated/unknown/out-of-range query and Host refusals;
no-store, MIME and no-inline CSP header presence; empty/nonempty rendering;
five cells with semantic time in each row; keyboard skip-link activation;
search and clear; reference lookup/clear; actual offline projection address
exclusions; static-map initial failure, retry and delayed-profile filtering;
pause, native hidden-window suspension/foreground recovery; peer-settlement
protection; the real five-second request-helper timeout and recovery; mobile
page overflow and rendered focus. The main database bytes must remain unchanged
through serving. SQLite's private WAL/SHM coordination is not claimed write-free.

Fault probes intercept only exact application routes to delay or abort requests.
Successful responses still come from the actual server; no requestJSON or
renderer is replaced. Baseline rendering precedes fault injection. Browser page
requests outside the selected numeric-loopback origin are blocked and cause
failure. This is page-request instrumentation, not proof that every browser or
operating-system background process is incapable of egress. Test setup's package
retrieval is separate from application operation.

## Automated accessibility scan

The same Linux browser job runs `tests/browser_accessibility.py`, but its pass is
separate from this suite's receipt. It first fetches axe-core 4.14.1 from the npm
registry and refuses any tarball whose SHA-512 differs from npm's recorded
integrity. It then runs the axe-core WCAG 2.0, 2.1 and 2.2 level A and AA rules
over:

- the assembled HUD, with every workspace and every Setup category and every
  collapsed section open;
- the sign-in page.

Each view is scanned in default and `prefers-contrast: more` modes, at 1440 and
390 CSS pixels wide.

All API replies are synthetic `503` responses. No request leaves the page's
origin, and the scan starts no action.

The scan fails if:

- any rule reports a serious or critical violation;
- a message that reports an operator action's result sits outside a live region.

Its JSON report lists the engine, the views and any blocking findings. It also
lists the rules that axe-core could not decide and that still need human review.

This scan does not check:

- non-text contrast for control borders and focus indicators;
- panels populated with real data;
- forced-colors mode.

It is not a screen-reader walkthrough. That walkthrough remains a separate,
recorded human check, and the scan does not establish WCAG conformance.

## Receipt and exclusions

The final `MEGALODON_BROWSER_ACCEPTANCE` JSON line names the exact checked-out
commit/tree, OS, Python, Playwright, Chrome and SQLite library/source ID, viewports,
reduced-motion mode, passed checks, and terminal status. Failure output uses fixed
check labels rather than dumping application records or personal paths. No raw
telemetry, database, packet, trace, HAR or screenshot is uploaded by this lane.
Temporary data is synthetic and removed at termination. Read the job log as well
as its conclusion; a missing receipt is not a pass. Repository-native test and
packaging results remain separately attributable to the existing CI jobs.

Concurrent writer/checkpoint acceptance is deliberately **not attempted** in this
browser suite. Record vendor patch evidence before promoting a runtime for that
use: SQLite's [WAL-reset advisory](https://sqlite.org/wal.html#walresetbug) lists
upstream 3.51.3 and backports 3.44.6/3.50.7 as fixed. A lower version string alone
cannot establish the presence or absence of a distribution backport. This test
neither changes SQLite nor bypasses the separate acceptance decision.

A pass does not complete screen-reader testing, all malformed offline
report classes, installed TShark, native Windows, OS-level egress containment,
long-running storage/capture acceptance, or independent review. Existing native
unit/integration tests continue to cover their own privacy and storage-negative
cases. The current [specification](../SPECIFICATION.md),
[security review](../SECURITY_REVIEW.md), and
[operations runbook](dashboard-operations.md) define the product boundary.
Issue #7's historical closure is preserved; this suite supplies a separately
reviewable continuation, not retroactive proof of its original checklist.
