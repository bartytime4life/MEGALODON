# Development and Validation

![Contributing](https://raw.githubusercontent.com/bartytime4life/MEGALODON/6e9a01ae52dbecbafe8f545ac7b6c8ca68a01520/assets/docs/fieldbook/contribute.svg)

**Reproducing a report?** Start with [the workstation visit template](field-exercises.md#record-a-workstation-visit). Separate an installed module running a fixture, a human viewing a screen and an observed host event. Keep a failed attempt beside its retest.

**Resource check** · [Measure one process over time](https://github.com/bartytime4life/MEGALODON/blob/main/docs/workstation-validation.md#measure-one-process-over-time). Keep measurements private. A faster panel with stale observations fails the comparison.

**Windows test plan** · Record Demo, simulated button behavior, real feed validation and application replacement as four separate results. [#1701](https://github.com/bartytime4life/MEGALODON/issues/1701) includes interruption and restart checks. Record the running and replacement revisions and redact shortcut paths.

**Before publishing a result** · Match the [source revision](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#which-build-am-i-reading), tree and package digest to the claim. Link the run, identify the OS and distinguish fixtures from a native desktop. Keep cancellations, skips and missing operator approval visible in the [evidence index](evidence-index.md).

**Before handing off a change**, check which branch actually contains it. [#1410](https://github.com/bartytime4life/MEGALODON/pull/1410) landed on a secondary branch. [#1485](https://github.com/bartytime4life/MEGALODON/pull/1485) recovered the controls on main. Use the [recorded source checks](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-12-14.md#verification-at-the-source-cutoff) only for the revision they tested.

**Testing a change with a coding assistant?** Codex and Claude Code share one [testing guide](https://github.com/bartytime4life/MEGALODON/blob/main/AGENTS.md): record the revision, write the expected result first, use offline fixtures, and stop at the review boundary.

**Review an upstream change** · [Identify the component and its scope](https://github.com/bartytime4life/MEGALODON/blob/main/docs/open-source-review.md#component-review). Record the upstream revision, applicable notice, support evidence and the configuration tested. Preserve a prior record if the subject changes.

**Changing Setup?** Compare the [app routes](https://github.com/bartytime4life/MEGALODON/blob/main/docs/software-downloads.md#choose-a-setup-route) with the [recipe registry](https://github.com/bartytime4life/MEGALODON/blob/main/megalodon/tool_installer.py). Exercise search, disabled controls and keyboard focus before testing any host operation.

> [Findings walkthrough](https://github.com/bartytime4life/MEGALODON/blob/main/docs/findings-review.md#intrusion-detection) · [December 16 evidence and limits](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-16-status-and-evidence) · [December 6 coverage ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cybersecurity-coverage.md)

> [Documentation field guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/README.md) · [Complete catalog](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-map.md). Preserve historical pins and counts; update maintained guides when behavior changes.

Keep changes narrow, source-pinned, and reviewable. Documentation, plans, issue
state, and model output are inputs; repository source, tests, and explicit human
decisions determine implementation status.

## Contributor setup

The December 4 [CI run](https://github.com/bartytime4life/MEGALODON/actions/runs/47393981475) includes a separately pinned Python 3.14 compatibility subset. [Full source and packaging results](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-12-04.md#exact-source-evidence) name their own jobs.

Use Python 3.11 or newer in an isolated environment:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[test]"
.venv/bin/python -m pip check
.venv/bin/python -m compileall -q megalodon tests
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTEST_PLUGINS='' PYTEST_ADDOPTS='' \
  .venv/bin/python -m pytest -ra
```

Do not add the capture extra or launch an external analyzer merely to run the
unit suite. Never use real captures, credentials, private paths, databases, or
sensitive telemetry as fixtures.

## Validation by change type

- **Core input or storage:** exercise success, rejection, interruption, capacity, identity, and no-side-effect paths.
- **Dashboard or HUD:** run focused dashboard/control-room suites, JavaScript syntax checks, real-browser acceptance when available, and a narrow mobile viewport check.
- **Adapters and integrations:** prove closed schemas, fixed arguments/endpoints, limits, provenance, and refusal of unreviewed execution or egress.
- **Security boundaries:** add exact refusal assertions and demonstrate that the prohibited side effect did not occur.
- **Documentation:** verify every command and link against the same revision; distinguish delivered code from operational acceptance.

For documentation changes, run the existing currentness and static-catalog
checks as well as Wiki projection; retain skipped/environment-only checks:

```bash
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTEST_PLUGINS='' PYTEST_ADDOPTS='' \
  .venv/bin/python -m pytest -q tests/test_documentation_currentness.py \
  tests/test_wiki_sync.py tests/test_capabilities.py tests/test_hub.py tests/test_readiness.py
python tools/build_input_inventory.py --check
```

Useful focused Wiki checks:

```bash
bash .github/scripts/sync-wiki.sh --validate
.venv/bin/python -m pytest -q tests/test_wiki_sync.py
git diff --check
```

The Wiki publisher transforms `docs/wiki/README.md` into `Home.md`, converts
Wiki-local links, regenerates `_Sidebar.md` and `_Footer.md`, and records an
ownership manifest. The native Wiki is a projection; edit the source packet so a
later publication cannot reintroduce stale content.

When the coverage ledger or packet-review navigation changes, regenerate the documentation visuals and run `python tools/render_security_coverage.py --check` with the [recorded renderer dependencies](https://github.com/bartytime4life/MEGALODON/blob/main/assets/docs/README.md). Verify both screen widths and pin Wiki images to a commit that contains the checked bytes.

## Before review

- Record the exact base commit and branch head.
- List changed behavior, unchanged boundaries, negative controls, commands, outcomes, skips, and remaining gates.
- Check for overlapping work and preserve unrelated local changes.
- Keep proposed capabilities labeled as proposed.
- Treat green CI as revision evidence, not independent review, release approval, or deployment authorization.

The full contribution contract is in [CONTRIBUTING.md](../../CONTRIBUTING.md).

## Current regression map

The November source reading is `418fa54474f3f77d0758e94aab5735a516d8c43b`.
The following checks protect the recent merged behavior; listing a test does
not claim it was rerun for this documentation revision.

| Change | Focused checks | Negative controls to retain |
| --- | --- | --- |
| [#769](https://github.com/bartytime4life/MEGALODON/pull/769), report selection | `tests/test_dashboard_reports_ui.py` / `reports_selection_browser.cjs` | Automatic/manual replacement, expiry, A→B→A stale responses, failed-page retry at the same offset |
| [#771](https://github.com/bartytime4life/MEGALODON/pull/771), exact/indexed comparisons | `tests/test_pattern_comparison_math.py` | Exact/near-threshold rational expectations, large counts, source separation, duplicate hours, null inventory interface and one-pass history reads |
| [#772](https://github.com/bartytime4life/MEGALODON/pull/772) / [#773](https://github.com/bartytime4life/MEGALODON/pull/773), resource arithmetic | `tests/test_host_telemetry.py`, `tests/test_reporting.py` | Tick-sum overrun, missing process values, repeated compaction and metric-specific missing-sample weights |
| [#774](https://github.com/bartytime4life/MEGALODON/pull/774), guided and asynchronous UI | `tests/test_dashboard_guided_overview.py`, `tests/test_dashboard_intelligence_ui.py`, `tests/test_dashboard_support_config_ui.py`, `tests/test_dashboard_boundaries.py` | Summary mode with stopped capture, sensor/admitted-finding separation, delimiter collision, held-read focus, fragment history, stale search/device successes and failures, unavailable support summaries |

These JavaScript behavior checks require Node; a skip is missing coverage.
Rendered desktop/mobile checks additionally assess layout, focus and disclosure
behavior. Keep their fixture, viewport and exact source identity with the
receipt; browser mocks do not establish those rendered results.

On Linux where inherited capabilities affect acceptance tests, use the
[capability-free test-launch policy](../../CONTRIBUTING.md#controlled-pytest-execution-in-ci)
and an owner-private `--basetemp`. Do not enable capture, native analyzers or
model inference to eliminate an opt-in skip. Full source, wheel/sdist, hosted
technical, rendered-browser, installed-host and independent/owner acceptance
remain distinct proof lanes. The
[November refresh record](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-11-11.md)
identifies which checks belong to the earlier candidate, merged tree or fresh
documentation pass.

## Documentation visuals and privacy

The finite explainers are reproduced with `python tools/render_documentation_motion.py`
using Pillow and local DejaVu fonts. They import no application runtime, read no
host telemetry and make no network requests. Confirm the byte manifest, dimensions,
GIF duration/loop count, PNG alternatives and sub-1-MiB binary limit before review.
Keep essential information in adjacent text and tables. Repository-relative README
assets and immutable Wiki asset URLs serve different rendering contexts.

Read every tracked Markdown document for inventory/link checks; reconcile current
entry pages and changed source contracts; keep old acceptance receipts, research
versions and original case-study pins intact. The complete catalog distinguishes
historical/design material from maintained operator guidance. Never copy private
coordination, real reports, credentials or workstation details into public examples.

## Layered review evaluation

The [offline evaluation guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/layered-evaluation.md)
describes the bundled 25-case corpus, separately declared labels, candidate
workload, reference correctness, stability and cost reports. Synthetic provenance
checks do not establish installed-PC detection usefulness or false-positive rates.

[Visual assets and provenance](visual-assets.md).
