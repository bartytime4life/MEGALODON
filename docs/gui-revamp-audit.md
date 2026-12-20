# Workspace audit · December 16, 2026 Central

The two most consequential errors were an active cleanup confirmation after a failed refresh and numeric incident counts without a loaded source. The first is a client control error. No cleanup was executed. The second can make missing data look like a quiet day.

## Basis and limits

[Source 56a244392](https://github.com/bartytime4life/MEGALODON/commit/56a244392e1e7a5230f5bb8d871adf6e7f2d933f) · tree `57d7c9f2dcff1c417813b28bbda8dfc82450969f` · Ubuntu 26.04.1 LTS, non-root, Python 3.14.4, SQLite 3.46.1, pip 25.1.1, Ruff 0.17.7, pytest 9.2.0, Node 22.13.1, Git 2.53.0, Playwright 1.66.0 and Chrome 159.0.8154.107.

The assembled HTML measured 360,382 UTF-8 bytes and the script 2,201,207. Compilation, lint and CLI help succeeded. A local build with pre-existing tooling measured 12,284,873 bytes under `megalodon/`, leaving 1,077,677 bytes including the fixed map allowance. No packages were installed.

The 60-file selection below on untouched source returned **853 passed, 119 failed, 51 errors, one skip**. The skip required opt-in Chrome file-inspection acceptance. Direct tracebacks include unsafe storage ancestry and untrusted installation ancestry. This runner presents / and /tmp as UID 65534. Other baseline failures are unclassified. The regular preflight refused the default data path with `database_unavailable` (exit 2). We kept ownership checks intact.

From an already prepared Linux checkout, with a disposable home and no installed services required, the baseline commands were

```bash
python -m compileall -q megalodon tests
ruff check
python -m megalodon --help
scripts/start-local.sh --check
python -m pip wheel --no-deps . --no-build-isolation --no-index
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -ra $(ls tests/test*{dashboard,intelligence,incident_atlas,support}*.py | sort -u)
```

## Reproductions

The browser used the real dashboard handler with a disposable launch, ephemeral loopback port, generated sign-in, unconfigured store and a synthetic idle operations response. A route guard refused nonlocal requests and writes other than sign-in. Enter selected each tab. The audit checked pending text again after 2.55 seconds, checked every same-document fragment and opened all Setup app targets. The rendered results exercise unavailable services. They do not qualify active sensors, real endpoint coverage, model inference or native capture.

| Case | Reproduce on the pinned source | Observed result | Expected result and regression |
| --- | --- | --- | --- |
| Network | Open HUD, scroll to the device panel and refuse the initial network read. | The panel said unavailable while device and router notes were still reading. | Finish all first-read states and retain earlier observations on later failures. `tests/network_browser.cjs` |
| Compact history | Open Evidence with the initial storage read refused. | The compact history box kept checking. | Clear the range and mark the compact view unavailable. `tests/storage_browser.cjs` |
| Cleanup preview | In the synthetic storage test, return a valid preview, then fail the status refresh before expiry. | Apply remained enabled after the failure. | Hide and invalidate the preview, disable Apply and require a fresh preview after recovery. `tests/storage_browser.cjs` |
| Storage accounting | Open Evidence without storage, then simulate success followed by a failed read. | Accounting could keep waiting or leave prior data unqualified. | Show unavailable on first failure and label preserved figures stale. `tests/storage_browser.cjs` |
| Atlas | Open INTEL with no cache or incident service, then compare a loaded source with no matching rows. | Three zeros and an implied automatic download appeared without data. | Dashes and a saved-file route until a source is present. A filter can still return zero. `tests/incident_atlas.cjs` |
| Chrome fixture | With Playwright 1.66, set `MEGALODON_TEST_INSPECTION_BROWSER=1` and run `tests/test_dashboard_file_inspection_ui.py`. | The test driver rejected the 64 MiB plus one byte fixture at its own 50 MiB transfer limit. | Create inert files in the browser and verify both sizes before checking the unchanged refusal and no-upload assertions. The original opt-in test failed at the transfer step. All three inspection tests then passed. |
| Console persistence | Set a synthetic console link in the viewer harness and initialize a new page. | The legacy controls read and persisted addresses in the browser. | Keep links in page memory until reload and ignore prior stored entries. Check a fresh page in `tests/test_dashboard_app_viewer.py`. |
| Confirmation timer | Open a simulated confirmation, cancel it and open another one. | An interval repeatedly checked expiry while the dialog was open. | Keep a single pending timeout tied to the exact dialog. Test stale callbacks, cancellation and expiry in `tests/findings_caution_browser.cjs`. |

No uncaught JavaScript exception, blocked external request, orphaned tab panel, duplicate ID, unresolved runtime fragment or document-width overflow was observed at either width. Console errors were HTTP 403 for unavailable protected services and 503 for absent telemetry. The sign-in request was marked aborted during successful navigation. Screen-reader text, truncated resource values and inline atlas labels triggered width probes. These measurements alone do not establish a clipped control. The live interface label resolved after scrolling into view. Selecting a local file is distinct from enabling inspection.

The static markup has 24 links to 12 app IDs that are created at runtime in `dashboard_integrations.py`. Core and Qwen both opened, as did the other ten. The two “Activity globe” headings identify a shortcut and a stored-hour view. The live globe uses a separate window. “Choose what to observe” repeated in the briefing and guidance. Setup contains the entire router and switch library, including inactive profiles. Sensors links back to the HUD to start tools. The package view is a count and cannot identify affected versions. DNS lengths cannot reconstruct names, and a finding-specific domain cannot represent all DNS traffic.

## Review at both widths

The links open original synthetic screenshots archived on GitHub at commit `b0487d8`. Viewing them requires a connection. The first table covers the unmodified workspace. The second isolates visible failure states. Preview invalidation used a simulated control test.

| Workspace | Desktop · 1440 × 900 | Phone · 390 × 844 |
| --- | --- | --- |
| HUD | [1440 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-live-1440.png) | [390 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-live-390.png) |
| Findings | [1440 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-findings-1440.png) | [390 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-findings-390.png) |
| Sensors | [1440 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-interfaces-1440.png) | [390 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-interfaces-390.png) |
| Setup | [1440 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-setup-1440.png) | [390 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-setup-390.png) |
| Reports | [1440 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-reports-1440.png) | [390 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-reports-390.png) |
| Evidence | [1440 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-analysis-1440.png) | [390 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-analysis-390.png) |
| INTEL | [1440 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-intel-1440.png) | [390 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-intel-390.png) |
| Help | [1440 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-help-1440.png) | [390 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-help-390.png) |

| Detail | Before · desktop | Before · phone | After · desktop | After · phone |
| --- | --- | --- | --- | --- |
| Network | [1440 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-network-1440.png) | [390 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-network-390.png) | [1440 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/after-network-1440.png) | [390 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/after-network-390.png) |
| Compact | [1440 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-compact-1440.png) | [390 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-compact-390.png) | [1440 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/after-compact-1440.png) | [390 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/after-compact-390.png) |
| Atlas | [1440 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-atlas-1440.png) | [390 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/before-atlas-390.png) | [1440 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/after-atlas-1440.png) | [390 px](https://github.com/bartytime4life/MEGALODON/blob/b0487d8bc5ef11dfd8601d37831c5a4583be5ddc/assets/docs/gui-audit/after-atlas-390.png) |

## Proposed layout

Keep one live globe with the pulse and three shortcuts. Open historical activity, packet inspection and archived rule evidence in Evidence. Put the background controls and the optional placement guide beside sensor status. Keep configuration in Setup and use short task routes in Help. Show each source scope and its limits before inferring change. Do not infer a healthy zero from an absent source.

## Static panel inventory

On Linux, parse `megalodon.dashboard_assets.INDEX_HTML` with Beautiful Soup’s `html.parser`. For each `role="tabpanel"` with an ID starting `workspace-`, count `len(node.get_text(" ", strip=True).split())` and `len(node.select("button"))`. This reproduces the supplied full-text measure, including inactive categories, hidden nodes, select options and disclosure bodies. Initial counts ignore the workspace selection itself, remove `[hidden]`, template, script and style descendants, and retain only the first direct summary of each closed disclosure. Neither measure applies CSS or runs JavaScript. Buttons include disabled buttons and exclude anchors.

| Workspace | All words | All buttons | Initial words | Initial buttons |
| --- | ---: | ---: | ---: | ---: |
| workspace-live | 3825 | 82 | 737 | 28 |
| workspace-analysis | 1563 | 30 | 411 | 5 |
| workspace-interfaces | 218 | 7 | 181 | 7 |
| workspace-intel | 927 | 29 | 537 | 16 |
| workspace-setup | 8083 | 80 | 280 | 5 |
| workspace-reports | 291 | 10 | 79 | 3 |
| workspace-help | 4032 | 3 | 1133 | 3 |
| workspace-findings | 1320 | 33 | 210 | 11 |

Each row owns only its own static words and buttons. Nested sections, articles, sidebars, disclosures, fieldsets, INTEL cards, glossary groups, model panels, reference forms and legacy groups are counted separately. Empty layout wrappers are omitted. Totals reconcile by tab. Headings are shortened, with descriptive names for untitled panels. Module names are relative to `megalodon/` and identify the primary template or assembler. Cross-references give row numbers and the relationship. A shortcut, reused layout or alternate evidence scope does not establish a duplicate record.

### HUD panels

| Row | Tab | Heading | Module | Words | Buttons | Question | Related panel |
| ---: | --- | --- | --- | ---: | ---: | --- | --- |
| 1 | HUD | Globe and links | `dashboard_horizon.py` | 43 | 13 | Which locations and connections appear? | HUD 19 · mapping |
| 2 | HUD | Camera | `dashboard_horizon.py` | 20 | 0 | Which locations and connections appear? | — |
| 3 | HUD | Reading your network | `dashboard_horizon.py` | 25 | 7 | Which locations and connections appear? | — |
| 4 | HUD | Defense overview | `dashboard_operations.py` | 26 | 0 | Which area needs attention? | — |
| 5 | HUD | Visual HUD | `dashboard_operations.py` | 2 | 0 | Which area needs attention? | — |
| 6 | HUD | Live network | `dashboard_operations.py` | 118 | 1 | Which area needs attention? | — |
| 7 | HUD | Reading local observations | `dashboard_operations.py` | 18 | 1 | Which step fits the snapshot? | HUD 4 · guidance |
| 8 | HUD | What needs attention | `dashboard_operations.py` | 19 | 0 | Which step fits the snapshot? | — |
| 9 | HUD | Follow-ups | `dashboard_operations.py` | 33 | 4 | What changed this session? | — |
| 10 | HUD | What changed | `dashboard_operations.py` | 29 | 0 | What changed this session? | — |
| 11 | HUD | Why this recommendation? | `dashboard_operations.py` | 55 | 3 | Why this step? | — |
| 12 | HUD | Session briefing | `dashboard_operations.py` | 2 | 0 | What changed by area? | — |
| 13 | HUD | Review changes by area | `dashboard_operations.py` | 29 | 0 | What changed by area? | — |
| 14 | HUD | Sensor coverage Waiting for a snapshot | `dashboard_operations.py` | 65 | 0 | How recent are sensor imports? | — |
| 15 | HUD | Background tools | `dashboard_support_apps.py` | 48 | 4 | What can start together? | Sensors 132 · status |
| 16 | HUD | Supporting apps · optional tools and status details | `dashboard_polish.py` | 42 | 0 | Which companion needs setup? | Setup 285 · app links |
| 17 | HUD | Tool startup status | `dashboard_support_apps.py` | 30 | 0 | Did the tools start? | — |
| 18 | HUD | Activity interval | `dashboard_activity_story.py` | 12 | 3 | How did volume change? | Evidence 119 · chart template |
| 19 | HUD | Monitoring & coverage | `dashboard_live_globe.py` | 23 | 4 | Which connections are mapped now? | HUD 1 · mapping |
| 20 | HUD | Session & location · — recent connections | `dashboard_live_globe.py` | 39 | 1 | Which connections are mapped now? | — |
| 21 | HUD | Connection details | `dashboard_live_globe.py` | 42 | 0 | Which connections are mapped now? | — |
| 22 | HUD | Location accuracy, animation and coverage | `dashboard_live_globe.py` | 243 | 0 | What is missing from the map? | — |
| 23 | HUD | Your network, explained | `dashboard_network.py` | 34 | 1 | Which devices are visible? | — |
| 24 | HUD | This computer | `dashboard_network.py` | 6 | 0 | Which devices are visible? | — |
| 25 | HUD | View addresses | `dashboard_network.py` | 2 | 0 | Which devices are visible? | — |
| 26 | HUD | Your router | `dashboard_network.py` | 9 | 0 | Which devices are visible? | — |
| 27 | HUD | Filter & list options | `dashboard_network.py` | 24 | 0 | Which device should I inspect? | — |
| 28 | HUD | Choose a device | `dashboard_network.py` | 28 | 2 | Which device should I inspect? | — |
| 29 | HUD | What is this device doing? | `dashboard_network.py` | 76 | 2 | What did the selected device do? | — |
| 30 | HUD | Services we could see | `dashboard_network.py` | 13 | 0 | What did the selected device do? | — |
| 31 | HUD | Who exchanged traffic with this address? | `dashboard_network.py` | 10 | 2 | What did the selected device do? | — |
| 32 | HUD | Names, addresses & observation details | `dashboard_network.py` | 24 | 0 | What identifies this device? | — |
| 33 | HUD | Technical address table | `dashboard_network.py` | 25 | 0 | What identifies this device? | HUD 28 · alternate list |
| 34 | HUD | Saved address history | `dashboard_network.py` | 22 | 1 | What identifies this device? | Evidence 103 · related history |
| 35 | HUD | Sources, freshness & coverage | `dashboard_network.py` | 23 | 0 | Where are the blind spots? | — |
| 36 | HUD | Upload & download | `dashboard_host_telemetry.py` | 29 | 0 | How fast is this interface? | — |
| 37 | HUD | Traffic pulse | `dashboard_operations.py` | 30 | 1 | How busy was the last minute? | HUD 18 · different interval |
| 38 | HUD | Compare received and sent bytes | `dashboard_operations.py` | 18 | 0 | How busy was the last minute? | — |
| 39 | HUD | Source and coverage | `dashboard_operations.py` | 40 | 0 | How busy was the last minute? | — |
| 40 | HUD | Computer resources & background app costs | `dashboard_operations.py` | 6 | 0 | What costs can I inspect? | — |
| 41 | HUD | Live PC resources | `dashboard_host_telemetry.py` | 17 | 0 | Which apps use resources? | — |
| 42 | HUD | MEGALODON + companions | `dashboard_host_telemetry.py` | 34 | 0 | Which apps use resources? | — |
| 43 | HUD | What is using resources? | `dashboard_host_telemetry.py` | 25 | 0 | Which apps use resources? | — |
| 44 | HUD | Connections on this PC | `dashboard_host_telemetry.py` | 20 | 0 | Which sockets and peers are visible? | — |
| 45 | HUD | Most connected remote addresses | `dashboard_host_telemetry.py` | 7 | 0 | Which sockets and peers are visible? | — |
| 46 | HUD | What these readings tell you | `dashboard_host_telemetry.py` | 128 | 0 | What do the readings omit? | — |
| 47 | HUD | Connection lens | `dashboard_operations.py` | 49 | 5 | Which endpoint should I inspect? | — |
| 48 | HUD | Connection roster | `dashboard_operations.py` | 14 | 1 | Which endpoint should I inspect? | HUD 47 · detail |
| 49 | HUD | Select an address | `dashboard_operations.py` | 20 | 1 | Which endpoint should I inspect? | — |
| 50 | HUD | Address investigation | `dashboard_address_investigation.py` | 31 | 2 | What evidence exists for this address? | — |
| 51 | HUD | Approximate network location | `dashboard_address_map.py` | 34 | 2 | What location is estimated? | — |
| 52 | HUD | Retained facts | `dashboard_operations.py` | 25 | 1 | Which retained facts are available? | Evidence 103 · lookup |
| 53 | HUD | What this activity means | `dashboard_intelligence.py` | 12 | 0 | Which device patterns appeared? | Findings 417 · patterns |
| 54 | HUD | Review. Contain. Recover. | `dashboard_operations.py` | 43 | 4 | What local response can I review? | — |
| 55 | HUD | Local response workflows and audit | `dashboard_operations.py` | 51 | 2 | What local response can I review? | — |
| 56 | HUD | Control incoming connections | `dashboard_host_protection.py` | 49 | 3 | What inbound controls exist? | — |
| 57 | HUD | Choose allowed services and preview protection | `dashboard_host_protection.py` | 119 | 3 | What inbound controls exist? | — |
| 58 | HUD | What this protects and what still needs attention | `dashboard_host_protection.py` | 130 | 0 | What is outside protection? | — |
| 59 | HUD | Stored evidence, history and computer observations | `dashboard_operations.py` | 60 | 0 | What did we retain? | Evidence 100 · history |
| 60 | HUD | Metadata records | `control_room_assets.py` | 3 | 0 | How much evidence is linked? | — |
| 61 | HUD | Linked findings | `control_room_assets.py` | 3 | 0 | How much evidence is linked? | — |
| 62 | HUD | Reported bytes | `control_room_assets.py` | 3 | 0 | How much evidence is linked? | — |
| 63 | HUD | Source kinds | `control_room_assets.py` | 3 | 0 | How much evidence is linked? | — |
| 64 | HUD | History · stored activity and time sweep | `dashboard_live_globe.py` | 7 | 0 | Which activity is historical? | HUD 19 · historical window |
| 65 | HUD | Activity globe | `control_room_assets.py` | 24 | 0 | Where is the saved globe? | HUD 66 · shortcut |
| 66 | HUD | Activity globe | `dashboard_globe.py` | 79 | 0 | Where did recorded traffic map? | HUD 65 · same label |
| 67 | HUD | Traffic levels · records per minute | `dashboard_globe.py` | 90 | 0 | When did volume change? | — |
| 68 | HUD | Past 60 minutes | `dashboard_globe.py` | 74 | 1 | When did volume change? | — |
| 69 | HUD | Offline location options CSV override stays in this tab | `dashboard_globe.py` | 32 | 1 | How do I supply locations offline? | — |
| 70 | HUD | CSV format | `dashboard_globe.py` | 32 | 0 | How do I supply locations offline? | — |
| 71 | HUD | Traffic state | `control_room_assets.py` | 2 | 0 | Which checks have returned? | — |
| 72 | HUD | Tool state | `control_room_assets.py` | 2 | 0 | Which checks have returned? | — |
| 73 | HUD | Management state | `control_room_assets.py` | 2 | 0 | Which checks have returned? | — |
| 74 | HUD | Data connections and coverage | `telemetry_catalog.py` | 27 | 0 | Which sources support this feature? | Sensors 132 · static catalog |
| 75 | HUD | Feature data sources and refresh | `telemetry_catalog.py` | 407 | 0 | Which sources support this feature? | Sensors 132 · capability |
| 76 | HUD | All 12 companions: telemetry support | `telemetry_catalog.py` | 270 | 0 | Which sources support this feature? | Setup 285 · role list |
| 77 | HUD | Computer observations | `control_room_assets.py` | 33 | 0 | Which checks completed? | — |
| 78 | HUD | Network inventory | `dashboard_inventory.py` | 49 | 0 | Which hosts were listed? | Setup 289 · configuration |
| 79 | HUD | Host state | `dashboard_inventory.py` | 2 | 0 | Which hosts were listed? | — |
| 80 | HUD | Listed ports by protocol | `dashboard_inventory.py` | 4 | 0 | Which ports were listed? | — |
| 81 | HUD | Listed port states | `dashboard_inventory.py` | 3 | 0 | Which ports were listed? | — |
| 82 | HUD | Grouped port states | `dashboard_inventory.py` | 3 | 0 | Which ports were listed? | — |
| 83 | HUD | Local AI note | `dashboard_inventory.py` | 3 | 0 | Is an inventory note available? | — |
| 84 | HUD | Completed file scan | `dashboard_clamav.py` | 40 | 0 | What did the last scan report? | Setup 290 · configuration |
| 85 | HUD | Local AI note | `dashboard_clamav.py` | 3 | 0 | What did the last scan report? | — |
| 86 | HUD | Inspect a file | `dashboard_file_inspection.py` | 188 | 5 | Which file type was identified? | Help 342 · instructions |
| 87 | HUD | What this file is | `dashboard_file_inspection.py` | 4 | 0 | Which file type was identified? | — |
| 88 | HUD | Clues worth reviewing | `dashboard_file_inspection.py` | 3 | 0 | Which clues merit review? | — |
| 89 | HUD | What remains unknown | `dashboard_file_inspection.py` | 3 | 0 | Which claims remain uncertain? | — |
| 90 | HUD | Suggested next step | `dashboard_file_inspection.py` | 3 | 0 | What should I do next? | — |
| 91 | HUD | Technical details and coverage | `dashboard_file_inspection.py` | 4 | 0 | What did the parsers cover? | — |
| 92 | HUD | Package inventory | `dashboard_osquery.py` | 43 | 0 | What package count was saved? | INTEL 136 · shortcut |
| 93 | HUD | Local AI note | `dashboard_osquery.py` | 3 | 0 | What package count was saved? | — |
| 94 | HUD | How do we know? | `control_room_assets.py` | 33 | 0 | Which sources qualify? | — |
| 95 | HUD | Traffic | `dashboard_operations.py` | 15 | 0 | What is in the selected range? | Evidence 111 · distinct scope |
| 96 | HUD | Packet inspector | `dashboard_packet_inspector.py` | 25 | 0 | Which fields are recorded? | Findings 403 · linked detail |
| 97 | HUD | Packet details | `dashboard_packet_inspector.py` | 11 | 1 | Which fields are recorded? | — |
| 98 | HUD | Related findings in this view | `dashboard_packet_inspector.py` | 40 | 0 | Which findings link to this packet? | — |

### Evidence panels

| Row | Tab | Heading | Module | Words | Buttons | Question | Related panel |
| ---: | --- | --- | --- | ---: | ---: | --- | --- |
| 100 | Evidence | Your retained history | `dashboard_storage.py` | 62 | 0 | How much history is retained? | — |
| 101 | Evidence | Compact history | `dashboard_storage.py` | 53 | 0 | How much history is retained? | — |
| 102 | Evidence | What uses this budget? | `dashboard_storage.py` | 85 | 0 | How much history is retained? | — |
| 103 | Evidence | Browse retained evidence | `dashboard_storage.py` | 108 | 7 | Which rows cover my dates? | HUD 95 · history |
| 104 | Evidence | Audit history — may include sample and unlinked rows | `control_room_assets.py` | 36 | 0 | What else is in the audit log? | Evidence 100 · broader scope |
| 105 | Evidence | Data status | `dashboard_assets.py` | 19 | 0 | Did the audit read succeed? | — |
| 107 | Evidence | Stored events — | `dashboard_assets.py` | 3 | 0 | What are the store totals? | — |
| 108 | Evidence | Findings — | `dashboard_assets.py` | 2 | 0 | What are the store totals? | — |
| 109 | Evidence | High priority — | `dashboard_assets.py` | 3 | 0 | What are the store totals? | — |
| 110 | Evidence | Recorded decisions — | `dashboard_assets.py` | 3 | 0 | What are the store totals? | — |
| 111 | Evidence | Recent network metadata | `dashboard_assets.py` | 66 | 0 | What recent metadata exists? | HUD 95 · different scope |
| 112 | Evidence | Stored findings | `dashboard_assets.py` | 40 | 0 | Which findings are stored? | Findings 398 · broader scope |
| 113 | Evidence | Filter and inspect timing Optional controls for a longer… | `dashboard_assets.py` | 46 | 0 | Which findings are stored? | — |
| 114 | Evidence | Detection triage filters and refresh controls | `dashboard_assets.py` | 32 | 3 | Which findings are stored? | — |
| 115 | Evidence | Detection timing | `dashboard_assets.py` | 22 | 1 | When did detections occur? | — |
| 116 | Evidence | Inspect one source at a time | `dashboard_assets.py` | 31 | 0 | Which source can I inspect? | — |
| 117 | Evidence | AI command center Network briefing and Ollama response… | `dashboard_ai_assets.py` | 346 | 6 | What is available for review? | — |
| 118 | Evidence | AI security | `dashboard_ai_security.py` | 35 | 5 | Which AI receipts exist? | — |
| 119 | Evidence | Activity interval | `dashboard_activity_story.py` | 12 | 3 | How did volume change? | HUD 18 · chart template |
| 120 | Evidence | Why is analysis paused? | `dashboard_ai_assets.py` | 59 | 0 | Why is analysis paused? | Setup 268 · hold |
| 121 | Evidence | Proposed model roles — not active | `dashboard_ai_assets.py` | 97 | 0 | Which roles are proposed? | Setup 275 · role descriptions |
| 122 | Evidence | Qwen advisory receipt · checking | `dashboard_assets.py` | 42 | 0 | Which advisory receipt is available? | Evidence 118 · related receipts |
| 123 | Evidence | Suricata evidence Startup snapshot of the separately… | `dashboard_assets.py` | 99 | 0 | What did Suricata publish? | — |
| 124 | Evidence | Ingestion run receipts Bounded read-only evidence for… | `dashboard_assets.py` | 121 | 1 | Which imports completed? | — |
| 125 | Evidence | Reference Library Manual context lookup against the… | `dashboard_assets.py` | 58 | 2 | Which registrations can I look up? | Help 332 · terms only |
| 126 | Evidence | Service and port | `dashboard_assets.py` | 20 | 1 | Which registrations can I look up? | — |
| 127 | Evidence | IP protocol number | `dashboard_assets.py` | 17 | 1 | Which registrations can I look up? | — |
| 128 | Evidence | Snapshot provenance and verification limits | `dashboard_assets.py` | 5 | 0 | What verifies this snapshot? | — |
| 129 | Evidence | Offline analysis snapshot Validated, source-qualified,… | `dashboard_assets.py` | 37 | 0 | What did the offline run show? | — |
| 130 | Evidence | Review candidates | `dashboard_assets.py` | 4 | 0 | What did the offline run show? | — |

### Sensors panels

| Row | Tab | Heading | Module | Words | Buttons | Question | Related panel |
| ---: | --- | --- | --- | ---: | ---: | --- | --- |
| 132 | Sensors | Background tools | `dashboard_workflows.py` | 140 | 6 | Which tools returned data? | HUD 15 · startup |
| 133 | Sensors | Is my file scanner working? | `dashboard_workflows.py` | 36 | 1 | Can I check the scanner? | — |
| 134 | Sensors | Get the test file first | `dashboard_workflows.py` | 42 | 0 | Can I check the scanner? | — |

### INTEL panels

| Row | Tab | Heading | Module | Words | Buttons | Question | Related panel |
| ---: | --- | --- | --- | ---: | ---: | --- | --- |
| 136 | INTEL | Defensive readiness | `dashboard_intelligence.py` | 87 | 0 | Which evidence supports readiness? | HUD 92 · link only |
| 137 | INTEL | Reported cyber incidents worldwide | `dashboard_incident_atlas.py` | 119 | 15 | What incidents were reported? | — |
| 138 | INTEL | Sources, updates and licenses | `dashboard_incident_atlas.py` | 134 | 0 | How may these sources be used? | — |
| 139 | INTEL | Use a saved file instead | `dashboard_incident_atlas.py` | 66 | 2 | How do I load an offline file? | — |
| 140 | INTEL | Source directory | `dashboard_intelligence.py` | 126 | 1 | Where can I read more? | — |
| 141 | INTEL | Publisher timeline · Microsoft, Cisco, Ubuntu & ABB | `dashboard_publishers.py` | 118 | 5 | Which publishers posted updates? | INTEL 142,143 · timeline |
| 142 | INTEL | ABB advisory history | `dashboard_abb.py` | 77 | 3 | Which ABB notices changed? | INTEL 141 · supplier view |
| 143 | INTEL | Ubuntu security updates · supplier notices | `dashboard_intelligence.py` | 200 | 3 | What do the Ubuntu notices list? | INTEL 141 · supplier view |

### Setup panels

| Row | Tab | Heading | Module | Words | Buttons | Question | Related panel |
| ---: | --- | --- | --- | ---: | ---: | --- | --- |
| 145 | Setup | Setup Local | `dashboard_settings.py` | 40 | 2 | Which settings need attention? | — |
| 146 | Setup | Overview | `dashboard_settings.py` | 49 | 0 | Which settings need attention? | HUD 4 · navigation |
| 147 | Setup | This computer | `dashboard_setup.py` | 35 | 2 | Which local checks succeeded? | HUD 24 · label only |
| 148 | Setup | Review all four checks | `dashboard_setup.py` | 4 | 0 | Which local checks succeeded? | — |
| 149 | Setup | Observation details | `dashboard_settings.py` | 83 | 1 | When was this checked? | — |
| 150 | Setup | See every tool observation | `dashboard_setup.py` | 34 | 0 | Which tools were observed? | Setup 285 · observations |
| 151 | Setup | Update center | `dashboard_settings.py` | 58 | 1 | How do I review Ubuntu updates? | Setup 153 · update options |
| 152 | Setup | Terminal option and scope | `dashboard_settings.py` | 96 | 0 | How do I review Ubuntu updates? | — |
| 153 | Setup | Software maintenance | `dashboard_settings.py` | 51 | 0 | How do I maintain MEGALODON? | Setup 151 · update options |
| 154 | Setup | After a restart | `dashboard_startup.py` | 8 | 1 | What runs after restart? | — |
| 155 | Setup | HUD at sign-in | `dashboard_startup.py` | 18 | 2 | What runs after restart? | — |
| 156 | Setup | Background monitoring | `dashboard_startup.py` | 7 | 0 | What runs after restart? | — |
| 157 | Setup | Saved model | `dashboard_startup.py` | 7 | 0 | What runs after restart? | — |
| 158 | Setup | Services at boot Not checked | `dashboard_startup.py` | 44 | 1 | What runs after restart? | — |
| 159 | Setup | How the other helpers run | `dashboard_startup.py` | 65 | 0 | What runs after restart? | — |
| 160 | Setup | Traffic | `dashboard_settings.py` | 5 | 0 | Where is capture configured? | HUD 95 · label only |
| 161 | Setup | Router, switch and capture placement guide | `dashboard_router_compatibility.py` | 294 | 0 | What coverage does this setup offer? | — |
| 162 | Setup | Other router / model unknown | `dashboard_router_compatibility.py` | 61 | 0 | What coverage does this setup offer? | — |
| 163 | Setup | Publisher sources · Other router / model unknown | `dashboard_router_compatibility.py` | 6 | 0 | Which publisher supports this guidance? | — |
| 164 | Setup | Google Wifi / Nest Wifi | `dashboard_router_compatibility.py` | 90 | 0 | What coverage does this setup offer? | — |
| 165 | Setup | Publisher sources · Google Wifi / Nest Wifi | `dashboard_router_compatibility.py` | 13 | 0 | Which publisher supports this guidance? | — |
| 166 | Setup | Amazon eero | `dashboard_router_compatibility.py` | 67 | 0 | What coverage does this setup offer? | — |
| 167 | Setup | Publisher sources · Amazon eero | `dashboard_router_compatibility.py` | 12 | 0 | Which publisher supports this guidance? | — |
| 168 | Setup | TP-Link Deco | `dashboard_router_compatibility.py` | 67 | 0 | What coverage does this setup offer? | — |
| 169 | Setup | Publisher sources · TP-Link Deco | `dashboard_router_compatibility.py` | 10 | 0 | Which publisher supports this guidance? | — |
| 170 | Setup | TP-Link Archer / EasyMesh | `dashboard_router_compatibility.py` | 65 | 0 | What coverage does this setup offer? | — |
| 171 | Setup | Publisher sources · TP-Link Archer / EasyMesh | `dashboard_router_compatibility.py` | 9 | 0 | Which publisher supports this guidance? | — |
| 172 | Setup | NETGEAR Orbi | `dashboard_router_compatibility.py` | 57 | 0 | What coverage does this setup offer? | — |
| 173 | Setup | Publisher sources · NETGEAR Orbi | `dashboard_router_compatibility.py` | 12 | 0 | Which publisher supports this guidance? | — |
| 174 | Setup | NETGEAR Nighthawk | `dashboard_router_compatibility.py` | 56 | 0 | What coverage does this setup offer? | — |
| 175 | Setup | Publisher sources · NETGEAR Nighthawk | `dashboard_router_compatibility.py` | 9 | 0 | Which publisher supports this guidance? | — |
| 176 | Setup | ASUS / AiMesh | `dashboard_router_compatibility.py` | 73 | 0 | What coverage does this setup offer? | — |
| 177 | Setup | Publisher sources · ASUS / AiMesh | `dashboard_router_compatibility.py` | 14 | 0 | Which publisher supports this guidance? | — |
| 178 | Setup | Linksys mesh / Velop | `dashboard_router_compatibility.py` | 68 | 0 | What coverage does this setup offer? | — |
| 179 | Setup | Publisher sources · Linksys mesh / Velop | `dashboard_router_compatibility.py` | 6 | 0 | Which publisher supports this guidance? | — |
| 180 | Setup | Synology Router / SRM | `dashboard_router_compatibility.py` | 59 | 0 | What coverage does this setup offer? | — |
| 181 | Setup | Publisher sources · Synology Router / SRM | `dashboard_router_compatibility.py` | 7 | 0 | Which publisher supports this guidance? | — |
| 182 | Setup | D-Link consumer routers / mesh | `dashboard_router_compatibility.py` | 74 | 0 | What coverage does this setup offer? | — |
| 183 | Setup | Publisher sources · D-Link consumer routers / mesh | `dashboard_router_compatibility.py` | 6 | 0 | Which publisher supports this guidance? | — |
| 184 | Setup | Tenda / nova mesh | `dashboard_router_compatibility.py` | 75 | 0 | What coverage does this setup offer? | — |
| 185 | Setup | Publisher sources · Tenda / nova mesh | `dashboard_router_compatibility.py` | 7 | 0 | Which publisher supports this guidance? | — |
| 186 | Setup | HUAWEI WiFi / Mesh | `dashboard_router_compatibility.py` | 72 | 0 | What coverage does this setup offer? | — |
| 187 | Setup | Publisher sources · HUAWEI WiFi / Mesh | `dashboard_router_compatibility.py` | 6 | 0 | Which publisher supports this guidance? | — |
| 188 | Setup | Ubiquiti UniFi | `dashboard_router_compatibility.py` | 69 | 0 | What coverage does this setup offer? | — |
| 189 | Setup | Publisher sources · Ubiquiti UniFi | `dashboard_router_compatibility.py` | 13 | 0 | Which publisher supports this guidance? | — |
| 190 | Setup | TP-Link Omada | `dashboard_router_compatibility.py` | 55 | 0 | What coverage does this setup offer? | — |
| 191 | Setup | Publisher sources · TP-Link Omada | `dashboard_router_compatibility.py` | 9 | 0 | Which publisher supports this guidance? | — |
| 192 | Setup | MikroTik RouterOS | `dashboard_router_compatibility.py` | 78 | 0 | What coverage does this setup offer? | — |
| 193 | Setup | Publisher sources · MikroTik RouterOS | `dashboard_router_compatibility.py` | 11 | 0 | Which publisher supports this guidance? | — |
| 194 | Setup | OpenWrt | `dashboard_router_compatibility.py` | 62 | 0 | What coverage does this setup offer? | — |
| 195 | Setup | Publisher sources · OpenWrt | `dashboard_router_compatibility.py` | 9 | 0 | Which publisher supports this guidance? | — |
| 196 | Setup | pfSense CE / Plus | `dashboard_router_compatibility.py` | 72 | 0 | What coverage does this setup offer? | — |
| 197 | Setup | Publisher sources · pfSense CE / Plus | `dashboard_router_compatibility.py` | 13 | 0 | Which publisher supports this guidance? | — |
| 198 | Setup | OPNsense | `dashboard_router_compatibility.py` | 62 | 0 | What coverage does this setup offer? | — |
| 199 | Setup | Publisher sources · OPNsense | `dashboard_router_compatibility.py` | 11 | 0 | Which publisher supports this guidance? | — |
| 200 | Setup | GL.iNet | `dashboard_router_compatibility.py` | 62 | 0 | What coverage does this setup offer? | — |
| 201 | Setup | Publisher sources · GL.iNet | `dashboard_router_compatibility.py` | 8 | 0 | Which publisher supports this guidance? | — |
| 202 | Setup | FRITZ!Box | `dashboard_router_compatibility.py` | 65 | 0 | What coverage does this setup offer? | — |
| 203 | Setup | Publisher sources · FRITZ!Box | `dashboard_router_compatibility.py` | 13 | 0 | Which publisher supports this guidance? | — |
| 204 | Setup | Xfinity xFi gateways | `dashboard_router_compatibility.py` | 72 | 0 | What coverage does this setup offer? | — |
| 205 | Setup | Publisher sources · Xfinity xFi gateways | `dashboard_router_compatibility.py` | 5 | 0 | Which publisher supports this guidance? | — |
| 206 | Setup | AT&T BGW / Pace / NVG gateways | `dashboard_router_compatibility.py` | 68 | 0 | What coverage does this setup offer? | — |
| 207 | Setup | Publisher sources · AT&T BGW / Pace / NVG gateways | `dashboard_router_compatibility.py` | 13 | 0 | Which publisher supports this guidance? | — |
| 208 | Setup | Verizon Fios | `dashboard_router_compatibility.py` | 61 | 0 | What coverage does this setup offer? | — |
| 209 | Setup | Publisher sources · Verizon Fios | `dashboard_router_compatibility.py` | 6 | 0 | Which publisher supports this guidance? | — |
| 210 | Setup | Verizon 5G / Internet Gateway | `dashboard_router_compatibility.py` | 76 | 0 | What coverage does this setup offer? | — |
| 211 | Setup | Publisher sources · Verizon 5G / Internet Gateway | `dashboard_router_compatibility.py` | 6 | 0 | Which publisher supports this guidance? | — |
| 212 | Setup | Spectrum Advanced WiFi | `dashboard_router_compatibility.py` | 62 | 0 | What coverage does this setup offer? | — |
| 213 | Setup | Publisher sources · Spectrum Advanced WiFi | `dashboard_router_compatibility.py` | 6 | 0 | Which publisher supports this guidance? | — |
| 214 | Setup | No switch / directly connected | `dashboard_router_compatibility.py` | 55 | 0 | What coverage does this setup offer? | — |
| 215 | Setup | Publisher sources · No switch / directly connected | `dashboard_router_compatibility.py` | 5 | 0 | Which publisher supports this guidance? | — |
| 216 | Setup | Unmanaged Ethernet switch | `dashboard_router_compatibility.py` | 58 | 0 | What coverage does this setup offer? | — |
| 217 | Setup | Publisher sources · Unmanaged Ethernet switch | `dashboard_router_compatibility.py` | 5 | 0 | Which publisher supports this guidance? | — |
| 218 | Setup | Other managed switch / model unknown | `dashboard_router_compatibility.py` | 64 | 0 | What coverage does this setup offer? | — |
| 219 | Setup | Publisher sources · Other managed switch / model unknown | `dashboard_router_compatibility.py` | 5 | 0 | Which publisher supports this guidance? | — |
| 220 | Setup | TP-Link Easy Smart | `dashboard_router_compatibility.py` | 63 | 0 | What coverage does this setup offer? | — |
| 221 | Setup | Publisher sources · TP-Link Easy Smart | `dashboard_router_compatibility.py` | 10 | 0 | Which publisher supports this guidance? | — |
| 222 | Setup | TP-Link JetStream / Omada switches | `dashboard_router_compatibility.py` | 64 | 0 | What coverage does this setup offer? | — |
| 223 | Setup | Publisher sources · TP-Link JetStream / Omada switches | `dashboard_router_compatibility.py` | 12 | 0 | Which publisher supports this guidance? | — |
| 224 | Setup | NETGEAR Plus / Smart / Insight | `dashboard_router_compatibility.py` | 73 | 0 | What coverage does this setup offer? | — |
| 225 | Setup | Publisher sources · NETGEAR Plus / Smart / Insight | `dashboard_router_compatibility.py` | 13 | 0 | Which publisher supports this guidance? | — |
| 226 | Setup | Ubiquiti UniFi switches | `dashboard_router_compatibility.py` | 64 | 0 | What coverage does this setup offer? | — |
| 227 | Setup | Publisher sources · Ubiquiti UniFi switches | `dashboard_router_compatibility.py` | 5 | 0 | Which publisher supports this guidance? | — |
| 228 | Setup | MikroTik SwOS / RouterOS switches | `dashboard_router_compatibility.py` | 79 | 0 | What coverage does this setup offer? | — |
| 229 | Setup | Publisher sources · MikroTik SwOS / RouterOS switches | `dashboard_router_compatibility.py` | 11 | 0 | Which publisher supports this guidance? | — |
| 230 | Setup | D-Link Smart / EasySmart switches | `dashboard_router_compatibility.py` | 57 | 0 | What coverage does this setup offer? | — |
| 231 | Setup | Publisher sources · D-Link Smart / EasySmart switches | `dashboard_router_compatibility.py` | 5 | 0 | Which publisher supports this guidance? | — |
| 232 | Setup | Zyxel managed / Nebula switches | `dashboard_router_compatibility.py` | 62 | 0 | What coverage does this setup offer? | — |
| 233 | Setup | Publisher sources · Zyxel managed / Nebula switches | `dashboard_router_compatibility.py` | 6 | 0 | Which publisher supports this guidance? | — |
| 234 | Setup | Cisco Catalyst (9300 reference) | `dashboard_router_compatibility.py` | 75 | 0 | What coverage does this setup offer? | — |
| 235 | Setup | Publisher sources · Cisco Catalyst (9300 reference) | `dashboard_router_compatibility.py` | 10 | 0 | Which publisher supports this guidance? | — |
| 236 | Setup | Cisco Business CBS250 / CBS350 | `dashboard_router_compatibility.py` | 62 | 0 | What coverage does this setup offer? | — |
| 237 | Setup | Publisher sources · Cisco Business CBS250 / CBS350 | `dashboard_router_compatibility.py` | 9 | 0 | Which publisher supports this guidance? | — |
| 238 | Setup | HPE Networking Instant On | `dashboard_router_compatibility.py` | 80 | 0 | What coverage does this setup offer? | — |
| 239 | Setup | Publisher sources · HPE Networking Instant On | `dashboard_router_compatibility.py` | 12 | 0 | Which publisher supports this guidance? | — |
| 240 | Setup | HPE Aruba CX (6300/6400 reference) | `dashboard_router_compatibility.py` | 64 | 0 | What coverage does this setup offer? | — |
| 241 | Setup | Publisher sources · HPE Aruba CX (6300/6400 reference) | `dashboard_router_compatibility.py` | 12 | 0 | Which publisher supports this guidance? | — |
| 242 | Setup | Juniper EX (2300/3400/4300 reference) | `dashboard_router_compatibility.py` | 66 | 0 | What coverage does this setup offer? | — |
| 243 | Setup | Publisher sources · Juniper EX (2300/3400/4300 reference) | `dashboard_router_compatibility.py` | 6 | 0 | Which publisher supports this guidance? | — |
| 244 | Setup | Ubiquiti EdgeSwitch (legacy ES reference) | `dashboard_router_compatibility.py` | 62 | 0 | What coverage does this setup offer? | — |
| 245 | Setup | Publisher sources · Ubiquiti EdgeSwitch (legacy ES… | `dashboard_router_compatibility.py` | 6 | 0 | Which publisher supports this guidance? | — |
| 246 | Setup | This PC on its normal network connection | `dashboard_router_compatibility.py` | 68 | 0 | What coverage does this setup offer? | — |
| 247 | Setup | External sensor on a LAN mirror or TAP | `dashboard_router_compatibility.py` | 81 | 0 | What coverage does this setup offer? | — |
| 248 | Setup | External sensor on an Ethernet WAN mirror or TAP | `dashboard_router_compatibility.py` | 95 | 0 | What coverage does this setup offer? | — |
| 249 | Setup | A completed router capture or sensor log | `dashboard_router_compatibility.py` | 80 | 0 | What coverage does this setup offer? | — |
| 250 | Setup | Traffic and Wireshark | `dashboard_support_config.py` | 3 | 0 | Which capture path fits? | — |
| 251 | Setup | Monitor traffic in MEGALODON | `dashboard_support_config.py` | 70 | 2 | Which capture path fits? | HUD 19 · monitoring |
| 252 | Setup | Capture permissions | `dashboard_support_config.py` | 22 | 1 | Is access configured? | — |
| 253 | Setup | Review a capture in Wireshark | `dashboard_support_config.py` | 43 | 2 | How do I use Wireshark separately? | — |
| 254 | Setup | Capture live in Wireshark | `dashboard_support_config.py` | 36 | 1 | How do I use Wireshark separately? | — |
| 255 | Setup | Network detection and alerts | `dashboard_support_config.py` | 78 | 1 | Which detection rules are available? | — |
| 256 | Setup | Suricata detection rules | `dashboard_support_config.py` | 116 | 4 | Which detection rules are available? | — |
| 257 | Setup | Background sensors · Zeek and Suricata | `dashboard_settings.py` | 6 | 0 | Which background sensors can I configure? | — |
| 258 | Setup | Zeek | `dashboard_support_config.py` | 29 | 1 | How do I configure this sensor? | — |
| 259 | Setup | Suricata | `dashboard_support_config.py` | 28 | 2 | How do I configure this sensor? | — |
| 260 | Setup | Device discovery | `dashboard_settings.py` | 2 | 0 | Where is discovery configured? | — |
| 261 | Setup | Choose the networks to discover | `dashboard_network.py` | 92 | 1 | Which networks are in scope? | — |
| 262 | Setup | Advanced · enter scopes manually | `dashboard_network.py` | 17 | 0 | Which networks are in scope? | — |
| 263 | Setup | See traffic from other devices | `dashboard_network.py` | 108 | 0 | Why are other devices missing? | — |
| 264 | Setup | IP location data | `dashboard_settings.py` | 3 | 0 | Where is location data configured? | — |
| 265 | Setup | IP location data | `dashboard_operations.py` | 43 | 2 | Which location data is available? | — |
| 266 | Setup | Local AI | `dashboard_settings.py` | 9 | 0 | Where do I configure AI? | — |
| 267 | Setup | Your local AI | `dashboard_support_config.py` | 26 | 0 | Which model is selected? | — |
| 268 | Setup | Live-analysis AI is paused in this build | `dashboard_support_config.py` | 28 | 0 | Why is analysis paused? | Evidence 120 · hold |
| 269 | Setup | Model settings | `dashboard_support_config.py` | 26 | 3 | Which installed model can I choose? | — |
| 270 | Setup | Optional response test | `dashboard_support_config.py` | 31 | 2 | What did the response check show? | — |
| 271 | Setup | Saved settings and test details | `dashboard_support_config.py` | 26 | 0 | What did the response check show? | — |
| 272 | Setup | Advanced: automatic loading preferences | `dashboard_support_config.py` | 4 | 0 | What loading preference is saved? | — |
| 273 | Setup | Loading preference | `dashboard_support_config.py` | 33 | 1 | What loading preference is saved? | — |
| 274 | Setup | Advanced: a model for each kind of help Optional · roles… | `dashboard_model_roles.py` | 16 | 0 | Which roles can I prepare? | — |
| 275 | Setup | Models by role | `dashboard_model_roles.py` | 101 | 1 | Which roles can I prepare? | Evidence 121 · roles |
| 276 | Setup | Advanced: model files and downloads Optional tools for… | `dashboard_model_library.py` | 13 | 0 | Which files are available? | — |
| 277 | Setup | Model library | `dashboard_model_library.py` | 198 | 6 | Which files are available? | — |
| 278 | Setup | File verification details | `dashboard_model_library.py` | 22 | 0 | How are files verified? | — |
| 279 | Setup | Response checks and connection options | `dashboard_support_config.py` | 81 | 3 | Which response settings apply? | — |
| 280 | Setup | Knowledge and automatic review | `dashboard_settings.py` | 4 | 0 | Where are review options? | — |
| 281 | Setup | AI knowledge & patterns | `dashboard_intelligence.py` | 116 | 3 | Which sources support local patterns? | Findings 417 · source settings |
| 282 | Setup | Sources, freshness and licenses | `dashboard_intelligence.py` | 32 | 0 | How fresh are these sources? | — |
| 283 | Setup | Search the local security library | `dashboard_intelligence.py` | 13 | 1 | Which local entries match? | — |
| 284 | Setup | Apps | `dashboard_settings.py` | 7 | 0 | Where do I prepare apps? | — |
| 285 | Setup | Installed apps | `dashboard_integrations.py` | 82 | 4 | Which apps are present? | HUD 16 · app shortcuts |
| 286 | Setup | Recent app changes Checking… | `dashboard_integrations.py` | 29 | 0 | What changed since launch? | — |
| 287 | Setup | Installation session and terminal options | `dashboard_settings.py` | 119 | 2 | Which actions need authorization? | — |
| 288 | Setup | Inventory and file-scan settings | `dashboard_support_config.py` | 4 | 0 | What should this tool monitor? | — |
| 289 | Setup | Nmap | `dashboard_support_config.py` | 30 | 1 | What should this tool monitor? | — |
| 290 | Setup | ClamAV | `dashboard_support_config.py` | 33 | 2 | What should this tool monitor? | — |
| 291 | Setup | osquery | `dashboard_support_config.py` | 16 | 1 | What should this tool monitor? | — |
| 292 | Setup | Host security and threat context | `dashboard_settings.py` | 5 | 0 | Which host checks are available? | — |
| 293 | Setup | Host security and threat context | `dashboard_support_config.py` | 541 | 5 | What host observations are enabled? | Findings 398 · observations |
| 294 | Setup | Storage | `dashboard_settings.py` | 5 | 0 | Where are limits configured? | — |
| 295 | Setup | Storage & history | `dashboard_storage.py` | 94 | 1 | Which limits are set? | — |
| 296 | Setup | Review cleanup before applying | `dashboard_storage.py` | 54 | 2 | What would cleanup affect? | — |
| 297 | Setup | Disk activity | `dashboard_storage.py` | 44 | 0 | How quickly is storage growing? | — |
| 298 | Setup | Choosing a history limit | `dashboard_settings.py` | 4 | 0 | Which limit fits my needs? | — |
| 299 | Setup | How much history helps? | `dashboard_storage.py` | 111 | 0 | How much history helps? | — |
| 300 | Setup | Disk activity and measurement limits | `dashboard_settings.py` | 5 | 0 | How is disk use measured? | — |
| 301 | Setup | Configured audit database | `dashboard_storage.py` | 22 | 0 | Which database is configured? | — |
| 302 | Setup | Advanced | `dashboard_settings.py` | 6 | 0 | Where are uncommon settings? | — |
| 303 | Setup | Local sign-in | `dashboard_settings.py` | 2 | 0 | Where are uncommon settings? | — |
| 304 | Setup | Local sign-in | `dashboard_setup.py` | 128 | 4 | Is local sign-in required? | — |
| 305 | Setup | Reopen or stop MEGALODON | `dashboard_setup.py` | 126 | 1 | How do I reopen or stop this session? | Help 380 · same task |
| 306 | Setup | Change data for the next launch | `dashboard_setup.py` | 127 | 2 | How do I change the launch source? | Help 380 · launch data |
| 307 | Setup | Installed tool directories | `dashboard_support_config.py` | 94 | 1 | Where can tools be found? | — |
| 308 | Setup | Latest tool results | `dashboard_support_config.py` | 27 | 0 | Which tool checks completed? | HUD 77 · results |
| 309 | Setup | Software reference and publisher guides | `dashboard_settings.py` | 5 | 0 | Where are publisher guides? | — |
| 310 | Setup | Software reference | `dashboard_setup.py` | 50 | 0 | Which software supports this workflow? | Setup 285 · guides |
| 311 | Setup | Advanced actions, desktop apps and capability reference | `dashboard_workflows.py` | 135 | 1 | Which advanced actions exist? | — |
| 312 | Setup | Action control plane | `dashboard_action_plane.py` | 75 | 1 | Which action fits this task? | — |
| 313 | Setup | Check readiness | `dashboard_action_plane.py` | 18 | 1 | What can I check locally? | Setup 147 · checks |
| 314 | Setup | Review and export | `dashboard_action_plane.py` | 21 | 1 | What can I export? | Reports 326 · exports |
| 315 | Setup | Open or start | `dashboard_action_plane.py` | 25 | 0 | Which companion can I open? | Setup 317,318 · launcher |
| 316 | Setup | Reviewed scripts | `dashboard_action_plane.py` | 36 | 1 | Which script can I copy? | — |
| 317 | Setup | Start installed services | `dashboard_integrations.py` | 34 | 0 | Which services can I start? | HUD 15 · startup |
| 318 | Setup | Optional desktop apps | `dashboard_workflows.py` | 33 | 0 | Which desktop apps can I open? | — |
| 319 | Setup | App viewer | `dashboard_app_viewer.py` | 71 | 2 | What can I view in the HUD? | — |

### Reports panels

| Row | Tab | Heading | Module | Words | Buttons | Question | Related panel |
| ---: | --- | --- | --- | ---: | ---: | --- | --- |
| 321 | Reports | Your network report | `dashboard_reports.py` | 80 | 4 | Which report is available? | — |
| 322 | Reports | A clear picture, in one click. | `dashboard_reports.py` | 35 | 0 | Which report is available? | — |
| 323 | Reports | Finding details & evidence references | `dashboard_reports.py` | 12 | 2 | Which findings back this report? | — |
| 324 | Reports | Release inventory Compare bundled software and data | `dashboard_release_review.py` | 66 | 1 | Which bundled components differ? | — |
| 325 | Reports | Automatic reports Checking schedule | `dashboard_reports.py` | 70 | 1 | When do reports run? | — |
| 326 | Reports | Advanced exports | `dashboard_reports.py` | 28 | 2 | Which formats can I save? | — |

### Help panels

| Row | Tab | Heading | Module | Words | Buttons | Question | Related panel |
| ---: | --- | --- | --- | ---: | ---: | --- | --- |
| 327 | Help | Find your way forward | `dashboard_polish.py` | 28 | 0 | How do I start a task? | — |
| 328 | Help | What would you like to do? | `dashboard_polish.py` | 137 | 0 | How do I start a task? | HUD 4 · shortcuts |
| 329 | Help | Why is there no traffic? | `dashboard_polish.py` | 141 | 0 | Why is the traffic view empty? | — |
| 330 | Help | Packets arrive, but the view is still empty | `dashboard_polish.py` | 80 | 0 | Why is the traffic view empty? | — |
| 331 | Help | Read the status with confidence | `dashboard_polish.py` | 76 | 0 | How do I interpret status? | — |
| 332 | Help | Full status glossary (every page) | `dashboard_polish.py` | 59 | 0 | How do I interpret status? | Evidence 125 · different reference |
| 333 | Help | Executable presence — Apps, Home | `status_glossary.py` | 61 | 0 | What does this status mean? | — |
| 334 | Help | Process & service state — Apps, Home | `status_glossary.py` | 73 | 0 | What does this status mean? | — |
| 335 | Help | Status light — Apps | `status_glossary.py` | 84 | 0 | What does this status mean? | — |
| 336 | Help | Install / start action — Apps | `status_glossary.py` | 58 | 0 | What does this status mean? | — |
| 337 | Help | MEGALODON support level — Apps | `status_glossary.py` | 74 | 0 | What does this status mean? | — |
| 338 | Help | Data source & ingestion — Home, Findings, Evidence | `status_glossary.py` | 73 | 0 | What does this status mean? | — |
| 339 | Help | Reading packet evidence — Traffic, Findings | `status_glossary.py` | 333 | 0 | What does this status mean? | — |
| 340 | Help | Traffic availability & quality — Traffic | `status_glossary.py` | 66 | 0 | What does this status mean? | — |
| 341 | Help | Local AI status — Local AI control | `status_glossary.py` | 62 | 0 | What does this status mean? | — |
| 342 | Help | How do I inspect a downloaded program? | `dashboard_assets.py` | 159 | 0 | How can I inspect a file? | HUD 86 · guidance |
| 343 | Help | What stays on this computer? | `dashboard_polish.py` | 62 | 0 | Which data stays local? | — |
| 344 | Help | Defense Matrix | `dashboard_defense_matrix.py` | 112 | 0 | Which rules are documented? | — |
| 345 | Help | Synthetic accuracy · 3 core rules | `dashboard_defense_matrix.py` | 170 | 0 | How did synthetic examples score? | — |
| 346 | Help | SYN_FLOOD | `dashboard_defense_matrix.py` | 48 | 0 | How did synthetic examples score? | — |
| 347 | Help | PORT_SCAN | `dashboard_defense_matrix.py` | 48 | 0 | How did synthetic examples score? | — |
| 348 | Help | DNS_TUNNELING | `dashboard_defense_matrix.py` | 48 | 0 | How did synthetic examples score? | — |
| 349 | Help | Snapshot source · synthetic-labelled-v1 | `dashboard_defense_matrix.py` | 26 | 0 | Which fixture was used? | — |
| 350 | Help | Archived run · 19 of 19 synthetic examples passed | `dashboard_defense_matrix.py` | 30 | 0 | Which historical run is shown? | — |
| 351 | Help | Compare a synthetic test ledger | `dashboard_defense_matrix.py` | 53 | 0 | How can I compare test results? | — |
| 352 | Help | SYN_FLOOD T1498 Included | `dashboard_defense_matrix.py` | 42 | 0 | What can this rule indicate? | — |
| 353 | Help | PORT_SCAN T1046 Included | `dashboard_defense_matrix.py` | 43 | 0 | What can this rule indicate? | — |
| 354 | Help | DNS_TUNNELING T1071.004 Included | `dashboard_defense_matrix.py` | 44 | 0 | What can this rule indicate? | — |
| 355 | Help | BRUTE_FORCE T1110 Included | `dashboard_defense_matrix.py` | 44 | 0 | What can this rule indicate? | — |
| 356 | Help | HOST_SWEEP T1018 · T1046 Included | `dashboard_defense_matrix.py` | 53 | 0 | What can this rule indicate? | — |
| 357 | Help | DATA_EXFILTRATION T1041 · T1048 Included | `dashboard_defense_matrix.py` | 60 | 0 | What can this rule indicate? | — |
| 358 | Help | BEACONING T1071 · T1573 Included | `dashboard_defense_matrix.py` | 55 | 0 | What can this rule indicate? | — |
| 359 | Help | DECOY_TOUCH T1046 · T1018 Included | `dashboard_defense_matrix.py` | 61 | 0 | What can this rule indicate? | — |
| 360 | Help | IOC_MATCH T1071 Included | `dashboard_defense_matrix.py` | 45 | 0 | What can this rule indicate? | — |
| 361 | Help | DGA_DOMAIN T1568.002 Included | `dashboard_defense_matrix.py` | 45 | 0 | What can this rule indicate? | — |
| 362 | Help | DNS_TUNNEL_CHURN T1071.004 · T1048.003 Included | `dashboard_defense_matrix.py` | 55 | 0 | What can this rule indicate? | — |
| 363 | Help | TLS_WITHOUT_SNI T1573 · T1071.001 Included | `dashboard_defense_matrix.py` | 56 | 0 | What can this rule indicate? | — |
| 364 | Help | ARP_SPOOFING T1557.002 Included | `dashboard_defense_matrix.py` | 54 | 0 | What can this rule indicate? | — |
| 365 | Help | ROGUE_DHCP T1557.003 Included | `dashboard_defense_matrix.py` | 54 | 0 | What can this rule indicate? | — |
| 366 | Help | NDP_SPOOFING T1557 Included | `dashboard_defense_matrix.py` | 53 | 0 | What can this rule indicate? | — |
| 367 | Help | ROGUE_IPV6_ROUTER T1557 Included | `dashboard_defense_matrix.py` | 53 | 0 | What can this rule indicate? | — |
| 368 | Help | DNS_BYPASS T1071.004 · T1572 Included | `dashboard_defense_matrix.py` | 68 | 0 | What can this rule indicate? | — |
| 369 | Help | SLOW_SCAN T1046 Included | `dashboard_defense_matrix.py` | 57 | 0 | What can this rule indicate? | — |
| 370 | Help | OAST_CALLBACK T1071.004 Included | `dashboard_defense_matrix.py` | 63 | 0 | What can this rule indicate? | — |
| 371 | Help | Why an alert needs evidence | `dashboard_security_lab.py` | 147 | 3 | What corroborates an alert? | — |
| 372 | Help | Hypothetical outcomes · one decision per independently… | `dashboard_security_lab.py` | 59 | 0 | How would I classify this example? | — |
| 373 | Help | How the uncertainty calculation works | `dashboard_security_lab.py` | 152 | 0 | How uncertain is the estimate? | — |
| 374 | Help | Recognize attack patterns and choose the evidence to… | `dashboard_security_lab.py` | 9 | 0 | Which evidence would distinguish causes? | — |
| 375 | Help | Repeated service probes | `dashboard_security_lab.py` | 41 | 0 | Which evidence would distinguish causes? | — |
| 376 | Help | Password guessing and credential reuse | `dashboard_security_lab.py` | 58 | 0 | Which evidence would distinguish causes? | — |
| 377 | Help | Exploits inside an allowed service | `dashboard_security_lab.py` | 48 | 0 | Which evidence would distinguish causes? | — |
| 378 | Help | Scope is mathematics, too | `dashboard_security_lab.py` | 71 | 0 | Which evidence would distinguish causes? | — |
| 379 | Help | Advanced: imports, desktop apps and launch options | `dashboard_polish.py` | 7 | 0 | How do I import, launch or reopen? | — |
| 380 | Help | Import an existing metadata file | `dashboard_polish.py` | 274 | 0 | How do I import, launch or reopen? | Setup 305,306 · launch help |

### Findings panels

| Row | Tab | Heading | Module | Words | Buttons | Question | Related panel |
| ---: | --- | --- | --- | ---: | ---: | --- | --- |
| 381 | Findings | Findings | `dashboard_findings.py` | 15 | 2 | Which observations need review? | — |
| 382 | Findings | Past 24 hours · all sources Refine view | `dashboard_findings.py` | 46 | 1 | Which filters apply? | — |
| 383 | Findings | Range & coverage | `dashboard_findings.py` | 12 | 0 | Which rows are covered? | — |
| 384 | Findings | Intrusion Detection | `dashboard_intrusion.py` | 75 | 4 | What do the sources show together? | — |
| 385 | Findings | Protection simulator · 18 synthetic cases | `dashboard_intrusion.py` | 79 | 0 | What did the simulation count? | — |
| 386 | Findings | Keep running 4 of 6 matched | `dashboard_intrusion.py` | 33 | 0 | How did this example group score? | — |
| 387 | Findings | Other positive labels 3 of 8 matched | `dashboard_intrusion.py` | 38 | 0 | How did this example group score? | — |
| 388 | Findings | Uncertain labels 2 of 3 matched | `dashboard_intrusion.py` | 21 | 0 | How did this example group score? | — |
| 389 | Findings | Incomplete replay 1 of 1 matched | `dashboard_intrusion.py` | 16 | 0 | How did this example group score? | — |
| 390 | Findings | Synthetic replay · Temporary workspace share | `dashboard_intrusion.py` | 47 | 0 | What happened in the simulation? | — |
| 391 | Findings | Review 3 simulated AI decisions | `dashboard_intrusion.py` | 38 | 0 | What did the simulated AI decide? | — |
| 392 | Findings | What remains unknown? | `dashboard_intrusion.py` | 36 | 0 | What evidence is absent? | — |
| 393 | Findings | Packet replay | `dashboard_intrusion.py` | 39 | 3 | What happened near this packet? | — |
| 394 | Findings | Incident investigation | `dashboard_findings.py` | 14 | 3 | Which case am I reviewing? | — |
| 395 | Findings | Incident case file · 0 of 12 | `dashboard_findings.py` | 86 | 3 | Which observations belong together? | — |
| 396 | Findings | Reopen a downloaded case | `dashboard_findings.py` | 15 | 1 | Can I reopen a saved case? | — |
| 397 | Findings | Review finding → | `dashboard_findings.py` | 3 | 1 | Which observation should I select? | — |
| 398 | Findings | Browse observations | `dashboard_findings.py` | 53 | 2 | Which observation should I select? | Findings 416 · different scope |
| 399 | Findings | Choose a finding | `dashboard_findings.py` | 27 | 1 | What was recorded? | — |
| 400 | Findings | Cadence placeholder | `dashboard_findings.py` | 0 | 0 | What was recorded? | — |
| 401 | Findings | Investigation timeline | `dashboard_findings.py` | 37 | 3 | When were events recorded? | — |
| 402 | Findings | Evidence context | `dashboard_findings.py` | 34 | 0 | What supports this observation? | — |
| 403 | Findings | Inspect linked packet | `dashboard_findings.py` | 15 | 0 | Which saved packet is linked? | HUD 96 · linked row |
| 404 | Findings | Show conversation | `dashboard_findings.py` | 2 | 0 | What did the recorded peers exchange? | — |
| 405 | Findings | Recorded source and destination | `dashboard_findings.py` | 35 | 0 | What did the recorded peers exchange? | — |
| 406 | Findings | Read complete source summary | `dashboard_findings.py` | 4 | 0 | What did the source report? | — |
| 407 | Findings | All facts & evidence details | `dashboard_findings.py` | 9 | 0 | Which facts and gaps remain? | — |
| 408 | Findings | A second perspective | `dashboard_findings.py` | 39 | 2 | Is another perspective available? | — |
| 409 | Findings | Evidence assistant | `dashboard_findings.py` | 19 | 0 | Which rule-based context is available? | — |
| 410 | Findings | Model, citations & sources | `dashboard_findings.py` | 7 | 0 | Where did this advice come from? | — |
| 411 | Findings | Activity ribbon | `dashboard_findings.py` | 11 | 0 | Which activities appear on this page? | — |
| 412 | Findings | Your assessment | `dashboard_findings.py` | 13 | 3 | How should I classify it? | — |
| 413 | Findings | A temporary pause | `dashboard_findings.py` | 29 | 2 | What would a temporary pause affect? | — |
| 414 | Findings | What this can affect | `dashboard_findings.py` | 4 | 0 | What would a temporary pause affect? | — |
| 415 | Findings | About this view | `dashboard_findings.py` | 27 | 0 | What do the counts cover? | — |
| 416 | Findings | All findings in this window | `control_room_assets.py` | 10 | 0 | What else was linked in this range? | Findings 398 · legacy list |
| 417 | Findings | Activity to review | `dashboard_intelligence.py` | 16 | 1 | Which patterns merit review? | Setup 281 · configuration |
| 418 | Findings | Coverage and learning | `dashboard_intelligence.py` | 29 | 0 | What supports the baseline? | — |
| 419 | Findings | Address case overview | `dashboard_case.py` | 42 | 0 | What do we know about this address? | — |
| 420 | Findings | What changed? | `dashboard_case.py` | 2 | 0 | What changed? | — |
| 421 | Findings | Advanced · address and scope | `dashboard_case.py` | 25 | 0 | Which addresses were in scope? | — |
| 422 | Findings | Inspect the evidence | `dashboard_finding_evidence.py` | 98 | 1 | What supports this finding? | Findings 407 · legacy links |
| 423 | Findings | Metadata, provenance and limits | `dashboard_finding_evidence.py` | 120 | 0 | What limits the evidence? | — |
