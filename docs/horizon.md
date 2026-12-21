# Horizon: visual workspace guide

The HUD opens on the connection overview. **Monitoring** leads to capture controls, session details and the connection table. The **Apps** toggle reveals the app strip. The overview does not
start capture, bind an AI model, run a tool or change any saved setting.

| Workspace | Gesture | What is shown |
| --- | --- | --- |
| HUD | Drag or use the arrow keys. Choose a label or a ranked location. | Counts and bytes for a group of mapped connection records, relative to their local end. The percentage uses mapped records only. |
| HUD → Links | Switch the projection. | The same groups arranged radially. This is not physical network topology. |
| HUD → Traffic | Select a five-second interval. Use arrow keys, Home or End. Escape or Follow peak releases it. | Twelve slots, anchored to the operations snapshot. Missing slots break the line; they are not zero. The newest may be partial. Holding the chart does not stop collection. |
| Findings | Choose a marker. | Time-ordered selection within the current filtered page, using the existing finding ID. Height is the source severity label, not a probability. Equal spacing does not imply equal time. |
| Sensors | Select a count, then select a tool. | Filtered status and the associated existing detail. A tool may both be collecting and need review. A saved result is not necessarily fresh. |
| Reports | Choose a saved report. | Up to eight non-expired summaries by creation date, including the selection. Packet and finding bars use separate maxima across the displayed reports. Totals are not rates. Check each period and coverage before comparing. |
| Evidence | Choose a category, then View records. | Usage vs. configured budget. Category bars compare to the largest category. Time bounds do not imply continuous coverage. |
| Setup | Change the display for this tab, or follow a shortcut. | View-only choices last until reload. Startup, schedule, storage, traffic, apps and AI settings remain on their original pages with their original gates. Platform-specific setup remains in effect. |

## Read a service hint

In **Links** and **Globe**, the number beside the city counts all connections in
that location. The second line shows the most common recognized service.
For example, **GitHub 3/7** means three of seven connections requested a
GitHub server name. Select the city to see every matching service and the
unknown count. When no name matches, the second line shows a common peer port
and transport when available, or **Mixed traffic**.

Expand **Service hints** below the map to see coverage for the whole snapshot.
Unplaced connections are part of that total. **View connections** opens the
individual rows in Monitoring, including connections without map coordinates.

Hints require [opt-in TLS metadata](threat-detection.md#tls-client-fingerprints-opt-in)
in packet mode. The default is off. A missed or encrypted handshake can leave a
connection unnamed. A requested name can be misleading and does not identify the
local program, account, model or content. **Ollama** refers to traffic requesting
an Ollama domain. Local inference and a port number alone cannot produce that label.

## Interpretation and lifecycle

- One validated connection reader serves the live map and the monitoring details.
  There is no second live map or animation loop in Monitoring. The stored history
  disclosure remains separate. Camera offers Follow activity, World rotation and
  manual zoom. Motion and view changes do not affect capture.
  The overview shows only a local-to-peer pair with both an anchor and a peer
  location. Unplaced records count toward the total. No extra lookup is performed.
  Up to 30 locations can be drawn on the globe and 12 in Links; labels avoid
  overlap. A compact globe prioritizes up to four labels (two on narrow screens).
  Expand the map for more labels or page through the list to reach the rest.
- Paths and animation illustrate recent directions, not measured physical routes,
  packet transit times or precise device locations. Summary updates are not packet
  timestamps. Map and traffic windows have different inputs: selecting a city does
  not attribute the entire traffic chart to that city.
- **Why? → Evidence / What’s missing?** uses the existing local briefing answers.
  The assistant reflects the guidance decision and the selected
  aggregate. It does not claim local model output. The detailed command center
  keeps its original owner controls. The status strip remains independent.
- A failed or expired live read clears the overview. Hidden views stop animation.
  The chart follows the operations reader's retained or paused state.
  Pausing motion is not a request to pause monitoring.
- Extra charts consume the existing workspace data. Selecting an item delegates
  to its normal reader; display preferences do not persist on disk.

## Offline map background

The night lights are **not live activity**. The bundled, unmodified
[Black Marble 2016 0.1° JPEG](https://assets.science.nasa.gov/content/dam/science/esd/eo/images/imagerecords/144000/144898/BlackMarble_2016_01deg.jpg)
is from [NASA Earth Observatory, Earth at Night](https://science.nasa.gov/earth/earth-observatory/earth-at-night/maps/).
Credit: NASA Earth Observatory. No affiliation or endorsement is implied.
The source raster is 3600 × 1800 (sampled at 1800 × 900 in memory); SHA-256:
`d87de751a264e4f8ff69c68de5dab9606daee87a6f15ae743c93200743bd7ec1`.
On first globe draw, browsers with JPEG bitmap support request the packaged
image once from the same local dashboard. The server checks its digest before
serving it. The Natural Earth land mask remains available while loading or if
the image cannot be read or decoded. No external tiles are requested.

## Regression checks

Run `python -m pytest tests/test_dashboard_horizon.py tests/test_dashboard_live_globe.py` with Node available.
The synthetic tests exercise grouping, reversed local ends, missing values,
identity-preserving selection, expiry and removal of unavailable chart data.
For browser review, use synthetic inputs only. Check a narrow viewport and
desktop, reduced motion, keyboard focus, report changes, hidden-tab polling,
stale data, and preference reset on reload. These presentation checks do not
qualify a model, a capture installation or a production release.
