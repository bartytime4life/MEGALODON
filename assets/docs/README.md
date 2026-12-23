# Documentation visual sources

## Operator edition

December 23, 2026 · Original editable SVGs with text alternatives. The cover is an illustration. The update paths follow the [packaged updater](../../windows/megalodon_windows/Update-Desktop.ps1) at `daaa9858`. The 564-mark diagram is an educational rendering of the [bounded status fields](../../windows/Boot-Monitor.ps1). These are explanatory designs, not test receipts. Keep the earlier [cover](field-guide-cover.png) and dated screenshots intact.

| Source | Dimensions | SHA-256 |
| --- | --- | --- |
| [evidence.svg](2026-12-23/evidence.svg) | 1200 × 416 | `17fd606b95aa4f03df71485dae85a9f6b55c678203081412a80937e052b2a5e8` |
| [guide.svg](2026-12-23/guide.svg) | 1200 × 360 | `489bbde7d4daa6210fb6dd63ae5b9323d3b2f5ee0f850d0fd7bfe0397e0a297a` |
| [updates.svg](2026-12-23/updates.svg) | 1200 × 424 | `2b07a10634d1b3ad257f91a13df62c88bac1861064f825a05f01f30648d42d4f` |

## December 22 Windows and milestone diagrams

These hand-authored SVGs include accessible titles and descriptions. They are explanatory diagrams. No workstation screenshot or host data is embedded. Digests refer to Git blob contents with LF line endings.

| Image | Basis | SHA-256 |
| --- | --- | --- |
| [Windows updates](2026-12-22/windows-updates.svg) | [Source and local prototype boundaries](../../docs/windows-field-guide.md) at d1ccd0d | `893cb75ab8b33d25dc09e961002ef1d483f0184f47066cce6de816020995b653` |
| [Open work](2026-12-22/open-work.svg) | [13 issue rows](../../docs/field-review-2026-12-22.tsv) after #1701. One square per open issue. | `f3442e267db9d1bfe2e64f0bf0b9da2d2da0fdf1da147835bee4b37a2a46b502` |

## December 16 observations, redrawn December 21

[Evidence and reproduction commands](../../docs/current-state.md#december-16-status-and-evidence) · Source `6ea337f4f4d2863d61a165a760adf15a78f0bca6` · Linux, Python 3.14.4. These static SVGs are separate from the dated PNG and GIF sets. No browser capture or benchmark was refreshed.

| Figure | Basis | SHA-256 |
| --- | --- | --- |
| [Guide search](2026-12-16/manual.svg) | Manual search for reports and role file validation | `9d7bd9e59ba54433777115c851073bfe65aa2b0c4b9448bb971f1de586505aaa` |
| [Launch modes](2026-12-16/modes.svg) | Default and explicit offline status calls | `27e7d715cdc9f7df88ce88d3678ff239608fd481717b82a1d8555d5eadabe6d9` |
| [Protection simulator](2026-12-16/simulator.svg) | Bundled shadow-impact case counts | `02908be684d891b1b2e5a9870f85e8a0d6538d3d2026a89606b944cc02be0234` |
| [Inspection stations](2026-12-16/stations.svg) | Inline SVG from [dashboard_intrusion.py](../../megalodon/dashboard_intrusion.py), scaled and captioned without dynamic values | `00aec9fb6be0da96c4560292ec3a787f5d4ab4243cf4ad2394212d4bacfc2f50` |

## December 22 guardian diagram

The [December 22 part 2 manifest](visual-provenance-20261222-part-2.json) is the current edition. It covers 34 PNG and GIF files: four refreshed (the two guardian images here and the two timeline charts) and 30 unchanged.

| Asset | View | SHA-256 |
| --- | --- | --- |
| [guardian-request.png](guardian-request.png) | Ask, check, approve and act, 1200 × 620 | `57aa608dd3758cb39c68bf01be2a6ce296bd1600eb4ae0f4659e7520ba5c8bc1` |
| [guardian-request-mobile.png](guardian-request-mobile.png) | The same four steps stacked, 600 × 1230 | `5a924f80e5eba8828abc1f4a4a33647a15343c3c9b1dcdcc4753260e1dd314e0` |

[render_guardian_request.py](../../tools/render_guardian_request.py) draws both from fixed labels that summarize [guardian requests](../../docs/guardian.md) at source `0a23b800bffc484f646acb30cefed652ba1e1716`. They explain who may do what. They show no live request, and no agent or model has been accepted for this use.

## December 22 workspace captures

The first [December 22 manifest](visual-provenance-20261222.json) covers 32 PNG and GIF files: seven refreshed (these five captures and the two timeline charts) and 25 unchanged.

| Asset | View | SHA-256 |
| --- | --- | --- |
| [workspace-hud-desktop.png](workspace-hud-desktop.png) | HUD at a 1440 × 960 viewport, 1800 × 1200 | `838a6054e2419d262764516922db39d295f1161f0a00339aa8c383c067c3b2e6` |
| [workspace-hud-mobile.png](workspace-hud-mobile.png) | HUD at a 390 × 844 viewport, 780 × 1688 | `c6698bb3d738d028d622e9808c22147354cae533a6199623dc3090efdb2a40bb` |
| [workspace-findings.png](workspace-findings.png) | Findings, port scan selected, 1800 × 1200 | `e0af2b8b468d9330d03e98a8c86e272c33ec2fd04066043e77635465532263b9` |
| [workspace-reports.png](workspace-reports.png) | Reports, last 24 hours, 1800 × 1200 | `f239a6bd48ebab3d5797bc67dc51ac4910cc1bf90538e5752981b0293cae4f30` |
| [workspace-intel.png](workspace-intel.png) | INTEL, Stories, 1800 × 1200 | `7184cb8f752eb523f1f191392eb0c89850a9903a787abfab47ab8fa86b23980b` |

These are browser captures of the HUD at source `82c7c3579faecbb430df25a0cf163880384da08a`. [capture_workspace.py](../../tools/capture_workspace.py) writes one day of synthetic metadata through the real detector and store, then opens the dashboard on loopback. It refuses writes and outside requests. Two replies are supplied because a real one would need a packet capture: the connection map, and the capture, background, timeline and summary fields of the operations status. **Packet capture running**, the traffic chart, the city names and the exit location are therefore invented. The captures show the interface. They do not show a working sensor, a real network or an installed desktop.

Start in the checkout root as an ordinary user. The commands move into a new, empty home folder, because the default database path is relative and a checkout can hold a real store. The tool refuses to seed anywhere else.

```bash
(
  export PYTHONPATH="$PWD" HOME="$(mktemp -d)"
  cd "$HOME" || exit
  python "$PYTHONPATH/tools/capture_workspace.py" seed || exit
  python -m megalodon hud --port 18797 --no-auto-companions & hud=$!
  sleep 5
  python "$PYTHONPATH/tools/capture_workspace.py" shoot "$HOME/out"
  kill "$hud"
  echo "Captures: $HOME/out"
)
```

Times and some values change with each run, so new captures have new digests. The committed files were recompressed without loss. A second run at `0a23b800` was compared side by side with these five: the layout matched, and only times and synthetic counts differed, so the files were kept.

## December 21, 2026 edition

The December 21 edition covered 27 PNG and GIF files. The [December 21 manifest](visual-provenance-20261221.json) records the cover, 18 rendered technical assets and eight unchanged historical captures and walkthroughs. [December 17](visual-provenance-20261217.json) is the edition before it. The diagrams still use the December 21 bytes. The four SVGs above carry their own source dates and checksums.

| Evidence date | Meaning |
| --- | --- |
| December 21 rendering | New image output and a review of the source diagrams, not a new application test |
| December 17 coverage reassessment, `4f368b5e` | All 36 outcome classifications are unchanged: 15 implemented, 15 partial or held, six proposed. Two limit notes changed. DE-01 now names the December 17 slow-attack, lateral-movement and direct-address rules and the rhythm check, all scored only on synthetic receipts. DE-04 now names the hourly web-crash check and the HUD host-check panel |
| October 1 benchmark | Same historical JSON workload, retained count and latency tradeoff. The benchmark was not rerun |
| Original browser runs | Original synthetic captures, with their own candidate revisions and receipts |

The coverage TSV remains the authoritative source for all counts and percentages. Rendering never promotes an outcome or changes the denominator, and it does not establish operational readiness, accuracy or compliance. The model diagram shows the rules-based Evidence assistant separately from the held general model analysis. The lifecycle diagram explains the controls without running an update, a removal or a service operation.

## December 22 project evolution

[project-evolution.png](project-evolution.png) and [project-evolution-mobile.png](project-evolution-mobile.png) plot first-parent commits on `main` from September 6 through `0a23b800` on December 22, 2026: 1,313 commits over 108 days. Both charts are in the manifest. The [evolution ledger](../../docs/project-evolution.tsv) supplies every count, date and marker. The fourteenth marker, December 22, is for guardian requests and the malware check.

| Asset | Basis | SHA-256 |
| --- | --- | --- |
| [project-evolution.png](project-evolution.png) | 17 weekly bars, three totals and fourteen dated markers, 1200 × 1040 | `ab39e822f61adb57e7539443556451ba7943886a26505879501999a3b57b887a` |
| [project-evolution-mobile.png](project-evolution-mobile.png) | Four monthly bars and the same fourteen markers as a list, 600 × 1028 | `de8603df242a0d3de3a479ae0546c8d4da81f91ca5a07e506d8253030cd73f0f` |

Weeks start on Monday and use author dates in Central time. A marker is the day a guide for that area first reached `main`. Regenerate with `python tools/render_project_evolution.py` and verify with `--check`. With a full clone, `--verify-git` recounts all 1,313 first-parent commits against the ledger. This revision used Pillow 13.0.0 and local DejaVu Sans. Another Pillow or font build can produce different bytes for the same picture. The chart counts activity. It does not measure quality or readiness.

## Build and verify

The December 21 edition used Python 3.14.4, Pillow 12.1.1 and DejaVu Sans. The December 22 part 2 edition used Python 3.13.18 and Pillow 13.0.0, and every unchanged diagram came out with the same bytes. These are documentation tools only. The standard-library integrity checks run without Pillow.

```bash
python tools/render_current_visuals.py
python tools/render_current_visuals.py --check
python -m unittest discover -s tests -p test_documentation_visuals.py
```

This invokes the coverage, motion, signal-path, evolution, guardian and Wiki renderers, adds the desktop/mobile lifecycle views, and writes the unified provenance manifest. No runtime module, host telemetry, model, private data or external image/font source is used. Source diagrams use fixed labels and finite emphasis; every GIF has a PNG alternative and completes within five seconds. Reduced-motion preferences and narrow viewports have still-image sources where shown, but client rendering still requires its own browser check.

The [field guide cover](field-guide-cover.png) is AI-generated editorial artwork based on the [earlier shark illustration](../megalodon-github-hero-compact.png). The renderer inventories the supplied cover. It does not redraw it.

The Linux SVG and macOS setup icon retain their reviewed application identity. The bundled NASA Black Marble JPEG remains the original map data. See [the globe source and digest](../../docs/horizon.md#offline-map-background).

## Historical captures

The original desktop/mobile Findings inspector bytes are recorded in [capture-provenance.json](capture-provenance.json), from PR #654, candidate `424d957472ad121becec635171bc281bec2de995`, [run 39180659477](https://github.com/bartytime4life/MEGALODON/actions/runs/39180659477). Those bytes were not edited or recaptured. The annotated finding walkthrough and workspace reel remain historical compositions, not new UI interaction recordings.

The two investigation-timeline PNGs retain the December 6 [browser job](https://github.com/bartytime4life/MEGALODON/actions/runs/47727897368/job/146330286364) and [artifact manifest](https://github.com/bartytime4life/MEGALODON/actions/runs/47727897368/artifacts/16021015312). The desktop image is a 573 × 432 element inside a 1,440-pixel viewport; the narrow image is a 311 × 600 element inside a 390-pixel viewport. They show synthetic records, reported drops and skipped metadata. They do not prove current-head, native-platform or owner-installed acceptance.

The editorial cover and original project identity remain identity artwork. The October benchmark chart still uses [efficient-recording-comparison.json](../../docs/benchmarks/efficient-recording-comparison.json). It retains the query-latency increase alongside fewer OS-written bytes. A prettier graph is not new measurement evidence.

## Wiki asset identity

Repository image paths follow their branch. Wiki image URLs for refreshed assets pin their immutable asset commit; retained captures keep an immutable historical carrier. Wiki pages are generated from reviewed `docs/wiki` through the normal post-merge publisher, with ownership-manifest protection for manually edited obsolete pages. The prior [December 15 asset record](https://github.com/bartytime4life/MEGALODON/blob/4f368b5e55eac02da049a1a2930e9e554f62beb7/assets/docs/README.md) and [December 12 asset record](https://github.com/bartytime4life/MEGALODON/blob/753ec1ab267e236783987399d96d53c2272b3d91/assets/docs/README.md) preserve the earlier hashes and rendering instructions, and the [December 6 asset record](https://github.com/bartytime4life/MEGALODON/blob/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/README.md) the ones before it.

The Wiki pins the guardian diagram and timeline to the commit named in [the Wiki inventory](../../docs/wiki/visual-assets.md), and [the December 22 captures](https://github.com/bartytime4life/MEGALODON/commit/de1a047756c2bfd99eb2c5ba7d7e88e1cb287fe3) and [the December 21 artwork](https://github.com/bartytime4life/MEGALODON/commit/874e9bcef6e25c2b66dd48f7910e379b44516657). Source diagrams use [the reviewed checkout](https://github.com/bartytime4life/MEGALODON/commit/c430a545d643f5200def2ae86b3c301e20ebe116).
