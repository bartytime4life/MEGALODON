# Documentation visual sources

## December 16 observations, redrawn December 21

[Evidence and reproduction commands](../../docs/current-state.md#december-16-status-and-evidence) · Source `6ea337f4f4d2863d61a165a760adf15a78f0bca6` · Linux, Python 3.14.4. These static SVGs are separate from the dated PNG and GIF sets. No browser capture or benchmark was refreshed.

| Figure | Basis | SHA-256 |
| --- | --- | --- |
| [Guide search](2026-12-16/manual.svg) | Manual search for reports and role file validation | `9d7bd9e59ba54433777115c851073bfe65aa2b0c4b9448bb971f1de586505aaa` |
| [Launch modes](2026-12-16/modes.svg) | Default and explicit offline status calls | `27e7d715cdc9f7df88ce88d3678ff239608fd481717b82a1d8555d5eadabe6d9` |
| [Protection simulator](2026-12-16/simulator.svg) | Bundled shadow-impact case counts | `02908be684d891b1b2e5a9870f85e8a0d6538d3d2026a89606b944cc02be0234` |
| [Inspection stations](2026-12-16/stations.svg) | Inline SVG from [dashboard_intrusion.py](../../megalodon/dashboard_intrusion.py), scaled and captioned without dynamic values | `00aec9fb6be0da96c4560292ec3a787f5d4ab4243cf4ad2394212d4bacfc2f50` |

## December 21, 2026 edition

The [visual inventory](../../docs/wiki/visual-assets.md) covers 27 PNG and GIF files. The [December 21 manifest](visual-provenance-20261221.json) records the cover, 18 rendered technical assets and eight unchanged historical captures and walkthroughs. [December 17](visual-provenance-20261217.json) remains the previous edition. The four SVGs above carry their own source dates and checksums.

| Evidence date | Meaning |
| --- | --- |
| December 21 rendering | New image output and a review of the source diagrams, not a new application test |
| December 17 coverage reassessment, `4f368b5e` | All 36 outcome classifications are unchanged: 15 implemented, 15 partial or held, six proposed. Two limit notes changed. DE-01 now names the December 17 slow-attack, lateral-movement and direct-address rules and the rhythm check, all scored only on synthetic receipts. DE-04 now names the hourly web-crash check and the HUD host-check panel |
| October 1 benchmark | Same historical JSON workload, retained count and latency tradeoff. The benchmark was not rerun |
| Original browser runs | Original synthetic captures, with their own candidate revisions and receipts |

The coverage TSV remains the authoritative source for all counts and percentages. Rendering never promotes an outcome or changes the denominator, and it does not establish operational readiness, accuracy or compliance. The model diagram shows the rules-based Evidence assistant separately from the held general model analysis. The lifecycle diagram explains the controls without running an update, a removal or a service operation.

## December 17 project evolution

[project-evolution.png](project-evolution.png) and [project-evolution-mobile.png](project-evolution-mobile.png) plot first-parent commits on `main` from September 6 through `4f368b5e` on December 17, 2026: 1,241 commits over 103 days. Both charts are in the manifest. The [evolution ledger](../../docs/project-evolution.tsv) supplies every count, date and marker. The twelfth marker, December 17, is for the slow-attack rules, the rhythm check and the host checks.

| Asset | Basis | SHA-256 |
| --- | --- | --- |
| [project-evolution.png](project-evolution.png) | 16 weekly bars, three totals and twelve dated markers, 1200 × 1010 | `8e3747e66b334c926f52ab8756239013ba7b4f0d31337b0d101b69516aac51f2` |
| [project-evolution-mobile.png](project-evolution-mobile.png) | Four monthly bars and the same twelve markers as a list, 600 × 962 | `425ca8ed75a4332e8f93ba1cb040277e7e915320b830aa5ee719c245ea521ac7` |

Weeks start on Monday and use author dates in Central time. A marker is the day a guide for that area first reached `main`. Regenerate with `python tools/render_project_evolution.py` and verify with `--check`. With a full clone, `--verify-git` recounts all 1,241 first-parent commits against the ledger. This revision used Pillow 12.1.1 and local DejaVu Sans. Another Pillow or font build can produce different bytes for the same picture. The chart counts activity. It does not measure quality or readiness.

## Build and verify

The December 21 edition used Python 3.14.4, Pillow 12.1.1 and DejaVu Sans. These are documentation tools only. The standard-library integrity checks run without Pillow.

```bash
python tools/render_current_visuals.py
python tools/render_current_visuals.py --check
python -m unittest discover -s tests -p test_documentation_visuals.py
```

This invokes the coverage, motion, signal-path, evolution and Wiki renderers, adds the desktop/mobile lifecycle views, and writes the unified provenance manifest. No runtime module, host telemetry, model, private data or external image/font source is used. Source diagrams use fixed labels and finite emphasis; every GIF has a PNG alternative and completes within five seconds. Reduced-motion preferences and narrow viewports have still-image sources where shown, but client rendering still requires its own browser check.

The [field guide cover](field-guide-cover.png) is AI-generated editorial artwork based on the [earlier shark illustration](../megalodon-github-hero-compact.png). The renderer inventories the supplied cover. It does not redraw it.

The Linux SVG and macOS setup icon retain their reviewed application identity. The bundled NASA Black Marble JPEG remains the original map data. See [the globe source and digest](../../docs/horizon.md#offline-map-background).

## Historical captures

The original desktop/mobile Findings inspector bytes are recorded in [capture-provenance.json](capture-provenance.json), from PR #654, candidate `424d957472ad121becec635171bc281bec2de995`, [run 39180659477](https://github.com/bartytime4life/MEGALODON/actions/runs/39180659477). Those bytes were not edited or recaptured. The annotated finding walkthrough and workspace reel remain historical compositions, not new UI interaction recordings.

The two investigation-timeline PNGs retain the December 6 [browser job](https://github.com/bartytime4life/MEGALODON/actions/runs/47727897368/job/146330286364) and [artifact manifest](https://github.com/bartytime4life/MEGALODON/actions/runs/47727897368/artifacts/16021015312). The desktop image is a 573 × 432 element inside a 1,440-pixel viewport; the narrow image is a 311 × 600 element inside a 390-pixel viewport. They show synthetic records, reported drops and skipped metadata. They do not prove current-head, native-platform or owner-installed acceptance.

The editorial cover and original project identity remain identity artwork. The October benchmark chart still uses [efficient-recording-comparison.json](../../docs/benchmarks/efficient-recording-comparison.json). It retains the query-latency increase alongside fewer OS-written bytes. A prettier graph is not new measurement evidence.

## Wiki asset identity

Repository image paths follow their branch. Wiki image URLs for refreshed assets pin their immutable asset commit; retained captures keep an immutable historical carrier. Wiki pages are generated from reviewed `docs/wiki` through the normal post-merge publisher, with ownership-manifest protection for manually edited obsolete pages. The prior [December 15 asset record](https://github.com/bartytime4life/MEGALODON/blob/4f368b5e55eac02da049a1a2930e9e554f62beb7/assets/docs/README.md) and [December 12 asset record](https://github.com/bartytime4life/MEGALODON/blob/753ec1ab267e236783987399d96d53c2272b3d91/assets/docs/README.md) preserve the earlier hashes and rendering instructions, and the [December 6 asset record](https://github.com/bartytime4life/MEGALODON/blob/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/README.md) the ones before it.

The Wiki pins [the December 21 artwork](https://github.com/bartytime4life/MEGALODON/commit/874e9bcef6e25c2b66dd48f7910e379b44516657). Source diagrams use [the reviewed checkout](https://github.com/bartytime4life/MEGALODON/commit/c430a545d643f5200def2ae86b3c301e20ebe116).
