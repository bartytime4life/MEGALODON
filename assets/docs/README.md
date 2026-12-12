# Documentation visual sources

## Current visual edition: December 12, 2026

The [visual inventory](../../docs/wiki/visual-assets.md) covers all 27 images. Nineteen were rendered for this edition at source `2f0529ef`. Eight historical captures and walkthrough files keep their original bytes. Exact bytes, SHA-256, dimensions, animation timing, classification and input hashes are in [visual-provenance-20261212.json](visual-provenance-20261212.json).

| Evidence date | Meaning |
| --- | --- |
| December 12 rendering | New image output and source-diagram review; not a new application test |
| December 6 coverage assessment, `819deb8e` | Same 36 outcome classifications: 15 implemented, 15 partial/held, six proposed |
| October 1 benchmark | Same historical JSON workload, retained count and latency tradeoff; benchmark not rerun |
| Original browser runs | Original synthetic captures, with their own candidate revisions and receipts |

The coverage TSV remains the authoritative source for all counts and percentages. Rendering never promotes an outcome, changes the denominator or establishes operational readiness, accuracy or compliance. The model diagram shows the rules-based Evidence assistant separately from held general model analysis. The lifecycle diagram explains the controls without executing update, removal or a service operation.

## December 12 project evolution

[project-evolution.png](project-evolution.png) and [project-evolution-mobile.png](project-evolution-mobile.png) plot first-parent commits on `main` from September 6 through `2f0529ef` on December 12, 2026. Both charts are included in the manifest. The [evolution ledger](../../docs/project-evolution.tsv) supplies every count, date and marker.

| Asset | Basis | SHA-256 |
| --- | --- | --- |
| [project-evolution.png](project-evolution.png) | 15 weekly bars, three totals and ten dated markers, 1200 × 1010 | `d038f4f55b1f927d2a2c8aa18c6a2e9426cf97a77d793633a4dd16fd52b4a854` |
| [project-evolution-mobile.png](project-evolution-mobile.png) | Four monthly bars and the same ten markers as a list, 600 × 880 | `d9e822fdc6bc4ae82c5bc69eab7184e23585aff1b40762c02544d24c9d3b79c1` |

Weeks start on Monday and use author dates in Central time. A marker is the day a guide for that area first reached `main`. Regenerate with `python tools/render_project_evolution.py` and verify with `--check`. With a full clone, `--verify-git` recounts all 1,126 first-parent commits against the ledger. This revision used Pillow 13.0.0 and local DejaVu Sans; another Pillow or font build can produce different bytes for the same picture. The chart counts activity. It does not measure quality or readiness.

## Build and verify

Use a Pillow-compatible documentation interpreter with local DejaVu fonts. The recorded environment is Python 3.12.16 and Pillow 13.0.0. No new application or test dependency is introduced. The standard-library regression checks can run without Pillow; image generation and the render comparison need it.

```bash
python tools/render_current_visuals.py
python tools/render_current_visuals.py --check
python -m unittest discover -s tests -p test_documentation_visuals.py
```

This invokes the cover, coverage, motion, signal-path, evolution and Wiki renderers, adds the desktop/mobile lifecycle views, and writes the unified provenance manifest. No runtime module, host telemetry, model, private data or external image/font source is used. Source diagrams use fixed labels and finite emphasis; every GIF has a PNG alternative and completes within five seconds. Reduced-motion preferences and narrow viewports have still-image sources where shown, but client rendering still requires its own browser check.

## Historical captures remain historical

The original desktop/mobile Findings inspector bytes are recorded in [capture-provenance.json](capture-provenance.json), from PR #654, candidate `424d957472ad121becec635171bc281bec2de995`, [run 39180659477](https://github.com/bartytime4life/MEGALODON/actions/runs/39180659477). Those bytes were not edited or recaptured. The annotated finding walkthrough and workspace reel remain historical compositions, not new UI interaction recordings.

The two investigation-timeline PNGs retain the December 6 [browser job](https://github.com/bartytime4life/MEGALODON/actions/runs/47727897368/job/146330286364) and [artifact manifest](https://github.com/bartytime4life/MEGALODON/actions/runs/47727897368/artifacts/16021015312). The desktop image is a 573 × 432 element inside a 1,440-pixel viewport; the narrow image is a 311 × 600 element inside a 390-pixel viewport. They show synthetic records, reported drops and skipped metadata. They do not prove current-head, native-platform or owner-installed acceptance.

The editorial cover and original project identity remain identity artwork. The October benchmark chart still uses [efficient-recording-comparison.json](../../docs/benchmarks/efficient-recording-comparison.json). It retains the query-latency increase alongside fewer OS-written bytes. A prettier graph is not new measurement evidence.

## Wiki asset identity

Repository image paths follow their branch. Wiki image URLs for refreshed assets pin their immutable asset commit; retained captures keep an immutable historical carrier. Wiki pages are generated from reviewed `docs/wiki` through the normal post-merge publisher, with ownership-manifest protection for manually edited obsolete pages. The prior [December 6 asset record](https://github.com/bartytime4life/MEGALODON/blob/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/README.md) preserves the earlier hashes and rendering instructions.

Refreshed Wiki images pin asset commit [`428b750b1ec254961b710d86cdfdc9b0d020f4bc`](https://github.com/bartytime4life/MEGALODON/commit/428b750b1ec254961b710d86cdfdc9b0d020f4bc). The source cutoff is [`2f0529ef`](https://github.com/bartytime4life/MEGALODON/commit/2f0529efc9a56440787649434f33bb0811acd00e).
