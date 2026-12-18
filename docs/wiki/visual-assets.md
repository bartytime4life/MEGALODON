# Visual assets and provenance

**December 16 supplement** · [Four source figures and their checksums](https://github.com/bartytime4life/MEGALODON/blob/main/assets/docs/README.md) cover the station artwork, 18 synthetic cases, guide search and two Linux launches. The original captures below keep their own dates.

**December 17 edition** · The rendered pictures below were refreshed at `main` commit `4f368b5e`. The [current HUD guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/horizon.md) explains the compact map, Links and the separate history view. The [December 17 evening log](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-12-17-evening.md) lists what changed since the [morning log](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-12-17.md). Existing captures and their checksums keep their original dates.

**Looking for the current Setup workflow?** The [app decision diagram](https://github.com/bartytime4life/MEGALODON/blob/main/docs/hud-workflow.md#read-the-controls) is maintained as Mermaid in the guide. The dated captures below retain their original scope.

## December 17 rendering, with dated evidence

This edition refreshes **19 assets** and retains **eight historical captures and walkthrough files**. The source basis is `4f368b5e55eac02da049a1a2930e9e554f62beb7`, a `main` commit whose CI run was green. All 27 images have byte sizes, SHA-256 hashes, dimensions and image classes in the [machine-readable manifest](https://github.com/bartytime4life/MEGALODON/blob/main/assets/docs/visual-provenance-20261217.json). The December 15 and December 12 manifests are kept beside it as earlier records.

| Visual class | What the update establishes | What it does not establish |
| --- | --- | --- |
| Coverage charts | Same 36-outcome ledger, reassessed at `4f368b5e`: 15 implemented, 15 partial/held, six proposed. Two limit notes changed: DE-01 names the December 17 synthetic-only slow-attack, lateral and direct-address rules, and DE-04 the hourly web-crash check and HUD host checks | A changed outcome, compliance score or detection accuracy |
| Source diagrams and animations | Dated explanation of the named source workflow | A live session, executed operation or successful installed acceptance |
| Historical benchmark | Same October 1 JSON result, with counts, units and query-latency tradeoff | A rerun, production throughput or SSD lifetime |
| Historical synthetic screenshots | Original recorded browser bytes and provenance | Current-head UI, native accessibility, host or deployment acceptance |
| Editorial cover | Project identity and navigation | A product screenshot or security certification |

The model-authority diagram now distinguishes the available rules-based Evidence assistant from general model analysis held at **UNBOUND/HOLD**. Selecting a model or preparing an artifact does not lift that hold. The lifecycle explainer follows source selection, verification, installation, update and removal. No command, service, model, sensor or user-data operation is performed by rendering.

## Project evolution chart

[project-evolution.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/project-evolution.png) and its [narrow layout](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/project-evolution-mobile.png) plot commits on `main` from September 6 through `4f368b5e` on December 17. The 1,241 first-parent commits span 103 calendar days. The last bar is a partial week of four days, and the twelfth marker is the [rhythm check guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/rhythm-check.md), for the slow-attack rules, rhythm check and host checks. Every figure comes from the [evolution ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/project-evolution.tsv). The chart counts commits and guide dates. It does not measure quality, test coverage or readiness.

```bash
python tools/render_project_evolution.py --check
python tools/render_project_evolution.py --verify-git
```

The second command recounts the ledger from a full local history and needs an unshallow clone. These images pin asset commit [`44300c59aabe28e752d233bbdb51ad5a023383ea`](https://github.com/bartytime4life/MEGALODON/commit/44300c59aabe28e752d233bbdb51ad5a023383ea).

## Reproduce and check

Use a documentation environment with Pillow and local DejaVu Sans fonts. The recorded rendering environment used Python 3.12.16 and Pillow 13.0.0; neither is added to the application dependencies by this change.

```bash
python tools/render_current_visuals.py
python tools/render_current_visuals.py --check
python -m unittest discover -s tests -p test_documentation_visuals.py
bash .github/scripts/sync-wiki.sh --validate
```

The source distribution carries the written guides and test modules but intentionally excludes the public picture directories and chart ledgers. CI marks only the extracted distribution with `MEGALODON_DOCS_SDIST=1`, checks its declared contents, and skips the image-only tests there. In a full checkout, missing manifests, ledgers or images fail the checks. The published source distribution is not an offline copy of the complete illustrated Wiki.

The image/provenance checks and new regression tests are documentation checks. They do not run the application, benchmarks, cameras, analyzers or models. The original screenshot receipts remain in `assets/docs/capture-provenance.json` and the linked browser artifact record. Every animation has a PNG alternative, fixed labels and finite motion of at most five seconds. GitHub rendering and client preferences still require browser verification.

## Publication and rollback

Edit the source in `docs/wiki`, then use the normal reviewed-main Wiki workflow. Images in these pages pin an immutable asset commit. The generator preserves unrelated manual pages and refuses to remove an obsolete generated page whose bytes were manually changed. Do not publish an unmerged page manually or replace its owner manifest. A documentation rollback changes presentation only; it is not a runtime or database rollback.

## Asset inventory

| Asset | Type | Disposition | SHA-256 |
| --- | --- | --- | --- |
| [assets/docs/cybersecurity-coverage-mobile.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/cybersecurity-coverage-mobile.png) | source-diagram | refreshed | `5e120e3126d4a66d5b901dcdd5ea46b3cdbe2ddbf8efe9a088b782b06340a31b` |
| [assets/docs/cybersecurity-coverage.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/cybersecurity-coverage.png) | source-diagram | refreshed | `ea46d62a595bcac945e1ae8f7a46443d7a695ac11428f4cea11eaa58836dc71f` |
| [assets/docs/evidence-flow.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/evidence-flow.gif) | source-animation | refreshed | `94ad41da9938fbbde11d0bea076cae97b606ebd207b0725b6b0ec328f44bb6ce` |
| [assets/docs/evidence-flow.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/evidence-flow.png) | source-diagram | refreshed | `dc9c28c21f1e7373af299523e1bb2d4f43df7b872809344809cc1dea23fefc26` |
| [assets/docs/field-guide-cover.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/field-guide-cover.png) | editorial-identity | refreshed | `07ab7c16129178a4123b76c06081fdd36e50e82ea34b6d790dc665c93b24557b` |
| [assets/docs/finding-inspector-desktop.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/finding-inspector-desktop.png) | historical-synthetic-capture | retained | `da6bd1a7ad79e5b3adee6852df0aaf925265aef12419690c32d9594caef665ce` |
| [assets/docs/finding-inspector-mobile.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/finding-inspector-mobile.png) | historical-synthetic-capture | retained | `ae9cf8dae1a57c6fcdd94cf84cb59e3755de789f960278cfa07044b1eb960572` |
| [assets/docs/finding-walkthrough.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/finding-walkthrough.gif) | historical-capture-annotation | retained | `b8f9cdd527f7ba3efbddff57a81c00e0b84ba46ffabb724f0ddb789aad257969` |
| [assets/docs/finding-walkthrough.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/finding-walkthrough.png) | historical-capture-annotation | retained | `400c92c77dca6174dae8a89802819cbe17e799e0f8d31308986fc332811b8a50` |
| [assets/docs/investigation-timeline-1440.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/investigation-timeline-1440.png) | historical-synthetic-capture | retained | `cafa60e12d51bb2307acc3b6258432628779d141726c8e1dddbf29f7e48df8de` |
| [assets/docs/investigation-timeline-390.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/investigation-timeline-390.png) | historical-synthetic-capture | retained | `ed784172c4137006ecd63a534074dacc65c7f03cd37cecde57fcf139c7e1e2ba` |
| [assets/docs/maintenance-lifecycle-mobile.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/maintenance-lifecycle-mobile.png) | source-diagram | refreshed | `e607ad8c1f6f3cf01314d165ce1155af445dc713513587911f7aada70ddd3c5f` |
| [assets/docs/maintenance-lifecycle.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/maintenance-lifecycle.gif) | source-animation | refreshed | `d12911cd31584ac2ab956b2e20297221517b74b850bcd95689716a61d4f13d68` |
| [assets/docs/maintenance-lifecycle.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/maintenance-lifecycle.png) | source-diagram | refreshed | `284a9fd048c7fca2e02d94293f5096c0ec59237258c802fcc7bde87bd3cf5492` |
| [assets/docs/model-authority.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/model-authority.gif) | source-animation | refreshed | `d8d00207a8986612dfbe93f685a6a4e8693441ca4d94626ecf0e4de5794c81dd` |
| [assets/docs/model-authority.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/model-authority.png) | source-diagram | refreshed | `c6f90c62d4b0a01dc2af174cd75471fb1f6f2d44323fbef504c0923b052ac1b5` |
| [assets/docs/packet-review-workflow.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/packet-review-workflow.png) | source-diagram | refreshed | `8006cf6696ee89d7afad0f4f8033f9eb52b0ab9182c745561e924c5fabeacf66` |
| [assets/docs/project-evolution-mobile.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/project-evolution-mobile.png) | repository-history | refreshed | `57df43df23cdb700c58114b103e1278e3164b42decfb564004442f6f633d7ca1` |
| [assets/docs/project-evolution.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/project-evolution.png) | repository-history | refreshed | `30d778aa76ae9f927f89c151a9c7f26872fc7494327f5f67000e1d45d4fefa5b` |
| [assets/docs/recovery-evidence.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/recovery-evidence.gif) | source-animation | refreshed | `1ea30b3ccb3278859c4b77e4a1d08eb21676d6648780c82df2b1467063e58d53` |
| [assets/docs/recovery-evidence.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/recovery-evidence.png) | source-diagram | refreshed | `389c76a48474633690d7facf3d3cf5fa26571123026a233782f3b6a7c260f94e` |
| [assets/docs/signal-path.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/signal-path.gif) | source-animation | refreshed | `0d470f9e56526cae2803a7fb38aa9dff9541ab0b328e0d4f15bde5084d5ff96e` |
| [assets/docs/signal-path.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/docs/signal-path.png) | source-diagram | refreshed | `4b60f4a3f530f83dece8debcd6598951a2df569090957df0337d06e50c6790a6` |
| [assets/docs/workspace-reel.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/workspace-reel.gif) | historical-capture-annotation | retained | `2e9d294f331b362bf1e54520f76f9f71981f0ee00c7323b01c65d8ccc2f3a34b` |
| [assets/docs/workspace-reel.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/workspace-reel.png) | historical-capture-annotation | retained | `43532755455e73a23e2e26c414805ac2f5ccdd252efe29449a289179c2a0feeb` |
| [assets/wiki/evidence-architecture.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/wiki/evidence-architecture.png) | source-diagram | refreshed | `bad4d72f5959a1210097727a900d9032c78cb4735413139b2187de4aceb23e88` |
| [assets/wiki/recording-result.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/44300c59aabe28e752d233bbdb51ad5a023383ea/assets/wiki/recording-result.png) | historical-benchmark-refresh | refreshed | `4c5b783efa60a95b53598ad939b81923bd111bbb7b1e7c53dd63947e2394c7d7` |

[Visual tour](visual-tour.md) · [Evidence index](evidence-index.md) · [Development and validation](development-and-validation.md)

[Prior edition checks and publication gates, December 8](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-visual-refresh-2026-12-08.md).

Refreshed Wiki images pin asset commit [`44300c59aabe28e752d233bbdb51ad5a023383ea`](https://github.com/bartytime4life/MEGALODON/commit/44300c59aabe28e752d233bbdb51ad5a023383ea). The source cutoff is [`753ec1ab`](https://github.com/bartytime4life/MEGALODON/commit/753ec1ab267e236783987399d96d53c2272b3d91).
