# Visual assets and provenance

**December 16 supplement** · [Four source figures and their checksums](https://github.com/bartytime4life/MEGALODON/blob/main/assets/docs/README.md) cover the station artwork, 18 synthetic cases, guide search and two Linux launches. The original captures below keep their own dates.

**December 15 edition** · The rendered pictures below were refreshed at `main` commit `753ec1ab`. The [current HUD guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/horizon.md) explains the compact map, Links and the separate history view. The [December 15 source log](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-12-15.md) lists what changed since the [December 14 log](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-refresh-2026-12-14.md). Existing captures and their checksums keep their original dates.

**Looking for the current Setup workflow?** The [app decision diagram](https://github.com/bartytime4life/MEGALODON/blob/main/docs/hud-workflow.md#read-the-controls) is maintained as Mermaid in the guide. The dated captures below retain their original scope.

## Benchmark figures

**December 17, 2026** · These five static SVG charts use archived measurements. The date identifies the artwork. The linked tables give the original inputs, units and limitations. This supplement leaves the December 15 image inventory intact.

| Original file | Measurements | SHA-256 |
| --- | --- | --- |
| [writes.svg](https://raw.githubusercontent.com/bartytime4life/MEGALODON/76c4d5308c44c6158253c09a2470f8a667f926fc/assets/wiki/2026-12-17/writes.svg) | [Recording](recording-and-import.md#recording) | `c618b841c8ad8c4d86be2682f8d16a9768fe5d8ad31521e8ef5f2eeffee78720` |
| [flows.svg](https://raw.githubusercontent.com/bartytime4life/MEGALODON/76c4d5308c44c6158253c09a2470f8a667f926fc/assets/wiki/2026-12-17/flows.svg) | [Import](recording-and-import.md#file-import) | `2a4957f91284da34be8598d06ea818334e78c1a7ea2ea69eabbb7b7fa3f99e91` |
| [indexing.svg](https://raw.githubusercontent.com/bartytime4life/MEGALODON/76c4d5308c44c6158253c09a2470f8a667f926fc/assets/wiki/2026-12-17/indexing.svg) | [Indexing](analysis-and-local-ai.md#indexing) | `659b3afd5a4a657fd9c1090f4def55bd6e697f5369fe2d53379f0afd923898f1` |
| [replies.svg](https://raw.githubusercontent.com/bartytime4life/MEGALODON/76c4d5308c44c6158253c09a2470f8a667f926fc/assets/wiki/2026-12-17/replies.svg) | [Local AI](analysis-and-local-ai.md#local-ai) | `a9332a991b4202d8c294b9b15f07f8e34f094eda79e7684882cea93687a1be41` |
| [tests.svg](https://raw.githubusercontent.com/bartytime4life/MEGALODON/76c4d5308c44c6158253c09a2470f8a667f926fc/assets/wiki/2026-12-17/tests.svg) | [Tests](validation-history.md#test-runs) | `af46b31a85df8abf86ffe8dce671cd6b5bb14f7fb82a25169627edac6e91f0ac` |

To verify a figure, save the linked SVG directly and compare its SHA-256 digest with the row above. A screenshot or a browser conversion will have different bytes.

## December 15 rendering, with dated evidence

This edition refreshes **19 assets** and retains **eight historical captures and walkthrough files**. The source basis is `753ec1ab267e236783987399d96d53c2272b3d91`, a `main` commit whose CI run was green. All 27 images have byte sizes, SHA-256 hashes, dimensions and image classes in the [machine-readable manifest](https://github.com/bartytime4life/MEGALODON/blob/main/assets/docs/visual-provenance-20261215.json). The December 12 manifest is kept beside it as the prior record.

| Visual class | What the update establishes | What it does not establish |
| --- | --- | --- |
| Coverage charts | Same 36-outcome ledger, reassessed at `753ec1ab`: 15 implemented, 15 partial/held, six proposed. Two limit notes name the December 15 synthetic-only web-probe and AI-service exposure rules | A changed outcome, compliance score or detection accuracy |
| Source diagrams and animations | Dated explanation of the named source workflow | A live session, executed operation or successful installed acceptance |
| Historical benchmark | Same October 1 JSON result, with counts, units and query-latency tradeoff | A rerun, production throughput or SSD lifetime |
| Historical synthetic screenshots | Original recorded browser bytes and provenance | Current-head UI, native accessibility, host or deployment acceptance |
| Editorial cover | Project identity and navigation | A product screenshot or security certification |

The model-authority diagram now distinguishes the available rules-based Evidence assistant from general model analysis held at **UNBOUND/HOLD**. Selecting a model or preparing an artifact does not lift that hold. The lifecycle explainer follows source selection, verification, installation, update and removal. No command, service, model, sensor or user-data operation is performed by rendering.

## Project evolution chart

[project-evolution.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/project-evolution.png) and its [narrow layout](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/project-evolution-mobile.png) plot commits on `main` from September 6 through `753ec1ab` on December 15. The 1,200 first-parent commits span 101 calendar days. The last bar is a partial week of two days, and the eleventh marker is the [ARTEX-informed home-network defense guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/artex-home-network-defense.md). Every figure comes from the [evolution ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/project-evolution.tsv). The chart counts commits and guide dates. It does not measure quality, test coverage or readiness.

```bash
python tools/render_project_evolution.py --check
python tools/render_project_evolution.py --verify-git
```

The second command recounts the ledger from a full local history and needs an unshallow clone. These images pin asset commit [`bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1`](https://github.com/bartytime4life/MEGALODON/commit/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1).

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
| [assets/docs/cybersecurity-coverage-mobile.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/cybersecurity-coverage-mobile.png) | source-diagram | refreshed | `72ce3fc4627009737267685e624eeea585dce07e9d6191a3ef91b1b5db3c64ec` |
| [assets/docs/cybersecurity-coverage.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/cybersecurity-coverage.png) | source-diagram | refreshed | `b1eea90e756b67d0dd306c48602f1db90cf3481074401f94bb0870b1e1cb933e` |
| [assets/docs/evidence-flow.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/evidence-flow.gif) | source-animation | refreshed | `e5c37933495f5a18fa93fb804790ce504b994197b4616f0e21df884243d6a6e1` |
| [assets/docs/evidence-flow.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/evidence-flow.png) | source-diagram | refreshed | `78ec5fea1f5482a502bac026b9b80bc6379c71d675d14a752c3dea474a0238e4` |
| [assets/docs/field-guide-cover.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/field-guide-cover.png) | editorial-identity | refreshed | `07ab7c16129178a4123b76c06081fdd36e50e82ea34b6d790dc665c93b24557b` |
| [assets/docs/finding-inspector-desktop.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/finding-inspector-desktop.png) | historical-synthetic-capture | retained | `da6bd1a7ad79e5b3adee6852df0aaf925265aef12419690c32d9594caef665ce` |
| [assets/docs/finding-inspector-mobile.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/finding-inspector-mobile.png) | historical-synthetic-capture | retained | `ae9cf8dae1a57c6fcdd94cf84cb59e3755de789f960278cfa07044b1eb960572` |
| [assets/docs/finding-walkthrough.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/finding-walkthrough.gif) | historical-capture-annotation | retained | `b8f9cdd527f7ba3efbddff57a81c00e0b84ba46ffabb724f0ddb789aad257969` |
| [assets/docs/finding-walkthrough.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/finding-walkthrough.png) | historical-capture-annotation | retained | `400c92c77dca6174dae8a89802819cbe17e799e0f8d31308986fc332811b8a50` |
| [assets/docs/investigation-timeline-1440.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/investigation-timeline-1440.png) | historical-synthetic-capture | retained | `cafa60e12d51bb2307acc3b6258432628779d141726c8e1dddbf29f7e48df8de` |
| [assets/docs/investigation-timeline-390.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/investigation-timeline-390.png) | historical-synthetic-capture | retained | `ed784172c4137006ecd63a534074dacc65c7f03cd37cecde57fcf139c7e1e2ba` |
| [assets/docs/maintenance-lifecycle-mobile.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/maintenance-lifecycle-mobile.png) | source-diagram | refreshed | `fbab7449628b367ed2dc27cb359fe52af6e6bcacd5ecbfe673b05d2ca4b0a10c` |
| [assets/docs/maintenance-lifecycle.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/maintenance-lifecycle.gif) | source-animation | refreshed | `4cda527ba773a2d5a5ef1b7796f72f50e5217bbf039125884c726e6cc723a4da` |
| [assets/docs/maintenance-lifecycle.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/maintenance-lifecycle.png) | source-diagram | refreshed | `06b914cfb293a55fa662e908fe702794077bbc656f2fbb399bb8e98fcf4a1268` |
| [assets/docs/model-authority.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/model-authority.gif) | source-animation | refreshed | `ccf0951fb3a9aaae2a0e519646c1b90675a7978eeea8cc64c963a3c585307c97` |
| [assets/docs/model-authority.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/model-authority.png) | source-diagram | refreshed | `cae30e56d69f298d273deda2c59cfb51e4abbcd14d5ac2431b38d8c7e80efd5e` |
| [assets/docs/packet-review-workflow.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/packet-review-workflow.png) | source-diagram | refreshed | `4b8d30c764a0ed5058c14f4f1e7b83af4392a1ad255f70d601117af8e94dc14b` |
| [assets/docs/project-evolution-mobile.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/project-evolution-mobile.png) | repository-history | refreshed | `d9e822fdc6bc4ae82c5bc69eab7184e23585aff1b40762c02544d24c9d3b79c1` |
| [assets/docs/project-evolution.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/project-evolution.png) | repository-history | refreshed | `d038f4f55b1f927d2a2c8aa18c6a2e9426cf97a77d793633a4dd16fd52b4a854` |
| [assets/docs/recovery-evidence.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/recovery-evidence.gif) | source-animation | refreshed | `c68cb2af6cd817f235d8a9d3776a224d44e9e3ef2abe31bdb67c5d46000b3f2a` |
| [assets/docs/recovery-evidence.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/recovery-evidence.png) | source-diagram | refreshed | `fe0178fb2fbfc7f770e3780efe494967230e2bee573b512b7653c8e3c00f97f7` |
| [assets/docs/signal-path.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/signal-path.gif) | source-animation | refreshed | `94ec0b798b9984f8baa723f24b0e87a100f6796b0531a4c4fedb8147215a192b` |
| [assets/docs/signal-path.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/docs/signal-path.png) | source-diagram | refreshed | `ed262d0d2581ade011b231924140a8b71059053e2f40067b1d4b265802662ebd` |
| [assets/docs/workspace-reel.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/workspace-reel.gif) | historical-capture-annotation | retained | `2e9d294f331b362bf1e54520f76f9f71981f0ee00c7323b01c65d8ccc2f3a34b` |
| [assets/docs/workspace-reel.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/workspace-reel.png) | historical-capture-annotation | retained | `43532755455e73a23e2e26c414805ac2f5ccdd252efe29449a289179c2a0feeb` |
| [assets/wiki/evidence-architecture.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/wiki/evidence-architecture.png) | source-diagram | refreshed | `18165d4a0a696a79d8a60d096cc11d24ff745a5ed39acf4b291618a461c426d9` |
| [assets/wiki/recording-result.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1/assets/wiki/recording-result.png) | historical-benchmark-refresh | refreshed | `7ca7550867ce331609dd471c80521679705c689491a5d8d2630babae6fa545ab` |

[Visual tour](visual-tour.md) · [Evidence index](evidence-index.md) · [Development and validation](development-and-validation.md)

[Prior edition checks and publication gates, December 8](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-visual-refresh-2026-12-08.md).

Refreshed Wiki images pin asset commit [`bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1`](https://github.com/bartytime4life/MEGALODON/commit/bb6d1492bc7bca43c41f3eee00059ba7e0d71fc1). The source cutoff is [`753ec1ab`](https://github.com/bartytime4life/MEGALODON/commit/753ec1ab267e236783987399d96d53c2272b3d91).
