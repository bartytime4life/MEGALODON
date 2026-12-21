# Visual assets and provenance

**December 21 edition** · The [HUD guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/horizon.md) explains the globe, Links and the separate history view. [Four source figures](https://github.com/bartytime4life/MEGALODON/blob/main/assets/docs/README.md) show the December 16 observations with refreshed labels and contrast.

**Looking for the current Setup workflow?** The [app decision diagram](https://github.com/bartytime4life/MEGALODON/blob/main/docs/hud-workflow.md#read-the-controls) is maintained as Mermaid in the guide. The dated captures below retain their original scope.

## December 21 rendering, with dated evidence

This edition refreshes **19 assets** and retains **eight historical captures and walkthrough files**. The diagrams use source `c430a545d643f5200def2ae86b3c301e20ebe116`. All 27 PNG and GIF files have byte sizes, SHA-256 hashes, dimensions and image classes in the [machine-readable manifest](https://github.com/bartytime4life/MEGALODON/blob/main/assets/docs/visual-provenance-20261221.json). The December 17, 15 and 12 manifests are kept beside it as earlier records.

| Visual class | What the update establishes | What it does not establish |
| --- | --- | --- |
| Coverage charts | Same 36-outcome ledger, reassessed at `4f368b5e`: 15 implemented, 15 partial/held, six proposed. Two limit notes changed: DE-01 names the December 17 synthetic-only slow-attack, lateral and direct-address rules, and DE-04 the hourly web-crash check and HUD host checks | A changed outcome, compliance score or detection accuracy |
| Source diagrams and animations | Dated explanation of the named source workflow | A live session, executed operation or successful installed acceptance |
| Historical benchmark | Same October 1 JSON result, with counts, units and query-latency tradeoff | A rerun, production throughput or SSD lifetime |
| Historical synthetic screenshots | Original recorded browser bytes and provenance | Current-head UI, native accessibility, host or deployment acceptance |
| Editorial cover | AI-generated project artwork, tracked separately from the renderers | A product screenshot or security certification |

The model-authority diagram now distinguishes the available rules-based Evidence assistant from general model analysis held at **UNBOUND/HOLD**. Selecting a model or preparing an artifact does not lift that hold. The lifecycle explainer follows source selection, verification, installation, update and removal. No command, service, model, sensor or user-data operation is performed by rendering.

## Project evolution chart

[project-evolution.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/project-evolution.png) and its [narrow layout](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/project-evolution-mobile.png) plot commits on `main` from September 6 through `4f368b5e` on December 17. The 1,241 first-parent commits span 103 calendar days. The last bar is a partial week of four days, and the twelfth marker is the [rhythm check guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/rhythm-check.md), for the slow-attack rules, rhythm check and host checks. Every figure comes from the [evolution ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/project-evolution.tsv). The chart counts commits and guide dates. It does not measure quality, test coverage or readiness.

```bash
python tools/render_project_evolution.py --check
python tools/render_project_evolution.py --verify-git
```

The second command recounts the ledger from a full local history and needs an unshallow clone. These images pin asset commit [`874e9bcef6e25c2b66dd48f7910e379b44516657`](https://github.com/bartytime4life/MEGALODON/commit/874e9bcef6e25c2b66dd48f7910e379b44516657).

## Reproduce and check

Use a documentation environment with Pillow and local DejaVu Sans fonts. The recorded rendering environment used Python 3.14.4 and Pillow 12.1.1; neither is added to the application dependencies by this change.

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
| [assets/docs/cybersecurity-coverage-mobile.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/cybersecurity-coverage-mobile.png) | source-diagram | refreshed | `bfdd5213d709ef717f210141d882e2e8508c20d4305da1c9d4553aec11b5d535` |
| [assets/docs/cybersecurity-coverage.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/cybersecurity-coverage.png) | source-diagram | refreshed | `1f2c8988042d13127499bbedd53abb5d6cbf646463ac31e6213ca8dd544a5eaa` |
| [assets/docs/evidence-flow.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/evidence-flow.gif) | source-animation | refreshed | `813c4e9567bbc3c8d5e9c0eee83626af521b875df0fe2a3ca179cba7f03354b4` |
| [assets/docs/evidence-flow.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/evidence-flow.png) | source-diagram | refreshed | `daaf9a0ce838fc832adf5fc60181db6857fb4affa15fc0e2bfa20f62893f8b59` |
| [assets/docs/field-guide-cover.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/field-guide-cover.png) | editorial-identity | refreshed | `bbfb85d21ac80088c6e9db93e996a9e382f97dee9113a4691f24efa9eb9b1861` |
| [assets/docs/finding-inspector-desktop.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/finding-inspector-desktop.png) | historical-synthetic-capture | retained | `da6bd1a7ad79e5b3adee6852df0aaf925265aef12419690c32d9594caef665ce` |
| [assets/docs/finding-inspector-mobile.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/finding-inspector-mobile.png) | historical-synthetic-capture | retained | `ae9cf8dae1a57c6fcdd94cf84cb59e3755de789f960278cfa07044b1eb960572` |
| [assets/docs/finding-walkthrough.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/finding-walkthrough.gif) | historical-capture-annotation | retained | `b8f9cdd527f7ba3efbddff57a81c00e0b84ba46ffabb724f0ddb789aad257969` |
| [assets/docs/finding-walkthrough.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/finding-walkthrough.png) | historical-capture-annotation | retained | `400c92c77dca6174dae8a89802819cbe17e799e0f8d31308986fc332811b8a50` |
| [assets/docs/investigation-timeline-1440.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/investigation-timeline-1440.png) | historical-synthetic-capture | retained | `cafa60e12d51bb2307acc3b6258432628779d141726c8e1dddbf29f7e48df8de` |
| [assets/docs/investigation-timeline-390.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/investigation-timeline-390.png) | historical-synthetic-capture | retained | `ed784172c4137006ecd63a534074dacc65c7f03cd37cecde57fcf139c7e1e2ba` |
| [assets/docs/maintenance-lifecycle-mobile.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/maintenance-lifecycle-mobile.png) | source-diagram | refreshed | `ba7a40fc1561d6d1667bdbbcad051b5702ce7bdf6101b0b1109a13940aa7e9e0` |
| [assets/docs/maintenance-lifecycle.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/maintenance-lifecycle.gif) | source-animation | refreshed | `dc082c712c9c6de2717ac1e667a8b4c070f4ceb607368e91bbb3ccc77856baf8` |
| [assets/docs/maintenance-lifecycle.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/maintenance-lifecycle.png) | source-diagram | refreshed | `05725fb75b0dcdaf31ac44a746043d2a0dd3e92b6328646c0e19ea7fa37e3aa2` |
| [assets/docs/model-authority.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/model-authority.gif) | source-animation | refreshed | `4e3d4edc7dffcdbda160adef81ffe23c336298bf37f2b9f9fd0d01fb3e4186be` |
| [assets/docs/model-authority.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/model-authority.png) | source-diagram | refreshed | `a75362a9e275c2267aa1f454e909ceff5050b8457228ac7426aedfc3200b9895` |
| [assets/docs/packet-review-workflow.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/packet-review-workflow.png) | source-diagram | refreshed | `a1e02220783ceb406ec7e53d4f04ef7bc1e85dae026b62db4acc9a12d86526d5` |
| [assets/docs/project-evolution-mobile.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/project-evolution-mobile.png) | repository-history | refreshed | `425ca8ed75a4332e8f93ba1cb040277e7e915320b830aa5ee719c245ea521ac7` |
| [assets/docs/project-evolution.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/project-evolution.png) | repository-history | refreshed | `8e3747e66b334c926f52ab8756239013ba7b4f0d31337b0d101b69516aac51f2` |
| [assets/docs/recovery-evidence.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/recovery-evidence.gif) | source-animation | refreshed | `34da5c6d6fe583bfdd9b5b52df66faa749d66aa2c700620250c2b31ff16f1387` |
| [assets/docs/recovery-evidence.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/recovery-evidence.png) | source-diagram | refreshed | `e1708e5db2e80bb5baaa4a88020a1fb707da75343ef5509a461f8d8252e2d21a` |
| [assets/docs/signal-path.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/signal-path.gif) | source-animation | refreshed | `d1f978832b1d013221446b352770f07e862cbf8f47b929247a4c63a4e3ef9911` |
| [assets/docs/signal-path.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/docs/signal-path.png) | source-diagram | refreshed | `929954ac7eb5f66844d2c89aca812f131050c9cbd74beb531e1dcdde9e457e99` |
| [assets/docs/workspace-reel.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/workspace-reel.gif) | historical-capture-annotation | retained | `2e9d294f331b362bf1e54520f76f9f71981f0ee00c7323b01c65d8ccc2f3a34b` |
| [assets/docs/workspace-reel.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/workspace-reel.png) | historical-capture-annotation | retained | `43532755455e73a23e2e26c414805ac2f5ccdd252efe29449a289179c2a0feeb` |
| [assets/wiki/evidence-architecture.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/wiki/evidence-architecture.png) | source-diagram | refreshed | `405a226357d92b0c9bca8f9f76da1f22255b74989defcc834689d59c358391a6` |
| [assets/wiki/recording-result.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/874e9bcef6e25c2b66dd48f7910e379b44516657/assets/wiki/recording-result.png) | historical-benchmark-refresh | refreshed | `167fa9a1ec721f60d4817ce8e16b67798b2a82eab1e1ce5d353f550619c6f371` |

[Visual tour](visual-tour.md) · [Evidence index](evidence-index.md) · [Development and validation](development-and-validation.md)

[Prior edition checks and publication gates, December 8](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-visual-refresh-2026-12-08.md).

Refreshed Wiki images pin asset commit [`874e9bcef6e25c2b66dd48f7910e379b44516657`](https://github.com/bartytime4life/MEGALODON/commit/874e9bcef6e25c2b66dd48f7910e379b44516657). The source cutoff is [`753ec1ab`](https://github.com/bartytime4life/MEGALODON/commit/753ec1ab267e236783987399d96d53c2272b3d91).
