# Visual assets and provenance

**Looking for the current Setup workflow?** The [app decision diagram](https://github.com/bartytime4life/MEGALODON/blob/main/docs/hud-workflow.md#read-the-controls) is maintained as Mermaid in the guide. The dated captures below retain their original scope.

## December 8 rendering, with dated evidence

This edition refreshes **16 assets** and retains **nine historical or editorial assets**. The source basis is `7ed6bfb1be996897e5a1474f01176310ec13f34c`. All 25 images have byte sizes, SHA-256 hashes, dimensions and image classes in the [machine-readable manifest](https://github.com/bartytime4life/MEGALODON/blob/main/assets/docs/visual-provenance-20261208.json).

| Visual class | What the update establishes | What it does not establish |
| --- | --- | --- |
| Coverage charts | Same 36-outcome ledger: 15 implemented, 15 partial/held, six proposed | A new December 8 assessment, compliance score or detection accuracy |
| Source diagrams and animations | Dated explanation of the named source workflow | A live session, executed operation or successful installed acceptance |
| Historical benchmark | Same October 1 JSON result, with counts, units and query-latency tradeoff | A rerun, production throughput or SSD lifetime |
| Historical synthetic screenshots | Original recorded browser bytes and provenance | Current-head UI, native accessibility, host or deployment acceptance |
| Editorial cover | Project identity and navigation | A product screenshot or security certification |

The model-authority diagram now distinguishes the available rules-based Evidence assistant from general model analysis held at **UNBOUND/HOLD**. Selecting a model or preparing an artifact does not lift that hold. The lifecycle explainer separates installation identity, exact-revision review, confirmed update and separately confirmed uninstall. No command, service, model, sensor or user-data operation is performed by rendering.

## Project evolution chart

Two further images sit outside the 25-image manifest above. [project-evolution.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/9f63f03353c2cdff58f933d102906c80c0b8f25a/assets/docs/project-evolution.png) and its [narrow layout](https://raw.githubusercontent.com/bartytime4life/MEGALODON/9f63f03353c2cdff58f933d102906c80c0b8f25a/assets/docs/project-evolution-mobile.png) plot commits on `main` from September 6 through `7ed6bfb1` on December 8. Every figure comes from the [evolution ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/project-evolution.tsv). The chart counts commits and guide dates. It does not measure quality, test coverage or readiness.

```bash
python tools/render_project_evolution.py --check
python tools/render_project_evolution.py --verify-git
```

The second command recounts the ledger from a full local history and needs an unshallow clone. These images pin asset commit [`9f63f03353c2cdff58f933d102906c80c0b8f25a`](https://github.com/bartytime4life/MEGALODON/commit/9f63f03353c2cdff58f933d102906c80c0b8f25a).

## Reproduce and check

Use a documentation environment with Pillow and local DejaVu Sans fonts. The recorded rendering environment used Python 3.14 and Pillow 12.1.1; neither is added to the application dependencies by this change.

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
| [assets/docs/cybersecurity-coverage-mobile.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/0f94a390709258b24e63069be25a6805ec5ef59f/assets/docs/cybersecurity-coverage-mobile.png) | source-diagram | refreshed | `4074a1467c610950bdefb0f4d1cf30cca1fa271d46e6b0da7eac6e49dfced03f` |
| [assets/docs/cybersecurity-coverage.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/0f94a390709258b24e63069be25a6805ec5ef59f/assets/docs/cybersecurity-coverage.png) | source-diagram | refreshed | `de23c6f8611de4ca6493438d2885760ae07859f9b071b46ffa53b71fd858ac08` |
| [assets/docs/evidence-flow.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/0f94a390709258b24e63069be25a6805ec5ef59f/assets/docs/evidence-flow.gif) | source-animation | refreshed | `174a54863201bef9b8ab7a0caa36d0c93c62a8b13600d5fcce79c81eb8be602f` |
| [assets/docs/evidence-flow.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/0f94a390709258b24e63069be25a6805ec5ef59f/assets/docs/evidence-flow.png) | source-diagram | refreshed | `05d5514597672e10473e82ea5255671479921dfd11f16ddf1c1359612324eb30` |
| [assets/docs/field-guide-cover.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/field-guide-cover.png) | editorial-identity | retained | `cf9383729b46e215fe5926fbe35ee26547ab7bcd3e42bc9aa989246d1e71bd1b` |
| [assets/docs/finding-inspector-desktop.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/finding-inspector-desktop.png) | historical-synthetic-capture | retained | `da6bd1a7ad79e5b3adee6852df0aaf925265aef12419690c32d9594caef665ce` |
| [assets/docs/finding-inspector-mobile.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/finding-inspector-mobile.png) | historical-synthetic-capture | retained | `ae9cf8dae1a57c6fcdd94cf84cb59e3755de789f960278cfa07044b1eb960572` |
| [assets/docs/finding-walkthrough.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/finding-walkthrough.gif) | historical-capture-annotation | retained | `b8f9cdd527f7ba3efbddff57a81c00e0b84ba46ffabb724f0ddb789aad257969` |
| [assets/docs/finding-walkthrough.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/finding-walkthrough.png) | historical-capture-annotation | retained | `400c92c77dca6174dae8a89802819cbe17e799e0f8d31308986fc332811b8a50` |
| [assets/docs/investigation-timeline-1440.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/investigation-timeline-1440.png) | historical-synthetic-capture | retained | `cafa60e12d51bb2307acc3b6258432628779d141726c8e1dddbf29f7e48df8de` |
| [assets/docs/investigation-timeline-390.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/investigation-timeline-390.png) | historical-synthetic-capture | retained | `ed784172c4137006ecd63a534074dacc65c7f03cd37cecde57fcf139c7e1e2ba` |
| [assets/docs/maintenance-lifecycle-mobile.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/0f94a390709258b24e63069be25a6805ec5ef59f/assets/docs/maintenance-lifecycle-mobile.png) | source-diagram | refreshed | `543e4c3d0ede546b62443a6d6d4f94c6719e60a52091d6f7383abe51e4577230` |
| [assets/docs/maintenance-lifecycle.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/0f94a390709258b24e63069be25a6805ec5ef59f/assets/docs/maintenance-lifecycle.gif) | source-animation | refreshed | `5c5b56a9c3fc02e8f5abc6bb85584a7fb1791ac9ef9513906f1c358484faec15` |
| [assets/docs/maintenance-lifecycle.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/0f94a390709258b24e63069be25a6805ec5ef59f/assets/docs/maintenance-lifecycle.png) | source-diagram | refreshed | `03da808264fb2fd49cb804e32f20391e9f574f31bf82c204f79ca64767330d70` |
| [assets/docs/model-authority.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/0f94a390709258b24e63069be25a6805ec5ef59f/assets/docs/model-authority.gif) | source-animation | refreshed | `0d9aa4c58cfc1f6cab3ae636d1b4812ce7b734a461060dbc730890c9559ac468` |
| [assets/docs/model-authority.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/0f94a390709258b24e63069be25a6805ec5ef59f/assets/docs/model-authority.png) | source-diagram | refreshed | `4bd65d1e986f18077b959551320c596b1ee8c3b9682abdb40c3529db8617146e` |
| [assets/docs/packet-review-workflow.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/0f94a390709258b24e63069be25a6805ec5ef59f/assets/docs/packet-review-workflow.png) | source-diagram | refreshed | `c2c633136d9148d67fb4c783f84e66a8f2de63d5cf9b391239af55c2dfbcaa0e` |
| [assets/docs/recovery-evidence.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/0f94a390709258b24e63069be25a6805ec5ef59f/assets/docs/recovery-evidence.gif) | source-animation | refreshed | `1a5de12b1a8d79a36f4328c06193cd24821d786da500439e6f681a1edb696a5c` |
| [assets/docs/recovery-evidence.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/0f94a390709258b24e63069be25a6805ec5ef59f/assets/docs/recovery-evidence.png) | source-diagram | refreshed | `974b2d18433fdadb769c4b97f799336dbd0fb7465bc2682c6123c66386b31da3` |
| [assets/docs/signal-path.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/0f94a390709258b24e63069be25a6805ec5ef59f/assets/docs/signal-path.gif) | source-animation | refreshed | `e5e74dcf146f8f2da1b48efd344b84393327f16fa565a695aeb32b05b1799b74` |
| [assets/docs/signal-path.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/0f94a390709258b24e63069be25a6805ec5ef59f/assets/docs/signal-path.png) | source-diagram | refreshed | `cc4bb7766e815c408c6daafa5046cb2416757386d6fb0a6ee1f4cdaa1936b55f` |
| [assets/docs/workspace-reel.gif](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/workspace-reel.gif) | historical-capture-annotation | retained | `2e9d294f331b362bf1e54520f76f9f71981f0ee00c7323b01c65d8ccc2f3a34b` |
| [assets/docs/workspace-reel.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/7ed6bfb1be996897e5a1474f01176310ec13f34c/assets/docs/workspace-reel.png) | historical-capture-annotation | retained | `43532755455e73a23e2e26c414805ac2f5ccdd252efe29449a289179c2a0feeb` |
| [assets/wiki/evidence-architecture.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/0f94a390709258b24e63069be25a6805ec5ef59f/assets/wiki/evidence-architecture.png) | source-diagram | refreshed | `a9379923fe170ac1e6dc712ba1a111cf5c85fabe37c3a10f27ee2823488a014b` |
| [assets/wiki/recording-result.png](https://raw.githubusercontent.com/bartytime4life/MEGALODON/0f94a390709258b24e63069be25a6805ec5ef59f/assets/wiki/recording-result.png) | historical-benchmark-refresh | refreshed | `360c76a80103d875b96ef99ae680cb0dc2aceab58ea1e24b99e2d921e4a38170` |

[Visual tour](visual-tour.md) · [Evidence index](evidence-index.md) · [Development and validation](development-and-validation.md)

[Performed checks and remaining publication gates](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-visual-refresh-2026-12-08.md).

Refreshed Wiki images pin asset commit [`0f94a390709258b24e63069be25a6805ec5ef59f`](https://github.com/bartytime4life/MEGALODON/commit/0f94a390709258b24e63069be25a6805ec5ef59f). The described source baseline remains `7ed6bfb1be996897e5a1474f01176310ec13f34c`.
