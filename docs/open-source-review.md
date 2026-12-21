# What ships with MEGALODON?

**December 14, 2026 CT** · [Reviewed source `4ef97ed0`](https://github.com/bartytime4life/MEGALODON/tree/4ef97ed025b8ca622ed323de5dcad7e8ce615499) · [Release evidence](ubuntu-release-evidence.md) · [Milestone decisions](#milestone-plan)

An empty Python dependency list answers a narrow question. It tells you what pip must resolve for the core package. It cannot tell you which code and data are inside the wheel, what a user installed later or which model a runtime loaded.

**Compare two local releases** — Run the [offline comparison](#offline-release-comparison) to see which bundled groups, files and reference sources changed. Open the result under [Reports → Release inventory](#review-in-the-hud).

## What the inventory covers

The results below are pinned to [the reviewed tree](https://github.com/bartytime4life/MEGALODON/tree/4ef97ed025b8ca622ed323de5dcad7e8ce615499). Adding a first-party corpus can increase the total data paths without adding any third-party files. Recount both sets before comparing a later revision.

The figures come from the repository’s [synthetic release fixture](../tests/test_release_evidence_packet.py). It builds test inputs from packaged assets and reference files. No release was built or accepted for this comparison.

| Question | Verified at the reviewed source | What remains unknown |
| --- | --- | --- |
| What does the core declare? | [Project metadata](../pyproject.toml) declares zero mandatory third-party Python runtime dependencies. Five optional groups contain seven declarations for six distinct packages. PyYAML appears twice. | The resolver’s actual choices and transitive packages on any particular machine. |
| What does the wheel carry? | The fixture contains 129 data paths. The [generator](../tools/release_evidence_packet.py) classifies 40 as first-party and lists 89 under six bundled components. | Contents of a separately built or installed wheel until the exact artifact is checked. |
| What was built? | The packet names a wheel and a source distribution. Its CycloneDX 1.7 document includes both file subjects. The bundled inventory comes from the wheel. | An independently authenticated builder, matching rebuild or release decision. |
| What does the user add? | [Setup](software-downloads.md) describes optional applications. [Model library](model-library.md) records separately staged files. | Installed versions, loaded bytes, native support and local model acceptance. None follows from the catalog. |

### A comparison you can reproduce

The same test fixture was generated and verified twice, first with the image and then with the historical no-image variant. The generated packets reported `binding_verified` and `authentication: not_performed`. A digest match establishes consistency with supplied bytes. It cannot identify who produced them.

| Bundled component | With image | Without image | Evidence to inspect |
| --- | ---: | ---: | --- |
| MapLibre GL JS | 4 | 4 | [License and attribution](../megalodon/assets/address-map/LICENSE.txt) |
| Natural Earth | 3 | 3 | [Geometry source manifest](../megalodon/assets/address-map/manifest.json) |
| NASA Black Marble | 1 | 0 | [Image notice](../NOTICE) |
| Public Suffix List | 4 | 4 | [Source notice](../megalodon/reference/psl-v1/NOTICE.txt) |
| IANA registry data | 75 | 75 | [Registry manifest](../megalodon/reference/iana-v1/manifest.json) |
| Security reference starter | 2 | 2 | [Editions and coverage](../megalodon/reference/security-v1/starter.json) |
| **Distinct bundled file paths** | **89** | **88** | **Six groups become five. The five shared component records match.** |

Count the nested file paths under `bundled:` components once each. Exclude the two distribution file subjects, source attributions and first-party paths. The two starter files represent many excerpts. These file counts say nothing about severity or the percentage of a computer covered.

Run these offline examples from the repository root in an isolated test checkout with the test dependencies available. The tests verify the component set, data-file accounting and historical image omission.

```bash
python -m pytest -q tests/test_release_evidence_packet.py \
  -k 'sbom_lists_each_bundled or every_packaged_data_file or prior_v3_wheel_without_horizon'
```

## Component review

CISA’s [Open Source Security hub](https://www.cisa.gov/opensource) points to [Security Principles and Practices](https://www.cisa.gov/resources-tools/resources/open-source-software-security-principles-and-practices). Appendix A describes four areas of trust assessment. The following questions are a **proposed MEGALODON adaptation**. They add no new release requirement or certification.

| C4 area | Ask about one component in one intended use | Evidence to retain | When evidence is missing |
| --- | --- | --- | --- |
| Codebase | Does the exact version and digest match the artifact under review? | Component reference, source revision, digest, scope and change from the prior version. | Record unknown identity. Stop any decision that needs that identity. |
| Community | Who maintains it, and how would we learn support ended? | Public support policy or maintenance signals, date observed, project steward and a fallback option. | Record unknown support. A quiet repository alone cannot establish abandonment. |
| Conduct | How are changes reviewed, attributed and privately reported? | Public review and disclosure policy, applicable notices, review disposition and date. | Request review. Never publish sensitive reports to fill a missing contact field. |
| Configuration | How is this exact build used on this platform? | Platform, enabled feature, access assumptions, default behavior and applicable test receipt. | Separate an available package from a verified configuration. |

**Review method.** Choose measurable criteria before evaluating the component. Document the intended use, acceptable risk and which failures stop that use. Collect dated observations, compare each one with its criterion and have a reviewer record the decision. Reopen the assessment on a version, configuration, support or evidence change. Keep uncertainty visible. A popularity count or a weighted average cannot override a missing required identity.

**Worked example.** MapLibre GL JS 6.15.0 has a recorded package identity, a license file and four bundled paths in this fixture. Those facts support an inventory entry. Current maintainer coverage and the behavior of an installed desktop remain unverified in this review. The proposed card should show both gaps even when the four files match.

## Offline release comparison

Run from the repository root. For each side, set the packet directory and the two artifact paths. Supply the expected Git commit and tree from the reviewed revision and the original producer job’s `sha256:` digest for `subjects.json`. Obtain these independently of the packets. Stop if a pin is unavailable.

```bash
python3 tools/release_evidence_packet.py compare \
  --before-packet "${BEFORE_PACKET:?}" --before-wheel "${BEFORE_WHEEL:?}" --before-sdist "${BEFORE_SDIST:?}" \
  --before-expected-commit "${BEFORE_COMMIT:?}" --before-expected-tree "${BEFORE_TREE:?}" \
  --before-expected-subjects-sha256 "${BEFORE_SUBJECTS_SHA256:?}" \
  --after-packet "${AFTER_PACKET:?}" --after-wheel "${AFTER_WHEEL:?}" --after-sdist "${AFTER_SDIST:?}" \
  --after-expected-commit "${AFTER_COMMIT:?}" --after-expected-tree "${AFTER_TREE:?}" \
  --after-expected-subjects-sha256 "${AFTER_SUBJECTS_SHA256:?}"
```

Both v3 packets are verified on every run. A verification failure or an older packet without bundled coverage returns exit code 2 with no comparison on stdout. On success, read the JSON from stdout.

- Check `before` and `after` for source identities, packet and SBOM digests and counts. Authentication remains unperformed.
- Read `changes.groups`, `changes.files` and `changes.sources` separately. Each lists added and removed references, changed field names by reference and an unchanged count. A group tracks membership and its own metadata. Inspect file hashes separately even when group membership is stable. Compare the corresponding rows in each local `megalodon.cdx.json` for values.
- If `sbom_changed` is true, keep earlier VEX statements with their original SBOM. The command never assesses VEX or authorizes release. Matching bundled rows leave first-party code, installed packages, optional dependencies, external tools and models outside the comparison.

### Review in the HUD

To save the command’s output for review, append `> release-comparison.json` to the final line above. Use a new filename in a private directory. Open the file only if the command succeeds.

1. In **Reports**, expand **Release inventory** and choose the comparison JSON. Select the compact output of `compare`, up to 256 KiB. Keep the packets and the two original SBOMs for verification.
2. Check **Component groups**, **Bundled files** and **Reference sources** separately. Expand a changed category to find the affected references and field names. Open **Inspect source revisions and evidence dates** to match each side with its commit, tree, packet and SBOM.
3. **Clear preview** removes the displayed comparison. A new selection immediately clears the previous result. An unreadable file, inconsistent counts or unsupported format leaves coverage unknown.

The browser checks the shape and consistency of the selected JSON. Only the CLI checks the packet bindings. A modified summary can still look plausible. Repeat the comparison from independently pinned inputs before making a decision. The preview never uploads, saves or forwards the selected data to a model.

New comparisons add each SBOM’s UTC generation time and direct runtime entry count. Older comparison files show **Date unknown** and **Unknown** for those fields. A displayed zero describes only the root dependency list in that SBOM. Optional declarations, build tools, the installed environment and platform acceptance need separate evidence.

**User question** — “I changed one visual asset. Why does the release inventory look different?” Start with the two existing local packets. Reuse [packet verification](ubuntu-release-evidence.md#release-evidence-packet) and the [VEX contract](../contracts/release-vex/v1/README.md). A VEX statement explains how an advisory applies to a particular component and SBOM. It can only travel with the exact evidence it references.

```mermaid
flowchart TD
    A["Two local packets"] --> B{"Both verified?"}
    B -->|No| C["Show missing or mismatched evidence"]
    B -->|Yes| D{"Same inventory scope?"}
    D -->|No| E["Show incomparable scopes"]
    D -->|Yes| F["Compare components and files"]
    F --> G{"SBOM binding changed?"}
    G -->|Yes| H["Keep prior VEX with old packet"]
    G -->|No| I["Review applicable statements separately"]
    H --> J["Request human review"]
    I --> J
```

#### Reading the synthetic example

| Example result for the synthetic comparison | What the reviewer can do |
| --- | --- |
| **One component removed** · NASA Black Marble, one file | Expand **Inspect bundled files** to identify the image. Review its notice separately. |
| **Five groups unchanged** · 88 bundled paths | Use the original SBOMs to inspect revisions, hashes and notices for matching groups. |
| **Scope** · wheel data only | See which extras, build inputs, external tools and model files were outside this comparison. |
| **Prior evidence** · different SBOM bytes | Keep the old statement attached to its original SBOM. Request a new assessment where needed. |

The disclosure controls support keyboard navigation. The cards stack on narrow screens in the same order.

### Delivery order and acceptance

| Order | Work | Test that earns the next step |
| --- | --- | --- |
| 1 | Available in the CLI for v3 packets. Compare stable component references, revisions, hashes, file membership and notices. | Identical inputs produce no changes. The image fixture yields one removal. A changed file under an unchanged name is visible. Missing, duplicate or ambiguous references block a claim of equality. |
| 2 | Show what the inventory excludes. Keep required packages, optional groups, bundled data, build tools and separately installed software distinct. | A missing inventory shows unknown. A declared empty set shows zero only in that scope. The two PyYAML declarations remain traceable without counting two installed copies. |
| 3 | The read-only HUD shows the evidence dates when supplied. Platform applicability and richer component notices remain separate review tasks. | Changed SBOM bytes invalidate prior applicability even if display names match. A receipt for one platform cannot mark another as verified. Keyboard and narrow-screen review preserve all gaps. |
| 4 | Extend the same review to the model library and reference catalog as separate subjects. | Artifact identity, runtime identity, license evidence and training-data provenance can disagree. Missing training information stays unknown. A successful READY reply never clears UNBOUND. |

**Boundaries for all four steps.** Use bounded local inputs and synthetic tests first. Opening the report must not fetch a URL, invoke a model, run a package installer, alter configuration or transmit an inventory. Preserve the prior evidence. Show malformed, incomplete and out-of-scope data separately. Keep local paths, usernames, credentials and private telemetry out of shared summaries.

## Milestone plan

These are proposed review tasks under existing issues. Existing owners, exit criteria and approval decisions remain in force.

| Milestone | First useful addition | Where to record the result |
| --- | --- | --- |
| [M02](https://github.com/bartytime4life/MEGALODON/milestone/2) | Record producer version and support evidence separately from the fixture population and label provenance. | [#445](https://github.com/bartytime4life/MEGALODON/issues/445) · [#1418](https://github.com/bartytime4life/MEGALODON/issues/1418) |
| [M03](https://github.com/bartytime4life/MEGALODON/milestone/3) | **Start here.** Compare inventories for one candidate and one baseline. Reconcile notices, VEX and the [independent rebuild record](../contracts/release-reproducibility/v1/README.md) against their own digests. | [#1253](https://github.com/bartytime4life/MEGALODON/issues/1253) |
| [M04](https://github.com/bartytime4life/MEGALODON/milestone/4) | Separate provider, weights, license and training information. Compare human decisions on identical frozen excerpts. Preserve the offline boundary. | [#732](https://github.com/bartytime4life/MEGALODON/issues/732) · [#750](https://github.com/bartytime4life/MEGALODON/issues/750) · [#1419](https://github.com/bartytime4life/MEGALODON/issues/1419) |
| [M05](https://github.com/bartytime4life/MEGALODON/milestone/5) | Attach the same source revision to separate Apple Silicon, Intel Mac and Windows 11 x64 records. Keep publisher links distinct from installation receipts. | [#1254](https://github.com/bartytime4life/MEGALODON/issues/1254) |
| [M06](https://github.com/bartytime4life/MEGALODON/milestone/6) | Rehearse a fictional component withdrawal using the discussion exercise below. A mock review cannot authorize a lab. | [#973](https://github.com/bartytime4life/MEGALODON/issues/973) · [#974](https://github.com/bartytime4life/MEGALODON/issues/974) · [#975](https://github.com/bartytime4life/MEGALODON/issues/975) · [#976](https://github.com/bartytime4life/MEGALODON/issues/976) |
| [M07](https://github.com/bartytime4life/MEGALODON/milestone/7) | Carry source, observation time and evidence quality into each read-only host record. Unavailable inputs stay unknown. | [#1420](https://github.com/bartytime4life/MEGALODON/issues/1420) · [#1421](https://github.com/bartytime4life/MEGALODON/issues/1421) · [#1422](https://github.com/bartytime4life/MEGALODON/issues/1422) |

### Discussion exercise

A fictional publisher stops supporting a library after a candidate packet was assembled. One platform has a matching receipt, another has only a download link and the third has no inventory. No system is touched.

1. The release reviewer identifies the affected candidate and records which platform claims remain unknown.
2. The maintainer identifies a supported alternative or documents why the decision must wait. The reviewer keeps old statements with their original subjects.
3. The operator explains what evidence would justify a new decision. Record a gap, responsible role and next check for every unanswered question.

**Success** means every claim points to a subject and evidence date, unsupported platform claims remain unknown and no participant treats the exercise as authorization. The exercise is inspired by the [CISA tabletop resource](https://www.cisa.gov/sites/default/files/2024-04/Open-Source-CTEP-Situation-Manual-042024-508.docx). It is an original scenario.

The [M06 component exercise](../contracts/lab-component-review/v1/README.md)
provides a reproducible fictional withdrawal, changed bytes under the same name
and an unchanged record with unknown support. Its bounded reviewer flags affected
mock records without following references or creating authority. This metadata
exercise does not verify a platform or substitute for the written human decisions.

## Sources and interpretation

| Source | Use in this plan |
| --- | --- |
| [CISA guidance PDF](https://www.cisa.gov/sites/default/files/2026-08/open-source-software-security-principles-and-practices.pdf), published July 30, 2026 | Pages 6–10 inform selection and inventory. Pages 11–18 cover contributions and project maintenance. Pages 18–20 discuss AI. Appendix A supplies the C4 method. The retrieved file was 625,754 bytes with SHA-256 `e7829900d7ca6d40a88e7f25f26160a7f3b6c3e371e56eedce74ffdd39f58b47`. |
| [CISA SBOM resources](https://www.cisa.gov/sbom) and [joint supply-chain guidance](https://www.cisa.gov/sites/default/files/2024-08/ESF_SECURING_THE_SOFTWARE_SUPPLY_CHAIN%20RECOMMENDED%20PRACTICES%20FOR%20MANAGING%20OPEN%20SOURCE%20SOFTWARE%20AND%20SOFTWARE%20BILL%20OF%20MATERIALS_508.pdf) | Inventory the components used in a specific product and plan for maintenance over time. |
| [Wang et al., 2026](https://arxiv.org/abs/2601.05622) | Empirical work on differences between SBOM tools and specifications motivates checking the exact artifact and negative examples. The paper did not evaluate this project. |

This review applies public guidance to a local-first project. It makes no claim of CISA approval, full supply-chain coverage, model qualification or release readiness.
