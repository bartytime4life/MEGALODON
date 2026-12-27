# Research library · From a reference to a local claim

[Field guide](README.md) · [Research boundaries](current-state.md#research-and-integration-boundaries) · [Feature evidence](feature-evidence.tsv) · [Operator cases](wiki/case-library.md)

**Reviewed December 27, 2026.** Use a source to answer the question it addresses. Before applying the answer to a computer, match the version, time window, configured producer and local observation. A reference cannot establish that a tool ran here.

## A worked example

A local report names a software product and an advisory names the same product. Write down the exact build and distribution from the report. Find the matching supplier statement and date. Check whether the local report contains the relevant package, replacement or backport information. Keep applicability unknown if those records are missing. An entry in a priority catalog does not establish that the software is present or that an update succeeded.

[Try the Windows example](windows-maintenance-kit.md) · [Review the open-source comparison](open-source-review.md) · [Read an imported record](cve-records.md)

## What to consult

These are living references unless a version is shown. Publication dates for rolling pages are not established here. The date above records this review. Each row points to a local guide and a question for the next reviewer. Versions in upstream documentation can differ from supported local builds.

| Question | Primary reference | Local application and limit |
| --- | --- | --- |
| What does one connection record represent? | [Zeek conn.log](https://docs.zeek.org/en/current/logs/conn.html) | [Zeek setup](zeek-hud.md). Match the producer and fields before comparing flows with packet counts. |
| Which event supplied a field? | [Suricata EVE format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html) | [Projection](suricata-evidence-projection.md). Record the event type. A field absent from the bounded view may exist upstream. |
| Has anything left the workstation? | [MISP OpenAPI](https://www.misp-project.org/openapi/) | [Local export](misp-export.md). Creating a file and transmitting it are separate events. Review fields and sharing authority first. |
| What is the record identifier? | [CVE Program records](https://github.com/CVEProject/cvelistV5) | [Record interpretation](cve-records.md). Keep publication, update and collection dates distinct. |
| Why was a notice prioritized? | [CISA KEV project](https://github.com/cisagov/kev-data) | [CVE reference guide](cve-records.md). The direct catalog page was unavailable during review. No fresh listing or machine verdict is claimed. |
| Which observation would support a detection? | [MITRE ATT&CK detection strategies](https://attack.mitre.org/detectionstrategies/) | [Stage coverage](attack-stages.md). Document the expected evidence and the actual observation interval separately. |
| Which outcome needs an owner? | [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework) | [Security report](security-report.md). Use outcomes to plan review. No compliance assessment is implied. |
| Is a Linux capability active here? | [Kernel LSM guidance](https://docs.kernel.org/admin-guide/LSM/index.html) | [Host security](host-security.md). Match the kernel and runtime state before interpreting an unavailable control. |
| Does a baseline match this Windows edition? | [Microsoft security baselines](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines) | [Windows field guide](windows-field-guide.md). Check build and policy ownership before comparison. |
| What does the Mac actually support? | [Apple Platform Security](https://support.apple.com/guide/security/welcome/web) | [Mac readiness](macos-install-readiness.md). Match hardware and OS. A launcher check does not verify every platform control. |
| What did the local provider answer? | [Ollama FAQ](https://docs.ollama.com/faq) and [Qwen documentation](https://qwen.readthedocs.io/en/latest/) | [Runtime fence](qwen-runtime-unbound.md). A fixed reply, an accepted model and a grounded explanation require separate records. |
| Why might a reader see older state? | [SQLite write-ahead logging](https://www.sqlite.org/wal.html) | [Storage layout](storage-layout.md). Verify journal mode, commit boundaries and reader lifetime before comparing views. |
| What should an example retain? | [NIST Privacy Framework](https://www.nist.gov/privacy-framework) | [Security boundaries](wiki/security-boundaries.md). Use invented values and document why every retained field is necessary. |
| Which build produced the artifact? | [SLSA provenance v1.1](https://slsa.dev/spec/v1.1/provenance) | [Release provenance](release-provenance.md) cites v1.0. Compare actual predicate versions before asserting compatibility. Neither version grants deployment approval. |

## Research-only leads

The [ARTEX home-network review](artex-home-network-defense.md) discusses limits of defensive visibility. A program name cannot establish intent. Cairn, PentAGI, HexStrike and Cyber Strike AI remain unverified research names in this review. No dependency, execution path, ownership or supported integration follows from a name. Resolve identity and license first, then document any legitimate defensive evidence requirement separately.

## Reuse and update

This index links to references without redistributing upstream datasets, code or model weights. Reuse permission is unverified for each entry. Before importing anything, record the publisher, exact release or immutable identifier, publication date when available, retrieval time, applicable license and attribution, permitted fields, local purpose and retention. Pause redistribution until those terms are established. Keep the [source inventory](package-sources.md) and model-specific terms separate.
