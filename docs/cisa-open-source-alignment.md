# CISA open-source guidance and tools

Read December 15, 2026 from [CISA's open source page](https://www.cisa.gov/opensource) and the resources it
points to. This page records what each one offers MEGALODON, what is already in place, and the next step. It
authorizes no installation, download or release.

| CISA resource | What it offers MEGALODON | State in this repository | Next step |
| --- | --- | --- | --- |
| [2026 Minimum Elements for an SBOM](https://www.cyber.gov.au/business-government/supplier-cyber-risk-management/managing-cyber-supply-chains/2026-minimum-elements-for-a-software-bill-of-materials) (CISA with the NSA, FBI and international partners; 17 data fields) | A checklist for the release SBOM that issue [#1253](https://github.com/bartytime4life/MEGALODON/issues/1253) needs | `tools/release_evidence_packet.py` writes a CycloneDX 1.7 SBOM. `tools/sbom_minimum_elements.py` now checks any CycloneDX file against the 17 fields | Add the four absent fields to the next packet schema version (below) |
| [Known Exploited Vulnerabilities](https://github.com/cisagov/kev-data) (CC0) | Which CVEs are known to be exploited somewhere | Already a [knowledge source](security-knowledge.md) for search context, with the limits in [reference data](reference-data.md#future-dataset-candidate-cisa-kev) | Link it to pending updates only where a package update names its CVEs (dnf does; apt does not offline) |
| [Malcolm](https://www.cisa.gov/resources-tools/services/malcolm) (CISA with Idaho National Laboratory) | Zeek and Suricata over packet captures, with OpenSearch and Kibana | MEGALODON reads Zeek and Suricata output, but no producer is qualified ([#445](https://github.com/bartytime4life/MEGALODON/issues/445)) | Consider one Malcolm release as the candidate producer for #445: its Zeek version and field set would be the pinned profile. Unverified |
| [Logging Made Easy](https://www.cisa.gov/news-events/news/cisa-announces-new-release-logging-made-easy) | Free centralized logging with prebuilt Elastic detection rules | MEGALODON writes findings as local ECS 9.5.0 and OCSF 1.9.0 files ([SIEM projection](integration-hub.md#threat-context-and-siemsoar-exchange)); ECS is Elastic's own schema | Try importing an ECS export into a test LME install. No delivery adapter exists, and none is tested |
| CISA Open Source Tabletop Exercise Package | A ready scenario for an exercise | MEGALODON has drills (`megalodon drill`) but no tabletop | Use it to plan the enforcement-and-undo drill the [completeness estimate](completeness-vision.md) lists |
| Protobom (CISA, DHS S&T and OpenSSF) | Conversion between SBOM formats | Only CycloneDX is produced | None needed unless someone asks for SPDX |

## The release SBOM against the 2026 minimum elements

`python tools/sbom_minimum_elements.py megalodon.cdx.json` reads one SBOM and reports each field as present,
partial or absent. Run on a packet from the current generator (in `tests/test_sbom_minimum_elements.py`):

* **Present:** data format name and version, timestamp, tool name and version, SBOM version, component name and version.
* **Partial:** dependency relationships, hashes, identifiers and licenses. Some bundled data components carry
  none of these, and only the package itself appears in `dependencies`.
* **Absent:**
  * **SBOM Author** (`metadata.authors`);
  * **Generation Context** (`metadata.lifecycles`, for example the build phase);
  * **Component Producer** (`supplier` or `manufacturer` on each component);
  * **Author Signature**. Packets are unsigned today, as [release evidence](ubuntu-release-evidence.md) already states.

The first three are data the generator already knows. Adding them changes the SBOM bytes, and the packet verifier
recomputes the SBOM of existing packets, so they belong in a new packet schema version rather than an edit to the
current one. A signature needs a signing decision first.

The check counts the described package and the top-level components. Files nested inside a bundled component are
counted with it. It confirms that fields are present, not that their values are right.
