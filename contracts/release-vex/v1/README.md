# Release VEX v1

`tools/release_vex.py` turns a reviewed statement file into one CycloneDX 1.7
VEX document about one release-evidence SBOM (`megalodon.cdx.json`).
`schema.json` is the closed profile that a generated document must match.

## Binding

The document's single `externalReferences` entry is the SBOM as a CycloneDX
BOM-Link (`urn:cdx:<serial>/<version>`) with the SHA-256 of the SBOM file's
exact bytes. Every `affects` reference and annotation subject is a BOM-Link
to a `bom-ref` that exists in that SBOM, including nested components. A
document checked against any other SBOM, or a changed copy of the same one,
is refused with `SBOM_MISMATCH`.

## Statements

Each statement needs:

- an advisory identifier (CVE, GHSA, PYSEC or OSV) and its source with an
  `https` URL;
- one or more affected SBOM components;
- a status;
- a rationale (`detail`);
- an author;
- first-issued and last-updated times;
- a revision number.

| Status (input and `megalodon:vex:status`) | CycloneDX `analysis.state` | Also required |
| --- | --- | --- |
| `not_affected` | `not_affected` | `justification` from CycloneDX's closed list |
| `affected` | `exploitable` | at least one `response` |
| `fixed` | `resolved` | no justification |
| `under_investigation` | `in_triage` | no justification |

Each identifier appears once per document. The document `version` is the
revision of the whole statement set; a new revision gets a new serial number.

## No matching advisory

A search that found nothing is an annotation on the component, carrying:

- the sources searched;
- the time of the search;
- the author.

Its text reads "No matching advisory found in … as of …". It is never a
`not_affected` statement, and it does not use the `justification` list.

A component that has neither a statement nor a search record has not been
assessed.

## Not covered

- **No signature.** Verification checks shape, internal agreement and the SBOM
  binding. It is not a signature. A consistently edited document is a
  different document: pin the `vex_sha256` that the receipt reports.
- **Assessments are the authors'.** The generator does not check whether an
  assessment is correct, search advisory databases, or reach the network.
- **Separate from the packet.** The VEX document is not one of the release
  packet's closed files. It is a companion that names the packet's SBOM by
  digest.
