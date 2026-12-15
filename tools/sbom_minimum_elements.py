"""Check a CycloneDX SBOM against the 17 data fields of the 2026 SBOM minimum elements.

The fields are those listed in Appendix A of "Minimum Elements for a Software
Bill of Materials" (2026 update), published by CISA with the NSA, the FBI and
international partners. Each is reported as present, partial (on some
components only) or absent, with the CycloneDX location that was read.

This reads one JSON file and writes a report. It changes nothing, validates no
signature and makes no network request. A detached signature kept beside the
SBOM is not visible here and is reported as absent from the document.

    python tools/sbom_minimum_elements.py path/to/megalodon.cdx.json
    python tools/sbom_minimum_elements.py --json path/to/megalodon.cdx.json
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

SCHEMA = "megalodon-sbom-minimum-elements-v1"
REFERENCE = "CISA et al., Minimum Elements for a Software Bill of Materials (2026 update), Appendix A"
MAX_BYTES = 64 * 1024 * 1024
IDENTIFIER_KEYS = ("purl", "cpe", "swid", "omniborId", "swhid")
PRODUCER_KEYS = ("supplier", "manufacturer", "authors", "author", "publisher")


def _components(bom: dict) -> list[dict]:
    """The described component and the top-level components. Files nested inside a component are parts of it and
    are not counted on their own; the component that contains them carries their producer and license."""
    found: list[dict] = []
    root = (bom.get("metadata") or {}).get("component")
    if isinstance(root, dict):
        found.append(root)
    found.extend(item for item in bom.get("components") or [] if isinstance(item, dict))
    return found


def _share(components: list[dict], test) -> tuple[str, int]:
    count = sum(1 for component in components if test(component))
    if not components or count == 0:
        return "absent", count
    return ("present" if count == len(components) else "partial"), count


def _hashes(component: dict) -> list[dict]:
    return [h for h in component.get("hashes") or [] if isinstance(h, dict)]


def _tools(metadata: dict) -> list[dict]:
    tools = metadata.get("tools")
    if isinstance(tools, dict):
        return [t for t in (tools.get("components") or []) + (tools.get("services") or []) if isinstance(t, dict)]
    if isinstance(tools, list):
        return [t for t in tools if isinstance(t, dict)]
    return []


def _linked(bom: dict) -> set[str]:
    refs: set[str] = set()
    for entry in bom.get("dependencies") or []:
        if isinstance(entry, dict):
            refs.add(entry.get("ref"))
            refs.update(entry.get("dependsOn") or [])
            refs.update(entry.get("provides") or [])
    return refs


def check(bom: dict) -> dict[str, object]:
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
        raise ValueError("not a CycloneDX JSON document")
    metadata = bom.get("metadata") if isinstance(bom.get("metadata"), dict) else {}
    components = _components(bom)
    tools = _tools(metadata)
    linked = _linked(bom)
    rows: list[dict[str, object]] = []

    def per_component(name, where, test):
        status, count = _share(components, test)
        rows.append({"element": name, "status": status, "where": where,
                     "components_with_it": count, "components": len(components)})

    def document(name, where, present):
        rows.append({"element": name, "status": "present" if present else "absent", "where": where})

    per_component("Component Dependency Relationship", "dependencies[].ref / dependsOn / provides",
                  lambda c: c.get("bom-ref") in linked)
    per_component("Component Hash Algorithm", "components[].hashes[].alg",
                  lambda c: any(h.get("alg") for h in _hashes(c)))
    per_component("Component Hash Value", "components[].hashes[].content",
                  lambda c: any(h.get("content") for h in _hashes(c)))
    per_component("Component Identifiers", "components[]." + " / ".join(IDENTIFIER_KEYS),
                  lambda c: any(c.get(key) for key in IDENTIFIER_KEYS))
    per_component("Component License", "components[].licenses", lambda c: bool(c.get("licenses")))
    per_component("Component Name", "components[].name", lambda c: bool(c.get("name")))
    per_component("Component Producer", "components[]." + " / ".join(PRODUCER_KEYS),
                  lambda c: any(c.get(key) for key in PRODUCER_KEYS))
    per_component("Component Version", "components[].version", lambda c: bool(c.get("version")))
    document("SBOM Author", "metadata.authors / metadata.manufacturer",
             bool(metadata.get("authors") or metadata.get("manufacturer")))
    document("SBOM Author Signature", "signature (embedded)", bool(bom.get("signature")))
    document("SBOM Data Format Name", "bomFormat", bool(bom.get("bomFormat")))
    document("SBOM Data Format Version", "specVersion", bool(bom.get("specVersion")))
    document("SBOM Generation Context", "metadata.lifecycles", bool(metadata.get("lifecycles")))
    document("SBOM Timestamp", "metadata.timestamp", bool(metadata.get("timestamp")))
    document("SBOM Tool Name", "metadata.tools[].name", any(t.get("name") for t in tools))
    document("SBOM Tool Version", "metadata.tools[].version", any(t.get("version") for t in tools))
    document("SBOM Version", "version", bom.get("version") is not None)

    counts = {status: sum(1 for row in rows if row["status"] == status) for status in ("present", "partial", "absent")}
    return {"schema": SCHEMA, "reference": REFERENCE, "elements": rows, "counts": counts,
            "limits": ["Presence of a field is checked, not whether its value is correct.",
                       "Only the described component and top-level components are counted; nested parts are not.",
                       "A detached signature beside the document is not visible to this check."]}


def render(report: dict[str, object]) -> str:
    lines = [f"{report['reference']}", ""]
    for row in report["elements"]:
        extra = f" ({row['components_with_it']} of {row['components']} components)" if "components" in row else ""
        lines.append(f"  {row['status']:<8} {row['element']}{extra}  [{row['where']}]")
    counts = report["counts"]
    lines += ["", f"{counts['present']} present, {counts['partial']} partial, {counts['absent']} absent of 17"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("sbom", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        with args.sbom.open("rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("SBOM is larger than the 64 MiB limit")
        report = check(json.loads(raw))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True) if args.json else render(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
