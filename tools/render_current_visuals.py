"""Render and verify the dated public visual set; no application or host imports.

Requires Pillow and local DejaVu fonts. Original browser captures stay unchanged.
This is documentation tooling, not an application screenshot or benchmark runner.
"""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "c430a545d643f5200def2ae86b3c301e20ebe116"
MANIFEST = "assets/docs/visual-provenance-20261229.json"
# The December 22 captures left the tree on December 29 to make room. Their records stay in
# PREVIOUS, and their exact bytes stay in Git at ARCHIVED_IN.
PREVIOUS = "assets/docs/visual-provenance-20261227-storage.json"
ARCHIVED_IN = "e25f95d4a194dfec7a2a0bf4b2381c790e51b34c"
REENCODED = {"workspace-reel.gif", "finding-walkthrough.gif"}
RENDERERS = (
    "tools/render_security_coverage.py", "tools/render_documentation_motion.py",
    "tools/render_field_guide.py", "tools/render_signal_path.py",
    "tools/render_wiki_showcase.py", "tools/render_project_evolution.py", "tools/render_guardian_request.py",
)
INPUTS = (
    "docs/cybersecurity-coverage.tsv", "docs/benchmarks/efficient-recording-comparison.json",
    "tools/render_current_visuals.py", "tools/capture_workspace.py", "docs/project-evolution.tsv", *RENDERERS,
)
# Interface captures from tools/capture_workspace.py, with their own source and date.
# Retaken at UPDATE_SOURCE for comparison: the same layout, so these bytes stay.
CAPTURE_SOURCE = "82c7c3579faecbb430df25a0cf163880384da08a"
CAPTURES = {"workspace-hud-desktop", "workspace-hud-mobile", "workspace-findings",
            "workspace-reports", "workspace-intel"}
# Added or redrawn in this edition, with their own source.
UPDATE_SOURCE = "0a23b800bffc484f646acb30cefed652ba1e1716"
# The timeline pair was redrawn December 29 from a longer ledger.
TIMELINE_SOURCE = "e25f95d4a194dfec7a2a0bf4b2381c790e51b34c"
REFRESHED = {"project-evolution", "project-evolution-mobile", "guardian-request", "guardian-request-mobile"}
# Redrawn December 27, 2026 for the 32-rule catalog. The rest of the edition is unchanged.
# The coverage pair was redrawn December 29, after the owner approved two status changes.
UPDATED = {"evidence-flow", "signal-path", "cybersecurity-coverage", "cybersecurity-coverage-mobile"}
# Drawn on December 21, except the guardian pair. The same renderers still reproduce these exact bytes.
DIAGRAMS = {
    "cybersecurity-coverage", "cybersecurity-coverage-mobile", "packet-review-workflow",
    "evidence-flow", "model-authority", "recovery-evidence", "signal-path",
    "evidence-architecture", "recording-result", "maintenance-lifecycle", "maintenance-lifecycle-mobile",
    "guardian-request", "guardian-request-mobile",
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def lifecycle():
    """Fixed instructions and moving emphasis only; no command is executed."""
    from PIL import Image, ImageDraw, ImageFont

    from render_field_guide import plate
    image = plate((1200, 750))
    draw = ImageDraw.Draw(image)
    fonts = Path("/usr/share/fonts/truetype/dejavu")

    def write(x, y, value, size=21, *, bold=False, color="#f0f8ff", max_width=1112):
        face = ImageFont.truetype(str(fonts / ("DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf")), size)
        if draw.textlength(value, font=face) > max_width:
            raise ValueError("Lifecycle label exceeds its panel")
        draw.text((x, y), value, font=face, fill=color)

    write(44, 35, "MEGALODON / DESKTOP LIFECYCLE", 18, bold=True, color="#5bf5dc")
    write(44, 78, "Install, update or remove MEGALODON", 39, bold=True)
    write(44, 140, "Linux installs the desktop. Mac and Windows launch a guided core evaluation.", color="#c6dfea")
    boxes = [(44, 205, 585, 407), (615, 205, 1156, 407), (44, 435, 585, 637), (615, 435, 1156, 637)]
    content = [
        ("01   /   GET THE SOURCE", "Choose your platform", "Use the command for your platform.", "Keep the new private source folder."),
        ("02   /   CHECK THE REVISION", "Verify the commit ID", "Match all 40 characters of the commit ID.", "Stop if they differ."),
        ("03   /   LINUX DESKTOP", "Install or update?", "First install runs inside the checkout.", "Updates use the desktop menu prompt."),
        ("04   /   SEPARATE DECISION", "Remove the desktop", "Verify backups before you confirm.", "Standard removal keeps saved data."),
    ]
    colors = ("#5bf5dc", "#68bfff", "#5bf5dc", "#ffcb80")
    for (left, top, right, bottom), lines, color in zip(boxes, content, colors, strict=True):
        draw.rounded_rectangle((left, top, right, bottom), radius=15, fill="#0c2a3d", outline="#346076", width=2)
        write(left + 22, top + 18, lines[0], 16, bold=True, color=color, max_width=497)
        write(left + 22, top + 53, lines[1], 26, bold=True, max_width=497)
        for offset, line in enumerate(lines[2:]):
            write(left + 22, top + 105 + offset * 34, line, 20, color="#c6dfea", max_width=497)
    write(44, 673, "GUIDE ONLY     /     NO INSTALLATION OR SERVICE CHANGE", 17, bold=True, color="#c6dfea")
    write(44, 709, "Source c430a545 / rendered 21 DEC 2026 / user confirmation remains separate", 17, color="#c6dfea")
    output = ROOT / "assets/docs"
    still = image.copy()
    for box, color in zip(boxes, colors, strict=True):
        ImageDraw.Draw(still).rounded_rectangle(box, radius=15, outline=color, width=3)
    still.save(output / "maintenance-lifecycle.png", optimize=True)
    frames = []
    for box, color in zip(boxes, colors, strict=True):
        frame = image.copy()
        ImageDraw.Draw(frame).rounded_rectangle(box, radius=15, outline=color, width=4)
        frames.append(frame)
    frames.append(still)
    frames[0].save(output / "maintenance-lifecycle.gif", save_all=True, append_images=frames[1:],
                   duration=[900, 900, 900, 900, 1200], optimize=True, disposal=1)

    mobile = Image.new("RGB", (600, 1050), "#031321")
    md = ImageDraw.Draw(mobile)
    face = ImageFont.truetype(str(fonts / "DejaVuSans.ttf"), 20)
    title = ImageFont.truetype(str(fonts / "DejaVuSans-Bold.ttf"), 27)
    md.text((24, 28), "MEGALODON / LIFECYCLE", font=title, fill="#5bf5dc")
    md.text((24, 76), "GitHub → Linux desktop   /   c430a545", font=face, fill="#c6dfea")
    for index, lines in enumerate(content):
        top = 130 + index * 200
        md.rounded_rectangle((24, top, 576, top + 180), radius=14, fill="#0c2a3d", outline=colors[index], width=2)
        for number, line in enumerate(lines):
            md.text((42, top + 16 + number * 38), line, font=title if number == 1 else face,
                    fill=colors[index] if number == 0 else "#f0f8ff")
    md.text((24, 957), "Rendered 21 DEC 2026. No action performed.", font=face, fill="#c6dfea")
    md.text((24, 996), "Update and removal are separate choices.", font=face, fill="#c6dfea")
    mobile.save(output / "maintenance-lifecycle-mobile.png", optimize=True)


def classify(path):
    if path.stem in {"project-evolution", "project-evolution-mobile"}:
        return "repository-history"
    if path.stem == "field-guide-cover":
        return "editorial-identity"
    if path.stem == "recording-result":
        return "historical-benchmark-refresh"
    if path.stem in CAPTURES:
        return "synthetic-interface-capture"
    if path.stem in DIAGRAMS:
        return "source-animation" if path.suffix == ".gif" else "source-diagram"
    if path.stem.startswith(("finding-inspector", "investigation-timeline")):
        return "historical-synthetic-capture"
    if path.stem in {"finding-walkthrough", "workspace-reel"}:
        return "historical-capture-annotation"
    return "editorial-identity"


def image_metadata(path):
    """Read PNG/GIF metadata without adding Pillow to application/test inputs."""
    raw = path.read_bytes()
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        width, height = struct.unpack_from(">II", raw, 16)
        return {"width": width, "height": height, "frames": 1}
    if raw[:6] not in (b"GIF87a", b"GIF89a"):
        raise ValueError("Unsupported documentation image")
    width, height = struct.unpack_from("<HH", raw, 6)
    position = 13 + (3 * 2 ** ((raw[10] & 7) + 1) if raw[10] & 128 else 0)
    frames, duration, delay, loops = 0, 0, 0, None

    def blocks(offset):
        chunks = []
        while raw[offset]:
            size = raw[offset]
            chunks.append(raw[offset + 1:offset + 1 + size])
            offset += size + 1
        return offset + 1, b"".join(chunks)

    while position < len(raw):
        tag = raw[position]
        position += 1
        if tag == 0x3B:
            break
        if tag == 0x21:
            label = raw[position]
            position += 1
            position, payload = blocks(position)
            if label == 0xF9:
                delay = struct.unpack_from("<H", payload, 1)[0] * 10
            elif label == 0xFF and payload[:11] in (b"NETSCAPE2.0", b"ANIMEXTS1.0"):
                loops = struct.unpack_from("<H", payload, 12)[0]
        elif tag == 0x2C:
            packed = raw[position + 8]
            position += 9 + (3 * 2 ** ((packed & 7) + 1) if packed & 128 else 0)
            position, _ = blocks(position + 1)
            frames += 1
            duration += delay
            delay = 0
        else:
            raise ValueError("Malformed documentation GIF")
    return {"width": width, "height": height, "frames": frames, "loop_extension": loops,
            "total_play_ms": duration * (1 if loops is None else loops + 1)}


def build_manifest():
    with (ROOT / "docs/cybersecurity-coverage.tsv").open(newline="") as stream:
        outcomes = list(csv.DictReader(stream, delimiter="\t"))
    previous = json.loads((ROOT / PREVIOUS).read_text())["assets"]
    archived = {name: {**record, "disposition": "archived", "held_by_commit": ARCHIVED_IN,
                       "newer_view": f"assets/docs/fieldbook/{Path(name).stem}.jpg"}
                for name, record in previous.items() if Path(name).stem in CAPTURES}
    assets = {}
    for directory in ("assets/docs", "assets/wiki"):
        for path in sorted((ROOT / directory).iterdir()):
            if path.suffix not in {".png", ".gif"}:
                continue
            assets[str(path.relative_to(ROOT))] = {
                "kind": classify(path), "disposition": "refreshed" if path.stem in REFRESHED else
                "reencoded" if path.name in REENCODED else "updated" if path.stem in UPDATED else "retained",
                "bytes": path.stat().st_size, "sha256": digest(path), **image_metadata(path)}
    return {"schema": "megalodon-public-visuals-v1", "source_basis": SOURCE, "update_source": UPDATE_SOURCE, "timeline_source": TIMELINE_SOURCE, "timeline_rendered_on": "2026-12-29", "rendered_on": "2026-12-22", "rule_count_updated_on": "2026-12-27",
            "storage_source": "f7b85ae889d6c0725bc27a8a610f01c4a62eb778",
            "interface_captured_on": "2026-12-22", "interface_source": CAPTURE_SOURCE,
            "coverage_assessed_on": "2026-12-29", "coverage_assessed_source": "3cf3ba68a061ec0074ac45e69cd19c3634d6d1bc",
            "coverage_rows_assessed": ["ID-06", "RC-04"],
            "coverage_other_rows_assessed_on": "2026-12-17", "coverage_other_rows_source": "4f368b5e55eac02da049a1a2930e9e554f62beb7",
            "coverage_counts": dict(Counter(row["status"] for row in outcomes)),
            "benchmark_observed_on": "2026-10-01", "benchmark_rerun": False,
            "inputs": {name: digest(ROOT / name) for name in INPUTS}, "assets": assets, "archived": archived,
            "archived_on": "2026-12-29",
            "limits": ["Interface captures show synthetic records and a supplied connection map, not live telemetry.",
                       "Source diagrams are not application screenshots or live telemetry.",
                       "Historical captures retain their original revisions and exact bytes.",
                       "Rendering does not rerun tests, benchmarks, model evaluation or installed acceptance.",
                       "Wiki publication remains the reviewed main-branch projection."]}


def validate(root=ROOT):
    data = json.loads((root / MANIFEST).read_text())
    for name, expected in data["inputs"].items():
        if digest(root / name) != expected:
            raise ValueError("Visual input changed: " + name)
    for name, record in data["archived"].items():
        if (root / name).exists() or not (root / record["newer_view"]).is_file():
            raise ValueError("Archived image is back, or its newer view is missing: " + name)
    for name, record in data["assets"].items():
        path = root / name
        if digest(path) != record["sha256"] or path.stat().st_size != record["bytes"]:
            raise ValueError("Visual bytes changed: " + name)
        observed = image_metadata(path)
        if any(observed[key] != record[key] for key in observed):
            raise ValueError("Visual metadata changed: " + name)
        if path.suffix == ".gif" and (observed["loop_extension"] == 0 or observed["total_play_ms"] > 5000):
            raise ValueError("Documentation animation is not finite: " + name)
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        for renderer in ("render_security_coverage.py", "render_project_evolution.py"):
            subprocess.run([sys.executable, str(ROOT / "tools" / renderer), "--check"], check=True)
    else:
        for renderer in RENDERERS:
            if renderer == "tools/render_field_guide.py":
                continue  # Shared chart primitives. The cover is supplied separately.
            subprocess.run([sys.executable, str(ROOT / renderer)], check=True)
        lifecycle()
        (ROOT / MANIFEST).write_text(json.dumps(build_manifest(), indent=2) + "\n")
    data = validate()
    print(json.dumps({"status": "DOCUMENTATION_VISUALS_OK", "assets": len(data["assets"]),
                      "refreshed": sum(a["disposition"] == "refreshed" for a in data["assets"].values()),
                      "source_basis": SOURCE, "scope": "documentation integrity only"}))


if __name__ == "__main__":
    main()
