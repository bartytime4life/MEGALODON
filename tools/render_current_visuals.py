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
SOURCE = "7ed6bfb1be996897e5a1474f01176310ec13f34c"
MANIFEST = "assets/docs/visual-provenance-20261208.json"
RENDERERS = (
    "tools/render_security_coverage.py", "tools/render_documentation_motion.py",
    "tools/render_signal_path.py", "tools/render_wiki_showcase.py",
)
INPUTS = (
    "docs/cybersecurity-coverage.tsv", "docs/benchmarks/efficient-recording-comparison.json",
    "tools/render_current_visuals.py", *RENDERERS,
)
REFRESHED = {
    "cybersecurity-coverage", "cybersecurity-coverage-mobile", "packet-review-workflow",
    "evidence-flow", "model-authority", "recovery-evidence", "signal-path",
    "evidence-architecture", "recording-result", "maintenance-lifecycle", "maintenance-lifecycle-mobile",
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def lifecycle():
    """Fixed instructions and moving emphasis only; no command is executed."""
    from PIL import Image, ImageDraw, ImageFont

    image = Image.new("RGB", (1200, 750), "#071923")
    draw = ImageDraw.Draw(image)
    fonts = Path("/usr/share/fonts/truetype/dejavu")

    def write(x, y, value, size=21, *, bold=False, color="#e9f5fa", max_width=1112):
        face = ImageFont.truetype(str(fonts / ("DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf")), size)
        if draw.textlength(value, font=face) > max_width:
            raise ValueError("Lifecycle label exceeds its panel")
        draw.text((x, y), value, font=face, fill=color)

    write(44, 35, "MEGALODON / DESKTOP LIFECYCLE", 18, bold=True, color="#75e4dc")
    write(44, 78, "Know what changes. Keep what matters.", 39, bold=True)
    write(44, 140, "Linux desktop controls and Windows/macOS core evaluation are distinct.", color="#abc0cc")
    boxes = [(44, 205, 585, 407), (615, 205, 1156, 407), (44, 435, 585, 637), (615, 435, 1156, 637)]
    content = [
        ("IDENTIFY / FIRST", "Which installation?", "Check manager and service identity.", "Keep settings and evidence together."),
        ("REVIEW / EXACT REVISION", "Choose reviewed bytes", "Use the full 40-character commit.", "Required checks and review come first."),
        ("UPDATE / EXPLICIT CONFIRMATION", "Stage, then verify", "Desktop or terminal confirmation.", "Check package, listener and saved config."),
        ("UNINSTALL / SEPARATE CHOICE", "Removal has its own prompt", "Standard removal keeps saved data.", "Review backups before choosing removal."),
    ]
    for (left, top, right, bottom), lines in zip(boxes, content, strict=True):
        draw.rounded_rectangle((left, top, right, bottom), radius=15, fill="#102c39", outline="#365363", width=2)
        write(left + 22, top + 18, lines[0], 16, bold=True, color="#75e4dc", max_width=497)
        write(left + 22, top + 53, lines[1], 26, bold=True, max_width=497)
        for offset, line in enumerate(lines[2:]):
            write(left + 22, top + 105 + offset * 34, line, 20, color="#abc0cc", max_width=497)
    write(44, 673, "EXPLANATORY DIAGRAM / NO INSTALL, SERVICE CHANGE OR DATA ACCESS", 17, bold=True, color="#abc0cc")
    write(44, 709, "Source 7ed6bfb1 / rendered 08 DEC 2026 / user confirmation remains separate", 17, color="#abc0cc")
    output = ROOT / "assets/docs"
    still = image.copy()
    for box in boxes:
        ImageDraw.Draw(still).rounded_rectangle(box, radius=15, outline="#75e4dc", width=3)
    still.save(output / "maintenance-lifecycle.png", optimize=True)
    frames = []
    for box in boxes:
        frame = image.copy()
        ImageDraw.Draw(frame).rounded_rectangle(box, radius=15, outline="#75e4dc", width=4)
        frames.append(frame)
    frames.append(still)
    frames[0].save(output / "maintenance-lifecycle.gif", save_all=True, append_images=frames[1:],
                   duration=[900, 900, 900, 900, 1200], optimize=True, disposal=1)

    mobile = Image.new("RGB", (600, 1050), "#071923")
    md = ImageDraw.Draw(mobile)
    face = ImageFont.truetype(str(fonts / "DejaVuSans.ttf"), 20)
    title = ImageFont.truetype(str(fonts / "DejaVuSans-Bold.ttf"), 27)
    md.text((24, 28), "MEGALODON / LIFECYCLE", font=title, fill="#75e4dc")
    md.text((24, 76), "Linux desktop / source 7ed6bfb1", font=face, fill="#abc0cc")
    for index, lines in enumerate(content):
        top = 130 + index * 200
        md.rounded_rectangle((24, top, 576, top + 180), radius=14, fill="#102c39", outline="#75e4dc", width=2)
        for number, line in enumerate(lines):
            md.text((42, top + 16 + number * 38), line, font=face,
                    fill="#75e4dc" if number == 0 else "#e9f5fa")
    md.text((24, 957), "Rendered 08 DEC 2026. No action performed.", font=face, fill="#abc0cc")
    md.text((24, 996), "Update and removal are separate choices.", font=face, fill="#abc0cc")
    mobile.save(output / "maintenance-lifecycle-mobile.png", optimize=True)


def classify(path):
    if path.stem == "recording-result":
        return "historical-benchmark-refresh"
    if path.stem in REFRESHED:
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
    assets = {}
    for directory in ("assets/docs", "assets/wiki"):
        for path in sorted((ROOT / directory).iterdir()):
            if path.suffix not in {".png", ".gif"}:
                continue
            assets[str(path.relative_to(ROOT))] = {
                "kind": classify(path), "disposition": "refreshed" if path.stem in REFRESHED else "retained",
                "bytes": path.stat().st_size, "sha256": digest(path), **image_metadata(path)}
    return {"schema": "megalodon-public-visuals-v1", "source_basis": SOURCE, "rendered_on": "2026-12-08",
            "coverage_assessed_on": "2026-12-06", "coverage_assessed_source": "819deb8e30d4cd7526e63b5be2de2990967d016a",
            "coverage_counts": dict(Counter(row["status"] for row in outcomes)),
            "benchmark_observed_on": "2026-10-01", "benchmark_rerun": False,
            "inputs": {name: digest(ROOT / name) for name in INPUTS}, "assets": assets,
            "limits": ["Source diagrams are not application screenshots or live telemetry.",
                       "Historical captures retain their original revisions and exact bytes.",
                       "Rendering does not rerun tests, benchmarks, model evaluation or installed acceptance.",
                       "Wiki publication remains the reviewed main-branch projection."]}


def validate(root=ROOT):
    data = json.loads((root / MANIFEST).read_text())
    for name, expected in data["inputs"].items():
        if digest(root / name) != expected:
            raise ValueError("Visual input changed: " + name)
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
        subprocess.run([sys.executable, str(ROOT / RENDERERS[0]), "--check"], check=True)
    else:
        for renderer in RENDERERS:
            subprocess.run([sys.executable, str(ROOT / renderer)], check=True)
        lifecycle()
        (ROOT / MANIFEST).write_text(json.dumps(build_manifest(), indent=2) + "\n")
    data = validate()
    print(json.dumps({"status": "DOCUMENTATION_VISUALS_OK", "assets": len(data["assets"]),
                      "refreshed": sum(a["disposition"] == "refreshed" for a in data["assets"].values()),
                      "source_basis": SOURCE, "scope": "documentation integrity only"}))


if __name__ == "__main__":
    main()
