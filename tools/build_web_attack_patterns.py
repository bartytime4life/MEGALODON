#!/usr/bin/env python3
"""Build megalodon/reference/web-attack-v1 from a pinned Cantic Maze rules file.

    python tools/build_web_attack_patterns.py CANTIC_MAZE_CHECKOUT

Cantic Maze (https://github.com/vzdr/cantic-maze, Apache-2.0) keeps what a trick in a request looks like in one data
file, ``rules.json``. This takes the parts an access log can be read with, unchanged, and leaves out the rest: what
is looked for in forms, headers, cookies and answers, and how often is too often. It reads local files only. Nothing
at run time fetches a newer one: a new version is a reviewed change to this repository.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys

OUT = Path(__file__).resolve().parents[1] / "megalodon" / "reference" / "web-attack-v1"
COMMIT = "b6e4d889c84b38127032b99cd16e9be1a2813a06"
VERSION = "0.13.0"
RULES_SHA256 = "a7b94e07db7f224e28a00ac75277acbfff7727476b2e56fa0f2eef91347d7498"
LICENSE_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
SIGNS = ("inText", "climbInPath", "climbInQuery", "lineInPath", "pollution", "plain", "freeText")
SENT = ("hook", "words", "inTexts", "narrow", "places")


def build(rules: bytes, license_text: bytes) -> dict[str, bytes]:
    """The files of the reference folder, by name."""
    if hashlib.sha256(rules).hexdigest() != RULES_SHA256 or hashlib.sha256(license_text).hexdigest() != LICENSE_SHA256:
        raise SystemExit("not the pinned Cantic Maze files: review the new ones, then change the pins here")
    source = json.loads(rules)
    patterns = {**{name: source["signs"][name] for name in SIGNS}, **{name: source["sent"][name] for name in SENT}}
    raw = (json.dumps(patterns, ensure_ascii=True, indent=1) + "\n").encode()
    manifest = {
        "schema": "megalodon-web-attack-patterns-v1",
        "name": "Cantic Maze request patterns",
        "version": VERSION,
        "rules_number": source["number"],
        "source_commit": COMMIT,
        "url": f"https://github.com/vzdr/cantic-maze/blob/{COMMIT}/rules.json",
        "license": "Apache-2.0",
        "attribution": "Copyright 2026 Cantic Ltd. Patterns selected from rules.json by MEGALODON; each is unchanged. "
                       "No affiliation with or endorsement by Cantic Ltd is implied.",
        "coverage": "What a request line can show. Patterns for forms, headers, cookies and answers are left out.",
        "upstream_sha256": RULES_SHA256,
        "file": "patterns.json", "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
        "license_file": "LICENSE.txt", "license_sha256": LICENSE_SHA256,
    }
    return {"patterns.json": raw, "manifest.json": (json.dumps(manifest, indent=1) + "\n").encode(),
            "LICENSE.txt": license_text}


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    checkout = Path(argv[0])
    files = build((checkout / "rules.json").read_bytes(), (checkout / "LICENSE").read_bytes())
    OUT.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (OUT / name).write_bytes(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
