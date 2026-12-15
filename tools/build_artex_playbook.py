"""Compress contracts/artex-playbook/v1/playbook.json into the package and pin it.

Usage: python tools/build_artex_playbook.py [--check]

The source stays readable in contracts/; the wheel carries only the gzip
member, which counts against the installed-size budget at its compressed size.
--check verifies that the bundled member decompresses to the canonical source
and that the module pin matches, without writing anything.
"""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "contracts/artex-playbook/v1/playbook.json"
TARGET = ROOT / "megalodon/reference/artex-v1/playbook.json.gz"
MODULE = ROOT / "megalodon/artex_findings.py"
_PIN = re.compile(r'PLAYBOOK_GZ_SHA256 = "[^"]*"')


def canonical() -> bytes:
    sys.path.insert(0, str(ROOT))
    from megalodon.artex_findings import validate_playbook

    book = validate_playbook(json.loads(SOURCE.read_text(encoding="utf-8")))
    return json.dumps(book, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def main(argv: list[str]) -> int:
    data = canonical()
    if argv == ["--check"]:
        raw = TARGET.read_bytes()
        pin = f'PLAYBOOK_GZ_SHA256 = "{hashlib.sha256(raw).hexdigest()}"'
        ok = gzip.decompress(raw) == data and pin in MODULE.read_text(encoding="utf-8")
        print("ok" if ok else "stale: run python tools/build_artex_playbook.py")
        return 0 if ok else 1
    raw = gzip.compress(data, compresslevel=9, mtime=0)
    TARGET.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    MODULE.write_text(_PIN.sub(f'PLAYBOOK_GZ_SHA256 = "{digest}"', MODULE.read_text(encoding="utf-8")),
                      encoding="utf-8")
    print(f"{TARGET.relative_to(ROOT)} {len(raw)} bytes sha256 {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
