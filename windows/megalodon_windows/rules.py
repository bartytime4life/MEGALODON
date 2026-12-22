"""Validate the local ET Open snapshot with the pinned Suricata engine."""
from datetime import datetime, timezone
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.request import urlopen
from zipfile import ZipFile

from .inspection import ROOT, ENGINE, check_engine, command, digest, regular, require_effects_allowed

URL = "https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.zip"
NAMES = {"botcc", "compromised", "drop", "threatview_CS_c2"}
NAMES.update("emerging-" + n for n in (
    "malware", "phishing", "coinminer", "exploit", "exploit_kit", "dns", "current_events",
    "attack_response", "worm", "web_client", "remote_access", "ta_abused_services",
    "dos", "ja3", "scan", "ftp", "smtp", "imap", "pop3", "netbios", "rpc", "shellcode"))


def select_rules(content, path):
    # Only active, single-line alert signatures from the selected categories.
    total = 0
    with ZipFile(BytesIO(content)) as z, path.open("wb") as out:
        for name in sorted(NAMES):
            entry = z.getinfo(f"rules/{name}.rules")
            if entry.file_size > 32 * 1024 * 1024:
                raise ValueError("Oversize rule file")
            for line in z.read(entry).splitlines():
                if not line.startswith(b"alert "):
                    continue
                # The signed Windows build omits libmagic.
                if re.search(rb"[;(]\s*(?:file\.magic|filemagic|lua|luajit|filestore|bypass|replace|tag|dataset|datarep)\s*[:;]", line, re.I):
                    continue
                if len(line) > 65536 or not line.rstrip().endswith(b")"):
                    raise ValueError("Unexpected rule format")
                out.write(line + b"\n")
                total += 1
    if total < 1000:
        raise ValueError("Insufficient active rules")
    return total


def prepare(refresh=False):
    require_effects_allowed()
    check_engine()
    package = ROOT / "emerging.rules.zip"
    if not ROOT.is_dir() or ROOT.is_symlink() or ROOT.is_junction():
        raise ValueError("Private inspection folder required")
    if refresh:
        with urlopen(URL, timeout=45) as stream:
            if not stream.url.startswith("https://"):
                raise ValueError("HTTPS required")
            content = stream.read(16 * 1024 * 1024 + 1)
    else:
        if not regular(package):
            raise ValueError("Rule package missing")
        content = package.read_bytes()
    if len(content) > 16 * 1024 * 1024:
        raise ValueError("Oversize rules package")
    with tempfile.TemporaryDirectory(dir=ROOT, prefix="validation-") as tmp:
        folder = Path(tmp)
        rules = folder / "active.rules"
        count = select_rules(content, rules)
        args = command(folder, rules, ["192.0.2.10", "2001:db8::1"]) + ["-T"]
        test = subprocess.run(args, cwd=ENGINE.parent, capture_output=True, timeout=200,
                              creationflags=subprocess.CREATE_NO_WINDOW)
        if test.returncode:
            errors = (test.stdout + test.stderr).decode(errors="replace").splitlines()
            for line in errors[:8]:
                print(line[:210])
            raise RuntimeError(f"Suricata configuration check failed ({test.returncode})")
        meta = dict(sha256=digest(rules), rules=count, source=URL, checked=datetime.now(timezone.utc).isoformat())
        (folder / "rules.json").write_text(json.dumps(meta), encoding="ascii")
        if refresh:
            (folder / "emerging.rules.zip").write_bytes(content)
            os.replace(folder / "emerging.rules.zip", package)
        os.replace(rules, ROOT / "active.rules")
        os.replace(folder / "rules.json", ROOT / "rules.json")
        print(f"Suricata configuration passed with {count:,} selected ET Open alert rules.")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--refresh", action="store_true")
    prepare(parser.parse_args().refresh)
