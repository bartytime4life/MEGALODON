"""Terminal-only Ubuntu inventory and separately confirmed local Ollama refresh."""

import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import sys
import time

from . import execution_boundary, local_install, ubuntu_update

_TOOLS = ("git", "python3", "sqlite3", "wireshark", "tshark", "zeek", "suricata", "clamscan",
          "freshclam", "lynis", "aide", "osqueryi", "nft", "nmap", "docker", "ollama")
_MODELS = ("qwen3:8b", "qwen3.8:latest", "qwen3-embedding:0.6b")
_OLLAMA = ("/usr/local/bin/ollama", "/usr/bin/ollama")
_PATH = "/usr/local/bin:/usr/bin:/usr/sbin:/opt/zeek/bin:/opt/osquery/bin"
_GPU = ("/usr/bin/nvidia-smi", "--query-gpu=name,memory.used,memory.free,temperature.gpu", "--format=csv")
_DISK = ("/usr/bin/df", "-hT", "-x", "tmpfs", "-x", "devtmpfs")


def _read(process):
    """Bound both elapsed time and bytes before rendering any CLI output."""
    data = bytearray()
    deadline = time.monotonic() + 15
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                return None
            chunk = os.read(process.stdout.fileno(), 4096)
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > 65536:
                return None
    if process.wait(timeout=max(0, deadline - time.monotonic())):
        return None
    return data.decode("ascii", errors="replace")


def _run(argv):
    execution_boundary.require_effects_allowed()
    pull = len(argv) == 3 and argv[0] in _OLLAMA and argv[1] == "pull" and argv[2] in _MODELS
    query = len(argv) == 2 and argv[0] in _OLLAMA and argv[1] in ("--version", "list", "ps")
    if not pull and not query and argv not in (_DISK, _GPU):
        raise local_install.InstallError("unsupported Ubuntu check")
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "OLLAMA_HOST": "127.0.0.1:11434"}
    try:
        with subprocess.Popen(argv, cwd="/", env=env, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL if pull else subprocess.PIPE) as process:
            try:
                if pull:
                    return "" if process.wait(timeout=3600) == 0 else None
                return _read(process)
            finally:
                if process.poll() is None:
                    process.kill()
    except (OSError, subprocess.SubprocessError):
        return None


def _show(label, argv):
    print(f"\n{label}", flush=True)
    output = _run(argv)
    if output is None or not output.strip():
        print("Unavailable")
        return ""
    print(re.sub(r"[^ -~\n\t]", "?", output.rstrip()))
    return output


def _installed(output):
    if re.search(r"[^ -~\n\t]", output):
        return ()
    rows = output.splitlines()
    if not rows or rows[0].split()[:2] != ["NAME", "ID"]:
        return ()
    names = {fields[0] for row in rows[1:] if len(fields := row.split()) >= 3
             and re.fullmatch("[0-9a-f]{12}", fields[1])}
    return tuple(tag for tag in _MODELS if tag in names)


def verify_and_offer_models() -> bool:
    """Report optional checks. Only an unverified requested refresh returns False."""
    execution_boundary.require_effects_allowed()
    local_install._require_supported_user()
    if (not ubuntu_update.is_ubuntu() or not sys.stdin.isatty() or not sys.stdout.isatty()
            or os.getuid() != os.geteuid() or not os.isatty(2)):
        raise local_install.InstallError("open Ubuntu verification in an interactive local terminal")

    tools = {name: shutil.which(name, path=_PATH) for name in _TOOLS}
    print("\nCompanion tools · executable presence only")
    for found, label in ((True, "Found"), (False, "Not found in standard locations")):
        print(label, "·", ", ".join(name for name, path in tools.items() if bool(path) == found) or "none")
    _show("Disk space", _DISK)
    _show("NVIDIA GPU", _GPU)
    print("Ubuntu reboot request ·", "pending" if Path("/var/run/reboot-required").exists() else "no marker found")

    ollama = tools["ollama"]
    if ollama not in _OLLAMA:
        print("Local Ollama checks unavailable. Model refresh skipped.")
        return True
    print("For non-APT Ollama updates, review https://docs.ollama.com/linux separately.")
    _show("Ollama version", (ollama, "--version"))
    models = _installed(_show("Installed models", (ollama, "list")))
    _show("Loaded models", (ollama, "ps"))
    if not models:
        print("No eligible installed tags verified. Model refresh skipped.")
        return True

    print("\nOptional Qwen refresh ·", ", ".join(models))
    print("Downloads can replace several GB of model weights. Requalify changed models before use.")
    if input("Refresh these models now? [y/N] ").strip().lower() != "y":
        print("Model refresh skipped.")
        return True
    for tag in models:
        if tag not in _installed(_run((ollama, "list")) or ""):
            print(f"Could not reconfirm {tag} locally. Remaining downloads stopped.")
            return False
        print(f"Refreshing {tag}…", flush=True)
        if _run((ollama, "pull", tag)) is None:
            print(f"Refresh unconfirmed for {tag}. Remaining downloads stopped.")
            return False
    after = _installed(_show("Installed models after refresh", (ollama, "list")))
    if not all(tag in after for tag in models):
        print("Could not verify all requested tags after refresh.")
        return False
    print("Ollama pulls completed and requested tags are listed.")
    return True
