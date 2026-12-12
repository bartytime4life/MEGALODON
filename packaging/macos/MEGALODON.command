#!/bin/bash
# Finder shortcut for an existing private MEGALODON-Mac core installation.
set -eu
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
unset BROWSER PYTHONHOME PYTHONPATH
[ "$#" -eq 0 ] && [ "$EUID" -ne 0 ] && [ "$(/usr/bin/uname -s)" = Darwin ] || exit 2
root="$HOME/MEGALODON-Mac"
for folder in "$root" "$root/.venv" "$root/.venv/bin" "$root/tools"; do
  if [ ! -d "$folder" ] || [ -L "$folder" ] || [ ! -O "$folder" ] ||
     (( (8#$(/usr/bin/stat -f %Lp "$folder") & 022) != 0 )); then
    echo "Stop. Check your private MEGALODON-Mac installation in your home folder." >&2
    exit 2
  fi
done
cd -P -- "$root"
[ "$PWD" = "$root" ] && [ -x .venv/bin/python ] || exit 2
# -c keeps Terminal attached for the dashboard sign-in prompt and Control-C.
exec .venv/bin/python -IB -c '
import json, runpy, subprocess, sys, tempfile
from pathlib import Path

DIALOG = """
set answer to display dialog "Start a fresh, read-only sample? Your browser will open when ready. Keep Terminal open for the temporary password." & return & return & "Choose Open Running only if your own MEGALODON Terminal already shows 127.0.0.1:8797." with title "MEGALODON" buttons {"Cancel", "Open Running", "Start Sample"} default button "Start Sample" cancel button "Cancel"
return button returned of answer
"""

def launch(root):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        return 2
    helper = root / "tools/macos_evaluation_open.py"
    if helper.is_symlink() or not helper.is_file() or helper.stat().st_uid != root.stat().st_uid or helper.stat().st_mode & 0o022:
        raise ValueError("Untrusted helper")
    core = runpy.run_path(str(helper))
    core["_require_environment"](root)
    choice = subprocess.run(["/usr/bin/osascript", "-e", DIALOG], capture_output=True, text=True)
    if choice.returncode:
        if "(-128)" in choice.stderr:
            return 0
        raise ValueError("Dialog unavailable")
    if choice.stdout.strip() == "Open Running":
        return subprocess.run(["/usr/bin/open", "http://127.0.0.1:8797/"]).returncode
    if choice.stdout.strip() != "Start Sample":
        return 2
    core["_require_environment"](root)
    sample, view = core["commands"](sys.executable)
    with tempfile.TemporaryDirectory(prefix="macos-evaluation-", dir=root) as temp:
        result = subprocess.run(sample, cwd=temp, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=60)
        if result.returncode or len(result.stdout) > 16384 or not core["_valid_sample"](json.loads(result.stdout)):
            print("Sample preparation failed. No dashboard started.")
            return 2
        print("Username: megalodon    •    Keep this window open. Press Control-C to stop.", flush=True)
        return subprocess.run(view + ["--open-browser"], cwd=temp).returncode

try:
    raise SystemExit(launch(Path.cwd()))
except KeyboardInterrupt:
    print("MEGALODON stopped.")
    raise SystemExit(130)
except (OSError, KeyError, ValueError, ImportError, subprocess.SubprocessError):
    print("Unable to launch. Check the private MEGALODON-Mac installation and Terminal access.")
    raise SystemExit(2)
'
