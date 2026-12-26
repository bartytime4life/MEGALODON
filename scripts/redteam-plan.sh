#!/usr/bin/env bash
# Plan a MEGALODON red-team detection exercise against your already-declared lab and print the owner runbook.
# This sends no packet. Running the printed `lab_runner execute` on each lab host stays your own, per-host step.
#   scripts/redteam-plan.sh --catalog C.sqlite3 --lab LAB.json
set -euo pipefail

# Keep Linux-specific launch effects out of other OSes. On macOS or Windows run the driver directly:
#   python tools/redteam_exercise.py plan --catalog C.sqlite3 --lab LAB.json   (see docs/redteam.md).
if [[ "$(/usr/bin/uname -s)" != Linux ]]; then
  echo 'MEGALODON: This wrapper is Linux-only; on macOS see docs/source-evaluation-setup.md. On any OS run the driver directly: python tools/redteam_exercise.py plan (see docs/redteam.md).' >&2
  exit 2
fi
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$root"
exec python3 tools/redteam_exercise.py plan "$@"
