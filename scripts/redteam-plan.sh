#!/usr/bin/env bash
# Plan a MEGALODON red-team detection exercise against your already-declared lab and print the owner runbook.
# This sends no packet. Running the printed `lab_runner execute` on each lab host stays your own, per-host step.
#   scripts/redteam-plan.sh --catalog C.sqlite3 --lab LAB.json
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$root"
exec python3 tools/redteam_exercise.py plan "$@"
