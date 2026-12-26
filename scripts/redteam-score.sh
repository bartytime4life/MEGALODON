#!/usr/bin/env bash
# Record what MEGALODON caught during a planned exercise and report detection coverage. Reaches nothing.
#   scripts/redteam-score.sh --catalog C.sqlite3 --exercise EXERCISE_ID --observed FINDINGS.json
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$root"
exec python3 tools/redteam_exercise.py score "$@"
