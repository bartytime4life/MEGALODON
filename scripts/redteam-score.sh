#!/usr/bin/env bash
# Record what MEGALODON caught during a planned exercise and report detection coverage. Reaches nothing.
#   scripts/redteam-score.sh --catalog C.sqlite3 --exercise EXERCISE_ID --observed FINDINGS.json
set -euo pipefail

# Keep Linux-specific launch effects out of other OSes. On macOS or Windows run the driver directly:
#   python tools/redteam_exercise.py score --catalog C.sqlite3 --exercise ID --observed FINDINGS.json.
if [[ "$(/usr/bin/uname -s)" != Linux ]]; then
  echo 'MEGALODON: This wrapper is Linux-only; on macOS see docs/source-evaluation-setup.md. On any OS run the driver directly: python tools/redteam_exercise.py score (see docs/redteam.md).' >&2
  exit 2
fi
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$root"
exec python3 tools/redteam_exercise.py score "$@"
