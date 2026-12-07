#!/usr/bin/env bash
# Invoke only the running HUD's fixed local defense API.
set -euo pipefail

# Keep Linux-specific launch, maintenance and tool effects out of other OSes.
if [[ "$(/usr/bin/uname -s)" != Linux ]]; then
  echo 'MEGALODON: This entry point is Linux-only. On macOS use the reviewed Mac core evaluation guide: docs/source-evaluation-setup.md.' >&2
  exit 2
fi
defense_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
defense_installed="${XDG_DATA_HOME:-$HOME/.local/share}/megalodon/current/venv/bin/python"
if [[ -x "$defense_installed" ]] && "$defense_installed" -I -c 'import megalodon.defense' >/dev/null 2>&1; then
  exec "$defense_installed" -I -m megalodon.defense "$@"
fi
cd -- "$defense_root"
exec "$defense_root/.venv312/bin/python" -m megalodon.defense "$@"
