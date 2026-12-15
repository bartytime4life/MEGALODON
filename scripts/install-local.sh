#!/usr/bin/env bash
# Install the reviewed checkout as a user-scoped Linux desktop application.
set -euo pipefail

# Keep Linux-specific launch, maintenance and tool effects out of other OSes.
if [[ "$(/usr/bin/uname -s)" != Linux ]]; then
  echo 'MEGALODON: This entry point is Linux-only. On macOS use the reviewed Mac core evaluation guide: docs/source-evaluation-setup.md.' >&2
  exit 2
fi

checkout_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd -- "$checkout_dir"

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  cat <<'HELP'
Usage: ./scripts/install-local.sh [install | status [--json] | repair | uninstall | password {set|status|clear}]

  install     Build a private application environment and add MEGALODON to the
              current user's application menu. This is the default action.
  status      Check the installed release, launchers, settings, and desktop icon.
  repair      Restore missing managed launchers; preserve data and settings.
  uninstall   Direct recovery removal; preserve data and settings. Prefer the
              installed manager's confirmed maintenance uninstall prompt.
  password    Set or clear a reusable password for optional --require-sign-in
              launches, or check whether one is configured.

Installation is Linux-only and refuses root/sudo. It may download Python build
requirements and the IP-location database reader while installing this checkout. It does not install
optional tools, start sensors, create telemetry, or enable automatic startup.
Use ./scripts/hud-autostart.sh enable after installation for user login startup.
Set MEGALODON_PYTHON to one absolute Python 3.11+ interpreter path if needed.
Installation requires venv and ensurepip. Check the intended Python first:
  python3 -IB tools/megalodon_tester.py --preflight

For an already installed desktop, check the installed manager from any folder:
  "$HOME/.local/bin/megalodon-manage" --help
  "$HOME/.local/bin/megalodon-manage" status
If its help includes maintenance, choose one installed desktop prompt:
  "$HOME/.local/bin/megalodon-manage" maintenance update
  "$HOME/.local/bin/megalodon-manage" maintenance uninstall
This checkout wrapper does not run those prompts.
Older manager without maintenance? See docs/updating.md for the reviewed-source
bootstrap workflow. Installing this checkout does not fetch a GitHub update.
HELP
  exit 0
fi

if [[ "${1:-}" == "maintenance" ]]; then
  echo 'Use the installed manager: "$HOME/.local/bin/megalodon-manage" maintenance update (or maintenance uninstall).' >&2
  echo 'Check its --help first. Older managers require the reviewed-source bootstrap in docs/updating.md.' >&2
  exit 2
fi

compatible_python() {
  "$1" -I -c 'import sys; assert sys.version_info >= (3, 11); import sqlite3, tomllib, venv' >/dev/null 2>&1
}

local_python=""
if [[ -n "${MEGALODON_PYTHON:-}" ]]; then
  if [[ "$MEGALODON_PYTHON" == /* ]] && compatible_python "$MEGALODON_PYTHON"; then
    local_python="$MEGALODON_PYTHON"
  else
    echo 'MEGALODON_PYTHON must be an absolute path to Python 3.11 or newer with SQLite, TOML and venv support.' >&2
    exit 2
  fi
else
  for candidate in "$checkout_dir/.venv312/bin/python" "$checkout_dir/.venv/bin/python" python3 python3.13 python3.12 python3.11; do
    if compatible_python "$candidate"; then
      local_python="$candidate"
      break
    fi
  done
fi

if [[ -z "$local_python" ]]; then
  echo 'Python 3.11 or newer with SQLite, TOML and venv support is required.' >&2
  echo 'See docs/local-pc-setup.md for supported installation choices.' >&2
  exit 2
fi

if (( $# == 0 )); then
  set -- install
fi

case "$1" in
  install)
    if (( $# != 1 )); then
      echo 'install accepts no additional arguments.' >&2
      exit 2
    fi
    exec "$local_python" -E -s -m megalodon.local_install install --source "$checkout_dir"
    ;;
  status|repair|uninstall|password)
    exec "$local_python" -E -s -m megalodon.local_install "$@"
    ;;
  *)
    echo 'Choose install, status, repair, uninstall, or password. Use --help for details.' >&2
    exit 2
    ;;
esac
