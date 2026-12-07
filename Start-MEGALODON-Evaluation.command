#!/bin/bash
# Open only from an independently reviewed private checkout.
set -eu
case "${1:-}" in
  --help|-h)
    printf '%s\n' 'MEGALODON Mac core evaluation setup (not a native release).' \
      'Double-click to prepare a private environment, or run with --check for prerequisites only.' \
      'Optional MEGALODON_PYTHON must name an absolute reviewed CPython 3.12 executable.'
    exit 0 ;;
  ''|--check) ;;
  *) echo 'Use --help or --check.' >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || { echo 'Only one option is accepted.' >&2; exit 2; }
[ "$(/usr/bin/uname -s)" = Darwin ] && [ "$EUID" -ne 0 ] || {
  echo 'Mac core evaluation requires macOS and an ordinary user.' >&2; exit 2;
}
cd -P -- "$(dirname -- "$0")"

compatible() {
  [ -x "$1" ] && "$1" -I -B -c 'import sys, sqlite3, venv, platform; assert sys.platform == "darwin" and sys.version_info[:2] == (3,12) and platform.machine() in {"arm64","x86_64"}' >/dev/null 2>&1
}
python_path=""
if [ -n "${MEGALODON_PYTHON:-}" ]; then
  case "$MEGALODON_PYTHON" in
    /*) ;;
    *) echo 'MEGALODON_PYTHON must be an absolute reviewed interpreter path.' >&2; exit 2 ;;
  esac
  compatible "$MEGALODON_PYTHON" || { echo 'The selected Python is not compatible with this evaluation.' >&2; exit 2; }
  python_path="$MEGALODON_PYTHON"
else
  # Finder/Terminal PATH need not include Homebrew or the Python.org framework.
  for candidate in \
    /Library/Frameworks/Python.framework/Versions/3.12/bin/python3.12 \
    /opt/homebrew/opt/python@3.12/bin/python3.12 \
    /usr/local/opt/python@3.12/bin/python3.12 \
    /opt/homebrew/bin/python3.12 /usr/local/bin/python3.12; do
    if compatible "$candidate"; then python_path="$candidate"; break; fi
  done
  if [ -z "$python_path" ]; then
    candidate="$(command -v python3.12 || true)"
    case "$candidate" in
      /*) if compatible "$candidate"; then python_path="$candidate"; fi ;;
    esac
  fi
fi
if [ -z "$python_path" ]; then
  echo 'CPython 3.12 with SQLite and venv was not found. Review docs/source-evaluation-setup.md.' >&2
  echo 'Official Python downloads: https://www.python.org/downloads/macos/' >&2
  exit 2
fi
echo 'MEGALODON macOS core evaluation — native desktop not accepted'
echo "Using reviewed-source setup with Python: $python_path"
exec "$python_path" -I -B tools/source_evaluation_setup.py "$@"
