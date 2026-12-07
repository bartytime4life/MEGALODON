#!/bin/bash
# Open only from an independently reviewed private checkout.
set -eu
case "${1:-}" in
  --help|-h)
    printf '%s\n' 'MEGALODON Mac core evaluation setup (not a native release).' \
      'Double-click to prepare a private environment, or run with --check for prerequisites only.' \
      'Uses CPython 3.15, 3.14, 3.13, 3.12 or 3.11 for macOS (python.org or Homebrew).' \
      'Optional MEGALODON_PYTHON must name an absolute reviewed CPython 3.15, 3.14, 3.13, 3.12 or 3.11 executable.'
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
  [ -x "$1" ] && "$1" -I -B -c 'import sys, sqlite3, venv, platform; assert sys.platform == "darwin" and sys.version_info[:2] in {(3,11),(3,12),(3,13),(3,14),(3,15)} and platform.machine() in {"arm64","x86_64"}' >/dev/null 2>&1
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
  # Prefer the newest: 3.15 and 3.14 still have python.org installers; 3.13, 3.12 and 3.11 remain qualified.
  for candidate in \
    /Library/Frameworks/Python.framework/Versions/3.15/bin/python3.15 \
    /opt/homebrew/opt/python@3.15/bin/python3.15 \
    /usr/local/opt/python@3.15/bin/python3.15 \
    /opt/homebrew/bin/python3.15 /usr/local/bin/python3.15 \
    /Library/Frameworks/Python.framework/Versions/3.14/bin/python3.14 \
    /opt/homebrew/opt/python@3.14/bin/python3.14 \
    /usr/local/opt/python@3.14/bin/python3.14 \
    /opt/homebrew/bin/python3.14 /usr/local/bin/python3.14 \
    /Library/Frameworks/Python.framework/Versions/3.13/bin/python3.13 \
    /opt/homebrew/opt/python@3.13/bin/python3.13 \
    /usr/local/opt/python@3.13/bin/python3.13 \
    /opt/homebrew/bin/python3.13 /usr/local/bin/python3.13 \
    /Library/Frameworks/Python.framework/Versions/3.12/bin/python3.12 \
    /opt/homebrew/opt/python@3.12/bin/python3.12 \
    /usr/local/opt/python@3.12/bin/python3.12 \
    /opt/homebrew/bin/python3.12 /usr/local/bin/python3.12 \
    /Library/Frameworks/Python.framework/Versions/3.11/bin/python3.11 \
    /opt/homebrew/opt/python@3.11/bin/python3.11 \
    /usr/local/opt/python@3.11/bin/python3.11 \
    /opt/homebrew/bin/python3.11 /usr/local/bin/python3.11; do
    if compatible "$candidate"; then python_path="$candidate"; break; fi
  done
  for name in python3.15 python3.14 python3.13 python3.12 python3.11; do
    [ -z "$python_path" ] || break
    candidate="$(command -v "$name" || true)"
    case "$candidate" in
      /*) if compatible "$candidate"; then python_path="$candidate"; fi ;;
    esac
  done
fi
if [ -z "$python_path" ]; then
  echo 'CPython 3.15, 3.14, 3.13, 3.12 or 3.11 with SQLite and venv was not found. Review docs/source-evaluation-setup.md.' >&2
  echo 'Official Python downloads: https://www.python.org/downloads/macos/' >&2
  exit 2
fi
echo 'MEGALODON macOS core evaluation — native desktop not accepted'
echo "Using reviewed-source setup with Python: $python_path"
exec "$python_path" -I -B tools/source_evaluation_setup.py "$@"
