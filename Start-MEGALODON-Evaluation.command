#!/bin/bash
# Open only from an independently reviewed private checkout.
set -eu
cd -- "$(dirname -- "$0")"
echo 'MEGALODON macOS core evaluation - native desktop not accepted'
# Finder-opened Terminal windows may not have Homebrew on PATH, so after the
# PATH choice try the fixed python.org and Homebrew locations (both prefixes).
python=''
for candidate in "$(command -v python3.12 || true)" \
    /Library/Frameworks/Python.framework/Versions/3.12/bin/python3.12 \
    /opt/homebrew/opt/python@3.12/bin/python3.12 \
    /usr/local/opt/python@3.12/bin/python3.12; do
  if [ -n "$candidate" ] && [ -f "$candidate" ] && [ -x "$candidate" ]; then
    python="$candidate"
    break
  fi
done
if [ -z "$python" ]; then
  echo 'Setup stopped: Python 3.12 was not found. Nothing was installed.' >&2
  echo 'Install CPython 3.12 for macOS (Homebrew python@3.12, or python.org),' >&2
  echo 'then open this file again. Guide: docs/source-evaluation-setup.md' >&2
  exit 2
fi
exec "$python" -I -B tools/source_evaluation_setup.py "$@"
