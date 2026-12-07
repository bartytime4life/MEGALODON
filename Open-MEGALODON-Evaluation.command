#!/bin/bash
# Explicitly open a fresh synthetic, signed-in read-only core evaluation.
set -eu
if [ "$#" -ne 0 ]; then echo 'No arguments are accepted.' >&2; exit 2; fi
[ "$(/usr/bin/uname -s)" = Darwin ] && [ "$EUID" -ne 0 ] || {
  echo 'Mac evaluation requires macOS and an ordinary user.' >&2; exit 2;
}
cd -P -- "$(dirname -- "$0")"
if [ ! -x .venv/bin/python ]; then
  echo 'Complete Start-MEGALODON-Evaluation.command first.' >&2
  exit 2
fi
exec .venv/bin/python -I -B tools/macos_evaluation_open.py
