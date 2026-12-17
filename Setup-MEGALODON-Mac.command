#!/bin/bash
# Build a Finder launcher beside this private checkout. No login items.
set -eu
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
unset BROWSER PYTHONHOME PYTHONPATH
[ "$EUID" -ne 0 ] && [ "$(/usr/bin/uname -s)" = Darwin ] && [ "$#" -eq 0 ] || exit 2
cd -P -- "$(dirname -- "$0")"
if [ -e MEGALODON.app ] || [ -L MEGALODON.app ]; then
  echo "MEGALODON.app already exists. Open the app you built here, or use a fresh checkout." >&2
  exit 2
fi
if [ ! -e .venv ] && [ ! -L .venv ]; then
  /bin/bash ./Start-MEGALODON-Evaluation.command
fi
if [ ! -x .venv/bin/python ] || [ -L .venv ]; then
  echo "This environment is incomplete. Keep it and use a fresh private checkout." >&2
  exit 2
fi
# Reject shared or linked directories before starting an existing interpreter.
for folder in . tools .venv .venv/bin; do
  if [ ! -d "$folder" ] || [ -L "$folder" ] || [ ! -O "$folder" ] ||
     (( 8#$(/usr/bin/stat -f '%Lp' "$folder") & 022 )); then
    echo "Use a private checkout and environment owned by you." >&2
    exit 2
  fi
done
version="$(/usr/bin/sw_vers -productVersion)"
if [ "${version%%.*}" -lt 15 ] || ! /usr/bin/xcode-select -p >/dev/null 2>&1; then
  echo "The Finder app requires macOS 15+ and Apple Command Line Tools. Opening Terminal mode."
  exec /bin/bash ./Open-MEGALODON-Evaluation.command
fi
echo "Preparing your local MEGALODON app…"
.venv/bin/python -IB tools/macos_build_launcher.py
exec /usr/bin/open "$PWD/MEGALODON.app"
