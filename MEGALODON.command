#!/bin/bash
# Finder entry point for this checkout only. The packaged launcher owns consent.
set -eu
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
unset CDPATH BROWSER PYTHONHOME PYTHONPATH
[ "$#" -eq 0 ] && [ "$EUID" -ne 0 ] && [ "$UID" = "$EUID" ] &&
  [ "$(/usr/bin/uname -s)" = Darwin ] && [ -t 0 ] && [ -t 1 ] || exit 2

cd -P -- "$(dirname -- "$0")"
if [ ! -f tools/macos_evaluation_open.py ] || [ ! -x .venv/bin/python ]; then
  echo "Run Start-MEGALODON-Evaluation.command in this checkout before opening MEGALODON." >&2
  exit 2
fi

launcher=packaging/macos/MEGALODON.command
for item in . packaging packaging/macos "$launcher"; do
  [ ! -L "$item" ] && [ -O "$item" ] || exit 2
  perms="$(/usr/bin/stat -f %Lp "$item")" || exit 2
  [[ "$perms" =~ ^[0-7]+$ ]] && (( (8#$perms & 022) == 0 )) || exit 2
done
[ -f "$launcher" ] || exit 2
exec /bin/bash "./$launcher"
