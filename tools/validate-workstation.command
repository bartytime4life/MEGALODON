#!/bin/sh
set -eu
umask 077
folder=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
if [ "$(uname -s)" = Linux ]; then
    python="${XDG_DATA_HOME:-$HOME/.local/share}/megalodon/current/venv/bin/python"
    if [ ! -x "$python" ]; then
        printf '%s\n' "Managed Python missing. Installed validation blocked." >&2
        exit 2
    fi
else
    python=python3
fi
if [ "$#" -eq 0 ] && [ -t 0 ]; then
    printf '%s\n' 'MEGALODON  /  Workstation validation' \
      'check    Package, fixtures, HUD markup and CLI' \
      'desktop  Include managed HUD and history' \
      'ai       Desktop plus one local READY request (may load model)' \
      'recovery Short disposable database test' \
      'scale    Independent SQLite through 1 million rows' \
      'smoke 5m | quick 15m | standard 1h | extended 4h | workday 8h' \
      'overnight 12h | daily 24h | weekend 72h | weekly 7d'
    printf 'Profile [check] > '
    read -r mode
    printf 'Existing results folder [%s] > ' "$folder"
    read -r dest
    set -- "${mode:-check}" --output "${dest:-$folder}"
fi
exec "$python" -IB "$folder/workstation.py" "$@"
