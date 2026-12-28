#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ ! -f resource_session.py ] || [ ! -f measure_process.py ]; then
  echo 'Extract the full checkout and reopen this launcher from tools.'
  exit 2
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo 'Python 3.11 or later is required.'
  exit 2
fi
exec python3 -IB resource_session.py
