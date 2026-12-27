#!/bin/sh
set -eu
folder=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
exec python3 -IB "$folder/measure_process.py" "$@"
