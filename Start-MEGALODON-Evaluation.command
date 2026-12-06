#!/bin/bash
# Open only from an independently reviewed private checkout.
set -eu
cd -- "$(dirname -- "$0")"
echo 'MEGALODON macOS core evaluation - native desktop not accepted'
exec python3.12 -I -B tools/source_evaluation_setup.py
