#!/bin/bash
set -eu
umask 077
[ "$#" -eq 0 ] && [ "$EUID" -ne 0 ] || exit 2
cd -P -- "$(/usr/bin/dirname -- "$0")"
exec ../MacOS/MEGALODON --session
