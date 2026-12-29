#!/usr/bin/env bash
# Run MEGALODON's read-only checks in one stock distribution image, without a network.
# Usage: tools/run_distribution_checks.sh fedora|opensuse|arch|alpine
# The images hold no Python, so an official Python image's own copy is mounted into them, with the libraries it uses.
set -euo pipefail

PYTHON_IMAGE=python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7
case "${1:-}" in
  fedora) image=fedora:43@sha256:f01112b9a1f1d0504ad962d9adfa401425033f8ab067e0a821904ebdde5b8ca5 ;;
  opensuse) image=opensuse/leap:15.6@sha256:79be7751205ea84559990fb76b1bec71e38d6fad41c70a4f6c921b803b58f421 ;;
  arch) image=archlinux:latest@sha256:ff915a70e9b20e35d4bd0b596df4d5955ad252c3df03b9fcc8f71890ea5ae334 ;;
  # Alpine's C library is another one, so it needs a Python built for it. This image is Alpine with one added.
  alpine) image=python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e ;;
  *) echo "usage: $0 fedora|opensuse|arch|alpine" >&2; exit 2 ;;
esac
source_root="$(cd "$(dirname "$0")/.." && pwd)"
run=(docker run --rm --network none -v "$source_root:/src:ro")

if [ "$1" = alpine ]; then
  exec "${run[@]}" "$image" python3 -B /src/tools/distribution_probe.py alpine
fi

work="$(mktemp -d)"
holder=
cleanup() {
  if [ -n "$holder" ]; then docker rm -f "$holder" >/dev/null; fi
  rm -rf "$work"
}
trap cleanup EXIT
mkdir "$work/lib"
holder="$(docker create "$PYTHON_IMAGE")"
docker cp -q "$holder:/usr/local" "$work/python"
# The architecture is part of the folder's name, so ask the image which libraries its Python loads.
docker run --rm --network none "$PYTHON_IMAGE" sh -c '
  ldd /usr/local/lib/python3.13/lib-dynload/*.so | awk "/=> \// {print \$3}" | sort -u |
    grep -Ev "/(libc|libm|libpthread|libdl|librt|libpython3.*)\.so" | xargs tar -chf - ' |
  tar -xf - -C "$work/lib" --transform 's#.*/##'
"${run[@]}" -v "$work/python:/py:ro" -v "$work/lib:/pylib:ro" "$image" \
  env LD_LIBRARY_PATH=/py/lib:/pylib PYTHONHOME=/py /py/bin/python3 -B /src/tools/distribution_probe.py "$1"
