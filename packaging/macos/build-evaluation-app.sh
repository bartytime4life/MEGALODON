#!/bin/bash
# Disposable native-runner build; does not install or launch the core.
set -euo pipefail
[ "$#" -eq 2 ] || { echo 'Usage: build-evaluation-app.sh verified-kit-directory new-app-path' >&2; exit 2; }
[ "$(/usr/bin/uname -s)" = Darwin ] && [ "$EUID" -ne 0 ] || exit 2
kit="$1"; app="$2"
[[ "$kit" = /* && "$app" = /* && "$app" = *.app ]] || exit 2
[ -d "$kit" ] && [ ! -L "$kit" ] && [ ! -e "$app" ] && [ ! -L "$app" ] || exit 2
here="$(cd -P -- "$(dirname -- "$0")" && pwd)"
icon_work="$(mktemp -d)"
trap 'rm -r -- "$icon_work"' EXIT
iconset="$icon_work/MEGALODON.iconset"
mkdir "$iconset"
for size in 16 32 128 256 512; do
  /usr/bin/sips -z "$size" "$size" "$here/megalodon-icon.png" --out "$iconset/icon_${size}x${size}.png" >/dev/null
  double=$((size * 2))
  /usr/bin/sips -z "$double" "$double" "$here/megalodon-icon.png" --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
if ! (cd "$icon_work" && /usr/bin/iconutil -c icns MEGALODON.iconset -o MEGALODON.icns) ||
    [ ! -s "$icon_work/MEGALODON.icns" ]; then
  echo 'MEGALODON icon conversion failed. Check iconutil diagnostics and retry with the same app path.' >&2
  exit 1
fi
mkdir "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$here/Info.plist" "$app/Contents/Info.plist"
/usr/bin/plutil -lint "$app/Contents/Info.plist"
/usr/bin/ditto "$kit" "$app/Contents/Resources/CoreKit"
cp "$icon_work/MEGALODON.icns" "$app/Contents/Resources/MEGALODON.icns"
arch="$(/usr/bin/uname -m)"
case "$arch" in arm64|x86_64) ;; *) exit 2 ;; esac
/usr/bin/xcrun swiftc -swift-version 5 -O -target "$arch-apple-macosx15.0" \
  -framework AppKit "$here/MEGALODONSetup.swift" -o "$app/Contents/MacOS/MEGALODONSetup"
test "$(/usr/bin/lipo -archs "$app/Contents/MacOS/MEGALODONSetup")" = "$arch"
test -s "$app/Contents/Resources/MEGALODON.icns"
# The linker's ad-hoc signature covers only the executable; inside a bundle it
# leaves Info.plist and resources unsealed, which macOS reports as a damaged
# app. Seal the finished bundle ad hoc. This is NOT a Developer ID signature or
# notarization and grants no Gatekeeper trust; it only binds the bundle's bytes.
/usr/bin/codesign --force --sign - --timestamp=none "$app"
/usr/bin/codesign --verify --strict --verbose=2 "$app"
"$app/Contents/MacOS/MEGALODONSetup" --self-test
