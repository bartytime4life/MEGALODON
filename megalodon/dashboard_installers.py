"""Fixed, user-opened Mac downloads and Windows publisher links. No install API."""
from __future__ import annotations

from base64 import b64encode
from functools import lru_cache
from html import escape
from io import BytesIO
from zipfile import ZipFile, ZipInfo

# Only these source-controlled formula names may enter a script. No URLs,
# command arguments, paths or package names are accepted from the browser.
FORMULAE = ("clamav", "yara", "lynis", "aide", "zeek", "suricata")

_SCRIPT = r"""#!/bin/bash
set -eu
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd / || exit 2
if [ "$#" -ne 0 ] || [ "$EUID" -eq 0 ] || [ "$(/usr/bin/uname -s)" != Darwin ] || [ ! -t 0 ]; then
  echo "Open this file in Terminal on your Mac as an ordinary user." >&2
  exit 2
fi
case "$(/usr/bin/uname -m)" in
  arm64) brew=/opt/homebrew/bin/brew ;;
  x86_64) brew=/usr/local/bin/brew ;;
  *) exit 2 ;;
esac
if [ ! -x "$brew" ]; then
  echo "Homebrew was not found for this architecture. Return to Setup > Apps." >&2
  exit 2
fi
echo "MEGALODON | Optional Mac software"
echo "Command: $brew install @FORMULA@"
echo "Homebrew may download, install or update dependencies. No service will be started by this script."
if ! /usr/bin/osascript -e 'display dialog "Install @FORMULA@ with Homebrew on this Mac? This may download dependencies and use disk space. Review the Terminal window first." with title "MEGALODON" buttons {"Cancel", "Install"} default button "Cancel" cancel button "Cancel"' >/dev/null; then
  echo "No installation started."
  exit 0
fi
run_brew() {
  /usr/bin/env -i HOME="$HOME" USER="$(/usr/bin/id -un)" PATH="/usr/bin:/bin:/usr/sbin:/sbin" "$brew" "$@"
}
installed=$(run_brew list --formula -1) || { echo "Could not check installed formulae." >&2; exit 1; }
if /usr/bin/grep -Fxq '@FORMULA@' <<< "$installed"; then
  echo "Homebrew already lists @FORMULA@. No install requested."
  exit 0
fi
if ! run_brew install @FORMULA@; then
  echo "Homebrew reported a failure. Review its output before retrying." >&2
  exit 1
fi
installed=$(run_brew list --formula -1) || exit 1
if ! /usr/bin/grep -Fxq '@FORMULA@' <<< "$installed"; then
  echo "Could not confirm @FORMULA@ in Homebrew." >&2
  exit 1
fi
echo "Homebrew lists @FORMULA@. Wait five seconds, then recheck locations in Setup > Apps."
echo "Configuration, service health and integration are still unverified."
"""


def mac_script(key: str) -> bytes:
    if type(key) is not str or key not in FORMULAE:
        raise ValueError("unsupported Mac installer")
    return _SCRIPT.replace("@FORMULA@", key).encode("ascii")


@lru_cache(maxsize=len(FORMULAE))
def mac_archive(key: str) -> bytes:
    script = mac_script(key)
    stream = BytesIO()
    entry = ZipInfo(f"Install-{key}.command")
    entry.create_system = 3
    entry.external_attr = 0o100700 << 16
    with ZipFile(stream, "w") as archive:
        archive.writestr(entry, script)
    return stream.getvalue()


def mac_download(key: str, title: str) -> str:
    encoded = b64encode(mac_archive(key)).decode("ascii")
    return (
        f'<a class="platform-install" download="Install-{key}-Mac.zip" '
        f'href="data:application/zip;base64,{encoded}">Download {escape(title)} installer for Mac ↓</a>'
    )


WINDOWS = (
    ("Python", "https://www.python.org/downloads/windows/", "Core runtime · use standard Python 3.13 for Windows 11 x64."),
    ("Git", "https://git-scm.com/install/windows", "Optional for source checkouts."),
    ("Wireshark + TShark", "https://www.wireshark.org/download.html", "Choose the Windows installer for saved files. No capture driver is required for the core."),
    ("ClamAV", "https://www.clamav.net/downloads", "Choose the matching Windows MSI. Definitions are separate."),
    ("osquery", "https://github.com/osquery/osquery/releases/latest", "Look for the Windows MSI. Review service settings separately."),
    ("Suricata", "https://suricata.io/download/", "Windows 64-bit installer. No sensor is enabled here."),
    ("YARA", "https://github.com/VirusTotal/yara/releases", "Choose the Windows release archive for your architecture."),
    ("Ollama", "https://ollama.com/download/windows", "Optional runtime. No model download or inference authorization."),
)


def windows_setup() -> str:
    rows = "".join(
        f'<li><div><strong>{escape(name)}</strong><p>{escape(note)}</p></div>'
        f'<a class="platform-install" target="_blank" rel="noopener noreferrer" '
        f'href="{url}">Get {escape(name)} for Windows ↗</a></li>'
        for name, url, note in WINDOWS
    )
    return (
        '<section class="macos-evaluation" aria-labelledby="windows-software-title">'
        '<header><p class="eyebrow">WINDOWS / CORE EVALUATION</p>'
        '<h3 id="windows-software-title">Choose Windows installers</h3></header>'
        '<p>If this dashboard is open, Python is already running. Other apps are optional. '
        'Each button opens a publisher page. Choose a compatible build and check its publisher before running it.</p>'
        '<p>MEGALODON does not check Windows installations, start services or enable Linux features here.</p>'
        f'<ul class="macos-catalog">{rows}</ul></section>'
    )
