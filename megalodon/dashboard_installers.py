"""Fixed, user-opened Mac downloads and Windows publisher links. No install API."""
from __future__ import annotations

from base64 import b64encode
from html import escape
from io import BytesIO
import json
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
        f'href="data:application/zip;base64,{encoded}">Download {escape(title)} setup script (.zip) ↓</a>'
    )


WINDOWS = (
    ("Python", "https://www.python.org/downloads/windows/", "Core runtime. Use standard Python 3.13 for the Windows 11 x64 evaluation."),
    ("Git", "https://git-scm.com/install/windows", "Optional for source checkouts."),
    ("Wireshark + TShark", "https://www.wireshark.org/download.html", "Choose the Windows installer for saved files. No capture driver is required for the core."),
    ("ClamAV", "https://www.clamav.net/downloads", "Choose the matching Windows MSI. Definitions are separate."),
    ("osquery", "https://github.com/osquery/osquery/releases/latest", "Look for the Windows MSI. Review service settings separately."),
    ("Suricata", "https://suricata.io/download/", "Windows 64-bit installer. No sensor is enabled here."),
    ("YARA", "https://github.com/VirusTotal/yara/releases", "Choose the Windows release archive for your architecture."),
    ("Ollama", "https://ollama.com/download/windows", "Optional runtime. No model download or inference authorization."),
)


def receipt_panel(filename: str) -> str:
    return (
        '<div id="platform-receipt" hidden>'
        f'<a id="platform-save" download="{escape(filename)}">Save local receipt (.json) ↓</a>'
        '<div id="platform-save-status" role="status" aria-live="polite"></div>'
        '<details id="platform-fallback"><summary>Preview or copy JSON</summary>'
        '<p>This page cannot confirm a save. Check Downloads (Ctrl+J on Windows) for the '
        'filename and folder. Duplicates may be numbered. If missing, select and copy the '
        'full preview to a new local file. Keep previous files. Reopen and compare before leaving.</p>'
        '<button type="button" id="platform-select" aria-controls="platform-json">'
        'Select receipt JSON</button>'
        '<textarea id="platform-json" aria-label="Receipt JSON" rows="7" readonly '
        'autocomplete="off" spellcheck="false"></textarea></details></div>'
    )


RECEIPT_JS = r"""
  function showReceipt(report) {
    const panel = document.getElementById('platform-receipt');
    const link = document.getElementById('platform-save');
    const preview = document.getElementById('platform-json');
    const fallback = document.getElementById('platform-fallback');
    const status = document.getElementById('platform-save-status');
    const select = document.getElementById('platform-select');
    if (select) select.onclick = null;
    if (status) status.textContent = '';
    fallback.open = false;
    link.onclick = null;
    panel.hidden = true;
    link.removeAttribute('href');
    preview.value = '';
    if (!report) return;
    const text = JSON.stringify(report, null, 2) + '\n';
    link.href = 'data:application/json;charset=utf-8,' + encodeURIComponent(text);
    preview.value = text;
    if (select) select.onclick = () => {
      let full = false;
      try {
        preview.focus();
        preview.select();
        full = document.activeElement === preview && preview.value === text &&
          preview.selectionStart === 0 && preview.selectionEnd === text.length;
      } catch {
        // Some embedded views disable programmatic selection.
      }
      if (!full) {
        if (status) status.textContent = 'Selection not confirmed. In Receipt JSON, select all manually ' +
            '(Ctrl+A or Command+A), copy into a new local JSON file, then reopen and compare.';
        return;
      }
      if (status) status.textContent = 'Receipt text selected. Copy it to a new local JSON file, ' +
          'then reopen and compare. Keep earlier files.';
    };
    // The browser does not report whether the download reached disk.
    link.onclick = () => {
      if (status) status.textContent = 'Save requested, not verified. Check Downloads for ' +
          link.download + '. If cancelled or missing, retry or copy the preview.';
      fallback.open = true;
      panel.scrollIntoView?.({block: 'nearest'});
    };
    panel.hidden = false;
  }
"""


WINDOWS_JS = r"""
(() => {
  const progress = document.getElementById('windows-progress');
  if (!progress) return;
""" + RECEIPT_JS + r"""
  const names = """ + json.dumps([name for name, _, _ in WINDOWS]) + r""";
  const fields = names.map((_, i) => document.getElementById('windows-review-' + i));
  const choices = ['unreviewed', 'seen', 'not_seen', 'skipped'];
  if (fields.some(field => field?.options?.length !== choices.length ||
      choices.some((choice, i) => field.options[i].value !== choice))) return;
  function renderReview() {
    const tools = fields.map((field, i) => ({
      name: names[i], answer: choices.includes(field.value) ? field.value : 'unreviewed'
    }));
    const count = tools.filter(tool => tool.answer !== 'unreviewed').length;
    progress.textContent = count + ' of ' + tools.length + ' answered · Self-reported only';
    showReceipt(count ? {schema:'windows-manual-review-v1', source:'self_report',
      installation_status:'unknown', tools} : null);
  }
  for (const field of fields) {
    field.value = 'unreviewed';
    field.addEventListener('change', renderReview);
  }
  renderReview();
})();
"""


def windows_setup() -> str:
    rows = "".join(
        f'<li><div><strong>{escape(name)}</strong><p>{escape(note)}</p>'
        f'<select id="windows-review-{index}" autocomplete="off" aria-label="Manual review of {escape(name)}">'
        '<option value="unreviewed">Not reviewed</option><option value="seen">Seen in Installed apps</option>'
        '<option value="not_seen">Not seen in Installed apps</option><option value="skipped">Skip</option>'
        '</select></div>'
        f'<a class="platform-install" target="_blank" rel="noopener noreferrer" '
        f'href="{url}">Get {escape(name)} for Windows ↗</a></li>'
        for index, (name, url, note) in enumerate(WINDOWS)
    )
    return (
        '<section class="macos-evaluation" aria-labelledby="windows-software-title">'
        '<header><p class="eyebrow">WINDOWS / CORE EVALUATION</p>'
        '<h3 id="windows-software-title">Windows downloads</h3></header>'
        '<p>If this dashboard is open, Python is already running. Other apps are optional. '
        'Each button opens a publisher page. Choose a compatible build and verify its publisher before running it.</p>'
        '<p>MEGALODON does not check Windows installations, start services or enable Linux features here.</p>'
        '<p>Review Settings → Apps → Installed apps. If a tool is missing from the list, check for a portable '
        'copy before downloading it. Save your answers before reloading this page.</p>'
        '<p id="windows-progress" role="status">Choose an answer to prepare a manual receipt.</p>'
        f'<ul class="macos-catalog">{rows}</ul>'
        + receipt_panel("megalodon-windows-manual-review.json") + '</section>'
    )
