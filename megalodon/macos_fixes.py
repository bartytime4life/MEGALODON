"""Mac fix check: does this Mac have Apple's fixes for the Safari flaws in the table below?

Two versions are read, and nothing else: the macOS version, from the system's own version file, and Safari's, from
the `Info.plist` inside the Safari app. No command runs, Safari is not started, no page is loaded and nothing is
fetched or sent. Each flaw gets one of three answers: the fix is installed, the fix is missing, or it is not known.

What this cannot tell: whether the Mac was already attacked, and anything about a flaw that is not in the table.
A version Apple has not spoken about is "not known", never "installed".

To add a flaw when Apple publishes a fix, add one entry to FLAWS with Apple's page for each macOS it names, move
CHECKED_ON to the day a person read those pages, and add its cases to tests/test_macos_fixes.py.
"""
from __future__ import annotations

from datetime import date
import os
import platform
import plistlib
import re
import stat
import sys

from .execution_boundary import require_effects_allowed

SCHEMA = "megalodon-macos-fix-check-v1"
CHECKED_ON = date(2027, 1, 1)     # the day a person last read Apple's pages for every row below
STALE_DAYS = 30
MAX_PLIST = 1024 * 1024
MAX_BYTES = 8192
ANSWERS = ("fix_installed", "fix_missing", "not_known")
WORDS = dict(fix_installed="fix installed", fix_missing="fix missing", not_known="not known")
KEYS = ("schema", "answer", "summary", "macos_version", "safari_version", "flaws", "next_step", "limits",
        "table_checked_on", "table_stale")
VERSION = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,4}){0,3}\Z")
# Where Safari's own version file is. Newer Macs keep Safari in a separate system area and show it here too.
SAFARI_PLISTS = (
    "/Applications/Safari.app/Contents/Info.plist",
    "/System/Cryptexes/App/System/Applications/Safari.app/Contents/Info.plist",
    "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/Info.plist",
)
_APPLE = "https://support.apple.com/en-us/"
# On macOS 27 the fix comes with macOS. On macOS 26 and 15 it comes with the separate Safari update: Apple's notes
# for macOS 26.7.4 and 15.8.4, out the same day as Safari 27.3, list neither flaw. Apple names no other macOS.
FLAWS = (
    dict(cve="CVE-2026-132519", role="way in",
         what="A bad web page can corrupt the memory of Apple's browser engine.",
         fixed=({27: ("macos", "27.3", _APPLE + "150143")} |
                dict.fromkeys((26, 15), ("safari", "27.3", _APPLE + "150149")))),
    dict(cve="CVE-2026-113897", role="way out",
         what="An attacker may be able to break out of the browser's protected area.",
         fixed=({27: ("macos", "27.2", _APPLE + "149521")} |
                dict.fromkeys((26, 15), ("safari", "27.2", _APPLE + "149527")))),
)
LIMITS = (
    "This cannot tell whether this Mac was already attacked. Installing the fix does not undo a theft.",
    "It knows the flaws listed here and no others.",
    "The same flaws are on the Mac. The reported attacks were on iPhones and iPads.",
    "Other browsers do not remove the need: other Mac apps show web pages with Apple's engine.",
)


def _key(value):
    """(major, minor, ...) of a plain dotted version, or None."""
    if not isinstance(value, str) or not VERSION.fullmatch(value):
        return None
    parts = tuple(int(part) for part in value.split("."))
    return parts + (0,) * (4 - len(parts))


def _shown(value):
    return value if _key(value) is not None else "unknown"


def safari_version(paths=SAFARI_PLISTS) -> str:
    """Safari's version from the first of its version files that can be read, or "unknown"."""
    for path in paths:
        try:
            with open(path, "rb") as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_PLIST:
                    continue
                data = plistlib.loads(handle.read(MAX_PLIST + 1))
        except (OSError, ValueError, TypeError, OverflowError, RecursionError, plistlib.InvalidFileException):
            continue
        except Exception:      # a damaged plist can raise almost anything; it is only unreadable
            continue
        found = data.get("CFBundleShortVersionString") if isinstance(data, dict) else None
        if _key(found) is not None:
            return found
    return "unknown"


def _flaw(flaw, macos, safari):
    base = dict(cve=flaw["cve"], role=flaw["role"], what=flaw["what"])
    if macos is None:
        return dict(base, answer="not_known", decided_by="none", fixed_in="unknown",
                    page=flaw["fixed"][27][2], why="The macOS version could not be read.")
    row = flaw["fixed"].get(macos[0])
    if row is None:
        why = ("This macOS is newer than the list covers." if macos[0] > max(flaw["fixed"])
               else "Apple's notes for this flaw do not name this macOS version.")
        return dict(base, answer="not_known", decided_by="none", fixed_in="unknown", page=flaw["fixed"][27][2],
                    why=why)
    decides, fixed, page = row
    have = macos if decides == "macos" else safari
    name = "macOS" if decides == "macos" else "Safari"
    if have is None:
        return dict(base, answer="not_known", decided_by=decides, fixed_in=fixed, page=page,
                    why="Safari's version could not be read.")
    if have >= _key(fixed):
        return dict(base, answer="fix_installed", decided_by=decides, fixed_in=fixed, page=page,
                    why=f"Apple fixed this in {name} {fixed}, and this Mac has that or newer.")
    return dict(base, answer="fix_missing", decided_by=decides, fixed_in=fixed, page=page,
                why=f"Apple fixed this in {name} {fixed}, and this Mac has an older {name}.")


def judge(macos_version, safari_version_, today: date | None = None) -> dict:
    """The answer for two version strings. Reads nothing."""
    today = today or date.today()
    macos, safari = _key(macos_version), _key(safari_version_)
    flaws = [_flaw(flaw, macos, safari) for flaw in FLAWS]
    found = {flaw["answer"] for flaw in flaws}
    answer = next(a for a in ("fix_missing", "not_known", "fix_installed") if a in found)
    by_safari = any(f["decided_by"] == "safari" and f["answer"] == "fix_missing" for f in flaws)
    if answer == "fix_missing":
        next_step = ("Open System Settings > General > Software Update and install what it offers. "
                     + ("Install the Safari update even if macOS itself looks current. " if by_safari else "")
                     + "If you think you opened a hacked page, also sign out of all sessions on your important "
                       "accounts: a stolen sign-in can keep working after a password change.")
    elif answer == "not_known":
        next_step = ("Open System Settings > General > Software Update and install what it offers. "
                     "This check cannot say whether that brings these fixes.")
    else:
        next_step = "Nothing to do for these flaws. Keep installing what Software Update offers."
    age = (today - CHECKED_ON).days
    stale = age > STALE_DAYS
    count = sum(f["answer"] == "fix_missing" for f in flaws)
    summary = {
        "fix_missing": f"Fix missing for {count} of {len(flaws)} known Safari flaws.",
        "not_known": "Not known: this check cannot tell whether the fixes for the known Safari flaws are here.",
        "fix_installed": f"Fix installed for the {len(flaws)} Safari flaws this check knows.",
    }[answer]
    if stale:
        summary += f" The list of flaws was last checked against Apple's pages {age} days ago; newer flaws are not in it."
    return dict(schema=SCHEMA, answer=answer, summary=summary, macos_version=_shown(macos_version),
                safari_version=_shown(safari_version_), flaws=flaws, next_step=next_step, limits=list(LIMITS),
                table_checked_on=CHECKED_ON.isoformat(), table_stale=stale)


def report(today: date | None = None) -> dict:
    """Read this Mac's two versions and judge them."""
    require_effects_allowed()
    if sys.platform != "darwin":
        raise ValueError("the Mac fix check only runs on a Mac")
    return judge(platform.mac_ver()[0], safari_version(), today)
