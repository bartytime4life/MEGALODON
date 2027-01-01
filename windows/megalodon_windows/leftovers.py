"""A read-only look for what a password stealer can leave on this PC. Off until it is turned on.

Three places are read: the startup entries in the registry, the two Startup folders and Discord's own folder. Nothing is
removed, opened as a program or sent. What cannot be read is reported as unknown, never as clean.
"""
import os
from pathlib import Path
import re
import struct
import sys
import time

from .guardian import read_json, save_json

EVERY = 600             # seconds between looks while the window is open
MAX_ENTRIES = 500
MAX_LINK = 262144
NAME = "windowssystemservice"
RUN = r"SOFTWARE\Microsoft\Windows\CurrentVersion"
RUN_KEYS = tuple(RUN + "\\" + key for key in ("Run", "RunOnce", r"Policies\Explorer\Run"))
# Files in a Startup folder that can start something themselves. They are not opened.
SCRIPTS = (".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".url", ".pif", ".scr")
RUNNERS = ("cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "msiexec", "conhost",
           "forfiles", "python", "pythonw", "py", "java", "javaw", "node", "explorer", "msbuild", "installutil")
# These take one quoted argument as one file. What others, such as cmd, are given in quotes can be a whole command.
FILE_RUNNERS = ("wscript", "cscript", "python", "pythonw", "py", "java", "javaw", "node")
MAX_VERSIONS = 50
DISCORD = ("Discord", "DiscordPTB", "DiscordCanary", "DiscordDevelopment")
TEMPORARY = re.compile(r"\\appdata\\local\\temp\\|\\locals~\d\\temp\\|\\windows\\temp\\|^[a-z]:\\te?mp\\", re.I)
TITLES = {
    "name": ("Startup entry named WindowsSystemService", "HIGH"),
    "temporary": ("Startup entry runs from a temporary folder", "HIGH"),
    "discord": ("Unexpected app folder inside Discord", "MEDIUM"),
}
CHECKS = ("name", "temporary", "discord")


def expand(text, env):
    """Windows' own %NAME% rule, with names in any case. An unknown name stays as it is."""
    names = {key.casefold(): value for key, value in env.items()}
    return re.sub(r"%([^%]+)%", lambda m: names.get(m[1].casefold(), m[0]), text)


def temporary(command, env):
    """The program or script in a temporary folder that a command starts, or nothing. Other arguments are not kept.

    An ordinary program may write its log to a temporary folder, so a path after the program counts only when the
    program is one that runs other files. Where a file's name cannot be told from arguments, which can hold a password,
    it is cut at the first space and ends in "…".
    """
    text = expand(command, env).replace("/", "\\").strip()
    own = [env[key].rstrip("\\").casefold() + "\\" for key in ("TEMP", "TMP") if len(env.get(key, "")) > 3]
    first = re.match(r'"([^"]*)"?|(.*?\.(?:exe|com|bat|cmd|scr|pif|vbs|js|ps1|lnk))(?=[\s,]|$)|(\S+)', text, re.I)
    program = next(filter(None, first.groups()), "") if first else ""
    paths = [(program, bool(first and first[1] is not None))]
    runner = re.split(r"[\\.]", re.sub(r"\.\w+$", "", program))[-1].casefold()
    if runner in RUNNERS:
        rest = text[first.end():]
        paths += [(found, runner in FILE_RUNNERS and re.match(r"[a-z]:\\", found, re.I))
                  for found in re.findall(r'"([^"]*)"', rest)]
        paths += [(found, False) for found in re.findall(r"[a-z]:\\[^\s\"',;]*", re.sub(r'"[^"]*"', "", rest), re.I)]
    for found, whole in paths:
        path = re.sub(r"^.*?(?=[a-z]:\\)", "", found, flags=re.I | re.S)
        inside = TEMPORARY.search(path)
        end = inside.end() if inside else next((len(f) for f in own if path.casefold().startswith(f)), 0)
        if end:
            folder, name = path[max(0, path.rfind(":\\", 0, end) - 1):end], path[end:]
            kept = name if whole and not re.search(r"\.\w+\s", name) else re.split(r"[\s,;\"'&|<>]", name, maxsplit=1)[0]
            return (folder + kept + ("" if kept == name else "…"))[:240]
    return ""


def registry():
    """Every startup value: (place, name, command), and the places that could not be read."""
    if sys.platform != "win32":
        return [], ["Startup entries in the registry"]
    import winreg
    found, unread = [], []
    for root, who, views in ((winreg.HKEY_CURRENT_USER, "your account", (0,)),
                             (winreg.HKEY_LOCAL_MACHINE, "all accounts",
                              (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY))):
        for view in views:
            for key in RUN_KEYS:
                place = f"{key.rpartition(chr(92))[2]}, {who}" + (", 32-bit" if view == winreg.KEY_WOW64_32KEY else "")
                if "Policies" in key:
                    place = "Policy " + place
                try:
                    with winreg.OpenKey(root, key, 0, winreg.KEY_READ | view) as handle:
                        total = winreg.QueryInfoKey(handle)[1]
                        for index in range(min(total, MAX_ENTRIES)):
                            name, value, kind = winreg.EnumValue(handle, index)
                            if kind in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) and type(value) is str:
                                found.append((place, name, value))
                            else:
                                unread.append(f"One entry in {place}")
                        if total > MAX_ENTRIES:
                            unread.append(f"Some entries in {place}")
                except FileNotFoundError:
                    continue    # No such key: nothing starts from it.
                except OSError:
                    unread.append(place)
    return found, unread


def listed(data):
    """The path in a shortcut's list of folders, or nothing when a step is not a drive, folder or file.

    Windows writes only this list when the target was missing as the shortcut was made.
    """
    steps, at = [], 0
    while at + 2 <= len(data) and (size := struct.unpack_from("<H", data, at)[0]):
        item = data[at:at + size]
        if size < 3 or len(item) != size:
            return ""
        at, kind = at + size, item[2]
        if kind == 0x1F and not steps:
            continue    # This PC, or another starting place. Without a drive after it, nothing is returned.
        if kind & 0x70 == 0x20 and not steps:
            steps.append(item[3:].partition(b"\0")[0].decode("ascii", "replace").rstrip("\\"))
        elif kind & 0x70 == 0x30 and steps:
            extra = struct.unpack_from("<H", item, size - 2)[0]
            name = b""
            if 14 <= extra <= size - 10 and struct.unpack_from("<I", item, extra + 4)[0] == 0xBEEF0004:
                version = struct.unpack_from("<H", item, extra + 2)[0]
                name = item[extra + (46 if version >= 9 else 42 if version == 8 else 38 if version == 7 else 20):]
            wide = bool(name) or bool(kind & 4)
            name = name or item[14:]
            steps.append(name[:len(name) & ~1].decode("utf-16-le", "replace").partition("\0")[0] if wide
                         else name.partition(b"\0")[0].decode("mbcs" if sys.platform == "win32" else "cp1252", "replace"))
        else:
            return ""
    return "\\".join(steps) if len(steps) > 1 and re.fullmatch("[A-Za-z]:", steps[0]) and all(steps) else ""


def shortcut(data):
    """The program a .lnk file starts, with its arguments. Raises ValueError when the file does not say."""
    try:
        if data[:20] != bytes.fromhex("4c0000000114020000000000c000000000000046"):
            raise ValueError("not a shortcut")
        flags, at = struct.unpack_from("<I", data, 20)[0], 76
        target = ""
        if flags & 1:
            size = struct.unpack_from("<H", data, at)[0]
            target = listed(data[at + 2:at + 2 + size])
            at += 2 + size
        if flags & 2:
            size, head, kinds, _, base, _, suffix = struct.unpack_from("<7I", data, at)
            info = data[at:at + size]
            if len(info) != size or size < 28:
                raise ValueError("cut short")
            if kinds & 1:
                if head >= 0x24:
                    target = "".join(info[x:].decode("utf-16-le", "replace").partition("\0")[0]
                                     for x in struct.unpack_from("<2I", info, 28))
                else:
                    code = "mbcs" if sys.platform == "win32" else "cp1252"
                    target = "".join(info[x:].partition(b"\0")[0].decode(code, "replace") for x in (base, suffix))
            at += size
        words = {}
        for bit in (4, 8, 16, 32, 64):
            if flags & bit:
                count = struct.unpack_from("<H", data, at)[0]
                size = count * (2 if flags & 128 else 1)
                if at + 2 + size > len(data):
                    raise ValueError("cut short")
                words[bit] = data[at + 2:at + 2 + size].decode("utf-16-le" if flags & 128 else "cp1252", "replace")
                at += 2 + size
        while at + 8 <= len(data):    # A target written with %NAME% is kept in a block of its own.
            size, kind = struct.unpack_from("<2I", data, at)
            if size < 8:
                break
            if kind == 0xA0000001 and size >= 0x314:
                target = data[at + 268:at + 788].decode("utf-16-le", "replace").partition("\0")[0] or target
            at += size
    except (struct.error, IndexError, LookupError) as exc:
        raise ValueError("cut short") from exc
    if not target:
        raise ValueError("no file target")
    return f'"{target}" {words.get(32, "")}'.strip()


def startup_folders(env):
    found, unread = [], []
    for base, who in (("APPDATA", "your account"), ("PROGRAMDATA", "all accounts")):
        place = f"Startup folder, {who}"
        if not env.get(base):
            unread.append(place)
            continue
        try:
            items = sorted((Path(env[base]) / "Microsoft/Windows/Start Menu/Programs/Startup").iterdir())
        except OSError:
            unread.append(place)
            continue
        if len(items) > MAX_ENTRIES:
            unread.append(f"Some files in the {place}")
        for path in items[:MAX_ENTRIES]:
            kind, command = path.suffix.casefold(), ""
            if path.name.casefold() == "desktop.ini":
                continue
            if kind == ".lnk":
                try:
                    with path.open("rb") as stream:
                        data = stream.read(MAX_LINK + 1)
                    if len(data) > MAX_LINK:
                        raise ValueError("too large")
                    command = shortcut(data)
                except (OSError, ValueError):
                    unread.append(f"What the shortcut {path.name[:80]} starts")
            elif kind in SCRIPTS:
                unread.append(f"What {path.name[:80]} starts (it was not opened)")
            found.append((place, path.stem if kind else path.name, command))
    return found, unread


def discord(env):
    """Folders named app beside Discord's own app.asar, the places not read, and whether Discord is there at all."""
    found, unread, seen = [], [], False
    if not env.get("LOCALAPPDATA"):
        return [], ["Discord’s folder"], False
    for name in DISCORD:
        folder = Path(env["LOCALAPPDATA"]) / name
        try:
            versions = [path for path in folder.iterdir() if re.fullmatch(r"app-[\d.]+", path.name)]
        except FileNotFoundError:
            continue
        except OSError:
            seen = True
            unread.append(f"{name}’s folder")
            continue
        seen = True
        known = False
        # Newest first, so that the one in use is among those read.
        versions.sort(key=lambda path: [int(n) for n in re.findall(r"\d+", path.name)], reverse=True)
        if len(versions) > MAX_VERSIONS:
            unread.append(f"Older versions of {name} ({len(versions) - MAX_VERSIONS})")
        for path in versions[:MAX_VERSIONS]:
            try:
                inside = {item.name.casefold(): item for item in (path / "resources").iterdir()}
            except FileNotFoundError:
                continue    # An old version that an update emptied.
            except OSError:
                unread.append(f"{name} {path.name}")
                continue
            known = True
            # Any kind of thing with this name is loaded in place of, or is not part of, the app as it is shipped.
            if "app" in inside:
                found.append((f"{name} {path.name}", str(inside["app"])[:240]))
        if not known:
            unread.append(f"{name}’s files, which are not laid out as expected")
    return found, unread, seen


def examine(env=None, read_registry=registry):
    """One look. Each check says found, not seen, unknown or not here, with what it could not read."""
    env = dict(os.environ) if env is None else env
    entries, unread = read_registry()
    more, missed = startup_folders(env)
    entries, unread = entries + more, unread + missed
    items = []
    for place, name, command in entries:
        path = temporary(command, env)
        if re.sub(r"\.\w+$", "", name.strip()).casefold() == NAME:
            items.append(dict(check="name", name=name[:80], where=place, path=path))
        if path:
            items.append(dict(check="temporary", name=name[:80], where=place, path=path))
    folders, unread_discord, here = discord(env)
    items += [dict(check="discord", name=name, where="Discord’s folder", path=path) for name, path in folders]
    results = {}
    for check in CHECKS:
        gaps = unread_discord if check == "discord" else unread
        if any(item["check"] == check for item in items):
            results[check] = "found"
        else:
            results[check] = "unknown" if gaps else "absent" if check == "discord" and not here else "not seen"
    if len(items) > MAX_ENTRIES:
        unread = [f"{len(items) - MAX_ENTRIES} more findings, which are not listed", *unread]
    for item in items:
        item["title"], item["level"] = TITLES[item["check"]]
    return dict(results=results, items=items[:MAX_ENTRIES], entries=len(entries),
                unread=list(dict.fromkeys(unread + unread_discord))[:50])


class Leftovers:
    """The switch, and the newest result. Only the switch is saved."""

    def __init__(self, folder, look=examine, clock=time.time):
        self.path, self.examine, self.clock = Path(folder) / "leftovers.json", look, clock
        self.on, self.result, self.at, self.failed = read_json(self.path).get("on") is True, None, None, False

    def turn_on(self):
        save_json(self.path, dict(on=True))
        self.on = True
        self.check()
        return "On. This PC was checked and nothing was changed."

    def turn_off(self):
        self.on, self.result, self.at, self.failed = False, None, None, False
        save_json(self.path, dict(on=False))
        return "Off. Nothing on this PC was changed."

    def check(self):
        if not self.on:
            raise ValueError("Turn this check on first.")
        self.at = self.clock()
        try:
            self.result, self.failed = self.examine(), False
        except Exception:    # An old result must not stand in for a look that failed.
            self.result, self.failed = None, True
        return "This PC was checked. Nothing was changed."

    def poll(self):
        """Look again when it is time. Only called while this PC is being read."""
        if self.on and (self.at is None or not 0 <= self.clock() - self.at < EVERY):
            self.check()

    def snapshot(self):
        return dict(on=self.on, at=self.at, failed=self.failed, **(self.result or dict(results={}, items=[], unread=[],
                                                                                         entries=0)))
