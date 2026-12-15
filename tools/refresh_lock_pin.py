"""Turn a proposed Python dependency bump into the repository's lock format.

Dependabot (or a maintainer) proposes ``name==version``. The repository's
``constraints/*-linux-cpXYZ.txt`` locks admit exactly one reviewed wheel per
entry, with its filename and PyPI page in the comment above the pin, and
``contracts/build-inputs/v1/inventory.json`` records the lock digests. Dependabot
rewrites a pin with every platform's hash and leaves the comment and inventory
untouched, so its pull requests fail ``BUILD_INPUT_INVENTORY`` and lock-shape
checks by design.

This helper does the mechanical part of the qualification and nothing else:

1. reads PyPI's JSON metadata for exactly ``name==version`` (or a saved copy
   given with ``--pypi-json``);
2. for every Linux lock profile that lists the package, selects the single
   wheel that matches that profile, preferring the same tags as the wheel the
   lock already names, and refuses when the choice is ambiguous, yanked, or
   absent;
3. rewrites that pin with one ``--hash`` and its filename/source-page comment;
4. updates exact ``name==old`` entries in ``constraints/ci.txt`` and
   ``pyproject.toml``;
5. regenerates the build-input inventory with ``tools/build_input_inventory.py``;
6. lists other tracked files that still mention the old version.

It does not decide that an update is safe. Upstream changes, the dependency
closure, hosted acquisition logs and every parity test remain maintainer review
(see docs/dependency-policy.md, "Bounded update intake"). It never adds an
alternate hash, a source archive, or an index/credential setting.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import urllib.parse
import urllib.request


PROJECT_ROOT = Path(__file__).resolve().parents[1]
LOCK_GLOB = "constraints/*-linux-cp3*.txt"
LOCK_NAME = re.compile(r"[a-z0-9-]+-linux-cp3(?P<minor>[0-9]{1,2})\.txt")
PACKAGE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.!+_-]*")
DIGEST = re.compile(r"[0-9a-f]{64}")
VERIFIED_DATE = re.compile(r"(\(verified )\d{4}-\d{2}-\d{2}( UTC\))")
MAX_METADATA_BYTES = 8 * 1024 * 1024


class RefreshError(ValueError):
    """The proposal cannot be mapped to exactly one reviewed wheel."""


@dataclass(frozen=True)
class Wheel:
    filename: str
    sha256: str
    python_tags: tuple[str, ...]
    abi_tags: tuple[str, ...]
    platform_tags: tuple[str, ...]
    requires_python: str = ""

    @property
    def tag_suffix(self) -> str:
        return self.filename.split("-", 2)[2]


def normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _wheel_from_entry(entry: dict[str, object], default_requires: str = "") -> Wheel | None:
    filename = entry.get("filename")
    digests = entry.get("digests")
    if entry.get("packagetype") != "bdist_wheel" or not isinstance(filename, str):
        return None
    if not filename.endswith(".whl") or not isinstance(digests, dict):
        return None
    digest = digests.get("sha256")
    if not isinstance(digest, str) or DIGEST.fullmatch(digest) is None:
        return None
    parts = filename[: -len(".whl")].split("-")
    if len(parts) not in (5, 6):
        return None
    python_tag, abi_tag, platform_tag = parts[-3:]
    return Wheel(
        filename=filename,
        sha256=digest,
        python_tags=tuple(python_tag.split(".")),
        abi_tags=tuple(abi_tag.split(".")),
        platform_tags=tuple(platform_tag.split(".")),
        requires_python=str(entry.get("requires_python") or default_requires or ""),
    )


def wheels_from_metadata(document: dict[str, object], name: str, version: str) -> list[Wheel]:
    info = document.get("info")
    urls = document.get("urls")
    if not isinstance(info, dict) or not isinstance(urls, list):
        raise RefreshError("PyPI metadata has no info/urls sections")
    if normalise(str(info.get("name", ""))) != normalise(name):
        raise RefreshError("PyPI metadata names a different project")
    if str(info.get("version", "")) != version:
        raise RefreshError("PyPI metadata names a different version")
    if info.get("yanked") is True:
        raise RefreshError(f"{name} {version} is yanked on PyPI")
    wheels: list[Wheel] = []
    for entry in urls:
        if isinstance(entry, dict) and entry.get("yanked") is not True:
            wheel = _wheel_from_entry(entry, str(info.get("requires_python") or ""))
            if wheel is not None:
                wheels.append(wheel)
    return wheels


def wheel_supports(wheel: Wheel, minor: int) -> bool:
    """Linux glibc x86_64 / CPython 3.<minor>, the only profile family in use."""
    cpython = f"cp3{minor}"
    python_ok = any(
        tag in (cpython, "py3", f"py3{minor}") or (tag.startswith("cp3") and "abi3" in wheel.abi_tags
                                                  and int(tag[3:] or 0) <= minor)
        for tag in wheel.python_tags
    )
    abi_ok = any(tag in ("none", "abi3", cpython) for tag in wheel.abi_tags)
    platform_ok = any(
        tag == "any" or (tag.endswith("_x86_64") and (tag.startswith("manylinux") or tag == "linux_x86_64"))
        for tag in wheel.platform_tags
    )
    return python_ok and abi_ok and platform_ok and _python_allowed(wheel.requires_python, minor)


def _python_allowed(requires_python: str, minor: int) -> bool:
    """Honour the release's Requires-Python, as pip would for that profile."""
    if not requires_python.strip():
        return True
    try:
        from packaging.specifiers import InvalidSpecifier, SpecifierSet
    except ImportError as error:  # pragma: no cover - packaging is in every test lock
        raise RefreshError("the packaging library is needed to evaluate Requires-Python") from error
    try:
        return SpecifierSet(requires_python).contains(f"3.{minor}", prereleases=True)
    except InvalidSpecifier as error:
        raise RefreshError(f"invalid Requires-Python {requires_python!r}") from error


def choose_wheel(wheels: list[Wheel], minor: int, previous_filename: str | None) -> Wheel:
    candidates = [wheel for wheel in wheels if wheel_supports(wheel, minor)]
    if not candidates:
        raise RefreshError(f"no wheel for Linux x86_64 / CPython 3.{minor}")
    if previous_filename is not None:
        previous_suffix = previous_filename.split("-", 2)[2] if previous_filename.count("-") >= 2 else ""
        same_tags = [wheel for wheel in candidates if wheel.tag_suffix == previous_suffix]
        if len(same_tags) == 1:
            return same_tags[0]
    if len(candidates) == 1:
        return candidates[0]
    names = ", ".join(sorted(wheel.filename for wheel in candidates))
    raise RefreshError(
        f"{len(candidates)} wheels fit CPython 3.{minor}; choose one with --wheel: {names}"
    )


def fetch_metadata(name: str, version: str) -> dict[str, object]:
    if PACKAGE_NAME.fullmatch(name) is None or VERSION.fullmatch(version) is None:
        raise RefreshError("invalid package name or version")
    url = (
        "https://pypi.org/pypi/"
        f"{urllib.parse.quote(name, safe='')}/{urllib.parse.quote(version, safe='')}/json"
    )
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 - fixed https host
        data = response.read(MAX_METADATA_BYTES + 1)
    if len(data) > MAX_METADATA_BYTES:
        raise RefreshError("PyPI metadata is unexpectedly large")
    return json.loads(data)


@dataclass
class LockChange:
    path: str
    old_version: str
    wheel: Wheel


def _pin_pattern(name: str) -> re.Pattern[str]:
    alternatives = {name, normalise(name), normalise(name).replace("-", "_")}
    names = "|".join(sorted(re.escape(item) for item in alternatives))
    return re.compile(
        rf"(?im)^(?P<name>{names})==(?P<version>\S+)(?P<hashes>(?: --hash=sha256:[0-9a-f]{{64}})+)[ \t]*$"
    )


def refresh_lock(
    text: str, name: str, version: str, wheels: list[Wheel], minor: int,
    chosen_filename: str | None, today: str,
) -> tuple[str, LockChange] | None:
    match = _pin_pattern(name).search(text)
    if match is None:
        return None
    lines_before = text[: match.start()].splitlines(keepends=True)
    # The comment block directly above the pin names the reviewed wheel.
    block_start = len(lines_before)
    while block_start > 0 and lines_before[block_start - 1].lstrip().startswith("#"):
        block_start -= 1
    comment_lines = lines_before[block_start:]
    previous_filename = None
    for line in comment_lines:
        found = re.search(r"(\S+\.whl)", line)
        if found:
            previous_filename = found.group(1)
    old_version = match.group("version")
    if previous_filename is not None:
        parts = previous_filename.split("-")
        if len(parts) >= 5:
            old_version = parts[1]

    if chosen_filename is not None:
        selected = [wheel for wheel in wheels if wheel.filename == chosen_filename]
        if len(selected) != 1 or not wheel_supports(selected[0], minor):
            raise RefreshError(f"--wheel {chosen_filename} is not a CPython 3.{minor} Linux wheel here")
        wheel = selected[0]
    else:
        wheel = choose_wheel(wheels, minor, previous_filename)

    current_hashes = re.findall(r"[0-9a-f]{64}", match.group("hashes"))
    if match.group("version") == version and old_version == version and current_hashes == [wheel.sha256]:
        return text, LockChange(path="", old_version=old_version, wheel=wheel)

    pypi_name = normalise(name)
    new_comments: list[str] = []
    for comment in comment_lines:
        rewritten = comment
        if previous_filename is not None:
            rewritten = rewritten.replace(previous_filename, wheel.filename)
        rewritten = re.sub(
            r"(https://pypi\.org/project/(?P<project>[A-Za-z0-9._-]+)/)[^/\s]+(/)",
            lambda found: (
                f"{found.group(1)}{version}{found.group(3)}"
                if normalise(found.group("project")) == pypi_name else found.group(0)
            ),
            rewritten,
        )
        rewritten = VERIFIED_DATE.sub(lambda found: f"{found.group(1)}{today}{found.group(2)}", rewritten)
        new_comments.append(rewritten)
    if previous_filename is None:
        new_comments.append(f"# {wheel.filename} — https://pypi.org/project/{pypi_name}/{version}/#files\n")

    pin = f"{match.group('name')}=={version} --hash=sha256:{wheel.sha256}"
    rebuilt = "".join(lines_before[:block_start] + new_comments) + pin + text[match.end():]
    return rebuilt, LockChange(path="", old_version=old_version, wheel=wheel)


def _replace_exact_pin(path: Path, name: str, old: str, new: str, quoted: bool) -> bool:
    if not path.is_file() or old == new:
        return False
    text = path.read_text(encoding="utf-8")
    alternatives = "|".join(re.escape(item) for item in {name, normalise(name)})
    if quoted:
        pattern = re.compile(rf'(")(?P<n>{alternatives})=={re.escape(old)}(")')
        updated = pattern.sub(lambda m: f'{m.group(1)}{m.group("n")}=={new}{m.group(3)}', text)
    else:
        pattern = re.compile(rf"(?m)^(?P<n>{alternatives})=={re.escape(old)}$")
        updated = pattern.sub(lambda m: f"{m.group('n')}=={new}", text)
    if updated == text:
        return False
    path.write_text(updated, encoding="utf-8")
    return True


def _load_inventory_tool(root: Path):
    spec = importlib.util.spec_from_file_location(
        "build_input_inventory_for_refresh", root / "tools" / "build_input_inventory.py"
    )
    if spec is None or spec.loader is None:
        raise RefreshError("tools/build_input_inventory.py is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def remaining_mentions(root: Path, name: str, old_version: str, skip: set[str]) -> list[str]:
    try:
        listed = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True,
        ).stdout.decode("utf-8", "replace").split("\0")
    except (OSError, subprocess.CalledProcessError):
        return []
    names = {name.lower(), normalise(name), normalise(name).replace("-", "_")}
    hits: list[str] = []
    for relative in filter(None, listed):
        if relative in skip or relative.startswith("contracts/build-inputs/"):
            continue
        path = root / relative
        try:
            if path.stat().st_size > 2 * 1024 * 1024:
                continue
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            lowered = line.lower()
            if old_version in line and any(item in lowered for item in names):
                hits.append(f"{relative}:{number}")
    return hits


def main(argv: list[str] | None = None, *, root: Path = PROJECT_ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("package", help="distribution name, e.g. ruff")
    parser.add_argument("version", help="exact proposed version, e.g. 0.17.8")
    parser.add_argument("--pypi-json", type=Path, help="use a saved https://pypi.org/pypi/<name>/<version>/json")
    parser.add_argument("--wheel", help="exact wheel filename when several fit a profile")
    parser.add_argument("--no-inventory", action="store_true", help="skip regenerating the inventory")
    args = parser.parse_args(argv)

    root = root.resolve()
    try:
        if PACKAGE_NAME.fullmatch(args.package) is None or VERSION.fullmatch(args.version) is None:
            raise RefreshError("invalid package name or version")
        if args.pypi_json is not None:
            metadata = json.loads(args.pypi_json.read_text(encoding="utf-8"))
        else:
            metadata = fetch_metadata(args.package, args.version)
        wheels = wheels_from_metadata(metadata, args.package, args.version)
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        changes: list[LockChange] = []
        staged: list[tuple[Path, str]] = []
        for lock in sorted(root.glob(LOCK_GLOB)):
            found = LOCK_NAME.fullmatch(lock.name)
            if found is None or lock.is_symlink():
                continue
            text = lock.read_text(encoding="utf-8")
            result = refresh_lock(
                text, args.package, args.version, wheels, int(found.group("minor")), args.wheel, today,
            )
            if result is None:
                continue
            rebuilt, change = result
            change.path = lock.relative_to(root).as_posix()
            if rebuilt != text:
                staged.append((lock, rebuilt))
            changes.append(change)
        if not changes:
            raise RefreshError(f"no constraints/*-linux-cp3*.txt lock pins {args.package}")
        # Every profile was validated above; only now touch the tree, so a
        # refusal for any one profile leaves every lock unchanged.
        for lock, rebuilt in staged:
            lock.write_text(rebuilt, encoding="utf-8")

        touched = {change.path for change in changes}
        for change in changes:
            print(f"LOCK {change.path}: {change.old_version} -> {args.version} {change.wheel.filename}")
        for old in sorted({change.old_version for change in changes}):
            for relative, quoted in (("constraints/ci.txt", False), ("pyproject.toml", True)):
                if _replace_exact_pin(root / relative, args.package, old, args.version, quoted):
                    touched.add(relative)
                    print(f"PIN  {relative}: {old} -> {args.version}")

        if not args.no_inventory:
            inventory = _load_inventory_tool(root)
            output = root / inventory.INVENTORY_RELATIVE_PATH
            code = inventory.main(["--output", str(output)], root=root)
            if code != 0:
                return code

        leftovers = sorted(
            {hit for old in {c.old_version for c in changes} if old != args.version
             for hit in remaining_mentions(root, args.package, old, touched)}
        )
        if leftovers:
            print("REVIEW these tracked lines still name the old version:")
            for hit in leftovers:
                print(f"  {hit}")
        print("NEXT review upstream changes and dependency closure, run the lock/parity tests, "
              "and record the hosted acquisition evidence before asking for merge.")
        return 0
    except (RefreshError, OSError, json.JSONDecodeError) as error:
        print(f"REFRESH_LOCK_PIN:REFUSED {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
