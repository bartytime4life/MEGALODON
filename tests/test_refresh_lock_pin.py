"""Offline tests for the Dependabot-to-lock qualification helper.

Every test uses a copied source tree and synthetic PyPI metadata; nothing is
downloaded, installed, or written outside pytest's temporary directory.
"""

import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


refresh = _load("refresh_lock_pin", ROOT / "tools/refresh_lock_pin.py")
inventory = _load("build_input_inventory_for_refresh_tests", ROOT / "tools/build_input_inventory.py")


def source_tree(tmp_path: Path) -> Path:
    root = tmp_path / "source"
    for relative in ("pyproject.toml", "tools/build_input_inventory.py",
                     str(inventory.INVENTORY_RELATIVE_PATH)):
        destination = root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, destination)
    shutil.copytree(ROOT / "constraints", root / "constraints")
    return root


def digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def metadata(name: str, version: str, filenames, *, yanked=False) -> dict:
    return {
        "info": {"name": name, "version": version, "yanked": yanked},
        "urls": [
            {"filename": filename, "packagetype": "bdist_wheel", "yanked": False,
             "digests": {"sha256": digest(filename)}}
            for filename in filenames
        ] + [{"filename": f"{name}-{version}.tar.gz", "packagetype": "sdist",
              "digests": {"sha256": digest("sdist")}}],
    }


def run(root: Path, tmp_path: Path, document: dict, *args: str) -> int:
    saved = tmp_path / "pypi.json"
    saved.write_text(json.dumps(document), encoding="utf-8")
    return refresh.main([*args, "--pypi-json", str(saved)], root=root)


def snapshot(root: Path) -> dict[str, bytes]:
    return {path.relative_to(root).as_posix(): path.read_bytes()
            for path in sorted(root.rglob("*"))
            if path.is_file() and "__pycache__" not in path.parts}


PLAYWRIGHT_WHEELS = [
    "playwright-9.9.9-py3-none-manylinux1_x86_64.whl",
    "playwright-9.9.9-py3-none-manylinux_2_17_aarch64.manylinux2014_aarch64.whl",
    "playwright-9.9.9-py3-none-macosx_11_0_arm64.whl",
    "playwright-9.9.9-py3-none-win_amd64.whl",
]


def test_dependabot_multi_hash_pin_becomes_one_reviewed_wheel_and_fresh_inventory(tmp_path, capsys):
    root = source_tree(tmp_path)
    lock = root / "constraints/browser-linux-cp311.txt"
    text = lock.read_text(encoding="utf-8")
    old_pin = next(line for line in text.splitlines() if line.startswith("playwright=="))
    # The shape Dependabot wrote in #1491: new version, every platform's hash.
    proposal = "playwright==9.9.9 " + " ".join(
        f"--hash=sha256:{digest(name)}" for name in PLAYWRIGHT_WHEELS)
    lock.write_text(text.replace(old_pin, proposal), encoding="utf-8")

    assert run(root, tmp_path, metadata("playwright", "9.9.9", PLAYWRIGHT_WHEELS),
               "playwright", "9.9.9") == 0

    updated = lock.read_text(encoding="utf-8")
    expected_hash = digest(PLAYWRIGHT_WHEELS[0])
    assert f"playwright==9.9.9 --hash=sha256:{expected_hash}\n" in updated
    assert updated.count("--hash=sha256:") == text.count("--hash=sha256:")
    assert f"# {PLAYWRIGHT_WHEELS[0]} — https://pypi.org/project/playwright/9.9.9/#files" in updated
    assert "playwright-1." not in updated
    assert inventory.main(["--check"], root=root) == 0
    assert "LOCK constraints/browser-linux-cp311.txt" in capsys.readouterr().out


def test_shared_package_updates_every_profile_and_the_resolver_constraint(tmp_path):
    root = source_tree(tmp_path)
    holders = [path for path in sorted((root / "constraints").glob("*-linux-cp3*.txt"))
               if any(line.startswith("pluggy==") for line in path.read_text().splitlines())]
    assert len(holders) >= 3
    wheel = "pluggy-9.0.0-py3-none-any.whl"

    assert run(root, tmp_path, metadata("pluggy", "9.0.0", [wheel]), "pluggy", "9.0.0") == 0

    for path in holders:
        assert f"pluggy==9.0.0 --hash=sha256:{digest(wheel)}\n" in path.read_text()
    assert "\npluggy==9.0.0\n" in (root / "constraints/ci.txt").read_text()
    assert inventory.main(["--check"], root=root) == 0


def test_current_reviewed_pin_is_left_byte_for_byte(tmp_path):
    root = source_tree(tmp_path)
    # The browser lock ships in the sdist too, so this also runs there.
    text = (root / "constraints/browser-linux-cp311.txt").read_text()
    lines = text.splitlines()
    index = next(i for i, line in enumerate(lines) if line.startswith("playwright=="))
    version, current = lines[index].split(" --hash=sha256:")
    version = version.split("==")[1]
    filename = lines[index - 1].lstrip("# ").split(" ")[0]
    assert filename.endswith(".whl")
    document = metadata("playwright", version, [filename])
    document["urls"][0]["digests"]["sha256"] = current
    before = snapshot(root)

    assert run(root, tmp_path, document, "playwright", version) == 0
    assert snapshot(root) == before


@pytest.mark.parametrize("document,reason", [
    (metadata("playwright", "9.9.9", PLAYWRIGHT_WHEELS, yanked=True), "yanked"),
    (metadata("playwright", "9.9.8", PLAYWRIGHT_WHEELS), "different version"),
    (metadata("not-playwright", "9.9.9", PLAYWRIGHT_WHEELS), "different project"),
    (metadata("playwright", "9.9.9", PLAYWRIGHT_WHEELS[1:]), "no wheel"),
    (metadata("playwright", "9.9.9", [
        "playwright-9.9.9-py3-none-manylinux_2_28_x86_64.whl",
        "playwright-9.9.9-py3-none-manylinux_2_34_x86_64.whl",
    ]), "choose one with --wheel"),
])
def test_unsafe_or_ambiguous_proposals_are_refused_without_writing(tmp_path, capsys, document, reason):
    root = source_tree(tmp_path)
    before = snapshot(root)

    assert run(root, tmp_path, document, "playwright", "9.9.9") == 2

    assert snapshot(root) == before
    error = capsys.readouterr().err
    assert error.startswith("REFRESH_LOCK_PIN:REFUSED") and reason in error


def test_explicit_wheel_resolves_ambiguity_but_must_fit_the_profile(tmp_path):
    root = source_tree(tmp_path)
    wheels = ["playwright-9.9.9-py3-none-manylinux_2_28_x86_64.whl",
              "playwright-9.9.9-py3-none-manylinux_2_34_x86_64.whl",
              "playwright-9.9.9-py3-none-win_amd64.whl"]
    document = metadata("playwright", "9.9.9", wheels)

    assert run(root, tmp_path, document, "playwright", "9.9.9", "--wheel", wheels[2]) == 2
    assert run(root, tmp_path, document, "playwright", "9.9.9", "--wheel", wheels[0]) == 0
    assert digest(wheels[0]) in (root / "constraints/browser-linux-cp311.txt").read_text()


@pytest.mark.parametrize("filename,minor,expected", [
    ("x-1-cp311-cp311-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", 11, True),
    ("x-1-cp311-cp311-manylinux_2_17_x86_64.whl", 12, False),
    ("x-1-cp311-cp311-musllinux_1_2_x86_64.whl", 11, False),
    ("x-1-cp39-abi3-manylinux_2_17_x86_64.whl", 14, True),
    ("x-1-py3-none-any.whl", 14, True),
    ("x-1-py2-none-any.whl", 11, False),
])
def test_wheel_tag_matching_is_limited_to_linux_glibc_x86_64(filename, minor, expected):
    wheel = refresh._wheel_from_entry(
        {"filename": filename, "packagetype": "bdist_wheel", "digests": {"sha256": "0" * 64}})
    assert refresh.wheel_supports(wheel, minor) is expected


def test_helper_has_no_index_credential_or_install_path():
    source = (ROOT / "tools/refresh_lock_pin.py").read_text(encoding="utf-8")
    for forbidden in ("pip install", "--extra-index-url", "--index-url", "--trusted-host",
                      "Authorization", "token", "--no-verify"):
        assert forbidden not in source
    assert '"https://pypi.org/pypi/"' in source


PYYAML_SUFFIX = "manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl"


def pyyaml_wheels(*minors: int) -> list[str]:
    return [f"pyyaml-9.0.0-cp3{minor}-cp3{minor}-{PYYAML_SUFFIX}" for minor in minors]


def test_mixed_case_project_url_moves_to_the_new_release(tmp_path):
    root = source_tree(tmp_path)

    assert run(root, tmp_path, metadata("PyYAML", "9.0.0", pyyaml_wheels(11, 12, 14)),
               "pyyaml", "9.0.0") == 0

    for name in ("test-linux-cp311.txt", "test-linux-cp312.txt", "test-linux-cp314.txt",
                 "installer-linux-cp312.txt"):
        text = (root / "constraints" / name).read_text()
        assert "https://pypi.org/project/PyYAML/9.0.0/#files" in text
        assert "6.0.4" not in text
    cp311 = (root / "constraints/test-linux-cp311.txt").read_text()
    assert f"pyyaml==9.0.0 --hash=sha256:{digest(pyyaml_wheels(11)[0])}\n" in cp311
    assert inventory.main(["--check"], root=root) == 0


def test_refusal_for_a_later_profile_leaves_earlier_profiles_unwritten(tmp_path, capsys):
    root = source_tree(tmp_path)
    before = snapshot(root)

    # Only a CPython 3.12 wheel: installer-linux-cp312 sorts first and fits,
    # test-linux-cp311 does not. Nothing may be written.
    assert run(root, tmp_path, metadata("PyYAML", "9.0.0", pyyaml_wheels(12)),
               "pyyaml", "9.0.0") == 2

    assert snapshot(root) == before
    assert "CPython 3.11" in capsys.readouterr().err


def test_requires_python_excludes_a_pure_python_wheel_from_older_profiles(tmp_path, capsys):
    root = source_tree(tmp_path)
    before = snapshot(root)
    document = metadata("pluggy", "9.0.0", ["pluggy-9.0.0-py3-none-any.whl"])
    document["urls"][0]["requires_python"] = ">=3.12"

    assert run(root, tmp_path, document, "pluggy", "9.0.0") == 2

    assert snapshot(root) == before
    assert "CPython 3.11" in capsys.readouterr().err


@pytest.mark.parametrize("requires,minor,expected", [
    ("", 11, True), (">=3.11", 11, True), (">=3.12", 11, False), ("<3.14", 14, False),
    (">=3.9,!=3.11.*", 11, False),
])
def test_requires_python_matches_the_profile_minor(requires, minor, expected):
    wheel = refresh._wheel_from_entry(
        {"filename": "x-1-py3-none-any.whl", "packagetype": "bdist_wheel",
         "digests": {"sha256": "0" * 64}, "requires_python": requires})
    assert refresh.wheel_supports(wheel, minor) is expected
