"""Reviewable packaging inputs use the original icon and no host authorities."""
import hashlib
from pathlib import Path
import plistlib
import struct

ROOT = Path(__file__).resolve().parents[1]
PACKAGING = ROOT / "packaging/macos"


def test_macos_setup_bundle_is_distinct_from_qualified_runtime():
    data = plistlib.loads((PACKAGING / "Info.plist").read_bytes())
    assert data["CFBundlePackageType"] == "APPL"
    assert data["CFBundleExecutable"] == "MEGALODONSetup"
    assert data["CFBundleDisplayName"] == "MEGALODON Core Evaluation"
    assert data["CFBundleIconFile"] == "MEGALODON.icns"
    assert data["LSMinimumSystemVersion"] == "15.0"
    assert not any(key.endswith("UsageDescription") for key in data)


def test_icon_matches_reviewed_source_asset_identity_and_png_geometry():
    source = (ROOT / "megalodon/assets/megalodon.svg").read_bytes()
    raster = (PACKAGING / "megalodon-icon.png").read_bytes()
    assert hashlib.sha256(source).hexdigest() == "1bfa11fae29cb04c415c4c817d21c7e0bf639ff6fc385e6ddc6756ce102b8332"
    assert hashlib.sha256(raster).hexdigest() == "19cbd718bfe10997728bb944f390c06402cba0cc5e1a8343554ff88e804a4802"
    assert raster[:8] == b"\x89PNG\r\n\x1a\n"
    assert struct.unpack(">II", raster[16:24]) == (1024, 1024)
    assert raster[25] == 6  # RGBA


def test_bundle_is_sealed_ad_hoc_only_after_its_final_layout():
    script = (PACKAGING / "build-evaluation-app.sh").read_text(encoding="utf-8")
    sign = script.index('/usr/bin/codesign --force --sign - --timestamp=none "$app"')
    verify = script.index('/usr/bin/codesign --verify --strict --verbose=2 "$app"')
    # Every bundle write (plist, kit, icon, executable) precedes the seal.
    for write in ('cp "$here/Info.plist"', '/usr/bin/ditto "$kit"',
                  '/usr/bin/iconutil -c icns', '/usr/bin/xcrun swiftc'):
        assert script.index(write) < sign
    assert sign < verify < script.index("--self-test")
    assert script.count("codesign --force") == 1
    # No publisher identity, deep re-signing or Gatekeeper/quarantine override.
    commands = "\n".join(line for line in script.splitlines()
                          if not line.lstrip().startswith("#"))
    for forbidden in ("Developer ID", "--deep", "xattr", "spctl", "--options",
                      "--entitlements", "notarytool", "stapler"):
        assert forbidden not in commands


def test_icon_failure_leaves_destination_available_for_retry(tmp_path):
    import shutil
    import subprocess

    import pytest

    bash = shutil.which("bash")
    if not bash or not Path("/bin/bash").is_file():
        pytest.skip("Bash required for the macOS recipe")
    script = (PACKAGING / "build-evaluation-app.sh").read_text(encoding="utf-8")
    # Run only the recipe through destination creation, with Apple tools stubbed.
    prefix = script[:script.index('mkdir -p "$app/Contents/MacOS"')]
    prefix = prefix.replace(next(line for line in prefix.splitlines()
                                 if "/usr/bin/uname -s" in line), "true")
    kit = tmp_path / "verified kit"
    kit.mkdir()
    app = tmp_path / "Evaluation App.app"
    work = tmp_path / "temp space"
    work.mkdir()
    for resize, convert, expected in (
        ("false", "true", 1),
        ("true", "false", 1),
        ("true", "touch MEGALODON.icns", 1),
        ("true", "printf sample > MEGALODON.icns", 0),
        ("true", "true", 2),  # refuse an existing destination
    ):
        body = prefix.replace("/usr/bin/sips", resize).replace(
            "/usr/bin/iconutil -c icns MEGALODON.iconset -o MEGALODON.icns", convert
        )
        result = subprocess.run(
            [bash, "-c", body, "recipe", str(kit), str(app)],
            cwd=tmp_path, env={"TMPDIR": str(work), "PATH": "/usr/bin:/bin"},
            capture_output=True, text=True, timeout=10,
        )
        assert result.returncode == expected, result.stderr
        assert app.is_dir() == (expected != 1)
        assert not list(work.iterdir())
