"""Build a local, ad-hoc sealed Finder launcher. No network or installation."""
from pathlib import Path
import os
import platform
import plistlib
import struct
import subprocess
import shutil
import sys
import tempfile

HERE = Path(__file__).resolve().parent
# Apple icon family elements for 1x and 2x images of each logical size.
ICONS = ((16, b"icp4", b"ic11"), (32, b"icp5", b"ic12"),
         (128, b"ic07", b"ic13"), (256, b"ic08", b"ic14"), (512, b"ic09", b"ic10"))


def chunk(tag, payload):
    return tag + struct.pack(">I", 8 + len(payload)) + payload


def make_icon(work):
    parts = []
    for size, regular, retina in ICONS:
        for pixels, tag in ((size, regular), (size * 2, retina)):
            path = work / (tag.decode() + ".png")
            subprocess.run(["/usr/bin/sips", "-z", str(pixels), str(pixels),
                            HERE.parent / "megalodon-icon.png", "--out", path],
                           check=True, stdout=subprocess.DEVNULL)
            data = path.read_bytes()
            if (data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR"
                    or struct.unpack(">II", data[16:24]) != (pixels, pixels)):
                raise ValueError("incorrect icon size or format")
            parts.append(chunk(tag, data))
    return chunk(b"icns", b"".join(parts))


def build(destination):
    arch = platform.machine()
    if sys.platform != "darwin" or os.geteuid() == 0 or arch not in ("arm64", "x86_64"):
        raise SystemExit("Build on a Mac as an ordinary user.")
    if destination.name != "MEGALODON.app" or os.path.lexists(destination):
        raise SystemExit("Choose a new MEGALODON.app path.")
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        work = Path(tmp)
        app = work / "MEGALODON.app"
        contents = app / "Contents"
        resources = contents / "Resources"
        resources.mkdir(parents=True)
        binary = contents / "MacOS/MEGALODON"
        binary.parent.mkdir()
        info = plistlib.loads((HERE.parent / "Info.plist").read_bytes())
        info.update(CFBundleExecutable="MEGALODON", CFBundleIdentifier="org.megalodon.mac-launcher",
                    CFBundleDisplayName="MEGALODON", CFBundleName="MEGALODON")
        (contents / "Info.plist").write_bytes(plistlib.dumps(info))
        (resources / "MEGALODON.icns").write_bytes(make_icon(work))
        shutil.copyfile(HERE / "Start.command", resources / "Start.command")
        (resources / "Start.command").chmod(0o755)
        shutil.copyfile(HERE.parents[2] / "tools/macos_evaluation_open.py",
                        resources / "macos_evaluation_open.py")
        subprocess.run(["/usr/bin/xcrun", "swiftc", "-swift-version", "5", "-O",
                        "-target", arch + "-apple-macosx15.0", "-framework", "AppKit",
                        HERE / "Launcher.swift", "-o", binary], check=True)
        subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", app], check=True)
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", app], check=True)
        subprocess.run([binary, "--self-test"], check=True)
        app.rename(destination)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: build.py /new/path/MEGALODON.app")
    build(Path(sys.argv[1]).absolute())
