"""Fixed, user-only build for the Linux HUD's optional Zeek sampler."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

VERSION = "8.0.12"
DIGEST = "dba31cff76b52c684d516047a475f2a9ed3569e79bca4bd65f22e9d0f4238431"
PRIMARY = "962FD2187ED5A1DD82FC478A33F15EAEF8CB8019"
SIGNER = "E9690B2B7D8AC1A19F921C4AC68B494DF56ACC7E"
PACKAGES = ("ca-certificates", "curl", "gpg", "cmake", "make", "gcc", "g++",
            "flex", "libfl-dev", "bison", "libpcap-dev", "libssl-dev",
            "python3-dev", "swig", "zlib1g-dev", "libzmq3-dev")


def installed(package):
    result = subprocess.run(["dpkg-query", "-W", "-f=${Status}", package],
                            capture_output=True, text=True)
    return result.returncode == 0 and result.stdout == "install ok installed"


def prerequisites(work):
    missing = [name for name in PACKAGES if not installed(name)]
    if not missing:
        return []
    # Ubuntu splits the linker name and headers from the installed runtime.
    if missing == ["libzmq3-dev"] and installed("libzmq5"):
        runtime = subprocess.check_output(["dpkg-query", "-L", "libzmq5"], text=True)
        library = next((p for p in runtime.splitlines() if p.endswith("/libzmq.so.5")), None)
        if library:
            version = subprocess.check_output(["dpkg-query", "-W", "-f=${Version}", "libzmq5"], text=True)
            print("Fetching matching ZeroMQ headers for this build only.")
            try:
                subprocess.run(["apt-get", "download", "libzmq3-dev=" + version], cwd=work, check=True)
            except subprocess.CalledProcessError:
                print("Matching package unavailable. Requesting Ubuntu prerequisites.")
            else:
                package, = work.glob("libzmq3-dev_*.deb")
                subprocess.run(["dpkg-deb", "-x", package, work / "dev"], check=True)
                return ["-D", "ZeroMQ_LIBRARY=" + library,
                        "-D", f"ZeroMQ_INCLUDE_DIR={work}/dev/usr/include"]
    print("Ubuntu packages needed:", *missing)
    if not Path("/usr/bin/pkexec").is_file():
        raise RuntimeError("Install these prerequisites with apt and retry.")
    subprocess.run(["/usr/bin/pkexec", "/usr/bin/apt-get", "install", "-y",
                    "--no-remove", "--no-install-recommends", *missing], check=True)
    return []


def verify(work):
    archive = work / "zeek.tar.gz"
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != DIGEST:
            raise RuntimeError("Unexpected Zeek archive digest. Extraction stopped.")
    keyring = work / "keyring"
    keyring.mkdir(mode=0o700)
    gpg = ["gpg", "--no-options", "--homedir", keyring, "--batch"]
    subprocess.run([*gpg, "--import", work / "release-key.asc"], check=True)
    status = subprocess.check_output([*gpg, "--status-fd", "1", "--verify",
                                      work / "zeek.tar.gz.asc", archive], text=True)
    for line in status.splitlines():
        fields = line.split()
        if fields[:3] == ["[GNUPG:]", "VALIDSIG", SIGNER] and fields[-1] == PRIMARY:
            print("Verified Zeek", VERSION, "SHA-256 and publisher signature.")
            return
    raise RuntimeError("Unexpected Zeek signer. Extraction stopped.")


def build(work, prefix):
    options = prerequisites(work)
    url = f"https://download.zeek.org/zeek-{VERSION}.tar.gz"
    for name, source in (("zeek.tar.gz", url), ("zeek.tar.gz.asc", url + ".asc"),
                         ("release-key.asc", "https://keys.openpgp.org/vks/v1/by-fingerprint/" + PRIMARY)):
        print("Downloading", name)
        subprocess.run(["curl", "-q", "-fsSL", "--proto", "=https", "--retry", "3",
                        "--max-time", "900", "-o", work / name, source], check=True)
    verify(work)
    subprocess.run(["tar", "-xzf", "zeek.tar.gz"], cwd=work, check=True)
    source = work / f"zeek-{VERSION}"
    subprocess.run(["./configure", f"--prefix={prefix}", *options], cwd=source, check=True)
    subprocess.run(["make", f"-j{min(4, os.cpu_count() or 1)}"], cwd=source, check=True)
    # Keep incomplete installs outside the HUD discovery glob.
    stage = work / "stage"
    subprocess.run(["make", "install", f"DESTDIR={stage}"], cwd=source, check=True)
    staged = stage / prefix.relative_to("/")
    if not (staged / "bin/zeek").is_file() or os.path.lexists(prefix):
        raise RuntimeError("Staging incomplete or prefix already exists. Nothing replaced.")
    staged.rename(prefix)
    try:
        version = subprocess.check_output([prefix / "bin/zeek", "--version"],
                                          stderr=subprocess.STDOUT, text=True, cwd=work)
        if version.strip() not in (f"zeek version {VERSION}", f"{prefix}/bin/zeek version {VERSION}"):
            raise RuntimeError("Unexpected Zeek version.")
    except BaseException:
        prefix.rename(staged)
        raise
    print(version.strip(), "installed. Choose Configure → Prepare Zeek sampler.")


def main():
    if not sys.platform.startswith("linux") or os.geteuid() == 0:
        raise RuntimeError("Run as a regular Linux desktop user.")
    os.umask(0o077)
    os.environ["PATH"] = "/usr/bin:/bin"
    parent = Path.home() / ".local"
    parent.mkdir(exist_ok=True)
    prefix = parent / f"zeek-{VERSION}"
    if os.path.lexists(prefix):
        raise RuntimeError(f"{prefix} already exists. Check presence or review the directory before retrying.")
    if shutil.disk_usage(parent).free < 12 * 1024**3:
        raise RuntimeError("Free at least 12 GiB for the Zeek build and retry.")
    with tempfile.TemporaryDirectory(prefix=".build-zeek-", dir=parent) as directory:
        build(Path(directory), prefix)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Zeek installation failed: {exc}")
