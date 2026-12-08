"""Package sources and signing keys: sources, keys, hooks and signature settings, from a stand-in root."""
from __future__ import annotations

import base64
import hashlib
import json
import os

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
