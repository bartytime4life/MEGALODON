"""Firmware key check: private keys inside images and packages, keys shared by files, and weak keys."""
from __future__ import annotations

import base64
import bz2
import gzip
import io
import json
import lzma
import random
import tarfile
import zipfile

import pytest

from megalodon import firmware_keys as fk
from megalodon import cli


# ------------------------------------------------------------------ keys built here, with no crypto library

def _probable_prime(bits, rng):
    while True:
        candidate = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if all(pow(base, candidate - 1, candidate) == 1 for base in (2, 3, 5, 7, 11, 13, 17, 19, 23)):
            return candidate


def _der(tag, body):
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def _int(value):
    return _der(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def rsa_der(bits=1024, seed=1):
    rng = random.Random(seed)
    p, q = _probable_prime(bits // 2, rng), _probable_prime(bits // 2, rng)
    n, e = p * q, 65537
    d = pow(e, -1, (p - 1) * (q - 1))
    body = b"".join(_int(v) for v in (0, n, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p)))
    return _der(0x30, body), n


def ec_der(seed=2, point=True):
    rng = random.Random(seed)
    scalar = rng.getrandbits(256).to_bytes(32, "big")
    parts = [_int(1), _der(0x04, scalar), _der(0xa0, _der(0x06, bytes.fromhex("2a8648ce3d030107")))]
    if point:
        parts.append(_der(0xa1, _der(0x03, b"\x00\x04" + rng.getrandbits(512).to_bytes(64, "big"))))
    return _der(0x30, b"".join(parts))


def pem(der, label="RSA PRIVATE KEY"):
    text = base64.encodebytes(der).decode()
    return f"-----BEGIN {label}-----\n{text}-----END {label}-----\n".encode()


def _ssh_string(raw):
    return len(raw).to_bytes(4, "big") + raw


def openssh(n, e=65537, cipher=b"none", private=None):
    modulus = _ssh_string(b"\x00" + n.to_bytes((n.bit_length() + 7) // 8, "big"))
    public = _ssh_string(b"ssh-rsa") + _ssh_string(e.to_bytes(3, "big")) + modulus
    if private is None and cipher == b"none":
        # check numbers, key type, n, e, d, iqmp, p, q (stand-in numbers), comment, padding to 8
        private = b"\x12\x34\x56\x78" * 2 + _ssh_string(b"ssh-rsa") + modulus + _ssh_string(b"\x01\x00\x01")
        private += _ssh_string(b"\x05" * 32) * 4 + _ssh_string(b"lab")
        private += bytes(range(1, 9 - len(private) % 8)) if len(private) % 8 else b""
    elif private is None:
        private = NOISE[:64]
    body = (fk._OPENSSH_MAGIC + _ssh_string(cipher) + _ssh_string(b"none" if cipher == b"none" else b"bcrypt")
            + _ssh_string(b"") + (1).to_bytes(4, "big") + _ssh_string(public)
            + (_ssh_string(private) if private != b"missing" else b""))
    return pem(body, "OPENSSH PRIVATE KEY")


def pkcs8_ec(seed=3):
    """An EC key as OpenSSL writes PKCS #8: the curve only in the outer AlgorithmIdentifier."""
    rng = random.Random(seed)
    scalar = rng.getrandbits(256).to_bytes(32, "big")
    point = b"\x00\x04" + rng.getrandbits(512).to_bytes(64, "big")
    inner = _der(0x30, _int(1) + _der(0x04, scalar) + _der(0xa1, _der(0x03, point)))
    algorithm = _der(0x30, _der(0x06, bytes.fromhex("2a8648ce3d0201")) + _der(0x06, bytes.fromhex("2a8648ce3d030107")))
    return _der(0x30, _int(0) + algorithm + _der(0x04, inner))


def _tar(members):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def rules(report):
    return sorted((f["rule_id"], f["severity"]) for f in report["findings"])


NOISE = random.Random(9).randbytes(4096)


# ------------------------------------------------------------------ tests

def test_a_raw_rsa_key_in_an_image_is_found_confirmed_and_never_shown(tmp_path):
    der, n = rsa_der(2048)
    image = tmp_path / "panel.bin"
    image.write_bytes(NOISE + der + NOISE)
    report = fk.scan([image])
    assert rules(report) == [("FIRMWARE_PRIVATE_KEY", "HIGH")]
    finding = report["findings"][0]
    assert finding["bits"] == 2048 and finding["kind"] == "RSA" and finding["locations"] == [f"{image} @ 4096"]
    assert finding["fingerprint"] == fk._fingerprint(n.to_bytes(256, "big"))
    text = json.dumps(report)
    # No key bytes, in any spelling, reach the report.
    assert base64.b64encode(der[40:80]).decode() not in text and der[40:80].hex() not in text


def test_the_same_key_in_two_different_images_is_reported_as_shared(tmp_path):
    der, _n = rsa_der(1024, seed=3)
    (tmp_path / "model-a.bin").write_bytes(b"A" * 100 + der)
    (tmp_path / "model-b.bin").write_bytes(b"B" * 300 + der + b"B")
    (tmp_path / "copy-of-a.bin").write_bytes(b"A" * 100 + der)
    report = fk.scan([tmp_path])
    assert rules(report) == [("FIRMWARE_KEY_REUSED", "CRITICAL"), ("FIRMWARE_PRIVATE_KEY", "HIGH"),
                             ("FIRMWARE_PRIVATE_KEY", "HIGH"), ("FIRMWARE_PRIVATE_KEY", "HIGH"),
                             ("FIRMWARE_WEAK_KEY", "MEDIUM")]
    shared = report["findings"][0]
    # Two byte-identical files are one content: the key is in two different files, three paths.
    assert "2 different files" in shared["detail"] and len(shared["files"]) == 3


def test_keys_are_found_inside_nested_archives_and_compressed_streams(tmp_path):
    rsa, _n = rsa_der(1024, seed=4)
    ec = ec_der()
    rootfs = _tar([("etc/ssl/private/device.pem", pem(rsa)), ("etc/ec.der", ec)])
    update = io.BytesIO()
    with zipfile.ZipFile(update, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("payload/rootfs.tar.gz", gzip.compress(rootfs))
    image = tmp_path / "update.zip"
    image.write_bytes(update.getvalue())
    (tmp_path / "blob.img").write_bytes(NOISE + lzma.compress(NOISE + ec) + NOISE + bz2.compress(rsa))
    report = fk.scan([image, tmp_path / "blob.img"])
    kinds = {(f["rule_id"], f.get("kind")) for f in report["findings"]}
    assert ("FIRMWARE_KEY_REUSED", "RSA") in kinds and ("FIRMWARE_KEY_REUSED", "EC nistp256") in kinds
    located = {loc for f in report["findings"] if f["rule_id"] == "FIRMWARE_PRIVATE_KEY" for loc in f["locations"]}
    assert any("payload/rootfs.tar.gz > gzip@0 > etc/ssl/private/device.pem" in loc for loc in located)
    assert any(" > xz@" in loc for loc in located) and any(" > bzip2@" in loc for loc in located)


def test_a_key_seen_in_a_layer_and_in_what_it_unpacks_to_is_one_place(tmp_path):
    der, _n = rsa_der(1024, seed=5)
    image = tmp_path / "rootfs.tar"
    image.write_bytes(_tar([("key.der", der)]))     # tar stores the member's bytes as they are
    finding = next(f for f in fk.scan([image])["findings"] if f["rule_id"] == "FIRMWARE_PRIVATE_KEY")
    assert finding["locations"] == [f"{image} > key.der @ 0"]


def test_one_key_in_der_pem_and_openssh_form_has_one_name(tmp_path):
    der, n = rsa_der(2048, seed=6)
    (tmp_path / "a.bin").write_bytes(der)
    (tmp_path / "b.pem").write_bytes(pem(der))
    (tmp_path / "c").write_bytes(openssh(n))
    report = fk.scan([tmp_path])
    shared = [f for f in report["findings"] if f["rule_id"] == "FIRMWARE_KEY_REUSED"]
    assert len(shared) == 1 and "3 different files" in shared[0]["detail"]
    ssh = next(f for f in report["findings"] if f.get("file", "").endswith("/c"))
    assert ssh["ssh_fingerprint"].startswith("SHA256:") and ssh["fingerprint"] == shared[0]["fingerprint"]


def test_an_encrypted_key_is_reported_at_lower_severity(tmp_path):
    _der_bytes, n = rsa_der(2048, seed=7)
    (tmp_path / "id").write_bytes(openssh(n, cipher=b"aes256-ctr"))
    # pem() builds the armour from its label, so no literal key marker sits in this file.
    (tmp_path / "legacy.pem").write_bytes(pem(NOISE[:600], "ENCRYPTED PRIVATE KEY"))
    report = fk.scan([tmp_path])
    assert rules(report) == [("FIRMWARE_PRIVATE_KEY", "MEDIUM"), ("FIRMWARE_PRIVATE_KEY", "MEDIUM")]


@pytest.mark.parametrize("blob", [
    # Shaped like an RSA private key, but the primes do not multiply to the modulus.
    lambda: _der(0x30, b"".join(_int(v) for v in (0, (1 << 1023) + 3, 65537, 5, 7, 11, 1, 1, 1))),
    # A public key and a certificate-like SEQUENCE are not private keys.
    lambda: _der(0x30, _int(rsa_der(1024, seed=8)[1]) + _int(65537)),
    # An EC key with a scalar of the wrong length for its curve.
    lambda: _der(0x30, _int(1) + _der(0x04, b"\x01" * 31) + _der(0xa0, _der(0x06, bytes.fromhex("2a8648ce3d030107")))),
    lambda: NOISE * 4,
])
def test_look_alikes_are_not_keys(tmp_path, blob):
    image = tmp_path / "x.bin"
    image.write_bytes(NOISE + blob() + NOISE)
    assert fk.scan([image])["findings"] == []


def test_an_ec_key_without_its_public_point_is_named_for_this_run_only(tmp_path):
    (tmp_path / "a").write_bytes(ec_der(seed=11, point=False))
    (tmp_path / "b").write_bytes(b"x" + ec_der(seed=11, point=False))
    first, second = fk.scan([tmp_path]), fk.scan([tmp_path])
    assert ("FIRMWARE_KEY_REUSED", "CRITICAL") in rules(first)
    names = [f["fingerprint"] for f in first["findings"]] + [f["fingerprint"] for f in second["findings"]]
    assert all(name.startswith("HMAC:") for name in names)
    assert {f["fingerprint"] for f in first["findings"]}.isdisjoint({f["fingerprint"] for f in second["findings"]})


def test_bounds_are_reported_as_gaps(tmp_path, monkeypatch):
    monkeypatch.setattr(fk, "MAX_LAYER_BYTES", 1000)
    der, _n = rsa_der(1024, seed=12)
    (tmp_path / "big.gz").write_bytes(gzip.compress(b"\x00" * 5000 + der))
    report = fk.scan([tmp_path / "big.gz"])
    assert report["findings"] == [] and any("expands past 1000 bytes" in gap for gap in report["gaps"])
    deep = der
    for _ in range(fk.MAX_DEPTH + 1):
        deep = gzip.compress(deep)
    (tmp_path / "deep.gz").write_bytes(deep)
    monkeypatch.setattr(fk, "MAX_LAYER_BYTES", 1 << 20)
    assert any("nested deeper than" in gap for gap in fk.scan([tmp_path / "deep.gz"])["gaps"])


def test_an_encrypted_zip_member_is_a_gap_not_a_clean_result(tmp_path):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("secret.bin", b"x")
    data = bytearray(buffer.getvalue())
    data[6] |= 0x1                      # local header flag: encrypted
    central = data.find(b"PK\x01\x02")
    data[central + 8] |= 0x1            # central directory flag
    (tmp_path / "locked.zip").write_bytes(bytes(data))
    assert any("encrypted and was not read" in gap for gap in fk.scan([tmp_path / "locked.zip"])["gaps"])


def test_an_openssh_header_without_its_private_section_is_not_a_key(tmp_path):
    _der_bytes, n = rsa_der(2048, seed=13)
    (tmp_path / "header-only").write_bytes(openssh(n, private=b"missing"))
    (tmp_path / "wrong-check").write_bytes(openssh(n, private=b"\x00\x00\x00\x01\x00\x00\x00\x02" * 2))
    (tmp_path / "real").write_bytes(openssh(n))
    report = fk.scan([tmp_path])
    assert [f["file"].rsplit("/", 1)[1] for f in report["findings"]] == ["real"]
    assert len(report["gaps"]) == 2 and all("was not a key this check can read" in gap for gap in report["gaps"])


def test_a_pkcs8_ec_key_takes_its_curve_from_the_wrapper(tmp_path):
    der = pkcs8_ec()
    (tmp_path / "raw.bin").write_bytes(NOISE + der + NOISE)
    (tmp_path / "key.pem").write_bytes(pem(der, "PRIVATE KEY"))
    report = fk.scan([tmp_path])
    found = [f for f in report["findings"] if f["rule_id"] == "FIRMWARE_PRIVATE_KEY"]
    assert len(found) == 2 and {f["kind"] for f in found} == {"EC nistp256"}
    assert {f["fingerprint_basis"] for f in found} == {"ec_public_point"}
    assert ("FIRMWARE_KEY_REUSED", "CRITICAL") in rules(report) and report["gaps"] == []
    assert all(len(f["locations"]) == 1 for f in found)


def test_a_zip_after_a_firmware_header_is_opened(tmp_path):
    der, _n = rsa_der(2048, seed=14)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("etc/key.pem", pem(der))
    (tmp_path / "fw.bin").write_bytes(b"FWHDR\x01" + NOISE + buffer.getvalue())
    (tmp_path / "fw-tail.bin").write_bytes(b"FWHDR\x01" + NOISE + buffer.getvalue() + NOISE)
    report = fk.scan([tmp_path])
    files = sorted(f["file"].rsplit("/", 1)[1] for f in report["findings"] if f["rule_id"] == "FIRMWARE_PRIVATE_KEY")
    assert files == ["fw-tail.bin", "fw.bin"]
    assert all("etc/key.pem" in f["locations"][0] for f in report["findings"] if f.get("file"))


def test_a_truncated_tar_keeps_its_findings_and_reports_the_rest(tmp_path):
    der, _n = rsa_der(2048, seed=15)
    data = _tar([("a.pem", pem(der)), ("b.bin", NOISE * 4)])
    second = data.index(b"b.bin")                              # the second member's header
    (tmp_path / "cut.tar").write_bytes(data[:second + 512 + 100])  # its data cut short
    (tmp_path / "other.bin").write_bytes(der)
    report = fk.scan([tmp_path])
    assert ("FIRMWARE_KEY_REUSED", "CRITICAL") in rules(report)
    assert any("cut.tar" in gap and ("damaged" in gap or "could not be read" in gap) for gap in report["gaps"])


def test_many_false_gzip_starts_do_not_hide_an_xz_stream(tmp_path):
    der, _n = rsa_der(2048, seed=16)
    image = fk._GZIP * (fk.MAX_EMBEDDED * 4 + 1) + NOISE + lzma.compress(pem(der))
    (tmp_path / "img").write_bytes(image)
    report = fk.scan([tmp_path / "img"])
    assert ("FIRMWARE_PRIVATE_KEY", "HIGH") in rules(report)
    assert any("possible gzip starts" in gap for gap in report["gaps"])


def test_a_folder_that_cannot_be_listed_is_a_gap(tmp_path, monkeypatch):
    (tmp_path / "ok.bin").write_bytes(NOISE)
    real_walk = fk.os.walk

    def walk(top, **kwargs):
        kwargs["onerror"](PermissionError(13, "Permission denied", str(tmp_path / "locked")))
        yield from real_walk(top, **{k: v for k, v in kwargs.items() if k != "onerror"})

    monkeypatch.setattr(fk.os, "walk", walk)
    report = fk.scan([tmp_path])
    assert report["files"] == 1
    assert any("locked: folder not listed (Permission denied)" in gap for gap in report["gaps"])


def _exit(argv):
    with pytest.raises(SystemExit) as exit_:
        cli.entry(argv)
    return exit_.value.code


def test_the_command_exits_by_what_it_found(tmp_path, capsys):
    clean = tmp_path / "clean.bin"
    clean.write_bytes(NOISE)
    assert _exit(["firmware", "keys", str(clean)]) == 0
    dirty = tmp_path / "dirty.bin"
    dirty.write_bytes(rsa_der(1024, seed=13)[0])
    capsys.readouterr()
    assert _exit(["firmware", "keys", str(dirty)]) == 1
    assert json.loads(capsys.readouterr().out)["schema"] == fk.SCHEMA
    assert _exit(["firmware", "keys", str(tmp_path / "missing")]) == 2
