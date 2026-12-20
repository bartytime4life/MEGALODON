"""Web addresses from DEX string tables, and the APK check's APK_CLEARTEXT_ENDPOINT. Synthetic DEX files only."""
from __future__ import annotations

import struct

import pytest

from megalodon import apk_review, dex_strings
from megalodon.dex_strings import DexError

from test_apk_review import manifest, write_apk


def uleb(value):
    out = bytearray()
    while True:
        byte = value & 0x7f
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def build_dex(texts):
    """A DEX header and string table, nothing else: enough for the string reader."""
    header = bytearray(0x70)
    header[:8] = b"dex\n035\0"
    struct.pack_into("<I", header, 0x28, 0x12345678)
    table_at = 0x70
    data_at = table_at + 4 * len(texts)
    table, data = bytearray(), bytearray()
    for text in texts:
        table += struct.pack("<I", data_at + len(data))
        raw = text.encode()
        data += uleb(len(text)) + raw + b"\0"
    struct.pack_into("<II", header, 0x38, len(texts), table_at)
    blob = bytes(header + table + data)
    return blob[:0x20] + struct.pack("<I", len(blob)) + blob[0x24:]


TEXTS = ["Lcom/example/Main;", "https://api.example.net/v2/login", "http://tracker.example.org/beacon?id=",
         "see http://schemas.android.com/apk/res/android", "http://10.0.2.2:8080/debug", "http://localhost/x",
         "HTTPS://cdn.example.net/a.js", "http://[2001:db8::1]/p", "ftp://files.example.org/x"]


def test_strings_are_read_from_the_table():
    assert dex_strings.strings(build_dex(TEXTS)) == TEXTS
    assert dex_strings.strings(build_dex([])) == []


def test_endpoints_keep_real_hosts_and_leave_out_namespaces_and_local_ones():
    found = dex_strings.endpoints(TEXTS)
    assert found["https"] == ["api.example.net"]
    assert found["http"] == ["2001:db8::1", "tracker.example.org"]
    assert found["urls_found"] == 6 and found["http_more"] == 0


@pytest.mark.parametrize("damage", [
    lambda d: b"notdex!!" + d[8:],
    lambda d: d[:0x28] + struct.pack("<I", 0x78563412) + d[0x2c:],
    lambda d: d[:0x38] + struct.pack("<II", 10 ** 6, 0x70) + d[0x40:],
    lambda d: d[:0x38] + struct.pack("<II", 3, len(d)) + d[0x40:],
    lambda d: d[:0x70] + struct.pack("<I", 10 ** 8) + d[0x74:],
    lambda d: d[:0x40],
])
def test_a_damaged_dex_is_a_dex_error(damage):
    with pytest.raises(DexError):
        dex_strings.strings(damage(build_dex(TEXTS)))


def test_java_feature_names_written_as_urls_are_not_hosts():
    # From a real APK: javax.xml.transform feature identifiers look like http:// URLs but end in a class name.
    texts = ["http://javax.xml.transform.dom.DOMSource/feature", "http://javax.xml.XMLConstants/feature/secure",
             "http://tracker.example.org/x", "http://203.0.113.9/a", "http://intranet/x"]
    assert dex_strings.endpoints(texts)["http"] == ["203.0.113.9", "tracker.example.org"]


def test_a_run_on_length_is_refused():
    data = bytearray(build_dex(["x"]))
    at = struct.unpack_from("<I", data, 0x70)[0]
    data[at:] = b"\xff" * (len(data) - at)
    with pytest.raises(DexError):
        dex_strings.strings(bytes(data))


def test_the_apk_check_lists_web_addresses_and_flags_plain_http(tmp_path):
    path = write_apk(tmp_path / "app.apk", manifest(application=[("allowBackup", False)]))
    import zipfile
    with zipfile.ZipFile(path, "a") as archive:
        archive.writestr("classes2.dex", build_dex(TEXTS))
    result = apk_review.check(path)
    assert result["web_addresses"]["https"] == ["api.example.net"]
    assert result["web_addresses"]["dex_files"] == 1
    endpoint = [f for f in result["findings"] if f["rule_id"] == "APK_CLEARTEXT_ENDPOINT"]
    assert len(endpoint) == 1 and endpoint[0]["severity"] == "LOW"
    assert "2 hosts: 2001:db8::1, tracker.example.org" in endpoint[0]["detail"]
    # The 8-byte stand-in classes.dex of the shared fixture is named as a gap, not skipped.
    assert any(g.startswith("classes.dex could not be read as DEX") for g in result["gaps"])


def test_an_apk_with_only_https_has_no_endpoint_finding(tmp_path):
    path = write_apk(tmp_path / "app.apk", manifest(application=[("allowBackup", False)]))
    import zipfile
    with zipfile.ZipFile(path, "a") as archive:
        archive.writestr("classes2.dex", build_dex(["https://api.example.net/"]))
    result = apk_review.check(path)
    assert not [f for f in result["findings"] if f["rule_id"] == "APK_CLEARTEXT_ENDPOINT"]
