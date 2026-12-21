import hashlib
import os
from pathlib import Path
import shlex
import sys

import pytest

from megalodon import tool_installer as tools, zeek_install as zeek


def test_fixed_build_only_on_linux_as_user(monkeypatch):
    monkeypatch.setattr(tools, 'runtime_platform', lambda: 'linux')
    which = {'apt-get': '/usr/bin/apt-get', 'dpkg-query': '/usr/bin/dpkg-query'}.get
    argv = tools.install_command('zeek', which=which, is_root=False)
    assert argv == [sys.executable, '-I', '-u', zeek.__file__]
    assert tools.install_command('zeek', which=which, is_root=True) is None
    assert tools.install_command('zeek', which={}.get, is_root=False) is None
    assert tools.terminal_command('zeek', 'uninstall') is None
    if tools.terminal_command('zeek'):
        assert shlex.split(tools.terminal_command('zeek')) == argv
    monkeypatch.setattr(tools, 'runtime_platform', lambda: 'macos')
    assert tools.install_command('zeek', which=which, is_root=False) is None


@pytest.mark.parametrize('signer,primary', [('wrong', zeek.PRIMARY), (zeek.SIGNER, 'wrong')])
def test_reject_wrong_publisher(tmp_path, monkeypatch, signer, primary):
    (tmp_path / 'zeek.tar.gz').write_bytes(b'fixture')
    monkeypatch.setattr(zeek, 'DIGEST', hashlib.sha256(b'fixture').hexdigest())
    monkeypatch.setattr(zeek.subprocess, 'run', lambda *a, **kw: None)
    monkeypatch.setattr(zeek.subprocess, 'check_output',
                        lambda *a, **kw: f'[GNUPG:] VALIDSIG {signer} ... {primary}')
    with pytest.raises(RuntimeError, match='signer'):
        zeek.verify(tmp_path)


def test_bad_digest_stops_before_import(tmp_path, monkeypatch):
    (tmp_path / 'zeek.tar.gz').write_bytes(b'bad')
    monkeypatch.setattr(zeek.subprocess, 'run', lambda *a, **kw: pytest.fail('unexpected execution'))
    with pytest.raises(RuntimeError, match='digest'):
        zeek.verify(tmp_path)


def test_local_headers_match_runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(zeek, 'installed', lambda name: name != 'libzmq3-dev')
    monkeypatch.setattr(zeek.subprocess, 'check_output',
                        lambda argv, **kw: '/usr/lib/libzmq.so.5\n' if '-L' in argv else '4.3.5-1')
    calls = []
    (tmp_path / 'libzmq3-dev_test.deb').touch()
    monkeypatch.setattr(zeek.subprocess, 'run', lambda argv, **kw: calls.append(argv))
    options = zeek.prerequisites(tmp_path)
    assert calls[0] == ['apt-get', 'download', 'libzmq3-dev=4.3.5-1']
    assert calls[1][:2] == ['dpkg-deb', '-x']
    assert options == ['-D', 'ZeroMQ_LIBRARY=/usr/lib/libzmq.so.5',
                       '-D', f'ZeroMQ_INCLUDE_DIR={tmp_path}/dev/usr/include']


@pytest.mark.parametrize('version', ['8.0.12', '8.0.10'])
def test_staged_build_and_version_rollback(tmp_path, monkeypatch, version):
    prefix = tmp_path / '.local' / 'zeek-8.0.12'
    prefix.parent.mkdir()
    calls = []
    monkeypatch.setattr(zeek, 'prerequisites', lambda work: [])
    monkeypatch.setattr(zeek, 'verify', lambda work: calls.append('verify'))
    def run(argv, **kwargs):
        calls.append(argv[0])
        if argv[:2] == ['make', 'install']:
            target = Path(argv[2].split('=', 1)[1]) / prefix.relative_to('/') / 'bin'
            target.mkdir(parents=True)
            (target / 'zeek').touch()
    monkeypatch.setattr(zeek.subprocess, 'run', run)
    monkeypatch.setattr(zeek.subprocess, 'check_output', lambda *a, **kw: 'zeek version ' + version)
    if version == zeek.VERSION:
        zeek.build(tmp_path, prefix)
        assert (prefix / 'bin/zeek').is_file()
    else:
        with pytest.raises(RuntimeError, match='version'):
            zeek.build(tmp_path, prefix)
        assert not os.path.lexists(prefix)
    assert calls == ['curl'] * 3 + ['verify', 'tar', './configure', 'make', 'make']


@pytest.mark.skipif(not os.environ.get("MEGALODON_TEST_PRIVATE_ZEEK"),
                    reason="Opt in to replay a synthetic packet with the private build")
def test_private_sampler_replay(tmp_path):
    import struct
    import subprocess
    from megalodon.support_sensors import ZEEK_SCRIPT, summarize_zeek, zeek_binary

    prefix = Path.home() / f".local/zeek-{zeek.VERSION}"
    prefix.parent.mkdir(exist_ok=True)
    prefix.symlink_to(os.environ["MEGALODON_TEST_PRIVATE_ZEEK"], target_is_directory=True)
    binary = zeek_binary(Path.home())
    assert binary == str(Path.home() / f".local/zeek-{zeek.VERSION}/bin/zeek")
    # Ethernet, IPv4, UDP and a four-byte payload. No network access.
    ip = bytes.fromhex("450000200001000040110000c0000201c6336402")
    total = sum(struct.unpack("!10H", ip))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    ip = ip[:10] + struct.pack("!H", total ^ 65535) + ip[12:]
    frame = bytes.fromhex("0200000000010200000000020800") + ip
    frame += struct.pack("!4H", 51001, 51002, 12, 0) + b"test"
    pcap = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    pcap += struct.pack("<IIII", 1700000000, 0, len(frame), len(frame)) + frame
    subprocess.run([binary, "-r", "-", "LogAscii::use_json=T", "-e", ZEEK_SCRIPT],
                   input=pcap, cwd=tmp_path, timeout=20, check=True,
                   env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    metrics = summarize_zeek((tmp_path / "conn.log").read_bytes())
    assert [m["value"] for m in metrics] == [1, 0, 0, 1]
