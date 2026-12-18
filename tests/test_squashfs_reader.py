"""squashfs 4.0 reader: files come back byte for byte, damage and bounds are gaps, and the firmware key check sees keys
inside a root filesystem. Images are built in memory (tools/squashfs_fixture.py); when mksquashfs is installed, real
images with fragments, extended inodes and xz/lzma blocks are read too."""
from __future__ import annotations

from pathlib import Path
import random
import shutil
import struct
import subprocess
import sys

import pytest

from megalodon import firmware_keys as fk
from megalodon import squashfs_reader as sr

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import squashfs_fixture  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_firmware_keys import NOISE, pem, rsa_der, rules  # noqa: E402

RNG = random.Random(4)
FILES = {
    'etc/hosts': b'127.0.0.1 localhost\n',
    'etc/empty': b'',
    'usr/lib/blob.bin': RNG.randbytes(10_000),
    'usr/share/text': b'firmware ' * 3000,
    **{f'var/many/f{i}': str(i).encode() for i in range(300)},
}


def _read(image, *, limit=1 << 24, room=1 << 24, max_files=10_000):
    gaps = []
    files = dict(sr.Image(image, limit=limit).files(max_files=max_files, room=lambda: room, gaps=gaps, where='img'))
    return files, gaps


@pytest.mark.parametrize('compress', [True, False])
def test_every_file_comes_back_byte_for_byte(compress):
    files, gaps = _read(squashfs_fixture.build(FILES, compress=compress))
    assert files == FILES and gaps == []


@pytest.mark.parametrize('compressor', ['lz4', 'lzo'])
def test_lz4_and_lzo_images_come_back_byte_for_byte(compressor):
    image = squashfs_fixture.build(FILES, compressor=compressor)
    assert sr.Image(image, limit=1 << 24).compressor == compressor
    files, gaps = _read(image)
    assert files == FILES and gaps == []


def _has_stdlib_zstd() -> bool:
    from megalodon.block_codecs import zstd_available
    return zstd_available()


def test_bounds_are_gaps_not_silence():
    image = squashfs_fixture.build(FILES)
    files, gaps = _read(image, max_files=10)
    assert len(files) == 10 and any('more than 10 files' in gap for gap in gaps)
    files, gaps = _read(image, room=100)
    assert all(len(data) <= 100 for data in files.values())
    assert any('usr/lib/blob.bin is larger than 100 bytes' in gap for gap in gaps)
    with pytest.raises(sr.SquashfsError, match='tables are larger'):
        _read(image, limit=64)


@pytest.mark.parametrize('damage, message', [
    (lambda image: image[:len(image) // 2], 'cut short'),
    (lambda image: image[:20] + struct.pack('<H', 7) + image[22:], 'compressor 7 compression is not read'),
])
def test_an_unreadable_image_says_why(damage, message):
    with pytest.raises(sr.SquashfsError, match=message):
        sr.Image(damage(squashfs_fixture.build(FILES)), limit=1 << 24)


def test_big_endian_and_look_alikes_are_not_read():
    image = squashfs_fixture.build(FILES)
    assert sr.looks_like(image) and not sr.looks_like(b'sqsh' + image[4:]) and not sr.looks_like(b'hsqs' + NOISE)


def test_damaged_data_inside_a_readable_image_is_a_gap():
    image = bytearray(squashfs_fixture.build({'a/ok': b'fine', 'b/bad': RNG.randbytes(300) * 20}))
    start = image.index(b'fine') + 4                 # data blocks sit after the superblock in file order: b/bad next
    image[start + 2:start + 22] = b'\xff' * 20       # damage b/bad's compressed block
    files, gaps = _read(bytes(image))
    assert files.get('a/ok') == b'fine' and 'b/bad' not in files
    assert any('squashfs /b/bad not read' in gap for gap in gaps)


def test_a_key_in_a_squashfs_root_filesystem_is_found_with_its_path(tmp_path):
    der, _n = rsa_der(2048, seed=21)
    rootfs = squashfs_fixture.build({'etc/ssl/private/device.pem': pem(der), 'bin/sh': NOISE})
    (tmp_path / 'fw.bin').write_bytes(b'UIMG' + NOISE + rootfs + NOISE)   # rootfs after a kernel, as in flash dumps
    (tmp_path / 'rootfs.sqfs').write_bytes(rootfs)
    report = fk.scan([tmp_path])
    assert ('FIRMWARE_KEY_REUSED', 'CRITICAL') in rules(report)
    places = {f['file'].rsplit('/', 1)[1]: f['locations'] for f in report['findings'] if f.get('file')}
    assert places['rootfs.sqfs'] == [f'{tmp_path}/rootfs.sqfs > /etc/ssl/private/device.pem @ 0']
    assert places['fw.bin'] == [f'{tmp_path}/fw.bin > squashfs@{4 + len(NOISE)}:/etc/ssl/private/device.pem @ 0']


def test_an_unreadable_squashfs_is_a_gap_in_the_report(tmp_path):
    image = bytearray(squashfs_fixture.build({'k': b'x'}))
    image[20:22] = struct.pack('<H', 9)
    (tmp_path / 'odd.sqfs').write_bytes(bytes(image))
    report = fk.scan([tmp_path / 'odd.sqfs'])
    assert report['findings'] == [] and any('compressor 9 compression is not read' in gap for gap in report['gaps'])


def test_a_block_in_the_wrong_format_is_a_gap_not_a_crash():
    image = bytearray(squashfs_fixture.build({'a/blob': RNG.randbytes(3000) * 3}))
    image[20:22] = struct.pack('<H', 3)                 # zlib blocks labelled lzo
    files, gaps = _read(bytes(image))
    assert 'a/blob' not in files and any('squashfs /a/blob not read' in gap for gap in gaps)


@pytest.mark.skipif(_has_stdlib_zstd(), reason='this Python reads zstd')
def test_zstd_without_a_stdlib_reader_is_a_gap_that_names_the_python(tmp_path):
    image = bytearray(squashfs_fixture.build({'a/blob': RNG.randbytes(3000) * 3}))
    image[20:22] = struct.pack('<H', 6)
    (tmp_path / 'z.sqfs').write_bytes(bytes(image))
    report = fk.scan([tmp_path / 'z.sqfs'])
    assert any('zstd compression is not read: zstd needs Python 3.14' in gap for gap in report['gaps'])


@pytest.mark.skipif(shutil.which('mksquashfs') is None, reason='mksquashfs is not installed')
@pytest.mark.parametrize('options', [['-comp', 'gzip'], ['-comp', 'xz'], ['-comp', 'lzma'], ['-no-fragments'],
                                     ['-noI', '-noD', '-noF'], ['-comp', 'lzo'], ['-comp', 'lz4'],
                                     ['-comp', 'lz4', '-Xhc'],
                                     pytest.param(['-comp', 'zstd'], marks=pytest.mark.skipif(
                                         not _has_stdlib_zstd(), reason='zstd needs Python 3.14'))])
def test_images_made_by_mksquashfs_read_the_same(tmp_path, options):
    root = tmp_path / 'root'
    for name, content in FILES.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(content)
    (root / 'hard').hardlink_to(root / 'usr/lib/blob.bin')            # two links: an extended file inode
    der, _n = rsa_der(2048, seed=22)
    (root / 'etc/key.der').write_bytes(der)
    image = tmp_path / 'img.sqfs'
    subprocess.run(['mksquashfs', str(root), str(image), '-quiet', '-noappend', *options], check=True,
                   capture_output=True)
    expected = {**FILES, 'hard': FILES['usr/lib/blob.bin'], 'etc/key.der': der}
    files, gaps = _read(image.read_bytes())
    assert files == expected and gaps == []
    report = fk.scan([image])
    assert [f['locations'] for f in report['findings'] if f['rule_id'] == 'FIRMWARE_PRIVATE_KEY'] == [
        [f'{image} > /etc/key.der @ 0']]
    assert not any('compressed streams' in gap for gap in report['gaps'])     # xz blocks are not reopened as streams
