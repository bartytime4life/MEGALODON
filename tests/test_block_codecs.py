"""Pure-Python lz4 and lzo block decoders: known blocks decode byte for byte, and damage, truncation and bound
overruns raise CodecError (never another exception, never output past the bound).

The vectors were made once with the reference C libraries (python-lz4 4.x block mode and python-lzo 1.x lzo1x_1 /
lzo1x_999, raw blocks without a header) from the inputs below. They cover literal runs short and long, matches near,
2 KiB-plus (the 3-byte match after a literal run) and past 16 KiB, long length counts, overlapping copies and the
end-of-stream marker. Only the compressed bytes are stored: the inputs are rebuilt from a fixed seed."""
from __future__ import annotations

import random

import pytest

from megalodon import block_codecs as bc


def inputs() -> dict[str, bytes]:
    r = random.Random(3)
    x = b'\x91\x92\x93'
    rest = r.randbytes(64)
    return {
        'near-after-literals': x + bytes(2100) + b'LMNOP' + x + b'END!',
        'far-repeat': rest + bytes(range(256)) * 70 + rest,
        'mixed': r.randbytes(300) + b'abc' * 400 + r.randbytes(5) + b'abcd' * 3 + r.randbytes(2) + b'q' * 40
                 + r.randbytes(1) + b'xyzxyz' + b'tail',
        'short': b'ababababab' + b'c',
        'two-byte-repeats': b''.join(r.randbytes(3) + b'ZQ' for _ in range(40)),
    }


VECTORS = [
    ('lzo', 'near-after-literals', bytes.fromhex(''.join((
        '039192930000002000000000000000001300000e00000000004c4d4e4f50919293454e4421110000'
    )))),
    ('lzo', 'near-after-literals', bytes.fromhex(''.join((
        '15919293002000000000000000e6000020120000024c4d4e4f500c0e01454e4421110000'
    )))),
    ('lz4', 'near-after-literals', bytes.fromhex(''.join((
        '4f919293000100ffffffffffffffff28c04c4d4e4f50919293454e4421'
    )))),
    ('lz4hc', 'near-after-literals', bytes.fromhex(''.join((
        '4f919293000100ffffffffffffffff28c04c4d4e4f50919293454e4421'
    )))),
    ('lzo', 'far-repeat', bytes.fromhex(''.join((
        '00004dfd3feb3c9250b7974a9b528b69636321a461b55ef55b7beafd809a9a9e925b79a6342fa0fdb8b294d97fc6103d9208'
        '9b25fa5e039f52a8e8a95f64d6589c1f78000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20'
        '2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152'
        '535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8081828384'
        '85868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6'
        'b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8'
        'e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f101112131415161718191a'
        '1b1c1d2000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
        '000000000000000000000000000000000000000000000006fc031023001900023d92089b25fa5e039f52a8e8a95f64d6589c'
        '1f78110000'
    )))),
    ('lzo', 'far-repeat', bytes.fromhex(''.join((
        '00002ffd3feb3c9250b7974a9b528b69636321a461b55ef55b7beafd809a9a9e925b79a6342fa0fdb8b294d97fc6103d9208'
        '9b25fa5e039f52a8e8a95f64d6589c1f78000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20'
        '2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152'
        '535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8081828384'
        '85868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6'
        'b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8'
        'e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff2000000000000000e6fc032000000000000000e6fc032000000000'
        '000000e6fc032000000000000000e6fc032000000000000000e6fc032000000000000000e6fc032000000000000000e6fc03'
        '2000000000000000e6fc032000000000e3fc0310370019110000'
    )))),
    ('lz4', 'far-repeat', bytes.fromhex(''.join((
        'ffff32fd3feb3c9250b7974a9b528b69636321a461b55ef55b7beafd809a9a9e925b79a6342fa0fdb8b294d97fc6103d9208'
        '9b25fa5e039f52a8e8a95f64d6589c1f78000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20'
        '2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152'
        '535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8081828384'
        '85868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6'
        'b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8'
        'e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff0001ffffffffffffffffffffffffffffffffffffffffffffffffff'
        'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff320f40462850'
        'd6589c1f78'
    )))),
    ('lz4hc', 'far-repeat', bytes.fromhex(''.join((
        'ffff32fd3feb3c9250b7974a9b528b69636321a461b55ef55b7beafd809a9a9e925b79a6342fa0fdb8b294d97fc6103d9208'
        '9b25fa5e039f52a8e8a95f64d6589c1f78000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20'
        '2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152'
        '535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8081828384'
        '85868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6'
        'b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8'
        'e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff0001ffffffffffffffffffffffffffffffffffffffffffffffffff'
        'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff320f40462850'
        'd6589c1f78'
    )))),
    ('lzo', 'mixed', bytes.fromhex(''.join((
        '00004244066542ec38008d331dfd3b272416317694e2fe860397b774306378b5437d8a755622d6d7a0b48cb048f279829caa'
        '652af899a3e1f16bdc45cc8e26863d5f3b7f3a86a244b9d026843738deb48d03ed3034ef8590e4d26399aec2bd13a8e00358'
        '9fe1ab3edaf8c6515d6410246fce2892601bc222871ef56a4d5297d238f40a9fe01f4dd917b3c7ce62f0074384d5d2603193'
        'dd4c79f944961506791781419820d804b84f628feb38e0f9e0ee503a638930d1b67080c1c95e1fcdebdb9a4b6d53521c65b3'
        '7666ba715b08cd045ab09372afd2710ad9cef6889c82ef9f985722dd67fde043b2925d1cc4f218dfdd2f09fbdace22f4adb0'
        '7edc748c37be0e0b42c8b429f7e2e40aacca4da86f43bf6ac7a1056ca05b10f0da8f0d104d8b63d06b10adda81a5c15ed585'
        '21c86261626361626361626361626361626361626361626361626361626361626361626361626361626320000000006c5000'
        '067b27f3925961626364ef00ba8871200300000b7171719578797a78797a7461696c110000'
    )))),
    ('lzo', 'mixed', bytes.fromhex(''.join((
        '00001e44066542ec38008d331dfd3b272416317694e2fe860397b774306378b5437d8a755622d6d7a0b48cb048f279829caa'
        '652af899a3e1f16bdc45cc8e26863d5f3b7f3a86a244b9d026843738deb48d03ed3034ef8590e4d26399aec2bd13a8e00358'
        '9fe1ab3edaf8c6515d6410246fce2892601bc222871ef56a4d5297d238f40a9fe01f4dd917b3c7ce62f0074384d5d2603193'
        'dd4c79f944961506791781419820d804b84f628feb38e0f9e0ee503a638930d1b67080c1c95e1fcdebdb9a4b6d53521c65b3'
        '7666ba715b08cd045ab09372afd2710ad9cef6889c82ef9f985722dd67fde043b2925d1cc4f218dfdd2f09fbdace22f4adb0'
        '7edc748c37be0e0b42c8b429f7e2e40aacca4da86f43bf6ac7a1056ca05b10f0da8f0d104d8b63d06b10adda81a5c15ed585'
        '21c8626162632000000000900800027b27f392595d0064ef00ba887120060000019578797a4800017461696c110000'
    )))),
    ('lz4', 'mixed', bytes.fromhex(''.join((
        'ffff2144066542ec38008d331dfd3b272416317694e2fe860397b774306378b5437d8a755622d6d7a0b48cb048f279829caa'
        '652af899a3e1f16bdc45cc8e26863d5f3b7f3a86a244b9d026843738deb48d03ed3034ef8590e4d26399aec2bd13a8e00358'
        '9fe1ab3edaf8c6515d6410246fce2892601bc222871ef56a4d5297d238f40a9fe01f4dd917b3c7ce62f0074384d5d2603193'
        'dd4c79f944961506791781419820d804b84f628feb38e0f9e0ee503a638930d1b67080c1c95e1fcdebdb9a4b6d53521c65b3'
        '7666ba715b08cd045ab09372afd2710ad9cef6889c82ef9f985722dd67fde043b2925d1cc4f218dfdd2f09fbdace22f4adb0'
        '7edc748c37be0e0b42c8b429f7e2e40aacca4da86f43bf6ac7a1056ca05b10f0da8f0d104d8b63d06b10adda81a5c15ed585'
        '21c8626162630300ffffffff9e947b27f392596162636404003fba8871010014b09578797a78797a7461696c'
    )))),
    ('lz4hc', 'mixed', bytes.fromhex(''.join((
        'ffff2144066542ec38008d331dfd3b272416317694e2fe860397b774306378b5437d8a755622d6d7a0b48cb048f279829caa'
        '652af899a3e1f16bdc45cc8e26863d5f3b7f3a86a244b9d026843738deb48d03ed3034ef8590e4d26399aec2bd13a8e00358'
        '9fe1ab3edaf8c6515d6410246fce2892601bc222871ef56a4d5297d238f40a9fe01f4dd917b3c7ce62f0074384d5d2603193'
        'dd4c79f944961506791781419820d804b84f628feb38e0f9e0ee503a638930d1b67080c1c95e1fcdebdb9a4b6d53521c65b3'
        '7666ba715b08cd045ab09372afd2710ad9cef6889c82ef9f985722dd67fde043b2925d1cc4f218dfdd2f09fbdace22f4adb0'
        '7edc748c37be0e0b42c8b429f7e2e40aacca4da86f43bf6ac7a1056ca05b10f0da8f0d104d8b63d06b10adda81a5c15ed585'
        '21c8626162630300ffffffff9e947b27f392596162636404003fba8871010014b09578797a78797a7461696c'
    )))),
    ('lzo', 'short', bytes.fromhex(''.join((
        '1c6162616261626162616263110000'
    )))),
    ('lzo', 'short', bytes.fromhex(''.join((
        '136162e50063110000'
    )))),
    ('lz4', 'short', bytes.fromhex(''.join((
        'b06162616261626162616263'
    )))),
    ('lz4hc', 'short', bytes.fromhex(''.join((
        'b06162616261626162616263'
    )))),
    ('lzo', 'two-byte-repeats', bytes.fromhex(''.join((
        'd9e456685a518691955a51ae7d3b5a51c479e75a513b36565a516196ae5a51556dea5a5161cfed5a514956075a51113ddb5a'
        '517b99475a517fb1fd5a51f8169b5a5195d8ab5a519310b25a51e5c0295a517dd8b25a51bd52dc5a51508e535a512ff2f65a'
        '512cb18a5a51279ae75a51ae6b925a5107b1915a51b6a41a5a51b6bcb65a5194cfa75a51490c365a51b50aa25a5141e4d45a'
        '5149f2fc5a5104d3925a51ad5f445a51f8f2485a51f6da1f5a51f33e105a5171647b5a51f99bda5a51ac85a35a51ed63fd5a'
        '51110000'
    )))),
    ('lzo', 'two-byte-repeats', bytes.fromhex(''.join((
        '32e456685a518691955a51ae7d3b5a51c479e75a513b36565a516196ae5a51556dea4601cfed03014956070301113ddb0301'
        '7b994703017fb1fd0301f8169b030195d8ab03019310b20301e5c02902017dd84701bd52dc0301508e5303012ff2f603012c'
        'b18a0201279a470bae6b92030107b1910301b6a41a5200bcb6030194cfa75a0b0c360301b50aa2030141e4d45a01f2fc0201'
        '04d35305ad5f44420df2480301f6da1f0301f33e10030171647b0301f99bda0301ac85a30201ed634c11110000'
    )))),
    ('lz4', 'two-byte-repeats', bytes.fromhex(''.join((
        'f0b9e456685a518691955a51ae7d3b5a51c479e75a513b36565a516196ae5a51556dea5a5161cfed5a514956075a51113ddb'
        '5a517b99475a517fb1fd5a51f8169b5a5195d8ab5a519310b25a51e5c0295a517dd8b25a51bd52dc5a51508e535a512ff2f6'
        '5a512cb18a5a51279ae75a51ae6b925a5107b1915a51b6a41a5a51b6bcb65a5194cfa75a51490c365a51b50aa25a5141e4d4'
        '5a5149f2fc5a5104d3925a51ad5f445a51f8f2485a51f6da1f5a51f33e105a5171647b5a51f99bda5a51ac85a35a51ed63fd'
        '5a51'
    )))),
    ('lz4hc', 'two-byte-repeats', bytes.fromhex(''.join((
        'f0b9e456685a518691955a51ae7d3b5a51c479e75a513b36565a516196ae5a51556dea5a5161cfed5a514956075a51113ddb'
        '5a517b99475a517fb1fd5a51f8169b5a5195d8ab5a519310b25a51e5c0295a517dd8b25a51bd52dc5a51508e535a512ff2f6'
        '5a512cb18a5a51279ae75a51ae6b925a5107b1915a51b6a41a5a51b6bcb65a5194cfa75a51490c365a51b50aa25a5141e4d4'
        '5a5149f2fc5a5104d3925a51ad5f445a51f8f2485a51f6da1f5a51f33e105a5171647b5a51f99bda5a51ac85a35a51ed63fd'
        '5a51'
    )))),
]

DECODERS = {'lzo': bc.lzo1x, 'lz4': bc.lz4_block, 'lz4hc': bc.lz4_block}


@pytest.mark.parametrize('kind, name, block', VECTORS, ids=[f'{k}-{n}-{i}' for i, (k, n, _b) in enumerate(VECTORS)])
def test_reference_blocks_decode_byte_for_byte(kind, name, block):
    expected = inputs()[name]
    assert DECODERS[kind](block, len(expected)) == expected


@pytest.mark.parametrize('kind, name, block', VECTORS, ids=[f'{k}-{n}-{i}' for i, (k, n, _b) in enumerate(VECTORS)])
def test_a_bound_below_the_decoded_size_is_refused(kind, name, block):
    with pytest.raises(bc.CodecError):
        DECODERS[kind](block, len(inputs()[name]) - 1)


def test_damage_and_truncation_raise_codec_error_only():
    rng = random.Random(11)
    expected = inputs()
    for kind, name, block in VECTORS:
        decode, limit = DECODERS[kind], len(expected[name])
        for _ in range(60):
            damaged = bytearray(block)
            damaged[rng.randrange(len(damaged))] ^= rng.randrange(1, 256)
            for candidate in (bytes(damaged), block[:rng.randrange(len(block))]):
                try:
                    out = decode(candidate, limit)
                except bc.CodecError:
                    continue
                assert len(out) <= limit


@pytest.mark.parametrize('block, message', [
    (b'', 'empty'),
    (b'\x10', 'run past'),               # one literal promised, none present
    (b'\x10a\x01', 'ends inside an offset'),
    (b'\x00\x01\x00', 'before the start'),  # a match with nothing decoded yet
    (b'\xf0', 'literal length'),         # extended literal length with no count byte
])
def test_malformed_lz4_blocks_say_why(block, message):
    with pytest.raises(bc.CodecError, match=message):
        bc.lz4_block(block, 100)


def test_lz4_overlapping_match_repeats_a_short_pattern():
    # literals 'ab', then a 10-byte match two bytes back, then the last literal 'c'
    block = bytes([0x26]) + b'ab' + b'\x02\x00' + bytes([0x10]) + b'c'
    assert bc.lz4_block(block, 13) == b'ab' * 6 + b'c'


@pytest.mark.parametrize('block, message', [
    (b'\x11\x00', 'too short'),
    (b'\x20ab\x11\x00\x00', 'run past'),             # first-run literal count promises more than is there
    (b'\x15abcd\x11\x00\x00!', 'followed by data'),    # bytes after the end marker
    (b'\x15abcd\x40\x10\x11\x00\x00', 'before the start'),
    (b'\x15abcd', 'ends early'),                       # no end marker
])
def test_malformed_lzo_blocks_say_why(block, message):
    with pytest.raises(bc.CodecError, match=message):
        bc.lzo1x(block, 100)


def test_a_huge_lzo_length_count_stops_at_the_bound():
    block = b'\x00' + b'\x00' * 50 + b'\x01'          # literal run of 15 + 50*255 + 1 + 3 bytes
    with pytest.raises(bc.CodecError, match='bound'):
        bc.lzo1x(block, 1000)


def test_zstd_is_read_or_reported_unavailable():
    try:
        from compression import zstd
    except ImportError:
        with pytest.raises(bc.CodecUnavailable, match=r'3\.14'):
            bc.zstd_frame(b'\x28\xb5\x2f\xfd', 10)
        return
    data = b'firmware ' * 100
    frame = zstd.compress(data)
    assert bc.zstd_frame(frame, len(data)) == data
    with pytest.raises(bc.CodecError):
        bc.zstd_frame(frame, len(data) - 1)
    with pytest.raises(bc.CodecError):
        bc.zstd_frame(frame + b'x', len(data))
