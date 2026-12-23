"""Bounded pure-Python decoders for the raw block formats squashfs uses beyond the standard library.

squashfs stores each data and metadata block as one raw compressed block, never a framed stream: `lz4` blocks are
LZ4 block format (what `LZ4_decompress_safe` reads) and `lzo` blocks are LZO1X (what `lzo1x_decompress_safe` reads).
Both decoders here refuse anything that would read past the input, reach before the start of the output, or grow
the output past `limit`, so a hostile image costs at most `limit` bytes of memory and linear time.

zstd frames are read only where the standard library has a zstd module (Python 3.14 `compression.zstd`); without it
`zstd_frame` raises `CodecUnavailable`, and the caller reports a gap.
"""
from __future__ import annotations


class CodecError(ValueError):
    """The block is damaged or would exceed its bound."""


class CodecUnavailable(CodecError):
    """This Python cannot read the format."""


def _copy_match(out: bytearray, distance: int, length: int) -> None:
    """Append `length` bytes copied from `distance` back, the way LZ77 overlaps repeat a short pattern."""
    start = len(out) - distance
    if distance >= length:
        out += out[start:start + length]
    else:
        pattern = bytes(out[start:])
        out += (pattern * (length // distance + 1))[:length]


def lz4_block(src: bytes, limit: int) -> bytes:
    """Decode one LZ4 block (no frame header) of at most `limit` output bytes."""
    src = memoryview(src)
    out = bytearray()
    i, end = 0, len(src)
    if not end:
        raise CodecError('empty lz4 block')
    while True:
        if i >= end:
            raise CodecError('lz4 block ends inside a sequence')
        token = src[i]
        i += 1
        literals = token >> 4
        if literals == 15:
            while True:
                if i >= end:
                    raise CodecError('lz4 literal length runs past the block')
                more = src[i]
                i += 1
                literals += more
                if more != 255:
                    break
        if i + literals > end or len(out) + literals > limit:
            raise CodecError('lz4 literals run past the block or the bound')
        out += src[i:i + literals]
        i += literals
        if i == end:
            return bytes(out)
        if i + 2 > end:
            raise CodecError('lz4 block ends inside an offset')
        distance = src[i] | (src[i + 1] << 8)
        i += 2
        if distance == 0 or distance > len(out):
            raise CodecError('lz4 match reaches before the start of the block')
        length = token & 15
        if length == 15:
            while True:
                if i >= end:
                    raise CodecError('lz4 match length runs past the block')
                more = src[i]
                i += 1
                length += more
                if more != 255:
                    break
        length += 4
        if len(out) + length > limit:
            raise CodecError('lz4 match grows past the bound')
        _copy_match(out, distance, length)


def lzo1x(src: bytes, limit: int) -> bytes:
    """Decode one LZO1X block of at most `limit` output bytes; it must end with the end-of-stream marker."""
    src = memoryview(src)
    out = bytearray()
    i, end = 0, len(src)

    def byte() -> int:
        nonlocal i
        if i >= end:
            raise CodecError('lzo block ends early')
        value = src[i]
        i += 1
        return value

    def long_count(base: int) -> int:
        # A zero byte adds 255; the first non-zero byte ends the count.
        zeros = 0
        while True:
            value = byte()
            if value:
                return base + zeros * 255 + value
            zeros += 1
            if zeros * 255 > limit:
                raise CodecError('lzo length runs past the bound')

    def literals(count: int) -> None:
        nonlocal i
        if i + count > end or len(out) + count > limit:
            raise CodecError('lzo literals run past the block or the bound')
        out.extend(src[i:i + count])
        i += count

    def match(distance: int, length: int) -> None:
        if distance <= 0 or distance > len(out):
            raise CodecError('lzo match reaches before the start of the block')
        if len(out) + length > limit:
            raise CodecError('lzo match grows past the bound')
        _copy_match(out, distance, length)

    if end < 3:
        raise CodecError('lzo block is too short')
    state = 0
    if src[0] > 17:
        count = byte() - 17
        if count < 4:
            literals(count)
            state = count
        else:
            literals(count)
            state = 4
    while True:
        t = byte()
        if t < 16:
            if state == 0:
                count = (long_count(15) if t == 0 else t) + 3
                literals(count)
                state = 4
                continue
            if state != 4:
                distance = 1 + (t >> 2) + (byte() << 2)
                match(distance, 2)
            else:
                distance = 1 + 0x0800 + (t >> 2) + (byte() << 2)
                match(distance, 3)
            following = t & 3
        elif t >= 64:
            distance = 1 + ((t >> 2) & 7) + (byte() << 3)
            match(distance, (t >> 5) + 1)
            following = t & 3
        elif t >= 32:
            length = (long_count(31) if t & 31 == 0 else t & 31) + 2
            low, high = byte(), byte()
            word = low | (high << 8)
            match(1 + (word >> 2), length)
            following = word & 3
        else:
            length = (long_count(7) if t & 7 == 0 else t & 7) + 2
            low, high = byte(), byte()
            word = low | (high << 8)
            distance = ((t & 8) << 11) + (word >> 2)
            if distance == 0:
                if length != 3 or i != end:
                    raise CodecError('lzo end marker is malformed or followed by data')
                return bytes(out)
            match(distance + 0x4000, length)
            following = word & 3
        literals(following)
        state = following


def zstd_available() -> bool:
    """Whether this Python's standard library can read zstd (Python 3.14 and later)."""
    try:
        from compression import zstd  # noqa: F401
    except ImportError:
        return False
    return True


def zstd_frame(src: bytes, limit: int) -> bytes:
    """Decode one zstd frame of at most `limit` bytes with the standard library's zstd, where it has one."""
    try:
        from compression import zstd  # Python 3.14+
    except ImportError as exc:
        raise CodecUnavailable('zstd needs Python 3.14 or later') from exc
    decoder = zstd.ZstdDecompressor()
    try:
        out = decoder.decompress(src, max_length=limit + 1)
    except zstd.ZstdError as exc:
        raise CodecError('zstd block could not be decompressed') from exc
    if len(out) > limit or not decoder.eof or decoder.unused_data:
        raise CodecError('zstd block is damaged or grows past the bound')
    return out
