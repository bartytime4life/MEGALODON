"""Read-only, bounded reader for squashfs 4.0 images: the regular files inside, with their paths.

Most Linux firmware keeps its root filesystem in squashfs, so keys left in `/etc` of an image sit behind it. This
reader lists directories and reads file contents in pure Python; it never mounts, runs or writes anything. gzip, xz
and the legacy lzma compressor are read with the standard library, lzo and lz4 with the bounded decoders in
megalodon/block_codecs.py, and zstd where the standard library has it (Python 3.14 and later). zstd images on an
older Python, big-endian (pre-4.0) images, and anything damaged or past a bound are reported as gaps by the caller,
never as an empty filesystem.

Layout (squashfs 4.0, little-endian): a 96-byte superblock; metadata blocks (a 2-byte header, at most 8 KiB
uncompressed) for the inode and directory tables; data blocks listed per file; tail ends kept in shared fragments.
"""
from __future__ import annotations

import lzma
import struct
import zlib

from megalodon import block_codecs

MAGIC = b'hsqs'
SUPERBLOCK = struct.Struct('<4sIIIIHHHHHHQQQQQQQQ')
METADATA_MAX = 8192
NO_FRAGMENT = 0xFFFFFFFF
COMPRESSORS = {1: 'gzip', 2: 'lzma', 3: 'lzo', 4: 'xz', 5: 'lz4', 6: 'zstd'}
READABLE = {'gzip', 'lzma', 'lzo', 'xz', 'lz4', 'zstd'}
_FILE, _DIR, _EXT_FILE, _EXT_DIR = 2, 1, 9, 8


class SquashfsError(ValueError):
    """The image cannot be read; the message says why."""


def looks_like(data, at: int = 0) -> bool:
    """A squashfs 4.0 superblock at `at`, checked well enough to try reading it."""
    if at + SUPERBLOCK.size > len(data) or bytes(data[at:at + 4]) != MAGIC:
        return False
    fields = SUPERBLOCK.unpack_from(data, at)
    block_size, block_log, major = fields[3], fields[6], fields[9]
    return major == 4 and 12 <= block_log <= 20 and block_size == 1 << block_log


def _decompress(name: str, raw: bytes, limit: int) -> bytes:
    try:
        if name == 'gzip':
            out = zlib.decompressobj().decompress(raw, limit + 1)
        elif name == 'xz':
            out = lzma.LZMADecompressor(lzma.FORMAT_XZ).decompress(raw, limit + 1)
        elif name == 'lzma':
            out = lzma.LZMADecompressor(lzma.FORMAT_ALONE).decompress(raw, limit + 1)
        elif name == 'lz4':
            out = block_codecs.lz4_block(raw, limit)
        elif name == 'lzo':
            out = block_codecs.lzo1x(raw, limit)
        elif name == 'zstd':
            out = block_codecs.zstd_frame(raw, limit)
        else:
            raise SquashfsError(f'{name} compression is not read')
    except block_codecs.CodecUnavailable as exc:
        raise SquashfsError(f'{name} compression is not read: {exc}') from exc
    except (zlib.error, lzma.LZMAError, EOFError, ValueError) as exc:
        raise SquashfsError(f'a {name} block could not be decompressed') from exc
    if len(out) > limit:
        raise SquashfsError('a block decompresses past its stated size')
    return out


class Image:
    """One squashfs image inside `data` at `at`. `limit` bounds all metadata read and every file returned."""

    def __init__(self, data, at: int = 0, *, limit: int):
        if not looks_like(data, at):
            raise SquashfsError('not a squashfs 4.0 image')
        (_magic, self.inode_count, _mtime, self.block_size, self.fragment_count, compressor, _log, self.flags,
         _ids, _major, _minor, self.root, self.bytes_used, _id_table, _xattr, self.inode_table, self.dir_table,
         self.fragment_table, _export) = SUPERBLOCK.unpack_from(data, at)
        self.compressor = COMPRESSORS.get(compressor, f'compressor {compressor}')
        if self.compressor not in READABLE:
            raise SquashfsError(f'{self.compressor} compression is not read')
        if self.compressor == 'zstd' and not block_codecs.zstd_available():
            raise SquashfsError('zstd compression is not read: zstd needs Python 3.14 or later')
        if self.bytes_used > len(data) - at:
            raise SquashfsError('the image is cut short')
        self.view = memoryview(data)[at:at + self.bytes_used]
        self.limit = limit
        self.metadata_read = 0
        if not self.inode_table < self.dir_table <= self.bytes_used:
            raise SquashfsError('the inode and directory tables are out of order')
        self.inodes, self.inode_starts = self._table(self.inode_table, self.dir_table)
        self.dirs, self.dir_starts = self._table(self.dir_table, self._directory_end(_export, _id_table, _xattr))
        self.fragments = self._fragments()

    def _directory_end(self, *tables: int) -> int:
        """Where the directory table stops: at the first metadata block or index of any table after it."""
        ends = [self.bytes_used]
        for table in (self.fragment_table, *tables):
            if self.dir_table < table < self.bytes_used:
                ends.append(table)
                if table + 8 <= len(self.view):
                    first = int.from_bytes(self.view[table:table + 8], 'little')
                    if self.dir_table < first < table:
                        ends.append(first)
        return min(ends)


    # ---------------------------------------------------------------- metadata

    def _metadata_block(self, at: int) -> tuple[bytes, int]:
        if at + 2 > len(self.view):
            raise SquashfsError('a metadata block lies past the end of the image')
        header = int.from_bytes(self.view[at:at + 2], 'little')
        size, stored = header & 0x7FFF, bool(header & 0x8000)
        if not size or at + 2 + size > len(self.view):
            raise SquashfsError('a metadata block is damaged')
        raw = bytes(self.view[at + 2:at + 2 + size])
        out = raw if stored else _decompress(self.compressor, raw, METADATA_MAX)
        if len(out) > METADATA_MAX:
            raise SquashfsError('a metadata block is larger than 8 KiB')
        return out, at + 2 + size

    def _table(self, start: int, end: int) -> tuple[bytes, dict[int, int]]:
        """Every metadata block from `start` to `end`, joined; and where each block starts in the joined bytes."""
        parts, starts, at, total = [], {}, start, 0
        while at < end:
            starts[at - start] = total
            block, at = self._metadata_block(at)
            total += len(block)
            self.metadata_read += len(block)
            if self.metadata_read > self.limit:
                raise SquashfsError(f'its tables are larger than {self.limit} bytes')
            parts.append(block)
        return b''.join(parts), starts

    def _fragments(self) -> list[tuple[int, int]]:
        if not self.fragment_count or self.fragment_table == 0xFFFFFFFFFFFFFFFF:
            return []
        if self.fragment_count > 1 << 20:
            raise SquashfsError('it claims too many fragments')
        blocks = (self.fragment_count + 511) // 512
        at = self.fragment_table
        if at + 8 * blocks > len(self.view):
            raise SquashfsError('its fragment table lies past the end of the image')
        entries = b''
        for index in range(blocks):
            pointer = int.from_bytes(self.view[at + 8 * index:at + 8 * index + 8], 'little')
            block, _next = self._metadata_block(pointer)
            entries += block
        if len(entries) < 16 * self.fragment_count:
            raise SquashfsError('its fragment table is cut short')
        return [struct.unpack_from('<QI', entries, 16 * i) for i in range(self.fragment_count)]

    def _at(self, table: bytes, starts: dict[int, int], block: int, offset: int) -> int:
        if block not in starts or offset >= METADATA_MAX:
            raise SquashfsError('a reference points outside its table')
        position = starts[block] + offset
        if position >= len(table):
            raise SquashfsError('a reference points past the end of its table')
        return position

    # ---------------------------------------------------------------- inodes and directories

    def _inode(self, reference: int) -> tuple[int, int]:
        position = self._at(self.inodes, self.inode_starts, reference >> 16, reference & 0xFFFF)
        if position + 16 > len(self.inodes):
            raise SquashfsError('an inode is cut short')
        return int.from_bytes(self.inodes[position:position + 2], 'little'), position + 16

    def _listing(self, at: int) -> list[tuple[str, int, int]]:
        """(name, kind, inode reference) of each entry of the directory whose inode body starts at `at`."""
        kind = int.from_bytes(self.inodes[at - 16:at - 14], 'little')
        if kind == _DIR:
            block, _links, size, offset, _parent = struct.unpack_from('<IIHHI', self.inodes, at)
        elif kind == _EXT_DIR:
            _links, size, block, _parent, _count, offset = struct.unpack_from('<IIIIHH', self.inodes, at)
        else:
            raise SquashfsError('not a directory')
        if size <= 3:
            return []
        position = self._at(self.dirs, self.dir_starts, block, offset)
        end = position + size - 3
        if end > len(self.dirs):
            raise SquashfsError('a directory is cut short')
        entries = []
        while position + 12 <= end:
            count, start, _number = struct.unpack_from('<III', self.dirs, position)
            position += 12
            if count >= 256:
                raise SquashfsError('a directory header is damaged')
            for _ in range(count + 1):
                if position + 8 > end:
                    raise SquashfsError('a directory entry is cut short')
                offset, _delta, kind, name_size = struct.unpack_from('<HhHH', self.dirs, position)
                name = bytes(self.dirs[position + 8:position + 9 + name_size])
                position += 9 + name_size
                if len(name) != name_size + 1 or b'/' in name or name in (b'.', b'..'):
                    raise SquashfsError('a directory entry name is damaged')
                entries.append((name.decode('utf-8', 'replace'), kind, (start << 16) | offset))
        return entries

    def _file(self, at: int, kind: int, room: int) -> tuple[bytes, bool]:
        """A regular file's bytes, at most `room`; and whether it was cut short."""
        if kind == _FILE:
            start, fragment, fragment_offset, size = struct.unpack_from('<IIII', self.inodes, at)
            sizes_at = at + 16
        else:
            start, size, _sparse, _links, fragment, fragment_offset, _xattr = struct.unpack_from(
                '<QQQIIII', self.inodes, at)
            sizes_at = at + 40
        whole, tail = divmod(size, self.block_size)
        blocks = whole + (1 if tail and fragment == NO_FRAGMENT else 0)
        if sizes_at + 4 * blocks > len(self.inodes):
            raise SquashfsError('a file inode is cut short')
        out, position, cut = bytearray(), start, False
        for index in range(blocks):
            stored = int.from_bytes(self.inodes[sizes_at + 4 * index:sizes_at + 4 * index + 4], 'little')
            length, raw = stored & 0xFFFFFF, bool(stored & (1 << 24))
            want = min(self.block_size, size - len(out))
            if length == 0:
                chunk = bytes(want)                   # a sparse block
            else:
                if position + length > len(self.view):
                    raise SquashfsError('a data block lies past the end of the image')
                data = bytes(self.view[position:position + length])
                chunk = data if raw else _decompress(self.compressor, data, self.block_size)
                position += length
            out += chunk[:want]
            if len(out) >= room:
                return bytes(out[:room]), True
        if tail and fragment != NO_FRAGMENT:
            if fragment >= len(self.fragments):
                raise SquashfsError('a file names a fragment that does not exist')
            where, stored = self.fragments[fragment]
            length, raw = stored & 0xFFFFFF, bool(stored & (1 << 24))
            if where + length > len(self.view):
                raise SquashfsError('a fragment lies past the end of the image')
            data = bytes(self.view[where:where + length])
            block = data if raw else _decompress(self.compressor, data, self.block_size)
            piece = block[fragment_offset:fragment_offset + tail]
            if len(piece) != tail:
                raise SquashfsError('a fragment is cut short')
            out += piece
        if len(out) > room:
            return bytes(out[:room]), True
        return bytes(out), cut

    def files(self, *, max_files: int, room, gaps: list[str], where: str):
        """(path, bytes) of each regular file, depth first. `room()` gives the bytes still allowed for one file."""
        try:
            _kind, at = self._inode(self.root)
        except SquashfsError as exc:
            gaps.append(f'{where}: squashfs root folder not read ({exc})')
            return
        stack, seen, count = [('', at)], {at}, 0
        while stack:
            folder, at = stack.pop()
            try:
                entries = self._listing(at)
            except SquashfsError as exc:
                gaps.append(f'{where}: squashfs folder /{folder} not read ({exc})')
                continue
            for name, _listed, reference in sorted(entries, reverse=True):
                path = f'{folder}/{name}' if folder else name
                try:
                    kind, body = self._inode(reference)
                    if kind in (_DIR, _EXT_DIR):
                        if body in seen or len(seen) > max_files:
                            raise SquashfsError('a folder loop or too many folders')
                        seen.add(body)
                        stack.append((path, body))
                        continue
                    if kind not in (_FILE, _EXT_FILE):
                        continue
                    count += 1
                    if count > max_files:
                        gaps.append(f'{where}: more than {max_files} files in squashfs; the rest were not read')
                        return
                    allowed = room()
                    if allowed <= 0:
                        gaps.append(f'{where}: the unpacking budget was spent inside squashfs')
                        return
                    data, cut = self._file(body, kind, allowed)
                except SquashfsError as exc:
                    gaps.append(f'{where}: squashfs /{path} not read ({exc})')
                    continue
                if cut:
                    gaps.append(f'{where}: squashfs /{path} is larger than {allowed} bytes; its first part was read')
                yield path, data
