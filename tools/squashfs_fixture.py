"""Build tiny squashfs 4.0 images in memory, for tests and fuzz seeds: no mksquashfs needed.

`build(files)` takes {'etc/key.der': b'...', ...} and returns image bytes. Data blocks are zlib (the squashfs gzip
compressor) when that is smaller, else stored. `compressor='lz4'` or `'lzo'` writes every data block as a valid
literal-only block of that format instead (no encoder is needed for that), so the reader's lz4 and lzo paths run
without mksquashfs; tests/test_block_codecs.py checks real compressed blocks. Metadata blocks are stored, so inode and directory references are
plain arithmetic. Only basic directory and file inodes and no fragments: enough to exercise
megalodon/squashfs_reader.py, which also reads what mksquashfs writes (extended inodes, fragments, xz, lzma).
"""
from __future__ import annotations

import struct
import zlib

BLOCK_LOG = 12
BLOCK = 1 << BLOCK_LOG
META = 8192
NONE = 0xFFFFFFFFFFFFFFFF


class _Metadata:
    """A table of stored metadata blocks; `ref(pos)` is the (block start, offset) of a byte position."""

    def __init__(self):
        self.data = bytearray()

    def ref(self, pos: int) -> tuple[int, int]:
        return (pos // META) * (META + 2), pos % META

    def blocks(self) -> bytes:
        out = bytearray()
        for at in range(0, len(self.data), META):
            chunk = bytes(self.data[at:at + META])
            out += struct.pack('<H', 0x8000 | len(chunk)) + chunk
        return bytes(out)


COMPRESSOR_IDS = {'gzip': 1, 'lzo': 3, 'lz4': 5}


def lz4_literals(block: bytes) -> bytes:
    """One LZ4 block that is a single literal run."""
    count, out = len(block), bytearray()
    out.append(min(count, 15) << 4)
    if count >= 15:
        rest = count - 15
        out += b'\xff' * (rest // 255) + bytes([rest % 255])
    return bytes(out + block)


def lzo_literals(block: bytes) -> bytes:
    """One LZO1X block that is a single literal run followed by the end-of-stream marker."""
    count = len(block)
    if count <= 238:
        head = bytes([17 + count])
    else:
        rest = count - 18                       # t = 0: 15 + 255 per zero byte + the final byte, plus 3
        zeros = (rest - 1) // 255
        head = b'\x00' + b'\x00' * zeros + bytes([rest - zeros * 255])
    return head + block + b'\x11\x00\x00'


def build(files: dict[str, bytes], *, compress: bool = True, compressor: str = 'gzip') -> bytes:
    tree: dict = {}
    for path, content in files.items():
        node = tree
        parts = path.strip('/').split('/')
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = content
    data = bytearray(b'\x00' * 96)
    inodes, dirs = _Metadata(), _Metadata()
    numbers = iter(range(1, 1 << 30))

    def add_file(content: bytes) -> tuple[int, int]:
        start, sizes = len(data), []
        for at in range(0, len(content), BLOCK):
            block = content[at:at + BLOCK]
            if compressor != 'gzip':
                packed = (lz4_literals if compressor == 'lz4' else lzo_literals)(block)
                data.extend(packed)
                sizes.append(len(packed))
                continue
            packed = zlib.compress(block) if compress else block
            if len(packed) < len(block):
                data.extend(packed)
                sizes.append(len(packed))
            else:
                data.extend(block)
                sizes.append(len(block) | (1 << 24))
        number = next(numbers)
        pos = len(inodes.data)
        inodes.data += struct.pack('<HHHHII', 2, 0o644, 0, 0, 0, number)
        inodes.data += struct.pack('<IIII', start, 0xFFFFFFFF, 0, len(content)) + b''.join(
            struct.pack('<I', size) for size in sizes)
        return pos, number

    def add_dir(node: dict, parent: int) -> tuple[int, int]:
        entries = []
        for name in sorted(node):
            if isinstance(node[name], dict):
                pos, number = add_dir(node[name], 0)
                kind = 1
            else:
                pos, number = add_file(node[name])
                kind = 2
            entries.append((name.encode(), kind, pos, number))
        listing_at = len(dirs.data)
        groups: list[list] = []
        for entry in entries:
            block = inodes.ref(entry[2])[0]
            if groups and groups[-1][0] == block and len(groups[-1][1]) < 256:
                groups[-1][1].append(entry)
            else:
                groups.append([block, [entry]])
        for block, members in groups:
            base = members[0][3]
            dirs.data += struct.pack('<III', len(members) - 1, block, base)
            for name, kind, pos, number in members:
                dirs.data += struct.pack('<HhHH', inodes.ref(pos)[1], number - base, kind, len(name) - 1) + name
        size = len(dirs.data) - listing_at
        number = next(numbers)
        pos = len(inodes.data)
        block, offset = dirs.ref(listing_at)
        inodes.data += struct.pack('<HHHHII', 1, 0o755, 0, 0, 0, number)
        inodes.data += struct.pack('<IIHHI', block, 2, size + 3, offset, parent)
        return pos, number

    root_pos, root_number = add_dir(tree, 0)
    inode_table = len(data)
    data += inodes.blocks()
    dir_table = len(data)
    data += dirs.blocks()
    id_block = len(data)
    data += struct.pack('<H', 0x8000 | 4) + b'\x00' * 4
    id_table = len(data)
    data += struct.pack('<Q', id_block)
    block, offset = inodes.ref(root_pos)
    struct.pack_into('<4sIIIIHHHHHHQQQQQQQQ', data, 0, b'hsqs', root_number, 0, BLOCK, 0,
                     COMPRESSOR_IDS[compressor], BLOCK_LOG, 0, 1, 4,
                     0, (block << 16) | offset, len(data), id_table, NONE, inode_table, dir_table, NONE, NONE)
    return bytes(data)
