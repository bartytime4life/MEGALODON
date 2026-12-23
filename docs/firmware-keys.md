# Firmware key check: private keys inside images and packages

In December 2026 a Vector 35 researcher had an AI agent sweep 814 public
monitor firmware images. It recovered 12 HDCP 2.x receiver private keys,
reused across 303 models from 31 brands. One download exposed the key of
every product that shared it. Revoking a shared key would cut off every
working monitor that carries it, so the keys stay valid.
([Hardware Busters](https://hwbusters.com/news/twelve-hdcp-2-x-private-keys-sat-in-public-monitor-firmware-and-revoking-them-could-hit-303-models/),
[Daily Security Review](https://dailysecurityreview.com/cyber-security/ai-agent-extracts-12-hdcp-2-x-keys-reused-across-303-display-models/))

An attacker's agent can run the same sweep over any vendor's downloads.
`megalodon firmware keys` lets the owner see first what the firmware,
update bundles and archives they keep, mirror or ship give away.

```bash
megalodon firmware keys ~/Downloads/panel-fw-1.2.bin      # exit 1 on findings, 2 if a path is missing
megalodon firmware keys ~/firmware-mirror/                 # a folder is walked; shared keys are matched across files
```

## What it reports

| Rule | Severity | When |
| --- | --- | --- |
| `FIRMWARE_KEY_REUSED` | CRITICAL | The same private key is in two or more files with different contents. Whoever holds one holds the key of everything that carries it |
| `FIRMWARE_PRIVATE_KEY` | HIGH (MEDIUM when the key is itself encrypted) | A private key is in the file |
| `FIRMWARE_WEAK_KEY` | MEDIUM | An RSA private key under 2048 bits (HDCP 2.x receivers use RSA-1024) |

All three map to ATT&CK T1552.004 (Private Keys). Each finding gives the
file, the layer chain and byte offset where the key sits, such as
`update.zip > payload/rootfs.tar.gz > gzip@0 > etc/ssl/private/device.pem @ 0`.
A key seen in a layer and again in what that layer unpacks to counts as
one place, the innermost.

## How it reads

* **Layers:** squashfs root filesystems, zip and tar archives, and gzip,
  bzip2 and xz streams, are opened whole or wherever they are embedded in an
  image, to a depth of three. A zip after a firmware header is found by its end record. A tar
  that is cut short keeps what was read and lists the rest under `gaps`.
* **Keys:** PEM blocks are decoded (PKCS #1, PKCS #8, SEC1 and OpenSSH).
  The bytes are also searched for DER keys directly, so a key stored raw in
  a flash region is found as well as a key file. A PKCS #8 EC key takes its
  curve from the outer algorithm field, as OpenSSL writes it.
* **Confirmation:** an RSA key counts only when its two primes multiply to
  its modulus. An EC key counts when its curve is named and its private
  scalar has that curve's length. An OpenSSH key counts only when its
  private section is there; unencrypted, its two check numbers must match
  and its key type must repeat the public one. Look-alikes, such as public keys, broken
  keys and random bytes, are not reported.
* **Naming:** a key is named by a public fingerprint: SHA-256 of its RSA
  modulus or of its EC public point. So one key in DER, PEM and OpenSSH
  form has one name, and an OpenSSH key also gives its `ssh-keygen -l`
  fingerprint. An EC key stored without its public point is named by a
  keyed hash that holds for one run only.
* **Privacy:** a key's bytes never appear in a report.

Bounds are 512 MiB read per file, 256 MiB per unpacked layer, 1 GiB
unpacked per file, 64 embedded streams per layer, 20,000 archive members
and 20,000 possible DER key starts per layer. Each compressed format has its
own allowance of 256 possible starts, so false gzip headers cannot hide an
xz stream. When a bound cuts a read short, or a folder cannot be listed, it
is listed under `gaps`.

## squashfs

Most Linux firmware keeps its root filesystem in squashfs, so a key left in
`/etc` sits behind it. `megalodon/squashfs_reader.py` reads squashfs 4.0
in pure Python: it lists folders and reads files, with gzip, xz, lzma,
lzo, lz4 or zstd blocks, fragments, sparse blocks and extended inodes. It
never mounts or runs anything. gzip, xz and lzma use the standard library.
lzo and lz4 blocks use the bounded pure-Python decoders in
`megalodon/block_codecs.py`, which refuse a read past the block, a match
before the start of the output, or output past the block size. zstd needs
the standard library's `compression.zstd`, so it is read on Python 3.14 and
later. On an older Python a zstd image is listed in `gaps` with that reason.
The pure-Python decoders are slower than C: an 8 MiB text root filesystem
took about 1.2 s with lzo and 0.3 s with lz4 on one test machine. A finding names the path inside the image, such as
`fw.bin > squashfs@1310720:/etc/ssl/private/device.pem @ 0`. Its tables
count against the 256 MiB layer bound and each file against the unpacking
budget. An image it cannot read (an unknown compressor, zstd before Python
3.14, big-endian pre-4.0, cut short or damaged) and any folder or file it cannot read are listed under
`gaps`. Tests build images in memory with `tools/squashfs_fixture.py`
(gzip, or literal-only lz4 and lzo blocks). `tests/test_block_codecs.py`
decodes lz4, lz4hc and lzo1x blocks made by the reference C libraries. Where
`mksquashfs` is installed, tests also check real gzip, xz, lzma, lzo, lz4
and zstd images.

## What it cannot see

A clean result covers only what was read. These are gaps, not clean
results:

* keys stored with no structure, such as raw CRT numbers or a
  vendor-encrypted secure-store record (the HDCP keys were stored both
  ways);
* formats it does not unpack: UBI, JFFS2, cpio and vendor containers, and
  zstd squashfs on Python before 3.14 (named in `gaps`);
* encrypted archive members, which are listed in `gaps`.

Nothing is installed, run, mounted or sent. The parser is a fuzz target
(`firmware-keys`, [parser fuzzing](parser-fuzzing.md)).

## What owners and vendors can do

The researcher's advice holds generally:

* sign firmware updates;
* keep keys out of downloadable images, or non-exportable in secure
  hardware;
* give each device its own secret;
* retire RSA-1024.

Replacing a leaked key in another downloadable image only lets someone
extract it again.
