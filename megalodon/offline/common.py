"""Bounded contracts and descriptor-relative Linux file access."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
import io
import os
import re
import stat
import sys
import time
import zlib
from typing import Iterator

from ..models import PacketEvent
from ..validation import parse_ip, ValidationError

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
MAX_EPOCH = 4102444800  # 2100-01-01, exclusive; never substitute the current time.
STATES = frozenset({'S0', 'S1', 'SF', 'REJ', 'S2', 'S3', 'RSTO', 'RSTR',
                    'RSTOS0', 'RSTRH', 'SH', 'SHR', 'OTH'})


class OfflineError(ValueError):
    """A fixed diagnostic code; never include file names or analyzer output."""


MAX_BASELINE_BYTES = 8 * 1024 * 1024  # A day's every minute and up to 100,000 distinct ports.


@dataclass(frozen=True)
class Limits:
    input_bytes: int = 64 * 1024 * 1024
    records: int = 10_000
    stdout_bytes: int = 8 * 1024 * 1024
    stderr_bytes: int = 32 * 1024
    line_bytes: int = 16 * 1024
    report_bytes: int = 16 * 1024 * 1024
    timeout_seconds: int = 30

    def __post_init__(self) -> None:
        for name, ceiling in zip(self.__dataclass_fields__, self.CEILINGS, strict=True):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= ceiling:
                raise OfflineError('INVALID_LIMIT')


# Not annotated inside the class, so that it does not become a field of the run record.
Limits.CEILINGS = (64 * 1024 * 1024, 10_000, 8 * 1024 * 1024, 32 * 1024, 16 * 1024, 16 * 1024 * 1024, 30)


@dataclass(frozen=True)
class ZeekLimits(Limits):
    """The ordinary Zeek import reads a whole day. Packet captures and the pinned profile reader keep `Limits`.

    `input_bytes` bounds all files of a run together, and their unpacked size too."""
    input_bytes: int = 128 * 1024 * 1024
    records: int = 100_000
    report_bytes: int = 48 * 1024 * 1024
    timeout_seconds: int = 120


ZeekLimits.CEILINGS = (128 * 1024 * 1024, 100_000, 8 * 1024 * 1024, 32 * 1024, 16 * 1024, 48 * 1024 * 1024, 120)


def require_unprivileged_linux() -> None:
    if not sys.platform.startswith('linux'):
        raise OfflineError('LINUX_REQUIRED')
    if os.getuid() == 0 or os.geteuid() == 0:
        raise OfflineError('NON_ROOT_REQUIRED')
    try:
        # Some desktop sessions hand every program an inheritable capability (CAP_WAKE_ALARM, through the user
        # service manager). By itself it grants nothing; it is discarded here, as the HUD does before its workers,
        # so that this process and anything it starts can never inherit it. Every set is then checked, the
        # inheritable one too: one this thread could not clear (only the main thread's show here) is refused.
        from .. import process_privileges
        process_privileges.drop_inherited_capabilities()
        with open('/proc/self/status', 'rt', encoding='ascii') as status:
            text = status.read(65537)
        names = {'CapInh', 'CapPrm', 'CapEff', 'CapAmb'}
        values = dict(line.split(':', 1) for line in text.splitlines()
                      if line.split(':', 1)[0] in names)
        if len(text) > 65536 or set(values) != names or any(int(v.strip(), 16) for v in values.values()):
            raise OfflineError('CAPABILITY_FREE_PROCESS_REQUIRED')
    except (OSError, ValueError):
        raise OfflineError('CAPABILITY_FREE_PROCESS_REQUIRED') from None


def uint(value: object, maximum: int) -> int:
    if isinstance(value, str) and re.fullmatch(r'[0-9]{1,20}', value):
        value = int(value)
    if type(value) is not int or not 0 <= value <= maximum:
        raise OfflineError('INVALID_INTEGER')
    return value


def seconds_us(value: object, maximum: int, *, nearest: bool = False) -> int:
    """Whole microseconds below `maximum` seconds: cut off by default, or rounded to the nearest, halves up."""
    if isinstance(value, bool) or not isinstance(value, (str, int, Decimal)):
        raise OfflineError('INVALID_TIME')
    text = str(value)
    if not re.fullmatch(r'[0-9]{1,10}(?:\.[0-9]{1,24})?(?:[eE][+-]?[0-9]{1,2})?', text):
        raise OfflineError('INVALID_TIME')
    try:
        number = Decimal(text)
        if not number.is_finite() or not 0 <= number < maximum:
            raise OfflineError('INVALID_TIME')
        # Decimal multiplication uses the caller's precision and can round a
        # valid value up to the exclusive time bound. Use exact integer
        # arithmetic so sub-microsecond precision is handled exactly.
        numerator, denominator = number.as_integer_ratio()
        if not nearest:
            return numerator * 1_000_000 // denominator
        rounded = (2 * numerator * 1_000_000 + denominator) // (2 * denominator)
        if rounded >= maximum * 1_000_000:
            raise OfflineError('INVALID_TIME')  # Rounding must not carry a value over the exclusive bound.
        return rounded
    except InvalidOperation:
        raise OfflineError('INVALID_TIME') from None


def timestamp(value: object) -> datetime:
    return EPOCH + timedelta(microseconds=seconds_us(value, MAX_EPOCH))


def ip(value: object) -> str:
    if not isinstance(value, str) or len(value) > 45 or value != value.strip():
        raise OfflineError('INVALID_ADDRESS')
    try:
        return parse_ip(value)
    except ValidationError:
        raise OfflineError('INVALID_ADDRESS') from None


def version(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}', value):
        raise OfflineError('INVALID_TOOL_VERSION')
    return value


@dataclass(frozen=True)
class FlowRecord:
    """One Zeek connection, NOT one packet or a reconstructed packet stream."""
    observed_at: datetime
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int
    dst_port: int
    duration_us: int | None
    orig_packets: int
    resp_packets: int
    byte_count: int
    conn_state: str

    def __post_init__(self) -> None:
        if not isinstance(self.observed_at, datetime) or self.observed_at.tzinfo != timezone.utc:
            raise OfflineError('INVALID_TIME')
        if not EPOCH <= self.observed_at < EPOCH + timedelta(seconds=MAX_EPOCH):
            raise OfflineError('INVALID_TIME')
        object.__setattr__(self, 'src_ip', ip(self.src_ip))
        object.__setattr__(self, 'dst_ip', ip(self.dst_ip))
        if (':' in self.src_ip) != (':' in self.dst_ip):
            raise OfflineError('ADDRESS_FAMILY_MISMATCH')
        if self.protocol not in {'TCP', 'UDP', 'ICMP'} or self.conn_state not in STATES:
            raise OfflineError('INVALID_FLOW')
        # Zeek encodes ICMP message type/code in these two fields. They are
        # octets, not TCP/UDP port numbers, including when ip_proto is absent.
        port_maximum = 255 if self.protocol == 'ICMP' else 65535
        uint(self.src_port, port_maximum)
        uint(self.dst_port, port_maximum)
        uint(self.orig_packets, 2**31 - 1)
        uint(self.resp_packets, 2**31 - 1)
        uint(self.byte_count, 2**41 - 2)
        if self.duration_us is not None:
            uint(self.duration_us, 604800 * 1_000_000 - 1)


@dataclass(frozen=True)
class LeftOut:
    """A valid flow of a protocol the ordinary import does not read. UDP stands in for its name."""
    flow: FlowRecord


Record = PacketEvent | FlowRecord


@dataclass(frozen=True)
class Batch:
    adapter: str
    kind: str
    records: tuple[Record, ...]
    scanned: int
    skipped: int
    input_bytes: int
    tool_version: str
    version_basis: str
    files: dict | None = None  # Set only when a run read several files or a compressed one.


def _parts(value: str, *, absolute: bool) -> list[str]:
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise OfflineError('INVALID_PATH')
    if any(ord(char) < 32 or ord(char) == 127 for char in value) or '://' in value:
        raise OfflineError('INVALID_PATH')
    if value.startswith('/') != absolute:
        raise OfflineError('INVALID_PATH')
    parts = value.split('/')[1:] if absolute else value.split('/')
    if absolute and value == '/':
        return []
    if any(part in {'', '.', '..'} for part in parts):
        raise OfflineError('INVALID_PATH')
    return parts


def open_directory(path: str) -> int:
    """Reject symlinks at every component; caller owns the returned descriptor."""
    parts = _parts(path, absolute=True)
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in parts:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def open_input(root: str, relative: str, limits: Limits) -> Iterator[tuple[int, int]]:
    """Open only a bounded regular file below a scoped, operator-chosen root."""
    parts = _parts(relative, absolute=False)
    if not _parts(root, absolute=True):
        raise OfflineError('SCOPED_INPUT_ROOT_REQUIRED')
    directory = None
    fd = None
    primary_error: BaseException | None = None
    try:
        directory = open_directory(root)
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=directory)
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise OfflineError('REGULAR_SINGLE_LINK_FILE_REQUIRED')
        if not 0 < before.st_size <= limits.input_bytes:
            raise OfflineError('INPUT_SIZE_LIMIT')
        yield fd, before.st_size
        if _identity(os.fstat(fd)) != _identity(before):
            raise OfflineError('INPUT_CHANGED')
    except OSError:
        primary_error = OfflineError('INPUT_IO_ERROR')
        raise primary_error from None
    except BaseException as exc:
        primary_error = exc
        raise
    finally:
        cleanup_failed = False
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                cleanup_failed = True
        if directory is not None:
            try:
                os.close(directory)
            except OSError:
                cleanup_failed = True
        if cleanup_failed:
            if primary_error is not None:
                BaseException.add_note(primary_error, 'offline input cleanup failed; closure is unverified')
            else:
                raise OfflineError('INPUT_IO_ERROR') from None


class _Gunzip(io.RawIOBase):
    """One gzip member, unpacked no faster than it is read, so a small file cannot fill memory."""

    def __init__(self, stream) -> None:
        self.stream, self.unpacker = stream, zlib.decompressobj(31)

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        try:
            while not self.unpacker.eof:
                packed = self.unpacker.unconsumed_tail or self.stream.read(65536)
                data = self.unpacker.decompress(packed, len(buffer))
                if data:
                    buffer[:len(data)] = data
                    return len(data)
                if not packed and not self.unpacker.eof:
                    raise OfflineError('INCOMPLETE_GZIP')
        except zlib.error:
            raise OfflineError('INVALID_GZIP') from None
        if self.unpacker.unused_data or self.stream.read(1):
            raise OfflineError('INVALID_GZIP')
        return 0


class LineBudget:
    """One deadline and one unpacked size for every file of a run."""

    def __init__(self, limits: Limits) -> None:
        self.limits, self.total = limits, 0
        self.deadline = time.monotonic() + limits.timeout_seconds


def lines(fd: int, limits: Limits, budget: LineBudget | None = None, *, packed: bool = False) -> Iterator[str]:
    budget = budget or LineBudget(limits)
    with os.fdopen(os.dup(fd), 'rb') as raw:
        stream = io.BufferedReader(_Gunzip(raw), 65536) if packed else raw
        while True:
            if time.monotonic() >= budget.deadline:
                raise OfflineError('TIMEOUT')
            data = stream.readline(limits.line_bytes + 1)
            if not data:
                return
            budget.total += len(data)
            if budget.total > limits.input_bytes or len(data) > limits.line_bytes:
                raise OfflineError('INPUT_SIZE_LIMIT')
            try:
                text = data.decode('ascii')
            except UnicodeDecodeError:
                raise OfflineError('INVALID_ENCODING') from None
            yield text.removesuffix('\n')
