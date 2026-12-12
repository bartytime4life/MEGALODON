"""Bounded, read-only observation of the Qwen/Ollama loopback provider.

`docs/model-containment-review.md` maps the existing client-side boundary
(one bounded request to a compiled-in `127.0.0.1:11434`) and names what still
lacks evidence: "ownership and integrity of the process bound to that
port... observation from outside the provider process." This module is
exactly that observation, and nothing more.

It never blocks, gates, delays, or authorizes an advisory request:
`megalodon.qwen_advisory` does not import this module, and no code path here
feeds back into whether a request is sent. It launches no process, contacts
no network destination (including the provider itself), and changes nothing
on the host. Everything it reports comes from parsing `/proc/net/tcp`,
`/proc/net/tcp6`, checking whether `/proc/net/if_inet6` and
`/proc/sys/net/ipv6` exist, and, best-effort, `/proc/<pid>/fd`, `/proc/<pid>/ns/net`,
and `/proc/<pid>/cgroup` for whichever process (if any) a non-root caller has
permission to inspect.

A hardened deployment that runs Ollama as its own dedicated, unprivileged
user will correctly make most of the process-level fields below
unresolvable to MEGALODON's own unprivileged process — that is the intended,
honest outcome of least privilege, not a defect in this module. A denied or
inconclusive lookup is always reported as such (`"permission_denied"`,
`"unknown"`, `null`); it is never treated as evidence of absence, and no
field here is inferred, guessed, or filled from a default.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import ipaddress
import math
import os
import socket
import sys
import time
from types import MappingProxyType
from typing import Any

from .offline.common import require_unprivileged_linux
from .qwen_advisory import LOOPBACK_HOST, LOOPBACK_PORT

SCHEMA_VERSION = "megalodon-qwen-provider-posture-v2"
OBSERVATION_MODE = "read_only_proc_introspection"
MAX_ELAPSED_SECONDS = 5
MAX_BINDINGS = 16
MAX_PID_SCAN = 8_192

_TCP_TABLES = (("ipv4", "/proc/net/tcp", 4), ("ipv6", "/proc/net/tcp6", 16))
# A kernel booted with `ipv6.disable=1` (and some containers) has no IPv6
# stack in this network namespace, so none of these procfs entries exist.
# Only when every one of them is absent, and `/proc/net/tcp6` itself is
# missing, can an empty IPv6 table be known rather than assumed.
_IPV6_STACK_MARKERS = ("/proc/net/if_inet6", "/proc/sys/net/ipv6")
_LISTEN_STATE = "0A"
# The kernel prints each network-order 32-bit address word with `%08X`, i.e.
# as a host-order number, so decoding depends on this host's byte order.
_BYTE_ORDER = sys.byteorder
# Table statuses that mean every listener in that family was examined.
_COMPLETE_TABLE_STATUSES = frozenset({"complete", "ipv6_stack_absent"})

CAVEATS = (
    "Read-only /proc introspection only; nothing here blocks, gates, or authorizes an advisory request.",
    "A permission-denied or inconclusive lookup is reported as such, never treated as absence of exposure.",
    "A missing /proc/net/tcp6 counts as an empty IPv6 table only when /proc/net/if_inet6 and"
    " /proc/sys/net/ipv6 are also missing (no IPv6 stack in this network namespace); any other"
    " missing or unreadable table stays inconclusive.",
    "This does not prove the listening process is genuinely Ollama, model provenance, or resource containment.",
    "Only the exact configured host/port is inspected; this is not a general port or process scanner.",
    "PID and namespace resolution require the same UID as the target process or CAP_SYS_PTRACE; a hardened,"
    " separately privileged deployment correctly denies both to this unprivileged observer.",
)


def _fmt(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_address(hex_addr: str, byte_length: int) -> str | None:
    try:
        raw = bytes.fromhex(hex_addr)
    except ValueError:
        return None
    if len(raw) != byte_length:
        return None
    packed = b"".join(
        int.from_bytes(raw[index:index + 4], "big").to_bytes(4, _BYTE_ORDER)
        for index in range(0, byte_length, 4)
    )
    try:
        family = socket.AF_INET if byte_length == 4 else socket.AF_INET6
        return socket.inet_ntop(family, packed)
    except (OSError, ValueError):
        return None


def _read_bindings(
    path: str, family: str, byte_length: int, port: int, limit: int,
) -> tuple[list[dict[str, Any]], str]:
    """Return matching listeners and how much of the table was examined.

    The status is `"complete"`, `"truncated"` (binding cap reached),
    `"missing"` (the table does not exist), or `"unreadable"` (any other
    open or read failure, including a partial read).
    """
    bindings: list[dict[str, Any]] = []
    status = "complete"
    try:
        handle = open(path, "r", encoding="ascii", errors="replace")
    except FileNotFoundError:
        return bindings, "missing"
    except OSError:
        return bindings, "unreadable"
    try:
        with handle:
            next(handle, None)  # header
            for line in handle:
                fields = line.split()
                if len(fields) < 8:
                    continue
                local = fields[1]
                if ":" not in local:
                    continue
                addr_hex, _, port_hex = local.partition(":")
                try:
                    if int(port_hex, 16) != port:
                        continue
                    state = fields[3]
                    uid = int(fields[7])
                except ValueError:
                    continue
                if state != _LISTEN_STATE:
                    continue
                address = _parse_address(addr_hex, byte_length)
                if address is None:
                    continue
                inode = fields[9] if len(fields) > 9 else None
                try:
                    parsed = ipaddress.ip_address(address)
                except ValueError:
                    is_loopback = False
                else:
                    # A dual-stack socket's ::ffff:a.b.c.d reaches a.b.c.d. Python versions differ on how they
                    # class a mapped address (3.12 calls ::ffff:127.0.0.1 not loopback), so its IPv4 form decides.
                    is_loopback = (getattr(parsed, "ipv4_mapped", None) or parsed).is_loopback
                bindings.append({
                    "family": family,
                    "address": address,
                    "is_loopback": is_loopback,
                    "uid": uid,
                    "uid_matches_self": uid == os.geteuid(),
                    "_inode": inode,
                })
                if len(bindings) >= limit:
                    status = "truncated"
                    break
    except OSError:
        return bindings, "unreadable"
    return bindings, status


def _ipv6_stack_absent() -> bool:
    """True only if every IPv6 procfs marker is affirmatively missing."""
    for marker in _IPV6_STACK_MARKERS:
        try:
            os.stat(marker)
        except FileNotFoundError:
            continue
        except OSError:
            return False
        return False
    return True


def _find_owning_pid(inode: str, deadline: float) -> tuple[str, int | None]:
    target = f"socket:[{inode}]"
    try:
        entries = os.listdir("/proc")
    except OSError:
        return "unknown", None
    scanned = 0
    denied_any = False
    for name in entries:
        if not name.isdigit():
            continue
        scanned += 1
        if scanned > MAX_PID_SCAN or time.monotonic() > deadline:
            return "timeout", None
        fd_dir = f"/proc/{name}/fd"
        try:
            fd_names = os.listdir(fd_dir)
        except PermissionError:
            denied_any = True
            continue
        except OSError:
            continue
        for fd_name in fd_names:
            try:
                link = os.readlink(f"{fd_dir}/{fd_name}")
            except OSError:
                continue
            if link == target:
                return "resolved", int(name)
    return ("permission_denied" if denied_any else "not_found"), None


def _process_details(pid: int) -> Mapping[str, Any]:
    exe_basename: str | None = None
    try:
        exe_path = os.readlink(f"/proc/{pid}/exe")
        exe_basename = os.path.basename(exe_path) or None
    except OSError:
        pass

    distinct_cgroup: bool | None = None
    try:
        with open(f"/proc/{pid}/cgroup", "r", encoding="utf-8", errors="replace") as handle:
            other_cgroup = handle.read(4_096)
        with open("/proc/self/cgroup", "r", encoding="utf-8", errors="replace") as handle:
            self_cgroup = handle.read(4_096)
        distinct_cgroup = other_cgroup != self_cgroup
    except OSError:
        pass

    distinct_netns: bool | None = None
    try:
        other_ns = os.readlink(f"/proc/{pid}/ns/net")
        self_ns = os.readlink("/proc/self/ns/net")
        distinct_netns = other_ns != self_ns
    except OSError:
        pass

    return MappingProxyType({
        "exe_basename": exe_basename,
        "distinct_cgroup_from_self": distinct_cgroup,
        "distinct_net_namespace_from_self": distinct_netns,
    })


def qwen_provider_posture(
    *, host: str = LOOPBACK_HOST, port: int = LOOPBACK_PORT,
    deadline: float | None = None,
) -> Mapping[str, Any]:
    """Observe, without contacting or gating, whatever is bound to `host:port`.

    Defaults to the exact fixed destination `megalodon.qwen_advisory` uses.
    `bindings` reports every listener found on `port` across *all* bound
    addresses, not only `host`: the whole point of `loopback_only` is
    noticing a listener the advisory client was never told about (for
    example, the same port also exposed on `0.0.0.0`), which filtering by
    `host` first would hide. `owning_process` resolves at most one
    representative socket's inode, since a dual-stack listener normally
    presents one process across two address families.

    `deadline` is an optional absolute `time.monotonic()` value from the
    caller; the process scan stops at whichever comes first, it or this
    module's own `MAX_ELAPSED_SECONDS` budget.

    Returns a closed, versioned Mapping; this function does not raise for
    any observational outcome (missing provider, permission denial, an
    unreadable `/proc`) — those are all reported fields, not exceptions.
    """
    require_unprivileged_linux()
    if type(host) is not str or type(port) is not int or not 1 <= port <= 65_535:
        raise ValueError("PROVIDER_CONTAINMENT:INVALID_TARGET")
    if deadline is not None and (type(deadline) not in (int, float) or not math.isfinite(deadline)):
        raise ValueError("PROVIDER_CONTAINMENT:INVALID_DEADLINE")

    started = time.monotonic()
    budget = started + MAX_ELAPSED_SECONDS
    deadline = budget if deadline is None else min(budget, deadline)
    checked_at = _fmt(datetime.now(timezone.utc))

    raw_bindings: list[dict[str, Any]] = []
    tables: list[Mapping[str, str]] = []
    for family, path, byte_length in _TCP_TABLES:
        remaining = MAX_BINDINGS - len(raw_bindings)
        if remaining <= 0:
            table_status = "not_examined"
        else:
            table_bindings, table_status = _read_bindings(
                path, family, byte_length, port, remaining,
            )
            raw_bindings.extend(table_bindings)
            if table_status == "missing" and family == "ipv6" and _ipv6_stack_absent():
                table_status = "ipv6_stack_absent"
        tables.append(MappingProxyType({"family": family, "status": table_status}))
    tables_complete = all(t["status"] in _COMPLETE_TABLE_STATUSES for t in tables)

    if raw_bindings:
        listening = "yes"
    elif not tables_complete:
        listening = "unknown"
    else:
        listening = "no"

    bindings = tuple(
        MappingProxyType({k: v for k, v in binding.items() if not k.startswith("_")})
        for binding in raw_bindings
    )
    # Partial visibility cannot prove isolation, but cannot erase exposure
    # already observed in the visible portion of the snapshot either.
    if any(not b["is_loopback"] for b in bindings):
        loopback_only = False
    else:
        loopback_only = True if bindings and tables_complete else None

    owning_process: Mapping[str, Any] = MappingProxyType({
        "resolution": "not_attempted", "pid": None,
        "exe_basename": None, "distinct_cgroup_from_self": None,
        "distinct_net_namespace_from_self": None,
    })
    inode = next((b["_inode"] for b in raw_bindings if b.get("_inode")), None)
    if inode is not None and time.monotonic() < deadline:
        resolution, pid = _find_owning_pid(inode, deadline)
        if resolution == "resolved" and pid is not None:
            details = _process_details(pid)
            owning_process = MappingProxyType({
                "resolution": resolution, "pid": pid, **details,
            })
        else:
            owning_process = MappingProxyType({
                "resolution": resolution, "pid": None,
                "exe_basename": None, "distinct_cgroup_from_self": None,
                "distinct_net_namespace_from_self": None,
            })

    return MappingProxyType({
        "schema_version": SCHEMA_VERSION,
        "checked_at": checked_at,
        "observation_mode": OBSERVATION_MODE,
        "target": MappingProxyType({"host": host, "port": port}),
        "listening": listening,
        "tables": tuple(tables),
        "bindings": bindings,
        "loopback_only": loopback_only,
        "owning_process": owning_process,
        "caveats": CAVEATS,
    })
