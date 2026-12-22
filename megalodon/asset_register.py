"""Reconcile an owner-written asset register against what the fleet and this machine actually observe.

The fleet view (`megalodon fleet status`) knows which machines send heartbeats. It does not know which machines
*should* send them, who answers for each, or which devices talk on the network without being on anyone's list. An
asset register is that list, written by the people who own the machines: a name, an owner, the addresses the asset
uses, and whether a MEGALODON sensor is expected on it.

`reconcile` compares the register with two kinds of observation and reports the differences:

``ASSET_NO_OWNER``           (MEDIUM) a registered asset names no owner: nobody is asked when it raises an alert;
``ASSET_SENSOR_NOT_ENROLLED`` (MEDIUM) a sensor is expected on the asset, but no machine of that name is enrolled
                             with the fleet collector, so nothing from it is checked;
``ASSET_SENSOR_SILENT``      (HIGH)   its machine is enrolled but has gone silent;
``MACHINE_UNREGISTERED``     (MEDIUM) a machine sends heartbeats to the collector but no asset claims it;
``ADDRESS_UNREGISTERED``     (LOW)    an internal address appears in this machine's stored traffic but belongs
                             to no registered asset;
``ASSET_NOT_OBSERVED``       (INFO)   none of a registered asset's addresses appears in the stored traffic for
                             the window.

The report also gives completeness figures: how many assets have an owner, how many expected sensors are live, and
what share of the internal addresses seen belong to a registered asset. Anything not read is listed under ``gaps``
and is never counted as clean: without the traffic store, unregistered devices are unknown, not absent.

The register and the observations are read; nothing is changed, nothing is sent anywhere.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import stat
from typing import Any

SCHEMA = "megalodon-asset-register-v1"
REPORT_SCHEMA = "megalodon-asset-reconciliation-v1"
MAX_BYTES = 4 << 20
MAX_ASSETS = 5000         # every machine a collector can enroll (fleet.MAX_MACHINES), and room for other devices
MAX_ADDRESSES = 16
MAX_FINDINGS = 500
MAX_LISTED = 200
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
MACHINE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}")     # the names `fleet enroll` accepts
ASSET_FIELDS = frozenset({"name", "owner", "addresses", "sensor", "machine", "role"})
SEVERITIES = ("HIGH", "MEDIUM", "LOW", "INFO")
DEFAULT_REGISTER = "~/.config/megalodon/assets.json"     # what `megalodon assets check` reads
UNADDRESSED = "assets list no address, so traffic cannot be matched to them"
RULES = {
    "ASSET_SENSOR_SILENT": "A machine on your list that should be watched has stopped sending heartbeats. It may be "
                           "off, cut off from the collector, or its watches were stopped.",
    "ASSET_NO_OWNER": "Nobody is named for this machine, so nobody is asked when it raises an alert.",
    "ASSET_SENSOR_NOT_ENROLLED": "Your list says this machine is watched, but the collector does not know it: "
                                 "nothing from it is checked.",
    "MACHINE_UNREGISTERED": "A machine sends heartbeats to the collector, but your list does not name it.",
    "ADDRESS_UNREGISTERED": "A device on your own network talks in the stored traffic, but your list does not name "
                            "it. Find out what it is, then add it.",
    "ASSET_NOT_OBSERVED": "Nothing from this machine is in the stored traffic for the window.",
}


class RegisterError(ValueError):
    """The register cannot be used; the message says why."""


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise RegisterError(f"the register repeats the key {key!r}")
        seen[key] = value
    return seen


def read_register(path: str | os.PathLike[str]) -> dict[str, Any]:
    """The register at `path`: a regular file of at most MAX_BYTES, checked by `parse_register`."""
    try:
        # O_NONBLOCK: a named pipe would wait for a writer before the regular-file check could refuse it.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as exc:
        raise RegisterError(f"{path} cannot be opened: {exc.strerror}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RegisterError(f"{path} is not a regular file")
        if info.st_size > MAX_BYTES:
            raise RegisterError(f"{path} is larger than {MAX_BYTES >> 10} KiB")
        raw = b""
        while len(raw) <= MAX_BYTES:
            chunk = os.read(fd, MAX_BYTES + 1 - len(raw))
            if not chunk:
                break
            raw += chunk
    finally:
        os.close(fd)
    if len(raw) > MAX_BYTES:
        raise RegisterError(f"{path} is larger than {MAX_BYTES >> 10} KiB")
    return parse_register(raw)


def parse_register(raw: bytes) -> dict[str, Any]:
    """A closed-schema register: {"schema": SCHEMA, "assets": [{name, owner, addresses, sensor, machine, role}]}."""
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except RegisterError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise RegisterError("the register is not valid UTF-8 JSON") from None
    if type(document) is not dict or set(document) != {"schema", "assets"} or document["schema"] != SCHEMA:
        raise RegisterError(f'the register must be {{"schema": "{SCHEMA}", "assets": [...]}} and nothing else')
    items = document["assets"]
    if type(items) is not list or len(items) > MAX_ASSETS:
        raise RegisterError(f"assets must be a list of at most {MAX_ASSETS} entries")
    assets, names, machines, owners_of = [], set(), set(), {}
    for number, item in enumerate(items, 1):
        where = f"asset {number}"
        if type(item) is not dict or not set(item) <= ASSET_FIELDS or "name" not in item:
            raise RegisterError(f"{where} must be an object with a name, and only "
                                f"{', '.join(sorted(ASSET_FIELDS))}")
        name = item["name"]
        if type(name) is not str or not NAME.fullmatch(name):
            raise RegisterError(f"{where}: name must be 1-64 letters, digits, '.', '_' or '-'")
        if name in names:
            raise RegisterError(f"{where}: the name {name} is used twice")
        names.add(name)
        owner = item.get("owner", "")
        if type(owner) is not str or len(owner) > 128 or any(ord(c) < 32 for c in owner):
            raise RegisterError(f"{name}: owner must be text of at most 128 characters")
        role = item.get("role", "")
        if type(role) is not str or len(role) > 64 or any(ord(c) < 32 for c in role):
            raise RegisterError(f"{name}: role must be text of at most 64 characters")
        sensor = item.get("sensor", False)
        if type(sensor) is not bool:
            raise RegisterError(f"{name}: sensor must be true or false")
        machine = item.get("machine", name)
        if type(machine) is not str or not MACHINE.fullmatch(machine):
            raise RegisterError(f"{name}: machine must be a fleet machine name")
        if "machine" in item and not sensor:
            raise RegisterError(f"{name}: machine names the sensor's fleet machine; set sensor to true as well")
        if sensor:
            if machine in machines:
                raise RegisterError(f"{name}: the fleet machine {machine} is claimed by two assets")
            machines.add(machine)
        addresses = item.get("addresses", [])
        if type(addresses) is not list or len(addresses) > MAX_ADDRESSES:
            raise RegisterError(f"{name}: addresses must be a list of at most {MAX_ADDRESSES} addresses")
        canonical = []
        for value in addresses:
            try:
                address = ipaddress.ip_address(value) if type(value) is str else None
            except ValueError:
                address = None
            if address is None:
                raise RegisterError(f"{name}: {value!r} is not an IP address")
            text = _canonical(str(address))
            if text in owners_of:
                raise RegisterError(f"{name}: the address {text} also belongs to {owners_of[text]}")
            owners_of[text] = name
            canonical.append(text)
        assets.append(dict(name=name, owner=owner.strip(), role=role.strip(), sensor=sensor,
                           machine=machine if sensor else None, addresses=canonical))
    return dict(schema=SCHEMA, assets=assets)


def _canonical(address: str) -> str:
    """One spelling per address: an IPv4 address mapped into IPv6 is that IPv4 address."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return address
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    return str(parsed)


def _canonical_counts(observed: dict[str, int]) -> dict[str, int]:
    """`observed` under the register's spelling, the counts of one address's spellings added up."""
    counts: dict[str, int] = {}
    for address, count in observed.items():
        text = _canonical(address)
        counts[text] = counts.get(text, 0) + count
    return counts


def internal(address: str, extra: tuple = ()) -> bool:
    """An address of a device on the owner's own networks: private, shared (100.64/10), ULA or link-local, or one of
    the owner's `extra` networks numbered outside that space (threat_detection.internal_networks, parsed)."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    if parsed.is_loopback or parsed.is_multicast or parsed.is_unspecified or parsed.is_reserved:
        return False
    if parsed == ipaddress.IPv4Address("255.255.255.255"):
        return False
    if any(parsed in network for network in extra if network.version == parsed.version):
        return True
    return parsed.is_private or parsed in ipaddress.ip_network("100.64.0.0/10")


def reconcile(register: dict[str, Any], fleet_rows: list[dict[str, Any]] | None,
              observed: dict[str, int] | None, *, observed_truncated: bool = False,
              window_hours: int | None = None, internal_networks: tuple = ()) -> dict[str, Any]:
    """Differences between `register` and what was observed.

    `fleet_rows` are `fleet.status()` machine rows (None: the collector was not read). `observed` maps each address
    seen in the traffic store during the window to its event count (None: the store was not read)."""
    findings: list[dict[str, Any]] = []

    def finding(rule_id: str, severity: str, subject: str, detail: str, **extra: Any) -> None:
        findings.append(dict(rule_id=rule_id, severity=severity, subject=subject, detail=detail, **extra))

    assets = register["assets"]
    gaps: list[str] = []
    for asset in assets:
        if not asset["owner"]:
            finding("ASSET_NO_OWNER", "MEDIUM", asset["name"], f"{asset['name']} names no owner")

    states = None if fleet_rows is None else {row["machine"]: row.get("state", "") for row in fleet_rows}
    live = 0
    expected = [a for a in assets if a["sensor"]]
    if states is None and not expected:
        pass                    # no collector here, and none of these assets needs one
    elif states is None:
        gaps.append("the fleet collector's folder was not read: whether expected sensors report is unknown")
    else:
        for asset in expected:
            state = states.get(asset["machine"])
            if state is None:
                finding("ASSET_SENSOR_NOT_ENROLLED", "MEDIUM", asset["name"],
                        f"a sensor is expected on {asset['name']}, but no fleet machine {asset['machine']} is "
                        "enrolled", machine=asset["machine"])
            elif state == "silent":
                finding("ASSET_SENSOR_SILENT", "HIGH", asset["name"],
                        f"{asset['name']}'s sensor {asset['machine']} has gone silent", machine=asset["machine"])
            else:
                live += 1
        claimed = {a["machine"] for a in expected}
        for machine in sorted(set(states) - claimed):
            finding("MACHINE_UNREGISTERED", "MEDIUM", machine,
                    f"fleet machine {machine} sends heartbeats, but no asset in the register claims it "
                    "(set sensor and machine on its asset)", machine=machine)

    owner_of = {address: asset["name"] for asset in assets for address in asset["addresses"]}
    seen_internal: dict[str, int] = {}
    if observed is None:
        gaps.append("the traffic store was not read: devices missing from the register are unknown, not absent")
    else:
        observed = _canonical_counts(observed)
        seen_internal = {a: n for a, n in observed.items() if internal(a, internal_networks)}
        unregistered = sorted((a for a in seen_internal if a not in owner_of), key=lambda a: (-seen_internal[a], a))
        for address in unregistered[:MAX_LISTED]:
            finding("ADDRESS_UNREGISTERED", "LOW", address,
                    f"{address} appears in stored traffic ({seen_internal[address]} events) but belongs to no "
                    "registered asset", events=seen_internal[address])
        if len(unregistered) > MAX_LISTED:
            gaps.append(f"only the {MAX_LISTED} busiest of {len(unregistered)} unregistered addresses are listed")
        for asset in assets:
            if asset["addresses"] and not any(a in observed for a in asset["addresses"]):
                finding("ASSET_NOT_OBSERVED", "INFO", asset["name"],
                        f"none of {asset['name']}'s addresses appears in stored traffic"
                        + (f" in the last {window_hours} hours" if window_hours else ""))
        if observed_truncated:
            gaps.append("the traffic store held more distinct addresses than were read, or unreadable ones: "
                        "some devices were not compared")
        if not observed:
            gaps.append("the traffic store holds no events for the window: nothing was compared")
    unaddressed = sum(1 for a in assets if not a["addresses"])
    if unaddressed:
        gaps.append(f"{unaddressed} {UNADDRESSED}")

    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["rule_id"], f["subject"]))
    covered = sum(1 for a in seen_internal if a in owner_of)
    completeness = dict(
        assets=len(assets),
        with_owner=sum(1 for a in assets if a["owner"]),
        sensors_expected=len(expected),
        sensors_live=None if states is None else live,
        internal_addresses_seen=None if observed is None else len(seen_internal),
        internal_addresses_registered=None if observed is None else covered,
        registered_share=None if not seen_internal else round(covered / len(seen_internal), 4),
    )
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    return dict(schema=REPORT_SCHEMA, window_hours=window_hours, completeness=completeness, severity_counts=counts,
                findings=findings[:MAX_FINDINGS], findings_truncated=len(findings) > MAX_FINDINGS, gaps=gaps,
                note="A difference is a question for the asset's owner, not proof of an intruder. A device absent "
                     "from stored traffic may be off, quiet or outside what this machine sees.")


def standing(report: dict[str, Any]) -> dict[str, Any]:
    """`reconcile`'s report as the scheduled check keeps it. A machine that was only quiet is listed under
    ``not_observed``, not as a finding, and assets with no address under ``notes``, not as a gap: neither is a
    question to answer again every hour. Nothing that could not be read is moved."""
    quiet = [f["subject"] for f in report["findings"] if f["rule_id"] == "ASSET_NOT_OBSERVED"]
    notes = [g for g in report["gaps"] if g.endswith(UNADDRESSED)]
    kept = dict(report, findings=[f for f in report["findings"] if f["rule_id"] != "ASSET_NOT_OBSERVED"],
                gaps=[g for g in report["gaps"] if g not in notes], notes=notes, not_observed=quiet)
    kept["severity_counts"] = dict(report["severity_counts"], INFO=0)
    return kept


def draft(fleet_rows: list[dict[str, Any]] | None, observed: dict[str, int] | None,
          internal_networks: tuple = ()) -> tuple[dict[str, Any], int]:
    """(register, left out): a starting register from what is observed, one asset per enrolled machine and per
    internal address, each with an empty owner, for the owner to correct. Nothing here is a claim about who owns
    what. A register holds MAX_ASSETS; how many more there were is the second value."""
    assets: list[dict[str, Any]] = []
    names: set[str] = set()

    def unused(wanted: str) -> str:
        name, number = wanted[:64], 2
        while name in names:
            name, number = f"{wanted[:57]}-{number}", number + 1
        names.add(name)
        return name

    machines = sorted(row["machine"] for row in fleet_rows or [])
    seen = _canonical_counts(observed or {})
    addresses = sorted((a for a in seen if internal(a, internal_networks)), key=lambda a: (-seen[a], a))
    for machine in machines[:MAX_ASSETS]:
        name = unused(machine)
        assets.append(dict(name=name, owner="", sensor=True, addresses=[],
                           **({} if name == machine else dict(machine=machine))))
    for address in addresses[:MAX_ASSETS - len(assets)]:
        name = unused("device-" + re.sub(r"[^0-9A-Za-z]", "-", address).strip("-"))
        assets.append(dict(name=name, owner="", sensor=False, addresses=[address]))
    return dict(schema=SCHEMA, assets=assets), len(machines) + len(addresses) - len(assets)
