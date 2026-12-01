#!/usr/bin/env python3
"""Build fixed, synthetic M06 PCAP files; no capture, replay or native producer.

Without --write, compare the retained bytes only. The tool accepts no addresses,
interfaces, traffic parameters, commands or output paths.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import ipaddress
import json
from pathlib import Path
import struct


CONTRACT = Path(__file__).resolve().parents[1] / "contracts/lab-traffic/v1"
BASE_US = 1_700_000_000_000_000  # Fixed fixture time, never an execution timestamp.
SOURCE_IP = "192.0.2.10"
DESTINATION_IP = "198.51.100.10"
SOURCE_MAC = bytes.fromhex("525400060110")
GATEWAY_MAC = bytes.fromhex("525400060101")


@dataclass(frozen=True)
class _Packet:
    at_us: int
    reverse: bool
    source_port: int
    destination_port: int
    seq: int
    ack: int
    flags: int
    ip_id: int


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def _frame(packet: _Packet) -> bytes:
    source, destination = ((DESTINATION_IP, SOURCE_IP) if packet.reverse
                           else (SOURCE_IP, DESTINATION_IP))
    source_bytes = ipaddress.IPv4Address(source).packed
    destination_bytes = ipaddress.IPv4Address(destination).packed
    tcp = struct.pack("!HHIIBBHHH", packet.source_port, packet.destination_port,
                      packet.seq, packet.ack, 5 << 4, packet.flags, 8192, 0, 0)
    pseudo = source_bytes + destination_bytes + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", _checksum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, packet.ip_id, 0x4000,
                     63 if packet.reverse else 64, 6, 0, source_bytes, destination_bytes)
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    destination_mac, source_mac = ((SOURCE_MAC, GATEWAY_MAC) if packet.reverse
                                   else (GATEWAY_MAC, SOURCE_MAC))
    # Ethernet frames omit FCS; six zero padding bytes give the 60-byte minimum.
    return destination_mac + source_mac + b"\x08\x00" + ip + tcp + b"\0" * 6


def _pcap(packets: tuple[_Packet, ...]) -> bytes:
    # Classic little-endian PCAP, microsecond timestamps, Ethernet link type 1.
    data = bytearray(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for packet in packets:
        frame = _frame(packet)
        seconds, micros = divmod(packet.at_us, 1_000_000)
        data.extend(struct.pack("<IIII", seconds, micros, len(frame), len(frame)))
        data.extend(frame)
    return bytes(data)


def _ledger(packets: tuple[_Packet, ...]) -> list[dict]:
    return [dict(
        ordinal=ordinal, timestamp_us=p.at_us,
        direction="destination_to_source" if p.reverse else "source_to_destination",
        source_ip=DESTINATION_IP if p.reverse else SOURCE_IP,
        destination_ip=SOURCE_IP if p.reverse else DESTINATION_IP,
        source_port=p.source_port, destination_port=p.destination_port,
        tcp_flags=f"0x{p.flags:02x}", sequence=p.seq, acknowledgement=p.ack,
        frame_sha256=hashlib.sha256(_frame(p)).hexdigest(),
    ) for ordinal, p in enumerate(packets, 1)]


def build_artifacts() -> dict[str, bytes]:
    """Render the one closed corpus in memory, without filesystem or OS effects."""
    # Header-only connect/close, with SYN and FIN consuming one sequence number.
    steps = ((False, 40000, 8080, 1000, 0, 0x02),
             (True, 8080, 40000, 9000, 1001, 0x12),
             (False, 40000, 8080, 1001, 9001, 0x10),
             (False, 40000, 8080, 1001, 9001, 0x11),
             (True, 8080, 40000, 9001, 1002, 0x10),
             (True, 8080, 40000, 9001, 1002, 0x11),
             (False, 40000, 8080, 1002, 9002, 0x10))
    ordinary = tuple(_Packet(BASE_US + i * 10_000, *row, ip_id=i + 1)
                     for i, row in enumerate(steps))
    fanout = tuple(_Packet(BASE_US + 1_000_000 + i * 10_000, False,
                          41000 + i, 20000 + i, 2000 + i, 0, 0x02, 100 + i)
                   for i in range(16))
    controls = {"ordinary_tcp": ordinary, "controlled_syn_fanout": fanout}
    # Each selection is a view of its control, not an independent traffic trial.
    selections = (
        ("ordinary-tcp", "ordinary_tcp", tuple(range(1, 8)), 0, "complete"),
        ("syn-fanout", "controlled_syn_fanout", tuple(range(1, 17)), 0, "complete"),
        ("ordinary-source-only", "ordinary_tcp", (1, 3, 4, 7), 0, "known_asymmetry"),
        ("ordinary-tail-loss", "ordinary_tcp", tuple(range(1, 7)), 0, "known_tail_loss"),
        ("ordinary-truncated-record", "ordinary_tcp", tuple(range(1, 8)), 8,
         "truncated_record_refuse"),
    )
    artifacts = {}
    fixtures = []
    for name, control, ordinals, truncate, expectation in selections:
        packets = controls[control]
        data = _pcap(tuple(packets[i - 1] for i in ordinals))
        if truncate:
            data = data[:-truncate]
        filename = f"{name}.pcap"
        artifacts[filename] = data
        fixtures.append(dict(
            file=filename, control=control, bytes=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            source_packet_count=len(packets), record_source_ordinals=list(ordinals),
            omitted_source_ordinals=[i for i in range(1, len(packets) + 1) if i not in ordinals],
            complete_record_count=len(ordinals) - bool(truncate),
            partial_record_count=int(bool(truncate)), truncated_bytes=truncate,
            packet_expectation=expectation, native_sensor_observation="NOT_RUN",
        ))
    manifest = dict(
        schema="megalodon.lab-traffic/v1", evidence="synthetic_only", milestone_status="HOLD",
        generator="tools/build_lab_traffic_fixtures.py",
        collector="self_asserted; packet construction is not an authenticated capture",
        rights=dict(origin="project_generated", license="Apache-2.0",
                    external_capture=False, owner_data=False),
        authority={key: False for key in (
            "capture", "replay", "sensor_execute", "vm_create", "vm_start",
            "intent_creation", "prevention", "host_mutation", "release", "deployment")},
        format=dict(kind="classic_pcap", byte_order="little", version="2.4",
                    timestamp_unit="microsecond", linktype=1, snaplen=65535,
                    frame_bytes=60, ethernet_fcs_present=False, application_payload_bytes=0),
        viewpoint="Proposed source-side segment; reverse MAC is the gateway's left MAC",
        bounds=dict(fixtures=5, source_generated_packets=23, max_pcap_bytes=4096,
                    source_timestamp_span_us=1_150_000),
        controls={name: dict(packet_count=len(packets), packet_ledger=_ledger(packets))
                  for name, packets in controls.items()},
        fixtures=fixtures,
        limits=[
            "TCP headers only; no application, DNS, ARP, IPv6, retransmission or load coverage",
            "Controlled SYN fanout is a label, not proof of an attack or detector accuracy",
            "Omitted packets are known from construction, not measured native capture loss",
            "An intact PCAP ending early cannot alone prove that source packets were lost",
            "No production consumer, native producer, live generator or replay adapter is supplied",
            "No native timing, sensor compatibility, isolation or acceptance follows from these bytes",
        ],
    )
    artifacts["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    return artifacts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="compare retained fixture bytes (default)")
    mode.add_argument("--write", action="store_true", help="regenerate this contract's fixed files")
    args = parser.parse_args(argv)
    artifacts = build_artifacts()
    for directory in (CONTRACT.parent.parent, CONTRACT.parent, CONTRACT):
        if directory.is_symlink():
            parser.exit(2, "Refusing a symlinked contract directory.\n")
    if args.write:
        CONTRACT.mkdir(parents=True, exist_ok=True)
    for name in artifacts:
        path = CONTRACT / name
        if path.is_symlink() or (path.exists() and
                                (not path.is_file() or path.stat().st_nlink != 1)):
            parser.exit(2, f"Refusing a non-regular or linked fixture: {name}\n")
    extras = {p.name for p in CONTRACT.glob("*.pcap")} - artifacts.keys()
    if extras:
        parser.exit(2, "Unexpected PCAP files; review them before regenerating.\n")
    for name, expected in artifacts.items():
        path = CONTRACT / name
        if args.write:
            path.write_bytes(expected)
        else:
            try:
                with path.open("rb") as retained:
                    actual = retained.read(len(expected) + 1)
            except OSError:
                parser.exit(1, f"Missing or unreadable fixture: {name}\n")
            if actual != expected:
                parser.exit(1, f"Fixture differs: {name}\n")
    print(f"M06 synthetic traffic fixtures {'written' if args.write else 'verified'}; native acceptance HOLD")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
