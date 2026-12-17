"""Turn one saved capture into MEGALODON packet-event JSONL on standard output.

The redacted offline reports (``python -m megalodon.offline``) stay header-only.
This separate command is the bridge to everything else: its lines are the same
validated events the HUD capture produces, so ``megalodon run --source jsonl``
applies the configured detectors, storage budget and retention to a saved
capture exactly as it would to live traffic.

DNS names, TLS fingerprints and server names, and ARP/DHCP/neighbour-discovery
fields are read only with their own flag, mirroring the live
``[threat_detection]`` opt-ins. Unlike the reports, the output holds real
addresses and any opted-in names: it is metadata for the operator's own
pipeline and should be kept as privately as the capture it came from.

Nothing is printed unless the whole capture parsed. The one-line JSON summary
goes to standard error.
"""

from __future__ import annotations

import argparse
import json
import sys

from .. import execution_boundary
from ..capture import _jsonl_event
from ..validation import ValidationError
from . import tshark
from .common import Limits, OfflineError


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.exit(2, 'INVALID_ARGUMENTS\n')  # Do not echo untrusted argument values.


def main(argv: list[str] | None = None) -> int:
    execution_boundary.require_effects_allowed()
    parser = _Parser(description='Saved capture to packet-event JSONL on stdout; nothing is written to disk.',
                     allow_abbrev=False)
    parser.add_argument('--input-root', required=True, help='Absolute local directory; no symlink components.')
    parser.add_argument('--input', required=True, help='Relative .pcap or .pcapng file below input-root.')
    parser.add_argument('--dns-names', action='store_true', help='Also read DNS query names and the A and AAAA addresses in responses from port 53.')
    parser.add_argument('--tls-fingerprints', action='store_true',
                        help='Also read TLS ClientHello JA3/JA4 fingerprints and server names.')
    parser.add_argument('--lan-integrity', action='store_true',
                        help='Also read ARP, DHCP, neighbour-discovery and DHCPv6 fields.')
    parser.add_argument('--max-records', type=int, default=10_000)
    parser.add_argument('--timeout', type=int, default=30)
    args = parser.parse_args(argv)
    summary: dict[str, object] = {'status': 'failed'}
    lines: list[str] = []
    try:
        limits = Limits(records=args.max_records, timeout_seconds=args.timeout)
        details: dict = {}
        batch = tshark.replay(args.input_root, args.input, limits, dns_names=args.dns_names,
                              tls_fingerprints=args.tls_fingerprints,
                              lan_integrity=args.lan_integrity, details=details)
        for event in batch.records:
            text = json.dumps(event.to_dict(), sort_keys=True, separators=(',', ':'), allow_nan=False)
            _jsonl_event(text)  # The same admission check the JSONL reader applies.
            lines.append(text)
        summary = {'status': 'complete', 'events': len(lines), 'scanned_records': batch.scanned,
                   'skipped_records': batch.skipped, 'dns_names': args.dns_names,
                   'tls_fingerprints': bool(details['tls_fields']),
                   'lan_integrity': bool(details['lan_fields']),
                   'dissection': details['dissection'], 'tool_version': batch.tool_version}
    except OfflineError as exc:
        summary['failure_code'] = str(exc)
    except (ValidationError, ValueError, TypeError):
        summary['failure_code'] = 'INVALID_EVENT'
    except OSError:
        summary['failure_code'] = 'LOCAL_IO_ERROR'
    if summary['status'] == 'complete':
        sys.stdout.write(''.join(line + '\n' for line in lines))
        sys.stdout.flush()
    print(json.dumps(summary, sort_keys=True), file=sys.stderr)
    return 0 if summary['status'] == 'complete' else 1


if __name__ == '__main__':
    raise SystemExit(main())
