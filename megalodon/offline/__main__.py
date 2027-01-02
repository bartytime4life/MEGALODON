"""Explicit offline entry point, deliberately independent of live policy settings."""

from __future__ import annotations

import argparse
import json

from .. import execution_boundary

from . import tshark, zeek
from .common import Limits, OfflineError, ZeekLimits, require_unprivileged_linux
from .baseline import read_reference
from .reports import finish, manifest, output_directory


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.exit(2, 'INVALID_ARGUMENTS\n')  # Do not echo untrusted argument values.


def main(argv: list[str] | None = None) -> int:
    # This command publishes reports (and may launch TShark). Pure completed-
    # file/parser APIs remain separate; no report writer runs in Stage 0.
    execution_boundary.require_effects_allowed()
    parser = _Parser(description='Bounded offline metadata analysis; local reports only.', allow_abbrev=False)
    parser.add_argument('--source', choices=('tshark', 'zeek-json', 'zeek-tsv'), required=True)
    parser.add_argument('--input-root', required=True, help='Absolute local directory; no symlink components.')
    parser.add_argument('--input', required=True, nargs='+',
                        help='Relative file below input-root. Zeek accepts several files of one day, and .gz files.')
    parser.add_argument('--output', required=True, help='Absolute NEW private report directory.')
    parser.add_argument('--case', required=True, help='Non-sensitive case identifier, beginning with a letter.')
    parser.add_argument('--zeek-version', help='Required operator-declared producer version for Zeek input.')
    parser.add_argument('--reference-baseline', help='Optional baseline.json relative to input-root.')
    parser.add_argument('--max-records', type=int,
                        help='At most 100000 Zeek flows or 10000 packets; the default is the most allowed.')
    parser.add_argument('--timeout', type=int, help='Seconds; at most 120 for Zeek and 30 for packets, which are the defaults.')
    args = parser.parse_args(argv)
    saved = False
    failure = None
    receipt = None
    try:
        require_unprivileged_linux()
        chosen = {name: value for name, value in (('records', args.max_records), ('timeout_seconds', args.timeout))
                  if value is not None}
        limits = (Limits if args.source == 'tshark' else ZeekLimits)(**chosen)
        receipt = manifest(args.case, args.source, limits)
        if (args.source == 'tshark') == (args.zeek_version is not None):
            raise OfflineError('INVALID_VERSION_ARGUMENT')
        with output_directory(args.output) as directory:
            try:
                if args.source == 'tshark':
                    if len(args.input) != 1:
                        raise OfflineError('INPUT_FILE_LIMIT')
                    batch = tshark.replay(args.input_root, args.input[0], limits)
                else:
                    batch = zeek.replay(args.input_root, args.input, format=args.source.removeprefix('zeek-'),
                                        producer_version=args.zeek_version, limits=limits)
                reference = (read_reference(args.input_root, args.reference_baseline, limits)
                             if args.reference_baseline else None)
                if batch.kind == 'flow' and batch.skipped and not batch.records:
                    failure = 'ONLY_OTHER_PROTOCOLS'
                finish(directory, receipt, limits, batch=batch, reference=reference, failure=failure)
                saved = True
            except (OfflineError, OSError) as exc:
                failure = str(exc) if isinstance(exc, OfflineError) else 'LOCAL_IO_ERROR'
                finish(directory, receipt, limits, failure=failure)
                saved = True
    except (OfflineError, OSError) as exc:
        failure = str(exc) if isinstance(exc, OfflineError) else 'LOCAL_IO_ERROR'
    summary = {'status': 'failed' if failure else 'complete', 'manifest_written': saved,
               'accepted_records': receipt['accepted_records'] if saved else 0,
               'candidate_count': receipt['candidate_count'] if saved else 0,
               'action_status': 'not_attempted'}
    if saved and receipt.get('skipped_unsupported_records') and args.source != 'tshark':
        summary.update({key: receipt[key] for key in ('scanned_records', 'skipped_unsupported_records')})
    for key in ('candidates_left_out', 'input_files'):
        if saved and key in receipt:
            summary[key] = receipt[key]
    if failure:
        summary['failure_code'] = failure
        if failure == 'RECORD_LIMIT' and args.source != 'tshark':
            summary.update(record_limit=limits.records, help=(
                f'This run allows {limits.records} flows, counting those left out, and the input holds more. Nothing was '
                'imported. Import a shorter time in each run, such as one hour or half a day.'))
    elif saved and 'source_quality' in receipt:
        summary['source_quality'] = receipt['source_quality']
    print(json.dumps(summary, sort_keys=True))
    return 1 if failure else 0


if __name__ == '__main__':
    raise SystemExit(main())
