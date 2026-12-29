"""Stored findings as one new file of ECS or OCSF records, for `megalodon siem export`.

The records themselves are `siem_export.py`'s. This reads the findings, checks each one again as if it were new, and
counts what is left out: older findings, findings from the bundled sample, damaged rows and findings with no record of
the run they came from. Nothing is sent, and a finding's measurements (`evidence`) are not in either format.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import ClassVar

from .dashboard_traffic import TrafficDashboardStore, _text
from .models import DetectionResult, PacketEvent
from .siem_export import MAX_RECORDS, SiemExportError, to_ecs_record, to_ocsf_record
from .validation import ValidationError, parse_timestamp

FORMATS = {'ecs': ('ecs-9.5.0', to_ecs_record), 'ocsf': ('ocsf-1.9.0', to_ocsf_record)}
PAGE = 500          # rows in one read: the reader allows each read only so much work
_TEXTS = (('detected_at', 'd.detected_at', 40), ('rule_id', 'd.rule_id', 64), ('severity', 'd.severity', 16),
          ('src_ip', 'd.src_ip', 45), ('dst_ip', 'd.dst_ip', 45), ('message', 'd.message', 2048),
          ('recommendation', 'd.recommendation', 256), ('suppressed_reason', 'd.suppressed_reason', 1024),
          ('observed_at', 'e.observed_at', 40), ('event_src_ip', 'e.src_ip', 45), ('event_dst_ip', 'e.dst_ip', 45),
          ('protocol', 'e.protocol', 128), ('source_kind', 'r.source', 12), ('run_status', 'r.status', 24),
          ('finished_at', 'r.finished_at', 40))
_COLUMNS = ('id', 'event_id', 'run_id', 'src_port', 'dst_port', 'byte_count', 'suppressed',
            *(name for name, _, _ in _TEXTS))
QUERY = f"""
SELECT d.id, d.event_id, r.id, e.src_port, e.dst_port, e.byte_count, d.suppressed_reason IS NOT NULL,
       {', '.join(_text(column, limit) for _, column, limit in _TEXTS)}
FROM detections d
LEFT JOIN events e ON e.id = d.event_id
LEFT JOIN ingestion_run_events l ON l.event_id = d.event_id
LEFT JOIN ingestion_runs r ON r.id = l.run_id
WHERE d.id < ? ORDER BY d.id DESC LIMIT ?
"""


class FindingsStore(TrafficDashboardStore):
    """The HUD's read-only reader, with the columns a full finding needs. The HUD keeps the narrower one."""

    _AUTHORIZED_READS: ClassVar[dict] = {
        **TrafficDashboardStore._AUTHORIZED_READS,
        'detections': TrafficDashboardStore._AUTHORIZED_READS['detections']
        | {'dst_ip', 'recommendation', 'suppressed_reason'},
    }

    def findings(self, limit: int) -> tuple[list[dict], int]:
        """The findings stored last, newest first, and how many are stored in all."""
        with self._bounded_read():
            total = self._connection.execute('SELECT COUNT(*) FROM detections').fetchone()[0]
        rows, before = [], 2 ** 63 - 1
        while len(rows) < limit:
            with self._bounded_read():
                page = self._connection.execute(QUERY, (before, min(PAGE, limit - len(rows)))).fetchall()
            rows += [dict(zip(_COLUMNS, row, strict=True)) for row in page]
            if not page:
                break
            before = page[-1][0]
        return rows, max(total, len(rows))


def _record(row, project, now):
    if row['suppressed'] and row['suppressed_reason'] is None:
        raise ValueError('damaged reason')
    event = PacketEvent(row['observed_at'], row['event_src_ip'], row['event_dst_ip'], row['protocol'],
                        src_port=row['src_port'], dst_port=row['dst_port'], byte_count=row['byte_count'])
    detection = DetectionResult(row['detected_at'], row['rule_id'], row['severity'], row['src_ip'], row['dst_ip'],
                                row['message'], recommendation=row['recommendation'],
                                suppressed_reason=row['suppressed_reason'])
    # Only the run's end is stored, not when each event arrived: the event was in the store by then.
    return project(event, detection, run_id=f"run-{row['run_id']}", event_id=f"event-{row['event_id']}",
                   detection_id=f"detection-{row['id']}", source_kind=row['source_kind'],
                   ingested_at=parse_timestamp(row['finished_at']) if row['finished_at'] else now,
                   completeness='complete' if row['run_status'] == 'completed' else 'partial')


def build(rows, stored, *, form='ecs', include_sample=False, now=None):
    """(records, summary). `rows` are `FindingsStore.findings` rows and `stored` is how many findings there are."""
    profile, project = FORMATS[form]
    now = now or datetime.now(timezone.utc)
    left_out = dict(older_than_the_limit=stored - len(rows), sample=0, no_record_of_the_run=0, damaged=0)
    records, partial = [], 0
    for row in rows:
        if row['run_id'] is None:
            left_out['no_record_of_the_run'] += 1
        elif row['source_kind'] == 'sample' and not include_sample:
            left_out['sample'] += 1
        else:
            try:
                records.append(_record(row, project, now))
            except (ValidationError, SiemExportError, ValueError, TypeError, OverflowError):
                left_out['damaged'] += 1
                continue
            partial += row['run_status'] != 'completed'
    return records, dict(
        schema='megalodon-findings-export-v1', profile=profile, findings_stored=stored, findings_written=len(records),
        findings_left_out=sum(left_out.values()), left_out=left_out, from_unfinished_runs=partial,
        not_in_the_format='measurements and other evidence details', sent=False)


__all__ = ['FORMATS', 'MAX_RECORDS', 'FindingsStore', 'build']
