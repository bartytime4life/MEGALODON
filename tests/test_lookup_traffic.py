"""One address looked up in the stored traffic: the single store, and the segments an installed HUD manages."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
import time

import pytest

pytestmark = pytest.mark.skipif(os.name != 'posix', reason='Local Linux evidence storage')

from megalodon import lookup_traffic as lt, managed_detections as managed
from megalodon.lookup import lookup
from megalodon.models import ActionRecord, DetectionResult, PacketEvent
from megalodon.storage import Store
from test_managed_detections import ATTACKER, HOST, NOW, hud, record  # noqa: F401 - hud is a fixture
from test_packet_compaction import _compact, _source, manager  # noqa: F401 - manager is a fixture

T0 = datetime(2026, 12, 25, 10, tzinfo=timezone.utc)
PEER = '198.51.100.20'


def write(path, events, *, ended='source_exhausted'):
    with Store(path) as writer:
        run = writer.start_ingestion_run('jsonl', started_at=T0)
        for at, src, dst, sport, dport, rule in events:
            writer.record_event_bundle(
                PacketEvent(at, src, dst, 'TCP', src_port=sport, dst_port=dport, byte_count=100),
                [DetectionResult(at, rule, 'HIGH', src, dst, 'PRIVATE_MESSAGE')] if rule else [],
                [ActionRecord(at, 'alert', src, 'not_attempted', 'placeholder')] if rule else [], run_id=run)
        if ended:
            writer.finish_ingestion_run(run, ended, finished_at=T0 + timedelta(hours=1))


@pytest.fixture
def store(tmp_path):
    tmp_path.chmod(0o700)
    path = tmp_path / 'data/megalodon.db'
    path.parent.mkdir(mode=0o700)
    write(path, [(T0 + timedelta(minutes=n), PEER, HOST, 40000 + n, 443, 'PORT_SCAN' if n == 1 else None)
                 for n in range(3)]
          + [(T0 + timedelta(minutes=9), HOST, PEER, 443, 40000, None),
             (T0, '198.51.100.200', HOST, 5, 6, None)])
    return path


def test_an_address_is_found_as_sender_and_receiver_and_no_other_address_is(store, tmp_path):
    before = store.read_bytes()
    found = lt.search(PEER, db_path=store, home=tmp_path)
    assert {k: (v['packets'], v['bytes']) for k, v in found.groups.items()} == {
        (PEER, HOST, 'TCP', 443): (3, 300), (HOST, PEER, 'TCP', 443): (1, 100)}, 'one service, not one row per port'
    assert found.gaps == [] and not found.at_least and [a['rule'] for a in found.alerts] == ['PORT_SCAN']
    page = lookup(PEER, db_path=store, home=tmp_path, now=NOW)
    traffic = next(p for p in page['places'] if p['key'] == 'traffic')
    assert traffic['total'] == 3 and traffic['rows'][0]['severity'] == 'HIGH'
    assert 'PRIVATE_MESSAGE' not in json.dumps(page) and 'a sample' in traffic['note']
    assert store.read_bytes() == before


def test_an_address_not_in_a_store_read_whole_is_nothing_and_no_store_is_not_kept(store, tmp_path):
    def state(value, path):
        return next(p for p in lookup(value, db_path=path, home=tmp_path, now=NOW)['places'] if p['key'] == 'traffic')
    assert state('203.0.113.99', store)['state'] == 'nothing'
    assert state('203.0.113.99', tmp_path / 'data/none.db')['state'] == 'not_kept'
    store.write_bytes(b'not a database' * 100)
    damaged = state(PEER, store)
    assert damaged['state'] == 'incomplete' and 'could not be read' in damaged['note']


def test_a_store_too_large_for_the_time_says_what_was_not_read(store, tmp_path, monkeypatch):
    monkeypatch.setattr(lt, 'PAGE_EVENTS', 2)
    assert sum(g['packets'] for g in lt.search(PEER, db_path=store, home=tmp_path).groups.values()) == 4, 'every step once'
    ticks = iter(range(1000))
    monkeypatch.setattr(lt.time, 'monotonic', lambda: next(ticks))
    found = lt.search(PEER, db_path=store, home=tmp_path, seconds=2)
    assert found.gaps == ['the traffic store is large: only its newest 4 events were read in the time allowed']


def test_a_full_step_stays_inside_the_stores_own_query_budget(tmp_path, monkeypatch):
    """The store stops a query after a fixed number of steps: a step where every event matches must fit."""
    import sqlite3
    tmp_path.chmod(0o700)
    (tmp_path / 'data').mkdir(mode=0o700)
    path = tmp_path / 'data/megalodon.db'
    write(path, [(T0, PEER, HOST, 40000, 443, 'PORT_SCAN')])
    db = sqlite3.connect(path)
    for table, link in (('events', 'id'), ('ingestion_run_events', 'event_id'), ('detections', 'event_id')):
        columns = [row[1] for row in db.execute(f'PRAGMA table_info({table})') if table != 'detections' or row[1] != 'id']
        copied = ', '.join('n' if c == link else c for c in columns)
        db.execute(f'WITH RECURSIVE s(n) AS (SELECT 2 UNION ALL SELECT n+1 FROM s WHERE n<60000) '  # noqa: S608
                   f'INSERT INTO {table} ({", ".join(columns)}) SELECT {copied} FROM s, (SELECT * FROM {table} LIMIT 1)')
    db.commit()
    db.close()
    found = lt.search(PEER, db_path=path, home=tmp_path, seconds=60)
    assert found.packets == 60000 and found.at_least, found.gaps or 'more alerts than are taken from a step'
    assert found.gaps == []
    monkeypatch.setattr(lt, 'PAGE_EVENTS', 60_000)
    assert lt.search(PEER, db_path=path, home=tmp_path, seconds=60).packets == 60000, 'a step too large is made smaller'


# ------------------------------------------------------------------ what an installed HUD manages

def test_sealed_segments_are_read_from_outside_and_the_open_one_is_said(hud):  # noqa: F811
    writer = hud.packet_writer()
    run = writer.start_ingestion_run('jsonl')
    record(hud, writer, run, 'placeholder first')
    writer.rotate()
    hud.test_clock[0] += 60
    run = writer.start_ingestion_run('jsonl')
    record(hud, writer, run, 'placeholder second')
    folder = managed.folder(hud.home)
    before = sorted(os.listdir(folder))
    outside = lt.search(ATTACKER, home=hud.home)
    assert outside.packets == 1 and len(outside.alerts) == 1, 'only what the HUD has sealed'
    assert any('read only by the HUD: use its Look up panel' in gap for gap in outside.gaps)
    assert sorted(os.listdir(folder)) == before
    # The HUD reads its own open segment too.
    inside = lt.search(ATTACKER, evidence=hud, home=hud.home)
    assert inside.packets == 2 and len(inside.alerts) == 2 and inside.gaps == []
    assert list(inside.groups) == [(ATTACKER, HOST, 'TCP', 22)]
    writer.close()


def test_a_compacted_segment_is_counted_once_and_keeps_its_alert(manager):  # noqa: F811
    _source(manager)
    _compact(manager)
    for found in (lt.search('1.1.1.1', evidence=manager), lt.search('1.1.1.1', home=manager.home)):
        assert found.packets == 200 and [a['rule'] for a in found.alerts] == ['TEST'], found.gaps


def test_a_missing_segment_is_said_and_the_rest_is_read(hud):  # noqa: F811
    writer = hud.packet_writer()
    for n in range(2):
        run = writer.start_ingestion_run('jsonl')
        record(hud, writer, run, f'placeholder {n}')
        writer.rotate()
        hud.test_clock[0] += 60
    writer.close()
    folder = managed.folder(hud.home)
    first = next(name for name in sorted(os.listdir(folder)) if name.endswith('.db'))
    os.unlink(folder / first)
    found = lt.search(ATTACKER, home=hud.home)
    assert found.packets == 1 and any('could not be read' in gap for gap in found.gaps)
    (folder / managed.CATALOG).write_text('{')
    assert any('could not be read' in gap for gap in lt.search(ATTACKER, home=hud.home).gaps)


def test_the_time_limit_covers_every_segment(hud):  # noqa: F811
    writer = hud.packet_writer()
    run = writer.start_ingestion_run('jsonl')
    record(hud, writer, run, 'placeholder')
    writer.rotate()
    writer.close()
    started = time.monotonic()
    found = lt.search(ATTACKER, home=hud.home, seconds=-1)
    assert found.packets == 0 and '1 of 1 segments' in found.gaps[-1] and time.monotonic() - started < 5


def test_a_damaged_flow_record_is_left_out_and_said():
    found = lt.Found(PEER)
    found.record('2026-12-25T10:00:00Z', 'suricata', json.dumps(dict(
        signature='placeholder', severity=1, src_ip=PEER, dst_ip=HOST)))
    found.record('2026-12-25T10:00:00Z', 'zeek', json.dumps(dict(
        src_ip=PEER, dst_ip=HOST, src_port=50000, dst_port=53, protocol='UDP', sent_packets=2, received_packets=1,
        sent_bytes=10, received_bytes=20)))
    found.record('2026-12-25T10:00:00Z', 'zeek', '[1')
    assert [(a['rule'], a['severity'], a['source']) for a in found.alerts] == [('placeholder', 'HIGH', 'suricata')]
    assert found.groups[(PEER, HOST, 'UDP', 53)]['packets'] == 3 and found.gaps
