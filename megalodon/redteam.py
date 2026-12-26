"""The red team's technique catalog and scorecard: what to try against a declared lab, and what MEGALODON caught.

This module is knowledge and bookkeeping. It opens no socket and attacks nothing. It builds a SQLite catalog that
joins MEGALODON's own detection rules (``rule_catalog``) to the MITRE ATT&CK techniques they cover
(``attack_table``), records the benign simulation that would exercise each one, and scores a finished exercise:
which expected rule fired, which did not. Running a simulation against a lab target is the gated job of
``tools/lab_runner.py``; only a lab the owner declared and authorized there is ever touched.

ATT&CK® is © The MITRE Corporation, reproduced under its license by ``attack_table``.
"""
from __future__ import annotations

import sqlite3

from . import attack_table
from .rule_catalog import RULES

CATALOG_SCHEMA = 'megalodon-redteam-catalog-v1'
PLATFORMS = ('linux', 'windows')


class RedteamError(ValueError):
    """Why the catalog or a score could not be built, in words for the owner."""


# A benign, detectable simulation for a rule, and whether a gated runner for it exists yet. "ready" means
# tools/lab_runner.py already produces it against a declared lab; "planned" means the descriptor is written but no
# executor is built, so coverage for it is honest about the gap. No entry performs an attack; this is a description.
SIMULATIONS = {
    'SYN_FLOOD': ('ready', 'A burst of SYN-only probes to one lab host, as lab_runner replays.'),
    'PORT_SCAN': ('ready', 'Connection attempts to many ports of one lab host, as lab_runner replays.'),
    'HOST_SWEEP': ('planned', 'One lab host opens a connection to many others in the lab subnet.'),
    'DNS_TUNNELING': ('ready', 'Over-long DNS names to the lab resolver, as lab_runner replays.'),
    'BRUTE_FORCE': ('planned', 'Repeated sign-in attempts to a lab service that always refuses.'),
    'DATA_EXFILTRATION': ('planned', 'A large upload from a lab host to another lab host, to scratch files only.'),
    'BEACONING': ('planned', 'Evenly spaced small connections from a lab host to a lab collector.'),
}
RISK = {'ready': 'low', 'planned': 'unbuilt'}


def _rows():
    """One catalog row per (rule, ATT&CK technique) pair, with the technique titled offline."""
    _manifest, table = attack_table.load()
    for rule in RULES:
        status, how = SIMULATIONS.get(rule.rule_id, ('planned', ''))
        for code in rule.attack or ('',):
            named = table.get(code.split('.')[0]) if code else None
            yield dict(rule_id=rule.rule_id, severity=rule.severity, layer=rule.layer,
                       review_category=rule.review_category, attack_id=code,
                       attack_name=named[0] if named else '', tactics=';'.join(named[1]) if named else '',
                       simulation=how, simulation_status=status, risk=RISK[status],
                       expected_finding=rule.rule_id, summary=rule.summary, lookalikes=rule.lookalikes)


SCHEMA_SQL = '''
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE technique (
    rule_id TEXT NOT NULL, attack_id TEXT NOT NULL, attack_name TEXT NOT NULL, tactics TEXT NOT NULL,
    severity TEXT NOT NULL, layer TEXT NOT NULL, review_category TEXT NOT NULL, simulation TEXT NOT NULL,
    simulation_status TEXT NOT NULL, risk TEXT NOT NULL, expected_finding TEXT NOT NULL, summary TEXT NOT NULL,
    lookalikes TEXT NOT NULL, PRIMARY KEY (rule_id, attack_id));
-- The declared lab, written only from an authorized lab config. Empty until the owner declares it.
CREATE TABLE target (name TEXT PRIMARY KEY, os TEXT NOT NULL, lab_id TEXT NOT NULL, note TEXT NOT NULL DEFAULT '');
CREATE TABLE exercise (id TEXT PRIMARY KEY, started_at TEXT NOT NULL, target TEXT NOT NULL, note TEXT NOT NULL DEFAULT '');
CREATE TABLE result (
    exercise_id TEXT NOT NULL, rule_id TEXT NOT NULL, executed INTEGER NOT NULL DEFAULT 0,
    detected INTEGER NOT NULL DEFAULT 0, blocked INTEGER NOT NULL DEFAULT 0, evidence TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (exercise_id, rule_id));
'''


def build_catalog(db_path, *, overwrite=False):
    """Create the catalog database and seed it from the rule catalog and the offline ATT&CK table."""
    import os
    rows = list(_rows())
    if os.path.exists(db_path):
        if not overwrite:
            raise RedteamError(f'{db_path} already exists; pass overwrite to rebuild it')
        os.replace(db_path, str(db_path) + '.old')
    connection = sqlite3.connect(db_path)
    try:
        connection.executescript(SCHEMA_SQL)
        connection.execute('INSERT INTO meta VALUES (?, ?), (?, ?), (?, ?)',
                           ('schema', CATALOG_SCHEMA, 'attack_release', attack_table.load()[0].get('release', ''),
                            'techniques', str(len(rows))))
        connection.executemany(
            'INSERT INTO technique (rule_id, attack_id, attack_name, tactics, severity, layer, review_category, '
            'simulation, simulation_status, risk, expected_finding, summary, lookalikes) '
            'VALUES (:rule_id, :attack_id, :attack_name, :tactics, :severity, :layer, :review_category, :simulation, '
            ':simulation_status, :risk, :expected_finding, :summary, :lookalikes)', rows)
        connection.commit()
    finally:
        connection.close()
    return dict(path=str(db_path), techniques=len(rows), rules=len({r['rule_id'] for r in rows}),
                ready=sorted({r['rule_id'] for r in rows if r['simulation_status'] == 'ready'}))


def coverage():
    """The catalog as plain rows, each rule with its ATT&CK techniques and whether a simulation is built."""
    return list(_rows())


def _open(db_path):
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    try:
        row = connection.execute("SELECT value FROM meta WHERE key='schema'").fetchone()
    except sqlite3.DatabaseError:
        row = None
    if row is None or row[0] != CATALOG_SCHEMA:
        connection.close()
        raise RedteamError('that database is not a red-team catalog')
    return connection


def declare_targets(db_path, config):
    """Write the lab's hosts into the catalog from an authorized lab config. Refuses one that is not authorized.

    ``config`` is a loaded ``tools.lab_runner`` config dict (its gate already checked the subnets, the addresses and
    the owner's authorization). This only records which hosts are in scope; it never reaches them.
    """
    if not config.get('authorization'):
        raise RedteamError('the lab config records no owner authorization; nothing is declared')
    connection = _open(db_path)
    try:
        connection.execute('DELETE FROM target')
        connection.executemany('INSERT INTO target (name, os, lab_id, note) VALUES (?, ?, ?, ?)',
                               [(doc, '', config['lab_id'], f'lab address {lab}') for doc, lab in config['map'].items()])
        connection.commit()
        return connection.execute('SELECT count(*) FROM target').fetchone()[0]
    finally:
        connection.close()


def declared_targets(db_path):
    """The lab hosts declared in the catalog, or an empty list. Reads only; reaches nothing."""
    connection = _open(db_path)
    try:
        return [dict(name=r['name'], os=r['os'], lab_id=r['lab_id'], note=r['note'])
                for r in connection.execute('SELECT name, os, lab_id, note FROM target ORDER BY name')]
    finally:
        connection.close()


def score(db_path, observed_rule_ids):
    """Compare a finished run with the catalog: which expected rules fired, and which did not.

    ``observed_rule_ids`` are the rule IDs MEGALODON actually raised during the exercise. The red team never decides
    this; it comes from MEGALODON's own findings.
    """
    observed = {r for r in observed_rule_ids if isinstance(r, str)}
    connection = _open(db_path)
    try:
        rules = sorted({row['rule_id'] for row in connection.execute('SELECT rule_id FROM technique')})
        ready = {row['rule_id'] for row in connection.execute("SELECT rule_id FROM technique WHERE simulation_status='ready'")}
    finally:
        connection.close()
    detected = sorted(r for r in ready if r in observed)
    missed = sorted(r for r in ready if r not in observed)
    return dict(schema='megalodon-redteam-score-v1', rules=len(rules), simulated=sorted(ready),
                detected=detected, missed=missed,
                note='Covers only rules with a built simulation. A rule that did not fire may mean a real gap or a '
                     'simulation too weak to trip it. This measures detection coverage in your lab, not real-world '
                     'accuracy.')


def _now() -> str:
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')


def start_exercise(db_path, lab_id, *, note=''):
    """Record a planned exercise against a declared lab and return its id. Opens no socket, reaches nothing.

    Refuses unless the catalog already holds targets for ``lab_id`` (declared from an authorized lab config by
    ``declare_targets``). The returned id names the exercise in the ``result`` table and is safe in a file path.
    """
    connection = _open(db_path)
    try:
        if not connection.execute('SELECT count(*) FROM target WHERE lab_id = ?', (lab_id,)).fetchone()[0]:
            raise RedteamError(f'no targets are declared for lab {lab_id!r}; declare the lab first')
        started = _now()
        exercise_id = f'{lab_id}-{started}'
        if connection.execute('SELECT 1 FROM exercise WHERE id = ?', (exercise_id,)).fetchone():
            raise RedteamError(f'an exercise {exercise_id!r} is already recorded; wait a second and retry')
        connection.execute('INSERT INTO exercise (id, started_at, target, note) VALUES (?, ?, ?, ?)',
                           (exercise_id, started, lab_id, note))
        connection.commit()
        return exercise_id
    finally:
        connection.close()


def record_results(db_path, exercise_id, observed_rule_ids, *, blocked=()):
    """Write one result row per built simulation for a finished exercise, then score it. Reaches nothing.

    ``observed_rule_ids`` and ``blocked`` come from MEGALODON's own findings after the owner ran the exercise;
    the red team never decides them. Re-recording an exercise replaces its earlier results.
    """
    observed = {r for r in observed_rule_ids if isinstance(r, str)}
    blocked_set = {r for r in blocked if isinstance(r, str)}
    connection = _open(db_path)
    try:
        if connection.execute('SELECT 1 FROM exercise WHERE id = ?', (exercise_id,)).fetchone() is None:
            raise RedteamError(f'no exercise {exercise_id!r} is recorded in this catalog')
        ready = [row['rule_id'] for row in connection.execute(
            "SELECT DISTINCT rule_id FROM technique WHERE simulation_status = 'ready' ORDER BY rule_id")]
        connection.execute('DELETE FROM result WHERE exercise_id = ?', (exercise_id,))
        connection.executemany(
            'INSERT INTO result (exercise_id, rule_id, executed, detected, blocked) VALUES (?, ?, 1, ?, ?)',
            [(exercise_id, rule_id, int(rule_id in observed), int(rule_id in blocked_set)) for rule_id in ready])
        connection.commit()
    finally:
        connection.close()
    result = score(db_path, observed)
    result['exercise_id'] = exercise_id
    result['blocked'] = sorted(r for r in result['detected'] if r in blocked_set)
    return result


def exercises(db_path):
    """Recorded exercises and their per-rule results, newest first. Reads only; reaches nothing."""
    connection = _open(db_path)
    try:
        out = []
        for ex in connection.execute('SELECT id, started_at, target, note FROM exercise ORDER BY started_at DESC, id'):
            results = [dict(rule_id=r['rule_id'], detected=bool(r['detected']), blocked=bool(r['blocked']))
                       for r in connection.execute(
                           'SELECT rule_id, detected, blocked FROM result WHERE exercise_id = ? ORDER BY rule_id',
                           (ex['id'],))]
            out.append(dict(id=ex['id'], started_at=ex['started_at'], lab_id=ex['target'],
                            note=ex['note'], results=results))
        return out
    finally:
        connection.close()
