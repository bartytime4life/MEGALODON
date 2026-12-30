"""Local fixtures only. No collection, network, or model execution."""

from contextlib import closing
from email.message import Message
import json
import os
import sqlite3
import sys
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from megalodon import execution_boundary, intel_index as index, intel_store as store
from megalodon import intelligence_http, sqlite_recovery_workflow as recovery

NOW = 1_750_000_000
local = pytest.mark.skipif(
    sys.platform != "linux" or os.getuid() == 0, reason="metadata store requires an ordinary Linux account"
)


def private(path, value):
    path.write_text(json.dumps(value))
    path.chmod(0o600)
    return path


def session_row(kind, fields):
    return dict(
        kind=kind,
        fields=fields,
        session="e" * 32,
        interface="eth0",
        producer="Zeek 8.0.12, unqualified producer (#445)",
    )


def catalog(home, session_rows=()):
    folder = index.managed.folder(home)
    folder.mkdir(mode=0o700, parents=True)
    entries = []
    for key, category, source, rows in (
        (
            "a",
            "flows",
            "zeek-conn",
            [
                dict(
                    src_ip="192.0.2.1",
                    dst_ip="192.0.2.2",
                    protocol="TCP",
                    dst_port=443,
                    ignored="do not store",
                ),
                dict(src_ip="x"),
            ],
        ),
        (
            "b",
            "sensor_logs",
            "zeek-session",
            [
                session_row("known_services", dict(host="192.0.2.2", port_proto="tcp", port_num=80)),
                *session_rows,
            ],
        ),
        ("c", "network", "network-device-observation", [dict(node=dict(ip="192.0.2.1"))]),
    ):
        path = folder / (key * 32 + ".db")
        with closing(sqlite3.connect(path)) as conn:
            conn.execute(
                "CREATE TABLE records(id INTEGER PRIMARY KEY, observed_at TEXT, source TEXT, data TEXT)"
            )
            conn.executemany(
                "INSERT INTO records(observed_at,source,data) VALUES (?,?,?)",
                [(store.stamp(NOW - 10), source, json.dumps(row)) for row in rows],
            )
            conn.commit()
        path.chmod(0o600)
        entries.append(
            dict(
                id=key * 32,
                path=path.name,
                category=category,
                state="closed",
                dev=path.stat().st_dev,
                ino=path.stat().st_ino,
                created_at=store.stamp(NOW - 100),
            )
        )
    private(folder / "catalog.json", dict(version=1, entries=entries))


def test_stage_zero_and_invalid_queries_never_create_an_index(tmp_path, monkeypatch):
    for cursor in ("", "1;DROP", "f" * 32 + ":0"):
        with pytest.raises(ValueError):
            store.query(tmp_path, cursor=cursor)
    monkeypatch.setattr(execution_boundary, "_stage0_selected", True)
    for call in (store.query, index.rebuild):
        with pytest.raises(execution_boundary.Stage0Denied):
            call(tmp_path)
    assert not store.path_for(tmp_path).exists()


def test_projection_excludes_free_text_and_unusable_connections():
    entry = dict(id="a" * 32, category="sensor_logs")
    value = session_row("conn", {"user_agent": "secret"})
    with pytest.raises(ValueError):
        index._project(entry, (1, "", "zeek-session", json.dumps(value)), set())
    value = session_row("known_services", {"host": "192.0.2.2", "port_num": False, "port_proto": "udp"})
    with pytest.raises(ValueError):
        index._project(entry, (1, "", "zeek-session", json.dumps(value)), set())
    value = session_row("dns", {"query": "private.example"})
    assert not index._project(entry, (1, "", "zeek-session", json.dumps(value)), set())[2]
    event = (
        1,
        "",
        "192.0.2.2",
        "192.0.2.3",
        "TCP",
        443,
        "completed",
        "DGA_DOMAIN",
        json.dumps(dict(domain="docs.example.co.uk", ja3="unrelated")),
        1,
    )
    projected = index._project(dict(id="a" * 32, category="packets"), event, set())[2]
    assert projected[-1] == ("domain", "docs.example.co.uk")
    with closing(sqlite3.connect(":memory:")) as db:
        store._initialize(db)
        data = index._Projection(db, NOW)
        data.record(NOW, "test", "packets", projected)
        data.references(None, None)
        assert {r[0] for r in db.execute("SELECT fact FROM enrichments")} >= {"example.co.uk", "T1568.002"}
    with pytest.raises(ValueError):
        index._json('{"a":1,"a":2}')


def test_checked_get_only_accepts_fixed_parameters(monkeypatch):
    from megalodon import dashboard

    monkeypatch.setattr(dashboard, "_tool_management_user", lambda: True)
    calls = []
    monkeypatch.setattr(store, "query", lambda **kwargs: calls.append(kwargs) or {"rows": []})
    sent = []
    handler = SimpleNamespace(
        intelligence=object(),
        headers=Message(),
        _send_json=lambda data, status=200: sent.append((data, status)),
    )
    url = "/api/intelligence?view=metadata"
    intelligence_http.read(handler, urlsplit(url))
    assert sent[-1][1] == 403
    handler.headers["X-Megalodon-Check"] = "1"
    for suffix in ("&sql=SELECT", "&cursor=a&cursor=b", "&view=metadata"):
        intelligence_http.read(handler, urlsplit(url + suffix))
        assert sent[-1][1] == 422
    assert not calls
    intelligence_http.read(handler, urlsplit(url))
    assert sent[-1] == ({"rows": []}, 200) and calls == [{"cursor": None}]


def test_hud_requires_explicit_read():
    from megalodon.dashboard_assets import INDEX_HTML, DASHBOARD_JS

    assert INDEX_HTML.count('id="intel-index"') == 1
    assert 'id="intel-index-next" disabled' in INDEX_HTML
    assert "/api/intelligence?view=metadata" in DASHBOARD_JS


@local
def test_private_rebuild_and_paging(tmp_path, tester_storage_ancestry):
    catalog(tmp_path)
    built = index.rebuild(tmp_path, now=NOW)
    assert built["entities"] == 5, built
    assert {"unsupported_record", "unqualified_zeek"} <= set(built["gaps"])
    path = store.path_for(tmp_path)
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    result = store.query(tmp_path, now=NOW, limit=2)
    assert not result["provider_request_performed"] and result["model"] == "waiting for owner binding"
    cursor = result["next_cursor"]
    rows = result["rows"] + store.query(tmp_path, now=NOW, cursor=cursor)["rows"]
    assert len(rows) == len({r["id"] for r in rows}) == 5
    assert "do not store" not in json.dumps(rows)
    assert {"https", "http"} <= {r["context"]["fact"] for r in rows if r["kind"] == "service"}
    assert index.rebuild(tmp_path, now=NOW) == built
    with pytest.raises(ValueError):
        store.query(tmp_path, now=NOW, cursor=cursor)
    with pytest.raises(ValueError):
        store.query(tmp_path, now=NOW + 86400)
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        assert db.execute("PRAGMA user_version").fetchone() == (1,)
        assert db.execute("SELECT max(weight) FROM relationships").fetchone() == (1,)
        assert db.execute("SELECT sum(records) FROM stories").fetchone() == (3,)
        with pytest.raises(sqlite3.IntegrityError):
            db.execute(
                "INSERT INTO enrichments VALUES(NULL,1,'x','model','x','x','x',0,'proposed',NULL,NULL,NULL,NULL)"
            )
        db.rollback()
        db.execute("CREATE TABLE unexpected(x)")
    for call in (index.rebuild, store.query):
        with pytest.raises(ValueError):
            call(tmp_path, now=NOW)


@local
def test_zeek_session_connections_stay_separate_and_replay_once(tmp_path, tester_storage_ancestry):
    from megalodon.flow_ingestion import normalize_zeek

    def conn(uid, peer):
        _, flow = normalize_zeek(
            {
                "ts": NOW - 10,
                "uid": uid,
                "id.orig_h": "192.0.2.1",
                "id.resp_h": peer,
                "id.orig_p": 12000,
                "id.resp_p": 443,
                "proto": "tcp",
            }
        )
        return session_row("conn", dict(flow["data"], completed=False))

    overlap = conn("C1", "192.0.2.2")
    unique = conn("C2", "192.0.2.3")
    catalog(tmp_path, [overlap, overlap, unique])
    built = index.rebuild(tmp_path, now=NOW)
    assert {"duplicate_session_record", "unqualified_zeek"} <= set(built["gaps"])
    rows = store.query(tmp_path, now=NOW)["rows"]
    peer = next(r for r in rows if r["label"] == "192.0.2.3")
    assert peer["source"] == "zeek-session" and peer["producer"] == "Zeek, unqualified producer (#445)"
    assert peer["evidence_ref"] == "b" * 32 + ":4"
    with closing(sqlite3.connect(store.path_for(tmp_path))) as db:
        counts = dict(db.execute("SELECT source,records FROM stories"))
        assert counts["zeek-session"] == 3 and counts["zeek-conn"] == 1
        weights = dict(
            db.execute("""SELECT r.relation,r.weight FROM relationships r JOIN entities e
                             ON e.id=r.object WHERE e.label='192.0.2.2'""")
        )
        assert weights == dict(same_record=1, session_record=1)


@local
def test_headlines_inventory_leads_and_profile_isolation(tmp_path, monkeypatch, tester_storage_ancestry):
    cve = "CVE-2025-1234"
    item = dict(
        id=cve,
        day=store.stamp(NOW)[:10],
        publisher="CISA",
        title="Fixture title",
        url="https://www.cisa.gov/",
        cves=[cve],
        products=["OpenSSL"],
        vendors=[],
        techniques=["T0001"],
    )
    monkeypatch.setitem(sys.modules, "megalodon.news", SimpleNamespace(read_items=lambda home: [item]))
    monkeypatch.setattr(
        index, "_local_kev", lambda home: dict(identifiers=[cve], coverage="subset", edition="test")
    )
    path = store.path_for(tmp_path)
    inventory = private(
        tmp_path / "packages.json", [dict(name="openssl", version="1.0"), dict(name="ssl", version="1.0")]
    )
    index.rebuild(tmp_path, now=NOW, packages=inventory)
    rows = store.query(tmp_path, now=NOW)["rows"]
    assert {r["kind"]: r["context"]["fact"] for r in rows} == dict(
        package="1.0", news_item="T0001", cve="listed"
    )
    with closing(sqlite3.connect(path)) as db:
        assert db.execute(
            """SELECT e.label FROM relationships r JOIN entities e ON e.id=r.object
            WHERE r.relation='package_name_lead'"""
        ).fetchall() == [("openssl",)]
    backup, manifest = tmp_path / "copy", tmp_path / "manifest"
    result = recovery.backup_database(path, backup, manifest, operation_id="index", intel=True)
    assert result["status"] == "completed"
    assert result["schema_version"] == "megalodon-intel-recovery-receipt-v1"
    for profile, digest, expected in [
        (False, result["artifact_sha256"], "failed"),
        (True, "0" * 64, "failed"),
        (True, result["artifact_sha256"], "completed"),
    ]:
        restored = recovery.restore_database(
            backup,
            manifest,
            tmp_path / "restored",
            operation_id="restore",
            intel=profile,
            artifact_sha256=digest,
        )
        assert restored["status"] == expected
    assert store.query(tmp_path, now=NOW)["rows"] == rows
    inventory.chmod(0o644)
    with pytest.raises(recovery._RecoveryFailure):
        index.rebuild(tmp_path, now=NOW, packages=inventory)
    assert store.query(tmp_path, now=NOW)["rows"] == rows


@local
def test_cli_and_symlink_rejection(tmp_path, monkeypatch, capsys, tester_storage_ancestry):
    from megalodon import cli

    monkeypatch.setenv("HOME", str(tmp_path))
    path = store.path_for()
    for action in ("index", "query", "export"):
        with pytest.raises(SystemExit) as stopped:
            cli.main(["intel", action])
        assert stopped.value.code == 0
        assert json.loads(capsys.readouterr().out)["entities"] == 0
    copy = tmp_path / "saved"
    path.rename(copy)
    path.symlink_to(copy)
    for call in (store.query, index.rebuild):
        with pytest.raises(ValueError):
            call(tmp_path)


def test_hud_clears_rendered_rows_when_the_display_window_expires():
    import shutil
    import subprocess
    from megalodon.dashboard_intel_index import METADATA_JS

    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is needed to check the rendered expiry")
    program = r"""
const assert = require('node:assert/strict');
let now = Date.parse('2026-12-17T08:00:00Z');
Date.now = () => now;
const timers = [];
globalThis.setTimeout = (fn, ms) => { timers.push({fn, ms}); return timers.length; };
globalThis.clearTimeout = () => {};
const listeners = {};
function node(attrs = {}) {
  return {attrs, children: [], disabled: false, textContent: '', handlers: {},
    getAttribute(name) { return this.attrs[name]; },
    addEventListener(name, fn) { this.handlers[name] = fn; },
    appendChild(child) { this.children.push(child); return child; },
    replaceChildren() { this.children = []; }};
}
const nodes = {read: node({'data-index-page': 'first'}), next: node(), rows: node(), state: node(), model: node()};
globalThis.localHudLaunch = {};
globalThis.document = {getElementById: id => nodes[id.replace('intel-index-', '')],
  createElement: () => node(), addEventListener: (name, fn) => { listeners[name] = fn; }};
globalThis.fetch = async () => ({ok: true, json: async () => ({schema: 'megalodon-intel-index-v1',
  rows: [{kind: 'host', label: 'a', source: 's', hour: '2026-12-17T07:00:00Z', evidence_ref: 'r'}],
  gaps: [], provider_request_performed: false, model: 'disabled', entities: 30, start: 's', end: 'e',
  expires: '2026-12-17T09:00:00Z', next_cursor: 'c'})});
""" + METADATA_JS + r"""
(async () => {
  await nodes.read.handlers.click();
  assert.equal(nodes.rows.children.length, 1);
  assert.equal(nodes.next.disabled, false);
  const expiry = timers.find(t => t.ms > 8000);
  assert.ok(expiry && expiry.ms <= 3601000);
  now = Date.parse('2026-12-17T08:30:00Z');
  listeners.visibilitychange();
  assert.equal(nodes.rows.children.length, 1);
  now = Date.parse('2026-12-17T09:00:01Z');
  listeners.visibilitychange();
  assert.equal(nodes.rows.children.length, 0);
  assert.equal(nodes.next.disabled, true);
  assert.match(nodes.state.textContent, /expired/);
  // An already expired snapshot is refused before anything renders.
  now = Date.parse('2026-12-17T09:30:00Z');
  await nodes.read.handlers.click();
  assert.equal(nodes.rows.children.length, 0);
  assert.equal(nodes.next.disabled, true);
})().catch(e => { console.error(e); process.exit(1); });
"""
    subprocess.run([node, "-"], input=program, text=True, check=True, timeout=15)
