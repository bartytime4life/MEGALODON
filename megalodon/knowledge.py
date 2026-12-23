"""Versioned offline security reference store, separate from private evidence."""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime
import hashlib
from importlib.resources import files
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
from threading import Event, RLock, Thread
import time
from uuid import uuid4
import zlib

from .evidence_storage import utc
from .local_install import _owned_directory, _regular_owned_file, _atomic_write
from .knowledge_sources import (
    ATLAS, KEV_CVE_ID, LICENSE_URLS, MAX_ENTRIES, OWASP, OWASP_FILES, SOURCES,
    digest, fetch, license_identity, parse,
)
from .news import NewsDesk
from .reporting import latest_slot, local_zone

CAP = 512 * 1024**2
GENERATION_CAP = 160 * 1024**2
SCHEMA = 'megalodon-knowledge-v1'
FALLBACK_MESSAGE = 'The installed library needs review; offline starter references remain available.'


class KnowledgeLibrary:
    def __init__(self, home=None, *, clock=time.time, downloader=fetch):
        self.root = (Path.home() if home is None else Path(home))/'.local/share/megalodon/knowledge'
        _owned_directory(self.root, private=True)
        self.clock, self.downloader = clock, downloader
        self.lock = RLock()
        self.stop = Event()
        self.news = NewsDesk(self)
        from .cve_records import Desk
        self.cve = Desk(folder=self.root.parent/'cve', fetch=downloader, stop=self.stop)
        self.thread = self.worker = self.slot_claim = None
        self.token = secrets.token_hex(16)
        self.busy = self.fallback = False
        self.verified = {}
        self.path = self.root/'manifest.json'
        self.state = dict(schema=SCHEMA, active=None, previous=None, enabled=True,
                          last_slot=None, last_check=None, error=None, slot_at=0, digests={})
        if self.path.exists():
            value = json.loads(_regular_owned_file(self.path, maximum=32768))
            if value.get('schema') != SCHEMA or type(value.get('enabled')) is not bool:
                raise ValueError('Knowledge manifest needs review')
            for key in ('active', 'previous'):
                if value.get(key): self._generation(value[key])
            self.state.update(value)
        seed_root=files('megalodon.reference').joinpath('security-v1')
        raw=seed_root.joinpath('starter.json').read_bytes()
        if digest(raw)!=seed_root.joinpath('starter.sha256').read_text().strip():
            raise ValueError('The offline reference pack failed its content check')
        self.seed = json.loads(raw)
        self.seed_generation = 'starter:'+digest(raw)
        # Unknown leftover generations are never activated. Only files bearing
        # our generated identity inside this private directory can be retired.
        self._cleanup()
        if not self.state['active']:
            name = self._build(self.seed['entries'], self.seed['sources'], {})
            self._activate(name)
        try:
            with self._db() as db:
                self._check_index(db)
        except (OSError, sqlite3.Error, ValueError):
            self._use_starter()

    def _generation(self, name):
        if not isinstance(name, str) or not re.fullmatch(r'[a-f0-9]{32}\.sqlite', name):
            raise ValueError('Invalid library identity')
        return self.root/name

    def _save(self):
        _atomic_write(self.path, (json.dumps(self.state, sort_keys=True)+'\n').encode(), 0o600)

    @staticmethod
    def _identity(info):
        return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns,
                info.st_mode,info.st_uid,info.st_nlink)

    def _content_digest(self,path,identity):
        flags=os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)
        with os.fdopen(os.open(path,flags),'rb') as handle:
            if self._identity(os.fstat(handle.fileno()))!=identity:
                raise ValueError('Library identity changed during verification')
            actual=hashlib.file_digest(handle,'sha256').hexdigest()
            if (self._identity(os.fstat(handle.fileno()))!=identity
                    or self._identity(path.lstat())!=identity):
                raise ValueError('Library identity changed during verification')
        return actual

    @staticmethod
    def _check_index(db):
        if db.execute('PRAGMA quick_check').fetchone()[0]!='ok':
            raise ValueError('Knowledge integrity check failed')
        for table in ('documents','search','workflow_links','sources','assets'):
            db.execute(f'SELECT COUNT(*) FROM {table}').fetchone()

    @contextmanager
    def _db(self, name=None):
        path = self._generation(name or self.state['active'])
        # Validate ownership, link count and permissions without reading a large file.
        import stat
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_mode & 0o077 or info.st_size > GENERATION_CAP):
            raise ValueError('Unsafe library file')
        expected=self.state.get('digests',{}).get(path.name)
        identity=self._identity(info)
        if expected and self.verified.get(path.name)!=identity:
            self.verified.pop(path.name,None)
            if self._content_digest(path,identity)!=expected:
                raise ValueError('Library content digest changed')
            self.verified[path.name]=identity
        db = sqlite3.connect(f'{path.as_uri()}?mode=ro&immutable=1', uri=True)
        try:
            db.row_factory = sqlite3.Row
            db.execute('PRAGMA trusted_schema=OFF')
            if self._identity(path.lstat())!=identity:
                raise ValueError('Library identity changed before reading')
            yield db
            if self._identity(path.lstat())!=identity:
                raise ValueError('Library identity changed during reading')
        finally:
            db.close()

    def _use_starter(self):
        # Read failure changes only process-local serving state. The damaged
        # generation, manifest and rollback target remain untouched for review.
        self.fallback=True
        self.state['error']=FALLBACK_MESSAGE
        self.verified.pop(self.state['active'],None)

    def _read_active(self, read):
        # Public callers hold the same lock across qualification and projection.
        # Once failed, do not reopen the index or silently clear the warning.
        if self.fallback:return None
        try:
            with self._db() as db:return read(db)
        except (OSError,sqlite3.Error,ValueError,TypeError,KeyError,RecursionError):
            self._use_starter()
            return None

    def _used(self):
        total=0
        for p in self.root.iterdir():
            # SQLite journals of a concurrent build can vanish after listing.
            try:total+=p.lstat().st_size
            except FileNotFoundError:pass
        return total

    def _cleanup(self):
        keep = {self.state.get('active'), self.state.get('previous')}
        for p in self.root.iterdir():
            if re.fullmatch(r'[a-f0-9]{32}\.sqlite(?:-journal)?', p.name) and p.name not in keep:
                if p.is_symlink(): raise ValueError('Unsafe library staging file')
                p.unlink()

    def _build(self, entries, sources, assets):
        if self._used()+GENERATION_CAP > CAP or shutil.disk_usage(self.root).free < GENERATION_CAP+16*1024**2:
            raise ValueError('Not enough reference storage for a recoverable update')
        name = uuid4().hex+'.sqlite'
        path = self._generation(name)
        descriptor = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
        os.close(descriptor)
        try:
            with sqlite3.connect(path) as db:
                db.execute('PRAGMA synchronous=FULL')
                db.execute('PRAGMA temp_store=MEMORY')
                db.execute(f'PRAGMA max_page_count={GENERATION_CAP//4096}')
                db.executescript('''
                CREATE TABLE documents(id TEXT PRIMARY KEY, source TEXT, edition TEXT, identifier TEXT, title TEXT, text TEXT, url TEXT);
                CREATE VIRTUAL TABLE search USING fts5(id UNINDEXED,title,text,tokenize='unicode61');
                CREATE TABLE relationships(origin TEXT, relation TEXT, target TEXT, PRIMARY KEY(origin,relation,target));
                CREATE INDEX relation_target ON relationships(target);
                CREATE TABLE workflow_links(pattern TEXT, document TEXT, workflow TEXT, PRIMARY KEY(pattern,document));
                CREATE INDEX document_workflows ON workflow_links(document);
                CREATE TABLE sources(id TEXT PRIMARY KEY, data TEXT);
                CREATE TABLE assets(url TEXT PRIMARY KEY, etag TEXT, body BLOB);
                ''')
                ids = {r['id'] for r in entries}
                from .security_patterns import REFERENCE_LINKS,CONTEXT
                for row in entries:
                    if self.stop.is_set(): raise ValueError('Update cancelled')
                    db.execute('INSERT INTO documents VALUES(?,?,?,?,?,?,?)', tuple(row[k] for k in ('id','source','edition','identifier','title','text','url')))
                    db.execute('INSERT INTO search VALUES(?,?,?)', (row['id'],row['title'],row['text']))
                    for pattern,links in REFERENCE_LINKS.items():
                        if (row['source'],row['identifier']) in links:
                            db.execute('INSERT INTO workflow_links VALUES(?,?,?)',(pattern,row['id'],CONTEXT[pattern][3]))
                    for relation, target in row.get('links', []):
                        qualified = f"{row['source']}@{row['edition']}:{target}"
                        if qualified in ids:
                            db.execute('INSERT OR IGNORE INTO relationships VALUES(?,?,?)', (row['id'],relation,qualified))
                db.executemany('INSERT INTO sources VALUES(?,?)', [(k,json.dumps(v)) for k,v in sources.items()])
                db.executemany('INSERT INTO assets VALUES(?,?,?)', [(url,tag,zlib.compress(raw)) for url,(tag,raw) in assets.items()])
                db.commit()
                if db.execute('PRAGMA integrity_check').fetchone()[0] != 'ok': raise ValueError('Invalid reference index')
            if self._used() > CAP: raise ValueError('Reference storage limit reached')
            with path.open('rb') as handle: os.fsync(handle.fileno())
            return name
        except BaseException:
            path.unlink(missing_ok=True)
            Path(str(path)+'-journal').unlink(missing_ok=True)
            raise

    def _activate(self, name):
        with self.lock:
            # Validate and pin the staged generation before changing either
            # serving identity or durable recovery metadata.
            with self._db(name) as db:
                self._check_index(db)
                path=self._generation(name)
                content_digest=self._content_digest(path,self._identity(path.lstat()))
            old = deepcopy(self.state)
            # A damaged active generation never displaces the last good rollback target.
            self.state.update(previous=self.state['previous'] if self.fallback else self.state['active'], active=name, error=None)
            self.state['digests']={k:v for k,v in self.state.get('digests',{}).items() if k==self.state['previous']}
            self.state['digests'][name]=content_digest
            try: self._save()
            except BaseException:
                self.state = old
                raise
            self.fallback = False
            self._cleanup()

    def snapshot(self, include_token=False):
        with self.lock:
            def details(db):
                sources={r['id']:json.loads(r['data']) for r in db.execute('SELECT * FROM sources')}
                return sources,db.execute('SELECT COUNT(*) FROM documents').fetchone()[0]
            value=self._read_active(details)
            sources,count=value if value is not None else (deepcopy(self.seed['sources']),len(self.seed['entries']))
            result = dict(schema=SCHEMA, state='updating' if self.busy else 'needs_review' if self.state['error'] else 'ready',
                          entries=count, sources=sources, used_bytes=self._used(), cap_bytes=CAP,
                          enabled=self.state['enabled'], update_time='08:00', timezone=str(local_zone()),
                          last_check=self.state['last_check'], error=self.state['error'],
                          rollback_available=bool(self.state['previous']),
                          generation=self.seed_generation if self.fallback else self.state['active'],
                          iana='Bundled, verified IANA protocol and service library; port registrations are context only.')
            if include_token: result['token'] = self.token
            return result

    def kev_index(self):
        """Project one complete local KEV source for browser-side comparison."""
        def read(db):
            source = db.execute("SELECT data FROM sources WHERE id='kev'").fetchone()
            rows = db.execute("SELECT identifier, edition FROM documents WHERE source='kev' LIMIT ?",
                              (MAX_ENTRIES + 1,)).fetchall()
            return source, rows

        with self.lock:
            value = self._read_active(read)
            # Validate outside _read_active. A bad projection must never silently
            # substitute starter matches for an otherwise readable generation.
            if value is None:
                generation = self.seed_generation
                metadata = self.seed['sources'].get('kev')
                rows = [(r['identifier'], r['edition']) for r in self.seed['entries'] if r['source'] == 'kev']
            else:
                generation = self.state['active']
                source, rows = value
                metadata = json.loads(source[0]) if source and isinstance(source[0], str) else None

            return checked_kev_index(generation, metadata, rows)

    def epss_scores(self, ids):
        """EPSS scores for up to 50 CVE IDs from the operator's kept edition (`megalodon epss import/update`)."""
        from . import epss
        result = epss.lookup(ids)
        # sha256 is the kept edition's content identity, so a caller asking in batches can tell one edition from
        # another import with the same date and model.
        keys = ('model_version', 'score_date', 'rows', 'attribution', 'sha256')
        return dict(edition={k: result['edition'].get(k) for k in keys},
                    scores=result['scores'], gaps=result['gaps'], note=result['note'])

    def cve_records(self, ids):
        """Kept CVE record summaries for up to 50 IDs (`megalodon cve lookup`); a read never downloads."""
        return self.cve.read(ids)

    def relations(self, key):
        """Read-only connections around one rule or library entry (megalodon/knowledge_relations.py)."""
        from .knowledge_relations import RelationKeyError, build
        columns = ('id', 'source', 'identifier', 'title', 'url')

        def from_db(db):
            def one(sql, args):
                row = db.execute(sql, args).fetchone()
                return dict(zip(columns, row, strict=True)) if row else None
            return build(
                key,
                lookup=lambda i: one('SELECT id,source,identifier,title,url FROM documents WHERE id=?', (i,)),
                find=lambda s, c: one('SELECT id,source,identifier,title,url FROM documents WHERE source=? '
                                      'AND identifier=? ORDER BY id LIMIT 1', (s, c)),
                neighbours=lambda i: [(r, t, True) for r, t in db.execute(
                    'SELECT relation,target FROM relationships WHERE origin=? ORDER BY relation,target LIMIT 64', (i,))]
                + [(r, o, False) for r, o in db.execute(
                    'SELECT relation,origin FROM relationships WHERE target=? ORDER BY relation,origin LIMIT 64', (i,))])

        try:
            return self._relations(key, build, from_db)
        except RelationKeyError as error:
            # A refused or unknown key is the caller's mistake, never a sign the library is damaged.
            raise ValueError(str(error)) from None

    def _relations(self, key, build, from_db):
        with self.lock:
            value = self._read_active(from_db)
            generation = self.state['active']
            if value is None:
                rows = {r['id']: r for r in self.seed['entries']}
                pairs = {}
                for r in self.seed['entries']:
                    for relation, target in r.get('links', []):
                        qualified = f"{r['source']}@{r['edition']}:{target}"
                        if qualified in rows:
                            pairs.setdefault(r['id'], []).append((relation, qualified, True))
                            pairs.setdefault(qualified, []).append((relation, r['id'], False))
                value = build(
                    key, lookup=lambda i: rows.get(i),
                    find=lambda s, c: next((r for r in self.seed['entries']
                                            if r['source'] == s and r['identifier'] == c), None),
                    neighbours=lambda i: pairs.get(i, [])[:128])
                generation = self.seed_generation
        return dict(value, generation=generation)

    def usage(self):
        with self.lock:
            return dict(used_bytes=self._used(),cap_bytes=CAP,separate_from_evidence=True,
                        last_check=self.state['last_check'],error=self.state['error'])

    def search(self, query, limit=6):
        if type(query) is not str or not 1 <= len(query) <= 160 or type(limit) is not int or not 1 <= limit <= 8:
            raise ValueError('Use a short reference search')
        words = re.findall(r'[\w.-]+', query, re.UNICODE)[:12]
        if not words: return []
        with self.lock:
            # The full-text index covers titles and excerpts, not identifiers.
            # A bare ID must resolve in its own source and serving generation.
            code = query.strip().upper()
            source = None
            if KEV_CVE_ID.fullmatch(code):
                source = 'kev'
            elif re.fullmatch(r'T[0-9]{4}(?:\.[0-9]{3})?', code):
                source = 'attack'
            if source:
                # Detect conflicting KEV editions even when the caller asks for one.
                cap = 2 if source == 'kev' else limit
                rows = self._read_active(lambda db: [dict(r) for r in db.execute(
                    'SELECT * FROM documents WHERE source=? AND identifier=? LIMIT ?',
                    (source, code, cap))])
                if rows is None:
                    rows = [r for r in self.seed['entries']
                            if r['source'] == source and r['identifier'] == code][:cap]
                if source == 'kev' and len(rows) > 1:
                    return []
            else:
                expression = ' OR '.join('"'+w.replace('"','""')+'"' for w in words)
                rows=self._read_active(lambda db:[dict(r) for r in db.execute(
                    'SELECT d.* FROM search JOIN documents d ON d.id=search.id WHERE search MATCH ? ORDER BY rank LIMIT ?',
                    (expression,limit))])
                if rows is None:
                    rows = [r for r in self.seed['entries'] if any(w.casefold() in (r['title']+' '+r['text']).casefold() for w in words)][:limit]
            return [{k:r[k] for k in ('id','source','edition','identifier','title','url')} |
                    {'excerpt':r['text'][:1000], 'context_only':True} for r in rows]

    def for_pattern(self,pattern):
        from .security_patterns import CONTEXT
        if pattern not in CONTEXT:raise ValueError('Unknown reviewed pattern')
        with self.lock:
            rows=self._read_active(lambda db:[dict(r) for r in db.execute(
                'SELECT d.* FROM workflow_links w JOIN documents d ON d.id=w.document WHERE w.pattern=? LIMIT 3',(pattern,))])
            if rows:
                return [{k:r[k] for k in ('id','source','edition','identifier','title','url')}|{'excerpt':r['text'][:1000],'context_only':True} for r in rows]
            return self.search(CONTEXT[pattern][2],3)

    def action(self, body):
        if type(body) is dict and body.get('action') in ('news-check', 'news-schedule', 'news-match', 'news-seen'):
            return self.news.action(body)
        if body == {'action':'update'}:
            return self.update()
        if type(body) is dict and set(body) == {'action', 'ids'} and body['action'] == 'cve-fetch':
            ids = body['ids']
            if (type(ids) is not list or not 1 <= len(ids) <= 50 or len(set(ids)) != len(ids)
                    or not all(type(i) is str and KEV_CVE_ID.fullmatch(i) for i in ids)):
                raise ValueError('Invalid CVE fetch')
            from . import execution_boundary
            execution_boundary.require_effects_allowed()
            return self.cve.start(ids)
        with self.lock:
            if self.busy: raise ValueError('A reference update is already running')
            if body == {'action':'rollback'} and self.state['previous']:
                previous = self.state['previous']
                with self._db(previous) as db:
                    self._check_index(db)
                old = deepcopy(self.state)
                self.state.update(active=previous,previous=self.state['active'],error=None)
                try: self._save()
                except BaseException:
                    self.state=old
                    raise
                self.fallback=False
            elif set(body)=={'action','enabled'} and body['action']=='configure' and type(body['enabled']) is bool:
                old=deepcopy(self.state)
                self.state['enabled']=body['enabled']
                try:self._save()
                except BaseException:
                    self.state=old
                    raise
            else: raise ValueError('Unsupported knowledge action')
        return self.snapshot()

    def update(self):
        with self.lock:
            restore,self.slot_claim=self.slot_claim,None
            if self.busy: return self.snapshot()
            self.busy=True
            self.worker=Thread(target=self._update, args=(restore,), name='megalodon-knowledge-update', daemon=True)
            self.worker.start()
        return self.snapshot()

    def _update(self, restore=None):
        activated=False
        try:
            assets={}
            if not self.fallback:
                with self.lock, self._db() as db:
                    assets = {r['url']:(r['etag'],bytes(r['body'])) for r in db.execute('SELECT * FROM assets')}
            downloaded = {}; changed = False
            def get(url, maximum):
                nonlocal changed
                previous = assets.get(url)
                raw, tag = self.downloader(url, maximum, previous[0] if previous else None, stop=self.stop)
                if raw is None:
                    if previous is None: raise ValueError('A source returned no initial content')
                    decoder=zlib.decompressobj()
                    raw=decoder.decompress(previous[1],maximum+1)
                    if len(raw)>maximum or not decoder.eof: raise ValueError('Invalid cached source')
                else: changed=changed or previous is None or zlib.compress(raw)!=previous[1]
                downloaded[url]=(tag,raw)
                return raw
            entries=[];sources={}
            for source, definition in SOURCES.items():
                license_raw=get(LICENSE_URLS[source],256*1024)
                license_sha=license_identity(source,license_raw)
                if license_sha!=self.seed['sources'][source]['license_sha256']:
                    raise ValueError('Publisher license changed; a reviewed application update is required')
                url=definition['url']
                if source=='atlas':
                    pointer=get(url,128).decode().strip()
                    if not re.fullmatch(r'ATLAS-20[0-9]{2}\.(?:0[1-9]|1[0-2])\.yaml',pointer):
                        raise ValueError('Unsupported ATLAS release pointer')
                    url=ATLAS+pointer
                    raw=get(url,definition['limit'])
                elif source=='owasp':
                    raw=json.dumps({name:get(OWASP+name+'.md',128*1024).decode() for name in OWASP_FILES}).encode()
                else: raw=get(url,definition['limit'])
                rows,edition=parse(source,raw)
                entries+=rows
                sources[source]=dict(name=definition['name'],url=url,edition=edition,
                    retrieved_at=utc(self.clock()),sha256=digest(raw),entries=len(rows),
                    license=self.seed['sources'][source]['license'],attribution=self.seed['sources'][source]['attribution'],
                    license_sha256=license_sha,
                    license_text=self.seed['sources'][source]['license_text'],coverage='Supported published records')
            if changed or self.fallback:
                name=self._build(entries,sources,downloaded)
                self._activate(name);activated=True
            with self.lock:
                self.state.update(last_check=utc(self.clock()),error=None)
                self._save()
        except Exception:
            with self.lock:
                if self.stop.is_set() and not activated:
                    # Shutdown is not a failed check: keep the prior status and
                    # leave an interrupted scheduled slot to run after restart.
                    if not restore:return
                    self.state.update(last_slot=restore[0],slot_at=restore[1])
                elif activated:
                    self.state.update(last_check=utc(self.clock()),error='The update was activated, but its status could not be saved. Check free disk space.')
                else:
                    self.state.update(last_check=utc(self.clock()),error=FALLBACK_MESSAGE if self.fallback else
                        'Update was not activated. The previous library is still available; check source availability, format and free disk space.')
                try:self._save()
                except OSError:pass
        finally:
            with self.lock:self.busy=False

    def tick(self):
        schedule=dict(enabled=True,time='08:00',frequency='daily',weekday=0)
        slot, slot_at = latest_slot(schedule,self.clock(),local_zone())
        with self.lock:
            if not self.state['enabled'] or self.busy or self.state['last_slot']==slot or slot_at<=self.state.get('slot_at',0): return
            # A checked slot survives failure and restart: no hammering sources.
            # Only shutdown during the check returns it (see _update).
            claim=(self.state['last_slot'],self.state.get('slot_at',0))
            self.state['last_slot']=slot
            self.state['slot_at']=slot_at
            self._save()
            self.slot_claim=claim
        self.update()

    def start(self):
        if self.thread and self.thread.is_alive():return
        self.stop.clear()
        def run():
            while not self.stop.wait(30):
                try:self.news.tick()
                except (OSError,ValueError):pass
                try:self.tick()
                except (OSError,ValueError,sqlite3.Error):pass
        self.thread=Thread(target=run,name='megalodon-knowledge-schedule',daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        for thread in (self.thread,self.worker,self.news.worker):
            if thread:thread.join(timeout=20)
        self.cve.close()


def kept_kev(home=None):
    """The kept library's KEV catalogue, or None when no library is kept: a read that creates, repairs and removes
    nothing, for a check that runs beside the HUD."""
    root = (Path.home() if home is None else Path(home))/'.local/share/megalodon/knowledge'
    if not (root/'manifest.json').exists():
        return None
    state = json.loads(_regular_owned_file(root/'manifest.json', maximum=32768))
    if not isinstance(state, dict) or state.get('schema') != SCHEMA or not state.get('active'):
        raise ValueError('Knowledge manifest needs review')
    library = KnowledgeLibrary.__new__(KnowledgeLibrary)
    library.root, library.state, library.verified = root, state, {}
    try:
        with library._db() as db:
            source = db.execute("SELECT data FROM sources WHERE id='kev'").fetchone()
            rows = db.execute("SELECT identifier, edition FROM documents WHERE source='kev' LIMIT ?",
                              (MAX_ENTRIES + 1,)).fetchall()
    except sqlite3.Error:
        raise ValueError('The kept reference library cannot be read') from None
    return checked_kev_index(state['active'], json.loads(source[0]) if source else None, rows)


def checked_kev_index(generation, metadata, rows):
    """Validate a complete single-edition KEV projection, including offline subsets."""
    if (not isinstance(metadata, dict) or type(metadata.get('entries')) is not int
            or not 1 <= len(rows) == metadata['entries'] <= MAX_ENTRIES):
        raise ValueError('Incomplete KEV source')
    edition = metadata.get('edition')
    coverage = metadata.get('coverage')
    retrieved = metadata.get('retrieved_at')
    if not isinstance(edition, str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,100}', edition):
        raise ValueError('Invalid KEV edition')
    if coverage != 'Supported published records':
        subset = re.fullmatch(
            r'Offline starter subset: ([0-9]{1,5}) of ([0-9]{1,5}) supported published records',
            coverage if isinstance(coverage, str) else '')
        if not subset or not len(rows) == int(subset[1]) <= int(subset[2]) <= MAX_ENTRIES:
            raise ValueError('Invalid KEV coverage')
    if not isinstance(retrieved, str) or not re.fullmatch(
            r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)', retrieved):
        raise ValueError('Invalid KEV retrieval time')
    datetime.fromisoformat(retrieved)  # Check calendar dates as well as the UTC spelling.
    identifiers = set()
    for code, row_edition in rows:
        if (row_edition != edition or not isinstance(code, str)
                or not KEV_CVE_ID.fullmatch(code) or code in identifiers):
            raise ValueError('Invalid or ambiguous KEV identity')
        identifiers.add(code)
    return dict(generation=generation, edition=edition, coverage=coverage,
                retrieved_at=retrieved, identifiers=sorted(identifiers))
