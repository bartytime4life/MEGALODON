"""Whether each alert destination takes what it is sent, kept for `megalodon report`.

Turning alerts on says where they should go. It does not say they arrive: a webhook that was deleted, a changed
token or a closed port refuses every alert, and until now only the sending process's log said so. Each attempt's
outcome is kept here (mode 600): when the destination last took one, when it last refused one, and how many
attempts it refused in a row.

No alert text, address, URL or token is kept: a destination's name and kind, times, a count and an error class.
"Accepted" is the destination's own reply. It does not say anyone read the alert.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import tempfile

SCHEMA = 'megalodon-alert-delivery-v1'
DEFAULT_PATH = '~/.local/state/megalodon/alert-delivery.json'
MAX_BYTES, MAX_ENTRIES = 64 * 1024, 32
MAX_COUNT = 10 ** 9


def _now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def _time(value):
    if value is None:
        return True
    try:
        return type(value) is str and datetime.fromisoformat(value.replace('Z', '+00:00')).tzinfo is not None
    except ValueError:
        return False


def _entry(value):
    return (type(value) is dict and set(value) == {'kind', 'accepted', 'refused', 'refused_since', 'refusals', 'error'}
            and type(value['kind']) is str and all(_time(value[k]) for k in ('accepted', 'refused', 'refused_since'))
            and type(value['refusals']) is int and 0 <= value['refusals'] <= MAX_COUNT
            and (value['error'] is None or type(value['error']) is str))


def read(path=None):
    """{destination: its record}, {} when none was kept. ValueError or OSError when the file cannot be trusted."""
    try:
        fd = os.open(Path(path or DEFAULT_PATH).expanduser(),
                     os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    except FileNotFoundError:
        return {}
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (os.name == 'posix' and (info.st_uid != os.geteuid()
                                                                      or info.st_mode & 0o077)):
            raise ValueError('the alert delivery record must be a mode-600 file owned by you')
        data = stream.read(MAX_BYTES + 1)
    try:
        value = json.loads(data) if len(data) <= MAX_BYTES else None
    except (ValueError, RecursionError):
        value = None
    kept = value.get('destinations') if type(value) is dict and value.get('schema') == SCHEMA else None
    if type(kept) is not dict or not all(_entry(entry) for entry in kept.values()):
        raise ValueError('the alert delivery record is not in a form this version reads')
    return kept


def keep(name, kind, accepted, error=None, *, path=None):
    """Record one attempt. Several commands send alerts at once, so one writes at a time."""
    try:
        import fcntl
    except ImportError:         # Windows: the watches that send alerts are Linux-only
        return
    path = Path(path or DEFAULT_PATH).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = os.open(path.with_name(path.name + '.lock'),
                   os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        # Never waits for another writer: a record must not hold an alert up. The next attempt records itself.
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            entries = read(path)
        except ValueError:
            entries = {}        # what cannot be trusted is replaced by what was just seen
        entry, now = entries.pop(name, None), _now()
        if entry is None or entry['kind'] != kind:
            entry = dict(kind=kind, accepted=None, refused=None, refused_since=None, refusals=0, error=None)
        if accepted:
            entry.update(accepted=now, refused_since=None, refusals=0, error=None)
        else:
            entry.update(refused=now, refused_since=entry['refused_since'] or now,
                         refusals=min(MAX_COUNT, entry['refusals'] + 1), error=error)
        entries[name] = entry   # the latest last: the names used longest ago are the ones dropped
        entries = dict(list(entries.items())[-MAX_ENTRIES:])
        handle, temporary = tempfile.mkstemp(prefix='.alert-delivery-', dir=path.parent)
        try:
            with os.fdopen(handle, 'w') as stream:
                json.dump(dict(schema=SCHEMA, destinations=entries), stream)
            os.replace(temporary, path)
        except BaseException:
            os.unlink(temporary)
            raise
    finally:
        os.close(lock)
