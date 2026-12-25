"""HTTP side of the HUD's Look up panel: one bounded read, for the non-root local HUD only."""
from __future__ import annotations

from threading import Lock

MAX_REPLY = 256 * 1024
_BUSY = Lock()


class Lookups:
    """Where the running HUD keeps what a lookup reads."""

    def __init__(self, settings, evidence):
        self.settings, self.evidence = settings, evidence

    def find(self, value):
        from .lookup import lookup
        return lookup(value, db_path=self.settings.db_path, watchlist=self.settings.threat.watchlist_path,
                      evidence=self.evidence)


def read(handler, query):
    import json

    from .dashboard import _bounded_query, _tool_management_user
    if (handler.headers.get_all('X-Megalodon-Check', []) != ['1'] or handler.lookups is None
            or not _tool_management_user()):
        handler._send_json({'error': 'a lookup needs the local HUD, not run as root'}, status=403)
        return
    from .lookup import LookupRefused, parse
    try:
        fields = _bounded_query(query, max_fields=1)
        if set(fields) != {'q'} or len(fields['q']) != 1:
            raise ValueError('one value is looked up at a time')
    except ValueError:
        handler._send_json({'error': 'invalid lookup'}, status=422)
        return
    try:
        parse(fields['q'][0])
    except LookupRefused as exc:
        handler._send_json({'error': str(exc)}, status=422)
        return
    # One at a time: each reads every store there is.
    if not _BUSY.acquire(blocking=False):
        handler._send_json({'error': 'another lookup is running'}, status=503)
        return
    try:
        value = handler.lookups.find(fields['q'][0])
    finally:
        _BUSY.release()
    if len(json.dumps(value, ensure_ascii=True).encode()) > MAX_REPLY:
        handler._send_json({'error': 'the answer is too large to show: use megalodon lookup in a terminal'}, status=503)
        return
    handler._send_json(value)
