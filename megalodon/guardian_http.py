"""HTTP side of the guardian approval screen: one read and three closed answers, for the non-root local HUD only."""
from __future__ import annotations

import hmac
import json
import re


def read(handler, query):
    from .dashboard import _tool_management_user
    if query:
        handler._send_json({'error': 'unsupported query parameter'}, status=400)
    elif (handler.headers.get_all('X-Megalodon-Check', []) != ['1'] or handler.guardian_screen is None
            or not _tool_management_user()):
        handler._send_json({'error': 'guardian requests need the local HUD, not run as root'}, status=403)
    else:
        handler._send_json(handler.guardian_screen.snapshot())


def action(handler):
    from .ai_provider import _strict_pairs
    from .dashboard import _tool_management_user
    screen = handler.guardian_screen
    tokens = handler.headers.get_all('X-Megalodon-Guardian-Token', [])
    if (screen is None or not _tool_management_user() or len(tokens) != 1 or len(tokens[0]) != 32
            or not tokens[0].isascii() or not hmac.compare_digest(tokens[0], screen.token)
            or handler.headers.get_all('Origin', []) != [f'http://{handler.headers.get("Host")}']
            or handler.headers.get_all('Content-Type', []) != ['application/json']
            or handler.headers.get_all('Transfer-Encoding', []) or handler.headers.get_all('Content-Encoding', [])):
        handler._send_json({'error': 'same-origin local guardian answer required'}, status=403)
        return
    lengths = handler.headers.get_all('Content-Length', [])
    if len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,3}', lengths[0]) or not 2 <= int(lengths[0]) <= 256:
        handler._send_json({'error': 'invalid guardian request length'}, status=400)
        return
    try:
        handler.connection.settimeout(2)
        raw = handler.rfile.read(int(lengths[0]))
        if len(raw) != int(lengths[0]):
            raise ValueError('incomplete request')
        body = json.loads(raw.decode(), object_pairs_hook=_strict_pairs)
        screen.validate(body)
    except (ValueError, OSError, TypeError, RecursionError):
        handler._send_json({'error': 'unsupported guardian answer'}, status=400)
        return
    result = screen.action(body)
    handler._send_json(result, status=200 if result['accepted'] else 409)
