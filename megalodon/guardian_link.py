"""The HUD's side of root's approval screen: one question, one answer, over a socket that only root can serve.

`megalodon.guardian_root` is the other side. Nothing here can approve anything by itself: root checks the owner's
passphrase, the request and its code again.
"""
from __future__ import annotations

import json
import os
import socket
import stat
import struct
import time

from .guardian_contract import BOARD_SCHEMA, MAX_RECENT, MAX_WAITING, STATES

SOCKET = '/run/megalodon-guardian-screen.sock'
CALL_SCHEMA = 'megalodon-guardian-screen-v1'
MAX_REPLY = 1 << 20
SECONDS = 10
BOARD = {'schema', 'state', 'waiting', 'recent', 'command', 'problem', 'passphrase'}


def peer(connection):
    """The account at the other end of a Unix socket, as the kernel recorded it."""
    return struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


def installed(path=SOCKET):
    """Whether root offers its requests to a screen here: a socket root made, in a folder only root can change."""
    try:
        return stat.S_ISSOCK(os.lstat(path).st_mode)
    except OSError:
        return False


def ask(body, path=SOCKET, *, seconds=SECONDS, server=0):
    """Root's board after `body`, one of the screen's own answers or {'action': 'read'}. OSError or ValueError if
    there is none, which never says whether an answer was carried out."""
    deadline = time.monotonic() + seconds
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(seconds)
        connection.connect(str(path))
        if peer(connection) != server:
            raise ValueError('the approval socket is not served by root')
        connection.sendall(json.dumps(dict(body, schema=CALL_SCHEMA)).encode() + b'\n')
        data = bytearray()
        while True:
            connection.settimeout(max(0.01, deadline - time.monotonic()))
            chunk = connection.recv(1 << 16)
            if not chunk:
                break
            data += chunk
            if len(data) > MAX_REPLY or time.monotonic() > deadline:
                raise ValueError('root\'s answer was too long or too slow')
    try:
        board = json.loads(data.decode())
    except (ValueError, RecursionError):
        raise ValueError('root gave no readable answer; see journalctl -u "megalodon-guardian-screen@*"') from None
    if type(board) is not dict or set(board) - {'accepted', 'said'} != BOARD or board['schema'] != BOARD_SCHEMA \
            or board['state'] not in STATES or type(board['waiting']) is not list or type(board['recent']) is not list \
            or len(board['waiting']) > MAX_WAITING or len(board['recent']) > MAX_RECENT \
            or ('accepted' in board) != ('said' in board) or ('accepted' in board) != (body['action'] != 'read'):
        raise ValueError('root gave an answer this screen does not know; update both to the same version')
    return board
