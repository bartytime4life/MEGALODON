"""The owner's approval screen for guardian requests, bounded for the HUD.

`megalodon.guardian` decides what a request is, whether it can still be approved, and what approval does. This module
puts its board into a fixed shape and passes on the owner's three answers: approve one exact request with the code that
was shown beside it, deny one, or turn requests off. It cannot turn requests on, ask for anything, choose a target or
carry anything out.

Where root runs the checks, root keeps the requests. If the owner turned that on (`megalodon guardian screen on`), this
passes each question to root's side (`megalodon.guardian_root`), which checks the owner's passphrase and everything else.

A target or a finding's text may have been written by an attacker. Characters that do not print, such as ones that
reverse the direction of a line, are spelled out, and a target too long to show whole cannot be approved here.
"""
from __future__ import annotations

import re
import secrets

from .guardian_contract import (ACTIONS, BOARD_SCHEMA, KINDS, MAX_RECENT, MAX_TARGET, MAX_WAITING)

_REQUEST = re.compile(r'req-[0-9a-f]{16}')
_CODE = re.compile(r'[0-9a-f]{12}')
_PASSPHRASE = re.compile(r'[ -~]{8,64}')
_UNDO = re.compile(r'[A-Za-z0-9_.:-]{1,80}')


def spelled(text):
    """`text` on one line with every character that does not print, or could reorder the line, as its code."""
    return ''.join(c if c.isprintable() else f'\\u{{{ord(c):x}}}' for c in text)


def _short(text, limit):
    text = spelled(text)
    return text if len(text) <= limit else text[:limit - 1] + '…'


def _own_jobs():
    """(the scheduled jobs of this account, root's `megalodon` command when only root runs the checks here)."""
    from . import security_report
    root = security_report._root_schedule(False)
    if root:
        return set(), root['command'].removesuffix(' report')
    return {name for name, _ in security_report._marked_units(False)}, None


def _root_side(body):
    """Root's board after `body`, or None where root offers none to this account."""
    from . import guardian_link
    return guardian_link.ask(body) if guardian_link.installed() else None


class GuardianScreen:
    """What the HUD may read and answer. `token` is this launch's and comes only with the board.

    `root` asks root's side when there is one, and gives None when there is not."""

    def __init__(self, desk=None, *, policy=None, jobs=_own_jobs, root=_root_side, command='megalodon guardian'):
        if desk is None:
            from .guardian import Guardian          # Linux only; this module is imported everywhere
            desk = Guardian()
        self.desk = desk
        self.token = secrets.token_hex(16)
        self._policy, self._jobs, self._root, self._command = policy, jobs, root, command

    def _enforcement(self, digest, scheduled):
        """What would become of each approved action, in one word."""
        from . import enforcement, guardian
        path = self._policy or enforcement.DEFAULT_POLICY
        try:
            rules = enforcement.load_policy(path)
        except (OSError, ValueError):
            return dict.fromkeys(ACTIONS, 'not_set_up')
        if not rules['enabled']:
            return dict.fromkeys(ACTIONS, 'off')
        if rules['digest'] != digest:
            return dict.fromkeys(ACTIONS, 'policy_changed')
        listed = guardian.PLAYBOOK in rules['playbooks']
        return {action: 'not_listed' if not listed or action not in rules['actions']
                else 'ready' if scheduled else 'not_scheduled' for action in ACTIONS}

    @staticmethod
    def _request(item):
        target = spelled(item['target'])
        return dict(request=item['request'], action=item['action'], kind=KINDS[item['action']],
                    target=target if len(target) <= MAX_TARGET else target[:MAX_TARGET - 1] + '…',
                    spelled_out=target != item['target'], minutes=item['minutes'], reason=item['reason'],
                    asked_at=item['asked_at'])

    def _waiting(self, item, carry):
        finding, stops = item['finding'], item['stops']
        if stops is None and len(spelled(item['target'])) > MAX_TARGET:
            stops = 'TOO_LONG_TO_SHOW'
        return dict(self._request(item), incident=item['incident'], expires_at=item['expires_at'], stops=stops,
                    code=None if stops else item['code'], carry=carry[item['action']],
                    finding=finding and dict(rule_id=_short(finding['rule_id'], 80) or 'FINDING',
                                             severity=finding['severity'], source=_short(finding['source'], 40) or 'other',
                                             summary=_short(finding['summary'], 400),
                                             last_seen=self.desk._time(finding['last_seen'])))

    def snapshot(self):
        view = dict(schema=BOARD_SCHEMA, state='off', token=self.token, waiting=[], recent=[], command=self._command,
                    problem=None, passphrase=False)
        try:
            asked = self._root and self._root(dict(action='read'))
            if asked:
                return dict(asked, token=self.token)
            jobs, root = self._jobs()
            board = self.desk.board(MAX_RECENT)
            if not board['enabled']:
                return dict(view, state='elsewhere', command=_short(f'{root} guardian', 400)) if root else view
            carry = self._enforcement(board['policy_sha256'], 'enforce' in jobs)
            return dict(view, state='ready',
                        waiting=[self._waiting(item, carry) for item in board['waiting'][:MAX_WAITING]],
                        recent=[dict(self._request(item), status=item['status'],
                                     undo=item['undo'] if isinstance(item['undo'], str) and _UNDO.fullmatch(item['undo'])
                                     else None) for item in board['recent']])
        except (OSError, ValueError) as exc:
            return dict(view, state='unavailable', problem=_short(str(exc), 400) or 'the requests could not be read')

    @staticmethod
    def validate(body):
        """One of three exact shapes, or ValueError. Approving through root's side also carries the passphrase."""
        action = body.get('action') if type(body) is dict else None
        fields = dict(approve={'action', 'request', 'code'}, deny={'action', 'request'},
                      disable={'action'}).get(action if type(action) is str else None)
        if fields and action == 'approve' and 'passphrase' in body:
            fields.add('passphrase')
        if fields is None or set(body) != fields or any(type(value) is not str for value in body.values()) \
                or ('request' in fields and not _REQUEST.fullmatch(body['request'])) \
                or ('code' in fields and not _CODE.fullmatch(body['code'])) \
                or ('passphrase' in fields and not _PASSPHRASE.fullmatch(body['passphrase'])):
            raise ValueError('unsupported guardian action')

    def action(self, body):
        """Carry the owner's answer to the guardian: (whether it was accepted, one line, the board as it is now)."""
        self.validate(body)
        try:
            asked = self._root and self._root(body)
        except (OSError, ValueError):
            return dict(self.snapshot(), accepted=False, said='Root gave no answer, so this may or may not have been '
                                                             'recorded. Check the list before you answer again.')
        if asked:
            return dict(asked, token=self.token)
        try:
            if 'passphrase' in body:
                raise ValueError('Root\'s screen was closed meanwhile, so nothing was approved.')
            if body['action'] == 'approve':
                self.desk.approve(body['request'], body['code'], via='hud')
                said = 'Approved and handed to enforcement.'
            elif body['action'] == 'deny':
                self.desk.deny(body['request'], via='hud')
                said = 'Denied. The same request is refused for a day.'
            else:
                self.desk.disable(via='hud')
                said = _short('Requests are off. Approved ones not yet carried out are withdrawn. To allow them again, run '
                              f'{self._command} enable in a terminal.', 400)
            accepted = True
        except (OSError, ValueError) as exc:
            accepted, said = False, _short(str(exc), 400) or 'That could not be done.'
        return dict(self.snapshot(), accepted=accepted, said=said)
