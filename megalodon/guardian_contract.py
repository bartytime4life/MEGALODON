"""The fixed words of guardian requests, shared by the requests themselves, the HUD's view of them and its page.

Nothing is imported here: the page is assembled on every platform, and requests exist only on Linux.
"""
from __future__ import annotations

# The only actions a guardian may ask for. Each is undone with `megalodon enforce undo ID`.
ACTIONS = ('suspend_process', 'block_address', 'quarantine_file')
KINDS = {'suspend_process': 'process', 'block_address': 'address', 'quarantine_file': 'file'}
REASONS = ('ACTIVE_INTRUSION', 'MALWARE_SUSPECTED', 'RANSOMWARE_SUSPECTED', 'DATA_LEAVING', 'CREDENTIAL_THEFT',
           'OWNER_ASKED')
MAX_WAITING = 16

# The owner's screen in the HUD.
BOARD_SCHEMA = 'megalodon-guardian-board-v1'
MAX_RECENT = 8
MAX_TARGET = 1024
STATES = ('off', 'elsewhere', 'unavailable', 'ready')
SEVERITIES = ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')
OUTCOMES = ('expired', 'denied', 'withdrawn', 'approved', 'applied', 'failed', 'not_carried_out', 'ended',
            'outcome_unknown')
STOPS = ('TARGET_NOT_IN_INCIDENT', 'EVIDENCE_TOO_OLD', 'NEEDS_SECOND_SOURCE', 'GUARD_REFUSED', 'POLICY_CHANGED',
         'TOO_LONG_TO_SHOW')
# What the enforcement policy says about an action of this playbook, read beside each request.
CARRY = ('ready', 'not_scheduled', 'off', 'not_listed', 'policy_changed', 'not_set_up')
