"""What to do when someone may have broken in, in order: the same six steps the guide and an incident show.

Words and commands only: nothing here runs, removes, blocks or changes anything. docs/after-a-break-in.md says more.
"""
from __future__ import annotations

import shlex

GUIDE = 'docs/after-a-break-in.md'
HEADING = 'If you think someone broke in'


def steps(incident='INCIDENT', ledger=None):
    """[(what to do, [commands])] in order. `ledger` is given where root would look for the incident elsewhere."""
    where = f' --ledger {shlex.quote(str(ledger))}' if ledger else ''
    return [
        ('Save the evidence, and keep its manifest_sha256 on another device. If damage is still being done, do step 2 '
         'first.', ['sudo megalodon evidence collect']),
        ('Cut this computer off from the network: pull the cable or turn off Wi-Fi. Blocking one address is not enough. '
         'For a rented server, use the provider\'s own console.', []),
        ('Look for every way back in before removing any.',
         ['sudo megalodon webroot check', 'sudo megalodon persistence scan', 'sudo megalodon persistence check',
          'sudo megalodon access check', 'sudo megalodon keys check', 'sudo megalodon timeline names']),
        ('Remove them together, then close the hole they came through. If someone had full control, reinstall instead.',
         []),
        ('Replace the secrets it could read, from a clean computer.',
         [f'sudo megalodon secrets reach --incident {shlex.quote(str(incident))}{where}']),
        ('Watch for a return for 30 days.', ['megalodon timeline list --hours 720']),
    ]


def add(result, *, ledger=None):
    """Give a `timeline show` of one serious incident its steps."""
    if result.get('incident') and any(r.get('severity') in ('HIGH', 'CRITICAL') for r in result['incidents']):
        result['steps'] = [dict(text=what, commands=commands) for what, commands in steps(result['incident'], ledger)]
    return result


def lines(result):
    """The steps as plain lines; nothing where there are none."""
    found = result.get('steps')
    if not found:
        return []
    out = ['', f'{HEADING} ({GUIDE}):']
    for number, step in enumerate(found, 1):
        out.append(f"  {number}. {step['text']}")
        out += [f'       {command}' for command in step['commands']]
    return [*out, '  This incident alone does not prove that someone did.']
