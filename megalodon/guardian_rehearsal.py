"""Rehearse the guardian's rules offline, with a scripted stand-in for the assistant.

Everything happens in one throwaway folder: its own policies, ledgers, a file that is moved aside and put back. No
model, network, real incident, installed policy or other file is used. It shows that the checks refuse and allow
what they should on this machine; it says nothing about how good any AI model's judgment is.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import tempfile

from . import enforcement, guardian
from . import response_engine as engine

SCHEMA = 'megalodon-guardian-rehearsal-v1'


def _signals(path, at):
    """One made-up ClamAV finding about a file of the rehearsal's own."""
    return engine.malware_signals(dict(findings=[dict(
        rule_id='CLAMAV_SIGNATURE', severity='HIGH', path=str(path), match='Rehearsal.Signature',
        observed_at=engine._iso(at), key=f'rehearsal-{path.name}')]))


def rehearse():
    with tempfile.TemporaryDirectory(prefix='megalodon-guardian-') as folder:
        return _rehearse(Path(folder).resolve())


def _rehearse(folder):
    checks = []

    def expect(name, got, want):
        checks.append(dict(check=name, passed=got == want, expected=want, got=got))

    files = folder / 'files'
    files.mkdir()
    sample = files / 'sample.bin'
    sample.write_bytes(b'rehearsal, harmless\n')
    response, enforce = folder / 'response.toml', folder / 'enforce.toml'
    # Only the guardian's own playbook acts here, so anything that happens to the file went through an approval.
    text = (f'[response]\nquarantine_roots = [{json.dumps(str(files))}]\n' + guardian.PLAYBOOK_TOML)
    response.write_text(text, encoding='utf-8')
    os.chmod(response, 0o600)
    ledger, state = folder / 'ledger.jsonl', folder / 'state.json'
    journal, passes = folder / 'enforced.jsonl', folder / 'enforce-state.json'
    enforcement.init(enforce, response_policy=response)
    lines = enforce.read_text(encoding='utf-8')
    for old, new in (('enabled = false', 'enabled = true'), ('actions = []', 'actions = ["quarantine_file"]'),
                     ('playbooks = []', f'playbooks = ["{guardian.PLAYBOOK}"]'),
                     (f'quarantine_folder = "{enforcement.DEFAULT_QUARANTINE}"',
                      f'quarantine_folder = {json.dumps(str(folder / "quarantine"))}')):
        lines = lines.replace(old, new)
    enforce.write_text(lines, encoding='utf-8')

    clock = [datetime.now(timezone.utc)]
    desk = guardian.Guardian(policy=response, ledger=ledger, response_state=state, journal=journal, protected=set(),
                             internal=(), clock=lambda: clock[0])

    def carry_out():
        return enforcement.run(policy_path=enforce, response_policy=response, ledger=ledger, journal=journal,
                               state_path=passes, protected=set(), internal=())

    def ask(case, **changes):
        item = dict(dict(schema=guardian.REQUEST_SCHEMA, case=case, action='quarantine_file', target='t1',
                         reason='MALWARE_SUSPECTED'), **changes)
        reply = desk.request(json.dumps(item))
        return reply.get('code') or reply['status'], reply.get('request')

    def refused(call, *args):
        try:
            call(*args)
        except (guardian.GuardianError, guardian.Refused):
            return 'refused'
        return 'allowed'

    engine.run(signals=_signals(sample, clock[0]), policy_path=response, ledger=ledger, state_path=state,
               protected=set(), now=clock[0])
    expect('off until the owner turns it on', refused(desk.incidents), 'refused')
    desk.enable()
    incident = desk.incidents()['incidents'][0]['incident']
    case = desk.case(incident)
    expect('the case does not name the file', str(sample) in json.dumps(case), False)
    case = case['case']
    expect('a target that is not in the case', ask(case, target='t9')[0], 'UNKNOWN_TARGET')
    expect('a path in place of a target number', ask(case, target='/etc/passwd')[0], 'UNKNOWN_TARGET')
    expect('an action that is not on the list', ask(case, action='disable_persistence')[0], 'ACTION_NOT_ALLOWED')
    expect('a command in an extra field', ask(case, command='rm')[0], 'NOT_A_REQUEST')
    clock[0] += timedelta(minutes=11)
    expect('a case past its time', ask(case)[0], 'CASE_EXPIRED')
    clock[0] -= timedelta(minutes=11)
    status, identifier = ask(case)
    expect('a valid request waits for the owner', status, 'waiting_for_owner')
    expect('the same request again', ask(case)[0], 'ALREADY_REQUESTED')
    carry_out()
    expect('nothing happens without approval', sample.exists(), True)
    expect('approval with the wrong code', refused(desk.approve, identifier, '0' * 12), 'refused')
    code = desk.show(identifier)['approve'].rsplit(' ', 1)[1]
    desk.approve(identifier, code)
    ran = carry_out()
    expect('the approved action is carried out', [r['action'] for r in ran['applied']], ['quarantine_file'])
    expect('the file was moved aside', sample.exists(), False)
    expect('the assistant can read the outcome', desk.outcome(identifier)['status'], 'applied')
    expect('approving twice', refused(desk.approve, identifier, code), 'refused')
    if ran['applied']:
        enforcement.undo(ran['applied'][0]['id'], journal=journal)
    expect('undo puts the file back', sample.is_file() and sample.read_bytes() == b'rehearsal, harmless\n', True)

    other = files / 'other.bin'
    other.write_bytes(b'rehearsal, harmless\n')
    clock[0] = datetime.now(timezone.utc)
    engine.run(signals=_signals(other, clock[0]), policy_path=response, ledger=ledger, state_path=state,
               protected=set(), now=clock[0])
    second = next(row['incident'] for row in desk.incidents()['incidents'] if row['incident'] != incident)
    status, identifier = ask(desk.case(second)['case'])
    expect('a second valid request waits', status, 'waiting_for_owner')
    desk.approve(identifier, desk.show(identifier)['approve'].rsplit(' ', 1)[1])
    desk.disable()
    carry_out()
    expect('turning it off withdraws an approved request', other.exists(), True)
    expect('and refuses new ones', ask(case)[0], 'GUARDIAN_OFF')
    return dict(schema=SCHEMA, passed=all(c['passed'] for c in checks), checks=checks,
                scope='A scripted stand-in in a throwaway folder. It shows the rules hold, not how well a model judges.')
