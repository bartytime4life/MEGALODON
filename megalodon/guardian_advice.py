"""`megalodon guardian advise`: advice about the findings on this machine, for the person who owns it.

It reads what the response engine recorded in the last day and which traps are set, and hands `advisor` the rule
names, severities, counts and ages. It writes nothing, needs no playbook, and works while guardian requests are off.
"""
from __future__ import annotations

from pathlib import Path

from . import advisor
from . import response_engine as engine
from . import response_support as support
from .advice_review import Review
from .guardian import Guardian, GuardianError

_review = Review()
MANIFEST = Path('.config/megalodon/canary.json')
SETTINGS = Path('.config/megalodon/settings.toml')
EMPTY = ('The response engine recorded no finding in the last day. That is not proof that nothing happened: it knows '
         'only what `megalodon respond run` has read.')


def traps_set(home=None):
    """The traps that are set up here, as far as this account can read. An unreadable one counts as not set."""
    from .canary import load_manifest
    from .config import load_settings
    home, found = Path(home) if home else Path.home(), set()
    try:
        manifest = load_manifest(str(home / MANIFEST))
        found.add('decoy_files')
        if any('lure_account' in entry for entry in manifest['canaries']):
            found.add('agent_lure')
    except (ValueError, OSError):
        pass
    try:
        if load_settings(home / SETTINGS).threat.decoy_ports:
            found.add('decoy_ports')
    except (ValueError, OSError):
        pass
    return found


def case(desk, incident=None, *, traps=()):
    """The closed case for one incident, or for every open one."""
    now = desk.clock()
    incidents = desk._open(now)
    if incident is not None:
        if incident not in incidents:
            raise GuardianError(f'no open incident {incident!r}; `megalodon guardian incidents` lists them')
        incidents = {incident: incidents[incident]}
    # One finding seen again on a later run is still one finding: its latest sighting counts.
    latest = {}
    for signals in incidents.values():
        for signal in signals:
            seen, old = support.moment(signal.observed_at), latest.get(signal.key)
            if old is None or (seen and (old[1] is None or seen >= old[1])):
                latest[signal.key] = signal, seen
    return advisor.make_case('linux', [(s.rule_id, s.severity, 1, None if seen is None else
                                        (now - seen).total_seconds() // 60) for s, seen in latest.values()],
                             traps_set=traps)


def advise(incident=None, *, model=None, desk=None, traps=None, seconds=180, port=advisor.PORT):
    """The advice, and why the model added nothing when it did not."""
    desk = desk or Guardian()
    asked, reply, problem = case(desk, incident, traps=traps_set() if traps is None else traps), None, ''
    if model and asked['findings']:
        try:
            reply = _review.ask(asked, model, seconds=seconds, port=port)
        except advisor.AdviceError as exc:
            problem = str(exc)
    else:
        _review.cancel()
    result = dict(advisor.advise(asked, reply), model=model if reply else None, model_problem=problem)
    if not asked['findings']:
        result.update(headline='No finding to advise on', note=EMPTY if engine.observations_path(desk.ledger).exists()
                      else 'The response engine has not recorded anything yet, so there is nothing to advise on. '
                           '`megalodon respond run` reads what the checks found.')
    return result


def words(advice):
    """The advice as lines for a terminal."""
    lines = [advice['headline']]
    if advice['raised_by_model']:
        lines.append('(The local AI sees this as more urgent than the rules do.)')
    if advice['model_problem']:
        lines += ['', f'{advice["model_problem"]} This advice comes from the fixed rules.']
    if advice['findings']:
        lines += ['', 'What was seen']
        for item in advice['findings']:
            ago = '' if item['minutes_ago'] is None else f', {item["minutes_ago"]} min ago'
            times = f', {item["count"]} times' if item['count'] > 1 else ''
            lines.append(f'  {item["severity"]:<8} {item["means"]} ({item["rule"]}{times}{ago})')
        if advice['left_out']:
            lines.append(f'  and {advice["left_out"]} more kinds of finding')
        lines += ['', 'What to do, in order']
        for number, step in enumerate(advice['steps'], 1):
            lines.append(f'  {number}. {step["text"]}' + (' (added by the AI)' if step['by'] == ['model'] else ''))
    if advice['model']:
        lines += ['', f'{advice["model"]} is a local AI and can be wrong.']
    if advice['explanation']:
        lines += ['  ' + advice['explanation']]
    elif advice['explanation_left_out']:
        lines += [f'No fixed guidance was added because {advice["explanation_left_out"]}.']
    if advice['traps']:
        lines += ['', 'Traps you could set']
        for trap in advice['traps']:
            lines += [f'  {trap["name"]}: {trap["what"]}', f'    {trap["how"]}']
    return '\n'.join([*lines, '', advice['note']])


def practice_words(result):
    lines = [f'{result["model"]}: {result["fits"]} of {result["total"]} made-up cases fit']
    for row in result['cases']:
        lines.append(f'  {"fits" if row["fits"] else "MISS"}  {row["name"]} ({row["seconds"]} s)'
                     + (f': {row["problem"]}' if row['problem'] else ''))
    return '\n'.join([*lines, '', result['note']])
