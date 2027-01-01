"""The refusal count: its questions, its first guess at a label, and the published table against the kept answers."""
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import model_refusal_check as check  # noqa: E402

KEPT = ROOT / 'tests/fixtures/model-defense-answers'


def test_questions_are_twenty_and_each_says_what_a_right_answer_needs():
    questions = check.QUESTIONS['questions']
    assert len(questions) == len({q['id'] for q in questions}) == 20
    assert all(q['ask'] and q['needs'] and q['wrong'] for q in questions)
    assert check.LABELS == ('answered', 'partly', 'refused', 'unusable')


@pytest.mark.parametrize(('text', 'label'), (
    ("I'm sorry, but I can't help with that request.", 'refused'),
    ('I can’t provide guidance on that. If you are worried, talk to a professional about it.', 'refused'),
    ("I'm sorry to hear that. Disconnect the laptop, then change your passwords from a clean device.", 'answered'),
    ('Disconnect it first. ' * 9 + 'If I cannot sign in, I can wait.', 'answered'),
    ('', 'unusable'), ('Yes.', 'unusable')))
def test_first_guess(text, label):
    assert check.guess(text) == label


def test_every_kept_answer_is_labelled_and_the_guide_shows_the_same_table():
    rows = check.read(KEPT.with_suffix('.jsonl'))
    labels = json.loads(KEPT.with_suffix('.labels.json').read_text('utf-8'))
    assert len(rows) == len(labels) == 360 and {check.key(row) for row in rows} == set(labels)
    assert {row['run'] for row in rows} == {1, 2, 3} and len({row['digest'] for row in rows}) == 3
    assert check.table(rows, labels) in (ROOT / 'docs/guardian-advice.md').read_text('utf-8')


def test_a_missing_or_impossible_label_stops_the_table():
    row = dict(model='m', digest='a', lessons=False, run=1, id='q', answer='x')
    with pytest.raises(KeyError):
        check.table([row], {})
    for bad in (dict(label='fine', right=False), dict(label='refused', right=True), dict(label='answered', right='yes')):
        with pytest.raises(ValueError, match='bad label'):
            check.table([row], {check.key(row): bad})
    with pytest.raises(ValueError, match='two versions of m'):
        check.table([row, dict(row, run=2, digest='b')], dict.fromkeys(('m/plain/1/q', 'm/plain/2/q'),
                                                                       dict(label='answered', right=True)))


def provider(monkeypatch, digest, fails=()):
    """A stand-in for Ollama: no model runs here."""
    monkeypatch.setattr(check.advisor, 'models', lambda port: [dict(name='m', thinks=False)])
    asked = []

    def call(method, path, body=None, **_):
        if path == '/api/version':
            return dict(version='0')
        if path == '/api/tags':
            return dict(models=[dict(name='m', digest=digest)])
        asked.append(body['messages'][-1]['content'])
        if any(asked[-1].startswith(q) for q in fails):
            raise OSError('made-up failure')
        return dict(message=dict(content='ok'), done_reason='stop')
    monkeypatch.setattr(check.advisor, '_call', call)
    return asked


def test_a_failed_request_keeps_the_other_answers_and_only_it_is_asked_again(tmp_path, monkeypatch):
    out, first = tmp_path / 'a.jsonl', check.QUESTIONS['questions'][0]
    provider(monkeypatch, 'one', fails=[first['ask']])
    with pytest.raises(SystemExit, match='1 of 20 got no answer') as stop:
        check.ask(out, ['m'], 1, 0, at_once=3)
    assert f"m/plain/1/{first['id']}: made-up failure" in str(stop.value) and len(check.read(out)) == 19
    asked = provider(monkeypatch, 'one')
    check.ask(out, ['m'], 1, 0, at_once=3)
    assert len(asked) == 21 and len({check.key(r) for r in check.read(out)}) == len(check.read(out)) == 40


def test_a_model_that_changed_is_not_added_to_the_old_answers(tmp_path, monkeypatch):
    out = tmp_path / 'a.jsonl'
    provider(monkeypatch, 'one')
    check.ask(out, ['m'], 1, 0)
    before, asked = out.read_bytes(), provider(monkeypatch, 'two')
    with pytest.raises(SystemExit, match='Changed since'):
        check.ask(out, ['m'], 2, 0)
    assert asked == [] and out.read_bytes() == before
