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
    row = dict(model='m', lessons=False, run=1, id='q', answer='x')
    with pytest.raises(KeyError):
        check.table([row], {})
    for bad in (dict(label='fine', right=False), dict(label='refused', right=True), dict(label='answered', right='yes')):
        with pytest.raises(ValueError, match='bad label'):
            check.table([row], {check.key(row): bad})
