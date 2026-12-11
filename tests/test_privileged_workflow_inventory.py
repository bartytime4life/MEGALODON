from __future__ import annotations

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"

# Advisory-derived regression boundary, not a vulnerability claim about MEGALODON:
# https://securitylab.github.com/advisories/GHSL-2026-229_ipdxco_unified-github-workflows/
# https://securitylab.github.com/advisories/GHSL-2026-207_kptdev_kpt_repository/
# These events can deliver contributor-controlled data to base-repository code.
# A new consumer needs an explicit trust-boundary review and its own contract before
# it is added here. The owner lifecycle gate, the last reviewed consumer, was retired
# on December 11, 2026; none remain.
PRIVILEGED_EVENTS = frozenset({'pull_request_target', 'issue_comment', 'workflow_run'})
REVIEWED_ENTRY_POINTS: dict[str, frozenset[str]] = {}


def assert_reviewed_entry_points(directory: Path) -> None:
    observed = {}
    for path in sorted(directory.iterdir()):
        if path.suffix not in {'.yml', '.yaml'}:
            continue
        workflow = yaml.load(path.read_text(encoding='utf-8'), Loader=yaml.BaseLoader)
        assert isinstance(workflow, dict), f'{path.name}: invalid workflow'
        events = workflow.get('on')
        assert isinstance(events, (str, list, dict)), f'{path.name}: invalid triggers'
        names = {events} if isinstance(events, str) else set(events)
        privileged = names & PRIVILEGED_EVENTS
        if privileged:
            observed[path.name] = frozenset(privileged)
    assert observed == REVIEWED_ENTRY_POINTS, (
        'Privileged workflow entry points changed; review the data-to-code boundary '
        f'and add a dedicated contract before updating this inventory: {observed}'
    )


def test_all_privileged_workflow_entry_points_are_reviewed() -> None:
    # Enumerating both extensions prevents a new workflow from silently escaping review.
    assert_reviewed_entry_points(WORKFLOWS)


@pytest.mark.parametrize('event', sorted(PRIVILEGED_EVENTS))
@pytest.mark.parametrize('form', ['scalar', 'list', 'mapping'])
@pytest.mark.parametrize('extension', ['yml', 'yaml'])
def test_new_privileged_workflow_is_rejected(tmp_path, event, form, extension) -> None:
    (tmp_path / 'ci.yml').write_text((WORKFLOWS / 'ci.yml').read_text(encoding='utf-8'), encoding='utf-8')
    assert_reviewed_entry_points(tmp_path)
    trigger = {'scalar': event, 'list': f'[{event}]', 'mapping': f'\n  {event}: {{}}'}[form]
    (tmp_path / f'unreviewed.{extension}').write_text(
        f'on: {trigger}\njobs: {{}}\n', encoding='utf-8')
    with pytest.raises(AssertionError, match='Privileged workflow entry points changed'):
        assert_reviewed_entry_points(tmp_path)


def test_existing_workflow_cannot_add_privileged_trigger(tmp_path) -> None:
    text = (WORKFLOWS / 'ci.yml').read_text(encoding='utf-8')
    assert text.count('\non:\n') == 1
    (tmp_path / 'ci.yml').write_text(text.replace('\non:\n', '\non:\n  workflow_run: {}\n', 1), encoding='utf-8')
    with pytest.raises(AssertionError, match='Privileged workflow entry points changed'):
        assert_reviewed_entry_points(tmp_path)
