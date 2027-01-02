"""The steps after a break-in: every command is a real one, in one order, in the guide and beside an incident."""
from __future__ import annotations

from pathlib import Path
import shlex

from megalodon import break_in_steps as steps
from megalodon import drill_stories
from megalodon import timeline
from megalodon.cli import build_parser

ROOT = Path(__file__).parents[1]


def incident(severity="HIGH"):
    row = dict(incident="abc123", severity=severity, first="x", last="x", sources=[], entities={}, findings=1,
               actions_applied=0)
    return steps.add(dict(action="show", incident="abc123", incidents=[row], events=[]))


def test_every_command_is_one_the_program_takes():
    commands = [c for _, listed in steps.steps("abc123", "/home/a b/l.jsonl") for c in listed]
    assert len(commands) == 9
    for command in commands:
        words = shlex.split(command.removeprefix("sudo "))
        assert words[0] == "megalodon" and build_parser().parse_args(words[1:])


def test_a_serious_incident_shows_them_and_another_does_not():
    shown = timeline.text(incident())
    assert shown.index("Save the evidence") < shown.index("Cut this computer off") < shown.index("every way back in") \
        < shown.index("Remove them together") < shown.index("Replace the secrets") < shown.index("Watch for a return")
    assert "secrets reach --incident abc123" in shown and "does not prove" in shown
    assert "Save the evidence" in timeline.page(incident("CRITICAL"))
    assert "Save the evidence" not in timeline.text(incident("MEDIUM"))


def test_the_guide_gives_the_same_commands_in_the_same_order():
    guide, at = (ROOT / steps.GUIDE).read_text("utf-8"), 0
    for _, commands in steps.steps():
        for command in commands:
            at = guide.index(command.replace("INCIDENT", "3f9a1c"), at)


def test_the_rehearsal_fails_when_the_link_is_lost(monkeypatch):
    from megalodon import incident_returns
    monkeypatch.setattr(incident_returns, "links", lambda events, **_: {})
    story = next(s for s in drill_stories.run()["stories"] if s["name"] == "thrown-out-and-back")
    assert story["status"] == "failed"
    assert [c["ok"] for c in story["checks"]] == [False, False, True]
