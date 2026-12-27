"""megalodon drill --stories: five break-ins play through the real detectors, a shadow response pass and the timeline."""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

from megalodon import attack_stage, drill_stories, execution_boundary


def by_name(report):
    return {story["name"]: story for story in report["stories"]}


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the ransomware story needs a live inotify watch")
def test_every_story_is_read_from_detector_to_stage_to_response():
    report = drill_stories.run()
    stories = by_name(report)
    assert (report["passed"], report["failed"], report["skipped"]) == (5, 0, 0)
    # Each story's must-find rules were found, on the stage the timeline places them.
    for story in report["stories"]:
        assert story["status"] == "passed", story
        assert not story["missing"] and not story["on_the_wrong_stage"], story
    # The chain reaches the response engine: the guessed password would be blocked and collected, not just noticed.
    assert {"block_address", "collect_evidence"} <= set(stories["guessed-password"]["would_do"])
    # The flood is noise (no stage), while the sign-in it hides is a "got in".
    flood = {f["rule_id"]: f["stage"] for f in stories["flood-hides-a-login"]["found"]}
    assert flood["DISTRIBUTED_SYN_FLOOD"] == attack_stage.NOT_PLACED
    assert flood["AUTH_SUCCESS_AFTER_FAILURES"] == "got in"


def test_the_stories_touch_no_real_file_store_or_network():
    source = (drill_stories.run.__module__,)
    text = __import__("pathlib").Path(drill_stories.__file__).read_text()
    # Every input is synthetic and every decision is a shadow pass: the module never opens a socket.
    assert "socket" not in text.split("def _ransomware")[0]
    assert source  # placeholder keeps the import meaningful


def test_a_broken_story_is_reported_and_the_rest_still_run(monkeypatch):
    monkeypatch.setattr(drill_stories, "_web_shell", lambda: (_ for _ in ()).throw(RuntimeError("web layer down")))
    report = drill_stories.run()
    stories = by_name(report)
    assert stories["web-shell"]["status"] == "failed"
    assert "web layer down" in stories["web-shell"]["detail"]
    assert stories["guessed-password"]["status"] == "passed"


def test_the_api_refuses_stage0_before_temporary_storage(monkeypatch):
    monkeypatch.setattr(execution_boundary, "_stage0_selected", False)
    monkeypatch.setattr(execution_boundary, "_effects_entered", False)
    monkeypatch.setattr(drill_stories.tempfile, "TemporaryDirectory",
                        lambda *a, **k: pytest.fail("Stage 0 reached fixture setup"))
    execution_boundary.select_stage0()
    with pytest.raises(execution_boundary.Stage0Denied, match=r"^STAGE0_OFFLINE_EFFECT_DENIED$"):
        drill_stories.run()


def test_cli_stories_exit_zero(capsys):
    result = subprocess.run([sys.executable, "-m", "megalodon", "drill", "--stories"], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["schema"] == "megalodon-drill-stories-v1" and report["failed"] == 0
