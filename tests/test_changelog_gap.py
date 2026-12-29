"""The changelog report uses a made-up history, so a shallow CI clone cannot decide the result."""
import os
from pathlib import Path
import re
import subprocess

import pytest

from tools import changelog_gap

ROOT = Path(__file__).resolve().parents[1]


def git(root, *words):
    environment = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
                   **{f"GIT_{who}_{what}": value for who in ("AUTHOR", "COMMITTER")
                      for what, value in (("NAME", "Example"), ("EMAIL", "example@example.invalid"),
                                          ("DATE", "2026-12-01T12:00:00+00:00"))}}
    return subprocess.run(("git", "-C", str(root), *words), check=True, capture_output=True,
                          text=True, env=environment).stdout.strip()


def commit(root, subject):
    git(root, "commit", "-q", "--allow-empty", "-m", subject)
    return git(root, "rev-parse", "HEAD")


def stated(sha):
    return f"# Changelog\n\nCovers `main` through commit `{sha}`.\n"


@pytest.fixture
def history(tmp_path):
    root = tmp_path / "made-up"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    commit(root, "First (#1)")
    cutoff = commit(root, "Second (#2)")
    git(root, "switch", "-q", "-c", "side")
    commit(root, "Work inside a pull request")
    git(root, "switch", "-q", "main")
    commit(root, "Third (#3)")
    git(root, "merge", "-q", "--no-ff", "-m", "Merge the side branch (#4)", "side")
    return root, cutoff


def test_newer_merges_are_listed_without_the_commits_inside_them(history):
    root, cutoff = history
    found = changelog_gap.report(root, stated(cutoff), "main")
    assert found["status"] == "BEHIND"
    assert [item["subject"] for item in found["missing"]] == ["Merge the side branch (#4)", "Third (#3)"]


def test_a_changelog_at_the_tip_is_up_to_date(history):
    root, _ = history
    found = changelog_gap.report(root, stated(git(root, "rev-parse", "main")), "main")
    assert found["status"] == "UP_TO_DATE" and found["missing"] == []


def test_a_shallow_copy_cannot_tell(history, tmp_path):
    root, cutoff = history
    shallow = tmp_path / "shallow"
    git(tmp_path, "clone", "-q", "--depth", "1", root.as_uri(), str(shallow))
    found = changelog_gap.report(shallow, stated(cutoff), "main")
    assert found["status"] == "UNKNOWN" and "unshallow" in found["reason"] and "missing" not in found


def test_a_cutoff_from_another_branch_cannot_tell(history):
    root, _ = history
    git(root, "switch", "-q", "-c", "other", "side")
    elsewhere = commit(root, "Never merged")
    assert changelog_gap.report(root, stated(elsewhere), "main")["status"] == "UNKNOWN"


@pytest.mark.parametrize("text", ["# Changelog\n", stated("a" * 40) + stated("b" * 40), stated("abc1234")])
def test_a_missing_doubled_or_short_cutoff_cannot_tell(history, text):
    assert changelog_gap.report(history[0], text, "main")["status"] == "UNKNOWN"


def test_a_missing_branch_or_folder_without_history_cannot_tell(history, tmp_path):
    root, cutoff = history
    assert changelog_gap.report(root, stated(cutoff), "no-such-branch")["status"] == "UNKNOWN"
    assert changelog_gap.report(tmp_path, stated(cutoff), "main")["status"] == "UNKNOWN"


def test_the_real_changelog_states_one_cutoff_and_defines_every_link():
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert len(changelog_gap.CUTOFF.findall(text)) == 1
    used = set(re.findall(r"\[#(\d+)\](?!:)", text))
    defined = dict(re.findall(r"^\[#(\d+)\]: \S+/pull/(\d+)$", text, re.MULTILINE))
    assert used == set(defined) and all(number == link for number, link in defined.items())
    entries = [line for line in text.splitlines() if line.startswith("- **") and "](" in line and "[#" in line]
    assert len(entries) > 60
    assert all(re.search(r"\[#\d+\]", line) and re.search(r"\]\((?!http)[^)]+\)", line) for line in entries)
