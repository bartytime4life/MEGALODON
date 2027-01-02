"""The logins of AI tools, password managers and other apps: each app is silent with its own file, a thief is not."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from megalodon import credential_watch as cw

CASES = json.loads((Path(__file__).parent / "fixtures/credential-new-file-cases.json").read_text("utf-8"))["cases"]
WATCHED = cw.patterns(["/home/u"])
PATHS = sorted({c["path"] for c in CASES})


class Notes:
    def __init__(self):
        self.noted = []

    def add(self, pid, start, program, path, category, dropped, now, info=None):
        self.noted.append(path)


def judge(path, program, argv, *, watch=None, flatpak=None, deleted=False):
    info = dict(path=program, deleted=deleted, argv=argv, start=1, cwd="/home/u", **({"flatpak": flatpak} if flatpak else {}))
    category = cw.classify(path, WATCHED)
    assert category, f"{path} is not watched"
    return (watch or cw.Judge(own_pid=1)).judge(9, info, path, category, 0)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_each_made_up_open_has_its_label(case):
    notes = Notes()
    found = judge(case["path"], case["program"], case["argv"], flatpak=case.get("flatpak"),
                  deleted=case.get("deleted", False),
                  watch=cw.Judge(own_pid=1, notes=notes))
    assert bool(found) == (case["label"] == "report"), case["why"]
    # A silent open is not noted either, or an AI tool calling its own service would be "read, then sent" all day.
    assert notes.noted == ([case["path"]] if found else [])


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("program", ["/home/u/.cache/x/updater", "/usr/bin/curl", "/usr/bin/cat", "/usr/bin/tar"])
def test_a_made_up_thief_is_reported_for_every_new_file(path, program):
    assert [f["rule_id"] for f in judge(path, program, [program, path])] == ["CREDENTIAL_READ"]


@pytest.mark.parametrize("folder", ["/home/u/.claude/", "/home/u/.codex/", "/home/u/.gemini/", "/home/u/.copilot/",
                                    "/home/u/.config/Bitwarden", "/home/u/.password-store/", "/home/u/.config/Slack/",
                                    "/home/u/.config/Signal/", "/home/u/.config/containers/", "/etc/"])
def test_a_backup_of_one_folder_is_not_a_sweep(folder):
    paths = [p for p in PATHS if p.startswith(folder)] + (["/etc/shadow"] if folder == "/etc/" else [])
    watch = cw.Judge(own_pid=1)
    found = [f["rule_id"] for p in paths for f in judge(p, "/usr/bin/tar", ["tar", "-c", folder], watch=watch)]
    assert paths and set(found) == {"CREDENTIAL_READ"}


@pytest.mark.parametrize("path", ["/home/u/project/.env", "/home/u/.env", "/home/u/.cache/huggingface/token",
                                  "/home/u/.claude/settings.json", "/home/u/.codex/config.toml",
                                  "/etc/netplan/01-network-manager-all.yaml", "/mnt/disk/old.kdbx",
                                  "/home/u/Sync/team.kdbx", "/home/u/Documents/old/me.kdbx"])
def test_files_that_are_not_watched_on_purpose(path):
    assert cw.classify(path, WATCHED) is None
