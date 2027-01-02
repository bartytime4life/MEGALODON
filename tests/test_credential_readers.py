"""A trusted tool is trusted with its own login files only: curl may read ~/.netrc, not the AWS keys."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from megalodon import credential_watch as cw

CASES = json.loads((Path(__file__).parent / "fixtures/credential-reader-cases.json").read_text("utf-8"))["cases"]
WATCHED = cw.patterns(["/home/u"])


class Notes:
    def __init__(self):
        self.noted = []

    def add(self, pid, start, program, path, category, dropped, now, info=None):
        self.noted.append(path)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_each_made_up_open_has_its_label(case):
    notes = Notes()
    info = dict(path=case["program"], deleted=False, argv=case["argv"], start=1, cwd="/home/u")
    found = cw.Judge(own_pid=1, notes=notes).judge(9, info, case["path"], cw.classify(case["path"], WATCHED), 0)
    assert [f["rule_id"] for f in found] == (["CREDENTIAL_READ"] if case["label"] == "report" else []), case["why"]
    # What is reported is also told to the egress watch, which joins it with an upload.
    assert notes.noted == ([case["path"]] if case["label"] == "report" else [])
