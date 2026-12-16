"""Rehearse catalog transitions against the installed planner using disposable metadata."""
from contextlib import contextmanager
import json
import os

import pytest

from megalodon import evidence_storage as storage
from tools import megalodon_tester as tester
from tools import preview_rollup as preview

POLICY = storage.policy_value(dict(profile="lab", retention_days=7, cap_bytes=100*storage.GIB))
START = "2026-11-01T21:14:54.545016Z"
CUTOFF = storage.epoch(START) + 7*86400
SOURCE = dict(id="1"*32, category="packets", first_at=START, state="needs_review",
              compaction_state="complete", compacted_to="2"*32)
SUMMARY = dict(id="2"*32, category="packet_rollups", state="closed", first_at=START,
               source_segment=SOURCE["id"])


class Planner(storage.EvidenceStorage):
    def __init__(self, now, entries, used=0):
        self.clock = lambda: now
        self._catalog = {"entries": entries}
        self.used = used

    def _used(self):
        return self.used

    def _size(self, entry, *, missing=False):
        return 4096


@pytest.mark.parametrize("offset,eligible", [(-0.001, False), (0, True), (38*86400, True)])
def test_rehearse_restoration(offset, eligible):
    now = CUTOFF + offset
    receipt = preview.retention_preview(SOURCE, POLICY, now)
    assert receipt["expires_by_age_utc"] == "2026-11-08T21:14:54.545016Z"
    assert receipt["age_eligible_if_closed"] is eligible
    assert not receipt["restore_authorized"]
    assert Planner(now, [SOURCE])._candidates(POLICY) == []
    closed = dict(SOURCE, state="closed")
    with_summary = Planner(now, [closed, SUMMARY])
    assert with_summary._candidates(POLICY) == ([closed, SUMMARY] if eligible else [])
    assert Planner(now, [SOURCE, SUMMARY])._candidates(POLICY) == ([SUMMARY] if eligible else [])


def test_capacity_can_select_unexpired_detail():
    now = CUTOFF - 1
    receipt = preview.retention_preview(SOURCE, POLICY, now)
    assert not receipt["age_eligible_if_closed"] and not receipt["capacity_evaluated"]
    closed = dict(SOURCE, state="closed")
    plan = Planner(now, [closed, SUMMARY], POLICY["cap_bytes"])
    assert plan._candidates(POLICY, reserve=1) == [closed]


@pytest.mark.parametrize("policy", [None, dict(POLICY, retention_days=True), dict(POLICY, retention_days=31),
                                    dict(POLICY, recording_mode="unexpected")])
def test_unusable_policy_blocks(policy):
    with pytest.raises(ValueError):
        preview.retention_preview(SOURCE, policy, CUTOFF)


def test_same_snapshot_preserves_tester_interface(tmp_path, monkeypatch):
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(dict(version=1, entries=[], policy=POLICY)))

    @contextmanager
    def private_file(file, *, readable):
        assert file == path and readable
        with file.open("rb") as stream:
            yield None, os.dup(stream.fileno())

    monkeypatch.setattr(tester, "_private_file", private_file)
    assert tester._catalog_snapshot(tmp_path, None) == ([], POLICY)
    assert tester._catalog(tmp_path, None) == []
