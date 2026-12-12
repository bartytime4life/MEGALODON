"""Enforcement records written while the clock ran years ahead, read once the clock is set right.

A machine can start with its clock years ahead and be set right later. Each record keeps the time it was written by
that clock: a pause, a block or an action counted then must not hold for years after it.
"""
from __future__ import annotations

from datetime import timedelta
import os
from types import SimpleNamespace

from megalodon import enforcement as en
from test_enforcement import Kernel, decide, enable, enforce, memory_signal, p  # noqa: F401

YEARS = timedelta(days=3650)


def test_a_pause_written_years_ahead_is_due(p):  # noqa: F811
    now = en._now()
    ahead = now + YEARS
    record = dict(schema=en.SCHEMA, id="ahead", at=en._iso(ahead), action="suspend_process",
                  target=f"{os.getpid()}@1:/usr/bin/sleep", status="applied", undo={},
                  until=en._iso(ahead + timedelta(minutes=15)))
    en._journal(p["journal"], [record])
    assert [r["id"] for r in en.due(p["journal"], now)] == ["ahead"], "its 15 minutes are not ten years"


def test_a_pause_written_less_than_a_day_ahead_waits_for_its_end(p):  # noqa: F811
    now = en._now()
    later = now + timedelta(hours=2)
    record = dict(schema=en.SCHEMA, id="later", at=en._iso(later), action="suspend_process",
                  target=f"{os.getpid()}@1:/usr/bin/sleep", status="applied", undo={},
                  until=en._iso(later + timedelta(minutes=15)))
    en._journal(p["journal"], [record])
    assert en.due(p["journal"], now) == []


def test_undoing_a_block_does_not_renew_one_written_years_ahead(p, monkeypatch):  # noqa: F811
    nft, start = Kernel(), en._now()
    monkeypatch.setattr(en, "_now", lambda: start + timedelta(seconds=nft.clock))
    address = "93.184.216.254"
    executor = en.Executor(run=nft)
    # Blocked for 15 minutes while the clock ran ten years ahead: the kernel dropped the element long ago.
    ahead = start - timedelta(hours=1) + YEARS
    old = dict(schema=en.SCHEMA, id="ahead", at=en._iso(ahead), action="block_address", target=address,
               status="applied", undo=dict(set="blocked_v4", until=en._iso(ahead + timedelta(minutes=15))))
    quarter = executor.block_address(address, dict(playbook="reverse-shell",
                                                   actions=[dict(target=address, minutes=15)]))
    en._journal(p["journal"], [old, dict(schema=en.SCHEMA, id="now", at=en._iso(start), action="block_address",
                                         target=address, status="applied", undo=quarter)])
    done = en.undo("now", journal=p["journal"], executor=executor)
    assert address not in nft.elements, "unblocked, not blocked again for ten years"
    assert "note" not in done and en.active(p["journal"]) == [], "the block of 2036 ended by itself"


def test_actions_counted_years_ahead_do_not_hold_the_rate_limit(p):  # noqa: F811
    calls = []

    class Recording(en.Executor):
        def suspend_process(self, target, decision):
            calls.append(target)
            return {}
    enable(p, ["suspend_process"], ["code-loaded-into-memory"], max_actions_per_hour="1")
    ahead = en._now() + YEARS
    en._journal(p["journal"], [dict(schema=en.SCHEMA, id="ahead", at=en._iso(ahead), action="block_address",
                                    target="203.0.113.9", status="applied",
                                    undo=dict(set="blocked_v4", until=en._iso(ahead + timedelta(minutes=15))))])
    decide(p, memory_signal(SimpleNamespace(pid=os.getpid())))
    result = enforce(p, executor=Recording())
    assert result["refused"] == [] and len(calls) == 1


def test_an_action_counted_within_the_day_ahead_still_holds_the_rate_limit(p):  # noqa: F811
    calls = []

    class Recording(en.Executor):
        def suspend_process(self, target, decision):
            calls.append(target)
            return {}
    enable(p, ["suspend_process"], ["code-loaded-into-memory"], max_actions_per_hour="1")
    later = en._now() + timedelta(minutes=30)
    en._journal(p["journal"], [dict(schema=en.SCHEMA, id="later", at=en._iso(later), action="block_address",
                                    target="203.0.113.9", status="applied",
                                    undo=dict(set="blocked_v4", until=en._iso(later + timedelta(minutes=15))))])
    decide(p, memory_signal(SimpleNamespace(pid=os.getpid())))
    result = enforce(p, executor=Recording())
    assert calls == [] and "rate limit" in result["refused"][0]["reason"]
