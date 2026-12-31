"""The cost probe reports only finite aggregates from the disposable browser run."""
import importlib.util
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "acceptance", Path(__file__).with_name("browser_acceptance.py")
)
acceptance = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(acceptance)


def test_cost_parser_excludes_unselected_values_and_requires_units():
    raw = b"Name: fixture\nPss: 13 kB\nRss: 20 kB\nPrivate_Dirty: 4 kB\nPrivate_Clean: 3 kB\nSwap: 5 kB\n"
    assert acceptance.memory_kib(raw) == {"pss": 13, "rss": 20, "private": 7}
    assert acceptance.memory_kib(b"VmRSS: 71 kB\nPss: 92 bytes\nPrivate_Dirty: 3 kB\n") == {
        "pss": None, "rss": 71, "private": None}
    assert acceptance.memory_kib(b"") == {"pss": None, "rss": None, "private": None}


def test_incomplete_process_group_does_not_understate_resident_memory():
    first = {"cpu_s": 1.25, "rss": 10, "private": 5, "pss": 6}
    second = {"cpu_s": 0.5, "rss": 4, "private": None, "pss": None}
    assert acceptance.group_cost([first, second]) == {
        "count": 2, "cpu_s": 1.75, "rss": 14, "private": None, "pss": None}
    assert acceptance.group_cost([first, first])["private"] == 10
    assert acceptance.group_cost([]) == {"count": 0, "cpu_s": None, "rss": None, "private": None, "pss": None}
