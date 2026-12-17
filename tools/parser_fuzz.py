"""Coverage-guided fuzzing of MEGALODON's own parsers of untrusted bytes, with no third-party fuzzer.

MEGALODON reads files an attacker can shape: a side-loaded APK, a TPM event log, a certificate or key a web server
names, an OpenPGP keyring, wtmp and auth logs. Each parser promises to return a result or raise the one error its
caller turns into a gap. A parser that raises anything else ends a whole check, and one that does work out of
proportion to its input lets a small file stall the HUD. This tool hunts for both:

* **coverage guidance** (AFL style, on Python 3.12+ through PEP 669 ``sys.monitoring``; ``sys.settrace`` on 3.11):
  each run records the line-to-line edges it takes inside ``megalodon/`` with bucketed hit counts, and an input that
  reaches a new edge or bucket joins the corpus;
* **resource guidance** (PerfFuzz style): an input that drives any one edge more often than every earlier input
  also joins the corpus, so the search climbs towards the worst case rather than only towards new code;
* **a work budget**: a run that executes more than ``budget`` lines is stopped and reported as WORK, the
  deterministic stand-in for a hang;
* **structure-aware mutation**: bit flips, interesting 8/16/32/64-bit little- and big-endian integers (sizes,
  counts and offsets are where binary parsers fail), chunk copy, insert, delete and splicing with other corpus
  entries.

A finding is a crash (an exception outside the target's contract) or WORK. Each is minimised by chunk deletion and
written, with its target and outcome, to ``--out``. Runs are seeded and repeatable. Nothing leaves the machine:
targets parse bytes held in memory or a private temporary file.

    python tools/parser_fuzz.py --list
    python tools/parser_fuzz.py --target apk-manifest --runs 20000 --seed 1 --out /tmp/fuzz
    python tools/parser_fuzz.py --replay /tmp/fuzz/apk-manifest-crash-0.bin --target apk-manifest

Exit 0 when nothing was found, 1 when a finding was written, 2 on a usage error.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import random
import struct
import sys
import time
from typing import Callable
import zlib

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PACKAGE = str(ROOT / 'megalodon') + os.sep
DEFAULT_BUDGET = 2_000_000          # executed lines per run; the clean seeds of every target need under 50,000
MAX_INPUT = 64 * 1024
INTERESTING_8 = (0, 1, 0x7F, 0x80, 0xFF)
INTERESTING_16 = (0, 1, 0x7FFF, 0x8000, 0xFFFF, 0x100, 0x0102, 0x0103, 0x0180, 0x0001, 0x0003)
INTERESTING_32 = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x10000, 0xFFFF, 0x100)
INTERESTING_64 = (0, 1, 0x7FFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF)


class WorkExceeded(BaseException):
    """Raised inside the target when a run passes its line budget (BaseException: a target's `except
    Exception` must not swallow it)."""


@dataclass
class Target:
    name: str
    run: Callable[[bytes], object]
    allowed: tuple[type[BaseException], ...]
    seeds: Callable[[], list[bytes]]
    note: str = ''


@dataclass
class Outcome:
    edges: dict[int, int]
    lines: int
    error: BaseException | None = None

    @property
    def kind(self) -> str | None:
        if isinstance(self.error, WorkExceeded):
            return 'work'
        return 'crash' if self.error is not None else None


# ------------------------------------------------------------------ coverage

_LOCATIONS: dict[tuple, int] = {}


class Coverage:
    """Edges (previous line -> line) inside the watched folders (megalodon/), counted per run."""

    def __init__(self, budget: int, prefixes: tuple[str, ...] = (PACKAGE,), monitoring: bool = True):
        self.budget = budget
        self.prefixes = prefixes
        self.edges: dict[int, int] = {}
        self.lines = 0
        self.previous = 0
        self.monitoring = getattr(sys, 'monitoring', None) if monitoring else None
        self.tool = None

    def _hit(self, code, line):
        key = (code.co_filename, code.co_firstlineno, line)
        location = _LOCATIONS.get(key)
        if location is None:            # crc32, not hash(): the same edges in every process, so runs repeat
            location = _LOCATIONS[key] = zlib.crc32(repr(key).encode())
        edge = (self.previous >> 1) ^ location
        self.previous = location
        self.edges[edge] = self.edges.get(edge, 0) + 1
        self.lines += 1
        if self.lines > self.budget:
            raise WorkExceeded(self.lines)

    def _line(self, code, line):
        if not code.co_filename.startswith(self.prefixes):
            return self.monitoring.DISABLE
        self._hit(code, line)
        return None

    def _trace(self, frame, event, _arg):
        if not frame.f_code.co_filename.startswith(self.prefixes):
            return None
        if event == 'line':
            self._hit(frame.f_code, frame.f_lineno)
        return self._trace

    def start(self):
        self.edges, self.lines, self.previous = {}, 0, 0
        if self.monitoring is not None:
            for tool in range(5, 0, -1):         # leave 0 (debugger) and 1 (coverage.py) when they are free
                if self.monitoring.get_tool(tool) is None:
                    self.tool = tool
                    break
            else:
                self.monitoring = None
        if self.monitoring is not None:
            self.monitoring.use_tool_id(self.tool, 'megalodon-parser-fuzz')
            self.monitoring.register_callback(self.tool, self.monitoring.events.LINE, self._line)
            self.monitoring.set_events(self.tool, self.monitoring.events.LINE)
        else:
            sys.settrace(self._trace)

    def stop(self):
        if self.monitoring is not None:
            self.monitoring.set_events(self.tool, 0)
            self.monitoring.register_callback(self.tool, self.monitoring.events.LINE, None)
            self.monitoring.free_tool_id(self.tool)
            self.monitoring.restart_events()
        else:
            sys.settrace(None)


def bucket(count: int) -> int:
    """AFL's hit-count classes: 1, 2, 3, 4-7, 8-15, 16-31, 32-127, 128+."""
    for limit, value in ((1, 1), (2, 2), (3, 3), (7, 4), (15, 5), (31, 6), (127, 7)):
        if count <= limit:
            return value
    return 8


def execute(target: Target, data: bytes, budget: int = DEFAULT_BUDGET, prefixes: tuple[str, ...] = (PACKAGE,),
            monitoring: bool = True) -> Outcome:
    coverage = Coverage(budget, prefixes, monitoring)
    coverage.start()
    error = None
    try:
        target.run(data)
    except WorkExceeded as exc:
        error = exc
    except target.allowed:
        pass
    except Exception as exc:        # noqa: BLE001 - any other exception is the finding
        error = exc
    finally:
        coverage.stop()
    return Outcome(coverage.edges, coverage.lines, error)


# ------------------------------------------------------------------ mutation

def _pack_int(rng: random.Random) -> bytes:
    width, values = rng.choice(((1, INTERESTING_8), (2, INTERESTING_16), (4, INTERESTING_32), (8, INTERESTING_64)))
    value = rng.choice(values)
    if rng.random() < 0.3:
        value = (value + rng.choice((-1, 1, rng.randrange(1, 64)))) % (1 << (8 * width))
    order = rng.choice('<>')
    return struct.pack(order + {1: 'B', 2: 'H', 4: 'I', 8: 'Q'}[width], value)


def mutate(data: bytes, rng: random.Random, corpus: list[bytes]) -> bytes:
    out = bytearray(data or b'\0')
    for _ in range(1 << rng.randrange(0, 4)):
        if not out:
            out.append(0)
        choice = rng.randrange(8)
        at = rng.randrange(len(out)) if out else 0
        if choice == 0:
            out[at] ^= 1 << rng.randrange(8)
        elif choice == 1:
            out[at] = rng.randrange(256)
        elif choice in (2, 3):
            raw = _pack_int(rng)
            out[at:at + len(raw)] = raw
        elif choice == 4 and len(out) > 1:
            end = min(len(out), at + rng.randrange(1, 64))
            del out[at:end]
        elif choice == 5:
            start = rng.randrange(len(out))
            piece = out[start:start + rng.randrange(1, 64)]
            out[at:at] = piece * rng.choice((1, 1, 2, 8))
        elif choice == 6 and corpus:
            other = rng.choice(corpus)
            if other:
                start = rng.randrange(len(other))
                piece = other[start:start + rng.randrange(1, 256)]
                out[at:at + len(piece)] = piece
        elif choice == 7:
            out[at:at] = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 16)))
    return bytes(out[:MAX_INPUT])


def minimise(target: Target, data: bytes, kind: str, budget: int, rounds: int = 2000, **watch) -> bytes:
    """The shortest input found by deleting chunks that still gives the same kind of finding (and, for a crash,
    the same exception type)."""
    first = execute(target, data, budget, **watch)
    want = type(first.error)

    def same(candidate: bytes) -> bool:
        outcome = execute(target, candidate, budget, **watch)
        return outcome.kind == kind and (kind == 'work' or type(outcome.error) is want)

    best, chunk, tries = data, max(1, len(data) // 2), 0
    while chunk >= 1 and tries < rounds:
        at, shrunk = 0, False
        while at < len(best) and tries < rounds:
            candidate = best[:at] + best[at + chunk:]
            tries += 1
            if candidate and same(candidate):
                best, shrunk = candidate, True
            else:
                at += chunk
        if not shrunk:
            chunk //= 2
    return best


# ------------------------------------------------------------------ campaign

@dataclass
class Finding:
    target: str
    kind: str
    error: str
    data: bytes
    lines: int


@dataclass
class Campaign:
    target: Target
    seed: int = 0
    budget: int = DEFAULT_BUDGET
    prefixes: tuple[str, ...] = (PACKAGE,)
    monitoring: bool = True
    corpus: list[bytes] = field(default_factory=list)
    seen: dict[int, int] = field(default_factory=dict)        # edge -> highest bucket
    most: dict[int, int] = field(default_factory=dict)        # edge -> highest raw count (PerfFuzz)
    findings: list[Finding] = field(default_factory=list)
    signatures: set[tuple] = field(default_factory=set)
    runs: int = 0

    def _interesting(self, outcome: Outcome) -> bool:
        grew = False
        for edge, count in outcome.edges.items():
            level = bucket(count)
            if level > self.seen.get(edge, 0):
                self.seen[edge] = level
                grew = True
            if count > self.most.get(edge, 0):
                self.most[edge] = count
                grew = grew or count > 1
        return grew

    def _record(self, data: bytes, outcome: Outcome, minimise_findings: bool):
        error = outcome.error
        where = ''
        if outcome.kind == 'crash' and error.__traceback__ is not None:
            frames = [f for f in _frames(error.__traceback__) if f[0].startswith(self.prefixes)]
            if frames:
                where = f'{Path(frames[-1][0]).name}:{frames[-1][1]}'
        signature = (outcome.kind, type(error).__name__, where)
        if signature in self.signatures:
            return
        self.signatures.add(signature)
        if minimise_findings:
            data = minimise(self.target, data, outcome.kind, self.budget, **self._watch())
        text = (f'more than {self.budget:,} lines executed' if outcome.kind == 'work'
                else f'{type(error).__name__}: {error}' + (f' at {where}' if where else ''))
        self.findings.append(Finding(self.target.name, outcome.kind, text, data, outcome.lines))

    def _watch(self):
        return dict(prefixes=self.prefixes, monitoring=self.monitoring)

    def run(self, runs: int, *, minimise_findings: bool = True, deadline: float | None = None) -> 'Campaign':
        rng = random.Random(self.seed)
        for seed in self.target.seeds():
            outcome = execute(self.target, seed, self.budget, **self._watch())
            if outcome.kind:
                self._record(seed, outcome, minimise_findings)
            self._interesting(outcome)
            self.corpus.append(seed)
        if not self.corpus:
            self.corpus.append(b'')
        for _ in range(runs):
            if deadline is not None and time.monotonic() > deadline:
                break
            parent = self.corpus[min(len(self.corpus) - 1, int(rng.expovariate(1.0 / max(1, len(self.corpus) / 3))))]
            data = mutate(parent, rng, self.corpus)
            outcome = execute(self.target, data, self.budget, **self._watch())
            self.runs += 1
            if outcome.kind:
                self._record(data, outcome, minimise_findings)
            elif self._interesting(outcome):
                self.corpus.append(data)
        return self


def _frames(tb):
    while tb is not None:
        yield tb.tb_frame.f_code.co_filename, tb.tb_lineno
        tb = tb.tb_next


# ------------------------------------------------------------------ command line

def main(argv=None) -> int:
    from fuzz_targets import TARGETS          # noqa: PLC0415 - tools/ is on sys.path when run as a script

    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--list', action='store_true', help='list the targets and their contracts')
    parser.add_argument('--target', action='append', choices=sorted(TARGETS), help='target (repeat; default all)')
    parser.add_argument('--runs', type=int, default=5000, help='mutated inputs per target (default 5000)')
    parser.add_argument('--seconds', type=float, default=None, help='stop each target after this many seconds')
    parser.add_argument('--seed', type=int, default=0)
    parser.add_argument('--budget', type=int, default=DEFAULT_BUDGET, help='executed lines before a run is WORK')
    parser.add_argument('--out', type=Path, help='folder for minimised findings')
    parser.add_argument('--replay', type=Path, help='run one saved input against --target and print the outcome')
    args = parser.parse_args(argv)
    if args.list:
        for name, target in sorted(TARGETS.items()):
            allowed = ', '.join(e.__name__ for e in target.allowed) or 'nothing'
            print(f'{name:16} may raise {allowed}. {target.note}')
        return 0
    names = args.target or sorted(TARGETS)
    if args.replay:
        if len(names) != 1:
            parser.error('--replay needs exactly one --target')
        outcome = execute(TARGETS[names[0]], args.replay.read_bytes(), args.budget)
        print(json.dumps(dict(target=names[0], outcome=outcome.kind or 'ok', lines=outcome.lines,
                              error=repr(outcome.error) if outcome.error else None)))
        return 1 if outcome.kind else 0
    found = 0
    for name in names:
        started = time.monotonic()
        deadline = started + args.seconds if args.seconds else None
        campaign = Campaign(TARGETS[name], seed=args.seed, budget=args.budget).run(args.runs, deadline=deadline)
        print(f'{name}: {campaign.runs} runs, {len(campaign.corpus)} corpus, {len(campaign.seen)} edges, '
              f'{len(campaign.findings)} findings, {time.monotonic() - started:.1f}s')
        for index, finding in enumerate(campaign.findings):
            found += 1
            print(f'  {finding.kind.upper()}: {finding.error} ({len(finding.data)} bytes)')
            if args.out:
                args.out.mkdir(parents=True, exist_ok=True)
                path = args.out / f'{name}-{finding.kind}-{index}.bin'
                path.write_bytes(finding.data)
                print(f'    written to {path}')
    return 1 if found else 0


if __name__ == '__main__':
    sys.exit(main())
