# CI dependency and action policy

> **Browser profile · December 14, 2026.** [#1344](https://github.com/bartytime4life/MEGALODON/pull/1344) reconciled the earlier constraint change. The [Linux browser lock](../constraints/browser-linux-cp311.txt) at that revision pinned Playwright 1.65.3. [Linux browser acceptance](https://github.com/bartytime4life/MEGALODON/actions/runs/49451658139) passed at `b707c30e`. The older profile in #779 remains historical. Each candidate needs its own check results.

> **Historical source qualification — October 22, 2026 / `2cb706039724d9ea0bda09cbd3c17698b15ba55c`:** merged #660 supplies Playwright 1.64.0, its native-focus driver profile and composed wheel lock; #657 supplies Pluggy 1.7.0. CI, Linux browser acceptance and CodeQL succeeded at this source pin. [Exact results](current-state.md#exact-source-head-checks-observed) are separate from installed-host or native-platform acceptance. Earlier dependency receipts keep their historical pins.

Status: ● implemented for the required pull-request validation inputs; the
compatibility lane is non-required discovery work. This document does not change
the runtime dependency boundary, add a vendor account, or authorize network
telemetry.

## Where the component is used

A build constraint scopes the resolver. A package manifest lists declarations.
A wheel inventory reports bundled files. A workstation observation describes
one environment. Keep these four subjects separate when judging whether a
change matters. The [CISA-informed review](open-source-review.md#component-review)
adds questions about the upstream project and the exact configuration.

[Project metadata](../pyproject.toml) has five optional groups. Capture uses
Scapy, geo uses maxminddb, knowledge uses PyYAML, test uses pytest, jsonschema
and PyYAML, and lint uses Ruff. These are seven declarations across six names.
The required Python runtime list is empty. [Bundled components](../NOTICE)
still need separate attribution and artifact checks.

## Deterministic pull-request lane

The .github/workflows/ci.yml and the Linux browser-acceptance workflow use
constraints/ci.txt for their Python test/build resolver. The integrated policy
was recorded at `main@fb2563ba97ee05526c60c45cadbd68f790a5236c` after the
isolated-build correction in PR #108 and the subsequent capture merge in PR #106.
The constraint entries retain their original provenance from green workflow run
`34663054911` on `main@a0d8b535d6958435abcb575e855784ce784e557e`; the resolver
propagation was revalidated in full PR run `34669482416` on the tested tree.
The file is intentionally a constraints file rather than a full lockfile:
runner images, Python, pip, platform wheels, package indexes, and hash-verified
artifact selection remain separate evidence.

The constraints file is packaged into source distributions so the extracted-sdist
test exercises the same policy file. The core package declares no mandatory third-party
Python runtime dependencies, and developer installs remain explicit choices.

## Isolated build constraint boundary

A command-line `-c constraints/ci.txt` applies to its pip installation, not
necessarily to an isolated backend resolver. Historical PR #105 packaging run
`34665291138`, job `103475830445`, installed setuptools 80.9.0 in the outer
environment but resolved setuptools 84.0.0 inside the sdist/wheel build
environments. That was a build-input drift defect, not a runtime dependency or
application defect. The historical passing tests do not prove constrained builds.

Both deterministic workflows now set two workflow-scoped environment variables
to the absolute `${{ github.workspace }}/constraints/ci.txt` path:

- `PIP_CONSTRAINT` constrains ordinary installs, including the pip install
  subprocesses that `python -m build` uses to populate its temporary environment.
- `PIP_BUILD_CONSTRAINT` separately constrains pip's isolated backend dependency
  installs, including editable-install preparation. pip 25.3 introduced build
  constraints; pip 26.2 stopped propagating ordinary constraints into its own
  isolated build environments. Setting just the ordinary variable is insufficient.

The same file covers the existing listed pins; no dependency version or product
build-system range is changed by this wiring correction. Absolute paths avoid
silently losing the policy when a build or installed-package check changes its
working directory. Each job prints pip's version and requires its install help
to expose `--build-constraint` before package installation. An older pip fails
that setup step; there is no automatic pip upgrade or unconstrained fallback.
Build isolation remains enabled for editable installation and the primary
sdist/wheel build. The pre-existing offline installation of the resulting sdist
continues to use its already provisioned environment.

The separate Python 3.14 compatibility helper installs its test and build tools
from the hash-verified profile before preparing the project. Its offline editable
install deliberately uses that provisioned backend with `--no-build-isolation`.
For that command only, `env -u PIP_BUILD_CONSTRAINT` removes the isolated-build
setting that pip rejects in combination with `--no-build-isolation`. Ordinary
constraints, `--no-index`, the pinned image, and the disconnected test container
remain in force. An installation failure stops the helper before pytest; a runtime
probe alone does not establish compatibility-test success.

The workflow regression checks protect both variables, workflow scope, absolute
paths, absence of narrower overrides, and all three jobs' prerequisite checks.
Their mutation controls detect missing/relative/mis-scoped policy and an omitted
pip prerequisite. These are static configuration tests, not resolver execution.
The exact-head hosted build log must also show the expected setuptools pin in
both isolated build environments, followed by the full test/package/browser
receipts. Do not accept an outer-environment version alone as that proof.

This is not a complete lock, an offline build, or a reproducibility attestation.
Unlisted dependencies, indexes, build bootstrap tools, runner/OS/browser images,
Python/pip versions and package hashes remain separate work. A new or dynamic
build requirement needs review and appropriate constraints rather than an
assumption that this file already covers it. The scheduled compatibility workflow
is intentionally outside this environment policy and remains unchanged.

Primary references: [pip build constraints](https://pip.pypa.io/en/stable/user_guide/#build-constraints),
[pip build-system interface](https://pip.pypa.io/en/stable/reference/build-system/),
and [build environment variables](https://build.pypa.io/en/latest/reference/environment-variables.html).

## Hash-verified Linux build-tool profile

`constraints/build-linux-cp312.txt` is a **requirements lock**, consumed with
`-r`, not a second constraints file. Its scope is the `wheel-smoke` build tools
on Linux x86_64 / CPython 3.12: `build`, `packaging`, `pyproject-hooks`, and
`setuptools`, including the frontend's dependency closure for that profile.
Their versions match `constraints/ci.txt`; the lock admits the reviewed
setuptools 84.0.0 maintenance update.
Each entry admits one exact PyPI wheel using SHA-256, with its filename and
source page recorded beside the pin. Source archives are not admitted.

The job refuses other platform/interpreter profiles before installation. It
then downloads into a new temporary wheelhouse with `--require-hashes`,
`--only-binary=:all:`, and dependency resolution enabled. An omitted dependency,
missing hash, or mismatched artifact fails the step. It prints the lock and wheel
digests, then installs all four using the same hash policy, `--no-index`, and
`--force-reinstall`; an already installed tool cannot satisfy that verification
without its wheel being checked again. The source distribution includes the
exact lock bytes and the packaging job compares them with the checkout.

The primary sdist/wheel build retains isolation. For that command only,
`PIP_NO_INDEX=1`, `PIP_FIND_LINKS` naming the verified wheelhouse, and
`PIP_ONLY_BINARY=:all:` constrain its pip dependency installs to the staged
wheels. Existing ordinary/build constraints remain in force. A new backend
requirement absent from the wheelhouse fails rather than falling back to an
index. The already provisioned source-distribution install keeps its existing
`--no-index --no-deps --no-build-isolation` behavior and clears
`PIP_BUILD_CONSTRAINT` for that command only, because pip 25.3 and later reject
build constraints without build isolation. No package archive, new
installer, or third-party source is committed or published.

This separates acquisition from the index-free resolver/build phase; it is
**not OS-level network containment**, a complete CI lock, a signed provenance
attestation, or a byte-reproducible build claim. pip/Python bootstrap, the outer
test dependencies, the runner and operating system, editable installs in the
other jobs, and browser-only dependencies remain outside this four-wheel lock.
The trusted CI workspace must preserve the verified wheelhouse; this is not a
defense against a malicious runner replacing files after verification. PyPI's
published digest is an artifact identity input, not independent publisher
signature verification or a security verdict about the package contents.

`tests/test_build_input_lock.py` checks lock shape, uniqueness, version parity,
manifest inclusion, and the reviewed workflow sequence. Mutation controls must
reject omitted checks and policy weakening. Separate offline tests give real pip
small metadata-only synthetic wheels: the valid hashed wheel must download,
while corrupted bytes, a missing hash, and an unhashed transitive dependency
must fail. These tests use `--no-index`, local fixtures, no package installation,
and no sensor or product telemetry. They do not prove the real PyPI artifacts;
that requires the exact-head hosted hash-checked acquisition/build log.

For a maintenance update, verify the exact wheel on its recorded PyPI source
page, review the package/version and dependency changes, update both pin files
where necessary, and rerun the synthetic refusals plus full CI, package smoke,
and browser acceptance. Do not replace a hash merely to clear a mismatch or
regenerate it from an unreviewed local archive. Expand to another interpreter
or dependency family only in a separate reviewed profile.

Primary basis: [pip secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/)
and the four exact-version PyPI pages recorded in the lock. The ordinary
constraints' historical provenance above is retained, not rewritten as a
complete artifact-lock or release receipt.

## Hash-verified packaging-test profile

The `wheel-smoke` job also consumes `constraints/test-linux-cp312.txt` with
`-r`. This separate requirements lock covers `pytest`, `jsonschema`, and their
nine transitive requirements on **Linux glibc x86_64 / CPython 3.12**. Its eleven
versions match the revised resolver constraints, including the reviewed pytest
9.1.1 maintenance update.
Each entry records one exact wheel filename, PyPI source page, and SHA-256.
In particular, `rpds-py` admits the CPython 3.12 manylinux x86_64 wheel, not
Windows, macOS, musl, another architecture/interpreter, or a source archive.
A missing compatible wheel or dependency fails acquisition, not a source build.

After the existing platform/interpreter preflight, the job downloads the full
test closure into a separate fresh temporary wheelhouse with mandatory hashes,
wheel-only policy, no cache, and dependency resolution enabled. It requires
exactly eleven wheels, records their hashes and the lock digest, then installs
with `--require-hashes --no-index --force-reinstall` from that directory and runs
`pip check`. Already installed packages cannot bypass artifact verification.
The original four-wheel build-tool acquisition and isolated builds then run
unchanged. Both locks must agree on the shared `packaging` version **and hash**.
The extracted source distribution byte-matches both locks before running tests.

The existing lock tests now exercise both closed profiles, protect verification
before use and the independent wheelhouses, and reject test-only weakening even
when all build-tool controls remain intact. The offline real-pip fixtures also
include a fully hashed transitive dependency that succeeds, alongside the
unhashed dependency that fails. These metadata-only probes install nothing;
exact artifact closure still requires the hosted eleven-wheel acquisition log.

This extends the packaging job's input coverage, not the entire CI environment.
The Python 3.11 test and browser jobs have separate profiles below.
Compatibility discovery is intentionally unconstrained. Python/pip bootstrap,
preinstalled runner packages and plugins,
OS/browser binaries, publisher authenticity, signed provenance, and byte-for-byte
reproducibility remain separate. No project dependency, runtime integration,
sensor, service, or update scheduler is added. Acquisition uses network access;
index-free installation is not whole-process or OS-level network containment.

Maintain both profiles explicitly: verify the named wheel on the recorded source
page, review dependency and tag changes, retain hash-failure controls, and read
full hosted test/package/browser results before accepting a revised lock. Do not
relax hashes, use `--no-deps` for dependency acquisition, or add alternate
artifacts merely to make an unsupported profile pass. The primary hash-policy
basis is [pip secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/);
the exact-version PyPI pages are provenance observations, not signature checks.

## Hash-verified Python 3.11 test profile

The required `test` job consumes `constraints/test-linux-cp311.txt` with `-r`.
This profile covers **Linux glibc x86_64 / CPython 3.11**: the eleven pytest and
jsonschema dependency wheels plus the existing setuptools editable-build backend.
All twelve versions match `constraints/ci.txt`, including the reviewed pytest
9.1.1 and setuptools 84.0.0 maintenance updates. Pure-Python wheel hashes agree
with the existing packaging profiles; `rpds-py` instead admits exactly its
CPython 3.11 manylinux x86_64 wheel. This is not a cross-platform lock; Python
3.12 packaging continues to use its own profile-specific locks.

The job checks the interpreter, OS, architecture, and libc before acquisition.
It creates a fresh `test-cp311-wheelhouse`, downloads the full requirements with
mandatory SHA-256 hashes, binary-only policy, no cache, and dependency resolution,
and requires twelve wheels. It prints the lock and artifact digests, then
force-reinstalls from that directory with hashes and index lookup disabled.
`pip check` follows. Existing installs cannot short-circuit wheel verification.
A failed acquisition may leave a staged prefix; the nonzero result stops the
job before installation or editable preparation.

Only after this verification does pip install the repository's local
`.[test]` editable target. That separate command retains build isolation,
ordinary/build constraints, and dependency resolution, but receives
`PIP_NO_INDEX=1`, an absolute `PIP_FIND_LINKS` pointing to the verified wheelhouse,
and `PIP_ONLY_BINARY=:all:`. A missing backend or newly required third-party
package fails rather than falling back to an index or source distribution.
Verbose output records the isolated backend's actual local wheel/version.
The local repository itself is the pinned Git input, not a downloaded wheel;
this editable command does not claim that pip hash mode supports editable inputs.

The packaging lane includes and byte-compares this lock in the sdist, but does
not install its CPython 3.11 wheels. Static regression tests protect the exact
profile, closure/version/hash parity, verification order, source packaging, and
index-free isolated editable boundary. Mutation controls distinguish broken
Python 3.11 wiring even when the older packaging controls remain present. The
existing real-pip offline hash refusal tests remain a separate control; hosted
logs must establish twelve actual wheel matches, isolated setuptools selection,
full pytest and safe CLI results, plus unchanged packaging/browser acceptance.

The browser profile below adds its driver dependencies. These locks do not pin
Python/pip bootstrap, ambient packages or pytest plugins, external Node,
runner/OS binaries, or publisher authenticity. This is not a
signed provenance/SBOM, hermetic-build, reproducibility, or network-containment
claim. The CI workspace is trusted to preserve verified artifacts until use.
Runtime dependencies, captures, firewall behavior, and operator-host setup are
unchanged. Maintenance must review wheel identity and dependency changes across
profiles; never broaden admitted hashes solely to silence a failed build.
The primary hash-policy reference remains
[pip secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/).

## Hash-verified lint profile

The required `lint` job consumes `constraints/lint-linux-cp311.txt` with `-r`.
The lock pins one Linux glibc x86_64 wheel for the Ruff version declared in
`pyproject.toml`. Ruff has no runtime dependencies. When updating Ruff, refresh
`contracts/build-inputs/v1/inventory.json` with the [inventory generator](build-input-inventory.md)
and retain only the verified hash for that wheel.

After the existing Linux/CPython 3.11/x86_64/glibc
preflight, the job downloads that one wheel into a fresh temporary wheelhouse
with `--require-hashes --only-binary=:all:`, asserts exactly one wheel, prints
the lock and wheel digests, then force-reinstalls it with `--no-index` and runs
`pip check`.

The job then runs `ruff check megalodon tools tests` with `[tool.ruff.lint]
select = ["F", "B905", "B904", "RUF012", "RUF059", "RUF043", "RUF009",
"RUF021", "B007", "B017", "PLW1641", "B028", "PLW2901"]` in
`pyproject.toml`: pyflakes findings (unused imports/variables,
redefinitions, shadowed imports) plus five flake8-bugbear rules, five
ruff-specific rules, and two pylint rules, not pycodestyle/style rules,
since the existing source uses a deliberately dense, semicolon/inline-colon
style that style rules would flag wholesale without indicating a defect.

Exactly the test files that need it additionally ignore F401 and F811 via
named entries in `[tool.ruff.lint.per-file-ignores]` — not a `tests/*`
blanket. The test suite has an established convention of importing pytest
fixtures across test modules (`from test_x import some_fixture`) so they can
be reused as parameter names; pyflakes does not understand pytest's
fixture-injection semantics and, depending on how a fixture's uses are
arranged across a file's functions, reports the cross-module import as either
F811 (a later same-named parameter treated as a redefinition) or F401
("unused") even when the fixture is plainly requested by name elsewhere in
the file. Trusting F401 as always-safe to autofix across all of `tests/` was
tried first and was wrong: `ruff --fix` removed several imports that were
still genuinely in use, breaking 9 test files with "fixture not found"
collection errors that ruff itself cannot see — only a full `pytest` run
surfaces them, since ruff has no model of pytest's fixture resolution. Those
breaks were caught and reverted before this gate shipped; a blanket
`tests/*` ignore was kept as the interim scope.

A later pass narrowed that blanket to the 32 files `ruff check --isolated
--select F401,F811 tests` actually flags (`--isolated` bypasses the ignore
list itself to find the true count), fixed the two genuine dead imports that
turned up in a 33rd file with no real fixture-reuse exposure, and added
`tests/test_repository_hygiene.py::test_ruff_fixture_ignore_list_is_precise_and_sorted`
to keep the listed file set sorted and existing. That test cannot detect a
*new* file adopting the fixture-import pattern without being added to the
list — re-run the `--isolated` command by hand after adding such a file.
F841 (unused local variable) is unrelated to this import-reuse idiom and
stays enforced everywhere in `tests/`, including the listed files; every
finding present when this gate was wired up was a genuine dead local
variable, verified by hand, and fixed rather than ignored.

B905 (`zip-without-explicit-strict`) was added as a second rule after
surveying other candidate bugbear/pylint/ruff-specific categories on this
codebase: most (flake8-bandit `S`, the rest of flake8-bugbear `B`,
`RUF001`/`RUF003` ambiguous-unicode, `PLE2502` bidirectional-unicode) were
either pure noise for this codebase — `RUF001` flags ordinary curly
quotes/en-dashes in UI copy strings, and `PLE2502` flags the literal bidi
control-character regex `BANNED_CONTROLS` in `megalodon/model_profile.py`
that exists specifically to *detect and reject* the attack that rule warns
about — or too large to review by hand in one pass. B905 was narrow (58
sites), unambiguous once reviewed, and genuinely correctness-relevant: an
unmarked `zip()` silently truncates to its shortest argument instead of
raising, which can hide a real length-mismatch bug.

Ruff's own `--fix --unsafe-fixes` only ever inserts `strict=False`
(behavior-preserving, since it has no way to know the intended semantics);
it does not itself make the code safer. Every one of the 58 sites (31 in
`megalodon`/`tools`, 27 in `tests`) was instead read by hand and classified:
`strict=True` where the two operands are provably equal-length by
construction in the surrounding code (a fixed-size tuple zipped with another
fixed-size tuple or a 1:1 list/dict comprehension over it, or a case with an
explicit preceding length check — several already had one, e.g.
`megalodon/evidence_shipping.py` and `megalodon/offline/zeek.py`), or kept at
`strict=False` with the truncation being the deliberate behavior: the
`zip(seq, seq[1:])` pairwise/sliding-window idiom (always exactly one
operand shorter by construction — several `itertools.pairwise`-shaped sites
across `megalodon/campaign.py`, `megalodon/threat_detector.py`,
`megalodon/response_engine.py`, and a handful of tests), one operand
deliberately pre-capped shorter than the other
(`megalodon/ebpf_watch.py`'s `pids[:8]` is the capped side, `infos` tracks
it — that one *did* turn out equal-length and got `strict=True`; contrast
`megalodon/offline/tshark.py`'s `zip(tls, optional)`, which the surrounding
code proves is never equal-length, intentionally taking only the `tls`-sized
prefix of a longer `optional` before a second zip consumes the remainder),
or a length relationship this review could not prove from nearby code alone
(for example `megalodon/live_connections.py`'s `totals` vs. a previous
call's stored `prior[0]`, and `megalodon/nmap_inventory.py`'s XML-derived
`represented_hosts` vs. `hosts`, left `strict=False` rather than risk an
unhandled `ValueError` replacing that parser's deliberate `refuse()` path).
No genuine latent bug was found by this pass — none of the 58 sites'
operands turned out to actually mismatch in the exercised test paths — but
the review itself, and the full pytest suite re-run after every
`strict=True` change (any wrong call would have surfaced as an immediate,
loud `ValueError`), is the evidence that the now-explicit choices are
correct, not merely that ruff stopped complaining.

Before picking B905, other bugbear/pylint/ruff-specific categories were
surveyed on this codebase and found a poor fit: `B023`
(`function-uses-loop-variable`, 25 sites) and `B008`
(`function-call-in-default-argument`, 6 sites) both turned out to be 100%
false positives on inspection, not merely low-value. Every `B023` site
(checked individually, including the one case that looked most like a real
deferred-closure bug — a lambda assigned into a dict inside a loop in
`tests/test_suricata_rules.py`) is a small nested helper function defined
fresh each loop iteration and called only synchronously within that same
iteration, a pattern this codebase uses pervasively; by the time any later
iteration could rebind the captured variable, the closure has already been
used and discarded. Every `B008` site but one is a `@dataclass(frozen=True)`
default (`megalodon/offline/common.py`'s `Limits`, confirmed genuinely
immutable with no mutation anywhere in the codebase, so the "shared mutable
default" risk the rule exists to catch does not apply); the remaining one
is a standard `object()` sentinel default. Neither rule is selected.

B904 (`raise-without-from-inside-except`, from flake8-bugbear): a bare
`raise NewError(...)` inside an `except` block implicitly chains the
caught exception into the shown traceback. That default can leak something
the caught exception's own message was never meant to surface — a raw
filesystem path embedded in an `OSError`'s string, for instance — even when
the newly raised exception's own message is already sanitized; several of
the 15 sites sat right next to an existing "never emit private paths"-style
comment whose intent that default chaining was quietly working against
(`tools/installer_lifecycle_evidence.py`, `megalodon/evidence_storage.py`).
Every site got an explicit, read-by-hand choice rather than a blanket
default: 13 of 15 use `raise ... from None` (the sanitizing case above,
plus routine control-flow exceptions like `StopIteration` or
`subprocess.TimeoutExpired` that aren't informative as a "cause"). The
remaining two, both in `megalodon/detector.py`, use `raise ... from exc`
instead: they are purely internal `_WindowUndo` bookkeeping
invariant-violation checks with no path or secret ever involved, where
showing the original exception alongside the new one is strictly more
useful for debugging and costs nothing — the opposite judgment from the
other 13, reached the same way, by reading what the code actually does
rather than applying one rule to every site.

B007 (`unused-loop-control-variable`, from flake8-bugbear) flags a `for`
loop's target name that is never read in the loop body. Pyflakes' F841
(unused local variable) only catches a plain assignment, not a name bound
this way, so a loop variable that silently goes unused can hide a missed
field — the same gap RUF059's unused-unpacked-variable closes for ordinary
tuple destructuring, just for the `for`-loop binding form instead. Every
one of the 16 sites (7 in `megalodon/`, 9 in `tests/`) was read by hand: all
were genuinely unused rather than a bug in disguise — the common "repeat N
times" idiom where the loop index is never read
(`tests/test_model_lifecycle.py`, `tests/test_reporting.py`,
`tests/test_threat_detector.py`); a destructured tuple field kept for shape
or documentation but not needed by this particular loop body
(`megalodon/reporting.py`'s `identity`/`first_seen`,
`megalodon/rootkit_check.py`'s `group`, already filtered out of
relevance by an earlier loop); and `os.walk`'s `dirs` entry in
`megalodon/persistence_watch.py`, unused because nothing here prunes the
walk by rewriting it in place. The fix is the rule's own convention —
rename the unused binding with a leading underscore — which this codebase
already used at one site before the rule was even selected
(`megalodon/package_ecosystems.py`'s sibling `python`-project loop uses
`_account`; the newly selected rule's one remaining unused `account` sits
two loops above it, in the otherwise-identical `requirements` loop). A pure
rename, no runtime behavior change.

B017 (`assert-raises-exception`, from flake8-bugbear) flags a
`pytest.raises(Exception)` (or the bare base `BaseException`) — an
assertion so broad it accepts any failure whatsoever, so a test can keep
passing after a later code change makes the code under test raise a
completely different, wrong exception; the test no longer checks what it
claims to. Only 3 sites exist, and each was resolved by provoking the
actual failure and reading back the real exception, not by guessing from
the implementation: a first guess for `test_invalid_batch_is_atomic`
(`tests/test_buffered_recording.py`) was wrong — the interrupted batch
write looked, from reading `Store.record_event_bundles` alone, like it
should let a string's missing `.evidence` attribute bubble up as a bare
`AttributeError`, but that method already validates each bundle's shape
up front and raises its own `IngestionRunError` first, which only a live
reproduction caught. The other two narrowed the same way:
`test_automation_contract.py`'s `jsonschema.Draft202012Validator.validate`
failure is `jsonschema.exceptions.ValidationError` (consistent with a
sibling test in the same file that already asserts the caught exception's
module starts with `"jsonschema"`), and `test_dns_detection.py`'s
malformed-DNS-name `iter_jsonl` failure is `megalodon.capture.CaptureError`
(not the `megalodon.validation.ValidationError` the file already imports
for a different assertion — `iter_jsonl` wraps it). Every fix is a
type-only narrowing of the same `pytest.raises(...)` call: each test still
exercises the identical failure path and still fails if that path stops
raising, so nothing about what is being tested changed.

PLW1641 (`eq-without-hash`, from pylint) flags a class that overrides
`__eq__` without also defining `__hash__`. Python silently sets a class's
`__hash__` to `None` the moment `__eq__` is defined on it without
`__hash__` also being defined, so an instance that used to be hashable (as
every plain object is, by identity) stops being hashable with no error or
warning at the point of definition — only later, the first time something
tries to put an instance in a `set` or use it as a `dict` key, does it
raise `TypeError`. Both of the 2 sites this found
(`tests/test_advisory.py`'s `HostileEquality`,
`tests/test_alert_workload.py`'s `Hostile`) are "hostile" test doubles
whose entire purpose is to raise `AssertionError` if their `__eq__` is
ever invoked by the code under test — neither is currently used as a
hashable key, so this is a latent risk rather than a bug hit today, the
same shape as RUF012's and RUF009's "not a current bug, but closes a real
risk class" reasoning. Both got the same fix: `__hash__ =
object.__hash__`, restoring the identity-based hash the class would have
had for free had `__eq__` never been overridden. Confirmed by hand, not
assumed from the rule's wording: `object.__hash__` is implemented without
calling `__eq__` at all, so adding it back cannot trip either class's
"raise if touched" assertion, and a quick interactive check
(`hash(instance)` and putting an instance in a `set`) confirmed both now
work exactly as a never-overridden `__eq__` class would.

B028 (`no-explicit-stacklevel`, from flake8-bugbear) flags a
`warnings.warn(...)` call with no explicit `stacklevel`. The default,
`stacklevel=1`, blames the exact line the `warn()` call sits on — correct
when that call is at the top level of the code the warning concerns, and
wrong when it is issued from inside a helper, where the useful location is
the caller, not the helper's own internals. Ruff's own suggested fix is a
blanket `stacklevel=2`, and ruff marks it unsafe for exactly this reason —
its own rule description says the right value can be higher than 2, or,
as this pass found, that the right value can be lower: the 2 sites needed
opposite answers, decided by reading each call's context rather than
applying the suggested default uniformly.
`tests/test_local_install.py`'s `warning_fallback` function stands in for
the real `getpass.getpass`, called by `local_install`'s own code when
asking for a password; `stacklevel=2` here is not a guess but a match to
the exact call shape of CPython's own `getpass.fallback_getpass`, which
this test deliberately simulates (read from the installed interpreter's
own `getpass` module source to confirm). `tests/test_stage0_confinement.py`'s
`warnings.warn(...)` sits directly in the test function's own body with no
helper to skip past, so the correct value is the explicit `stacklevel=1`:
ruff's blanket `stacklevel=2` suggestion would have wrongly pushed the
blamed line up into pytest's own internal call machinery. Confirmed
empirically, not by inspection alone — a small script comparing
`warnings.catch_warnings()`'s recorded line number under both values from
a function called by another function matched the reasoning exactly
(`stacklevel=1`: the inner call site; `stacklevel=2`: the outer caller) —
and the pytest warnings summary for the fixed test shows the warning still
attributed to its own line, not pytest's runner.

PLW2901 (`redefined-loop-name`, from pylint) flags a `for` loop that
reassigns its own target name inside the loop body. The common idiom this
catches — `for line in lines: line = line.strip()`, then using the
stripped form for the rest of the loop — is usually harmless, but it
silently discards the pre-transform value for the rest of that iteration;
a later edit to the loop body that needs the original value back would
not get it, and would not be told why. Ruff offers no autofix for this
rule at all, so all 39 sites (23 in `megalodon/`/`tools/`, 16 in `tests/`)
were read individually rather than pattern-matched. Most are the plain
idiom above, fixed by renaming the loop's own target (typically to
`raw_<name>`) and reading the pre-transform value from that name wherever
it was still needed, with the transformed value kept under the original
name for the rest of the body. Two sites needed closer attention, because
the rule's blanket "just rename it" shape would have silently changed
behavior:

`megalodon/retained_history.py`'s pagination loop unpacks `(entry,
maximum)` from its source list and reassigns `maximum` to a freshly
queried value inside a `try`. That reassignment sits deliberately where
it does: if the fresh query raises before the assignment completes,
Python's assignment statement never rebinds `maximum` — nothing changed,
not even a conditional check here — so the `except` block's `maximum or 0`
still reads the loop's own original per-entry estimate, recovering a
usable fallback from a failed query for free. Renaming the loop's target
alone would have broken that fallback (the `except` block would read an
undefined name instead). The fix instead gives the estimate its own name
(`estimated_maximum`) and assigns `maximum = estimated_maximum` as the
first line of the loop body, before the `try` — the exact same fallback,
now reached by an explicit assignment instead of an implicit "the
reassignment didn't happen" — confirmed by running both control-flow
shapes side by side against the same inputs (a successful case and one
that raises) and diffing their outputs.

`megalodon/response_engine.py`'s `_entities` helper loops over raw entity
values and only rewrites `item` on one of two branches (normalizing an
address), leaving it untouched on the other (any other entity kind). A
bare rename of the loop target would have left the untouched branch
reading a now-undefined name. The fix carries the original value forward
explicitly (`item = raw_item`) before the conditional, so the untouched
branch keeps exactly the value it always used, and the address branch
still overwrites `item` the same way it did before — confirmed the same
way, by running the original and refactored versions against a mixed
input (valid and invalid addresses, plus non-address entity kinds) and
diffing the results.

RUF012 (mutable-class-default, ruff-specific) flags a mutable literal
(`{}`, `[]`, `set()`) assigned directly as a class-body attribute — the
class-level analog of the classic "mutable default argument" bug, since the
object is constructed once at class-definition time and shared by every
instance (or, for a plain class attribute, simply lives on the class itself)
unless something is careful to reassign rather than mutate it. This pass
found exactly 6 sites, all on ordinary classes (none decorated
`@dataclass`, where the equivalent risk is instead caught by B008/the
dataclass-field machinery, not RUF012):
`TrafficDashboardStore._AUTHORIZED_READS` in
`megalodon/dashboard_traffic.py`, `DashboardStore._AUTHORIZED_READS` in
`megalodon/storage.py`, and `ThreatDetector._DNS_METHODS` and
`ThreatDetector._STATE_MAPS` in `megalodon/threat_detector.py` are all
read-only lookup tables that are never mutated after class definition —
sibling tuple constants on the same classes (`EVENT_FIELDS`,
`INGESTION_RUN_FIELDS`) were correctly left unflagged because tuples are
immutable. `FakeConnection.instances` in `tests/test_qwen_advisory.py` and
`Receiver.bodies` in `tests/test_tamper.py` are test-double accumulators
that look more dangerous (shared mutable list, intended to collect
per-test state) but were confirmed, by reading each file, to always be
reset to a fresh list (`FakeConnection.instances = []`,
`Receiver.bodies = []`) by a fixture or test before any use — the sharing
RUF012 warns about never actually happens across test runs. Because every
site was already safe in practice, the fix at each one is
`typing.ClassVar[...]` rather than any restructuring: this is a type-only
annotation, changing nothing at runtime, that tells both ruff and a human
reader "this is deliberately one object shared by the class, not a
per-instance default" — while leaving the rule enabled to catch a real
future case where a mutable class attribute is added without that
annotation and without the safety properties documented above.

RUF059 (unused-unpacked-variable, ruff-specific) covers a gap pyflakes'
F841 leaves open: F841 flags an unused plain local variable, but not a
name bound by tuple/sequence unpacking (`a, b = f()`), so a value that is
silently never used after being destructured gets no warning at all — a
field quietly never checked, or an error code quietly never surfaced,
neither of which a human reviewer is likely to notice in a long
assignment. This pass found 111 sites (6 in `megalodon`/`tools`, the rest
in `tests`) and reviewed every one by hand rather than trusting the
autofix blindly. The dominant pattern in `tests/` is the same destructuring
idiom repeated throughout the suite: a helper returns a fixed-shape tuple
(for example a `(done, said, ran, asked)` quadruple from a guided-review
driver, or `(app, release, target)` from a managed-install fixture), and
an individual test destructures the whole shape for readability even
though it only asserts on one or two of the fields — exactly the case the
rule's own fix exists for. Three production sites are similarly inert:
`BTF.offsets`'s inner `walk` in `megalodon/connect_trace.py` unpacks a
type's `kind` only to recurse into a different type's kind two lines
later; `_tokens` in `megalodon/package_sources.py` unpacks a regex match's
line-comment group purely to let that branch fall through and discard
it, matching the function's own "with comments removed" docstring; and
`card` in `tools/render_wiki_showcase.py` destructures a box's `right`/
`bottom` only to pass the whole box, unmodified, to the drawing call two
lines later. Two sites in `megalodon/ebpf_watch.py`'s `Bpf.info` discard
the `errno` a failed `bpf()` syscall returns, which is less informative
than the same class's `ids()` method (which does inspect its error for
`ENOENT`) but not wrong: `info()` already treats any negative result as
"not found" and returns `None` uniformly. One site, in
`megalodon/timeline.py`'s `_matches`, discards the entity-kind half of a
`"kind:value"` pair before falling back to a bare value comparison against
an event's `target` — worth a human's attention as a possible cross-kind
value collision in incident-timeline correlation, flagged here rather than
quietly fixed, since any behavior change there needs its own investigation
and tests, separate from this lint-only change. Every site's actual fix is
the rule's own suggested one: prefix the unused name with an underscore,
a pure rename with no runtime behavior difference, applied via
`ruff --fix --unsafe-fixes` and then reviewed site by site against this
accounting (two sites the first autofix pass missed, because an earlier
binding of the same name was dead on arrival once a later binding in the
same scope was renamed, were caught by re-running the rule to a fixed
point and fixed by hand).

RUF043 (pytest-raises-ambiguous-pattern, ruff-specific) flags a
`pytest.raises(..., match="...")` pattern that is not written as a raw
string or passed through `re.escape()`, because `match=` is always matched
as a regular expression, never as a literal string — a plain string
containing regex metacharacters is ambiguous about whether the author
knew that, and a wrong guess there can leave a test silently checking the
wrong thing (or nothing at all) without ever failing loudly. This pass
found 316 sites across 50 test files (no production file uses
`pytest.raises`), and every pattern was checked, not just counted: the
overwhelming majority are `^EXACT_ERROR_CODE$` anchors over plain
identifier-shaped text (letters, digits, underscores, colons) that
contains no regex metacharacters besides the anchors themselves, so
interpreting them as regex or as literal text produces an identical
match; one family of sites (`storage.py`'s `DASHBOARD_STORE:(...)` checks)
uses a genuine `(A|B)` alternation, deliberately matching either of two
acceptable messages. No pattern contains a backslash or is built as an
f-string, so turning every one into a raw string — the rule's own
suggested fix, applied by locating each exact span from `ruff`'s own
JSON output and inserting the `r` prefix mechanically rather than
hand-editing 316 call sites — changes no runtime behavior: it only makes
explicit, for every site, that the regex interpretation already in effect
is the one its author intended. This is the same annotation-only shape as
RUF012 and RUF059: nothing here was a latent bug, and the fix exists to
keep the rule useful for catching a real ambiguous pattern introduced
later.

RUF009 (function-call-in-dataclass-default-argument, ruff-specific) is
the dataclass-field counterpart of the B008 default-argument risk
surveyed and rejected earlier in this section: calling a constructor
directly as a dataclass field's default (`field: T = T()`, instead of
`field(default_factory=T)`) evaluates that call exactly once, at
class-definition time, so every instance that does not override the
field shares the identical constructed object — the dataclass-field
analog of the classic "mutable default argument" bug, and of RUF012's
class-attribute version of the same risk. This found exactly one site,
`Policy.campaign` in `megalodon/response_engine.py`
(`campaign: campaigns.Settings = campaigns.Settings()`). It was already
safe in practice: `campaign.Settings` is itself `@dataclass(frozen=True)`
with only `bool`, `int`, and `tuple` fields, so every `Policy` instance
sharing the identical constructed `Settings()` object is behaviorally
indistinguishable from each getting its own — nothing can mutate it in
place, and nothing reassigns it on a frozen instance. The fix switches it
to `field(default_factory=campaigns.Settings)` anyway: the idiomatic,
zero-risk form every other mutable-shaped default in the same class
(`sources`, `source_minutes`) already uses, which gives each instance its
own object and closes the class of risk the B008 writeup noted does not
apply here only because nothing happened to call a constructor this way
yet.

RUF021 (parenthesize-chained-operators, ruff-specific) flags a chain
mixing `and` and `or` without parentheses around the `and` subexpression.
Python's grammar always binds `and` tighter than `or`, so every site this
rule finds already behaves exactly as the parenthesized form would — this
is a human-misreading risk, not a current bug: a dense, multi-clause
validation condition (this codebase's existing style, following the same
"no pycodestyle" rationale recorded above) is easy to misjudge when a
future edit adds or removes a clause without noticing which operator a
term was actually grouped under. This pass found 18 sites, 16 in
`megalodon/` (`ai_broker.py`, `binary_integrity.py`,
`companion_automation.py`, `exposed_secrets.py`, `flow_ingestion.py`,
`listener_watch.py`, `managed_receipts.py`, `offline/tshark.py`,
`offline/zeek.py`, `siem_export.py`, `support_config.py`, `timeline.py`)
and 2 in `tests/test_installed_recovery_evidence.py`. Every site was fixed
with `ruff`'s own plain safe-fix (not `--unsafe-fixes`) — ruff itself
marks this fix safe, since the parenthesization is a structural no-op
given Python's fixed precedence — and the resulting 18-line diff was then
reviewed site by site to confirm each change really is only the added
parentheses and nothing else.

This is a lint-tool acquisition lock, not a runtime dependency, SBOM, or
provenance receipt. `ruff` is also available as the `lint` optional-dependency
extra (`pip install -e ".[lint]"`) for a matching local developer install.
Maintenance follows the same rule as the other profiles: verify the exact wheel
on its recorded PyPI page, review its changelog, and rerun lint plus full CI
before accepting an updated pin.

## Hash-verified browser-test profile

`constraints/browser-linux-cp311.txt` composes the existing thirteen-wheel
`test-linux-cp311.txt` requirements through one fixed relative `-r` include, plus
two exact browser wheels: Playwright 1.66.0 and greenlet 3.5.6.
The reviewed Linux installation requires no pyee pin.
The Playwright wheel is admitted with an accompanying exact-byte native-focus
driver-profile review; its hash and filename come from the exact PyPI page
recorded beside the pin.
Reusing the test profile keeps shared dependency identities in one place.

The browser job requires Linux glibc x86_64 / CPython 3.11. After its existing
pip prerequisite, it acquires all fifteen wheels into a fresh separate directory
with mandatory hashes, wheel-only policy, no cache, and dependency resolution.
It records both requirements-file digests and the wheel digests, then performs
hash-required force-reinstallation with index lookup disabled. The subsequent
local editable install retains build isolation and dependency resolution, using
only this verified wheelhouse for pip's backend requirements. A missing include,
new dependency, incompatible wheel, or bad hash fails before acceptance starts;
there is no source-build or index fallback. Both composition files are packaged
and byte-compared in the sdist; CPython 3.12 does not install the browser profile.

This lock verifies the distributed Playwright wheel before the version-pinned
`playwright-1.66.0-native-focus-v1` helper checks and copies its driver module.
It does not replace that helper's exact-byte checks or modify its one-setting
native-focus correction. The real application still must pass all browser
assertions. `PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1`, the prepared Chrome binary,
Openbox readiness, sandbox request, native visibility observations, failure
propagation, and test deadlines remain unchanged. No browser download is added.

Static tests protect composition, exact artifacts, source packaging, verification
order, and the isolated editable boundary. Offline real-pip fixtures separately
prove relative inclusion from another working directory and refusal of a missing
include, missing child hash, or altered included wheel. Those synthetic probes
install nothing and make no index request. Hosted execution must additionally
show fifteen real wheel matches, the staged editable backend, and complete
browser, ordinary test, and packaging receipts for the exact candidate.

This closes the declared Python wheel inputs for the three deterministic jobs,
not their whole execution environments. Python/pip bootstrap, ambient installed
packages/plugins, external Node, the OS and apt repositories, Chrome, Xvfb and
Openbox remain separate provenance/isolation work. The Playwright wheel digest
covers its bundled driver files, not independently authenticated upstream
components. Acquisition uses network; index-free pip use is not OS-level egress
containment. Hash identity is not a publisher signature or package-safety verdict.
Do not widen hashes or change the native-focus digests to clear a failure;
review an update across both composed profiles and the driver helper first.
Normal MEGALODON operation still requires no Playwright, provider account,
subscription, cloud service, or new runtime dependency.

## Compatibility drift lane

.github/workflows/compatibility-drift.yml runs weekly and by manual dispatch.
It deliberately resolves the declared ranges without constraints/ci.txt,
compiles and tests the repository, and builds temporary distributions without
uploading or publishing them. It is not a required check and does not change
the ruleset. A drift failure is a maintenance signal, not permission to weaken a
required check or update constraints automatically.

Action references in every workflow remain full commit SHAs, checkout credentials
are disabled, and the build/test workflow permissions stay read-only. Updating
an action, constraint, Python version, or runner requires a separate reviewed
change with the exact observed run and any new compatibility or security evidence
recorded.

## Source-only CodeQL scanning

`.github/workflows/codeql.yml` uses the pinned CodeQL v4 action to analyze the
checked-out Python source on pull requests targeting `main` and on pushes to
`main`. It deliberately selects `build-mode: none`, so the workflow does not
install dependencies, build distributions, run the test suite, invoke a
MEGALODON command, or launch a MEGALODON analyzer. The checkout remains
read-only from the workflow's perspective: persisted Git credentials are
disabled, and the only write permission is `security-events: write`, which
CodeQL needs to upload its analysis result to GitHub's code-scanning surface.

The pinned action revision and this source-only shape are regression-checked in
`tests/test_repository_hygiene.py`. A CodeQL result is static-analysis input,
not a secret/history scan, dependency-vulnerability inventory, independent
review, release receipt, or proof that every execution path is safe. Findings
need exact-head human triage; a clean result does not authorize a merge,
deployment, publication, live capture, alert delivery, or any other product
authority.

## Bounded update intake

`.github/dependabot.yml` asks GitHub's native Dependabot service to open review
pull requests for the root Python package metadata on Tuesday and GitHub Actions
references on Wednesday. Both schedules are weekly at 04:17 UTC, target only
`main`, allow at most three open pull requests per ecosystem, and disable
automatic rebases. The configuration supplies no registry, credential, reviewer,
assignee, label, or auto-merge path. It does not grant workflow write permission
or add a new repository workflow. A generated pull request is still subject to
the repository's existing `pull_request` checks.

Since December 15, 2026 each ecosystem groups its scheduled version updates into
one pull request (`python-locks`, `github-actions`) and its security updates into
a second group (`python-security`, `github-actions-security`). Separate per-package
pull requests each failed the same inventory and lock checks and each needed its
own qualification; [#1490](https://github.com/bartytime4life/MEGALODON/pull/1490)
(Ruff) and [#1491](https://github.com/bartytime4life/MEGALODON/pull/1491)
(Playwright) were both replaced by maintainer pull requests (#1499, #1502). One
weekly group means one qualification pass and one inventory regeneration. The
all-actions group also keeps `github/codeql-action/init` and `analyze` on one SHA,
as the previous CodeQL-only group did. A seven-day `cooldown` holds back
version updates until a release has been public for a week, so a compromised or
quickly withdrawn upstream release is less likely to reach review. GitHub does
not apply cooldown to security updates, which still open as soon as an advisory
matches. Commit titles are now `deps: …` instead of the redundant `deps(deps): …`.

For Python metadata, `increase-if-necessary` may propose a declared range change
when the current declaration excludes an available version. It does not safely
regenerate the repository's platform-specific hash locks: Dependabot writes every
platform's hash onto the pin, leaves the wheel filename comment unchanged, and does
not refresh `contracts/build-inputs/v1/inventory.json`. A Python update pull
request is therefore only an intake signal: it is expected to fail the existing
lock-shape, `BUILD_INPUT_INVENTORY` or hosted acquisition checks until a maintainer
verifies exact wheel identity and dependency closure, updates every affected
profile in the same reviewed change, and records the new evidence. Never weaken
hashes or add an alternate artifact merely to make an automated proposal green.

`tools/refresh_lock_pin.py` does the mechanical part of that qualification for
one package at a time, on a maintainer branch:

```sh
python tools/refresh_lock_pin.py playwright 1.66.0
```

It reads PyPI's JSON metadata for that exact version, refuses a yanked release,
and for every `constraints/*-linux-cp3*.txt` lock that names the package selects
the one Linux glibc x86_64 wheel for that profile's CPython, preferring the tags of
the wheel the lock already names. When several wheels fit it refuses and asks for
`--wheel FILENAME`. It then rewrites the pin with that single hash and its
filename/source-page comment, moves exact `name==old` entries in
`constraints/ci.txt` and `pyproject.toml`, regenerates the build-input inventory,
and lists tracked lines that still name the old version (docs, parity tests). On
the Ruff 0.17.7 and Playwright 1.66.0 updates it reproduced the hashes and
inventory that #1499 and #1502 committed by hand. `--pypi-json` accepts a saved
metadata file for offline use. The helper installs nothing, uses no index or
credential setting, and makes no safety judgement: upstream review, closure
changes, the remaining lines it lists, the parity tests and the hosted
acquisition log stay with the maintainer, as above.

For Actions, Dependabot may propose changing a checked-in action reference. The
existing repository-hygiene test still requires every resulting `uses` value to
be one full 40-character commit SHA and every checkout to keep
`persist-credentials: false`; a tag or shortened reference fails CI. The update
must also preserve read-only workflow permissions, job names, constraints,
timeouts, and the separation of required and compatibility lanes.

Dependabot authorship is not independent security approval, passing CI is not
merge authorization, and an update pull request is not a release/provenance
receipt. A human must review upstream changes and the exact candidate tree. The
repository ruleset and independent-review gate remain separate controls.

## Boundaries

These workflows run package-installation/build/test activity in GitHub Actions.
That setup-time network access is separate from normal MEGALODON operation, which
remains local-first, loopback-only, observe-only by default, and free of required
runtime egress. No dependency or action update enables live capture, firewall
application, alert delivery, remote dashboard access, telemetry upload, or model
authority.
