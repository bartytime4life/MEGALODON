# Contributing to MEGALODON

## What should a reviewer be able to reproduce?

Show one observation, the rule or comparison that used it, and a case where the conclusion must remain unknown. For example, pair a supplier notice with missing local inventory. For an AI explanation, include the cited evidence and an unsupported assertion the checker must refuse. Use synthetic examples. Follow the [shared review rules](AGENTS.md) and identify the exact build before updating a capability claim.

> Start with the [field guide](docs/README.md), [current evidence boundaries](docs/current-state.md), and [complete documentation catalog](docs/documentation-map.md). Edit Wiki source in `docs/wiki/`; preserve dated evidence and distinguish technical checks from human approval.

### Keep setup and Wiki claims aligned

When a setup pin moves, compare the package version **at the pin** with the version on the proposed branch. Check the [README commands](README.md), [installation guide](INSTALL.md), [build comparison](docs/current-state.md#which-build-am-i-reading) and [Wiki quick start](docs/wiki/quick-start.md) together. Preserve dated results with their original tree and run links. Record native checks separately from synthetic examples.

MEGALODON is a local metadata-analysis application, not a remote administration
console. A contribution must improve useful evidence without silently increasing
execution authority. Start with the [README](README.md), the
[integration contract](docs/integration-hub.md), and the
[dashboard HTTP contract](docs/dashboard-http-contract.md).

### Test desktop update changes

[Update MEGALODON](docs/updating.md#linux-application-only) changes the managed desktop. It leaves your development checkout alone. Test the HUD handoff from the checkout root with the project test environment active.

```bash
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -q tests/test_dashboard_settings.py tests/test_dashboard_update_handoff.py tests/test_ubuntu_update.py tests/test_support_startup.py tests/test_desktop_maintenance.py
```

Keep the app-only and Ubuntu assistant choices separate. Verify both fixed argument lists with the fake launcher. A launch request cannot establish installation. On a disposable managed Ubuntu desktop, open **Update MEGALODON**, confirm the **1** prompt and cancel with Enter. Check the selected release stayed unchanged.

## Documentation maintenance

Use [current state](docs/current-state.md) for the dated source orientation and
[the complete catalog](docs/documentation-map.md) for all tracked Markdown.
Correct maintained task guides, catalog counts, request/receipt descriptions and
Wiki source together. Preserve original pins, hashes, counts and decisions in
dated records; add a current pointer when their old queue or deployment claims
could be mistaken for present state. Supplied plans are design input, never
installation, model, sensor, firewall or release authority.

For documentation-only work, validate local file links and heading anchors,
run the existing documentation/Wiki tests and affected static command smokes,
and record omissions. Do not regenerate historical audit or browser receipts
as if a prose edit had rerun those experiments. Wiki publication on main is a
separate workflow; a draft PR is not a published Wiki or an installed upgrade.

Before reassessing the [coverage ledger](docs/cybersecurity-coverage.md), run
`python tools/claim_check.py`. It confirms that every cited local file exists, names
the kind of evidence behind each status, and lists the rows whose cited files changed
since the assessed commit, so a reassessment starts from what moved. It changes no
classification.

## Add a changelog entry

Add one line to [CHANGELOG.md](CHANGELOG.md) in each pull request that changes what somebody can do or read. Say what they can now do, and link the pull request and the guide. `python tools/changelog_gap.py` lists merges on `main` that are newer than the changelog's cutoff. It only reports. After adding the missing ones, move the cutoff line to the last commit you covered.

## Check what will be public

Keep private AI links, local profile names, prompts and host details out of
commits and pull requests. Review generated footers and hidden Markdown
comments too. Use the [local draft check](docs/repository-hygiene.md#before-you-publish)
on commit messages before pushing and on the final title and body before submission.

## Establish the exact baseline

Record the current main commit, the working branch head, relevant open issues,
and overlapping pull requests before changing code. A Drive plan is design input;
GitHub source, checks, and submitted reviews determine implementation state.
Retain historical checkpoints rather than rewriting them as current evidence.

Keep one coherent review surface per PR. Describe the defect or operator task,
what changes, the negative controls, and what remains unproved. Mark proposed work
as draft. A merged commit, green workflow, automated comment, or author statement
is not independently attributable approval. Closed [issue #3](https://github.com/bartytime4life/MEGALODON/issues/3)
records the owner-directed AI-reviewed workflow and its `not planned` disposition.
It did not establish a server-enforced independent-human approval floor. Preserve
strict CI and explicit PR-numbered owner merge decisions; operational independent
acceptance remains separate. Do not change issue dispositions or rulesets as a
side effect of a code cleanup.

## Development environment

Use the Python versions exercised by `.github/workflows/ci.yml`; do not silently
raise the runtime floor. In a trusted checkout on Linux, create an isolated
virtual environment and install development dependencies explicitly:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[test]"
.venv/bin/python -m pip check
.venv/bin/python -m compileall -q megalodon tests
.venv/bin/python -m pytest -q
```

The suite pins umask `022` for every test through `tests/conftest.py`, matching
the hosted runners. Ubuntu desktops with user private groups default to `0002`;
without the pin, directories the tests create would inherit group-write and the
owner-only ancestry checks would refuse them. Tests that need another umask set
and restore their own.

This installation can access package indexes. That setup action is distinct from
normal application operation, which must not acquire a required vendor account,
secret, subscription, cloud service, or outbound integration connection.

For the reviewed Linux dependency versions, add the checked-in CI constraints
while retaining the same test extra:

```bash
.venv/bin/python -m pip install -c constraints/ci.txt -e ".[test]"
```

`constraints/ci.txt` is evidence-bound to the reviewed Ubuntu CI toolchain; it is
not a runtime lockfile or a native-Windows compatibility claim. The scheduled
compatibility-drift workflow intentionally omits it and is non-required discovery
work, so a newly released compatible tool is reported separately before any
constraints change.
Do not install the capture extra or launch an analyzer merely to run unit tests.
The command above selects versions only. The CI wheel hashes, platform checks,
and index-free build preparation are defined in the
[dependency policy](docs/dependency-policy.md); this command does not reproduce
those artifact-verification steps.

For native Windows development, use an isolated environment without changing
PowerShell execution policy or enabling unsupported capture:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[test]"
.\.venv\Scripts\python.exe -m pytest -q
```

These commands are a developer setup, **not a native Windows acceptance receipt**.
Linux/guest execution does not prove Windows ACL, SQLite locking, process cleanup,
or browser behavior. Preserve that distinction in reports.

## Contribution boundaries

The local Linux HUD is the sole supported application. Its data views are
read-only; Setup, reporting, storage policy and reviewed local defense use
separate fixed, protected action endpoints. Preserve same-origin checks,
per-service action tokens, bounded bodies and OS authorization. Do not add an
arbitrary shell, remote administration, model-issued commands or hidden authority.
Optional capabilities must remain visibly optional. Report installed, configured,
running and accepted-data states separately. Use the installer for lifecycle
changes and preserve evidence, settings and rollback during upgrades.

Use versioned, bounded inputs and fixed diagnostic categories. Preserve units,
source kind, accepted/rejected counts, completeness, redaction, and terminal
status. Flow counts are not packet counts; registrations are not observations;
detection counters are not incident identities; API reachability is not sensor
health. Never turn a display label into an authorization decision.

The [Stage 0 boundary](docs/offline-analysis.md#stage-0-application-entry-fence--issue-750)
has a process-local application latch and, for the fresh Linux x86-64 status
command, an additional kernel filter. Trusted launch code selects the mode
before effectful construction. Imports and initialization before the filter,
inherited writable descriptors, other processes and other architectures need
their own evidence. Ordinary installed-runtime permissions remain separate.

Synthetic fixtures and redistributable public reference material belong in the
repository only with their existing schema, provenance, integrity, size, and
packaging rules. Real captures, private paths, credentials, personal telemetry,
working databases, generated reports, and installed-tool receipts with sensitive
content do not belong in a public test fixture.

## Reviewing an upstream change

Describe which feature uses the component and whether it is included in the
wheel, resolved as an optional package, used only to build or test, or supplied
separately. Record the upstream revision, support information, license or
usage terms, relevant configuration and evidence date. Use the
[component review questions](docs/open-source-review.md#component-review)
to flag missing information. Say what would change if support ended.

When reporting an ordinary upstream documentation problem, prepare a minimal
public example without local paths or private data. Follow [the reporting
policy](SECURITY.md) for sensitive matters. A prepared contribution still
requires a separate publication decision.

## Licensing contributions

MEGALODON is licensed under the [Apache License, Version 2.0](LICENSE). Unless
you explicitly mark a submission as "Not a Contribution," a contribution
intentionally submitted for inclusion is provided under the terms described in
Section 5 of that license. Do not add or bundle third-party code, data, models,
fonts, or media without recording its exact source, version, license, required
notices, and distribution boundary. A new bundled or core dependency requires
a fresh license review; do not infer compatibility from an SPDX label alone.

## Validation and review evidence

For dashboard changes, run both existing and new behavior tests:

```bash
python -m pytest -q tests/test_dashboard.py tests/test_dashboard_boundaries.py
```

Node must be available for browserless JavaScript behavior checks. A skipped Node
harness is missing coverage, not a pass. The full repository suite and the current
wheel/sdist jobs remain necessary: moving an asset into a Python module must work
from an installed distribution, not only from a checkout.

Test success, empty results, malformed types, bounds, duplicate arguments,
unavailable dependencies, stale preservation, timeout, retry, and refusal before
side effects. Prefer tests against stable public behavior to matching source text.
Keep one final dashboard bootstrap call so behavior harnesses can disable startup
without altering the code under test.

For changing selections or searches, bind every completion and error to both
the requested entity/query and a monotonic view revision. Cover A-to-B-to-A
navigation, edits during a request, failure after a newer success, deselection
and retry. Polling must preserve focused controls, unsaved choices and disclosure
state; a failed read must invalidate current status without erasing independently
observed sources. The focused guidance, intelligence and Setup behavior suites
are `tests/test_dashboard_guided_overview.py`,
`tests/test_dashboard_intelligence_ui.py` and
`tests/test_dashboard_support_config_ui.py`. These complement the dashboard and
boundary tests above; they do not replace the full suite or rendered-browser work.

The [operator runbook](docs/dashboard-operations.md) defines rendered-browser
checks. Node mocks do not measure layout, contrast, screen-reader output, platform
privacy, or installed-tool containment. Report those evidence classes separately.
A PR receipt should identify exact commit, commands, environment, outcomes,
skips, hosted run IDs, and remaining acceptance gates. Never upgrade local or
partial-checkout evidence into full-repository or native-platform proof.

## Controlled pytest execution in CI

Verifying dependency wheels does not prevent pytest from discovering unrelated
plugins already installed on a runner. The ordinary CI workflow therefore sets
`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, and clears `PYTEST_PLUGINS` and
`PYTEST_ADDOPTS` at workflow scope. This applies to both the Python 3.11 test run
and the Python 3.12 extracted-source tests. Built-in pytest fixtures and trusted
repository configuration still load; the repository's `-q` option is preserved.
Both invocations add `-ra` so nonpassing outcomes, including skip reasons, appear
in the terminal summary instead of an unidentified skipped-test count.

The Python 3.11 run, which is the required check `test`, uses
`python tools/run_tests_in_parts.py`. It runs the same tests in groups, one
group per processor and at most four at a time, with the same plugin policy and
`-ra`. It fails if a test fails, if a group is stopped, or if any file runs a
different number of tests than `pytest --collect-only` lists for it. The
extracted-source run still goes through the tests one after another. Use the
same command locally when you want the whole suite sooner.

From the repository root, after explicitly preparing your development environment,
the equivalent test-launch policy is:

```bash
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTEST_PLUGINS= PYTEST_ADDOPTS= \
  .venv/bin/python -m pytest -ra
```

Some Linux desktop sessions pass inheritable capabilities to child processes.
The real offline-triage acceptance test correctly refuses that process with
`CAPABILITY_FREE_PROCESS_REQUIRED`, even when the user is not root. On Linux
with `setpriv` available, remove those capabilities from the test child:

```bash
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTEST_PLUGINS= PYTEST_ADDOPTS= \
  setpriv --inh-caps=-all --ambient-caps=-all .venv/bin/python -m pytest -ra
```

This drops capabilities for the test process and its children; it does not
change the desktop session or weaken the application's privilege checks.

Run the suite as an ordinary user, as the hosted runners do. Several features
refuse root by design, and their tests fail when the suite runs as root, as it
does in some containers. These are the address-investigation and address-map
HTTP routes, the private model library, and the SQLite lock-preservation
acceptance tests. Such failures come from the root account, not the change
under test.

Leave pytest's temporary folder at its default under `/tmp`. On December 2,
2026, a run with `--basetemp` under the home folder failed ten tests that pass
at the default: Unix socket paths grow too long, cases that expect a program
in a temporary folder no longer see one, and Ubuntu's AppArmor profile stops
real TShark reading captures outside temporary folders. The
[run record](docs/current-state.md#local-suite-on-the-owners-pc) has the counts.

If a restricted runner reports `installation directory ancestry has an untrusted owner: /tmp`, the [installer test guide](docs/installer-lifecycle-evidence.md#synthetic-installer-tests-on-restricted-test-hosts) shows the explicitly synthetic run and its limits. Keep the default real-ownership run for native qualification.

The regression probes use real pytest with inert, temporary entry-point metadata.
They show that an autoload tripwire executes without the policy, is not imported
with it, and cannot return through inherited plugin/argument variables. They also
prove built-in fixtures still work, a known skip reason remains visible, and an
actual assertion failure still exits nonzero. Metadata discovery is restricted to
the synthetic distribution in each child process; no third-party package is
installed or fetched. These are plugin-loading tests, not full runner isolation.

Explicit `-p` options, repository `conftest.py` or `pytest_plugins` declarations,
Python startup hooks, imported packages, and the runner itself remain trusted
inputs. Any required external plugin must have a reviewed lock and explicit load
path, not a restoration of ambient autoload. This policy does not isolate all
installed packages, hash-lock Python/pip, disable product tests, certify the runner,
or authorize capture to eliminate an installed-tool skip. The browser and
compatibility-discovery workflows are unchanged. Developer plugin choices outside
CI remain explicit local choices; they do not alter the CI evidence requirements.

Primary behavior reference: [pytest plugin loading and autoload controls](https://docs.pytest.org/en/stable/how-to/plugins.html).

## Isolated source-distribution test environment

The separate Python 3.14 compatibility job uses a pinned Linux image and a
controlled test subset. Its dependencies and scope are in
[dependency policy](docs/dependency-policy.md). The full source and packaging
evidence retains its own Python lanes.

The Python 3.12 `wheel-smoke` job creates a fresh `sdist-venv` without
`--system-site-packages`. It refuses an existing directory or symlink rather
than reusing an environment. The existing verified test and build wheelhouses
supply its fourteen third-party dependencies; the shared `packaging` wheel
appears in both unchanged locks. Installation requires hashes, admits only
wheels, disables the index/cache, and retains dependency resolution. There is
no new download, version upgrade, or fallback to runner-installed packages.

Before installing the generated sdist, the job runs
`tools/check_sdist_environment.py` with the venv interpreter's `-I` flag. The
read-only check requires a real isolated interpreter, disabled user/system site
packages, and metadata origins inside that venv for every expected dependency.
It emits a bounded receipt or a nonzero fixed diagnostic, never raw paths or
package metadata. The helper itself is byte-compared with its sdist copy.
Python/pip bootstrap is still supplied by the runner and `ensurepip`; pip's
version is reported, not newly pinned or upgraded by this step.

The two packaging run blocks clear inherited `PYTHONPATH`/`PYTHONHOME` and disable
user-site loading. The extracted-source pytest run still deliberately imports
MEGALODON from the extracted sdist, not the original checkout; its full selection,
plugin policy and `-ra` skip report are unchanged. Separately, an isolated import
outside either source tree must resolve the installed MEGALODON package inside
`sdist-venv` before the existing installed-command smokes execute. Do not describe
the extracted-source test run as a full installed-wheel test suite.

Regression tests cover changed workflow ordering and weakened flags, missing or
external dependency metadata, and actual temporary virtual environments with
synthetic metadata only. These fixtures fetch/install no third-party package.
The exact-head hosted result must additionally prove both real hashed lock
installations, the fourteen-dependency origin receipt, installed-project origin,
full source tests and unchanged browser acceptance. Missing installed-TShark
acceptance remains a visible skip, not permission to enable capture.

This closes source-distribution environment inheritance only. The outer build,
Python 3.11 and browser environments, approved package code/startup hooks,
Python/pip and OS provenance remain trusted and separately reviewable. Metadata
location is not code-integrity or publisher-authenticity verification, and a
virtual environment is not process/network containment or a reproducible-build
attestation. All product, sensor, firewall and release authority is unchanged.

Primary references: [Python virtual environments](https://docs.python.org/3.12/library/venv.html)
and [pip secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/).

## Generated Wiki ownership

The Wiki publisher projects `docs/wiki/*.md`, `_Sidebar.md`, and `_Footer.md`
into a temporary Wiki checkout. `tools/sync_wiki_pages.py` records generated
page names and SHA-256 digests in `.megalodon-wiki-pages.json` inside that Wiki.
On later publications, a removed or renamed source page is deleted only when
its old generated bytes still match the recorded digest. An edited obsolete
page stops publication before any page changes; reconcile that page explicitly
before retrying. Unrelated manually maintained pages remain untouched.

The first publication with this helper adopts only the current generated page
names. Older orphan pages have no ownership record and remain for explicit
maintainer cleanup; the helper does not infer ownership from filenames or page
contents. Current generated names remain source-controlled and are replaced by
`docs/wiki` content, including on first adoption. Edit those pages in the source
repository rather than through the Wiki editor.

The helper preflights names, ownership and affected paths, refuses symlinks and
nonregular inputs, then writes the ownership manifest last. It expects exclusive
use of trusted local directories. Filesystem failure can leave that disposable
checkout partially updated; the shell stops without committing or pushing.
It provides no network, Git or publication operation itself. The shell validation
mode exercises the same helper against an empty disposable checkout, so incoming
page-policy failures are caught before publication. Verify locally with:

```bash
python -m pytest -q tests/test_wiki_sync.py
bash .github/scripts/sync-wiki.sh --validate
```

The offline tests cover adoption, pruning, preservation and refusal, plus the
publish shell path against a temporary local bare Git repository. They do not
contact GitHub or certify a hosted publication.

## Connection design and dated review

The [connection advancement plan](docs/connection-advancement-plan.md) is
**PROPOSED**, not a runtime integration contract or source-admission decision.
It separates capability, loaded evidence, and action authority, and prohibits
raw-input or payload-derived hashes as a retention workaround.

The [source-pinned correction review](docs/repository-review-2026-09-11.md)
records the original ZIP preparation separately from GitHub delivery. The
[Reference Library implementation and recovery runbook in PR #91](https://github.com/bartytime4life/MEGALODON/pull/91)
were delivered by merged PR #91 at `1b16069e430b539f9677c616a5f61c597fd0bec2`.
Its dated checks remain evidence for that revision; refresh the current source
and checks before relying on later behavior.
