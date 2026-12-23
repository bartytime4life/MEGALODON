# MEGALODON testing guide for Codex and Claude Code

Use this shared guide for changes and reviews. Read [CONTRIBUTING.md](CONTRIBUTING.md)
for environment setup and [SPECIFICATION.md](SPECIFICATION.md) and
[SECURITY_REVIEW.md](SECURITY_REVIEW.md) for the intended behavior.
Keep the user's scope and approval boundaries in force.

## Describe the platform from evidence

MEGALODON means Malware Elimination Gateway And Layered Operations Defense Online Network.
The project is building and testing a Linux-first, local-first cyber defense
platform with AI assistance under evaluation. Keep the telemetry MVP contract
in force. Use the [capability record](docs/current-state.md#december-20-defense-platform) for context.

- Trace a claim to the producing code, its test and a revision. Distinguish a
  synthetic example, a saved observation and a native result. Mark missing
  coverage unknown. Never turn silence into a clean bill of health.
- For intelligence, name the source, date and exact identifier. A supplier
  statement needs independent local inventory evidence before it can describe
  this host. Separate file import, local export and external transmission.
- For AI, distinguish manual search, a runtime diagnostic and an evaluated
  answer. A model cannot establish a fact, permit sharing or authorize action.
  It may request a listed response through [guardian requests](docs/guardian.md);
  only the owner's approval of that exact request authorizes it.
- Keep Stage 0 offline, general AI UNBOUND and release HOLD. Preserve operator
  control, bounded metadata and loopback review. Never include packet contents
  or payload-derived hashes in examples, receipts or model inputs.

## Start with a reproducible claim

- Record the repository, PR base and head commits, working tree changes, OS,
  Python version and relevant tool versions. Check the destination branch
  directly after a merge, especially when a PR targets another PR.
- Write the expected observable result before editing. For a fix, reproduce
  the failure on the original revision when possible. If reviewing independently,
  record your own result before consulting another assistant's conclusion.
- Use disposable paths, synthetic metadata and offline fixtures. Keep Stage 0
  offline, AI unbound and release acceptance on hold. Do not launch live capture,
  change a firewall, elevate privileges or send evidence to a model or service.
  Never include payloads, payload hashes, secrets or private logs in receipts.

## Run the smallest meaningful checks

From the repository root with the project test environment active, choose the
checks that exercise the changed path. This Linux example covers dashboard
file controls, Ubuntu notice preview and installer evidence.

```bash
git rev-parse HEAD 'HEAD^{tree}'
git status --short
python -V
python -m compileall -q megalodon tests
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -ra \
  tests/test_dashboard.py::test_dashboard_ui_has_accessible_read_only_states \
  tests/test_dashboard_intelligence_ui.py \
  tests/test_installer_lifecycle_evidence.py
python -m megalodon --help
```

- Dashboard changes should verify the assembled controls and resulting state.
  For example, an extra unnamed picker, a changed accepted format or an
  inspection control enabled too early should fail the picker check. Use an
  in-memory negative control and leave the checkout clean of temporary edits.
  Report browser interaction separately from markup or simulated JavaScript.
- For installer changes, check the native lifecycle workflow on the candidate.
  Verify the private empty database, then preservation of synthetic history
  through replacement, repair, rollback and uninstall. Receipt unit tests alone
  cannot establish a successful installation.
- For packaging changes, exercise the installed distribution outside the
  checkout and confirm the imported package path. Report source, unpacked
  source distribution and installed wheel results separately.
- For evaluation changes, record corpus identity, distinct cases, repeats,
  false alerts, misses and excluded cases. Repeated agreement measures
  consistency. Keep operational accuracy unknown without representative labels.

## Optional Linux HUD load comparison

With the test environment active, run from the checkout root as a regular user.

```bash
MEGALODON_TEST_HUD_LOAD=soak PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 \
  python -m pytest -s tests/test_support_config.py -k hud_refresh_and_cancel
```

Two loopback clients issue 300 status reads per cycle for 25 cycles on the
same server. Each cycle checks cancellation during a delayed synthetic model
reply. Use `MEGALODON_TEST_HUD_LOAD=1` for a single burst. No live model is
required. Five background review snapshots are stubbed.

Record the commit, Python version, allocator settings and address-space limit.
Compare runs in fresh processes with the same workload. Latencies cover HTTP
and JSON decoding. Linux memory, thread and descriptor samples include the
test clients and server in one process. Peaks cover the whole process lifetime.
Virtual address space can exceed resident memory. Report incomplete cycles
and errors alongside successful runs. A short run cannot rule out a leak.

## Report evidence and stop at the review boundary

For each environment, give the tested commit and tree, command or workflow
run URL, expected and observed outcome, pass/fail/skip counts, skip reasons
and remaining gate. Separate a test failure from a later missing artifact.
Mark an unavailable run unverified and a queued job pending. If the base moves,
compare the new tree and rerun affected checks before claiming compatibility.

Use an agent/* branch and a draft PR for authorized changes. Do not self-approve,
merge, deploy or change protections. Keep GitHub checks, independent human
review and owner workstation acceptance separate.
