# Exact-head evidence and the retired owner lifecycle gate

**December 11, 2026: the owner lifecycle gate is retired.** At a readback at
16:20 UTC, ruleset `22394782` ("Protect main Branch") required one status
check, `test` from GitHub Actions (integration `15368`), with strict
up-to-date enforcement. It no longer required `owner-lifecycle-gate/exact-head`.
The `owner-lifecycle-gate` workflow and its two test files were then removed.
A merge to `main` still needs a pull request, a passing `test` and a linear
history. No exact-commit owner record is required, and none is checked.

## Evidence manifest

`megalodon.exact-head-evidence/v1` binds an observation to a full commit and
tree, the exact commands and exit codes, retained artifact digests, collector,
acceptance posture, and supersession state.

```bash
python tools/validate_exact_head_evidence.py \
  path/to/manifest.json \
  --current-head "$(git rev-parse HEAD)"
```

A manifest marked `current` is invalid unless the supplied observed head
matches. Release, deployment, and host authority are fixed to `false`.
Independent acceptance requires an independent collector.

## The owner lifecycle gate (retired)

From December 2 to December 11, 2026, a trusted `pull_request_target` and
`issue_comment` workflow read the pull request's comments. It posted the commit
status `owner-lifecycle-gate/exact-head`, which the ruleset required. The
status was `success` only for an unrevoked owner comment naming the PR's exact
head:

```text
MEGALODON-OWNER-AUTHORIZATION-V1
head: <40-character PR head>
scope: ready-and-merge
state: authorized
```

Each new head needed a new record. With strict up-to-date enforcement, every
merge to `main` therefore sent each other open PR back for an update, a new
record and another `test` run. Its holds were the main reason ready PRs waited.

Its last design, procedures and readbacks are in git history. The workflow,
this document's earlier text and the tests that executed the workflow's reader
are at `main@91c157f1`:

- `.github/workflows/owner-lifecycle-gate.yml`
- `docs/exact-head-owner-lifecycle.md`
- `tests/test_owner_lifecycle_gate_contract.py`
- `tests/test_owner_lifecycle_history.py`

Commit statuses that it posted remain on the commits it evaluated. They are no
longer required and no longer mean anything to a merge. The guard that any
workflow reached by `pull_request_target`, `issue_comment` or `workflow_run` is
reviewed first stays, in `tests/test_privileged_workflow_inventory.py`. No such
workflow remains.

Retiring the gate grants no release, deployment, installation, model, sensor,
firewall or host-control authority. Those still need their own evidence and
approval.
