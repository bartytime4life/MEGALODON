# Exact-head evidence and owner lifecycle gate

Status at the December 2, 2026 readback: implemented workflow and evidence
contract, with `owner-lifecycle-gate/exact-head` required by the active main
ruleset alongside `test`. That required status is not an exclusive-writer
authorization boundary. No repository setting is changed by this documentation.

**December 3 follow-up:** GitHub blocked the PR event before the evaluator could
start. See [startup failures and recovery](#startup-failures-and-recovery) for
the observed policy diagnostic and the distinction from an authorization HOLD.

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

## Owner lifecycle comment

### Trusted execution

The gate listens to `pull_request_target` for PRs targeting `main` and to
PR `issue_comment` creation, edits and deletion. Authorization code is embedded
in the trusted default-branch workflow. There is no checkout, reusable workflow,
action, cache, downloaded artifact, PR script or PR-content expression in the
executable step. Python runs in isolated mode (`-I`), ignoring user-site,
current-directory and `PYTHON*` import overrides. PR data is consumed as JSON,
never as shell or Python source.
The token has only `issues: read`, `pull-requests: read`, and `statuses: write`
in that job; workflow-level permissions are empty. No contents permission or
repository-content API read is needed.

The reader additionally requires the expected `main` workflow ref and runtime
ref, rejects unsupported events before any API call, and requires the live PR
to be open against this repository's `main`. Base identity and open state join
the existing repeated pull-state comparison. These runtime checks are defense
in depth, not proof of provenance against someone who can replace the script.
The event selection establishes which repository code GitHub executes.

Workflow changes take effect only after reviewed code reaches `main`. Candidate
CI tests code; it does not activate or demonstrate trusted event delivery.
Re-running a historical run uses its historical workflow and
does not establish adoption of a later change. A fresh event after adoption needs
its workflow ref/SHA, evaluated PR head, run result and published status checked.

### Startup failures and recovery

OBSERVED on December 3, 2026 (UTC):
[run `47062843362`](https://github.com/bartytime4life/MEGALODON/actions/runs/47062843362)
for [PR #1035](https://github.com/bartytime4life/MEGALODON/pull/1035), head
`8e57750ba696506b0bd1fe19278490df3216db1f`, ended `startup_failure` with
**zero jobs**. Its annotation says:

> GitHub restricts `pull_request_target` on public repositories by default.
> To allow the event trigger, configure an Actions policy.

The [jobs API](https://api.github.com/repos/bartytime4life/MEGALODON/actions/runs/47062843362/jobs)
returned `total_count: 0`. The head's
[combined commit-status API](https://api.github.com/repos/bartytime4life/MEGALODON/commits/8e57750ba696506b0bd1fe19278490df3216db1f/status)
returned an empty `statuses` list at readback. Technical check runs are a
different API and had passed. No owner decision or status-publication attempt
can be inferred from this startup failure.

| Observation | Meaning | Next evidence needed |
| --- | --- | --- |
| `startup_failure`, zero jobs, policy annotation | GitHub blocked dispatch before the evaluator ran. | Review the named event policy and its workflow scope. |
| Evaluator ran and logged `OWNER_LIFECYCLE_HOLD` | The reader evaluated available state and refused authorization. | Read the specific reason; draft, missing owner record and incomplete reads are different cases. |
| Evaluator ran but could not publish its status | The job failed; an older status may remain. | Confirm fresh evaluation and successful publication on the current head. |
| Technical CI passed | The selected code checks passed. | Owner lifecycle evidence is still separate. |
| Owner status is green | A status writer reported success. | Verify trusted run/ref, evaluated head, eligible unrevoked owner record and shared-head state. |

GitHub's [event-policy guidance](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target#default-policy-for-pull_request_target)
documents default blocking of this event for affected public repositories,
with enforcement from December 2, 2026. The run annotation establishes the
block observed here; the repository's complete Actions policy configuration
was not read. The December 2 status observation above and the dated current-state
table retain their original scope.

**PROPOSED recovery, requiring a separate owner/admin decision:** inspect
Settings → Actions → Policies and Policy insights, then review an applicable
event policy scoped to **`.github/workflows/owner-lifecycle-gate.yml`** in this
repository. If this trusted evaluator is retained, its policy must permit
`pull_request_target` and preserve the existing `issue_comment` reevaluation
path. Review applicable actor restrictions as well: permission to trigger an
evaluation is distinct from permission to authorize a PR. GitHub documents
[workflow targeting and policy evaluation](https://docs.github.com/en/actions/how-tos/administer/control-workflow-execution).
No policy was added, disabled or broadened for this readback.

Preserve the default-branch evaluator, its limited token permissions and its
no-checkout boundary. Replacing this authorization trigger with `pull_request`
would let candidate workflow code replace the evaluator. A repository-wide
event exception, a fabricated success status, removal of the required status,
or an agent-posted owner authorization is not this recovery plan.

After an authorized policy change, retain the policy readback and a fresh
trusted run's workflow ref/SHA, evaluated PR head, result and published status.
An unchanged draft must still HOLD; restored dispatch does not authorize Ready,
merge, publication or operation. A rerun alone cannot establish that the
blocking policy changed. The existing `issue_comment` path was not exercised
in this diagnostic and is not claimed as a verified workaround. Exclusive
status-writer identity and independent acceptance remain separate limitations.

### Authorization records

The `owner-lifecycle-gate` workflow looks only for an issue comment authored by
the repository owner with `author_association=OWNER` and the exact current PR
head:

```text
MEGALODON-OWNER-AUTHORIZATION-V1
head: <40-character PR head>
scope: ready-and-merge
state: authorized
```

A comment the GitHub API reports as `performed_via_github_app` was posted by
an app acting with the owner's token, not typed by the owner. Such a record can
revoke but never authorizes. GitHub cannot attribute comments made with a
personal access token or an OAuth app this way, nor app edits or deletions of
existing comments, so treat those tokens as able to authorize.

A later exact-head owner record with `state: revoked` supersedes an earlier
authorization. Synchronizing the branch changes the head and invalidates the
old record automatically.

The reader retrieves complete numbered pages for up to 1,000 issue comments
(including an empty sentinel page after an exactly full last page),
then repeats the read and compares all fields used by the decision. Pull head,
draft state, and comment count must remain unchanged before, between, and after
the two scans. Missing, malformed, reordered, or changing records cause HOLD;
so do API failures, the 1,000-comment limit, an 8 MiB response limit, a shared
128 MiB transfer limit, or the shared 180-second read deadline. The five-minute
job timeout remains the outer execution bound. Comment deletions also trigger
reevaluation. Pagination paths are constructed locally, never taken from a
response-provided URL.

These checks detect observed changes and incomplete pagination; they are not an
atomic GitHub snapshot. Comments or the PR can still change after the final
read. Existing records retain creation-time and ID precedence when edited.
An oversized or unstable thread requires a separately reviewed lifecycle
decision; the workflow never silently uses a partial history.

## Commit status on the PR head

The trusted events run in the base/default-branch context, so the
`exact-head-owner-authorization` job check is not evidence of a test of PR code.
Each run therefore also posts its verdict as the
commit status `owner-lifecycle-gate/exact-head` on the PR head it evaluated:

- `success` only for a confirmed, unrevoked owner record naming that exact head;
- `failure` for every HOLD, including draft, incomplete or changing state.
  When the pull request itself cannot be read, a `pull_request_target` run falls back
  to the head SHA in its event, and only ever to post `failure`.

A new push changes the head, which starts with no status until a run evaluates
it. Fork PRs use the same trusted `pull_request_target` evaluator and publication
rules; fork content is never executed. Publication requires HTTP 201 and a
bounded JSON response matching the submitted state, context, description and
run URL. A transport failure, unexpected HTTP status, malformed response or
response mismatch fails the job. This confirms the API response, not future
status persistence or exclusive authorship.

A status stays until a later run replaces it. If a comment-triggered run cannot
read the pull request at all, it has no head to post to: the job fails, and an
earlier `success` stands until a run completes. Re-run the job after posting a
revocation if that run failed.

A status belongs to a commit, not a pull request, so every open PR whose head
is that commit would share it. `success` is therefore posted only while no other
open PR has the same head, checked before posting and again right after; if one
appears, the run replaces `success` with `failure`. Its own run also posts
`failure`. Two open PRs on one head both hold until one closes. Closing does not
trigger this workflow, so re-run the job on the remaining PR. A complete scan
covers up to 1,000 open PRs, confirmed by an empty sentinel page; more, or a
malformed entry, is a HOLD.

### Remaining status identity and enforcement limits

Moving this evaluator to a trusted event fixes PR substitution of **this
workflow's authorization logic**. It does not reserve the status context.
Another same-repository workflow can request `statuses: write` and post the
same `owner-lifecycle-gate/exact-head` context using its `GITHUB_TOKEN` without
executing this evaluator. A repository token's read-only default is not an
immutable ceiling on permissions requested by workflow YAML. Other credentials
with status-write authority can also imitate the context. Selecting GitHub
Actions as the expected App source alone cannot distinguish these workflows.

No consumer may treat a green context alone as owner authorization. Until an
exclusive writer is established, verify the actual trusted workflow run/ref,
exact evaluated head, unrevoked human owner record, and shared-head state.
An ordinary job check is not a replacement for this provenance review.

If a newly opened shared-head PR cannot publish its HOLD, or if a corrective
failure after success cannot be published, the earlier success remains. The
job fails, but GitHub has no atomic transaction spanning PR state, comments
and commit status. Cancellation, skipped events, retargeting away from `main`,
and API failures can leave stale statuses. A failed or absent reevaluation is
never fresh authorization; recheck live state and use a fresh trusted run.

### Free-plan protections and the next owner gate

**Current readback, December 2, 2026 (America/Chicago).** Active
[ruleset `22394782`](https://github.com/bartytime4life/MEGALODON/rules/22394782)
requires both `test` and `owner-lifecycle-gate/exact-head`, with strict status
checks and expected GitHub Actions integration `15368`. Its last-update time
is `2026-12-02T12:48:04.810-06:00`; it has no bypass actors, and the API reports
`current_user_can_bypass: never`. A pull request without a successful current
owner status is therefore blocked by the observed ruleset even when its tests
pass. An authorization posted through a GitHub App remains ineligible under
the reader above. Updating a PR's head requires a new eligible authorization.

Reproduce the readback with the read-only
[ruleset API](https://api.github.com/repos/bartytime4life/MEGALODON/rulesets/22394782).
This records enforcement of the required context; it does not establish an
isolated publisher, remove the shared Actions identity limitation above, or
make a green status alone proof of owner authorization. No setting was changed
for this readback. The older observation below remains evidence of its own date.

OBSERVED on 2026-10-18 at `main@b3b81e10b20d5e1a72fea62a0d0ef7d4dfd17659`:
this is a public personal repository. Active ruleset `22394782` targets the
default branch, requires strict `test` from GitHub Actions (integration 15368),
requires a PR and linear history, and prohibits ref creation, deletion and
non-fast-forward updates with no bypass actors. It requires zero approving
reviews; CODEOWNERS, stale-review dismissal, last-push approval and thread
resolution are off. Ruleset `24377756` adds Copilot review plus deletion and
non-fast-forward restrictions; it does not establish human owner authorization.
The classic branch-protection API returned HTTP 403 (`Resource not accessible
by integration`), so no classic-protection completeness claim is made. Neither
ruleset required the owner status at that October 18 readback.

GitHub Free supports protected branches and branch rulesets for public
repositories. Human review/CODEOWNERS requirements and expected-App status
sources are possible governance choices here, not a reason to buy a plan.
This document changes none of those settings. Default token permissions or
CODEOWNERS files alone do not prevent a different same-repository workflow
from writing a status.

PROPOSED, separately authorized: establish a dedicated status/check publisher
identity whose credential and evaluator cannot be reached or replaced by PR
workflows, then bind the required context to that App and retain the existing
`test` requirement. A separately operated App is one design to evaluate; its
credential isolation, free operating arrangement and acceptance are not
established here. Requiring the current shared-identity status does not make
it tamper-proof. No App, secret, paid setting, protection,
merge, release or deployment is created by this change.

Primary GitHub references:

- [Trusted `pull_request_target` event and untrusted-code warning](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request_target)
- [Workflow `permissions` and token behavior](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions)
- [Public Free protected branches and expected-App status sources](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches)
- [Ruleset availability](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets)

### Reproducible candidate validation

From the repository root with its test dependencies installed:

```bash
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTEST_PLUGINS='' PYTEST_ADDOPTS='' \
  python -m pytest tests/test_owner_lifecycle_gate_contract.py \
  tests/test_owner_lifecycle_history.py -ra
python -m compileall -q megalodon tests
```

The regression suite executes the actual embedded reader with synthetic API
responses. It covers modified PR workflow/helper files, unsupported execution
contexts, missing and revoked authorization, app-posted comments, exact-head
binding, fork parity, shared heads before/after posting, pagination/bounds,
retargeting, and rejected or unconfirmed publication. These tests cannot prove
GitHub event dispatch, exclusive status identity, or installed-host behavior.

The workflow never checks out or executes pull-request code. Its only write
permission is `statuses: write`, used for that one status. It does not merge,
modify the ruleset, create an independent-human approval floor, or authorize
release, deployment, installation, model or sensor operation, firewall changes,
or host control.

The observed ruleset now enforces the status requirement. Exclusive-writer
owner authorization remains unestablished until an isolated publisher identity
and its protections receive separate owner approval and fresh hosted acceptance.
Keep that remaining trust boundary distinct from the required check that already
blocks a merge.
