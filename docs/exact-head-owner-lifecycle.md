# Exact-head evidence and owner lifecycle gate

The [December 4 refresh](documentation-refresh-2026-12-04.md#what-changed-and-what-supports-it)
records the observed named branch ruleset and the limits of that readback. The
December 3 recovery procedure and prior receipts below retain their scope.

**December 3, 2026 readback.** GitHub blocked the PR event before the
evaluator could start, and neither previously required check appeared in
the active rules. The [recovery procedure](#startup-failures-and-recovery)
calls for restoring both checks before allowing the workflow's events.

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

The gate listens to `pull_request_target` for PRs targeting `main` and to PR
`issue_comment` creation, edits and deletion. A comment event runs the job only
when the comment's body, or for an edit its body before the edit, contains
`MEGALODON-OWNER-AUTHORIZATION-V1`; a deleted comment's event carries its body.
Other comments (reviews, bots, results) cannot change the verdict, so they no
longer re-run the job or leave runs on `main`'s head. The per-PR concurrency
group that cancels an older evaluation is set on the job, so a skipped comment
run never cancels one that is running. Authorization code is embedded in the
trusted default-branch workflow. There is no checkout, reusable workflow,
action, cache, downloaded artifact, PR script or PR-content expression in the
executable step. Python runs in isolated mode (`-I`), ignoring user-site,
current-directory and `PYTHON*` import overrides. PR data is consumed as JSON,
never as shell or Python source. The token has only `issues: read`,
`pull-requests: read`, and `statuses: write` in that job; workflow-level
permissions are empty. No contents permission or repository-content API read is
needed.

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

GitHub's [enforcement notice](https://blog.github.com/changelog/2026-12-02-github-actions-will-block-pull-request-target-by-default-in-affected-public-repo/)
dates the public-repository default block to December 2. The repository's
[Actions policies API](https://api.github.com/repos/bartytime4life/MEGALODON/actions/policies)
returned zero custom policies on December 3. Policy insights and the run
annotation identify which policy prevented dispatch.

The two trigger paths can have different outcomes on the same head. For
[PR #1041](https://github.com/bartytime4life/MEGALODON/pull/1041), the
[PR-event run](https://github.com/bartytime4life/MEGALODON/actions/runs/47158563398)
had zero jobs. The later
[comment-event run](https://github.com/bartytime4life/MEGALODON/actions/runs/47158796712)
logged `OWNER_LIFECYCLE_HOLD` for a missing exact-head owner record and
published `failure` on `9072f8e8ce4c3745a13ca7588772630cb6629e93`.
This verifies comment-triggered reevaluation. The blocked PR event still needs
recovery. The same zero-job startup signature was verified for
[#1042](https://github.com/bartytime4life/MEGALODON/actions/runs/47159334185)
and [#1043](https://github.com/bartytime4life/MEGALODON/actions/runs/47160050820).

**Restore merge requirements first.** The effective rules on `main` returned
no required-status rule on December 3. In ruleset `22394782`,
[version `60740423`](https://api.github.com/repos/bartytime4life/MEGALODON/rulesets/22394782/history/60740423)
required both `test` and `owner-lifecycle-gate/exact-head` from GitHub Actions
integration `15368`, with strict up-to-date enforcement.
[Version `60783439`](https://api.github.com/repos/bartytime4life/MEGALODON/rulesets/22394782/history/60783439)
removed that rule on December 2 at 5:30 p.m. CT. The earliest observed
zero-job failure preceded the ruleset edit.

#### Owner/admin recovery sequence

1. In **Settings → Actions → Policy insights**, record the blocking policy,
   event and workflow path. Capture the read-only settings below before any
   change. Review drift if new policies or rules are present.
2. With explicit owner approval, open **Settings → Rules → Rulesets →
   Protect main Branch** (ID `22394782`). Restore **Require status checks to
   pass** and **Require branches to be up to date before merging**. Select
   exactly `test` and `owner-lifecycle-gate/exact-head` from GitHub Actions
   (integration `15368`). The historical rule enforced checks on creation
   (`do_not_enforce_on_create: false`). Keep the ruleset active with its
   default-branch target, other rules and empty bypass list. Read back the
   effective checks before proceeding. If a check is absent, keep lifecycle
   activity on hold.
3. With explicit owner approval, use **Settings → Actions → Policies** to
   create an active event policy with the body below. Target the literal
   path `.github/workflows/owner-lifecycle-gate.yml` and allow only
   `pull_request_target` and `issue_comment`. Keep existing actor eligibility
   so PR activity and comment edits or deletions can cause reevaluation.
   The evaluator independently verifies owner authorization. Record the new
   policy ID and read back the exact scope. If a matching restriction still
   blocks the run, review it at its owning scope. GitHub applies overlapping
   protections together.
4. Verify one fresh eligible PR event and one neutral comment event on a fixed
   draft head (a comment that carries the record header line), using an
   explicitly approved canary or naturally occurring events. Let one run finish
   before the next event. Both jobs should publish exact-head `failure` with a
   draft HOLD. Compare the run's event and workflow path, trusted ref, evaluated
   PR SHA and the published status's run URL. Record the execution revision when
   GitHub exposes it. The run's REST `head_sha` alone cannot prove the evaluator
   revision. A historical rerun reuses its original event ref and SHA.
5. Stop acceptance and hold lifecycle activity if either event is still
   blocked, the exception matches another workflow, a negative control
   posts `success`, or the required checks change unexpectedly. With
   rollback approval, delete only the new policy by its recorded
   ID. Keep the restored checks active and verify the default PR-event
   restriction and effective rules. Treat queued or running canary runs and
   previously published statuses as separate state. Policy deletion cannot
   cancel a job or revoke an existing verdict.

Proposed body for the GitHub
[repository Actions policy endpoint](https://docs.github.com/en/rest/actions/policies?apiVersion=2026-03-10#create-a-repository-actions-policy).

```json
{
  "name": "MEGALODON owner lifecycle gate events",
  "enforcement": "active",
  "conditions": {
    "workflow_path": {
      "include": [".github/workflows/owner-lifecycle-gate.yml"],
      "exclude": []
    }
  },
  "rules": [
    {
      "type": "restrict_action_events",
      "parameters": {"allowed_events": ["pull_request_target", "issue_comment"]}
    }
  ]
}
```

#### Read-only verification

Run with an authenticated GitHub CLI session that can read repository
administration and Actions data. Substitute the actual fresh canary run and
verified current PR head for the historical examples during acceptance.

```bash
repo=bartytime4life/MEGALODON
run=47158563398
pr=1041
gh_get() {
  gh api --method GET --header 'X-GitHub-Api-Version: 2026-03-10' "$@"
}

gh_get "repos/$repo/actions/policies"
gh_get "repos/$repo/actions/permissions"
gh_get "repos/$repo/actions/permissions/workflow"
gh_get "repos/$repo/rules/branches/main"
gh_get "repos/$repo/rulesets/22394782"
gh_get "repos/$repo/rulesets/22394782/history/60740423"
gh_get "repos/$repo/rulesets/22394782/history/60783439"
main_sha=$(gh_get "repos/$repo/branches/main" --jq .commit.sha)
gh_get "repos/$repo/contents/.github/workflows/owner-lifecycle-gate.yml?ref=$main_sha" \
  --jq '{path,sha,html_url}'
gh_get "repos/$repo/actions/runs/$run" \
  --jq '{id,event,path,conclusion,head_sha,run_attempt,html_url}'
gh_get "repos/$repo/actions/runs/$run/jobs" \
  --jq '{total_count,jobs:[.jobs[] | {id,name,conclusion}]}'
pr_head=$(gh_get "repos/$repo/pulls/$pr" --jq .head.sha)
gh_get --paginate "repos/$repo/commits/$pr_head/statuses?per_page=100" \
  --jq '.[] | select(.context == "owner-lifecycle-gate/exact-head") |
        {state,description,target_url,created_at}'
test "$pr_head" = "$(gh_get "repos/$repo/pulls/$pr" --jq .head.sha)"
```

Use the existing synthetic gate tests for wrong author, wrong scope, stale
head, revoked record, app-posted authorization, shared head, unsupported
execution ref, incomplete API state and failed publication. Keep the
default-branch evaluator, job permissions and no-checkout behavior in place.
Candidate code remains outside the privileged execution path. A green status
still requires verification of the trusted run and the human owner's record.
Recovery grants no release, deployment, installation, model, sensor,
firewall or host-control authority. Stage 0 stays offline.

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
(including an empty sentinel page after an exactly full last page), then repeats
the read and compares all fields used by the decision. Pull head, draft state,
and comment count must remain unchanged before, between, and after the two
scans. A review bot often comments seconds after a PR event, so when the state
moves during the read (a page that no longer matches the count, or a changed
pull or comment) or a request fails (in transit or with an HTTP error), the
reader starts a fresh complete read after 5, 15 and then 30 seconds, while at
least 30 seconds of the deadline would remain after the wait. Each read is
judged on its own; nothing from an abandoned read is used, while the deadline
and transfer limit stay shared by all reads. A state still moving after the
third fresh read causes HOLD, as do missing, malformed or reordered records, the
1,000-comment limit, an 8 MiB response limit, a shared 128 MiB transfer limit,
or the shared 180-second read deadline, at once and without a fresh read. A
draft PR, or one not open against `main`, holds at once and says so in its
status rather than as an incomplete read. The five-minute job timeout remains
the outer execution bound. Comment deletions also trigger reevaluation when the
deleted comment carried the record header. Pagination paths are constructed
locally, never taken from a response-provided URL.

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

**Historical readback, December 2, 2026 at 12:48 p.m. CT.** At that time the active
[ruleset `22394782`](https://github.com/bartytime4life/MEGALODON/rules/22394782)
required both `test` and `owner-lifecycle-gate/exact-head`, with strict status
checks and expected GitHub Actions integration `15368`. It had no bypass
actors and the API reported `current_user_can_bypass: never`. A pull request
without a successful current owner status was blocked by that ruleset.
An authorization posted through a GitHub App remains ineligible under the
reader above. Updating a PR's head requires a new eligible authorization.

The [ruleset history](#startup-failures-and-recovery) records the later
removal and the proposed restoration. The shared Actions identity limitation
applies to the historical rule and the proposed restoration.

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

The December 3 readback found the required status rule absent. Restoring the
rule and verifying an exclusive publisher each require separate owner approval
and hosted acceptance.
