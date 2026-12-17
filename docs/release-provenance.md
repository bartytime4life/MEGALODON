# Release provenance: signed proof of where a release came from

`.github/workflows/release-provenance.yml` gives each MEGALODON release a signed
[SLSA build provenance](https://slsa.dev/spec/v1.0/provenance) statement. It runs **only when the owner pushes a
version tag** such as `v0.1.0`. It never runs on a pull request, a branch push or a schedule.

## What it does

1. Checks out the tagged commit and refuses a tag that does not match the package version (`v0.1.0` for
   `0.1.0`), a dirty tree or a root runner.
2. Builds the wheel and sdist with the same hash-locked, index-free toolchain as
   `release-subject-evidence.yml` (`constraints/build-linux-cp312.txt`), and binds them to the commit and tree
   with `tools/release_subjects.py collect` and `verify`.
3. Calls `actions/attest-build-provenance` (pinned to v4.2.2 by commit) for the two files. GitHub signs an in-toto
   statement with a short-lived Sigstore certificate issued to this workflow's identity. Only this job can request
   the OIDC token that needs (`id-token: write`, `attestations: write`); the rest of the workflow reads only.
4. Keeps the two files and `subjects.json` as a 90-day run artifact. Nothing is uploaded to PyPI or to a GitHub
   release.

## Verify a release file

```bash
gh attestation verify megalodon_defense-0.1.0-py3-none-any.whl \
  --repo bartytime4life/MEGALODON \
  --signer-workflow bartytime4life/MEGALODON/.github/workflows/release-provenance.yml
```

A pass shows that the file's SHA-256 was attested by this workflow, run from this repository for the tagged
commit. Any changed byte fails.

## Public record

The repository is public, so each attestation is also written to Sigstore's public transparency log (Rekor). The
entry names the repository, workflow, commit and file digests, and **cannot be withdrawn**. That is why only a
pushed tag can start the workflow (owner decision, December 17, 2026).

## What it does not establish

Provenance says where and how a file was built. It does not say the code is safe, that the release passed owner
acceptance (still on hold), or that the build is reproducible. The workflow has not run yet: no version tag exists
as of main 93441c30. The [0.2.0 release notes](release-notes-v0.2.0.md) give the steps for the first tag, `v0.2.0`. `tests/test_release_provenance_workflow.py` fixes the tag-only trigger, the job-scoped
permissions, the pinned actions and the version check, and refuses widened copies of each.
