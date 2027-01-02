# Ubuntu 24.04 release-evidence boundary

**Current candidate tracker** · [#1253](https://github.com/bartytime4life/MEGALODON/issues/1253) continues the earlier #260 plan. Retain the nine checks and two artifacts for one candidate, together with the installed recovery drill and independent and owner decisions. Check the bundled data inventory and notices, [VEX record](../contracts/release-vex/v1/README.md), [independent rebuild evidence](../contracts/release-reproducibility/v1/README.md) and accessibility results against that same candidate. [Source CI](https://github.com/bartytime4life/MEGALODON/actions/runs/49451658219) alone cannot qualify it.

The [December 4 exact-source readback](documentation-refresh-2026-12-04.md#exact-source-evidence)
records hosted runs and an empty GitHub Releases response. A successful CI
run and an accepted signed release packet are separate evidence.

Issue [#260](https://github.com/bartytime4life/MEGALODON/issues/260)
specified an exact-platform evidence packet before MEGALODON can be evaluated as
a Linux release candidate. The v1 contract is deliberately narrower than a
release workflow: it makes missing evidence machine-readable and refuses every
publication or host-authority claim.

The contract and fixtures are under `contracts/release-evidence/v1`. The local
collector records an exact clean commit/tree plus Ubuntu, kernel, architecture,
CPython, pip, and systemd identity. It requires an expected commit anchored
outside the checkout and a tree resolved from that commit, then performs five
fixed read-only commands: Git
commit identity, Git tree identity, Git working-tree status, configured origin
URL, and `systemd --version`. It does not run the nine acceptance checks, inspect
optional tools, build artifacts, contact a network, or write an evidence file.
Every omitted result stays `not_run` or `not_checked`.

Validation is structural and self-asserted. The configured-origin check catches
an accidental unrelated checkout, but a Git remote can be rewritten and is not
an attestation. The manifest digest binds canonical packet bytes only; it does
not authenticate their origin, reproduce a check, verify a log or artifact, or
prove that a statement is true. Governed use must source the expected commit
outside the checkout, verify the tree bound by that commit, and independently
retain/recompute evidence.

Validate the synthetic contract fixture:

```bash
python tools/ubuntu_release_evidence.py validate \
  contracts/release-evidence/v1/fixtures/accepted/synthetic-incomplete.json
```

Collect an incomplete local identity packet from a clean checkout:

```bash
EXPECTED_COMMIT="<commit from a trusted GitHub PR or API readback>"
python tools/ubuntu_release_evidence.py collect \
  --checkout . \
  --declared-commit "$EXPECTED_COMMIT" \
  --declared-tree "$(git rev-parse --verify "${EXPECTED_COMMIT}^{tree}")"
```

The command writes canonical JSON to standard output. Redirecting it is an
operator choice; the collector itself creates no file. A dirty checkout,
declared/observed Git mismatch, non-Ubuntu-24.04 platform, duplicate JSON key,
unexpected check/component/artifact identity, false optional-health claim,
oversized output, or any effect/authority claim fails closed with one bounded
reason.

The validator reads completed regular files, retaining at most 262,144 bytes
plus one excess-byte sentinel before parsing. Non-regular inputs (including a
Linux FIFO with no writer), oversized files, invalid Unicode, excessive JSON
nesting, and containers in scalar fields return a fixed blocked receipt rather
than a traceback or input excerpt. This is a byte/type boundary, not a
filesystem-latency guarantee or evidence authentication. Valid packets and
historical incomplete receipts retain the same schema and canonical digest.

## Build the whole packet by hand on GitHub

The `Release packet` workflow (`.github/workflows/release-packet.yml`) runs the
nine checks on one exact commit and keeps everything together. **Only the owner
starts it**, from `main`, and only for a commit that is already on `main` and
contains these tools.

1. Open **Actions**, then **Release packet**, then **Run workflow**. Keep the branch `main`.
2. Paste the full 40-character commit and start it.
3. Open the run. Its summary starts with the result. Download the one artifact,
   `release-packet-<commit>-<run>-<attempt>`. GitHub keeps it for 90 days.

| In the folder | What it is |
| --- | --- |
| `README.md` | The result, each check, and the SHA-256 of every file |
| `candidate-evidence.json` | The nine results, bound to the commit, the packages and the logs |
| `packet/` | The [release-evidence packet](#release-evidence-packet). Only there when all nine checks passed |
| `subjects/` | The wheel, the source package and the declaration of the run that built them |
| `logs/` | The output of the build and of each check |
| `notices/` | License and notice files from the wheel, compared with the source package and the checkout |
| `megalodon.cdx.json`, `sbom-minimum-elements.json` | The software list and how it compares with the CISA minimum elements |
| `installed-wheel-recovery.json` | The made-up [recovery exercise](installed-recovery-evidence.md) with this exact wheel |

**A failed check does not hide the rest.** The other checks still run. The
folder is then marked **INCOMPLETE**, in words and in `candidate-evidence.json`,
and has no `packet/`. The same happens when a check never ran, was stopped at
its time limit, or when the packages, notices or checkout do not match. A check
runs once per attempt, so a second try inside a run cannot cover a failure.

The workflow can only read the repository. It makes no tag and no release,
signs nothing, sends nothing outside GitHub and does not run on pull requests.
`tools/release_subjects.py` accepts two origins and nothing else: the pull
request workflow described below, and this one when it was started by hand from
`main`. These values describe the run. They do not authenticate it.

The browser check uses Python 3.11 with the locked browser packages. Everything
else uses Python 3.12. The job installs the DejaVu and Noto emoji fonts, because
other fonts can push the last app in the app bar out of view and fail the check.

A complete packet is evidence to review. The recovery drill, the independent
review and the release decision are still separate, and the release stays on hold.

## What remains before candidate evidence

### Retain and verify the identity packet

The PR-only `incomplete-identity-packet` CI job verifies the emitted wrapper,
recomputes its manifest digest, and checks the exact PR head and checked-out
tree before retaining the single JSON file as a GitHub Actions artifact for
30 days. Its name includes the head SHA, run ID, and run attempt. Upload runs
only after successful collection and validation; a missing file fails the job.
This CI evidence upload contains source/platform identity only, not telemetry,
raw logs, captures, databases, or model output. It is not a package publication
and does not add network access to the offline tool or application.

The dependent `identity-artifact-roundtrip` job uses a fresh runner and the
upload step's exact artifact ID, never a latest-artifact search. It rejects a
missing ID, fails on an archive-digest mismatch, requires exactly the expected
non-symlink JSON file, and compares its SHA-256 with the producer job's original
file digest. It then verifies the wrapper against the event's PR head and the
tree independently resolved from that checkout, and requires an incomplete
local-checkout packet with all checks/subjects `not_run` and effects false.
Success proves a same-run artifact round trip; it is not independent security
review, host-fact authentication, or completion of the release-candidate checks.

Download and extract that artifact from the matching Actions run, then verify
it offline from a reviewed checkout. Supply the expected commit and tree from
an independently trusted repository readback, not from the downloaded packet:

```bash
python tools/ubuntu_release_evidence.py verify-packet \
  /path/to/ubuntu-24.04-incomplete-identity.json \
  --expected-commit '<trusted 40-character commit SHA>' \
  --expected-tree '<trusted 40-character tree SHA>'
```

`validate` reads a bare manifest; `verify-packet` reads the complete output of
`collect` or `validate`. The latter rejects extra wrapper keys, malformed or
changed digests, invalid manifests, and mismatched external pins. It uses the
same 256 KiB completed-file input budget and emits the existing canonical
wrapper on success. Verification reads no checkout metadata, invokes no host
commands, and makes no network request. Synthetic packets remain synthetic.

The digest detects inconsistent bytes, not an adversary who changes a manifest
and recomputes its digest. Source pins do not authenticate reported host facts.
Retain the run URL, run attempt, artifact ID and downloaded artifact separately
before expiry if longer retention is needed. Neither this artifact nor a green
identity job supplies the nine execution checks or two built subjects: they
remain `not_run`, and release authority remains `not_authorized`.

### Retain exact-head wheel and sdist subjects

The PR-only `Ubuntu release subject evidence` workflow builds one wheel and one
sdist from the exact PR head on Ubuntu 24.04 with the existing hash-locked
CPython 3.12 build requirements. It requires a clean checkout and a matching
commit/tree before reading the artifacts. It retains exactly those two
distribution files and `subjects.json` for 14 days under an artifact name that
includes the head, run ID, and attempt. A second runner downloads that exact
artifact ID, compares the manifest file hash from the producer job, and
recomputes both artifact digests and sizes against independently resolved
source pins. No database, capture, model output, raw log, or private host path
is retained in this artifact.

New CI collections use `megalodon-ephemeral-subjects-v2`. The retained manifest
adds a closed, self-asserted producer declaration: this repository,
`.github/workflows/release-subject-evidence.yml`, the `build-subjects` job,
the pull-request merge workflow ref, the workflow-definition commit, and the
run ID and attempt. The workflow-definition commit is taken from
`GITHUB_WORKFLOW_SHA`; it is separate from the checked-out PR source commit
([GitHub's variable definitions](https://docs.github.com/en/actions/reference/workflows-and-actions/variables)).
Collection requires the expected PR workflow/job context, and the roundtrip
compares the declaration with its same-run context as well as the producer's
original manifest hash. These environment values are not authentication.

Ordinary local collection still emits v1, even when CI variables are present.
Existing v1 subjects and installed-recovery receipts remain verifiable without
being assigned a producer retrospectively. No local or legacy subject manifest
qualifies for new provenance generation.

The same build job installs that exact wheel offline into a fresh virtual
environment and runs the synthetic installed-wheel recovery drill outside the
checkout. It reuses the actual release build environment for build-tool facts;
it does not build a second wheel. Before and after recovery, the collector
verifies the closed subject directory and requires the installed wheel's
version, size and SHA-256 to match the retained subject manifest. A separate
`release-subject-recovery-<head>-<run-id>-<attempt>` artifact retains only the
existing v2 recovery JSON for 14 days. The subjects artifact remains exactly
three files.

The `subject-roundtrip` job downloads both exact same-run artifact IDs into
separate directories, compares the manifest and receipt hashes with the
producer's outputs, and verifies the receipt against the retained subjects and
independently resolved source pins. See the
[paired offline verification command](installed-recovery-evidence.md#retained-evidence-and-offline-verification).
Its `release_subject_binding_verified` result confirms cross-artifact byte
binding; `authentication: not_performed` remains explicit. This does not claim
an independently reproducible build or authenticate the runner or builder.

After downloading the matching artifact from its Actions run, verify it from
the reviewed checkout with externally obtained source pins:

```bash
python tools/release_subjects.py verify \
  --directory /path/to/downloaded/release-subjects \
  --expected-commit '<trusted 40-character PR head>' \
  --expected-tree '<trusted 40-character tree>'
```

`binding_verified` means the three retained files are internally consistent
with those pins. `authentication: not_performed` remains explicit. This separate
manifest does not populate the nine-check `candidate_evidence` packet, prove
runner or builder identity, authenticate publisher provenance, review artifact
licenses/notices, perform operator recovery, or grant release authority. The
later packet generator must still receive a complete candidate wrapper and
the exact retained subjects; it refuses a subjects-only handoff.

## Release-evidence packet

`tools/release_evidence_packet.py` is the narrow handoff after a complete
candidate wrapper exists. New packets declare the distribution's
`Apache-2.0 AND MPL-2.0 AND CC0-1.0` expression for core source and separately
licensed reference data. The verifier also retains the exact historical
Apache-only profile for old packets; it does not rewrite them or accept
arbitrary license expressions. The expression is a declared profile, not an
independent inspection of artifact contents or license acceptance.

Only a complete GitHub-Actions `candidate_evidence` wrapper qualifies. The tool
does not build or install
packages, execute a host command, inspect the environment, contact a network,
sign, tag, publish, upload, or deploy. It accepts exactly one pure-Python wheel
and one sdist for `megalodon-defense`, recomputes their bounded SHA-256 values
and sizes, and requires exact equality with the candidate manifest. A
synthetic, local-checkout, incomplete, source-mismatched, non-canonical, or
artifact-mismatched input is refused with a fixed reason that does not include
input data or local paths. New generation also requires the closed retained
v2 subjects directory and its externally supplied manifest SHA-256. Source,
package version, subject names, sizes and digests must match both inputs.
The `github_actions` candidate basis alone does not identify a builder.

Generation requires the expected commit and tree from an independently trusted
readback, the expected `subjects.json` digest from separately retained producer
output or a reviewed same-run GitHub artifact readback, and an explicit UTC
timestamp. Do not obtain the expected digest solely from the untrusted input
being checked. Archive integrity and GitHub run association do not authenticate
build execution. The tool never reads the host clock.
The destination must not exist; output is first written with private file modes
to a sibling staging directory, verified there, and atomically renamed. It
never overwrites an existing path.

```bash
python tools/release_evidence_packet.py generate \
  --candidate /path/to/candidate-evidence.json \
  --wheel /path/to/megalodon_defense-0.1.0-py3-none-any.whl \
  --sdist /path/to/megalodon_defense-0.1.0.tar.gz \
  --output /new/path/megalodon-release-evidence \
  --package-version 0.1.0 \
  --generated-at '2026-09-20T23:59:59Z' \
  --expected-commit '<trusted 40-character commit SHA>' \
  --expected-tree '<trusted 40-character tree SHA>' \
  --subjects-directory /path/to/downloaded/release-subjects \
  --expected-subjects-sha256 'sha256:<externally retained manifest digest>'
```

The closed output set is:

- `candidate-evidence.json`: the canonical validated input wrapper;
- `subjects.json`: the exact externally pinned v2 subject/producer declaration;
- `megalodon.cdx.json`: CycloneDX 1.7 JSON for the core package, its declared
  empty runtime dependency set, the exact wheel/sdist subjects, and each
  third-party library and data component bundled in the wheel (MapLibre GL JS,
  Natural Earth, NASA Black Marble when present, the Public Suffix List, IANA registry data, and the MITRE,
  OWASP and CISA starter excerpts) with the version, license and hashes its
  manifest records;
- `provenance.intoto.json`: an in-toto Statement v1 with the SLSA provenance v1
  predicate, source identities, candidate digest, and both artifact subjects;
- `packet.json`: the source, artifact, candidate, SBOM, and provenance digest
binding plus privacy, effect, and limitation statements.

The v2 provenance profile's `buildType` is this section at the exact source
commit. Its closed `externalParameters` name the repository, source commit and
tree, package, version, declared release-subject workflow/job, candidate digest
and producer-declaration digest; producer authentication remains `not_performed`.
`resolvedDependencies` also binds the subject declaration and workflow-definition
commit. `runDetails.builder.id` uses that declared workflow commit, not the PR
source commit. The invocation URL is constructed only from the fixed repository
and bounded numeric run ID/attempt. There is no arbitrary workflow or builder
URL option. Runner names, environment dumps, command lines and build timestamps
remain excluded. The generator records a self-asserted declaration about the
already built subjects; it neither observes nor initiates their build.

The old v1 profile unconditionally named `ci.yml/wheel-smoke` without an origin
input. Its bytes are preserved for historical verification only. New generation
never emits v1, and v1 verification reports `origin_binding: legacy_origin_unbound`.
Do not rewrite old provenance or treat a successful legacy byte check as a
verified producer claim.

Every JSON file is UTF-8, key-sorted, compact, newline-terminated canonical
JSON. The packet and command receipts include source identities, artifact
basenames/sizes/digests, document digests, package identity, and the explicit
timestamp and the closed declared CI producer fields. They exclude absolute
paths, usernames, hostnames, unselected environment variables and environment
dumps, command lines, logs, telemetry, and credentials. Legacy v1 privacy bytes
remain unchanged. The SBOM scope is
intentionally the core distribution, its declared runtime dependencies, and the
third-party files bundled in the wheel; optional, build, test, OS, and browser
components are not silently presented as covered. The bundled components are
read from the wheel itself, not the checkout. Generation and verification refuse
a wheel whose files under `megalodon/assets/` or `megalodon/reference/` include
one that is neither MEGALODON-authored nor part of a listed component
(`BUNDLED_UNCLASSIFIED`), or one whose bytes differ from the hash its manifest
records (`BUNDLED_MISMATCH`). New generation emits
`megalodon-release-evidence-packet-v4`. Its software list names who made each
listed part, names the MEGALODON project as the maker of the list and says that
it was made after the build from the finished packages (`post-build`). It also
says `unsigned`. v3 packets from before those fields, such as the one for
`ac03bcdd`, and v2 packets from before the bundled components were listed, still
verify byte for byte without them.

Offline verification reads exactly the five regular v2, v3 or v4 packet files and the two
artifact subjects, recomputes every digest, rebuilds the expected SBOM and
provenance shapes, and compares the source to external pins. It invokes no host
command and performs no network request or write:

```bash
python tools/release_evidence_packet.py verify \
  /path/to/megalodon-release-evidence \
  --wheel /path/to/megalodon_defense-0.1.0-py3-none-any.whl \
  --sdist /path/to/megalodon_defense-0.1.0.tar.gz \
  --expected-commit '<trusted 40-character commit SHA>' \
  --expected-tree '<trusted 40-character tree SHA>' \
  --expected-subjects-sha256 'sha256:<externally retained manifest digest>'
```

Successful output says only `binding_verified` and
`authentication: not_performed`, with `origin_binding: declared_origin_bound`
for v2, v3 and v4. This means byte-bound declaration, not authenticated origin. Historical
four-file v1 packets remain verifiable without a producer digest and report
`legacy_origin_unbound`. The provenance is unsigned and self-asserted;
the source-pinned workflow builder identity does not establish a SLSA build level. The
packet remains `generated_unreviewed` and does not convert the existing SBOM or
provenance gates to accepted, authenticate the runner or host facts, prove a
reproducible build, review artifact notices, or grant release authority.

### Read the scope before comparing packets

In `megalodon.cdx.json`, the empty `dependsOn` on the root describes the
declared Python runtime dependency set. Inspect `components` separately for
the two artifact files and bundled groups. Do not infer an empty inventory
on the computer, a complete transitive graph or publisher authentication.

The [two synthetic fixtures](open-source-review.md#a-comparison-you-can-reproduce)
differ by a single image. The [offline comparison](open-source-review.md#offline-release-comparison)
keeps prior statements with the original SBOM when the bytes change. Verify
the [rebuild record](../contracts/release-reproducibility/v1/README.md)
against the packet digest independently.

### VEX statements for the candidate SBOM

`tools/release_vex.py` writes one CycloneDX 1.7 VEX document about the packet's
`megalodon.cdx.json`.

- **Binding.** The document names the SBOM by serial number and by the SHA-256
  of its exact bytes. Every statement points at components that exist in that
  SBOM.
- **Statement fields.** Each statement carries an author, first-issued and
  last-updated times, a status (`not_affected`, `affected`, `fixed` or
  `under_investigation`), a rationale and a revision.
- **Required by status.** `not_affected` needs a justification from
  CycloneDX's closed list. `affected` needs a response.
- **No matching advisory.** A search that found no advisory is recorded as
  exactly that: an annotation listing the sources searched, the time and the
  author. It is never a `not_affected` statement.

The input is a reviewed statement file (`megalodon-release-vex-input-v1`); see
[the contract](../contracts/release-vex/v1/README.md) for its fields and the
closed output profile.

```bash
python tools/release_vex.py generate \
  --sbom /path/to/megalodon-release-evidence/megalodon.cdx.json \
  --statements /path/to/reviewed-vex-statements.json \
  --generated-at '2026-12-12T20:00:00Z' \
  --output /new/path/megalodon.vex.cdx.json
python tools/release_vex.py verify /new/path/megalodon.vex.cdx.json \
  --sbom /path/to/megalodon-release-evidence/megalodon.cdx.json
```

**Output and refusals**

- The output file must not exist. It is written with mode `0600`.
- A write that fails part way, for example on a full disk, is refused with
  `OUTPUT_INVALID` and removes the partial file, so the same name can be
  used again.
- Generation refuses with `OUTPUT_TOO_LARGE` rather than write a document
  over the 1 MiB that `verify` reads. Statements grow when written out, so
  an input under that limit can still be refused.
- A document checked against a different SBOM is refused with `SBOM_MISMATCH`.
- A statement without a required field, or with an open value, is refused
  with a fixed reason. The reason never echoes the input.

**What a pass does and does not prove**

- A pass prints `binding_verified` and `authentication: not_performed`, with
  the SBOM and VEX digests and a count per status.
- It is not a signature, an advisory search, or a review of whether each
  assessment is right.

### Remaining candidate gates

The [installed-wheel recovery evidence](installed-recovery-evidence.md) now
includes the retained-subject rehearsal above and the unchanged independent
PR workflow. The latter builds its own ephemeral wheel and retains only a
privacy-minimized, commit/tree/wheel-bound receipt; it does not establish that
its wheel equals the retained release wheel. Both install offline into a fresh
virtual environment, verify installed origin/bytes, and rehearse synthetic
recovery outside the checkout. Neither populates this packet's checks or
artifacts, activates restored data, or supplies operator/independent acceptance.

The separate PR workflow `Ubuntu synthetic recovery rehearsal` runs the real
sample ingestion, backup and restore CLI paths as a non-root user on Ubuntu
24.04. It uses 13 synthetic events in private temporary directories, compares
the backup/manifest digests reported by both operations, verifies source and
restored databases read-only (integrity, foreign keys and event counts), and
confirms a second restore refuses the existing destination without replacing
it. It emits a small source-pinned summary; it uploads no database or raw log.
Temporary rehearsal files are removed when the test ends. No restored store
is activated and no operator database is inspected or modified.

This exercise is repeatable synthetic CLI integration evidence. It does not
populate the release packet's nine checks, retain a recovery backup for an
operator, or establish physical disk-full, power-loss, high-write WAL, clock
rollback, installed-package recovery, independent review or owner acceptance.
Those candidate gates remain below.

- Run the exact nine checks on an authorized Ubuntu 24.04 host or runner and
  retain bounded, digest-bound outcomes. The
  [hand-started workflow](#build-the-whole-packet-by-hand-on-github) does this
  once the owner names the commit and starts it.
- Build wheel and source distribution only as ephemeral subjects, bind their
  sizes and SHA-256 values, and install/test them in disposable environments.
- Retain the complete operator backup/restore/read-only-inspection drill.
- Generate the digest-bound CycloneDX/provenance packet for the exact candidate,
  retain it with the subjects, and complete independent review/authentication.
- Record any reproducibility claim and each independent rebuild with
  `tools/release_rebuild_record.py`, bound to that packet's `packet.json`
  digest. The record names the claimant, covered artifacts, `SOURCE_DATE_EPOCH`,
  toolchain and constraint-file digests, and each builder's environment,
  attempt count and digests. Any mismatch keeps the record `mismatch`; with no
  rebuild it stays `unverified`. See
  [the record contract](../contracts/release-reproducibility/v1/README.md).
- Independently verify license/notice metadata for the exact built subjects.
  The repository Apache-2.0 decision and package metadata merged in #298;
  #255 is closed. This identity-only collector does not inspect license files
  or built artifacts and reports `license.status: not_assessed`, not a stale
  open-issue blocker or a redistribution approval. Historical packets with
  the original #255 blocker remain valid historical contract evidence.
- Obtain the required owner/independent disposition for the exact candidate.

Synthetic contract fixtures cannot be promoted to `candidate_evidence`.
Even a structurally valid observed `candidate_evidence` packet is not attested,
authenticated, independently reproduced, or a tag, GitHub release, package
publication, deployment, installation, supported-platform promise, sensor/model
operation, firewall authority, or operator acceptance.
