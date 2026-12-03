# Stage 0 source and installed-wheel projection comparison

The dedicated `stage0-package-parity.yml` workflow compares a bounded slice of
Stage 0 behavior at the exact candidate commit/tree. It builds one ephemeral
wheel with the existing hash-locked CPython 3.11 test/backend environment, then
installs that wheel without dependencies or index access into a disposable venv
without pip or system packages. Build and installation are CI setup; they do not
install MEGALODON on the owner's PC or authorize installation elsewhere.
For the non-isolated wheel build only, the workflow clears `PIP_BUILD_CONSTRAINT`
because pip rejects it alongside `--no-build-isolation`; the backend is already
installed from the hash-locked setup and `PIP_CONSTRAINT` remains in force.

`tools/stage0_package_parity.py` requires a clean, exact checkout before and after
collection. It compares the complete relative package-file/SHA-256 maps of the
source, wheel and installed package, excluding only interpreter caches. It
rejects changed, missing or extra files, symlinks, duplicate/aliased wheel paths,
oversized inputs and mutations observed by its final reread. The checkout must
be Git's top-level directory; its package files must match the tracked inventory,
so an ignored alternate package cannot inherit the repository's source identity.

The collector uses six fresh isolated Python processes: source and installed
identity, `--stage0-offline stage0-status`, and the refused
`--stage0-offline --help`. Every child runs outside the checkout with bytecode
writes disabled. Only the source child inserts the explicitly verified checkout
into its import path. Both lanes use the same interpreter version and isolate
project bytecode-cache lookup to an unused path, preventing existing excluded
caches from supplying project code. The installed child requires a venv, one installed
distribution, a package import under that venv's site-packages, no checkout on
its import path, matching loaded module origins, and pip's local-wheel archive
digest without editable-source provenance. It does not reuse repository tests
whose helpers can insert the source checkout into `sys.path`.

After trusted imports, the invocation guard refuses audited network/process,
database-connection and filesystem-write events, plus Python thread starts.
Both the CLI captures and child output streams are byte-bounded, and each command
has a deadline; failure kills the
disposable process group. These are Python-level regression guards, not an OS
sandbox or protection from arbitrary native code. The status child additionally
runs under the kernel filter the Stage 0 command installs on itself, and both
lanes must report it `applied`
([kernel confinement](offline-analysis.md#kernel-confinement-of-the-stage-0-command)). Import-time setup, package
building, temporary venv installation and evidence-output writes are outside
the invocation guard. The required `applied` result covers the Linux x86-64
status process. Permitted reads and writes through already-open writable
descriptors remain outside the scope of this comparison.

The retained `megalodon-stage0-package-projection-parity-v1` receipt records the
source commit/tree, wheel filename/size/SHA-256, package version and file-map
digest, exact status/denial comparison and probe-output hashes. It contains no
absolute paths or raw child diagnostics. A missing, empty or failed receipt is
unavailable evidence. Partial artifacts are retained on workflow failure; their
presence does not establish a successful comparison.

This is **scoped synthetic projection parity**, not parity for every Stage 0
test, every guarded API or every installation format. No native analyzer,
model, sensor, HUD, service, firewall or owner-host workflow runs in this lane.
Aggregate tripwire counts remain `null`; this projection receipt keeps native
lanes and full-suite installed package parity `NOT_RUN`. Each single-lane
`stage0-ci-receipt.json` also reports `source_package_parity: NOT_RUN`; the paired
fixture comparison below records its own result. Independent review, owner acceptance
and all release, deployment, installation, model, detector, response and host
authority remain ungranted. The receipt summarizes CI observations; it does not
authenticate its inputs or independently attest to the workflow.

Run the inert collector tests with the standard library:

```bash
python -I -B -m unittest discover -s tests -p test_stage0_package_parity.py
```

The actual collector additionally requires a clean reviewed checkout, an
ephemeral built wheel and its isolated installed interpreter. Its `--help`
lists those explicit inputs. Dependency downloads occur only during the
workflow's locked setup step; wheel building, installation and probes have no
package-index fallback. Python/pip bootstrap and the hosted runner image remain
outside the existing dependency lock's claims.

## Fixture suite comparison

The Qwen zero-effect workflow separately runs its selected fixture modules
against the exact source and an installed wheel. `tools/stage0_fixture_parity.py`
copies tracked test, tool and contract inputs into a fresh directory outside
the checkout, omitting the application package. There is no `megalodon/` source
directory for tests or child commands to import. Tests that inspect or clone
application modules follow the imported module's file, including when that file
belongs to the installed wheel.

| Evidence | What it establishes | What stays separate |
|---|---|---|
| Projection receipt | Complete package-file equality and fresh status/help behavior | Fixture-suite execution |
| Source and installed v4 receipts | Required passing cases, reader/support-route probes, the measured 300-invocation support-action matrix and UNBOUND projections | Cross-lane comparison |
| Paired fixture v2 receipt | Equal case identities, outcomes, properties and v4 fields for the selected suite | Complete entry coverage, aggregate counters and owner acceptance |

The fixture interpreter is a fresh venv without pip or system packages. Its
existing thirteen locked test/backend dependencies come from the workflow's
already verified wheelhouse, with hashes required and the index disabled. The
project is installed from the one newly built wheel. No extra download,
dependency version or workflow permission is added. The runner verifies
dependency versions and metadata origins inside that venv, local-wheel
provenance, exact package-file maps and loaded application-module origins
before and after the suite. Python startup and approved dependency code remain
trusted; origin checks are not a general sandbox or publisher attestation.

The manifest binds the complete copied fixture inputs to the clean source
commit/tree. Missing, changed, extra or symlinked inputs refuse. Source package
files must match Git's tracked inventory as well as the wheel; ignored code
cannot inherit the source identity. The original checkout and fixture inputs
are rechecked before comparison. Both lanes retain their JUnit and v4 receipts.
The comparator rebuilds each receipt from its recorded inputs before comparing
every testcase identity, pass/skip result and recorded property, including cases
outside the collector's required subset. Failures, missing cases, differing skip
reasons, changed properties or stale receipts prevent a success result.

JUnit timing, timestamps and absolute output locations may differ. For pytest
skip locations, only the two verified fixture-root prefixes are removed; the
relative filename, line number and reason must still match exactly. Raw JUnit
hashes remain distinct and retained; only the JUnit digest is omitted from the
otherwise exact v4 receipt-field comparison. The paired
`megalodon-stage0-fixture-parity-v2` receipt records the selection, counts,
package and fixture bindings, both input hashes and the comparison result.
It does not rewrite either single-lane receipt's `source_package_parity` field.
The support-action probe requires both manager entries in three denial states,
all 45 named actions and five adversarial inputs. Each lane must retain its
unique passing measurement case, complete inventory, six integer count rows and
positive sentinel control. Missing or nonzero evidence refuses even when both
lanes omit the same observation. Historical v1 paired receipts remain bound to
their earlier source and v3 inputs; the current comparator requires v4 inputs.

This is equivalence for the named synthetic suite, not every product test or
every Stage 0 entry. Its existing kernel and loopback test controls run only in
the disposable CI job. Native model/analyzer qualification, installed owner-PC
behavior, a complete effect-entry inventory, aggregate zero-effect counts,
independent review and owner acceptance remain separate. Every authority flag
stays false. A failed run may retain partial files, which remain failed or
unavailable evidence. The workflow's eight-minute bound and `contents: read`
permission are unchanged.

Run the inert comparator tests with:

```bash
python -I -B -m unittest discover -s tests -p test_stage0_fixture_parity.py
```
