# M06 component withdrawal paper exercise

**Synthetic only / HOLD.** This original, fictional exercise implements the
written review proposed in [the open-source guide](../../../docs/open-source-review.md#discussion-exercise)
and [#973–#974](https://github.com/bartytime4life/MEGALODON/issues/974).
It supplies no operator intent, native adapter, production consumer or acceptance.

The [input schema](schema.json) describes two finite plan snapshots and prior
mock-record bindings. The [receipt schema](receipt-schema.json) fixes the result
to `paper_exercise`, `synthetic_only`, `HOLD`, unauthenticated and zero authority.
The standalone [reviewer](../../../megalodon/lab_component_review.py) compares
metadata in memory. It follows no reference, reads no configuration or artifact,
and starts no network request, process, thread, database or model.

## Reproduce the fictional discussion

From a disposable development checkout, with the test environment available:

```bash
PYTHONDONTWRITEBYTECODE=1 python -m megalodon.lab_component_review \
  < contracts/lab-component-review/v1/fictional-withdrawal.json
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest tests/test_lab_component_review.py
```

The first command uses stdin/stdout only. It has no target, output-path, tool,
configuration or action arguments. Exit 0 means the paper comparison completed,
including results requiring review. It never means a component or lab is accepted.
Refusals exit 2 with one fixed error code and no partial receipt or input echo.

The [fictional input](fictional-withdrawal.json) contains three invented
components and three mock records. Its source pins and artifact digests are
illustrative strings, not real builds. Dates are scenario dates, not execution
measurements or observations of an actual publisher. The data are
project-generated under the repository's Apache-2.0 license.

| Component | Fictional change or gap | Expected discussion result |
| --- | --- | --- |
| `demo-sensor` | Support is withdrawn; version and artifact digest stay the same. The recorded fallback is review of an alternative. | Support withdrawal remains visible. The old component-metadata binding no longer matches; a maintainer and reviewer must reconsider the record. No alternative is selected. |
| `demo-decoder` | Artifact bytes are represented by a different digest under the same filename and version. | The artifact field changes and the old binding no longer matches. An unchanged name cannot carry the record forward. |
| `demo-observer` | The unreviewed support reference describes a stale provider record. Support remains unknown. | The metadata binding matches, but `SUPPORT_UNKNOWN` still requires review. The external reference is not followed or copied into the receipt. |

For this input, all three mock records require review, every `reuse_authorized`
flag is false and the plan requires review. These are construction outcomes,
not three independent operational trials or an efficacy measure.

## Review decisions and missing evidence

The output identifies changed fields and separate fixed gap codes. Missing
version, artifact identity, configuration or origin stays unknown. A
`documented` support label without a date or reference produces
`SUPPORT_EVIDENCE_MISSING`. Support labels are scenario assertions; even a
complete label is not verified current maintainer coverage.

A null component inventory means unavailable; an empty array means a declared
empty set. An unavailable comparison emits no added/removed/equal-component
claim and requires review. Equal hashes cannot hide unavailable inventory or
unknown source identity. Added and removed components remain distinct.

The responsible roles are labels for a written discussion, not authenticated
participants or recorded human decisions:

1. The **maintainer** supplies missing version/origin/support evidence and a
   fallback proposal, or explains why it must wait.
2. The **release reviewer** inspects changed metadata and affected mock records.
   Keep old statements with their original subjects.
3. The **operator** identifies the additional evidence and exact-scope decision
   needed before a future experiment. No decision is made by this tool.

Use the latest independently reviewed baseline and retain intervening withdrawal
records. Returning a component to earlier bytes changes the withdrawn plan
again; it cannot automatically restore service or approval. The tool cannot
detect an omitted history or an arbitrary caller-selected baseline. Even an
unchanged, complete comparison grants no reuse or execution authority.

## Binding and bounds

`component_fingerprint` binds **metadata**, not binary bytes. Encode a validated
component object as ASCII JSON with sorted keys, separators `,` and `:`, and no
whitespace. Hash `megalodon.lab-component/v1` followed by a newline and those
bytes with SHA-256. The plan fingerprint uses the domain
`megalodon.lab-component-plan/v1`; sort its components by `component_id` before
the same encoding. Null inventory remains null. Array ordering alone does not
change the review; changing any component field, plan ID or source pin does.

An artifact digest, source commit/tree and reference are supplied declarations.
The reviewer does not open a binary, resolve a Git revision, authenticate a
publisher, verify a signature or carry an owner decision. It cannot resolve
[#445](https://github.com/bartytime4life/MEGALODON/issues/445)'s provenance hold.

Input is at most 65,536 UTF-8 bytes, with 16 components per plan and 32 mock
records. IDs use at most 48 lowercase letters/digits/hyphens; artifact names are
path-free ASCII basenames of at most 64 characters. Versions are at most 64
printable ASCII characters; references at most 256. Digests use lowercase hex.
Dates are calendar-valid `YYYY-MM-DD`. Duplicate JSON keys, non-finite values,
unknown fields, duplicate IDs and excess counts refuse before a receipt exists.
Unique IDs and the input-byte bound are semantic checks beyond JSON Schema.

## Evidence limits

The effect-tripwire tests exercise the in-memory review and bounded parser,
including an external reference and stale provider note. Imports/interpreter
startup and arbitrary caller code are outside that observation. These tests do
not establish OS containment, cancellation of previously admitted work, native
sensor behavior, packet loss, platform acceptance or operational durability.

Native plans and evidence remain under [#974](https://github.com/bartytime4life/MEGALODON/issues/974),
[#975](https://github.com/bartytime4life/MEGALODON/issues/975) and
[#976](https://github.com/bartytime4life/MEGALODON/issues/976). Independent and
owner dispositions remain separate. The existing mock response lifecycle and
its nine scenarios are unchanged; no production path consumes this receipt.
