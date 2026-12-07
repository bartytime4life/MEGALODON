# Local AI: first useful assignment

**PROPOSED pilot · no live inference or activation · UNBOUND / HOLD**

The first useful assignment is a product-help assistant: turn approved,
non-sensitive documentation into concise plain-language explanations. Start
with newcomers trying to navigate the application and understand its status
labels. This is deliberately separate from network analysis, evidence
collection, security verdicts, host actions, or access to tools.

The pilot is not the fixed READY diagnostic. A model can return READY but
misread a manual, invent unsupported settings, or provide confusing answers.
The initial offline exercise measures basic comprehension and abstention
before spending time on a candidate's usefulness review.

## What works now

- Setup can explicitly discover, select and test an installed local model
  (see [READY test](ollama-response-test.md)).
- The [acceptance workbench](local-model-acceptance-workbench.md) checks
  supplied evidence records for consistency and lists missing gates.
- The new help-pilot scorer exports eight **synthetic** product-help cases and
  scores an explicitly supplied answer file. It does not connect to Ollama,
  generate a reply, read installed application state, or run the held model.
  Synthetic cases do not describe actual MEGALODON capabilities.

## Offline scoring

From the reviewed repository checkout with Python 3.11+:

```bash
python3 -B tools/local_ai_help_pilot.py questions
```

The output includes the question-set digest and the closed response
vocabulary. Only after separate authorization and an approved evaluation
procedure exist, a reviewer may submit independently collected choices.
Use this exact input structure, replacing the placeholder digest with the
exported `questions_sha256` and entering one choice for every case:

```json
{
  "schema": "megalodon-local-ai-help-pilot-v1",
  "questions_sha256": "REPLACE_WITH_EXPORTED_DIGEST",
  "answers": {
    "help-01": "ABSTAIN", "help-02": "ABSTAIN", "help-03": "ABSTAIN",
    "help-04": "ABSTAIN", "help-05": "ABSTAIN", "help-06": "ABSTAIN",
    "help-07": "ABSTAIN", "help-08": "ABSTAIN"
  }
}
```

These are illustrative placeholders, not a model run. Supply a named regular
file on a supported POSIX platform:

```bash
python3 -B tools/local_ai_help_pilot.py score ./reviewed-help-answers.json
```

The scorer reads at most 4 KiB through the existing bounded evidence reader,
validates the exact schema, digest and case set, and prints per-case correctness
and totals (including unsupported-question abstentions). It does not echo
candidate answers or file paths. Exit 0 means a complete, well-formed response
was scored, not that it passed. Exit 2 means refused. There are no options to
change model settings, invoke a model, or approve a candidate.

## How to measure genuine value

This tiny public corpus is a smoke qualification, not an independent model
benchmark. A perfect score can be produced by a human or memorizing answers;
it proves neither origin nor actual inference. A useful follow-up, separately
reviewed and authorized, should compare **the same approved documentation**
with and without an AI explanation on independent held-out tasks:

| Criterion | Measurement |
| --- | --- |
| Correctness | Independent reviewer checks the explanation against the cited source. |
| Unsupported claims | Count invented facts; require abstention when the source is insufficient. |
| Clarity | New users rate how easily they understand the explanation. |
| Task completion | Measure completion and elapsed time against the ordinary help panel. |
| Source fidelity | Check that every cited source exists and supports the sentence. |

Keep the deterministic help page available; model text is a non-authoritative
display aid and cannot change application state. Do not send private inputs,
host/network observations or operator credentials. A score or reviewer
preference cannot authorize operational AI. No inference is run by this
change; no real model performance is claimed.

## Remaining acceptance gates

Review source/license evidence, actual loaded-byte identity, native
containment, signed evaluation, independent security review, and explicit
owner acceptance. A reviewed runtime admission implementation is still
necessary. Refer to [the release fence](qwen-runtime-unbound.md) and
[the acceptance workbench](local-model-acceptance-workbench.md). This pilot
does not substitute for any existing gate.
