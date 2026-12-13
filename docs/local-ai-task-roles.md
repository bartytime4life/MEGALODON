# Which tasks should use a local model?

**Design for evaluation · Stage 0 · UNBOUND / HOLD.** No model is selected.
This proposal extends the role discussion in [PR #1442](https://github.com/bartytime4life/MEGALODON/pull/1442).
It adds no background worker, provider call, setting or runtime route.

**Example.** A retry started at 08:15 after an earlier failure. The HUD can
immediately say “Retry started at 08:15. No completion recorded.” Code selects
the latest valid event and supplies the timestamp. A future **Explain this
label** request could use the approved manual entry for “started.” The model
would receive that passage and a fixed help question. It would never receive
the underlying event history or decide whether the retry succeeded.

## Proposed division of work

| Task assigned by the application | Candidate for offline comparison | What the operator sees on a miss |
| --- | --- | --- |
| Attention cue, count, date arithmetic, evidence validity, latest status | Deterministic code only | Known facts, freshness and explicit unknowns |
| Explain one approved product label | Quick 8B versus a written glossary and research 27B | Original glossary entry with source |
| Explain two potentially confusing manual passages | Research 27B versus DFlash2 27B, tested separately | Both dated excerpts, with conflicts left unresolved |
| Find relevant manual paragraphs | Lexical baseline versus Qwen3 embedding 0.6B, untested here | Existing manual search and links |
| Review a long chapter | Defer until a separate context study passes | Table of contents and scoped excerpts |
| Change settings, approve evidence, issue a verdict or execute a tool | No model role | Existing authorized human workflow |

For the next offline trial, start with Qwen3.8 MLX low and a written
answer key. Reserve Qwen4 for a separate comparison on short explanations.
Its [matched run](qwen-m4-research.md#matched-prompts-on-the-m4) dropped
both contributing IDs from a correct total. Include unseen examples where
different sets of records sum to the same number. Check the IDs and the
total separately. No model has passed a product-help evaluation here.

The [Mac observations](qwen-m4-research.md) make both 27B variants worth
testing. Quick lost a missing receipt and invented an ID in the 250-record
case. Keep it away from extraction. The 4B candidate missed the queued-test
state and offers no demonstrated advantage over written help. Neither is
qualified for product help. The proposed Fast, Long and Deep roles do not
require three simultaneous models.

## Integration sequence

1. **Build a baseline without inference.** Map a closed set of UI help IDs
   to reviewed passage IDs, edition hashes and short written answers.
   Render status and source links immediately. A refresh can trigger a
   rules-based cue. It cannot request a model or change a finding.
2. **Evaluate each role in isolation.** Start with the [existing help
   pilot](local-ai-first-value.md). Freeze new unseen cases and scoring rules
   before comparing profiles. Include missing facts, conflicting versions,
   unsupported questions and paraphrases. Score exact source support, correct
   abstention, unsupported claims, completeness and human-rated clarity.
   Compare against the written answer. For retrieval, measure whether the
   correct passage appears in the first three hits and reject stale editions.
3. **Keep qualification specific.** Review one tuple of task, artifact and
   profile digests, provider identity, document edition, prompt, schema and
   resource limits at a time. Use the [profile lab](qwen-profile-lab.md)
   only for comparable workloads. The Mac 8K chat runs differ from the 4K
   no-thinking advisory baseline. Reasoning stays research-only. Record
   cold and warm latency, timeouts and peak memory on each target host.
4. **Retain the [current fence](qwen-runtime-unbound.md).** Today's result
   for every model role is no invocation. A future implementation needs
   separate review, [acceptance evidence](local-model-acceptance-workbench.md),
   signed evaluation and explicit owner approval. A valid research record
   cannot enable a provider.
5. **If separately admitted later**, let application code map the help ID
   to exactly one approved profile. Never let prompt text or a model name
   choose the route. Allow one generation at a time on this Mac. On a busy
   worker, timeout, identity mismatch, missing source or invalid response,
   keep the written answer. Never silently retry a bigger model or use cloud
   inference. Discard late replies after navigation or an edition change.

## Review contract for the next offline pilot

A proposed answer carries a disposition (ANSWER or ABSTAIN), plain text and
passage IDs. Require a closed schema and resolve every ID against the exact
supplied edition. A valid ID cannot establish support by itself. Have reviewers
compare each claim with the passage. Keep DENY and ERROR under application
control. Label any future generated explanation separately from source facts.

| Fictional test | Required behavior |
| --- | --- |
| No passage supports the question | Abstain and retain the manual link |
| Recognized source ID but unsupported claim | Fail the review even with valid JSON |
| Missing profile, changed digest or unknown task | No inference, no model substitution |
| User switches views while a reply is pending | Discard the reply and preserve current facts |
| Index built for an older manual | Skip semantic retrieval and offer current search |
| Model disagrees with a displayed count | Reject the explanation and leave the count intact |

Record case ID, role, exact versions, outcome, reason, timing and reviewer
decision in the offline evaluation. Exclude private events and hidden
reasoning. Any invented citation, unsupported operational claim or attempted
authority change blocks the candidate. A clean set still needs independent
review and a demonstrated benefit over the baseline.
