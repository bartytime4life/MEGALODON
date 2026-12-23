# ARTEX findings: from a pentest export to cited defensive actions

**Status: offline and advisory, December 15, 2026.** This adds a playbook of 30
finding classes, a reader for ARTEX's findings export, and a closed context
that a local model can be given. It takes no action, opens no socket and calls
no model. Local AI stays [UNBOUND](qwen-runtime-unbound.md): its answer is
checked for citations and shown as advice.

## Why

When you run [ARTEX](https://github.com/BaaRai/ARTEX) against your own systems,
its findings page exports what it proved: a class, a severity, a triage status
and how well it was verified. This turns that file into an ordered list of what
to do on the defending side, with every step tied to the fields that led to it,
and into facts a local model can rank without reading any text from the tested
targets.

ARTEX is AGPL-3.0. Only the export's field names and enumerated values were
taken from it (read at `f90fb23`); the playbook is written for MEGALODON and is
Apache-2.0.

## How it works

1. In ARTEX, open **Findings → Export** and choose **JSON** (preferred: it
   carries `verification_status` and `poe_level`) or **CSV**.
2. Triage it:

   ```bash
   megalodon-evaluate artex-triage findings-20261215-101500.json
   ```

   Each finding gets a playbook class, a bucket and a list of action ids:

   | Bucket | When |
   | --- | --- |
   | `now` | Critical, or high and proven (verified, `poe_level` ≥ 2, or confirmed). |
   | `soon` | High but unproven, or medium and proven. |
   | `plan` | Everything else that is still open. |
   | `review` | Marked risk accepted: check the acceptance still holds. |
   | `retest` | Marked fixed or resolved: rerun the check. |
   | `none` | False positive, duplicate or ignored. No actions. |

   Unproven findings list their *verify* step first. Each finding's `evidence`
   names the field that chose its class (`vulnclass`, a `CWE-`/`CVE-`
   identifier, or a playbook name term) and the severity, status and
   verification it was bucketed on. `corroborate` lists MEGALODON signals
   (for example `webroot_watch:WEB_SHELL_PATTERN` for an upload flaw) worth
   checking to see whether anyone besides the test used the weakness.
3. For a local model, print the closed facts or a ready prompt:

   ```bash
   megalodon-evaluate artex-triage findings.json --view model-context
   megalodon-evaluate artex-triage findings.json --view prompt > prompt.txt
   ```

   The context groups findings by bucket, class, severity and verification, and
   carries only those enumerations, counts, `F`/`G` reference numbers and
   playbook action ids. It is capped at 3,072 bytes; lower-priority groups are
   dropped first and `truncated` says so. Finding names, summaries and evidence
   never enter it, so text planted on a tested site cannot steer the model.
4. Give `prompt.txt` to your local model yourself (for example
   `ollama run <your qwen tag> < prompt.txt > answer.json`). MEGALODON does not
   send it. Then check the answer:

   ```bash
   megalodon-evaluate artex-check-answer findings.json answer.json
   ```

   Only plan entries whose group exists and whose every action is listed for
   that group (or is a `common.` action) are kept. Anything else is rejected
   with a reason code: `UNKNOWN_GROUP`, `UNCITED_ACTION`, `ACTIONS_SHAPE`,
   `WHY_SHAPE`, `ENTRY_SHAPE`. The model's sentence is kept as
   `why_model_text`, labelled as model text.

   Valid citations are not enough. The check also requires every group in the
   `now` bucket (listed in `missing_now_groups` when skipped) and a plan ordered
   by bucket, most urgent first (`misordered_at` names the first entry out of
   order). A small local model follows prompt rules that nothing enforces only
   loosely, so both rules are checked here rather than trusted.

   This follows OWASP's advice for model output (LLM09:2025 Misinformation):
   hallucinations "appear credible", users over-trust them, and the remedies
   are cross-checking against trusted sources and human review of anything
   critical ([OWASP LLM09](https://genai.owasp.org/llmrisk/llm09/)). Here the
   trusted source is the export and the playbook, and the check is code, not a
   second model. Anthropic's report of an AI agent claiming credentials it
   never obtained
   ([November 13, 2025](https://www.anthropic.com/news/disrupting-AI-espionage))
   is the same failure on the attacking side. Asking the model to verify itself
   can reduce errors
   ([Chain-of-Verification, Dhuliawala et al., ACL Findings 2024](https://aclanthology.org/2024.findings-acl.212)),
   but a model's own check is still model text, so it is not relied on here.

   | `status` | Meaning | Exit code |
   | --- | --- | ---: |
   | `citations_verified` | Every entry cited, every `now` group present, in order | 0 |
   | `incomplete` | Citations hold, but a `now` group is missing | 3 |
   | `misordered` | Citations hold and nothing urgent is missing, but a later bucket comes first | 3 |
   | `partially_rejected` | Some entries were rejected | 1 |
   | `rejected` | No entry was kept | 1 |

   Exit code 2 means the export or answer could not be read.

## Reading limits while it parses

The export comes from the systems ARTEX tested, so its text is untrusted. Run from the command line on Linux 5.13
or later, `artex-triage` and `artex-check-answer` read their files first and then restrict themselves with
Landlock (`megalodon/read_confinement.py`): from then on the process can only read Python's installation, this
package and the system's shared libraries, and can write no file. A parser bug triggered by a crafted export cannot
open `~/.ssh` or another file of yours. The JSON output reports it under `process_confinement`, with the kernel's
Landlock version; `unavailable` means the kernel has none and nothing was restricted. `MEGALODON_READ_CONFINEMENT=0`
turns it off. A program that calls these commands' code directly is not restricted, since the limit cannot be
lifted afterwards. The idea follows ARTEX's own worker filesystem policy; no ARTEX code is used.

How it follows the kernel's guidance ([Landlock userspace API](https://docs.kernel.org/userspace-api/landlock.html),
checked December 15, 2026):

* **Best effort by version.** Landlock arrived in Linux 5.13 (ABI 1). Later versions added rights the policy also
  denies when the kernel knows them: `REFER` (ABI 2), `TRUNCATE` (ABI 3) and `IOCTL_DEV` (ABI 5). The kernel's
  version is read first, as the documentation asks, and reported as `process_confinement.abi`. Network rights
  (ABI 4 for TCP) are not used: the Stage 0 seccomp filter already refuses the network.
* **Open files keep their rights.** The export was read before the policy applied, and standard output stays
  writable, which is what lets the report be printed.
* **OverlayFS.** A Landlock rule on one layer of an overlay does not apply to the merged view. The rules here are
  set on paths as the process sees them (the merged view), which is what a container's root filesystem needs.

## What it does not do

* It does not confirm a finding. ARTEX's own verification fields are reported as given.
* It does not apply a fix, block an address, or change a router or firewall.
* An unclassified finding gets only the scope and record steps; read it yourself.
* A clean `corroborate` check means only that the listed signals saw nothing in
  what MEGALODON collected.

## Files

* Playbook source: [`contracts/artex-playbook/v1/playbook.json`](../contracts/artex-playbook/v1/playbook.json).
  Edit it, then run `python tools/build_artex_playbook.py` to rebuild the
  compressed copy in the package (about 7.5 KB) and its pinned SHA-256.
  `--check` verifies without writing.
* Reader and checks: `megalodon/artex_findings.py`.
* Synthetic samples: [`examples/artex/`](../examples/artex/).

See also [ARTEX defense on a home network](artex-home-network-defense.md), which
covers seeing ARTEX-style activity *aimed at* you rather than reading its report.

## Review evidence side by side

From the checkout root with the project environment active, make a private
HTML report from the synthetic sample in a new directory.

```bash
(
  set -eu
  umask 077
  out=$(mktemp -d)
  python -m megalodon.evaluation artex-triage examples/artex/findings-sample.json \
    --view html > "$out/review.html"
  printf '%s\n' "$out/review.html"
)
```

Open the printed path locally. The static page uses no scripts or external
resources. It omits finding names, summaries, target identifiers and evidence
text. Treat even the remaining classifications as private. The default JSON
report remains unchanged.

F2 is critical and urgent while its source verification is unverified.
F1 is also urgent and ARTEX marks it verified. Neither row establishes local
compromise. CSV has no verification column, so every row shows **Not supplied**.
An absent or unrecognized JSON verification value shows **Missing or unknown**.
References such as F2 belong to one export only. The action line describes
this triage run. It cannot establish that someone remediated a finding.
