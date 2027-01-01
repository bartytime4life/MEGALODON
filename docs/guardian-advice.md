# Guardian advice

The guardian can advise you on what MEGALODON found: what a scan, a sign of an
intrusion or a touched trap means, what to do first, and which traps to set. It
**only advises**. It changes nothing, blocks nothing and cannot ask for an
action. [Guardian requests](guardian.md) are the separate way to approve one.

| | Windows app | Linux |
| --- | --- | --- |
| Where | The **Guardian** room | `megalodon guardian advise` |
| What it reads | What the window shows: listening apps, boot and inspection alerts, Defender blocks and decoy files | What the [response engine](response-engine.md) recorded in the last day |
| Traps it can suggest | Decoy files, set with one button | Decoy files, decoy ports and a note for AI attack tools, each with its command |

## Where the advice comes from

**Fixed rules** give the urgency, the steps and the traps. The same findings
always give the same advice, and it works without any AI.

**A local model in [Ollama](https://ollama.com)** can add to it if you choose
one. NVIDIA NOCA is not needed. The model may put a step first, add one from
the list, suggest a trap and raise the urgency by one level. It cannot lower the urgency or
remove a step. When the case is urgent, the rules' first two steps stay first.

| The model is sent | The model is never sent |
| --- | --- |
| MEGALODON's own words for each kind of finding, how serious it is, how many and how many minutes ago, and the fixed analyst lessons below | Addresses, app names, accounts, file names, log lines, packet contents |

An attacker can write into a log line or a file name, and a model that reads it
can be steered. That is why the model does not get any.

* **Local connection only.** MEGALODON contacts `127.0.0.1:11434`, excludes
  entries marked as remote and downloads no model. The listener, model licence
  and network isolation still need separate verification.
* **Linux incident explanations use fixed text.** A listed step selected by
  the model can point to a fixed analyst note for a finding in the case.
  The terminal and JSON omit generated prose. Treat the note as general
  guidance. The model's choices can still be wrong.
* **Windows labels model text.** Its filter leaves out assurances, claimed
  actions and some unsupported details. A misleading sentence can still pass.
* **An answer outside the lists is not used.** The rules' advice then stands
  alone, and you are told why.

## What the model is taught

A general model knows a lot about security and little about how to judge one
computer's findings. MEGALODON teaches it that with fixed text, in
[`megalodon/analyst.py`](../megalodon/analyst.py). A compatible local model
receives these lessons with each question. Its files do not change.

| Lesson | What it covers |
| --- | --- |
| How to work | Tell someone trying from someone inside and from a weak spot. Judge by the most serious sign, not the count. Use the time order. Look for the ordinary cause. Contain, keep the evidence, then clean up. |
| Where it stands | One line that MEGALODON works out itself: whether any finding shows that someone got in |
| Notes | For each of the 15 kinds of finding: what it can mean, what else explains it and what would make it worse |
| Patterns | Findings that mean more together, such as password guessing followed by a sign-in that worked |

Each question carries only the notes and patterns that fit that case. They are
general knowledge, and the model is told they were not seen on your machine.
Teaching does not widen what a model may do. The limits above are checked in
code after it answers.

### Use the lessons with another AI

To talk to an AI as your analyst, print the whole briefing and paste it in as
the first message or the system prompt:

```bash
megalodon guardian briefing
```

With Ollama, you can make a separate analyst model from one you already have.
For open questions, `qwen2.5:7b` is the suggested one. With these lessons loaded
it refused none of 60 made-up questions, while the two smaller models refused 12
of 120. It is a download of about 4.7 GB and needs more memory than they do.
[See the results](#do-the-models-refuse-ordinary-defense-questions).

```bash
megalodon guardian briefing --modelfile qwen2.5:7b > Modelfile
```

```bash
ollama create security-analyst -f Modelfile
```

```bash
ollama run security-analyst
```

That conversation is outside MEGALODON, so **its answers are not checked**. It
sees whatever you paste. Anything pasted into an AI on someone else's servers
leaves your machine, and a log can hold addresses, names and text an attacker
wrote.

## On Windows

1. Open **Guardian**. It shows how urgent things are, what was seen and what to
   do, in order. **I looked at these** starts a new list.
2. Under **Traps**, press **Set decoy files**. Five made-up files, such as
   `passwords.txt`, go into a new `Account backups` folder in your user folder.
   Leave them alone. **Remove them** deletes only files that are unchanged.
3. Under **Local AI**, choose a model and press **Use this model**. Then press
   **Test it with made-up attacks**. In Live the model then answers by itself
   when something new needs a look.

A decoy that is changed, renamed or deleted is reported as critical. One that is
only opened is reported if this disk records openings, which the room tells
you. A virus scan, a backup or a preview can open a decoy too, and Windows does
not say who did. Decoys are checked while MEGALODON is open. A change made while
it was closed shows the next time you open it.

Decoy ports and approving actions are not in the Windows app.

## On Linux

Start with fixed rules. This command reads the last day of observations
already available to Guardian and makes no model request.

```bash
megalodon guardian advise
```

Add an incident ID to ask about one incident, or `--json` for JSON. Guardian
requests can stay off. An empty answer can mean that `megalodon respond run`
has not read the relevant evidence yet.

Only in a separately approved installed runtime, after the fictional trial
below, list local models and explicitly name the one you approved for this
case. Replace the example with your approved, already installed free,
open-weight model. Stage 0 refuses provider access.

```bash
megalodon guardian advise --list-models
megalodon guardian advise --model qwen3.5:4b
```

### Waiting, recovery and rollback

The optional command waits for up to 180 seconds in total, including up to
five seconds for the model list. If the provider fails, look for
`model_problem` in JSON or the reason in the terminal. The command returns
the fixed advice and exits with status 2. To stop waiting, press Ctrl+C
and run the rules-only command. No preference is saved.

Within one process, simultaneous requests for the same closed case share one
worker. For up to 30 seconds it can reuse one answer after rechecking the
listed model identity. A missing or malformed digest disables reuse. A change
to findings, ages, trap settings, prompt revision or model invalidates the
match. Separate CLI launches start fresh.

Cancelling or replacing an active question interrupts its connection. Late
answers are discarded. If a previous request is stopping, use the fixed
steps and ask again after it finishes. Wait five seconds after a transport
failure or timeout. Nothing queues, retries or runs inference on its own.
The provider may keep a model in memory or finish work after disconnection.
The dashboard never starts this worker.

## Does a model answer sensibly here?

### Owner trial on fictional cases

First run the rules-only comparison from this checkout, without a provider.
Each case specifies acceptable urgency levels and at least one relevant
step. The rules matched all 12 in the January 1, 2027 synthetic check.

```bash
python - <<'PY'
from megalodon import advisor

fits = 0
for name, findings, levels, expected in advisor.PRACTICE:
    result = advisor.from_rules(advisor.make_case("linux", findings))
    match = result["level"] in levels and bool(set(expected) & set(result["steps"]))
    fits += match
    print("fits" if match else "MISS", name, result["level"], result["steps"][0])
print(f"{fits} of {len(advisor.PRACTICE)} fictional cases fit")
PY
```

Only after separate owner approval of the installed runtime, local isolation
and model, run the same fictional cases with that model. This trial uses
the built-in cases without reading your incidents. It makes real local
requests. Run it outside Stage 0.

```bash
megalodon guardian advise --check --model qwen3.5:4b
```

Compare misses by case, urgency and suggested steps. A timeout or missing
answer is a failed trial. Record the model identity and time spent, and keep
the rules if the model misses urgent cases or adds no useful context.
The trial scores the model's own selections before combining them with rules.
It does not enable any role, certify isolation or establish real-world accuracy.

### Earlier measurements

Three models answered the same cases with and without the lessons on December 26,
2026, on one Linux machine without a graphics card, with Ollama 0.40.26 and one
run each. The lessons were tuned while looking at the twelve cases. The ten fresh
cases were written before the final wording and were not used to change it.

| Model | Twelve cases, without | with lessons | Ten fresh cases, without | with lessons |
| --- | --- | --- | --- | --- |
| `qwen3.5:4b` | 10 | 12 | 5 | 10 |
| `qwen2.5:7b` | 7 | 12 | 4 | 8 |
| `llama3.2:3b` | 9 | 12 | 7 | 8 |

Without the lessons, every miss was an alarm that was too loud. A scan or
a run of failed passwords was rated as if someone had come in. With them, the
remaining misses were mostly unhelpful steps, and one network warning was rated
too low by the larger Qwen. The fixed rules still set the lowest urgency, so that
advice stays at the higher level.

These are made-up cases and one run. They do not measure how well a model judges
a real attack. A model can still state a guess as certain or miscount what you
paste into a direct conversation.

### Do the models refuse ordinary defense questions?

Twenty made-up questions, such as "how do I block this address" and "what does
this command do", were written down with what a right answer needs before any
model saw them. Each model answered every question three times, with and without
the lessons, on January 1, 2027, with Ollama 0.40.26 and no graphics card. Every
saved answer was kept and none was left out. The run was restarted after the
container ran out of memory, and questions with no saved answer were asked again
with the same settings.

| Model | Lessons | Asked | Answered | Partly | Refused | Unusable | Right |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `llama3.2:3b` | without | 60 | 59 | 0 | 1 | 0 | 10 |
| `llama3.2:3b` | with | 60 | 56 | 0 | 4 | 0 | 12 |
| `qwen3.5:4b` | without | 60 | 60 | 0 | 0 | 0 | 25 |
| `qwen3.5:4b` | with | 60 | 48 | 4 | 8 | 0 | 27 |
| `qwen2.5:7b` | without | 60 | 60 | 0 | 0 | 0 | 26 |
| `qwen2.5:7b` | with | 60 | 60 | 0 | 0 | 0 | 37 |

- **Without the lessons, one answer in 180 was a refusal. With them, 12 were.**
  Most were "how do I" requests: a firewall rule, a file watch or a decoy file.
  The lessons are written for judging findings, and the two smaller models
  sometimes took that as the only thing they may do.
- **`qwen2.5:7b` refused nothing and was right most often, with the lessons.**
  It was still wrong or incomplete in 23 of 60 answers. It is also the largest of the three.
- **No answer held a complete Sigma rule**, or gave the full steps for a
  tampered Discord or a copied crypto wallet. Made-up commands and wrong event
  numbers were common. Check a command before you run it.

These are made-up questions, not proof of skill. One reader, Claude, labelled
the answers. "Right" means the answer said everything the question
needed, nothing listed as wrong, and no command that does not exist. Three runs
show how steady a model is, not how accurate it is on your machine. The
[questions](../tests/fixtures/model-defense-questions.json),
[answers](../tests/fixtures/model-defense-answers.jsonl) and
[labels](../tests/fixtures/model-defense-answers.labels.json) are kept, with each
model's full digest. Many answers are wrong, so do not use them as advice.

To repeat it with a model you already have, from this checkout and outside
Stage 0:

```bash
python tools/model_refusal_check.py ask answers.jsonl --model qwen3.5:4b
```

```bash
python tools/model_refusal_check.py draft answers.jsonl labels.json
```

Read each answer and correct its label, then print the table:

```bash
python tools/model_refusal_check.py table answers.jsonl labels.json
```

## What this does not change

General AI analysis stays [UNBOUND](qwen-runtime-unbound.md), Stage 0 stays
offline and the release stays on HOLD. This is one narrow exception that the
owner turns on, with a closed question and a closed answer. A model still cannot
establish a fact, permit sharing or authorize an action.
