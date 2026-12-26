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
the list, suggest a trap, raise the urgency by one level, and explain in a few
sentences how the findings may fit together. It cannot lower the urgency or
remove a step. When the case is urgent, the rules' first two steps stay first.

| The model is sent | The model is never sent |
| --- | --- |
| MEGALODON's own words for each kind of finding, how serious it is, how many and how many minutes ago, and the fixed analyst lessons below | Addresses, app names, accounts, file names, log lines, packet contents |

An attacker can write into a log line or a file name, and a model that reads it
can be steered. That is why the model does not get any.

* **It stays on this machine.** The only address is `127.0.0.1:11434`. A model
  that Ollama would run in its cloud is not offered. MEGALODON downloads none.
* **Its sentences are its own.** They are shown with the model's name and can be
  wrong. They are left out when they promise that you are safe, claim that
  something was done, or name an address, link, command or number that is not
  in the findings.
* **An answer outside the lists is not used.** The rules' advice then stands
  alone, and you are told why.

## What the model is taught

A general model knows a lot about security and little about how to judge one
computer's findings. MEGALODON teaches it that with fixed text, in
[`megalodon/analyst.py`](../megalodon/analyst.py). It works with **any local
model** you choose, such as Qwen, Llama, Gemma or Mistral. It is instruction,
not training: the model's own files do not change.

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

With Ollama, you can make a separate analyst model from one you already have:

```bash
megalodon guardian briefing --modelfile qwen3.5:4b > Modelfile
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

```bash
megalodon guardian advise
```

```bash
megalodon guardian advise --list-models
```

```bash
megalodon guardian advise --model qwen3.5:4b
```

Add an incident ID to ask about one incident, or `--json` for JSON. Guardian
requests can stay off. The advice covers what `megalodon respond run` has read,
so an empty answer is not proof that nothing happened.

## Does a model answer sensibly here?

```bash
megalodon guardian advise --check --model qwen3.5:4b
```

Twelve made-up cases have an answer agreed beforehand, from a harmless update to
a break-in with cleared logs.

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

## What this does not change

General AI analysis stays [UNBOUND](qwen-runtime-unbound.md), Stage 0 stays
offline and the release stays on HOLD. This is one narrow exception that the
owner turns on, with a closed question and a closed answer. A model still cannot
establish a fact, permit sharing or authorize an action.
