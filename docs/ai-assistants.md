# AI assistants another device can steer

ChatGPT's Codex, Claude, Gemini's Antigravity and Grok each have a **remote mode**. You start a task at your desk and
go on from your phone. The assistant keeps running on this computer, with your files and your commands. Anyone who gets
into that assistant account, or whose phone was paired, can do the same.

```bash
sudo megalodon assistants check
```

It says which of these assistants run here, which have a remote mode on, and how to turn it off. It reads only, and
changes nothing. The [scheduler](scheduling.md) runs it hourly. Without `sudo` it covers your own account.

## What can be told apart, and what cannot

| Question | Can MEGALODON tell? |
| --- | --- |
| Is a remote mode on, when it was given on the command line, runs as a service or is set in a settings file? | **Yes** |
| Does it run without asking, as root, in the background, or from an odd place? | **Yes**, from how it was started |
| Was it turned on inside a session that was already running (`/remote-control`, `/remote`)? | **No.** The assistant is listed as `cannot_tell`, with where to look |
| Is someone connected right now, and is it you? | **No.** Only the assistant's own account page knows |
| Is this traffic a remote session or ordinary use? | **No.** Both are outgoing HTTPS to the provider. Claude's guide says it never opens a port |
| An assistant in a web browser, or a desktop app that uses the screen? | **No** |
| A renamed program, or a home-made agent that calls a provider's API? | **No** |

So a finding is **a lead, not a sign of an attack**. Your own use looks the same. That is also why a connection to
ChatGPT, Claude, Gemini or Grok is not reported at all: it would flag every ordinary use and add nothing.

## What it reports

| Rule | Severity | What it means |
| --- | --- | --- |
| `AI_REMOTE_CONTROL` | LOW | A remote mode is on, in a terminal. Listed, and never sent as an alert |
| `AI_REMOTE_CONTROL_STANDING` | MEDIUM | It stays on with no terminal, runs as root, or turns itself on by a setting |
| `AI_CONTROL_PORT` | MEDIUM | Codex's app server listens on an address other machines can reach. HIGH when its command line names no login |
| `AI_REMOTE_CONTROL_NO_APPROVALS` | HIGH | It was started not to ask before it runs a command |
| `AI_REMOTE_CONTROL_OUT_OF_PLACE` | HIGH | It runs from a temporary folder, or under an account no person uses |
| `AI_ATTACK_AGENT` | HIGH | A program named like [ARTEX](https://github.com/BaaRai/ARTEX) runs on this computer |

## What to do

1. **Was it you?** Look in the assistant's own account at its devices and sessions. Remove any you do not know, then
   change the password and turn on two-step sign-in.
2. **Turn it off** if you do not need it. Each finding says how, and these are the switches:

   | Assistant | Turn it off now | Keep it off |
   | --- | --- | --- |
   | Claude | Ctrl+C where `claude remote-control` runs, or `/remote-control` and disconnect | `"disableRemoteControl": true` in `~/.claude/settings.json` |
   | ChatGPT (Codex) | `codex remote-control stop` | Do not start it again |
   | Gemini (Antigravity) | `agy remote-control stop` | An administrator can turn it off for a work account |
   | Grok | `/remote`, select Remote Control, press `x` | `remote_control = false` under `[features]` in `~/.grok/config.toml` |
3. **You use it on purpose?** Record it with the finding's `allow_as`:

   ```bash
   sudo megalodon assistants allow claude:andy
   ```

   That does not cover one that runs without asking (`claude:andy:no-approvals`) or a reachable port
   (`codex:andy:port`). One that is out of place cannot be allowed.

The [guardian](guardian-advice.md) gives the same advice, in order, once the [response engine](response-engine.md) has
read the findings. A new response policy does this. In one written before, add `ai_assistants = true` under
`[response.sources]`. These findings name nothing an action could be aimed at, so neither the guardian nor enforcement
can act on them: turning an assistant off stays with you.

## An AI that attacks from outside

ARTEX, and agents like it, run on the **attacker's** computer. They call their model from there, so the computer they
attack never sees that traffic: there is no ChatGPT, Claude, Gemini or Grok connection to find. What it sees is the
attack. These checks look for that:

- many different attacks from one address within minutes: [`AUTOMATED_CAMPAIGN`](automated-campaigns.md);
- a search for your own AI servers: [`AI_SURFACE_PROBE`](host-tripwires.md);
- a note only an AI agent would act on: [agent lures](host-tripwires.md#agent-lures-catching-an-ai-agent-at-work);
- a sign-in from a new place or with a new key, as when an agent was given your SSH key: [login watch](login-watch.md).

`AI_ATTACK_AGENT` is about a copy that runs *here*, which is expected only if you test your own systems with it.

## What was tested

| | How |
| --- | --- |
| Codex | codex-cli 0.180.0 really ran on a Linux test machine, not signed in: its background remote mode was found, and gone after `codex remote-control stop`. A connected phone was not tested. This version refuses a reachable port with no login; OpenAI's guide says such ports have been allowed, so an older version may |
| Claude | The commands were checked against Claude Code 2.1.358's own help. No remote session was started |
| Gemini, Grok | From [Google's](https://antigravity.google/docs/remote-control/) and [xAI's](https://docs.grok.com/build/features/remote-control) guides only. The place of Antigravity's service file is an assumption. It counts as on when systemd starts it by itself; a file that is only there is `cannot_tell` |
| Everything else | Made-up processes and settings |

Remote modes change often. These were read on December 25, 2026, also in
[Claude's](https://code.claude.com/docs/en/remote-control) and
[OpenAI's](https://learn.chatgpt.com/docs/remote-connections) guides.

## Limits

- Linux only. The Windows and Mac apps do not have this check yet.
- Settings are read from their usual places. A folder moved with `CLAUDE_CONFIG_DIR` or `CODEX_HOME` is not followed.
- Approvals turned off in a settings file, not on the command line, are not seen.
- Command lines are read to recognise a mode. They are never kept or printed.
