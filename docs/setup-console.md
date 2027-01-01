# Setup controls and model readiness

Setup groups current controls into one selected category. Routine settings use
buttons, selectors and switches; terminal commands, reference material and
uncommon actions remain in Advanced disclosures. Existing Help and app links
open the relevant category and focus their destination.

| Category | Current task |
| --- | --- |
| Overview | Read this computer's status and choose **Check now** for a fresh local metadata check |
| Traffic | Review router/capture-placement guidance, packet capture, background sensors, device discovery and IP-location settings |
| Local AI | Save a model preference; expand **Knowledge and automatic review** for public references and local-learning choices |
| Apps | Install or configure optional tools; inspect host security and installation-session options |
| Storage | Review evidence limits and retained-history policy |
| Advanced | Local sign-in, launch/data-source commands, installed-tool directories and software references |

If a configuration status refresh fails, the Overview's Traffic and Local AI
summaries show **Unavailable** until a successful check. The saved model choice
and the independently checked app-presence summary keep their own meanings.
An in-flight routine refresh preserves the last displayed status; it is distinct
from a failed check. A successful later check restores the current summaries.

Short exclusive settings use radio choices, saved boolean preferences use visible
On/Off switches, and dynamic lists use dropdowns. History and AI time limits have
sliders beside exact numeric entry. Storage budgets and report times offer common
values plus Custom entry; existing fractional budgets and uncommon times remain
exact. Discovery scopes can be checked individually or edited in Advanced.
Polling preserves unsaved choices. Save, Preview and Apply keep their existing
meaning; moving a slider alone does not apply a restrictive action.

The [Findings workbench](findings-review.md) keeps evidence, local AI interpretation,
assessment and optional response in separate controls.

The [router compatibility guide](router-compatibility.md) in Traffic covers 25
named router families plus an unknown-model fallback. The [switch guide](switch-compatibility.md)
adds 13 named families and three general choices. Its three independent selectors change
only the displayed guidance for this page visit. They neither detect/configure
hardware nor establish capture coverage. Reference links and model/mode caveats
remain available even when live configuration status is unavailable.

## Run a practice incident

For a first check, use the command below in a reviewed checkout containing
`pyproject.toml` and `megalodon/defender_practice.py`. Python 3.11+ with SQLite
is enough. Practice runs without an installer, sensor, model or saved settings.
An installed desktop can resume previously authorized monitoring at launch.
If the Linux HUD is **already open**, choose **Setup → Overview → System
Health Center → Run a practice incident**.

| Terminal | Run once |
| --- | --- |
| Linux or macOS | `python3 -B -m megalodon.defender_practice` |
| Windows PowerShell | `py -3.13 -B -m megalodon.defender_practice` |

Expect `status` **passed** and `synthetic` **true**. One critical decoy change
at 12:00 UTC on December 1, 2026 remains one incident after a simulated worker
restart and replay. Match `practice:canary:1` to the reason. Could a backup
restore explain it? Guardian's fixed rules keep `act_now` after a simulated
AI timeout. The 12:00–12:20 UTC gap stays visible after reporting resumes.
No model ran and the action state is `not_attempted`.

**Busy** means another practice is running. Retry once it finishes. On
**failed**, a missing result or a missing module, check the checkout and Python
version, then retry from the same folder. Keep coverage unknown. Practice runs
once in memory. Close the result to finish. There is no saved configuration
to roll back. Stage 0 stays offline, general AI **UNBOUND** and release **HOLD**.

## Check the right setup

The practice command was exercised on Linux. Windows and Mac instructions
below follow the source. Each needs its own native acceptance check. The
desktop checks are separate from practice and require owner authorization.

### Linux desktop

Use Python 3.11+ and the [managed HUD](local-pc-setup.md) from the
**MEGALODON** application menu entry.
**Check my defenses** compares recent saved observations with incident review.
An open segment can show **Awaiting review** until it seals and the reader
catches up. Check the source, time and gaps again after the next pass. A tool
heartbeat alone cannot establish coverage.

Closing the browser leaves the user service running. **Live network → Stop
monitoring** stops HUD traffic collection and keeps saved evidence. Independent
services have their own controls. Under **After a restart → Check startup**,
compare sign-in status with **Services at boot**. Verify fresh readings after
sign-in. Never assume the HUD ran while signed out. If unavailable, check
the [existing service and store owner](local-pc-setup.md#troubleshooting)
before reopening.

### Windows 11 x64

Use standard Python 3.13 for [core evaluation](source-evaluation-setup.md)
via `Start-MEGALODON-Evaluation.cmd`.
The separate [desktop](windows-field-guide.md#check-both-shortcuts) has its
own Python. Verify the Start shortcut and build before opening. A protected
installation can start in Live. In **Demo**, expect 149 fictional events
and six findings. **Pause** freezes desktop readings. Closing the last window
ends the desktop session shortly afterward. A separately enabled boot monitor
can run before sign-in. Check its last report in **Sensors** independently.
If the build is unclear, compare the shortcut with **F1** before retrying.

### macOS

Use native Python 3.11–3.15 for core evaluation via
`Start-MEGALODON-Evaluation.command`.
The [Finder app](source-evaluation-setup.md#set-up-the-local-mac-app)
requires macOS 15+ and the matching checkout environment. Its sample opens
13 events. Closing the tab leaves the app running. Choose **Open dashboard**
to return or **Stop sample** to finish. The launcher adds no login item
or boot service. Reopen the same app after sign-in and verify the sample.
If macOS blocks it, stop and [review readiness](macos-install-readiness.md).

## Installing a companion

Installed desktop HUD configurations enable `[dashboard] tool_management = true`.
Source launches retain observation mode unless explicitly enabled. The local
page obtains the enabled launch's temporary action nonce through a guarded
same-origin check; no terminal token paste is needed. Package installation still
uses the existing fixed recipes and the operating system's administrator prompt.
No password is sent to or retained by MEGALODON. Reloads reacquire the same
server launch's nonce; restarting the HUD rotates it. Known 403 rejection can
refresh the session and retry the same confirmed fixed install/start once;
ambiguous network failures do not automatically repeat installations.

Lynis installation includes Ubuntu's native daily audit timer. Installing its
package and running an on-demand HUD audit are separate actions. Package presence
is refreshed after an installation; it does not establish a completed audit.

## What a saved role does

In [Local AI Setup](local-ai-integrations.md), a choice for Explain, Long read or Search records a preference. No task uses the role yet. The [six pinned catalog entries](model-library.md#pinned-catalog) describe downloadable files. Installed choices come from the configured local runtime. A catalog entry, a saved choice and a READY result each answer a different question.

## Keeping the selected model ready

The evaluation release remains `UNBOUND` for ordinary `local_model_runtime`. Saving a
preference, refreshing the fixed local model list or verifying staged files does
not admit model execution. **Keep model ready while HUD is running** cannot load
or renew a model while that binding is held. The separate, explicitly clicked
[Test selected model diagnostic](ollama-response-test.md) is a narrow exception:
it can load the saved model for the fixed READY reply, but it admits no operational
analysis or keep-ready lease. See
[model staging and its activation boundary](model-library.md#remaining-activation-boundary).

With an accepted runtime binding, the keep-ready policy loads the saved local model at startup
and retries after a lost provider connection. The saved model name, digest,
compute mode and response limit remain authoritative. Missing or changed models
are reported, never silently downloaded or replaced. Switching this preference
off restores on-demand loading.

One background worker shares the existing provider admission, request deadline,
concurrency and cancellation controls. Manual requests take priority. It loads
with an empty prompt, verifies the model's runtime allocation, and renews a
five-minute memory lease every two minutes. Retries back off to two minutes.
Stopping the HUD ends renewals; an existing lease can remain for up to five
minutes after the last request. Keeping a large model ready uses its normal RAM
or VRAM allocation; turn the switch off when that memory is needed elsewhere.

Loaded state and the last accepted inference response are shown separately.
Loading alone never claims a verified answer. A fresh successful metadata check
can clear an obsolete connection error while preserving its last-attempt record.

These requests use Ollama's documented [generate endpoint](https://docs.ollama.com/api/generate)
and [model preloading and memory lifetime controls](https://docs.ollama.com/faq).
They start no provider service and perform no model pulls.
