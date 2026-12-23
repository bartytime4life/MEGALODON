# Software downloads

## Pick the smallest useful setup

Start with one task. The core sample needs no live capture, model or third-party sensor. Linux Setup cards, Mac evaluation helpers and Windows publisher links have different effects. [Check the platform](#platform-differences) before acting.

| I need to… | Component to check | What to verify before relying on it |
| --- | --- | --- |
| Run a sample | Python and SQLite | Confirm the selected interpreter, store and sample. A separate virtual environment can give a different answer. |
| Read packet metadata | TShark or Scapy on Linux | Verify the executable or import in the actual HUD environment. Capture permission and a current source require separate review. |
| Compare connection logs | Zeek | Identify which build generated the log, its time range and the last complete record. |
| Understand a sensor alert | Suricata and the selected feed | Check sensor heartbeat, active rule generation and timestamps. On Windows follow the [monitor guide](windows-field-guide.md). |
| Review host reports | ClamAV, osquery, Lynis or AIDE | Read the report date, selected scope and skipped items. Installing a tool cannot supply historical coverage. |
| Interpret a local policy | nftables on Linux or Windows Firewall on Windows | Review policy status separately from observed traffic outcomes. |
| Evaluate an explanation | Ollama or an approved runtime | A listed model, a response test and approved operational analysis are three separate results. |

If a card stays unavailable, [diagnose the missing step](companion-setup.md#readiness-ladder). The [12 Linux cards](#match-a-task-to-a-card) below list platform-specific choices.

**On macOS** start with the [Mac feature and software guide](macos-install-readiness.md#which-apps-do-i-need).
The core evaluation needs Python with SQLite and venv. Skip the Linux installer below.

**On Linux** start with Python and a reviewed MEGALODON checkout. Install the local desktop
application with `./scripts/install-local.sh install` from that checkout. [Install](../INSTALL.md) · [Update](updating.md) · [Uninstall](../UNINSTALL.md). Add other software only when your
chosen workflow needs it. The local HUD offers these publisher links as buttons
under **Setup → Apps → Installed apps**. The separate publisher directory is
under **Setup → Advanced → Software reference and publisher guides**; search or
choose a workflow to narrow that directory.

Original download-directory links were checked against publisher pages on
2026-09-20. The December 12 setup review compares repository recipes and labels.
It does not revalidate upstream releases or availability.
The links open release pages or installation guides, so you can choose your OS and architecture without
a stale hard-coded installer URL. Upstream availability on an OS does not mean
the corresponding MEGALODON adapter supports it. Use the
[platform baseline](platform-baseline.md) for installation and acceptance details.

**Before selecting a tool**, check the publisher, supported platform and exact feature you need. [Bundled assets](open-source-review.md#what-the-inventory-covers), optional Python packages and separately installed applications have different evidence. A download link cannot tell you whether a tool is installed or still maintained.

## Platform differences

| System serving the HUD | What Setup offers | What to verify |
| --- | --- | --- |
| Linux or WSL | The Linux app cards and routes below | Check the package or publisher and the effect shown on the card. |
| [macOS](macos-install-readiness.md) | Six optional tools can offer a script ZIP or copyable command when Homebrew is found and the tool is unseen. | Inspect the extracted script and Homebrew path. The HUD saves the ZIP. Execution needs a separate decision. |
| [Native Windows](windows-core-acceptance.md) | Eight publisher links | Confirm the publisher and architecture. These links cannot establish install status. |

These platform controls describe [the December 15 source](documentation-refresh-2026-12-15.md). Older fixed checkouts may show fewer choices.

## Essentials

| Software | Why you need it | Official source |
| --- | --- | --- |
| Python 3.11+ | Runs the core and local HUD; use an existing compatible environment if available | [Download Python](https://www.python.org/downloads/) |
| Git | Obtains the source. The guided desktop update uses `/usr/bin/git` | [Download Git](https://git-scm.com/downloads/) |
| MEGALODON | Install the reviewed checkout for the current Linux user; the repository remains the source authority | [Project source](https://github.com/bartytime4life/MEGALODON) and [local install guide](local-pc-setup.md#recommended-install-for-this-user) |
| SQLite | Included in standard Python builds; the running HUD reports its version | [Python SQLite documentation](https://docs.python.org/3/library/sqlite3.html); no separate pip package |

The MEGALODON installer may download declared Python build requirements. It does
not install any companion program listed below. Once the HUD is open, its
**Install** buttons can install several of them from fixed Ubuntu or Python
packages; see [tool heartbeat and one-click install](tool-heartbeat.md). No GPU, cloud account, capture
driver or local AI model is needed to open the HUD.
For a new environment, follow the [platform setup recipe](platform-baseline.md)
instead of replacing an existing working environment.

## Choose a setup route

On Linux, go to **Setup → Apps → Installed apps**. Search for a task such as
`baseline` or a route such as `Ubuntu package`. Expand the card before acting.
The route describes how the software is supplied. The current session and
observations determine which buttons are available.

| Route | Cards | What changes if you proceed |
| --- | ---: | --- |
| Required runtime | 1 | Python and SQLite already serve this HUD. Inspect versions under Overview. |
| Ubuntu package | 7 | Click Install and approve the system prompt if asked. Some packages start services or timers. |
| Python package | 1 | Scapy goes into the Python environment running this HUD. |
| Source build | 1 | [Install Zeek](zeek-hud.md) and prepare the sampler. |
| Setup guide | 1 | Review osquery installation sources. |
| Model download | 1 | Ollama must be available first. The example model can use several GB. |

These counts cover the [12 standard recipes](../megalodon/tool_installer.py).
Wireshark desktop and ClamTk have separate Install buttons under **Optional desktop apps**.
The [on-demand file inspector](file-inspection.md) has a separate installer.
A route count measures neither availability on your machine nor security coverage.

### Match a task to a card

| Search for | Card | What to confirm |
| --- | --- | --- |
| `runtime` | Python and SQLite | **Overview → This computer** shows the interpreter used by this HUD. |
| `packets` | Wireshark / TShark | **Install TShark** supplies the command-line package. Wireshark desktop and capture permission are separate. |
| `connection logs` | Zeek | Check the private build prefix and the source of the logs. |
| `sensor alerts` | Suricata | A service may start. Check for a recent source receipt in Sensors. |
| `Python package` | Scapy | Check the HUD interpreter. An unrelated environment can have its own copy. |
| `firewall` | nftables | A package check says nothing about the active policy. |
| `downloaded files` | ClamAV | Check signature freshness and the last completed report separately. |
| `host inventory` | osquery | Verify the vendor package and the data source. |
| `model download` | Local AI / Ollama | Verify the saved selection under Local AI. The example download does not lift the [analysis hold](qwen-runtime-unbound.md). |
| `inventory tooling` | Nmap | Package installation starts no scan. |
| `audit` | Lynis | The package includes a timer and may start an audit. Check the report date. |
| `baseline` | AIDE | Baseline creation and review are separate steps. |

**After setup** select **Check presence**. If a control stays disabled, read the reason
beside it. For a guide, expand **Publisher, terminal and maintenance options**.
If the tool is present but the view is empty, check source and time coverage
before reinstalling. [Button guide](hud-workflow.md#read-the-controls) ·
[Status lights](tool-heartbeat.md) · [Troubleshooting](companion-setup.md)

## Capture and saved network evidence

| Software | Purpose and MEGALODON scope | Official source |
| --- | --- | --- |
| Wireshark / TShark | Inspect saved packet captures; MEGALODON's TShark adapter is Linux-only and uses its fixed reviewed system path | [Download Wireshark / TShark](https://www.wireshark.org/download.html) |
| Zeek | Produce connection logs separately, then use the Linux offline importer | [Get Zeek](https://zeek.org/get-zeek/) |
| Suricata | Produce sensor alerts separately; use [Installing Suricata](installing-suricata.md) and its [offline configuration script](../scripts/configure-suricata-offline.py). Completed-file admission remains separate. | [Download Suricata](https://suricata.io/download/) |
| Scapy | Optional Python capture extra for an explicitly selected Linux interface | [Install Scapy](https://scapy.readthedocs.io/en/latest/installation.html) |

Opening a browser view or clicking a presence check starts no sensor. A running
HUD can resume previously enabled monitoring; explicit support configuration
can start finite capture, a Zeek sampler or the passive Suricata service. Review
[background workflows](background-tools.md) and [support configuration](support-configuration.md)
for those scopes. Completed-file importers remain separate from these collectors.

## Optional explanations and response planning

| Software | Purpose and MEGALODON scope | Official source |
| --- | --- | --- |
| Ollama | Optional local model provider; finding its executable does not verify a model or provider health | [Download Ollama](https://ollama.com/download) |
| Qwen | Optional advisory model; select and verify the artifact through the documented local registry workflow | [Qwen 2.5 model catalog](https://ollama.com/library/qwen2.5) |
| nftables | Legacy CLI planning refuses apply; separate Linux HUD containment requires preview, operator confirmation, OS authorization, finite expiry and readback | [nftables downloads and documentation](https://netfilter.org/projects/nftables/index.html) |

Ollama and Qwen are separate downloads. A model name/tag alone is not the artifact
digest required by the [local advisory contract](local-model-advisory-contract.md).

## Separate companion applications

These are optional products in the integration catalog, not prerequisites or
automatically connected data sources. Their installers may configure services;
follow the guide for the exact product and role you choose.

| Software | What it is for | Official source |
| --- | --- | --- |
| Lynis | Explicit bounded unprivileged host audit; package may install its own timer | [Lynis publisher](https://cisofy.com/lynis/) |
| AIDE | Explicit baseline and readable critical-file comparison | [AIDE project](https://aide.github.io/) |
| ClamAV | Local file scanning and signatures | [Download ClamAV](https://www.clamav.net/downloads) |
| osquery | Host inventory and SQL-based endpoint queries | [Download osquery](https://github.com/osquery/osquery/releases/latest) |
| Nmap | Fixed scoped private-target inventory in the local HUD; standalone completed-XML importer never scans | [Download Nmap](https://nmap.org/download) |

After installing something, choose **Setup → Overview → Check now**. Local Setup
checks the running server's PATH, bounded known locations, and directories you
select under **Setup → Advanced → Installed tool directories**. If an installation
changes only PATH, restart the HUD from the updated environment or select its
executable directory in Setup. A detected program still needs its own documented
configuration and data handoff; selecting a directory does not start it.
