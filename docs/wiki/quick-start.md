# Quick Start

To inspect recorded packets from the current source HUD, use **Live network
→ Inspect packets**. See [the HUD guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/hud-workflow.md) for
the returned-page filter and saved-capture path.

> [Current source and evidence](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-4-status-and-evidence) · [Coverage chart and ledger](https://github.com/bartytime4life/MEGALODON/blob/main/docs/cybersecurity-coverage.md). December 4, 2026. Pinned examples below retain their original dates.

> [See the interface first](visual-tour.md) · [Current scope and open gates](roadmap-and-limits.md). Commands below are run from the root of a reviewed checkout as your ordinary user.

The supported application is a local Linux HUD. Use an ordinary user and owner-private storage. Synthetic core evaluation does not require a cloud account, model, GPU, capture tool or firewall privilege.

## Install or open the Linux app

From a reviewed checkout:

```bash
./Start-MEGALODON.sh
```

The first run installs a private per-user application. Later runs open the existing workspace. The application-menu entry is **MEGALODON**. Normal installed launches start or reuse the user’s local HUD service; a machine without a user service manager uses a foreground fallback. Login autostart is a separate choice. Optional supporting tools are not installed by this entrypoint.

Use `./Start-MEGALODON.sh --check` for installation checks. A reviewed newer checkout can be installed with `./Start-MEGALODON.sh --update`; consult [the local PC guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/local-pc-setup.md) before upgrading or changing an existing workspace. `./scripts/update-megalodon.sh` updates every copy on the PC at once: see [updating](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md).

## Open a checkout

```bash
./scripts/start-local.sh
```

Use the printed localhost address on the same PC. Follow the launch output for the service/foreground mode and stop instructions. Do not expose the HUD through a tunnel or remote listener.

The HUD opens on **Defense overview**; its cards lead to PC protection, Live
network, Findings and Local AI. Under **Live network**, start with **Your next
step**. **Refresh observations** reads the current
local snapshot; it does not start capture. The fixed **Review findings**,
**Explore connections** and **Open reports** links keep saved evidence within
reach. **Review sensor observations** opens returned connection context, separate
from the saved Findings queue. No returned labels and empty windows do not
establish safety or complete coverage. AI is optional.

**Setup** groups controls into **Overview**, **Traffic**, **Local AI**, **Apps**,
**Storage** and **Advanced**. Use **Overview → This computer → Check now** for
the environment/data check, **Traffic** to choose new collection scope, and
**Apps → Installed apps** for installation/configuration controls. Manual IANA
lookups live in **Evidence → Reference Library**.

The HUD's optional app tiles are in **Supporting apps · optional tools and
status details**. **Start background tools** remains visible outside that
disclosure and is an explicit collection/service workflow. It can start
configured tools or ask for OS authorization; opening the HUD or viewing an
installed-tool badge does not prove capture is running.

## Learn with synthetic data

For Suricata, use [Installing Suricata: offline configuration](https://github.com/bartytime4life/MEGALODON/blob/main/docs/installing-suricata.md)
and the linked script. It prepares private files only; it does not install or
run the sensor, and its default empty rules provide no detection coverage.

Use the repository’s [synthetic installation recipes](https://github.com/bartytime4life/MEGALODON/blob/main/README.md#installation-and-first-run) in a fresh private environment. Sample metadata illustrates the fixed rules and is excluded from qualified network conclusions. Do not reuse real captures as a demo or replace an existing environment just to open the app.

Native Windows remains a separate evaluation target. [Platform baseline](../platform-baseline.md) and [software downloads](../software-downloads.md) describe prerequisites and optional tools.

Continue with the [operator guide](operator-guide.md) and [security boundaries](security-boundaries.md).
