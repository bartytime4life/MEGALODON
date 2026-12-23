# Windows setup and updates

**Which window did you open?** A terminal showing “Core evaluation prerequisites found” has checked the source environment. A window with **Demo** and **Live** belongs to the separate desktop candidate. A browser checklist records your answers.

![Desktop and rule update checkpoints](https://raw.githubusercontent.com/bartytime4life/MEGALODON/9ea3bbf34cceff98ed9bbe69b8c40df341e7689f/assets/docs/2026-12-23/updates.svg)

![The Windows HUD in Demo mode. A sample PC sits at the center of lines to made-up addresses.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/e473cde34cfbdae099e7a1861c5d39b23ef7b2e1/assets/docs/client/windows-hud.jpg)

The new window has the same eight rooms as Linux. This picture shows **Demo**, which uses made-up data. It was drawn in a Linux browser from source [`59b5952`](https://github.com/bartytime4life/MEGALODON/commit/59b5952) and is not a Windows test result.

<details>
<summary><strong>See Findings and Help</strong></summary>

![Findings in Demo mode, with a plain-words explanation and a first step.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/e473cde34cfbdae099e7a1861c5d39b23ef7b2e1/assets/docs/client/windows-findings.jpg)

![Help in Demo mode, with what the Linux version has that Windows does not.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/e473cde34cfbdae099e7a1861c5d39b23ef7b2e1/assets/docs/client/windows-help.jpg)

</details>

**Already installed?** [Read both shortcut targets](https://github.com/bartytime4life/MEGALODON/blob/main/docs/windows-field-guide.md#check-both-shortcuts). Preserve the previous copy. If Live and Inspect point to different environments, stop before running another setup. An inspection shortcut is optional for Demo.

The [packaged updater](https://github.com/bartytime4life/MEGALODON/blob/main/docs/windows-field-guide.md#packaged-desktop-updater) checks eligible desktop installations and requests rule refresh separately. The [older rules-only map](https://raw.githubusercontent.com/bartytime4life/MEGALODON/c991adcec27ae1529e0cdd1d34fa73a87832aa7c/assets/docs/2026-12-22/windows-updates.svg) applies to earlier builds.

**Help in the desktop** · Use Help or F1 in builds containing this change. In older versions [read the counter example](field-exercises.md).

## First run

1. Open the reviewed source folder containing `pyproject.toml` and `tools`. Type `cmd` in Explorer's address bar. Check the folder with `cd`.
2. For the [core check](https://github.com/bartytime4life/MEGALODON/blob/main/docs/source-evaluation-setup.md), use `py -3.13 -I -B "tools\source_evaluation_setup.py" --check`. If the error mentions System32, open the source folder first.
3. For the [Windows desktop candidate](https://github.com/bartytime4life/MEGALODON/blob/main/windows/WINDOWS-MONITOR.md), use desktop-only setup for a synthetic Demo. The protected setup additionally requests system changes. Review those separately.

## What changed after Update Now?

| Observation | Interpretation |
| --- | --- |
| ET Open already current | The refresher validated the same rules and indicators. Check the latest successful time and feed publication time separately. |
| More than one alert shares a signature | Press Enter on the group to view the retained records. The count spans at most the latest 20 boot alerts. |
| Source changed, same app opens | Inspect the Start menu target. The monitor runs its own installed Python environment. |
| A separate app status appears | Review the proposed GitHub revision. After staging, reopen from Start and verify the running revision. Rules can succeed even when app staging fails. |
| App uses manual setup | The installer lacked an eligible Git revision. Keep using the rule check and review a new source installation separately. |
| A Linux command begins with a tilde | Return to the [Windows guide](https://github.com/bartytime4life/MEGALODON/blob/main/docs/windows-field-guide.md). The Linux manager belongs to another installation. |

## What still needs proof

[#1701](https://github.com/bartytime4life/MEGALODON/issues/1701) tracks packaging the combined button, failure recovery and Windows lifecycle tests. [#1254](https://github.com/bartytime4life/MEGALODON/issues/1254) tracks core receipts across platforms. The protected tasks can continue after the window closes. See [stopping protection](https://github.com/bartytime4life/MEGALODON/blob/main/windows/WINDOWS-MONITOR.md#stopping-background-protection), then [remove the Windows desktop](uninstall.md#windows-desktop-and-protection).

[Operator guide](operator-guide.md) · [Evidence index](evidence-index.md) · [Milestone map](roadmap-and-limits.md)
