# Windows setup and updates

**Which window did you open?** A terminal showing “Core evaluation prerequisites found” has checked the source environment. A window with **Demo** and **Live** belongs to the separate desktop candidate. A browser checklist records your answers.

![Windows update map showing the core check, desktop installer, ET Open refresh and local prototype.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/c991adcec27ae1529e0cdd1d34fa73a87832aa7c/assets/docs/2026-12-22/windows-updates.svg)

The diagram describes the earlier rules-only build. The [packaged updater](https://github.com/bartytime4life/MEGALODON/blob/main/docs/windows-field-guide.md#packaged-desktop-updater) checks both targets on eligible Git installations.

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

[#1701](https://github.com/bartytime4life/MEGALODON/issues/1701) tracks packaging the combined button, failure recovery and Windows lifecycle tests. [#1254](https://github.com/bartytime4life/MEGALODON/issues/1254) tracks core receipts across platforms. The protected tasks can continue after the window closes. See [stopping protection](https://github.com/bartytime4life/MEGALODON/blob/main/windows/WINDOWS-MONITOR.md#stopping-background-protection) before planning removal.

[Operator guide](operator-guide.md) · [Evidence index](evidence-index.md) · [Milestone map](roadmap-and-limits.md)
