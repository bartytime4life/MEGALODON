# Which screen answers your question?

[First session](visual-tour.md#read-one-session-five-ways) · [Practice cases](case-library.md) · [All pictures](visual-assets.md)

The eight tabs tell different parts of the story. In this second exercise we opened MEGALODON in a disposable Linux home with its automatic companions off. The stored events, map and activity summary are synthetic. The readiness labels reflect this isolated setup. No live traffic was collected.

| Question | Tab | Read before drawing a conclusion |
| --- | --- | --- |
| What appears connected? | [HUD](visual-tour.md#read-one-session-five-ways) | Check the time and source of the map. |
| Which check produced the alert? | [Findings](visual-tour.md#why-one-selected-finding-and-three-findings-can-coexist) | Inspect the selected row and related timeline. |
| Is a tool supplying data? | [Sensors](#sensors) | Separate configured tools from active collectors. |
| Was a diagnostic run? | [Setup](#setup) | A button is an available action. Look for a dated result. |
| What did the report count? | [Reports](visual-tour.md#why-one-selected-finding-and-three-findings-can-coexist) | Match the report period and units. |
| Which records were available? | [Evidence](#evidence) | Check the declared source and index age. |
| When was there enough data? | [INTEL](visual-tour.md#why-one-selected-finding-and-three-findings-can-coexist) | Compare eligible hours with elapsed hours. |
| Where is the explanation? | [Help](#help) | Find the local guide before changing settings. |

The first four captures in the [earlier session](visual-tour.md) and the views below were taken separately. Do not combine their totals.

## Sensors

**Read the three counters separately.** A populated map and zero collectors can coexist because this exercise supplies the map from a fixture. On a workstation, compare the time of the last observation with the sensor status. Zeek sessions support 8.0.10 and 8.0.12. The [Ubuntu source build](https://github.com/bartytime4life/MEGALODON/blob/main/docs/zeek-hud.md) offers 8.0.12. Read the actual version before interpreting a producer label.

<picture>
  <source media="(max-width: 850px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/3a3b2d6a7411a780d6c8e5ef533c8abdf949bf6d/assets/docs/atlas/interfaces-tablet.jpg">
  <img width="1200" src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/3a3b2d6a7411a780d6c8e5ef533c8abdf949bf6d/assets/docs/atlas/interfaces-desktop.jpg" alt="Twelve tools listed, nine requiring review and zero collecting.">
</picture>

[Desktop detail](https://raw.githubusercontent.com/bartytime4life/MEGALODON/3a3b2d6a7411a780d6c8e5ef533c8abdf949bf6d/assets/docs/atlas/interfaces-desktop.jpg) · [Tablet detail](https://raw.githubusercontent.com/bartytime4life/MEGALODON/3a3b2d6a7411a780d6c8e5ef533c8abdf949bf6d/assets/docs/atlas/interfaces-tablet.jpg)

## Setup

**Look for the result.** This capture stops before running a diagnostic. It proves that the control was visible. It says nothing about whether a database, sensor or optional model passed. Compare the [readiness guide](quick-start.md).

<picture>
  <source media="(max-width: 850px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/3a3b2d6a7411a780d6c8e5ef533c8abdf949bf6d/assets/docs/atlas/setup-tablet.jpg">
  <img width="1200" src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/3a3b2d6a7411a780d6c8e5ef533c8abdf949bf6d/assets/docs/atlas/setup-desktop.jpg" alt="The local Overview shows Check now and a separate Save check report control.">
</picture>

[Desktop detail](https://raw.githubusercontent.com/bartytime4life/MEGALODON/3a3b2d6a7411a780d6c8e5ef533c8abdf949bf6d/assets/docs/atlas/setup-desktop.jpg) · [Tablet detail](https://raw.githubusercontent.com/bartytime4life/MEGALODON/3a3b2d6a7411a780d6c8e5ef533c8abdf949bf6d/assets/docs/atlas/setup-tablet.jpg)

## Evidence

**Start with the source.** The interface identifies a JSONL source and separates lookup from the metadata index. A blank result may reflect the selected source or retention window. The model status is a separate question. [Trace an observation](technical-deep-dive.md).

<picture>
  <source media="(max-width: 850px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/3a3b2d6a7411a780d6c8e5ef533c8abdf949bf6d/assets/docs/atlas/analysis-tablet.jpg">
  <img width="1200" src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/3a3b2d6a7411a780d6c8e5ef533c8abdf949bf6d/assets/docs/atlas/analysis-desktop.jpg" alt="Local lookup and metadata index with a separate model binding indicator.">
</picture>

[Desktop detail](https://raw.githubusercontent.com/bartytime4life/MEGALODON/3a3b2d6a7411a780d6c8e5ef533c8abdf949bf6d/assets/docs/atlas/analysis-desktop.jpg) · [Tablet detail](https://raw.githubusercontent.com/bartytime4life/MEGALODON/3a3b2d6a7411a780d6c8e5ef533c8abdf949bf6d/assets/docs/atlas/analysis-tablet.jpg)

## Help

**Choose the question before the command.** For a quiet dashboard, open the explanation about missing traffic. Compare timestamps and coverage. A quiet period alone cannot tell you whether there was nothing to observe. [Practice interpreting silence](advanced-practice.md).

<picture>
  <source media="(max-width: 850px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/3a3b2d6a7411a780d6c8e5ef533c8abdf949bf6d/assets/docs/atlas/help-tablet.jpg">
  <img width="1200" src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/3a3b2d6a7411a780d6c8e5ef533c8abdf949bf6d/assets/docs/atlas/help-desktop.jpg" alt="Search box, glossary and common task cards including Why is there no traffic?">
</picture>

[Desktop detail](https://raw.githubusercontent.com/bartytime4life/MEGALODON/3a3b2d6a7411a780d6c8e5ef533c8abdf949bf6d/assets/docs/atlas/help-desktop.jpg) · [Tablet detail](https://raw.githubusercontent.com/bartytime4life/MEGALODON/3a3b2d6a7411a780d6c8e5ef533c8abdf949bf6d/assets/docs/atlas/help-tablet.jpg)

## What still needs native evidence?

| Surface | Available | Next capture |
| --- | --- | --- |
| Linux workspace | Eight top-level tabs across two fixture sessions, plus narrow examples | Separate clean start, failed dependency and recovery states |
| Windows | [Demo in a Linux browser](windows.md) | Native desktop and boot monitor with comparable observation windows |
| macOS | [Readiness guide](quick-start.md) | Native launcher, failure diagnostics and restart on an owned test machine |

For a new capture, record the commit, build type, operating system, viewport, fixture and time. Use a disposable account with invented data. Leave live collection and automatic companions off. Check the full image for personal identifiers and local paths. Stop if real records appear. Record the original digest, label any resizing and keep separate states separate.
