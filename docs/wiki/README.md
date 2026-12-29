# MEGALODON Documentation Wiki

[Check fixture size before adding media](https://github.com/bartytime4life/MEGALODON/blob/main/docs/stage0-package-parity.md#fixture-size-preview)

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6e9a01ae52dbecbafe8f545ac7b6c8ca68a01520/assets/docs/fieldbook/mobile.jpg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6e9a01ae52dbecbafe8f545ac7b6c8ca68a01520/assets/docs/fieldbook/wiki.jpg" alt="MEGALODON field guide" width="1200">
</picture>

**[See one session](visual-tour.md#read-one-session-five-ways)** · **[Solve a case](decision-lab.md)** · **[Read the engineering atlas](https://github.com/bartytime4life/MEGALODON/blob/main/docs/engineering-atlas.md)** · **[Compare measurements](https://github.com/bartytime4life/MEGALODON/blob/main/docs/performance-lab.md)**

**Start with one question.** MEGALODON runs locally. Use the time window, the reporting sensor and the recorded outcome to understand what happened.

- **I saw an alert.** [Follow one finding](help-center.md#read-a-finding) and check the [response record](https://github.com/bartytime4life/MEGALODON/blob/main/docs/engineering-atlas.md#from-observation-to-outcome).
- **My numbers disagree.** [Compare connections, flows and packet records](visual-tour.md#read-one-session-five-ways) from one synthetic session.
- **What is new?** [Read the changelog](https://github.com/bartytime4life/MEGALODON/blob/main/CHANGELOG.md). It covers every change since the December 22 setup version.
- **My installed screens look different.** [Check the setup revision and later changes](project-history.md#after-the-last-chart-point) before updating.

| **Decide** | **Set up** | **Use** |
| :--- | :--- | :--- |
| [Is it right for my team?](for-evaluators.md) | [Install](install.md) | [Read an alert](help-center.md#read-a-finding) |
| [How it works](how-it-works.md) | [Update](https://github.com/bartytime4life/MEGALODON/blob/main/docs/updating.md) | [Take the visual tour](visual-tour.md) |
| [Which apps it works with](app-suite.md) | [Uninstall](uninstall.md) | [Fix a problem](help-center.md#fix-a-problem) |
| [What it can and cannot do](roadmap-and-limits.md) | [Windows](windows.md) | [Look up a command](commands.md) |

> **Where it stands today.** Linux is the reference desktop. Windows and Mac are open for evaluation. This is source to evaluate, not a finished release: release is on **HOLD**, general AI analysis is **UNBOUND** (switched off), and Stage 0 stays offline.

## Pick a question

[Which of the eight screens should I use?](screen-index.md) · [How did the project grow?](project-history.md#how-the-tree-changed) · [What can I learn from a case?](case-library.md) · [Where do external claims come from?](https://github.com/bartytime4life/MEGALODON/blob/main/docs/research-library.md)

## Choose the guide for your build

The setup commands install the December 22 revision. [Check what changed by December 29](https://github.com/bartytime4life/MEGALODON/blob/main/docs/current-state.md#december-29-source) if the controls look different.

| I want to… | Start here | Then check |
| --- | --- | --- |
| Understand repeated alerts | [SSH case study](engineering-case-studies.md#when-a-client-keeps-retrying-ssh) | [What was monitored](https://github.com/bartytime4life/MEGALODON/blob/main/docs/attack-stages.md) |
| Learn without live traffic | [Field exercises](field-exercises.md) | [15 lessons](learning-path.md) |
| Evaluate the engineering | [Technical guide](technical-deep-dive.md) | [Evidence index](evidence-index.md) |
| Follow the project from day one | [Illustrated history](project-history.md) | [Complete catalog](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-map.md) |

## How it works

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/how-it-works-narrow.svg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/how-it-works.svg" alt="Five steps on this computer: watch, trim, check, keep and show. You decide what happens next. Reference data comes in when you ask. Alerts go out only if you set them up." width="1200">
</picture>

[Follow one finding from start to finish](how-it-works.md)

## See it

![The Linux HUD with synthetic records. A globe shows six connections beside a local briefing that warns the network view may be incomplete.](https://raw.githubusercontent.com/bartytime4life/MEGALODON/de1a047756c2bfd99eb2c5ba7d7e88e1cb287fe3/assets/docs/workspace-hud-desktop.png)

The Linux HUD, captured December 22 from [`82c7c357`](https://github.com/bartytime4life/MEGALODON/commit/82c7c3579faecbb430df25a0cf163880384da08a). Every record is synthetic and the map locations are invented. [More views](visual-tour.md#the-workspace-today) · [The Windows window](windows.md)

## What it looks for

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/network-rules-narrow.svg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/network-rules.svg" alt="Thirty-two network patterns in five groups: looking around, getting in, pretending, calling out and taking data." width="1200">
</picture>

[All 32 patterns and all 30 computer checks](how-it-works.md#network-patterns)

## Works with your tools

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/app-suite-narrow.svg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/app-suite.svg" alt="Companion apps grouped by job: read the network, check this PC, act with approval, explain on hold, look things up and pass it on." width="1200">
</picture>

[Add, use and remove each app](app-suite.md)

## Leaves when you ask it to

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/install-footprint-narrow.svg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/6b3cc1d61e5c3457624c88850c89d9045396c686/assets/docs/client/install-footprint.svg" alt="What install adds, what update swaps, what uninstall removes and what uninstall keeps on a Linux desktop." width="1200">
</picture>

[Install](install.md) · [Uninstall](uninstall.md)

## Four months of development

<picture>
  <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/bartytime4life/MEGALODON/2d1bbc5b0415b734c6c73327e2f766e9e8bd1796/assets/docs/2026-12-27/history-narrow.svg">
  <img src="https://raw.githubusercontent.com/bartytime4life/MEGALODON/2d1bbc5b0415b734c6c73327e2f766e9e8bd1796/assets/docs/2026-12-27/history.svg" alt="Commits on main through December 27, 2026. September 393, October 234, November 254 and December 497. Total 1,378." width="1160">
</picture>

[Explore the changes behind the numbers](project-history.md) · [How the charts were made](visual-assets.md)

## Go deeper

[Check fixture size before adding media](https://github.com/bartytime4life/MEGALODON/blob/main/docs/stage0-package-parity.md#fixture-size-preview)

| Learn | Check | Build |
| :--- | :--- | :--- |
| [15 lessons](learning-path.md) | [What has been shown to work](for-evaluators.md#what-has-been-shown-to-work) | [Technical deep dive](technical-deep-dive.md) |
| [Three investigations](investigation-journeys.md) | [Evidence index](evidence-index.md) | [Development](development-and-validation.md) |
| [Field exercises](field-exercises.md) | [Security boundaries](security-boundaries.md) | [Case studies](engineering-case-studies.md) |
| [Practical uses](practical-applications.md) | [How the pictures were made](visual-assets.md) | [Every document](https://github.com/bartytime4life/MEGALODON/blob/main/docs/documentation-map.md) |

[Workspace notes and earlier editions](workspace-notes.md)
