# December 8 visual and Wiki refresh

The source baseline is [`7ed6bfb1be996897e5a1474f01176310ec13f34c`](https://github.com/bartytime4life/MEGALODON/commit/7ed6bfb1be996897e5a1474f01176310ec13f34c).
This changes documentation, visual generators and their regression tests. It
changes no runtime, authority, model binding, installer behavior or owner data.

## What changed

- Refreshed 16 visual files: desktop/mobile coverage charts, packet workflow,
  evidence/model/recovery explainers, signal path, Wiki architecture, historical
  benchmark presentation and new desktop/mobile lifecycle views.
- Retained nine historical or editorial assets. Original browser captures and
  their recorded hashes remain unchanged.
- Added one unified 25-image manifest with input hashes, asset hashes, dimensions,
  finite animation timing, source identity and explicit evidence classes.
- Updated all 14 existing Wiki pages and added a visual-provenance page. Newly
  refreshed Wiki images use one immutable asset commit. The existing publisher
  still projects reviewed `docs/wiki` through its ownership-aware helper.
- Updated the README and document indexes so readers can find the new visuals,
  static alternatives, source record and reproduction commands.

## Evidence dates remain separate

Coverage remains the December 6 assessment: 15 implemented, 15 partial/held and
six proposed outcomes. No classification or denominator changed. The historical
October 1 benchmark retains its exact input JSON and query-latency tradeoff; it
was not rerun. Model selection does not lift UNBOUND/HOLD. The rules-based
Evidence assistant is shown separately from held general model analysis.

## Checks performed

| Command or review | Result | Scope |
| --- | --- | --- |
| Python 3.12 `-m unittest discover -s tests -p test_documentation_visuals.py -v` | Eight passed | Actual asset/input integrity, finite animations, static alternatives, original capture receipts, negative corruption controls and Wiki commit-pin structure |
| Python 3.14 `tools/render_current_visuals.py --check` | `DOCUMENTATION_VISUALS_OK` | Deterministic coverage render comparison and 25-image provenance checks |
| `bash .github/scripts/sync-wiki.sh --validate` | Prepared 17 Wiki files; exit 0 | Fifteen source pages plus sidebar/footer, validated in a disposable checkout |
| `git diff --check` | Exit 0 | Patch whitespace |
| Local PNG inspection | Eleven refreshed PNG layouts inspected | Source-image labels and layout, not GitHub/browser rendering or current application UI acceptance |

Generation used Python 3.14, Pillow 12.1.1 and existing local DejaVu fonts. No
package, browser, model, analyzer or service was installed. The regression
module uses standard-library image metadata parsing, so application and test
dependency locks remain unchanged.

## Remaining gates

Full pytest, packaging and exact-head hosted checks were not run locally during
the original visual preparation. Their current results must be read on the final
PR head; do not replace them with the focused documentation checks above. The
Playwright inventory correction originated separately in PR #1217 and was later
incorporated into #1241 and #1251 as a shared CI prerequisite.

GitHub-rendered motion, reduced-motion behavior and page layout still require
browser verification. Live Wiki publication and its post-publication readback
are pending reviewed merge and the normal publisher. Do not manually publish
unmerged source, infer live Wiki parity, or clear source/runtime HOLDs from this
documentation result. No installed-host acceptance, inference, new security
scan, benchmark or live capture was performed.

[Visual inventory](wiki/visual-assets.md) · [Asset source record](../assets/docs/README.md)
