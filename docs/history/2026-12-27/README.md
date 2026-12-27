# Source history and documentation inventory · December 27, 2026

[Read the story](../../wiki/project-history.md) · [Find a document](../../documentation-map.md) · [Compare builds](../../current-state.md#december-27-source-review)

This snapshot ends at [188ec75f](https://github.com/bartytime4life/MEGALODON/commit/188ec75f759dcaa4953812032f5a2ad2946b9d1d), committed at 07:57:25 UTC. The [Wiki](https://github.com/bartytime4life/MEGALODON/wiki) checkout ended at `8e394c8a829de1fc4364bb34c4f9a160289d3f6f`. It named the same source commit. These tables describe the baseline before this documentation change.

## Which record do I need?

| Question | Tab-separated data | How to use it |
| --- | --- | --- |
| When did a change reach main? | [1,378 commits](main.tsv) | Search the subject or SHA. Sequence follows reverse Git log order. Dates use the committer's recorded offset. |
| Why is a branch commit missing? | [1,014 additional commits](other-refs.tsv) | These objects were reachable from fetched refs outside main. A squash can carry equivalent work under a different SHA. |
| Did a PR reach main directly? | [1,697 PRs and 81 issues](reviews.tsv) | Filter by number. Only an exact reachable GitHub merge SHA fills the last column. A dash leaves content equivalence open. |
| When did the Wiki change? | [90 Wiki revisions](wiki.tsv) | The last column extracts a full SHA from the commit subject when present. It does not independently verify the published content. |
| Where could documentation live? | [2,251 baseline paths and 63 retired paths](inventory.tsv) | Filter by kind and disposition. Historical paths disappeared from the tree and may have moved. Follow renames before treating them as removals. |

**Example.** [#1774](https://github.com/bartytime4life/MEGALODON/pull/1774) merged into another branch. [#1777](https://github.com/bartytime4life/MEGALODON/pull/1777) brought the combined changes to main. Counting both as independent deliveries would inflate the history.

## Scope and cross-checks

The full checkout had one root, 303 remote branches excluding the symbolic HEAD, and no tags. The release listing returned no entries. The GitHub lists were paginated in both directions for issues to cover the page limit. After de-duplication, 1,374 PRs merged to main, 55 merged elsewhere and 268 closed without a merge. Seventeen issues were open and 64 closed. Number 1463 did not appear in the returned lists. No reason is assumed. Review states can change after this snapshot.

The baseline had 320 non-Wiki Markdown paths, 26 Wiki sources, 67 media paths, 21 other text paths, 298 supporting files and 1,519 remaining paths. The latter group includes implementation and test files that may contain help or comments. The published Wiki had 28 Markdown files including its generated sidebar and footer. The catalog adds the two missing baseline entries and the two new pages in this change.

**Review still open.** Indexing establishes location, not correctness. The inventory uses broad path and extension groups. It does not certify every command, asset license, historical revision, source comment, issue discussion or native result. The historical selection includes retired documentation, media and support paths on main. It excludes retired implementation paths. Keep historical receipts unchanged.

## Reproduce the counts

From the repository root in a full checkout, run these read-only checks. The final command recalculates the chart values. A fresh clone can have different branch tips.

```bash
base=188ec75f759dcaa4953812032f5a2ad2946b9d1d
git rev-list --max-parents=0 "$base"
git rev-list --count "$base"
git rev-list --count "0a23b800bffc484f646acb30cefed652ba1e1716..$base"
git ls-tree -r --name-only "$base" | wc -l
git log --format=%cs "$base" | cut -c1-7 | sort | uniq -c
```

For the next edition, pin the new main and Wiki tips. Compare the range with this snapshot. Reconcile PR destinations, refresh the catalog and review each changed guide against its producer and tests. Preserve this dated record and the [earlier visual sources](../../../assets/docs/README.md). Regenerate the managed Wiki pages from their canonical guides and run the validation-only Wiki workflow before requesting review.
