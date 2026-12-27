"""Offline comparisons of historical documentation with repository contracts."""
from pathlib import Path


DOCS = Path(__file__).resolve().parents[1] / "docs"


def test_expansion_prompt_preserves_proposal_status():
    header = (DOCS / "prompts/cyber-defense-expansion.md").read_text(encoding="utf-8").split(
        "## The prompt", 1
    )[0]
    taxonomy = (DOCS / "adr/0006-evidence-status-badges.md").read_text(encoding="utf-8")
    assert "| ◐ | Proposed |" in taxonomy
    assert "Status: ◐ **Proposed**" in header
    assert "authorizes nothing by itself" in header
    assert "own PR, tests, evidence badge and owner merge decision" in " ".join(header.split())
