"""Static hygiene checks for ROADMAP.md.

The backlog used to carry "in flight: PR #N" markers. Several pointed at PRs
that were closed without merging, so the file claimed work was active when it
was not. These checks keep the roadmap honest without needing a network call.
"""

from pathlib import Path

ROADMAP = Path(__file__).resolve().parent.parent / "ROADMAP.md"
NEXT_UP_HEADING = "## Next up — post-backlog increments"


def test_no_in_flight_pr_markers() -> None:
    text = ROADMAP.read_text(encoding="utf-8").lower()
    assert "in flight: pr #" not in text
    assert "*(in flight" not in text


def test_next_up_section_has_concrete_unchecked_items() -> None:
    text = ROADMAP.read_text(encoding="utf-8")
    before, separator, after = text.partition(NEXT_UP_HEADING)
    assert before, "roadmap should have content before Next up"
    assert separator, "roadmap should keep a Next up section"
    items = [line for line in after.splitlines() if line.startswith("- [ ] **")]
    assert len(items) >= 5
    assert all("—" in line for line in items)
