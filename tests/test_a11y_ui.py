"""Backlog #83: keyboard-first + screen-reader static contract.

No browser needed: the shipped HTML/JS must keep the ARIA tablist, dialog
roles, focus traps and live regions that the Selenium pass exercises.
"""

from __future__ import annotations

from html.parser import HTMLParser
from pathlib import Path

WEB = Path(__file__).resolve().parent.parent / "h4k" / "web"


class _Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))


def _tags() -> list[tuple[str, dict[str, str | None]]]:
    parser = _Tags()
    parser.feed((WEB / "index.html").read_text())
    return parser.tags


def _by_id(element_id: str) -> dict[str, str | None]:
    for _tag, attrs in _tags():
        if attrs.get("id") == element_id:
            return attrs
    raise AssertionError(f"missing element #{element_id}")


def test_tablist_is_wired_to_panels() -> None:
    tags = _tags()
    tablists = [attrs for _tag, attrs in tags if attrs.get("role") == "tablist"]
    assert len(tablists) == 1, "exactly one ARIA tablist expected"

    tabs = [
        attrs
        for _tag, attrs in tags
        if attrs.get("role") == "tab" and attrs.get("data-tab")
    ]
    assert len(tabs) == 7, "every workspace must be an ARIA tab"
    for tab in tabs:
        assert tab["aria-controls"] == f"tab-{tab['data-tab']}"
        assert tab["aria-selected"] in {"true", "false"}
        assert tab.get("tabindex") in {"0", "-1"}
        panel = _by_id(tab["aria-controls"] or "")
        assert panel.get("role") == "tabpanel"
        assert panel.get("aria-labelledby") == tab["id"]


def test_palette_is_an_accessible_dialog() -> None:
    palette = _by_id("cmd-palette")
    assert palette.get("role") == "dialog"
    assert palette.get("aria-modal") == "true"
    assert palette.get("aria-label")

    cmd_input = _by_id("cmd-input")
    assert cmd_input.get("role") == "combobox"
    assert cmd_input.get("aria-label")
    assert cmd_input.get("aria-controls") == "cmd-results"

    results = _by_id("cmd-results")
    assert results.get("role") == "listbox"

    opener = _by_id("cmd-palette-btn")
    assert opener.get("aria-haspopup") == "dialog"
    assert opener.get("aria-controls") == "cmd-palette"
    assert opener.get("aria-expanded") == "false"


def test_activity_drawer_is_an_accessible_dialog() -> None:
    drawer = _by_id("activity-drawer")
    assert drawer.get("role") == "dialog"
    assert drawer.get("aria-label")

    opener = _by_id("activity-toggle")
    assert opener.get("aria-controls") == "activity-drawer"
    assert opener.get("aria-expanded") == "false"


def test_live_regions_exist() -> None:
    polite = _by_id("a11y-live")
    assert polite.get("role") == "status"
    assert polite.get("aria-live") == "polite"

    assertive = _by_id("a11y-alert")
    assert assertive.get("role") == "alert"
    assert assertive.get("aria-live") == "assertive"


def test_js_keeps_focus_traps_and_announcements() -> None:
    js = (WEB / "app.js").read_text()
    for needle in (
        "function announce",
        "function trapFocus",
        "function toggleDrawer",
        "function showShortcuts",
        "function restoreFocus",
        "announce(msg, level)",
        "aria-selected",
        "aria-expanded",
        "trapFocus($('cmd-palette'), e)",
        "trapFocus($('activity-drawer'), e)",
    ):
        assert needle in js, f"missing accessibility hook: {needle}"
