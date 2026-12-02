"""Backlog #83: keyboard-first + screen-reader end-to-end pass.

Real browser, real UI, sandbox API: the palette and activity drawer must be
dialogs that trap Tab and restore focus, the tablist must expose ARIA state
and answer arrow keys, and the log must reach the hidden live regions.
"""

from __future__ import annotations

from typing import Any

from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support.ui import WebDriverWait

from .helpers import fill, go_to, wait_text, wait_visible


def _focus_inside(page: Any, element_id: str) -> bool:
    return bool(
        page.execute_script(
            "const c = document.getElementById(arguments[0]);"
            " return !!(c && c.contains(document.activeElement));",
            element_id,
        )
    )


def _hidden(page: Any, element_id: str) -> bool:
    return bool(
        page.execute_script(
            "const e = document.getElementById(arguments[0]);"
            " return !!(e && e.hidden);",
            element_id,
        )
    )


def _active_id(page: Any) -> str:
    return page.execute_script(
        "return (document.activeElement && document.activeElement.id) || '';"
    )


def _wait(page: Any, predicate, timeout: int = 20):
    return WebDriverWait(page, timeout).until(lambda d: predicate(d))


def test_palette_is_dialog_and_traps_focus(page, seeded):
    page.find_element(By.ID, "cmd-palette-btn").click()
    wait_visible(page, "cmd-palette", timeout=20)
    palette = page.find_element(By.ID, "cmd-palette")
    assert palette.get_attribute("role") == "dialog"
    assert palette.get_attribute("aria-modal") == "true"
    assert palette.get_attribute("aria-label")
    assert (
        page.find_element(By.ID, "cmd-palette-btn").get_attribute("aria-expanded")
        == "true"
    )

    _wait(page, lambda d: _focus_inside(d, "cmd-palette"))
    for _ in range(8):
        page.switch_to.active_element.send_keys(Keys.TAB)
        assert _focus_inside(page, "cmd-palette")

    page.switch_to.active_element.send_keys(Keys.ESCAPE)
    _wait(page, lambda d: _hidden(d, "cmd-palette"))
    assert _active_id(page) == "cmd-palette-btn"


def test_activity_drawer_is_dialog_and_traps_focus(page):
    page.find_element(By.ID, "activity-toggle").click()
    wait_visible(page, "activity-drawer", timeout=20)
    drawer = page.find_element(By.ID, "activity-drawer")
    assert drawer.get_attribute("role") == "dialog"
    assert drawer.get_attribute("aria-label")
    assert (
        page.find_element(By.ID, "activity-toggle").get_attribute("aria-expanded")
        == "true"
    )

    _wait(page, lambda d: _focus_inside(d, "activity-drawer"))
    for _ in range(5):
        page.switch_to.active_element.send_keys(Keys.TAB)
        assert _focus_inside(page, "activity-drawer")

    page.switch_to.active_element.send_keys(Keys.ESCAPE)
    _wait(page, lambda d: _hidden(d, "activity-drawer"))
    assert _active_id(page) == "activity-toggle"


def test_tablist_exposes_aria_and_arrow_keys(page):
    go_to(page, "discover")
    discover = page.find_element(By.CSS_SELECTOR, '.ws-btn[data-tab="discover"]')
    assert discover.get_attribute("role") == "tab"
    assert discover.get_attribute("aria-selected") == "true"
    panel = page.find_element(By.ID, "tab-discover")
    assert panel.get_attribute("role") == "tabpanel"
    assert panel.get_attribute("aria-labelledby") == "nav-discover"

    discover.send_keys(Keys.ARROW_RIGHT)
    _wait(
        page,
        lambda d: d.find_element(
            By.CSS_SELECTOR, '.ws-btn[data-tab="recon"]'
        ).get_attribute("aria-selected")
        == "true",
    )
    assert page.find_element(By.ID, "tab-recon").get_attribute("aria-hidden") == "false"
    assert (
        page.find_element(By.ID, "tab-discover").get_attribute("aria-hidden") == "true"
    )


def test_log_reaches_live_regions(page):
    page.execute_script("window.log('a11y info probe', 'info');")
    wait_text(page, "a11y-live", "a11y info probe", timeout=10)

    page.execute_script("window.log('a11y error probe', 'error');")
    wait_text(page, "a11y-alert", "a11y error probe", timeout=10)


def test_help_command_announces_shortcuts(page):
    page.find_element(By.ID, "cmd-palette-btn").click()
    wait_visible(page, "cmd-palette", timeout=20)
    fill(page, "cmd-input", "keyboard")
    page.find_element(By.CSS_SELECTOR, '[data-testid="cmd-input"]').send_keys(
        Keys.ENTER
    )
    wait_text(page, "a11y-live", "Shortcuts:", timeout=10)
