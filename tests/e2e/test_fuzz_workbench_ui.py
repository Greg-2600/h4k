"""Fuzz workbench card through the real UI (offline helpers, bounded readout)."""

from __future__ import annotations

from typing import Any

from selenium.webdriver.support.ui import Select

from .helpers import all_of, click, fill, find, go_to, wait_text, wait_visible


def _go_exploit(page: Any) -> None:
    go_to(page, "exploit")
    for testid in (
        "btn-wb-catalog",
        "btn-wb-dict",
        "btn-wb-encode",
        "btn-wb-jwt",
        "btn-wb-regex",
        "btn-wb-digest",
    ):
        assert wait_visible(page, testid, timeout=60).is_displayed(), testid


def test_fuzz_workbench_catalog_and_dictionary(
    page: Any, seeded: dict[str, Any]
) -> None:
    _go_exploit(page)
    click(page, "btn-wb-catalog")
    wait_text(page, "wb-catalog-status", "7 presets", timeout=60)
    wait_text(page, "wb-catalog-summary", "JWT HS256/HS384/HS512/none", timeout=60)
    wait_text(page, "wb-catalog-body", "boundary · 7 entries", timeout=60)
    wait_text(page, "wb-catalog-encodings", "base64", timeout=60)
    assert len(all_of(page, "wb-catalog-preset")) == 7

    fill(page, "wb-dict-presets", "sql")
    fill(page, "wb-dict-text", "alpha\nalpha\nzeta")
    fill(page, "wb-dict-max", "5")
    click(page, "btn-wb-dict")
    wait_text(page, "wb-dict-status", "5 entries", timeout=60)
    wait_text(page, "wb-dict-summary", "truncated", timeout=60)
    assert len(all_of(page, "wb-dict-row")) == 5

    fill(page, "wb-dict-presets", "sql,xss")
    fill(page, "wb-dict-text", "")
    fill(page, "wb-dict-max", "50")
    click(page, "btn-wb-dict")
    wait_text(page, "wb-dict-status", "13 entries", timeout=60)
    wait_text(page, "wb-dict-omitted", "+1 more entry omitted", timeout=60)
    assert len(all_of(page, "wb-dict-row")) == 12

    fill(page, "wb-dict-presets", "")
    fill(page, "wb-dict-text", "")
    click(page, "btn-wb-dict")
    wait_text(
        page,
        "wb-dict-body",
        "add dictionary entries or pick a preset first",
        timeout=60,
    )
    wait_text(page, "wb-dict-status", "missing input", timeout=60)


def test_fuzz_workbench_encoder_and_regex(page: Any, seeded: dict[str, Any]) -> None:
    _go_exploit(page)
    fill(page, "wb-enc-payload", "a/b")
    fill(page, "wb-enc-names", "url,hex")
    fill(page, "wb-enc-chain", "")
    click(page, "btn-wb-encode")
    wait_text(page, "wb-enc-status", "2 encoding(s)", timeout=60)
    wait_text(page, "wb-enc-body", "url: a%2Fb", timeout=60)
    wait_text(page, "wb-enc-body", "hex: 612f62", timeout=60)

    fill(page, "wb-enc-names", "")
    fill(page, "wb-enc-chain", "url,base64")
    click(page, "btn-wb-encode")
    wait_text(page, "wb-enc-status", "2 step(s)", timeout=60)
    wait_text(page, "wb-enc-summary", "chain url → base64", timeout=60)
    wait_text(page, "wb-enc-body", "YSUyRmI=", timeout=60)
    assert len(all_of(page, "wb-enc-row")) == 2

    fill(page, "wb-enc-payload", "")
    click(page, "btn-wb-encode")
    wait_text(page, "wb-enc-body", "enter a payload to encode first", timeout=60)
    wait_text(page, "wb-enc-status", "missing payload", timeout=60)

    fill(page, "wb-regex-pattern", "([a-z]+)-[0-9]+")
    fill(page, "wb-regex-flags", "i")
    fill(page, "wb-regex-text", "abc-12 and def-34")
    fill(page, "wb-regex-entries", "abc-9\nnope")
    click(page, "btn-wb-regex")
    wait_text(page, "wb-regex-status", "2 match(es)", timeout=60)
    wait_text(page, "wb-regex-summary", "2 match(es) · 1 entry match(es)", timeout=60)
    wait_text(page, "wb-regex-row", "0-6: abc-12 · groups abc", timeout=60)
    assert len(all_of(page, "wb-regex-row")) == 2
    assert len(all_of(page, "wb-regex-entry-row")) == 2

    fill(page, "wb-regex-pattern", "")
    click(page, "btn-wb-regex")
    wait_text(page, "wb-regex-body", "enter a regex pattern first", timeout=60)
    wait_text(page, "wb-regex-status", "missing pattern", timeout=60)

    fill(page, "wb-regex-pattern", "x")
    fill(page, "wb-regex-text", "")
    fill(page, "wb-regex-entries", "")
    click(page, "btn-wb-regex")
    wait_text(
        page,
        "wb-regex-body",
        "add sample text or at least one dictionary entry first",
        timeout=60,
    )
    wait_text(page, "wb-regex-status", "missing sample", timeout=60)

    fill(page, "wb-regex-pattern", "(")
    fill(page, "wb-regex-text", "x")
    click(page, "btn-wb-regex")
    wait_text(page, "wb-regex-body", "regex test failed", timeout=60)
    wait_text(page, "wb-regex-status", "failed", timeout=60)


def test_fuzz_workbench_jwt_builder_and_non_disclosure(
    page: Any, seeded: dict[str, Any]
) -> None:
    _go_exploit(page)
    secret = "TOPSECRETLABKEY"
    fill(page, "wb-jwt-header", '{"typ":"JWT"}')
    fill(page, "wb-jwt-payload", '{"sub":"lab"}')
    fill(page, "wb-jwt-key", secret)
    click(page, "btn-wb-jwt")
    wait_text(page, "wb-jwt-status", "HS256 signed", timeout=60)
    wait_text(page, "wb-jwt-summary", "HS256 · signed · 3 segment(s)", timeout=60)
    token = find(page, "wb-jwt-token").text
    assert token.count(".") == 2
    body = find(page, "wb-jwt-body").text
    assert secret not in body
    assert find(page, "wb-jwt-key").get_attribute("value") == ""
    activity = page.find_element("id", "activity-log").get_attribute("textContent")
    assert secret not in activity

    Select(find(page, "wb-jwt-alg")).select_by_value("none")
    click(page, "btn-wb-jwt")
    wait_text(page, "wb-jwt-status", "none unsigned", timeout=60)
    wait_text(page, "wb-jwt-summary", "unsigned", timeout=60)
    unsigned_token = find(page, "wb-jwt-token").text
    assert unsigned_token.endswith(".")
    assert secret not in find(page, "wb-jwt-body").text

    Select(find(page, "wb-jwt-alg")).select_by_value("HS256")
    fill(page, "wb-jwt-key", "")
    click(page, "btn-wb-jwt")
    wait_text(page, "wb-jwt-body", "JWT build failed", timeout=60)
    wait_text(page, "wb-jwt-status", "failed", timeout=60)

    fill(page, "wb-jwt-header", "not-json")
    click(page, "btn-wb-jwt")
    wait_text(page, "wb-jwt-body", "JWT builder needs JSON objects", timeout=60)
    wait_text(page, "wb-jwt-status", "invalid JSON", timeout=60)


def test_fuzz_workbench_digest_action_and_non_disclosure(
    page: Any, seeded: dict[str, Any]
) -> None:
    _go_exploit(page)
    click(page, "btn-wb-digest")
    wait_text(page, "wb-digest-body", "run a workbench action first", timeout=60)
    wait_text(page, "wb-digest-status", "nothing to digest", timeout=60)

    fill(page, "wb-dict-presets", "sql")
    fill(page, "wb-dict-text", "alpha\nbeta")
    click(page, "btn-wb-dict")
    wait_text(page, "wb-dict-status", "9 entries", timeout=60)
    wait_text(page, "wb-dict-summary", "sorted", timeout=60)

    fill(page, "wb-enc-payload", "a/b")
    fill(page, "wb-enc-names", "url")
    fill(page, "wb-enc-chain", "")
    click(page, "btn-wb-encode")
    wait_text(page, "wb-enc-status", "1 encoding(s)", timeout=60)

    secret = "TOPSECRETDIGESTKEY"
    fill(page, "wb-jwt-payload", '{"sub":"lab"}')
    fill(page, "wb-jwt-key", secret)
    click(page, "btn-wb-jwt")
    wait_text(page, "wb-jwt-status", "HS256 signed", timeout=60)
    token = find(page, "wb-jwt-token").text

    fill(page, "wb-regex-pattern", "a+")
    fill(page, "wb-regex-flags", "")
    fill(page, "wb-regex-text", "baa")
    fill(page, "wb-regex-entries", "")
    click(page, "btn-wb-regex")
    wait_text(page, "wb-regex-status", "1 match(es)", timeout=60)

    click(page, "btn-wb-digest")
    wait_visible(page, "wb-digest-done", timeout=60)
    wait_text(page, "wb-digest-done", "h4k-fuzz-workbench.md", timeout=60)
    wait_text(page, "wb-digest-done", "4 section(s)", timeout=60)
    wait_text(page, "wb-digest-done", "dictionary 9", timeout=60)
    wait_text(page, "wb-digest-done", "JWT signed", timeout=60)
    wait_text(page, "wb-digest-done", "regex 1 match(es)", timeout=60)
    wait_text(page, "wb-digest-status", "digest downloaded", timeout=60)
    digest_text = find(page, "wb-digest-body").text
    assert secret not in digest_text
    assert token not in digest_text
    activity = page.find_element("id", "activity-log").get_attribute("textContent")
    assert secret not in activity
    assert token not in activity
