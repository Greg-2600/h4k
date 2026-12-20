"""Next up: offline HAR import -> deterministic, redacted HTTP fuzz seeds."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from services import har_import
from services.har_import import (
    LIMITATIONS,
    MAX_BODY,
    MAX_ENTRIES,
    MAX_INPUT,
    MAX_ISSUES,
    MAX_SEEDS,
    REDACTED,
    analyze,
)

REPO = Path(__file__).resolve().parent.parent
WEB = REPO / "h4k" / "web"


def _har(entries: list[Any], **log_extra: Any) -> str:
    log = {"version": "1.2", "creator": {"name": "test", "version": "1.0"}}
    log.update(log_extra)
    log["entries"] = entries
    return json.dumps({"log": log})


def _entry(
    method: str,
    url: str,
    *,
    headers: list[dict[str, str]] | None = None,
    post_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    request: dict[str, Any] = {"method": method, "url": url}
    if headers is not None:
        request["headers"] = headers
    if post_data is not None:
        request["postData"] = post_data
    return {"request": request}


def test_redacts_credentials_and_keeps_selected_headers_and_json_body() -> None:
    har = _har(
        [
            _entry(
                "post",
                "https://Example.test:8443/api/login?page=1",
                headers=[
                    {
                        "name": "Content-Type",
                        "value": "application/json; charset=utf-8",
                    },
                    {"name": "Authorization", "value": "Bearer very-secret-token"},
                    {"name": "Cookie", "value": "sid=super-secret-cookie"},
                    {"name": "User-Agent", "value": "LabBrowser/1.0"},
                    {"name": "X-Custom-Secret", "value": "custom-secret-value"},
                ],
                post_data={
                    "mimeType": "application/json",
                    "text": json.dumps(
                        {
                            "user": "alice",
                            "password": "hunter2",
                            "nested": {"access_token": "tok-nested", "ok": 1},
                        }
                    ),
                },
            ),
            # Identical (after redaction) entry is deduplicated.
            _entry(
                "POST",
                "https://example.test:8443/api/login?page=1",
                headers=[
                    {
                        "name": "content-type",
                        "value": "application/json; charset=utf-8",
                    },
                    {"name": "authorization", "value": "Bearer another-token"},
                    {"name": "cookie", "value": "sid=different"},
                    {"name": "user-agent", "value": "LabBrowser/1.0"},
                ],
                post_data={
                    "mimeType": "application/json",
                    "text": json.dumps(
                        {
                            "user": "alice",
                            "password": "different-secret",
                            "nested": {"access_token": "other-token", "ok": 1},
                        }
                    ),
                },
            ),
        ]
    )
    out = analyze(har)
    assert out["read_only"] is True
    assert out["limitations"] == LIMITATIONS
    assert len(out["seeds"]) == 1
    seed = out["seeds"][0]
    assert seed["method"] == "POST"
    assert seed["url"] == "https://example.test:8443/api/login?page=1"
    assert seed["host"] == "example.test"
    assert seed["path"] == "/api/login"
    assert seed["content_type"] == "application/json"
    assert seed["headers"] == {
        "content-type": "application/json; charset=utf-8",
        "user-agent": "LabBrowser/1.0",
    }
    assert json.loads(seed["body"]) == {
        "nested": {"access_token": REDACTED, "ok": 1},
        "password": REDACTED,
        "user": "alice",
    }
    assert seed["redacted"]["headers"] == [
        "authorization",
        "cookie",
        "x-custom-secret",
    ]
    assert seed["redacted"]["body"] == ["access_token", "password"]
    assert seed["has_body"] is True
    assert seed["body_truncated"] is False
    summary = out["summary"]
    assert summary["entries"] == 2
    assert summary["usable_entries"] == 2
    assert summary["seeds"] == 1
    assert summary["unique_seeds"] == 1
    assert summary["duplicates"] == 1
    assert summary["skipped"] == 0
    assert summary["omitted"] == 0
    assert summary["truncated"] is False
    assert summary["methods"] == {"POST": 1}
    assert summary["hosts"] == 1
    assert summary["with_body"] == 1
    assert summary["har_version"] == "1.2"
    assert summary["creator"] == {"name": "test", "version": "1.0"}
    # Secret values are never echoed anywhere in the result.
    dumped = json.dumps(out)
    for secret in (
        "very-secret-token",
        "super-secret-cookie",
        "custom-secret-value",
        "hunter2",
        "different-secret",
        "tok-nested",
        "other-token",
        "another-token",
    ):
        assert secret not in dumped


def test_url_userinfo_fragment_and_sensitive_query_are_redacted() -> None:
    har = _har(
        [
            _entry(
                "GET",
                "https://user:pass@API.Example.test/path?token=abc123&page=2&next=Bearer%20zzz#frag",
            )
        ]
    )
    out = analyze(har)
    seed = out["seeds"][0]
    assert seed["url"].startswith("https://api.example.test/path?")
    assert "user:pass@" not in seed["url"]
    assert "abc123" not in seed["url"]
    assert "zzz" not in seed["url"]
    assert "frag" not in seed["url"]
    assert f"token={REDACTED}" in seed["url"]
    assert "page=2" in seed["url"]
    assert seed["redacted"]["userinfo"] is True
    assert seed["redacted"]["fragment"] is True
    assert "token" in seed["redacted"]["query"]
    assert "bearer" in seed["redacted"]["query"]
    dumped = json.dumps(out)
    assert "user:pass" not in dumped
    assert "abc123" not in dumped
    assert "zzz" not in dumped


def test_form_json_params_and_raw_body_redaction() -> None:
    har = _har(
        [
            _entry(
                "POST",
                "https://form.example.test/login",
                headers=[
                    {
                        "name": "Content-Type",
                        "value": "application/x-www-form-urlencoded",
                    }
                ],
                post_data={
                    "mimeType": "application/x-www-form-urlencoded",
                    "text": "username=bob&password=hunter2&keep=yes&token=tok1",
                },
            ),
            _entry(
                "POST",
                "https://params.example.test/login",
                post_data={
                    "mimeType": "application/x-www-form-urlencoded",
                    "params": [
                        {"name": "token", "value": "tok2"},
                        {"name": "q", "value": "abc"},
                    ],
                },
            ),
            _entry(
                "POST",
                "https://raw.example.test/note",
                headers=[{"name": "Content-Type", "value": "text/plain"}],
                post_data={
                    "mimeType": "text/plain",
                    "text": "Authorization: Bearer raw-tok\napi_key=sekret\nnote=ok\n"
                    "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigpart",
                },
            ),
        ]
    )
    out = analyze(har)
    by_host = {seed["host"]: seed for seed in out["seeds"]}
    form = by_host["form.example.test"]
    assert form["body"] == (
        f"username=bob&password={REDACTED}&keep=yes&token={REDACTED}"
    )
    assert form["redacted"]["body"] == ["password", "token"]
    params = by_host["params.example.test"]
    assert params["body"] == f"token={REDACTED}&q=abc"
    assert params["content_type"] == "application/x-www-form-urlencoded"
    assert params["redacted"]["body"] == ["token"]
    raw = by_host["raw.example.test"]
    assert f"Bearer {REDACTED}" in raw["body"]
    assert f"api_key={REDACTED}" in raw["body"]
    assert "note=ok" in raw["body"]
    assert REDACTED in raw["body"]
    assert "bearer" in raw["redacted"]["body"]
    assert "apikey" in raw["redacted"]["body"]
    assert "jwt" in raw["redacted"]["body"]
    dumped = json.dumps(out)
    for secret in ("hunter2", "tok1", "tok2", "raw-tok", "sekret", "sigpart"):
        assert secret not in dumped


def test_invalid_json_body_falls_back_to_redacted_text() -> None:
    har = _har(
        [
            _entry(
                "POST",
                "https://broken.example.test/x",
                headers=[{"name": "Content-Type", "value": "application/json"}],
                post_data={"mimeType": "application/json", "text": "{password=oops"},
            )
        ]
    )
    seed = analyze(har)["seeds"][0]
    assert "oops" not in seed["body"]
    assert REDACTED in seed["body"]
    assert "password" in seed["redacted"]["body"]


def test_skips_bad_entries_without_echoing_secrets() -> None:
    secret_url = "data:text/plain,top-secret-value"
    har = _har(
        [
            "nope",
            {"request": None},
            _entry("GET", secret_url),
            _entry("GET POST", "https://example.test/a"),
            _entry("GET", "http:///no-host"),
            _entry("GET", ""),
            _entry("GET", "https://ok.example.test/health"),
        ]
    )
    out = analyze(har)
    assert len(out["seeds"]) == 1
    assert out["seeds"][0]["url"] == "https://ok.example.test/health"
    assert out["summary"]["entries"] == 7
    assert out["summary"]["usable_entries"] == 1
    assert out["summary"]["skipped"] == 6
    assert out["issue_count"] == 6
    assert out["issues_truncated"] is False
    assert len(out["issues"]) == 6
    assert any("not an object" in issue for issue in out["issues"])
    assert any("missing request" in issue for issue in out["issues"])
    assert any("unsupported URL scheme" in issue for issue in out["issues"])
    assert any("invalid method" in issue for issue in out["issues"])
    dumped = json.dumps(out)
    assert "top-secret-value" not in dumped
    assert secret_url not in dumped


def test_issues_are_bounded() -> None:
    entries = [{"request": None} for _ in range(MAX_ISSUES + 5)]
    entries.append(_entry("GET", "https://ok.example.test/"))
    out = analyze(_har(entries))
    assert out["issue_count"] == MAX_ISSUES + 5
    assert len(out["issues"]) == MAX_ISSUES
    assert out["issues_truncated"] is True


def test_max_seeds_is_deterministic_and_reports_omitted() -> None:
    entries = [
        _entry("GET", "https://example.test/c"),
        _entry("GET", "https://example.test/a"),
        _entry("POST", "https://example.test/b"),
        _entry("GET", "https://example.test/d"),
    ]
    first = analyze(_har(entries), max_seeds=2)
    second = analyze(_har(list(reversed(entries))), max_seeds=2)
    assert first == second
    assert [seed["url"] for seed in first["seeds"]] == [
        "https://example.test/a",
        "https://example.test/c",
    ]
    assert first["summary"]["unique_seeds"] == 4
    assert first["summary"]["omitted"] == 2
    assert first["summary"]["truncated"] is True
    assert first["summary"]["seeds"] == 2


def test_headers_are_sanitized_and_bounded() -> None:
    long_agent = "A" * 700
    har = _har(
        [
            _entry(
                "GET",
                "https://example.test/",
                headers=[
                    {"name": "X-Requested-With", "value": "Fetch\r\nInjected: 1"},
                    {"name": "User-Agent", "value": long_agent},
                    {"name": "X-Unsafe", "value": "dropped"},
                ],
            )
        ]
    )
    seed = analyze(har)["seeds"][0]
    assert seed["headers"]["x-requested-with"] == "Fetch Injected: 1"
    assert len(seed["headers"]["user-agent"]) <= 512
    assert "x-unsafe" not in seed["headers"]
    assert "Injected" in seed["headers"]["x-requested-with"]


def test_body_is_capped_and_marked_truncated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(har_import, "MAX_BODY", 12)
    har = _har(
        [
            _entry(
                "POST",
                "https://example.test/x",
                headers=[{"name": "Content-Type", "value": "text/plain"}],
                post_data={"mimeType": "text/plain", "text": "0123456789abcdefghij"},
            )
        ]
    )
    seed = analyze(har)["seeds"][0]
    assert seed["body"] == "0123456789ab"
    assert len(seed["body"]) == 12
    assert MAX_BODY > 12
    assert seed["body_truncated"] is True


def test_deep_json_nesting_is_capped() -> None:
    payload: Any = "leaf"
    for _ in range(30):
        payload = {"nested": payload}
    har = _har(
        [
            _entry(
                "POST",
                "https://example.test/deep",
                headers=[{"name": "Content-Type", "value": "application/json"}],
                post_data={"mimeType": "application/json", "text": json.dumps(payload)},
            )
        ]
    )
    seed = analyze(har)["seeds"][0]
    assert "[TRUNCATED]" in seed["body"]


@pytest.mark.parametrize(
    ("har", "match"),
    [
        ("", "empty"),
        ("   ", "empty"),
        ("not json", "not valid JSON"),
        ("[]", "root must be an object"),
        ('{"log": 3}', "log object"),
        ('{"log": {"entries": 3}}', "entries must be a list"),
        ('{"log": {"entries": []}}', "no usable"),
        ('{"log": {"entries": [{"request": {"url": "ftp://x"}}]}}', "no usable"),
        ("{" + " " * MAX_INPUT + "}", "exceeds"),
    ],
)
def test_invalid_har_inputs(har: str, match: str) -> None:
    with pytest.raises(ValueError, match=match):
        analyze(har)


def test_too_many_entries_and_bad_max_seeds() -> None:
    har = _har([{} for _ in range(MAX_ENTRIES + 1)])
    with pytest.raises(ValueError, match="exceeds"):
        analyze(har)
    valid = _har([_entry("GET", "https://example.test/")])
    with pytest.raises(ValueError, match="between 1"):
        analyze(valid, max_seeds=0)
    with pytest.raises(ValueError, match="between 1"):
        analyze(valid, max_seeds=MAX_SEEDS + 1)
    with pytest.raises(ValueError, match="integer"):
        analyze(valid, max_seeds=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="integer"):
        analyze(valid, max_seeds="2")  # type: ignore[arg-type]


def test_ui_card_and_palette_are_wired() -> None:
    html = (WEB / "index.html").read_text()
    app = (WEB / "app.js").read_text()
    for marker in (
        'id="btn-har-import"',
        'id="har-paste"',
        'id="har-body"',
        'id="har-status"',
    ):
        assert marker in html
    assert 'data-cmd="harspec"' in html
    assert 'data-btn="btn-har-import"' in html
    assert "/api/har/import" in app
    assert "$('btn-har-import').addEventListener" in app


def _client(tmp_path: Any, monkeypatch: Any) -> Any:
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "0")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_router_endpoint_and_errors(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch)
    har = _har(
        [
            _entry(
                "POST",
                "https://example.test/api?token=secret",
                headers=[
                    {"name": "Content-Type", "value": "application/json"},
                    {"name": "Authorization", "value": "Bearer secret"},
                ],
                post_data={
                    "mimeType": "application/json",
                    "text": '{"password":"secret","user":"alice"}',
                },
            )
        ]
    )
    response = client.post("/api/har/import", json={"har": har, "max_seeds": 5})
    assert response.status_code == 200
    body = response.json()
    assert body["summary"]["seeds"] == 1
    assert body["seeds"][0]["method"] == "POST"
    assert body["read_only"] is True
    assert "secret" not in json.dumps(body)

    assert client.post("/api/har/import", json={}).status_code == 400
    assert client.post("/api/har/import", json={"har": "nope"}).status_code == 400
    assert (
        client.post("/api/har/import", json={"har": har, "max_seeds": 0}).status_code
        == 422
    )
    assert (
        client.post(
            "/api/har/import", json={"har": har, "max_seeds": MAX_SEEDS + 1}
        ).status_code
        == 422
    )
