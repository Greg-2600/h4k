"""Backlog #99: offline fuzz workbench (dictionary + encoder + regex tester)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from services.fuzz_workbench import (
    ENCODINGS,
    MAX_ENTRIES,
    MAX_ENTRY,
    MAX_MATCHES,
    PRESETS,
    _lines,
    _text,
    build_dictionary,
    build_jwt,
    catalog,
    encode,
    encode_value,
    preset_catalog,
    regex_check,
)


def test_scalar_helpers() -> None:
    assert _text(None) == ""
    assert _text(1234) == "1234"
    assert _text("abcdef", limit=3) == "abc"
    assert _lines(None) == []
    assert _lines("") == []
    assert _lines(42) == []
    assert _lines("a\n\nb\r\n") == ["a", "b"]
    assert _lines(("x", "y")) == ["x", "y"]


def test_preset_catalog_is_static_and_sorted() -> None:
    first = preset_catalog()
    assert first == preset_catalog()
    names = [item["name"] for item in first]
    assert names == sorted(PRESETS)
    assert all(item["count"] == len(item["entries"]) for item in first)
    assert all(item["entries"] == list(PRESETS[item["name"]]) for item in first)


def test_catalog_reports_caps_without_executing() -> None:
    result = catalog()
    assert result == catalog()
    assert result["read_only"] is True
    assert result["presets"] == preset_catalog()
    assert {item["name"] for item in result["encodings"]} == set(ENCODINGS)
    assert result["jwt_algorithms"] == ["HS256", "HS384", "HS512", "none"]
    assert result["regex_flags"] == sorted(result["regex_flags"])
    assert result["limits"]["entries"] == MAX_ENTRIES
    assert result["limits"]["matches"] == MAX_MATCHES


def test_dictionary_merges_sorts_and_dedupes() -> None:
    result = build_dictionary(
        entries=["zeta", "alpha", "alpha"],
        text="beta\n\ngamma\r\n",
        presets=["boundary"],
    )
    assert result["entries"] == sorted(set(result["entries"]))
    assert {"alpha", "beta", "gamma", "zeta"} <= set(result["entries"])
    assert result["count"] == len(result["entries"])
    assert result["text"] == "\n".join(result["entries"]) + "\n"
    assert result["stats"]["order"] == "sorted"
    assert result["stats"]["duplicates"] == 1  # repeated "alpha"
    assert result["stats"]["blank"] == 1
    assert result["stats"]["truncated"] is False
    assert result["read_only"] is True


def test_dictionary_rejects_bad_input() -> None:
    with pytest.raises(ValueError, match="at least one"):
        build_dictionary()
    with pytest.raises(ValueError, match="unknown preset"):
        build_dictionary(presets=["does-not-exist"])
    with pytest.raises(ValueError, match="max_entries must be an integer"):
        build_dictionary(entries=["a"], max_entries=True)
    with pytest.raises(ValueError, match="between 1 and"):
        build_dictionary(entries=["a"], max_entries=0)
    with pytest.raises(ValueError, match="between 1 and"):
        build_dictionary(entries=["a"], max_entries=MAX_ENTRIES + 1)
    with pytest.raises(ValueError, match="max_entries must be an integer"):
        build_dictionary(entries=["a"], max_entries=1.5)  # type: ignore[arg-type]


def test_dictionary_rejects_oversize_entries() -> None:
    result = build_dictionary(entries=["ok", "x" * (MAX_ENTRY + 1)])
    assert result["entries"] == ["ok"]
    assert result["stats"]["rejected"] == 1


def test_dictionary_caps_entry_count_and_reports_truncation() -> None:
    result = build_dictionary(
        entries=[f"item-{i:03d}" for i in range(20)], max_entries=5
    )
    assert result["count"] == 5
    assert result["stats"]["truncated"] is True
    assert result["entries"] == [
        "item-000",
        "item-001",
        "item-002",
        "item-003",
        "item-004",
    ]


def test_dictionary_caps_total_bytes() -> None:
    entries = [f"{i:04d}-" + "a" * 400 for i in range(300)]
    result = build_dictionary(entries=entries, max_entries=MAX_ENTRIES)
    assert result["stats"]["truncated"] is True
    assert result["stats"]["bytes"] <= 64 * 1024
    assert result["count"] < len(entries)


def test_every_encoding_is_deterministic() -> None:
    value = "a b/'\"<>é"
    assert encode_value(value, "identity") == value
    assert encode_value(value, "base64") == base64.b64encode(value.encode()).decode()
    assert encode_value(value, "base64url").endswith("=") is False
    assert encode_value(value, "base64url") == encode_value(value, "base64").replace(
        "+", "-"
    ).replace("/", "_").rstrip("=")
    assert encode_value(value, "url") == "a%20b%2F%27%22%3C%3E%C3%A9"
    assert encode_value(value, "hex") == value.encode().hex()
    assert encode_value(value, "html") == "a b/&#x27;&quot;&lt;&gt;é"
    assert encode_value(value, "unicode") == "a b/'\"<>\\xe9"
    assert json.loads(encode_value(value, "json")) == value
    with pytest.raises(ValueError, match="unknown encoding"):
        encode_value(value, "rot13")


def test_encode_independent_and_chained() -> None:
    independent = encode("a/b", encodings=["base64", "url", "hex"])
    assert independent["count"] == 3
    assert independent["encoded"]["url"] == "a%2Fb"
    assert independent["chain"] == []
    assert independent["steps"] == []

    default = encode("x")
    assert set(default["encoded"]) == {"base64", "base64url", "url", "hex"}

    chained = encode("a/b", chain=["url", "base64"])
    assert chained["encoded"] == base64.b64encode(b"a%2Fb").decode()
    assert chained["chain"] == ["url", "base64"]
    assert chained["steps"] == [
        {"encoding": "url", "value": "a%2Fb"},
        {"encoding": "base64", "value": chained["encoded"]},
    ]

    with pytest.raises(ValueError, match="at most 16"):
        encode("x", chain=["url"] * 17)
    with pytest.raises(ValueError, match="at most 32"):
        encode("x", encodings=["url"] * 33)
    with pytest.raises(ValueError, match="unknown encoding"):
        encode("x", chain=["nope"])


def test_jwt_unsigned_and_signed() -> None:
    unsigned = build_jwt(
        header={"typ": "JWT"}, payload={"sub": "lab"}, algorithm="none"
    )
    assert unsigned["algorithm"] == "none"
    assert unsigned["signed"] is False
    assert unsigned["token"].endswith(".")
    assert unsigned["header"]["alg"] == "none"
    assert unsigned["segments"]["signature"] == ""

    signed = build_jwt(payload={"sub": "lab"}, key="labkey", algorithm="hs256")
    assert signed["signed"] is True
    head, body, signature = signed["token"].split(".")
    expected = hmac.new(b"labkey", f"{head}.{body}".encode(), hashlib.sha256).digest()
    assert signature == base64.urlsafe_b64encode(expected).decode().rstrip("=")
    assert json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4))) == {
        "alg": "HS256",
        "typ": "JWT",
    }
    assert "labkey" not in json.dumps(signed)

    for alg, digest in (
        ("HS384", hashlib.sha384),
        ("HS512", hashlib.sha512),
    ):
        result = build_jwt(payload={"alg": alg}, key="k", algorithm=alg.lower())
        assert result["algorithm"] == alg
        assert result["header"]["alg"] == alg
        head, body, signature = result["token"].split(".")
        want = hmac.new(b"k", f"{head}.{body}".encode(), digest).digest()
        assert signature == base64.urlsafe_b64encode(want).decode().rstrip("=")

    fallback = build_jwt(header="not-a-dict", payload=["nope"], key="k")  # type: ignore[arg-type]
    assert fallback["header"]["alg"] == "HS256"
    assert fallback["payload"] == {}


def test_jwt_validation() -> None:
    with pytest.raises(ValueError, match="a key is required"):
        build_jwt(payload={"a": 1})
    with pytest.raises(ValueError, match="does not accept a key"):
        build_jwt(algorithm="none", key="k")
    with pytest.raises(ValueError, match="algorithm must be one of"):
        build_jwt(algorithm="RS256", key="k")


def test_regex_text_matches_groups_and_highlights() -> None:
    result = regex_check(
        pattern=r"(?P<word>[a-z]+)-(\d+)",
        text="abc-12 and def-34",
    )
    assert result["match_count"] == 2
    assert result["highlights"] == [
        {"start": 0, "end": 6},
        {"start": 11, "end": 17},
    ]
    assert result["matches"][0] == {
        "start": 0,
        "end": 6,
        "text": "abc-12",
        "groups": ["abc", "12"],
        "named": {"word": "abc"},
    }
    assert result["entries"] == []
    assert result["truncated"] is False


def test_regex_flags_and_entries() -> None:
    result = regex_check(
        pattern="^ABC$",
        entries=["abc", "ABC", "xABCx"],
        flags=["ignorecase"],
    )
    assert result["flags"] == ["ignorecase"]
    assert result["entry_matches"] == 2
    assert result["entries"][0] == {
        "entry": "abc",
        "match_count": 1,
        "spans": [[0, 3]],
        "truncated": False,
    }
    assert result["entries"][2]["match_count"] == 0

    multiline = regex_check(pattern="b", text="a\nb", flags=["m"])
    assert multiline["match_count"] == 1
    dotall = regex_check(pattern="a.b", text="a\nb", flags=["s", "dotall"])
    assert dotall["match_count"] == 1
    assert dotall["flags"] == ["dotall", "s"]
    verbose = regex_check(pattern="a b", text="ab", flags=["x", "a"])
    assert verbose["match_count"] == 1
    assert verbose["flags"] == ["a", "x"]

    with pytest.raises(ValueError, match="unknown regex flag"):
        regex_check(pattern="a", text="a", flags=["q"])


def test_regex_bounds_and_validation() -> None:
    with pytest.raises(ValueError, match="a regex pattern is required"):
        regex_check(pattern="")
    with pytest.raises(ValueError, match="invalid regex"):
        regex_check(pattern="(", text="x")
    with pytest.raises(ValueError, match="text must be a string"):
        regex_check(pattern="a", text=42)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="sample text or at least one"):
        regex_check(pattern="a")
    with pytest.raises(ValueError, match="max_matches must be an integer"):
        regex_check(pattern="a", text="a", max_matches=True)
    with pytest.raises(ValueError, match="between 1 and"):
        regex_check(pattern="a", text="a", max_matches=0)

    capped = regex_check(pattern="a", text="aaaa", max_matches=2)
    assert capped["match_count"] == 2
    assert capped["truncated"] is True

    long_text = "a" * 500 + "b" + "a" * 20_000
    assert regex_check(pattern="b", text=long_text)["match_count"] == 1

    long_match = regex_check(pattern="a+", text="a" * 500)
    assert len(long_match["matches"][0]["text"]) == 200

    entry_capped = regex_check(pattern="a", entries=["aaaa"], max_matches=2)
    assert entry_capped["entries"][0]["truncated"] is True


def test_ui_card_and_palette_are_wired() -> None:
    web = Path(__file__).resolve().parents[1] / "h4k" / "web"
    html = (web / "index.html").read_text(encoding="utf-8")
    app = (web / "app.js").read_text(encoding="utf-8")

    for ident in (
        "btn-wb-catalog",
        "wb-catalog-status",
        "wb-catalog-body",
        "btn-wb-dict",
        "wb-dict-presets",
        "wb-dict-max",
        "wb-dict-text",
        "wb-dict-status",
        "wb-dict-body",
        "btn-wb-encode",
        "wb-enc-payload",
        "wb-enc-names",
        "wb-enc-chain",
        "wb-enc-status",
        "wb-enc-body",
        "btn-wb-jwt",
        "wb-jwt-alg",
        "wb-jwt-key",
        "wb-jwt-header",
        "wb-jwt-payload",
        "wb-jwt-status",
        "wb-jwt-body",
        "btn-wb-regex",
        "wb-regex-pattern",
        "wb-regex-flags",
        "wb-regex-text",
        "wb-regex-entries",
        "wb-regex-status",
        "wb-regex-body",
    ):
        assert f'id="{ident}"' in html
        assert f'data-testid="{ident}"' in html

    for cmd, button in (
        ("wbcatalog", "btn-wb-catalog"),
        ("wbdict", "btn-wb-dict"),
        ("wbencode", "btn-wb-encode"),
        ("wbjwt", "btn-wb-jwt"),
        ("wbregex", "btn-wb-regex"),
    ):
        assert f'data-cmd="{cmd}"' in html
        assert f'data-btn="{button}"' in html

    assert '<input type="password" id="wb-jwt-key"' in html
    assert "keys never echoed" in html.lower()
    assert "never rendered" in html.lower()

    for endpoint in (
        "/api/fuzz-workbench",
        "/api/fuzz-workbench/dictionary",
        "/api/fuzz-workbench/encode",
        "/api/fuzz-workbench/jwt",
        "/api/fuzz-workbench/regex",
    ):
        assert endpoint in app
    for handler in (
        "$('btn-wb-catalog').addEventListener('click', wbCatalog)",
        "$('btn-wb-dict').addEventListener('click', wbBuildDictionary)",
        "$('btn-wb-encode').addEventListener('click', wbEncode)",
        "$('btn-wb-jwt').addEventListener('click', wbBuildJwt)",
        "$('btn-wb-regex').addEventListener('click', wbRegex)",
    ):
        assert handler in app

    for testid in (
        "wb-catalog-summary",
        "wb-catalog-preset",
        "wb-dict-summary",
        "wb-dict-row",
        "wb-dict-omitted",
        "wb-enc-summary",
        "wb-enc-row",
        "wb-jwt-summary",
        "wb-jwt-token",
        "wb-regex-summary",
        "wb-regex-row",
        "wb-regex-entry-row",
    ):
        assert f'data-testid="{testid}"' in app

    wb_js = app.split("const MAX_WB_ROWS")[1].split("async function startRateProbe()")[
        0
    ]
    assert "MAX_WB_ROWS = 12" in app
    for guard in (
        "add dictionary entries or pick a preset first",
        "enter a payload to encode first",
        "JWT builder needs JSON objects",
        "enter a regex pattern first",
        "add sample text or at least one dictionary entry first",
        "'missing input'",
        "'missing payload'",
        "'invalid JSON'",
        "'missing pattern'",
        "'missing sample'",
        "'failed'",
    ):
        assert guard in wb_js
    assert "res.limitations" not in wb_js

    jwt_js = app.split("async function wbBuildJwt()")[1].split(
        "async function wbRegex()"
    )[0]
    assert "res.header" not in jwt_js
    assert "res.payload" not in jwt_js
    assert "$('wb-jwt-key').value = ''" in jwt_js
    # The signing key is sent once to the local API but never rendered or logged.
    for line in jwt_js.splitlines():
        if any(call in line for call in ("innerHTML", "textContent", "log(")):
            assert "signingKey" not in line
            assert "wb-jwt-key" not in line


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


def test_router_catalog_and_dictionary(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch)
    response = client.get("/api/fuzz-workbench")
    assert response.status_code == 200
    body = response.json()
    assert body["read_only"] is True
    assert body["presets"] == preset_catalog()

    response = client.post(
        "/api/fuzz-workbench/dictionary",
        json={"entries": ["b", "a", "a"], "presets": ["sql"], "max_entries": 20},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["entries"] == sorted(set(body["entries"]))
    assert body["count"] == len(body["entries"])
    assert body["stats"]["duplicates"] >= 1

    assert client.post("/api/fuzz-workbench/dictionary", json={}).status_code == 400
    assert (
        client.post(
            "/api/fuzz-workbench/dictionary", json={"presets": ["nope"]}
        ).status_code
        == 400
    )
    assert (
        client.post("/api/fuzz-workbench/dictionary", json={"entries": 42}).status_code
        == 422
    )
    # The catalog route must not be shadowed by GET /api/fuzz/{job_id}.
    assert client.get("/api/fuzz/not-a-job").status_code == 404


def test_router_encode_and_jwt(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch)
    response = client.post(
        "/api/fuzz-workbench/encode", json={"payload": "a/b", "encodings": ["url"]}
    )
    assert response.status_code == 200
    assert response.json()["encoded"] == {"url": "a%2Fb"}

    response = client.post(
        "/api/fuzz-workbench/encode",
        json={"payload": "a/b", "chain": ["url", "base64"]},
    )
    assert response.status_code == 200
    assert response.json()["chain"] == ["url", "base64"]
    assert len(response.json()["steps"]) == 2

    assert (
        client.post(
            "/api/fuzz-workbench/encode", json={"payload": "x", "chain": ["nope"]}
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/fuzz-workbench/encode", json={"payload": "x", "chain": ["url"] * 17}
        ).status_code
        == 400
    )

    response = client.post(
        "/api/fuzz-workbench/jwt",
        json={"payload": {"sub": "lab"}, "key": "TOPSECRETLABKEY"},
    )
    assert response.status_code == 200
    assert response.json()["signed"] is True
    assert "TOPSECRETLABKEY" not in response.text
    assert response.json()["token"].count(".") == 2

    response = client.post(
        "/api/fuzz-workbench/jwt",
        json={"payload": {"sub": "lab"}, "algorithm": "none"},
    )
    assert response.status_code == 200
    assert response.json()["signed"] is False

    assert (
        client.post("/api/fuzz-workbench/jwt", json={"payload": {"a": 1}}).status_code
        == 400
    )
    assert (
        client.post(
            "/api/fuzz-workbench/jwt", json={"algorithm": "RS256", "key": "k"}
        ).status_code
        == 400
    )


def test_router_regex(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch)
    response = client.post(
        "/api/fuzz-workbench/regex",
        json={"pattern": "a+", "text": "baa", "flags": ["i"]},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["match_count"] == 1
    assert body["highlights"] == [{"start": 1, "end": 3}]
    assert body["truncated"] is False

    response = client.post(
        "/api/fuzz-workbench/regex",
        json={"pattern": "^a", "entries": ["abc", "x"]},
    )
    assert response.status_code == 200
    assert response.json()["entry_matches"] == 1

    assert (
        client.post(
            "/api/fuzz-workbench/regex", json={"pattern": "(", "text": "x"}
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/fuzz-workbench/regex", json={"pattern": "a", "flags": ["q"]}
        ).status_code
        == 400
    )
    assert (
        client.post("/api/fuzz-workbench/regex", json={"pattern": "a"}).status_code
        == 400
    )
    assert (
        client.post("/api/fuzz-workbench/regex", json={"text": "a"}).status_code == 400
    )
