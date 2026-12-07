"""Backlog #97: offline web-logic + takeover + hijack + JS harvester pack."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

from services.web_logic_pack import (
    _external,
    _int,
    _labels,
    _markers,
    _number,
    _parked,
    _risk,
    analyze,
    audit_hijack,
    audit_idor,
    audit_js,
    audit_price,
    audit_race,
    audit_takeover,
    logic_checklist,
    provider_for,
    sandbox_result,
    secret_kind,
    to_ledger,
)


def _kinds(findings: list[dict[str, Any]]) -> set[str]:
    return {finding["kind"] for finding in findings}


def test_scalar_helpers() -> None:
    assert _int(5) == 5
    assert _int("3.7") == 3
    assert _int("nope") == 0
    assert _int(None) == 0
    assert _int(True) == 0
    assert _number(1.5) == 1.5
    assert _number(" 2 ") == 2.0
    assert _number("nope") is None
    assert _number(None) is None
    assert _number(False) is None


def test_labels_and_markers() -> None:
    assert _labels(None) == []
    assert _labels("") == []
    assert _labels("one") == ["one"]
    assert _labels(["a", "", "b", 3]) == ["a", "b", "3"]
    assert _labels(42) == []
    assert _labels(["a", "b", "c"], limit=2) == ["a", "b"]
    assert _markers(["Domain IS For Sale"]) == ["domain is for sale"]
    assert _external("https://cdn.example/a.js")
    assert _external("//cdn.example/a.js")
    assert not _external("/static/a.js")


def test_logic_checklist_is_static_and_sorted() -> None:
    first = logic_checklist()
    assert first == logic_checklist()
    assert {item["category"] for item in first} == {"idor", "race", "price"}
    assert all(item["steps"] and item["expected"] for item in first)
    keys = [(item["category"], item["id"]) for item in first]
    assert keys == sorted(keys)
    text = json.dumps(first)
    assert "<script" not in text
    assert "%00" not in text


def test_provider_for_matching_and_stated() -> None:
    assert provider_for("shop.github.io") == "github-pages"
    assert provider_for("https://lab.herokuapp.com/path") == "heroku"
    assert provider_for("bucket.s3.amazonaws.com", "aws") == "aws"
    assert provider_for("unknown.example") == ""
    assert provider_for("", "not-real") == ""
    assert provider_for("anything.example", "netlify") == "netlify"
    assert provider_for("http://deployer@shop.github.io/index") == "github-pages"
    assert provider_for("[::1]:443") == ""


def test_secret_kind_canonical_alias_and_other() -> None:
    assert secret_kind("stripe-key") == "stripe-key"
    assert secret_kind("stripe_key") == "stripe-key"
    assert secret_kind("aws_secret") == "aws-secret-key"
    assert secret_kind("github") == "github-token"
    assert secret_kind("mystery") == "other"
    assert secret_kind("") == ""


def test_audit_idor_flags_cross_tenant_anonymous_and_predictable() -> None:
    section, findings = audit_idor(
        [
            {
                "endpoint": "/api/orders",
                "object_id": "1042",
                "status": 200,
                "cross_tenant": True,
                "unauthenticated": True,
            },
            {
                "endpoint": "/api/invoices",
                "object_id": "abc",
                "status": 200,
                "sequential": True,
            },
        ]
    )
    kinds = _kinds(findings)
    assert kinds == {
        "idor_cross_tenant",
        "idor_unauthenticated",
        "idor_predictable_id",
    }
    assert section["cross_tenant"] == ["/api/orders [1042]"]
    assert section["predictable_id"] == ["/api/invoices [abc]", "/api/orders [1042]"]


def test_audit_idor_safe_blocked_and_explicit_accepted() -> None:
    section, findings = audit_idor(
        [
            {
                "path": "/api/orders",
                "object_id": "7",
                "status": 403,
                "cross_tenant": True,
                "unauthenticated": True,
            },
            {
                "path": "/api/orders",
                "status": 200,
                "accepted": False,
                "cross_tenant": True,
            },
            "not-a-row",
        ]
    )
    assert findings == []
    assert section["observations"] == 2

    _, only_anonymous = audit_idor(
        [{"status": 200, "anonymous": True, "object_id": "42"}]
    )
    assert _kinds(only_anonymous) == {"idor_unauthenticated", "idor_predictable_id"}

    _, explicit = audit_idor([{"status": 403, "cross_tenant": True, "accepted": "yes"}])
    assert _kinds(explicit) == {"idor_cross_tenant"}


def test_audit_race_duplicates_statuses_and_idempotency() -> None:
    section, findings = audit_race(
        [
            {
                "endpoint": "/api/pay",
                "concurrent": True,
                "successes": 1,
                "statuses": [200, 201],
                "check_then_act": True,
                "window_ms": 90,
            },
            {
                "endpoint": "/api/redeem",
                "duplicate_effect": True,
                "concurrent": True,
                "idempotency_key": "abc",
                "expected_successes": 1,
            },
        ]
    )
    kinds = _kinds(findings)
    assert kinds == {
        "race_duplicate_success",
        "race_no_idempotency",
        "race_toctou_window",
    }
    assert section["duplicate_success"] == ["/api/pay", "/api/redeem"]
    assert section["no_idempotency"] == ["/api/pay"]
    assert section["toctou_window"] == ["/api/pay"]


def test_audit_race_safe_and_expected_counts() -> None:
    section, findings = audit_race(
        [
            {
                "endpoint": "/api/batch",
                "successes": 3,
                "expected_successes": 3,
                "concurrent": True,
                "idempotency_key": "k",
            },
            {
                "endpoint": "/api/window",
                "check_then_act": True,
                "window_ms": 0,
            },
            "not-a-row",
        ]
    )
    assert findings == []
    assert section["observations"] == 2
    assert section["toctou_window"] == []


def test_audit_price_negative_client_coupon_currency() -> None:
    section, findings = audit_price(
        [
            {
                "endpoint": "/cart",
                "status": 200,
                "amount": -5,
                "quantity": -1,
                "client_supplied": True,
                "total_matches": False,
                "stacked": True,
                "coupons": 2,
                "currency": "usd",
                "expected_currency": "eur",
            },
            {
                "sku": "sku-1",
                "amount_cents": 0,
                "status": 200,
            },
        ]
    )
    kinds = _kinds(findings)
    assert kinds == {
        "price_negative_or_zero",
        "price_client_supplied",
        "price_coupon_stacking",
        "price_currency_mismatch",
    }
    assert section["negative_or_zero"] == ["/cart", "sku-1"]
    assert section["currency_mismatch"] == ["/cart (EUR->USD)"]


def test_audit_price_safe_and_unknown_amount() -> None:
    section, findings = audit_price(
        [
            {
                "endpoint": "/cart",
                "status": 200,
                "amount": "not-a-number",
                "inventory": 2,
                "stacked": True,
                "coupons": 1,
                "currency": "usd",
                "expected_currency": "USD",
            },
            {
                "endpoint": "/cart",
                "status": 402,
                "client_supplied": True,
                "amount": -1,
            },
            {"endpoint": "/checkout", "accepted": True, "quantity": -2},
            "not-a-row",
        ]
    )
    assert _kinds(findings) == {"price_negative_or_zero"}
    assert section["observations"] == 3
    assert section["negative_or_zero"] == ["/checkout"]


def test_parked_helper() -> None:
    assert _parked({"parked": True})
    assert _parked({"for_sale": "yes"})
    assert _parked({"domain_status": "for-sale"})
    assert _parked({"domain_status": "auction"})
    assert _parked({"body_markers": ["Buy this domain today"]})
    assert not _parked({})


def test_audit_takeover_dangling_claimable_parked() -> None:
    section, findings = audit_takeover(
        [
            {
                "host": "shop.lab.example",
                "cname": "shop.lab.example.github.io",
                "resolves": False,
            },
            {
                "host": "old.lab.example",
                "cname": "old.lab.example.herokuapp.com",
                "resolves": "yes",
                "parked": True,
            },
            {"host": "flag.lab.example", "claimable": True},
        ]
    )
    assert _kinds(findings) == {
        "takeover_dangling_cname",
        "takeover_claimable_target",
        "takeover_parked_target",
    }
    assert section["providers"] == ["github-pages", "heroku"]
    assert section["dangling_cname"] == ["shop.lab.example"]
    assert section["claimable"] == ["flag.lab.example", "shop.lab.example"]

    _, nxdomain = audit_takeover(
        [
            {
                "cname": "x.netlify.app",
                "dns_status": "NXDOMAIN",
            }
        ]
    )
    assert _kinds(nxdomain) == {"takeover_dangling_cname", "takeover_claimable_target"}


def test_audit_takeover_safe_and_labels() -> None:
    section, findings = audit_takeover(
        [
            {
                "host": "www.lab.example",
                "cname": "www.lab.example.netlify.app",
                "resolves": True,
                "provider": "netlify",
            },
            {"cname": "thing.example", "resolves": True},
            {},
            "not-a-row",
        ]
    )
    assert findings == []
    assert section["observations"] == 3
    assert section["providers"] == ["netlify"]


def test_audit_hijack_unregistered_parked_broken_sri() -> None:
    section, findings = audit_hijack(
        [
            {
                "page": "https://lab.example/",
                "url": "https://dead.example/app.js",
                "kind": "script",
                "domain_status": "expired",
                "integrity": "sha384-abc",
            },
            {
                "page": "https://lab.example/docs",
                "url": "https://old.example/guide",
                "kind": "link",
                "expired": True,
            },
            {
                "url": "https://parked.example/x.js",
                "kind": "script",
                "body_markers": ["this domain is parked"],
                "integrity": False,
            },
            {
                "page": "https://lab.example/pricing",
                "url": "https://gone.example/pricing",
                "kind": "link",
                "reachable": False,
            },
        ]
    )
    assert _kinds(findings) == {
        "hijack_unregistered_target",
        "hijack_parked_target",
        "hijack_missing_integrity",
        "hijack_broken_link",
    }
    assert section["unregistered_target"] == ["https://dead.example/app.js"]
    assert section["parked_target"] == ["https://parked.example/x.js"]
    assert section["missing_integrity"] == ["https://parked.example/x.js"]
    assert section["broken_link"] == [
        "https://gone.example/pricing",
        "https://old.example/guide",
    ]


def test_audit_hijack_safe_and_local_script() -> None:
    section, findings = audit_hijack(
        [
            {
                "url": "https://cdn.lab.example/app.js",
                "kind": "script",
                "reachable": True,
                "integrity": "sha384-abc",
            },
            {
                "url": "/static/local.js",
                "kind": "script",
                "reachable": True,
            },
            {
                "url": "https://cdn.lab.example/x.js",
                "kind": "script",
                "reachable": None,
                "sri": "sha512-abc",
            },
            "not-a-row",
        ]
    )
    assert findings == []
    assert section["observations"] == 3


def test_audit_js_sourcemap_secrets_endpoints_debug() -> None:
    section, findings = audit_js(
        [
            {
                "url": "https://lab.example/app.js",
                "sourcemap_exposed": True,
                "secret_kinds": ["stripe_key", "mystery", "aws_secret"],
                "internal_endpoints": ["/admin", "/debug"],
                "debug": True,
            },
            {
                "bundle": "https://lab.example/other.js",
                "secrets_present": True,
            },
        ]
    )
    assert _kinds(findings) == {
        "js_sourcemap_exposed",
        "js_secret_exposed",
        "js_endpoint_leak",
        "js_debug_enabled",
    }
    assert section["secret_kinds"] == [
        "aws-secret-key",
        "other",
        "stripe-key",
    ]
    assert section["bundles_with_secrets"] == 2
    assert section["internal_endpoints"] == 2
    assert "stripe_key" not in json.dumps(section)
    evidence = next(f for f in findings if f["kind"] == "js_secret_exposed")
    assert evidence["evidence"]["count"] == 3


def test_audit_js_safe_and_defaults() -> None:
    section, findings = audit_js(
        [
            {
                "url": "https://lab.example/app.js",
                "sourcemap_public": False,
                "internal_endpoints": [],
                "debug": False,
            },
            {},
            "not-a-row",
        ]
    )
    assert findings == []
    assert section["observations"] == 2
    assert section["public_sourcemaps"] == []


def test_rows_validation() -> None:
    for function, label in (
        (audit_idor, "idor"),
        (audit_race, "race"),
        (audit_price, "price"),
        (audit_takeover, "takeover"),
        (audit_hijack, "hijack"),
        (audit_js, "js"),
    ):
        for bad in (42, "nope"):
            try:
                function(bad)
            except ValueError as exc:
                assert label in str(exc)
            else:  # pragma: no cover - defensive
                raise AssertionError("expected ValueError")
        try:
            function([{}] * 201)
        except ValueError as exc:
            assert "at most 200" in str(exc)
        else:  # pragma: no cover - defensive
            raise AssertionError("expected ValueError")


def test_analyze_requires_a_section_and_scores_risk() -> None:
    try:
        analyze()
    except ValueError as exc:
        assert "at least one" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")

    result = analyze(
        idor=[
            {
                "endpoint": "/api/orders",
                "object_id": "1",
                "status": 200,
                "cross_tenant": True,
            }
        ],
        js=[{"url": "https://lab.example/app.js", "secret_kinds": ["jwt"]}],
        url="https://lab.example/",
    )
    assert result["read_only"] is True
    assert result["sandbox"] is False
    assert result["summary"]["findings"] == len(result["findings"])
    assert result["summary"]["risk"] in ("medium", "high", "critical")
    assert result["risk_score"] == result["summary"]["risk_score"]
    assert result["checklist"] == logic_checklist()
    assert result["js"]["secret_kinds"] == ["jwt"]
    assert _risk([]) == (0, "low")
    assert _risk([{"severity": "HIGH"}, {"severity": "MEDIUM"}]) == (22, "medium")
    assert _risk([{"severity": "UNKNOWN"}]) == (0, "low")


def test_to_ledger_dedups_and_defaults() -> None:
    result = analyze(
        js=[
            {
                "url": "https://lab.example/app.js",
                "secret_kinds": ["stripe_key", "SECRETVALUE"],
            }
        ]
    )
    rows = to_ledger("10.10.10.5", result)
    assert rows
    assert all(row["host"] == "10.10.10.5" for row in rows)
    assert all(row["module"] == "web-logic-audit" for row in rows)
    assert "SECRETVALUE" not in json.dumps(rows)

    rows = to_ledger(
        "10.0.0.1",
        {
            "findings": [
                {"kind": "idor_cross_tenant", "severity": "NOT-A-SEVERITY"},
                {"kind": "idor_cross_tenant", "severity": "NOT-A-SEVERITY"},
            ]
        },
    )
    assert len(rows) == 1
    assert rows[0]["severity"] == "MEDIUM"
    assert rows[0]["cwe"] == "CWE-639"

    bare = to_ledger("", {"findings": [{"severity": "HIGH"}]})
    assert bare[0]["host"] == "127.0.0.1"
    assert bare[0]["name"] == "web-logic-audit: web-logic-audit"


def test_sandbox_result_is_canned_and_offline() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["read_only"] is True
    assert result["summary"]["findings"] >= 8
    kinds = _kinds(result["findings"])
    assert {
        "idor_cross_tenant",
        "idor_unauthenticated",
        "race_duplicate_success",
        "price_client_supplied",
        "takeover_dangling_cname",
        "hijack_unregistered_target",
        "js_sourcemap_exposed",
        "js_secret_exposed",
    } <= kinds
    assert set(result["js"]["secret_kinds"]) == {"aws-secret-key", "stripe-key"}


def _client(tmp_path: Any, monkeypatch: Any, sandbox: bool) -> Any:
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1" if sandbox else "0")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_router_sandbox_validation_and_ledger(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    assert client.post("/api/source/web-logic-audit", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/web-logic-audit",
            json={"idor": [{}], "engagement_id": "nope"},
        ).status_code
        == 404
    )
    response = client.post("/api/source/web-logic-audit", json={"idor": [{}]})
    assert response.status_code == 200
    assert response.json()["sandbox"] is True
    assert response.json()["summary"]["findings"] >= 8
    assert len(response.json()["checklist"]) >= 6

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/web-logic-audit",
        json={
            "idor": [{}],
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] >= 8
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("web-logic-audit:") for row in vulns["vulns"])


def test_router_real_analysis_scope_and_bad_input(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    payload = {
        "url": "https://lab.example/",
        "idor": [
            {
                "endpoint": "/api/orders",
                "object_id": "1042",
                "status": 200,
                "cross_tenant": True,
            }
        ],
        "js": [
            {
                "url": "https://lab.example/app.js",
                "secret_kinds": ["stripe_key"],
                "secret_values": ["SECRETVALUE"],
            }
        ],
    }
    response = client.post("/api/source/web-logic-audit", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["read_only"] is True
    assert body["summary"]["findings"] >= 2
    assert "SECRETVALUE" not in response.text

    assert (
        client.post("/api/source/web-logic-audit", json={"idor": 42}).status_code == 422
    )
    assert (
        client.post(
            "/api/source/web-logic-audit",
            json={"idor": [{}], "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post(
        "/api/engagement", json={"name": "logic-lab", "scope": ["10.10.10.0/24"]}
    ).json()
    response = client.post(
        "/api/source/web-logic-audit",
        json={**payload, "host": "10.10.10.5", "engagement_id": engagement["id"]},
    )
    assert response.status_code == 200
    assert response.json()["ingested"] > 0
    assert response.json()["skipped_out_of_scope"] == []

    second = client.post(
        "/api/engagement", json={"name": "logic-lab-2", "scope": ["10.10.10.0/24"]}
    ).json()
    out_of_scope = client.post(
        "/api/source/web-logic-audit",
        json={**payload, "host": "203.0.113.9", "engagement_id": second["id"]},
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]
