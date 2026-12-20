"""Backlog #51: offline S3 bucket policy linter (public policy + ACL eval)."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.s3_policy_lint import (
    MAX_BUCKETS,
    analyze,
    normalize_buckets,
    sandbox_result,
    to_ledger,
)


def _policy(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _allow(principal: Any, action: Any, **extra: Any) -> dict[str, Any]:
    statement = {
        "Effect": "Allow",
        "Principal": principal,
        "Action": action,
        "Resource": "arn:aws:s3:::example/*",
    }
    statement.update(extra)
    return statement


def test_public_read_policy_is_high_and_scores() -> None:
    result = analyze(
        [{"name": "assets", "policy": _policy(_allow("*", "s3:GetObject"))}]
    )
    assert result["bucket_count"] == 1
    assert result["public_count"] == 1
    assert result["public_policy_count"] == 1
    assert result["public_acl_count"] == 0
    assert result["findings_count"] == 1
    finding = result["findings"][0]
    assert finding["kind"] == "public_policy"
    assert finding["severity"] == "HIGH"
    assert finding["action_class"] == "read"
    assert finding["statements"] == 1
    assert finding["cwe"] == "CWE-732"
    assert result["buckets"][0]["public"] is True
    assert result["by_severity"] == {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 0,
        "LOW": 0,
    }
    assert result["score"] == 85
    assert result["read_only"] is True
    assert result["sandbox"] is False
    assert "offline policy lint" in result["limitations"].lower()


def test_anonymous_write_and_wildcard_actions_are_critical() -> None:
    for action in ("s3:PutObject", "s3:DeleteObject", "s3:*", "*"):
        result = analyze([{"name": "drop", "policy": _policy(_allow("*", action))}])
        finding = result["findings"][0]
        assert finding["severity"] == "CRITICAL", action
        assert finding["action_class"] == "write"
        assert result["score"] == 70

    mixed = analyze(
        [
            {
                "name": "mixed",
                "policy": _policy(_allow("*", ["s3:GetObject", "s3:PutObject"])),
            }
        ]
    )
    assert mixed["findings"][0]["action_class"] == "write"


def test_any_aws_account_principal_is_one_notch_lower() -> None:
    read = analyze(
        [{"name": "shared", "policy": _policy(_allow({"AWS": "*"}, "s3:GetObject"))}]
    )
    assert read["findings"][0]["kind"] == "cross_account_policy"
    assert read["findings"][0]["severity"] == "MEDIUM"
    assert read["cross_account_count"] == 1
    assert read["public_policy_count"] == 0

    write = analyze(
        [
            {
                "name": "shared",
                "policy": _policy(_allow({"AWS": ["*"]}, "s3:PutObject")),
            }
        ]
    )
    assert write["findings"][0]["severity"] == "HIGH"
    assert write["findings"][0]["action_class"] == "write"

    named = analyze(
        [
            {
                "name": "named",
                "policy": _policy(
                    _allow({"AWS": "arn:aws:iam::123456789012:root"}, "s3:*")
                ),
            }
        ]
    )
    assert named["findings"] == []
    assert named["public_count"] == 0


def test_conditions_that_actually_restrict_mitigate() -> None:
    restricted = [
        {"StringEquals": {"aws:SourceVpce": "vpce-123"}},
        {"StringEquals": {"aws:SourceVpc": "vpc-123"}},
        {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}},
        {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::123:role/*"}},
        {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
        {"IpAddress": {"aws:SourceIp": ["192.0.2.0/24", "10.0.0.0/8"]}},
    ]
    for condition in restricted:
        result = analyze(
            [
                {
                    "name": "internal",
                    "policy": _policy(_allow("*", "s3:GetObject", Condition=condition)),
                }
            ]
        )
        assert result["findings"] == [], condition
        assert result["public_count"] == 0

    weak = [
        {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}},
        {"IpAddress": {"aws:SourceIp": ["0.0.0.0/0", "10.0.0.0/8"]}},
        {"Bool": {"aws:SecureTransport": "true"}},
        {"IpAddress": {"aws:SourceIp": "not-a-cidr"}},
        {"StringNotEquals": {"aws:SourceVpce": "vpce-123"}},
    ]
    for condition in weak:
        result = analyze(
            [
                {
                    "name": "still-public",
                    "policy": _policy(_allow("*", "s3:GetObject", Condition=condition)),
                }
            ]
        )
        assert result["public_count"] == 1, condition


def test_deny_statements_and_not_principal() -> None:
    denied = analyze(
        [
            {
                "name": "denied",
                "policy": _policy(
                    {
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "s3:*",
                        "Resource": "arn:aws:s3:::denied/*",
                    }
                ),
            }
        ]
    )
    assert denied["findings"] == []

    no_principal = analyze(
        [
            {
                "name": "odd",
                "policy": _policy(
                    {
                        "Effect": "Allow",
                        "NotPrincipal": {"AWS": "arn:aws:iam::123:root"},
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::odd/*",
                    }
                ),
            }
        ]
    )
    assert no_principal["findings"][0]["kind"] == "not_principal_allow"
    assert no_principal["findings"][0]["severity"] == "MEDIUM"
    assert no_principal["public_count"] == 1


def test_public_and_authenticated_acl_grants() -> None:
    result = analyze(
        [
            {
                "name": "acl-bucket",
                "acl": [
                    {"grantee": "AllUsers", "permission": "READ"},
                    {
                        "grantee": {
                            "Type": "Group",
                            "URI": "http://acs.amazonaws.com/groups/global/AllUsers",
                        },
                        "permission": "WRITE",
                    },
                    {
                        "grantee": "AuthenticatedUsers",
                        "permission": "READ",
                    },
                    {"grantee": "specific-user", "permission": "FULL_CONTROL"},
                ],
            }
        ]
    )
    assert result["public_acl_count"] == 1
    assert result["public_count"] == 1
    kinds = [
        (f["kind"], f["severity"], f.get("permission")) for f in result["findings"]
    ]
    assert ("public_acl", "CRITICAL", "WRITE") in kinds
    assert ("public_acl", "HIGH", "READ") in kinds
    assert ("authenticated_users_acl", "MEDIUM", "READ") in kinds
    assert len(result["findings"]) == 3
    assert result["score"] == 100 - 30 - 15 - 8

    everyone = analyze(
        [
            {
                "name": "x",
                "acl": {"grants": [{"group": "Everyone", "permission": "WRITE_ACP"}]},
            }
        ]
    )
    assert everyone["findings"][0]["severity"] == "CRITICAL"


def test_public_access_block_neutralizes_exposure() -> None:
    blocked = analyze(
        [
            {
                "name": "guarded",
                "policy": _policy(_allow("*", "s3:GetObject")),
                "acl": [{"grantee": "AllUsers", "permission": "READ"}],
                "public_access_block": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            }
        ]
    )
    assert blocked["public_count"] == 0
    assert blocked["blocked_count"] == 1
    assert blocked["buckets"][0]["blocked"] is True
    kinds = sorted(f["kind"] for f in blocked["findings"])
    assert kinds == ["blocked_public_acl", "blocked_public_policy"]
    assert {f["severity"] for f in blocked["findings"]} == {"LOW"}
    assert blocked["score"] == 100

    policy_only = analyze(
        [
            {
                "name": "half",
                "policy": _policy(_allow("*", "s3:GetObject")),
                "public_access_block": {"BlockPublicPolicy": True},
            }
        ]
    )
    assert policy_only["public_count"] == 0
    assert policy_only["blocked_count"] == 1

    acl_still_public = analyze(
        [
            {
                "name": "half",
                "acl": [{"grantee": "AllUsers", "permission": "READ"}],
                "public_access_block": {"BlockPublicPolicy": True},
            }
        ]
    )
    assert acl_still_public["public_count"] == 1
    assert acl_still_public["findings"][0]["kind"] == "public_acl"


def test_policy_json_strings_and_case_insensitive_keys() -> None:
    policy = json.dumps(
        _policy(
            {
                "effect": "allow",
                "principal": "*",
                "action": "s3:GetObject",
                "resource": "arn:aws:s3:::example/*",
            }
        )
    )
    result = analyze([{"name": "stringy", "policy": policy}])
    assert result["findings"][0]["kind"] == "public_policy"

    pab = json.dumps({"blockPublicPolicy": "true", "restrictPublicBuckets": True})
    blocked = analyze(
        [{"name": "stringy", "policy": policy, "public_access_block": pab}]
    )
    assert blocked["blocked_count"] == 1


def test_findings_sort_by_severity_then_bucket() -> None:
    result = analyze(
        [
            {
                "name": "aaa",
                "acl": [{"grantee": "AuthenticatedUsers", "permission": "READ"}],
            },
            {"name": "zzz", "policy": _policy(_allow("*", "s3:DeleteObject"))},
            {"name": "mmm", "policy": _policy(_allow("*", "s3:GetObject"))},
        ]
    )
    severities = [finding["severity"] for finding in result["findings"]]
    assert severities == sorted(
        severities, key=lambda name: ["CRITICAL", "HIGH", "MEDIUM", "LOW"].index(name)
    )
    assert result["findings"][0]["bucket"] == "zzz"
    highs = [f["bucket"] for f in result["findings"] if f["severity"] == "HIGH"]
    assert highs == ["mmm"]


def test_normalize_dedupes_and_validates() -> None:
    buckets = normalize_buckets(
        [
            {"name": "one", "policy": _policy(_allow("*", "s3:GetObject"))},
            {"name": "one", "policy": _policy(_allow("*", "s3:PutObject"))},
        ]
    )
    assert len(buckets) == 1
    assert buckets[0]["block_public_policy"] is False

    with pytest.raises(ValueError, match="buckets must be a list"):
        normalize_buckets("nope")
    with pytest.raises(ValueError, match=f"at most {MAX_BUCKETS} buckets"):
        normalize_buckets([{"name": "x"}] * (MAX_BUCKETS + 1))
    with pytest.raises(ValueError, match="each bucket must be an object"):
        normalize_buckets(["nope"])
    with pytest.raises(ValueError, match="name"):
        normalize_buckets([{"name": ""}])
    with pytest.raises(ValueError, match="name must be a string"):
        normalize_buckets([{"name": 42}])
    with pytest.raises(ValueError, match="name too long"):
        normalize_buckets([{"name": "x" * 256}])
    with pytest.raises(ValueError, match="policy is not valid JSON"):
        normalize_buckets([{"name": "x", "policy": "{bad"}])
    with pytest.raises(ValueError, match="policy must be a JSON object"):
        normalize_buckets([{"name": "x", "policy": "[]"}])
    with pytest.raises(ValueError, match=r"policy\.Statement required"):
        normalize_buckets([{"name": "x", "policy": {"Version": "2012-10-17"}}])
    with pytest.raises(ValueError, match="Statement must be an object or list"):
        normalize_buckets([{"name": "x", "policy": {"Statement": "nope"}}])
    with pytest.raises(ValueError, match="each policy statement must be an object"):
        normalize_buckets([{"name": "x", "policy": {"Statement": ["nope"]}}])
    with pytest.raises(ValueError, match="acl must be a list of grants"):
        normalize_buckets([{"name": "x", "acl": "nope"}])
    with pytest.raises(ValueError, match="each ACL grant must be an object"):
        normalize_buckets([{"name": "x", "acl": ["nope"]}])
    with pytest.raises(ValueError, match="unknown ACL permission"):
        normalize_buckets(
            [{"name": "x", "acl": [{"grantee": "AllUsers", "permission": "OWNER"}]}]
        )
    with pytest.raises(ValueError, match="public_access_block is not valid JSON"):
        normalize_buckets([{"name": "x", "public_access_block": "{bad"}])
    with pytest.raises(ValueError, match="public_access_block must be an object"):
        normalize_buckets([{"name": "x", "public_access_block": []}])
    with pytest.raises(ValueError, match="policy too large"):
        normalize_buckets([{"name": "x", "policy": "x" * 130_000}])


def test_analyze_validation_and_score_floor() -> None:
    with pytest.raises(ValueError, match="buckets required"):
        analyze([])
    assert analyze([{"name": "x", "policy": {"Statement": []}}])["bucket_count"] == 1

    buckets = [
        {"name": f"b{i}", "policy": _policy(_allow("*", "s3:*"))} for i in range(5)
    ]
    result = analyze(buckets)
    assert result["score"] == 0
    assert len(result["recommendations"]) >= 4


def test_to_ledger_maps_dedupes_and_falls_back() -> None:
    result = analyze(
        [{"name": "assets", "policy": _policy(_allow("*", "s3:GetObject"))}]
    )
    rows = to_ledger("10.0.0.5", result)
    assert len(rows) == 1
    assert rows[0]["host"] == "10.0.0.5"
    assert rows[0]["module"] == "s3-policy"
    assert rows[0]["severity"] == "HIGH"
    assert rows[0]["cwe"] == "CWE-732"
    assert rows[0]["reference"] == "assets"
    assert rows[0]["name"] == "S3 public_policy on assets"
    assert "arn:aws:s3" not in json.dumps(rows)

    duplicate = {"findings": result["findings"] + result["findings"]}
    assert len(to_ledger("10.0.0.5", duplicate)) == 1
    fallback = to_ledger("host", {"findings": [{"severity": "odd"}]})
    assert fallback[0]["severity"] == "LOW"
    assert fallback[0]["cwe"] == "CWE-732"


def test_sandbox_result_is_canned_and_deterministic() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["bucket_count"] == 4
    assert result["public_count"] == 3
    assert result["blocked_count"] == 0
    assert result["findings_count"] == 3
    assert result["by_severity"] == {
        "CRITICAL": 1,
        "HIGH": 2,
        "MEDIUM": 0,
        "LOW": 0,
    }
    assert result["score"] == 40
    assert len(to_ledger("10.10.10.5", result)) == 3
    json.dumps(result)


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


PUBLIC_BUCKET = {
    "name": "assets",
    "policy": _policy(_allow("*", "s3:GetObject")),
}


def test_router_sandbox_validation_and_ledger(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    assert client.post("/api/source/s3-policy-lint", json={}).status_code == 400

    response = client.post(
        "/api/source/s3-policy-lint", json={"buckets": [PUBLIC_BUCKET]}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["findings_count"] == 3

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/s3-policy-lint",
        json={
            "buckets": [PUBLIC_BUCKET],
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 3
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("S3 public_policy") for row in vulns["vulns"])
    assert (
        client.post(
            "/api/source/s3-policy-lint",
            json={"buckets": [PUBLIC_BUCKET], "engagement_id": "nope"},
        ).status_code
        == 404
    )


def test_router_real_analysis_validation_and_scope(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post(
        "/api/source/s3-policy-lint", json={"buckets": [PUBLIC_BUCKET]}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["bucket_count"] == 1
    assert body["findings_count"] == 1
    assert body["findings"][0]["kind"] == "public_policy"
    assert "arn:aws:s3" not in response.text

    assert (
        client.post(
            "/api/source/s3-policy-lint",
            json={"buckets": [{"name": "x", "policy": "{bad"}]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/s3-policy-lint",
            json={"buckets": "nope"},
        ).status_code
        == 400
    )

    engagement = client.post(
        "/api/engagement", json={"name": "scope", "scope": ["10.0.0.0/24"]}
    ).json()
    response = client.post(
        "/api/source/s3-policy-lint",
        json={
            "buckets": [PUBLIC_BUCKET],
            "host": "10.0.0.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 1

    response = client.post(
        "/api/source/s3-policy-lint",
        json={
            "buckets": [PUBLIC_BUCKET],
            "host": "192.0.2.9",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 0
    assert response.json()["skipped_out_of_scope"] == ["192.0.2.9"]
