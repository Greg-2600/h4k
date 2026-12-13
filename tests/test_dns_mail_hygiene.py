"""Next up: offline DNS mail-record hygiene (SPF/DKIM/DMARC/CAA)."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.dns_mail_hygiene import (
    MAX_DOMAINS,
    MAX_RECORDS,
    analyze,
    normalize_domains,
    sandbox_result,
    to_ledger,
)

# A base64 SPKI-shaped value long enough to decode to > 1024 bits.
STRONG_KEY = "A" * 392
# 128 base64 chars -> 96 bytes -> 768 bits, below the 1024-bit floor.
WEAK_KEY = "A" * 128


def _domain(**overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "domain": "example.test",
        "txt": ["v=spf1 include:_spf.example.test -all"],
        "dmarc": ["v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@example.test"],
        "dkim": [{"selector": "mail", "record": f"v=DKIM1; k=rsa; p={STRONG_KEY}"}],
        "caa": ['0 issue "letsencrypt.org"'],
    }
    row.update(overrides)
    return row


def _checks(result: dict[str, Any]) -> list[str]:
    return [finding["check"] for finding in result["findings"]]


def test_clean_domain_has_no_findings_and_scores_100() -> None:
    result = analyze([_domain()])
    assert result["domain_count"] == 1
    assert result["finding_count"] == 0
    assert result["findings"] == []
    assert result["score"] == 100
    assert result["by_severity"] == {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }
    summary = result["domains"][0]
    assert summary["domain"] == "example.test"
    assert summary["spf_records"] == 1
    assert summary["spf_all"] == "-all"
    assert summary["dmarc_policy"] == "reject"
    assert summary["dkim_selectors"] == ["mail"]
    assert summary["caa_records"] == 1
    assert summary["max_severity"] is None
    assert result["read_only"] is True
    assert result["sandbox"] is False


def test_missing_everything_is_graded() -> None:
    result = analyze([{"domain": "bare.test"}])
    checks = _checks(result)
    assert checks == ["dmarc_missing", "spf_missing", "dkim_missing", "caa_missing"]
    by_severity = result["by_severity"]
    assert by_severity == {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 1, "LOW": 1}
    assert result["score"] == 100 - 15 - 15 - 8 - 3


def test_spf_permissive_and_weak_variants() -> None:
    assert "spf_allow_all" in _checks(analyze([_domain(txt=["v=spf1 +all"])]))
    assert "spf_allow_all" in _checks(analyze([_domain(txt=["v=spf1 all"])]))
    assert "spf_neutral_all" in _checks(analyze([_domain(txt=["v=spf1 ?all"])]))
    assert "spf_softfail" in _checks(analyze([_domain(txt=["v=spf1 ~all"])]))
    assert "spf_no_all" in _checks(
        analyze([_domain(txt=["v=spf1 include:_spf.example.test"])])
    )
    assert "spf_multiple" in _checks(
        analyze([_domain(txt=["v=spf1 -all", "v=spf1 ~all"])])
    )
    assert "spf_redirect_ignored" in _checks(
        analyze([_domain(txt=["v=spf1 redirect=_spf.example.test -all"])])
    )
    assert "spf_ptr_deprecated" in _checks(analyze([_domain(txt=["v=spf1 ptr -all"])]))


def test_spf_lookup_limit() -> None:
    eleven = " ".join(f"include:{i}.example.test" for i in range(11))
    assert "spf_lookup_limit" in _checks(
        analyze([_domain(txt=[f"v=spf1 {eleven} -all"])])
    )
    # Exactly ten DNS-querying mechanisms is still within RFC 7208's limit.
    ten = " ".join(f"include:{i}.example.test" for i in range(10))
    assert "spf_lookup_limit" not in _checks(
        analyze([_domain(txt=[f"v=spf1 {ten} -all"])])
    )


def test_spf_allow_all_is_critical_and_scores() -> None:
    result = analyze([_domain(txt=["v=spf1 +all"])])
    finding = result["findings"][0]
    assert finding["severity"] == "CRITICAL"
    assert finding["category"] == "spf"
    assert finding["cwe"] == "CWE-290"
    assert finding["domain"] == "example.test"
    assert result["score"] == 70


def test_dmarc_variants() -> None:
    none = analyze([_domain(dmarc=["v=DMARC1; p=none; rua=mailto:r@example.test"])])
    assert "dmarc_policy_none" in _checks(none)
    quarantine = analyze(
        [_domain(dmarc=["v=DMARC1; p=quarantine; rua=mailto:r@example.test"])]
    )
    assert "dmarc_policy_quarantine" in _checks(quarantine)
    no_policy = analyze([_domain(dmarc=["v=DMARC1; rua=mailto:r@example.test"])])
    assert "dmarc_policy_missing" in _checks(no_policy)
    assert "dmarc_version_not_first" in _checks(
        analyze([_domain(dmarc=["p=reject; v=DMARC1; rua=mailto:r@example.test"])])
    )
    assert "dmarc_multiple" in _checks(
        analyze(
            [
                _domain(
                    dmarc=[
                        "v=DMARC1; p=reject",
                        "v=DMARC1; p=none",
                    ]
                )
            ]
        )
    )
    weaker = analyze(
        [_domain(dmarc=["v=DMARC1; p=reject; sp=none; rua=mailto:r@example.test"])]
    )
    assert "dmarc_subdomain_weaker" in _checks(weaker)
    partial = analyze(
        [_domain(dmarc=["v=DMARC1; p=reject; pct=50; rua=mailto:r@example.test"])]
    )
    assert "dmarc_partial_pct" in _checks(partial)
    invalid_pct = analyze(
        [_domain(dmarc=["v=DMARC1; p=reject; pct=half; rua=mailto:r@example.test"])]
    )
    assert "dmarc_pct_invalid" in _checks(invalid_pct)
    no_rua = analyze([_domain(dmarc=["v=DMARC1; p=reject"])])
    assert "dmarc_no_reporting" in _checks(no_rua)


def test_dkim_variants() -> None:
    assert "dkim_missing" in _checks(analyze([_domain(dkim=[])]))
    assert "dkim_revoked_key" in _checks(
        analyze([_domain(dkim=[{"selector": "old", "record": "v=DKIM1; k=rsa; p="}])])
    )
    assert "dkim_weak_key" in _checks(
        analyze(
            [
                _domain(
                    dkim=[
                        {"selector": "mail", "record": f"v=DKIM1; k=rsa; p={WEAK_KEY}"}
                    ]
                )
            ]
        )
    )
    assert "dkim_invalid_key" in _checks(
        analyze(
            [_domain(dkim=[{"selector": "mail", "record": "v=DKIM1; k=rsa; p=!!!!"}])]
        )
    )
    assert "dkim_version_missing" in _checks(
        analyze(
            [_domain(dkim=[{"selector": "mail", "record": f"k=rsa; p={STRONG_KEY}"}])]
        )
    )
    assert "dkim_testing_mode" in _checks(
        analyze(
            [
                _domain(
                    dkim=[
                        {
                            "selector": "mail",
                            "record": f"v=DKIM1; k=rsa; t=y; p={STRONG_KEY}",
                        }
                    ]
                )
            ]
        )
    )
    ed25519 = analyze(
        [
            _domain(
                dkim=[{"selector": "ed", "record": "v=DKIM1; k=ed25519; p=" + "A" * 44}]
            )
        ]
    )
    assert "dkim_weak_key" not in _checks(ed25519)


def test_caa_variants() -> None:
    assert "caa_missing" in _checks(analyze([_domain(caa=[])]))
    assert "caa_no_issue" in _checks(
        analyze([_domain(caa=['0 iodef "mailto:security@example.test"'])])
    )
    assert "caa_empty_issue" in _checks(analyze([_domain(caa=['0 issue ""'])]))
    forbid_all = analyze([_domain(caa=['0 issue ";"'])])
    assert "caa_empty_issue" not in _checks(forbid_all)
    assert "caa_no_issue" not in _checks(forbid_all)


def test_record_values_are_never_echoed() -> None:
    secret_includes = "v=spf1 include:internal-secret.example.test -all"
    secret_report = "v=DMARC1; p=reject; rua=mailto:soc-secret@example.test"
    secret_ca = '0 issue "private-ca.internal.test"'
    result = analyze(
        [
            _domain(
                txt=[secret_includes],
                dmarc=[secret_report],
                caa=[secret_ca],
                dkim=[
                    {
                        "selector": "m",
                        "record": "v=DKIM1; k=rsa; p=" + "Q" * 392,
                    }
                ],
            )
        ]
    )
    blob = json.dumps(result)
    for secret in (
        "internal-secret",
        "soc-secret",
        "private-ca",
        "Q" * 20,
    ):
        assert secret not in blob


def test_findings_are_severity_sorted_then_stable() -> None:
    result = analyze(
        [
            _domain(domain="b.test", txt=["v=spf1 ~all"]),
            _domain(domain="a.test", txt=["v=spf1 +all"], dmarc=[]),
        ]
    )
    severities = [finding["severity"] for finding in result["findings"]]
    assert severities == sorted(
        severities, key=["CRITICAL", "HIGH", "MEDIUM", "LOW"].index
    )
    assert result["findings"][0]["domain"] == "a.test"
    assert result["score"] == 52
    assert len(result["recommendations"]) == 4


def test_normalize_domains_accepts_strings_and_dict_dkim() -> None:
    rows = normalize_domains(
        [
            {
                "domain": "Example.Test.",
                "txt": "v=spf1 -all\nv=spf1 ~all",
                "dmarc": "v=DMARC1; p=reject",
                "dkim": {"mail": f"v=DKIM1; k=rsa; p={STRONG_KEY}"},
                "caa": ['0 issue "letsencrypt.org"'],
            }
        ]
    )
    assert rows[0]["domain"] == "example.test"
    assert rows[0]["txt"] == ["v=spf1 -all", "v=spf1 ~all"]
    assert rows[0]["dmarc"] == ["v=DMARC1; p=reject"]
    assert rows[0]["dkim"] == [
        {"selector": "mail", "record": f"v=DKIM1; k=rsa; p={STRONG_KEY}"}
    ]


def test_normalize_domains_dedupes_and_ignores_blank_records() -> None:
    rows = normalize_domains(
        [
            {"domain": "example.test", "txt": ["", "  ", "v=spf1 -all"]},
            {"domain": "EXAMPLE.test", "txt": ["v=spf1 +all"]},
        ]
    )
    assert len(rows) == 1
    assert rows[0]["txt"] == ["v=spf1 -all"]


@pytest.mark.parametrize(
    "domains",
    [
        None,
        "nope",
        [],
        [{"domain": ""}],
        [{"domain": "bad domain"}],
        [{"domain": "example.test", "txt": [1]}],
        [{"domain": "example.test", "dmarc": {"a": "b"}}],
        [
            {
                "domain": "example.test",
                "dkim": [{"selector": "bad selector!", "record": ""}],
            }
        ],
        "domain",
    ],
)
def test_normalize_domains_rejects_bad_input(domains: Any) -> None:
    with pytest.raises(ValueError):
        normalize_domains(domains)


def test_normalize_domains_caps() -> None:
    with pytest.raises(ValueError):
        normalize_domains([{"domain": f"d{i}.test"} for i in range(MAX_DOMAINS + 1)])
    with pytest.raises(ValueError):
        normalize_domains(
            [{"domain": "example.test", "txt": ["v=spf1 -all"] * (MAX_RECORDS + 1)}]
        )
    with pytest.raises(ValueError):
        normalize_domains([{"domain": "example.test", "txt": ["x" * 5000]}])


def test_to_ledger_maps_dedupes_and_falls_back() -> None:
    result = analyze([{"domain": "bare.test"}])
    rows = to_ledger("10.0.0.5", result)
    assert len(rows) == 4
    assert rows[0]["host"] == "10.0.0.5"
    assert rows[0]["module"] == "dns-mail"
    assert rows[0]["reference"] == "bare.test"
    assert rows[0]["name"] == "DNS dmarc_missing on bare.test"
    assert rows[0]["severity"] == "HIGH"
    assert rows[0]["cwe"] == "CWE-290"

    duplicate = {"findings": result["findings"] + result["findings"]}
    assert len(to_ledger("10.0.0.5", duplicate)) == 4
    fallback = to_ledger("host", {"findings": [{"severity": "odd"}]})
    assert fallback[0]["severity"] == "LOW"
    assert fallback[0]["cwe"] == "CWE-290"


def test_sandbox_result_is_canned_and_deterministic() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["domain_count"] == 2
    assert result["finding_count"] == 4
    assert result["by_severity"] == {
        "CRITICAL": 1,
        "HIGH": 2,
        "MEDIUM": 0,
        "LOW": 1,
    }
    assert result["score"] == 37
    assert [finding["check"] for finding in result["findings"]] == [
        "spf_allow_all",
        "dkim_revoked_key",
        "dmarc_missing",
        "caa_missing",
    ]
    assert len(to_ledger("10.10.10.5", result)) == 4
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


def test_router_sandbox_validation_and_ledger(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    assert client.post("/api/source/dns-mail-hygiene", json={}).status_code == 400
    assert (
        client.post("/api/source/dns-mail-hygiene", json={"domains": []}).status_code
        == 400
    )

    response = client.post(
        "/api/source/dns-mail-hygiene", json={"domains": [_domain()]}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["finding_count"] == 4
    assert body["domain_count"] == 2
    assert "A" * 20 not in response.text

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/dns-mail-hygiene",
        json={
            "domains": [_domain()],
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 4
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("DNS spf_allow_all") for row in vulns["vulns"])
    assert (
        client.post(
            "/api/source/dns-mail-hygiene",
            json={"domains": [_domain()], "engagement_id": "nope"},
        ).status_code
        == 404
    )


def test_router_real_analysis_validation_and_scope(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post(
        "/api/source/dns-mail-hygiene", json={"domains": [_domain()]}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["domain_count"] == 1
    assert body["finding_count"] == 0
    assert STRONG_KEY not in response.text

    assert (
        client.post(
            "/api/source/dns-mail-hygiene",
            json={"domains": [{"domain": "bad domain"}]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/dns-mail-hygiene",
            json={"domains": "nope"},
        ).status_code
        == 400
    )

    engagement = client.post(
        "/api/engagement", json={"name": "scope", "scope": ["10.0.0.0/24"]}
    ).json()
    response = client.post(
        "/api/source/dns-mail-hygiene",
        json={
            "domains": [{"domain": "bare.test"}],
            "host": "10.0.0.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 4

    response = client.post(
        "/api/source/dns-mail-hygiene",
        json={
            "domains": [{"domain": "bare.test"}],
            "host": "192.0.2.9",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 0
    assert response.json()["skipped_out_of_scope"] == ["192.0.2.9"]
