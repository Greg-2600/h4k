"""Backlog #49: offline IaC/Terraform misconfiguration scan."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

from services.iac_scan import (
    _file_kind,
    _literal,
    _scalar,
    _secret_key,
    analyze,
    normalize_files,
    parse_bundle,
    sandbox_result,
    to_ledger,
)


def _kinds(findings: list[dict[str, Any]]) -> set[str]:
    return {finding["kind"] for finding in findings}


def _kinds_at(findings: list[dict[str, Any]], line: int) -> set[str]:
    return {
        finding["kind"]
        for finding in findings
        for target in finding["targets"]
        if target.endswith(f":{line}")
    }


def test_parse_bundle_and_normalize_files() -> None:
    bundle = '=== main.tf ===\nresource "x" "y" {}\n=== vars.tf ===\nfoo = 1\n'
    assert parse_bundle(bundle) == [
        {"path": "main.tf", "content": 'resource "x" "y" {}'},
        {"path": "vars.tf", "content": "foo = 1"},
    ]
    assert parse_bundle('acl = "public-read"')[0]["path"] == "main.tf"
    assert parse_bundle("") == []

    files, issues = normalize_files(
        files=[
            {"path": "main.tf", "content": 'acl = "private"'},
            {"name": "vars.tf", "text": b'region = "us-east-1"'},
            {"path": "", "content": "a = 1"},
            {},
            "not-an-object",
            {"path": "binary.tf", "content": 42},
        ],
        bundle="=== extra.tf ===\nx = 1\n",
    )
    assert set(issues) == {
        "file-3: dropped empty file",
        "files[4]: dropped non-object entry",
        "files[5]: dropped non-text content",
    }
    assert [entry["path"] for entry in files] == [
        "extra.tf",
        "main.tf",
        "vars.tf",
        "file-2",
    ]
    assert files[2]["content"] == 'region = "us-east-1"'
    assert (
        normalize_files(files=[{"name": "a.tf", "text": b"x"}])[0][0]["content"] == "x"
    )


def test_normalize_limits_and_empty() -> None:
    files, issues = normalize_files(
        files=[
            {"path": "empty.tf", "content": "  \n"},
            {"path": "long.tf", "content": "a" * 200_001},
        ]
    )
    assert issues == [
        "empty.tf: dropped empty file",
        "long.tf: truncated at 200000 characters",
    ]
    assert len(files) == 1
    assert len(files[0]["content"]) == 200_000

    try:
        normalize_files(files=[{}])
    except ValueError as exc:
        assert "non-empty" in str(exc)
    else:  # pragma: no cover - guard
        raise AssertionError("empty input must raise")

    try:
        normalize_files(files="nope")
    except ValueError as exc:
        assert "list" in str(exc)
    else:  # pragma: no cover - guard
        raise AssertionError("non-list input must raise")

    too_many = [{"path": f"f{i}.tf", "content": "x"} for i in range(101)]
    try:
        normalize_files(files=too_many)
    except ValueError as exc:
        assert "at most" in str(exc)
    else:  # pragma: no cover - guard
        raise AssertionError("too many files must raise")


def test_scalar_literal_and_secret_key_helpers() -> None:
    assert _scalar('"public-read",  # comment') == "public-read"
    assert _scalar("false") == "false"
    assert _file_kind("main.tf") == "terraform"
    assert _file_kind("vars.tfvars") == "terraform"
    assert _file_kind("main.tf.json") == "terraform-json"
    assert _file_kind("policy.json") == "json"
    assert _file_kind("README.md") == "other"

    assert _literal('"hunter2"') is True
    assert _literal("var.db_password") is False
    assert _literal("local.secret") is False
    assert _literal("data.aws_secretsmanager_secret.x") is False
    assert _literal("${var.password}") is False
    assert _literal("null") is False
    assert _literal("false") is False
    assert _literal("[]") is False

    assert _secret_key("db_password") is True
    assert _secret_key("client_secret") is True
    assert _secret_key("password_name") is False
    assert _secret_key("secret_arn") is False
    assert _secret_key("instance_type") is False


def test_open_ingress_default_and_private_scope() -> None:
    result = analyze(
        bundle=(
            'resource "aws_security_group" "web" {\n'
            "  ingress {\n"
            "    from_port = 443\n"
            "    to_port = 443\n"
            '    cidr_blocks = ["0.0.0.0/0"]\n'
            "  }\n"
            "}\n"
        )
    )
    finding = next(
        item for item in result["findings"] if item["kind"] == "open_ingress"
    )
    assert finding["severity"] == "HIGH"
    assert finding["evidence"]["ports"] == [443]
    assert finding["evidence"]["cidrs"] == ["0.0.0.0/0"]
    assert finding["evidence"]["resources"] == ["aws_security_group.web"]

    private = analyze(
        bundle=(
            'resource "aws_security_group" "db" {\n'
            "  ingress {\n"
            "    from_port = 5432\n"
            "    to_port = 5432\n"
            '    cidr_blocks = ["10.0.0.0/8", "192.168.0.0/16"]\n'
            "  }\n"
            "}\n"
        )
    )
    assert "open_ingress" not in _kinds(private["findings"])


def test_open_ingress_admin_ipv6_and_all_protocols() -> None:
    admin = analyze(
        bundle=(
            'resource "aws_security_group" "web" {\n'
            "  ingress {\n"
            "    from_port = 3389\n"
            "    to_port = 3389\n"
            '    cidr_blocks = ["0.0.0.0/0"]\n'
            "  }\n"
            "}\n"
        )
    )
    assert "open_ingress_admin" in _kinds(admin["findings"])

    ipv6 = analyze(
        bundle=(
            'resource "aws_security_group" "v6" {\n'
            "  ingress {\n"
            "    from_port = 8080\n"
            "    to_port = 8080\n"
            '    ipv6_cidr_blocks = ["::/0"]\n'
            "  }\n"
            "}\n"
        )
    )
    finding = next(item for item in ipv6["findings"] if item["kind"] == "open_ingress")
    assert finding["evidence"]["cidrs"] == ["::/0"]

    all_traffic = analyze(
        bundle=(
            'resource "aws_security_group" "all" {\n'
            "  ingress {\n"
            '    protocol = "-1"\n'
            '    cidr_blocks = ["0.0.0.0/0"]\n'
            "  }\n"
            "}\n"
        )
    )
    assert "open_ingress_admin" in _kinds(all_traffic["findings"])

    full_range = analyze(
        bundle=(
            'resource "aws_security_group" "range" {\n'
            "  ingress {\n"
            "    from_port = 0\n"
            "    to_port = 65535\n"
            '    cidr_blocks = ["0.0.0.0/0"]\n'
            "  }\n"
            "}\n"
        )
    )
    assert "open_ingress_admin" in _kinds(full_range["findings"])


def test_route_cidr_is_not_flagged_but_security_group_rule_is() -> None:
    route = analyze(
        bundle=(
            'resource "aws_route" "default" {\n'
            '  cidr_block = "0.0.0.0/0"\n'
            '  gateway_id = "igw-123"\n'
            "}\n"
        )
    )
    assert _kinds(route["findings"]) == set()

    rule = analyze(
        bundle=(
            'resource "aws_security_group_rule" "ssh" {\n'
            '  type = "ingress"\n'
            "  from_port = 22\n"
            "  to_port = 22\n"
            '  cidr_block = "0.0.0.0/0"\n'
            "}\n"
        )
    )
    assert "open_ingress_admin" in _kinds(rule["findings"])


def test_storage_and_network_exposure_checks() -> None:
    result = analyze(
        bundle=(
            'resource "aws_s3_bucket" "read" {\n'
            '  acl = "public-read"\n'
            "}\n"
            'resource "aws_s3_bucket" "write" {\n'
            '  acl = "public-read-write"  # worse\n'
            "}\n"
            'resource "aws_s3_bucket_public_access_block" "x" {\n'
            "  block_public_acls = false\n"
            "  restrict_public_buckets = false\n"
            "}\n"
            'resource "aws_db_instance" "db" {\n'
            "  publicly_accessible = true\n"
            "  storage_encrypted = false\n"
            "}\n"
            'resource "aws_ebs_volume" "disk" {\n'
            "  encrypted = false\n"
            "}\n"
            'resource "aws_instance" "web" {\n'
            "  associate_public_ip_address = true\n"
            "}\n"
            'resource "aws_subnet" "public" {\n'
            "  map_public_ip_on_launch = true\n"
            "}\n"
        )
    )
    kinds = _kinds(result["findings"])
    assert kinds == {
        "public_acl",
        "public_acl_write",
        "public_access_block_disabled",
        "publicly_accessible_database",
        "unencrypted_storage",
        "public_ip",
    }
    block = next(
        item
        for item in result["findings"]
        if item["kind"] == "public_access_block_disabled"
    )
    assert block["evidence"]["keys"] == ["block_public_acls", "restrict_public_buckets"]
    assert block["count"] == 2


def test_identity_hardening_and_secret_checks() -> None:
    result = analyze(
        bundle=(
            'resource "aws_iam_policy" "admin" {\n'
            "  policy = <<POLICY\n"
            "  {\n"
            '    "Action": "*",\n'
            '    "Resource": "*"\n'
            "  }\n"
            "  POLICY\n"
            "}\n"
            'resource "aws_iam_role" "trust" {\n'
            "  assume_role_policy = <<POLICY\n"
            "  {\n"
            '    "Principal": "*"\n'
            "  }\n"
            "  POLICY\n"
            "}\n"
            'resource "aws_iam_role" "service" {\n'
            "  assume_role_policy = <<POLICY\n"
            "  {\n"
            '    "Principal": {\n'
            '      "AWS": "*"\n'
            "    }\n"
            "  }\n"
            "  POLICY\n"
            "}\n"
            'resource "aws_db_instance" "db" {\n'
            "  deletion_protection = false\n"
            '  password = "hunter2"\n'
            "}\n"
            'resource "aws_db_instance" "ref" {\n'
            "  password = var.db_password\n"
            "}\n"
        )
    )
    kinds = _kinds(result["findings"])
    assert "wildcard_iam_action" in kinds
    assert "wildcard_principal" in kinds
    assert "deletion_protection_disabled" in kinds
    assert "hardcoded_secret" in kinds
    assert "hunter2" not in str(result)

    any_account = next(
        item for item in result["findings"] if item["kind"] == "wildcard_principal"
    )
    assert any_account["evidence"]["keys"] == ["AWS", "Principal"]


def test_secret_shapes_and_reference_exclusions() -> None:
    result = analyze(
        bundle=(
            'resource "x" "a" {\n'
            '  db_password = "hunter2"\n'
            '  api_token = "abc123"\n'
            '  secret_arn = "arn:aws:secretsmanager:..."\n'
            '  secret_name = "prod/db"\n'
            "  password = var.db_password\n"
            '  access_key = "AKIAEXAMPLE"\n'
            '  token_url = "https://example.test/token"\n'
            "  user_data = <<EOF\n"
            "  -----BEGIN PRIVATE KEY-----\n"
            "  abc\n"
            "  -----END PRIVATE KEY-----\n"
            "  EOF\n"
            '  database_url = "postgres://app:s3cr3t@db:5432/app"\n'
            "}\n"
        )
    )
    finding = next(
        item for item in result["findings"] if item["kind"] == "hardcoded_secret"
    )
    assert finding["evidence"]["keys"] == [
        "access_key",
        "api_token",
        "credential_url",
        "db_password",
        "private_key",
    ]
    rendered = str(result)
    for secret in ("hunter2", "abc123", "AKIAEXAMPLE", "s3cr3t", "BEGIN PRIVATE"):
        assert secret not in rendered


def test_comments_blank_lines_and_json_style() -> None:
    result = analyze(
        bundle=(
            '# acl = "public-read"\n'
            "// storage_encrypted = false\n"
            "\n"
            "{\n"
            '  "resource": {\n'
            '    "aws_s3_bucket": {\n'
            '      "x": {\n'
            '        "acl": "public-read"\n'
            "      }\n"
            "    }\n"
            "  }\n"
            "}\n"
        )
    )
    assert "public_acl" in _kinds(result["findings"])
    config = analyze(
        bundle=('resource "aws_s3_bucket" "x" {\n' '  acl = "private"\n' "}\n")
    )
    assert "public_acl" not in _kinds(config["findings"])


def test_findings_order_dedupe_and_summary() -> None:
    result = analyze(
        bundle=(
            'resource "aws_s3_bucket" "a" {\n'
            '  acl = "public-read"\n'
            "}\n"
            'resource "aws_s3_bucket" "b" {\n'
            '  acl = "public-read"\n'
            "}\n"
            "=== vars.tf ===\n"
            'x = "1"\n'
        )
    )
    severities = [item["severity"] for item in result["findings"]]
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    assert severities == sorted(severities, key=lambda value: order[value])
    acl = next(item for item in result["findings"] if item["kind"] == "public_acl")
    assert acl["count"] == 2
    assert result["summary"]["files"] == 2
    assert result["summary"]["terraform_files"] == 2
    assert result["summary"]["findings"] == 1
    assert result["summary"]["by_severity"]["HIGH"] == 1
    assert result["read_only"] is True
    assert "Offline" in result["limitations"]
    assert result["sandbox"] is False


def test_risk_levels() -> None:
    result = analyze(bundle='resource "x" "y" {\n  acl = "public-read"\n}\n')
    assert result["risk_score"] >= 15
    assert result["risk"] in ("medium", "high", "critical")
    clean = analyze(bundle='resource "x" "y" {\n  acl = "private"\n}\n')
    assert clean["risk_score"] == 0
    assert clean["risk"] == "low"


def test_to_ledger_dedups_and_keeps_fields() -> None:
    result = analyze(bundle='resource "x" "y" {\n  password = "hunter2"\n}\n')
    rows = to_ledger("10.10.10.5", result)
    assert len(rows) == 1
    assert rows[0]["name"] == "iac-scan: hardcoded_secret"
    assert rows[0]["severity"] == "HIGH"
    assert rows[0]["cwe"] == "CWE-798"
    assert rows[0]["module"] == "iac-scan"
    assert rows[0]["reference"].startswith("https://attack.mitre.org/")
    assert "Affected:" in rows[0]["detail"]
    assert "hunter2" not in rows[0]["detail"]

    assert to_ledger("x", {"findings": []}) == []
    assert to_ledger("", result)[0]["host"] == "127.0.0.1"
    assert to_ledger("h", {"findings": [{"kind": ""}]})[0]["severity"] == "MEDIUM"


def test_sandbox_result_is_canned_and_offline() -> None:
    result = sandbox_result()
    assert result["sandbox"] is True
    assert result["read_only"] is True
    assert result["summary"]["findings"] >= 6
    assert "open_ingress_admin" in _kinds(result["findings"])
    assert "wildcard_iam_action" in _kinds(result["findings"])
    assert "REPLACE_ME" not in str(result)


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
    assert client.post("/api/source/iac-scan", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/iac-scan",
            json={"bundle": "acl = 1", "engagement_id": "nope"},
        ).status_code
        == 404
    )
    response = client.post("/api/source/iac-scan", json={"bundle": "acl = 1"})
    assert response.status_code == 200
    assert response.json()["sandbox"] is True
    assert response.json()["summary"]["findings"] >= 6

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/iac-scan",
        json={
            "files": [{"path": "main.tf", "content": 'acl = "public-read"'}],
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] >= 6
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("iac-scan:") for row in vulns["vulns"])


def test_router_real_analysis_scope_and_bad_input(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    payload = {
        "bundle": (
            "=== main.tf ===\n"
            'resource "aws_security_group" "web" {\n'
            "  ingress {\n"
            "    from_port = 22\n"
            "    to_port = 22\n"
            '    cidr_blocks = ["0.0.0.0/0"]\n'
            "  }\n"
            "}\n"
        )
    }
    response = client.post("/api/source/iac-scan", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["read_only"] is True
    assert body["summary"]["findings"] == 1
    assert body["findings"][0]["kind"] == "open_ingress_admin"
    assert "0.0.0.0/0" in response.text

    assert client.post("/api/source/iac-scan", json={"files": 42}).status_code == 422
    assert (
        client.post(
            "/api/source/iac-scan",
            json={"bundle": "acl = 1", "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post(
        "/api/engagement", json={"name": "iac-lab", "scope": ["10.10.10.0/24"]}
    ).json()
    response = client.post(
        "/api/source/iac-scan",
        json={**payload, "host": "10.10.10.5", "engagement_id": engagement["id"]},
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 1
    assert response.json()["skipped_out_of_scope"] == []

    second = client.post(
        "/api/engagement", json={"name": "iac-lab-2", "scope": ["10.10.10.0/24"]}
    ).json()
    out_of_scope = client.post(
        "/api/source/iac-scan",
        json={**payload, "host": "203.0.113.9", "engagement_id": second["id"]},
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]
