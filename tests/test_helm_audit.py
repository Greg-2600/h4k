"""Backlog #48: offline Helm chart SAST — templating + secret checks."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

from services.helm_audit import (
    _file_kind,
    _is_chart,
    _is_values,
    _literal,
    _normalized_key,
    _risk,
    _secret_key,
    analyze,
    normalize_files,
    parse_bundle,
    sandbox_result,
    to_ledger,
)


def _kinds(findings: list[dict[str, Any]]) -> set[str]:
    return {finding["kind"] for finding in findings}


def test_parse_bundle_and_normalize_files() -> None:
    bundle = "=== Chart.yaml ===\napiVersion: v2\n=== values.yaml ===\nreplicas: 1\n"
    assert parse_bundle(bundle) == [
        {"path": "Chart.yaml", "content": "apiVersion: v2"},
        {"path": "values.yaml", "content": "replicas: 1"},
    ]
    assert parse_bundle("apiVersion: v2")[0]["path"] == "templates/resource.yaml"
    assert parse_bundle("") == []

    files, issues = normalize_files(
        files=[
            {"path": "Chart.yaml", "content": "apiVersion: v2"},
            {"name": "values.yaml", "text": b"replicas: 1"},
            {"path": "", "content": "kind: Pod"},
            {},
            "not-an-object",
            {"path": "binary.yaml", "content": 42},
        ],
        bundle="=== templates/pod.yaml ===\nkind: Pod\n",
    )
    assert set(issues) == {
        "files[4]: dropped non-object entry",
        "files[5]: dropped non-text content",
        "file-3: dropped empty file",
    }
    assert [entry["path"] for entry in files] == [
        "templates/pod.yaml",
        "Chart.yaml",
        "values.yaml",
        "file-2",
    ]
    assert files[2]["content"] == "replicas: 1"

    files, issues = normalize_files(files=[{"path": "x" * 400, "content": "a" * 5}])
    assert len(files[0]["path"]) == 300
    assert issues == []

    try:
        normalize_files()
    except ValueError as exc:
        assert "at least one" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")

    try:
        normalize_files(files=42)
    except ValueError as exc:
        assert "files must be a list" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")


def test_normalize_limits_and_truncation() -> None:
    try:
        normalize_files(files=[{"path": str(i), "content": "x"} for i in range(101)])
    except ValueError as exc:
        assert "at most 100" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")

    files, issues = normalize_files(
        files=[{"path": "big.yaml", "content": "x" * 200_001}]
    )
    assert len(files[0]["content"]) == 200_000
    assert issues == ["big.yaml: truncated at 200000 characters"]


def test_helpers() -> None:
    assert _normalized_key("DB_Password") == "dbpassword"
    assert _literal("hunter2")
    assert not _literal("")
    assert not _literal("{{ .Values.x }}")
    assert not _literal("null")
    assert not _literal("${SECRET}")
    assert _secret_key("db_password")
    assert _secret_key("API_TOKEN")
    assert _secret_key("clientSecret")
    assert not _secret_key("secretName")
    assert not _secret_key("passwordPolicy")
    assert not _secret_key("token_type")
    assert not _secret_key("username")

    assert _is_chart("Chart.yaml")
    assert _is_chart("deploy/Chart.yml")
    assert _is_values("values.yaml")
    assert _is_values("deploy/values-prod.yaml")
    assert _file_kind("Chart.yaml") == "chart"
    assert _file_kind("values.yaml") == "values"
    assert _file_kind("templates/deployment.yaml") == "template"
    assert _file_kind("notes.txt") == "other"


def test_secret_keys_and_env_values_are_flagged_without_echoing() -> None:
    result = analyze(
        bundle=(
            "=== values.yaml ===\n"
            "db:\n"
            "  password: hunter2\n"
            "  adminPassword: '{{ .Values.existing }}'\n"
            "  secretName: external\n"
            "=== templates/pod.yaml ===\n"
            "env:\n"
            "  - name: DB_PASSWORD\n"
            "    value: literal-token\n"
            "  - name: API_TOKEN\n"
            '    value: "{{ .Values.apiToken }}"\n'
            "  - name: LOG_LEVEL\n"
            "    value: debug\n"
        )
    )
    assert "hardcoded_secret" in _kinds(result["findings"])
    finding = next(f for f in result["findings"] if f["kind"] == "hardcoded_secret")
    assert finding["count"] == 2
    assert set(finding["evidence"]["keys"]) == {"password", "DB_PASSWORD"}
    text = str(result)
    assert "hunter2" not in text
    assert "literal-token" not in text
    assert "apiToken" not in text


def test_secret_manifest_private_key_and_credential_url() -> None:
    assert _risk([]) == (0, "low")
    result = analyze(
        bundle=(
            "=== templates/secret.yaml ===\n"
            "apiVersion: v1\n"
            "kind: Secret\n"
            "stringData:\n"
            "  password: hunter2\n"
            "  config: plain\n"
            "---\n"
            "kind: Secret\n"
            "data:\n"
            '  token: "{{ .Values.token | b64enc }}"\n'
            "=== templates/key.yaml ===\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIE...\n"
            "-----END RSA PRIVATE KEY-----\n"
            "=== values.yaml ===\n"
            "url: postgres://app:hunter2@db:5432/app\n"
            'safe: "{{ .Values.url }}"\n'
        )
    )
    kinds = _kinds(result["findings"])
    assert {"secret_literal", "private_key_material", "credential_url"} <= kinds
    secret = next(f for f in result["findings"] if f["kind"] == "secret_literal")
    assert set(secret["evidence"]["keys"]) == {"password", "config"}
    assert "hunter2" not in str(result)


def test_image_pinning_checks() -> None:
    result = analyze(
        bundle=(
            "=== templates/pod.yaml ===\n"
            "containers:\n"
            "  - image: demo/app:latest\n"
            "  - image: demo/app\n"
            "  - image: demo/app:1.2.3\n"
            "  - image: demo/app@sha256:abc123\n"
            '  - image: "{{ .Values.image.repository }}:{{ .Values.image.tag }}"\n'
            "=== values.yaml ===\n"
            "image:\n"
            "  tag: latest\n"
            "  digestTag: 1.2.3\n"
        )
    )
    finding = next(f for f in result["findings"] if f["kind"] == "unpinned_image")
    assert finding["count"] == 3
    assert "demo/app:latest" in finding["evidence"]["images"]
    assert "demo/app" in finding["evidence"]["images"]
    assert "tag=latest" in finding["evidence"]["images"]


def test_workload_hardening_checks() -> None:
    result = analyze(
        bundle=(
            "=== templates/pod.yaml ===\n"
            "spec:\n"
            "  hostNetwork: true\n"
            "  hostPID: true\n"
            "  hostIPC: true\n"
            "  volumes:\n"
            "    - name: host\n"
            "      hostPath:\n"
            "        path: /\n"
            "  containers:\n"
            "    - name: app\n"
            "      securityContext:\n"
            "        privileged: true\n"
            "        allowPrivilegeEscalation: true\n"
            "        runAsUser: 0\n"
            "        runAsNonRoot: false\n"
            "        readOnlyRootFilesystem: false\n"
            "        capabilities:\n"
            "          add:\n"
            "            - NET_RAW\n"
            "            - CHOWN\n"
            "    - name: second\n"
            "      securityContext:\n"
            "        capabilities:\n"
            "          add: [SYS_ADMIN]\n"
        )
    )
    kinds = _kinds(result["findings"])
    assert {
        "privileged_container",
        "privilege_escalation",
        "host_namespace",
        "host_path_mount",
        "runs_as_root",
        "writable_root_filesystem",
        "added_capabilities",
    } <= kinds
    host = next(f for f in result["findings"] if f["kind"] == "host_namespace")
    assert host["count"] == 3
    caps = next(f for f in result["findings"] if f["kind"] == "added_capabilities")
    assert caps["evidence"]["capabilities"] == ["NET_RAW", "SYS_ADMIN"]


def test_chart_metadata_and_unquoted_template_checks() -> None:
    result = analyze(
        bundle=(
            "=== Chart.yaml ===\n"
            "apiVersion: v1\n"
            "dependencies:\n"
            "  - name: db\n"
            "    repository: http://charts.example\n"
            "  - name: cache\n"
            "    repository: https://charts.example\n"
            "=== templates/pod.yaml ===\n"
            "env:\n"
            "  - name: VALUE\n"
            "    value: {{ .Values.value }}\n"
        )
    )
    kinds = _kinds(result["findings"])
    assert {
        "deprecated_chart_api",
        "insecure_dependency_repo",
        "unquoted_template",
    } <= kinds


def test_safe_chart_is_clean() -> None:
    result = analyze(
        bundle=(
            "=== Chart.yaml ===\n"
            "apiVersion: v2\n"
            "=== values.yaml ===\n"
            "image:\n"
            "  tag: 1.2.3\n"
            '  password: "{{ .Values.existingSecret }}"\n'
            "=== templates/pod.yaml ===\n"
            "spec:\n"
            "  containers:\n"
            "    - name: app\n"
            "      image: demo/app:1.2.3@sha256:abc\n"
            "      securityContext:\n"
            "        privileged: false\n"
            "        allowPrivilegeEscalation: false\n"
            "        runAsNonRoot: true\n"
            "        runAsUser: 1000\n"
            "        readOnlyRootFilesystem: true\n"
            "        capabilities:\n"
            "          add: [CHOWN]\n"
        )
    )
    assert result["findings"] == []
    assert result["risk_score"] == 0
    assert result["summary"]["templates"] == 1
    assert result["summary"]["values"] == 1
    assert result["summary"]["chart_metadata"] == 1


def test_summary_risk_and_issues() -> None:
    result = analyze(
        files=[
            {"path": "values.yaml", "content": "password: hunter2\n"},
            {"path": "empty.yaml", "content": "  \n"},
        ]
    )
    assert result["issues"] == ["empty.yaml: dropped empty file"]
    assert result["summary"]["findings"] == 1
    assert result["summary"]["issues"] == 1
    assert result["risk"] in ("medium", "high", "critical")
    assert result["read_only"] is True
    assert "Offline" in result["limitations"]
    assert result["sandbox"] is False

    assert _risk([{"severity": "CRITICAL"}]) == (25, "medium")
    assert _risk([{"severity": "CRITICAL"}] * 3) == (75, "critical")


def test_to_ledger_dedups_and_keeps_fields() -> None:
    result = analyze(bundle="=== values.yaml ===\npassword: hunter2\n")
    rows = to_ledger("10.10.10.5", result)
    assert len(rows) == 1
    assert rows[0]["name"] == "helm-audit: hardcoded_secret"
    assert rows[0]["severity"] == "HIGH"
    assert rows[0]["cwe"] == "CWE-798"
    assert rows[0]["module"] == "helm-audit"
    assert rows[0]["reference"].startswith("https://attack.mitre.org/")
    assert "Affected:" in rows[0]["detail"]
    assert "hunter2" not in rows[0]["detail"]

    assert to_ledger("x", {"findings": []}) == []
    assert to_ledger("", result)[0]["host"] == "127.0.0.1"


def test_sandbox_result_is_canned_and_offline() -> None:
    result = sandbox_result()
    assert result["sandbox"] is True
    assert result["read_only"] is True
    assert result["summary"]["findings"] >= 6
    assert "privileged_container" in _kinds(result["findings"])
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
    assert client.post("/api/source/helm-audit", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/helm-audit",
            json={"bundle": "kind: Pod", "engagement_id": "nope"},
        ).status_code
        == 404
    )
    response = client.post("/api/source/helm-audit", json={"bundle": "kind: Pod"})
    assert response.status_code == 200
    assert response.json()["sandbox"] is True
    assert response.json()["summary"]["findings"] >= 6

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/helm-audit",
        json={
            "files": [{"path": "values.yaml", "content": "password: x"}],
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] >= 6
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("helm-audit:") for row in vulns["vulns"])


def test_router_real_analysis_scope_and_bad_input(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    payload = {
        "bundle": (
            "=== Chart.yaml ===\n"
            "apiVersion: v1\n"
            "=== values.yaml ===\n"
            "db:\n"
            "  password: hunter2\n"
        )
    }
    response = client.post("/api/source/helm-audit", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["read_only"] is True
    assert body["summary"]["findings"] >= 2
    assert "hunter2" not in response.text

    assert client.post("/api/source/helm-audit", json={"files": 42}).status_code == 422
    assert (
        client.post(
            "/api/source/helm-audit",
            json={"bundle": "kind: Pod", "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post(
        "/api/engagement", json={"name": "helm-lab", "scope": ["10.10.10.0/24"]}
    ).json()
    response = client.post(
        "/api/source/helm-audit",
        json={**payload, "host": "10.10.10.5", "engagement_id": engagement["id"]},
    )
    assert response.status_code == 200
    assert response.json()["ingested"] > 0
    assert response.json()["skipped_out_of_scope"] == []

    second = client.post(
        "/api/engagement", json={"name": "helm-lab-2", "scope": ["10.10.10.0/24"]}
    ).json()
    out_of_scope = client.post(
        "/api/source/helm-audit",
        json={**payload, "host": "203.0.113.9", "engagement_id": second["id"]},
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]
