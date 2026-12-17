"""Backlog #47: docker socket guard — exposure detect + hardening policy."""

from __future__ import annotations

import stat
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any

import pytest
from services.docker_guard import (
    SOCKET_PATHS,
    analyze,
    collect_snapshot,
    normalize_snapshot,
    sandbox_result,
    to_ledger,
)


def _socket(
    path: str = "/var/run/docker.sock",
    *,
    present: bool = True,
    is_socket: bool = True,
    world_writable: bool = False,
) -> dict[str, Any]:
    return {
        "path": path,
        "present": present,
        "is_socket": is_socket,
        "world_writable": world_writable,
    }


def _kinds(result: dict[str, Any]) -> set[str]:
    return {finding["kind"] for finding in result["findings"]}


def test_normalize_rejects_bad_shapes() -> None:
    with pytest.raises(ValueError):
        normalize_snapshot("not-an-object")
    with pytest.raises(ValueError):
        normalize_snapshot({"sockets": "nope"})
    with pytest.raises(ValueError):
        normalize_snapshot({"sockets": ["nope"]})
    with pytest.raises(ValueError):
        normalize_snapshot({"sockets": [{}]})
    with pytest.raises(ValueError):
        normalize_snapshot({"docker_group_member": "yes"})
    with pytest.raises(ValueError):
        normalize_snapshot({"daemon": "nope"})
    with pytest.raises(ValueError):
        normalize_snapshot({"daemon": {"hosts": "nope"}})
    with pytest.raises(ValueError):
        normalize_snapshot({"sockets": [{"path": "/x"}] * 65})


def test_normalize_is_idempotent_for_daemon_listeners() -> None:
    raw = {"daemon": {"hosts": ["tcp://0.0.0.0:2375"], "tls": False}}
    once = normalize_snapshot(raw)
    assert once["daemon_hosts"] == ["tcp://0.0.0.0:2375"]
    assert once["daemon_tls"] is False
    twice = normalize_snapshot(once)
    assert twice == once
    assert analyze(once)["findings"] == analyze(raw)["findings"]
    assert _kinds(analyze(once)) == {"daemon_tcp_exposed"}


def test_clean_snapshot_is_guarded() -> None:
    result = analyze({})
    assert result["findings"] == []
    assert result["finding_count"] == 0
    assert result["score"] == 100
    assert result["guarded"] is True
    assert result["by_severity"] == {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }
    assert result["read_only"] is True
    assert result["sandbox"] is False
    assert "offline" in result["limitations"].lower()
    assert result["recommendations"]


def test_exposed_socket_is_high_and_world_writable_is_critical() -> None:
    exposed = analyze({"sockets": [_socket()]})
    assert _kinds(exposed) == {"socket_exposed"}
    finding = exposed["findings"][0]
    assert finding["severity"] == "HIGH"
    assert finding["cwe"] == "CWE-269"
    assert finding["runtime"] == "docker"
    assert finding.get("policy")
    assert exposed["guarded"] is False
    assert exposed["score"] == 85
    assert exposed["present_count"] == 1

    writable = analyze({"sockets": [_socket(world_writable=True)]})
    finding = writable["findings"][0]
    assert finding["kind"] == "socket_world_writable"
    assert finding["severity"] == "CRITICAL"
    assert finding["cwe"] == "CWE-732"
    assert writable["score"] == 70


def test_absent_and_unexpected_socket_paths() -> None:
    absent = analyze({"sockets": [_socket(present=False)]})
    assert absent["findings"] == []
    assert absent["socket_count"] == 1
    assert absent["present_count"] == 0

    unexpected = analyze({"sockets": [_socket(is_socket=False)]})
    assert _kinds(unexpected) == {"socket_path_unexpected"}
    assert unexpected["findings"][0]["severity"] == "LOW"
    assert unexpected["guarded"] is True


def test_duplicate_socket_paths_keep_one_finding_each_for_evidence() -> None:
    result = analyze({"sockets": [_socket(), _socket("/run/docker.sock")]})
    assert result["finding_count"] == 2
    assert result["socket_count"] == 2


def test_docker_group_member_is_high() -> None:
    result = analyze({"docker_group_member": True})
    assert _kinds(result) == {"docker_group_member"}
    assert result["findings"][0]["severity"] == "HIGH"
    assert result["guarded"] is False
    assert result["score"] == 85


def test_docker_host_tcp_severity_and_credential_scrubbing() -> None:
    wildcard = analyze({"docker_host": "tcp://0.0.0.0:2375"})
    assert _kinds(wildcard) == {"docker_host_tcp"}
    assert wildcard["findings"][0]["severity"] == "CRITICAL"
    assert wildcard["findings"][0]["endpoint"] == "0.0.0.0:2375"
    assert wildcard["score"] == 70

    loopback_plain = analyze({"docker_host": "tcp://127.0.0.1:2375"})
    assert loopback_plain["findings"][0]["severity"] == "HIGH"

    loopback_tls = analyze(
        {"docker_host": "tcp://127.0.0.1:2376", "docker_tls_verify": True}
    )
    assert loopback_tls["findings"][0]["severity"] == "MEDIUM"

    secret = analyze({"docker_host": "tcp://deploy:s3cr3t@10.0.0.5:2375"})
    assert "s3cr3t" not in str(secret)
    assert secret["docker_host"] == "tcp://10.0.0.5:2375"
    assert secret["findings"][0]["endpoint"] == "10.0.0.5:2375"

    unix = analyze({"docker_host": "unix:///var/run/docker.sock"})
    assert unix["findings"] == []


def test_daemon_tcp_hosts_are_flagged_once_per_address() -> None:
    result = analyze(
        {
            "daemon": {
                "hosts": [
                    "unix:///var/run/docker.sock",
                    "fd://",
                    "tcp://0.0.0.0:2375",
                    "tcp://0.0.0.0:2375",
                ],
                "tls": False,
            }
        }
    )
    assert _kinds(result) == {"daemon_tcp_exposed"}
    assert result["finding_count"] == 1
    assert result["findings"][0]["severity"] == "CRITICAL"
    assert result["findings"][0]["endpoint"] == "0.0.0.0:2375"
    assert result["daemon_hosts"] == [
        "unix:///var/run/docker.sock",
        "fd://",
        "tcp://0.0.0.0:2375",
        "tcp://0.0.0.0:2375",
    ]

    tls = analyze({"daemon": {"hosts": ["tcp://10.1.2.3:2376"], "tls": True}})
    assert tls["findings"][0]["severity"] == "MEDIUM"


def test_scores_and_counts_accumulate() -> None:
    result = analyze(
        {
            "sockets": [_socket(), _socket(world_writable=True)],
            "docker_group_member": True,
            "docker_host": "tcp://0.0.0.0:2375",
        }
    )
    assert result["finding_count"] == 4
    assert result["by_severity"] == {
        "CRITICAL": 2,
        "HIGH": 2,
        "MEDIUM": 0,
        "LOW": 0,
    }
    assert result["score"] == 10
    assert result["guarded"] is False


def test_collect_snapshot_is_injected_and_never_raises() -> None:
    socket_mode = stat.S_IFSOCK | 0o666
    existing = {
        "/var/run/docker.sock": SimpleNamespace(st_mode=socket_mode),
        "/run/docker.sock": SimpleNamespace(st_mode=socket_mode),
        "/var/run/containerd/containerd.sock": SimpleNamespace(
            st_mode=stat.S_IFREG | 0o644
        ),
    }

    def fake_stat(path: str) -> Any:
        if path not in existing:
            raise FileNotFoundError(path)
        return existing[path]

    def resolve(path: str) -> str:
        # /var/run is a symlink to /run on real hosts.
        return path.replace("/var/run/", "/run/")

    snapshot = collect_snapshot(
        stat_path=fake_stat,
        group_ids=lambda: [0, 999],
        env={
            "DOCKER_HOST": "tcp://user:pw@127.0.0.1:2375",
            "DOCKER_TLS_VERIFY": "1",
        },
        docker_gid=999,
        resolve=resolve,
    )

    # /var/run/docker.sock and /run/docker.sock resolve to one entry.
    paths = [entry["path"] for entry in snapshot["sockets"]]
    assert paths.count("/var/run/docker.sock") == 1
    assert "/run/docker.sock" not in paths
    docker_entry = next(
        entry
        for entry in snapshot["sockets"]
        if entry["path"] == "/var/run/docker.sock"
    )
    assert docker_entry == {
        "path": "/var/run/docker.sock",
        "present": True,
        "is_socket": True,
        "world_writable": True,
    }
    containerd = next(
        entry
        for entry in snapshot["sockets"]
        if entry["path"] == "/var/run/containerd/containerd.sock"
    )
    assert containerd["is_socket"] is False
    assert snapshot["docker_group_member"] is True
    assert snapshot["docker_tls_verify"] is True
    assert snapshot["daemon"] == {}

    result = analyze(snapshot)
    assert result["docker_host"] == "tcp://127.0.0.1:2375"
    assert "pw" not in str(result)
    kinds = _kinds(result)
    assert "socket_world_writable" in kinds
    assert "socket_path_unexpected" in kinds
    assert "docker_group_member" in kinds
    assert "docker_host_tcp" in kinds


def test_collect_snapshot_absent_paths_and_no_group() -> None:
    def fake_stat(_path: str) -> Any:
        raise FileNotFoundError

    snapshot = collect_snapshot(
        stat_path=fake_stat,
        group_ids=lambda: [0],
        env={},
        docker_gid=None,
        resolve=lambda path: path,
    )
    assert snapshot["sockets"] == [
        {"path": path, "present": False} for _runtime, path in SOCKET_PATHS
    ]
    assert snapshot["docker_group_member"] is False
    assert snapshot["docker_host"] == ""
    assert snapshot["docker_tls_verify"] is False
    assert analyze(snapshot)["guarded"] is True


def test_to_ledger_dedupes_and_keeps_secrets_out() -> None:
    result = analyze(
        {
            "sockets": [_socket(), _socket("/run/docker.sock")],
            "docker_host": "tcp://admin:hunter2@10.0.0.5:2375",
        }
    )
    rows = to_ledger("10.0.0.5", result)
    assert len(rows) == 2
    assert rows[0]["module"] == "docker-guard"
    assert rows[0]["name"] == "docker-guard: socket_exposed"
    assert rows[0]["severity"] == "HIGH"
    assert rows[0]["host"] == "10.0.0.5"
    assert "hunter2" not in str(rows)
    assert to_ledger("h", {}) == []


def test_scrub_and_runtime_fallbacks() -> None:
    # No scheme, but userinfo present: still stripped before output.
    bare = analyze({"docker_host": "deploy:s3cr3t@10.0.0.5:2375"})
    assert bare["docker_host"] == "10.0.0.5:2375"
    assert "s3cr3t" not in str(bare)

    # Bracketed IPv6 wildcard is still a wildcard bind.
    ipv6 = analyze({"docker_host": "tcp://[::]:2375"})
    assert ipv6["findings"][0]["severity"] == "CRITICAL"
    assert ipv6["findings"][0]["endpoint"] == "[::]:2375"

    # Unknown paths fall back to a runtime family by name, never crashing.
    named = analyze(
        {
            "sockets": [
                _socket("/opt/custom/containerd.sock"),
                _socket("/opt/custom/podman.sock"),
                _socket("/opt/custom/docker.sock"),
                _socket("/opt/custom/other.sock"),
            ]
        }
    )
    runtimes = {entry["runtime"] for entry in named["sockets"]}
    assert runtimes == {"containerd", "podman", "docker", "runtime"}
    assert named["finding_count"] == 4

    assert analyze(None)["findings"] == []


def test_to_ledger_falls_back_on_unknown_fields() -> None:
    rows = to_ledger("", {"findings": [{"severity": "weird"}]})
    assert rows[0]["name"] == "docker-guard: finding"
    assert rows[0]["severity"] == "LOW"
    assert rows[0]["host"] == "127.0.0.1"
    assert rows[0]["cwe"] == "CWE-284"


def test_collect_snapshot_tolerates_probe_errors() -> None:
    def fake_stat(_path: str) -> Any:
        raise FileNotFoundError

    def broken_resolve(_path: str) -> str:
        raise OSError("no resolve")

    def broken_groups() -> Any:
        raise TypeError("no groups")

    snapshot = collect_snapshot(
        stat_path=fake_stat,
        group_ids=broken_groups,
        env={},
        docker_gid=999,
        resolve=broken_resolve,
    )
    assert all(not entry["present"] for entry in snapshot["sockets"])
    assert snapshot["docker_group_member"] is False


def test_sandbox_result_is_canned() -> None:
    result = sandbox_result()
    assert result["sandbox"] is True
    assert result["guarded"] is False
    assert result["finding_count"] >= 4
    assert {"socket_exposed", "socket_world_writable", "docker_host_tcp"} <= _kinds(
        result
    )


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
    assert (
        client.post(
            "/api/docker/guard", json={"snapshot": {"sockets": "bad"}}
        ).status_code
        == 400
    )
    assert (
        client.post("/api/docker/guard", json={"engagement_id": "nope"}).status_code
        == 404
    )

    response = client.post("/api/docker/guard", json={})
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["guarded"] is False
    assert body["finding_count"] >= 4
    assert body["host"] == "127.0.0.1"

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/docker/guard",
        json={"host": "10.10.10.5", "engagement_id": engagement["id"]},
    )
    assert response.status_code == 200
    assert response.json()["ingested"] >= 4
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("docker-guard:") for row in vulns["vulns"])


def test_router_real_analysis_scope_and_bad_input(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    payload = {
        "snapshot": {
            "sockets": [_socket(world_writable=True)],
            "docker_host": "tcp://0.0.0.0:2375",
            "daemon": {"hosts": ["tcp://10.9.9.9:2375"], "tls": False},
        }
    }
    response = client.post("/api/docker/guard", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["read_only"] is True
    assert body["finding_count"] == 3
    assert body["score"] == 25
    assert body["guarded"] is False
    assert body["daemon_hosts"] == ["tcp://10.9.9.9:2375"]

    assert (
        client.post(
            "/api/docker/guard", json={"snapshot": {"sockets": "bad"}}
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/docker/guard",
            json={**payload, "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post(
        "/api/engagement", json={"name": "docker-lab", "scope": ["10.10.10.0/24"]}
    ).json()
    response = client.post(
        "/api/docker/guard",
        json={**payload, "host": "10.10.10.5", "engagement_id": engagement["id"]},
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 3
    assert response.json()["skipped_out_of_scope"] == []

    second = client.post(
        "/api/engagement", json={"name": "docker-lab-2", "scope": ["10.10.10.0/24"]}
    ).json()
    out_of_scope = client.post(
        "/api/docker/guard",
        json={**payload, "host": "203.0.113.9", "engagement_id": second["id"]},
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_ui_exposes_the_docker_guard_snapshot_card() -> None:
    from pathlib import Path

    web = Path(__file__).resolve().parents[1] / "h4k" / "web"
    html = (web / "index.html").read_text(encoding="utf-8")
    js = (web / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-docker-guard"' in html
    assert 'data-testid="btn-docker-guard"' in html
    for ident in ("dg-host", "dg-snapshot", "dg-status", "dg-body"):
        assert f'id="{ident}"' in html
        assert f'data-testid="{ident}"' in html
    assert "optional exposure snapshot json" in html.lower()
    assert "nothing opens a daemon socket" in html.lower()
    assert "$('btn-docker-guard').addEventListener('click', auditDockerGuard)" in js
    assert "'/api/docker/guard'" in js
    assert "body.snapshot = snapshot" in js
    assert 'data-testid="dg-result"' in js
    assert 'data-testid="dg-finding"' in js
    assert "snapshot must be valid JSON" in js
    assert "snapshot must be a JSON object" in js
    assert 'data-cmd="dockerguard"' in html
    # Readout renders score, counts, static findings and policy only — never
    # the supplied snapshot's raw docker_host/daemon/socket values or evidence.
    render_js = js.split("function renderDockerGuard")[1].split(
        "async function auditDockerGuard"
    )[0]
    for forbidden in (
        "docker_host",
        "daemon_hosts",
        "sockets",
        "evidence",
        "endpoint",
        "limitations",
        "recommendations",
        "rawSnapshot",
    ):
        assert forbidden not in render_js
