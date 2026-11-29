"""Backlog #75: offline NL graph questions + similar-bug search."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.nl_query import (
    DEFAULT_EMBEDDER,
    HashedEmbedder,
    answer_question,
    build_context,
    find_similar,
    sandbox_answer,
    sandbox_similar,
)


def _graph() -> dict[str, Any]:
    return {
        "nodes": [
            {"id": "10.0.0.5", "label": "10.0.0.5", "os": "Linux", "vendor": "QEMU"},
            {"id": "10.0.0.9", "label": "10.0.0.9", "os": "Linux", "vendor": "QEMU"},
            {"id": "10.0.0.42", "label": "10.0.0.42", "os": "Windows", "vendor": "VM"},
        ],
        "edges": [
            {
                "source": "10.0.0.5",
                "target": "10.0.0.5:22",
                "type": "service",
                "port": 22,
                "service": "ssh",
            },
            {
                "source": "10.0.0.5",
                "target": "10.0.0.5:80",
                "type": "service",
                "port": 80,
                "service": "http",
            },
            {
                "source": "10.0.0.9",
                "target": "10.0.0.9:22",
                "type": "service",
                "port": 22,
                "service": "ssh",
            },
            {
                "source": "10.0.0.9",
                "target": "10.0.0.9:5432",
                "type": "service",
                "port": 5432,
                "service": "postgresql",
            },
            {
                "source": "10.0.0.42",
                "target": "10.0.0.42:445",
                "type": "service",
                "port": 445,
                "service": "microsoft-ds",
            },
            {
                "source": "10.0.0.42",
                "target": "10.0.0.42:3389",
                "type": "service",
                "port": 3389,
                "service": "ms-wbt-server",
            },
            {
                "source": "10.0.0.5",
                "target": "alice@ssh",
                "type": "credential",
                "user": "alice",
                "service": "ssh",
            },
            {
                "source": "10.0.0.9",
                "target": "alice@ssh",
                "type": "credential",
                "user": "alice",
                "service": "ssh",
            },
            {
                "source": "10.0.0.42",
                "target": "bob@smb",
                "type": "credential",
                "user": "bob",
                "service": "smb",
            },
            {
                "source": "10.0.0.5",
                "target": "alice@ssh",
                "type": "pivot",
                "user": "alice",
                "service": "ssh",
                "reaches": ["10.0.0.9"],
            },
        ],
        "shares": [{"host": "10.0.0.42", "name": "Public", "access": "READ"}],
        "summary": {
            "assets": 3,
            "services": 6,
            "credentials": 2,
            "verified_credentials": 2,
            "vulns": 2,
            "objectives": 1,
        },
    }


def _context() -> dict[str, Any]:
    return build_context(
        _graph(),
        vulns=[
            {
                "host": "10.0.0.9",
                "name": "SQL injection in login",
                "severity": "high",
                "cwe": "CWE-89",
                "source": "sast",
            },
            {
                "host": "10.0.0.5",
                "name": "Reflected XSS",
                "severity": "low",
                "cwe": "CWE-79",
                "source": "sast",
            },
        ],
        objectives=[
            {
                "host": "10.0.0.42",
                "label": "Domain controller",
                "kind": "host",
                "criticality": "critical",
            }
        ],
        scope=["10.0.0.0/24"],
    )


def test_build_context_normalizes_graph() -> None:
    ctx = _context()
    assert [h["host"] for h in ctx["hosts"]] == ["10.0.0.42", "10.0.0.5", "10.0.0.9"]
    assert len(ctx["services"]) == 6
    assert ctx["credentials"] == [
        {
            "user": "alice",
            "service": "ssh",
            "verified": True,
            "hosts": ["10.0.0.5", "10.0.0.9"],
        },
        {"user": "bob", "service": "smb", "verified": True, "hosts": ["10.0.0.42"]},
    ]
    assert ctx["pivots"][0]["reaches"] == ["10.0.0.9"]
    assert ctx["shares"][0]["name"] == "Public"


def test_answer_counts_hosts_services_vulns_and_shares() -> None:
    ctx = _context()
    hosts = answer_question("How many hosts are in scope?", ctx)
    assert hosts["intent"] == "count_hosts"
    assert hosts["data"]["count"] == 3
    assert "3" in hosts["answer"]

    services = answer_question("how many services are exposed?", ctx)
    assert services["intent"] == "count_services"
    assert services["data"]["count"] == 6

    vulns = answer_question("how many vulnerabilities are there?", ctx)
    assert vulns["intent"] == "count_vulns"
    assert vulns["data"]["count"] == 2

    shares = answer_question("how many shares?", ctx)
    assert shares["intent"] == "count_shares"
    assert shares["data"]["count"] == 1


def test_answer_hosts_by_service_and_services_on_host() -> None:
    ctx = _context()
    hosts = answer_question("which hosts run ssh?", ctx)
    assert hosts["intent"] == "list_hosts"
    assert {h["host"] for h in hosts["data"]["hosts"]} == {"10.0.0.5", "10.0.0.9"}

    db_hosts = answer_question("which hosts run a database?", ctx)
    assert {h["host"] for h in db_hosts["data"]["hosts"]} == {"10.0.0.9"}

    services = answer_question("what services are exposed on 10.0.0.9?", ctx)
    assert services["intent"] == "list_services"
    assert {s["service"] for s in services["data"]["services"]} == {"ssh", "postgresql"}

    port = answer_question("what is on port 445?", ctx)
    assert port["data"]["services"][0]["host"] == "10.0.0.42"


def test_answer_scope_check_and_scope_listing() -> None:
    ctx = _context()
    inside = answer_question("is 10.0.0.42 in scope?", ctx)
    assert inside["intent"] == "scope_check"
    assert inside["data"]["in_scope"] is True

    outside = answer_question("is 192.168.1.5 authorized?", ctx)
    assert outside["data"]["in_scope"] is False
    assert "NOT" in outside["answer"]

    listing = answer_question("what is the scope?", ctx)
    assert listing["intent"] == "list_scope"
    assert listing["data"]["scope"] == ["10.0.0.0/24"]


def test_answer_credentials_pivots_objectives_and_vulns_never_leak_secrets() -> None:
    ctx = _context()
    creds = answer_question("show verified credentials", ctx)
    assert creds["intent"] == "list_credentials"
    assert len(creds["data"]["credentials"]) == 2
    assert "password" not in json.dumps(creds["data"]).lower()

    pivots = answer_question("which credentials pivot across hosts?", ctx)
    assert pivots["intent"] == "pivot_credentials"
    assert pivots["data"]["pivots"][0]["user"] == "alice"

    jewels = answer_question("what are the crown jewels?", ctx)
    assert jewels["intent"] == "list_objectives"
    assert jewels["data"]["objectives"][0]["host"] == "10.0.0.42"

    high = answer_question("show high severity vulnerabilities", ctx)
    assert high["intent"] == "list_vulns"
    assert [v["name"] for v in high["data"]["vulns"]] == ["SQL injection in login"]

    on_host = answer_question("vulnerabilities on 10.0.0.5", ctx)
    assert [v["name"] for v in on_host["data"]["vulns"]] == ["Reflected XSS"]


def test_answer_unknown_is_low_confidence_and_does_not_guess() -> None:
    result = answer_question("tell me a joke about penguins", _context())
    assert result["intent"] == "unsupported"
    assert result["confidence"] == "low"
    assert result["data"]["supported"]
    with pytest.raises(ValueError, match="question required"):
        answer_question("   ", _context())


def test_hashed_embedder_is_deterministic_and_pluggable() -> None:
    embedder = HashedEmbedder(dim=64)
    assert embedder.embed("sql injection") == embedder.embed("sql injection")
    assert embedder.similarity("sql injection", "sql injection") == pytest.approx(1.0)
    assert embedder.similarity("sql injection", "xss") == pytest.approx(
        embedder.similarity("xss", "sql injection")
    )
    assert DEFAULT_EMBEDDER.name == "hashed-bow-v1"

    class StubEmbedder:
        name = "stub"

        def embed(self, text: str) -> list[float]:
            return [0.0]

        def similarity(self, a: str, b: str) -> float:
            return 0.0

    target = {"title": "SQL injection", "cwe": "CWE-89", "host": "10.0.0.9"}
    result = find_similar(target, [target], embedder=StubEmbedder())
    assert result["embedder"] == "stub"
    assert result["matches"][0]["text_similarity"] == 0.0


def test_find_similar_ranks_cwe_host_and_text_twins() -> None:
    target = {
        "title": "SQL injection in login",
        "cwe": "CWE-89",
        "host": "10.0.0.9",
        "severity": "high",
        "service": "http",
    }
    candidates = [
        {
            "title": "SQL injection in search",
            "cwe": "CWE-89",
            "host": "10.0.0.9",
            "severity": "high",
            "service": "http",
        },
        {
            "title": "Reflected XSS",
            "cwe": "CWE-79",
            "host": "10.0.0.5",
            "severity": "low",
        },
        {
            "title": "SQL injection in reporting",
            "cwe": "CWE-89",
            "host": "10.0.0.9",
            "severity": "high",
        },
    ]
    result = find_similar(target, candidates)
    assert result["summary"]["candidate_count"] == 3
    assert result["matches"][0]["index"] == 0
    assert result["matches"][0]["cwe_match"] is True
    assert result["matches"][0]["host_match"] is True
    assert result["matches"][0]["score"] > result["matches"][-1]["score"]
    assert "sql" in result["matches"][0]["shared_terms"]
    assert any("same CWE" in reason for reason in result["matches"][0]["reasons"])

    filtered = find_similar(target, candidates, threshold=0.9)
    assert filtered["summary"]["matched"] == 1
    assert filtered["matches"][0]["index"] == 0

    limited = find_similar(target, candidates, limit=1)
    assert len(limited["matches"]) == 1


def test_find_similar_validation() -> None:
    with pytest.raises(ValueError, match="target finding required"):
        find_similar({}, [])
    with pytest.raises(ValueError, match="candidates must be a list"):
        find_similar({"title": "x"}, "nope")
    with pytest.raises(ValueError, match="threshold"):
        find_similar({"title": "x"}, [], threshold=2.0)
    with pytest.raises(ValueError, match=r"candidates\[0\] must be an object"):
        find_similar({"title": "x"}, ["nope"])


def test_sandbox_results_are_canned_and_deterministic() -> None:
    assert sandbox_answer() == sandbox_answer()
    assert sandbox_answer()["sandbox"] is True
    assert sandbox_similar() == sandbox_similar()
    assert sandbox_similar()["sandbox"] is True
    json.dumps(sandbox_answer())
    json.dumps(sandbox_similar())


def _client(tmp_path: Any, monkeypatch: Any, sandbox: bool) -> Any:
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1" if sandbox else "0")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    import routers.engagement as eng_router

    eng_router._store = None
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_router_sandbox_query_and_similar(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]

    query = client.post(
        f"/api/engagement/{engagement['id']}/query",
        json={"question": "how many hosts are in scope?"},
    )
    assert query.status_code == 200
    body = query.json()
    assert body["sandbox"] is True
    assert body["intent"] == "count_hosts"

    assert (
        client.post(
            f"/api/engagement/{engagement['id']}/query", json={"question": ""}
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/engagement/nope/query", json={"question": "how many hosts?"}
        ).status_code
        == 404
    )

    similar = client.post(
        f"/api/engagement/{engagement['id']}/similar",
        json={"finding": {"title": "SQL injection", "cwe": "CWE-89"}},
    )
    assert similar.status_code == 200
    assert similar.json()["sandbox"] is True
    assert (
        client.post(f"/api/engagement/{engagement['id']}/similar", json={}).status_code
        == 400
    )
    assert (
        client.post(
            "/api/engagement/nope/similar", json={"finding": {"title": "x"}}
        ).status_code
        == 404
    )


def test_router_real_query_and_similar_against_store(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    engagement = client.post(
        "/api/engagement",
        json={"name": "offline", "scope": ["10.0.0.0/24"]},
    ).json()

    report = {
        "hosts": [
            {
                "address": "10.0.0.5",
                "services": [
                    {"port": 22, "proto": "tcp", "service": "ssh", "state": "open"},
                    {"port": 80, "proto": "tcp", "service": "http", "state": "open"},
                ],
            },
            {
                "address": "10.0.0.9",
                "services": [
                    {"port": 22, "proto": "tcp", "service": "ssh", "state": "open"},
                ],
            },
        ],
        "vulns": [
            {
                "host": "10.0.0.9",
                "name": "SQL injection in login",
                "severity": "high",
                "cwe": "CWE-89",
            },
            {
                "host": "10.0.0.5",
                "name": "Reflected XSS",
                "severity": "low",
                "cwe": "CWE-79",
            },
        ],
    }
    ingested = client.post(f"/api/engagement/{engagement['id']}/ingest", json=report)
    assert ingested.status_code == 200

    query = client.post(
        f"/api/engagement/{engagement['id']}/query",
        json={"question": "which hosts run ssh?"},
    )
    assert query.status_code == 200
    body = query.json()
    assert body["sandbox"] is False
    assert body["intent"] == "list_hosts"
    assert {h["host"] for h in body["data"]["hosts"]} == {"10.0.0.5", "10.0.0.9"}

    scope = client.post(
        f"/api/engagement/{engagement['id']}/query",
        json={"question": "is 10.0.0.9 in scope?"},
    )
    assert scope.json()["data"]["in_scope"] is True

    similar = client.post(
        f"/api/engagement/{engagement['id']}/similar",
        json={
            "finding": {
                "title": "SQL injection in login",
                "cwe": "CWE-89",
                "host": "10.0.0.9",
                "severity": "high",
            },
            "threshold": 0.3,
        },
    )
    assert similar.status_code == 200
    body = similar.json()
    assert body["sandbox"] is False
    assert body["matches"][0]["name"] == "SQL injection in login"
    assert body["matches"][0]["cwe_match"] is True

    supplied = client.post(
        f"/api/engagement/{engagement['id']}/similar",
        json={
            "finding": {"title": "SQL injection", "cwe": "CWE-89"},
            "candidates": [{"title": "SQL injection elsewhere", "cwe": "CWE-89"}],
        },
    )
    assert supplied.status_code == 200
    assert supplied.json()["summary"]["candidate_count"] == 1
