"""Extra coverage for the pure next-move ranking logic.

These tests use a tiny in-memory store so every branch can be exercised
without a database, network access or a live Metasploit daemon.
"""

from __future__ import annotations

from typing import Any

from services import next_move


class _FakeStore:
    def __init__(
        self,
        *,
        assets: list[dict[str, Any]] | None = None,
        services: list[dict[str, Any]] | None = None,
        vulns: list[dict[str, Any]] | None = None,
        credentials: list[dict[str, Any]] | None = None,
    ) -> None:
        self._assets = assets or []
        self._services = services or []
        self._vulns = vulns or []
        self._credentials = credentials or []

    def get_engagement(self, engagement_id: str) -> dict[str, Any]:
        return {"id": engagement_id}

    def assets(self, engagement_id: str) -> list[dict[str, Any]]:
        return self._assets

    def services(
        self, engagement_id: str, host: str | None = None
    ) -> list[dict[str, Any]]:
        return self._services

    def vulns(self, engagement_id: str) -> list[dict[str, Any]]:
        return self._vulns

    def credentials(self, engagement_id: str) -> list[dict[str, Any]]:
        return self._credentials

    def list_crown_jewels(self, engagement_id: str) -> list[dict[str, Any]]:
        return []


def test_next_move_attack_path_priorities_and_fallbacks(monkeypatch):
    import services.attack_paths as attack_paths

    paths = {
        "paths": [
            {
                "score": 87,
                "entry": "10.0.0.5",
                "crown_jewel_label": "Domain Controller",
                "crown_jewel_host": "10.0.0.9",
                "hops": 2,
                "techniques": ["T1078", "T1021"],
            },
            {
                "score": None,
                "entry": "10.0.0.6",
                "crown_jewel_host": "10.0.0.9",
                "hops": 1,
                "techniques": None,
            },
        ]
    }
    monkeypatch.setattr(attack_paths, "compute_attack_paths", lambda store, eid: paths)

    moves = next_move._candidate_actions(_FakeStore(), "eng")

    assert [m["kind"] for m in moves] == ["attack_path", "attack_path"]
    assert moves[0]["priority"] == 174.0
    assert "Domain Controller" in moves[0]["title"]
    assert "via 10.0.0.5" in moves[0]["title"]
    assert "T1078, T1021" in moves[0]["rationale"]
    assert moves[1]["priority"] == 0.0
    assert "via 10.0.0.6" in moves[1]["title"]
    assert "techniques: n/a" in moves[1]["rationale"]


def test_next_move_cve_with_module_and_verified_credential():
    store = _FakeStore(
        vulns=[
            {
                "host": "10.0.0.5",
                "name": "Critical RCE",
                "severity": "critical",
                "module": "exploit/critical",
                "port": 22,
            },
            {
                "host": "10.0.0.5",
                "name": "Odd severity",
                "severity": "weird",
                "module": "exploit/odd",
            },
            {
                "host": "10.0.0.5",
                "name": "No module",
                "severity": "high",
                "module": None,
            },
        ],
        credentials=[
            {
                "verified": True,
                "user": "admin",
                "password": "pw",
                "service": "ssh",
                "hosts": [{"host": "10.0.0.5"}],
            }
        ],
    )

    moves = next_move._candidate_actions(store, "eng")

    assert [m["kind"] for m in moves] == ["exploit", "exploit"]
    assert moves[0]["priority"] == 120 * 9.8
    assert moves[1]["priority"] == 120 * 5.0
    assert all("verified credential exists" in m["rationale"] for m in moves)
    assert all("No module" not in m["title"] for m in moves)


def test_next_move_default_credential_edge_cases():
    store = _FakeStore(
        services=[
            {"host": "10.0.0.5", "service": "ssh", "state": "closed", "port": 22},
            {
                "host": "10.0.0.5",
                "service": "ssh",
                "state": "open",
                "port": "not-a-port",
            },
            {"host": "10.0.0.6", "service": "ssh", "state": "open", "port": 3137},
            {"host": None, "service": "ssh", "state": "open", "port": 22},
            {"host": "127.0.0.1", "service": "ssh", "state": "open", "port": 22},
            {"host": "10.0.0.7", "service": "ssh", "state": "open", "port": 22},
            {"host": "10.0.0.7", "service": "ftp", "state": "open", "port": 21},
            {"host": "10.0.0.8", "service": "http", "state": "open", "port": 80},
        ],
    )

    moves = next_move._candidate_actions(store, "eng")

    creds = [m for m in moves if m["kind"] == "default_creds"]
    assert [m["host"] for m in creds] == ["10.0.0.5", "10.0.0.7"]
    assert creds[0]["port"] == "not-a-port"
    assert creds[1]["port"] == 22


def test_next_move_recon_requires_an_open_service():
    store = _FakeStore(
        assets=[
            {"host": "10.0.0.5", "services": []},
            {
                "host": "10.0.0.6",
                "services": [{"port": 22, "service": "ssh", "state": "closed"}],
            },
            {
                "host": "10.0.0.7",
                "services": [{"port": 22, "service": "ssh", "state": "open"}],
            },
        ],
    )

    moves = next_move._candidate_actions(store, "eng")

    recon = [m for m in moves if m["kind"] == "recon"]
    assert [m["host"] for m in recon] == ["10.0.0.7"]


def test_next_move_fuzz_target_discovery_edge_cases():
    store = _FakeStore(
        assets=[
            {
                "host": "10.0.0.5",
                "services": [{"port": None, "service": "http", "state": "open"}],
            },
            {
                "host": "10.0.0.6",
                "services": [{"port": 80, "service": "http", "state": "closed"}],
            },
            {
                "host": "10.0.0.7",
                "services": [{"port": "nope", "service": "http", "state": "open"}],
            },
            {
                "host": "127.0.0.1",
                "services": [{"port": 80, "service": "http", "state": "open"}],
            },
            {
                "host": "10.0.0.8",
                "hostname": "vulnlab-01",
                "services": [{"port": 8080, "service": "ssh", "state": "open"}],
            },
        ],
    )

    moves = next_move._candidate_actions(store, "eng")

    fuzz = [m for m in moves if m["kind"] == "fuzz"]
    assert len(fuzz) == 1
    assert fuzz[0]["target"] == "10.0.0.8:8080"
    assert fuzz[0]["host"] == "10.0.0.8"


def test_next_move_default_cred_skips_host_with_verified_credential():
    store = _FakeStore(
        services=[{"host": "10.0.0.9", "service": "ssh", "state": "open", "port": 22}],
        credentials=[
            {
                "verified": True,
                "user": "admin",
                "password": "pw",
                "service": "ssh",
                "hosts": [{"host": "10.0.0.9"}],
            }
        ],
    )

    moves = next_move._candidate_actions(store, "eng")

    assert [m for m in moves if m["kind"] == "default_creds"] == []


class _ExplodingCredentialsStore(_FakeStore):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.credential_calls = 0

    def credentials(self, engagement_id: str) -> list[dict[str, Any]]:
        self.credential_calls += 1
        if self.credential_calls == 1:
            raise RuntimeError("credential backend offline")
        return []


def test_next_move_survives_credential_lookup_failure():
    store = _ExplodingCredentialsStore(
        vulns=[
            {
                "host": "10.0.0.5",
                "name": "RCE",
                "severity": "high",
                "module": "exploit/rce",
            }
        ]
    )

    moves = next_move._candidate_actions(store, "eng")

    assert [m["kind"] for m in moves] == ["exploit"]
    assert "verified credential exists" not in moves[0]["rationale"]
    assert store.credential_calls == 1
