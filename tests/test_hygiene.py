"""Backlog #4: credential hygiene report."""

from __future__ import annotations

from typing import Any

import pytest
from services import creds as creds_module
from services.engagement import EngagementStore
from services.hygiene import _default_pairs, _is_weak, hygiene_report


def _store(tmp_path: Any) -> Any:
    return EngagementStore(tmp_path / "hygiene.db")


def _eng(store: Any) -> Any:
    return store.create_engagement("acme", ["10.0.0.0/24"])


@pytest.mark.parametrize(
    ("password", "expected"),
    [
        ("", True),
        ("abc", True),
        ("hunter2", True),
        ("password", True),
        ("PASSWORD", True),
        (" password ", True),
        ("12345678", True),
        ("abcdefgh", False),
        ("raspberry", False),
        ("s3cure!P@ssw0rd-2024", False),
    ],
)
def test_is_weak_flags_short_and_common(password: str, expected: bool) -> None:
    assert _is_weak(password) is expected


def test_default_pairs_reads_archive_pass_field() -> None:
    """creds.json stores the secret under ``pass``, not ``password``."""
    pairs = _default_pairs()
    assert ("root", "toor") in pairs
    assert ("pi", "raspberry") in pairs


def test_default_pairs_empty_when_archive_fails(monkeypatch: Any) -> None:
    def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("archive unavailable")

    monkeypatch.setattr(creds_module, "CredArchive", boom)
    assert _default_pairs() == set()


def test_default_pairs_accepts_both_keys_and_skips_empty(monkeypatch: Any) -> None:
    class _Archive:
        def __init__(self, path: Any = None) -> None:
            self.universal = [
                {"user": "u1", "pass": "p1"},
                {"user": "u2", "password": "p2"},
                {"user": "", "pass": ""},
            ]
            self.vendors = [{"creds": [{"user": "", "pass": "v"}]}]

    monkeypatch.setattr(creds_module, "CredArchive", _Archive)
    assert _default_pairs() == {("u1", "p1"), ("u2", "p2"), ("", "v")}


def test_reuse_detected(tmp_path: Any) -> None:
    store, eng = _store(tmp_path), None
    eng = _eng(store)
    for host in ("10.0.0.5", "10.0.0.9"):
        store.record_credential(
            eng["id"],
            "root",
            "s3cure!P@ssw0rd-2024",
            "ssh",
            origin_host=host,
            origin_port=22,
            verified=True,
        )
    out = hygiene_report(store, eng["id"])
    assert out["summary"]["reuse"] == 1
    assert out["summary"]["score"] < 100
    assert any(f["kind"] == "reuse" for f in out["findings"])


def test_no_findings_for_unique_strong(tmp_path: Any) -> None:
    store = _store(tmp_path)
    eng = _eng(store)
    store.record_credential(
        eng["id"],
        "ops",
        "s3cure!P@ssw0rd-2024",
        "ssh",
        origin_host="10.0.0.5",
        origin_port=22,
        verified=True,
    )
    out = hygiene_report(store, eng["id"])
    assert out["summary"]["findings"] == 0
    assert out["summary"]["score"] == 100


def test_weak_credential_finding(tmp_path: Any) -> None:
    store = _store(tmp_path)
    eng = _eng(store)
    store.record_credential(
        eng["id"],
        "hunter",
        "hunter2",
        "ssh",
        origin_host="10.0.0.8",
        origin_port=22,
        verified=True,
    )
    out = hygiene_report(store, eng["id"])
    assert [(f["kind"], f["user"]) for f in out["findings"]] == [("weak", "hunter")]
    finding = out["findings"][0]
    assert finding["severity"] == "medium"
    assert finding["hosts"] == ["10.0.0.8"]
    assert out["summary"] == {
        "verified_credentials": 1,
        "findings": 1,
        "reuse": 0,
        "weak": 1,
        "default": 0,
        "score": 95,
    }


def test_default_credential_finding(tmp_path: Any) -> None:
    store = _store(tmp_path)
    eng = _eng(store)
    store.record_credential(
        eng["id"],
        "pi",
        "raspberry",
        "ssh",
        origin_host="10.0.0.7",
        origin_port=22,
        verified=True,
    )
    out = hygiene_report(store, eng["id"])
    assert [(f["kind"], f["user"]) for f in out["findings"]] == [("default", "pi")]
    finding = out["findings"][0]
    assert finding["severity"] == "high"
    assert finding["hosts"] == ["10.0.0.7"]
    assert out["summary"]["default"] == 1
    assert out["summary"]["weak"] == 0
    assert out["summary"]["score"] == 95


def test_findings_sorted_and_scored(tmp_path: Any) -> None:
    store = _store(tmp_path)
    eng = _eng(store)
    for host in ("10.0.0.5", "10.0.0.9"):
        store.record_credential(
            eng["id"],
            "alice",
            "s3cure!P@ssw0rd-2024",
            "ssh",
            origin_host=host,
            origin_port=22,
            verified=True,
        )
    store.record_credential(
        eng["id"],
        "pi",
        "raspberry",
        "ssh",
        origin_host="10.0.0.7",
        origin_port=22,
        verified=True,
    )
    store.record_credential(
        eng["id"],
        "hunter",
        "hunter2",
        "ssh",
        origin_host="10.0.0.8",
        origin_port=22,
        verified=True,
    )
    out = hygiene_report(store, eng["id"])
    assert [(f["kind"], f["user"]) for f in out["findings"]] == [
        ("reuse", "alice"),
        ("default", "pi"),
        ("weak", "hunter"),
    ]
    assert out["summary"] == {
        "verified_credentials": 3,
        "findings": 3,
        "reuse": 1,
        "weak": 1,
        "default": 1,
        "score": 80,
    }


def test_unverified_credentials_are_ignored(tmp_path: Any) -> None:
    store = _store(tmp_path)
    eng = _eng(store)
    store.record_credential(
        eng["id"],
        "hunter",
        "hunter2",
        "ssh",
        origin_host="10.0.0.8",
        origin_port=22,
        verified=False,
    )
    out = hygiene_report(store, eng["id"])
    assert out["summary"] == {
        "verified_credentials": 0,
        "findings": 0,
        "reuse": 0,
        "weak": 0,
        "default": 0,
        "score": 100,
    }
    assert out["findings"] == []


def test_hygiene_router(tmp_path: Any, monkeypatch: Any) -> None:
    from contextlib import asynccontextmanager

    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1")
    import main as main_module
    from routers import engagement as eng_router

    store = EngagementStore(tmp_path / "hygiene-router.db")
    monkeypatch.setattr(eng_router, "get_store", lambda: store)

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    c = TestClient(main_module.app)
    status = c.post("/api/engagement/sandbox-seed")
    assert status.status_code == 200
    eid = status.json()["engagement"]["id"]
    r = c.get(f"/api/engagement/{eid}/hygiene")
    assert r.status_code == 200
    body = r.json()
    assert body["summary"]["reuse"] >= 1
    assert c.get("/api/engagement/nope/hygiene").status_code == 404
