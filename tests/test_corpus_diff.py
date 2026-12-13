"""Next up: corpus snapshot diff — compare manifests without seed bytes."""

from __future__ import annotations

from typing import Any

import pytest
from services import corpus
from services.corpus_diff import (
    MAX_MANIFEST_ENTRIES,
    MAX_REPORTED_ERRORS,
    diff_manifests,
)

A = "a" * 64
B = "b" * 64
C = "c" * 64
D = "d" * 64


def _entry(sha: str, size: int, name: str = "") -> dict[str, Any]:
    return {"sha": sha, "size": size, "name": name}


def test_added_removed_resized_and_unchanged() -> None:
    before = [
        _entry(A, 10, "keep"),
        _entry(B, 20, "gone"),
        _entry(C, 30, "resize"),
    ]
    after = [
        _entry(C, 45, "resize"),
        _entry(A, 10, "keep"),
        _entry(D, 5, "new"),
    ]
    out = diff_manifests(before, after)

    assert out["changed"] is True
    assert out["before"] == {"count": 3, "bytes": 60}
    assert out["after"] == {"count": 3, "bytes": 60}
    assert out["count_delta"] == 0
    assert out["bytes_delta"] == 0
    assert [row["sha"] for row in out["added"]] == [D]
    assert out["added"][0]["name"] == "new"
    assert [row["sha"] for row in out["removed"]] == [B]
    assert out["resized"] == [
        {
            "sha": C,
            "name": "resize",
            "before_size": 30,
            "after_size": 45,
            "delta": 15,
        }
    ]
    assert out["unchanged"] == 1
    assert out["added_bytes"] == 5
    assert out["removed_bytes"] == 20
    assert out["resized_bytes"] == 15
    assert out["errors"] == [] and out["error_count"] == 0


def test_manifest_envelope_duplicates_and_empty_sides() -> None:
    before = {"entries": [_entry(A, 10), _entry(A, 10), _entry(B, 5)]}
    after = {"entries": [_entry(A, 10)]}
    out = diff_manifests(before, after)

    # Duplicate rows are counted but do not inflate the unique totals.
    assert out["before"] == {"count": 2, "bytes": 15}
    assert out["after"] == {"count": 1, "bytes": 10}
    assert out["duplicates"] == {
        "before": {"entries": 1, "shas": [A]},
        "after": {"entries": 0, "shas": []},
    }
    assert [row["sha"] for row in out["removed"]] == [B]

    empty = diff_manifests(None, None)
    assert empty["changed"] is False
    assert empty["before"] == empty["after"] == {"count": 0, "bytes": 0}
    assert empty["added"] == empty["removed"] == empty["resized"] == []

    # A missing size is a zero-byte seed, not a validation error.
    no_size = diff_manifests([{"sha": D, "size": None}], None)
    assert no_size["removed"] == [{"sha": D, "name": "", "size": 0}]


def test_bad_rows_are_reported_not_fatal() -> None:
    before = [
        "not-an-object",
        _entry("zz", 1),
        {"sha": A, "size": "huge"},
        {"sha": A, "size": -1},
        {"sha": A, "size": True},
        {"sha": B},
        _entry(A, 10, "ok"),
    ]
    out = diff_manifests(before, [_entry(A, 10), _entry(B, 0)])

    assert out["before"]["count"] == 2
    assert out["error_count"] == 5
    assert out["errors_truncated"] is False
    assert out["errors"][0] == "before[0]: not an object"
    assert out["errors"][1].startswith("before[1]: sha must be")
    assert out["errors"][4].endswith("size must be a non-negative integer")
    assert out["unchanged"] == 2


def test_errors_are_capped() -> None:
    rows = [{"sha": "bad"}] * (MAX_REPORTED_ERRORS + 5)
    out = diff_manifests(rows, None)
    assert out["error_count"] == MAX_REPORTED_ERRORS + 5
    assert len(out["errors"]) == MAX_REPORTED_ERRORS
    assert out["errors_truncated"] is True


def test_bad_manifest_shape_rejected() -> None:
    with pytest.raises(ValueError, match="must be a list or an object"):
        diff_manifests({"entry": []}, None)
    with pytest.raises(ValueError, match="entries must be a list"):
        diff_manifests({"entries": "nope"}, None)
    with pytest.raises(ValueError, match="must be a list"):
        diff_manifests("nope", None)
    with pytest.raises(ValueError, match="exceeds"):
        diff_manifests([_entry(A, 1)] * (MAX_MANIFEST_ENTRIES + 1), None)


def test_output_is_sorted_and_deterministic() -> None:
    before = [_entry(D, 1), _entry(C, 2)]
    after = [_entry(B, 3), _entry(A, 4)]
    first = diff_manifests(before, after)
    second = diff_manifests(before, after)
    assert first == second
    assert [row["sha"] for row in first["added"]] == [A, B]
    assert [row["sha"] for row in first["removed"]] == [C, D]


def _client(tmp_path: Any, monkeypatch: Any) -> Any:
    from contextlib import asynccontextmanager

    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_corpus_diff_router(tmp_path: Any, monkeypatch: Any) -> None:
    c = _client(tmp_path, monkeypatch)
    assert c.post("/api/corpus/diff", json={}).status_code == 400

    seed = c.post("/api/corpus", json={"data": "AAAA", "name": "a"}).json()
    sha = seed["sha"]

    # Baseline only: `after` defaults to the live corpus, no bytes are read.
    def _no_reads(_sha: str) -> bytes | None:
        raise AssertionError("corpus diff must never read seed bytes")

    monkeypatch.setattr(corpus, "read_bytes", _no_reads)
    r = c.post("/api/corpus/diff", json={"before": {"entries": []}})
    assert r.status_code == 200
    body = r.json()
    assert [row["sha"] for row in body["added"]] == [sha]
    assert body["after"] == {"count": 1, "bytes": 4}

    # Explicit two-manifest comparison (removed row, no store involved).
    other = "e" * 64
    r = c.post(
        "/api/corpus/diff",
        json={
            "before": {"entries": [_entry(other, 7, "old")]},
            "after": {"entries": [_entry(sha, 4, "a")]},
        },
    )
    assert r.status_code == 200
    assert [row["sha"] for row in r.json()["removed"]] == [other]

    assert (
        c.post("/api/corpus/diff", json={"before": {"entries": "bad"}}).status_code
        == 400
    )
    # A string is not a manifest shape at all: the schema rejects it.
    assert c.post("/api/corpus/diff", json={"before": "bad"}).status_code == 422
