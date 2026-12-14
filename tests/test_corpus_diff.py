"""Next up: corpus snapshot diff — compare manifests without seed bytes."""

from __future__ import annotations

from typing import Any

import pytest
from services import corpus
from services.corpus_diff import (
    MAX_DIGEST_ROWS,
    MAX_MANIFEST_ENTRIES,
    MAX_REPORTED_ERRORS,
    diff_manifests,
    render_digest,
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


def test_digest_reports_growth_and_shrinkage() -> None:
    before = [_entry(B, 20, "gone"), _entry(C, 30, "resize")]
    after = [_entry(C, 45, "resize"), _entry(D, 5, "new")]
    report = diff_manifests(before, after)
    digest = render_digest(report)

    assert digest.startswith("# Corpus growth digest\n")
    assert "- Before: 2 seed(s), 50 B" in digest
    assert "- After: 2 seed(s), 50 B" in digest
    assert "- Delta: 0 seed(s), 0 B" in digest
    assert "- Changed: yes" in digest
    assert "## Added (1)" in digest
    assert f"`{D[:12]}`" in digest and "new" in digest
    assert "## Removed (1)" in digest
    assert f"`{B[:12]}`" in digest and "gone" in digest
    assert "## Resized (1)" in digest
    assert "| 30 B | 45 B | 15 B | resize |" in digest
    assert "## Duplicates" in digest
    assert "- Before: 0 duplicate row(s)" in digest
    assert "No malformed rows." in digest


def test_digest_for_an_unchanged_manifest() -> None:
    digest = render_digest(
        diff_manifests([_entry(A, 10, "keep")], [_entry(A, 10, "keep")])
    )
    assert "- Changed: no" in digest
    assert "No seeds added." in digest
    assert "No seeds removed." in digest
    assert "No resized seeds." in digest


def test_digest_counts_duplicates_and_skipped_rows() -> None:
    report = diff_manifests(
        {"entries": [_entry(A, 1), _entry(A, 1), "bad", {"sha": "zz"}]},
        {"entries": [_entry(A, 1)] * 3},
    )
    digest = render_digest(report)
    assert "- Before: 1 duplicate row(s)" in digest
    assert "- After: 2 duplicate row(s)" in digest
    assert "## Skipped rows (2)" in digest
    assert "- before[2]: not an object" in digest
    assert "- before[3]: sha must be a 64-char hex digest" in digest


def test_digest_bounds_rows_and_neutralises_names() -> None:
    added = [
        _entry(f"{i:064x}", 1, f"pipe|name`{i}") for i in range(MAX_DIGEST_ROWS + 3)
    ]
    digest = render_digest(diff_manifests(None, added))
    assert "… | 3 more row(s) omitted |" in digest
    assert "pipe\\|name'0" in digest
    # Deterministic: the same report always renders byte-identical Markdown.
    assert digest == render_digest(diff_manifests(None, added))

    resized_shas = [f"{i:064x}" for i in range(MAX_DIGEST_ROWS + 2)]
    resized = render_digest(
        diff_manifests(
            [_entry(sha, 1) for sha in resized_shas],
            [_entry(sha, 2) for sha in resized_shas],
        )
    )
    assert "… | 2 more row(s) omitted | | | |" in resized
    assert "2 more row(s) omitted" in resized


def test_digest_reports_truncated_errors() -> None:
    report = diff_manifests([{"sha": "bad"}] * (MAX_REPORTED_ERRORS + 2), None)
    digest = render_digest(report)
    assert f"## Skipped rows ({MAX_REPORTED_ERRORS + 2})" in digest
    assert "- … 2 more omitted" in digest


def test_corpus_digest_router(tmp_path: Any, monkeypatch: Any) -> None:
    c = _client(tmp_path, monkeypatch)
    assert c.post("/api/corpus/diff/digest", json={}).status_code == 400

    seed = c.post("/api/corpus", json={"data": "BBBB", "name": "b"}).json()
    sha = seed["sha"]

    def _no_reads(_sha: str) -> bytes | None:
        raise AssertionError("corpus digest must never read seed bytes")

    monkeypatch.setattr(corpus, "read_bytes", _no_reads)
    r = c.post("/api/corpus/diff/digest", json={"before": {"entries": []}})
    assert r.status_code == 200
    body = r.json()
    assert body["filename"] == "h4k-corpus-digest.md"
    assert body["changed"] is True
    assert body["count_delta"] == 1 and body["bytes_delta"] == 4
    assert "## Added (1)" in body["markdown"]
    assert sha[:12] in body["markdown"]

    # No changes at all is a valid digest, not an error.
    r = c.post(
        "/api/corpus/diff/digest",
        json={"before": {"entries": []}, "after": {"entries": []}},
    )
    assert r.status_code == 200
    assert r.json()["changed"] is False
    assert "No seeds added." in r.json()["markdown"]

    assert (
        c.post(
            "/api/corpus/diff/digest", json={"before": {"entries": "bad"}}
        ).status_code
        == 400
    )
    assert c.post("/api/corpus/diff/digest", json={"before": "bad"}).status_code == 422
