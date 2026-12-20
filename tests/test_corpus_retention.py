"""Next up: corpus retention plan — deterministic keep/drop, never deletes."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from services import corpus
from services.corpus_retention import (
    MAX_DIGEST_ROWS,
    MAX_MANIFEST_ENTRIES,
    MAX_REPORTED_ERRORS,
    RETENTION_DIGEST_FILENAME,
    plan_retention,
    render_digest,
)

A = "a" * 64
B = "b" * 64
C = "c" * 64
D = "d" * 64


def _entry(sha: str, size: int, created: float = 0.0, name: str = "") -> dict[str, Any]:
    return {"sha": sha, "size": size, "created": created, "name": name}


def test_count_cap_oldest_first_keeps_newest_and_names_drops() -> None:
    manifest = [
        _entry(A, 10, created=100, name="oldest"),
        _entry(B, 20, created=200, name="middle"),
        _entry(C, 30, created=300, name="newest"),
    ]
    out = plan_retention(manifest, max_entries=2)
    assert out["caps"] == {
        "max_entries": 2,
        "max_bytes": None,
        "order": "oldest",
    }
    assert out["before"] == {"count": 3, "bytes": 60}
    assert out["kept"] == {"count": 2, "bytes": 50}
    assert out["dropped"] == {"count": 1, "bytes": 10}
    assert out["freed_bytes"] == 10
    assert out["over_cap"] == {"entries": 1, "bytes": 0}
    # Keep-priority is newest first, so the keep list is in that order.
    assert [row["sha"] for row in out["keep"]] == [C, B]
    assert out["drop"] == [
        {
            "sha": A,
            "name": "oldest",
            "size": 10,
            "created": 100.0,
            "reason": "max_entries",
        }
    ]
    assert out["changed"] is True
    assert out["read_only"] is True
    assert out["errors"] == [] and out["error_count"] == 0


def test_newest_order_evicts_newest_and_keeps_oldest() -> None:
    manifest = [
        _entry(A, 10, created=100),
        _entry(B, 20, created=200),
        _entry(C, 30, created=300),
    ]
    out = plan_retention(manifest, max_entries=1, order="newest")
    assert out["caps"]["order"] == "newest"
    assert [row["sha"] for row in out["keep"]] == [A]
    assert [row["sha"] for row in out["drop"]] == [B, C]
    assert all(row["reason"] == "max_entries" for row in out["drop"])


def test_same_timestamp_tie_breaks_by_sha_deterministically() -> None:
    manifest = [
        _entry(C, 3, created=5),
        _entry(A, 1, created=5),
        _entry(B, 2, created=5),
    ]
    first = plan_retention(manifest, max_entries=2)
    second = plan_retention(list(reversed(manifest)), max_entries=2)
    assert first == second
    # Newest-first keep priority at equal timestamps is reverse SHA order.
    assert [row["sha"] for row in first["keep"]] == [C, B]
    assert [row["sha"] for row in first["drop"]] == [A]


def test_byte_cap_reports_per_row_overflow_and_over_cap_bytes() -> None:
    manifest = [
        _entry(A, 10, created=100, name="old"),
        _entry(B, 20, created=200, name="mid"),
        _entry(C, 30, created=300, name="new"),
    ]
    out = plan_retention(manifest, max_bytes=35)
    # Newest first: C(30) fits, B(20) would overflow 35 by 15, A(10) by 5.
    assert [row["sha"] for row in out["keep"]] == [C]
    assert out["kept"] == {"count": 1, "bytes": 30}
    assert out["drop"] == [
        {
            "sha": B,
            "name": "mid",
            "size": 20,
            "created": 200.0,
            "reason": "max_bytes",
            "overflow_bytes": 15,
        },
        {
            "sha": A,
            "name": "old",
            "size": 10,
            "created": 100.0,
            "reason": "max_bytes",
            "overflow_bytes": 5,
        },
    ]
    assert out["over_cap"] == {"entries": 0, "bytes": 25}
    assert out["freed_bytes"] == 30
    assert out["changed"] is True


def test_combined_caps_apply_entry_cap_before_bytes() -> None:
    manifest = [
        _entry(A, 10, created=100),
        _entry(B, 20, created=200),
        _entry(C, 30, created=300),
        _entry(D, 5, created=400),
    ]
    out = plan_retention(manifest, max_entries=3, max_bytes=25)
    # The entry cap keeps the newest three (D, C, B) and drops A; the byte
    # budget then checks those three in keep-priority order: D fits, C
    # overflows 25 by 10, B fits exactly.
    assert [row["sha"] for row in out["keep"]] == [D, B]
    assert out["kept"] == {"count": 2, "bytes": 25}
    reasons = {row["sha"]: row["reason"] for row in out["drop"]}
    assert reasons == {C: "max_bytes", A: "max_entries"}
    assert out["dropped"] == {"count": 2, "bytes": 40}
    assert out["over_cap"] == {"entries": 1, "bytes": 40}


def test_zero_caps_drop_everything_and_no_cap_is_rejected() -> None:
    manifest = [_entry(A, 10), _entry(B, 5)]
    by_entries = plan_retention(manifest, max_entries=0)
    assert by_entries["keep"] == []
    assert by_entries["dropped"] == {"count": 2, "bytes": 15}
    by_bytes = plan_retention(manifest, max_bytes=0)
    assert by_bytes["keep"] == []
    assert all(row["overflow_bytes"] == row["size"] for row in by_bytes["drop"])
    assert by_bytes["over_cap"] == {"entries": 0, "bytes": 15}
    with pytest.raises(ValueError, match="max_entries or max_bytes"):
        plan_retention(manifest)


def test_manifest_envelope_duplicates_errors_and_bounds() -> None:
    manifest = {
        "entries": [
            _entry(A, 10, created=1),
            _entry(A, 10, created=1),
            "nope",
            {"sha": "zz"},
            {"sha": B, "size": -1},
            {"sha": C, "size": 5, "created": "later"},
            {"sha": D, "size": 5, "created": 2, "name": "ok"},
        ]
    }
    out = plan_retention(manifest, max_entries=1)
    assert out["before"] == {"count": 2, "bytes": 15}
    assert out["duplicates"] == {"entries": 1, "shas": [A]}
    assert out["error_count"] == 4
    assert out["errors"] == [
        "manifest[2]: not an object",
        "manifest[3]: sha must be a 64-char hex digest",
        "manifest[4]: size must be a non-negative integer",
        "manifest[5]: created must be a finite number",
    ]
    assert out["errors_truncated"] is False
    assert [row["sha"] for row in out["keep"]] == [D]

    many = plan_retention(
        [{"sha": "bad"}] * (MAX_REPORTED_ERRORS + 2),
        max_entries=1,
    )
    assert many["error_count"] == MAX_REPORTED_ERRORS + 2
    assert len(many["errors"]) == MAX_REPORTED_ERRORS
    assert many["errors_truncated"] is True
    assert many["before"] == {"count": 0, "bytes": 0}
    assert many["changed"] is False


def test_validation_rejects_bad_caps_order_and_manifest_shape() -> None:
    with pytest.raises(ValueError, match="order"):
        plan_retention([], max_entries=1, order="random")
    with pytest.raises(ValueError, match="max_entries"):
        plan_retention([], max_entries=-1)
    with pytest.raises(ValueError, match="max_bytes"):
        plan_retention([], max_bytes=True)
    with pytest.raises(ValueError, match="entries"):
        plan_retention({"other": []}, max_entries=1)
    with pytest.raises(ValueError, match="entries"):
        plan_retention("bad", max_entries=1)
    with pytest.raises(ValueError, match="exceeds"):
        plan_retention([_entry(A, 1)] * (MAX_MANIFEST_ENTRIES + 1), max_entries=1)


def test_empty_manifest_is_unchanged_plan() -> None:
    out = plan_retention({"entries": []}, max_entries=5)
    assert out["before"] == out["kept"] == out["dropped"] == {"count": 0, "bytes": 0}
    assert out["keep"] == [] and out["drop"] == []
    assert out["changed"] is False and out["freed_bytes"] == 0


def test_digest_reports_caps_totals_drops_and_overflow() -> None:
    manifest = [
        _entry(A, 10, created=100, name="old"),
        _entry(B, 20, created=200, name="mid"),
        _entry(C, 30, created=300, name="new"),
    ]
    digest = render_digest(plan_retention(manifest, max_bytes=35))

    assert digest.startswith("# Corpus retention plan\n")
    assert "- Order: oldest (keeps newest)" in digest
    assert "- Caps: max_entries=none, max_bytes=35 B" in digest
    assert "- Before: 3 seed(s), 60 B" in digest
    assert "- Kept: 1 seed(s), 30 B" in digest
    assert "- Dropped: 2 seed(s), 30 B" in digest
    assert "- Freed: 30 B" in digest
    assert "- Over cap: 0 entry(s), 25 B" in digest
    assert "- Changed: yes" in digest
    assert "- Read-only: yes — nothing is deleted" in digest
    assert "## Dropped (2)" in digest
    assert f"`{B[:12]}`" in digest and "| 20 B | max_bytes | 15 B | mid |" in digest
    assert f"`{A[:12]}`" in digest and "| 10 B | max_bytes | 5 B | old |" in digest
    assert "No malformed rows." in digest


def test_digest_for_an_unchanged_plan() -> None:
    digest = render_digest(plan_retention({"entries": []}, max_entries=5))
    assert "- Caps: max_entries=5, max_bytes=none" in digest
    assert "- Changed: no" in digest
    assert "## Dropped (0)" in digest
    assert "No seeds dropped." in digest
    assert "- Entries: 0 duplicate row(s)" in digest
    assert "- SHAs: 0" in digest


def test_digest_reports_order_duplicates_skipped_rows_and_truncated_errors() -> None:
    plan = plan_retention(
        {"entries": [_entry(A, 1, created=1), _entry(A, 1, created=1)]},
        max_entries=0,
        order="newest",
    )
    digest = render_digest(plan)
    assert "- Order: newest (keeps oldest)" in digest
    assert "## Duplicates" in digest
    assert "- Entries: 1 duplicate row(s)" in digest
    assert "- SHAs: 1" in digest

    bad = plan_retention([{"sha": "bad"}] * (MAX_REPORTED_ERRORS + 2), max_entries=1)
    digest = render_digest(bad)
    assert f"## Skipped rows ({MAX_REPORTED_ERRORS + 2})" in digest
    assert "- manifest[0]: sha must be a 64-char hex digest" in digest
    assert "- … 2 more omitted" in digest


def test_digest_bounds_rows_neutralises_names_and_is_deterministic() -> None:
    manifest = [
        _entry(f"{i:064x}", 1, created=i, name=f"pipe|name`{i}")
        for i in range(MAX_DIGEST_ROWS + 3)
    ]
    plan = plan_retention(manifest, max_entries=0)
    digest = render_digest(plan)
    assert f"## Dropped ({MAX_DIGEST_ROWS + 3})" in digest
    assert "… | 3 more row(s) omitted | | | |" in digest
    assert "pipe\\|name'42" in digest
    assert "pipe|name" not in digest
    assert digest == render_digest(plan)
    # Re-rendering an equal plan from a different input order is byte-identical.
    assert digest == render_digest(
        plan_retention(list(reversed(manifest)), max_entries=0)
    )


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


def test_corpus_retention_router(tmp_path: Any, monkeypatch: Any) -> None:
    c = _client(tmp_path, monkeypatch)
    assert c.post("/api/corpus/retention", json={}).status_code == 400
    assert c.post("/api/corpus/retention", json={"max_entries": -1}).status_code == 400
    assert (
        c.post(
            "/api/corpus/retention", json={"max_entries": 1, "order": "bad"}
        ).status_code
        == 400
    )
    assert (
        c.post(
            "/api/corpus/retention", json={"manifest": {"x": 1}, "max_entries": 1}
        ).status_code
        == 400
    )
    assert (
        c.post(
            "/api/corpus/retention", json={"manifest": "bad", "max_entries": 1}
        ).status_code
        == 422
    )

    seed = c.post("/api/corpus", json={"data": "AAAA", "name": "a"}).json()
    sha = seed["sha"]

    def _no_reads(_sha: str) -> bytes | None:
        raise AssertionError("corpus retention must never read seed bytes")

    def _no_deletes(_sha: str) -> bool:
        raise AssertionError("corpus retention must never delete entries")

    monkeypatch.setattr(corpus, "read_bytes", _no_reads)
    monkeypatch.setattr(corpus, "delete_entry", _no_deletes)

    # No manifest supplied -> plan against the live corpus.
    r = c.post("/api/corpus/retention", json={"max_entries": 0})
    assert r.status_code == 200
    body = r.json()
    assert body["read_only"] is True
    assert [row["sha"] for row in body["drop"]] == [sha]
    assert body["drop"][0]["reason"] == "max_entries"
    assert c.get("/api/corpus").json()["count"] == 1

    # Explicit manifest (a store entry is ignored when one is supplied).
    other = "e" * 64
    r = c.post(
        "/api/corpus/retention",
        json={
            "manifest": {"entries": [_entry(other, 8, created=10, name="old")]},
            "max_bytes": 4,
            "order": "newest",
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["caps"]["order"] == "newest"
    assert [row["sha"] for row in body["drop"]] == [other]
    assert body["drop"][0]["reason"] == "max_bytes"
    assert body["drop"][0]["overflow_bytes"] == 4
    assert body["freed_bytes"] == 8
    assert c.get("/api/corpus").json()["count"] == 1


def test_corpus_retention_digest_router(tmp_path: Any, monkeypatch: Any) -> None:
    c = _client(tmp_path, monkeypatch)
    assert c.post("/api/corpus/retention/digest", json={}).status_code == 400
    assert (
        c.post("/api/corpus/retention/digest", json={"max_entries": -1}).status_code
        == 400
    )
    assert (
        c.post(
            "/api/corpus/retention/digest",
            json={"max_entries": 1, "order": "bad"},
        ).status_code
        == 400
    )
    assert (
        c.post(
            "/api/corpus/retention/digest",
            json={"manifest": {"x": 1}, "max_entries": 1},
        ).status_code
        == 400
    )
    assert (
        c.post(
            "/api/corpus/retention/digest",
            json={"manifest": "bad", "max_entries": 1},
        ).status_code
        == 422
    )

    seed = c.post("/api/corpus", json={"data": "CCCC", "name": "c"}).json()
    sha = seed["sha"]

    def _no_reads(_sha: str) -> bytes | None:
        raise AssertionError("corpus retention digest must never read seed bytes")

    def _no_deletes(_sha: str) -> bool:
        raise AssertionError("corpus retention digest must never delete entries")

    monkeypatch.setattr(corpus, "read_bytes", _no_reads)
    monkeypatch.setattr(corpus, "delete_entry", _no_deletes)

    # No manifest supplied -> plan against the live corpus, rendered as Markdown.
    r = c.post("/api/corpus/retention/digest", json={"max_entries": 0})
    assert r.status_code == 200
    body = r.json()
    assert body["filename"] == RETENTION_DIGEST_FILENAME
    assert body["changed"] is True
    assert body["freed_bytes"] == 4
    assert body["dropped_count"] == 1 and body["kept_count"] == 0
    assert "# Corpus retention plan" in body["markdown"]
    assert f"`{sha[:12]}`" in body["markdown"]
    assert "max_entries" in body["markdown"]
    assert c.get("/api/corpus").json()["count"] == 1

    other = "e" * 64
    r = c.post(
        "/api/corpus/retention/digest",
        json={
            "manifest": {"entries": [_entry(other, 8, created=10, name="old")]},
            "max_bytes": 4,
            "order": "newest",
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert "- Order: newest (keeps oldest)" in body["markdown"]
    assert "| 8 B | max_bytes | 4 B | old |" in body["markdown"]
    assert body["freed_bytes"] == 8
    assert body["dropped_count"] == 1
    assert c.get("/api/corpus").json()["count"] == 1


def test_corpus_retention_ui_contract() -> None:
    web = Path(__file__).resolve().parent.parent / "h4k" / "web"
    html = (web / "index.html").read_text()
    app = (web / "app.js").read_text()
    for ident in (
        "corpus-max-entries",
        "corpus-max-bytes",
        "corpus-order",
        "btn-corpus-retention",
        "btn-corpus-retention-digest",
    ):
        assert f'id="{ident}"' in html
    assert 'data-cmd="corpus-retention"' in html
    assert 'data-cmd="corpus-retention-digest"' in html
    assert "/api/corpus/retention" in app
    assert "/api/corpus/retention/digest" in app
    assert "corpusRetention" in app
    assert "corpusRetentionDigest" in app
    assert "read-only" in html
