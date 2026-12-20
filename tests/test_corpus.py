"""Backlog #51: corpus sync — shared corpus dir across runs."""

from __future__ import annotations

import base64
import hashlib
import json
import types
from pathlib import Path
from typing import Any

import pytest
from services import corpus
from services.corpus import (
    MAX_ENTRY_BYTES,
    add_entry,
    corpus_dir,
    delete_entry,
    import_bytes_batch,
    list_entries,
    read_bytes,
    read_entry,
)


def test_add_list_get_delete(tmp_path: Any, monkeypatch: Any) -> None:
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    assert list_entries() == {"entries": [], "count": 0, "bytes": 0}
    entry = add_entry(b"AAAA", name="seed-a", source="run-1", tags=["http"])
    sha = hashlib.sha256(b"AAAA").hexdigest()
    assert entry["sha"] == sha and entry["deduped"] is False
    assert read_bytes(sha) == b"AAAA"
    assert read_entry(sha)["name"] == "seed-a"
    # Dedup merges tags instead of storing twice.
    again = add_entry(b"AAAA", tags=["fuzz"])
    assert again["deduped"] is True
    assert sorted(read_entry(sha)["tags"]) == ["fuzz", "http"]
    assert list_entries()["count"] == 1
    assert read_bytes("f" * 64) is None
    assert read_entry("f" * 64) is None
    assert delete_entry(sha) is True
    assert delete_entry(sha) is False
    assert list_entries()["count"] == 0


def test_validation(tmp_path: Any, monkeypatch: Any) -> None:
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    with pytest.raises(ValueError):
        add_entry(b"")
    with pytest.raises(ValueError):
        add_entry(b"x" * (MAX_ENTRY_BYTES + 1))
    with pytest.raises(ValueError):
        read_bytes("../evil")
    with pytest.raises(ValueError):
        delete_entry("zz")
    assert corpus_dir().is_dir()


def test_import_batch(tmp_path: Any, monkeypatch: Any) -> None:
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    out = import_bytes_batch(
        [
            {"data": "hello", "name": "t"},
            {"data_b64": base64.b64encode(b"raw-bytes").decode(), "tags": ["bin"]},
            {"data": "hello"},
            "nope",
            {},
        ],
        source="run-9",
    )
    assert out["added"] == 2 and out["deduped"] == 1
    assert len(out["errors"]) == 2
    assert list_entries()["count"] == 2


def test_import_batch_accepts_raw_bytes(tmp_path: Any, monkeypatch: Any) -> None:
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    out = import_bytes_batch([{"data": b"raw-bytes", "name": "raw"}])
    assert out == {"added": 1, "deduped": 0, "errors": []}
    assert read_bytes(hashlib.sha256(b"raw-bytes").hexdigest()) == b"raw-bytes"


def test_dedup_backfills_missing_name(tmp_path: Any, monkeypatch: Any) -> None:
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    first = add_entry(b"named-later")
    meta = corpus_dir() / f"{first['sha']}.json"
    sidecar = json.loads(meta.read_text(encoding="utf-8"))
    sidecar.pop("name", None)
    meta.write_text(json.dumps(sidecar), encoding="utf-8")

    again = add_entry(b"named-later", name="n" * 200, tags=["http"])
    assert again["deduped"] is True
    stored = read_entry(first["sha"])
    assert stored is not None
    assert stored["name"] == "n" * 128
    assert stored["tags"] == ["http"]


def test_corpus_dir_survives_mkdir_failure(tmp_path: Any, monkeypatch: Any) -> None:
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))

    def _boom(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("read-only filesystem")

    monkeypatch.setattr(Path, "mkdir", _boom)
    assert corpus_dir() == tmp_path / "corpus"


def test_sidecar_write_failure_keeps_blob(tmp_path: Any, monkeypatch: Any) -> None:
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))

    def _boom(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(Path, "write_text", _boom)
    entry = add_entry(b"blob-only", name="x")
    assert entry["deduped"] is False
    assert read_bytes(entry["sha"]) == b"blob-only"
    assert read_entry(entry["sha"]) is None


def test_list_entries_survives_glob_failure(tmp_path: Any, monkeypatch: Any) -> None:
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))

    def _boom(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("cannot list")

    monkeypatch.setattr(Path, "glob", _boom)
    assert list_entries() == {"entries": [], "count": 0, "bytes": 0}


def test_list_entries_skips_broken_sidecar(tmp_path: Any, monkeypatch: Any) -> None:
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    (corpus_dir() / "broken.json").write_text("{not json", encoding="utf-8")
    assert list_entries() == {"entries": [], "count": 0, "bytes": 0}


def test_evict_oldest_drops_oldest_entry(tmp_path: Any, monkeypatch: Any) -> None:
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(corpus, "MAX_ENTRIES", 2)
    stamps = iter([100.0, 200.0, 300.0])
    monkeypatch.setattr(
        corpus, "time", types.SimpleNamespace(time=lambda: next(stamps))
    )

    oldest = add_entry(b"one")
    middle = add_entry(b"two")
    newest = add_entry(b"three")

    assert read_bytes(oldest["sha"]) is None
    shas = [entry["sha"] for entry in list_entries()["entries"]]
    assert shas == [newest["sha"], middle["sha"]]


def test_evict_oldest_skips_unusable_sidecar_sha(
    tmp_path: Any, monkeypatch: Any
) -> None:
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(corpus, "MAX_ENTRIES", 1)
    stamps = iter([10.0, 20.0])
    monkeypatch.setattr(
        corpus, "time", types.SimpleNamespace(time=lambda: next(stamps))
    )
    (corpus_dir() / "bad.json").write_text(
        json.dumps({"sha": "zz", "size": 0, "created": 0}), encoding="utf-8"
    )

    first = add_entry(b"first")
    second = add_entry(b"second")

    assert read_bytes(first["sha"]) is None
    assert read_bytes(second["sha"]) == b"second"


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


def test_corpus_router(tmp_path: Any, monkeypatch: Any) -> None:
    c = _client(tmp_path, monkeypatch)
    assert c.get("/api/corpus").json() == {"entries": [], "count": 0, "bytes": 0}

    r = c.post("/api/corpus", json={"data": "AAAA", "name": "a"})
    assert r.status_code == 200
    sha = r.json()["sha"]
    assert r.json()["deduped"] is False
    assert c.post("/api/corpus", json={"data": "AAAA"}).json()["deduped"] is True
    assert c.get("/api/corpus").json()["count"] == 1

    r = c.get(f"/api/corpus/{sha}")
    assert r.status_code == 200 and r.content == b"AAAA"
    assert c.get(f"/api/corpus/{'f' * 64}").status_code == 404
    assert c.get("/api/corpus/nothex").status_code == 400

    assert c.post("/api/corpus", json={}).status_code == 400
    assert c.post("/api/corpus", json={"data_b64": "!!!"}).status_code == 400

    r = c.post(
        "/api/corpus/import",
        json={"items": [{"data": "one"}, {"data_b64": "!!!"}], "source": "run-2"},
    )
    assert r.status_code == 200
    assert r.json()["added"] == 1 and len(r.json()["errors"]) == 1
    assert c.post("/api/corpus/import", json={"items": []}).status_code == 400

    assert c.delete(f"/api/corpus/{sha}").json() == {"deleted": sha}
    assert c.delete(f"/api/corpus/{sha}").status_code == 404
    assert c.delete("/api/corpus/nothex").status_code == 400
    assert c.get("/api/corpus").json()["count"] == 1
