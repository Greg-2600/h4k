"""Backlog #41: hydra tuning profiles + chunked checkpoint resume."""

from __future__ import annotations

import json
import stat
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, ClassVar

import pytest
from services import hydra_tuning
from services.hydra_tuning import (
    DEFAULT_PROFILE,
    PROFILES,
    TuneError,
    chunk_sizes,
    chunks,
    clear_chunks,
    completed_chunks,
    count_lines,
    fingerprint,
    job_dir,
    load_state,
    new_state,
    plan,
    profile,
    read_lines,
    record_chunk,
    resume_view,
    save_state,
    write_chunk,
)

# ---------- profiles ----------


def test_catalog_has_a_stable_default_and_labels() -> None:
    cat = hydra_tuning.catalog()
    assert cat["default"] == DEFAULT_PROFILE == "balanced"
    names = [p["name"] for p in cat["profiles"]]
    assert names == ["polite", "balanced", "aggressive"]
    for entry in cat["profiles"]:
        assert entry["label"]
        assert entry["tasks"] >= 1
        assert entry["chunk_size"] >= 1
        assert entry["wait"] >= 0
        assert entry["timeout"] > 0


def test_profile_resolves_case_insensitively_and_defaults() -> None:
    assert profile().name == "balanced"
    assert profile(None).name == "balanced"
    assert profile("").name == "balanced"
    assert profile("POLITE").name == "polite"
    assert profile("aggressive").tasks == 16


@pytest.mark.parametrize("bad", ["turbo", "root", "1"])
def test_unknown_profile_raises_with_a_useful_message(bad: str) -> None:
    with pytest.raises(TuneError) as exc:
        profile(bad)
    assert bad in str(exc.value)
    assert "polite" in str(exc.value)


# ---------- deterministic layout ----------


def test_job_dir_is_stable_and_sanitized(tmp_path: Path) -> None:
    first = job_dir(tmp_path, "10.0.0.5", "ssh", 22)
    assert first == job_dir(tmp_path, "10.0.0.5", "ssh", 22)
    assert first.parent == tmp_path / "passattack"
    assert first.name == "10.0.0.5-22-ssh"

    weird = job_dir(tmp_path, "evil/../host name", "http-basic", 80)
    assert "/" not in weird.name
    assert ".." not in weird.name
    assert " " not in weird.name

    assert job_dir(tmp_path, "10.0.0.5", "ssh", 22) != job_dir(
        tmp_path, "10.0.0.5", "ssh", 2222
    )


def test_chunk_sizes_and_split() -> None:
    assert chunk_sizes(2500, 1000) == [1000, 1000, 500]
    assert chunk_sizes(2000, 1000) == [1000, 1000]
    assert chunk_sizes(0, 1000) == []
    assert chunk_sizes(5, 0) == [1, 1, 1, 1, 1]  # size clamps to 1

    lines = [f"p{i}" for i in range(5)]
    split = chunks(lines, 2)
    assert [len(c) for c in split] == [2, 2, 1]
    assert chunks(lines, 0) == [[line] for line in lines]
    assert chunks([], 10) == []


def test_fingerprint_tracks_wordlist_shape_not_tuning() -> None:
    tune = profile("balanced")
    base = fingerprint(3, 10, tune)
    assert base == fingerprint(3, 10, tune)
    assert base != fingerprint(4, 10, tune)
    assert base != fingerprint(3, 11, tune)
    # changing tasks/wait keeps the chunk boundaries, so progress stays valid
    polite = profile("polite")
    assert base == fingerprint(3, 10, polite) or polite.chunk_size != tune.chunk_size
    tuned = hydra_tuning.TuneProfile("x", "x", 99, 9.0, tune.chunk_size, 60)
    assert base == fingerprint(3, 10, tuned)


# ---------- checkpoint ----------


def test_checkpoint_round_trip_and_resume_math(tmp_path: Path) -> None:
    tune = hydra_tuning.TuneProfile("tiny", "tiny", 2, 0.0, 2, 60)
    run_dir = tmp_path / "run"
    state = new_state(3, 5, tune, 3)
    assert state["completed"] == []
    assert state["complete"] is False

    save_state(run_dir, record_chunk(state, 0, 6, 1, 3))
    loaded = load_state(run_dir)
    assert loaded is not None
    assert loaded["completed"] == [0]
    assert loaded["attempts_done"] == 6
    assert loaded["found"] == 1

    view = resume_view(loaded, 3, 5, tune, 3)
    assert view["state"] == "resumable"
    assert view["completed_chunks"] == 1
    assert view["remaining_chunks"] == 2
    assert view["attempts_remaining"] == 3 * 3  # chunks 1 (2) + 2 (1)
    assert view["percent"] == 33
    assert view["found"] == 1


def test_checkpoint_never_stores_candidates(tmp_path: Path) -> None:
    tune = hydra_tuning.TuneProfile("tiny", "tiny", 1, 0.0, 2, 60)
    run_dir = tmp_path / "run"
    state = new_state(2, 2, tune, 1)
    save_state(run_dir, state)
    raw = (run_dir / "checkpoint.json").read_text()
    assert "passwords" not in raw
    assert "users" not in raw
    assert "login" not in raw
    assert set(json.loads(raw)) == {
        "version",
        "profile",
        "fingerprint",
        "user_count",
        "pass_count",
        "total_chunks",
        "completed",
        "attempts_done",
        "found",
        "complete",
    }


def test_stale_checkpoint_restarts_cleanly(tmp_path: Path) -> None:
    tune = hydra_tuning.TuneProfile("tiny", "tiny", 1, 0.0, 2, 60)
    run_dir = tmp_path / "run"
    save_state(run_dir, record_chunk(new_state(2, 5, tune, 3), 0, 4, 0, 3))
    view = resume_view(load_state(run_dir), 2, 5, tune, 3)
    # same shape -> resumable
    assert view["state"] == "resumable"
    # a different wordlist invalidates the checkpoint instead of skipping chunks
    other = resume_view(load_state(run_dir), 2, 6, tune, 3)
    assert other["state"] == "stale"
    assert other["completed_chunks"] == 0
    assert other["attempts_remaining"] == 12


def test_missing_or_corrupt_checkpoint_is_a_fresh_run(tmp_path: Path) -> None:
    tune = profile("balanced")
    run_dir = tmp_path / "run"
    assert load_state(run_dir) is None
    run_dir.mkdir()
    (run_dir / "checkpoint.json").write_text("{not json")
    assert load_state(run_dir) is None
    (run_dir / "checkpoint.json").write_text(json.dumps({"completed": "nope"}))
    assert load_state(run_dir) is None
    (run_dir / "checkpoint.json").write_text(
        json.dumps({"completed": [0, "x"], "fingerprint": "f", "attempts_done": "many"})
    )
    odd = load_state(run_dir)
    assert odd is not None
    assert odd["attempts_done"] == 0
    assert odd["found"] == 0
    assert odd["complete"] is False
    assert resume_view(None, 2, 3, tune, 1)["state"] == "fresh"


def test_completed_bounds_and_empty_views(tmp_path: Path) -> None:
    tune = profile("balanced")
    state = new_state(1, 0, tune, 0)
    assert resume_view(state, 1, 0, tune, 0)["state"] == "empty"
    state["completed"] = [0, 1, 99, "x", None]
    assert completed_chunks(state, 2) == {0, 1}
    assert completed_chunks(None, 2) == set()
    assert completed_chunks({}, 2) == set()


def test_finished_checkpoint_reports_complete(tmp_path: Path) -> None:
    tune = hydra_tuning.TuneProfile("tiny", "tiny", 1, 0.0, 2, 60)
    state = new_state(1, 4, tune, 2)
    record_chunk(state, 0, 2, 0, 2)
    record_chunk(state, 1, 2, 1, 2)
    assert state["complete"] is True
    view = resume_view(state, 1, 4, tune, 2)
    assert view["state"] == "complete"
    assert view["attempts_remaining"] == 0
    assert view["percent"] == 100


# ---------- chunk files ----------


def test_chunk_files_are_private_and_clear_leaves_checkpoint(tmp_path: Path) -> None:
    tune = hydra_tuning.TuneProfile("tiny", "tiny", 1, 0.0, 2, 60)
    run_dir = tmp_path / "run"
    path = write_chunk(run_dir, 3, ["a", "b"])
    assert path.name == "passwords-0003.txt"
    assert path.read_text().split() == ["a", "b"]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    save_state(run_dir, new_state(1, 2, tune, 1))
    assert clear_chunks(run_dir) == 1
    assert not path.exists()
    assert (run_dir / "checkpoint.json").exists()


def test_read_lines_tolerates_missing_and_blanks(tmp_path: Path) -> None:
    assert read_lines(tmp_path / "nope.txt") == []
    target = tmp_path / "list.txt"
    target.write_text("a\n\n  b  \n#c\n")
    assert read_lines(target) == ["a", "b", "#c"]
    assert count_lines(target) == 3


# ---------- plan ----------


def test_plan_counts_and_warnings(tmp_path: Path) -> None:
    result = plan(
        base=tmp_path,
        host="10.0.0.5",
        service="ssh",
        port=22,
        users=5,
        passwords=2500,
        profile_name="polite",
    )
    assert result["total_chunks"] == 10
    assert result["chunk_size"] == 250
    assert result["attempts_total"] == 12500
    assert result["resume"]["state"] == "fresh"
    assert result["checkpoint"].endswith("checkpoint.json")
    assert result["run_dir"] == str(job_dir(tmp_path, "10.0.0.5", "ssh", 22))
    assert any("large attempt budget" in w for w in result["warnings"])


def test_plan_flags_empty_wordlists(tmp_path: Path) -> None:
    result = plan(
        base=tmp_path,
        host="10.0.0.5",
        service="ssh",
        port=22,
        users=0,
        passwords=0,
    )
    assert result["total_chunks"] == 0
    assert result["resume"]["state"] == "empty"
    assert any("empty wordlist" in w for w in result["warnings"])


# ---------- API ----------


def _client(tmp_path: Path, monkeypatch: Any) -> Any:
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    from routers import scan as scan_router

    monkeypatch.setattr(scan_router, "_RUNTIME_DATA", tmp_path)
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_profiles_endpoint_lists_the_catalog(tmp_path: Path, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch)
    response = client.get("/api/passattack/profiles")
    assert response.status_code == 200
    body = response.json()
    assert body["default"] == "balanced"
    assert {p["name"] for p in body["profiles"]} == set(PROFILES)


def test_plan_endpoint_is_offline_and_validates(
    tmp_path: Path, monkeypatch: Any
) -> None:
    (tmp_path / "users.txt").write_text("root\nadmin\n")
    (tmp_path / "passwords.txt").write_text("\n".join(f"p{i}" for i in range(5)))
    client = _client(tmp_path, monkeypatch)

    response = client.post(
        "/api/passattack/plan", json={"host": "10.0.0.5", "service": "ssh"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["profile"]["name"] == "balanced"
    assert body["attempts_total"] == 10
    assert body["resume"]["state"] == "fresh"
    assert not (tmp_path / "passattack").exists()  # planning writes nothing

    explicit = client.post(
        "/api/passattack/plan",
        json={
            "host": "10.0.0.5",
            "service": "ssh",
            "users": ["a", "b", "c"],
            "passwords": [f"p{i}" for i in range(2200)],
            "profile": "polite",
        },
    )
    assert explicit.status_code == 200
    assert explicit.json()["attempts_total"] == 3 * 2200
    assert explicit.json()["total_chunks"] == 9

    assert (
        client.post(
            "/api/passattack/plan",
            json={"host": "10.0.0.5", "service": "gopher"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/passattack/plan",
            json={"host": "10.0.0.5", "service": "ssh", "profile": "turbo"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/passattack/plan",
            json={"host": "10.0.0.5", "service": "ssh", "port": "nope"},
        ).status_code
        == 422
    )


def test_passattack_rejects_an_unknown_profile(
    tmp_path: Path, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch)
    response = client.post(
        "/api/passattack",
        json={"host": "10.0.0.5", "service": "ssh", "profile": "turbo"},
    )
    assert response.status_code == 422
    assert "unknown hydra profile" in response.json()["detail"]


# ---------- runner ----------


class _FakeRunner:
    """Records argv per call and returns the supplied stdout."""

    calls: ClassVar[list[dict[str, Any]]] = []
    outputs: ClassVar[list[str]] = []

    def __init__(self, progress: Any = None) -> None:
        self.progress = progress

    def run_tool(
        self, tool: str, argv: list[str], timeout: int = 300, **kw: Any
    ) -> dict:
        type(self).calls.append({"argv": list(argv), "timeout": timeout})
        out = type(self).outputs.pop(0) if type(self).outputs else ""
        return {
            "tool": tool,
            "stdout": out,
            "stderr": "",
            "rc": 0,
            "elapsed": 0.1,
            "timed_out": False,
            "status": "ok",
        }


@pytest.fixture()
def tiny_profile(monkeypatch: Any) -> Any:
    tiny = hydra_tuning.TuneProfile("tiny", "Tiny", 2, 0.0, 2, 30)
    monkeypatch.setitem(hydra_tuning.PROFILES, "tiny", tiny)
    return tiny


def _job() -> dict[str, Any]:
    return {"id": "pa", "status": "running", "log": [], "found": []}


def test_runner_chunks_stops_on_first_hit_and_saves_checkpoint(
    tmp_path: Path, monkeypatch: Any, tiny_profile: Any, clean_db: Any
) -> None:
    from routers import scan as scan_router

    monkeypatch.setattr(scan_router, "_RUNTIME_DATA", tmp_path)
    (tmp_path / "users.txt").write_text("root\n")
    _FakeRunner.calls = []
    _FakeRunner.outputs = ["[22][ssh] host: 10.0.0.5   login: root   password: toor\n"]
    import services.toolkit as toolkit_mod

    monkeypatch.setattr(toolkit_mod, "ToolkitRunner", _FakeRunner)

    job = _job()
    scan_router._run_pass_attack(
        job,
        "10.0.0.5",
        "ssh",
        22,
        passwords=[f"p{i}" for i in range(5)],
        tune_profile="tiny",
    )

    assert job["status"] == "done"
    assert job["profile"] == "tiny"
    assert job["chunks"] == 3
    assert job["attempts"] == 5
    assert job["attempts_done"] == 2  # first chunk only (stop_on_first)
    assert len(_FakeRunner.calls) == 1
    argv = _FakeRunner.calls[0]["argv"]
    assert "-t" in argv and argv[argv.index("-t") + 1] == "2"
    assert _FakeRunner.calls[0]["timeout"] == 30
    assert job["found"][0]["user"] == "root"
    assert any("chunk 1/3" in line for line in job["log"])

    state = load_state(job_dir(tmp_path, "10.0.0.5", "ssh", 22))
    assert state is not None
    assert state["completed"] == [0]
    assert state["complete"] is False


def test_runner_resume_skips_completed_chunks(
    tmp_path: Path, monkeypatch: Any, tiny_profile: Any, clean_db: Any
) -> None:
    from routers import scan as scan_router

    monkeypatch.setattr(scan_router, "_RUNTIME_DATA", tmp_path)
    (tmp_path / "users.txt").write_text("root\n")
    run_dir = job_dir(tmp_path, "10.0.0.5", "ssh", 22)
    save_state(run_dir, record_chunk(new_state(1, 5, tiny_profile, 3), 0, 2, 0, 3))

    _FakeRunner.calls = []
    _FakeRunner.outputs = ["", ""]  # two remaining chunks, no hits
    import services.toolkit as toolkit_mod

    monkeypatch.setattr(toolkit_mod, "ToolkitRunner", _FakeRunner)

    job = _job()
    scan_router._run_pass_attack(
        job,
        "10.0.0.5",
        "ssh",
        22,
        passwords=[f"p{i}" for i in range(5)],
        tune_profile="tiny",
        resume=True,
    )

    assert job["resume"] is True
    assert len(_FakeRunner.calls) == 2
    assert any("skipped (resume)" in line for line in job["log"])
    assert job["attempts_done"] == 5
    state = load_state(run_dir)
    assert state is not None
    assert state["complete"] is True
    # finished runs keep only the secret-free checkpoint
    assert list(run_dir.glob("passwords-*.txt")) == []
    assert "no match" in job["message"]


def test_runner_resume_of_a_complete_checkpoint_does_nothing(
    tmp_path: Path, monkeypatch: Any, tiny_profile: Any, clean_db: Any
) -> None:
    from routers import scan as scan_router

    monkeypatch.setattr(scan_router, "_RUNTIME_DATA", tmp_path)
    (tmp_path / "users.txt").write_text("root\n")
    run_dir = job_dir(tmp_path, "10.0.0.5", "ssh", 22)
    state = new_state(1, 2, tiny_profile, 1)
    record_chunk(state, 0, 2, 1, 1)
    save_state(run_dir, state)

    _FakeRunner.calls = []
    _FakeRunner.outputs = []
    import services.toolkit as toolkit_mod

    monkeypatch.setattr(toolkit_mod, "ToolkitRunner", _FakeRunner)

    job = _job()
    scan_router._run_pass_attack(
        job,
        "10.0.0.5",
        "ssh",
        22,
        passwords=["a", "b"],
        tune_profile="tiny",
        resume=True,
    )
    assert _FakeRunner.calls == []
    assert job["status"] == "done"
    assert "checkpoint complete" in job["message"]


def test_runner_http_form_spec_survives_chunking(
    tmp_path: Path, monkeypatch: Any, tiny_profile: Any, clean_db: Any
) -> None:
    from routers import scan as scan_router

    monkeypatch.setattr(scan_router, "_RUNTIME_DATA", tmp_path)
    (tmp_path / "users.txt").write_text("admin\n")
    _FakeRunner.calls = []
    _FakeRunner.outputs = [""]
    import services.toolkit as toolkit_mod

    monkeypatch.setattr(toolkit_mod, "ToolkitRunner", _FakeRunner)

    job = _job()
    scan_router._run_pass_attack(
        job,
        "10.0.0.84",
        "http-form",
        80,
        passwords=["admin"],
        form={"fail": 'name="username"'},
        tune_profile="tiny",
    )
    argv = _FakeRunner.calls[0]["argv"]
    assert argv[argv.index("http-post-form") + 1] == (
        '/index.php:username=^USER^&password=^PASS^:name="username"'
    )
    assert job["status"] == "done"


def test_runner_without_a_readable_wordlist_keeps_the_legacy_single_run(
    tmp_path: Path, monkeypatch: Any, clean_db: Any
) -> None:
    from routers import scan as scan_router

    monkeypatch.setattr(scan_router, "_RUNTIME_DATA", tmp_path)
    (tmp_path / "users.txt").write_text("root\n")
    _FakeRunner.calls = []
    _FakeRunner.outputs = [""]
    import services.toolkit as toolkit_mod

    monkeypatch.setattr(toolkit_mod, "ToolkitRunner", _FakeRunner)

    job = _job()
    scan_router._run_pass_attack(job, "10.0.0.5", "ssh", 22)
    assert len(_FakeRunner.calls) == 1
    assert _FakeRunner.calls[0]["argv"][4].endswith("passwords.txt")
    assert job["status"] == "done"


def test_runner_hydra_output_without_hits_is_deduped(
    tmp_path: Path, monkeypatch: Any, clean_db: Any
) -> None:
    from routers import scan as scan_router

    monkeypatch.setattr(scan_router, "_RUNTIME_DATA", tmp_path)
    (tmp_path / "users.txt").write_text("root\n")
    (tmp_path / "passwords.txt").write_text("toor\ntoor\n")
    _FakeRunner.calls = []
    hit = "[22][ssh] host: 10.0.0.5   login: root   password: toor\n"
    _FakeRunner.outputs = [hit + hit]
    import services.toolkit as toolkit_mod

    monkeypatch.setattr(toolkit_mod, "ToolkitRunner", _FakeRunner)

    job = _job()
    scan_router._run_pass_attack(job, "10.0.0.5", "ssh", 22)
    assert len(job["found"]) == 1
    assert job["message"] == "found 1 credential(s)"
