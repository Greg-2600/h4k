"""Offline coverage for shared app state and runtime path helpers."""

from __future__ import annotations

import importlib
from pathlib import Path

import app_state
import paths


def test_app_state_globals_are_shared(monkeypatch) -> None:
    msf_client = object()
    cve_db = object()
    engagement_id = "engagement-test"
    monkeypatch.setattr(app_state, "msf_client", msf_client)
    monkeypatch.setattr(app_state, "cve_db", cve_db)
    monkeypatch.setattr(app_state, "active_engagement_id", engagement_id)

    imported = importlib.import_module("app_state")

    assert imported is app_state
    assert imported.msf_client is msf_client
    assert imported.cve_db is cve_db
    assert imported.active_engagement_id == engagement_id


def test_data_dir_prefers_trimmed_environment_override(monkeypatch, tmp_path) -> None:
    override = tmp_path / "override"
    monkeypatch.setenv(paths.ENV_VAR, f"  {override}  ")
    monkeypatch.setattr(paths, "CONTAINER_DATA", tmp_path / "container")
    monkeypatch.setattr(paths, "REPO_DATA", tmp_path / "repo")

    assert paths.data_dir() == override
    assert override.is_dir()


def test_data_dir_uses_container_directory_when_available(
    monkeypatch, tmp_path
) -> None:
    container_data = tmp_path / "container"
    container_data.mkdir()
    monkeypatch.delenv(paths.ENV_VAR, raising=False)
    monkeypatch.setattr(paths, "CONTAINER_DATA", container_data)
    monkeypatch.setattr(paths, "REPO_DATA", tmp_path / "repo")

    assert paths.data_dir() == container_data


def test_data_dir_falls_back_to_repo_directory(monkeypatch, tmp_path) -> None:
    repo_data = tmp_path / "repo" / "data"
    monkeypatch.delenv(paths.ENV_VAR, raising=False)
    monkeypatch.setattr(paths, "CONTAINER_DATA", tmp_path / "missing-container")
    monkeypatch.setattr(paths, "REPO_DATA", repo_data)

    assert paths.data_dir() == repo_data
    assert repo_data.is_dir()


def test_data_dir_suppresses_directory_creation_errors(monkeypatch, tmp_path) -> None:
    blocking_file = tmp_path / "not-a-directory"
    blocking_file.write_text("block mkdir")
    requested_path = blocking_file / "data"
    monkeypatch.setenv(paths.ENV_VAR, str(requested_path))

    assert paths.data_dir() == requested_path
    assert blocking_file.is_file()


def test_data_file_and_wordlist_path_names(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv(paths.ENV_VAR, str(tmp_path))

    assert paths.data_file("custom.json") == tmp_path / "custom.json"
    assert paths.wordlist_path("users") == tmp_path / "users.txt"
    assert paths.wordlist_path("unknown-kind") == tmp_path / "unknown-kind.txt"


def test_external_wordlists_ignores_missing_files(monkeypatch) -> None:
    monkeypatch.setattr(Path, "is_file", lambda _path: False)

    assert paths.external_wordlists() == {}


def test_external_wordlists_returns_only_installed_files(monkeypatch) -> None:
    installed = "/usr/share/wordlists/rockyou.txt"
    monkeypatch.setattr(Path, "is_file", lambda path: str(path) == installed)

    assert paths.external_wordlists() == {"rockyou": installed}


def test_is_writable_reports_access_result(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(paths.os, "access", lambda _path, _mode: True)
    assert paths.is_writable(tmp_path) is True

    monkeypatch.setattr(paths.os, "access", lambda _path, _mode: False)
    assert paths.is_writable(tmp_path) is False


def test_is_writable_suppresses_os_errors(monkeypatch, tmp_path) -> None:
    def fail_access(_path, _mode):
        raise OSError("permission check failed")

    monkeypatch.setattr(paths.os, "access", fail_access)

    assert paths.is_writable(tmp_path) is False


def test_data_dir_preserves_relative_environment_override(
    monkeypatch, tmp_path
) -> None:
    relative_path = Path("runtime-data")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(paths.ENV_VAR, str(relative_path))
    monkeypatch.setattr(paths, "CONTAINER_DATA", tmp_path / "container")
    monkeypatch.setattr(paths, "REPO_DATA", tmp_path / "repo")

    assert paths.data_dir() == relative_path
    assert (tmp_path / relative_path).is_dir()


def test_is_writable_returns_false_for_missing_path(tmp_path) -> None:
    assert paths.is_writable(tmp_path / "missing") is False
