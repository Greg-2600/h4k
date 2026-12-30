"""Edge-case tests for h4k/api/paths.py (complements test_app_state_paths.py).

Covers path resolution edge cases the basic suite does not: empty and
whitespace-only ``H4K_DATA_DIR`` overrides, trailing-slash and dot
components, ``..`` traversal-style inputs (pinned as-is: the helper is a
thin :mod:`pathlib` joiner, confinement/normalization is the caller's job),
absolute-path segments that replace the base, missing/empty file names,
nested temp-dir creation and wordlist/``is_writable`` edges. Pure and
offline: no network, no real data directory, everything under ``tmp_path``.
"""

from __future__ import annotations

from pathlib import Path

import paths


def test_module_constants_are_stable() -> None:
    assert paths.ENV_VAR == "H4K_DATA_DIR"
    assert str(paths.CONTAINER_DATA) == "/opt/h4k/data"
    assert paths.REPO_DATA.is_absolute()
    assert paths.REPO_DATA.name == "data"
    assert set(paths.WORDLISTS) == {"users", "passwords", "web-words", "ffuf-words"}


def test_empty_override_falls_back_to_repo_dir(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv(paths.ENV_VAR, "")
    monkeypatch.setattr(paths, "CONTAINER_DATA", tmp_path / "missing-container")
    repo_data = tmp_path / "repo" / "data"
    monkeypatch.setattr(paths, "REPO_DATA", repo_data)

    assert paths.data_dir() == repo_data
    assert repo_data.is_dir()


def test_whitespace_only_override_falls_back_to_container_dir(
    monkeypatch, tmp_path: Path
) -> None:
    container_data = tmp_path / "container"
    container_data.mkdir()
    monkeypatch.setenv(paths.ENV_VAR, "   \t  ")
    monkeypatch.setattr(paths, "CONTAINER_DATA", container_data)
    monkeypatch.setattr(paths, "REPO_DATA", tmp_path / "repo")

    assert paths.data_dir() == container_data


def test_override_with_trailing_slash_is_normalized_by_pathlib(
    monkeypatch, tmp_path: Path
) -> None:
    target = tmp_path / "d"
    monkeypatch.setenv(paths.ENV_VAR, f"{target}/")
    monkeypatch.setattr(paths, "CONTAINER_DATA", tmp_path / "container")
    monkeypatch.setattr(paths, "REPO_DATA", tmp_path / "repo")

    # Path(override) drops the trailing slash, so the result is `target`.
    assert paths.data_dir() == target
    assert target.is_dir()


def test_override_with_dot_component_is_normalized_by_pathlib(
    monkeypatch, tmp_path: Path
) -> None:
    target = tmp_path / "x"
    monkeypatch.setenv(paths.ENV_VAR, str(target / "."))
    monkeypatch.setattr(paths, "CONTAINER_DATA", tmp_path / "container")
    monkeypatch.setattr(paths, "REPO_DATA", tmp_path / "repo")

    assert paths.data_dir() == target
    assert target.is_dir()


def test_dotdot_override_is_not_normalized(monkeypatch, tmp_path: Path) -> None:
    """`..` segments are preserved verbatim; the helper never resolves.

    Pinned current behavior: resolution is left to the OS/caller, so a
    future hardening change would have to update this test on purpose.
    """
    override = tmp_path / "a" / ".."
    monkeypatch.setenv(paths.ENV_VAR, str(override))
    monkeypatch.setattr(paths, "CONTAINER_DATA", tmp_path / "container")
    monkeypatch.setattr(paths, "REPO_DATA", tmp_path / "repo")

    resolved = paths.data_dir()
    assert resolved == Path(str(override))
    assert ".." in str(resolved)
    assert resolved != tmp_path  # no resolve()/normpath collapsing


def test_nested_missing_override_dirs_are_created(monkeypatch, tmp_path: Path) -> None:
    deep = tmp_path / "one" / "two" / "three"
    monkeypatch.setenv(paths.ENV_VAR, str(deep))
    monkeypatch.setattr(paths, "CONTAINER_DATA", tmp_path / "container")
    monkeypatch.setattr(paths, "REPO_DATA", tmp_path / "repo")

    first = paths.data_dir()
    second = paths.data_dir()  # idempotent: exist_ok=True, no error
    assert first == deep
    assert second == deep
    assert deep.is_dir()


def test_data_file_absolute_name_replaces_base(monkeypatch, tmp_path: Path) -> None:
    """An absolute segment wins the join -- no confinement at this layer.

    Pinned current pathlib semantics: callers that must contain writes
    re-check scope themselves (e.g. the engagement store).
    """
    monkeypatch.setenv(paths.ENV_VAR, str(tmp_path))

    assert paths.data_file("/etc/h4k-abs.json") == Path("/etc/h4k-abs.json")


def test_data_file_dotdot_name_is_preserved(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv(paths.ENV_VAR, str(tmp_path))

    joined = paths.data_file("../escape.json")
    assert joined == tmp_path / ".." / "escape.json"
    assert ".." in str(joined)


def test_data_file_empty_and_nested_names(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv(paths.ENV_VAR, str(tmp_path))

    # Joining an empty name yields the base directory itself.
    assert paths.data_file("") == tmp_path
    assert (
        paths.data_file("sub/dir/file.json") == tmp_path / "sub" / "dir" / "file.json"
    )


def test_wordlist_path_covers_all_kinds_and_empty_kind(
    monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(paths.ENV_VAR, str(tmp_path))

    assert paths.wordlist_path("users") == tmp_path / "users.txt"
    assert paths.wordlist_path("passwords") == tmp_path / "passwords.txt"
    assert paths.wordlist_path("web-words") == tmp_path / "web-words.txt"
    assert paths.wordlist_path("ffuf-words") == tmp_path / "ffuf-words.txt"
    assert paths.wordlist_path("custom") == tmp_path / "custom.txt"
    # An empty kind still produces a deterministic "<empty>.txt" name.
    assert paths.wordlist_path("") == tmp_path / ".txt"


def test_external_wordlists_partial_presence(monkeypatch) -> None:
    installed = "/usr/share/nmap/nselib/data/passwords.lst"
    monkeypatch.setattr(Path, "is_file", lambda path: str(path) == installed)

    found = paths.external_wordlists()

    assert found == {"nmap-passwords": installed}
    # Deterministic: repeated calls return the same mapping.
    assert paths.external_wordlists() == found


def test_is_writable_real_file_and_directory(tmp_path: Path) -> None:
    sample = tmp_path / "writable.txt"
    sample.write_text("x")

    assert paths.is_writable(sample) is True
    assert paths.is_writable(tmp_path) is True
    assert paths.is_writable(tmp_path / "missing") is False
