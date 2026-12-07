# Tests for the source-ingest service (archive extraction + git clone planning).
import io
import subprocess
import tarfile
import types
import zipfile

import pytest
from services import ingest
from services.ingest import (
    IngestError,
    clone_git,
    extract_archive,
    find_source_root,
    is_archive,
    make_workdir,
    normalize_source_name,
    validate_git_url,
)


def test_is_archive():
    assert is_archive("x.zip")
    assert is_archive("x.tar")
    assert is_archive("x.tar.gz")
    assert is_archive("x.tgz")
    assert not is_archive("x.py")


def test_normalize_source_name():
    assert normalize_source_name("proj-1.0.zip") == "proj-1.0"
    assert normalize_source_name("proj.tar.gz") == "proj"
    assert normalize_source_name("proj.tgz") == "proj"
    assert normalize_source_name("plain") == "plain"
    assert normalize_source_name("") == "source"


def _make_zip_payload() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("src/app.py", "print('hi')\n")
        zf.writestr("src/util.py", "def f(): return 1\n")
    return buf.getvalue()


def _make_targz_payload() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = b"x=eval(y)\n"
        info = tarfile.TarInfo("src/app.py")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_extract_zip(tmp_path):
    n = extract_archive(_make_zip_payload(), "proj.zip", tmp_path)
    assert n == 2
    assert (tmp_path / "src/app.py").exists()


def test_extract_zip_directory_entry(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("pkg/", "")
        zf.writestr("pkg/mod.py", "x = 1\n")
    n = extract_archive(buf.getvalue(), "proj.zip", tmp_path)
    assert n == 1
    assert (tmp_path / "pkg").is_dir()
    assert (tmp_path / "pkg/mod.py").exists()


def test_extract_zip_too_many_files(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "MAX_FILES", 1)
    with pytest.raises(IngestError, match="too many files"):
        extract_archive(_make_zip_payload(), "proj.zip", tmp_path)


def test_extract_tar_gz(tmp_path):
    n = extract_archive(_make_targz_payload(), "proj.tar.gz", tmp_path)
    assert n == 1
    assert (tmp_path / "src/app.py").exists()


def test_extract_tar_skips_dirs_and_links(tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        directory = tarfile.TarInfo("src")
        directory.type = tarfile.DIRTYPE
        tf.addfile(directory)
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "src"
        tf.addfile(link)
        data = b"print('ok')\n"
        info = tarfile.TarInfo("src/app.py")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    n = extract_archive(buf.getvalue(), "proj.tar", tmp_path)
    assert n == 1
    assert (tmp_path / "src/app.py").read_text() == "print('ok')\n"


def test_extract_tar_too_many_files(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "MAX_FILES", 1)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name in ("a.py", "b.py"):
            data = b"x = 1\n"
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    with pytest.raises(IngestError, match="too many files"):
        extract_archive(buf.getvalue(), "proj.tar", tmp_path)


def test_extract_archive_too_large(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "MAX_ARCHIVE_BYTES", 8)
    with pytest.raises(IngestError, match="archive too large"):
        extract_archive(b"x" * 9, "proj.zip", tmp_path)


def test_zip_slip_blocked(tmp_path):
    evil = io.BytesIO()
    with zipfile.ZipFile(evil, "w") as zf:
        zf.writestr("../../evil.txt", "boom")
    with pytest.raises(IngestError):
        extract_archive(evil.getvalue(), "e.zip", tmp_path)


def test_tar_slip_blocked(tmp_path):
    evil = io.BytesIO()
    with tarfile.open(fileobj=evil, mode="w") as tf:
        data = b"boom"
        info = tarfile.TarInfo("../../evil.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    with pytest.raises(IngestError):
        extract_archive(evil.getvalue(), "e.tar", tmp_path)


def test_bad_archive(tmp_path):
    with pytest.raises(IngestError):
        extract_archive(b"not a real archive", "bad.zip", tmp_path)


def test_bad_tar_archive(tmp_path):
    with pytest.raises(IngestError, match="invalid tar"):
        extract_archive(b"not a real archive", "bad.tar", tmp_path)


def test_make_workdir_and_root(tmp_path):
    wd = make_workdir()
    assert wd.is_dir()


def test_find_source_root_nested(tmp_path):
    inner = tmp_path / "proj"
    inner.mkdir()
    (inner / "app.py").write_text("a")
    assert find_source_root(tmp_path) == inner


def test_find_source_root_ignores_hidden_and_keeps_multiple(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / ".hidden").mkdir()
    assert find_source_root(tmp_path) == tmp_path


def test_find_source_root_on_file_returns_dest(tmp_path):
    path = tmp_path / "file.txt"
    path.write_text("x")
    assert find_source_root(path) == path


def test_clone_git_success(tmp_path, monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return types.SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr(ingest.subprocess, "run", fake_run)
    assert clone_git("https://example.invalid/x.git", tmp_path) == 0
    argv, kwargs = calls[0]
    assert argv[:4] == ["git", "clone", "--depth", "1"]
    assert argv[-2:] == ["https://example.invalid/x.git", str(tmp_path)]
    assert kwargs["check"] is False


def test_clone_git_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(
        ingest.subprocess,
        "run",
        lambda *a, **k: types.SimpleNamespace(returncode=128, stderr=" boom\n"),
    )
    with pytest.raises(IngestError, match="git clone failed: boom"):
        clone_git("https://example.invalid/x.git", tmp_path)


def test_clone_git_missing_binary(tmp_path, monkeypatch):
    def fake_run(*args, **kwargs):
        raise FileNotFoundError("git")

    monkeypatch.setattr(ingest.subprocess, "run", fake_run)
    with pytest.raises(IngestError, match="git not available"):
        clone_git("https://example.invalid/x.git", tmp_path)


def test_clone_git_timeout(tmp_path, monkeypatch):
    def fake_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="git", timeout=120)

    monkeypatch.setattr(ingest.subprocess, "run", fake_run)
    with pytest.raises(IngestError, match="git clone timed out"):
        clone_git("https://example.invalid/x.git", tmp_path)


@pytest.mark.parametrize(
    "url",
    [
        "https://example.invalid/x.git",
        "http://lab.local:8080/org/repo",
        "git://example.invalid/x.git",
        "ssh://git@example.invalid/org/repo.git",
        "git@example.invalid:org/repo.git",
    ],
)
def test_validate_git_url_allows_network_transports(url):
    assert validate_git_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "ext::sh -c 'touch /tmp/pwned'",
        "file:///etc/passwd",
        "fd::3",
        "/srv/git/local.git",
        "../relative/repo.git",
        "C:\\repos\\local.git",
    ],
)
def test_validate_git_url_rejects_unsafe_transports(url):
    with pytest.raises(IngestError):
        validate_git_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "--upload-pack=sh -c 'touch /tmp/pwned'",
        "-u./payload",
        "https://example.invalid/x.git\n--upload-pack=id",
        "",
        "   ",
    ],
)
def test_validate_git_url_rejects_options_and_blank(url):
    with pytest.raises(IngestError):
        validate_git_url(url)


def test_clone_git_rejects_unsafe_url_before_subprocess(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(ingest.subprocess, "run", lambda *a, **k: calls.append(a))
    with pytest.raises(IngestError, match="unsupported git url scheme"):
        clone_git("ext::id", tmp_path)
    assert calls == []
