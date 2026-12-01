# Tests for source_fetcher.py
from unittest.mock import MagicMock, patch

import pytest

from h4k.api.services.source_fetcher import (
    SourceFetcher,
    detect_vcs,
    fetch_source,
    is_source_url,
)


class TestDetectVcs:
    def test_github_git_suffix(self):
        assert detect_vcs("https://github.com/user/repo.git") == "git"

    def test_github_no_suffix(self):
        assert detect_vcs("https://github.com/user/repo") == "git"

    def test_gitlab(self):
        assert detect_vcs("https://gitlab.com/user/repo") == "git"

    def test_mercurial(self):
        assert detect_vcs("https://hg.example.com/repo") == "hg"

    def test_subversion(self):
        assert detect_vcs("https://svn.example.com/repo") == "svn"

    def test_unknown(self):
        assert detect_vcs("https://example.com/file.txt") is None


class TestIsSourceUrl:
    @pytest.mark.parametrize(
        "url,expected",
        [
            ("https://github.com/user/repo", True),
            ("https://github.com/user/repo.git", True),
            ("https://gitlab.com/user/repo", True),
            ("https://bitbucket.org/user/repo", True),
            ("https://codeberg.org/user/repo", True),
            ("https://git.sr.ht/~user/repo", True),
            ("https://github.io/user/repo", True),
            ("https://gitlab.io/user/repo", True),
            ("https://example.com/download.tar.gz", False),
            ("https://python.org", False),
            ("https://example.com/file.txt", False),
        ],
    )
    def test_is_source_url(self, url, expected):
        assert is_source_url(url) == expected


class TestSourceFetcherInit:
    def test_creates_work_dir(self, tmp_path):
        SourceFetcher(work_dir=tmp_path / "work")
        assert (tmp_path / "work").exists()

    def test_custom_max_size(self, tmp_path):
        fetcher = SourceFetcher(work_dir=tmp_path / "w", max_size=1024)
        assert fetcher.max_size == 1024

    def test_custom_timeout(self, tmp_path):
        fetcher = SourceFetcher(work_dir=tmp_path / "w", timeout=60)
        assert fetcher.timeout == 60


class TestSourceFetcherGetRepoName:
    def test_simple(self, tmp_path):
        fetcher = SourceFetcher(work_dir=tmp_path)
        assert fetcher._get_repo_name("https://github.com/owner/repo.git") == "repo"
        assert fetcher._get_repo_name("https://github.com/owner/repo") == "repo"

    def test_strips_git(self, tmp_path):
        fetcher = SourceFetcher(work_dir=tmp_path)
        assert fetcher._get_repo_name("https://gitlab.com/org/project.git") == "project"


class TestSourceFetcherConvertToGitUrl:
    def test_github(self, tmp_path):
        fetcher = SourceFetcher(work_dir=tmp_path)
        url = fetcher._convert_to_git_url("https://github.com/owner/repo")
        assert url == "https://github.com/owner/repo.git"

    def test_github_with_branch_returns_url(self, tmp_path):
        fetcher = SourceFetcher(work_dir=tmp_path)
        url = fetcher._convert_to_git_url("https://github.com/owner/repo/tree/main")
        assert url == "https://github.com/owner/repo.git"

    def test_gitlab(self, tmp_path):
        fetcher = SourceFetcher(work_dir=tmp_path)
        url = fetcher._convert_to_git_url("https://gitlab.com/owner/repo")
        assert url == "https://gitlab.com/owner/repo.git"

    def test_bitbucket(self, tmp_path):
        fetcher = SourceFetcher(work_dir=tmp_path)
        url = fetcher._convert_to_git_url("https://bitbucket.org/owner/repo")
        assert url == "https://bitbucket.org/owner/repo.git"

    def test_codeberg(self, tmp_path):
        fetcher = SourceFetcher(work_dir=tmp_path)
        url = fetcher._convert_to_git_url("https://codeberg.org/owner/repo")
        assert url == "https://codeberg.org/owner/repo.git"

    def test_sourcehut(self, tmp_path):
        fetcher = SourceFetcher(work_dir=tmp_path)
        url = fetcher._convert_to_git_url("https://git.sr.ht/~owner/repo")
        assert url == "https://git.sr.ht/~owner/repo"

    def test_strips_dot_git(self, tmp_path):
        fetcher = SourceFetcher(work_dir=tmp_path)
        url = fetcher._convert_to_git_url("https://github.com/owner/repo.git")
        assert url == "https://github.com/owner/repo.git"

    def test_unknown_returns_none(self, tmp_path):
        fetcher = SourceFetcher(work_dir=tmp_path)
        assert fetcher._convert_to_git_url("https://example.com/owner/repo") is None


class TestSourceFetcherFetch:
    def test_unsupported_scheme(self, tmp_path):
        fetcher = SourceFetcher(work_dir=tmp_path)
        with pytest.raises(ValueError, match="Unsupported scheme"):
            fetcher.fetch("ftp://example.com/repo")

    @patch("h4k.api.services.source_fetcher.SourceFetcher._clone_git")
    def test_git_scheme(self, mock_clone, tmp_path):
        mock_clone.return_value = {"success": True, "path": "/tmp/repo"}
        fetcher = SourceFetcher(work_dir=tmp_path)
        result = fetcher.fetch("git://github.com/owner/repo")
        assert result["success"] is True
        mock_clone.assert_called_once()

    @patch("h4k.api.services.source_fetcher.SourceFetcher._download_archive")
    def test_https_archive(self, mock_dl, tmp_path):
        mock_dl.return_value = {"success": True, "path": "/tmp/archive"}
        fetcher = SourceFetcher(work_dir=tmp_path)
        fetcher.fetch("https://example.com/repo.tar.gz")
        mock_dl.assert_called_once()


class TestSourceFetcherCloneGit:
    @patch("subprocess.run")
    def test_clone_success(self, mock_run, tmp_path):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        with patch.object(SourceFetcher, "_get_repo_info", return_value={}):
            fetcher = SourceFetcher(work_dir=tmp_path)
            result = fetcher._clone_git("https://github.com/owner/repo.git")
        assert result["success"] is True
        assert "path" in result
        assert result["url"] == "https://github.com/owner/repo.git"

    @patch("subprocess.run")
    def test_clone_with_branch(self, mock_run, tmp_path):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        with patch.object(SourceFetcher, "_get_repo_info", return_value={}):
            fetcher = SourceFetcher(work_dir=tmp_path)
            result = fetcher._clone_git(
                "https://github.com/owner/repo.git", branch="main"
            )
        assert result["success"] is True
        call_args = mock_run.call_args[0][0]
        assert "-b" in call_args
        assert "main" in call_args

    @patch("subprocess.run")
    def test_clone_timeout(self, mock_run, tmp_path):
        import subprocess

        mock_run.side_effect = subprocess.TimeoutExpired("git", 1)
        fetcher = SourceFetcher(work_dir=tmp_path)
        result = fetcher._clone_git("https://github.com/owner/repo.git")
        assert result["success"] is False
        assert "timed out" in result["error"]

    @patch("subprocess.run")
    def test_clone_error(self, mock_run, tmp_path):
        import subprocess

        mock_run.side_effect = subprocess.CalledProcessError(
            1, "git", stderr="fatal: not a repo"
        )
        fetcher = SourceFetcher(work_dir=tmp_path)
        result = fetcher._clone_git("https://github.com/owner/repo.git")
        assert result["success"] is False
        assert "fatal" in result["error"]

    @patch("subprocess.run")
    def test_strips_git_prefix(self, mock_run, tmp_path):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        with patch.object(SourceFetcher, "_get_repo_info", return_value={}):
            fetcher = SourceFetcher(work_dir=tmp_path)
            fetcher._clone_git("git+ssh://github.com/owner/repo.git")
        call_args = mock_run.call_args[0][0]
        assert call_args[0] == "git"
        assert call_args[1] == "clone"


class TestSourceFetcherGetRepoInfo:
    def test_counts_files_and_languages(self, tmp_path):
        src = tmp_path / "repo"
        src.mkdir()
        (src / "main.py").write_text("print('hello')")
        (src / "utils.js").write_text("console.log('hi')")
        (src / "readme.txt").write_text("readme")

        fetcher = SourceFetcher(work_dir=tmp_path)
        info = fetcher._get_repo_info(src)

        assert info["files"] == 3
        assert info["languages"]["python"] == 1
        assert info["languages"]["javascript"] == 1

    def test_gets_git_info_without_git_dir(self, tmp_path):
        src = tmp_path / "repo"
        src.mkdir()

        fetcher = SourceFetcher(work_dir=tmp_path)
        info = fetcher._get_repo_info(src)

        assert "remote_url" not in info
        assert "commit" not in info
        assert info["languages"] == {}
        assert info["files"] == 0


class TestSourceFetcherCleanup:
    def test_removes_work_dir(self, tmp_path):
        fetcher = SourceFetcher(work_dir=tmp_path / "work")
        assert (tmp_path / "work").exists()
        fetcher.cleanup()
        assert not (tmp_path / "work").exists()

    def test_cleanup_nonexistent(self, tmp_path):
        fetcher = SourceFetcher(work_dir=tmp_path / "nonexistent")
        fetcher.cleanup()  # should not raise


class TestFetchSource:
    def test_fetch_source_convenience(self, tmp_path, monkeypatch):
        with patch.object(
            SourceFetcher, "fetch", return_value={"success": True, "path": "/tmp"}
        ):
            result = fetch_source("https://github.com/owner/repo.git", cleanup=True)
        assert result["success"] is True


class TestSourceFetcherFetchFromWeb:
    @patch("h4k.api.services.source_fetcher.SourceFetcher._clone_git")
    def test_converts_repo_url_then_clones(self, mock_clone, tmp_path):
        mock_clone.return_value = {"success": True, "path": "/tmp/repo"}
        fetcher = SourceFetcher(work_dir=tmp_path)
        result = fetcher._fetch_from_web("https://github.com/owner/repo")
        assert result["success"] is True
        mock_clone.assert_called_once_with("https://github.com/owner/repo.git")

    @patch("h4k.api.services.source_fetcher.SourceFetcher._download_archive")
    def test_falls_back_to_archive(self, mock_dl, tmp_path):
        mock_dl.return_value = {"success": True, "path": "/tmp/archive"}
        fetcher = SourceFetcher(work_dir=tmp_path)
        result = fetcher._fetch_from_web("https://example.com/repo.tar.gz")
        assert result["success"] is True
        mock_dl.assert_called_once_with("https://example.com/repo.tar.gz")

    def test_unsupported_url(self, tmp_path):
        fetcher = SourceFetcher(work_dir=tmp_path)
        result = fetcher._fetch_from_web("https://example.com/readme.txt")
        assert result["success"] is False
        assert "Unsupported URL" in result["error"]

    @patch("h4k.api.services.source_fetcher.SourceFetcher._fetch_from_web")
    def test_https_non_archive_uses_web(self, mock_web, tmp_path):
        mock_web.return_value = {"success": True, "path": "/tmp/repo"}
        fetcher = SourceFetcher(work_dir=tmp_path)
        fetcher.fetch("https://github.com/owner/repo")
        mock_web.assert_called_once_with("https://github.com/owner/repo")


class TestSourceFetcherCloneGitExistingTarget:
    @patch("h4k.api.services.source_fetcher.shutil.rmtree")
    @patch("subprocess.run")
    def test_replaces_existing_target_dir(self, mock_run, mock_rmtree, tmp_path):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        existing = tmp_path / "repo"
        existing.mkdir()
        (existing / "stale.txt").write_text("old")
        with patch.object(SourceFetcher, "_get_repo_info", return_value={}):
            fetcher = SourceFetcher(work_dir=tmp_path)
            result = fetcher._clone_git("https://github.com/owner/repo.git")
        assert result["success"] is True
        mock_rmtree.assert_called_once_with(existing)


class TestSourceFetcherDownloadArchive:
    @staticmethod
    def _zip_bytes() -> bytes:
        import io
        import zipfile

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("main.py", "print('hello')")
        return buf.getvalue()

    def _response(self, payload: bytes):
        class _Resp:
            def __init__(self):
                self.headers = {"content-length": str(len(payload))}
                self.status_code = 200

            def raise_for_status(self):
                pass

            def iter_content(self, chunk_size):
                yield payload

        return _Resp()

    @patch("h4k.api.services.source_fetcher.requests.get")
    def test_download_and_extract_success(self, mock_get, tmp_path):
        payload = self._zip_bytes()
        mock_get.return_value = self._response(payload)
        extract_dir = tmp_path / "src"
        extract_dir.mkdir()
        (extract_dir / "stale.txt").write_text("old")

        fetcher = SourceFetcher(work_dir=tmp_path)
        result = fetcher._download_archive("https://example.com/src.zip")

        assert result["success"] is True
        assert result["info"]["files"] == 1
        assert result["info"]["languages"]["python"] == 1
        assert not (tmp_path / "src.zip").exists()

    @patch("h4k.api.services.source_fetcher.requests.get")
    def test_download_error_cleans_partial_file(self, mock_get, tmp_path):
        mock_get.side_effect = RuntimeError("network down")
        temp_path = tmp_path / "src.zip"
        temp_path.write_bytes(b"partial")

        fetcher = SourceFetcher(work_dir=tmp_path)
        result = fetcher._download_archive("https://example.com/src.zip")

        assert result["success"] is False
        assert "network down" in result["error"]
        assert not temp_path.exists()

    @patch("h4k.api.services.source_fetcher.requests.get")
    def test_http_error_returns_failure(self, mock_get, tmp_path):
        class _Resp:
            def __init__(self):
                self.headers = {}

            def raise_for_status(self):
                raise RuntimeError("404")

        mock_get.return_value = _Resp()
        fetcher = SourceFetcher(work_dir=tmp_path)
        result = fetcher._download_archive("https://example.com/missing.zip")
        assert result["success"] is False
        assert "404" in result["error"]


class TestSourceFetcherGetRepoInfoGitMetadata:
    @patch("subprocess.run")
    def test_reads_remote_and_commit(self, mock_run, tmp_path):
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)

        def fake_run(argv, **kwargs):
            if "config" in argv:
                return MagicMock(
                    returncode=0,
                    stdout="https://github.com/owner/repo.git\n",
                    stderr="",
                )
            return MagicMock(returncode=0, stdout="abcdef1234567890\n", stderr="")

        mock_run.side_effect = fake_run
        fetcher = SourceFetcher(work_dir=tmp_path)
        info = fetcher._get_repo_info(repo)

        assert info["remote_url"] == "https://github.com/owner/repo.git"
        assert info["commit"] == "abcdef123456"

    @patch("subprocess.run")
    def test_git_metadata_failures_are_ignored(self, mock_run, tmp_path):
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        mock_run.side_effect = RuntimeError("git missing")

        fetcher = SourceFetcher(work_dir=tmp_path)
        info = fetcher._get_repo_info(repo)

        assert "remote_url" not in info
        assert "commit" not in info

    @patch("subprocess.run")
    def test_git_nonzero_return_codes_are_ignored(self, mock_run, tmp_path):
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        mock_run.return_value = MagicMock(returncode=1, stdout="ignored", stderr="")

        fetcher = SourceFetcher(work_dir=tmp_path)
        info = fetcher._get_repo_info(repo)

        assert "remote_url" not in info
        assert "commit" not in info


class TestSourceFetcherGetRepoInfoFileWalk:
    @patch("pathlib.Path.rglob")
    def test_unreadable_file_is_skipped(self, mock_rglob, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        unreadable = MagicMock()
        unreadable.is_file.return_value = True
        unreadable.stat.side_effect = OSError("permission denied")
        mock_rglob.return_value = iter([unreadable])

        fetcher = SourceFetcher(work_dir=tmp_path)
        info = fetcher._get_repo_info(repo)

        assert info["files"] == 0
        assert info["size_bytes"] == 0

    def test_directories_are_not_counted(self, tmp_path):
        repo = tmp_path / "repo"
        (repo / "pkg").mkdir(parents=True)
        (repo / "pkg" / "main.go").write_text("package main")

        fetcher = SourceFetcher(work_dir=tmp_path)
        info = fetcher._get_repo_info(repo)

        assert info["files"] == 1
        assert info["languages"]["go"] == 1


class TestIsSourceUrlGitSuffix:
    def test_git_suffix_without_known_host(self):
        assert is_source_url("https://example.com/owner/repo.git") is True


class TestSourceFetcherGetRepoInfoGitProbeError:
    def test_git_probe_exception_is_ignored(self, tmp_path):
        class _ExplodingDiv:
            def __init__(self, path):
                self._path = path

            def __str__(self):
                return str(self._path)

            def __truediv__(self, other):
                raise RuntimeError("cannot stat .git")

        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "main.py").write_text("print('hello')")

        fetcher = SourceFetcher(work_dir=tmp_path)
        info = fetcher._get_repo_info(_ExplodingDiv(repo))

        assert "remote_url" not in info
        assert info["files"] == 1
