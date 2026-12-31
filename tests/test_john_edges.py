"""Issue #317: deterministic offline edge-case tests for the john service.

Covers empty, truncated and malformed John the Ripper output, a missing
john binary and timeouts in `services/john.py`. `subprocess.run` is always
mocked: john is never executed and no password is ever cracked for real.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest
from services import john

# ---- fakes ------------------------------------------------------------------


class FakeProc:
    """Stands in for subprocess.CompletedProcess."""

    def __init__(
        self,
        stdout: str | None = "",
        stderr: str | None = "",
        returncode: int = 0,
    ) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


class FakeRun:
    """Stands in for subprocess.run: records every call, then replays
    scripted results or raises a scripted exception. Never spawns a process."""

    def __init__(
        self,
        results: list[FakeProc] | None = None,
        error: BaseException | None = None,
    ) -> None:
        self.results = list(results or [])
        self.error = error
        self.calls: list[dict[str, Any]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> FakeProc:
        self.calls.append({"argv": list(argv), "kwargs": kwargs})
        if self.error is not None:
            raise self.error
        if self.results:
            return self.results.pop(0)
        return FakeProc()


def _missing_binary(monkeypatch: pytest.MonkeyPatch) -> FakeRun:
    """Make every john invocation fail as if the binary were not installed."""
    fake = FakeRun(error=FileNotFoundError(2, "No such file or directory"))
    monkeypatch.setattr(subprocess, "run", fake)
    return fake


# ---- _parse_show: empty output ----------------------------------------------


def test_parse_show_empty_output_yields_nothing() -> None:
    assert john.JohnService._parse_show("") == []
    assert john.JohnService._parse_show("\n") == []
    assert john.JohnService._parse_show("\n\n\n") == []
    assert john.JohnService._parse_show("   \n \t \n") == []


def test_parse_show_skips_banner_and_comment_lines() -> None:
    # john's chatter has no colons (or is a comment): none of it is a result
    out = (
        "0 password hashes\n"
        "# Loaded 1 password hashes\n"
        "No password hashes left to crack\n"
        "\n"
        "   \n"
    )
    assert john.JohnService._parse_show(out) == []


# ---- _parse_show: well-formed and malformed fields ---------------------------


def test_parse_show_splits_on_the_first_two_colons() -> None:
    out = (
        "5f4dcc3b5aa765d61d8327deb882cf99:hunter2\n"
        "deadbeef:s3cr3t:alice\n"
        "cafebabe:pa:ss:word\n"
    )
    assert john.JohnService._parse_show(out) == [
        {
            "hash": "5f4dcc3b5aa765d61d8327deb882cf99",
            "password": "hunter2",
            "username": None,
        },
        {"hash": "deadbeef", "password": "s3cr3t", "username": "alice"},
        # only two splits: any further colons stay inside the username
        {"hash": "cafebabe", "password": "pa", "username": "ss:word"},
    ]


def test_parse_show_keeps_empty_fields_from_malformed_lines() -> None:
    cracked = john.JohnService._parse_show(":pw\nh::\n:\n::::\n")
    assert cracked == [
        {"hash": "", "password": "pw", "username": None},
        {"hash": "h", "password": "", "username": ""},
        {"hash": "", "password": "", "username": None},
        # "::::" splits into ["", "", "::"]: the leftover colons stay put
        {"hash": "", "password": "", "username": "::"},
    ]


def test_parse_show_does_not_validate_hash_shape() -> None:
    # garbage "hashes" are recorded as-is; format validation is john's job
    cracked = john.JohnService._parse_show("not-a-hash:pw\n$$$::\n")
    assert cracked[0] == {"hash": "not-a-hash", "password": "pw", "username": None}
    assert cracked[1] == {"hash": "$$$", "password": "", "username": ""}


def test_parse_show_does_not_normalize_crlf() -> None:
    # current deterministic behaviour: a trailing CRLF is stripped by
    # .strip(), but an inner \r stays glued to the last field of the line
    cracked = john.JohnService._parse_show("h:p\r\nh2:p2\r\n")
    assert cracked == [
        {"hash": "h", "password": "p\r", "username": None},
        {"hash": "h2", "password": "p2", "username": None},
    ]


# ---- _parse_show: truncated output -------------------------------------------


def test_parse_show_drops_a_fragment_cut_before_the_colon() -> None:
    # a killed run cuts the last line short: the complete line still parses,
    # a fragment without a colon is dropped
    out = "deadbeef:hunter2\n5f4dcc3b5aa765d61d8327deb882c\ncafe"
    assert john.JohnService._parse_show(out) == [
        {"hash": "deadbeef", "password": "hunter2", "username": None}
    ]


def test_parse_show_truncated_after_the_colon_yields_empty_password() -> None:
    # cut exactly after the colon: the line still parses with password ""
    assert john.JohnService._parse_show("deadbeef:") == [
        {"hash": "deadbeef", "password": "", "username": None}
    ]


# ---- _as_text -----------------------------------------------------------------


def test_as_text_handles_none_bytes_and_broken_utf8() -> None:
    assert john._as_text(None) == ""
    assert john._as_text(b"partial output") == "partial output"
    # invalid UTF-8 becomes replacement characters, never an exception
    assert john._as_text(b"\xff\xfe") == "\ufffd\ufffd"
    assert john._as_text("plain text") == "plain text"


# ---- missing binary -----------------------------------------------------------


def test_run_missing_binary_reports_not_installed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _missing_binary(monkeypatch)
    res = john.JohnService()._run(["john", "--list=formats"])
    assert res == {
        "stdout": "",
        "stderr": "john not installed",
        "rc": -1,
        "success": False,
        "timed_out": False,
    }


def test_crack_missing_binary_is_safe_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _missing_binary(monkeypatch)
    out = john.JohnService().crack(
        ["deadbeef"], format="raw-md5", wordlist="wl.txt", max_time=5
    )
    assert out["success"] is False
    assert out["timed_out"] is False
    assert out["rc"] == -1
    assert out["stderr"] == "john not installed"
    assert out["cracked"] == []
    # both the crack run and the --show run were attempted ...
    assert len(fake.calls) == 2
    assert "--show" in fake.calls[1]["argv"]
    # ... and the temp hash file is gone afterwards
    assert not Path(fake.calls[0]["argv"][-1]).exists()


def test_crack_file_missing_binary_is_safe(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    hf = tmp_path / "hashes.txt"
    hf.write_text("deadbeef\n", encoding="utf-8")
    _missing_binary(monkeypatch)
    out = john.JohnService().crack_file(str(hf), format="raw-md5")
    assert out["success"] is False
    assert out["cracked"] == []


def test_status_missing_binary_is_not_running(monkeypatch: pytest.MonkeyPatch) -> None:
    _missing_binary(monkeypatch)
    info = john.JohnService().status()
    assert info["running"] is False
    assert info["raw"] == ""
    assert "guesses" not in info
    assert "time" not in info


def test_list_formats_missing_binary_is_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    _missing_binary(monkeypatch)
    assert john.JohnService().list_formats() == []


def test_john_crack_convenience_missing_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    _missing_binary(monkeypatch)
    out = john.john_crack("deadbeef", format="raw-md5")
    assert out["success"] is False
    assert out["cracked"] == []


# ---- timeouts -----------------------------------------------------------------


def test_run_timeout_without_partial_output(monkeypatch: pytest.MonkeyPatch) -> None:
    exc = subprocess.TimeoutExpired(cmd="john", timeout=5)
    monkeypatch.setattr(subprocess, "run", FakeRun(error=exc))
    res = john.JohnService()._run(["john"], timeout=5)
    assert res == {
        "stdout": "",
        "stderr": "",
        "rc": None,
        "success": False,
        "timed_out": True,
    }


def test_run_timeout_decodes_partial_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    exc = subprocess.TimeoutExpired(
        cmd="john", timeout=5, output=b"deadbeef:hunter", stderr=b"warning: slow"
    )
    monkeypatch.setattr(subprocess, "run", FakeRun(error=exc))
    res = john.JohnService()._run(["john"], timeout=5)
    assert res["stdout"] == "deadbeef:hunter"
    assert res["stderr"] == "warning: slow"
    assert res["rc"] is None
    assert res["success"] is False
    assert res["timed_out"] is True


def test_run_timeout_replaces_invalid_utf8(monkeypatch: pytest.MonkeyPatch) -> None:
    exc = subprocess.TimeoutExpired(cmd="john", timeout=5, output=b"\xff\xfe")
    monkeypatch.setattr(subprocess, "run", FakeRun(error=exc))
    res = john.JohnService()._run(["john"], timeout=5)
    assert res["stdout"] == "\ufffd\ufffd"
    assert res["timed_out"] is True


def test_crack_timeout_reports_timed_out(monkeypatch: pytest.MonkeyPatch) -> None:
    exc = subprocess.TimeoutExpired(cmd="john", timeout=5)
    fake = FakeRun(error=exc)
    monkeypatch.setattr(subprocess, "run", fake)
    out = john.JohnService().crack(["deadbeef"], format="raw-md5", max_time=5)
    assert out["timed_out"] is True
    assert out["success"] is False
    assert out["cracked"] == []
    assert len(fake.calls) == 2  # crack run + --show run, both timed out


def test_crack_passes_timeout_budget_to_subprocess(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeRun(results=[FakeProc(), FakeProc(stdout="")])
    monkeypatch.setattr(subprocess, "run", fake)
    john.JohnService().crack(["deadbeef"], max_time=300)
    # the crack run gets max_time + 60; the --show run keeps the default
    assert fake.calls[0]["kwargs"]["timeout"] == 360
    assert fake.calls[1]["kwargs"]["timeout"] == 3600


# ---- other subprocess failure modes -------------------------------------------


def test_run_unexpected_oserror_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    # e.g. the binary exists but is not executable: not a FileNotFoundError,
    # so the defensive branch answers with the error text
    monkeypatch.setattr(
        subprocess, "run", FakeRun(error=PermissionError(13, "Permission denied"))
    )
    res = john.JohnService()._run(["john"])
    assert res == {
        "stdout": "",
        "stderr": "[Errno 13] Permission denied",
        "rc": -1,
        "success": False,
        "timed_out": False,
    }


def test_run_normalises_none_streams_and_nonzero_rc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        subprocess,
        "run",
        FakeRun(results=[FakeProc(stdout=None, stderr=None, returncode=1)]),
    )
    res = john.JohnService()._run(["john"])
    assert res == {
        "stdout": "",
        "stderr": "",
        "rc": 1,
        "success": False,
        "timed_out": False,
    }


# ---- empty/garbage output through the public methods --------------------------


def test_status_empty_output_is_not_running(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subprocess, "run", FakeRun(results=[FakeProc(stdout="")]))
    assert john.JohnService().status() == {"running": False, "raw": ""}


def test_status_garbage_output_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    out = "junk without markers\n??? !!!\n"
    monkeypatch.setattr(subprocess, "run", FakeRun(results=[FakeProc(stdout=out)]))
    info = john.JohnService().status()
    assert info["running"] is False
    assert info["raw"] == out
    for key in ("guesses", "time", "cps", "trying"):
        assert key not in info


def test_status_substring_markers_are_matched_loosely(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # current deterministic behaviour: "active" is a substring match, so an
    # "inactive" line still flips running to True
    out = "Guesses: 7\ninactive session\n"
    monkeypatch.setattr(subprocess, "run", FakeRun(results=[FakeProc(stdout=out)]))
    info = john.JohnService().status()
    assert info["running"] is True
    assert info["guesses"] == "7"


def test_list_formats_filters_blank_and_comment_lines(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out = "md5\n\n# dynamic formats\n  raw-md5  \nraw-sha1\n"
    monkeypatch.setattr(subprocess, "run", FakeRun(results=[FakeProc(stdout=out)]))
    assert john.JohnService().list_formats() == ["md5", "raw-md5", "raw-sha1"]


def test_list_formats_empty_output(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subprocess, "run", FakeRun(results=[FakeProc(stdout="")]))
    assert john.JohnService().list_formats() == []


# ---- hash-file handling and argv shaping --------------------------------------


def test_crack_writes_hash_file_and_removes_it(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, str] = {}

    def run(argv: list[str], **kwargs: Any) -> FakeProc:
        path = argv[-1]
        seen["path"] = path
        seen["content"] = Path(path).read_text(encoding="utf-8")
        if "--show" in argv:
            return FakeProc(stdout="deadbeef:hunter2:attacker\n")
        return FakeProc()

    monkeypatch.setattr(subprocess, "run", run)
    out = john.JohnService().crack(
        ["deadbeef", "cafebabe"], format="raw-md5", wordlist="wl.txt", max_time=5
    )
    assert seen["content"] == "deadbeef\ncafebabe"
    assert out["cracked"] == [
        {"hash": "deadbeef", "password": "hunter2", "username": "attacker"}
    ]
    assert not Path(seen["path"]).exists()  # temp hash file cleaned up


def test_crack_accepts_a_plain_string(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, str] = {}

    def run(argv: list[str], **kwargs: Any) -> FakeProc:
        if "--show" not in argv:
            seen["content"] = Path(argv[-1]).read_text(encoding="utf-8")
        return FakeProc(stdout="")

    monkeypatch.setattr(subprocess, "run", run)
    out = john.JohnService().crack("deadbeef", format="raw-md5", wordlist="wl.txt")
    assert seen["content"] == "deadbeef"
    assert out["cracked"] == []


def test_build_argv_exact_shape_without_default_wordlist(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(john, "DEFAULT_WORDLIST", tmp_path / "nope.txt")
    argv = john.JohnService()._build_argv("/tmp/hashes", "raw-md5", None, 60)
    assert argv == [
        "john",
        "--format",
        "raw-md5",
        "--max-run-time",
        "60",
        "/tmp/hashes",
    ]


def test_build_argv_uses_default_wordlist_when_present(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    wl = tmp_path / "rockyou.txt"
    wl.write_text("password\n", encoding="utf-8")
    monkeypatch.setattr(john, "DEFAULT_WORDLIST", wl)
    # max_time=0 is falsy: no --max-run-time, and no format without one
    argv = john.JohnService()._build_argv("/tmp/hashes", None, None, 0)
    assert argv == ["john", "--wordlist", str(wl), "/tmp/hashes"]


# ---- convenience entry point ---------------------------------------------------


def test_john_crack_convenience_parses_show(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeRun(results=[FakeProc(), FakeProc(stdout="deadbeef:hunter2\n")])
    monkeypatch.setattr(subprocess, "run", fake)
    out = john.john_crack(["deadbeef"], format="raw-md5", wordlist="wl.txt")
    assert out["success"] is True
    assert out["cracked"] == [
        {"hash": "deadbeef", "password": "hunter2", "username": None}
    ]


# ---- JohnRunner edges -----------------------------------------------------------


def test_runner_missing_binary_tries_all_formats(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _missing_binary(monkeypatch)
    out = john.JohnRunner().crack_ctf_hashes(["deadbeef", "cafebabe"])
    assert out["total"] == 2
    assert out["formats_tried"] == list(john.CTF_FORMATS)
    assert out["cracked"] == []
    assert out["by_format"] == {}
    assert out["remaining"] == ["deadbeef", "cafebabe"]


def test_runner_with_no_hashes_tries_no_formats(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeRun()
    monkeypatch.setattr(subprocess, "run", fake)
    out = john.JohnRunner().crack_ctf_hashes([])
    assert out["total"] == 0
    assert out["formats_tried"] == []
    assert out["remaining"] == []
    assert fake.calls == []  # nothing is ever invoked for an empty input


def test_runner_counts_a_single_string_as_one_hash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _missing_binary(monkeypatch)
    out = john.JohnRunner().crack_ctf_hashes("deadbeef", formats=["raw-md5"])
    assert out["total"] == 1
    assert out["formats_tried"] == ["raw-md5"]
    assert out["remaining"] == ["deadbeef"]


def test_runner_stops_after_a_format_cracks(monkeypatch: pytest.MonkeyPatch) -> None:
    def run(argv: list[str], **kwargs: Any) -> FakeProc:
        if "--show" in argv:
            content = Path(argv[-1]).read_text(encoding="utf-8")
            if "deadbeef" in content:
                return FakeProc(stdout="deadbeef:hunter2\n")
            return FakeProc(stdout="")
        return FakeProc()

    monkeypatch.setattr(subprocess, "run", run)
    out = john.JohnRunner().crack_ctf_hashes(
        ["deadbeef", "cafebabe"], formats=["raw-md5", "nt"]
    )
    assert out["formats_tried"] == ["raw-md5", "nt"]
    assert out["by_format"]["raw-md5"][0]["password"] == "hunter2"
    assert out["cracked"] == [
        {"hash": "deadbeef", "password": "hunter2", "username": None}
    ]
    assert out["remaining"] == ["cafebabe"]
    assert out["total"] == 2
