# Deterministic offline edge-case tests for scripts/qualify.py (#342).
#
# Every network call (urllib.request.urlopen), subprocess (the chaos stage's
# docker exec) and clock is mocked; the module is re-imported per test via
# importlib so module-level argument parsing (sys.argv[1] -> BASE) and the
# global results list start clean. No filesystem side effect happens anywhere:
# the only bytes qualify.py touches are the in-memory zip it builds for the
# SAST upload. Covers argument parsing, pass/fail summaries, missing or
# malformed inputs to every stage, and the exit codes of main()/summary().
from __future__ import annotations

import importlib.util
import io
import json
import re
import runpy
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

QUALIFY_PATH = Path(__file__).resolve().parents[1] / "scripts" / "qualify.py"


def _load_qualify(argv=None):
    """Fresh import of scripts/qualify.py with a controlled sys.argv.

    The module reads sys.argv[1] and stamps STAMP at import time, so each
    test loads its own copy instead of mutating a shared one.
    """
    spec = importlib.util.spec_from_file_location("qualify_under_test", QUALIFY_PATH)
    mod = importlib.util.module_from_spec(spec)
    old_argv = sys.argv
    # Always set argv: the module reads sys.argv[1] at import time, and
    # pytest's own argv must never leak into the module under test.
    sys.argv = list(argv) if argv is not None else ["qualify.py"]
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.argv = old_argv
    return mod


class FakeTime:
    """Deterministic clock: sleep() advances time instead of waiting.

    The start epoch is post-1980 so zipfile (which stamps entries from
    time.time() when the runpy tests patch the global clock) stays happy.
    """

    def __init__(self, start: float = 1_800_000_000.0):
        self.t = start
        self.sleeps: list[float] = []

    def time(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.t += seconds


class FakeAPI:
    """Scripted stand-in for qualify.api: (method, path, body) in, canned out.

    Routes are (method, regex, response) triples matched in order; a response
    may be a callable taking the per-route hit counter, which lets stateful
    sequences (health before/after the chaos kill) be scripted deterministically.
    An unrouted call raises instead of silently passing.
    """

    def __init__(self):
        self.routes: list[tuple[str, re.Pattern, object]] = []
        self.calls: list[tuple[str, str, object]] = []
        self._hits: dict[tuple[str, str], int] = {}

    def add(self, method: str, pattern: str, response) -> FakeAPI:
        self.routes.append((method, re.compile(pattern), response))
        return self

    def __call__(self, method, path, body=None, timeout=60):
        self.calls.append((method, path, body))
        for m, rx, resp in self.routes:
            if m == method and rx.search(path):
                key = (method, path)
                n = self._hits.get(key, 0)
                self._hits[key] = n + 1
                return resp(n) if callable(resp) else resp
        raise AssertionError(f"unrouted call: {method} {path}")

    def paths(self) -> list[str]:
        return [p for _, p, _ in self.calls]


def _http_error(url: str, code: int, raw: bytes) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, code, "err", {}, io.BytesIO(raw))


class _FakeResponse:
    def __init__(self, status: int, raw: bytes):
        self.status = status
        self._raw = raw

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _urlopen_fake(table):
    """urlopen stand-in: table maps (method, path-substring) -> callable(req)."""
    seen: list[urllib.request.Request] = []

    def urlopen(req, timeout=None):
        seen.append(req)
        for (method, frag), handler in table.items():
            if req.method == method and frag in req.full_url:
                return handler(req)
        raise AssertionError(f"unrouted urlopen: {req.method} {req.full_url}")

    urlopen.seen = seen
    return urlopen


# ── argument parsing ────────────────────────────────────────────────────────


def test_default_base_when_no_args():
    mod = _load_qualify(["qualify.py"])
    assert mod.BASE == "http://127.0.0.1:3137"


def test_base_taken_from_first_argument():
    mod = _load_qualify(["qualify.py", "http://10.0.0.9:9"])
    assert mod.BASE == "http://10.0.0.9:9"


def test_only_first_argument_matters():
    mod = _load_qualify(["qualify.py", "http://host:1", "stray", "args"])
    assert mod.BASE == "http://host:1"


def test_module_constants_and_stamp():
    mod = _load_qualify(["qualify.py"])
    assert mod.TARGET == "h4k_vulnlab"
    assert mod.FUZZ_PORT == 3138
    assert re.match(r"^\d{8}-\d{6}$", mod.STAMP)
    assert mod.results == []


# ── check() / summary(): pass and fail summaries ───────────────────────────


def test_check_pass_appends_and_prints(capsys):
    mod = _load_qualify()
    assert mod.check("a", True, "detail") is True
    assert mod.results == [("a", True, "detail")]
    assert "[PASS] a — detail" in capsys.readouterr().out


def test_check_fail_appends_and_prints(capsys):
    mod = _load_qualify()
    assert mod.check("b", False) is False
    assert mod.results == [("b", False, "")]
    out = capsys.readouterr().out
    assert "[FAIL] b" in out
    assert "—" not in out  # no detail, no em-dash


def test_summary_empty_run_passes(capsys):
    mod = _load_qualify()
    assert mod.summary(0) == 0
    out = capsys.readouterr().out
    assert "0/0 stages passed" in out
    assert "FAILED" not in out


def test_summary_all_pass_returns_given_code(capsys):
    mod = _load_qualify()
    mod.check("a", True)
    mod.check("b", True)
    mod.check("c", True)
    assert mod.summary(0) == 0
    out = capsys.readouterr().out
    assert "3/3 stages passed" in out
    assert "FAILED" not in out


def test_summary_failures_force_exit_one(capsys):
    mod = _load_qualify()
    mod.check("a", True)
    mod.check("b", False, "boom")
    mod.check("c", True)
    assert mod.summary(0) == 1
    out = capsys.readouterr().out
    assert "2/3 stages passed" in out
    assert "FAILED: b" in out


def test_summary_lists_every_failed_check(capsys):
    mod = _load_qualify()
    mod.check("x", False)
    mod.check("y", True)
    mod.check("z", False)
    assert mod.summary(1) == 1
    out = capsys.readouterr().out
    assert "FAILED: x, z" in out


# ── api(): request shape and response parsing ──────────────────────────────


def test_api_get_sends_no_body_and_parses_json(monkeypatch):
    mod = _load_qualify(["qualify.py", "http://base:1"])
    captured = {}

    def handler(req):
        captured["req"] = req
        return _FakeResponse(200, b'{"ok": true}')

    monkeypatch.setattr(
        mod.urllib.request,
        "urlopen",
        _urlopen_fake({("GET", "http://base:1/api/health"): handler}),
    )
    status, payload = mod.api("GET", "/api/health")
    req = captured["req"]
    assert req.full_url == "http://base:1/api/health"
    assert req.data is None
    assert "Content-Type" not in req.headers
    assert status == 200 and payload == {"ok": True}


def test_api_post_json_encodes_body_and_header(monkeypatch):
    mod = _load_qualify(["qualify.py", "http://base:1"])
    captured = {}

    def handler(req):
        captured["req"] = req
        return _FakeResponse(200, b"{}")

    monkeypatch.setattr(
        mod.urllib.request,
        "urlopen",
        _urlopen_fake({("POST", "http://base:1/x"): handler}),
    )
    mod.api("POST", "/x", {"a": 1})
    req = captured["req"]
    assert req.data == json.dumps({"a": 1}).encode()
    assert req.get_header("Content-type") == "application/json"
    assert req.method == "POST"


def test_api_empty_success_body_is_empty_dict(monkeypatch):
    mod = _load_qualify()
    monkeypatch.setattr(
        mod.urllib.request,
        "urlopen",
        _urlopen_fake(
            {
                (
                    "GET",
                    "/empty",
                ): lambda req: _FakeResponse(200, b"")
            }
        ),
    )
    assert mod.api("GET", "/empty") == (200, {})


def test_api_non_json_success_body_wrapped_as_text(monkeypatch):
    mod = _load_qualify()
    monkeypatch.setattr(
        mod.urllib.request,
        "urlopen",
        _urlopen_fake(
            {("GET", "/plain"): lambda req: _FakeResponse(200, b"just words")}
        ),
    )
    assert mod.api("GET", "/plain") == (200, {"_text": "just words"})


@pytest.mark.parametrize(
    "raw,expected",
    [
        (b'{"detail": "nope"}', (500, {"detail": "nope"})),
        (b"plain text", (500, {"detail": "plain text"})),
        (b"", (500, {"detail": ""})),
    ],
)
def test_api_http_error_paths(monkeypatch, raw, expected):
    mod = _load_qualify()

    def handler(req):
        raise _http_error(req.full_url, 500, raw)

    monkeypatch.setattr(
        mod.urllib.request, "urlopen", _urlopen_fake({("GET", "/boom"): handler})
    )
    assert mod.api("GET", "/boom") == expected


def test_api_http_error_json_body(monkeypatch):
    mod = _load_qualify()

    def handler(req):
        raise _http_error(req.full_url, 422, b'{"detail": "bad"}')

    monkeypatch.setattr(
        mod.urllib.request, "urlopen", _urlopen_fake({("GET", "/u"): handler})
    )
    assert mod.api("GET", "/u") == (422, {"detail": "bad"})


# ── wait_job(): polling loop ────────────────────────────────────────────────


@pytest.mark.parametrize("terminal", ["done", "completed", "failed", "error"])
def test_wait_job_returns_on_terminal_status(terminal):
    mod = _load_qualify()
    fake = FakeAPI().add("GET", r"/api/jobs/", (200, {"status": terminal, "n": 1}))
    mod.api = fake
    assert mod.wait_job("/api/jobs", "j1") == {"status": terminal, "n": 1}
    assert len(fake.calls) == 1  # terminal on the first poll


def test_wait_job_polls_until_done(monkeypatch):
    mod = _load_qualify()
    monkeypatch.setattr(mod, "time", FakeTime())
    responses = [
        (200, {"status": "running"}),
        (200, {"status": "running"}),
        (200, {"status": "done"}),
    ]

    def route(n):
        return responses[min(n, len(responses) - 1)]

    fake = FakeAPI().add("GET", r"/api/jobs/", route)
    mod.api = fake
    assert mod.wait_job("/api/jobs", "j1", timeout=100) == {"status": "done"}
    assert len(fake.calls) == 3


def test_wait_job_non_200_sleeps_and_returns_empty_last():
    mod = _load_qualify()
    clock = FakeTime()
    mod.time = clock
    fake = FakeAPI().add("GET", r"/api/jobs/", (500, {"detail": "booting"}))
    mod.api = fake
    assert mod.wait_job("/api/jobs", "j1", timeout=25) == {}
    # One 5s backoff per failed poll until the 25s deadline: t=0,5,10,15,20.
    assert clock.sleeps == [5] * 5


def test_wait_job_non_dict_payload_treated_as_empty():
    mod = _load_qualify()
    mod.time = FakeTime()
    fake = FakeAPI().add("GET", r"/api/jobs/", (200, ["not", "a", "dict"]))
    mod.api = fake
    assert mod.wait_job("/api/jobs", "j1", timeout=20) == {}


# ── stage_health ────────────────────────────────────────────────────────────


def test_stage_health_pass_when_msf_reachable():
    mod = _load_qualify()
    fake = FakeAPI().add(
        "GET",
        r"^/api/health$",
        (
            200,
            {"msf": {"reachable": True, "version": {"version": "6.4.42"}}},
        ),
    )
    mod.api = fake
    assert mod.stage_health() is True
    assert mod.results == [("health: api ok + msf reachable", True, "6.4.42")]


def test_stage_health_waits_until_msf_comes_up(monkeypatch):
    mod = _load_qualify()
    clock = FakeTime()
    mod.time = clock
    responses = [
        (200, {"msf": {"reachable": False, "version": {}}}),
        (200, {"msf": {"reachable": True, "version": {"version": "6.4.42"}}}),
    ]
    fake = FakeAPI().add("GET", r"^/api/health$", lambda n: responses[min(n, 1)])
    mod.api = fake
    assert mod.stage_health() is True
    assert clock.sleeps == [10]


def test_stage_health_times_out_with_unreachable_stack(monkeypatch):
    mod = _load_qualify()
    clock = FakeTime()
    mod.time = clock
    fake = FakeAPI().add("GET", r"^/api/health$", (503, {}))
    mod.api = fake
    assert mod.stage_health() is False
    assert mod.results == [("health: api ok + msf reachable", False, "")]
    assert clock.sleeps == [10] * 60  # 600s deadline, 10s per poll


def test_stage_health_exception_becomes_detail(monkeypatch):
    mod = _load_qualify()
    mod.time = FakeTime()

    def boom(method, path, body=None, timeout=60):
        raise urllib.error.URLError("connection refused")

    mod.api = boom
    assert mod.stage_health() is False
    assert mod.results[0][1] is False
    assert "connection refused" in mod.results[0][2]
    assert len(mod.results[0][2]) <= 100  # detail is truncated to 100 chars


# ── stage_engagement ────────────────────────────────────────────────────────


def test_stage_engagement_success_returns_id():
    mod = _load_qualify()
    fake = (
        FakeAPI()
        .add("POST", r"^/api/engagement$", (200, {"id": "eng1"}))
        .add("POST", r"^/api/session/scope$", (200, {"ok": True}))
    )
    mod.api = fake
    assert mod.stage_engagement() == "eng1"
    body = fake.calls[0][2]
    assert body["scope"] == ["172.18.0.0/16"]
    assert body["name"].startswith("qualify-")
    assert fake.calls[1] == ("POST", "/api/session/scope", {"engagement_id": "eng1"})


def test_stage_engagement_create_failure_returns_empty():
    mod = _load_qualify()
    fake = FakeAPI().add("POST", r"^/api/engagement$", (500, {"detail": "boom"}))
    mod.api = fake
    assert mod.stage_engagement() == ""
    assert mod.results[0][1] is False
    assert mod.results[0][2].startswith("HTTP 500:")


def test_stage_engagement_missing_id_is_failure():
    mod = _load_qualify()
    fake = FakeAPI().add("POST", r"^/api/engagement$", (200, {"no_id": True}))
    mod.api = fake
    assert mod.stage_engagement() == ""
    assert mod.results[0][1] is False


def test_stage_engagement_scope_failure_returns_empty():
    mod = _load_qualify()
    fake = (
        FakeAPI()
        .add("POST", r"^/api/engagement$", (200, {"id": "eng1"}))
        .add("POST", r"^/api/session/scope$", (403, {"detail": "denied"}))
    )
    mod.api = fake
    assert mod.stage_engagement() == ""
    assert mod.results == [("engagement: create + engage scope", False, "eng1")]


# ── stage_scan ──────────────────────────────────────────────────────────────


def test_stage_scan_starts_and_completes():
    mod = _load_qualify()
    fake = (
        FakeAPI()
        .add("POST", r"^/api/scan$", (200, {"id": "job9"}))
        .add("GET", r"^/api/jobs/job9$", (200, {"status": "done"}))
    )
    mod.api = fake
    assert mod.stage_scan() == "job9"
    body = fake.calls[0][2]
    assert body["target"] == mod.TARGET
    assert body["mode"] == "overt" and body["depth"] == "full"


def test_stage_scan_start_failure_returns_empty():
    mod = _load_qualify()
    fake = FakeAPI().add("POST", r"^/api/scan$", (500, {"detail": "no"}))
    mod.api = fake
    assert mod.stage_scan() == ""
    assert mod.results == [("scan: quick overt scan of vulnlab starts", False, "")]


def test_stage_scan_missing_job_id_is_failure():
    mod = _load_qualify()
    fake = FakeAPI().add("POST", r"^/api/scan$", (200, {"no_id": True}))
    mod.api = fake
    assert mod.stage_scan() == ""
    assert mod.results[0][1] is False


def test_stage_scan_failed_job_returns_empty():
    mod = _load_qualify()
    fake = (
        FakeAPI()
        .add("POST", r"^/api/scan$", (200, {"id": "job9"}))
        .add("GET", r"^/api/jobs/job9$", (200, {"status": "failed"}))
    )
    mod.api = fake
    assert mod.stage_scan() == ""
    assert ("scan: job completes", False, "failed") in mod.results


# ── stage_report ────────────────────────────────────────────────────────────


def test_stage_report_returns_first_host_address():
    mod = _load_qualify()
    fake = FakeAPI().add(
        "GET",
        r"^/api/report/job9$",
        (200, {"hosts": [{"address": "172.18.0.5"}]}),
    )
    mod.api = fake
    assert mod.stage_report("job9") == "172.18.0.5"
    assert mod.results == [("report: vulnlab host present", True, "1 hosts")]


def test_stage_report_no_hosts_is_failure():
    mod = _load_qualify()
    fake = FakeAPI().add("GET", r"^/api/report/job9$", (200, {"hosts": []}))
    mod.api = fake
    assert mod.stage_report("job9") == ""
    assert mod.results[0][1] is False


def test_stage_report_non_dict_payload_is_failure():
    mod = _load_qualify()
    fake = FakeAPI().add("GET", r"^/api/report/job9$", (200, ["junk"]))
    mod.api = fake
    assert mod.stage_report("job9") == ""
    assert mod.results == [("report: vulnlab host present", False, "0 hosts")]


# ── stage_fingerprint ───────────────────────────────────────────────────────


def test_stage_fingerprint_sync_response_passes():
    mod = _load_qualify()
    fake = FakeAPI().add("POST", r"^/api/neighbors/fingerprint$", (200, {}))
    mod.api = fake
    assert mod.stage_fingerprint("172.18.0.5") is True
    assert mod.results == [
        ("fingerprint: service/version sweep runs", True, "sync response")
    ]
    assert fake.calls[0][2] == {"ip": "172.18.0.5"}


def test_stage_fingerprint_without_host_sends_empty_body():
    mod = _load_qualify()
    fake = FakeAPI().add("POST", r"^/api/neighbors/fingerprint$", (200, {}))
    mod.api = fake
    assert mod.stage_fingerprint() is True
    assert fake.calls[0][2] == {}


def test_stage_fingerprint_job_status_is_polled():
    mod = _load_qualify()
    fake = (
        FakeAPI()
        .add("POST", r"^/api/neighbors/fingerprint$", (200, {"job_id": "fp1"}))
        .add(
            "GET", r"^/api/neighbors/fingerprint/status/fp1$", (200, {"status": "done"})
        )
    )
    mod.api = fake
    assert mod.stage_fingerprint("1.2.3.4") is True
    assert mod.results[-1] == (
        "fingerprint: service/version sweep runs",
        True,
        "status=done",
    )


def test_stage_fingerprint_id_key_also_accepted():
    mod = _load_qualify()
    fake = (
        FakeAPI()
        .add("POST", r"^/api/neighbors/fingerprint$", (200, {"id": "fp2"}))
        .add(
            "GET", r"^/api/neighbors/fingerprint/status/fp2$", (200, {"status": "done"})
        )
    )
    mod.api = fake
    assert mod.stage_fingerprint() is True


def test_stage_fingerprint_http_error_is_failure():
    mod = _load_qualify()
    fake = FakeAPI().add("POST", r"^/api/neighbors/fingerprint$", (500, {}))
    mod.api = fake
    assert mod.stage_fingerprint() is False
    assert mod.results == [
        ("fingerprint: service/version sweep runs", False, "HTTP 500")
    ]


# ── stage_vulnleads ─────────────────────────────────────────────────────────


def test_stage_vulnleads_passes_on_dict():
    mod = _load_qualify()
    fake = FakeAPI().add("POST", r"^/api/vulnleads$", (200, {"leads": []}))
    mod.api = fake
    assert mod.stage_vulnleads() is True
    assert fake.calls[0][2] == {"target": mod.TARGET}


def test_stage_vulnleads_fails_on_http_error():
    mod = _load_qualify()
    fake = FakeAPI().add("POST", r"^/api/vulnleads$", (502, {}))
    mod.api = fake
    assert mod.stage_vulnleads() is False
    assert mod.results == [("vulnleads: version-lead check answers", False, "HTTP 502")]


def test_stage_vulnleads_fails_on_non_dict():
    mod = _load_qualify()
    fake = FakeAPI().add("POST", r"^/api/vulnleads$", (200, "nope"))
    mod.api = fake
    assert mod.stage_vulnleads() is False


# ── stage_sast (builds a real in-memory zip; urlopen is the only seam) ─────


def test_stage_sast_flags_strcpy(monkeypatch):
    mod = _load_qualify(["qualify.py", "http://base:1"])
    captured = {}

    def handler(req):
        captured["req"] = req
        return _FakeResponse(
            200, json.dumps({"findings": [{"rule": "strcpy"}]}).encode()
        )

    monkeypatch.setattr(
        mod.urllib.request,
        "urlopen",
        _urlopen_fake({("POST", "http://base:1/api/source/scan/upload"): handler}),
    )
    assert mod.stage_sast() is True
    assert mod.results == [("sast: upload flags strcpy", True, "1 findings")]
    body = captured["req"].data
    assert b"vuln.zip" in body  # multipart filename
    assert b"strcpy" in body  # stored (uncompressed) zip carries the source


def test_stage_sast_no_findings_is_failure(monkeypatch):
    mod = _load_qualify()

    def handler(req):
        return _FakeResponse(200, b'{"findings": []}')

    monkeypatch.setattr(
        mod.urllib.request, "urlopen", _urlopen_fake({("POST", "/upload"): handler})
    )
    assert mod.stage_sast() is False
    assert mod.results == [("sast: upload flags strcpy", False, "0 findings")]


def test_stage_sast_non_dict_payload_is_failure(monkeypatch):
    mod = _load_qualify()

    def handler(req):
        return _FakeResponse(200, b'["junk"]')

    monkeypatch.setattr(
        mod.urllib.request, "urlopen", _urlopen_fake({("POST", "/upload"): handler})
    )
    assert mod.stage_sast() is False


def test_stage_sast_http_error_is_failure(monkeypatch):
    mod = _load_qualify()

    def handler(req):
        raise _http_error(req.full_url, 413, b"too big")

    monkeypatch.setattr(
        mod.urllib.request, "urlopen", _urlopen_fake({("POST", "/upload"): handler})
    )
    assert mod.stage_sast() is False
    assert mod.results == [("sast: upload flags strcpy", False, "HTTP 413")]


def test_stage_sast_connection_error_is_failure(monkeypatch):
    mod = _load_qualify()

    def handler(req):
        raise urllib.error.URLError("refused")

    monkeypatch.setattr(
        mod.urllib.request, "urlopen", _urlopen_fake({("POST", "/upload"): handler})
    )
    assert mod.stage_sast() is False
    assert "refused" in mod.results[0][2]


# ── stage_sca ───────────────────────────────────────────────────────────────


def test_stage_sca_passes_with_cves():
    mod = _load_qualify()
    fake = FakeAPI().add(
        "POST",
        r"^/api/source/sca$",
        (200, {"cves": [{"id": "CVE-1"}, {"id": "CVE-2"}]}),
    )
    mod.api = fake
    assert mod.stage_sca() is True
    assert mod.results == [("sca: fixture lockfile yields CVEs", True, "2 CVEs")]
    assert fake.calls[0][2]["git_url"].startswith("https://github.com/")


def test_stage_sca_no_cves_is_failure():
    mod = _load_qualify()
    fake = FakeAPI().add("POST", r"^/api/source/sca$", (200, {"cves": []}))
    mod.api = fake
    assert mod.stage_sca() is False
    assert mod.results == [("sca: fixture lockfile yields CVEs", False, "0 CVEs")]


def test_stage_sca_http_error_is_failure():
    mod = _load_qualify()
    fake = FakeAPI().add("POST", r"^/api/source/sca$", (500, {}))
    mod.api = fake
    assert mod.stage_sca() is False
    assert mod.results == [("sca: fixture lockfile yields CVEs", False, "HTTP 500")]


# ── stage_fuzz ──────────────────────────────────────────────────────────────


def test_stage_fuzz_completes_with_candidates():
    mod = _load_qualify()
    fake = (
        FakeAPI()
        .add("POST", r"^/api/fuzz$", (200, {"job_id": "fz1"}))
        .add("GET", r"^/api/fuzz/fz1$", (200, {"status": "done", "candidates": ["a"]}))
    )
    mod.api = fake
    assert mod.stage_fuzz() is True
    body = fake.calls[0][2]
    assert body["target"] == mod.TARGET and body["port"] == mod.FUZZ_PORT
    assert [name for name, _, _ in mod.results] == [
        "fuzz: short run against vulnlab starts",
        "fuzz: job completes with candidate shape",
    ]


def test_stage_fuzz_start_failure_is_failure():
    mod = _load_qualify()
    fake = FakeAPI().add("POST", r"^/api/fuzz$", (500, {}))
    mod.api = fake
    assert mod.stage_fuzz() is False
    assert mod.results == [("fuzz: short run against vulnlab starts", False, "")]


def test_stage_fuzz_missing_job_id_is_failure():
    mod = _load_qualify()
    fake = FakeAPI().add("POST", r"^/api/fuzz$", (200, {}))
    mod.api = fake
    assert mod.stage_fuzz() is False


def test_stage_fuzz_non_done_status_is_failure():
    mod = _load_qualify()
    fake = (
        FakeAPI()
        .add("POST", r"^/api/fuzz$", (200, {"job_id": "fz1"}))
        .add("GET", r"^/api/fuzz/fz1$", (200, {"status": "error", "candidates": []}))
    )
    mod.api = fake
    assert mod.stage_fuzz() is False
    assert mod.results[-1] == (
        "fuzz: job completes with candidate shape",
        False,
        "0 candidates",
    )


# ── stage_watch ─────────────────────────────────────────────────────────────


def _watch_happy():
    fake = (
        FakeAPI()
        .add(
            "POST",
            r"/watch/baseline$",
            lambda n: (
                (200, {"diff": {"first_baseline": True}})
                if n == 0
                else (200, {"diff": {"closed_services": ["s2"]}})
            ),
        )
        .add(
            "GET",
            r"^/api/report/job9$",
            (200, {"hosts": [{"address": "1.2.3.4", "services": ["s1", "s2"]}]}),
        )
        .add(
            "GET",
            r"/watch/changes\?limit=5$",
            (200, {"changes": [{"a": 1}, {"b": 2}]}),
        )
    )
    return fake


def test_stage_watch_all_pass():
    mod = _load_qualify()
    fake = _watch_happy()
    mod.api = fake
    assert mod.stage_watch("eng1", "job9") is True
    assert [name for name, ok, _ in mod.results if ok] == [
        "watch: baseline from scan job",
        "watch: modified re-baseline diffs",
        "watch: change history lists both passes",
    ]
    # The second baseline must carry the modified report (first service dropped).
    second = [c for c in fake.calls if c[0] == "POST" and "/watch/baseline" in c[1]][1]
    assert second[2]["hosts"][0]["services"] == ["s2"]


def test_stage_watch_first_baseline_failure():
    mod = _load_qualify()
    fake = FakeAPI().add("POST", r"/watch/baseline$", (500, {}))
    mod.api = fake
    assert mod.stage_watch("eng1", "job9") is False
    assert mod.results == [("watch: baseline from scan job", False, "HTTP 500")]


def test_stage_watch_not_first_baseline_is_failure():
    mod = _load_qualify()
    fake = FakeAPI().add(
        "POST", r"/watch/baseline$", (200, {"diff": {"first_baseline": False}})
    )
    mod.api = fake
    assert mod.stage_watch("eng1", "job9") is False
    assert mod.results[-1] == (
        "watch: baseline from scan job",
        False,
        "not first baseline",
    )


def test_stage_watch_no_services_to_modify():
    mod = _load_qualify()
    fake = (
        FakeAPI()
        .add("POST", r"/watch/baseline$", (200, {"diff": {"first_baseline": True}}))
        .add("GET", r"^/api/report/job9$", (200, {"hosts": [{"services": []}]}))
    )
    mod.api = fake
    assert mod.stage_watch("eng1", "job9") is False
    assert mod.results[-1] == (
        "watch: modified re-baseline diffs",
        False,
        "no services to modify",
    )


def test_stage_watch_nothing_closed_is_failure():
    mod = _load_qualify()
    fake = (
        FakeAPI()
        .add(
            "POST",
            r"/watch/baseline$",
            lambda n: (
                (200, {"diff": {"first_baseline": True}})
                if n == 0
                else (200, {"diff": {"closed_services": []}})
            ),
        )
        .add(
            "GET",
            r"^/api/report/job9$",
            (200, {"hosts": [{"services": ["s1", "s2"]}]}),
        )
    )
    mod.api = fake
    assert mod.stage_watch("eng1", "job9") is False
    assert mod.results[-1] == ("watch: modified re-baseline diffs", False, "0 closed")


def test_stage_watch_short_history_is_failure():
    mod = _load_qualify()
    fake = (
        FakeAPI()
        .add(
            "POST",
            r"/watch/baseline$",
            lambda n: (
                (200, {"diff": {"first_baseline": True}})
                if n == 0
                else (200, {"diff": {"closed_services": ["s2"]}})
            ),
        )
        .add(
            "GET",
            r"^/api/report/job9$",
            (200, {"hosts": [{"services": ["s1", "s2"]}]}),
        )
        .add("GET", r"/watch/changes\?limit=5$", (200, {"changes": [{"a": 1}]}))
    )
    mod.api = fake
    assert mod.stage_watch("eng1", "job9") is False
    assert mod.results[-1] == (
        "watch: change history lists both passes",
        False,
        "1 events",
    )


# ── stage_watch_verify ──────────────────────────────────────────────────────


def test_stage_watch_verify_trends_pass():
    mod = _load_qualify()
    fake = (
        FakeAPI()
        .add("POST", r"/watch/verify$", (200, {"snapshotted": 1}))
        .add(
            "GET",
            r"/watch/trends\?limit=100$",
            (
                200,
                {"hosts": {"h1": {"first_seen": 1, "last_seen": 2}}},
            ),
        )
    )
    mod.api = fake
    assert mod.stage_watch_verify("eng1") is True
    assert fake.calls[0][2] == {}


def test_stage_watch_verify_failure_is_failure():
    mod = _load_qualify()
    fake = FakeAPI().add("POST", r"/watch/verify$", (500, {}))
    mod.api = fake
    assert mod.stage_watch_verify("eng1") is False
    assert mod.results == [("watch: verify snapshots freshest scan", False, "HTTP 500")]


def test_stage_watch_verify_empty_trends_is_failure():
    mod = _load_qualify()
    fake = (
        FakeAPI()
        .add("POST", r"/watch/verify$", (200, {}))
        .add("GET", r"/watch/trends\?limit=100$", (200, {"hosts": {}}))
    )
    mod.api = fake
    assert mod.stage_watch_verify("eng1") is False
    assert mod.results[-1] == ("watch: trends show first/last seen", False, "0 hosts")


def test_stage_watch_verify_missing_seen_fields_is_failure():
    mod = _load_qualify()
    fake = (
        FakeAPI()
        .add("POST", r"/watch/verify$", (200, {}))
        .add(
            "GET",
            r"/watch/trends\?limit=100$",
            (200, {"hosts": {"h1": {"first_seen": 1}}}),
        )
    )
    mod.api = fake
    assert mod.stage_watch_verify("eng1") is False


# ── stage_engage_flow ───────────────────────────────────────────────────────


def test_stage_engage_flow_all_pass():
    mod = _load_qualify()
    fake = (
        FakeAPI()
        .add("POST", r"/ingest$", (200, {"assets": [{"host": "1.2.3.4"}]}))
        .add("POST", r"/crown-jewels$", (200, {"id": "cj1"}))
        .add("GET", r"/attack-paths$", (200, {"paths": []}))
    )
    mod.api = fake
    assert mod.stage_engage_flow("eng1", "job9", "1.2.3.4") is True
    assert [name for name, ok, _ in mod.results if ok] == [
        "engagement: scan ingested to asset graph",
        "crown jewels: declare target",
        "attack paths: scored paths answer",
    ]


def test_stage_engage_flow_missing_host_address():
    mod = _load_qualify()
    fake = FakeAPI().add("POST", r"/ingest$", (200, {"assets": []}))
    mod.api = fake
    assert mod.stage_engage_flow("eng1", "job9", "") is False
    assert mod.results[-1] == (
        "crown jewels: declare target",
        False,
        "no host address from report",
    )


def test_stage_engage_flow_ingest_failure():
    mod = _load_qualify()
    fake = (
        FakeAPI()
        .add("POST", r"/ingest$", (500, {}))
        .add("POST", r"/crown-jewels$", (200, {}))
        .add("GET", r"/attack-paths$", (200, {}))
    )
    mod.api = fake
    assert mod.stage_engage_flow("eng1", "job9", "1.2.3.4") is False
    assert mod.results[0] == (
        "engagement: scan ingested to asset graph",
        False,
        "HTTP 500",
    )


def test_stage_engage_flow_crown_failure():
    mod = _load_qualify()
    fake = (
        FakeAPI()
        .add("POST", r"/ingest$", (200, {"assets": []}))
        .add("POST", r"/crown-jewels$", (403, {}))
        .add("GET", r"/attack-paths$", (200, {}))
    )
    mod.api = fake
    assert mod.stage_engage_flow("eng1", "job9", "1.2.3.4") is False


# ── stage_handoff ───────────────────────────────────────────────────────────


def _handoff_routes(navigator, sigma, summary):
    return (
        FakeAPI()
        .add("GET", r"/handoff/navigator$", navigator)
        .add("GET", r"/handoff/sigma$", sigma)
        .add("GET", r"/handoff/summary$", summary)
    )


GOOD_NAVIGATOR = (
    200,
    {
        "domain": "enterprise-attack",
        "techniques": [{"techniqueID": "T1046"}, {"techniqueID": "T1046.001"}],
    },
)
GOOD_SIGMA = (200, {"rules": [1, 2], "count": 2, "yaml": "y" * 150})
GOOD_SUMMARY = (200, {"markdown": "# Blue-team handoff\nstuff"})


def test_stage_handoff_all_pass():
    mod = _load_qualify()
    mod.api = _handoff_routes(GOOD_NAVIGATOR, GOOD_SIGMA, GOOD_SUMMARY)
    assert mod.stage_handoff("eng1") is True
    assert [name for name, ok, _ in mod.results if ok] == [
        "handoff: navigator layer is valid",
        "handoff: sigma bundle is consistent",
        "handoff: defender writeup renders",
    ]


def test_stage_handoff_bad_domain_is_failure():
    mod = _load_qualify()
    mod.api = _handoff_routes(
        (200, {"domain": "mobile-attack", "techniques": []}), GOOD_SIGMA, GOOD_SUMMARY
    )
    assert mod.stage_handoff("eng1") is False
    assert mod.results[0][1] is False


def test_stage_handoff_bad_technique_id_is_failure():
    mod = _load_qualify()
    mod.api = _handoff_routes(
        (200, {"domain": "enterprise-attack", "techniques": [{"techniqueID": "T99"}]}),
        GOOD_SIGMA,
        GOOD_SUMMARY,
    )
    assert mod.stage_handoff("eng1") is False


def test_stage_handoff_sigma_count_mismatch_is_failure():
    mod = _load_qualify()
    mod.api = _handoff_routes(
        GOOD_NAVIGATOR,
        (200, {"rules": [1], "count": 5, "yaml": "y" * 150}),
        GOOD_SUMMARY,
    )
    assert mod.stage_handoff("eng1") is False


def test_stage_handoff_sigma_without_yaml_is_failure():
    mod = _load_qualify()
    mod.api = _handoff_routes(
        GOOD_NAVIGATOR, (200, {"rules": [1], "count": 1, "yaml": "short"}), GOOD_SUMMARY
    )
    assert mod.stage_handoff("eng1") is False


def test_stage_handoff_summary_missing_heading_is_failure():
    mod = _load_qualify()
    mod.api = _handoff_routes(
        GOOD_NAVIGATOR, GOOD_SIGMA, (200, {"markdown": "nothing"})
    )
    assert mod.stage_handoff("eng1") is False


def test_stage_handoff_non_dict_payloads_are_failures():
    mod = _load_qualify()
    mod.api = _handoff_routes((200, ["junk"]), (200, ["junk"]), (200, ["junk"]))
    assert mod.stage_handoff("eng1") is False
    assert all(not ok for _, ok, _ in mod.results)


# ── stage_export ────────────────────────────────────────────────────────────


def test_stage_export_long_markdown_passes():
    mod = _load_qualify()
    fake = FakeAPI().add(
        "GET", r"^/api/export/job9\?fmt=md$", (200, {"content": "x" * 150})
    )
    mod.api = fake
    assert mod.stage_export("job9") is True
    assert mod.results == [("export: markdown report downloads", True, "150 chars")]


def test_stage_export_short_content_is_failure():
    mod = _load_qualify()
    fake = FakeAPI().add(
        "GET", r"^/api/export/job9\?fmt=md$", (200, {"content": "x" * 10})
    )
    mod.api = fake
    assert mod.stage_export("job9") is False
    assert mod.results == [("export: markdown report downloads", False, "10 chars")]


def test_stage_export_missing_content_is_failure():
    mod = _load_qualify()
    fake = FakeAPI().add("GET", r"^/api/export/job9\?fmt=md$", (200, {}))
    mod.api = fake
    assert mod.stage_export("job9") is False


# ── stage_chaos (docker subprocess is the only external seam) ──────────────


def _health_response(restarts: int):
    return (
        200,
        {
            "msf": {"reachable": True, "version": {"version": "6.4.42"}},
            "services": {"msfrpcd": {"restarts_total": restarts}},
        },
    )


def test_stage_chaos_no_docker_cli_is_failure(monkeypatch):
    mod = _load_qualify()
    monkeypatch.setattr(shutil, "which", lambda name: None)
    ran = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: ran.append(a))
    assert mod.stage_chaos() is False
    assert mod.results == [("chaos: msfrpcd kill recovers", False, "no docker CLI")]
    assert ran == []  # never shells out without docker


def test_stage_chaos_health_unreachable_is_failure(monkeypatch):
    mod = _load_qualify()
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")

    def boom(method, path, body=None, timeout=60):
        raise urllib.error.URLError("down")

    mod.api = boom
    assert mod.stage_chaos() is False
    assert mod.results[0][1] is False
    assert "health unreachable" in mod.results[0][2]


def test_stage_chaos_kill_failure_is_failure(monkeypatch):
    mod = _load_qualify()
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    fake = FakeAPI().add("GET", r"^/api/health$", _health_response(0))
    mod.api = fake

    def boom(*args, **kwargs):
        raise RuntimeError("exec failed")

    monkeypatch.setattr(subprocess, "run", boom)
    assert mod.stage_chaos() is False
    assert mod.results == [
        ("chaos: msfrpcd kill recovers", False, "kill failed: exec failed")
    ]


def test_stage_chaos_recovery_counts_restart(monkeypatch):
    mod = _load_qualify()
    mod.time = FakeTime()
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    # First health read (pre-kill) reports 0 restarts, post-kill reads 1.
    fake = FakeAPI().add(
        "GET", r"^/api/health$", lambda n: _health_response(0 if n < 2 else 1)
    )
    mod.api = fake
    ran = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: ran.append((a, k)))
    assert mod.stage_chaos() is True
    assert mod.results == [
        ("chaos: msfrpcd kill recovers via supervisor", True, "restarts 0 -> 1")
    ]
    argv = ran[0][0][0]
    assert argv[:2] == ["docker", "exec"]
    assert argv[2] == "h4k_h4k"  # default container
    assert argv[3:5] == ["bash", "-c"]
    assert "msfrpcd" in argv[5] and "kill -9" in argv[5]


def test_stage_chaos_container_from_env(monkeypatch):
    mod = _load_qualify()
    mod.time = FakeTime()
    monkeypatch.setenv("H4K_QUALIFY_CONTAINER", "custom_h4k")
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    fake = FakeAPI().add(
        "GET", r"^/api/health$", lambda n: _health_response(0 if n < 2 else 1)
    )
    mod.api = fake
    ran = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: ran.append((a, k)))
    assert mod.stage_chaos() is True
    assert ran[0][0][0][2] == "custom_h4k"


def test_stage_chaos_no_recovery_times_out(monkeypatch):
    mod = _load_qualify()
    clock = FakeTime()
    mod.time = clock
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    fake = FakeAPI().add("GET", r"^/api/health$", _health_response(0))
    mod.api = fake
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: None)
    assert mod.stage_chaos() is False
    assert mod.results[-1][1] is False
    assert mod.results[-1][2] == "restarts 0 -> 0"
    assert clock.sleeps == [10] * 30  # 300s deadline, 10s per poll


# ── main(): full-run pass and fail summaries ────────────────────────────────


def _happy_api():
    """Every endpoint main() touches, scripted for an all-pass run.

    /api/health is stateful: the first read answers the boot wait, the
    second is the chaos pre-kill snapshot (0 restarts), and every read
    after the kill reports the supervisor's restart (1).
    """

    def health(n):
        return _health_response(0 if n < 2 else 1)

    return (
        FakeAPI()
        .add("GET", r"^/api/health$", health)
        .add("POST", r"^/api/engagement$", (200, {"id": "eng1"}))
        .add("POST", r"^/api/session/scope$", (200, {"ok": True}))
        .add("POST", r"^/api/scan$", (200, {"id": "job9"}))
        .add("GET", r"^/api/jobs/job9$", (200, {"status": "done"}))
        .add(
            "GET",
            r"^/api/report/job9$",
            (200, {"hosts": [{"address": "172.18.0.5", "services": ["s1", "s2"]}]}),
        )
        .add("POST", r"^/api/neighbors/fingerprint$", (200, {"job_id": "fp1"}))
        .add(
            "GET",
            r"^/api/neighbors/fingerprint/status/fp1$",
            (200, {"status": "done"}),
        )
        .add("POST", r"^/api/vulnleads$", (200, {"leads": []}))
        .add("POST", r"^/api/source/sca$", (200, {"cves": [{"id": "CVE-1"}]}))
        .add("POST", r"^/api/fuzz$", (200, {"job_id": "fz1"}))
        .add("GET", r"^/api/fuzz/fz1$", (200, {"status": "done", "candidates": []}))
        .add("POST", r"/ingest$", (200, {"assets": []}))
        .add("POST", r"/crown-jewels$", (200, {"id": "cj1"}))
        .add("GET", r"/attack-paths$", (200, {"paths": []}))
        .add(
            "POST",
            r"/watch/baseline$",
            lambda n: (
                (200, {"diff": {"first_baseline": True}})
                if n == 0
                else (200, {"diff": {"closed_services": ["s2"]}})
            ),
        )
        .add(
            "GET", r"/watch/changes\?limit=5$", (200, {"changes": [{"a": 1}, {"b": 2}]})
        )
        .add("POST", r"/watch/verify$", (200, {"snapshotted": 1}))
        .add(
            "GET",
            r"/watch/trends\?limit=100$",
            (200, {"hosts": {"h1": {"first_seen": 1, "last_seen": 2}}}),
        )
        .add("GET", r"/handoff/navigator$", GOOD_NAVIGATOR)
        .add("GET", r"/handoff/sigma$", GOOD_SIGMA)
        .add("GET", r"/handoff/summary$", GOOD_SUMMARY)
        .add("GET", r"^/api/export/job9\?fmt=md$", (200, {"content": "x" * 150}))
    )


def _mock_sast_upload(monkeypatch, findings):
    """stage_sast bypasses api(): stub urlopen for its multipart POST.

    qualify does `import urllib.request`, so patching the stdlib module
    attribute is the single seam for that network call.
    """

    def handler(req):
        return _FakeResponse(200, json.dumps({"findings": findings}).encode())

    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        _urlopen_fake({("POST", "/api/source/scan/upload"): handler}),
    )


def test_main_all_pass_summary_and_exit_zero(monkeypatch, capsys):
    mod = _load_qualify(["qualify.py", "http://base:1"])
    mod.time = FakeTime()
    fake = _happy_api()
    mod.api = fake
    _mock_sast_upload(monkeypatch, [{"rule": "strcpy"}])
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: None)
    assert mod.main() == 0
    out = capsys.readouterr().out
    assert "qualify vs http://base:1 target=h4k_vulnlab" in out
    assert "24/24 stages passed" in out
    assert "FAILED" not in out
    # The session scope is disengaged again at the end of the run.
    scope_calls = [c for c in fake.calls if c[1] == "/api/session/scope"]
    assert len(scope_calls) == 2
    assert scope_calls[-1][2] == {"engagement_id": None}


def test_main_health_failure_short_circuits(monkeypatch, capsys):
    mod = _load_qualify(["qualify.py", "http://down:1"])
    mod.time = FakeTime()
    fake = FakeAPI().add("GET", r"^/api/health$", (503, {}))
    mod.api = fake
    assert mod.main() == 1
    out = capsys.readouterr().out
    assert "qualify vs http://down:1" in out
    assert "0/1 stages passed" in out
    assert "FAILED: health: api ok + msf reachable" in out
    assert len(fake.calls) == 60  # boot wait gave up; nothing else ran


def test_main_engagement_failure_short_circuits(monkeypatch, capsys):
    mod = _load_qualify()
    mod.time = FakeTime()
    fake = (
        FakeAPI()
        .add("GET", r"^/api/health$", _health_response(0))
        .add("POST", r"^/api/engagement$", (500, {"detail": "boom"}))
    )
    mod.api = fake
    assert mod.main() == 1
    out = capsys.readouterr().out
    assert "1/2 stages passed" in out  # health passed, engagement failed
    assert (
        "FAILED: health: api ok + msf reachable, engagement: create + engage scope"
        not in out
    )
    assert "FAILED: engagement: create + engage scope" in out


def test_main_scan_failure_short_circuits(monkeypatch, capsys):
    mod = _load_qualify()
    mod.time = FakeTime()
    fake = (
        FakeAPI()
        .add("GET", r"^/api/health$", _health_response(0))
        .add("POST", r"^/api/engagement$", (200, {"id": "eng1"}))
        .add("POST", r"^/api/session/scope$", (200, {}))
        .add("POST", r"^/api/scan$", (500, {}))
    )
    mod.api = fake
    assert mod.main() == 1
    out = capsys.readouterr().out
    assert "2/3 stages passed" in out  # health + engagement passed, scan failed
    assert "FAILED: scan: quick overt scan of vulnlab starts" in out


# ── __main__: sys.exit(main()) wiring and exit codes ────────────────────────


def _run_qualify_as_main(monkeypatch, argv, fake, sast_findings=None):
    """Execute scripts/qualify.py via runpy with every external seam mocked."""
    base = argv[1] if len(argv) > 1 else "http://127.0.0.1:3137"
    clock = FakeTime()
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(time, "time", clock.time)
    monkeypatch.setattr(time, "sleep", clock.sleep)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: None)

    def urlopen(req, timeout=None):
        url = req.full_url
        assert url.startswith(base), f"unexpected base url: {url}"
        path = url[len(base) :]
        if path.startswith("/api/source/scan/upload"):
            findings = sast_findings if sast_findings is not None else []
            return _FakeResponse(200, json.dumps({"findings": findings}).encode())
        status, payload = fake(req.method, path)
        return _FakeResponse(status, json.dumps(payload).encode())

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_path(str(QUALIFY_PATH), run_name="__main__")
    return excinfo.value.code


def test_runpy_exit_zero_on_all_pass(monkeypatch, capsys):
    code = _run_qualify_as_main(
        monkeypatch, ["qualify.py"], _happy_api(), sast_findings=[{"rule": "strcpy"}]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "24/24 stages passed" in out


def test_runpy_exit_one_when_health_fails(monkeypatch, capsys):
    fake = FakeAPI().add("GET", r"^/api/health$", (503, {}))
    code = _run_qualify_as_main(monkeypatch, ["qualify.py"], fake)
    out = capsys.readouterr().out
    assert code == 1
    assert "FAILED: health: api ok + msf reachable" in out


def test_runpy_exit_one_when_sast_findings_missing(monkeypatch, capsys):
    # Everything else passes but the SAST upload reports zero findings.
    code = _run_qualify_as_main(
        monkeypatch, ["qualify.py"], _happy_api(), sast_findings=[]
    )
    out = capsys.readouterr().out
    assert code == 1
    assert "FAILED: sast: upload flags strcpy" in out
    assert "23/24 stages passed" in out
