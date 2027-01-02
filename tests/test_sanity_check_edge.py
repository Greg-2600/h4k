# Deterministic offline edge-case tests for scripts/sanity_check.py (#348).
#
# Every network call (urllib.request.urlopen, both the JSON Client and the
# raw fuzzing-lab probe) is faked with a scripted route table; the clock in
# wait_for_job is faked too. No socket, subprocess or live server is ever
# touched. Covers argument parsing (defaults, flags, argparse errors), the
# all-pass and partial-failure summaries in both text and --json form,
# missing/malformed API inputs at every stage, and the exit codes of main()
# and wait_for_job().
from __future__ import annotations

import io
import json
import sys
import urllib.error
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import sanity_check

BASE = "http://h4k.test"
LAB = "http://lab.test"
DEFAULT_URL = "http://127.0.0.1:3137"
DEFAULT_LAB = "http://127.0.0.1:3138"

ENG_ID = "eng-1"
JOB_ID = "job-1"


class FakeResponse:
    """Context-manager stand-in for an http.client response."""

    def __init__(self, status: int, body: bytes):
        self.status = status
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeAPI:
    """Scripted stand-in for urllib.request.urlopen.

    Routes are (method, url) -> (status, body) pairs; body may be bytes, a
    JSON-serialisable object, or an exception instance to raise (used for
    connection-level failures). Anything 4xx/5xx raises HTTPError like the
    real urlopen, unrouted calls are recorded and answer a canned 404 so a
    mis-scripted test fails loudly instead of silently passing.
    """

    def __init__(self, routes: dict[tuple[str, str], tuple[int, object]] | None = None):
        self.routes: dict[tuple[str, str], tuple[int, object]] = dict(routes or {})
        self.calls: list[tuple[str, str, bytes | None]] = []
        self.unrouted: list[tuple[str, str]] = []

    def __call__(self, target, timeout=None):
        if isinstance(target, str):
            method, url, data = "GET", target, None
        else:
            method, url, data = target.get_method(), target.full_url, target.data
        self.calls.append((method, url, data))
        key = (method, url)
        if key not in self.routes:
            self.unrouted.append(key)
            status, body = 404, {"detail": "unrouted call"}
        else:
            status, body = self.routes[key]
        if isinstance(body, BaseException):
            raise body
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        if status >= 400:
            raise urllib.error.HTTPError(url, status, "fake", {}, io.BytesIO(raw))
        return FakeResponse(status, raw)

    def urls(self, method: str | None = None) -> list[str]:
        return [url for m, url, _ in self.calls if method is None or m == method]


def happy_routes(base: str = BASE, lab: str = LAB):
    """The full route table for a deployment where every check passes."""
    return {
        ("GET", f"{base}/api/health"): (
            200,
            {
                "status": "ok",
                "msf": {"reachable": True, "version": {"version": "6.4.3"}},
            },
        ),
        ("GET", f"{base}/"): (200, b"<html><body>h4k console</body></html>"),
        ("GET", f"{base}/static/app.js"): (200, b"//" + b"0" * 1200),
        ("POST", f"{base}/api/engagement"): (
            200,
            {"id": ENG_ID, "name": "sanity check"},
        ),
        ("POST", f"{base}/api/session/scope"): (
            200,
            {"status": "scoped", "scope": ["127.0.0.1/32"]},
        ),
        ("POST", f"{base}/api/scan"): (200, {"id": JOB_ID}),
        ("GET", f"{base}/api/jobs/{JOB_ID}"): (200, {"status": "done"}),
        ("GET", f"{base}/api/report/{JOB_ID}"): (
            200,
            {"hosts": [{"address": "127.0.0.1", "services": [{"port": 22}]}]},
        ),
        ("POST", f"{base}/api/engagement/{ENG_ID}/ingest"): (200, {"ingested": True}),
        ("POST", f"{base}/api/engagement/{ENG_ID}/crown-jewels"): (
            200,
            {"host": "10.1.1.9", "value": 80},
        ),
        ("GET", f"{base}/api/engagement/{ENG_ID}/attack-paths"): (
            200,
            {
                "summary": {"paths": 1, "best_score": 55},
                "paths": [{"nodes": ["10.1.1.5", "10.1.1.9"]}],
            },
        ),
        ("GET", f"{base}/api/engagement/{ENG_ID}/attck"): (
            200,
            {"techniques": [{"id": "T1190"}]},
        ),
        ("GET", lab): (200, b"vulnlab ready"),
        ("GET", f"{base}/api/capabilities"): (
            200,
            {"installed_tools": ["nmap", "hydra"], "warnings": []},
        ),
        ("POST", f"{base}/api/container_escape"): (
            200,
            {"vectors": [], "capabilities": ["docker.sock"]},
        ),
        ("DELETE", f"{base}/api/engagement/{ENG_ID}"): (200, {"deleted": True}),
    }


def run_main(
    monkeypatch, api: FakeAPI, extra=(), url: str = BASE, lab: str = LAB
) -> int:
    """Run sanity_check.main() against the fake API with a fixed argv."""
    monkeypatch.setattr(sanity_check.urllib.request, "urlopen", api)
    monkeypatch.setattr(
        sys, "argv", ["sanity_check.py", "--url", url, "--lab", lab, *extra]
    )
    return sanity_check.main()


# ── argument parsing ─────────────────────────────────────────────────────────


def test_help_exits_zero(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["sanity_check.py", "--help"])
    with pytest.raises(SystemExit) as excinfo:
        sanity_check.main()
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    for flag in ("--url", "--lab", "--no-fuzz", "--json"):
        assert flag in out


def test_defaults_used_when_no_flags_given(monkeypatch, capsys):
    # With no flags at all the script must probe the documented defaults.
    api = FakeAPI(happy_routes(base=DEFAULT_URL, lab=DEFAULT_LAB))
    monkeypatch.setattr(sanity_check.urllib.request, "urlopen", api)
    monkeypatch.setattr(sys, "argv", ["sanity_check.py"])
    assert sanity_check.main() == 0
    assert DEFAULT_LAB in api.urls("GET")
    assert f"{DEFAULT_URL}/api/health" in api.urls("GET")


def test_custom_url_and_lab_are_used(monkeypatch, capsys):
    api = FakeAPI(happy_routes())
    assert run_main(monkeypatch, api) == 0
    assert LAB in api.urls("GET")  # the --lab value, not the default


# ── all-pass summaries ───────────────────────────────────────────────────────


def test_all_pass_text_summary(monkeypatch, capsys):
    api = FakeAPI(happy_routes())
    assert run_main(monkeypatch, api) == 0
    out = capsys.readouterr().out
    assert f"h4k sanity check — {BASE}" in out
    assert "all checks passed" in out
    assert out.count("✓") == 16  # every check rendered as a pass
    assert "FAILED" not in out
    assert api.unrouted == []  # no unexpected endpoint was probed
    # cleanup: the sanity engagement must be deleted at the end
    assert ("DELETE", f"{BASE}/api/engagement/{ENG_ID}", None) in api.calls


def test_all_pass_json_summary(monkeypatch, capsys):
    api = FakeAPI(happy_routes())
    assert run_main(monkeypatch, api, extra=["--json"]) == 0
    results = json.loads(capsys.readouterr().out)
    assert len(results) == 16
    assert all(r["ok"] for r in results)
    names = [r["check"] for r in results]
    assert names[0] == "api reachable"
    assert names[-1] == "container escape detection"
    assert "scan ingested into engagement" in names
    assert api.unrouted == []


def test_no_fuzz_marks_skip_and_still_passes(monkeypatch, capsys):
    api = FakeAPI(happy_routes())
    assert run_main(monkeypatch, api, extra=["--json", "--no-fuzz"]) == 0
    results = json.loads(capsys.readouterr().out)
    fuzz = next(r for r in results if r["check"] == "fuzzing lab")
    assert fuzz["ok"] is True and fuzz["warn"] is True
    assert "skipped" in fuzz["detail"]
    assert LAB not in api.urls("GET")  # the lab was never probed


def test_seeded_engagement_payload_is_sent(monkeypatch, capsys):
    # The lab-seed ingest (hosts/credentials/vulns) must carry the pivot
    # scenario the attack-path check depends on.
    api = FakeAPI(happy_routes())
    assert run_main(monkeypatch, api) == 0
    ingests = [data for m, url, data in api.calls if url.endswith("/ingest")]
    assert len(ingests) == 2  # scan job_id first, then the seeded report
    seeded = json.loads(ingests[1])
    assert {h["address"] for h in seeded["hosts"]} == {"10.1.1.5", "10.1.1.9"}
    assert len(seeded["credentials"]) == 2
    assert seeded["credentials"][0]["verified"] is True
    assert seeded["vulns"][0]["severity"] == "high"


# ── early exits: health and engagement ───────────────────────────────────────


def test_health_down_exits_one_and_stops(monkeypatch, capsys):
    routes = happy_routes()
    routes[("GET", f"{BASE}/api/health")] = (503, {"detail": "down"})
    api = FakeAPI(routes)
    assert run_main(monkeypatch, api) == 1
    # nothing after the health probe may run
    assert api.calls == [("GET", f"{BASE}/api/health", None)]
    out = capsys.readouterr().out
    assert "api reachable" in out
    assert "1 check(s) FAILED" in out


def test_health_down_json_early_exit(monkeypatch, capsys):
    routes = happy_routes()
    routes[("GET", f"{BASE}/api/health")] = (200, {"status": "degraded"})
    api = FakeAPI(routes)
    assert run_main(monkeypatch, api, extra=["--json"]) == 1
    results = json.loads(capsys.readouterr().out)
    assert len(results) == 1
    assert results[0]["check"] == "api reachable"
    assert results[0]["ok"] is False


def test_health_non_dict_body_fails(monkeypatch, capsys):
    routes = happy_routes()
    routes[("GET", f"{BASE}/api/health")] = (200, b'"just a string"')
    api = FakeAPI(routes)
    assert run_main(monkeypatch, api) == 1
    out = capsys.readouterr().out
    assert "api reachable" in out and "FAILED" in out


def test_engagement_failure_exits_one_before_scan(monkeypatch, capsys):
    routes = happy_routes()
    routes[("POST", f"{BASE}/api/engagement")] = (500, {"detail": "boom"})
    api = FakeAPI(routes)
    assert run_main(monkeypatch, api) == 1
    assert f"{BASE}/api/scan" not in api.urls("POST")  # scan never started
    out = capsys.readouterr().out
    assert "engagement created" in out
    assert "1 check(s) FAILED" in out


def test_engagement_without_id_fails(monkeypatch, capsys):
    routes = happy_routes()
    routes[("POST", f"{BASE}/api/engagement")] = (200, {"name": "no id field"})
    api = FakeAPI(routes)
    assert run_main(monkeypatch, api) == 1
    out = capsys.readouterr().out
    assert "engagement created" in out and "FAILED" in out


# ── partial failure summaries ────────────────────────────────────────────────


def test_partial_failure_counts_and_warnings(monkeypatch, capsys):
    routes = happy_routes()
    # msfrpcd down: hard failure
    routes[("GET", f"{BASE}/api/health")] = (
        200,
        {"status": "ok", "msf": {"reachable": False}},
    )
    # scope activation refused: hard failure
    routes[("POST", f"{BASE}/api/session/scope")] = (500, {"detail": "no scope"})
    # capability warnings: warn only, must not fail the gate
    routes[("GET", f"{BASE}/api/capabilities")] = (
        200,
        {"installed_tools": ["nmap"], "warnings": ["tor circuit not warm"]},
    )
    api = FakeAPI(routes)
    assert run_main(monkeypatch, api, extra=["--json"]) == 1
    results = json.loads(capsys.readouterr().out)
    by_name = {r["check"]: r for r in results}
    assert by_name["metasploit reachable"]["ok"] is False
    assert by_name["scope activated"]["ok"] is False
    assert by_name["capability report"]["ok"] is True
    assert by_name["capability report"]["warn"] is True
    assert "tor circuit not warm" in by_name["capability report"]["detail"]
    hard = [r for r in results if not r["ok"] and not r["warn"]]
    assert len(hard) == 2


def test_partial_failure_text_summary(monkeypatch, capsys):
    routes = happy_routes()
    routes[("GET", f"{BASE}/api/health")] = (
        200,
        {"status": "ok", "msf": {"reachable": False}},
    )
    routes[("POST", f"{BASE}/api/session/scope")] = (500, {"detail": "no scope"})
    api = FakeAPI(routes)
    assert run_main(monkeypatch, api) == 1
    out = capsys.readouterr().out
    assert "2 check(s) FAILED" in out
    assert "all checks passed" not in out


def test_warnings_alone_still_exit_zero(monkeypatch, capsys):
    routes = happy_routes()
    routes[("GET", f"{BASE}/api/capabilities")] = (
        200,
        {"installed_tools": [], "warnings": ["semgrep missing", "trivy missing"]},
    )
    api = FakeAPI(routes)
    assert run_main(monkeypatch, api, extra=["--no-fuzz"]) == 0
    out = capsys.readouterr().out
    assert "all checks passed" in out


# ── scan stage: job status, inventory, ingest ────────────────────────────────


def test_scan_job_error_recorded_but_pipeline_continues(monkeypatch, capsys):
    routes = happy_routes()
    routes[("GET", f"{BASE}/api/jobs/{JOB_ID}")] = (
        200,
        {"status": "error", "detail": "msf offline"},
    )
    api = FakeAPI(routes)
    assert run_main(monkeypatch, api, extra=["--json"]) == 1
    results = json.loads(capsys.readouterr().out)
    by_name = {r["check"]: r for r in results}
    assert by_name["scan runs"]["ok"] is False
    assert "error" in by_name["scan runs"]["detail"]
    # the report fetch and ingest still ran despite the failed job
    assert f"{BASE}/api/report/{JOB_ID}" in api.urls("GET")
    assert f"{BASE}/api/engagement/{ENG_ID}/ingest" in api.urls("POST")


def test_scan_report_without_hosts_fails_inventory(monkeypatch, capsys):
    routes = happy_routes()
    routes[("GET", f"{BASE}/api/report/{JOB_ID}")] = (200, {"hosts": []})
    api = FakeAPI(routes)
    assert run_main(monkeypatch, api, extra=["--json"]) == 1
    results = json.loads(capsys.readouterr().out)
    by_name = {r["check"]: r for r in results}
    assert by_name["scan produced an inventory"]["ok"] is False
    assert "no hosts found" in by_name["scan produced an inventory"]["detail"]


def test_scan_rejection_is_recorded(monkeypatch, capsys):
    routes = happy_routes()
    routes[("POST", f"{BASE}/api/scan")] = (422, {"detail": "bad target"})
    api = FakeAPI(routes)
    assert run_main(monkeypatch, api, extra=["--json"]) == 1
    results = json.loads(capsys.readouterr().out)
    by_name = {r["check"]: r for r in results}
    assert by_name["scan runs"]["ok"] is False
    assert f"{BASE}/api/report/{JOB_ID}" not in api.urls("GET")


def test_ingest_failure_recorded(monkeypatch, capsys):
    routes = happy_routes()
    routes[("POST", f"{BASE}/api/engagement/{ENG_ID}/ingest")] = (500, {"detail": "x"})
    api = FakeAPI(routes)
    assert run_main(monkeypatch, api, extra=["--json"]) == 1
    results = json.loads(capsys.readouterr().out)
    by_name = {r["check"]: r for r in results}
    assert by_name["scan ingested into engagement"]["ok"] is False
    assert by_name["lab engagement ingested"]["ok"] is False


# ── paths / attck / escape / lab stages ──────────────────────────────────────


def test_attack_paths_without_summary_fails(monkeypatch, capsys):
    routes = happy_routes()
    routes[("GET", f"{BASE}/api/engagement/{ENG_ID}/attack-paths")] = (200, {})
    api = FakeAPI(routes)
    assert run_main(monkeypatch, api, extra=["--json"]) == 1
    results = json.loads(capsys.readouterr().out)
    by_name = {r["check"]: r for r in results}
    assert by_name["attack paths computed"]["ok"] is False
    assert "0 path(s)" in by_name["attack paths computed"]["detail"]


def test_attack_paths_zero_count_fails(monkeypatch, capsys):
    routes = happy_routes()
    routes[("GET", f"{BASE}/api/engagement/{ENG_ID}/attack-paths")] = (
        200,
        {"summary": {"paths": 0, "best_score": 0}, "paths": []},
    )
    api = FakeAPI(routes)
    assert run_main(monkeypatch, api, extra=["--json"]) == 1
    results = json.loads(capsys.readouterr().out)
    by_name = {r["check"]: r for r in results}
    assert by_name["attack paths computed"]["ok"] is False


def test_attck_without_techniques_fails(monkeypatch, capsys):
    routes = happy_routes()
    routes[("GET", f"{BASE}/api/engagement/{ENG_ID}/attck")] = (
        200,
        {"techniques": []},
    )
    api = FakeAPI(routes)
    assert run_main(monkeypatch, api, extra=["--json"]) == 1
    results = json.loads(capsys.readouterr().out)
    by_name = {r["check"]: r for r in results}
    assert by_name["attck mapping"]["ok"] is False


def test_container_escape_non_dict_fails(monkeypatch, capsys):
    routes = happy_routes()
    routes[("POST", f"{BASE}/api/container_escape")] = (200, b'"oops"')
    api = FakeAPI(routes)
    assert run_main(monkeypatch, api, extra=["--json"]) == 1
    results = json.loads(capsys.readouterr().out)
    by_name = {r["check"]: r for r in results}
    assert by_name["container escape detection"]["ok"] is False


def test_lab_unreachable_recorded_as_failure(monkeypatch, capsys):
    routes = happy_routes()
    routes[("GET", LAB)] = (200, urllib.error.URLError("connection refused"))
    api = FakeAPI(routes)
    assert run_main(monkeypatch, api, extra=["--json"]) == 1
    results = json.loads(capsys.readouterr().out)
    by_name = {r["check"]: r for r in results}
    assert by_name["fuzzing lab answers"]["ok"] is False
    assert LAB in by_name["fuzzing lab answers"]["detail"]


# ── wait_for_job ─────────────────────────────────────────────────────────────


class FakeClock:
    """Deterministic clock: sleep() advances time instead of waiting."""

    def __init__(self, start: float = 1_000.0):
        self.t = start
        self.sleeps: list[float] = []

    def time(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.t += seconds


class StubClient:
    """Client stand-in that replays a scripted list of (status, payload)."""

    def __init__(self, script):
        self.script = list(script)
        self.seen: list[str] = []

    def get(self, path: str):
        self.seen.append(path)
        return self.script.pop(0) if len(self.script) > 1 else self.script[0]


def test_wait_for_job_returns_done():
    client = StubClient([(200, {"status": "done", "detail": "ok"})])
    assert sanity_check.wait_for_job(client, "job-9") == {
        "status": "done",
        "detail": "ok",
    }
    assert client.seen == ["/api/jobs/job-9"]


def test_wait_for_job_polls_until_terminal(monkeypatch):
    client = StubClient(
        [
            (200, {"status": "running"}),
            (200, {"status": "running"}),
            (200, {"status": "done"}),
        ]
    )
    clock = FakeClock()
    monkeypatch.setattr(sanity_check, "time", clock)
    assert sanity_check.wait_for_job(client, "job-9")["status"] == "done"
    assert clock.sleeps == [3, 3]  # two polls, then done


def test_wait_for_job_propagates_error_status():
    client = StubClient([(200, {"status": "error", "detail": "boom"})])
    out = sanity_check.wait_for_job(client, "job-9")
    assert out == {"status": "error", "detail": "boom"}


def test_wait_for_job_non_200_is_error():
    client = StubClient([(500, {"detail": "gone"})])
    out = sanity_check.wait_for_job(client, "job-9")
    assert out == {"status": "error", "detail": {"detail": "gone"}}


def test_wait_for_job_timeout(monkeypatch):
    client = StubClient([(200, {"status": "running"})])
    clock = FakeClock()
    monkeypatch.setattr(sanity_check, "time", clock)
    out = sanity_check.wait_for_job(client, "job-9", timeout=5.0)
    assert out == {"status": "timeout"}
    assert clock.sleeps == [3, 3]  # t=0 poll, t=3 poll, deadline passed


def test_wait_for_job_non_dict_payload_times_out(monkeypatch):
    client = StubClient([(200, "not-a-dict")])
    clock = FakeClock()
    monkeypatch.setattr(sanity_check, "time", clock)
    out = sanity_check.wait_for_job(client, "job-9", timeout=1.0)
    assert out == {"status": "timeout"}


# ── Client edge cases (error paths beyond the happy-path suite) ─────────────


def test_client_http_error_with_json_body(monkeypatch):
    def boom(req, timeout=None):
        raise urllib.error.HTTPError(
            req.full_url, 404, "NF", {}, io.BytesIO(b'{"detail":"nope"}')
        )

    monkeypatch.setattr(sanity_check.urllib.request, "urlopen", boom)
    assert sanity_check.Client(BASE).get("/x") == (404, {"detail": "nope"})


def test_client_http_error_with_text_body(monkeypatch):
    def boom(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 502, "BG", {}, io.BytesIO(b"oops"))

    monkeypatch.setattr(sanity_check.urllib.request, "urlopen", boom)
    assert sanity_check.Client(BASE).get("/x") == (502, "oops")


def test_client_http_error_with_empty_body(monkeypatch):
    def boom(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 500, "ISE", {}, io.BytesIO(b""))

    monkeypatch.setattr(sanity_check.urllib.request, "urlopen", boom)
    assert sanity_check.Client(BASE).get("/x") == (500, {})


def test_client_connection_error_returns_zero(monkeypatch):
    def boom(req, timeout=None):
        raise OSError("connection refused")

    monkeypatch.setattr(sanity_check.urllib.request, "urlopen", boom)
    status, payload = sanity_check.Client(BASE).get("/x")
    assert status == 0
    assert payload == {"detail": "connection refused"}


def test_client_empty_and_non_json_bodies(monkeypatch):
    bodies = iter([b"", b"plain text"])
    monkeypatch.setattr(
        sanity_check.urllib.request,
        "urlopen",
        lambda req, timeout=None: FakeResponse(200, next(bodies)),
    )
    client = sanity_check.Client(BASE)
    assert client.get("/empty") == (200, {})
    assert client.get("/text") == (200, "plain text")


def test_client_post_defaults_to_empty_json_object(monkeypatch):
    seen = {}

    def fake(req, timeout=None):
        seen["data"] = req.data
        seen["ctype"] = req.headers.get("Content-type")
        return FakeResponse(200, b"{}")

    monkeypatch.setattr(sanity_check.urllib.request, "urlopen", fake)
    assert sanity_check.Client(BASE).post("/api/x")[0] == 200
    assert seen["data"] == b"{}"
    assert seen["ctype"] == "application/json"


def test_client_get_sends_no_payload(monkeypatch):
    seen = {}

    def fake(req, timeout=None):
        seen["data"] = req.data
        seen["headers"] = dict(req.headers)
        return FakeResponse(200, b"{}")

    monkeypatch.setattr(sanity_check.urllib.request, "urlopen", fake)
    sanity_check.Client(BASE).get("/api/x")
    assert seen["data"] is None
    assert "Content-type" not in seen["headers"]


def test_client_strips_trailing_slash_from_base_url():
    client = sanity_check.Client(BASE + "///")
    assert client.base_url == BASE


# ── Report rendering details ─────────────────────────────────────────────────


def test_report_render_uses_distinct_icons_and_count():
    rep = sanity_check.Report()
    rep.add("ok-check", True)
    rep.add("warn-check", False, "meh", warn=True)
    rep.add("bad-check", False, "boom")
    text = rep.render()
    assert "✓" in text and "!" in text and "✗" in text
    assert "boom" in text and "meh" in text
    assert "1 check(s) FAILED" in text  # the warn row does not count


def test_report_render_all_pass_line():
    rep = sanity_check.Report()
    rep.add("a", True)
    rep.add("b", True)
    assert "all checks passed" in rep.render()
    assert rep.failed == 0
