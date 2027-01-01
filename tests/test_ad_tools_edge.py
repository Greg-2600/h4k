# Deterministic offline edge-case tests for services.ad_tools (#334).
# Every subprocess call is mocked: no process is ever started, no network is
# touched. Covers argv building, result-dict shape for fixed sample output,
# empty/malformed output and the error paths of _run().
import subprocess as _sp

import pytest
import services.ad_tools as ad


class _FakeProc:
    """Stand-in for subprocess.CompletedProcess with settable fields."""

    def __init__(self, rc=0, stdout="", stderr=""):
        self.returncode = rc
        self.stdout = stdout
        self.stderr = stderr


class _RunSpy:
    """Records argv/kwargs and returns a canned _FakeProc (or raises)."""

    def __init__(self, proc=None, exc=None):
        self.proc = proc if proc is not None else _FakeProc()
        self.exc = exc
        self.calls: list[tuple[list, dict]] = []

    def __call__(self, argv, **kwargs):
        self.calls.append((list(argv), kwargs))
        if self.exc is not None:
            raise self.exc
        return self.proc

    @property
    def argv(self):
        assert self.calls, "subprocess.run was never called"
        return self.calls[-1][0]

    @property
    def kwargs(self):
        assert self.calls, "subprocess.run was never called"
        return self.calls[-1][1]


@pytest.fixture()
def spy(monkeypatch):
    """Patch ad_tools.subprocess.run with a recorder; default success."""
    s = _RunSpy()
    monkeypatch.setattr(ad.subprocess, "run", s)
    return s


# ---------------- _run(): result shape + error handling ----------------


def test_run_success_shape_and_kwargs(spy):
    spy.proc = _FakeProc(rc=0, stdout="all done", stderr="")
    out = ad.ADToolsService()._run(["bloodhound-python", "-d", "LAB"], timeout=42)
    assert out == {
        "stdout": "all done",
        "stderr": "",
        "rc": 0,
        "success": True,
        "timed_out": False,
    }
    # fixed-argv invocation: no shell, captured output, our timeout honored
    assert spy.argv == ["bloodhound-python", "-d", "LAB"]
    assert spy.kwargs == {
        "capture_output": True,
        "text": True,
        "timeout": 42,
        "check": False,
    }


def test_run_default_timeout_is_600(spy):
    ad.ADToolsService()._run(["mitm6", "-i", "eth0"])
    assert spy.kwargs["timeout"] == 600


def test_run_nonzero_rc_reports_failure(spy):
    spy.proc = _FakeProc(rc=2, stdout="", stderr="usage error")
    out = ad.ADToolsService()._run(["responder3", "-I", "eth0"])
    assert out["success"] is False
    assert out["rc"] == 2
    assert out["stderr"] == "usage error"
    assert out["timed_out"] is False


def test_run_none_streams_collapse_to_empty_strings(spy):
    spy.proc = _FakeProc(rc=0, stdout=None, stderr=None)
    out = ad.ADToolsService()._run(["mitm6"])
    assert out["stdout"] == ""
    assert out["stderr"] == ""
    assert out["success"] is True


def test_run_timeout_expired_extracts_partial_output(spy):
    spy.exc = _sp.TimeoutExpired(
        cmd="mitm6", timeout=5, output=b"partial bytes", stderr=None
    )
    out = ad.ADToolsService()._run(["mitm6"])
    assert out == {
        "stdout": "partial bytes",
        "stderr": "",
        "rc": None,
        "success": False,
        "timed_out": True,
    }


def test_run_timeout_expired_with_text_output(spy):
    spy.exc = _sp.TimeoutExpired(cmd="x", timeout=5, output="text", stderr="warn")
    out = ad.ADToolsService()._run(["x"])
    assert out["stdout"] == "text"
    assert out["stderr"] == "warn"
    assert out["timed_out"] is True


def test_run_missing_binary_reports_not_installed(monkeypatch):
    def _missing(*a, **k):
        raise FileNotFoundError(2, "No such file", "bloodhound-python")

    monkeypatch.setattr(ad.subprocess, "run", _missing)
    out = ad.ADToolsService()._run(["bloodhound-python"])
    assert out["rc"] == -1
    assert out["success"] is False
    assert out["timed_out"] is False
    assert out["stdout"] == ""
    assert "bloodhound-python not installed" in out["stderr"]


def test_run_generic_exception_is_contained(monkeypatch):
    def _weird(*a, **k):
        raise RuntimeError("exploded")

    monkeypatch.setattr(ad.subprocess, "run", _weird)
    out = ad.ADToolsService()._run(["responder3"])
    assert out == {
        "stdout": "",
        "stderr": "exploded",
        "rc": -1,
        "success": False,
        "timed_out": False,
    }


def test_run_progress_callback_receives_truncated_argv(monkeypatch):
    seen: list[tuple[str, float]] = []
    svc = ad.ADToolsService(progress=lambda msg, pct: seen.append((msg, pct)))
    monkeypatch.setattr(ad.subprocess, "run", _RunSpy())
    svc._run(["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"], timeout=1)
    assert len(seen) == 1
    msg, pct = seen[0]
    assert pct == 0
    # only the first 8 argv tokens are echoed, and the join is truncated
    assert "a b c d e f g h..." in msg


def test_run_default_progress_is_noop(spy):
    # default service has no progress callback; must not raise
    out = ad.ADToolsService()._run(["mitm6"])
    assert out["success"] is True


# ---------------- bloodhound_collect: argv building ----------------


def test_bloodhound_minimal_argv_and_timeout(spy):
    out = ad.ADToolsService().bloodhound_collect("LAB", "user", "pass")
    assert spy.argv == [
        "bloodhound-python",
        "-d",
        "LAB",
        "-u",
        "user",
        "-p",
        "pass",
        "-c",
        "All",
        "--zip",  # zip_output defaults to True
    ]
    assert spy.kwargs["timeout"] == 1800
    assert out["success"] is True


def test_bloodhound_all_options_argv_order(spy):
    ad.ADToolsService().bloodhound_collect(
        "corp.local",
        "svc",
        "secret",
        dc_ip="10.10.0.5",
        collection_method="Group",
        output_dir="/out/hb",
        zip_output=False,
    )
    assert spy.argv == [
        "bloodhound-python",
        "-d",
        "corp.local",
        "-u",
        "svc",
        "-p",
        "secret",
        "-c",
        "Group",
        "-dc",
        "10.10.0.5",
        "-o",
        "/out/hb",
    ]
    assert "--zip" not in spy.argv


def test_bloodhound_dc_only(spy):
    ad.ADToolsService().bloodhound_collect(
        "LAB", "u", "p", dc_ip="10.0.0.1", zip_output=False
    )
    assert "-dc" in spy.argv and "-o" not in spy.argv


def test_bloodhound_empty_output_is_passed_through(spy):
    spy.proc = _FakeProc(rc=0, stdout="", stderr="")
    out = ad.ADToolsService().bloodhound_collect("LAB", "u", "p")
    assert out["stdout"] == ""
    assert out["stderr"] == ""


def test_bloodhound_fixed_sample_output_round_trip(spy):
    sample = (
        "Listing domains...\n"
        "Found domain 'LAB'\n"
        "Done collecting ALL\n"
        "Results written to out.zip\n"
    )
    spy.proc = _FakeProc(rc=0, stdout=sample, stderr="")
    out = ad.ADToolsService().bloodhound_collect("LAB", "u", "p")
    # ad_tools does not interpret tool output; it must hand it back verbatim
    assert out["stdout"] == sample


def test_bloodhound_malformed_binary_output_passes_through(spy):
    # _run does not interpret tool output: bytes on stderr are handed back
    # verbatim (only the timeout path decodes via _as_text); the result dict
    # must still be well-formed and report the failure.
    spy.proc = _FakeProc(rc=1, stdout=b"\xff\xfe", stderr=b"bad \x80 bytes")
    out = ad.ADToolsService().bloodhound_collect("LAB", "u", "p")
    assert out["success"] is False
    assert out["rc"] == 1
    assert out["stdout"] == b"\xff\xfe"
    assert out["stderr"] == b"bad \x80 bytes"


def test_timeout_malformed_binary_output_is_lossily_decoded(spy):
    # the timeout path routes exc.stdout/stderr through _as_text, so garbage
    # bytes become replacement characters instead of crashing the service
    spy.exc = _sp.TimeoutExpired(
        cmd="bloodhound-python", timeout=5, output=b"\xff\xfe", stderr=b"\x80"
    )
    out = ad.ADToolsService().bloodhound_collect("LAB", "u", "p")
    assert out["timed_out"] is True
    assert out["stdout"] == "\ufffd\ufffd"
    assert out["stderr"] == "\ufffd"


# ---------------- mitm6_attack: argv building ----------------


def test_mitm6_minimal_argv_and_timeout_padding(spy):
    out = ad.ADToolsService().mitm6_attack("eth0")
    assert spy.argv == ["mitm6", "-i", "eth0"]
    assert spy.kwargs["timeout"] == 300 + 60
    assert out["success"] is True


def test_mitm6_all_options_argv_order(spy):
    ad.ADToolsService().mitm6_attack(
        "eth1",
        domain="lab.local",
        ipv4="10.0.0.1",
        config_file="/etc/mitm6.yaml",
        timeout=90,
    )
    assert spy.argv == [
        "mitm6",
        "-i",
        "eth1",
        "-d",
        "lab.local",
        "-ipv4",
        "10.0.0.1",
        "-c",
        "/etc/mitm6.yaml",
    ]
    assert spy.kwargs["timeout"] == 90 + 60


def test_mitm6_nonzero_exit_is_reported(spy):
    spy.proc = _FakeProc(rc=1, stdout="", stderr="bind failed")
    out = ad.ADToolsService().mitm6_attack("eth0")
    assert out["success"] is False
    assert out["stderr"] == "bind failed"


# ---------------- responder_attack: argv building ----------------


def test_responder_default_argv(spy):
    out = ad.ADToolsService().responder_attack("eth0")
    assert spy.argv == [
        "responder3",
        "-I",
        "eth0",
        "-h",
        "80",
        "-s",
        "443",
        "-S",
        "445",
    ]
    assert spy.kwargs["timeout"] == 360
    assert out["success"] is True


def test_responder_flags_and_custom_ports(spy):
    ad.ADToolsService().responder_attack(
        "wlan0",
        analyze_mode=True,
        fingerprint=True,
        http_port=8080,
        https_port=8443,
        smb_port=1445,
        timeout=30,
    )
    assert spy.argv == [
        "responder3",
        "-I",
        "wlan0",
        "-A",
        "-f",
        "-h",
        "8080",
        "-s",
        "8443",
        "-S",
        "1445",
    ]
    assert spy.kwargs["timeout"] == 90


def test_responder_analyze_only_no_fingerprint(spy):
    ad.ADToolsService().responder_attack("eth0", analyze_mode=True)
    assert "-A" in spy.argv and "-f" not in spy.argv


# ---------------- relay_chain: offline plan delegation ----------------


def test_relay_chain_delegates_to_ntlm_relay_plan(monkeypatch):
    import services.ntlm_relay_plan as plan

    captured: dict = {}

    def _fake_analyze(**kwargs):
        captured.update(kwargs)
        return {"plan": "canned", "steps": []}

    monkeypatch.setattr(plan, "analyze", _fake_analyze)
    out = ad.ADToolsService().relay_chain(
        "eth0", "lab.local", "10.10.10.10", timeout=120
    )
    assert out == {"plan": "canned", "steps": []}
    assert captured == {
        "interface": "eth0",
        "domain": "lab.local",
        "dc_ip": "10.10.10.10",
        "targets": ["10.10.10.10"],  # defaults to the DC when targets omitted
        "timeout_seconds": 120,
    }


def test_relay_chain_explicit_targets_passed_through(monkeypatch):
    import services.ntlm_relay_plan as plan

    captured: dict = {}
    monkeypatch.setattr(
        plan,
        "analyze",
        lambda **kw: captured.update(kw) or {"ok": True},
    )
    targets = ["http://10.10.10.10:80", "ldap://10.10.10.10"]
    ad.ADToolsService().relay_chain("eth0", "lab.local", "10.10.10.10", targets=targets)
    assert captured["targets"] == targets


def test_relay_chain_ignores_and_never_echoes_credentials(monkeypatch):
    import services.ntlm_relay_plan as plan

    monkeypatch.setattr(plan, "analyze", lambda **kw: {"ok": True})
    svc = ad.ADToolsService()
    msgs: list[str] = []
    svc.progress = lambda msg, pct: msgs.append(msg)
    out = svc.relay_chain("eth0", "lab.local", "10.10.10.10", "admin", "hunter2")
    assert out == {"ok": True}
    blob = str(out) + " ".join(msgs)
    assert "hunter2" not in blob
    assert "admin" not in blob


def test_relay_chain_real_plan_is_offline_and_receipt_only():
    # no monkeypatching needed: ntlm_relay_plan.analyze is pure/offline
    out = ad.ADToolsService().relay_chain("eth0", "lab.local", "10.10.10.10")
    assert [step["id"] for step in out["steps"]] == [
        "mitm6",
        "ntlmrelayx",
        "secretsdump",
    ]
    assert out["execution"]["executed"] is False
    assert out["execution"]["sent"] == 0


# ---------------- module-level wrappers ----------------


def test_module_wrapper_bloodhound(spy):
    out = ad.bloodhound_collect("LAB", "u", "p", dc_ip="10.0.0.1")
    assert out["success"] is True
    assert spy.argv[0] == "bloodhound-python"
    assert "-dc" in spy.argv


def test_module_wrapper_mitm6(spy):
    out = ad.mitm6_attack("eth0", domain="lab.local")
    assert out["success"] is True
    assert spy.argv == ["mitm6", "-i", "eth0", "-d", "lab.local"]


def test_module_wrapper_responder(spy):
    out = ad.responder_attack("eth0", fingerprint=True)
    assert out["success"] is True
    assert spy.argv == [
        "responder3",
        "-I",
        "eth0",
        "-f",
        "-h",
        "80",
        "-s",
        "443",
        "-S",
        "445",
    ]


def test_module_wrapper_forwards_timeout_errors(spy):
    spy.exc = _sp.TimeoutExpired(cmd="mitm6", timeout=1, output=None, stderr=None)
    out = ad.mitm6_attack("eth0", timeout=2)
    assert out["timed_out"] is True
    assert out["stdout"] == ""


# ---------------- _as_text helper ----------------


@pytest.mark.parametrize(
    "value,expected",
    [
        (None, ""),
        ("plain", "plain"),
        ("", ""),
        (b"utf8 \xc3\xa9", "utf8 \u00e9"),
        (b"\x80\x81", "\ufffd\ufffd"),  # undecodable bytes -> replacement char
    ],
)
def test_as_text_variants(value, expected):
    assert ad._as_text(value) == expected
