# Tests for the non-Metasploit toolkit plan and deep-attack request handling.
import os
import subprocess

from schemas import DeepAttackRequest
from services import sandbox
from services.toolkit import (
    ToolkitPlan,
    ToolkitRunner,
    _as_text,
    _file_nonexistent,
    _has,
    _looks_domain,
    _web_wordlist,
)


def test_toolkit_plan_for_ssh():
    req = DeepAttackRequest(target="10.0.0.5", host="10.0.0.5", services=["ssh"])
    plan = ToolkitPlan.for_target(req)
    tools = {p["tool"] for p in plan}
    assert "hydra" in tools


def test_toolkit_plan_for_http():
    req = DeepAttackRequest(target="10.0.0.5", host="10.0.0.5", services=["http"])
    plan = ToolkitPlan.for_target(req)
    tools = {p["tool"] for p in plan}
    assert {"nikto", "gobuster", "ffuf", "sqlmap"} <= tools


def test_toolkit_plan_for_smb():
    req = DeepAttackRequest(target="10.0.0.5", host="10.0.0.5", services=["smb"])
    plan = ToolkitPlan.for_target(req)
    tools = {p["tool"] for p in plan}
    assert {"smbmap", "smbclient"} <= tools


def test_toolkit_plan_picks_host():
    req = DeepAttackRequest(target="10.0.0.5", host="10.0.0.5", services=["ssh"])
    plan = ToolkitPlan.for_target(req)
    assert any("-L" in p["argv"] for p in plan if p["tool"] == "hydra")


def test_toolkit_plan_falls_back_to_target_when_host_unset():
    """Regression: the API allows omitting host (router resolves it), so a
    bare DeepAttackRequest must never yield a literal "http://None" URL."""
    req = DeepAttackRequest(target="192.168.1.84", services=["http"])
    assert req.host is None
    plan = ToolkitPlan.for_target(req)
    assert plan, "expected nikto/gobuster/ffuf/zap steps"
    for step in plan:
        assert not any(a is None or "None" in str(a) for a in step["argv"]), step


def test_has_matches_substring():
    assert _has("ssh", ["ssh", "http"]) is True
    assert _has("smb", ["microsoft-ds"]) is True
    assert _has("dns", ["http"]) is False


def test_looks_domain():
    assert _looks_domain("example.com") is True
    assert _looks_domain("192.168.1.5") is False
    assert _looks_domain("") is False


def test_plan_ldap_adds_directory_and_roast_runs():
    req = DeepAttackRequest(target="10.0.0.5", host="10.0.0.5", services=["ldap"])
    tools = {p["tool"] for p in ToolkitPlan.for_target(req)}
    assert {"ldapsearch", "GetNPUsers", "GetUserSPNs", "john"} <= tools


def test_plan_kerberos_without_ldap_still_adds_roast_runs():
    req = DeepAttackRequest(
        target="10.0.0.5", host="10.0.0.5", services=["kerberos-sec"]
    )
    tools = {p["tool"] for p in ToolkitPlan.for_target(req)}
    assert {"GetNPUsers", "GetUserSPNs"} <= tools
    assert "ldapsearch" not in tools


def test_plan_dns_by_domain_uses_resolved_host():
    """Regression: host is optional on the request and must fall back to target."""
    req = DeepAttackRequest(target="example.com", services=[])
    assert req.host is None
    dns = [p for p in ToolkitPlan.for_target(req) if p["tool"] == "dnsrecon"]
    assert len(dns) == 1
    assert dns[0]["argv"] == ["dnsrecon", "-d", "example.com", "-t", "std,zone"]


def test_as_text_normalizes_timeout_output():
    assert _as_text(None) == ""
    assert _as_text(b"bytes") == "bytes"
    assert _as_text("text") == "text"


def test_runner_caches_available_tools(monkeypatch):
    def _which(name):
        return f"/usr/bin/{name}" if name in {"hydra", "netcat"} else None

    monkeypatch.setattr("services.toolkit._which", _which)
    runner = ToolkitRunner()
    assert runner.is_tool_available("hydra") is True
    assert runner.is_tool_available("nmap") is False
    # nc's second candidate (netcat) wins when the first is absent.
    assert runner.get_available_tools() == {
        "hydra": "/usr/bin/hydra",
        "nc": "/usr/bin/netcat",
    }
    assert runner.get_missing_tools(["hydra", "nmap"]) == ["nmap"]


def test_run_tool_sandbox_canned(monkeypatch):
    monkeypatch.setattr(sandbox, "enabled", lambda: True)
    monkeypatch.setattr(
        sandbox,
        "tool_result",
        lambda tool, argv: {"tool": tool, "stdout": "canned", "status": "ok"},
    )
    result = ToolkitRunner().run_tool("nmap", ["nmap", "-sV"])
    assert result["status"] == "ok"
    assert result["stdout"] == "canned"
    assert "elapsed" in result


def test_run_tool_sandbox_without_canned_output(monkeypatch):
    monkeypatch.setattr(sandbox, "enabled", lambda: True)
    monkeypatch.setattr(sandbox, "tool_result", lambda tool, argv: None)
    result = ToolkitRunner().run_tool("nmap", ["nmap", "-sV"])
    assert result["status"] == "sandbox"
    assert result["rc"] == -1
    assert "disabled" in result["stderr"]


def test_run_tool_missing_binary(monkeypatch):
    monkeypatch.setenv("H4K_APPROVAL_MODE", "off")

    def _run(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr("services.toolkit.subprocess.run", _run)
    result = ToolkitRunner().run_tool("ghost", ["ghost", "--help"])
    assert result["status"] == "missing"
    assert result["rc"] == -1


def test_run_tool_timeout_keeps_partial_output(monkeypatch):
    monkeypatch.setenv("H4K_APPROVAL_MODE", "off")
    seen = []

    def _run(argv, **kwargs):
        raise subprocess.TimeoutExpired(
            argv, kwargs["timeout"], output=b"partial", stderr="boom"
        )

    monkeypatch.setattr("services.toolkit.subprocess.run", _run)
    runner = ToolkitRunner(progress=lambda msg, pct: seen.append((msg, pct)))
    result = runner.run_tool("hydra", ["hydra", "-l", "root"], timeout=7)
    assert result["status"] == "timeout"
    assert result["stdout"] == "partial"
    assert result["stderr"] == "boom"
    assert result["rc"] is None
    assert result["timed_out"] is True
    assert seen and seen[0][0].startswith("[toolkit:hydra]")


def test_web_wordlist_uses_common_list_when_present(monkeypatch):
    monkeypatch.setattr("services.toolkit.COMMON_WORDLIST", __file__)
    assert _web_wordlist() == __file__


def test_web_wordlist_falls_back_when_missing(monkeypatch):
    monkeypatch.setattr(
        "services.toolkit.COMMON_WORDLIST", os.path.join(__file__, "nope.txt")
    )
    assert _web_wordlist() == "/opt/h4k/data/web-words.txt"


def test_file_nonexistent_swallows_os_errors(monkeypatch):
    def _isfile(path):
        raise OSError("stat failed")

    monkeypatch.setattr(os.path, "isfile", _isfile)
    assert _file_nonexistent("/anywhere") is True
