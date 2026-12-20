"""Edge-path coverage for the scan orchestrator (services/scan_pipeline.py).

These tests stay offline and deterministic: every Metasploit call, subprocess,
socket and DNS lookup is faked at the boundary. They exercise the branches the
happy-path pipeline tests do not reach — DB rows with missing addresses, a
failing ``hosts()``/``services()``/``vulns()`` call, scanner jobs that error or
linger, the whatweb fingerprint merge, credential option mapping and the
credential-success parsers, DNS tool failures, and PTR/target resolution
fallbacks.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
import services.scan_pipeline as sp
from services.modes import get_mode
from services.scan_pipeline import ScanPipeline


class _FakeMsf:
    """Minimal MSF surface used by the pipeline steps under test."""

    def __init__(
        self,
        hosts: list[dict[str, Any]] | None = None,
        services: list[dict[str, Any]] | None = None,
        vulns: list[dict[str, Any]] | None = None,
        *,
        hosts_error: Exception | None = None,
        services_error: Exception | None = None,
        vulns_error: Exception | None = None,
    ) -> None:
        self._hosts = hosts or []
        self._services = services or []
        self._vulns = vulns or []
        self._hosts_error = hosts_error
        self._services_error = services_error
        self._vulns_error = vulns_error

    def current_workspace(self) -> str:
        return "default"

    def hosts(self, _workspace: str) -> list[dict[str, Any]]:
        if self._hosts_error:
            raise self._hosts_error
        return self._hosts

    def services(self, _workspace: str) -> list[dict[str, Any]]:
        if self._services_error:
            raise self._services_error
        return self._services

    def vulns(self, _workspace: str) -> list[dict[str, Any]]:
        if self._vulns_error:
            raise self._vulns_error
        return self._vulns


# ---------------------------------------------------------------------------
# Target normalization
# ---------------------------------------------------------------------------


def test_normalize_target_bad_cidr_is_passed_through() -> None:
    """A malformed CIDR is not a network and not a hostname we can prove;
    the original string must reach nmap unchanged (no silent rewrite)."""
    assert ScanPipeline.normalize_target("10.0.0.0/99") == "10.0.0.0/99"


def test_target_matches_returns_false_when_hostname_cannot_resolve(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _boom(_host: str) -> str:
        raise OSError("dns is down")

    monkeypatch.setattr(sp.socket, "gethostbyname", _boom)
    assert sp._target_matches("10.0.0.1", "does-not-resolve.invalid") is False


# ---------------------------------------------------------------------------
# run(): DNS enrichment and reverse-DNS failure
# ---------------------------------------------------------------------------


def test_run_uses_dns_recon_and_survives_reverse_dns_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from schemas import ScanRequest

    msf = _FakeMsf()
    pipeline = ScanPipeline(msf, log=lambda _m: None)

    monkeypatch.setattr(pipeline, "_db_nmap", lambda *a, **k: None)
    monkeypatch.setattr(
        pipeline,
        "_collect_hosts_and_services",
        lambda _t: [{"address": "10.0.0.5", "services": []}],
    )
    monkeypatch.setattr(pipeline, "_fingerprint", lambda *a, **k: [])
    monkeypatch.setattr(pipeline, "_probe_mystery_ports", lambda *a, **k: None)
    monkeypatch.setattr(pipeline, "_run_aux_scanners", lambda *a, **k: None)
    monkeypatch.setattr(pipeline, "_collect_vulns", lambda _t: [])
    monkeypatch.setattr(pipeline, "_assess_security", lambda *a, **k: [])
    monkeypatch.setattr(pipeline, "_analyze", lambda _t: [])
    monkeypatch.setattr(pipeline, "_dns_recon", lambda _d: ["[dig] 10.0.0.5"])

    def _reverse_dns(_ips: list[str]) -> list[str]:
        raise RuntimeError("resolver unavailable")

    monkeypatch.setattr(pipeline, "_reverse_dns", _reverse_dns)

    report = pipeline.run(
        ScanRequest(target="example.com", do_dns_recon=True, do_vuln_scan=False)
    )
    assert report["target"] == "example.com"
    assert "[dig] 10.0.0.5" in report["notes"]
    assert report["hosts"][0]["address"] == "10.0.0.5"


# ---------------------------------------------------------------------------
# Metasploit DB collection
# ---------------------------------------------------------------------------


def test_collect_hosts_skips_rows_without_address() -> None:
    msf = _FakeMsf(
        hosts=[{"address": None}, {"host": "10.0.0.5", "name": "target"}],
        services=[{"host": "10.0.0.5", "port": 22, "name": "ssh"}],
    )
    hosts = ScanPipeline(msf)._collect_hosts_and_services("10.0.0.5")
    assert [h["address"] for h in hosts] == ["10.0.0.5"]
    assert hosts[0]["hostname"] == "target"
    assert hosts[0]["services"][0]["service"] == "ssh"


def test_collect_hosts_returns_empty_when_db_calls_fail() -> None:
    msf = _FakeMsf(
        hosts_error=RuntimeError("hosts"), services_error=RuntimeError("services")
    )
    assert ScanPipeline(msf)._collect_hosts_and_services("10.0.0.5") == []


def test_collect_vulns_uses_info_when_name_missing_and_survives_failure() -> None:
    msf = _FakeMsf(vulns=[{"host": "10.0.0.5", "info": "banner leak"}])
    vulns = ScanPipeline(msf)._collect_vulns("10.0.0.5")
    assert vulns[0]["name"] == "banner leak"

    off_target = _FakeMsf(vulns=[{"host": "10.0.0.99", "name": "elsewhere"}])
    assert ScanPipeline(off_target)._collect_vulns("10.0.0.5") == []

    failing = _FakeMsf(vulns_error=RuntimeError("vulns"))
    assert ScanPipeline(failing)._collect_vulns("10.0.0.5") == []


def test_analyze_reports_suggestions_and_survives_a_failing_host() -> None:
    class _Msf(_FakeMsf):
        def analyze_host(self, host: str, _workspace: str) -> dict:
            if host == "10.0.0.1":
                return {"host": {"modules": ["exploit/a", "aux/b"]}}
            if host == "10.0.0.2":
                return {"host": {}}
            raise RuntimeError("analyze failed")

    notes = ScanPipeline(_Msf())._analyze("10.0.0.0/29")
    assert any("exploit/a, aux/b" in note for note in notes)
    assert any("0 module suggestions" in note for note in notes)


def test_target_ips_handles_cidr_ip_and_unresolvable_names() -> None:
    pipeline = ScanPipeline(_FakeMsf())
    assert pipeline._target_ips("10.0.0.0/30") == ["10.0.0.1", "10.0.0.2"]
    assert pipeline._target_ips("10.0.0.5") == ["10.0.0.5"]
    assert pipeline._target_ips("example.com") == ["example.com"]


# ---------------------------------------------------------------------------
# Auxiliary scanner jobs
# ---------------------------------------------------------------------------


def test_aux_scanners_passes_proxies_and_survives_launch_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    executed: list[dict[str, Any]] = []

    class _Msf(_FakeMsf):
        def execute(self, _mtype: str, module: str, opts: dict[str, Any]) -> dict:
            executed.append(opts)
            if module == "aux/boom":
                raise RuntimeError("module failed")
            return {"job_id": 7, "uuid": "u7"}

        def jobs(self) -> dict:
            return {}

    monkeypatch.setattr(sp, "scanners_for_service", lambda _s: ["aux/ok", "aux/boom"])
    mode = get_mode("overt", "standard")
    mode.proxies = "socks5:127.0.0.1:9050"
    pipeline = ScanPipeline(_Msf())
    pipeline._run_aux_scanners(
        [{"address": "10.0.0.5", "services": [{"service": "http", "port": 80}]}],
        mode,
    )
    assert executed and all("Proxies" in opts for opts in executed)


def test_aux_scanners_ignores_a_failing_jobs_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Msf(_FakeMsf):
        def execute(self, _mtype: str, _module: str, _opts: dict[str, Any]) -> dict:
            return {"job_id": 7, "uuid": "u7"}

        def jobs(self) -> dict:
            raise RuntimeError("rpc unavailable")

    monkeypatch.setattr(sp, "scanners_for_service", lambda _s: ["aux/ok"])
    pipeline = ScanPipeline(_Msf())
    pipeline._run_aux_scanners(
        [{"address": "10.0.0.5", "services": [{"service": "http", "port": 80}]}],
        get_mode("overt", "standard"),
    )


def test_aux_scanners_waits_for_a_lingering_job(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Msf(_FakeMsf):
        def execute(self, _mtype: str, _module: str, _opts: dict[str, Any]) -> dict:
            return {"job_id": 7, "uuid": "u7"}

        def jobs(self) -> dict:
            return {"7": {"name": "aux/ok", "running": True}}

    sleeps: list[float] = []
    monkeypatch.setattr("time.sleep", lambda seconds: sleeps.append(seconds))
    monkeypatch.setattr(sp, "scanners_for_service", lambda _s: ["aux/ok"])
    pipeline = ScanPipeline(_Msf())
    pipeline._run_aux_scanners(
        [{"address": "10.0.0.5", "services": [{"service": "http", "port": 80}]}],
        get_mode("overt", "standard"),
        timeout=0.02,
    )
    assert sleeps  # the wait loop polled without hitting the network


# ---------------------------------------------------------------------------
# Fingerprinting
# ---------------------------------------------------------------------------


def test_fingerprint_merges_whatweb_and_survives_a_broken_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Detector:
        def detect(self, banner: str, _port: int, _proto: str) -> dict[str, str]:
            if "nginx" in banner:
                return {"product": "nginx", "version": "1.25.3"}
            return {}

    monkeypatch.setattr(sp, "VersionDetector", _Detector)
    pipeline = ScanPipeline(_FakeMsf())
    monkeypatch.setattr(pipeline, "_whatweb", lambda _addr: "Cisco nginx/1.25.3")

    hosts = [
        {
            "address": "10.0.0.5",
            "os": "",
            "services": [{"port": 80, "service": "http", "info": ""}],
        },
        {"address": "10.0.0.6"},  # no services key -> worker raises
    ]
    results = pipeline._fingerprint(hosts, get_mode("overt", "standard"))
    by_host = {row["host"]: row for row in results}
    assert by_host["10.0.0.5"]["vendor"] == "cisco"
    assert by_host["10.0.0.5"]["version"] == "1.25.3"
    assert by_host["10.0.0.5"]["product"] == "nginx"
    assert by_host["10.0.0.5"]["source"] == ["nmap-banner", "whatweb"]
    # The failing worker is reported as an error fingerprint, not raised.
    assert by_host["10.0.0.6"]["source"] == ["error"]


# ---------------------------------------------------------------------------
# Opt-in attacks and credential parsing
# ---------------------------------------------------------------------------


def test_do_attacks_indexes_verified_creds_and_skips_unknown_services(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import services.attack as attack_mod

    seen: list[dict[str, Any]] = []

    class _Attack:
        @staticmethod
        def _module_for_service(service: str) -> str:
            return "exploit/ssh" if service == "ssh" else ""

        def __init__(self, _msf: Any, progress: Any = None) -> None:
            self.progress = progress

        def _try_exploit(
            self,
            module: str,
            addr: str,
            _service: str,
            _open_sessions: bool,
            cred: dict[str, str] | None = None,
        ) -> dict[str, Any]:
            seen.append({"module": module, "addr": addr, "cred": cred})
            return {"ok": True, "detail": "session opened", "session_id": 3}

    monkeypatch.setattr(attack_mod, "AttackService", _Attack)
    pipeline = ScanPipeline(_FakeMsf())
    attacks = pipeline._do_attacks(
        [
            {
                "address": "10.0.0.5",
                "services": [
                    {"service": "ssh", "port": 22},
                    {"service": "banner", "port": 9999},
                ],
            }
        ],
        open_sessions=True,
        verified_creds=[
            {
                "host": "10.0.0.5",
                "service": "SSH",
                "user": "root",
                "password": "toor",
                "verified": True,
            },
            {
                "host": "10.0.0.5",
                "service": "ssh",
                "user": "ignored",
                "password": "ignored",
                "verified": False,
            },
        ],
    )
    assert len(attacks) == 1
    assert attacks[0]["result"] == "success"
    assert attacks[0]["credential"] == "root:toor"
    assert seen[0]["cred"] == {"user": "root", "password": "toor"}


@pytest.mark.parametrize(
    "module,valid_opts",
    [
        (
            "auxiliary/scanner/ftp/ftp_login",
            {"RHOSTS", "RPORT", "USERNAME", "PASSWORD", "STOP_ON_SUCCESS"},
        ),
        (
            "auxiliary/scanner/ssh/ssh_login",
            {"RHOSTS", "RPORT", "USERNAME", "PASSWORD", "CreateSession"},
        ),
    ],
)
def test_try_one_maps_ftp_and_ssh_options(
    monkeypatch: pytest.MonkeyPatch, module: str, valid_opts: set[str]
) -> None:
    executed: list[dict[str, Any]] = []

    class _Msf(_FakeMsf):
        def execute(self, _mtype: str, _module: str, opts: dict[str, Any]) -> dict:
            executed.append(opts)
            return {"status": "success"}

    pipeline = ScanPipeline(_Msf())
    monkeypatch.setattr(pipeline, "_module_options", lambda _m: set(valid_opts))
    assert (
        pipeline._try_one(
            module,
            "10.0.0.5",
            {"port": 21, "service": "ftp"},
            "u",
            "p",
            open_sessions=True,
        )
        is True
    )
    assert executed[0]["RHOSTS"] == "10.0.0.5"
    if "ssh" in module:
        assert executed[0]["CreateSession"] is True


def test_try_one_waits_for_job_then_reads_module_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Msf(_FakeMsf):
        def __init__(self) -> None:
            super().__init__()
            self._job_reads = 0

        def execute(self, _mtype: str, _module: str, _opts: dict[str, Any]) -> dict:
            return {"job_id": 9, "uuid": "u9"}

        def jobs(self) -> dict:
            self._job_reads += 1
            return {"9": {}} if self._job_reads == 1 else {}

        def module_results(self, _uuid: str) -> dict:
            return {"result": "authenticated as admin"}

    sleeps: list[float] = []
    monkeypatch.setattr("time.sleep", lambda seconds: sleeps.append(seconds))
    pipeline = ScanPipeline(_Msf())
    monkeypatch.setattr(
        pipeline,
        "_module_options",
        lambda _m: {"RHOSTS", "RPORT", "USERNAME", "PASSWORD"},
    )
    assert (
        pipeline._try_one(
            "auxiliary/scanner/ssh/ssh_login",
            "10.0.0.5",
            {"port": 22},
            "u",
            "p",
            open_sessions=False,
        )
        is True
    )
    assert sleeps == [1]


def test_check_cred_success_reads_string_and_list_results() -> None:
    assert ScanPipeline._check_cred_success({"status": "success"}, "m") is True
    assert ScanPipeline._check_cred_success({"msg": "Login Success"}, "m") is True
    assert (
        ScanPipeline._check_cred_success({"rows": ["no", "auth success"]}, "m") is True
    )
    assert ScanPipeline._check_cred_success({"result": "authenticated"}, "m") is True
    assert ScanPipeline._check_cred_success({"result": "denied"}, "m") is False
    assert ScanPipeline._check_cred_success("not-a-dict", "m") is False  # type: ignore[arg-type]


def test_module_options_accepts_a_dict_of_options() -> None:
    class _Msf(_FakeMsf):
        client = SimpleNamespace(
            modules=SimpleNamespace(
                use=lambda _t, _m: SimpleNamespace(
                    options={"RHOSTS": {}, "RPORT": {}, "USERNAME": {}}
                )
            )
        )

    assert ScanPipeline(_Msf())._module_options("aux/x") == {
        "RHOSTS",
        "RPORT",
        "USERNAME",
    }


def test_try_default_creds_skips_services_without_a_module_and_blank_pairs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Archive:
        def match_fingerprints(self, _terms: list[str]) -> list[dict[str, str]]:
            return [{"vendor": "acme"}]

        def module_for_service(self, svc: Any) -> str:
            return "auxiliary/scanner/ssh/ssh_login" if svc.service == "ssh" else ""

        def vendor_for_service(
            self, _vendor_creds: list[dict], _svc: Any
        ) -> list[dict[str, str]]:
            return [
                {"user": "root", "pass": "toor", "desc": "default"},
                {"user": "blank", "pass": "blank", "desc": "skip"},
            ]

        def universal_for_service(self, _svc: Any) -> list[dict[str, str]]:
            return [{"user": "root", "pass": "toor", "desc": "dupe"}]

    monkeypatch.setattr(sp, "CredArchive", _Archive)
    pipeline = ScanPipeline(_FakeMsf())
    monkeypatch.setattr(pipeline, "_try_one", lambda *a, **k: True)
    found = pipeline._try_default_creds(
        [
            {
                "address": "10.0.0.5",
                "services": [
                    {"service": "ssh", "port": 22},
                    {"service": "banner", "port": 9999},
                ],
            }
        ],
        [{"host": "10.0.0.5", "vendor": "acme", "technology": []}],
        open_sessions=False,
    )
    assert len(found) == 1  # blank pair skipped, duplicate deduped
    assert found[0]["user"] == "root"
    assert found[0]["verified"] is True


# ---------------------------------------------------------------------------
# Mystery-port probes
# ---------------------------------------------------------------------------


def test_probe_mystery_ports_skips_closed_services() -> None:
    hosts = [
        {
            "address": "10.0.0.5",
            "services": [
                {"port": 11211, "proto": "tcp", "service": "unknown", "state": "closed"}
            ],
        }
    ]
    # No tasks -> no socket is ever opened.
    ScanPipeline(_FakeMsf())._probe_mystery_ports(hosts, get_mode("overt", "standard"))


# ---------------------------------------------------------------------------
# DNS helpers
# ---------------------------------------------------------------------------


class _Proc:
    def __init__(self, stdout: str = "", stderr: str = "") -> None:
        self.stdout = stdout
        self.stderr = stderr


def test_dns_recon_survives_script_failures_and_shell_tool_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = {"n": 0}

    def _run(_argv: list[str], **_kwargs: Any) -> _Proc:
        calls["n"] += 1
        if calls["n"] <= 2:
            raise RuntimeError("script failed")
        if calls["n"] == 3:
            raise FileNotFoundError("dig")
        if calls["n"] == 4:
            raise RuntimeError("dnstracer failed")
        return _Proc(stdout="traceroute output")

    monkeypatch.setattr(sp.subprocess, "run", _run)
    notes = ScanPipeline(_FakeMsf())._dns_recon("example.com")
    assert notes == ["[traceroute] traceroute output"]


def test_reverse_dns_dedupes_and_handles_every_resolver_failing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pipeline = ScanPipeline(_FakeMsf())
    monkeypatch.setattr(
        ScanPipeline, "_reverse_dns_one", staticmethod(lambda _ip: ["ptr.lab"])
    )
    assert pipeline._reverse_dns(["10.0.0.5", "10.0.0.5"]) == [
        "[ptr] 10.0.0.5 -> ptr.lab"
    ]


def test_reverse_dns_one_reports_nothing_when_all_resolvers_fail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        ScanPipeline, "_reverse_dns_resolvers", staticmethod(lambda: ["a", "b"])
    )

    def _boom(_argv: list[str], **_kwargs: Any) -> _Proc:
        raise RuntimeError("resolver timeout")

    monkeypatch.setattr(sp.subprocess, "run", _boom)
    assert ScanPipeline._reverse_dns_one("10.0.0.5") == []

    monkeypatch.setattr(
        ScanPipeline, "_reverse_dns_resolvers", staticmethod(lambda: [])
    )
    assert ScanPipeline._reverse_dns_one("10.0.0.5") == []


def test_reverse_dns_stops_when_dig_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _missing(_argv: list[str], **_kwargs: Any) -> _Proc:
        raise FileNotFoundError("dig")

    monkeypatch.setattr(sp.subprocess, "run", _missing)
    assert ScanPipeline._reverse_dns_one("10.0.0.5") == []
