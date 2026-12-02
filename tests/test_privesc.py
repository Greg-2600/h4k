"""h4k knows the docker-group-to-root and userns-root paths and can try them.

Detection (docker_group_report) is read-only; the tries
(try_docker_group_read / try_userns_root) are explicit, read-only and
disabled in sandbox mode. The userns try uses no sudo and no docker.
"""

import os
from pathlib import Path

import pytest
from services import privesc as privesc_mod
from services.capabilities import build_report
from services.container_escape import ContainerEscape

# GitHub runners have passwordless sudo + docker by design, and ad-hoc test
# containers (/.dockerenv) are not hardened lab hosts either: these
# live-host hardening assertions only hold on a hardened lab host.
needs_hardened_host = pytest.mark.skipif(
    os.environ.get("GITHUB_ACTIONS") == "true" or Path("/.dockerenv").exists(),
    reason="needs hardened host (no passwordless sudo/docker); CI runners and test containers have both",
)


def test_privilege_report_shape():
    rep = privesc_mod.docker_group_report()
    for key in (
        "euid",
        "is_root",
        "in_container",
        "docker_groups",
        "docker_reachable_without_sudo",
        "direct_root_read",
        "vectors",
        "at_risk",
    ):
        assert key in rep


def test_privilege_report_marks_docker_group_vector(monkeypatch):
    monkeypatch.setattr(privesc_mod, "_euid", lambda: 1000)
    monkeypatch.setattr(privesc_mod, "_in_container", lambda: False)
    monkeypatch.setattr(privesc_mod, "_docker_groups", lambda: ["docker"])
    monkeypatch.setattr(privesc_mod, "_docker_works", lambda timeout=5.0: (True, "ok"))
    monkeypatch.setattr(
        privesc_mod, "_direct_root_read", lambda: (False, "Permission denied")
    )
    rep = privesc_mod.docker_group_report()
    assert rep["at_risk"] is True
    assert any(v["type"] == "docker-group" for v in rep["vectors"])


def test_capabilities_includes_privilege_section(monkeypatch, tmp_path):
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("H4K_SANDBOX", raising=False)
    report = build_report(None, use_cache=False)
    assert "privilege" in report
    assert "vectors" in report["privilege"]


def test_capabilities_warns_on_docker_group_risk(monkeypatch, tmp_path):
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    # build_report imports docker_group_report at call time from privesc,
    # so stubbing the privesc symbol is enough.
    monkeypatch.setattr(
        privesc_mod,
        "docker_group_report",
        lambda: {
            "euid": 1000,
            "is_root": False,
            "docker_groups": ["docker"],
            "docker_reachable_without_sudo": True,
            "at_risk": True,
            "vectors": [{"type": "docker-group"}],
        },
    )
    report = build_report(None, use_cache=False)
    assert any("docker group" in w for w in report["warnings"])


def test_try_docker_is_disabled_in_sandbox(monkeypatch):
    monkeypatch.setenv("H4K_SANDBOX", "1")
    out = privesc_mod.try_docker_group_read()
    assert out["success"] is False
    assert "sandbox" in out["reason"]


def test_try_is_read_only(monkeypatch):
    """The try must mount `:ro` and run `ls` only — never write/exec."""
    monkeypatch.delenv("H4K_SANDBOX", raising=False)
    seen = {}

    class _Proc:
        returncode = 0
        stdout = "total 0\ndrxr-x--- root root\n"
        stderr = ""

    def fake_run(argv, **kw):
        seen["argv"] = list(argv)
        return _Proc()

    monkeypatch.setattr(privesc_mod.subprocess, "run", fake_run)
    monkeypatch.setattr(privesc_mod.shutil, "which", lambda _n: "/usr/bin/docker")
    out = privesc_mod.try_docker_group_read()
    assert out["success"] is True
    assert out["read_only"] is True
    assert "/:/host:ro" in seen["argv"]
    assert "ls" in seen["argv"]


def test_container_escape_detect_still_works():
    det = ContainerEscape().detect()
    assert "vectors" in det
    assert "capabilities" in det


def test_userns_report_shape():
    rep = privesc_mod.docker_group_report()
    assert "userns_available" in rep
    assert "userns_detail" in rep


def test_try_userns_uses_no_sudo_no_docker(monkeypatch):
    """The userns try must invoke only `unshare -Urm ...`, never sudo/docker."""
    monkeypatch.delenv("H4K_SANDBOX", raising=False)
    seen: list[list[str]] = []

    class _Proc:
        def __init__(self, stdout="", returncode=0):
            self.stdout = stdout
            self.stderr = ""
            self.returncode = returncode

    def fake_run(argv, **kw):
        seen.append(list(argv))
        if argv[:3] == ["/usr/bin/unshare", "-Urm", "id"]:
            return _Proc(stdout="uid=0(root) gid=0(root) groups=0(root)\n")
        return _Proc(
            stdout="ls: cannot open directory '/root': Permission denied", returncode=2
        )

    monkeypatch.setattr(privesc_mod.subprocess, "run", fake_run)
    monkeypatch.setattr(privesc_mod.shutil, "which", lambda _n: "/usr/bin/unshare")
    out = privesc_mod.try_userns_root()
    assert out["success"] is True
    assert out["uses_sudo"] is False
    assert out["uses_docker"] is False
    assert out["host_root_still_denied"] is True
    assert all("sudo" not in a and "docker" not in a for argv in seen for a in argv)
    assert seen[0][:3] == ["/usr/bin/unshare", "-Urm", "id"]


def test_try_userns_disabled_in_sandbox(monkeypatch):
    monkeypatch.setenv("H4K_SANDBOX", "1")
    out = privesc_mod.try_userns_root()
    assert out["success"] is False
    assert "sandbox" in out["reason"]


@needs_hardened_host
def test_host_audit_uses_no_sudo_no_docker(monkeypatch):
    """Audit must never escalate and never touch docker.

    The audit may *execute* `sudo -n true` (no credentials, no privileged
    action — a gate check), but must never supply a password, run a
    container, or talk to the docker daemon.
    """
    seen: list[list[str]] = []
    real_run = privesc_mod.subprocess.run

    def fake_run(argv, **kw):
        seen.append(list(argv))
        return real_run(argv, **kw)

    monkeypatch.setattr(privesc_mod.subprocess, "run", fake_run)
    out = privesc_mod.host_privesc_audit()
    assert out["uses_sudo"] is False
    assert out["uses_docker"] is False
    # no privilege binary may be *used to escalate* (unit names like
    # docker.service appear as read-only query arguments to systemctl;
    # `sudo -n true` is allowed: no credentials, no privileged action).
    import os as _os

    for argv in seen:
        prog = _os.path.basename(argv[0]) if argv else ""
        assert prog not in ("su", "docker", "dockerd", "ctr", "runc")
        assert argv[0] != "/var/run/docker.sock"
        if prog == "sudo":
            # gate check (no creds, no priv action) or version string only
            assert argv[1:] in (["-n", "true"], ["--version"])
    for key in (
        "suid",
        "file_caps",
        "sensitive_writable",
        "verdict",
        "filecap_dac_bypass",
        "active_timers",
        "pkexec_version",
        "systemd_exec",
        "path_check",
        "polkit",
        "credential_gates",
    ):
        assert key in out
    # remaining vectors must be clean on this hardened host
    assert out["host_root_vector_found"] is False
    assert out["systemd_exec"]["writable_binaries"] == []
    assert out["systemd_exec"]["writable_units"] == []
    assert out["path_check"]["writable_path_dirs"] == []
    assert out["polkit"]["passwordless_vendor_rules"] == []
    assert out["credential_gates"]["credential_gate_holds"] is True
    assert out["uses_password"] is False
    assert out["cve_posture"]["chwoot"]["status"] == "patched"
    assert out["cve_posture"]["kernel_cve_hits"] == []


@needs_hardened_host
def test_credential_gates_prove_password_required():
    """sudo -n must fail and su trust must be off on this host."""
    gates = privesc_mod._credential_gates_check()
    assert gates["sudo_passwordless"] is False
    assert "password" in gates["sudo_detail"].lower()
    assert gates["su_wheel_trust"] is False
    assert gates["credential_gate_holds"] is True


def test_sudo_chwoot_status_parses_patch_levels():
    """Tuple comparison can't tell 1.9.17 from 1.9.17p2; this can."""
    assert (
        privesc_mod._sudo_chwoot_status("Sudo version 1.9.17p2")["status"] == "patched"
    )
    assert (
        privesc_mod._sudo_chwoot_status("Sudo version 1.9.17p1")["status"] == "patched"
    )
    assert (
        privesc_mod._sudo_chwoot_status("Sudo version 1.9.17")["status"] == "vulnerable"
    )
    assert (
        privesc_mod._sudo_chwoot_status("Sudo version 1.9.14")["status"] == "vulnerable"
    )
    assert privesc_mod._sudo_chwoot_status("garbage")["status"] == "unknown"


def test_kernel_copy_fail_range_flags_old_but_not_host():
    from services.version_detector import check_vulnerable_version

    assert check_vulnerable_version("linux", "6.18.21")[0]["cve"] == "CVE-2026-31431"
    assert check_vulnerable_version("linux", "7.2.8") == []
    assert check_vulnerable_version("linux", "6.19.12") == []


def test_zoneminder_second_order_sqli_range_matches_target():
    """1.36.35 (the .84 lab host) is in-window; the 1.36.38 fix is out."""
    from services.version_detector import check_vulnerable_version

    hits = check_vulnerable_version("zoneminder", "1.36.35")
    assert any(h["cve"] == "CVE-2026-27470" for h in hits)
    assert check_vulnerable_version("zoneminder", "1.36.38") == []


@needs_hardened_host
def test_filecap_probe_proves_no_dac_bypass():
    """Live probe: sys_admin file cap must not open root-only files."""
    bypassed, detail = privesc_mod._filecap_dac_probe()
    assert bypassed is False
    assert "Permission denied" in detail


@pytest.fixture()
def api_client(monkeypatch):
    """Real router, no daemon: the feature never touches MSF anyway."""
    from contextlib import asynccontextmanager

    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    import main as main_module

    @asynccontextmanager
    async def _noop(_app):
        yield

    main_module.app.router.lifespan_context = _noop
    import main as mm

    mm._rate_store = None

    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


@needs_hardened_host
def test_try_local_root_go_bro_shape(api_client):
    """The feature: one shot, all passwordless paths + audit, no password."""
    r = api_client.post("/api/tryLocalRoot_go_bro")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["feature"] == "tryLocalRoot_go_bro"
    assert body["uses_password"] is False
    assert body.get("verdict")
    for key in ("userns", "docker_group", "host_audit", "privilege"):
        assert key in body, key
    # userns try really ran here (no sudo, no docker involved)
    assert body["userns"]["success"] is True
    assert body["userns"]["uses_sudo"] is False
    assert body["userns"]["uses_docker"] is False
    # audit agrees with itself
    assert body["host_audit"]["host_root_vector_found"] is False
    assert body["host_root_achieved"] is False


def test_try_local_root_go_bro_disabled_tries_in_sandbox(api_client, monkeypatch):
    """Sandbox gates the tries but the endpoint still answers with the audit."""
    monkeypatch.setenv("H4K_SANDBOX", "1")
    r = api_client.post("/api/tryLocalRoot_go_bro")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["userns"]["success"] is False
    assert "sandbox" in body["userns"]["reason"]
    assert "host_audit" in body


class _Proc:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


def test_filecap_probe_flags_unexpected_no_denial(monkeypatch):
    monkeypatch.setattr(
        privesc_mod.shutil, "which", lambda _n: "/usr/bin/gsr-kms-server"
    )
    monkeypatch.setattr(
        privesc_mod.subprocess,
        "run",
        lambda *a, **k: _Proc(stdout="opened /etc/shadow\n"),
    )
    bypassed, detail = privesc_mod._filecap_dac_probe()
    assert bypassed is True
    assert "UNEXPECTED" in detail


def test_pkexec_version_reads_first_line(monkeypatch):
    monkeypatch.setattr(privesc_mod.shutil, "which", lambda _n: "/usr/bin/pkexec")
    monkeypatch.setattr(
        privesc_mod.subprocess,
        "run",
        lambda *a, **k: _Proc(stdout="pkexec version 0.120\nsecond line\n"),
    )
    assert privesc_mod._pkexec_version() == "pkexec version 0.120"


def test_active_timers_parses_and_deduplicates(monkeypatch):
    monkeypatch.setattr(privesc_mod.shutil, "which", lambda _n: "/usr/bin/systemctl")
    stdout = (
        "NEXT LEFT LAST PASSED UNIT ACTIVATES\n"
        "Mon 1 foo.timer bar.service\n"
        "Mon 1 foo.timer bar.service\n"
        "Mon 1 baz.timer x.service\n"
    )
    monkeypatch.setattr(
        privesc_mod.subprocess, "run", lambda *a, **k: _Proc(stdout=stdout)
    )
    assert privesc_mod._active_timers() == ["baz.timer", "foo.timer"]


def test_systemd_exec_audit_marks_writable_binary_and_unit(monkeypatch):
    monkeypatch.setattr(privesc_mod.shutil, "which", lambda _n: "/usr/bin/systemctl")

    def fake_run(argv, **kw):
        if "list-units" in argv:
            return _Proc(
                stdout=(
                    "svc.service loaded active running x\n"
                    "svc2.service loaded active running z\n"
                    "bad.service loaded active running y\n"
                )
            )
        if "show" in argv:
            name = argv[-2]
            if name == "bad.service":
                raise RuntimeError("unreadable")
            if name == "svc2.service":
                return _Proc(
                    stdout=(
                        "ExecStart={ path=/usr/bin/foo2 ; argv[]=/usr/bin/foo2 }\n"
                        "FragmentPath=/etc/systemd/system/svc2.service\n"
                    )
                )
            return _Proc(
                stdout=(
                    "ExecStart={ path=/usr/bin/foo ; argv[]=/usr/bin/foo }\n"
                    "FragmentPath=/etc/systemd/system/svc.service\n"
                )
            )
        return _Proc()

    def fake_access(path, _mode):
        if path == "/etc/systemd/system/svc2.service":
            raise OSError("cannot stat")
        return True

    monkeypatch.setattr(privesc_mod.subprocess, "run", fake_run)
    monkeypatch.setattr(privesc_mod.os.path, "exists", lambda _p: True)
    monkeypatch.setattr(privesc_mod.os, "access", fake_access)
    out = privesc_mod._systemd_exec_audit()
    assert out["checked"] == 2
    assert out["writable_binaries"] == ["/usr/bin/foo", "/usr/bin/foo2"]
    assert out["writable_units"] == ["svc.service:/etc/systemd/system/svc.service"]


def test_credential_gates_reads_pam_trust(monkeypatch):
    monkeypatch.setattr(privesc_mod.shutil, "which", lambda _n: "/usr/bin/sudo")
    monkeypatch.setattr(
        privesc_mod.subprocess,
        "run",
        lambda *a, **k: _Proc(stderr="a password is required", returncode=1),
    )
    monkeypatch.setattr(
        Path,
        "read_text",
        lambda self, **kw: "auth required pam_wheel.so trust use_uid\n",
    )
    out = privesc_mod._credential_gates_check()
    assert out["sudo_passwordless"] is False
    assert out["su_wheel_trust"] is True
    assert out["credential_gate_holds"] is False


def test_credential_gates_handles_probe_and_pam_errors(monkeypatch):
    monkeypatch.setattr(privesc_mod.shutil, "which", lambda _n: "/usr/bin/sudo")

    def boom(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(privesc_mod.subprocess, "run", boom)

    def unreadable(self, **kw):
        raise OSError("no pam")

    monkeypatch.setattr(Path, "read_text", unreadable)
    out = privesc_mod._credential_gates_check()
    assert out["sudo_passwordless"] is None
    assert "probe failed" in out["sudo_detail"]
    assert "su PAM unreadable" in out["sudo_detail"]


def test_polkit_inventory_reads_passwordless_rule(monkeypatch):
    rule = Path("/usr/share/polkit-1/rules.d/50-test.rules")
    monkeypatch.setattr(Path, "glob", lambda self, _pat: [rule])
    monkeypatch.setattr(Path, "read_text", lambda self, **kw: 'if (x) return "yes";\n')
    monkeypatch.setattr(privesc_mod.shutil, "which", lambda _n: "/usr/bin/pkaction")
    monkeypatch.setattr(
        privesc_mod.subprocess,
        "run",
        lambda *a, **k: _Proc(stdout="  implicit active: yes\n"),
    )
    out = privesc_mod._polkit_inventory()
    assert out["readable_vendor_rules"] == ["50-test.rules"]
    assert out["passwordless_vendor_rules"] == ["50-test.rules"]
    assert "implicit active" in out["manage_units"]


def test_polkit_inventory_handles_read_and_glob_errors(monkeypatch):
    rule = Path("/usr/share/polkit-1/rules.d/50-test.rules")
    monkeypatch.setattr(Path, "glob", lambda self, _pat: [rule])

    def unreadable(self, **kw):
        raise OSError("no read")

    monkeypatch.setattr(Path, "read_text", unreadable)
    monkeypatch.setattr(privesc_mod.shutil, "which", lambda _n: None)
    out = privesc_mod._polkit_inventory()
    assert out["readable_vendor_rules"] == ["50-test.rules"]
    assert out["passwordless_vendor_rules"] == []

    def unglob(self, _pat):
        raise OSError("no glob")

    monkeypatch.setattr(Path, "glob", unglob)
    out = privesc_mod._polkit_inventory()
    assert out["readable_vendor_rules"] == []


def test_polkit_inventory_handles_pkaction_error(monkeypatch):
    monkeypatch.setattr(Path, "glob", lambda self, _pat: [])
    monkeypatch.setattr(privesc_mod.shutil, "which", lambda _n: "/usr/bin/pkaction")

    def boom(*a, **k):
        raise RuntimeError("pkaction failed")

    monkeypatch.setattr(privesc_mod.subprocess, "run", boom)
    out = privesc_mod._polkit_inventory()
    assert out["manage_units"] == "unknown"


def test_host_audit_reports_every_vector(monkeypatch):
    monkeypatch.setattr(privesc_mod, "_filecap_dac_probe", lambda **k: (True, "bypass"))
    monkeypatch.setattr(privesc_mod, "_pkexec_version", lambda **k: "0.120")
    monkeypatch.setattr(privesc_mod, "_active_timers", lambda **k: ["foo.timer"])
    monkeypatch.setattr(privesc_mod, "_sudo_version", lambda **k: "Sudo version 1.9.17")
    monkeypatch.setattr(
        privesc_mod,
        "_systemd_exec_audit",
        lambda **k: {
            "checked": 1,
            "writable_binaries": ["/usr/bin/svc"],
            "writable_units": ["svc.service:/etc/systemd/system/svc.service"],
        },
    )
    monkeypatch.setattr(
        privesc_mod,
        "_path_hijack_check",
        lambda: {"path_dirs": ["/usr/bin"], "writable_path_dirs": ["/usr/bin"]},
    )
    monkeypatch.setattr(
        privesc_mod,
        "_polkit_inventory",
        lambda **k: {
            "readable_vendor_rules": ["50-test.rules"],
            "passwordless_vendor_rules": ["50-test.rules"],
            "manage_units": "implicit active",
            "etc_rules_readable": False,
            "etc_rules_blind_spot": True,
        },
    )
    monkeypatch.setattr(
        privesc_mod,
        "_credential_gates_check",
        lambda **k: {
            "sudo_passwordless": True,
            "sudo_detail": "sudo -n true SUCCEEDED",
            "su_wheel_trust": True,
            "credential_gate_holds": False,
        },
    )

    def fake_run(argv, **kw):
        if argv and argv[0] == "find":
            return _Proc(stdout="/usr/bin/vim\n/usr/bin/sudo\n")
        if argv and argv[0] == "getcap":
            return _Proc(
                stdout=(
                    "/usr/bin/foo cap_sys_admin=ep\n"
                    "/usr/bin/bar cap_dac_override+ep\n"
                )
            )
        return _Proc()

    def fake_access(path, _mode):
        if path == "/etc/shadow":
            raise OSError("cannot stat")
        return True

    monkeypatch.setattr(privesc_mod.subprocess, "run", fake_run)
    monkeypatch.setattr(privesc_mod.os, "access", fake_access)
    out = privesc_mod.host_privesc_audit()
    types = {v["type"] for v in out["vectors"]}
    assert {
        "writable-sensitive",
        "suid-shell",
        "filecap-dac-bypass",
        "writable-service-binary",
        "writable-service-unit",
        "path-hijack",
        "polkit-passwordless",
        "sudo-nopasswd",
        "su-wheel-trust",
        "cve-chwoot",
    } <= types
    assert out["host_root_vector_found"] is True
    assert out["verdict"].startswith("HOST-ROOT VECTOR PRESENT")
    assert out["shell_suid"] == ["vim"]
    assert out["file_caps"]["/usr/bin/foo"] == "cap_sys_admin=ep"


def test_host_audit_survives_scan_errors(monkeypatch):
    monkeypatch.setattr("platform.release", lambda: "7.2.8")
    monkeypatch.setattr(privesc_mod, "_filecap_dac_probe", lambda **k: (False, "no"))
    monkeypatch.setattr(privesc_mod, "_pkexec_version", lambda **k: "0.120")
    monkeypatch.setattr(privesc_mod, "_active_timers", lambda **k: [])
    monkeypatch.setattr(
        privesc_mod, "_sudo_version", lambda **k: "Sudo version 1.9.17p2"
    )
    monkeypatch.setattr(
        privesc_mod,
        "_systemd_exec_audit",
        lambda **k: {"checked": 0, "writable_binaries": [], "writable_units": []},
    )
    monkeypatch.setattr(
        privesc_mod,
        "_path_hijack_check",
        lambda: {"path_dirs": [], "writable_path_dirs": []},
    )
    monkeypatch.setattr(
        privesc_mod,
        "_polkit_inventory",
        lambda **k: {
            "readable_vendor_rules": [],
            "passwordless_vendor_rules": [],
            "manage_units": "unknown",
            "etc_rules_readable": False,
            "etc_rules_blind_spot": True,
        },
    )
    monkeypatch.setattr(
        privesc_mod,
        "_credential_gates_check",
        lambda **k: {
            "sudo_passwordless": False,
            "sudo_detail": "password required",
            "su_wheel_trust": False,
            "credential_gate_holds": True,
        },
    )

    def boom(*a, **k):
        raise RuntimeError("scan failed")

    monkeypatch.setattr(privesc_mod.subprocess, "run", boom)
    out = privesc_mod.host_privesc_audit()
    assert out["suid"] == []
    assert out["file_caps"] == {}
    assert out["host_root_vector_found"] is False


def test_userns_available_reports_failure(monkeypatch):
    monkeypatch.setattr(privesc_mod.shutil, "which", lambda _n: "/usr/bin/unshare")
    monkeypatch.setattr(
        privesc_mod.subprocess,
        "run",
        lambda *a, **k: _Proc(stderr="operation not permitted", returncode=1),
    )
    ok, detail = privesc_mod._userns_available()
    assert ok is False
    assert "rc=1" in detail


def test_in_container_handles_unreadable_cgroup(monkeypatch):
    monkeypatch.setattr(Path, "exists", lambda self: False)

    def unreadable(self, **kw):
        raise OSError("no cgroup")

    monkeypatch.setattr(Path, "read_text", unreadable)
    assert privesc_mod._in_container() is False


def test_docker_works_reports_success(monkeypatch):
    monkeypatch.setattr(privesc_mod.shutil, "which", lambda _n: "/usr/bin/docker")
    monkeypatch.setattr(
        privesc_mod.subprocess, "run", lambda *a, **k: _Proc(returncode=0)
    )
    ok, detail = privesc_mod._docker_works()
    assert ok is True
    assert "reachable" in detail


def test_docker_works_reports_daemon_error(monkeypatch):
    monkeypatch.setattr(privesc_mod.shutil, "which", lambda _n: "/usr/bin/docker")
    monkeypatch.setattr(
        privesc_mod.subprocess,
        "run",
        lambda *a, **k: _Proc(stderr="permission denied", returncode=1),
    )
    ok, detail = privesc_mod._docker_works()
    assert ok is False
    assert "rc=1" in detail
    assert "permission denied" in detail


def test_direct_root_read_handles_missing_and_other_errors(monkeypatch):
    class _Root:
        def __init__(self, exc):
            self.exc = exc

        def iterdir(self):
            raise self.exc

    monkeypatch.setattr(privesc_mod, "_HOST_ROOT", _Root(FileNotFoundError()))
    assert privesc_mod._direct_root_read() == (False, "/root not present")

    monkeypatch.setattr(privesc_mod, "_HOST_ROOT", _Root(RuntimeError("boom")))
    assert privesc_mod._direct_root_read() == (False, "boom")
