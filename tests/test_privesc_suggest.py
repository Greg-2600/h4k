"""Backlog #27: privesc suggester (read-only lin/winPEAS-style checklist)."""

from __future__ import annotations

import io
from typing import Any

from services import privesc_suggest as ps
from services.privesc_suggest import sandbox_suggest, suggest


def test_suggest_shape() -> None:
    out = suggest()
    assert out["count"] == 10
    ids = [c["id"] for c in out["checks"]]
    assert ids == [
        "kernel",
        "suid",
        "caps",
        "sudo",
        "path",
        "cron",
        "nfs",
        "groups",
        "shadow",
        "modules",
    ]
    for c in out["checks"]:
        assert c["status"] in ("pass", "fail", "info")
        assert c["title"] and "detail" in c and "fix" in c


def test_suggest_needs_no_password_or_writes(tmp_path: Any, monkeypatch: Any) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PATH", "/nonexistent-xyz")
    out = suggest()
    assert out["count"] == 10  # every check degrades, none raise


def test_sandbox_suggest() -> None:
    out = sandbox_suggest()
    assert out["count"] == 4 and out["fails"] == 2 and out["sandbox"] is True


def test_suggest_router_sandbox(tmp_path: Any, monkeypatch: Any) -> None:
    from contextlib import asynccontextmanager

    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1")
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    c = TestClient(main_module.app)
    r = c.post("/api/privesc/suggest", json={})
    assert r.status_code == 200, r.text
    assert r.json()["count"] == 4


def test_check_kernel_handles_failure_and_empty_output(monkeypatch: Any) -> None:
    monkeypatch.setattr(ps, "_run", lambda *a, **k: (1, "", "boom"))
    out = ps.check_kernel()
    assert out["status"] == "fail"
    assert out["detail"] == "uname unavailable"

    # A successful exit with no version text must degrade, not index a blank list.
    monkeypatch.setattr(ps, "_run", lambda *a, **k: (0, "  \n", ""))
    out = ps.check_kernel()
    assert out["status"] == "fail"
    assert out["detail"] == "uname unavailable"


def test_check_suid_parses_output_and_flags_gtfobins(monkeypatch: Any) -> None:
    monkeypatch.setattr(
        ps,
        "_run",
        lambda *a, **k: (0, "/usr/bin/find\n/usr/bin/passwd\n/opt/tool\n", ""),
    )
    out = ps.check_suid()
    assert out["status"] == "fail"
    assert "find" in out["detail"]
    assert out["fix"]

    monkeypatch.setattr(ps, "_run", lambda *a, **k: (1, "/usr/bin/passwd\n", ""))
    out = ps.check_suid()
    assert out["status"] == "pass"
    assert out["fix"] == ""

    monkeypatch.setattr(ps, "_run", lambda *a, **k: (2, "", "find: permission denied"))
    out = ps.check_suid()
    assert out["status"] == "fail"
    assert "permission denied" in out["detail"]


def test_check_capabilities_parses_output_and_flags_dac(monkeypatch: Any) -> None:
    monkeypatch.setattr(
        ps,
        "_run",
        lambda *a, **k: (
            0,
            "/usr/bin/ping cap_net_raw=ep\n"
            "/usr/bin/python3 cap_dac_read_search=ep\n",
            "",
        ),
    )
    out = ps.check_capabilities()
    assert out["status"] == "fail"
    assert "cap_dac" in out["detail"]
    assert out["fix"]

    monkeypatch.setattr(
        ps, "_run", lambda *a, **k: (0, "/usr/bin/ping cap_net_raw=ep\n", "")
    )
    out = ps.check_capabilities()
    assert out["status"] == "pass"
    assert out["fix"] == ""

    monkeypatch.setattr(ps, "_run", lambda *a, **k: (2, "", "getcap: not found"))
    out = ps.check_capabilities()
    assert out["status"] == "fail"
    assert "getcap" in out["detail"]


def test_check_nfs_flags_no_root_squash(monkeypatch: Any) -> None:
    content = (
        "# lab exports\n/srv/share *(rw,no_root_squash)\n/data *(ro,root_squash)\n"
    )
    monkeypatch.setattr(ps, "open", lambda *a, **k: io.StringIO(content), raising=False)
    out = ps.check_nfs()
    assert out["status"] == "fail"
    assert "/srv/share" in out["detail"]
    assert out["fix"]

    monkeypatch.setattr(
        ps,
        "open",
        lambda *a, **k: io.StringIO("/data *(ro,root_squash)\n"),
        raising=False,
    )
    out = ps.check_nfs()
    assert out["status"] == "pass"
    assert out["detail"] == "no no_root_squash exports"


def test_check_sudo_present_and_absent(monkeypatch: Any) -> None:
    monkeypatch.setattr(ps, "_run", lambda *a, **k: (0, "Sudo version 1.9.5p2\n", ""))
    out = ps.check_sudo()
    assert out["status"] == "info"
    assert "1.9.5p2" in out["detail"]

    monkeypatch.setattr(ps, "_run", lambda *a, **k: (1, "", ""))
    out = ps.check_sudo()
    assert out["detail"] == "sudo not present"


def test_check_groups_flags_pivot_group(monkeypatch: Any) -> None:
    monkeypatch.setattr(ps, "_run", lambda *a, **k: (0, "lab docker\n", ""))
    out = ps.check_groups()
    assert out["status"] == "fail"
    assert "docker" in out["detail"]

    monkeypatch.setattr(ps, "_run", lambda *a, **k: (0, "lab users\n", ""))
    out = ps.check_groups()
    assert out["status"] == "pass"


def test_check_modules_parses_and_degrades(monkeypatch: Any) -> None:
    output = "Module Size Used by\nfoo 1 0\nbar 2 1\n"
    monkeypatch.setattr(ps, "_run", lambda *a, **k: (0, output, ""))
    out = ps.check_modules()
    assert out["detail"] == "2 modules loaded"

    monkeypatch.setattr(ps, "_run", lambda *a, **k: (1, "", ""))
    out = ps.check_modules()
    assert out["status"] == "info"


def test_check_path_and_shadow(monkeypatch: Any, tmp_path: Any) -> None:
    writable = tmp_path / "bin"
    writable.mkdir()
    monkeypatch.setenv("PATH", str(writable))
    out = ps.check_path_writable()
    assert out["status"] == "fail"
    assert str(writable) in out["detail"]

    monkeypatch.setattr(ps.os, "access", lambda path, mode: path == "/etc/shadow")
    out = ps.check_shadow()
    assert out["status"] == "fail"

    monkeypatch.setattr(ps.os, "access", lambda path, mode: False)
    out = ps.check_shadow()
    assert out["status"] == "pass"
