"""Offline unit coverage for container-escape exploit branches.

Every transport is faked: ctypes, the docker SDK and the cgroup/proc filesystem
are replaced with in-memory stand-ins, so nothing here touches a real socket,
container runtime or host path.
"""

import importlib.util
import sys
import types

import pytest
from services import container_escape as ce_mod


class _FakeLibc:
    def __init__(self, rc: int) -> None:
        self.rc = rc
        self.calls: list[tuple[object, ...]] = []

    def ptrace(self, *args: object) -> int:
        self.calls.append(args)
        return self.rc


def test_exploit_ptrace_success_with_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    libc = _FakeLibc(0)
    monkeypatch.setattr(ce_mod.ctypes, "CDLL", lambda *a, **k: libc)

    ce = ce_mod.ContainerEscape()
    ce.caps = ["CAP_SYS_PTRACE"]

    assert ce.exploit_ptrace(4242) == {
        "success": True,
        "method": "PTRACE_ATTACH",
        "pid": 4242,
    }
    assert libc.calls == [(16, 4242, 0, 0)]


def test_exploit_ptrace_reports_errno_on_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ce_mod.ctypes, "CDLL", lambda *a, **k: _FakeLibc(-1))
    monkeypatch.setattr(ce_mod.ctypes, "get_errno", lambda: 1)

    ce = ce_mod.ContainerEscape()
    ce.caps = ["CAP_SYS_PTRACE"]

    out = ce.exploit_ptrace(1)
    assert out == {"success": False, "reason": "ptrace failed: 1"}


class _FakePath:
    def __init__(self, value: str, exists: bool, writes: dict[str, str]) -> None:
        self.value = str(value)
        self._exists = exists
        self._writes = writes

    def __str__(self) -> str:
        return self.value

    def __truediv__(self, child: str) -> "_FakePath":
        return _FakePath(
            f"{self.value}/{child}", child == "release_agent", self._writes
        )

    def exists(self) -> bool:
        return self._exists

    def write_text(self, text: str, encoding: str | None = None) -> int:
        self._writes[self.value] = text
        return len(text)


def _fake_docker_module() -> types.SimpleNamespace:
    class _Containers:
        def __init__(self) -> None:
            self.runs: list[tuple[tuple[object, ...], dict[str, object]]] = []

        def run(self, *args: object, **kwargs: object) -> None:
            self.runs.append((args, kwargs))

    class _Client:
        def __init__(self, base_url: str) -> None:
            self.base_url = base_url
            self.containers = _Containers()

    return types.SimpleNamespace(DockerClient=_Client)


def test_exploit_docker_socket_success(monkeypatch: pytest.MonkeyPatch) -> None:
    writes: dict[str, str] = {}
    monkeypatch.setattr(ce_mod, "Path", lambda value: _FakePath(value, True, writes))
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: object())
    fake_docker = _fake_docker_module()
    monkeypatch.setitem(sys.modules, "docker", fake_docker)

    out = ce_mod.ContainerEscape().exploit_docker_socket()

    assert out == {
        "success": True,
        "method": "docker_socket",
        "socket": "/var/run/docker.sock",
    }
    assert fake_docker.DockerClient  # sanity: the fake SDK was importable


def test_exploit_docker_socket_skips_absent_sockets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    writes: dict[str, str] = {}
    monkeypatch.setattr(ce_mod, "Path", lambda value: _FakePath(value, False, writes))
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: object())

    out = ce_mod.ContainerEscape().exploit_docker_socket()
    assert out == {"success": False, "reason": "no accessible docker socket"}


def test_cgroup_release_agent_success(monkeypatch: pytest.MonkeyPatch) -> None:
    writes: dict[str, str] = {}
    chmods: list[tuple[str, int]] = []
    monkeypatch.setattr(ce_mod, "Path", lambda value: _FakePath(value, True, writes))
    monkeypatch.setattr(ce_mod.os, "access", lambda path, mode: True)
    monkeypatch.setattr(
        ce_mod.os, "chmod", lambda path, mode: chmods.append((str(path), mode))
    )

    out = ce_mod.ContainerEscape().exploit_cgroup_release_agent()

    assert out == {"success": True, "method": "cgroup_release_agent"}
    assert writes["/tmp/escape.sh"].startswith("#!/bin/sh")
    assert writes["/sys/fs/cgroup/release_agent"] == "/tmp/escape.sh"
    assert writes["/sys/fs/cgroup/notify_on_release"] == "1"
    assert chmods == [("/tmp/escape.sh", 0o755)]
