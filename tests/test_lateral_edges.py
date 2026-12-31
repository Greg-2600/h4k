"""Offline edge-case tests for services.lateral.

Every subprocess, socket and import is faked, so these tests never spawn a
tunnel, open a connection or touch the network.
"""

from __future__ import annotations

import builtins
import io
import socket
import subprocess
import sys
import types

import pytest
from services import lateral
from services.lateral import LateralMovement


# --------------------------------------------------------------------------
# _hex_to_ip: malformed / boundary /proc/net/route addresses
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("0100A8C0", "192.168.0.1"),  # little-endian 192.168.0.1
        ("00000000", "0.0.0.0"),  # default route
        ("FFFFFFFF", "255.255.255.255"),  # 32-bit max
        ("A8C0", "192.168.0.0"),  # short hex still packs as u32
        ("", "0.0.0.0"),  # empty
        ("   ", "0.0.0.0"),  # whitespace only
        ("bogus", "0.0.0.0"),  # non-hex
        ("1FFFFFFFF", "0.0.0.0"),  # overflows 32 bits
        ("-1", "0.0.0.0"),  # negative
        ("0x1234", "52.18.0.0"),  # int() accepts the 0x prefix at base 16
    ],
    ids=[
        "valid",
        "zero",
        "max-u32",
        "short-hex",
        "empty",
        "blank",
        "non-hex",
        "overflow",
        "negative",
        "prefixed",
    ],
)
def test_hex_to_ip_edge_values(raw, expected):
    assert LateralMovement._hex_to_ip(raw) == expected


# --------------------------------------------------------------------------
# _get_routes: empty and malformed /proc/net/route content
# --------------------------------------------------------------------------
def test_get_routes_header_only_returns_empty(monkeypatch):
    content = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
    monkeypatch.setattr(builtins, "open", lambda *a, **k: io.StringIO(content))
    assert LateralMovement()._get_routes() == []


def test_get_routes_skips_short_and_malformed_rows(monkeypatch):
    content = (
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
        "eth0\t00000000\t0100A8C0\t0003\t0\t0\t0\n"  # 7 parts: too short
        "eth0\tzzzz\t0100A8C0\t0003\t0\t0\t0\t00FFFFFF\n"  # bad dest hex
        "eth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\n"  # good row
    )
    monkeypatch.setattr(builtins, "open", lambda *a, **k: io.StringIO(content))
    routes = LateralMovement()._get_routes()
    assert len(routes) == 2  # short row dropped, malformed hex kept with fallback
    assert routes[0]["destination"] == "0.0.0.0"  # bad hex fell back
    assert routes[0]["gateway"] == "192.168.0.1"
    assert routes[0]["mask"] == "255.255.255.0"
    assert routes[1]["destination"] == "0.0.0.0"
    assert routes[1]["mask"] == "0.0.0.0"


def test_get_routes_swallows_oserror(monkeypatch):
    def broken_open(*a, **k):
        raise OSError("no procfs")

    monkeypatch.setattr(builtins, "open", broken_open)
    assert LateralMovement()._get_routes() == []


# --------------------------------------------------------------------------
# discover_network: defaults, empty routes, progress callbacks
# --------------------------------------------------------------------------
def test_discover_network_defaults_and_shape(monkeypatch):
    lm = LateralMovement()
    monkeypatch.setattr(lm, "_get_routes", lambda: [])
    monkeypatch.setattr(lm, "_get_local_ips", lambda: [])
    out = lm.discover_network()
    assert out["cidr"] == "192.168.1.0/24"
    assert out == {
        "cidr": "192.168.1.0/24",
        "hosts": [],
        "routes": [],
        "services": {},
        "local_ips": [],
        "note": out["note"],
    }


def test_discover_network_reports_progress(monkeypatch):
    calls = []
    lm = LateralMovement(progress=lambda msg, pct: calls.append((msg, pct)))
    monkeypatch.setattr(lm, "_get_routes", lambda: [{"interface": "eth0"}])
    monkeypatch.setattr(lm, "_get_local_ips", lambda: ["10.0.0.2"])
    out = lm.discover_network("10.9.0.0/24")
    assert out["cidr"] == "10.9.0.0/24"
    assert out["routes"] == [{"interface": "eth0"}]
    assert [pct for _, pct in calls] == [10, 50]
    assert "10.9.0.0/24" in calls[0][0]
    assert "1" in calls[1][0]  # "mapped 1 routes"


def test_constructor_accepts_msf_client_and_default_progress():
    msf = object()
    lm = LateralMovement(msf)
    assert lm.msf is msf
    lm.progress("anything", 5)  # default progress is a no-op and must not raise
    assert lm.tunnels == []


# --------------------------------------------------------------------------
# create_ssh_tunnel: argv construction and env handling
# --------------------------------------------------------------------------
class _FakeProc:
    def __init__(self, pid=4242):
        self.pid = pid


def test_ssh_tunnel_password_uses_sshpass_and_env(monkeypatch):
    seen = {}

    def fake_popen(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return _FakeProc(pid=77)

    monkeypatch.setenv("H4K_TEST_SENTINEL", "kept")
    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    lm = LateralMovement()
    out = lm.create_ssh_tunnel("10.0.0.1", "root", password="s3cret", local_port=9999)

    cmd = seen["cmd"]
    assert cmd[0] == "sshpass" and cmd[1] == "-e"
    assert seen["kwargs"]["env"]["SSHPASS"] == "s3cret"
    assert seen["kwargs"]["env"]["H4K_TEST_SENTINEL"] == "kept"
    # fixed-argv options and port/target placement
    assert "-D" in cmd and cmd[cmd.index("-D") + 1] == "9999"
    assert "-N" in cmd and "-f" in cmd
    assert cmd[-1] == "root@10.0.0.1"
    assert seen["kwargs"]["stdout"] == subprocess.PIPE
    assert seen["kwargs"]["stderr"] == subprocess.PIPE
    assert out == {"success": True, "local_port": 9999, "pid": 77}
    assert lm.tunnels == [
        {"type": "ssh_socks", "target": "10.0.0.1", "local_port": 9999, "pid": 77}
    ]


def test_ssh_tunnel_without_key_forces_password_auth(monkeypatch):
    seen = {}

    def fake_popen(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return _FakeProc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    LateralMovement().create_ssh_tunnel("10.0.0.1", "root")
    cmd = seen["cmd"]
    assert "-o" in cmd
    assert "PreferredAuthentications=password" in cmd
    assert "-i" not in cmd
    assert "SSHPASS" not in seen["kwargs"]["env"]


def test_ssh_tunnel_with_key_skips_password_auth(monkeypatch):
    seen = {}

    def fake_popen(cmd, **kwargs):
        seen["cmd"] = cmd
        return _FakeProc(pid=5)

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    out = LateralMovement().create_ssh_tunnel(
        "10.0.0.1", "root", key_path="/tmp/id_ed25519"
    )
    cmd = seen["cmd"]
    assert cmd[cmd.index("-i") + 1] == "/tmp/id_ed25519"
    assert "PreferredAuthentications=password" not in cmd
    assert cmd[0] == "ssh"
    assert out["success"] is True


# --------------------------------------------------------------------------
# create_chisel_tunnel: reverse/forward argv and ledger entries
# --------------------------------------------------------------------------
def test_chisel_reverse_argv_and_ledger(monkeypatch):
    seen = {}

    def fake_popen(cmd, **kwargs):
        seen["cmd"] = cmd
        return _FakeProc(pid=31)

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    lm = LateralMovement()
    out = lm.create_chisel_tunnel(
        "10.0.0.9", remote_port=9001, local_port=9002, reverse=True
    )
    assert seen["cmd"] == [
        "chisel",
        "client",
        "10.0.0.9",
        "R:9002:127.0.0.1:9001",
    ]
    assert out == {"success": True, "local_port": 9002, "pid": 31}
    assert lm.tunnels == [
        {
            "type": "chisel",
            "target": "10.0.0.9",
            "local_port": 9002,
            "remote_port": 9001,
            "pid": 31,
        }
    ]


def test_chisel_forward_argv_ignores_remote_port(monkeypatch):
    seen = {}

    def fake_popen(cmd, **kwargs):
        seen["cmd"] = cmd
        return _FakeProc(pid=32)

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    lm = LateralMovement()
    out = lm.create_chisel_tunnel("10.0.0.9", local_port=8081, reverse=False)
    assert seen["cmd"] == ["chisel", "server", "-p", "8081", "--reverse"]
    assert out["success"] is True
    assert lm.tunnels[0]["remote_port"] == 8080  # default recorded


# --------------------------------------------------------------------------
# relay_smb: constructor and close failures
# --------------------------------------------------------------------------
def _install_fake_impacket(monkeypatch, conn_cls):
    module = types.ModuleType("impacket.smbconnection")
    module.SMBConnection = conn_cls
    monkeypatch.setitem(sys.modules, "impacket", types.ModuleType("impacket"))
    monkeypatch.setitem(sys.modules, "impacket.smbconnection", module)


def test_relay_smb_constructor_error_is_reported(monkeypatch):
    class BadConn:
        def __init__(self, *a, **k):
            raise ConnectionRefusedError("refused")

    _install_fake_impacket(monkeypatch, BadConn)
    out = LateralMovement().relay_smb("10.0.0.1", "u", "p")
    assert out["success"] is False
    assert "refused" in out["reason"]


def test_relay_smb_close_error_is_reported(monkeypatch):
    class BadConn:
        def __init__(self, *a, **k):
            pass

        def login(self, *a, **k):
            pass

        def close(self):
            raise RuntimeError("close failed")

    _install_fake_impacket(monkeypatch, BadConn)
    out = LateralMovement().relay_smb("10.0.0.1", "u", "p")
    assert out["success"] is False
    assert "close failed" in out["reason"]


# --------------------------------------------------------------------------
# scan_through_tunnel: defaults, empty targets, partial results
# --------------------------------------------------------------------------
def test_scan_through_tunnel_empty_targets(monkeypatch):
    calls = []
    lm = LateralMovement()
    monkeypatch.setattr(lm, "_tcp_open", lambda p, t, port: calls.append((p, t, port)))
    out = lm.scan_through_tunnel("", [])
    assert out == {"scanned": 0, "results": {}}
    assert calls == []


def test_scan_through_tunnel_default_ports(monkeypatch):
    seen_ports = []
    lm = LateralMovement()

    def fake_open(proxy, target, port):
        seen_ports.append(port)
        return False

    monkeypatch.setattr(lm, "_tcp_open", fake_open)
    out = lm.scan_through_tunnel("", ["10.0.0.1"])
    assert seen_ports == [22, 80, 443, 445, 3389, 8080, 8443]
    assert out == {"scanned": 1, "results": {}}


def test_scan_through_tunnel_empty_port_list_falls_back_to_default(monkeypatch):
    seen_ports = []
    lm = LateralMovement()
    monkeypatch.setattr(
        lm, "_tcp_open", lambda p, t, port: seen_ports.append(port) or False
    )
    lm.scan_through_tunnel("", ["10.0.0.1"], ports=[])
    assert seen_ports == [22, 80, 443, 445, 3389, 8080, 8443]


def test_scan_through_tunnel_omits_closed_targets_but_counts_all(monkeypatch):
    lm = LateralMovement()
    open_map = {("10.0.0.1", 445)}
    monkeypatch.setattr(lm, "_tcp_open", lambda p, t, port: (t, port) in open_map)
    out = lm.scan_through_tunnel(
        "", ["10.0.0.1", "10.0.0.2", "10.0.0.3"], ports=[445, 3389]
    )
    assert out["scanned"] == 3
    assert out["results"] == {"10.0.0.1": [445]}


# --------------------------------------------------------------------------
# _tcp_open: malformed proxy, import failure, non-zero connect, settimeout fail
# --------------------------------------------------------------------------
def test_tcp_open_malformed_socks_proxy_port(monkeypatch):
    # int() on the bad port suffix must be swallowed -> False, socket still closed.
    calls = {}

    class FakeSock:
        def set_proxy(self, *a):
            calls["proxy"] = a

        def close(self):
            calls["closed"] = True

    fake_socks = types.ModuleType("socks")
    fake_socks.SOCKS5 = 3
    fake_socks.socksocket = FakeSock
    monkeypatch.setitem(sys.modules, "socks", fake_socks)
    assert LateralMovement._tcp_open("socks5://host:notaport", "10.0.0.1", 80) is False
    assert "proxy" not in calls  # set_proxy never reached
    assert calls["closed"] is True  # finally clause still closes


def test_tcp_open_socks_module_without_socksocket(monkeypatch):
    fake_socks = types.ModuleType("socks")  # missing socksocket attribute
    monkeypatch.setitem(sys.modules, "socks", fake_socks)
    assert LateralMovement._tcp_open("socks5://127.0.0.1:9050", "10.0.0.1", 80) is False


def test_tcp_open_connect_ex_nonzero_is_closed(monkeypatch):
    calls = {}

    class FakeSock:
        def settimeout(self, timeout):
            calls["timeout"] = timeout

        def connect_ex(self, addr):
            calls["addr"] = addr
            return 111  # connection refused

        def close(self):
            calls["closed"] = True

    monkeypatch.setattr(socket, "socket", lambda *a, **k: FakeSock())
    assert LateralMovement._tcp_open("", "10.0.0.1", 22) is False
    assert calls["timeout"] == 3
    assert calls["closed"] is True


def test_tcp_open_settimeout_failure_still_closes(monkeypatch):
    calls = {}

    class FakeSock:
        def settimeout(self, timeout):
            raise OSError("bad timeout")

        def close(self):
            calls["closed"] = True

    monkeypatch.setattr(socket, "socket", lambda *a, **k: FakeSock())
    assert LateralMovement._tcp_open("", "10.0.0.1", 22) is False
    assert calls["closed"] is True


# --------------------------------------------------------------------------
# _get_local_ips: getsockname failure path
# --------------------------------------------------------------------------
def test_get_local_ips_swallows_getsockname_error(monkeypatch):
    calls = {}

    class FakeSock:
        def connect(self, addr):
            pass

        def getsockname(self):
            raise OSError("no source address")

        def close(self):
            calls["closed"] = True

    monkeypatch.setattr(socket, "socket", lambda *a, **k: FakeSock())
    assert LateralMovement._get_local_ips() == []
    assert calls["closed"] is True  # finally clause always closes


# --------------------------------------------------------------------------
# close_all_tunnels: empty ledger is a no-op
# --------------------------------------------------------------------------
def test_close_all_tunnels_empty_ledger(monkeypatch):
    monkeypatch.setattr(
        lateral.os, "kill", lambda pid, sig: pytest.fail("no pid should be killed")
    )
    lm = LateralMovement()
    lm.close_all_tunnels()
    assert lm.tunnels == []
