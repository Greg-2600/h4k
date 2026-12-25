"""#293: malformed numeric and target fields answer 400, never 500.

Every case below POSTs a bad value where the route used to do a bare
int()/float() cast (ValueError/TypeError escaping to the global 500 handler).
The routers now answer with a clear 400 and enforce the bounds the route
already implied (service clamps, port range, "a few packets" sanity caps).
Valid requests keep working unchanged. Offline only: service boundaries are
faked, nothing touches a network, daemon or capture tool.
"""

from contextlib import asynccontextmanager
from typing import Any

import pytest
from fastapi.testclient import TestClient

# Values that used to escape a bare int()/float() cast as ValueError (str),
# TypeError (list/dict) or silently coerce into something wrong (bool).
_JUNK: list[Any] = ["abc", [], {}, True]


@pytest.fixture()
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    import app_state
    import main as main_module
    from routers import scan as scan_router

    class _CveStub:
        cves: tuple = ()
        path = "stub.json"

        def refresh(self) -> bool:
            return False

    app_state.msf_client = None
    app_state.cve_db = _CveStub()  # type: ignore[assignment]
    app_state.active_engagement_id = None
    monkeypatch.setattr(scan_router, "_NEIGHBOR_DB", tmp_path / "neighbors.db")
    # No engagement scope: every host is in scope, AD routes need no stubbing.
    monkeypatch.setattr(scan_router, "_active_scope", lambda: (None, None))
    monkeypatch.setattr(scan_router, "_demand_scope", lambda ip: None)

    @asynccontextmanager
    async def _noop(_app):
        yield

    main_module.app.router.lifespan_context = _noop
    main_module._rate_store = None
    yield TestClient(main_module.app)


def _assert_400(response, fragment: str) -> None:
    assert response.status_code == 400, response.text
    assert fragment in response.json()["detail"]


def _post_raw(client, url: str, body: bytes):
    """POST a raw JSON body (lets us send NaN/Infinity, which json= refuses)."""
    return client.post(url, content=body, headers={"Content-Type": "application/json"})


# ---------------------------------------------------------------------------
# net router
# ---------------------------------------------------------------------------
def test_net_sniff_rejects_malformed_and_out_of_range_numbers(client):
    for bad in _JUNK:
        _assert_400(
            client.post("/api/net/sniff", json={"interface": "eth0", "count": bad}),
            "count",
        )
        _assert_400(
            client.post("/api/net/sniff", json={"interface": "eth0", "timeout": bad}),
            "timeout",
        )
    for bad in (0, -5, 10_001):
        _assert_400(
            client.post("/api/net/sniff", json={"interface": "eth0", "count": bad}),
            "count",
        )
    for bad in (0, -1, 3_601):
        _assert_400(
            client.post("/api/net/sniff", json={"interface": "eth0", "timeout": bad}),
            "timeout",
        )


def test_net_sniff_rejects_non_string_interface(client):
    _assert_400(
        client.post("/api/net/sniff", json={"interface": 5, "count": 3}), "interface"
    )
    _assert_400(client.post("/api/net/arp", json={"interface": ["eth0"]}), "interface")


def test_net_sniff_still_accepts_valid_requests(client, monkeypatch):
    seen: dict[str, Any] = {}

    def _fake(interface, count=20, timeout=15):
        seen.update(interface=interface, count=count, timeout=timeout)
        return {"packets": count}

    monkeypatch.setattr("services.sniffer.sniff_packets", _fake)
    r = client.post(
        "/api/net/sniff", json={"interface": "eth0", "count": 5, "timeout": 30}
    )
    assert r.status_code == 200
    assert r.json() == {"packets": 5}
    assert seen == {"interface": "eth0", "count": 5, "timeout": 30}


def test_net_mitm_rejects_malformed_target_and_seconds(client):
    _assert_400(
        client.post("/api/net/mitm", json={"interface": "eth0", "target": 5}),
        "target",
    )
    for bad in _JUNK:
        _assert_400(
            client.post(
                "/api/net/mitm",
                json={"interface": "eth0", "target": "10.0.0.6", "seconds": bad},
            ),
            "seconds",
        )
    for bad in (0, -1, 601):
        _assert_400(
            client.post(
                "/api/net/mitm",
                json={"interface": "eth0", "target": "10.0.0.6", "seconds": bad},
            ),
            "seconds",
        )
    # the pre-existing "target required" behaviour is unchanged
    r = client.post("/api/net/mitm", json={"interface": "eth0"})
    assert r.status_code == 400
    assert r.json() == {"detail": "target IP required"}


def test_net_wifi_capture_rejects_malformed_seconds(client):
    for bad in _JUNK:
        _assert_400(
            client.post(
                "/api/net/wifi/capture", json={"interface": "wlan0mon", "seconds": bad}
            ),
            "seconds",
        )
    for bad in (0, -1, 601):
        _assert_400(
            client.post(
                "/api/net/wifi/capture", json={"interface": "wlan0mon", "seconds": bad}
            ),
            "seconds",
        )
    _assert_400(
        client.post("/api/net/wifi/capture", json={"interface": 7}), "interface"
    )


def test_net_tls_proxy_rejects_malformed_ports(client):
    for bad in _JUNK:
        _assert_400(
            client.post("/api/net/tls/proxy", json={"listen_port": bad}), "listen_port"
        )
        _assert_400(
            client.post("/api/net/tls/proxy", json={"backend_port": bad}),
            "backend_port",
        )
    for bad in (0, -1, 65_536):
        _assert_400(
            client.post("/api/net/tls/proxy", json={"listen_port": bad}), "listen_port"
        )
        _assert_400(
            client.post("/api/net/tls/proxy", json={"backend_port": bad}),
            "backend_port",
        )


def test_net_sniff_deep_rejects_malformed_duration(client):
    for bad in _JUNK:
        _assert_400(
            client.post(
                "/api/net/sniff/deep", json={"interface": "lo", "duration": bad}
            ),
            "duration",
        )
    for bad in (0, -1, 3_601):
        _assert_400(
            client.post(
                "/api/net/sniff/deep", json={"interface": "lo", "duration": bad}
            ),
            "duration",
        )


# ---------------------------------------------------------------------------
# ad router
# ---------------------------------------------------------------------------
_AD_BASE = {"domain": "lab.local", "dc_ip": "192.0.2.10"}


def test_ad_target_timeout_rejects_malformed_and_out_of_range(client):
    for bad in _JUNK:
        _assert_400(
            client.post("/api/ad/policy", json={**_AD_BASE, "timeout": bad}), "timeout"
        )
    for bad in (0, -1, 3_601):
        _assert_400(
            client.post("/api/ad/policy", json={**_AD_BASE, "timeout": bad}), "timeout"
        )
    for literal in (b"NaN", b"Infinity", b"-Infinity"):
        _assert_400(
            _post_raw(
                client,
                "/api/ad/policy",
                b'{"domain": "lab.local", "dc_ip": "192.0.2.10", "timeout": '
                + literal
                + b"}",
            ),
            "finite",
        )


def test_ad_users_limit_rejects_malformed_and_out_of_range(client):
    for bad in _JUNK:
        _assert_400(
            client.post("/api/ad/users", json={**_AD_BASE, "limit": bad}), "limit"
        )
    for bad in (0, -1, 501):
        _assert_400(
            client.post("/api/ad/users", json={**_AD_BASE, "limit": bad}), "limit"
        )


def test_ad_users_still_accepts_in_range_limits(client, monkeypatch):
    seen: dict[str, Any] = {}

    class _Attacks:
        def users(self, target, *, limit=500):
            seen["limit"] = limit
            return {"users": []}

    monkeypatch.setattr("routers.ad.ADCredentialAttacks", _Attacks)
    for limit in (1, 7, 500):  # bounds are inclusive
        r = client.post("/api/ad/users", json={**_AD_BASE, "limit": limit})
        assert r.status_code == 200
        assert seen["limit"] == limit


def test_ad_spray_delay_rejects_malformed_and_out_of_range(client):
    for bad in _JUNK:
        _assert_400(
            client.post(
                "/api/ad/spray",
                json={
                    **_AD_BASE,
                    "users": ["alice"],
                    "passwords": ["x"],
                    "delay": bad,
                },
            ),
            "delay",
        )
    for bad in (-0.5, 60.5):
        _assert_400(
            client.post(
                "/api/ad/spray",
                json={
                    **_AD_BASE,
                    "users": ["alice"],
                    "passwords": ["x"],
                    "delay": bad,
                },
            ),
            "delay",
        )


def test_ad_spray_still_accepts_in_range_delays(client, monkeypatch):
    seen: dict[str, Any] = {}

    def _fake(target, users, passwords, **kwargs):
        seen.update(kwargs)
        return {"ok": True}

    monkeypatch.setattr("routers.ad.spray", _fake)
    for delay in (0.0, 0.25, 60.0):  # bounds are inclusive, 0.0 == MIN_DELAY
        r = client.post(
            "/api/ad/spray",
            json={
                **_AD_BASE,
                "users": ["alice"],
                "passwords": ["x"],
                "delay": delay,
            },
        )
        assert r.status_code == 200
        assert seen["delay"] == delay


def test_ad_audit_max_samples_rejects_malformed_and_out_of_range(client):
    for bad in _JUNK:
        _assert_400(
            client.post("/api/ad/audit", json={**_AD_BASE, "max_samples": bad}),
            "max_samples",
        )
    for bad in (-1, 101):
        _assert_400(
            client.post("/api/ad/audit", json={**_AD_BASE, "max_samples": bad}),
            "max_samples",
        )


def test_ad_audit_still_accepts_in_range_samples(client, monkeypatch):
    seen: dict[str, Any] = {}

    class _Audit:
        def audit(self, target, **kwargs):
            seen.clear()
            seen.update(kwargs)
            return {"ok": True}

    monkeypatch.setattr("routers.ad.ADDomainAudit", _Audit)
    for samples in (0, 10, 100):  # 0 is valid: "no samples"
        r = client.post("/api/ad/audit", json={**_AD_BASE, "max_samples": samples})
        assert r.status_code == 200
        assert seen["max_samples"] == samples


# ---------------------------------------------------------------------------
# lab router (traffic kit)
# ---------------------------------------------------------------------------
def test_lab_traffic_run_rejects_malformed_ipv6_target(client):
    r = client.post("/api/lab/traffic/run", json={"profile": "dns", "target": "[::1"})
    assert r.status_code == 400
    assert "malformed IPv6" in r.json()["detail"]


def test_lab_traffic_run_rejects_malformed_numbers(client):
    base = {"profile": "dns", "target": "127.0.0.1"}
    for bad in _JUNK:
        _assert_400(
            client.post("/api/lab/traffic/run", json={**base, "count": bad}), "count"
        )
        _assert_400(
            client.post("/api/lab/traffic/run", json={**base, "duration_s": bad}),
            "duration_s",
        )
        _assert_400(
            client.post("/api/lab/traffic/run", json={**base, "rate_per_s": bad}),
            "rate_per_s",
        )
    for literal in (b"NaN", b"Infinity"):
        _assert_400(
            _post_raw(
                client,
                "/api/lab/traffic/run",
                b'{"profile": "dns", "target": "127.0.0.1", "duration_s": '
                + literal
                + b"}",
            ),
            "duration_s",
        )
    for bad in (0, -1, 5_001):
        _assert_400(
            client.post("/api/lab/traffic/run", json={**base, "count": bad}), "count"
        )
    for bad in (-0.5, 600.5):
        _assert_400(
            client.post("/api/lab/traffic/run", json={**base, "duration_s": bad}),
            "duration_s",
        )
    for bad in (0, -0.1, 100.5):
        _assert_400(
            client.post("/api/lab/traffic/run", json={**base, "rate_per_s": bad}),
            "rate_per_s",
        )
    # seed is optional but numeric when present: junk used to reach
    # random.Random() and escape as a TypeError 500 (wait branch) or a
    # crashed background job
    for bad in _JUNK:
        _assert_400(
            client.post("/api/lab/traffic/run", json={**base, "seed": bad}), "seed"
        )


def test_lab_traffic_run_rejects_malformed_ports(client):
    base = {"profile": "dns", "target": "127.0.0.1"}
    # a bare string/int/dict is not a list; each element must be an integer
    for bad in ("53", 53, {"a": 1}):
        _assert_400(
            client.post("/api/lab/traffic/run", json={**base, "ports": bad}), "ports"
        )
    # 53.5 truncates to a valid port under the old int() semantics, so it is
    # deliberately not listed as malformed
    for bad in ([0], [-1], [70_000], ["x"], [[1]], [None], [True]):
        _assert_400(
            client.post("/api/lab/traffic/run", json={**base, "ports": bad}), "ports"
        )


def test_lab_traffic_run_still_accepts_valid_requests(client, monkeypatch):
    seen: dict[str, Any] = {}

    def _fake_run(self, profile, target, **kwargs):
        seen.update(profile=profile, target=target, **kwargs)
        return {"summary": {"events": kwargs["count"]}}

    monkeypatch.setattr(
        "services.lab_traffic.TrafficRunner.run",
        _fake_run,
    )
    r = client.post(
        "/api/lab/traffic/run",
        json={
            "profile": "dns",
            "target": "127.0.0.1:53",
            "count": 3,
            "duration_s": 0.5,
            "rate_per_s": 10.0,
            "ports": [53, 853],
            "seed": 42,
            "wait": True,
        },
    )
    assert r.status_code == 200
    assert r.json() == {"summary": {"events": 3}}
    assert seen["count"] == 3
    assert seen["duration_s"] == 0.5
    assert seen["rate_per_s"] == 10.0
    assert seen["ports"] == [53, 853]
    assert seen["seed"] == 42


# ---------------------------------------------------------------------------
# automation router (nightly validate)
# ---------------------------------------------------------------------------
def test_automation_validate_count_rejects_malformed_and_out_of_range(client):
    for bad in _JUNK:
        _assert_400(
            client.post(
                "/api/automation/validate", json={"cron": "0 3 * * *", "count": bad}
            ),
            "count",
        )
    for bad in (0, -1, 21):
        _assert_400(
            client.post(
                "/api/automation/validate", json={"cron": "0 3 * * *", "count": bad}
            ),
            "count",
        )


def test_automation_validate_still_accepts_valid_counts(client):
    for count in (1, 5, 20):  # bounds are inclusive, matching nightly.upcoming()
        r = client.post(
            "/api/automation/validate", json={"cron": "0 3 * * *", "count": count}
        )
        assert r.status_code == 200
        assert len(r.json()["next_runs"]) == count
    r = client.post("/api/automation/validate", json={"cron": "0 3 * * *"})
    assert r.status_code == 200
    assert len(r.json()["next_runs"]) == 5


# ---------------------------------------------------------------------------
# the shared helpers themselves
# ---------------------------------------------------------------------------
def test_request_field_helpers_directly():
    from fastapi import HTTPException
    from routers.request_fields import (
        coerce_float,
        coerce_int,
        float_field,
        int_field,
        int_list_field,
        str_field,
    )

    assert coerce_int("42", "count") == 42
    assert coerce_int(7.9, "count") == 7  # truncation keeps the old int() semantics
    assert coerce_float("1.5", "delay") == 1.5
    for bad in ("abc", [], {}, True, None):
        with pytest.raises(HTTPException) as exc:
            coerce_int(bad, "count")
        assert exc.value.status_code == 400
        assert "count" in exc.value.detail
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(HTTPException) as exc:
            coerce_float(bad, "delay")
        assert exc.value.status_code == 400
        assert "finite" in exc.value.detail

    assert int_field(None, "count", 5) == 5
    assert int_field({"count": None}, "count", 5) == 5
    assert int_field({"count": "3"}, "count", 5) == 3
    assert float_field({"delay": "0.5"}, "delay", 1.5) == 0.5
    assert str_field({"interface": "eth0"}, "interface", "lo") == "eth0"
    assert str_field({}, "interface", "lo") == "lo"
    with pytest.raises(HTTPException):
        str_field({"interface": 5}, "interface")
    assert int_list_field({"ports": [53, "80"]}, "ports", []) == [53, 80]
    assert int_list_field({}, "ports", [1, 2]) == [1, 2]
    with pytest.raises(HTTPException):
        int_list_field({"ports": "53"}, "ports", [])
    with pytest.raises(HTTPException):
        int_list_field({"ports": [70_000]}, "ports", [], maximum=65_535)
