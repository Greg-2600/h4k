"""Branch coverage for the passive auto-scan service.

Every test here stays offline: discovery, nmap and the engagement store are
replaced with deterministic fakes, and the background loop is driven by hand
instead of a real thread. The service's only jobs are passive recon and
folding the result into an engagement graph, so the failure paths matter as
much as the happy path (a broken route table or store must never take the API
down).
"""

import sys

import pytest
from schemas import Neighbor


@pytest.fixture(autouse=True)
def restore_state():
    """Keep the module-level state slate clean between tests."""
    from services import auto_scan

    with auto_scan._lock:
        snapshot = dict(auto_scan._state)
    yield
    with auto_scan._lock:
        auto_scan._state.clear()
        auto_scan._state.update(snapshot)


def _install_pipeline(monkeypatch, *, finder_cls, runner_factory, cve_cls):
    """Replace the three external boundaries _run_one_pass touches."""
    monkeypatch.setattr("services.discovery.NeighborFinder", finder_cls)
    monkeypatch.setattr("services.toolkit.ToolkitRunner", runner_factory)
    monkeypatch.setattr("services.cve_lookup.CveDb", cve_cls)


def test_detect_local_cidr_honours_override(monkeypatch):
    from services import auto_scan

    monkeypatch.setenv(auto_scan.ENV_CIDR, "172.16.5.0/24")

    assert auto_scan.detect_local_cidr() == "172.16.5.0/24"


def test_detect_local_cidr_parses_default_route(monkeypatch):
    from services import auto_scan

    monkeypatch.delenv(auto_scan.ENV_CIDR, raising=False)

    class Proc:
        stdout = "default via 192.168.1.1 dev eth0 src 10.42.7.9\n"

    monkeypatch.setattr(auto_scan.subprocess, "run", lambda *a, **k: Proc())

    assert auto_scan.detect_local_cidr() == "10.42.7.0/24"


def test_ensure_engagement_reuses_matching_auto_scan(monkeypatch):
    from services import auto_scan

    class FakeStore:
        def list_engagements(self):
            return [
                {
                    "id": "eng-reuse",
                    "name": "auto-scan",
                    "scope": ["10.10.10.0/24"],
                }
            ]

        def create_engagement(self, *args, **kwargs):  # pragma: no cover
            raise AssertionError("existing engagement should be reused")

    monkeypatch.setattr("services.engagement.EngagementStore", FakeStore)

    assert auto_scan._ensure_engagement("10.10.10.0/24") == "eng-reuse"


def test_ensure_engagement_creates_when_missing(monkeypatch):
    from services import auto_scan

    class FakeStore:
        def list_engagements(self):
            return []

        def create_engagement(self, name, scope, description):
            assert name == "auto-scan"
            assert scope == ["10.10.10.0/24"]
            assert "passive" in description
            return {"id": "eng-new"}

    monkeypatch.setattr("services.engagement.EngagementStore", FakeStore)

    assert auto_scan._ensure_engagement("10.10.10.0/24") == "eng-new"


def test_ensure_engagement_returns_none_when_store_unavailable(monkeypatch):
    from services import auto_scan

    class BrokenStore:
        def __init__(self):
            raise RuntimeError("database unavailable")

    monkeypatch.setattr("services.engagement.EngagementStore", BrokenStore)

    assert auto_scan._ensure_engagement("10.10.10.0/24") is None


def test_ensure_engagement_returns_none_when_create_fails(monkeypatch):
    from services import auto_scan

    class BrokenStore:
        def list_engagements(self):
            return []

        def create_engagement(self, *args, **kwargs):
            raise RuntimeError("write failed")

    monkeypatch.setattr("services.engagement.EngagementStore", BrokenStore)

    assert auto_scan._ensure_engagement("10.10.10.0/24") is None


def test_run_one_pass_survives_missing_app_state_and_failures(monkeypatch):
    """A missing MSF client, dead discovery and unreadable CVE DB are non-fatal."""
    from services import auto_scan

    class FakeFinder:
        def __init__(self, msf=None, interface=None):
            pass

        def discover(self, cidr):
            raise RuntimeError("arp unavailable")

    class FakeRunner:
        def run_tool(self, *args, **kwargs):  # pragma: no cover
            raise AssertionError("no hosts should reach nmap")

    class BrokenCveDb:
        def __init__(self):
            raise RuntimeError("cve data unavailable")

    _install_pipeline(
        monkeypatch,
        finder_cls=FakeFinder,
        runner_factory=lambda *a, **k: FakeRunner(),
        cve_cls=BrokenCveDb,
    )
    monkeypatch.setitem(sys.modules, "app_state", None)

    summary = auto_scan._run_one_pass("10.10.10.0/24", None)

    assert summary == {"hosts": 0, "services": 0, "vulns": 0}


def test_run_one_pass_skips_empty_and_ipv6_hosts(monkeypatch):
    from services import auto_scan

    class FakeFinder:
        def __init__(self, msf=None, interface=None):
            pass

        def discover(self, cidr):
            return [
                Neighbor(ip="", mac="aa", hostname="blank"),
                Neighbor(ip="fe80::1", mac="bb", hostname="v6"),
            ]

    class FakeRunner:
        def run_tool(self, *args, **kwargs):  # pragma: no cover
            raise AssertionError("IPv4-only nmap must not see v6/empty hosts")

    class OkCveDb:
        pass

    _install_pipeline(
        monkeypatch,
        finder_cls=FakeFinder,
        runner_factory=lambda *a, **k: FakeRunner(),
        cve_cls=OkCveDb,
    )

    summary = auto_scan._run_one_pass("10.10.10.0/24", None)

    assert summary == {"hosts": 0, "services": 0, "vulns": 0}


def test_run_one_pass_falls_back_when_nmap_xml_is_unparseable(monkeypatch):
    from services import auto_scan

    class FakeFinder:
        def __init__(self, msf=None, interface=None):
            pass

        def discover(self, cidr):
            return [Neighbor(ip="10.10.10.5", mac="aa", hostname="web01")]

    class FakeRunner:
        def run_tool(self, tool, argv, timeout=15, **kwargs):
            return {"status": "ok", "stdout": "not xml", "stderr": "", "rc": 0}

    class OkCveDb:
        pass

    _install_pipeline(
        monkeypatch,
        finder_cls=FakeFinder,
        runner_factory=lambda *a, **k: FakeRunner(),
        cve_cls=OkCveDb,
    )
    monkeypatch.setattr(
        "routers.scan._parse_nmap_xml",
        lambda xml: (_ for _ in ()).throw(ValueError("bad xml")),
    )

    summary = auto_scan._run_one_pass("10.10.10.0/24", None)

    assert summary == {"hosts": 1, "services": 0, "vulns": 0}


def test_run_one_pass_ignores_closed_services_for_cve_matching(monkeypatch):
    from services import auto_scan

    class FakeFinder:
        def __init__(self, msf=None, interface=None):
            pass

        def discover(self, cidr):
            return [Neighbor(ip="10.10.10.5", mac="aa", hostname="web01")]

    class FakeRunner:
        def run_tool(self, tool, argv, timeout=15, **kwargs):
            return {"status": "ok", "stdout": "ignored", "stderr": "", "rc": 0}

    class OkCveDb:
        pass

    _install_pipeline(
        monkeypatch,
        finder_cls=FakeFinder,
        runner_factory=lambda *a, **k: FakeRunner(),
        cve_cls=OkCveDb,
    )
    monkeypatch.setattr(
        "routers.scan._parse_nmap_xml",
        lambda xml: [
            {
                "ip": "10.10.10.5",
                "services": [
                    {"port": 22, "state": "closed"},
                    {"port": 80, "state": "open"},
                ],
            }
        ],
    )
    monkeypatch.setattr(
        "routers.scan._match_service_vulns",
        lambda ip, svc: [{"vid": "CVE-2026-0001", "severity": "high"}],
    )

    summary = auto_scan._run_one_pass("10.10.10.0/24", None)

    assert summary == {"hosts": 1, "services": 2, "vulns": 1}


def test_run_one_pass_survives_cve_match_failure(monkeypatch):
    from services import auto_scan

    class FakeFinder:
        def __init__(self, msf=None, interface=None):
            pass

        def discover(self, cidr):
            return [Neighbor(ip="10.10.10.5", mac="aa", hostname="web01")]

    class FakeRunner:
        def run_tool(self, tool, argv, timeout=15, **kwargs):
            return {"status": "ok", "stdout": "ignored", "stderr": "", "rc": 0}

    class OkCveDb:
        pass

    _install_pipeline(
        monkeypatch,
        finder_cls=FakeFinder,
        runner_factory=lambda *a, **k: FakeRunner(),
        cve_cls=OkCveDb,
    )
    monkeypatch.setattr(
        "routers.scan._parse_nmap_xml",
        lambda xml: [
            {
                "ip": "10.10.10.5",
                "services": [{"port": 80, "state": "open"}],
            }
        ],
    )

    def broken_match(ip, svc):
        raise RuntimeError("matcher failed")

    monkeypatch.setattr("routers.scan._match_service_vulns", broken_match)

    summary = auto_scan._run_one_pass("10.10.10.0/24", None)

    assert summary == {"hosts": 1, "services": 1, "vulns": 0}


def test_run_one_pass_logs_notable_watch_change(monkeypatch):
    """Ingest failure and a notable watch diff are both contained."""
    from services import auto_scan

    class FakeFinder:
        def __init__(self, msf=None, interface=None):
            pass

        def discover(self, cidr):
            return []

    class FakeRunner:
        def run_tool(self, *args, **kwargs):  # pragma: no cover
            raise AssertionError("no hosts")

    class OkCveDb:
        pass

    class FakeStore:
        def get_engagement(self, engagement_id):
            return {"id": engagement_id}

        def ingest_scan(self, engagement_id, report):
            raise RuntimeError("ingest failed")

        def record_watch_snapshot(self, engagement_id, report, source="auto"):
            assert source == "auto"
            return {"notable": True, "summary": "new host 10.10.10.9"}

    _install_pipeline(
        monkeypatch,
        finder_cls=FakeFinder,
        runner_factory=lambda *a, **k: FakeRunner(),
        cve_cls=OkCveDb,
    )
    monkeypatch.setattr("services.engagement.EngagementStore", FakeStore)

    summary = auto_scan._run_one_pass("10.10.10.0/24", "eng-1")

    assert summary == {"hosts": 0, "services": 0, "vulns": 0}


def test_run_one_pass_survives_watch_snapshot_failure(monkeypatch):
    from services import auto_scan

    class FakeFinder:
        def __init__(self, msf=None, interface=None):
            pass

        def discover(self, cidr):
            return []

    class FakeRunner:
        def run_tool(self, *args, **kwargs):  # pragma: no cover
            raise AssertionError("no hosts")

    class OkCveDb:
        pass

    class FakeStore:
        def get_engagement(self, engagement_id):
            return {"id": engagement_id}

        def ingest_scan(self, engagement_id, report):
            return {}

        def record_watch_snapshot(self, *args, **kwargs):
            raise RuntimeError("snapshot failed")

    _install_pipeline(
        monkeypatch,
        finder_cls=FakeFinder,
        runner_factory=lambda *a, **k: FakeRunner(),
        cve_cls=OkCveDb,
    )
    monkeypatch.setattr("services.engagement.EngagementStore", FakeStore)

    summary = auto_scan._run_one_pass("10.10.10.0/24", "eng-1")

    assert summary == {"hosts": 0, "services": 0, "vulns": 0}


def test_loop_records_pass_and_scheduled_rescans(monkeypatch):
    from services import auto_scan

    class FakeStore:
        pass

    def fake_pass(cidr, engagement_id):
        auto_scan._state["running"] = False
        return {"hosts": 2, "services": 3, "vulns": 1}

    monkeypatch.setenv(auto_scan.ENV_INTERVAL, "0")
    monkeypatch.setattr(auto_scan, "detect_local_cidr", lambda: "10.10.10.0/24")
    monkeypatch.setattr(auto_scan, "_ensure_engagement", lambda cidr: "eng-1")
    monkeypatch.setattr(auto_scan, "_run_one_pass", fake_pass)
    monkeypatch.setattr("services.engagement.EngagementStore", FakeStore)
    monkeypatch.setattr("services.rescan.run_due_rescans", lambda store: {"ran": 2})
    auto_scan._state.update({"running": True, "runs": 0, "last_status": "idle"})

    auto_scan._loop()

    assert auto_scan._state["runs"] == 1
    assert auto_scan._state["last_status"] == "idle"
    assert auto_scan._state["last_run"] is not None
    assert auto_scan._state["hosts_found"] == 2
    assert auto_scan._state["services_found"] == 3
    assert auto_scan._state["vulns_found"] == 1
    assert auto_scan._state["error"] is None


def test_loop_contains_scheduled_rescan_failure(monkeypatch):
    from services import auto_scan

    class FakeStore:
        pass

    def fake_pass(cidr, engagement_id):
        auto_scan._state["running"] = False
        return {"hosts": 0, "services": 0, "vulns": 0}

    def broken_rescans(store):
        raise RuntimeError("rescan store unavailable")

    monkeypatch.setenv(auto_scan.ENV_INTERVAL, "0")
    monkeypatch.setattr(auto_scan, "detect_local_cidr", lambda: "10.10.10.0/24")
    monkeypatch.setattr(auto_scan, "_ensure_engagement", lambda cidr: "eng-1")
    monkeypatch.setattr(auto_scan, "_run_one_pass", fake_pass)
    monkeypatch.setattr("services.engagement.EngagementStore", FakeStore)
    monkeypatch.setattr("services.rescan.run_due_rescans", broken_rescans)
    auto_scan._state.update({"running": True, "runs": 0})

    auto_scan._loop()

    assert auto_scan._state["runs"] == 1
    assert auto_scan._state["last_status"] == "idle"


def test_loop_records_pass_failure(monkeypatch):
    from services import auto_scan

    def broken_pass(cidr, engagement_id):
        auto_scan._state["running"] = False
        raise RuntimeError("scan exploded")

    monkeypatch.setenv(auto_scan.ENV_INTERVAL, "0")
    monkeypatch.setattr(auto_scan, "detect_local_cidr", lambda: "10.10.10.0/24")
    monkeypatch.setattr(auto_scan, "_ensure_engagement", lambda cidr: "eng-1")
    monkeypatch.setattr(auto_scan, "_run_one_pass", broken_pass)
    auto_scan._state.update({"running": True, "error": None})

    auto_scan._loop()

    assert auto_scan._state["last_status"] == "error"
    assert auto_scan._state["error"] == "scan exploded"


def test_loop_sleeps_until_stopped(monkeypatch):
    from services import auto_scan

    class FakeStore:
        pass

    def fake_pass(cidr, engagement_id):
        return {"hosts": 0, "services": 0, "vulns": 0}

    sleeps = []

    def fake_sleep(seconds):
        sleeps.append(seconds)
        auto_scan._state["running"] = False

    monkeypatch.setenv(auto_scan.ENV_INTERVAL, "2")
    monkeypatch.setattr(auto_scan, "detect_local_cidr", lambda: "10.10.10.0/24")
    monkeypatch.setattr(auto_scan, "_ensure_engagement", lambda cidr: "eng-1")
    monkeypatch.setattr(auto_scan, "_run_one_pass", fake_pass)
    monkeypatch.setattr(auto_scan.time, "sleep", fake_sleep)
    monkeypatch.setattr("services.engagement.EngagementStore", FakeStore)
    monkeypatch.setattr("services.rescan.run_due_rescans", lambda store: {"ran": 0})
    auto_scan._state.update({"running": True, "runs": 0})

    auto_scan._loop()

    assert sleeps == [1]
    assert auto_scan._state["runs"] == 1


def test_start_is_idempotent_when_already_running(monkeypatch):
    from services import auto_scan

    marker = object()
    with auto_scan._lock:
        auto_scan._state.update({"running": True, "thread": marker})

    def unexpected_thread(*args, **kwargs):  # pragma: no cover
        raise AssertionError("a second thread must not be spawned")

    monkeypatch.setattr(auto_scan.threading, "Thread", unexpected_thread)

    auto_scan.start(force=True)

    assert auto_scan._state["thread"] is marker


def test_start_disabled_does_not_spawn_thread(monkeypatch):
    from services import auto_scan

    monkeypatch.setenv(auto_scan.ENV_ENABLED, "0")

    def unexpected_thread(*args, **kwargs):  # pragma: no cover
        raise AssertionError("disabled auto-scan must not spawn a thread")

    monkeypatch.setattr(auto_scan.threading, "Thread", unexpected_thread)

    auto_scan.start()

    assert auto_scan._state["running"] is False
    assert auto_scan._state["last_status"] == "disabled"
