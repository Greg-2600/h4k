# Deterministic offline tests for h4k/api/services/zap.py
import subprocess
import time
from unittest.mock import MagicMock

import requests
from services.zap import ZAPRunner, ZAPService, zap_scan


class MockResponse:
    def __init__(self, json_data, status_code=200):
        self._json_data = json_data
        self.status_code = status_code

    def json(self):
        if isinstance(self._json_data, Exception):
            raise self._json_data
        return self._json_data


def test_zap_service_start_already_running(monkeypatch):
    svc = ZAPService()
    monkeypatch.setattr(svc, "is_running", lambda: True)
    popen_called = False

    def mock_popen(*args, **kwargs):
        nonlocal popen_called
        popen_called = True
        return MagicMock()

    monkeypatch.setattr(subprocess, "Popen", mock_popen)
    assert svc.start() is True
    assert not popen_called


def test_zap_service_start_success(monkeypatch):
    svc = ZAPService()
    running_states = [False, False, True]
    monkeypatch.setattr(
        svc, "is_running", lambda: running_states.pop(0) if running_states else True
    )
    monkeypatch.setattr(time, "sleep", lambda s: None)

    mock_proc = MagicMock()
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: mock_proc)

    assert svc.start(timeout=10) is True
    assert svc._process == mock_proc


def test_zap_service_start_filenotfound(monkeypatch):
    svc = ZAPService()
    monkeypatch.setattr(svc, "is_running", lambda: False)

    def mock_popen(*a, **k):
        raise FileNotFoundError()

    monkeypatch.setattr(subprocess, "Popen", mock_popen)
    assert svc.start() is False


def test_zap_service_start_timeout(monkeypatch):
    svc = ZAPService()
    monkeypatch.setattr(svc, "is_running", lambda: False)

    current_time = 0.0

    def mock_time():
        nonlocal current_time
        current_time += 3.0
        return current_time

    monkeypatch.setattr(time, "time", mock_time)
    monkeypatch.setattr(time, "sleep", lambda s: None)

    mock_proc = MagicMock()
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: mock_proc)

    assert svc.start(timeout=2) is False


def test_zap_service_is_running_true(monkeypatch):
    svc = ZAPService()
    monkeypatch.setattr(
        requests,
        "get",
        lambda url, params, timeout: MockResponse({"version": "2.14.0"}, 200),
    )
    assert svc.is_running() is True


def test_zap_service_is_running_false(monkeypatch):
    svc = ZAPService()
    monkeypatch.setattr(
        requests, "get", lambda url, params, timeout: MockResponse({}, 500)
    )
    assert svc.is_running() is False


def test_zap_service_is_running_exception(monkeypatch):
    svc = ZAPService()

    def mock_get(*a, **k):
        raise requests.ConnectionError("refused")

    monkeypatch.setattr(requests, "get", mock_get)
    assert svc.is_running() is False


def test_zap_service_stop(monkeypatch):
    svc = ZAPService()
    proc = MagicMock()
    svc._process = proc
    svc.stop()
    proc.terminate.assert_called_once()
    proc.wait.assert_called_once_with(timeout=10)
    assert svc._process is None


def test_zap_service_stop_timeout_kills(monkeypatch):
    svc = ZAPService()
    proc = MagicMock()
    proc.wait.side_effect = subprocess.TimeoutExpired(cmd="zap", timeout=10)
    svc._process = proc
    svc.stop()
    proc.terminate.assert_called_once()
    proc.kill.assert_called_once()
    assert svc._process is None


def test_zap_service_stop_no_process():
    svc = ZAPService()
    svc.stop()
    assert svc._process is None


def test_zap_service_call_get(monkeypatch):
    svc = ZAPService()
    monkeypatch.setattr(
        requests,
        "get",
        lambda url, params, timeout: MockResponse({"result": "ok"}, 200),
    )
    res = svc._call("core/view/version")
    assert res == {"result": "ok"}


def test_zap_service_call_post(monkeypatch):
    svc = ZAPService()
    monkeypatch.setattr(
        requests,
        "post",
        lambda url, data, timeout: MockResponse({"success": True}, 200),
    )
    res = svc._call("spider/action/scan", {"url": "http://test"}, method="POST")
    assert res == {"success": True}


def test_zap_service_call_non_dict_json(monkeypatch):
    svc = ZAPService()
    monkeypatch.setattr(
        requests, "get", lambda url, params, timeout: MockResponse("plain_string", 200)
    )
    res = svc._call("some/endpoint")
    assert res == {"result": "plain_string"}


def test_zap_service_call_malformed_json_or_error(monkeypatch):
    svc = ZAPService()

    def mock_get(*a, **k):
        return MockResponse(ValueError("No JSON object could be decoded"), 200)

    monkeypatch.setattr(requests, "get", mock_get)
    res = svc._call("some/endpoint")
    assert res == {}


def test_spider_scan_and_wait(monkeypatch):
    svc = ZAPService()
    calls = []
    monkeypatch.setattr(
        svc,
        "_call",
        lambda ep, p=None, method="GET": calls.append((ep, p)) or {"status": "100"},
    )
    monkeypatch.setattr(time, "sleep", lambda s: None)
    res = svc.spider_scan("http://example.com", max_children=5, recurse=False)
    assert res["status"] == "completed"
    assert res["progress"] == 100


def test_ajax_spider_scan_and_wait(monkeypatch):
    svc = ZAPService()
    statuses = [{"status": "running"}, {"status": "stopped"}]
    monkeypatch.setattr(
        svc,
        "_call",
        lambda ep, p=None, method="GET": statuses.pop(0) if "view/status" in ep else {},
    )
    monkeypatch.setattr(time, "sleep", lambda s: None)
    res = svc.ajax_spider_scan("http://example.com")
    assert res["status"] == "stopped"


def test_active_scan_and_wait(monkeypatch):
    svc = ZAPService()
    statuses = [{"status": "50"}, {"status": "100"}]
    monkeypatch.setattr(
        svc,
        "_call",
        lambda ep, p=None, method="GET": statuses.pop(0) if "view/status" in ep else {},
    )
    monkeypatch.setattr(time, "sleep", lambda s: None)
    res = svc.active_scan(
        "http://example.com", policy="Default Policy", max_scan_duration=5
    )
    assert res["status"] == "completed"


def test_get_alerts(monkeypatch):
    svc = ZAPService()
    monkeypatch.setattr(
        svc,
        "_call",
        lambda ep, p=None, method="GET": {
            "alerts": [{"risk": "High", "alert": "SQLi"}]
        },
    )
    alerts = svc.get_alerts(target="http://example.com", risk_level="3")
    assert len(alerts) == 1
    assert alerts[0]["risk"] == "High"


def test_get_alerts_malformed(monkeypatch):
    svc = ZAPService()
    monkeypatch.setattr(
        svc, "_call", lambda ep, p=None, method="GET": {"alerts": "not-a-list"}
    )
    alerts = svc.get_alerts()
    assert alerts == []


def test_get_alert_count(monkeypatch):
    svc = ZAPService()
    monkeypatch.setattr(
        svc, "_call", lambda ep, p=None, method="GET": {"numberOfAlerts": "5"}
    )
    res = svc.get_alert_count("http://example.com")
    assert res["numberOfAlerts"] == "5"


def test_context_and_auth(monkeypatch):
    svc = ZAPService()
    call_log = []
    monkeypatch.setattr(
        svc,
        "_call",
        lambda ep, p=None, method="GET": call_log.append((ep, p)) or {"contextId": "1"},
    )
    ctx_id = svc.create_context("test_ctx", "http://example.com")
    assert ctx_id == "1"
    svc.set_auth("1", "formBasedAuthentication", {"loginUrl": "http://login"})
    assert len(call_log) == 3


def test_context_no_id(monkeypatch):
    svc = ZAPService()
    monkeypatch.setattr(svc, "_call", lambda ep, p=None, method="GET": {})
    ctx_id = svc.create_context("test_ctx", "http://example.com")
    assert ctx_id is None


def test_fuzz(monkeypatch):
    svc = ZAPService()
    called = []
    monkeypatch.setattr(
        svc, "_call", lambda ep, p=None, method="GET": called.append((ep, p))
    )
    res = svc.fuzz("http://example.com", ["fileFuzzer"])
    assert res["status"] == "started"
    assert len(called) == 1


def test_generate_report(monkeypatch):
    svc = ZAPService()
    monkeypatch.setattr(
        svc, "_call", lambda ep, p=None, method="GET": {"report": "<html>report</html>"}
    )
    rep = svc.generate_report("traditional-html", "http://example.com")
    assert rep == "<html>report</html>"


def test_generate_report_none(monkeypatch):
    svc = ZAPService()
    monkeypatch.setattr(svc, "_call", lambda ep, p=None, method="GET": {})
    rep = svc.generate_report()
    assert rep is None


def test_zap_runner_full_scan_success(monkeypatch):
    runner = ZAPRunner()
    monkeypatch.setattr(runner.zap, "start", lambda: True)
    monkeypatch.setattr(runner.zap, "stop", lambda: None)
    monkeypatch.setattr(runner.zap, "spider_scan", lambda t: {"status": "completed"})
    monkeypatch.setattr(runner.zap, "active_scan", lambda t: {"status": "completed"})
    monkeypatch.setattr(
        runner.zap,
        "get_alerts",
        lambda t: [
            {"risk": "High", "alert": "RCE"},
            {"risk": "Medium", "alert": "XSS"},
            {"risk": "Low", "alert": "Info"},
        ],
    )
    monkeypatch.setattr(
        runner.zap, "generate_report", lambda tmpl, t: "<html>report</html>"
    )

    res = runner.full_scan("http://example.com")
    assert res["target"] == "http://example.com"
    assert res["alert_count"] == 3
    assert len(res["high_risk"]) == 1
    assert len(res["medium_risk"]) == 1
    assert res["report_html"] == "<html>report</html>"


def test_zap_runner_full_scan_start_fail(monkeypatch):
    runner = ZAPRunner()
    monkeypatch.setattr(runner.zap, "start", lambda: False)
    res = runner.full_scan("http://example.com")
    assert "error" in res


def test_zap_scan_modes(monkeypatch):
    class DummyRunner:
        def __init__(self):
            self.zap = MagicMock()

    dummy = DummyRunner()
    dummy.zap.start.return_value = True
    dummy.zap.spider_scan.return_value = {"status": "spider_done"}
    monkeypatch.setattr("services.zap.ZAPRunner", lambda: dummy)

    res = zap_scan("http://example.com", mode="spider")
    assert res["status"] == "spider_done"

    dummy.zap.active_scan.return_value = {"status": "active_done"}
    res = zap_scan("http://example.com", mode="active")
    assert res["status"] == "active_done"

    dummy.zap.start.return_value = False
    res = zap_scan("http://example.com", mode="spider")
    assert "error" in res
