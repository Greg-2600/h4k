"""Offline coverage for the Metasploit RPC wrapper's error and DB paths.

Every test replaces ``MsfClient._client`` with a fake exposing the same
surface, so nothing here touches a live msfrpcd. The point is to pin the
wrapper's contracts: reconnect on a dead connection, structured errors
instead of tracebacks when pymetasploit3 is brittle, and the raw DB/job RPC
wrappers that pymetasploit3's DbManager does not expose.
"""

from types import SimpleNamespace

import pytest
import services.msfrpc as msf_mod
from services.msfrpc import MsfClient


class Rpc:
    """Minimal msfrpcd client: records calls and replays a handler."""

    def __init__(self, handler=None):
        self.handler = handler or (lambda method, args: {})
        self.calls: list[tuple[str, list]] = []

    def call(self, method, args):
        self.calls.append((method, args))
        return self.handler(method, args)


def make_client(
    handler=None,
    modules=None,
    db_workspace="default",
    sessions=None,
    jobs=None,
) -> tuple[MsfClient, Rpc]:
    msf = MsfClient("127.0.0.1", 55553, "pw")
    rpc = Rpc(handler)
    fake = SimpleNamespace(
        core=SimpleNamespace(version={"version": "6.5.0"}),
        modules=modules if modules is not None else SimpleNamespace(),
        sessions=SimpleNamespace(list=sessions if sessions is not None else {}),
        jobs=SimpleNamespace(list=jobs if jobs is not None else {}),
        db=SimpleNamespace(workspace=db_workspace),
        call=rpc.call,
    )
    msf._client = fake
    return msf, rpc


class DeadCore:
    @property
    def version(self):
        raise RuntimeError("connection dropped")


class BrokenModules:
    def use(self, mtype, mname):
        raise RuntimeError("invalid module")


class RecordingModule:
    def __init__(self):
        self.store: dict = {}

    def __setitem__(self, key, value):
        self.store[key] = value

    def execute(self):
        return {"job_id": 9}


class RecordingModuleManager:
    def __init__(self, module=None):
        self.module = module or RecordingModule()

    def use(self, mtype, mname):
        return self.module


class FailingModule(RecordingModule):
    def execute(self):
        raise RuntimeError("launch failed")


class ExplodingModuleManager:
    @property
    def exploits(self):
        raise RuntimeError("rpc down")


@pytest.fixture()
def fast_time(monkeypatch):
    """Keep retry/poll loops from sleeping during the suite."""
    monkeypatch.setattr(msf_mod.time, "sleep", lambda _seconds: None)


# ---- connection handling ----------------------------------------------------


def test_client_reuses_a_live_connection():
    msf, _ = make_client()
    assert msf.client is msf._client


def test_dead_connection_is_replaced(fast_time, monkeypatch):
    stale = SimpleNamespace(core=DeadCore())
    fresh = SimpleNamespace(core=SimpleNamespace(version={"version": "6.5.0"}))
    msf = MsfClient("127.0.0.1", 55553, "pw")
    msf._client = stale
    seen: dict = {}

    def factory(password, **kwargs):
        seen["password"] = password
        seen.update(kwargs)
        return fresh

    monkeypatch.setattr(msf_mod, "MsfRpcClient", factory)
    assert msf.client is fresh
    assert msf._client is fresh
    assert seen == {
        "password": "pw",
        "server": "127.0.0.1",
        "port": 55553,
        "ssl": False,
    }


def test_connect_retries_then_raises(fast_time, monkeypatch):
    attempts: list[int] = []

    def factory(*args, **kwargs):
        attempts.append(1)
        raise ConnectionRefusedError("no daemon")

    monkeypatch.setattr(msf_mod, "MsfRpcClient", factory)
    monkeypatch.setattr(msf_mod, "RETRY_ATTEMPTS", 2)
    with pytest.raises(ConnectionError):
        _ = MsfClient("127.0.0.1", 55553, "pw").client
    assert len(attempts) == 2


# ---- execute / execute_module ----------------------------------------------


@pytest.mark.parametrize("raw", [None, [], "nope", 7])
def test_execute_payload_path_non_dict_result_is_empty(raw):
    msf, rpc = make_client(lambda method, args: raw)
    assert msf.execute("exploit", "x", {"PAYLOAD": "cmd/unix/bind_perl"}) == {}
    assert rpc.calls == [
        (
            "module.execute",
            ["exploit", "x", {"PAYLOAD": "cmd/unix/bind_perl"}],
        )
    ]


def test_execute_payload_path_rpc_error_is_structured():
    def boom(method, args):
        raise RuntimeError("rpc down")

    msf, _ = make_client(boom)
    assert msf.execute("exploit", "x", {"LHOST": "10.0.0.5"}) == {
        "error": "rpc down",
        "status": "failed",
    }


def test_execute_module_use_failure_is_structured():
    msf, _ = make_client(modules=BrokenModules())
    assert msf.execute("exploit", "x", {"RHOSTS": "h"}) == {
        "error": "invalid module",
        "status": "failed",
    }


def test_execute_launch_failure_is_structured():
    msf, _ = make_client(modules=RecordingModuleManager(FailingModule()))
    assert msf.execute("exploit", "x", {"RHOSTS": "h"}) == {
        "error": "launch failed",
        "status": "failed",
    }


def test_execute_module_payload_path_uses_raw_rpc():
    msf, rpc = make_client(lambda method, args: {"job_id": 7})
    res = msf.execute_module(
        "auxiliary", "scanner/x", {"RHOSTS": "h", "LHOST": "10.0.0.5"}
    )
    assert res == {"job_id": 7}
    assert rpc.calls == [
        (
            "module.execute",
            ["auxiliary", "scanner/x", {"RHOSTS": "h", "LHOST": "10.0.0.5"}],
        )
    ]


def test_execute_module_payload_path_error_is_structured():
    def boom(method, args):
        raise RuntimeError("rpc down")

    msf, _ = make_client(boom)
    assert msf.execute_module("exploit", "x", {"LPORT": 4444}) == {
        "error": "rpc down",
        "status": "failed",
    }


def test_execute_module_uses_module_object_when_available():
    manager = RecordingModuleManager()
    msf, _ = make_client(modules=manager)
    assert msf.execute_module("auxiliary", "scanner/x", {"RHOSTS": "h"}) == {
        "job_id": 9
    }
    assert manager.module.store == {"RHOSTS": "h"}


def test_execute_module_falls_back_to_raw_rpc():
    msf, rpc = make_client(lambda method, args: {"job_id": 5}, BrokenModules())
    assert msf.execute_module("auxiliary", "scanner/x", {"RHOSTS": "h"}) == {
        "job_id": 5
    }
    assert rpc.calls == [
        ("module.execute", ["auxiliary", "scanner/x", {"RHOSTS": "h"}])
    ]


def test_execute_module_fallback_error_is_structured():
    def boom(method, args):
        raise RuntimeError("still down")

    msf, _ = make_client(boom, BrokenModules())
    assert msf.execute_module("auxiliary", "scanner/x", {"RHOSTS": "h"}) == {
        "error": "still down",
        "status": "failed",
    }


# ---- check ----------------------------------------------------------------


@pytest.mark.usefixtures("fast_time")
@pytest.mark.parametrize(
    "verdict",
    [
        {"result": {"code": "Appears"}},
        {"result": {"message": "looks good"}},
        {"code": "Safe"},
        {"message": "n/a"},
    ],
)
def test_check_returns_the_first_verdict(verdict):
    def handler(method, args):
        if method == "module.check":
            return {"job_id": 1, "uuid": "u1"}
        return verdict

    msf, rpc = make_client(handler)
    assert msf.check("exploit", "x", {"RHOSTS": "h"}) == verdict
    assert [call[0] for call in rpc.calls] == ["module.check", "module.results"]
    assert rpc.calls[0][1][2] == {"RHOSTS": "h"}


def test_check_polls_until_a_verdict_arrives(fast_time):
    results = iter([{}, {"result": "garbage"}, {"result": {"code": "Vulnerable"}}])

    def handler(method, args):
        if method == "module.check":
            return {"uuid": "u1"}
        return next(results)

    msf, _ = make_client(handler)
    assert msf.check("exploit", "x", {})["result"]["code"] == "Vulnerable"


def test_check_returns_job_dict_when_start_says_no_job(fast_time):
    msf, _ = make_client(lambda method, args: {"job_id": 1})
    assert msf.check("exploit", "x", {}) == {"job_id": 1}


@pytest.mark.parametrize("started", [[], "nope"])
def test_check_non_dict_start_is_empty(fast_time, started):
    msf, _ = make_client(lambda method, args: started)
    assert msf.check("exploit", "x", {}) == {}


def test_check_start_error_is_structured(fast_time):
    def boom(method, args):
        raise RuntimeError("rpc down")

    msf, _ = make_client(boom)
    assert msf.check("exploit", "x", {}) == {
        "error": "rpc down",
        "status": "failed",
    }


def test_check_results_error_returns_the_job_dict(fast_time):
    def handler(method, args):
        if method == "module.check":
            return {"uuid": "u1"}
        raise RuntimeError("results gone")

    msf, _ = make_client(handler)
    assert msf.check("exploit", "x", {}) == {"uuid": "u1"}


def test_check_non_dict_results_is_empty(fast_time):
    def handler(method, args):
        if method == "module.check":
            return {"uuid": "u1"}
        return ["unexpected"]

    msf, _ = make_client(handler)
    assert msf.check("exploit", "x", {}) == {}


def test_check_exhausted_polling_returns_the_job_dict(fast_time, monkeypatch):
    ticks = iter([0.0, 0.0, 100.0])
    monkeypatch.setattr(msf_mod.time, "monotonic", lambda: next(ticks))

    def handler(method, args):
        if method == "module.check":
            return {"job_id": 1, "uuid": "u1"}
        return {}

    msf, _ = make_client(handler)
    assert msf.check("exploit", "x", {}) == {"job_id": 1, "uuid": "u1"}


# ---- module catalogue edge cases ------------------------------------------


def test_module_options_reads_names_from_rpc():
    msf, rpc = make_client(lambda method, args: {"RHOSTS": {}, "RPORT": {}})
    assert msf.module_options("auxiliary", "scanner/x") == {"RHOSTS", "RPORT"}
    assert rpc.calls == [("module.options", ["auxiliary", "scanner/x"])]


@pytest.mark.parametrize(
    "raw,expected",
    [
        ({"error": "unknown module"}, set()),
        (["not", "a", "dict"], set()),
        (None, set()),
    ],
)
def test_module_options_rejects_unusable_answers(raw, expected):
    msf, _ = make_client(lambda method, args: raw)
    assert msf.module_options("auxiliary", "scanner/x") == expected


def test_module_options_rpc_error_is_empty():
    def boom(method, args):
        raise RuntimeError("rpc down")

    msf, _ = make_client(boom)
    assert msf.module_options("auxiliary", "scanner/x") == set()


def test_list_modules_rpc_error_is_empty():
    msf, _ = make_client(modules=ExplodingModuleManager())
    assert msf.list_modules("exploit") == []


@pytest.mark.parametrize(
    "options,expected",
    [
        ({"RPORT": {}, "RHOSTS": {}}, ["RPORT", "RHOSTS"]),
        (("RHOSTS",), ["RHOSTS"]),
        (None, []),
    ],
)
def test_get_module_info_normalizes_options(options, expected):
    module = SimpleNamespace(name="m", description=None, options=options)
    msf, _ = make_client(modules=RecordingModuleManager(module))
    info = msf.get_module_info("exploit", "x")
    assert info["options"] == expected
    assert info["description"] == ""
    assert info["name"] == "m"


def test_get_module_info_error_is_empty():
    msf, _ = make_client(modules=BrokenModules())
    assert msf.get_module_info("exploit", "x") == {}


def test_find_exploits_swallows_catalogue_errors(monkeypatch):
    msf, _ = make_client()

    def boom(mtype):
        raise RuntimeError("rpc down")

    monkeypatch.setattr(msf, "list_modules", boom)
    assert msf.find_exploits() == []


def test_find_exploits_skips_modules_without_info(monkeypatch):
    msf, _ = make_client()
    monkeypatch.setattr(msf, "list_modules", lambda mtype: ["broken"])
    monkeypatch.setattr(msf, "get_module_info", lambda mtype, mname: {})
    assert msf.find_exploits() == []


# ---- DB / session wrappers -------------------------------------------------


@pytest.mark.parametrize(
    "method,raw,expected",
    [
        ("db.hosts", {"hosts": [{"address": "10.0.0.1"}]}, [{"address": "10.0.0.1"}]),
        ("db.services", {"services": {"port": 22}}, [{"port": 22}]),
        ("db.vulns", {"vulns": []}, []),
        ("db.hosts", {"other": []}, []),
        ("db.hosts", ["not", "a", "dict"], []),
    ],
)
def test_db_call_normalizes_answers(method, raw, expected):
    msf, rpc = make_client(lambda m, args: raw)
    assert msf._db_call(method, "lab", address="10.0.0.1") == expected
    assert rpc.calls == [(method, [{"address": "10.0.0.1", "workspace": "lab"}])]


@pytest.mark.parametrize(
    "wrapper,method",
    [("hosts", "db.hosts"), ("services", "db.services"), ("vulns", "db.vulns")],
)
def test_db_helpers_pass_the_workspace(monkeypatch, wrapper, method):
    msf, _ = make_client()
    seen: dict = {}

    def fake_db_call(name, workspace="default", **filt):
        seen.update({"name": name, "workspace": workspace, "filt": filt})
        return []

    monkeypatch.setattr(msf, "_db_call", fake_db_call)
    assert getattr(msf, wrapper)("lab") == []
    assert seen == {"name": method, "workspace": "lab", "filt": {}}


def test_current_workspace_comes_from_the_db_manager():
    msf, _ = make_client(db_workspace="lab")
    assert msf.current_workspace() == "lab"


def test_report_host_merges_workspace_and_kwargs():
    msf, rpc = make_client(lambda method, args: {"ok": True}, db_workspace="lab")
    assert msf.report_host("10.0.0.5", os_name="linux") == {"ok": True}
    assert rpc.calls == [
        (
            "db.report_host",
            [{"address": "10.0.0.5", "workspace": "lab", "os_name": "linux"}],
        )
    ]


def test_analyze_host_sends_host_and_workspace():
    msf, rpc = make_client(lambda method, args: {"host": "10.0.0.5"})
    assert msf.analyze_host("10.0.0.5", "lab") == {"host": "10.0.0.5"}
    assert rpc.calls == [
        ("db.analyze_host", [{"host": "10.0.0.5", "workspace": "lab"}])
    ]


def test_sessions_jobs_and_module_results_wrap_dicts():
    modules = SimpleNamespace(results=lambda uuid: {"uuid": uuid})
    msf, _ = make_client(
        modules=modules,
        sessions={"1": {"type": "shell"}},
        jobs={"0": {"name": "exploit"}},
    )
    assert msf.sessions() == {"1": {"type": "shell"}}
    assert msf.jobs() == {"0": {"name": "exploit"}}
    assert msf.module_results("abc") == {"uuid": "abc"}
