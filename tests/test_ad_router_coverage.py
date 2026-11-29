"""Offline unit coverage for the AD router's scope and delegation branches."""

from typing import Any

import pytest
import routers.ad as ad_router
import routers.scan as scan_router
from fastapi import HTTPException
from services.ad_attacks import ADTarget

BASE = {"domain": "lab.local", "dc_ip": "192.0.2.10"}


@pytest.fixture(autouse=True)
def _stub_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan_router, "_demand_scope", lambda ip: None)
    monkeypatch.setattr(scan_router, "_active_scope", lambda: (None, None))


def test_target_accepts_dc_alias_and_rejects_empty_domain() -> None:
    target = ad_router._target(
        {"domain": "lab.local", "dc": "192.0.2.11", "timeout": 5}
    )
    assert isinstance(target, ADTarget)
    assert target.dc_ip == "192.0.2.11"
    assert target.timeout == 5.0
    assert target.base_dn == "DC=lab,DC=local"
    with pytest.raises(HTTPException) as exc:
        ad_router._target({"domain": "", "dc_ip": "192.0.2.10"})
    assert exc.value.status_code == 400


def test_demand_scope_reraises_http_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    def _blocked(ip: str) -> None:
        raise HTTPException(status_code=403, detail="outside engagement scope")

    monkeypatch.setattr(scan_router, "_demand_scope", _blocked)
    with pytest.raises(HTTPException) as exc:
        ad_router._demand_scope(ad_router._target(BASE))
    assert exc.value.status_code == 403
    assert exc.value.detail == "outside engagement scope"


def test_demand_scope_tolerates_unavailable_scope_module(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _unavailable(ip: str) -> None:
        raise RuntimeError("scope module unavailable")

    monkeypatch.setattr(scan_router, "_demand_scope", _unavailable)
    ad_router._demand_scope(ad_router._target(BASE))


def test_policy_delegates_target(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def _fake(target: ADTarget) -> dict[str, Any]:
        seen["target"] = target
        return {"ok": True}

    monkeypatch.setattr(ad_router, "password_policy", _fake)
    assert ad_router.ad_policy(BASE) == {"ok": True}
    assert seen["target"].dc_ip == "192.0.2.10"


def test_users_delegates_with_default_and_explicit_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[ADTarget, int]] = []

    class _Attacks:
        def users(self, target: ADTarget, *, limit: int = 500) -> dict[str, Any]:
            calls.append((target, limit))
            return {"users": [{"user": "alice"}]}

    monkeypatch.setattr(ad_router, "ADCredentialAttacks", _Attacks)
    result = ad_router.ad_users({**BASE, "limit": 7})
    assert result["users"][0]["user"] == "alice"
    ad_router.ad_users(BASE)
    assert calls[0][1] == 7
    assert calls[1][1] == 500
    assert calls[0][0].domain == "lab.local"


def test_asrep_forwards_users_and_execute(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan_router, "_active_scope", lambda: ("eng-1", object()))
    calls: list[tuple[ADTarget, list[str] | None, bool]] = []

    def _fake(
        target: ADTarget, users: list[str] | None, execute: bool
    ) -> dict[str, Any]:
        calls.append((target, users, execute))
        return {"ok": True}

    monkeypatch.setattr(ad_router, "asrep_roast", _fake)
    assert ad_router.ad_asrep({**BASE, "users": ["jdoe"], "execute": True}) == {
        "ok": True
    }
    assert calls[0][1] == ["jdoe"]
    assert calls[0][2] is True
    ad_router.ad_asrep(BASE)
    assert calls[1][1] is None
    assert calls[1][2] is False


def test_asrep_execute_without_engagement_is_denied() -> None:
    with pytest.raises(HTTPException) as exc:
        ad_router.ad_asrep({**BASE, "execute": True})
    assert exc.value.status_code == 403
    assert "active engagement" in exc.value.detail


def test_kerberoast_forwards_execute(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan_router, "_active_scope", lambda: ("eng-1", object()))
    calls: list[bool] = []

    def _fake(target: ADTarget, execute: bool) -> dict[str, Any]:
        calls.append(execute)
        return {"ok": True}

    monkeypatch.setattr(ad_router, "kerberoast", _fake)
    assert ad_router.ad_kerberoast({**BASE, "execute": True}) == {"ok": True}
    ad_router.ad_kerberoast(BASE)
    assert calls == [True, False]


def test_kerberoast_execute_without_engagement_is_denied() -> None:
    with pytest.raises(HTTPException) as exc:
        ad_router.ad_kerberoast({**BASE, "execute": True})
    assert exc.value.status_code == 403
    assert "active engagement" in exc.value.detail


def test_spray_enumerates_users_when_body_omits_them(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Attacks:
        def users(self, target: ADTarget) -> dict[str, Any]:
            assert target.domain == "lab.local"
            return {"users": [{"user": "alice"}, {"user": "bob"}]}

    monkeypatch.setattr(ad_router, "ADCredentialAttacks", _Attacks)
    seen: dict[str, Any] = {}

    def _fake(
        target: ADTarget,
        users: list[str],
        passwords: list[str],
        **kwargs: Any,
    ) -> dict[str, Any]:
        seen.update(users=users, passwords=passwords, **kwargs)
        return {"ok": True, "dry_run": True}

    monkeypatch.setattr(ad_router, "spray", _fake)
    body = {
        **BASE,
        "passwords": ["Spring2026!"],
        "delay": 0.25,
        "force": True,
        "stop_on_success": True,
    }
    assert ad_router.ad_spray(body)["dry_run"] is True
    assert seen["users"] == ["alice", "bob"]
    assert seen["passwords"] == ["Spring2026!"]
    assert seen["execute"] is False
    assert seen["delay"] == 0.25
    assert seen["force"] is True
    assert seen["stop_on_success"] is True


def test_spray_uses_explicit_users_and_requires_passwords(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _no_enumeration() -> Any:
        raise AssertionError("explicit users must not trigger enumeration")

    monkeypatch.setattr(ad_router, "ADCredentialAttacks", _no_enumeration)
    seen: dict[str, Any] = {}

    def _fake(
        target: ADTarget,
        users: list[str],
        passwords: list[str],
        **kwargs: Any,
    ) -> dict[str, Any]:
        seen.update(users=users, passwords=passwords, **kwargs)
        return {"ok": True}

    monkeypatch.setattr(ad_router, "spray", _fake)
    result = ad_router.ad_spray({**BASE, "users": ["carol"], "passwords": [123]})
    assert result == {"ok": True}
    assert seen["users"] == ["carol"]
    assert seen["passwords"] == ["123"]
    assert seen["delay"] == 1.5
    assert seen["force"] is False
    assert seen["stop_on_success"] is False
    with pytest.raises(HTTPException) as exc:
        ad_router.ad_spray({**BASE, "users": ["carol"]})
    assert exc.value.status_code == 400
    assert "at least one password" in exc.value.detail


def test_audit_forwards_smb_and_sample_options(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    class _Audit:
        def audit(self, target: ADTarget, **kwargs: Any) -> dict[str, Any]:
            seen.clear()
            seen.update(kwargs)
            return {"ok": True}

    monkeypatch.setattr(ad_router, "ADDomainAudit", _Audit)
    body = {**BASE, "include_smb": False, "max_samples": 3}
    assert ad_router.ad_audit(body)["ok"] is True
    assert seen == {"include_smb": False, "max_samples": 3}
    ad_router.ad_audit(BASE)
    assert seen == {"include_smb": True, "max_samples": 10}
