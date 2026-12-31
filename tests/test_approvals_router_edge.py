"""Offline edge-case tests for the approvals router.

The router is exercised through FastAPI's TestClient against an in-memory fake
store, so these tests never touch SQLite, the network or a subprocess.
"""

from __future__ import annotations

from typing import Any

import pytest
import routers.approvals as approvals_router
from fastapi import FastAPI
from fastapi.testclient import TestClient
from services.approval import (
    ACTIONS,
    MATCH_TYPES,
    MODES,
    ApprovalDenied,
    ApprovalError,
    ApprovalRequired,
)


class FakeApprovalStore:
    """Small stateful in-memory stand-in for ApprovalStore."""

    def __init__(self) -> None:
        self.status_payload: dict[str, Any] = {
            "mode": "enforce",
            "ttl_seconds": 900,
            "rules": 1,
            "pending": 1,
        }
        self.rules_data: list[dict[str, Any]] = [
            {"id": "A-1", "name": "ask hydra", "action": "ask"}
        ]
        self.requests_data: dict[str, dict[str, Any]] = {}
        self.decisions_data: list[dict[str, Any]] = [{"id": "D-1", "action": "allow"}]
        self.calls: list[tuple[Any, ...]] = []
        self.errors: dict[str, Exception] = {}
        self.check_result: dict[str, Any] = {
            "action": "allow",
            "allowed": True,
            "decided_by": "system",
        }

    def seed_request(
        self,
        request_id: str,
        *,
        status: str = "pending",
        tool: str = "hydra",
    ) -> None:
        self.requests_data[request_id] = {
            "id": request_id,
            "status": status,
            "tool": tool,
            "argv": ["hydra", "-l", "admin"],
        }

    def _raise_if_configured(self, method: str) -> None:
        exc = self.errors.get(method)
        if exc is not None:
            raise exc

    def status(self) -> dict[str, Any]:
        self.calls.append(("status",))
        self._raise_if_configured("status")
        return dict(self.status_payload)

    def rules(self) -> list[dict[str, Any]]:
        self.calls.append(("rules",))
        self._raise_if_configured("rules")
        return [dict(rule) for rule in self.rules_data]

    def add_rule(
        self,
        name: str,
        pattern: Any,
        *,
        action: str = "ask",
        match_type: str = "string",
        priority: int = 100,
        enabled: bool = True,
    ) -> dict[str, Any]:
        self.calls.append(
            (
                "add_rule",
                name,
                pattern,
                action,
                match_type,
                priority,
                enabled,
            )
        )
        self._raise_if_configured("add_rule")
        return {
            "id": "A-new",
            "name": name,
            "pattern": pattern,
            "action": action,
            "match_type": match_type,
            "priority": priority,
            "enabled": enabled,
        }

    def update_rule(self, rule_id: str, changes: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(("update_rule", rule_id, dict(changes)))
        self._raise_if_configured("update_rule")
        if rule_id != "A-1":
            raise KeyError("rule not found")
        return {"id": rule_id, **changes}

    def delete_rule(self, rule_id: str) -> bool:
        self.calls.append(("delete_rule", rule_id))
        self._raise_if_configured("delete_rule")
        return rule_id == "A-1"

    def requests(self, status: str = "", limit: int = 100) -> list[dict[str, Any]]:
        self.calls.append(("requests", status, limit))
        self._raise_if_configured("requests")
        rows = [
            dict(row)
            for row in self.requests_data.values()
            if not status or row["status"] == status
        ]
        return rows[:limit]

    def _decide(
        self,
        request_id: str,
        status: str,
        *,
        decided_by: str,
        note: str,
    ) -> dict[str, Any]:
        method = "approve" if status == "approved" else "deny"
        self.calls.append((method, request_id, decided_by, note))
        self._raise_if_configured(method)
        request = self.requests_data.get(request_id)
        if request is None:
            raise ApprovalError("approval request not found")
        if request["status"] != "pending":
            raise ApprovalError(f"request is already {request['status']}")
        request["status"] = status
        request["decided_by"] = decided_by
        request["note"] = note
        decision = {
            "id": f"D-{len(self.decisions_data) + 1}",
            "request_id": request_id,
            "action": "allow" if status == "approved" else "deny",
            "decided_by": decided_by,
        }
        self.decisions_data.insert(0, decision)
        result = dict(request)
        result["decision"] = decision
        return result

    def approve(
        self, request_id: str, *, decided_by: str = "human", note: str = ""
    ) -> dict[str, Any]:
        return self._decide(request_id, "approved", decided_by=decided_by, note=note)

    def deny(
        self, request_id: str, *, decided_by: str = "human", note: str = ""
    ) -> dict[str, Any]:
        return self._decide(request_id, "denied", decided_by=decided_by, note=note)

    def decisions(self, limit: int = 200) -> list[dict[str, Any]]:
        self.calls.append(("decisions", limit))
        self._raise_if_configured("decisions")
        return [dict(item) for item in self.decisions_data[:limit]]

    def check(
        self,
        argv: list[str],
        *,
        tool: str = "",
        approval_id: str = "",
        context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.calls.append(("check", argv, tool, approval_id, dict(context or {})))
        self._raise_if_configured("check")
        return dict(self.check_result)


@pytest.fixture()
def store() -> FakeApprovalStore:
    return FakeApprovalStore()


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch, store: FakeApprovalStore) -> TestClient:
    monkeypatch.setattr(approvals_router, "get_store", lambda: store)
    app = FastAPI()
    app.include_router(approvals_router.router)
    return TestClient(app)


def test_status_and_listings(client: TestClient, store: FakeApprovalStore) -> None:
    status = client.get("/api/approvals/status")
    assert status.status_code == 200
    assert status.json() == {
        "mode": "enforce",
        "ttl_seconds": 900,
        "rules": 1,
        "pending": 1,
        "actions": list(ACTIONS),
        "match_types": list(MATCH_TYPES),
        "modes": list(MODES),
    }

    rules = client.get("/api/approvals/rules")
    assert rules.status_code == 200
    assert rules.json() == {
        "rules": store.rules_data,
        "match_types": list(MATCH_TYPES),
    }

    store.seed_request("Q-pending", status="pending")
    store.seed_request("Q-done", status="approved")
    pending = client.get("/api/approvals/requests")
    assert pending.status_code == 200
    assert [row["id"] for row in pending.json()["requests"]] == ["Q-pending"]

    filtered = client.get(
        "/api/approvals/requests", params={"status": "approved", "limit": 5}
    )
    assert filtered.status_code == 200
    assert [row["id"] for row in filtered.json()["requests"]] == ["Q-done"]
    assert ("requests", "approved", 5) in store.calls

    decisions = client.get("/api/approvals/decisions", params={"limit": 7})
    assert decisions.status_code == 200
    assert decisions.json() == {"decisions": store.decisions_data, "count": 1}
    assert ("decisions", 7) in store.calls


def test_approve_and_deny_requests(
    client: TestClient, store: FakeApprovalStore
) -> None:
    store.seed_request("Q-approve")
    store.seed_request("Q-deny")

    approved = client.post(
        "/api/approvals/requests/Q-approve/approve",
        json={"decided_by": "alice", "note": "in scope"},
    )
    assert approved.status_code == 200
    body = approved.json()
    assert body["status"] == "approved"
    assert body["decided_by"] == "alice"
    assert body["note"] == "in scope"
    assert body["decision"]["action"] == "allow"
    assert ("approve", "Q-approve", "alice", "in scope") in store.calls

    denied = client.post(
        "/api/approvals/requests/Q-deny/deny",
        json={"decided_by": "bob", "note": "too risky"},
    )
    assert denied.status_code == 200
    body = denied.json()
    assert body["status"] == "denied"
    assert body["decided_by"] == "bob"
    assert body["decision"]["action"] == "deny"
    assert ("deny", "Q-deny", "bob", "too risky") in store.calls


def test_approve_and_deny_use_default_body_values(
    client: TestClient, store: FakeApprovalStore
) -> None:
    store.seed_request("Q-approve")
    store.seed_request("Q-deny")

    approved = client.post("/api/approvals/requests/Q-approve/approve")
    assert approved.status_code == 200
    assert approved.json()["decided_by"] == "human"
    assert approved.json()["note"] == ""
    assert ("approve", "Q-approve", "human", "") in store.calls

    denied = client.post("/api/approvals/requests/Q-deny/deny")
    assert denied.status_code == 200
    assert denied.json()["decided_by"] == "human"
    assert denied.json()["note"] == ""
    assert ("deny", "Q-deny", "human", "") in store.calls


def test_unknown_ids_return_errors(
    client: TestClient, store: FakeApprovalStore
) -> None:
    missing_approval = client.post("/api/approvals/requests/Q-missing/approve")
    assert missing_approval.status_code == 400
    assert missing_approval.json()["detail"] == "approval request not found"

    missing_denial = client.post("/api/approvals/requests/Q-missing/deny")
    assert missing_denial.status_code == 400
    assert missing_denial.json()["detail"] == "approval request not found"

    missing_update = client.patch(
        "/api/approvals/rules/A-missing", json={"action": "allow"}
    )
    assert missing_update.status_code == 404
    assert missing_update.json()["detail"] == "rule not found"

    missing_delete = client.delete("/api/approvals/rules/A-missing")
    assert missing_delete.status_code == 404
    assert missing_delete.json()["detail"] == "rule not found"


def test_delete_existing_rule(client: TestClient, store: FakeApprovalStore) -> None:
    deleted = client.delete("/api/approvals/rules/A-1")
    assert deleted.status_code == 200
    assert deleted.json() == {"status": "deleted", "id": "A-1"}
    assert ("delete_rule", "A-1") in store.calls


def test_repeated_decisions_are_rejected(
    client: TestClient, store: FakeApprovalStore
) -> None:
    store.seed_request("Q-approve")
    first = client.post(
        "/api/approvals/requests/Q-approve/approve",
        json={"note": "first"},
    )
    assert first.status_code == 200

    second_approve = client.post("/api/approvals/requests/Q-approve/approve")
    assert second_approve.status_code == 400
    assert second_approve.json()["detail"] == "request is already approved"

    after_approve_deny = client.post("/api/approvals/requests/Q-approve/deny")
    assert after_approve_deny.status_code == 400
    assert after_approve_deny.json()["detail"] == "request is already approved"

    store.seed_request("Q-deny")
    first_deny = client.post("/api/approvals/requests/Q-deny/deny")
    assert first_deny.status_code == 200
    second_deny = client.post("/api/approvals/requests/Q-deny/deny")
    assert second_deny.status_code == 400
    assert second_deny.json()["detail"] == "request is already denied"


def test_invalid_rule_payloads_return_400(
    client: TestClient, store: FakeApprovalStore
) -> None:
    store.errors["add_rule"] = ApprovalError("rule name is required")
    missing_name = client.post("/api/approvals/rules", json={"pattern": "hydra"})
    assert missing_name.status_code == 400
    assert missing_name.json()["detail"] == "rule name is required"

    store.errors["add_rule"] = ApprovalError("bad action")
    bad_action = client.post(
        "/api/approvals/rules",
        json={"name": "x", "pattern": "x", "action": "explode"},
    )
    assert bad_action.status_code == 400
    assert bad_action.json()["detail"] == "bad action"

    store.errors.pop("add_rule")
    bad_priority = client.post(
        "/api/approvals/rules",
        json={"name": "x", "pattern": "x", "priority": "not-an-int"},
    )
    assert bad_priority.status_code == 400
    assert "invalid literal" in bad_priority.json()["detail"]

    store.errors["add_rule"] = TypeError("pattern must be a string")
    bad_type = client.post("/api/approvals/rules", json={"name": "x", "pattern": 1})
    assert bad_type.status_code == 400
    assert bad_type.json()["detail"] == "pattern must be a string"


def test_update_rule_list_pattern_and_invalid_errors(
    client: TestClient, store: FakeApprovalStore
) -> None:
    updated = client.patch(
        "/api/approvals/rules/A-1",
        json={"pattern": ["hydra", "-l"], "action": "deny"},
    )
    assert updated.status_code == 200
    assert updated.json()["match_type"] == "argv_prefix"
    assert updated.json()["pattern"] == '["hydra", "-l"]'
    assert updated.json()["action"] == "deny"

    store.errors["update_rule"] = ApprovalError("action must be one of")
    invalid_action = client.patch("/api/approvals/rules/A-1", json={"action": "bogus"})
    assert invalid_action.status_code == 400
    assert invalid_action.json()["detail"] == "action must be one of"


def test_check_invalid_payloads_and_exception_mapping(
    client: TestClient, store: FakeApprovalStore
) -> None:
    for payload in ({}, {"argv": []}, {"argv": "hydra -l admin"}):
        response = client.post("/api/approvals/check", json=payload)
        assert response.status_code == 400
        assert response.json()["detail"] == "argv must be a non-empty list"

    store.errors["check"] = ApprovalError("argv is required")
    bad_check = client.post("/api/approvals/check", json={"argv": ["hydra"]})
    assert bad_check.status_code == 400
    assert bad_check.json()["detail"] == "argv is required"

    store.errors["check"] = ApprovalDenied(
        {"action": "deny", "allowed": False, "reason": "blocked"}
    )
    denied = client.post("/api/approvals/check", json={"argv": ["hydra", "x"]})
    assert denied.status_code == 200
    assert denied.json()["action"] == "deny"
    assert denied.json()["http_status"] == 403

    store.errors["check"] = ApprovalRequired(
        {"action": "ask", "request_id": "Q-1", "reason": "needs approval"}
    )
    required = client.post("/api/approvals/check", json={"argv": ["hydra", "x"]})
    assert required.status_code == 200
    assert required.json()["request_id"] == "Q-1"
    assert required.json()["http_status"] == 409

    store.errors.pop("check")
    ok = client.post(
        "/api/approvals/check",
        json={
            "argv": ["hydra", 1],
            "tool": "hydra",
            "approval_id": "Q-1",
            "context": {"source": "test"},
        },
    )
    assert ok.status_code == 200
    assert ok.json()["action"] == "allow"
    assert (
        "check",
        ["hydra", "1"],
        "hydra",
        "Q-1",
        {"source": "test"},
    ) in store.calls
