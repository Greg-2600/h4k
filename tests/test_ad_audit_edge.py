"""Offline edge-case coverage for services.ad_audit.

Every query is satisfied by an injected stub or runner, so these tests never
touch LDAP, nmap, subprocesses or the network.
"""

from __future__ import annotations

from typing import Any

import pytest
from services import ad_audit
from services.ad_attacks import ADTarget

TARGET = ADTarget(domain="LAB.LOCAL", dc_ip="127.0.0.1")


def _ldif(entries: list[dict[str, Any]]) -> str:
    blocks = []
    for entry in entries:
        lines = []
        if "dn" in entry:
            lines.append(f"dn: {entry['dn']}")
        for key, value in entry.items():
            if key == "dn":
                continue
            values = value if isinstance(value, list) else [value]
            for item in values:
                lines.append(f"{key}: {item}")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)


def _clean_policy(**overrides: Any) -> dict[str, Any]:
    policy: dict[str, Any] = {
        "lockout_threshold": 5,
        "min_password_length": 14,
        "password_complexity": True,
        "machine_account_quota": 0,
    }
    policy.update(overrides)
    return {"ok": True, "policy": policy}


class StubAttacks:
    """In-memory stand-in for ADCredentialAttacks (no LDAP, nmap or subprocess)."""

    def __init__(
        self,
        *,
        policy_result: dict[str, Any] | None = None,
        handler: Any = None,
        smb_result: Any = None,
        smb_error: Exception | None = None,
    ) -> None:
        self.policy_result = policy_result or _clean_policy()
        self.handler = handler
        self.smb_result = smb_result
        self.smb_error = smb_error
        self.ldap_calls: list[dict[str, Any]] = []
        self.run_calls: list[tuple[list[str], float]] = []

    def password_policy(self, target: ADTarget) -> dict[str, Any]:
        return self.policy_result

    def ldapsearch(
        self,
        target: ADTarget,
        filt: str,
        attrs: list[str],
        *,
        base: str | None = None,
        scope: str = "sub",
        size_limit: int = 1000,
    ) -> dict[str, Any]:
        call = {
            "filt": filt,
            "attrs": attrs,
            "base": base,
            "scope": scope,
            "size_limit": size_limit,
        }
        self.ldap_calls.append(call)
        if self.handler is None:
            return {"rc": 0, "stdout": "", "stderr": ""}
        result = self.handler(call)
        if result is None:
            return {"rc": 0, "stdout": "", "stderr": ""}
        return result

    def _run(self, argv: list[str], timeout: float) -> dict[str, Any]:
        self.run_calls.append((argv, timeout))
        if self.smb_error is not None:
            raise self.smb_error
        if self.smb_result is not None:
            return self.smb_result
        return {"ok": True, "stdout": "", "stderr": ""}


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, 0),
        ("", 0),
        ("   ", 0),
        ("0", 0),
        (0, 0),
        ("1", 1),
        (-7, -7),
        ("524288", 524288),
        ("0x00000001", 1),
        ("0X00040000", 0x00040000),
        ("  0x2  ", 2),
        ("0x", 0),
        ("0xZZ", 0),
        ("nope", 0),
        (True, 0),
    ],
)
def test_flag_int_handles_empty_malformed_and_hex_values(value, expected):
    assert ad_audit._flag_int(value) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", "info"),
        ("   ", "info"),
        ("CRITICAL", "critical"),
        ("high risk", "high"),
        ("a medium finding", "medium"),
        ("low", "low"),
        ("info", "info"),
        ("highway", "info"),
        ("mediumish", "info"),
        ("critical and high", "critical"),
        ("high\nmedium", "high"),
        ("nothing matches", "info"),
    ],
)
def test_parse_severity_edge_cases(text, expected):
    assert ad_audit.parse_severity(text) == expected


def test_finding_defaults_and_explicit_empty_values():
    default = ad_audit._finding("X", "title", "low", "cat", "detail")
    assert default["evidence"] == {}
    assert default["references"] == []
    assert default["attack_technique"] == ""
    assert default["remediation"] == ""

    explicit = ad_audit._finding(
        "Y",
        "title",
        "high",
        "cat",
        "detail",
        evidence={"k": 0},
        references=[],
    )
    assert explicit["evidence"] == {"k": 0}
    assert explicit["references"] == []


def test_dn_helpers_with_empty_base():
    assert ad_audit.ADDomainAudit.config_dn("") == "CN=Configuration,"
    templates = ad_audit.ADDomainAudit.templates_dn("")
    assert templates.startswith("CN=Certificate Templates,")
    assert templates.endswith("CN=Configuration,")


# ---------------------------------------------------------------------------
# Query / SMB helpers
# ---------------------------------------------------------------------------
def test_entries_error_semantics():
    def handler(call):
        if call["scope"] == "base":
            return {
                "rc": 49,
                "stdout": _ldif([{"dn": "x", "a": "b"}]),
                "stderr": "warn",
            }
        if call["base"] == "denied":
            return {"rc": 49, "stdout": "", "stderr": "denied"}
        if call["base"] == "missing":
            return {"rc": 49, "stdout": "", "stderr": ""}
        if call["base"] == "garbage":
            return {"rc": 0, "stdout": "not ldif at all", "stderr": ""}
        return None

    audit = ad_audit.ADDomainAudit(attacks=StubAttacks(handler=handler))
    entries, error = audit._entries(TARGET, "(x)", [], scope="base")
    assert entries == [{"dn": "x", "a": "b"}]
    assert error == ""

    entries, error = audit._entries(TARGET, "(x)", [], base="denied")
    assert entries == []
    assert error == "denied"

    entries, error = audit._entries(TARGET, "(x)", [], base="missing")
    assert entries == []
    assert error == ""

    entries, error = audit._entries(TARGET, "(x)", [], base="garbage")
    assert entries == []
    assert error == ""


def test_smb_signing_runner_exception_is_reported():
    audit = ad_audit.ADDomainAudit(
        attacks=StubAttacks(smb_error=RuntimeError("nmap exploded"))
    )
    result = audit._check_smb_signing(TARGET)
    assert result == {"checked": False, "error": "nmap exploded"}


def test_smb_signing_failure_without_output():
    audit = ad_audit.ADDomainAudit(
        attacks=StubAttacks(smb_result={"ok": False, "stdout": ""})
    )
    assert audit._check_smb_signing(TARGET) == {
        "checked": False,
        "error": "nmap failed",
    }

    audit = ad_audit.ADDomainAudit(
        attacks=StubAttacks(
            smb_result={"ok": False, "stdout": "", "stderr": "port closed"}
        )
    )
    assert audit._check_smb_signing(TARGET) == {
        "checked": False,
        "error": "port closed",
    }


def test_smb_signing_failure_with_output_still_parses():
    audit = ad_audit.ADDomainAudit(
        attacks=StubAttacks(
            smb_result={
                "ok": False,
                "stdout": "SIGNING IS REQUIRED",
                "stderr": "ignored",
            }
        )
    )
    result = audit._check_smb_signing(TARGET)
    assert result["checked"] is True
    assert result["required"] is True
    assert result["error"] == ""


@pytest.mark.parametrize(
    ("stdout", "checked", "required"),
    [
        ("", False, False),
        ("   \n", False, False),
        ("signing is required", True, True),
        ("signing is enabled but not required", True, False),
        ("Message signing enabled but not required", True, False),
        ("required", True, True),
        ("unrelated script output", True, False),
    ],
)
def test_smb_signing_parses_required_and_optional(stdout, checked, required):
    audit = ad_audit.ADDomainAudit(
        attacks=StubAttacks(smb_result={"ok": True, "stdout": stdout})
    )
    result = audit._check_smb_signing(TARGET)
    assert result["checked"] is checked
    assert result["required"] is required


def test_smb_signing_caps_raw_output_and_uses_target_ip():
    attacks = StubAttacks(smb_result={"ok": True, "stdout": "required " + "x" * 3000})
    audit = ad_audit.ADDomainAudit(attacks=attacks)
    result = audit._check_smb_signing(TARGET)
    assert len(result["raw"]) == 2000
    argv, timeout = attacks.run_calls[0]
    assert argv[-1] == "127.0.0.1"
    assert "smb2-security-mode" in argv
    assert timeout == 60


# ---------------------------------------------------------------------------
# Audit flow, scoring and boundaries
# ---------------------------------------------------------------------------
def test_audit_policy_failure_uses_default_and_explicit_errors():
    audit = ad_audit.ADDomainAudit(
        attacks=StubAttacks(policy_result={"ok": False, "error": ""})
    )
    result = audit.audit(TARGET, include_smb=False)
    assert result == {
        "ok": False,
        "error": "LDAP bind/read failed",
        "domain": "LAB.LOCAL",
        "dc_ip": "127.0.0.1",
        "findings": [],
        "queries": {},
    }

    audit = ad_audit.ADDomainAudit(
        attacks=StubAttacks(policy_result={"ok": False, "error": "Bind failed"})
    )
    assert audit.audit(TARGET, include_smb=False)["error"] == "Bind failed"


def test_audit_empty_domain_is_clean_low_risk():
    attacks = StubAttacks()
    result = ad_audit.ADDomainAudit(attacks=attacks).audit(TARGET, include_smb=False)
    assert result["ok"] is True
    assert result["findings"] == []
    assert result["counts"] == {}
    assert result["risk_score"] == 0
    assert result["risk"] == "low"
    assert result["errors"] == []
    assert result["read_only"] is True
    assert result["samples"]["privileged_groups"] == {}
    assert attacks.run_calls == []


def test_audit_malformed_policy_fields_do_not_crash():
    audit = ad_audit.ADDomainAudit(
        attacks=StubAttacks(
            policy_result={
                "ok": True,
                "policy": {
                    "lockout_threshold": "junk",
                    "min_password_length": None,
                    "password_complexity": False,
                    "machine_account_quota": "not-a-number",
                },
            }
        )
    )
    result = audit.audit(TARGET, include_smb=False)
    ids = {f["id"] for f in result["findings"]}
    assert ids == {"AD-POLICY-NOLOCKOUT", "AD-POLICY-SHORTPW", "AD-POLICY-NOCOMPLEXITY"}
    assert result["risk_score"] == 29
    assert result["risk"] == "medium"


def test_audit_lockout_threshold_boundaries():
    def score_for(threshold: Any) -> set[str]:
        audit = ad_audit.ADDomainAudit(
            attacks=StubAttacks(
                policy_result=_clean_policy(lockout_threshold=threshold)
            )
        )
        result = audit.audit(TARGET, include_smb=False)
        return {f["id"] for f in result["findings"]}

    assert "AD-POLICY-NOLOCKOUT" in score_for(0)
    assert "AD-POLICY-LOWLOCKOUT" in score_for(1)
    assert "AD-POLICY-LOWLOCKOUT" in score_for(3)
    assert score_for(4) == set()
    assert score_for(5) == set()


def test_audit_risk_score_band_boundaries():
    low_policy = _clean_policy(lockout_threshold=0)  # high = 15
    audit = ad_audit.ADDomainAudit(attacks=StubAttacks(policy_result=low_policy))
    result = audit.audit(TARGET, include_smb=False)
    assert result["risk_score"] == 15
    assert result["risk"] == "medium"

    medium_policy = _clean_policy(lockout_threshold=2, min_password_length=7)
    audit = ad_audit.ADDomainAudit(attacks=StubAttacks(policy_result=medium_policy))
    result = audit.audit(TARGET, include_smb=False)
    assert result["risk_score"] == 9
    assert result["risk"] == "low"

    def critical_handler(call):
        if call["filt"] == "(&(objectClass=user)(adminCount=1))":
            entries = [{"dn": "u", "sAMAccountName": f"u{i}"} for i in range(11)]
            return {"rc": 0, "stdout": _ldif(entries), "stderr": ""}
        if "65536" in call["filt"]:
            return {
                "rc": 0,
                "stdout": _ldif([{"dn": "n", "sAMAccountName": "svc"}]),
                "stderr": "",
            }
        if call["filt"] == "(msDS-AllowedToDelegateTo=*)":
            return {
                "rc": 0,
                "stdout": _ldif([{"dn": "c", "sAMAccountName": "app"}]),
                "stderr": "",
            }
        return None

    critical_policy = _clean_policy(
        lockout_threshold=0,
        min_password_length=6,
        password_complexity=False,
        machine_account_quota=1,
    )
    audit = ad_audit.ADDomainAudit(
        attacks=StubAttacks(policy_result=critical_policy, handler=critical_handler)
    )
    result = audit.audit(TARGET, include_smb=False)
    assert result["risk_score"] == 65
    assert result["risk"] == "critical"
    assert result["counts"] == {"high": 2, "medium": 5}
    assert result["samples"]["privileged_groups"] == {}


def test_audit_score_caps_at_100():
    def handler(call):
        if "servicePrincipalName=*" in call["filt"]:
            return {
                "rc": 0,
                "stdout": _ldif([{"dn": "s", "sAMAccountName": "svc"}]),
                "stderr": "",
            }
        if "4194304" in call["filt"]:
            return {
                "rc": 0,
                "stdout": _ldif([{"dn": "a", "sAMAccountName": "jdoe"}]),
                "stderr": "",
            }
        if "524288" in call["filt"] and "objectClass=user" in call["filt"]:
            return {
                "rc": 0,
                "stdout": _ldif([{"dn": "u", "sAMAccountName": "deleg"}]),
                "stderr": "",
            }
        if call["filt"] == "(&(objectClass=user)(adminCount=1))":
            entries = [{"dn": "x", "sAMAccountName": f"a{i}"} for i in range(11)]
            return {"rc": 0, "stdout": _ldif(entries), "stderr": ""}
        if "65536" in call["filt"]:
            return {
                "rc": 0,
                "stdout": _ldif([{"dn": "n", "sAMAccountName": "n"}]),
                "stderr": "",
            }
        if call["filt"] == "(msDS-AllowedToDelegateTo=*)":
            return {
                "rc": 0,
                "stdout": _ldif([{"dn": "c", "sAMAccountName": "c"}]),
                "stderr": "",
            }
        return None

    policy = _clean_policy(
        lockout_threshold=0,
        min_password_length=1,
        password_complexity=False,
        machine_account_quota=5,
    )
    audit = ad_audit.ADDomainAudit(
        attacks=StubAttacks(policy_result=policy, handler=handler)
    )
    result = audit.audit(TARGET, include_smb=False)
    assert result["risk_score"] == 100
    assert result["risk"] == "critical"


def test_audit_reports_smb_error_and_skips_check_when_disabled():
    policy = _clean_policy(
        lockout_threshold=0,
        min_password_length=1,
        password_complexity=False,
        machine_account_quota=5,
    )
    attacks = StubAttacks(
        policy_result=policy,
        smb_result={"ok": False, "stdout": "", "stderr": "nmap missing"},
    )
    result = ad_audit.ADDomainAudit(attacks=attacks).audit(TARGET, include_smb=True)
    assert result["risk_score"] == 44
    assert result["errors"] == ["smb signing: nmap missing"]
    assert result["queries"]["smb_signing"] == 0
    assert len(attacks.run_calls) == 1


def test_audit_group_bloat_boundary_and_samples():
    def handler(call):
        if call["scope"] == "base" and call["base"] and "Domain Admins" in call["base"]:
            members = [f"CN=user{i},OU=Users,DC=LAB,DC=LOCAL" for i in range(21)]
            return {
                "rc": 0,
                "stdout": _ldif(
                    [{"dn": "g", "distinguishedName": "g", "member": members}]
                ),
                "stderr": "",
            }
        if (
            call["scope"] == "base"
            and call["base"]
            and "Enterprise Admins" in call["base"]
        ):
            members = [f"CN=user{i},OU=Users,DC=LAB,DC=LOCAL" for i in range(20)]
            return {
                "rc": 0,
                "stdout": _ldif(
                    [{"dn": "g", "distinguishedName": "g", "member": members}]
                ),
                "stderr": "",
            }
        return None

    audit = ad_audit.ADDomainAudit(attacks=StubAttacks(handler=handler))
    result = audit.audit(TARGET, include_smb=False, max_samples=2)
    find = next(f for f in result["findings"] if f["id"] == "AD-GROUP-BLOAT")
    assert find["evidence"]["groups"] == {"Domain Admins": 21}
    assert result["samples"]["privileged_groups"]["Domain Admins"] == [
        "CN=user0",
        "CN=user1",
    ]
    assert len(result["samples"]["privileged_groups"]["Enterprise Admins"]) == 2


def test_audit_admin_count_boundary_and_zero_samples():
    def handler_for(count: int):
        def handler(call):
            if call["filt"] == "(&(objectClass=user)(adminCount=1))":
                entries = [
                    {"dn": f"u{i}", "sAMAccountName": f"user{i}"} for i in range(count)
                ]
                return {"rc": 0, "stdout": _ldif(entries), "stderr": ""}
            return None

        return handler

    audit = ad_audit.ADDomainAudit(attacks=StubAttacks(handler=handler_for(10)))
    result = audit.audit(TARGET, include_smb=False)
    assert "AD-ADMINCOUNT-BLOAT" not in {f["id"] for f in result["findings"]}

    audit = ad_audit.ADDomainAudit(attacks=StubAttacks(handler=handler_for(11)))
    result = audit.audit(TARGET, include_smb=False, max_samples=0)
    find = next(f for f in result["findings"] if f["id"] == "AD-ADMINCOUNT-BLOAT")
    assert find["evidence"] == {"count": 11, "sample": []}


def test_audit_filters_machine_and_krbtgt_accounts():
    def handler(call):
        if "servicePrincipalName=*" in call["filt"]:
            entries = [
                {"dn": "1", "sAMAccountName": "krbtgt"},
                {"dn": "2", "sAMAccountName": "DC01$"},
                {"dn": "3", "sAMAccountName": ""},
                {"dn": "4", "sAMAccountName": "svc_app"},
            ]
            return {"rc": 0, "stdout": _ldif(entries), "stderr": ""}
        if "4194304" in call["filt"]:
            entries = [
                {"dn": "1", "sAMAccountName": "WS01$"},
                {"dn": "2", "sAMAccountName": "jdoe"},
            ]
            return {"rc": 0, "stdout": _ldif(entries), "stderr": ""}
        return None

    audit = ad_audit.ADDomainAudit(attacks=StubAttacks(handler=handler))
    result = audit.audit(TARGET, include_smb=False, max_samples=1)
    ids = {f["id"] for f in result["findings"]}
    assert "AD-KERBEROASTABLE" in ids
    assert "AD-ASREP" in ids
    assert result["samples"]["kerberoastable"] == ["svc_app"]
    assert result["samples"]["asrep_roastable"] == ["jdoe"]
    assert result["queries"]["kerberoastable"] == 2
    assert result["queries"]["asrep_roastable"] == 1


def test_audit_adcs_esc_edges_and_missing_names():
    def handler(call):
        if call["base"] and "Certificate Templates" in call["base"]:
            entries = [
                {
                    "dn": "t1",
                    "name": "NoEKU",
                    "msPKI-Certificate-Name-Flag": "1",
                    "msPKI-Enrollment-Flag": "0",
                },
                {
                    "dn": "t2",
                    "name": "Pend",
                    "msPKI-Certificate-Name-Flag": "0x1",
                    "msPKI-Enrollment-Flag": "0x2",
                    "pKIExtendedKeyUsage": ad_audit.EKU_CLIENT_AUTH,
                },
                {
                    "dn": "t3",
                    "name": "WrongEKU",
                    "msPKI-Certificate-Name-Flag": "1",
                    "pKIExtendedKeyUsage": "1.2.3.4",
                },
                {
                    "dn": "t4",
                    "msPKI-Certificate-Name-Flag": "0x1",
                    "pKIExtendedKeyUsage": ad_audit.EKU_CLIENT_AUTH,
                },
                {
                    "dn": "t5",
                    "name": "Any",
                    "msPKI-Certificate-Name-Flag": "junk",
                    "pKIExtendedKeyUsage": ad_audit.EKU_ANY_PURPOSE,
                },
                {
                    "dn": "t6",
                    "name": "Agent",
                    "pKIExtendedKeyUsage": [ad_audit.EKU_ENROLLMENT_AGENT],
                },
            ]
            return {"rc": 0, "stdout": _ldif(entries), "stderr": ""}
        return None

    audit = ad_audit.ADDomainAudit(attacks=StubAttacks(handler=handler))
    result = audit.audit(TARGET, include_smb=False)
    findings = {f["id"]: f for f in result["findings"]}
    assert findings["ADCS-ESC1"]["evidence"]["templates"] == ["NoEKU", "?"]
    assert findings["ADCS-ESC2"]["evidence"]["templates"] == ["Any"]
    assert findings["ADCS-ESC3"]["evidence"]["templates"] == ["Agent"]
    assert result["queries"]["adcs_templates"] == 6


def test_audit_ldap_error_is_recorded_without_crashing():
    def handler(call):
        if "servicePrincipalName=*" in call["filt"]:
            return {"rc": 49, "stdout": "", "stderr": "insufficient access"}
        return None

    audit = ad_audit.ADDomainAudit(attacks=StubAttacks(handler=handler))
    result = audit.audit(TARGET, include_smb=False)
    assert result["ok"] is True
    assert any("kerberoastable: insufficient access" in e for e in result["errors"])
    assert result["queries"]["kerberoastable"] == 0


def test_audit_smb_optional_and_signing_finding():
    audit = ad_audit.ADDomainAudit(
        attacks=StubAttacks(smb_result={"ok": True, "stdout": ""})
    )
    result = audit.audit(TARGET, include_smb=False)
    assert "AD-SMB-SIGNING" not in {f["id"] for f in result["findings"]}
    assert result["queries"].get("smb_signing") is None

    audit = ad_audit.ADDomainAudit(
        attacks=StubAttacks(
            smb_result={"ok": True, "stdout": "signing is enabled but not required"}
        )
    )
    result = audit.audit(TARGET, include_smb=True)
    find = next(f for f in result["findings"] if f["id"] == "AD-SMB-SIGNING")
    assert find["severity"] == "high"
    assert find["evidence"]["checked"] is True


def test_audit_domain_wrapper_uses_injected_runner():
    calls: list[list[str]] = []

    def runner(argv: list[str], timeout: float) -> dict[str, Any]:
        calls.append(argv)
        return {"rc": 49, "ok": False, "stdout": "", "stderr": "Bind failed"}

    result = ad_audit.audit_domain(TARGET, runner=runner, include_smb=False)
    assert result["ok"] is False
    assert result["error"] == "Bind failed"
    assert calls and calls[0][0] == "ldapsearch"
