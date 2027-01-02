import re

from services.attck import (
    ACTION_MAP,
    FINDING_KEYWORDS,
    TECHNIQUES,
    detection_for,
    enrich_engagement,
    techniques_for_action,
    techniques_for_finding,
)
from services.engagement import EngagementStore


def test_action_mapping():
    assert "T1046" in techniques_for_action("port_scan")
    assert "T1110" in techniques_for_action("hydra")
    assert techniques_for_action("unknown-action") == []


def test_finding_mapping():
    techs = techniques_for_finding({"name": "OpenSSH outdated", "service": "ssh"})
    assert "T1021" in techs
    techs2 = techniques_for_finding({"name": "CVE", "module": "exploit/linux/ssh/foo"})
    assert "T1190" in techs2


def test_detection_for_known_and_unknown():
    d = detection_for("T1046")
    assert d["name"] == "Network Service Discovery"
    assert "event_ids" in d["detection"]
    u = detection_for("T9999")
    assert u["name"] == "Unknown"


def test_catalog_nonempty():
    assert len(TECHNIQUES) >= 10


def test_enrich_engagement(tmp_path):
    store = EngagementStore(tmp_path / "e.db")
    e = store.create_engagement("acme", ["10.0.0.0/24"])
    store.ingest_scan(
        e["id"],
        {
            "hosts": [
                {"address": "10.0.0.5", "services": [{"port": 22, "service": "ssh"}]}
            ],
            "vulns": [
                {"host": "10.0.0.5", "name": "OpenSSH outdated", "severity": "high"}
            ],
            "credentials": [
                {
                    "host": "10.0.0.5",
                    "port": 22,
                    "service": "ssh",
                    "user": "root",
                    "password": "toor",
                    "verified": True,
                }
            ],
        },
    )
    res = enrich_engagement(store, e["id"])
    assert res["techniques"]
    assert any(
        "T1021" in it["techniques"] or "T1190" in it["techniques"]
        for it in res["items"]
    )
    assert all("detection" in it for it in res["items"])


# ---- catalog lookup / malformed IDs ----------------------------------------


def test_catalog_is_self_consistent_and_lookup_by_id():
    id_pattern = re.compile(r"^T\d{4}$")
    for key, meta in TECHNIQUES.items():
        assert key == meta["id"]
        assert id_pattern.match(key)
        assert meta["name"] and meta["name"] != "Unknown"
        assert meta["tactic"] and meta["tactic"] != "Unknown"
        assert meta["description"]
        detection = meta["detection"]
        assert isinstance(detection["log_sources"], list)
        assert isinstance(detection["event_ids"], list)
        assert detection["notes"]
        found = detection_for(key)
        assert found == meta
        assert found["id"] == key


def test_detection_for_malformed_and_unknown_ids():
    for bad_id in ("", "T9999", "t1046", "1046", "T1046 ", " T1046", "T10"):
        result = detection_for(bad_id)
        assert result == {
            "id": bad_id,
            "name": "Unknown",
            "tactic": "Unknown",
            "detection": {},
        }
    # Non-string IDs are echoed back rather than coerced or crashing.
    assert detection_for(None)["id"] is None  # type: ignore[arg-type]
    assert detection_for(None)["name"] == "Unknown"  # type: ignore[arg-type]
    assert detection_for(1046)["id"] == 1046  # type: ignore[arg-type]
    # An unknown lookup never shadows a later known lookup.
    assert detection_for("T1046")["name"] == "Network Service Discovery"


def test_sub_technique_ids_are_not_curated_or_emitted():
    assert "T1059.001" not in TECHNIQUES
    assert detection_for("T1059.001")["name"] == "Unknown"
    assert all("." not in tid for tid in TECHNIQUES)

    referenced = set()
    for techs in ACTION_MAP.values():
        referenced.update(techs)
    for _, techs in FINDING_KEYWORDS:
        referenced.update(techs)
    assert referenced
    assert referenced <= set(TECHNIQUES)
    assert all("." not in tid for tid in referenced)


# ---- action normalization --------------------------------------------------


def test_action_lookup_normalizes_case_and_whitespace():
    assert techniques_for_action("port_scan") == ["T1046"]
    assert techniques_for_action("PORT_SCAN") == ["T1046"]
    assert techniques_for_action("  PoRt_ScAn\t\n") == ["T1046"]
    assert techniques_for_action("default_creds") == ["T1110", "T1078"]
    assert techniques_for_action(" Unknown-Action ") == []


def test_action_lookup_handles_non_strings_and_returns_copies():
    assert techniques_for_action(None) == []  # type: ignore[arg-type]
    assert techniques_for_action(123) == []  # type: ignore[arg-type]
    assert techniques_for_action("sast") == []
    assert techniques_for_action("sca") == []

    first = techniques_for_action("discover")
    assert first == ["T1018", "T1016"]
    first.append("T9999")
    assert techniques_for_action("discover") == ["T1018", "T1016"]


# ---- finding keyword matching ----------------------------------------------


def test_finding_keywords_are_case_insensitive_across_fields():
    assert techniques_for_finding({"name": "OpenSSH outdated"}) == ["T1021"]
    assert techniques_for_finding({"title": "SMB share exposed"}) == ["T1021"]
    assert techniques_for_finding({"detail": "RDP login"}) == ["T1021"]
    assert techniques_for_finding({"service": "HTTP"}) == ["T1190"]
    assert techniques_for_finding({"module": "exploit/mysql"}) == ["T1190"]
    assert techniques_for_finding({"cwe": "CWE-89 SQL Injection"}) == ["T1190"]
    assert techniques_for_finding({"name": "Container ESCAPE"}) == ["T1611"]
    assert techniques_for_finding({"detail": "Brute force"}) == ["T1110"]
    assert techniques_for_finding({"name": "Credential reuse"}) == ["T1078"]
    assert techniques_for_finding({"detail": "Password spray"}) == ["T1110"]


def test_finding_lookup_dedupes_and_sorts_stably():
    finding = {
        "name": "ssh smb rdp http sql container escape",
        "detail": "brute credential password msf:exploit",
    }
    expected = ["T1021", "T1078", "T1110", "T1190", "T1611"]
    assert techniques_for_finding(finding) == expected
    assert techniques_for_finding(finding) == expected

    reordered = dict(reversed(list(finding.items())))
    assert techniques_for_finding(reordered) == expected
    # Repeating keywords in several fields must not duplicate technique IDs.
    assert techniques_for_finding({"name": "ssh ssh", "service": "SMB"}) == ["T1021"]


def test_finding_lookup_empty_unknown_and_non_triggering_fields():
    assert techniques_for_finding({}) == []
    assert techniques_for_finding({"name": "totally benign finding"}) == []
    assert techniques_for_finding({"other": "ssh http"}) == []
    assert techniques_for_finding({"name": "ssh", "module": ""}) == ["T1021"]
    assert techniques_for_finding({"name": "ssh", "module": None}) == ["T1021"]
    assert techniques_for_finding({"detail": "msf:auxiliary"}) == ["T1190"]
    assert techniques_for_finding({"title": "MSF:exploit"}) == ["T1190"]
    assert techniques_for_finding({"name": None}) == []


# ---- tactic grouping -------------------------------------------------------


def test_techniques_group_by_tactic_in_stable_order():
    grouped: dict[str, list[str]] = {}
    for meta in TECHNIQUES.values():
        grouped.setdefault(meta["tactic"], []).append(meta["id"])

    assert grouped["Discovery"] == ["T1016", "T1018", "T1046"]
    assert grouped["Credential Access"] == ["T1110"]
    assert grouped["Defense Evasion / Lateral Movement"] == ["T1078"]
    assert grouped["Lateral Movement"] == ["T1021"]
    assert grouped["Initial Access"] == ["T1190"]
    assert grouped["Privilege Escalation"] == ["T1611"]
    assert grouped["Impact"] == ["T1499"]
    assert grouped["Execution"] == ["T1059"]
    assert grouped["Collection"] == ["T1005"]
    assert "Unknown" not in grouped

    # Rebuilding the grouping from the same catalog is deterministic.
    again: dict[str, list[str]] = {}
    for meta in TECHNIQUES.values():
        again.setdefault(meta["tactic"], []).append(meta["id"])
    assert again == grouped


# ---- deterministic engagement enrichment -----------------------------------


class _StubStore:
    def __init__(self, vulns, credentials):
        self._vulns = vulns
        self._credentials = credentials

    def vulns(self, engagement_id):
        assert engagement_id == "eng-1"
        return list(self._vulns)

    def credentials(self, engagement_id):
        assert engagement_id == "eng-1"
        return list(self._credentials)


def test_enrich_engagement_orders_items_counts_and_detection():
    store = _StubStore(
        vulns=[
            {
                "host": "10.0.0.3",
                "name": "SMB brute",
                "severity": "high",
                "module": "auxiliary/scanner/smb/smb_login",
            },
            {
                "host": "10.0.0.1",
                "name": "OpenSSH outdated",
                "severity": "medium",
            },
        ],
        credentials=[
            {"hosts": [{"host": "10.0.0.2"}], "verified": False, "user": "nope"},
            {
                "hosts": [{"host": "10.0.0.2"}],
                "verified": True,
                "user": "alice",
                "service": "ssh",
            },
        ],
    )

    result = enrich_engagement(store, "eng-1")
    assert [item["host"] for item in result["items"]] == [
        "10.0.0.3",
        "10.0.0.1",
        "10.0.0.2",
    ]
    assert [item["item"] for item in result["items"]] == [
        "SMB brute",
        "OpenSSH outdated",
        "verified credential alice@ssh",
    ]
    first = result["items"][0]
    assert first["techniques"] == ["T1021", "T1110", "T1190"]
    assert [d["id"] for d in first["detection"]] == first["techniques"]
    assert all(d["name"] != "Unknown" for d in first["detection"])
    cred = result["items"][2]
    assert cred["severity"] == "high"
    assert cred["techniques"] == ["T1078", "T1110"]
    assert [d["id"] for d in cred["detection"]] == ["T1078", "T1110"]

    assert result["techniques"] == [
        {
            "id": "T1021",
            "name": "Remote Services",
            "tactic": "Lateral Movement",
            "count": 2,
        },
        {
            "id": "T1078",
            "name": "Valid Accounts",
            "tactic": "Defense Evasion / Lateral Movement",
            "count": 1,
        },
        {
            "id": "T1110",
            "name": "Brute Force",
            "tactic": "Credential Access",
            "count": 2,
        },
        {
            "id": "T1190",
            "name": "Exploit Public-Facing Application",
            "tactic": "Initial Access",
            "count": 1,
        },
    ]
    assert [t["id"] for t in result["techniques"]] == sorted(
        t["id"] for t in result["techniques"]
    )
    assert result["technique_catalog"] == list(TECHNIQUES.values())
    assert [t["id"] for t in result["technique_catalog"]] == list(TECHNIQUES)
    assert result == enrich_engagement(store, "eng-1")


def test_enrich_engagement_handles_empty_store_and_missing_credential_hosts():
    empty = enrich_engagement(_StubStore([], []), "eng-1")
    assert empty["items"] == []
    assert empty["techniques"] == []
    assert empty["technique_catalog"] == list(TECHNIQUES.values())

    store = _StubStore(
        [],
        [
            {
                "hosts": [],
                "verified": True,
                "user": "bob",
                "service": "smb",
            }
        ],
    )
    result = enrich_engagement(store, "eng-1")
    assert result["items"] == [
        {
            "host": None,
            "item": "verified credential bob@smb",
            "severity": "high",
            "techniques": ["T1078", "T1110"],
            "detection": [detection_for("T1078"), detection_for("T1110")],
        }
    ]
    assert [t["id"] for t in result["techniques"]] == ["T1078", "T1110"]
