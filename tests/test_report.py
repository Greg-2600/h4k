# Tests for report generation and recommendation scoring.
from schemas import Report
from services.report import (
    _difficulty,
    _host_by_port,
    _host_from_dict,
    _module_for_vuln,
    _recommendations,
    _vuln_from_dict,
    build_report,
)


def _cve_db():
    from pathlib import Path

    from services.cve_lookup import CveDb

    data = Path(__file__).resolve().parent.parent / "h4k" / "data" / "cves.json"
    return CveDb(data)


def test_build_report_empty():
    r = build_report(target="t", mode="overt", hosts=[], vulns=[], notes=[])
    assert r.target == "t"
    assert isinstance(r, Report)
    assert r.hosts == []
    assert r.recommendations == []


def test_build_report_host_shape():
    hosts = [
        {
            "address": "10.0.0.5",
            "os_name": "Linux",
            "state": "alive",
            "services": [{"port": 22, "service": "ssh", "state": "open"}],
        }
    ]
    r = build_report("10.0.0.5", "overt", hosts, [], [])
    assert r.hosts[0].address == "10.0.0.5"
    assert r.hosts[0].services[0].service == "ssh"


def test_build_report_with_cve_enrichment():
    hosts = [
        {
            "address": "10.0.0.5",
            "services": [{"port": 22, "service": "ssh", "info": "OpenSSH 9.2p1"}],
        }
    ]
    vulns = [
        {
            "name": "SSH Version Scanner",
            "port": 22,
            "refs": ["https://example/x#host-keys"],
        }
    ]
    r = build_report("10.0.0.5", "overt", hosts, vulns, [], cve_db=_cve_db())
    # SSH service should surface SSH-related CVEs as recommendations
    assert any("CVE-2015-5602" in (rec.refs or []) for rec in r.recommendations)


def test_build_report_deduplicates_cves():
    hosts = [
        {
            "address": "10.0.0.5",
            "services": [{"port": 22, "service": "ssh", "info": "OpenSSH"}],
        }
    ]
    r = build_report("10.0.0.5", "stealth", hosts, [], [], cve_db=_cve_db())
    cve_ids = [cve for rec in r.recommendations for cve in (rec.refs or [])]
    assert len(cve_ids) == len(set(cve_ids))


def test_difficulty_mapping():
    assert _difficulty(0) == "hard"
    assert _difficulty(3) == "hard"
    assert _difficulty(6) == "moderate"
    assert _difficulty(8) == "trivial"
    assert _difficulty(9) == "easy"
    # cvss * 10 inputs
    assert _difficulty(98) == "easy"


def test_host_from_dict_normalizes_services():
    h = _host_from_dict(
        {
            "address": "x",
            "services": [{"port": 80, "service": "http", "state": "open"}],
        }
    )
    assert h.services[0].port == 80


# --- port-scan coverage honesty --------------------------------------------
def test_report_carries_coverage():
    r = build_report(
        target="h",
        mode="overt",
        hosts=[],
        vulns=[],
        notes=[],
        coverage={
            "depth": "standard",
            "ports_spec": "top-1000",
            "max_ports": 1000,
            "complete": False,
        },
    )
    assert r.coverage is not None
    assert r.coverage.depth == "standard"
    assert r.coverage.complete is False


def test_partial_scan_is_flagged_in_notes():
    """A top-N sweep must never read as 'nothing found on this host'."""
    r = build_report(
        target="h",
        mode="overt",
        hosts=[],
        vulns=[],
        notes=[],
        coverage={
            "depth": "standard",
            "ports_spec": "top-1000",
            "max_ports": 1000,
            "complete": False,
        },
    )
    cov_notes = [n for n in r.notes if n.startswith("[coverage]")]
    assert cov_notes, r.notes
    assert "PARTIAL" in cov_notes[0]
    assert "top-1000" in cov_notes[0]
    assert "depth=full" in cov_notes[0]


def test_full_scan_produces_no_partial_warning():
    r = build_report(
        target="h",
        mode="overt",
        hosts=[],
        vulns=[],
        notes=[],
        coverage={
            "depth": "full",
            "ports_spec": "1-65535",
            "max_ports": 65535,
            "complete": True,
        },
    )
    assert not [n for n in r.notes if n.startswith("[coverage]")]


def test_report_without_coverage_has_no_warning():
    r = build_report(target="h", mode="overt", hosts=[], vulns=[], notes=[])
    assert r.coverage is None
    assert not [n for n in r.notes if n.startswith("[coverage]")]


# --- offline coverage of the declarative conversion/helper branches --------
class _StubCveDb:
    """Deterministic enrich() result - no data files, no I/O, no network."""

    def __init__(self, enriched: dict) -> None:
        self.enriched = enriched

    def enrich(self, hosts: list, vulns: list) -> dict:
        return self.enriched


def test_optional_models_are_recorded_and_annotated():
    r = build_report(
        target="10.0.0.9",
        mode="overt",
        hosts=[{"address": "10.0.0.9", "services": [{"port": 22}]}],
        vulns=[],
        notes=["seed"],
        cve_db=_StubCveDb({}),
        fingerprints=[{"host": "10.0.0.9", "vendor": "Acme", "technology": ["iot"]}],
        credentials=[
            {
                "host": "10.0.0.9",
                "service": "ssh",
                "user": "u",
                "password": "p",
                "verified": True,
            },
            {
                "host": "10.0.0.9",
                "service": "ftp",
                "user": "anon",
                "verified": False,
            },
        ],
        attacks=[
            {
                "host": "10.0.0.9",
                "module": "exploit/test",
                "result": "success",
                "detail": None,
            }
        ],
        security=[
            {
                "host": "10.0.0.9",
                "level": "high",
                "score": 8.4,
                "signals": ["open-port"],
                "rationale": ["reachable"],
                "confidence": "high",
            }
        ],
        log=["line"],
    )
    assert r.fingerprints[0].technology == ["iot"]
    assert r.credentials[0].verified is True
    assert r.credentials[1].verified is False
    assert r.credentials[1].vendor == "common"
    assert r.attacks[0].detail == ""
    assert r.security[0].level == "high"
    assert r.log == ["line"]
    assert (
        "[creds] 2 default/known pair(s) tested (opt-in), 1 verified. "
        "Review before use." in r.notes
    )
    assert "[attacks] 1 exploit attempt(s) run (opt-in)." in r.notes
    assert "[sec] 10.0.0.9: HIGH posture (score 8, confidence high)." in r.notes


def test_enriched_cves_and_finding_refs_drive_recommendations_and_notes():
    enriched = {
        "services": {
            "10.0.0.2": {
                "tcp/445": [
                    {
                        "id": "CVE-A",
                        "cvss": 9.8,
                        "title": "Wormable SMB RCE",
                        "description": "d",
                        "msf_module": "exploit/x",
                    },
                    {
                        "id": "CVE-A",
                        "cvss": 9.8,
                        "title": "Wormable SMB RCE",
                        "description": "d",
                    },
                ],
                "tcp/foo:not-a-port": [
                    {"id": "CVE-B", "cvss": 5.0, "title": "Odd port"}
                ],
            }
        },
        "vulns": {"0": [{"id": "CVE-C"}], "1": [{"id": "CVE-D"}, {"id": "CVE-E"}]},
    }
    r = build_report(
        target="10.0.0.2",
        mode="overt",
        hosts=[{"address": "10.0.0.2", "services": [{"port": 445}]}],
        vulns=[{"name": "Finding X", "port": 445}, {"name": "Finding Y", "port": 445}],
        notes=[],
        cve_db=_StubCveDb(enriched),
    )
    titles = [rec.title for rec in r.recommendations]
    assert titles.count("Wormable SMB RCE") == 1  # CVE ids are deduplicated
    assert "Odd port" in titles  # non-numeric port suffix falls back to port 0
    assert "[CVE] finding#0 refs matched: CVE-C" in r.notes
    assert "[CVE] finding#1 refs matched: CVE-D, CVE-E" in r.notes


def test_vuln_refs_may_be_a_single_string():
    v = _vuln_from_dict({"name": "x", "refs": "CVE-Z"})
    assert v.refs == ["CVE-Z"]


def test_recommendations_skip_duplicate_title_and_port():
    host = _host_from_dict({"address": "h", "services": [{"port": 22}]})
    vuln = _vuln_from_dict({"name": "Mystery finding", "port": 22})
    recs = _recommendations([host], [vuln, vuln], {})
    assert len(recs) == 1


def test_recommendations_without_hosts_are_skipped():
    assert _recommendations([], [_vuln_from_dict({"name": "x", "port": 1})], {}) == []


def test_host_by_port_lookup_variants():
    first = _host_from_dict({"address": "a", "services": [{"port": 22}]})
    second = _host_from_dict({"address": "b", "services": [{"port": 80}]})
    assert _host_by_port([first, second], None) is first
    assert _host_by_port([], None) is None
    assert _host_by_port([first, second], 80) is second
    assert _host_by_port([first, second], 9999) is None


def test_difficulty_low_cvss_times_ten_is_hard():
    assert _difficulty(30) == "hard"


def test_module_for_vuln_maps_known_titles():
    assert (
        _module_for_vuln("EternalBlue MS17-010")
        == "exploit/windows/smb/ms17_010_eternalblue"
    )
    assert _module_for_vuln("Anonymous FTP login") == "auxiliary/scanner/ftp/anonymous"
    assert (
        _module_for_vuln("Weak / default credentials")
        == "auxiliary/scanner/ssh/ssh_login"
    )
    assert _module_for_vuln("SMB exposure") == "auxiliary/scanner/smb/smb_enumshares"
    assert _module_for_vuln("Nothing special") is None
