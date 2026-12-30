# Deterministic offline edge-case tests for services.merged_report (issue #307):
# empty inputs, duplicate and conflicting findings, section ordering, and
# missing fields across every render path. No network, clock or tool calls.
import json
from datetime import UTC, datetime

import services.merged_report as merged_report
from services.merged_report import build_merged_report, render_json, render_markdown

FROZEN_TS = "2026-12-30T00:00:00+00:00"


def test_build_merged_report_all_empty_defaults():
    rep = build_merged_report()
    assert rep["summary"] == {
        "hosts_scanned": 0,
        "sast_findings": 0,
        "sca_cves": 0,
        "fuzz_candidates": 0,
        "triage_reports": 0,
        "watch_events": 0,
    }
    assert rep["scan"] == []
    assert rep["sast"] == []
    assert rep["sca"] == {"cves": [], "packages": [], "vulnerabilities": []}
    assert rep["fuzz"] == []
    assert rep["triage"] == []
    assert rep["watch"] == []
    assert set(rep) == {
        "generated",
        "summary",
        "scan",
        "sast",
        "sca",
        "fuzz",
        "triage",
        "watch",
    }


def test_build_merged_report_explicit_nones_match_defaults():
    rep = build_merged_report(
        scan=None, sast=None, sca=None, fuzz=None, triage=None, watch=None
    )
    assert rep["summary"]["hosts_scanned"] == 0
    assert rep["sca"] == {"cves": [], "packages": [], "vulnerabilities": []}


def test_build_merged_report_empty_lists():
    rep = build_merged_report(
        scan=[],
        sast=[],
        sca={"cves": [], "vulnerabilities": [], "packages": []},
        fuzz=[],
        triage=[],
        watch=[],
    )
    assert rep["summary"] == {
        "hosts_scanned": 0,
        "sast_findings": 0,
        "sca_cves": 0,
        "fuzz_candidates": 0,
        "triage_reports": 0,
        "watch_events": 0,
    }
    assert rep["sca"] == {"cves": [], "packages": [], "vulnerabilities": []}


def test_dedupe_skips_blank_and_keeps_first_seen_order():
    rep = build_merged_report(
        sca={"cves": ["", "CVE-9", "", "CVE-1", "CVE-9", "CVE-5"]}
    )
    assert rep["sca"]["cves"] == ["CVE-9", "CVE-1", "CVE-5"]
    assert rep["summary"]["sca_cves"] == 3


def test_conflicting_cve_in_both_sca_lists_counted_once():
    rep = build_merged_report(
        sca={
            "cves": ["CVE-1", "CVE-2"],
            "vulnerabilities": [{"cve": "CVE-2"}, {"cve": "CVE-3"}],
        }
    )
    assert rep["sca"]["cves"] == ["CVE-1", "CVE-2", "CVE-3"]
    assert rep["summary"]["sca_cves"] == 3
    # The raw vulnerability list is preserved untouched.
    assert rep["sca"]["vulnerabilities"] == [{"cve": "CVE-2"}, {"cve": "CVE-3"}]


def test_vulnerability_entries_without_cve_are_skipped():
    rep = build_merged_report(
        sca={
            "vulnerabilities": [
                {"cve": ""},
                {"package": "lodash"},
                {"cve": None},
            ]
        }
    )
    assert rep["sca"]["cves"] == []
    assert rep["summary"]["sca_cves"] == 0
    assert len(rep["sca"]["vulnerabilities"]) == 3


def test_non_string_cve_is_coerced_to_string():
    rep = build_merged_report(sca={"vulnerabilities": [{"cve": 12345}]})
    assert rep["sca"]["cves"] == ["12345"]


def test_duplicate_findings_in_other_sections_pass_through():
    scan = [{"address": "10.0.0.1"}, {"address": "10.0.0.1"}]
    sast = [{"severity": "high", "name": "eval"}] * 2
    rep = build_merged_report(
        scan=scan,
        sast=sast,
        fuzz=[{"vector": "http", "signal": "crash"}],
        triage=[{"bug_class": "overflow"}],
        watch=[{"summary": "new host"}],
    )
    assert rep["scan"] == scan
    assert rep["sast"] == sast
    assert rep["fuzz"] == [{"vector": "http", "signal": "crash"}]
    assert rep["triage"] == [{"bug_class": "overflow"}]
    assert rep["watch"] == [{"summary": "new host"}]
    # Counts reflect raw input length; only SCA CVEs are deduped.
    assert rep["summary"]["hosts_scanned"] == 2
    assert rep["summary"]["sast_findings"] == 2
    assert rep["summary"]["watch_events"] == 1


def test_sections_render_in_fixed_order():
    rep = build_merged_report(
        scan=[{"address": "10.0.0.2"}, {"address": "10.0.0.1"}],
        sast=[{"severity": "low", "file": "b.py", "line": 1, "name": "x"}],
        sca={"cves": ["CVE-1"]},
        fuzz=[{"vector": "v", "signal": "s", "evidence": "e"}],
        triage=[{"bug_class": "bc", "cwe": "CWE-2", "minimized_trigger": "AA"}],
        watch=[{"created_at": "t", "source": "src", "summary": "sum"}],
    )
    md = render_markdown(rep)
    headers = [
        "## Hosts & services",
        "## Static analysis (SAST)",
        "## Supply-chain (SCA)",
        "## Fuzzing candidates",
        "## Triage & patch direction",
        "## Lab watch (estate changes)",
    ]
    positions = [md.index(h) for h in headers]
    assert positions == sorted(positions)
    # Hosts keep input order; they are not sorted alphabetically.
    assert md.index("`10.0.0.2`") < md.index("`10.0.0.1`")
    # Every section renders its rows from the merged report.
    assert "- **low** `b.py:1` x [None]" in md
    assert "Known CVEs in dependencies:" in md
    assert "- `CVE-1`" in md
    assert "- v: **s** e" in md
    assert "- **bc** (CWE-2): AA" in md
    assert "- t [src] sum" in md
    assert md.rstrip().endswith("> authorized-scope only.")


def test_render_markdown_empty_report_fallbacks():
    md = render_markdown(build_merged_report())
    assert "hosts scanned: 0" in md
    assert "SAST findings: 0" in md
    assert "SCA known CVEs: 0" in md
    assert "fuzz candidates: 0" in md
    assert "triage reports: 0" in md
    assert "watch events: 0" in md
    assert md.count("- none") == 3  # SAST, fuzz and triage sections
    assert "- no known CVEs (or no lockfile provided)" in md
    assert "- no changes recorded" in md
    assert "> authorized-scope only." in md


def test_render_markdown_dict_without_summary_or_generated():
    md = render_markdown({})
    assert "- generated: " in md
    assert "hosts scanned: 0" in md
    assert "SAST findings: 0" in md
    assert md.count("- none") == 3
    assert "> authorized-scope only." in md


def test_render_markdown_host_missing_fields():
    md = render_markdown(
        build_merged_report(
            scan=[
                {"address": "10.0.0.1"},
                {"address": "10.0.0.2", "os": "", "services": []},
                {"address": "10.0.0.3", "services": [{"port": 80}]},
                {"address": "10.0.0.4", "services": [{"service": "http"}]},
                {
                    "address": "10.0.0.5",
                    "services": [{"port": 443, "service": "https"}, {}],
                },
            ]
        )
    )
    assert "- `10.0.0.1` OS=— services: —" in md
    assert "- `10.0.0.2` OS=— services: —" in md
    assert "- `10.0.0.3` OS=— services: 80/?" in md
    assert "- `10.0.0.4` OS=— services: ?/http" in md
    assert "- `10.0.0.5` OS=— services: 443/https, ?/?" in md


def test_render_markdown_sast_entry_missing_all_fields():
    md = render_markdown(build_merged_report(sast=[{}]))
    assert "- **None** `None:None` None [None]" in md


def test_render_markdown_fuzz_missing_evidence_and_truncation():
    md = render_markdown(
        build_merged_report(
            fuzz=[
                {"vector": "v1", "signal": "s1"},
                {"vector": "v2", "signal": "s2", "evidence": "e" * 80},
            ]
        )
    )
    assert "- v1: **s1**" in md  # missing evidence renders as empty text
    assert "e" * 60 in md  # evidence is capped at 60 chars
    assert "e" * 61 not in md


def test_render_markdown_triage_and_watch_missing_fields():
    md = render_markdown(
        build_merged_report(
            triage=[{}],
            watch=[
                {},
                {"created_at": "t", "source": "s", "summary": "u"},
            ],
        )
    )
    assert "- **None** (None): None" in md
    assert "- None [None] None" in md
    assert "- t [s] u" in md


def test_build_is_deterministic_with_frozen_clock(monkeypatch):
    monkeypatch.setattr(merged_report, "_ts", lambda: FROZEN_TS)
    rep = build_merged_report(scan=[{"address": "10.0.0.1"}])
    assert rep["generated"] == FROZEN_TS
    assert f"- generated: {FROZEN_TS}" in render_markdown(rep)
    # Identical inputs produce byte-identical rendered output.
    again = build_merged_report(scan=[{"address": "10.0.0.1"}])
    assert render_json(rep) == render_json(again)


def test_render_json_coerces_non_serializable_values():
    rep = build_merged_report(
        scan=[
            {
                "address": "10.0.0.1",
                "seen_at": datetime(2026, 12, 30, tzinfo=UTC),
            }
        ]
    )
    text = render_json(rep)
    assert "2026-12-30" in text
    data = json.loads(text)
    assert data["summary"]["hosts_scanned"] == 1
    assert data["scan"][0]["seen_at"].startswith("2026-12-30")


def test_sca_packages_and_vulnerabilities_pass_through():
    rep = build_merged_report(
        sca={
            "packages": ["lodash@4.17.20"],
            "vulnerabilities": [{"cve": "CVE-1", "severity": "high"}],
        }
    )
    assert rep["sca"]["packages"] == ["lodash@4.17.20"]
    assert rep["sca"]["vulnerabilities"] == [{"cve": "CVE-1", "severity": "high"}]
    assert rep["sca"]["cves"] == ["CVE-1"]
    assert rep["summary"]["sca_cves"] == 1
