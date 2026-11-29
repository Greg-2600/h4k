"""Backlog #73: Exploit-DB mirror search + MSF delta + technology -> CVE."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from services.vuln_intel import (
    LIMITATIONS,
    NO_MIRROR_HINT,
    analyze,
    load_mirror,
    msf_delta,
    sandbox_result,
    search_exploits,
    tech_to_cve,
    to_ledger,
)

HEADER = (
    "id,file,description,date_published,author,type,platform,date_added,"
    "date_updated,verified,codes,tags,author_url,source_url\n"
)
ROWS = (
    '990001,exploits/demo/990001.py,"Demo Alpha Remote Code Execution",'
    "2020-01-02,Fixture Author,remote,linux,2020-01-03,2020-01-04,1,"
    '"CVE-2099-0001;CVE-2099-0002","demo,rce",,\n'
    '990002,exploits/demo/990002.py,"Demo Beta Local Privilege Escalation",'
    "2020-02-02,Fixture Author,local,windows,2020-02-03,2020-02-04,0,,"
    '"demo,privesc",,\n'
    '990003,exploits/demo/990003.py,"Demo Gamma Web Injection",'
    "2020-03-02,Fixture Author,webapps,php,2020-03-03,2020-03-04,1,"
    '"CVE-2011-2523","demo,sqli",,\n'
    ',exploits/demo/broken.py,"",2020-01-01,'
    "Fixture,remote,linux,2020-01-01,2020-01-01,1,,,,\n"
)


@pytest.fixture()
def mirror(tmp_path: Path) -> Path:
    path = tmp_path / "files_exploits.csv"
    path.write_text(HEADER + ROWS, encoding="utf-8")
    return path


def test_no_mirror_returns_empty_result_with_hint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("H4K_EXPLOITDB_CSV", raising=False)
    result = search_exploits("anything")
    assert result["mirror"] == {
        "configured": False,
        "path": "",
        "format": "files_exploits.csv",
        "rows": 0,
    }
    assert result["total"] == 0
    assert result["count"] == 0
    assert result["entries"] == []
    assert result["hint"] == NO_MIRROR_HINT
    assert "does not bundle" in result["hint"]


def test_mirror_comes_from_env(mirror: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("H4K_EXPLOITDB_CSV", str(mirror))
    result = search_exploits("demo")
    assert result["mirror"]["configured"] is True
    assert result["mirror"]["path"] == str(mirror)
    assert result["mirror"]["rows"] == 3
    entries, path = load_mirror()
    assert path == str(mirror)
    assert entries is not None and len(entries) == 3


def test_missing_or_unreadable_mirror_is_a_clear_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = tmp_path / "missing.csv"
    monkeypatch.setenv("H4K_EXPLOITDB_CSV", str(missing))
    with pytest.raises(ValueError, match="mirror not found") as excinfo:
        search_exploits("demo")
    assert str(missing) not in str(excinfo.value)
    bad = tmp_path / "bad.csv"
    bad.write_bytes(b"\xff\xfe\x00bad")
    monkeypatch.setenv("H4K_EXPLOITDB_CSV", str(bad))
    with pytest.raises(ValueError, match="could not read") as excinfo:
        search_exploits("demo")
    assert str(bad) not in str(excinfo.value)


def test_search_by_keyword_cve_platform_type_and_limits(
    mirror: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("H4K_EXPLOITDB_CSV", str(mirror))
    demo = search_exploits("demo")
    assert demo["total"] == 3
    assert [entry["id"] for entry in demo["entries"]] == [
        "EDB-990001",
        "EDB-990002",
        "EDB-990003",
    ]
    assert "title-token" in demo["entries"][0]["matched_on"]
    assert demo["entries"][0]["cves"] == ["CVE-2099-0001", "CVE-2099-0002"]
    assert demo["entries"][0]["verified"] is True
    assert demo["entries"][0]["author"] == "Fixture Author"

    by_cve = search_exploits(cve="2099-0001")
    assert by_cve["cve"] == "CVE-2099-0001"
    assert by_cve["total"] == 1
    assert by_cve["entries"][0]["id"] == "EDB-990001"
    assert "cve" in by_cve["entries"][0]["matched_on"]

    by_id = search_exploits("EDB-990003")
    assert [entry["id"] for entry in by_id["entries"]] == ["EDB-990003"]
    assert "id" in by_id["entries"][0]["matched_on"]

    local_windows = search_exploits("", platform="Windows", etype="local")
    assert local_windows["total"] == 1
    assert local_windows["entries"][0]["platform"] == "windows"

    verified = search_exploits("", verified_only=True)
    assert verified["total"] == 2
    assert all(entry["verified"] for entry in verified["entries"])

    limited = search_exploits("", limit=2)
    assert limited["total"] == 3
    assert limited["count"] == 2
    assert len(limited["entries"]) == 2

    miss = search_exploits("does-not-exist-anywhere")
    assert miss["entries"] == []
    assert "No matching entries" in miss["hint"]

    with pytest.raises(ValueError, match="limit"):
        search_exploits(limit=0)
    with pytest.raises(ValueError, match="limit"):
        search_exploits(limit="many")


def test_header_only_mirror_browses_empty(
    mirror: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    empty = tmp_path / "empty.csv"
    empty.write_text(HEADER, encoding="utf-8")
    monkeypatch.setenv("H4K_EXPLOITDB_CSV", str(empty))
    result = search_exploits("")
    assert result["mirror"]["configured"] is True
    assert result["mirror"]["rows"] == 0
    assert result["total"] == 0
    assert "0 rows" in result["hint"]
    monkeypatch.setenv("H4K_EXPLOITDB_CSV", str(mirror))
    assert search_exploits("")["total"] == 3


def test_msf_delta_names_new_modules_and_links_known_cves() -> None:
    delta = msf_delta(
        [
            "exploit/windows/smb/ms17_010_eternalblue",
            "auxiliary/scanner/ssh/ssh_enumusers",
        ],
        [
            "auxiliary/scanner/ssh/ssh_enumusers",
            "exploit/multi/http/apache_normalize_path_rce",
        ],
    )
    assert delta["baseline_provided"] is True
    assert delta["current_count"] == 2
    assert delta["baseline_count"] == 2
    assert delta["persisted_count"] == 1
    assert delta["added"] == ["exploit/windows/smb/ms17_010_eternalblue"]
    assert delta["removed"] == ["exploit/multi/http/apache_normalize_path_rce"]
    assert delta["added_with_cve"] == [
        {
            "module": "exploit/windows/smb/ms17_010_eternalblue",
            "cve": "CVE-2017-0144",
        }
    ]
    as_objects = msf_delta([{"module": "exploit/a"}], [{"fullname": "exploit/b"}])
    assert as_objects["added"] == ["exploit/a"]
    assert as_objects["removed"] == ["exploit/b"]
    assert msf_delta(["exploit/a"], None)["baseline_provided"] is False
    with pytest.raises(ValueError, match="modules must be a list"):
        msf_delta("exploit/a", [])
    with pytest.raises(ValueError, match="modules must be strings"):
        msf_delta([123], [])


def test_technology_to_cve_is_version_aware_and_cross_links_mirror(
    mirror: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("H4K_EXPLOITDB_CSV", str(mirror))
    items = tech_to_cve(
        [
            "vsftpd 2.3.4",
            "vsftpd 3.0.3",
            "log4j 2.14.1",
            "apache 2.4.49",
            "apache 2.4.51",
            {"name": "smb"},
        ],
    )
    results = {(item["name"], item["version"]): item for item in items}
    assert [cve["id"] for cve in results[("vsftpd", "2.3.4")]["cves"]] == [
        "CVE-2011-2523"
    ]
    assert results[("vsftpd", "2.3.4")]["cves"][0]["_version_verified"] is True
    assert results[("vsftpd", "2.3.4")]["cves"][0]["exploits"] == ["EDB-990003"]
    assert results[("vsftpd", "3.0.3")]["cve_count"] == 0
    assert results[("apache", "2.4.51")]["cve_count"] == 0
    assert results[("apache", "2.4.49")]["cve_count"] == 1
    assert results[("log4j", "2.14.1")]["cve_count"] == 1
    assert results[("log4j", "2.14.1")]["cves"][0]["_version_verified"] is False
    assert results[("smb", "")]["cve_count"] >= 3
    assert all(cve["exploits"] == [] for cve in results[("smb", "")]["cves"])
    with pytest.raises(ValueError, match="technologies must be a list"):
        tech_to_cve("nginx 1.18.0")
    with pytest.raises(ValueError, match="strings or objects"):
        tech_to_cve([123])


def test_analyze_validates_input_and_combines_sections(
    mirror: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("H4K_EXPLOITDB_CSV", str(mirror))
    with pytest.raises(ValueError, match="required"):
        analyze()
    with pytest.raises(ValueError, match="technologies must be a list"):
        analyze(technologies="log4j")
    with pytest.raises(ValueError, match="baseline_modules must be a list"):
        analyze(modules=["exploit/a"], baseline_modules="exploit/b")
    result = analyze(
        exploit_query="demo",
        technologies=[{"name": "vsftpd", "version": "2.3.4"}],
        modules=["exploit/windows/smb/ms17_010_eternalblue"],
        baseline_modules=["auxiliary/scanner/ssh/ssh_enumusers"],
    )
    assert result["sandbox"] is False
    assert result["mirror"]["rows"] == 3
    assert result["exploits"]["count"] == 3
    assert result["msf_delta"]["added_count"] == 1
    assert result["technologies"][0]["cve_count"] == 1
    assert result["limitations"] == LIMITATIONS
    assert result["summary"] == {
        "exploit_matches": 3,
        "technologies": 1,
        "technology_cves": 1,
        "technology_exploits": 1,
        "msf_added": 1,
        "msf_added_with_cve": 1,
    }


def test_analyze_without_mirror_still_links_curated_cves(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("H4K_EXPLOITDB_CSV", raising=False)
    result = analyze(
        exploit_query="log4j",
        technologies=[{"name": "log4j", "version": "2.14.1"}],
        modules=["exploit/windows/smb/ms17_010_eternalblue"],
        baseline_modules=[],
    )
    assert result["exploits"]["total"] == 0
    assert result["exploits"]["hint"] == NO_MIRROR_HINT
    assert result["technologies"][0]["cve_count"] == 1
    assert result["technologies"][0]["cves"][0]["exploits"] == []
    assert result["msf_delta"]["added_with_cve"][0]["cve"] == "CVE-2017-0144"


def test_invalid_mirror_does_not_block_tech_or_delta(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("H4K_EXPLOITDB_CSV", str(tmp_path / "missing.csv"))
    items = tech_to_cve([{"name": "vsftpd", "version": "2.3.4"}])
    assert items[0]["cve_count"] == 1
    assert items[0]["cves"][0]["exploits"] == []
    result = analyze(
        technologies=[{"name": "vsftpd", "version": "2.3.4"}],
        modules=["exploit/windows/smb/ms17_010_eternalblue"],
        baseline_modules=[],
    )
    assert result["mirror"]["configured"] is False
    assert result["technologies"][0]["cve_count"] == 1
    assert result["msf_delta"]["added_count"] == 1


def test_ledger_rows_cover_linked_cves_and_new_modules(
    mirror: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("H4K_EXPLOITDB_CSV", str(mirror))
    result = analyze(
        technologies=[{"name": "vsftpd", "version": "2.3.4"}],
        modules=["exploit/windows/smb/ms17_010_eternalblue"],
        baseline_modules=[],
    )
    rows = to_ledger("10.10.10.77", result)
    assert {row["module"] for row in rows} == {"vuln-intel", "msf-delta"}
    assert {row["reference"] for row in rows} == {"CVE-2011-2523", "CVE-2017-0144"}
    assert all(row["host"] == "10.10.10.77" for row in rows)
    assert all(row["cwe"] == "CWE-1104" for row in rows)
    assert len({(row["name"], row["reference"]) for row in rows}) == len(rows)
    assert "EDB-990003" in rows[0]["detail"]


def test_sandbox_result_is_canned_and_deterministic() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["exploits"]["count"] == 1
    assert result["exploits"]["entries"][0]["id"] == "EDB-900001"
    assert result["technologies"][0]["name"] == "demoapp"
    assert result["msf_delta"]["added_count"] == 1
    assert len(to_ledger("h", result)) == 2
    json.dumps(result)


def _client(tmp_path: Any, monkeypatch: Any, sandbox: bool) -> Any:
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1" if sandbox else "0")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_router_sandbox_validation_and_ledger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    response = client.post(
        "/api/source/vuln-intel",
        json={"exploit_query": "ignored", "technologies": ["ignored"]},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["exploits"]["count"] == 1
    assert client.post("/api/source/vuln-intel", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/vuln-intel",
            json={"modules": ["exploit/a"], "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/vuln-intel",
        json={
            "exploit_query": "demo",
            "technologies": [{"name": "demoapp", "version": "1.0"}],
            "host": "10.10.10.77",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] >= 2
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert "vuln-intel" in str(vulns)

    out_of_scope = client.post(
        "/api/source/vuln-intel",
        json={
            "technologies": [{"name": "demoapp", "version": "1.0"}],
            "host": "203.0.113.9",
            "engagement_id": engagement["id"],
        },
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_router_real_analysis_with_synthetic_mirror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mirror: Path
) -> None:
    monkeypatch.setenv("H4K_EXPLOITDB_CSV", str(mirror))
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post(
        "/api/source/vuln-intel",
        json={
            "exploit_query": "demo",
            "technologies": [
                {"name": "vsftpd", "version": "2.3.4"},
                {"name": "apache", "version": "2.4.51"},
            ],
            "modules": ["exploit/windows/smb/ms17_010_eternalblue"],
            "baseline_modules": ["auxiliary/scanner/ssh/ssh_enumusers"],
            "exploit_limit": 2,
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["mirror"]["configured"] is True
    assert body["mirror"]["rows"] == 3
    assert body["exploits"]["count"] == 2
    assert body["technologies"][0]["cves"][0]["id"] == "CVE-2011-2523"
    assert body["technologies"][0]["cves"][0]["exploits"] == ["EDB-990003"]
    assert body["technologies"][1]["cve_count"] == 0
    assert body["msf_delta"]["added"] == ["exploit/windows/smb/ms17_010_eternalblue"]
    assert body["summary"]["msf_added_with_cve"] == 1

    assert (
        client.post("/api/source/vuln-intel", json={"technologies": [123]}).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/vuln-intel",
            json={"modules": [123]},
        ).status_code
        == 400
    )


def test_router_unknown_request_path_is_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mirror: Path
) -> None:
    monkeypatch.delenv("H4K_EXPLOITDB_CSV", raising=False)
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post(
        "/api/source/vuln-intel",
        json={"exploit_query": "demo", "exploitdb_csv": str(mirror)},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["mirror"]["configured"] is False
    assert body["exploits"]["total"] == 0
    assert body["exploits"]["hint"] == NO_MIRROR_HINT


def test_router_no_mirror_hint_without_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("H4K_EXPLOITDB_CSV", raising=False)
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post("/api/source/vuln-intel", json={"exploit_query": "log4j"})
    assert response.status_code == 200
    body = response.json()
    assert body["exploits"]["total"] == 0
    assert body["exploits"]["hint"] == NO_MIRROR_HINT
