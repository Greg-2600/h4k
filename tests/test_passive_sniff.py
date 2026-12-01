"""Tests for the passive network sniffer.

The sniffer builds on tshark.py, so these tests exercise the orchestration
and the engagement integration, not the capture itself (which needs a NIC).
"""

from services.passive_sniff import PassiveSniffer


def test_parse_hosts_extracts_ips():
    sniffer = PassiveSniffer()
    hosts = sniffer._parse_hosts(
        {"tcp_endpoints": "10.0.0.5  192.168.1.26\n10.0.0.5:443", "udp_endpoints": ""}
    )
    assert "10.0.0.5" in hosts
    assert "192.168.1.26" in hosts


def test_decode_basic_credentials():
    sniffer = PassiveSniffer()
    assert sniffer._decode_basic("Basic YWRtaW46cGFzcw==") == ("admin", "pass")
    assert sniffer._decode_basic("Basic notbase64") is None
    assert sniffer._decode_basic("Basic YWxvbmU=") is None  # no colon


def test_parse_credentials_http_basic():
    sniffer = PassiveSniffer()
    creds = sniffer._parse_credentials(
        {
            "http_basic": "2026-01-01\t10.0.0.5\tBasic YWRtaW46cGFzcw==",
            "ftp": "",
            "telnet": "",
            "smtp": "",
            "snmp": "",
        }
    )
    assert len(creds) == 1
    assert creds[0]["protocol"] == "http_basic"
    assert creds[0]["user"] == "admin"
    assert creds[0]["password"] == "pass"
    assert creds[0]["cwe"] == "CWE-522"


def test_parse_credentials_snmp():
    sniffer = PassiveSniffer()
    creds = sniffer._parse_credentials(
        {
            "http_basic": "",
            "ftp": "",
            "telnet": "",
            "smtp": "",
            "snmp": "2026-01-01\t10.0.0.5\tpublic",
        }
    )
    assert len(creds) == 1
    assert creds[0]["protocol"] == "snmp"
    assert creds[0]["password"] == "public"


def test_build_findings_from_anomalies():
    sniffer = PassiveSniffer()
    findings = sniffer._build_findings(
        creds=[],
        anomalies={
            "syn_scans": "192.168.1.5 80",
            "dns_tunneling": "",
            "unusual_ports": "",
        },
        tls={"weak_protocols": [], "expired_certificates": []},
        arp={"spoofed": {}},
        dns={"long_names": [], "suspicious": []},
    )
    assert any(f["kind"] == "syn_scans" for f in findings)
    assert findings[0]["severity"] == "medium"
    assert findings[0]["technique"] == "T1046"


def test_build_findings_arp_spoof_is_high():
    sniffer = PassiveSniffer()
    findings = sniffer._build_findings(
        creds=[],
        anomalies={},
        tls={"weak_protocols": [], "expired_certificates": []},
        arp={"spoofed": {"192.168.1.1": {"aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"}}},
        dns={"long_names": [], "suspicious": []},
    )
    assert any(f["kind"] == "arp_spoof" for f in findings)
    spoof = next(f for f in findings if f["kind"] == "arp_spoof")
    assert spoof["severity"] == "high"
    assert spoof["cwe"] == "CWE-290"


def test_build_findings_weak_tls():
    sniffer = PassiveSniffer()
    findings = sniffer._build_findings(
        creds=[],
        anomalies={},
        tls={"weak_protocols": ["10.0.0.5"], "expired_certificates": []},
        arp={"spoofed": {}},
        dns={"long_names": [], "suspicious": []},
    )
    assert any(f["kind"] == "weak_tls" for f in findings)


def test_build_findings_cleartext_cred():
    sniffer = PassiveSniffer()
    findings = sniffer._build_findings(
        creds=[
            {"protocol": "ftp", "host": "10.0.0.5", "user": "admin", "password": "pass"}
        ],
        anomalies={},
        tls={"weak_protocols": [], "expired_certificates": []},
        arp={"spoofed": {}},
        dns={"long_names": [], "suspicious": []},
    )
    cred_f = next(f for f in findings if f["kind"] == "cleartext_credential")
    assert cred_f["severity"] == "high"
    assert cred_f["cwe"] == "CWE-522"


def test_ingest_folds_into_engagement(tmp_path):
    from services.engagement import EngagementStore

    store = EngagementStore(tmp_path / "e.db")
    eng = store.create_engagement("lab", ["10.0.0.0/24"])

    sniffer = PassiveSniffer()
    result = sniffer._ingest(
        store,
        eng["id"],
        ["10.0.0.5", "8.8.8.8"],
        [{"protocol": "ftp", "host": "10.0.0.5", "user": "admin", "password": "pass"}],
        [
            {
                "kind": "cleartext_credential",
                "severity": "high",
                "host": "10.0.0.5",
                "detail": "cleartext ftp credential admin:pass",
                "cwe": "CWE-522",
                "technique": "T1078",
            },
        ],
    )
    assert result["added"]["hosts"] == 1  # 8.8.8.8 skipped (out of scope)
    assert result["added"]["credentials"] == 1
    assert result["added"]["findings"] == 1
    assert "8.8.8.8" in result["skipped_out_of_scope"]
    assert store.credentials(eng["id"])[0]["user"] == "admin"
    assert store.vulns(eng["id"])[0]["host"] == "10.0.0.5"


def test_looks_like_ip():
    from services.passive_sniff import _looks_like_ip

    assert _looks_like_ip("192.168.1.26")
    assert not _looks_like_ip("not-an-ip")
    assert not _looks_like_ip("999.999.999.999")


def test_parse_credentials_ftp_telnet():
    sniffer = PassiveSniffer()
    creds = sniffer._parse_credentials(
        {
            "http_basic": "",
            "ftp": "2026-01-01\t10.0.0.5\tUSER\tadmin",
            "telnet": "2026-01-01\t10.0.0.6\tletmein",
            "smtp": "",
            "snmp": "",
        }
    )
    by_proto = {c["protocol"]: c for c in creds}
    assert by_proto["ftp"]["user"] == "admin"
    assert by_proto["ftp"]["password"] is None
    assert by_proto["telnet"]["password"] == "letmein"
    assert by_proto["telnet"]["technique"] == "T1021"


def test_build_findings_skips_empty_cred_and_covers_cert_dns():
    sniffer = PassiveSniffer()
    findings = sniffer._build_findings(
        creds=[{"protocol": "ftp"}],
        anomalies={},
        tls={"weak_protocols": [], "expired_certificates": ["10.0.0.7"]},
        arp={"spoofed": {}},
        dns={"long_names": ["a" * 60 + ".example"], "suspicious": []},
    )
    assert not any(f["kind"] == "cleartext_credential" for f in findings)
    expired = next(f for f in findings if f["kind"] == "expired_certificate")
    assert expired["cwe"] == "CWE-295"
    tunnel = next(f for f in findings if f["kind"] == "dns_tunnel")
    assert len(tunnel["detail"]) < 200
    assert tunnel["technique"] == "T1071"


def test_ingest_skips_out_of_scope_creds_and_findings(tmp_path):
    from services.engagement import EngagementStore

    store = EngagementStore(tmp_path / "e.db")
    eng = store.create_engagement("lab", ["10.0.0.0/24"])

    result = PassiveSniffer()._ingest(
        store,
        eng["id"],
        [],
        [
            {"protocol": "ftp", "host": "8.8.8.8", "user": "admin", "password": "p"},
            {"protocol": "ftp", "host": "", "user": "nohost", "password": "p"},
        ],
        [
            {
                "kind": "weak_tls",
                "severity": "medium",
                "host": "8.8.8.8",
                "detail": "weak cipher",
            }
        ],
    )
    assert result["added"] == {"hosts": 0, "credentials": 0, "findings": 0}
    assert "8.8.8.8" in result["skipped_out_of_scope"]


class _FakeTshark:
    """Deterministic stand-in for TsharkService; no processes, no network."""

    def __init__(self, progress=None):
        self.progress = progress or (lambda msg, pct: None)

    def pcap_stats(self, pcap_file):
        return {"stats": "1 packet"}

    def extract_flows(self, pcap_file):
        return {
            "tcp_endpoints": "10.0.0.5  10.0.0.6",
            "udp_endpoints": "",
        }

    def extract_credentials(self, pcap_file):
        return {
            "http_basic": "2026-01-01\t10.0.0.5\tBasic YWRtaW46cGFzcw==",
            "ftp": "2026-01-01\t10.0.0.5\tUSER\tadmin",
            "telnet": "",
            "snmp": "",
        }

    def detect_anomalies(self, pcap_file):
        return {"syn_scans": "10.0.0.9:22", "dns_tunneling": "", "unusual_ports": ""}

    def extract_files(self, pcap_file, outdir):
        return [{"path": "payload.bin"}]

    def _field_query(self, pcap_file, display_filter, fields):
        if display_filter == "tls.handshake.type == 2":
            return (
                "10.0.0.5\tTLS_RSA_WITH_RC4_128_SHA\n"
                "10.0.0.6\tTLS_AES_256_GCM_SHA384"
            )
        if display_filter == "arp":
            return "10.0.0.1\taa:bb:cc:dd:ee:ff\n10.0.0.1\t11:22:33:44:55:66"
        if display_filter == "dns.qry.name":
            return (
                "10.0.0.5\tshort.example\t1\n"
                f"10.0.0.5\t{'a' * 51}.example\t1\n"
                "10.0.0.5\tpastebin.com\t1"
            )
        return ""

    def capture_live(self, interface, duration, bpf_filter, output):
        return {"success": True, "rc": 0, "stdout": "", "stderr": ""}


def test_analyze_pcap_parses_and_ingests(tmp_path, monkeypatch):
    import services.tshark as tshark
    from services.engagement import EngagementStore

    monkeypatch.setattr(tshark, "TsharkService", _FakeTshark)
    store = EngagementStore(tmp_path / "e.db")
    eng = store.create_engagement("lab", ["10.0.0.0/24"])

    result = PassiveSniffer().analyze_pcap(
        str(tmp_path / "fake.pcap"), eng["id"], store
    )

    assert result["stats"] == "1 packet"
    assert result["parsed_hosts"] == ["10.0.0.5", "10.0.0.6"]
    assert result["tls"]["weak_protocols"] == ["10.0.0.5"]
    assert result["arp"]["spoofed"]["10.0.0.1"] == {
        "11:22:33:44:55:66",
        "aa:bb:cc:dd:ee:ff",
    }
    assert len(result["dns"]["long_names"]) == 1
    assert result["dns"]["suspicious"] == ["pastebin.com"]
    assert result["extracted_files"] == [{"path": "payload.bin"}]
    # Cleartext creds (2), weak TLS (1) and ARP spoof (1) are host-attributed.
    # The hostless SYN-scan and DNS-tunnel findings stay in the result only.
    assert result["ingestion"]["added"]["findings"] == 4
    stored_hosts = {v["host"] for v in store.vulns(eng["id"])}
    assert "network" not in stored_hosts
    assert stored_hosts == {"10.0.0.5", "10.0.0.1"}
    assert store.credentials(eng["id"])


def test_capture_live_success(monkeypatch):
    import services.tshark as tshark

    monkeypatch.setattr(tshark, "TsharkService", _FakeTshark)
    sniffer = PassiveSniffer()
    monkeypatch.setattr(
        sniffer, "analyze_pcap", lambda pcap, engagement_id, store: {"ok": True}
    )

    result = sniffer.capture_live("eth0", duration=1)

    assert result["ok"] is True
    assert result["capture"]["success"] is True


def test_decode_basic_module_level_invalid():
    from services.passive_sniff import _decode_basic

    assert _decode_basic("Basic YWRtaW46cGFzcw==") == ("admin", "pass")
    assert _decode_basic("Basic notbase64") is None
    assert _decode_basic("Basic YWxvbmU=") is None  # valid base64, no colon


def test_capture_live_failure_returns_error(monkeypatch):
    import os

    import services.tshark as tshark

    class _FailCapture(_FakeTshark):
        def capture_live(self, interface, duration, bpf_filter, output):
            return {"success": False, "rc": 2, "stderr": "no such device"}

    monkeypatch.setattr(tshark, "TsharkService", _FailCapture)

    result = PassiveSniffer().capture_live("eth0", duration=1)

    assert result["error"] == "no such device"
    assert not os.path.exists(result["pcap"])
