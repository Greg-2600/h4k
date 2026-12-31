# Deterministic offline tests for h4k/api/services/aircrack.py
import subprocess

from services.aircrack import AircrackRunner, AircrackService


def test_aircrack_service_run_success(monkeypatch):
    class MockProc:
        returncode = 0
        stdout = "aircrack output success"
        stderr = ""

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: MockProc())
    svc = AircrackService()
    res = svc._run(["aircrack-ng", "test.cap"])
    assert res["success"] is True
    assert res["rc"] == 0
    assert "success" in res["stdout"]
    assert res["timed_out"] is False


def test_aircrack_service_run_timeout(monkeypatch):
    def mock_run(*a, **k):
        exc = subprocess.TimeoutExpired(cmd="aircrack-ng", timeout=5)
        exc.stdout = b"partial out"
        exc.stderr = b"partial err"
        raise exc

    monkeypatch.setattr(subprocess, "run", mock_run)
    svc = AircrackService()
    res = svc._run(["aircrack-ng", "test.cap"], timeout=5)
    assert res["success"] is False
    assert res["timed_out"] is True
    assert res["stdout"] == "partial out"
    assert res["stderr"] == "partial err"


def test_aircrack_service_run_filenotfound(monkeypatch):
    def mock_run(*a, **k):
        raise FileNotFoundError()

    monkeypatch.setattr(subprocess, "run", mock_run)
    svc = AircrackService()
    res = svc._run(["aircrack-ng"])
    assert res["success"] is False
    assert res["rc"] == -1
    assert "not installed" in res["stderr"]


def test_aircrack_service_run_generic_exception(monkeypatch):
    def mock_run(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(subprocess, "run", mock_run)
    svc = AircrackService()
    res = svc._run(["aircrack-ng"])
    assert res["success"] is False
    assert res["rc"] == -1
    assert res["stderr"] == "boom"


def test_check_interfaces_parsing(monkeypatch):
    airmon_output = (
        "PHY Interface Driver Chipset\n"
        "phy0 wlan0   mac80211 Intel 3165\n"
        "phy1 wlan1   ath9k_htc Atheros AR9271\n"
        "malformed_line_without_enough_parts\n"
    )
    svc = AircrackService()
    monkeypatch.setattr(
        svc,
        "_run",
        lambda argv, **k: {
            "stdout": airmon_output,
            "stderr": "",
            "rc": 0,
            "success": True,
            "timed_out": False,
        },
    )
    res = svc.check_interfaces()
    assert len(res["interfaces"]) == 2
    assert res["interfaces"][0] == {
        "phy": "phy0",
        "interface": "wlan0",
        "driver": "mac80211",
        "chipset": "Intel 3165",
    }
    assert res["interfaces"][1] == {
        "phy": "phy1",
        "interface": "wlan1",
        "driver": "ath9k_htc",
        "chipset": "Atheros AR9271",
    }


def test_start_monitor(monkeypatch):
    output = "monitor mode enabled on wlan0mon (mac80211 STA)"
    svc = AircrackService()
    monkeypatch.setattr(
        svc,
        "_run",
        lambda argv, **k: {
            "stdout": output,
            "stderr": "",
            "rc": 0,
            "success": True,
            "timed_out": False,
        },
    )
    res = svc.start_monitor("wlan0")
    assert res["success"] is True
    assert res["monitor_interface"] == "wlan0mon"


def test_start_monitor_no_match(monkeypatch):
    output = "some other text without monitor mode"
    svc = AircrackService()
    monkeypatch.setattr(
        svc,
        "_run",
        lambda argv, **k: {
            "stdout": output,
            "stderr": "",
            "rc": 0,
            "success": True,
            "timed_out": False,
        },
    )
    res = svc.start_monitor("wlan0")
    assert res["success"] is True
    assert res["monitor_interface"] is None


def test_stop_monitor(monkeypatch):
    svc = AircrackService()
    monkeypatch.setattr(
        svc,
        "_run",
        lambda argv, **k: {
            "stdout": "stopped",
            "stderr": "",
            "rc": 0,
            "success": True,
            "timed_out": False,
        },
    )
    res = svc.stop_monitor("wlan0mon")
    assert res["success"] is True


def test_scan_networks_empty_and_output(monkeypatch, tmp_path):
    class MockPopen:
        returncode = 0

        def wait(self, timeout=None):
            pass

        def communicate(self):
            return ("scan stdout", "scan stderr")

    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: MockPopen())
    svc = AircrackService()

    # Case 1: no output file generated
    res = svc.scan_networks("wlan0mon", duration=1)
    assert res["networks"] == []
    assert res["raw"]["rc"] == 0

    # Case 2: valid output CSV generated
    csv_file = tmp_path / "testscan-01.csv"
    csv_content = (
        "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, Beacons, # IV, LAN IP, ID-length, ESSID\n"
        "AA:BB:CC:DD:EE:FF, 2026-01-01, 2026-01-01, 6, 54, WPA2, CCMP, PSK, -50, 10, 5, 0.0.0.0, 4, TestNet\n"
        "Station MAC, First time seen, Last time seen, Power, packets, BSSID, Probed ESSIDs\n"
    )
    csv_file.write_text(csv_content, encoding="utf-8")

    res2 = svc.scan_networks("wlan0mon", duration=1, output=str(tmp_path / "testscan"))
    assert len(res2["networks"]) == 1
    net = res2["networks"][0]
    assert net["bssid"] == "AA:BB:CC:DD:EE:FF"
    assert net["essid"] == "TestNet"
    assert net["channel"] == "6"
    assert net["encryption"] == "WPA2"
    assert net["cipher"] == "CCMP"
    assert net["auth"] == "PSK"
    assert net["power"] == "-50"
    assert net["beacons"] == "10"
    assert net["iv"] == "5"


def test_scan_networks_filenotfound(monkeypatch):
    def mock_popen(*a, **k):
        raise FileNotFoundError()

    monkeypatch.setattr(subprocess, "Popen", mock_popen)
    svc = AircrackService()
    res = svc.scan_networks("wlan0mon", duration=1)
    assert res["networks"] == []
    assert res["raw"]["rc"] == -1
    assert "not installed" in res["raw"]["stderr"]


def test_parse_csv_edge_cases():
    # None or non-existent path
    assert AircrackService._parse_csv(None) == []
    assert AircrackService._parse_csv("/nonexistent/path.csv") == []


def test_capture_handshake_success_and_deauth(monkeypatch, tmp_path):
    class MockPopen:
        returncode = 0

        def terminate(self):
            pass

        def wait(self, timeout=None):
            pass

    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: MockPopen())

    cap_file = tmp_path / "handshake-01.cap"

    run_calls = []

    def mock_run(argv, timeout=300):
        run_calls.append(argv)
        if "--deauth" in argv:
            return {"success": True}
        # Simulate handshake appearing after a couple checks
        if len(run_calls) > 2:
            return {"stdout": "WPA (1 handshake)", "success": True}
        return {"stdout": "no handshake yet", "success": True}

    svc = AircrackService()
    monkeypatch.setattr(svc, "_run", mock_run)
    # create cap_file so os.path.exists is True
    cap_file.write_bytes(b"dummy")

    res = svc.capture_handshake(
        "wlan0mon",
        "AA:BB:CC:DD:EE:FF",
        6,
        str(tmp_path / "handshake"),
        duration=5,
        deauth=True,
    )
    assert res["handshake_captured"] is True
    assert res["cap_file"] == str(cap_file)


def test_capture_handshake_filenotfound(monkeypatch):
    def mock_popen(*a, **k):
        raise FileNotFoundError()

    monkeypatch.setattr(subprocess, "Popen", mock_popen)
    svc = AircrackService()
    res = svc.capture_handshake("wlan0mon", "AA:BB:CC:DD:EE:FF", 6, "/tmp/dummy")
    assert res["handshake_captured"] is False
    assert "not installed" in res["error"]


def test_capture_handshake_timeout_no_handshake(monkeypatch, tmp_path):
    class MockPopen:
        returncode = 0

        def terminate(self):
            pass

        def wait(self, timeout=None):
            pass

    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: MockPopen())
    tmp_path / "handshake-01.cap"

    svc = AircrackService()
    monkeypatch.setattr(
        svc,
        "_run",
        lambda argv, timeout=300: {"stdout": "scanning...", "success": True},
    )

    res = svc.capture_handshake(
        "wlan0mon",
        "AA:BB:CC:DD:EE:FF",
        6,
        str(tmp_path / "handshake"),
        duration=0,
        deauth=False,
    )
    assert res["handshake_captured"] is False
    assert res["cap_file"] is None


def test_crack_handshake(monkeypatch):
    svc = AircrackService()
    monkeypatch.setattr(
        svc,
        "_run",
        lambda argv, timeout=3600: {
            "success": True,
            "stdout": "KEY FOUND! [ password123 ]",
        },
    )
    res = svc.crack_handshake(
        "test.cap", wordlist="wordlist.txt", bssid="AA:BB:CC:DD:EE:FF", essid="TestNet"
    )
    assert res["success"] is True
    assert "KEY FOUND" in res["stdout"]


def test_crack_pmkid(monkeypatch):
    svc = AircrackService()
    monkeypatch.setattr(
        svc,
        "_run",
        lambda argv, timeout=3600: {"success": True, "stdout": "PMKID FOUND"},
    )
    res = svc.crack_pmkid("test.cap", wordlist="wordlist.txt")
    assert res["success"] is True
    assert "PMKID FOUND" in res["stdout"]


def test_create_ap(monkeypatch):
    svc = AircrackService()
    monkeypatch.setattr(
        svc, "_run", lambda argv, timeout=10: {"success": True, "stdout": "AP started"}
    )
    res = svc.create_ap("wlan0mon", "RogueAP", channel=11, hidden=True)
    assert res["success"] is True


def test_wps_attack(monkeypatch, tmp_path):
    svc = AircrackService()
    # Path("/usr/bin/reaver").exists() check
    fake_reaver = tmp_path / "reaver"
    fake_reaver.write_text("")
    monkeypatch.setattr("pathlib.Path.exists", lambda p: str(p).endswith("reaver"))
    monkeypatch.setattr(
        svc,
        "_run",
        lambda argv, timeout=7200: {"success": True, "stdout": "WPS PIN found"},
    )
    res = svc.wps_attack("wlan0mon", "AA:BB:CC:DD:EE:FF")
    assert res["success"] is True

    # When reaver doesn't exist
    monkeypatch.setattr("pathlib.Path.exists", lambda p: False)
    res_no = svc.wps_attack("wlan0mon", "AA:BB:CC:DD:EE:FF")
    assert res_no["success"] is False
    assert "not installed" in res_no["error"]


def test_aircrack_runner_full_wpa_assessment(monkeypatch):
    AircrackService()

    # Mock methods on AircrackService used by AircrackRunner
    monkeypatch.setattr(
        AircrackService,
        "start_monitor",
        lambda self, iface: {
            "success": True,
            "monitor_interface": f"{iface}mon",
            "raw": "ok",
        },
    )
    monkeypatch.setattr(
        AircrackService, "stop_monitor", lambda self, iface: {"success": True}
    )
    monkeypatch.setattr(
        AircrackService,
        "scan_networks",
        lambda self, iface, duration=30: {
            "networks": [
                {
                    "bssid": "AA:BB:CC:DD:EE:FF",
                    "essid": "TargetNet",
                    "encryption": "WPA2",
                    "channel": "6",
                },
                {
                    "bssid": "11:22:33:44:55:66",
                    "essid": "OpenNet",
                    "encryption": "OPN",
                    "channel": "1",
                },
            ],
            "raw": {},
        },
    )
    monkeypatch.setattr(
        AircrackService,
        "capture_handshake",
        lambda self, iface, bssid, channel, output, duration=60, deauth=True: {
            "handshake_captured": True,
            "cap_file": f"{output}-01.cap",
        },
    )
    monkeypatch.setattr(
        AircrackService,
        "crack_handshake",
        lambda self, cap, wordlist, bssid, essid: {
            "success": True,
            "stdout": "KEY FOUND! [ secretkey ]",
        },
    )

    runner = AircrackRunner(progress=lambda m, p: None)
    res = runner.full_wpa_assessment(
        "wlan0", target_essid="TargetNet", wordlist="wordlist.txt", capture_duration=1
    )
    assert res["interface"] == "wlan0"
    assert len(res["networks"]) == 2
    assert len(res["handshakes"]) == 1
    hs = res["handshakes"][0]
    assert hs["essid"] == "TargetNet"
    assert hs["handshake_captured"] is True
    assert hs["crack_result"]["success"] is True


def test_aircrack_runner_monitor_fail(monkeypatch):
    monkeypatch.setattr(
        AircrackService,
        "start_monitor",
        lambda self, iface: {
            "success": False,
            "monitor_interface": None,
            "raw": "failed",
        },
    )
    runner = AircrackRunner()
    res = runner.full_wpa_assessment("wlan0")
    assert "error" in res
    assert "failed to start monitor mode" in res["error"]
