import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from schemas import CustomRuleRequest
from services import semgrep


def _stub_subprocess(monkeypatch, action):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return action(argv, kwargs)

    monkeypatch.setattr(semgrep, "subprocess", SimpleNamespace(run=fake_run))
    monkeypatch.setattr(semgrep, "_semgrep_bin", lambda: "semgrep")
    return calls


def _write_output(argv, payload):
    out_file = Path(argv[argv.index("-o") + 1])
    out_file.write_text(json.dumps(payload), encoding="utf-8")
    return SimpleNamespace(stdout="", stderr="", returncode=0)


def _out_path(argv):
    return Path(argv[argv.index("-o") + 1])


def _rule_request(**overrides):
    values = {
        "rule_id": "my-rule",
        "name": "Demo rule",
        "severity": "high",
        "languages": ["python"],
        "pattern": "eval(...)",
        "message": "Danger: eval",
        "test_code": "eval(user_input)",
    }
    values.update(overrides)
    return CustomRuleRequest(**values)


def test_semgrep_bin_prefers_venv_binary(tmp_path, monkeypatch):
    binary = tmp_path / "bin" / "semgrep"
    binary.parent.mkdir()
    binary.touch()
    monkeypatch.setattr(semgrep, "sys", SimpleNamespace(prefix=str(tmp_path)))
    monkeypatch.setattr(
        semgrep, "shutil", SimpleNamespace(which=lambda name: pytest.fail("PATH used"))
    )
    assert semgrep._semgrep_bin() == str(binary)


def test_semgrep_bin_falls_back_to_path_and_bare_name(tmp_path, monkeypatch):
    monkeypatch.setattr(semgrep, "sys", SimpleNamespace(prefix=str(tmp_path)))
    monkeypatch.setattr(
        semgrep, "shutil", SimpleNamespace(which=lambda name: "/usr/bin/semgrep")
    )
    assert semgrep._semgrep_bin() == "/usr/bin/semgrep"
    monkeypatch.setattr(semgrep, "shutil", SimpleNamespace(which=lambda name: None))
    assert semgrep._semgrep_bin() == "semgrep"


def test_cwe_from_non_dict_metadata_and_uppercase_key():
    assert semgrep._cwe_from("bad metadata", "sast-semgrep-sql") == "CWE-89"
    assert semgrep._cwe_from({"CWE": "CWE-22 traversal"}, "x") == "CWE-22"


def test_rule_id_from_check_id_message_and_fallback():
    assert semgrep._rule_id("rules.python.eval", "") == "sast-semgrep-eval"
    assert semgrep._rule_id("", "Use gets() here") == "sast-semgrep-use"
    assert semgrep._rule_id("", "???") == "sast-semgrep-semgrep"


def test_scan_semgrep_maps_json_results(tmp_path, monkeypatch):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "offline.yml").write_text("rules: []", encoding="utf-8")
    monkeypatch.setattr(semgrep, "OFFLINE_RULES", rules_dir)
    message = "x" * 250
    payload = {
        "results": [
            {
                "check_id": "rules.python.eval",
                "path": "a.py",
                "start": {"line": 3},
                "end": {"line": 4},
                "extra": {
                    "severity": "ERROR",
                    "message": "  " + message + "  ",
                    "metadata": {"tags": ["CWE-95: Eval"]},
                },
            },
            {
                "check_id": "",
                "path": "b.py",
                "extra": {
                    "severity": "WARNING",
                    "message": "gets() called",
                    "metadata": {},
                },
            },
            {
                "check_id": "rules.misc.r2",
                "path": "c.py",
                "start": {"line": 9},
                "extra": {"severity": "UNKNOWN", "message": "???"},
            },
        ]
    }
    calls = _stub_subprocess(
        monkeypatch, lambda argv, kwargs: _write_output(argv, payload)
    )

    findings = semgrep.scan_semgrep(tmp_path / "src")

    assert len(findings) == 3
    first = findings[0]
    assert first.check_id == "rules.python.eval"
    assert first.severity == "high"
    assert (first.path, first.line, first.end_line) == ("a.py", 3, 4)
    assert first.message == "x" * 200
    assert (first.rule_id, first.cwe) == ("sast-semgrep-eval", "CWE-95")
    second = findings[1]
    assert (second.severity, second.line, second.end_line) == ("medium", 0, 0)
    assert (second.rule_id, second.cwe) == ("sast-semgrep-gets", "CWE-120")
    third = findings[2]
    assert (third.severity, third.end_line, third.cwe) == ("medium", 9, "CWE-710")
    argv = calls[0][0]
    assert "--config" in argv and str(rules_dir) in argv
    assert "--no-rewrite-rule-ids" in argv
    assert argv[-1] == str(tmp_path / "src")
    assert not _out_path(argv).exists()


def test_scan_semgrep_without_bundled_rules_uses_default_registry(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(semgrep, "OFFLINE_RULES", tmp_path / "absent")
    calls = _stub_subprocess(
        monkeypatch, lambda argv, kwargs: _write_output(argv, {"results": []})
    )

    assert semgrep.scan_semgrep(tmp_path) == []
    argv = calls[0][0]
    assert "--config" not in argv
    assert argv[:4] == ["semgrep", "scan", "--json", "--quiet"]


def test_scan_semgrep_without_binary_returns_empty_and_cleans_temp(
    tmp_path, monkeypatch
):
    def fail(argv, kwargs):
        raise FileNotFoundError("semgrep")

    calls = _stub_subprocess(monkeypatch, fail)

    assert semgrep.scan_semgrep(tmp_path) == []
    assert not _out_path(calls[0][0]).exists()


def test_scan_semgrep_adds_venv_bin_to_path(tmp_path, monkeypatch):
    fake_prefix = tmp_path / "venv"
    monkeypatch.setattr(semgrep, "sys", SimpleNamespace(prefix=str(fake_prefix)))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    calls = _stub_subprocess(
        monkeypatch, lambda argv, kwargs: _write_output(argv, {"results": []})
    )

    assert semgrep.scan_semgrep(tmp_path) == []
    assert calls[0][1]["env"]["PATH"].startswith(str(fake_prefix / "bin") + os.pathsep)


@pytest.mark.parametrize("raw", ["not json", None])
def test_scan_semgrep_handles_bad_or_missing_json(tmp_path, monkeypatch, raw):
    def action(argv, kwargs):
        out_file = _out_path(argv)
        if raw is None:
            out_file.unlink()
        else:
            out_file.write_text(raw, encoding="utf-8")
        return SimpleNamespace(stdout="", stderr="", returncode=1)

    calls = _stub_subprocess(monkeypatch, action)

    assert semgrep.scan_semgrep(tmp_path) == []
    assert not _out_path(calls[0][0]).exists()


def test_test_rule_validates_and_cleans_temp(monkeypatch):
    captured = {}
    results = [{"check_id": "my-rule", "extra": {"severity": "ERROR"}}]

    def action(argv, kwargs):
        rule_file = Path(argv[argv.index("--config") + 1])
        test_file = Path(argv[-1])
        captured["rule"] = yaml.safe_load(rule_file.read_text(encoding="utf-8"))
        captured["temp"] = rule_file.parent
        captured["test_name"] = test_file.name
        captured["test_code"] = test_file.read_text(encoding="utf-8")
        return SimpleNamespace(
            stdout=json.dumps({"results": results}), stderr="", returncode=0
        )

    _stub_subprocess(monkeypatch, action)

    out = semgrep.test_rule(_rule_request())

    assert out == {
        "ok": True,
        "matched": True,
        "results": results,
        "rule_id": "my-rule",
    }
    assert captured["rule"] == {
        "rules": [
            {
                "id": "my-rule",
                "languages": ["python"],
                "message": "Danger: eval",
                "severity": "HIGH",
                "pattern": "eval(...)",
            }
        ]
    }
    assert captured["test_name"] == "test.py"
    assert captured["test_code"] == "eval(user_input)"
    assert not captured["temp"].exists()


def test_test_rule_adds_venv_bin_to_path(tmp_path, monkeypatch):
    fake_prefix = tmp_path / "venv"
    monkeypatch.setattr(semgrep, "sys", SimpleNamespace(prefix=str(fake_prefix)))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    calls = _stub_subprocess(
        monkeypatch,
        lambda argv, kwargs: SimpleNamespace(
            stdout='{"results": []}', stderr="", returncode=0
        ),
    )

    assert semgrep.test_rule(_rule_request())["matched"] is False
    assert calls[0][1]["env"]["PATH"].startswith(str(fake_prefix / "bin") + os.pathsep)


def test_test_rule_reports_no_match(monkeypatch):
    _stub_subprocess(
        monkeypatch,
        lambda argv, kwargs: SimpleNamespace(
            stdout='{"results": []}', stderr="", returncode=0
        ),
    )

    out = semgrep.test_rule(_rule_request())

    assert out == {"ok": True, "matched": False, "results": [], "rule_id": "my-rule"}


def test_test_rule_without_binary_returns_error_and_cleans_temp(monkeypatch):
    captured = {}

    def fail(argv, kwargs):
        captured["temp"] = Path(argv[argv.index("--config") + 1]).parent
        raise FileNotFoundError("semgrep")

    _stub_subprocess(monkeypatch, fail)

    assert semgrep.test_rule(_rule_request()) == {
        "ok": False,
        "error": "semgrep not installed",
    }
    assert not captured["temp"].exists()


def test_test_rule_reports_semgrep_error_and_cleans_temp(monkeypatch):
    captured = {}

    def action(argv, kwargs):
        captured["temp"] = Path(argv[argv.index("--config") + 1]).parent
        return SimpleNamespace(stdout="not json", stderr="E:" + "x" * 400, returncode=1)

    _stub_subprocess(monkeypatch, action)

    out = semgrep.test_rule(_rule_request())

    assert out == {"ok": False, "error": "E:" + "x" * 298}
    assert not captured["temp"].exists()


@pytest.mark.parametrize(
    ("languages", "extension"),
    [
        (["python"], "py"),
        (["python", "javascript"], "py"),
        (["javascript"], "js"),
        (["js"], "js"),
        (["c"], "c"),
        (["rust"], "py"),
    ],
)
def test_ext_for_language(languages, extension):
    assert semgrep._ext_for(_rule_request(languages=languages)) == extension
