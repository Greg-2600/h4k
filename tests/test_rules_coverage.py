"""Edge-branch coverage for the custom-rule library.

The happy path lives in ``test_rules_and_secrets.py``; these tests pin the
failure and filtering branches of the store and the regex fallback. Nothing
here shells out or touches the bundled ``data/custom_rules.json``: the store
path is always isolated in ``tmp_path`` and the tree sweep is local.
"""

from __future__ import annotations

import builtins
from pathlib import Path

import pytest
from services import rules


@pytest.fixture()
def rule_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "custom_rules.json"
    monkeypatch.setattr(rules, "RULES_FILE", path)
    return path


def test_missing_store_lists_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(rules, "RULES_FILE", tmp_path / "absent.json")
    assert rules.list_rules() == []


@pytest.mark.parametrize(
    "payload",
    [
        "{not json",
        '[{"rule_id": "r1"}',  # truncated array
        "",  # empty file
    ],
)
def test_corrupt_store_lists_empty(rule_store, payload):
    rule_store.write_text(payload, encoding="utf-8")
    assert rules.list_rules() == []


@pytest.mark.parametrize("rule", [{}, {"pattern": ""}, {"pattern": None}])
def test_run_rule_without_pattern_is_a_noop(rule, tmp_path):
    (tmp_path / "app.py").write_text("eval(user)\n", encoding="utf-8")
    assert rules.run_rule_via_regex(rule, tmp_path) == []


def test_run_rule_skips_directories_and_excluded_trees(tmp_path):
    source = tmp_path / "src"
    (source / "node_modules" / "pkg").mkdir(parents=True)
    (source / "__pycache__").mkdir()
    (source / "app.py").write_text("x = EVAL(user)\n", encoding="utf-8")
    (source / "node_modules" / "pkg" / "index.js").write_text(
        "eval(user)\n", encoding="utf-8"
    )
    (source / "__pycache__" / "cached.py").write_text("eval(user)\n", encoding="utf-8")

    hits = rules.run_rule_via_regex({"rule_id": "r1", "pattern": r"eval\("}, tmp_path)

    assert [(h["file"], h["line"]) for h in hits] == [("src/app.py", 1)]
    assert hits[0]["code"] == "x = EVAL(user)"  # case-insensitive match


def test_run_rule_reports_one_hit_per_matching_line(tmp_path):
    (tmp_path / "app.py").write_text(
        "first = eval(a)\nsecond = eval(b) + eval(c)\nclean = 1\n",
        encoding="utf-8",
    )

    hits = rules.run_rule_via_regex({"pattern": r"eval\("}, tmp_path)

    assert [h["line"] for h in hits] == [1, 2]
    assert hits[0]["rule_id"] == "custom"
    assert hits[0]["severity"] == "medium"


def test_run_rule_continues_past_unreadable_files(tmp_path, monkeypatch):
    (tmp_path / "good.py").write_text("eval(user)\n", encoding="utf-8")
    (tmp_path / "bad.py").write_text("eval(user)\n", encoding="utf-8")
    real_open = builtins.open

    def guarded_open(file, *args, **kwargs):
        if Path(file).name == "bad.py":
            raise OSError("permission denied")
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", guarded_open)
    hits = rules.run_rule_via_regex({"pattern": r"eval\("}, tmp_path)

    assert [Path(h["file"]).name for h in hits] == ["good.py"]
