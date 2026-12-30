# Tests for AI budget accounting, limits, reset behavior, and edge cases.
import services.ai_budget as ai_budget


def setup_function():
    ai_budget.reset_for_tests()


def test_estimate_tokens():
    assert ai_budget.estimate_tokens("") == 1
    assert ai_budget.estimate_tokens("a") == 1
    assert ai_budget.estimate_tokens("1234") == 1
    assert ai_budget.estimate_tokens("12345678") == 2
    assert ai_budget.estimate_tokens(None) == 1


def test_limits_parsing(monkeypatch):
    monkeypatch.setenv("H4K_AI_BUDGET_TOKENS", "100")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "5")
    tokens, calls = ai_budget._limits()
    assert tokens == 100
    assert calls == 5

    # Zero or negative inputs, invalid values
    monkeypatch.setenv("H4K_AI_BUDGET_TOKENS", "-50")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "invalid")
    tokens, calls = ai_budget._limits()
    assert tokens == 0
    assert calls == 0


def test_scope_formatting():
    assert ai_budget._scope("") == "default"
    assert ai_budget._scope(None) == "default"
    assert ai_budget._scope("custom-scope") == "custom-scope"
    # Long scope name gets truncated to 120 chars
    long_name = "a" * 150
    assert len(ai_budget._scope(long_name)) == 120


def test_budget_accounting_within_limits(monkeypatch):
    monkeypatch.setenv("H4K_AI_BUDGET_TOKENS", "10")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "2")

    # Initial check
    chk = ai_budget.check("eng-1", "hello")
    assert chk["allowed"] is True
    assert chk["calls"] == 0
    assert chk["tokens"] == 0
    assert chk["max_calls"] == 2
    assert chk["max_tokens"] == 10
    assert chk["reason"] == ""

    ai_budget.record("eng-1", input_text="hello", output_text="world")
    st = ai_budget.status("eng-1")
    assert st["scopes"]["eng-1"]["calls"] == 1
    assert st["scopes"]["eng-1"]["tokens"] == 2

    # Second check
    chk2 = ai_budget.check("eng-1", "test")
    assert chk2["allowed"] is True
    assert chk2["calls"] == 1
    assert chk2["tokens"] == 2


def test_budget_at_and_over_calls_limit(monkeypatch):
    monkeypatch.setenv("H4K_AI_BUDGET_TOKENS", "0")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "1")

    # First call allowed
    assert ai_budget.check("eng-2", "hi")["allowed"] is True
    ai_budget.record("eng-2", input_text="hi")

    # Now at calls limit (1/1)
    chk = ai_budget.check("eng-2", "hi")
    assert chk["allowed"] is False
    assert "AI call budget exhausted" in chk["reason"]


def test_budget_at_and_over_tokens_limit(monkeypatch):
    monkeypatch.setenv("H4K_AI_BUDGET_TOKENS", "3")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "0")

    # "12345678" -> len = 8 -> estimate = 2 tokens
    assert ai_budget.check("eng-3", "12345678")["allowed"] is True
    ai_budget.record("eng-3", input_text="12345678")  # adds 2 tokens

    chk = ai_budget.check("eng-3", "12345678")
    assert chk["allowed"] is False
    assert "AI token budget would be exceeded" in chk["reason"]


def test_reset_behavior_with_fixed_clock(monkeypatch):
    monkeypatch.setenv("H4K_AI_BUDGET_TOKENS", "100")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "10")

    ai_budget.record("scope-a", input_text="test")
    ai_budget.record("scope-b", input_text="test")

    st = ai_budget.status()
    assert "scope-a" in st["scopes"]
    assert "scope-b" in st["scopes"]

    # Reset specific scope
    ai_budget.reset("scope-a")
    st_after = ai_budget.status()
    assert "scope-a" not in st_after["scopes"]
    assert "scope-b" in st_after["scopes"]

    # Global reset
    ai_budget.reset()
    st_global = ai_budget.status()
    assert st_global["scopes"] == {}
