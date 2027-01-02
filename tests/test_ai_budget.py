# Tests for AI budget accounting, limits, reset behavior, and edge cases.
import time

import services.ai_budget as ai_budget


def setup_function():
    ai_budget.reset_for_tests()


class FakeClock:
    """Deterministic monotonic/time source; the budget must ignore time."""

    def __init__(self, start: float = 1_000.0):
        self.now = start

    def time(self):
        return self.now

    def monotonic(self):
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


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


def test_token_budget_exact_boundary(monkeypatch):
    """Exactly at the token budget is allowed; one token past it is not."""
    monkeypatch.setenv("H4K_AI_BUDGET_TOKENS", "10")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "0")

    # Note: record() bills input + output; the empty default output still
    # estimates 1 token. Spend 7 (6 input + 1 empty output), leaving 3.
    ai_budget.record("exact", input_text="x" * 24)  # 24 chars -> 6 tokens
    assert ai_budget.status("exact")["scopes"]["exact"]["tokens"] == 7

    # 7 + 3 == 10: exactly at budget, still allowed.
    chk = ai_budget.check("exact", "12345678901234")
    assert chk["allowed"] is True
    assert chk["estimated_input_tokens"] == 3
    assert chk["reason"] == ""

    # Spend the rest (2 input + 1 empty output) so usage sits exactly at 10.
    ai_budget.record("exact", input_text="123456789")
    assert ai_budget.status("exact")["scopes"]["exact"]["tokens"] == 10

    # Now any further 1-token estimate is just past the budget: denied.
    chk = ai_budget.check("exact", "z")
    assert chk["allowed"] is False
    assert chk["estimated_input_tokens"] == 1
    assert chk["reason"] == "AI token budget would be exceeded (10+1/10)"


def test_token_budget_just_past_with_oversized_input(monkeypatch):
    monkeypatch.setenv("H4K_AI_BUDGET_TOKENS", "5")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "0")

    chk = ai_budget.check("big", "x" * 400)  # 400 chars -> 100 tokens
    assert chk["allowed"] is False
    assert chk["reason"] == "AI token budget would be exceeded (0+100/5)"


def test_call_budget_just_past(monkeypatch):
    """Exactly at the call cap is denied; the counter keeps rising past it."""
    monkeypatch.setenv("H4K_AI_BUDGET_TOKENS", "0")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "2")

    ai_budget.record("calls", input_text="a")
    assert ai_budget.check("calls", "a")["allowed"] is True
    ai_budget.record("calls", input_text="a")

    # At cap (2/2): denied with an exact, stable message.
    chk = ai_budget.check("calls", "a")
    assert chk["allowed"] is False
    assert chk["reason"] == "AI call budget exhausted (2/2)"

    # record() does not enforce the budget, so spend continues past the cap
    # and the message still reports the true counts.
    ai_budget.record("calls", input_text="a")
    chk2 = ai_budget.check("calls", "a")
    assert chk2["allowed"] is False
    assert chk2["reason"] == "AI call budget exhausted (3/2)"
    # Stable across repeated checks (no state drift).
    assert ai_budget.check("calls", "a")["reason"] == chk2["reason"]


def test_call_budget_exhaustion_takes_priority_in_reason(monkeypatch):
    """When both budgets are blown, the reason names the call exhaustion."""
    monkeypatch.setenv("H4K_AI_BUDGET_TOKENS", "1")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "1")

    ai_budget.record("both", input_text="xxxxx")  # 5 tokens > 1
    chk = ai_budget.check("both", "y")
    assert chk["allowed"] is False
    assert chk["reason"] == "AI call budget exhausted (1/1)"


def test_zero_and_negative_budgets_mean_unlimited(monkeypatch):
    monkeypatch.setenv("H4K_AI_BUDGET_TOKENS", "0")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "-3")

    tokens, calls = ai_budget._limits()
    assert tokens == 0 and calls == 0  # negative clamps to 0 = unlimited

    ai_budget.record("free", input_text="x" * 400)
    chk = ai_budget.check("free", "x" * 400)
    assert chk["allowed"] is True
    assert chk["max_calls"] == 0 and chk["max_tokens"] == 0


def test_negative_token_budget_is_unlimited(monkeypatch):
    monkeypatch.setenv("H4K_AI_BUDGET_TOKENS", "-1")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "2")

    tokens, calls = ai_budget._limits()
    assert tokens == 0 and calls == 2

    # 101 tokens is far past any real budget, but negative tokens = unlimited.
    ai_budget.record("neg-tok", input_text="x" * 400)
    assert ai_budget.check("neg-tok", "y")["allowed"] is True
    # The call cap is still enforced even with unlimited tokens.
    ai_budget.record("neg-tok", input_text="y")
    assert ai_budget.check("neg-tok", "y")["allowed"] is False


def test_empty_and_none_inputs_estimate_one_token(monkeypatch):
    monkeypatch.setenv("H4K_AI_BUDGET_TOKENS", "2")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "0")

    assert ai_budget.estimate_tokens("") == 1
    chk = ai_budget.check("empty", "")
    assert chk["estimated_input_tokens"] == 1
    assert chk["allowed"] is True

    # record with both texts empty still bills 1 + 1 tokens.
    ai_budget.record("empty")
    assert ai_budget.status("empty")["scopes"]["empty"]["tokens"] == 2

    # 2 tokens spent == 2-token budget: any further single-token check fails.
    assert ai_budget.check("empty", "")["allowed"] is False


def test_reset_boundaries_with_fake_clock(monkeypatch):
    """Budgets never expire on their own; reset works at any clock value."""
    clock = FakeClock()
    monkeypatch.setattr(time, "time", clock.time)
    monkeypatch.setattr(time, "monotonic", clock.monotonic)
    monkeypatch.setenv("H4K_AI_BUDGET_TOKENS", "4")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "1")

    # 12 chars -> 3 tokens, plus 1 for the empty default output = 4 total.
    ai_budget.record("clk", input_text="x" * 12)  # 4 tokens, 1 call

    # Exactly at both caps: denied now...
    assert ai_budget.check("clk", "x")["allowed"] is False

    # ...and still denied far into the future (no time-based decay).
    clock.advance(86_400 * 365)
    assert ai_budget.check("clk", "x")["allowed"] is False
    assert ai_budget.status("clk")["scopes"]["clk"] == {
        "calls": 1,
        "tokens": 4,
    }

    # A reset at an arbitrary clock value reopens the budget cleanly.
    clock.advance(7)
    st = ai_budget.reset("clk")
    assert st["scopes"] == {}
    assert ai_budget.check("clk", "x")["allowed"] is True


def test_reset_boundaries_edge_cases(monkeypatch):
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "2")

    # Resetting an unknown scope is a harmless no-op.
    st = ai_budget.reset("never-used")
    assert st["scopes"] == {}

    # Resetting an unknown scope does not touch other scopes.
    ai_budget.record("kept", input_text="a")  # 1 input + 1 empty output
    ai_budget.reset("other")
    assert ai_budget.status()["scopes"] == {"kept": {"calls": 1, "tokens": 2}}

    # Resetting the implicit "default" scope works like any other name.
    ai_budget.record(None, input_text="a")  # coerced to "default"
    assert "default" in ai_budget.status()["scopes"]
    ai_budget.reset(None)
    assert "default" not in ai_budget.status()["scopes"]

    # After a full reset, usage accounting restarts from zero.
    ai_budget.record("post", input_text="ab")
    ai_budget.reset()
    st = ai_budget.record("post", input_text="ab")
    assert st["scopes"]["post"] == {"calls": 1, "tokens": 2}


def test_error_messages_are_stable_and_exact(monkeypatch):
    """Reason strings are deterministic, including numeric details."""
    # Token-limited phase: unlimited calls, 8-token budget.
    monkeypatch.setenv("H4K_AI_BUDGET_TOKENS", "8")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "0")

    ai_budget.record("msg", input_text="x" * 20)  # 5 + 1 empty output = 6

    token_msg = ai_budget.check("msg", "123456789012")  # 3 tokens > 8-6
    assert token_msg["reason"] == "AI token budget would be exceeded (6+3/8)"

    # Call-limited phase: fresh state, unlimited tokens, 1-call budget.
    ai_budget.reset("msg")
    monkeypatch.setenv("H4K_AI_BUDGET_TOKENS", "0")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "1")
    ai_budget.record("msg", input_text="x")
    call_msg = ai_budget.check("msg", "x")
    assert call_msg["reason"] == "AI call budget exhausted (1/1)"
    assert token_msg["reason"] != call_msg["reason"]


def test_scope_truncation_merges_counters():
    prefix = "b" * 120
    long_a = prefix + "-a"
    long_b = prefix + "-b"

    ai_budget.record(long_a, input_text="x")  # 1 + 1 empty output each
    ai_budget.record(long_b, input_text="x")

    # Both truncate to the same 120-char scope, so counters merge.
    st = ai_budget.status()
    assert list(st["scopes"]) == [prefix]
    assert st["scopes"][prefix] == {"calls": 2, "tokens": 4}


def test_status_without_scope_lists_all_sorted(monkeypatch):
    monkeypatch.setenv("H4K_AI_BUDGET_TOKENS", "100")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "10")

    ai_budget.record("zeta", input_text="a")
    ai_budget.record("alpha", input_text="a")
    st = ai_budget.status()
    assert list(st["scopes"]) == ["alpha", "zeta"]
    assert st["max_tokens"] == 100
    assert st["max_calls"] == 10
    assert "in-memory" in st["estimate"]


def test_reset_for_tests_clears_everything():
    ai_budget.record("leftover", input_text="a")
    ai_budget.reset_for_tests()
    assert ai_budget.status()["scopes"] == {}
