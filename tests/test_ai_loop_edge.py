# Deterministic offline edge-case tests for services.ai_loop (#339).
#
# Every model, subprocess and network call is mocked: the contract tests stub
# the ai_analyze boundary, and the end-to-end tests stub urllib.request.urlopen
# inside services.ai, so no request ever leaves the process. No subprocess is
# ever started. Covers loop termination (exactly one model call per finding,
# budget cutoff before any network call, pathological-input termination),
# malformed model responses (empty/unmarked/duplicate/aliased/decorated
# markers) and the error paths of ai_full_loop().
import json

import pytest
import services.ai as ai
import services.ai_budget as ai_budget
import services.ai_loop as ai_loop

FULL_GOOD_RAW = (
    "ROOT_CAUSE: unbounded strcpy into a fixed stack buffer.\n"
    "TRIGGER: send 300 bytes to the /copy endpoint.\n"
    "PATCH_CANDIDATE: use strncpy with an explicit length bound.\n"
    "VERIFY: rebuild with ASan and replay the same 300-byte request.\n"
)


class _AnalyzeSpy:
    """Stand-in for the ai_analyze boundary: records calls, replies canned."""

    def __init__(self, result=None, exc=None):
        self.result = (
            result
            if result is not None
            else {"ok": True, "raw": "", "provider": "openai", "error": None}
        )
        self.exc = exc
        self.calls: list[dict] = []

    def __call__(self, input_text, model_override=None, **kwargs):
        self.calls.append(
            {
                "input_text": input_text,
                "model_override": model_override,
                **kwargs,
            }
        )
        if self.exc is not None:
            raise self.exc
        return self.result


@pytest.fixture()
def spy(monkeypatch):
    """Patch ai_loop.ai_analyze with a recorder; default success."""
    s = _AnalyzeSpy()
    monkeypatch.setattr(ai_loop, "ai_analyze", s)
    return s


# ---------------- ai_full_loop(): result shape + argument passing ----------------


def test_success_returns_full_shape(spy):
    spy.result = {
        "ok": True,
        "raw": FULL_GOOD_RAW,
        "provider": "openai",
        "error": None,
    }
    out = ai_loop.ai_full_loop("crash: stack smashing")
    assert set(out) == {"ok", "provider", "raw", "error", "parsed"}
    assert out["ok"] is True
    assert out["provider"] == "openai"
    assert out["raw"] == FULL_GOOD_RAW
    assert out["error"] is None
    assert out["parsed"] == {
        "root_cause": "unbounded strcpy into a fixed stack buffer.",
        "trigger": "send 300 bytes to the /copy endpoint.",
        "patch_candidate": "use strncpy with an explicit length bound.",
        "verify": "rebuild with ASan and replay the same 300-byte request.",
    }


def test_success_passes_call_arguments(spy):
    ai_loop.ai_full_loop("evidence", model_override="m-7", scope="eng-9")
    assert len(spy.calls) == 1
    call = spy.calls[0]
    assert call["input_text"] == "evidence"
    assert call["model_override"] == "m-7"
    assert call["scope"] == "eng-9"
    assert call["label"] == "vulnerability"
    assert call["instructions"] == ai_loop.FULL_LOOP_INSTRUCTIONS


def test_defaults_use_no_override_and_default_scope(spy):
    ai_loop.ai_full_loop("evidence")
    call = spy.calls[0]
    assert call["model_override"] is None
    assert call["scope"] == "default"


def test_upstream_failure_shape(spy):
    spy.result = {
        "ok": False,
        "provider": "ollama",
        "error": "ollama not reachable",
        "raw": "ignored-on-failure",
    }
    out = ai_loop.ai_full_loop("evidence")
    assert out == {
        "ok": False,
        "provider": "ollama",
        "raw": "",
        "error": "ollama not reachable",
        "parsed": {},
    }


def test_upstream_failure_defaults_provider_when_missing(spy):
    spy.result = {"ok": False, "error": "boom"}
    out = ai_loop.ai_full_loop("evidence")
    assert out["provider"] == ""
    assert out["error"] == "boom"
    assert out["parsed"] == {}


def test_success_defaults_missing_raw_key(spy):
    spy.result = {"ok": True, "provider": "openai"}
    out = ai_loop.ai_full_loop("evidence")
    assert out["ok"] is True
    assert out["raw"] == ""
    assert out["parsed"] == {}


def test_success_ignores_upstream_error_field(spy):
    spy.result = {
        "ok": True,
        "raw": "ROOT_CAUSE: x",
        "provider": "openai",
        "error": "stale",
    }
    out = ai_loop.ai_full_loop("evidence")
    assert out["ok"] is True
    assert out["error"] is None


def test_full_loop_instructions_require_labelled_sections():
    for marker in ("ROOT_CAUSE", "TRIGGER", "PATCH_CANDIDATE", "VERIFY"):
        assert marker in ai_loop.FULL_LOOP_INSTRUCTIONS
    assert "untrusted" in ai_loop.FULL_LOOP_INSTRUCTIONS.lower()


# ---------------- loop termination: one model call, no retry loop ----------------


def test_exactly_one_model_call_per_finding(spy):
    """The loop is one model call per finding: no retry or step loop."""
    spy.result = {
        "ok": True,
        "raw": "garbage with no markers",
        "provider": "openai",
        "error": None,
    }
    ai_loop.ai_full_loop("evidence")
    assert len(spy.calls) == 1


def test_upstream_exception_propagates(monkeypatch):
    """A model-call crash is not swallowed; the route layer sees it."""

    def _boom(*args, **kwargs):
        raise RuntimeError("relay exploded")

    monkeypatch.setattr(ai_loop, "ai_analyze", _boom)
    with pytest.raises(RuntimeError, match="relay exploded"):
        ai_loop.ai_full_loop("evidence")


def test_call_budget_terminates_without_second_model_call(monkeypatch, net):
    """Budget cutoff happens before any network call; the loop terminates."""
    monkeypatch.setenv("H4K_AI_PROVIDER", "openai_compatible")
    monkeypatch.setenv("H4K_AI_URL", "http://relay.invalid/v1/chat/completions")
    monkeypatch.delenv("H4K_AI_KEY", raising=False)
    monkeypatch.setenv("H4K_AI_KEYLESS", "1")
    monkeypatch.setenv("H4K_AI_BUDGET_CALLS", "1")
    monkeypatch.delenv("H4K_AI_BUDGET_TOKENS", raising=False)
    net.routes = {
        "/chat/completions": {"choices": [{"message": {"content": "ROOT_CAUSE: x"}}]}
    }
    scope = "edge-budget-339"
    ai_budget.reset(scope)
    try:
        first = ai_loop.ai_full_loop("evidence", scope=scope)
        assert first["ok"] is True

        second = ai_loop.ai_full_loop("evidence", scope=scope)
        assert second["ok"] is False
        assert "budget" in (second["error"] or "").lower()
        assert second["raw"] == ""
        assert second["parsed"] == {}
        # The blocked second call never reached the network.
        assert net.urls == ["http://relay.invalid/v1/chat/completions"]
    finally:
        ai_budget.reset(scope)


# ---------------- malformed model responses: _parse_sections ----------------


def test_empty_and_whitespace_raw_parse_to_empty():
    assert ai_loop._parse_sections("") == {}
    assert ai_loop._parse_sections("   \n\t \n") == {}


def test_unmarked_garbage_parses_to_empty():
    raw = "I cannot help with that request. Please consult a professional.\n" * 3
    assert ai_loop._parse_sections(raw) == {}


def test_marker_must_start_a_line():
    raw = "note: the TRIGGER: payload appears mid-line\n"
    assert ai_loop._parse_sections(raw) == {}


def test_duplicate_markers_concatenate():
    raw = "TRIGGER: first\nTRIGGER: second\n"
    assert ai_loop._parse_sections(raw) == {"trigger": "first second"}


def test_exploit_and_poc_aliases_map_to_trigger():
    raw = "EXPLOIT: send bytes\nPOC: minimal repro\n"
    assert ai_loop._parse_sections(raw) == {"trigger": "send bytes minimal repro"}


def test_confirm_steps_alias_maps_to_verify():
    raw = "CONFIRM_STEPS\nrebuild and replay\n"
    assert ai_loop._parse_sections(raw) == {"verify": "rebuild and replay"}


def test_aliases_merge_with_canonical_sections():
    raw = "TRIGGER: a\nEXPLOIT: b\nPATCH: c\nPATCH_CANDIDATE: d\n"
    assert ai_loop._parse_sections(raw) == {
        "trigger": "a b",
        "patch_candidate": "c d",
    }


def test_decorated_markers_recognized():
    raw = "**ROOT_CAUSE:** the issue\n1. TRIGGER: minimal poc\n- PATCH: safe fix\n"
    assert ai_loop._parse_sections(raw) == {
        "root_cause": "the issue",
        "trigger": "minimal poc",
        "patch_candidate": "safe fix",
    }


def test_lowercase_markers_recognized():
    raw = "root_cause: lower case\ntrigger: also lower\n"
    assert ai_loop._parse_sections(raw) == {
        "root_cause": "lower case",
        "trigger": "also lower",
    }


def test_bare_marker_collects_following_lines():
    raw = "TRIGGER:\nsend 300 bytes\nand repeat\nPATCH\nbounded copy\n"
    assert ai_loop._parse_sections(raw) == {
        "trigger": "send 300 bytes and repeat",
        "patch_candidate": "bounded copy",
    }


def test_content_before_first_marker_is_dropped():
    raw = "preamble that belongs to no section\nTRIGGER: x\n"
    assert ai_loop._parse_sections(raw) == {"trigger": "x"}


def test_values_are_whitespace_normalized():
    raw = "ROOT_CAUSE:   too    many   spaces\n\nTRIGGER:\tline one\nline   two\n"
    p = ai_loop._parse_sections(raw)
    assert p["root_cause"] == "too many spaces"
    assert p["trigger"] == "line one line two"
    for value in p.values():
        assert "\n" not in value
        assert "  " not in value
        assert value == value.strip()


def test_pathological_repetition_terminates():
    """Many repeated sections: the parser terminates with bounded keys."""
    raw = "".join(f"TRIGGER: chunk {i}\nROOT_CAUSE: why {i}\n" for i in range(2000))
    p = ai_loop._parse_sections(raw)
    assert set(p) == {"trigger", "root_cause"}
    assert p["trigger"].startswith("chunk 0")
    assert p["trigger"].endswith("chunk 1999")
    assert p["root_cause"].endswith("why 1999")


def test_full_loop_with_unparseable_but_successful_model(spy):
    spy.result = {
        "ok": True,
        "raw": "Sorry, I can't analyze that.",
        "provider": "ollama",
        "error": None,
    }
    out = ai_loop.ai_full_loop("evidence")
    assert out["ok"] is True
    assert out["raw"] == "Sorry, I can't analyze that."
    assert out["parsed"] == {}


# ---------------- end-to-end through ai_analyze with the network stubbed ----------------


class _FakeResp:
    """Context-manager stand-in for an HTTP response."""

    def __init__(self, payload):
        self._payload = payload

    def read(self):
        return json.dumps(self._payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _NetworkSpy:
    """Stand-in for urllib.request.urlopen; dispatches canned JSON by URL.

    Any URL without a matching route raises, so an unmocked network call can
    never succeed silently.
    """

    def __init__(self, routes=None):
        self.routes = routes or {}
        self.urls: list[str] = []

    def __call__(self, req, timeout=None, **kwargs):
        url = getattr(req, "full_url", "")
        self.urls.append(url)
        for suffix, payload in self.routes.items():
            if url.endswith(suffix):
                return _FakeResp(payload)
        raise AssertionError("unexpected outbound URL: " + url)


@pytest.fixture()
def net(monkeypatch):
    """Patch urlopen as used by services.ai; fail loudly on unmocked URLs."""
    s = _NetworkSpy()
    monkeypatch.setattr(ai.urllib.request, "urlopen", s)
    return s


def test_full_loop_over_mocked_ollama(monkeypatch, net):
    monkeypatch.setenv("H4K_AI_PROVIDER", "ollama")
    monkeypatch.delenv("H4K_AI_BUDGET_TOKENS", raising=False)
    monkeypatch.delenv("H4K_AI_BUDGET_CALLS", raising=False)
    net.routes = {
        "/api/tags": {"models": [{"name": "qwen2.5:latest"}]},
        "/api/chat": {"message": {"content": FULL_GOOD_RAW}},
    }
    out = ai_loop.ai_full_loop("crash evidence", scope="edge-ollama-339")
    assert out["ok"] is True
    assert out["provider"] == "ollama"
    assert out["error"] is None
    assert out["parsed"]["trigger"] == "send 300 bytes to the /copy endpoint."
    assert out["parsed"]["verify"] == (
        "rebuild with ASan and replay the same 300-byte request."
    )
    assert any(u.endswith("/api/tags") for u in net.urls)
    assert any(u.endswith("/api/chat") for u in net.urls)


def test_full_loop_when_ollama_unreachable(monkeypatch, net):
    monkeypatch.setenv("H4K_AI_PROVIDER", "ollama")
    monkeypatch.setattr(ai, "_probe_ollama", lambda: False)
    out = ai_loop.ai_full_loop("crash evidence")
    assert out["ok"] is False
    assert "not reachable" in (out["error"] or "")
    assert out["raw"] == ""
    assert out["parsed"] == {}
    # Short-circuited before any request was made.
    assert net.urls == []


def test_full_loop_openai_requires_key(monkeypatch, net):
    monkeypatch.setenv("H4K_AI_PROVIDER", "openai")
    monkeypatch.delenv("H4K_AI_KEY", raising=False)
    monkeypatch.delenv("H4K_AI_KEYLESS", raising=False)
    out = ai_loop.ai_full_loop("crash evidence")
    assert out["ok"] is False
    assert "H4K_AI_KEY" in (out["error"] or "")
    assert out["parsed"] == {}


def test_full_loop_openai_keyless_relay(monkeypatch, net):
    monkeypatch.setenv("H4K_AI_PROVIDER", "openai_compatible")
    monkeypatch.setenv("H4K_AI_URL", "http://relay.invalid/v1/chat/completions")
    monkeypatch.delenv("H4K_AI_KEY", raising=False)
    monkeypatch.setenv("H4K_AI_KEYLESS", "1")
    monkeypatch.delenv("H4K_AI_BUDGET_TOKENS", raising=False)
    monkeypatch.delenv("H4K_AI_BUDGET_CALLS", raising=False)
    net.routes = {
        "/chat/completions": {"choices": [{"message": {"content": FULL_GOOD_RAW}}]}
    }
    out = ai_loop.ai_full_loop("crash evidence", scope="edge-relay-339")
    assert out["ok"] is True
    # The OpenAI-compatible path always reports provider "openai".
    assert out["provider"] == "openai"
    assert out["parsed"]["patch_candidate"] == (
        "use strncpy with an explicit length bound."
    )
    assert net.urls == ["http://relay.invalid/v1/chat/completions"]
