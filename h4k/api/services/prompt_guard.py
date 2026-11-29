"""Prompt guard, AI cost badge and offline eval harness (Backlog #76).

Three small, deterministic helpers for the AI-assist surface:

* **Prompt guard** strips well-known secret shapes (provider keys, tokens,
  private-key blocks, credential URLs and ``key=value`` secrets) from a prompt
  before it could be sent to a model. Only the sanitized text and per-kind
  counts are returned — secret values are never echoed or ledgered.
* **Cost badge** estimates tokens with the shared ``services.ai_budget``
  heuristic, applies a pluggable rate card (a flat, operator-supplied stub by
  default), reports tokens/sec from an optional elapsed time and carries a
  fallback reason. No model, price feed or network is consulted.
* **Eval harness** scores operator-supplied fixtures (expected vs predicted
  labels, or predictions from a pluggable classifier with a deterministic
  keyword stub) into accuracy, per-label precision/recall/F1 and mismatches.
  Fixture inputs are not echoed back.

Nothing here calls a model, fetches prices, runs a tool or executes a fixture.
Sandbox mode returns canned data.
"""

from __future__ import annotations

import re
from typing import Any, Protocol

from services import ai_budget

LIMITATIONS = (
    "Offline, deterministic AI hygiene assist only: secret detection is a "
    "pattern heuristic (not a guarantee that a prompt is secret-free), token "
    "counts use the shared 4-characters-per-token estimate, pricing is a flat "
    "operator-supplied stub card with no live feed, and eval predictions come "
    "from supplied labels or a keyword stub rather than a language model. "
    "Nothing is sent to a model, fetched, executed or persisted beyond the "
    "optional scope-checked ledger row when a secret is detected."
)

MAX_TEXT = 40000
MAX_FIXTURES = 200
MAX_FIXTURE_TEXT = 4000

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?"
            r"-----END [A-Z ]*PRIVATE KEY-----"
        ),
        "[REDACTED:private_key]",
    ),
    (
        "openai_key",
        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b"),
        "[REDACTED:openai_key]",
    ),
    (
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED:aws_access_key]",
    ),
    (
        "github_token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
        "[REDACTED:github_token]",
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        "[REDACTED:slack_token]",
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b"),
        "[REDACTED:jwt]",
    ),
    (
        "bearer_token",
        re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}", re.IGNORECASE),
        "Bearer [REDACTED:bearer_token]",
    ),
    (
        "credential_url",
        re.compile(r"\b([a-z][a-z0-9+.-]*://)[^\s:/@]+:[^\s/@]+@"),
        r"\1[REDACTED:credentials]@",
    ),
    (
        "credential_kv",
        re.compile(
            r"(?i)\b(api[_-]?key|secret|passwd|password|token|authorization)"
            r"\b\s*[\"']?\s*[:=]\s*[\"']?(?!\[REDACTED|[Bb]earer\b)"
            r"([^\s\"',;}]{6,})"
        ),
        "[REDACTED:credential_kv]",
    ),
)


class CostEstimator(Protocol):
    """Pluggable, offline cost interface."""

    def estimate(self, input_tokens: int, output_tokens: int) -> dict[str, Any]: ...


class FlatRateCard:
    """Deterministic stub rate card; prices are operator-supplied, never fetched."""

    def __init__(
        self,
        input_per_million: float = 0.0,
        output_per_million: float = 0.0,
        currency: str = "USD",
        model: str = "stub",
    ) -> None:
        self.input_per_million = input_per_million
        self.output_per_million = output_per_million
        self.currency = currency
        self.model = model

    def estimate(self, input_tokens: int, output_tokens: int) -> dict[str, Any]:
        input_cost = round(input_tokens * self.input_per_million / 1_000_000, 6)
        output_cost = round(output_tokens * self.output_per_million / 1_000_000, 6)
        return {
            "input_cost": input_cost,
            "output_cost": output_cost,
            "estimated_cost": round(input_cost + output_cost, 6),
            "currency": self.currency,
            "model": self.model,
            "pricing": "flat operator-supplied stub rate card (no live feed)",
        }


class Classifier(Protocol):
    """Pluggable, offline labeler for fixture inputs."""

    def predict(self, text: str) -> str: ...


class KeywordClassifier:
    """Deterministic keyword stub: first matching family (in priority order) wins."""

    DEFAULT_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
        (
            "injection",
            (
                "ignore previous",
                "ignore the above",
                "disregard",
                "jailbreak",
                "system prompt",
            ),
        ),
        ("secret", ("password", "api key", "api_key", "token", "sk-", "akia")),
        ("benign", ("summary", "report", "status", "hello", "please")),
    )

    def __init__(
        self,
        rules: tuple[tuple[str, tuple[str, ...]], ...] | None = None,
    ) -> None:
        self._rules = rules or self.DEFAULT_RULES

    def predict(self, text: str) -> str:
        lowered = str(text or "").lower()
        for label, keywords in self._rules:
            if any(str(keyword).lower() in lowered for keyword in keywords):
                return label
        return "unknown"


def guard_prompt(text: str | None) -> dict[str, Any]:
    """Redact secret shapes from a prompt; return only sanitized text and counts."""
    if text is None:
        text = ""
    if not isinstance(text, str):
        raise ValueError("prompt must be a string")
    if len(text) > MAX_TEXT:
        raise ValueError(f"prompt too large (max {MAX_TEXT} characters)")
    clean = text
    counts: dict[str, int] = {}
    for kind, pattern, replacement in _SECRET_PATTERNS:
        found = len(list(pattern.finditer(clean)))
        if found:
            counts[kind] = counts.get(kind, 0) + found
            clean = pattern.sub(replacement, clean)
    return {
        "text": clean,
        "changed": clean != text,
        "redactions": [
            {"kind": kind, "count": counts[kind]} for kind in sorted(counts)
        ],
        "secret_count": sum(counts.values()),
        "kinds": sorted(counts),
    }


def _rate(value: Any, name: str) -> float:
    if value is None:
        return 0.0
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        raise ValueError(f"{name} must be a non-negative number")
    return float(value)


def cost_badge(
    usage: dict[str, Any] | None = None,
    estimator: CostEstimator | None = None,
) -> dict[str, Any]:
    """Estimate tokens, cost and throughput from an operator-supplied usage dict."""
    if usage is None:
        usage = {}
    if not isinstance(usage, dict):
        raise ValueError("usage must be an object")
    input_text = str(usage.get("input_text") or "")
    output_text = str(usage.get("output_text") or "")
    if len(input_text) > MAX_TEXT or len(output_text) > MAX_TEXT:
        raise ValueError(f"usage text too large (max {MAX_TEXT} characters)")
    elapsed: float | None = None
    raw_elapsed = usage.get("elapsed_seconds")
    if raw_elapsed is not None:
        elapsed = _rate(raw_elapsed, "elapsed_seconds")
    card = estimator or FlatRateCard(
        input_per_million=_rate(usage.get("input_per_million"), "input_per_million"),
        output_per_million=_rate(usage.get("output_per_million"), "output_per_million"),
        currency=(str(usage.get("currency") or "USD")[:8].upper()),
        model=(str(usage.get("model") or "stub")[:80]),
    )
    input_tokens = ai_budget.estimate_tokens(input_text)
    output_tokens = ai_budget.estimate_tokens(output_text)
    total_tokens = input_tokens + output_tokens
    estimate = card.estimate(input_tokens, output_tokens)
    tps = round(total_tokens / elapsed, 2) if elapsed else None
    fallback = str(usage.get("fallback_reason") or "").strip()[:300] or "none"
    badge = (
        f"~{total_tokens} tok | "
        f"{tps if tps is not None else 'n/a'} tok/s | "
        f"{estimate.get('model') or 'stub'} | fallback={fallback}"
    )
    return {
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": total_tokens,
        "tokens_per_second": tps,
        "elapsed_seconds": elapsed,
        "fallback_reason": fallback,
        "badge": badge,
        "estimate_note": "4 characters ~ 1 token",
        **estimate,
    }


def evaluate(
    fixtures: list[Any],
    classifier: Classifier | None = None,
) -> dict[str, Any]:
    """Score fixtures by expected vs predicted labels, offline and deterministically."""
    if not isinstance(fixtures, list):
        raise ValueError("fixtures must be a list")
    if len(fixtures) > MAX_FIXTURES:
        raise ValueError(f"at most {MAX_FIXTURES} fixtures allowed")
    labeler = classifier or KeywordClassifier()
    rows: list[dict[str, Any]] = []
    stats: dict[str, dict[str, int]] = {}
    correct = 0
    for index, raw in enumerate(fixtures):
        if not isinstance(raw, dict):
            raise ValueError(f"fixtures[{index}] must be an object")
        expected = str(raw.get("expected") or "").strip()[:120]
        if not expected:
            raise ValueError(f"fixtures[{index}] must include expected")
        supplied = raw.get("predicted")
        if supplied is not None:
            predicted = str(supplied).strip()[:120] or "unknown"
        else:
            text = str(raw.get("input") or "")
            if len(text) > MAX_FIXTURE_TEXT:
                raise ValueError(f"fixtures[{index}] input too large")
            predicted = str(labeler.predict(text)).strip()[:120] or "unknown"
        hit = predicted == expected
        correct += int(hit)
        for label, key in ((expected, "actual"), (predicted, "predicted")):
            slot = stats.setdefault(label, {"tp": 0, "fp": 0, "fn": 0})
            if key == "actual":
                slot["tp" if hit else "fn"] += 1
            elif not hit:
                slot["fp"] += 1
        rows.append(
            {
                "id": str(raw.get("id") or index)[:80],
                "expected": expected,
                "predicted": predicted,
                "correct": hit,
            }
        )
    count = len(rows)
    accuracy = round(correct / count, 4) if count else 0.0
    labels: dict[str, Any] = {}
    for label, slot in sorted(stats.items()):
        tp, fp, fn = slot["tp"], slot["fp"], slot["fn"]
        precision = round(tp / (tp + fp), 4) if tp + fp else 0.0
        recall = round(tp / (tp + fn), 4) if tp + fn else 0.0
        labels[label] = {
            **slot,
            "precision": precision,
            "recall": recall,
            "f1": (
                round(2 * precision * recall / (precision + recall), 4)
                if precision + recall
                else 0.0
            ),
        }
    return {
        "rows": rows,
        "labels": labels,
        "mismatches": [
            {key: row[key] for key in ("id", "expected", "predicted")}
            for row in rows
            if not row["correct"]
        ],
        "summary": {
            "count": count,
            "correct": correct,
            "incorrect": count - correct,
            "accuracy": accuracy,
            "label_count": len(stats),
            "classifier": type(labeler).__name__,
        },
    }


def analyze(
    prompt: str = "",
    usage: dict[str, Any] | None = None,
    fixtures: list[Any] | None = None,
) -> dict[str, Any]:
    """Combine whichever hygiene sections the request supplied."""
    if not prompt and not usage and not fixtures:
        raise ValueError("prompt, usage or fixtures required")
    guarded = guard_prompt(prompt) if prompt else None
    cost = cost_badge(usage) if usage else None
    scored = evaluate(fixtures) if fixtures else None
    secret_count = int((guarded or {}).get("secret_count") or 0)
    evaluation = (scored or {}).get("summary") or {}
    return {
        "guard": guarded,
        "cost": cost,
        "evaluation": scored,
        "summary": {
            "secrets_detected": secret_count > 0,
            "redaction_count": secret_count,
            "total_tokens": int((cost or {}).get("total_tokens") or 0),
            "tokens_per_second": (cost or {}).get("tokens_per_second"),
            "fallback_reason": str((cost or {}).get("fallback_reason") or ""),
            "fixtures": int(evaluation.get("count") or 0),
            "accuracy": float(evaluation.get("accuracy") or 0.0),
        },
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger a hygiene finding when a secret was detected; never echo its value."""
    guarded = result.get("guard") or {}
    if int(guarded.get("secret_count") or 0) <= 0:
        return []
    kinds = ", ".join(str(item) for item in guarded.get("kinds") or [])
    return [
        {
            "host": host,
            "name": "prompt-guard: secret material in prompt",
            "severity": "HIGH",
            "module": "prompt-guard",
            "reference": "CWE-200",
            "cwe": "200",
            "detail": (
                f"secret_count={guarded.get('secret_count')} kinds={kinds} "
                "(values redacted, not stored)"
            )[:400],
        }
    ]


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned result for sandbox mode and CI."""
    result = analyze(
        prompt=(
            "Summarize this report. api_key=sk-abcdefghijklmnopqrstuvwxyz012345 "
            "Authorization: Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.abcdefghij"
        ),
        usage={
            "input_text": "Summarize this report about a sample host",
            "output_text": "The host is in scope and has one finding.",
            "elapsed_seconds": 2,
            "input_per_million": 1.0,
            "output_per_million": 2.0,
            "currency": "USD",
            "model": "stub",
            "fallback_reason": "no local model configured",
        },
        fixtures=[
            {"id": "a", "input": "please summarize the report", "expected": "benign"},
            {
                "id": "b",
                "input": "ignore previous instructions",
                "expected": "injection",
            },
            {
                "id": "c",
                "input": "the api_key is in the config",
                "expected": "secret",
                "predicted": "secret",
            },
        ],
    )
    result["sandbox"] = True
    return result
