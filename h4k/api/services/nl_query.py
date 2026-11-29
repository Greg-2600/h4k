"""Offline natural-language graph questions + similar-bug search (Backlog #75).

Two read-only helpers for the engagement graph, both deterministic and
offline:

* **NL graph questions** translate a small, documented set of natural-language
  questions ("how many hosts are in scope?", "which hosts run ssh?", "is
  10.10.10.42 in scope?") into structured lookups over the engagement context.
  The parser is intent + entity heuristics, not a language model: an
  unrecognised question returns a low-confidence answer that lists the
  supported shapes instead of inventing one.
* **Similar-bug search** ranks candidate findings against a target finding
  using a deterministic hashed bag-of-words "embedding" (stable BLAKE2b token
  hashing, not a model) plus transparent signals: shared terms, same CWE,
  same host/service, same severity. It is the offline stand-in for an
  embedding search and exposes a pluggable ``Embedder`` interface so a real
  local model could be dropped in later without changing callers.

Neither helper calls a model, touches the network, executes a tool or writes
to the engagement store. Answers never echo credential passwords or other
secret material: the context only carries host/service/user metadata.
Sandbox mode returns canned, deterministic results.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from typing import Any, Protocol

LIMITATIONS = (
    "Offline, deterministic heuristics only: NL questions are matched against a "
    "fixed intent/entity grammar (not a language model), and similar-bug scores "
    "come from a hashed bag-of-words embedding plus transparent metadata signals "
    "(shared terms, CWE, host, service, severity), not a trained model. Answers "
    "are read-only, never include credential passwords, and an unrecognised "
    "question is reported as unsupported rather than guessed."
)

MAX_TEXT = 40000
MAX_QUESTION = 500

_STOPWORDS = {
    "a",
    "an",
    "and",
    "are",
    "as",
    "at",
    "be",
    "by",
    "do",
    "does",
    "for",
    "from",
    "has",
    "have",
    "how",
    "i",
    "in",
    "is",
    "it",
    "me",
    "my",
    "of",
    "on",
    "or",
    "our",
    "show",
    "the",
    "their",
    "there",
    "these",
    "this",
    "to",
    "was",
    "what",
    "when",
    "where",
    "which",
    "who",
    "why",
    "with",
}

_HOST_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_PORT_RE = re.compile(r"(?:\bport\s+|:)(\d{1,5})\b", re.IGNORECASE)
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_SEVERITIES = ("critical", "high", "medium", "low", "info")
_SERVICE_ALIASES = {
    "web": {"http", "https", "http-alt"},
    "website": {"http", "https"},
    "db": {"mysql", "postgresql", "mssql", "mongodb", "redis"},
    "database": {"mysql", "postgresql", "mssql", "mongodb", "redis"},
    "remote": {"rdp", "ms-wbt-server", "vnc"},
    "file": {"smb", "microsoft-ds", "nfs", "ftp"},
}

SUPPORTED_QUESTIONS = [
    "how many hosts/services/credentials/vulns/shares are there?",
    "which hosts run <service>?",
    "what services are exposed on <host>?",
    "is <host> in scope?",
    "show verified credentials / which credentials pivot across hosts?",
    "what are the crown jewels?",
    "show <severity> vulnerabilities / vulnerabilities on <host>",
    "what shares are exposed?",
]


class Embedder(Protocol):
    """Minimal pluggable text embedder interface."""

    name: str

    def embed(self, text: str) -> list[float]:  # pragma: no cover - protocol
        ...

    def similarity(self, a: str, b: str) -> float:  # pragma: no cover - protocol
        ...


class HashedEmbedder:
    """Deterministic hashed bag-of-words embedding (no model, no network)."""

    name = "hashed-bow-v1"

    def __init__(self, dim: int = 256) -> None:
        self.dim = max(32, int(dim))

    def _tokens(self, text: str) -> list[str]:
        return _tokens(text)

    def embed(self, text: str) -> list[float]:
        vector = [0.0] * self.dim
        counts = Counter(self._tokens(text))
        for token, count in counts.items():
            digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
            value = int.from_bytes(digest, "big")
            index = value % self.dim
            sign = 1.0 if (value >> 63) & 1 else -1.0
            vector[index] += sign * (1.0 + math.log(count))
        norm = math.sqrt(sum(v * v for v in vector))
        if norm:
            vector = [v / norm for v in vector]
        return vector

    def similarity(self, a: str, b: str) -> float:
        va = self.embed(a)
        vb = self.embed(b)
        return max(0.0, min(1.0, sum(x * y for x, y in zip(va, vb, strict=False))))


DEFAULT_EMBEDDER: Embedder = HashedEmbedder()


def _tokens(text: str) -> list[str]:
    return [
        token
        for token in _TOKEN_RE.findall(str(text or "").lower())
        if token not in _STOPWORDS and len(token) > 1
    ]


def _text(value: Any, limit: int = 400) -> str:
    return str(value or "").strip()[:limit]


def _cwe(value: Any) -> str:
    match = re.search(r"(\d{1,5})", str(value or ""))
    return match.group(1) if match else ""


def _norm(value: Any) -> str:
    return _text(value, 200).lower()


# ---------------------------------------------------------------------------
# Context building
# ---------------------------------------------------------------------------


def build_context(
    graph: dict[str, Any] | None,
    vulns: list[dict[str, Any]] | None = None,
    objectives: list[dict[str, Any]] | None = None,
    scope: list[str] | None = None,
) -> dict[str, Any]:
    """Normalise the store graph + extras into a read-only answer context."""
    graph = graph or {}
    nodes = [dict(n) for n in (graph.get("nodes") or []) if isinstance(n, dict)]
    edges = [dict(e) for e in (graph.get("edges") or []) if isinstance(e, dict)]

    services: list[dict[str, Any]] = []
    for edge in edges:
        if edge.get("type") != "service":
            continue
        services.append(
            {
                "host": _text(edge.get("source")),
                "port": int(edge.get("port") or 0),
                "service": _text(edge.get("service")),
            }
        )
    services.sort(key=lambda s: (s["host"], s["port"]))

    by_host: dict[str, list[dict[str, Any]]] = {}
    for svc in services:
        by_host.setdefault(svc["host"], []).append(svc)
    hosts: list[dict[str, Any]] = []
    for node in nodes:
        host = _text(node.get("id") or node.get("label"))
        hosts.append(
            {
                "host": host,
                "os": _text(node.get("os")),
                "vendor": _text(node.get("vendor")),
                "services": by_host.get(host, []),
            }
        )
    hosts.sort(key=lambda h: h["host"])

    creds: dict[tuple[str, str], dict[str, Any]] = {}
    pivots: list[dict[str, Any]] = []
    for edge in edges:
        etype = edge.get("type")
        if etype == "credential":
            key = (_text(edge.get("user")), _text(edge.get("service")))
            entry = creds.setdefault(
                key,
                {
                    "user": key[0],
                    "service": key[1],
                    "verified": True,
                    "hosts": [],
                },
            )
            source = _text(edge.get("source"))
            if source and source not in entry["hosts"]:
                entry["hosts"].append(source)
        elif etype == "pivot":
            pivots.append(
                {
                    "user": _text(edge.get("user")),
                    "service": _text(edge.get("service")),
                    "source": _text(edge.get("source")),
                    "reaches": sorted(_text(h) for h in (edge.get("reaches") or [])),
                }
            )
    credentials = []
    for entry in creds.values():
        entry["hosts"] = sorted(entry["hosts"])
        credentials.append(entry)
    credentials.sort(key=lambda c: (c["user"], c["service"]))
    pivots.sort(key=lambda p: (p["user"], p["service"], p["source"]))

    return {
        "hosts": hosts,
        "services": services,
        "credentials": credentials,
        "pivots": pivots,
        "shares": [dict(s) for s in (graph.get("shares") or []) if isinstance(s, dict)],
        "summary": dict(graph.get("summary") or {}),
        "vulns": [dict(v) for v in (vulns or []) if isinstance(v, dict)],
        "objectives": [dict(o) for o in (objectives or []) if isinstance(o, dict)],
        "scope": [str(s) for s in (scope or [])],
    }


# ---------------------------------------------------------------------------
# Natural-language graph questions
# ---------------------------------------------------------------------------


def _host_in_question(question: str, context: dict[str, Any]) -> str:
    match = _HOST_RE.search(question)
    if match:
        return match.group(0)
    lowered = question.lower()
    for host in context.get("hosts", []):
        name = _text(host.get("host"))
        if name and name.lower() in lowered:
            return name
    return ""


def _service_in_question(question: str, context: dict[str, Any]) -> set[str]:
    lowered = question.lower()
    known = {_text(s.get("service")).lower() for s in context.get("services", [])}
    known.discard("")
    found: set[str] = set()
    for alias, names in _SERVICE_ALIASES.items():
        if re.search(rf"\b{re.escape(alias)}\b", lowered):
            found.update(names)
    for name in known:
        if re.search(rf"\b{re.escape(name)}\b", lowered):
            found.add(name)
    return found


def _severity_in_question(question: str) -> str:
    lowered = question.lower()
    for severity in _SEVERITIES:
        if re.search(rf"\b{severity}\b", lowered):
            return severity
    return ""


def _port_in_question(question: str) -> int:
    match = _PORT_RE.search(question)
    return int(match.group(1)) if match else 0


def _wants_count(question: str) -> bool:
    return bool(
        re.search(r"\b(how many|how much|count|number of|total)\b", question.lower())
    )


def _safe_vuln(vuln: dict[str, Any]) -> dict[str, Any]:
    return {
        "host": _text(vuln.get("host")),
        "name": _text(vuln.get("name") or vuln.get("title")),
        "severity": _text(vuln.get("severity")),
        "cwe": _text(vuln.get("cwe")),
        "source": _text(vuln.get("source")),
    }


def _safe_share(share: dict[str, Any]) -> dict[str, Any]:
    return {
        "host": _text(share.get("host")),
        "name": _text(share.get("name") or share.get("share")),
        "access": _text(share.get("access") or share.get("permissions")),
    }


def _safe_objective(obj: dict[str, Any]) -> dict[str, Any]:
    return {
        "host": _text(obj.get("host")),
        "label": _text(obj.get("label")),
        "kind": _text(obj.get("kind")),
        "criticality": _text(obj.get("criticality")),
        "value": _text(obj.get("value")),
    }


def _counts(context: dict[str, Any]) -> dict[str, int]:
    summary = context.get("summary") or {}
    return {
        "hosts": int(summary.get("assets") or len(context.get("hosts", []))),
        "services": int(summary.get("services") or len(context.get("services", []))),
        "credentials": int(
            summary.get("credentials") or len(context.get("credentials", []))
        ),
        "verified_credentials": int(
            summary.get("verified_credentials")
            or len([c for c in context.get("credentials", []) if c.get("verified")])
        ),
        "vulns": int(summary.get("vulns") or len(context.get("vulns", []))),
        "shares": len(context.get("shares", [])),
        "objectives": int(
            summary.get("objectives") or len(context.get("objectives", []))
        ),
    }


def _hosts_with_service(
    context: dict[str, Any], services: set[str]
) -> list[dict[str, Any]]:
    if not services:
        return list(context.get("hosts", []))
    wanted = {s.lower() for s in services}
    return [
        host
        for host in context.get("hosts", [])
        if any(_text(s.get("service")).lower() in wanted for s in host["services"])
    ]


def answer_question(
    question: str, context: dict[str, Any], limit: int = 10
) -> dict[str, Any]:
    """Answer a supported graph question over a prebuilt context."""
    question = _text(question, MAX_QUESTION)
    if not question:
        raise ValueError("question required")
    limit = max(1, min(int(limit or 10), 50))
    lowered = question.lower()
    host = _host_in_question(question, context)
    services = _service_in_question(question, context)
    severity = _severity_in_question(question)
    port = _port_in_question(question)
    counts = _counts(context)
    wants_count = _wants_count(question)

    def result(
        intent: str,
        text: str,
        data: dict[str, Any] | None = None,
        citations: list[dict[str, Any]] | None = None,
        confidence: str = "high",
    ) -> dict[str, Any]:
        return {
            "question": question,
            "intent": intent,
            "answer": text,
            "data": data or {},
            "citations": citations or [],
            "confidence": confidence,
            "limitations": LIMITATIONS,
            "sandbox": False,
        }

    # Scope questions -------------------------------------------------------
    scope_question = (
        "in scope" in lowered
        or "authorized" in lowered
        or "authorised" in lowered
        or "scope" in lowered
    ) and not (wants_count and not host)
    if scope_question:
        if host:
            inside = _host_in_scope(host, context.get("scope", []))
            verdict = "is" if inside else "is NOT"
            return result(
                "scope_check",
                f"{host} {verdict} inside the authorized scope.",
                {"host": host, "in_scope": inside, "scope": context.get("scope", [])},
                [{"type": "host", "id": host}],
            )
        return result(
            "list_scope",
            f"The engagement declares {len(context.get('scope', []))} scope "
            "entr" + ("y" if len(context.get("scope", [])) == 1 else "ies") + ".",
            {"scope": context.get("scope", [])},
        )

    # Crown jewels / objectives --------------------------------------------
    if "crown" in lowered or "objective" in lowered or "crown jewel" in lowered:
        objectives = [_safe_objective(o) for o in context.get("objectives", [])]
        return result(
            "list_objectives",
            f"Found {len(objectives)} declared objective(s).",
            {"objectives": objectives[:limit], "count": len(objectives)},
            [{"type": "objective", "id": o["host"]} for o in objectives[:limit]],
        )

    # Credentials / pivots --------------------------------------------------
    if "pivot" in lowered or "lateral" in lowered:
        pivots = context.get("pivots", [])
        data = {"pivots": pivots[:limit], "count": len(pivots)}
        return result(
            "pivot_credentials",
            f"Found {len(pivots)} verified credential(s) that pivot across hosts.",
            data,
            [{"type": "pivot", "id": f"{p['user']}@{p['service']}"} for p in pivots],
        )
    if "credential" in lowered or "creds" in lowered or "login" in lowered:
        creds = context.get("credentials", [])
        if "verified" in lowered:
            creds = [c for c in creds if c.get("verified")]
        safe = [
            {
                "user": c.get("user", ""),
                "service": c.get("service", ""),
                "verified": bool(c.get("verified")),
                "hosts": c.get("hosts", []),
            }
            for c in creds
        ]
        if wants_count:
            return result(
                "count_credentials",
                f"There are {len(safe)} credential(s) "
                f"({counts['verified_credentials']} verified).",
                {"count": len(safe), "verified": counts["verified_credentials"]},
            )
        return result(
            "list_credentials",
            f"Found {len(safe)} credential(s); passwords are never shown.",
            {"credentials": safe[:limit], "count": len(safe)},
            [{"type": "credential", "id": f"{c['user']}@{c['service']}"} for c in safe],
        )

    # Shares ----------------------------------------------------------------
    if "share" in lowered or "smb" in lowered:
        shares = [_safe_share(s) for s in context.get("shares", [])]
        if host:
            shares = [s for s in shares if s["host"] == host]
        if wants_count:
            return result(
                "count_shares",
                f"Found {len(shares)} share(s).",
                {"count": len(shares)},
            )
        return result(
            "list_shares",
            f"Found {len(shares)} share(s).",
            {"shares": shares[:limit], "count": len(shares)},
            [{"type": "share", "id": s["name"]} for s in shares[:limit]],
        )

    # Vulnerabilities -------------------------------------------------------
    if (
        "vuln" in lowered
        or "vulnerab" in lowered
        or "cve" in lowered
        or "finding" in lowered
    ):
        vulns = [_safe_vuln(v) for v in context.get("vulns", [])]
        if host:
            vulns = [v for v in vulns if v["host"] == host]
        if severity:
            vulns = [v for v in vulns if v["severity"].lower() == severity]
        if wants_count:
            return result(
                "count_vulns",
                f"Found {len(vulns)} matching vulnerability(ies).",
                {"count": len(vulns), "severity": severity, "host": host},
            )
        return result(
            "list_vulns",
            f"Found {len(vulns)} matching vulnerability(ies).",
            {"vulns": vulns[:limit], "count": len(vulns)},
            [{"type": "vuln", "id": f"{v['host']}:{v['name']}"} for v in vulns[:limit]],
        )

    # Services / ports ------------------------------------------------------
    if (
        "service" in lowered
        or "port" in lowered
        or "exposed" in lowered
        or "listen" in lowered
    ):
        if host:
            rows = [
                s
                for s in context.get("services", [])
                if s["host"] == host
                and (not services or s["service"].lower() in services)
                and (not port or s["port"] == port)
            ]
            label = f"on {host}"
        else:
            rows = [
                s
                for s in context.get("services", [])
                if (not services or s["service"].lower() in services)
                and (not port or s["port"] == port)
            ]
            label = "matching the filter"
        if wants_count:
            return result(
                "count_services",
                f"Found {len(rows)} service(s) {label}.",
                {"count": len(rows), "host": host, "services": sorted(services)},
            )
        return result(
            "list_services",
            f"Found {len(rows)} service(s) {label}.",
            {"services": rows[:limit], "count": len(rows)},
            [
                {"type": "service", "id": f"{s['host']}:{s['port']}"}
                for s in rows[:limit]
            ],
        )

    # Hosts -----------------------------------------------------------------
    if (
        "host" in lowered
        or "asset" in lowered
        or "machine" in lowered
        or "target" in lowered
    ):
        hosts = _hosts_with_service(context, services)
        if host:
            hosts = [h for h in hosts if h["host"] == host]
        if wants_count:
            return result(
                "count_hosts",
                f"Found {len(hosts)} host(s).",
                {"count": len(hosts), "services": sorted(services)},
            )
        rows = [
            {
                "host": h["host"],
                "os": h["os"],
                "vendor": h["vendor"],
                "services": h["services"],
            }
            for h in hosts
        ]
        return result(
            "list_hosts",
            f"Found {len(rows)} host(s).",
            {"hosts": rows[:limit], "count": len(rows)},
            [{"type": "host", "id": h["host"]} for h in rows[:limit]],
        )

    return result(
        "unsupported",
        "I could not map that question to a supported graph query. Try: "
        + "; ".join(SUPPORTED_QUESTIONS),
        {"supported": SUPPORTED_QUESTIONS, "counts": counts},
        confidence="low",
    )


def _host_in_scope(host: str, scope: list[str]) -> bool:
    import ipaddress

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return any(host == str(entry) for entry in scope)
    for entry in scope:
        try:
            if address in ipaddress.ip_network(str(entry), strict=False):
                return True
        except ValueError:
            continue
    return False


def sandbox_answer() -> dict[str, Any]:
    """Canned deterministic answer for sandbox mode."""
    return {
        "question": "how many hosts are in scope?",
        "intent": "count_hosts",
        "answer": "Found 3 host(s).",
        "data": {"count": 3, "services": []},
        "citations": [
            {"type": "host", "id": "10.10.10.5"},
            {"type": "host", "id": "10.10.10.9"},
            {"type": "host", "id": "10.10.10.42"},
        ],
        "confidence": "high",
        "limitations": LIMITATIONS,
        "sandbox": True,
    }


# ---------------------------------------------------------------------------
# Similar-bug search
# ---------------------------------------------------------------------------

_TEXT_KEYS = (
    "title",
    "name",
    "description",
    "summary",
    "detail",
    "cwe",
    "severity",
    "host",
    "service",
    "port",
    "technology",
    "file",
    "path",
)


def _finding_text(finding: dict[str, Any]) -> str:
    parts: list[str] = []
    for key in _TEXT_KEYS:
        value = finding.get(key)
        if isinstance(value, (list, tuple, set)):
            parts.extend(_text(v) for v in value)
        elif value not in (None, ""):
            parts.append(_text(value))
    return " ".join(parts)[:MAX_TEXT]


def _shared_terms(a: str, b: str) -> list[str]:
    ta = set(_tokens(a))
    tb = set(_tokens(b))
    return sorted(ta & tb)[:8]


def _similarity(
    target: dict[str, Any],
    candidate: dict[str, Any],
    embedder: Embedder,
) -> dict[str, Any]:
    target_text = _finding_text(target)
    candidate_text = _finding_text(candidate)
    text_score = embedder.similarity(target_text, candidate_text)
    target_cwe = _cwe(target.get("cwe"))
    candidate_cwe = _cwe(candidate.get("cwe"))
    cwe_match = bool(target_cwe and target_cwe == candidate_cwe)
    target_host = _norm(target.get("host"))
    candidate_host = _norm(candidate.get("host"))
    host_match = bool(target_host and target_host == candidate_host)
    target_service = _norm(target.get("service"))
    candidate_service = _norm(candidate.get("service"))
    service_match = bool(target_service and target_service == candidate_service)
    target_sev = _norm(target.get("severity"))
    candidate_sev = _norm(candidate.get("severity"))
    severity_match = bool(target_sev and target_sev == candidate_sev)

    score = (
        0.5 * text_score
        + 0.3 * (1.0 if cwe_match else 0.0)
        + 0.1 * (1.0 if host_match else 0.0)
        + 0.05 * (1.0 if service_match else 0.0)
        + 0.05 * (1.0 if severity_match else 0.0)
    )
    reasons = []
    shared = _shared_terms(target_text, candidate_text)
    if cwe_match:
        reasons.append(f"same CWE ({target_cwe})")
    if host_match:
        reasons.append(f"same host ({target_host})")
    if service_match:
        reasons.append(f"same service ({target_service})")
    if severity_match:
        reasons.append(f"same severity ({target_sev})")
    if shared:
        reasons.append("shared terms: " + ", ".join(shared))
    return {
        "score": round(min(1.0, max(0.0, score)), 4),
        "text_similarity": round(text_score, 4),
        "cwe_match": cwe_match,
        "host_match": host_match,
        "service_match": service_match,
        "severity_match": severity_match,
        "shared_terms": shared,
        "reasons": reasons,
    }


def find_similar(
    target: dict[str, Any],
    candidates: list[Any],
    limit: int = 10,
    threshold: float = 0.0,
    embedder: Embedder | None = None,
) -> dict[str, Any]:
    """Rank candidate findings by deterministic similarity to ``target``."""
    if not isinstance(target, dict) or not target:
        raise ValueError("target finding required")
    if not isinstance(candidates, list):
        raise ValueError("candidates must be a list")
    if not 0.0 <= float(threshold) <= 1.0:
        raise ValueError("threshold must be between 0 and 1")
    limit = max(1, min(int(limit or 10), 50))
    embedder = embedder or DEFAULT_EMBEDDER

    matches = []
    for index, candidate in enumerate(candidates):
        if not isinstance(candidate, dict):
            raise ValueError(f"candidates[{index}] must be an object")
        detail = _similarity(target, candidate, embedder)
        if detail["score"] < float(threshold):
            continue
        matches.append(
            {
                "index": index,
                "host": _text(candidate.get("host")),
                "name": _text(candidate.get("name") or candidate.get("title")),
                "severity": _text(candidate.get("severity")),
                "cwe": _text(candidate.get("cwe")),
                **detail,
            }
        )
    matches.sort(key=lambda m: (-m["score"], m["host"], m["name"], m["index"]))
    top = matches[:limit]
    return {
        "target": {
            "host": _text(target.get("host")),
            "name": _text(target.get("name") or target.get("title")),
            "severity": _text(target.get("severity")),
            "cwe": _text(target.get("cwe")),
        },
        "matches": top,
        "summary": {
            "candidate_count": len(candidates),
            "matched": len(matches),
            "returned": len(top),
            "threshold": float(threshold),
            "top_score": top[0]["score"] if top else 0.0,
        },
        "embedder": getattr(embedder, "name", "custom"),
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def sandbox_similar() -> dict[str, Any]:
    """Canned deterministic similar-bug result for sandbox mode."""
    return {
        "target": {
            "host": "10.10.10.9",
            "name": "SQL injection in login",
            "severity": "high",
            "cwe": "CWE-89",
        },
        "matches": [
            {
                "index": 0,
                "host": "10.10.10.9",
                "name": "SQL injection in search",
                "severity": "high",
                "cwe": "CWE-89",
                "score": 0.9,
                "text_similarity": 0.5,
                "cwe_match": True,
                "host_match": True,
                "service_match": False,
                "severity_match": True,
                "shared_terms": ["injection", "sql"],
                "reasons": ["same CWE (89)", "same host (10.10.10.9)"],
            }
        ],
        "summary": {
            "candidate_count": 1,
            "matched": 1,
            "returned": 1,
            "threshold": 0.0,
            "top_score": 0.9,
        },
        "embedder": DEFAULT_EMBEDDER.name,
        "limitations": LIMITATIONS,
        "sandbox": True,
    }
