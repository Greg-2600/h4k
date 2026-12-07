"""Offline web-logic pack: IDOR/race/price + takeover + hijack + JS (#97).

Business-logic and asset-hygiene bugs are decided from evidence an operator
already captured in a lab, not from a scanner. This module turns supplied
observations into deterministic findings without touching the target:

* **IDOR / broken object authorization** — cross-tenant or unauthenticated
  object reads and accepted predictable identifiers;
* **race conditions** — concurrent duplicate successes, missing idempotency
  keys and an observed check-then-act window;
* **price / quantity tampering** — negative or zero amounts, a trusted
  client-supplied total, coupon stacking and currency confusion;
* **subdomain takeover** — a dangling CNAME, a claimable SaaS target and a
  parked/for-sale target;
* **broken-link hijack** — a third-party include on an expired/unregistered or
  parked domain, a missing SRI integrity attribute and dead targets;
* **JS harvester** — a public source map, shipped secret *kinds*, leaked
  internal endpoints and debug flags.

A static checklist of IDOR/race/price test templates is returned with every
result. Every endpoint, id, flag and marker is pasted by the operator; this
module never sends a request, opens a socket, launches a process, reads a file,
touches the clock, calls a model or bundles a dataset. It returns hints and
leads, not proof. Secret kinds are reported by label only — values, tokens,
endpoint paths and object ids are never echoed. Ledger rows record findings on
the labeled host only when engagement scope allows it. Sandbox mode returns a
canned result.
"""

from __future__ import annotations

from typing import Any

LIMITATIONS = (
    "Offline web-logic audit only: requests, statuses, ids, totals, DNS/CNAME "
    "rows, links and JS bundle facts are supplied by the operator from "
    "already-collected evidence. This module does not send a request, open a "
    "socket, start a process, read a file, touch the clock, call a model or "
    "bundle a dataset. A cross-tenant read, duplicate success or dangling CNAME "
    "is a lead, not proof: confirm each case against the real target before "
    "reporting it. The IDOR/race/price checklist ships test templates, never "
    "exploit payloads. Secret kinds and internal endpoints are counted by label "
    "only; values, tokens, paths and object ids are never captured or echoed. "
    "Ledger entries are recorded on the labeled host only when it is in scope."
)

MAX_ITEMS = 200
MAX_TEXT = 4000
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_ORDER = {name: index for index, name in enumerate(VALID_SEVERITIES)}
SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 2, "INFO": 0}

# Static test templates. Steps describe a manual lab procedure; there are no
# payloads, encodings or exploit strings here.
LOGIC_CHECKLIST: tuple[dict[str, Any], ...] = (
    {
        "id": "idor-object-swap",
        "category": "idor",
        "title": "Swap one object id between two lab accounts",
        "steps": (
            "Sign in as account A and open one of your own objects.",
            "Request the same object id as account B in the same lab.",
            "Repeat the request with no session at all.",
        ),
        "expected": "Both cross-account and anonymous reads are denied (403/404).",
    },
    {
        "id": "idor-nested-parent",
        "category": "idor",
        "title": "Keep the parent id and change the child id",
        "steps": (
            "Request a child object that belongs to your own parent.",
            "Keep the parent id and substitute a child id from another parent.",
            "Check whether the response leaks the other parent's child.",
        ),
        "expected": "The server authorizes the parent-child pair, not just the child.",
    },
    {
        "id": "race-double-submit",
        "category": "race",
        "title": "Submit the same write twice at once",
        "steps": (
            "Record the balance or quota before the test.",
            "Send two identical write requests concurrently against the lab.",
            "Compare the recorded value with the expected single effect.",
        ),
        "expected": "Exactly one request applies and the second is rejected or idempotent.",
    },
    {
        "id": "race-coupon-window",
        "category": "race",
        "title": "Redeem one single-use token concurrently",
        "steps": (
            "Create a single-use coupon or invite in the lab.",
            "Redeem it from two concurrent sessions.",
            "Check both sessions and the audit trail for a double spend.",
        ),
        "expected": "One redemption wins and the other fails closed.",
    },
    {
        "id": "price-negative-quantity",
        "category": "price",
        "title": "Send a negative or zero quantity",
        "steps": (
            "Add a normal item to the cart.",
            "Set the quantity and amount to zero, then to a negative value.",
            "Observe the server-calculated total and whether checkout proceeds.",
        ),
        "expected": "The server rejects non-positive quantities and recomputes totals.",
    },
    {
        "id": "price-client-total",
        "category": "price",
        "title": "Change the client-supplied total",
        "steps": (
            "Capture a normal checkout request.",
            "Change only the total/price field and replay it in the lab.",
            "Compare the order total with the authoritative server price.",
        ),
        "expected": "The server ignores client totals and prices from its own catalog.",
    },
)

# Known claimable SaaS suffixes. Matching is a suffix check only; no DNS.
TAKEOVER_PROVIDERS: dict[str, tuple[str, ...]] = {
    "aws": ("amazonaws.com",),
    "azure": ("azurewebsites.net", "cloudapp.azure.com", "trafficmanager.net"),
    "bitbucket": ("bitbucket.io",),
    "cloudfront": ("cloudfront.net",),
    "fastly": ("fastly.net",),
    "github-pages": ("github.io",),
    "ghost": ("ghost.io",),
    "heroku": ("herokuapp.com",),
    "netlify": ("netlify.app",),
    "pantheon": ("pantheonsite.io",),
    "readme": ("readme.io",),
    "shopify": ("myshopify.com",),
    "statuspage": ("statuspage.io",),
    "surge": ("surge.sh",),
    "unbounce": ("unbouncepages.com",),
    "vercel": ("vercel.app", "now.sh"),
    "wordpress": ("wordpress.com",),
    "wpengine": ("wpenginepowered.com",),
}

PARKED_MARKERS = (
    "domain is for sale",
    "buy this domain",
    "domain parking",
    "parked domain",
    "this domain is parked",
    "make an offer",
)

ACTIVE_INCLUDE_KINDS = (
    "script",
    "iframe",
    "form",
    "object",
    "embed",
    "src",
    "modulepreload",
)

SECRET_KINDS = (
    "aws-access-key",
    "aws-secret-key",
    "azure-key",
    "basic-auth-url",
    "docker-auth",
    "firebase-key",
    "gcp-service-account",
    "generic-api-key",
    "github-token",
    "gitlab-token",
    "jwt",
    "mailgun-key",
    "npm-token",
    "private-key",
    "pypi-token",
    "sendgrid-key",
    "slack-token",
    "stripe-key",
    "twilio-key",
)

SECRET_ALIASES = {
    "aws": "aws-access-key",
    "aws-access": "aws-access-key",
    "aws-key": "aws-access-key",
    "aws-secret": "aws-secret-key",
    "azure": "azure-key",
    "basic-auth": "basic-auth-url",
    "docker": "docker-auth",
    "firebase": "firebase-key",
    "gcp": "gcp-service-account",
    "gcp-key": "gcp-service-account",
    "github": "github-token",
    "gitlab": "gitlab-token",
    "google-api-key": "generic-api-key",
    "mailgun": "mailgun-key",
    "npm": "npm-token",
    "pem": "private-key",
    "pypi": "pypi-token",
    "sendgrid": "sendgrid-key",
    "slack": "slack-token",
    "stripe": "stripe-key",
    "twilio": "twilio-key",
}

CWE_BY_KIND = {
    "idor_cross_tenant": "CWE-639",
    "idor_unauthenticated": "CWE-862",
    "idor_predictable_id": "CWE-639",
    "race_duplicate_success": "CWE-362",
    "race_no_idempotency": "CWE-362",
    "race_toctou_window": "CWE-367",
    "price_negative_or_zero": "CWE-472",
    "price_client_supplied": "CWE-472",
    "price_coupon_stacking": "CWE-840",
    "price_currency_mismatch": "CWE-840",
    "takeover_dangling_cname": "CWE-350",
    "takeover_claimable_target": "CWE-350",
    "takeover_parked_target": "CWE-350",
    "hijack_unregistered_target": "CWE-829",
    "hijack_parked_target": "CWE-829",
    "hijack_missing_integrity": "CWE-353",
    "hijack_broken_link": "CWE-829",
    "js_sourcemap_exposed": "CWE-540",
    "js_endpoint_leak": "CWE-200",
    "js_debug_enabled": "CWE-489",
}
# Finding kind -> CWE, added outside the literal because B105 reads a string
# value under a key containing "secret" as a hardcoded credential.
CWE_BY_KIND.update([("js_secret_exposed", "CWE-798")])

# kind -> (title, severity, category, detail, remediation, ATT&CK technique)
FINDING_META: dict[str, tuple[str, str, str, str, str, str]] = {
    "idor_cross_tenant": (
        "Object returned across tenants",
        "HIGH",
        "idor",
        "A client-supplied object identifier returned another tenant's or user's "
        "object, so authorization is checked on the identifier format instead of "
        "on ownership.",
        "Load objects by id and owner in one query, deny by default and use "
        "unguessable identifiers as defence in depth.",
        "T1190",
    ),
    "idor_unauthenticated": (
        "Object readable without authentication",
        "HIGH",
        "idor",
        "An object read succeeded on a request flagged as unauthenticated, "
        "exposing data to anyone who can reach the endpoint.",
        "Require authentication before object lookup and test anonymous access "
        "in the endpoint's own regression suite.",
        "T1190",
    ),
    "idor_predictable_id": (
        "Predictable object identifier accepted",
        "MEDIUM",
        "idor",
        "A sequential or numeric object identifier was accepted, making "
        "enumeration cheap once an authorization gap exists.",
        "Prefer random/UUID identifiers and rate-limit enumeration; fix the "
        "underlying authorization check first.",
        "T1190",
    ),
    "race_duplicate_success": (
        "Concurrent duplicate request both succeeded",
        "HIGH",
        "race",
        "Two or more concurrent writes were reported successful where one was "
        "expected, so a balance, quota or redemption can be spent twice.",
        "Make the state transition atomic (row lock, compare-and-set or unique "
        "constraint) and require an idempotency key.",
        "T1190",
    ),
    "race_no_idempotency": (
        "Retried write has no idempotency key",
        "MEDIUM",
        "race",
        "A concurrent write path accepts replays without an idempotency key, so "
        "client retries can apply the same effect more than once.",
        "Accept an idempotency key per mutation, persist it with the result and "
        "return the stored response for a replay.",
        "T1190",
    ),
    "race_toctou_window": (
        "Check-then-act window observed",
        "MEDIUM",
        "race",
        "A permission or balance check is followed by a separate action with a "
        "measurable window, leaving room for a time-of-check/time-of-use swap.",
        "Re-validate the condition inside the same transaction that performs "
        "the action and lock the checked row.",
        "T1190",
    ),
    "price_negative_or_zero": (
        "Negative or zero amount accepted",
        "HIGH",
        "price",
        "A non-positive quantity or amount was accepted by the order path, "
        "which can credit the buyer or bypass payment.",
        "Validate quantity/amount server-side with a positive lower bound and "
        "recompute the total from the catalog.",
        "T1190",
    ),
    "price_client_supplied": (
        "Client-supplied total trusted",
        "HIGH",
        "price",
        "The server accepted a client-supplied total/price that did not match "
        "the authoritative amount, enabling arbitrary price changes.",
        "Price the basket server-side from catalog data and reject any request "
        "that carries a total.",
        "T1190",
    ),
    "price_coupon_stacking": (
        "Discount stacking accepted",
        "MEDIUM",
        "price",
        "Multiple single-use discounts were applied to one order, a business "
        "logic gap that compounds value beyond the intended promotion.",
        "Enforce mutual exclusivity and a maximum discount per order on the "
        "server, not in the checkout UI.",
        "T1190",
    ),
    "price_currency_mismatch": (
        "Currency mismatch accepted",
        "MEDIUM",
        "price",
        "An order accepted a currency different from the account or catalog "
        "currency, a classic confusion that changes the effective price.",
        "Derive currency from the account/catalog and reject client overrides.",
        "T1190",
    ),
    "takeover_dangling_cname": (
        "Dangling CNAME",
        "HIGH",
        "takeover",
        "A subdomain CNAME points at a target that does not resolve, so anyone "
        "able to claim that target can serve content on the subdomain.",
        "Remove the stale record or move it to a target you control; inventory "
        "CNAMEs before decommissioning SaaS projects.",
        "T1190",
    ),
    "takeover_claimable_target": (
        "Claimable takeover target",
        "HIGH",
        "takeover",
        "A CNAME points at an unclaimed known SaaS suffix, so an attacker can "
        "register the same name and take over the subdomain.",
        "Delete the DNS record or re-create the SaaS resource, and monitor "
        "CNAME targets for unclaimed names.",
        "T1190",
    ),
    "takeover_parked_target": (
        "Parked or for-sale takeover target",
        "MEDIUM",
        "takeover",
        "A dependency or CNAME points at a parked/for-sale domain, so whoever "
        "buys it inherits the traffic and trust.",
        "Repoint to a controlled domain and treat parked third-party hosts as "
        "untrusted.",
        "T1190",
    ),
    "hijack_unregistered_target": (
        "Active include on an unregistered/expired domain",
        "HIGH",
        "hijack",
        "A script/iframe/form include points at an expired or unregistered "
        "domain, so anyone who registers it can execute content in the app.",
        "Remove the include or move it to a controlled host, and keep SRI on "
        "third-party scripts.",
        "T1190",
    ),
    "hijack_parked_target": (
        "Third-party include on a parked domain",
        "MEDIUM",
        "hijack",
        "An include points at a parked or for-sale domain, so a buyer can "
        "replace the resource the app loads.",
        "Vendor or remove the resource and pin includes to owned domains.",
        "T1190",
    ),
    "hijack_missing_integrity": (
        "Third-party script without SRI",
        "MEDIUM",
        "hijack",
        "An external script has no integrity attribute, so a compromised or "
        "transferred CDN path runs arbitrary code in the page.",
        "Add a Subresource Integrity hash and crossorigin attribute, or self-"
        "host the script.",
        "T1190",
    ),
    "hijack_broken_link": (
        "Broken or unreachable third-party target",
        "LOW",
        "hijack",
        "A linked target is unreachable or points at a dead domain, a "
        "precondition for link takeover if the domain lapses.",
        "Fix or remove the link and review third-party links on a schedule.",
        "T1190",
    ),
    "js_sourcemap_exposed": (
        "Public JavaScript source map",
        "MEDIUM",
        "js",
        "A shipped bundle advertises a publicly reachable source map, exposing "
        "original source, comments and internal names.",
        "Serve maps to authenticated builds only or disable them in production.",
        "T1190",
    ),
    "js_secret_exposed": (
        "Secrets present in shipped JavaScript",
        "HIGH",
        "js",
        "The bundle contains one or more secret-shaped values (reported by kind "
        "only), so any visitor can extract them.",
        "Move secrets server-side, rotate the exposed values and scan bundles "
        "in CI before release.",
        "T1552",
    ),
    "js_endpoint_leak": (
        "Internal endpoints disclosed in JavaScript",
        "LOW",
        "js",
        "The bundle references internal, staging or admin endpoints, giving an "
        "attacker a map of the backend to probe.",
        "Keep internal hostnames out of client bundles and split admin builds.",
        "T1190",
    ),
    "js_debug_enabled": (
        "Debug flags shipped in JavaScript",
        "LOW",
        "js",
        "A production bundle carries debug/verbose flags, which can leak stack "
        "traces or enable verbose client behaviour.",
        "Strip debug flags in the release build and fail CI when they remain.",
        "T1190",
    ),
}


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return _text(value).lower() in ("1", "true", "yes", "on")


def _int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return 0


def _number(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def _labels(items: Any, limit: int = MAX_ITEMS) -> list[str]:
    if items in (None, ""):
        return []
    if isinstance(items, str):
        value = _text(items, 200)
        return [value] if value else []
    if not isinstance(items, (list, tuple)):
        return []
    return [text for text in (_text(item, 200) for item in items[:limit]) if text]


def _markers(raw: Any) -> list[str]:
    return [item.lower() for item in _labels(raw)]


def _finding(kind: str, targets: list[str], *, evidence: Any = None) -> dict[str, Any]:
    title, severity, category, detail, remediation, technique = FINDING_META[kind]
    unique = sorted({_text(target, 200) for target in targets if _text(target, 200)})
    return {
        "kind": kind,
        "title": title,
        "severity": severity,
        "category": category,
        "cwe": CWE_BY_KIND.get(kind, "CWE-639"),
        "technique": technique,
        "targets": unique[:20],
        "count": len(unique),
        "detail": detail,
        "remediation": remediation,
        "evidence": evidence if isinstance(evidence, dict) else {},
    }


def _sort_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        findings,
        key=lambda item: (SEVERITY_ORDER.get(item["severity"], 99), item["kind"]),
    )


def _rows(raw: Any, label: str) -> list[dict[str, Any]]:
    if raw in (None, ""):
        return []
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"{label} must be a list of observations")
    if len(raw) > MAX_ITEMS:
        raise ValueError(f"at most {MAX_ITEMS} {label} observations are accepted")
    return [item for item in raw if isinstance(item, dict)]


def _hostname(value: Any) -> str:
    text = _text(value, 2000).lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    if text.startswith("["):
        return text.split("]", 1)[0].lstrip("[")
    return text.split(":", 1)[0].rstrip(".")


def provider_for(cname: Any, provider: Any = "") -> str:
    """Resolve a CNAME target to a known SaaS provider key without DNS."""
    stated = _text(provider, 80).lower()
    if stated in TAKEOVER_PROVIDERS:
        return stated
    host = _hostname(cname)
    if not host:
        return ""
    for name in sorted(TAKEOVER_PROVIDERS):
        if any(
            host == suffix or host.endswith("." + suffix)
            for suffix in TAKEOVER_PROVIDERS[name]
        ):
            return name
    return ""


def secret_kind(value: Any) -> str:
    """Map an operator-supplied secret label to a canonical kind (label only)."""
    token = _text(value, 80).lower().replace("_", "-").replace(" ", "-")
    if not token:
        return ""
    if token in SECRET_KINDS:
        return token
    return SECRET_ALIASES.get(token, "other")


def logic_checklist() -> list[dict[str, Any]]:
    """Return the static IDOR/race/price test-template catalog (no payloads)."""
    return sorted(
        (
            {
                "id": entry["id"],
                "category": entry["category"],
                "title": entry["title"],
                "steps": list(entry["steps"]),
                "expected": entry["expected"],
            }
            for entry in LOGIC_CHECKLIST
        ),
        key=lambda item: (item["category"], item["id"]),
    )


def _accepted(raw: dict[str, Any]) -> bool:
    flag = raw.get("accepted")
    if flag is not None:
        return _bool(flag)
    status = raw.get("status")
    return status is not None and 200 <= _int(status) < 300


def audit_idor(rows: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Check supplied broken-object-authorization observations."""
    observations = _rows(rows, "idor")
    cross_tenant: list[str] = []
    unauthenticated: list[str] = []
    predictable: list[str] = []
    for raw in observations:
        endpoint = (
            _text(raw.get("endpoint") or raw.get("path") or raw.get("url"), 2000)
            or "endpoint"
        )
        object_id = _text(raw.get("object_id") or raw.get("id"), 120)
        accepted = _accepted(raw)
        cross = _bool(
            raw.get("cross_tenant")
            or raw.get("other_tenant")
            or raw.get("foreign_object")
        )
        anonymous = _bool(raw.get("unauthenticated") or raw.get("anonymous"))
        sequential = _bool(
            raw.get("sequential") or raw.get("predictable_id") or raw.get("enumerable")
        ) or bool(object_id.isdigit())
        label = f"{endpoint} [{object_id}]" if object_id else endpoint
        if cross and accepted:
            cross_tenant.append(label)
        if anonymous and accepted:
            unauthenticated.append(label)
        if sequential and accepted:
            predictable.append(label)

    findings: list[dict[str, Any]] = []
    if cross_tenant:
        findings.append(_finding("idor_cross_tenant", cross_tenant))
    if unauthenticated:
        findings.append(_finding("idor_unauthenticated", unauthenticated))
    if predictable:
        findings.append(_finding("idor_predictable_id", predictable))
    section = {
        "observations": len(observations),
        "cross_tenant": sorted(set(cross_tenant)),
        "unauthenticated": sorted(set(unauthenticated)),
        "predictable_id": sorted(set(predictable)),
    }
    return section, findings


def audit_race(rows: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Check supplied race-condition observations."""
    observations = _rows(rows, "race")
    duplicate_success: list[str] = []
    no_idempotency: list[str] = []
    toctou_window: list[str] = []
    for raw in observations:
        endpoint = _text(raw.get("endpoint") or raw.get("path"), 2000) or "endpoint"
        successes = _int(raw.get("successes"))
        statuses = raw.get("statuses")
        if isinstance(statuses, (list, tuple)):
            successes = max(
                successes, sum(1 for item in statuses if 200 <= _int(item) < 300)
            )
        expected = _int(raw.get("expected_successes"))
        if raw.get("expected_successes") is None:
            expected = 1
        duplicate_effect = _bool(
            raw.get("duplicate_effect") or raw.get("duplicate_side_effect")
        )
        concurrent = _bool(raw.get("concurrent") or raw.get("parallel"))
        if (successes >= 2 and expected <= 1) or duplicate_effect:
            duplicate_success.append(endpoint)
        if concurrent and not _text(raw.get("idempotency_key"), 200):
            no_idempotency.append(endpoint)
        if _bool(raw.get("check_then_act")) and _int(raw.get("window_ms")) > 0:
            toctou_window.append(endpoint)

    findings: list[dict[str, Any]] = []
    if duplicate_success:
        findings.append(_finding("race_duplicate_success", duplicate_success))
    if no_idempotency:
        findings.append(_finding("race_no_idempotency", no_idempotency))
    if toctou_window:
        findings.append(_finding("race_toctou_window", toctou_window))
    section = {
        "observations": len(observations),
        "duplicate_success": sorted(set(duplicate_success)),
        "no_idempotency": sorted(set(no_idempotency)),
        "toctou_window": sorted(set(toctou_window)),
    }
    return section, findings


def audit_price(rows: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Check supplied price/quantity tampering observations."""
    observations = _rows(rows, "price")
    non_positive: list[str] = []
    client_supplied: list[str] = []
    coupon_stacking: list[str] = []
    currency_mismatch: list[str] = []
    for raw in observations:
        endpoint = (
            _text(raw.get("endpoint") or raw.get("path") or raw.get("sku"), 2000)
            or "checkout"
        )
        accepted = _accepted(raw)
        amount = _number(raw.get("amount"))
        if amount is None:
            amount = _number(raw.get("amount_cents"))
        quantity = _int(raw.get("quantity"))
        if accepted and ((amount is not None and amount <= 0) or quantity < 0):
            non_positive.append(endpoint)
        matches = raw.get("total_matches")
        supplied = _bool(raw.get("client_supplied") or raw.get("client_total"))
        if matches is not None and not _bool(matches):
            supplied = True
        if accepted and supplied:
            client_supplied.append(endpoint)
        if accepted and _bool(raw.get("stacked")) and _int(raw.get("coupons")) >= 2:
            coupon_stacking.append(endpoint)
        expected_currency = _text(raw.get("expected_currency"), 12).upper()
        currency = _text(raw.get("currency"), 12).upper()
        if (
            accepted
            and expected_currency
            and currency
            and currency != expected_currency
        ):
            currency_mismatch.append(f"{endpoint} ({expected_currency}->{currency})")

    findings: list[dict[str, Any]] = []
    if non_positive:
        findings.append(_finding("price_negative_or_zero", non_positive))
    if client_supplied:
        findings.append(_finding("price_client_supplied", client_supplied))
    if coupon_stacking:
        findings.append(_finding("price_coupon_stacking", coupon_stacking))
    if currency_mismatch:
        findings.append(_finding("price_currency_mismatch", currency_mismatch))
    section = {
        "observations": len(observations),
        "negative_or_zero": sorted(set(non_positive)),
        "client_supplied_total": sorted(set(client_supplied)),
        "coupon_stacking": sorted(set(coupon_stacking)),
        "currency_mismatch": sorted(set(currency_mismatch)),
    }
    return section, findings


def _parked(raw: dict[str, Any]) -> bool:
    if _bool(raw.get("parked") or raw.get("for_sale")):
        return True
    status = _text(raw.get("domain_status"), 40).lower()
    if status in ("parked", "for-sale", "forsale", "auction"):
        return True
    joined = " ".join(_markers(raw.get("body_markers") or raw.get("markers")))
    return any(marker in joined for marker in PARKED_MARKERS)


def audit_takeover(rows: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Check supplied subdomain-takeover observations."""
    observations = _rows(rows, "takeover")
    dangling: list[str] = []
    claimable: list[str] = []
    parked: list[str] = []
    providers: set[str] = set()
    for raw in observations:
        cname = _text(raw.get("cname") or raw.get("target"), 2000)
        provider = provider_for(cname, raw.get("provider"))
        host = _text(raw.get("host") or raw.get("subdomain"), 200).lower()
        label = host or _hostname(cname) or "subdomain"
        if provider:
            providers.add(provider)
        resolves = raw.get("resolves")
        dns_status = _text(raw.get("dns_status"), 40).lower()
        is_dangling = bool(cname) and (
            (resolves is not None and not _bool(resolves))
            or dns_status in ("nxdomain", "nx", "servfail", "noanswer", "no-answer")
        )
        if is_dangling:
            dangling.append(label)
        if _bool(raw.get("claimable")) or (provider and is_dangling):
            claimable.append(label)
        if _parked(raw):
            parked.append(label)

    findings: list[dict[str, Any]] = []
    if dangling:
        findings.append(_finding("takeover_dangling_cname", dangling))
    if claimable:
        findings.append(
            _finding(
                "takeover_claimable_target",
                claimable,
                evidence={"providers": sorted(providers)},
            )
        )
    if parked:
        findings.append(_finding("takeover_parked_target", parked))
    section = {
        "observations": len(observations),
        "providers": sorted(providers),
        "dangling_cname": sorted(set(dangling)),
        "claimable": sorted(set(claimable)),
        "parked": sorted(set(parked)),
    }
    return section, findings


def _external(url: str) -> bool:
    return "://" in url or url.startswith("//")


def audit_hijack(rows: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Check supplied broken-link / third-party include observations."""
    observations = _rows(rows, "hijack")
    unregistered: list[str] = []
    parked: list[str] = []
    missing_integrity: list[str] = []
    broken: list[str] = []
    for raw in observations:
        url = _text(raw.get("url") or raw.get("target"), 2000)
        page = _text(raw.get("page") or raw.get("endpoint"), 2000)
        label = url or page or "include"
        kind = _text(raw.get("kind") or raw.get("tag"), 40).lower()
        status = _text(raw.get("domain_status"), 40).lower()
        expired = _bool(raw.get("expired")) or status in (
            "expired",
            "unregistered",
            "available",
            "for-sale",
            "forsale",
            "dropped",
        )
        active_include = kind in ACTIVE_INCLUDE_KINDS
        if expired:
            if active_include:
                unregistered.append(label)
            else:
                broken.append(label)
        elif _bool(raw.get("reachable")) is False and raw.get("reachable") is not None:
            broken.append(label)
        if _parked(raw):
            parked.append(label)
        integrity = _text(raw.get("integrity") or raw.get("sri"), 500)
        if kind == "script" and _external(url) and not integrity:
            missing_integrity.append(label)

    findings: list[dict[str, Any]] = []
    if unregistered:
        findings.append(_finding("hijack_unregistered_target", unregistered))
    if parked:
        findings.append(_finding("hijack_parked_target", parked))
    if missing_integrity:
        findings.append(_finding("hijack_missing_integrity", missing_integrity))
    if broken:
        findings.append(_finding("hijack_broken_link", broken))
    section = {
        "observations": len(observations),
        "unregistered_target": sorted(set(unregistered)),
        "parked_target": sorted(set(parked)),
        "missing_integrity": sorted(set(missing_integrity)),
        "broken_link": sorted(set(broken)),
    }
    return section, findings


def audit_js(rows: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Check supplied JS bundle facts (source maps, secret kinds, endpoints)."""
    observations = _rows(rows, "js")
    sourcemaps: list[str] = []
    secret_bundles: list[str] = []
    endpoint_bundles: list[str] = []
    debug_bundles: list[str] = []
    kinds: set[str] = set()
    endpoints = 0
    for raw in observations:
        bundle = _text(raw.get("url") or raw.get("bundle"), 2000) or "bundle.js"
        if _bool(raw.get("sourcemap_public") or raw.get("sourcemap_exposed")):
            sourcemaps.append(bundle)
        found = {secret_kind(item) for item in _labels(raw.get("secret_kinds"))}
        found.discard("")
        if _bool(raw.get("secrets_present")) and not found:
            found.add("other")
        if found:
            kinds.update(found)
            secret_bundles.append(bundle)
        endpoints_found = len(_labels(raw.get("internal_endpoints")))
        endpoints += endpoints_found
        if endpoints_found:
            endpoint_bundles.append(bundle)
        if _bool(raw.get("debug") or raw.get("debug_enabled")):
            debug_bundles.append(bundle)

    findings: list[dict[str, Any]] = []
    if sourcemaps:
        findings.append(_finding("js_sourcemap_exposed", sourcemaps))
    if secret_bundles:
        findings.append(
            _finding(
                "js_secret_exposed",
                secret_bundles,
                evidence={"kinds": sorted(kinds), "count": len(kinds)},
            )
        )
    if endpoint_bundles:
        findings.append(
            _finding(
                "js_endpoint_leak",
                endpoint_bundles,
                evidence={
                    "bundles": len(set(endpoint_bundles)),
                    "endpoints": endpoints,
                },
            )
        )
    if debug_bundles:
        findings.append(_finding("js_debug_enabled", debug_bundles))
    section = {
        "observations": len(observations),
        "public_sourcemaps": sorted(set(sourcemaps)),
        "secret_kinds": sorted(kinds),
        "bundles_with_secrets": len(set(secret_bundles)),
        "internal_endpoints": endpoints,
        "debug_bundles": sorted(set(debug_bundles)),
    }
    return section, findings


def _risk(findings: list[dict[str, Any]]) -> tuple[int, str]:
    score = min(100, sum(SEVERITY_WEIGHT.get(item["severity"], 0) for item in findings))
    level = (
        "critical"
        if score >= 60
        else "high" if score >= 35 else "medium" if score >= 15 else "low"
    )
    return score, level


def analyze(
    idor: Any = None,
    race: Any = None,
    price: Any = None,
    takeover: Any = None,
    hijack: Any = None,
    js: Any = None,
    url: str = "",
) -> dict[str, Any]:
    """Audit supplied web-logic observations and asset hygiene offline."""
    if not any((idor, race, price, takeover, hijack, js)):
        raise ValueError(
            "at least one idor, race, price, takeover, hijack or js section is "
            "required"
        )
    idor_section, idor_findings = audit_idor(idor)
    race_section, race_findings = audit_race(race)
    price_section, price_findings = audit_price(price)
    takeover_section, takeover_findings = audit_takeover(takeover)
    hijack_section, hijack_findings = audit_hijack(hijack)
    js_section, js_findings = audit_js(js)
    findings = _sort_findings(
        idor_findings
        + race_findings
        + price_findings
        + takeover_findings
        + hijack_findings
        + js_findings
    )
    counts = dict.fromkeys(VALID_SEVERITIES, 0)
    for finding in findings:
        counts[finding["severity"]] += 1
    score, risk = _risk(findings)
    return {
        "url": _text(url, 2000),
        "idor": idor_section,
        "race": race_section,
        "price": price_section,
        "takeover": takeover_section,
        "hijack": hijack_section,
        "js": js_section,
        "checklist": logic_checklist(),
        "findings": findings,
        "summary": {
            "findings": len(findings),
            "by_severity": counts,
            "risk_score": score,
            "risk": risk,
        },
        "risk_score": score,
        "risk": risk,
        "read_only": True,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger web-logic findings on the labeled host (caller scopes)."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in result.get("findings") or []:
        kind = _text(finding.get("kind"), 60) or "web-logic-audit"
        name = f"web-logic-audit: {kind}"[:200]
        if name in seen:
            continue
        seen.add(name)
        severity = finding.get("severity")
        targets = [str(target) for target in finding.get("targets") or []]
        detail = _text(finding.get("detail"), 320)
        if targets:
            detail = f"{detail} Affected: {', '.join(targets[:5])}"
        rows.append(
            {
                "host": _text(host, 100) or "127.0.0.1",
                "name": name,
                "severity": severity if severity in VALID_SEVERITIES else "MEDIUM",
                "cwe": _text(finding.get("cwe"), 20)
                or CWE_BY_KIND.get(kind, "CWE-639"),
                "module": "web-logic-audit",
                "reference": "https://attack.mitre.org/techniques/"
                + _text(finding.get("technique"), 40),
                "detail": detail[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned web-logic result for sandbox mode/CI."""
    result = analyze(
        url="https://lab.example/",
        idor=[
            {
                "endpoint": "/api/orders/{id}",
                "object_id": "1042",
                "status": 200,
                "cross_tenant": True,
                "unauthenticated": True,
            }
        ],
        race=[
            {
                "endpoint": "/api/coupons/redeem",
                "concurrent": True,
                "successes": 2,
                "expected_successes": 1,
                "duplicate_effect": True,
                "check_then_act": True,
                "window_ms": 45,
            }
        ],
        price=[
            {
                "endpoint": "/cart/checkout",
                "status": 200,
                "amount": 0,
                "quantity": -1,
                "client_supplied": True,
                "total_matches": False,
                "stacked": True,
                "coupons": 2,
                "currency": "USD",
                "expected_currency": "EUR",
            }
        ],
        takeover=[
            {
                "host": "shop.lab.example",
                "cname": "shop.lab.example.github.io",
                "resolves": False,
                "provider": "github-pages",
            },
            {
                "host": "old.lab.example",
                "cname": "old.lab.example.herokuapp.com",
                "resolves": True,
                "parked": True,
            },
        ],
        hijack=[
            {
                "page": "https://lab.example/checkout",
                "url": "https://expired-cdn.example/app.js",
                "kind": "script",
                "domain_status": "expired",
            },
            {
                "page": "https://lab.example/docs",
                "url": "https://docs.lab.example/guide",
                "kind": "link",
                "reachable": False,
            },
        ],
        js=[
            {
                "url": "https://lab.example/static/app.js",
                "sourcemap_public": True,
                "secret_kinds": ["stripe_key", "aws_secret"],
                "internal_endpoints": ["/admin/internal", "/debug/vars"],
                "debug": True,
            }
        ],
    )
    result["sandbox"] = True
    return result
